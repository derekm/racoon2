/*
 * rc_net_test - in-tree regression pin for lib/rc_net.c:
 *   CM-01 rcs_addrlist_cmp is a distinct-consumption multiset compare
 *        (symmetry, duplicate reuse, multiplicity, permutation, empties);
 *   CM-03 rcs_in_prefixlen2mask builds all 33 IPv4 masks correctly;
 *   CM-04 invalid prefixes leave the output zeroed (both v4 and v6) and
 *         (N9) are reported with -1, valid ones with 0;
 *   AS-02 rcs_getport rejects out-of-range/truncating/malformed ports;
 *   AS-01 rcs_prefixlen_ok / rcs_getaddrlist bound a prefix by family;
 *   N1    rcs_ifreq_name_eq never over-reads an unterminated ifr_name;
 *   N7    rcs_if_inet6_tentative parses /proc/net/if_inet6 fixtures;
 *   AM-01..04 (HERMES_ADDRESS_MATCHING) rcs_matchaddr: /32 and /128 host
 *         prefixes, zero/prefix-0 same-family wildcard, address-only scope
 *         semantics, invalid prefixes fail closed per node.
 *   CM-05 rcs_cmpsa{,_wop}: NULL, family, port, scope and flowinfo rules;
 *   AF-02 borrowed ring lifetimes (in-place lb reuse, vb wrap, OOM slot);
 *   AX-01..04 rcs_extend_addrlist order/metadata, macro one-to-many with
 *         node port and prefix, FILE/unknown refused, dst published only
 *         on success, calloc failure at each input; rcs_sadup families.
 *
 * The invalid-mask path logs via plog() before zeroing; plog needs a live
 * logging context, so plog is wrapped (--wrap=plog) to a no-op here, which
 * also keeps test output deterministic.  No kernel/policy state is touched.
 * Extensionless test: the sample-wrapper LOG_COMPILER runs it
 * with no arguments (TW-01); main() runs its own probes.
 */
#include "config.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <stdint.h>
#include <sys/types.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <net/if.h>
#include <netdb.h>
#include "racoon.h"
#include "rc_net.h"

/* plog/plog_location no-ops so the invalid-prefix path (which logs via the
 * PLOGLOC macro before zeroing) can run without a logging context / rbuf. */
struct rc_log;
char *__wrap_plog(int tag, const char *location, struct rc_log *plg,
    const char *fmt, ...)
{
	(void)tag; (void)location; (void)plg; (void)fmt;
	return NULL;
}
const char *__wrap_plog_location(const char *file, int line, const char *func)
{
	(void)file; (void)line; (void)func;
	return "rc_net_test";
}

static int fails = 0;

static void
chk(const char *name, int got, int want)
{
	printf("%-40s rc=%d want=%d %s\n", name, got, want,
	    got == want ? "ok" : "FAIL");
	if (got != want)
		fails++;
}

/* Build an RCT_ADDR_INET list from dotted-quad strings. */
static struct rc_addrlist *
mkv4(const char *const *ips, int n)
{
	struct rc_addrlist *head = NULL, **lp = &head;
	int i;

	for (i = 0; i < n; i++) {
		struct sockaddr_in sin;
		struct rc_addrlist *ne;
		struct sockaddr *sa;

		memset(&sin, 0, sizeof(sin));
		sin.sin_family = AF_INET;
#ifdef HAVE_SA_LEN
		sin.sin_len = sizeof(sin);	/* BSD: SA_LEN uses sa_len */
#endif
		if (inet_pton(AF_INET, ips[i], &sin.sin_addr) != 1) {
			printf("mkv4: bad ip %s\n", ips[i]);
			exit(2);
		}
		sa = rcs_sadup((struct sockaddr *)&sin);
		if (sa == NULL) {
			rcs_free_addrlist(head);
			exit(2);
		}
		ne = rc_calloc(1, sizeof(*ne));
		if (ne == NULL) {
			rc_free(sa);
			rcs_free_addrlist(head);
			exit(2);
		}
		ne->type = RCT_ADDR_INET;
		ne->port = 0;
		ne->prefixlen = 32;
		ne->a.ipaddr = sa;
		*lp = ne;
		lp = &ne->next;
	}
	return head;
}

/* Build a single RCT_ADDR_MACRO node (not matched by rcs_addrlist_cmp). */
static struct rc_addrlist *
mkmacro(void)
{
	struct rc_addrlist *ne = rc_calloc(1, sizeof(*ne));

	if (ne == NULL)
		exit(2);
	ne->type = RCT_ADDR_MACRO;
	ne->port = 0;
	ne->prefixlen = 32;
	ne->a.vstr = rc_vnew("MYIP", 4);
	return ne;
}

/*
 * One RCT_ADDR_INET node for an IPv4/IPv6 literal with an explicit prefix
 * and (IPv6) scope id, for the rcs_matchaddr pins (ADDRESS_MATCHING).
 */
static struct rc_addrlist *
mknode(const char *ip, int prefixlen, uint32_t scope)
{
	struct sockaddr_storage ss;
	struct rc_addrlist *ne;

	memset(&ss, 0, sizeof(ss));
	if (strchr(ip, ':')) {
		struct sockaddr_in6 *s6 = (void *)&ss;
		s6->sin6_family = AF_INET6;
#ifdef HAVE_SA_LEN
		s6->sin6_len = sizeof(*s6);
#endif
		s6->sin6_scope_id = scope;
		if (inet_pton(AF_INET6, ip, &s6->sin6_addr) != 1)
			exit(2);
	} else {
		struct sockaddr_in *s4 = (void *)&ss;
		s4->sin_family = AF_INET;
#ifdef HAVE_SA_LEN
		s4->sin_len = sizeof(*s4);
#endif
		if (inet_pton(AF_INET, ip, &s4->sin_addr) != 1)
			exit(2);
	}
	if ((ne = rc_calloc(1, sizeof(*ne))) == NULL)
		exit(2);
	ne->type = RCT_ADDR_INET;
	ne->prefixlen = prefixlen;
	if ((ne->a.ipaddr = rcs_sadup((struct sockaddr *)&ss)) == NULL)
		exit(2);
	return ne;
}

/* rcs_matchaddr(selector list, peer) for one-node selector + peer literal */
static int
match1(const char *sel, int plen, uint32_t sscope, const char *peer,
    uint32_t pscope)
{
	struct rc_addrlist *l = mknode(sel, plen, sscope);
	struct rc_addrlist *p = mknode(peer, 0, pscope);
	int r = rcs_matchaddr(l, p->a.ipaddr);

	rcs_free_addrlist(l);
	rcs_free_addrlist(p);
	return r;
}

/* ---- calloc fault injection (AX-03, AF-02) ---- */
extern void *__real_calloc(size_t, size_t);
static int g_calloc_fail_at, g_ncalloc;
void *__wrap_calloc(size_t n, size_t sz)
{
	if (g_calloc_fail_at && ++g_ncalloc == g_calloc_fail_at)
		return NULL;
	return __real_calloc(n, sz);
}

static struct sockaddr *mksa(const char *ip, int port, uint32_t scope,
    uint32_t flow)
{
	static struct sockaddr_storage ss[8];
	static int i;
	struct sockaddr_storage *p = &ss[i++ % 8];

	memset(p, 0, sizeof(*p));
	if (strchr(ip, ':')) {
		struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)p;
		s6->sin6_family = AF_INET6;
#ifdef HAVE_SA_LEN
		s6->sin6_len = sizeof(*s6);
#endif
		inet_pton(AF_INET6, ip, &s6->sin6_addr);
		s6->sin6_port = htons(port);
		s6->sin6_scope_id = scope;
		s6->sin6_flowinfo = htonl(flow);
	} else {
		struct sockaddr_in *s4 = (struct sockaddr_in *)p;
		s4->sin_family = AF_INET;
#ifdef HAVE_SA_LEN
		s4->sin_len = sizeof(*s4);
#endif
		inet_pton(AF_INET, ip, &s4->sin_addr);
		s4->sin_port = htons(port);
	}
	return (struct sockaddr *)p;
}

/* CM-05: sockaddr identity rules */
static void test_cmpsa(void)
{
	struct sockaddr *a, *b;

	chk("CM-05 wop both NULL", rcs_cmpsa_wop(NULL, NULL), 0);
	chk("CM-05 strict both NULL", rcs_cmpsa(NULL, NULL), 0);
	a = mksa("192.0.2.1", 500, 0, 0);
	chk("CM-05 wop one NULL", rcs_cmpsa_wop(a, NULL), 1);
	chk("CM-05 wop NULL other", rcs_cmpsa_wop(NULL, a), 1);
	chk("CM-05 strict one NULL", rcs_cmpsa(a, NULL), 1);
	chk("CM-05 strict NULL other", rcs_cmpsa(NULL, a), 1);
	b = mksa("::ffff:192.0.2.1", 500, 0, 0);
	chk("CM-05 v4 vs v4-mapped v6 differ", rcs_cmpsa_wop(a, b), 1);
	b = mksa("192.0.2.1", 4500, 0, 0);
	chk("CM-05 same v4 other port: wop equal", rcs_cmpsa_wop(a, b), 0);
	chk("CM-05 same v4 other port: strict differ", rcs_cmpsa(a, b), 1);
	a = mksa("fe80::1", 500, 2, 0);
	b = mksa("fe80::1", 500, 3, 0);
	chk("CM-05 link-local other scope differ (wop)", rcs_cmpsa_wop(a, b), 1);
	chk("CM-05 link-local other scope differ (strict)", rcs_cmpsa(a, b), 1);
	b = mksa("fe80::1", 500, 2, 0);
	chk("CM-05 link-local same scope equal", rcs_cmpsa(a, b), 0);
	b = mksa("fe80::1", 500, 2, 0x12345);
	chk("CM-05 flowinfo ignored (endpoint identity)", rcs_cmpsa(a, b), 0);
}

/* AF-02: borrowed ring storage lifetime */
static void test_ring_lifetime(void)
{
	const char *p0, *p;
	char keep[64];
	int i;

	/* long-buffer ring (4 slots): overwritten in place on wrap */
	p0 = rcs_sa2str_wop(mksa("192.0.2.1", 0, 0, 0));
	for (i = 0; i < 3; i++)
		(void)rcs_sa2str_wop(mksa("192.0.2.2", 0, 0, 0));
	chk("AF-02 lb result intact for slots-1 more calls", strcmp(p0, "192.0.2.1"), 0);
	p = rcs_sa2str_wop(mksa("192.0.2.3", 0, 0, 0));
	chk("AF-02 lb slot reused in place on wrap", p == p0 && strcmp(p0, "192.0.2.3") == 0, 1);

	/* variable-buffer ring (8 slots): a copy survives the wrap */
	p0 = rcs_sa2str(mksa("192.0.2.9", 500, 0, 0));
	snprintf(keep, sizeof(keep), "%s", p0);
	for (i = 0; i < 7; i++)
		(void)rcs_sa2str(mksa("192.0.2.8", 500, 0, 0));
	chk("AF-02 vb result intact for slots-1 more calls", strcmp(p0, "192.0.2.9[500]"), 0);
	(void)rcs_sa2str(mksa("192.0.2.7", 500, 0, 0));	/* p0 now freed */
	chk("AF-02 owned copy survives the wrap", strcmp(keep, "192.0.2.9[500]"), 0);

	/* allocation failure on a reused vb slot: printable error, no NULL */
	g_ncalloc = 0;
	g_calloc_fail_at = 1;
	p = rcs_sa2str(mksa("192.0.2.6", 500, 0, 0));
	g_calloc_fail_at = 0;
	chk("AF-02 vb OOM on reused slot -> error string", p && strcmp(p, "error[nomem]") == 0, 1);
	p = rcs_sa2str(mksa("192.0.2.5", 500, 0, 0));
	chk("AF-02 ring usable after the failed slot", strcmp(p, "192.0.2.5[500]"), 0);
}

static struct rc_addrlist *inet_node(const char *ip, int port, int plen)
{
	struct rc_addrlist *n = calloc(1, sizeof(*n));

	n->type = RCT_ADDR_INET;
	n->port = port;
	n->prefixlen = plen;
	n->a.ipaddr = rcs_sadup(mksa(ip, port, 0, 0));
	return n;
}

static struct rc_addrlist *str_node(rc_type t, const char *str, int port, int plen)
{
	struct rc_addrlist *n = calloc(1, sizeof(*n));

	n->type = t;
	n->port = port;
	n->prefixlen = plen;
	n->a.vstr = rc_vnew(str, strlen(str));
	return n;
}

static int count(struct rc_addrlist *l)
{
	int n = 0;
	for (; l; l = l->next) n++;
	return n;
}

/* AX-01..04 and rcs_sadup (AX-02) */
static void test_extend(void)
{
	struct rc_addrlist *src, *out, *p, sentinel, *dst;
	struct sockaddr *d;
	struct sockaddr_in6 *s6;
	int i, ok, r, fails_before;

	/* one-to-one order, ports, prefixes, independent copies */
	src = inet_node("192.0.2.1", 500, 32);
	src->next = inet_node("2001:db8::1", 4500, 64);
	src->next->next = inet_node("192.0.2.1", 500, 32);	/* duplicate kept */
	out = NULL;
	r = rcs_extend_addrlist(src, &out);
	ok = r == 0 && count(out) == 3 &&
	    rcs_cmpsa(out->a.ipaddr, src->a.ipaddr) == 0 && out->prefixlen == 32 &&
	    out->port == 500 && out->a.ipaddr != src->a.ipaddr &&
	    rcs_cmpsa(out->next->a.ipaddr, src->next->a.ipaddr) == 0 &&
	    out->next->prefixlen == 64 && out->next->port == 4500 &&
	    rcs_cmpsa(out->next->next->a.ipaddr, src->a.ipaddr) == 0;
	chk("AX-01 one-to-one: order, duplicates, metadata, owned copies", ok, 1);
	rcs_free_addrlist(out);

	/* one-to-many: IP_ANY between two numerics, node prefix carried */
	src->next->next->next = str_node(RCT_ADDR_MACRO, "IP_ANY", 500, 0);
	rcs_free_addrlist(src->next->next->next->next);
	out = NULL;
	r = rcs_extend_addrlist(src, &out);
	ok = r == 0 && count(out) >= 4 && out->next->next->next->type == RCT_ADDR_INET;
	for (p = out, i = 0; p; p = p->next, i++)
		if (i >= 3 && *rcs_getsaport(p->a.ipaddr) != htons(500))
			ok = 0;
	chk("AX-04 macro expands in place with the node port", ok, 1);
	rcs_free_addrlist(out);
	{
		struct rc_addrlist *m = str_node(RCT_ADDR_MACRO, "IP_ANY", 0, 8);
		out = NULL;
		r = rcs_extend_addrlist(m, &out);
		ok = r == 0 && out != NULL;
		for (p = out; p; p = p->next)
			if (p->prefixlen != 8) ok = 0;
		chk("AX-04 macro node prefix applied to each result", ok, 1);
		rcs_free_addrlist(out);
		m->prefixlen = 64;	/* > 32 for the IPv4 result */
		out = &sentinel;
		chk("AX-04 macro prefix beyond a result family refused",
		    rcs_extend_addrlist(m, &out) != 0 && out == &sentinel, 1);
		rcs_free_addrlist(m);
	}

	/* FILE and unknown types refused; dst untouched */
	{
		struct rc_addrlist *f = str_node(RCT_ADDR_FILE, "localhost", 0, 0);
		out = &sentinel;
		chk("AX-04 FILE node refused (EAI_FAMILY), dst untouched",
		    rcs_extend_addrlist(f, &out) == EAI_FAMILY && out == &sentinel, 1);
		f->type = (rc_type)0x7777;
		chk("AX-04 unknown node type refused",
		    rcs_extend_addrlist(f, &out) == EAI_FAMILY && out == &sentinel, 1);
		f->type = RCT_ADDR_FILE;
		rcs_free_addrlist(f);
	}

	/* AX-03: empty source publishes NULL over a prepopulated dst */
	dst = &sentinel;
	chk("AX-03 empty source -> 0, dst = NULL", rcs_extend_addrlist(NULL, &dst) == 0 && dst == NULL, 1);

	/* AX-03: allocation failure at first, middle, last input */
	rcs_free_addrlist(src->next->next->next);
	src->next->next->next = NULL;
	fails_before = fails;
	for (i = 1; i <= 3; i++) {
		char name[64];
		/* each INET input costs one calloc (node); rcs_sadup mallocs */
		g_ncalloc = 0;
		g_calloc_fail_at = i;
		out = &sentinel;
		r = rcs_extend_addrlist(src, &out);
		g_calloc_fail_at = 0;
		snprintf(name, sizeof(name), "AX-03 calloc fails at input %d", i);
		chk(name, r == EAI_MEMORY && out == &sentinel, 1);
	}
	chk("AX-03 source unchanged after failures", count(src) == 3 &&
	    rcs_cmpsa(src->a.ipaddr, mksa("192.0.2.1", 500, 0, 0)) == 0, 1);
	(void)fails_before;	/* leaks of partial output are caught by LSan */
	rcs_free_addrlist(src);

	/* AX-02: rcs_sadup */
	d = rcs_sadup(mksa("fe80::5", 4500, 7, 0xabcde));
	s6 = (struct sockaddr_in6 *)d;
	chk("AX-02 v6 copy keeps port, scope, flowinfo",
	    d && s6->sin6_port == htons(4500) && s6->sin6_scope_id == 7 &&
	    s6->sin6_flowinfo == htonl(0xabcde), 1);
	free(d);
	{
		struct sockaddr_storage ss;
		memset(&ss, 0, sizeof(ss));
		ss.ss_family = AF_UNIX;
#ifdef HAVE_SA_LEN
		ss.ss_len = sizeof(ss);
#endif
		chk("AX-02 unsupported family -> NULL", rcs_sadup((struct sockaddr *)&ss) == NULL, 1);
		chk("AX-02 NULL -> NULL", rcs_sadup(NULL) == NULL, 1);
#ifdef HAVE_SA_LEN
		{
			struct sockaddr *v4 = mksa("192.0.2.1", 1, 0, 0);
			struct sockaddr *d0;

			v4->sa_len = 4;
			chk("AX-02 short sa_len -> NULL", rcs_sadup(v4) == NULL, 1);
			/* unset sa_len (0): family size copied, sa_len set */
			v4->sa_len = 0;
			d0 = rcs_sadup(v4);
			chk("AX-02 sa_len 0 -> copied", d0 != NULL, 1);
			chk("AX-02 sa_len 0 -> sa_len normalised",
			    d0 != NULL && d0->sa_len == sizeof(struct sockaddr_in), 1);
			chk("AX-02 sa_len 0 -> address kept", d0 != NULL &&
			    memcmp(&((struct sockaddr_in *)d0)->sin_addr,
			    &((struct sockaddr_in *)v4)->sin_addr, 4) == 0, 1);
			rc_free(d0);
		}
#endif
	}
}

/* cfsetup rcf_get_rvrs_selector: argument checks before dereference */
static void test_rvrs_args(void)
{
	struct rcf_selector sl, *out = NULL;

	memset(&sl, 0, sizeof(sl));
	chk("rvrs NULL selector -> -1", rcf_get_rvrs_selector(NULL, &out), -1);
	chk("rvrs selector without policy -> -1", rcf_get_rvrs_selector(&sl, &out), -1);
}

int
main(void)
{
	static const char *a[] = { "10.0.0.1" };
	static const char *b[] = { "10.0.0.2" };
	static const char *aa[] = { "10.0.0.1", "10.0.0.1" };
	static const char *ab[] = { "10.0.0.1", "10.0.0.2" };
	static const char *aab[] = { "10.0.0.1", "10.0.0.1", "10.0.0.2" };
	static const char *abb[] = { "10.0.0.1", "10.0.0.2", "10.0.0.2" };
	struct rc_addrlist *x, *y;
	uint32_t m;
	struct in6_addr m6;
	int i;

	/* ---- N1/IE-04: ifname vs unterminated IFNAMSIZ ifr_name ---- */
	{
		char full[IFNAMSIZ], term[IFNAMSIZ];
		char longreq[IFNAMSIZ + 4];

		memset(full, 'e', sizeof(full));	/* no NUL anywhere */
		memset(term, 0, sizeof(term));
		memcpy(term, "eth0", 4);
		memset(longreq, 'e', sizeof(longreq) - 1);
		longreq[sizeof(longreq) - 1] = '\0';
		chk("ifreq eq terminated", rcs_ifreq_name_eq("eth0", term), 1);
		chk("ifreq ne terminated", rcs_ifreq_name_eq("eth1", term), 0);
		chk("ifreq prefix ne", rcs_ifreq_name_eq("eth", term), 0);
		/* full-width unterminated name: never read past IFNAMSIZ, and
		 * a request that cannot fit never matches */
		chk("ifreq unterminated vs long req",
		    rcs_ifreq_name_eq(longreq, full), 0);
		longreq[IFNAMSIZ - 1] = '\0';	/* 15 chars: fits */
		chk("ifreq unterminated vs 15-char req",
		    rcs_ifreq_name_eq(longreq, full), 0);
		chk("ifreq NULL", rcs_ifreq_name_eq(NULL, term), 0);
	}

	/* ---- N7/IE-02: /proc/net/if_inet6 parser on fixtures ---- */
	{
		char path[] = "/tmp/r2ifinet6XXXXXX";
		int fd = mkstemp(path);
		FILE *f;
		struct in6_addr a1, a2, a3, a4, a5;

		if (fd < 0 || (f = fdopen(fd, "w")) == NULL)
			exit(2);
		/* addr ifindex prefix scope flags dev  (flags hex: 0x80
		 * PERMANENT, 0x40 TENTATIVE, 0x08 DADFAILED, 0x20 DEPRECATED) */
		fprintf(f,
		    "20010db8000000000000000000000001 02 40 00 80     eth0\n"
		    "20010db8000000000000000000000002 02 40 00 c0     eth0\n"
		    "20010db8000000000000000000000003 02 40 00 88     eth0\n"
		    "20010db8000000000000000000000004 03 40 00 a0     eth1\n"
		    "20010db8000000000000000000000004 02 40 00 40     eth0\n"
		    "20010db8000000000000000000000005 02 40 00 zz     eth0\n"
		    "20010db8000000000000000000000005 02 40\n");
		fclose(f);
		inet_pton(AF_INET6, "2001:db8::1", &a1);
		inet_pton(AF_INET6, "2001:db8::2", &a2);
		inet_pton(AF_INET6, "2001:db8::3", &a3);
		inet_pton(AF_INET6, "2001:db8::4", &a4);
		inet_pton(AF_INET6, "2001:db8::5", &a5);
		chk("if_inet6 permanent usable",
		    rcs_if_inet6_tentative(path, "eth0", &a1), 0);
		chk("if_inet6 tentative",
		    rcs_if_inet6_tentative(path, "eth0", &a2), 1);
		chk("if_inet6 dadfailed",
		    rcs_if_inet6_tentative(path, "eth0", &a3), 1);
		chk("if_inet6 deprecated (not tentative) on eth1",
		    rcs_if_inet6_tentative(path, "eth1", &a4), 0);
		chk("if_inet6 same addr tentative on eth0",
		    rcs_if_inet6_tentative(path, "eth0", &a4), 1);
		chk("if_inet6 any-if first match",
		    rcs_if_inet6_tentative(path, NULL, &a4), 0);
		chk("if_inet6 malformed/short lines skipped",
		    rcs_if_inet6_tentative(path, "eth0", &a5), 0);
		chk("if_inet6 unlisted",
		    rcs_if_inet6_tentative(path, "eth9", &a1), 0);
		unlink(path);
		chk("if_inet6 missing file -> -1",
		    rcs_if_inet6_tentative(path, "eth0", &a1), -1);
	}

	/* ---- CM-01: multiset compare ---- */
	x = mkv4(aa, 2); y = mkv4(aa, 2);
	chk("[A,A] vs [A,A]", rcs_addrlist_cmp(x, y), 0);
	rcs_free_addrlist(x); rcs_free_addrlist(y);

	x = mkv4(aa, 2); y = mkv4(ab, 2);
	chk("[A,A] vs [A,B] (fwd)", rcs_addrlist_cmp(x, y), 1);
	rcs_free_addrlist(x); rcs_free_addrlist(y);

	x = mkv4(ab, 2); y = mkv4(aa, 2);
	chk("[A,B] vs [A,A] (rev)", rcs_addrlist_cmp(x, y), 1);
	rcs_free_addrlist(x); rcs_free_addrlist(y);

	x = mkv4(ab, 2); y = mkv4(ab, 2);
	chk("[A,B] vs [A,B]", rcs_addrlist_cmp(x, y), 0);
	rcs_free_addrlist(x); rcs_free_addrlist(y);

	x = mkv4(a, 1); y = mkv4(aa, 2);
	chk("[A] vs [A,A]", rcs_addrlist_cmp(x, y), 1);
	rcs_free_addrlist(x); rcs_free_addrlist(y);

	x = mkv4(aa, 2); y = mkv4(a, 1);
	chk("[A,A] vs [A]", rcs_addrlist_cmp(x, y), 1);
	rcs_free_addrlist(x); rcs_free_addrlist(y);

	x = mkv4(NULL, 0); y = mkv4(NULL, 0);
	chk("[] vs []", rcs_addrlist_cmp(x, y), 0);
	rcs_free_addrlist(x); rcs_free_addrlist(y);

	x = mkv4(NULL, 0); y = mkv4(a, 1);
	chk("[] vs [A]", rcs_addrlist_cmp(x, y), 1);
	rcs_free_addrlist(x); rcs_free_addrlist(y);

	x = mkv4(aab, 3); y = mkv4(abb, 3);
	chk("[A,A,B] vs [A,B,B] (multiset)", rcs_addrlist_cmp(x, y), 1);
	rcs_free_addrlist(x); rcs_free_addrlist(y);

	x = mkv4(abb, 3); y = mkv4(abb, 3);
	chk("[A,B,B] vs [A,B,B]", rcs_addrlist_cmp(x, y), 0);
	rcs_free_addrlist(x); rcs_free_addrlist(y);

	/* permutation: [A,B] vs [B,A] is equal (order-insensitive) */
	{ static const char *ba[] = { "10.0.0.2", "10.0.0.1" };
	  x = mkv4(ab, 2); y = mkv4(ba, 2);
	  chk("[A,B] vs [B,A] (permutation)", rcs_addrlist_cmp(x, y), 0);
	  rcs_free_addrlist(x); rcs_free_addrlist(y); }

	/* RCT_ADDR_MACRO is not matched (default case): two identical
	 * single-macro lists compare unequal. */
	x = mkmacro(); y = mkmacro();
	chk("[M] vs [M] (MACRO unmatched)", rcs_addrlist_cmp(x, y), 1);
	rcs_free_addrlist(x); rcs_free_addrlist(y);

	/* ---- CM-03: all 33 IPv4 prefix masks ---- */
	{
		int masked_fail = 0;

		for (i = 0; i <= 32; i++) {
			uint32_t want = (i == 0) ? 0
			    : (i == 32) ? 0xFFFFFFFFu
			    : (((uint32_t)0xFFFFFFFFu) << (32 - i));
			if (rcs_in_prefixlen2mask(&m, i) != 0 || m != want) {
				printf("mask /%d = 0x%08x want 0x%08x FAIL\n", i,
				    (unsigned)m, (unsigned)want);
				fails++;
				masked_fail = 1;
			}
		}
		printf("v4 masks 0..32 %s\n", masked_fail ? "FAILED" : "passed");
	}

	/* ---- CM-04: invalid -> zeroed output (plog is wrapped) ---- */
	m = 0xDEADBEEFu;
	chk("v4 invalid -1 reports", rcs_in_prefixlen2mask(&m, -1), -1);
	chk("v4 invalid -1", m == 0, 1);
	m = 0xDEADBEEFu;
	chk("v4 invalid 33 reports", rcs_in_prefixlen2mask(&m, 33), -1);
	chk("v4 invalid 33", m == 0, 1);

	memset(&m6, 0xEE, sizeof(m6));
	chk("v6 invalid 129 reports", rcs_in6_prefixlen2mask(&m6, 129), -1);
	for (i = 0; i < 16; i++)
		if (m6.s6_addr[i] != 0)
			break;
	chk("v6 invalid 129 zeroed", i == 16, 1);

	chk("v6 /64 ok", rcs_in6_prefixlen2mask(&m6, 64), 0);
	chk("v6 invalid -1 reports", rcs_in6_prefixlen2mask(&m6, -1), -1);
	chk("v6 /128 reports 0", rcs_in6_prefixlen2mask(&m6, 128), 0);
	rcs_in6_prefixlen2mask(&m6, 64);
	for (i = 0; i < 16; i++) {
		int want = (i < 8) ? 0xff : 0;
		if (m6.s6_addr[i] != want)
			break;
	}
	chk("v6 /64 correct", i == 16, 1);

	/* ---- AS-02: rcs_getport range/format ---- */
	chk("port 0 (any)", rcs_getport("0"), 0);
	chk("port 500", rcs_getport("500"), 500);
	chk("port 65535", rcs_getport("65535"), 65535);
	chk("port 65536 rejected", rcs_getport("65536"), -1);
	chk("port -1 rejected", rcs_getport("-1"), -1);
	chk("port empty rejected", rcs_getport(""), -1);
	chk("port 80x rejected", rcs_getport("80x"), -1);
	chk("port ' 80' rejected", rcs_getport(" 80"), -1);
	chk("port +80 rejected", rcs_getport("+80"), -1);
	/* 2^32 + 1: fits a 64-bit long, (int) truncation would give 1 */
	chk("port 4294967297 rejected", rcs_getport("4294967297"), -1);
	chk("port 4294967296 rejected", rcs_getport("4294967296"), -1);
	chk("port 2^64+80 rejected (ERANGE)",
	    rcs_getport("18446744073709551696"), -1);
	chk("port any", rcs_getport("any"), 0);

	/* ---- AS-01: prefix length bounded by the address family ---- */
	{
		struct sockaddr_in s4;
		struct sockaddr_in6 s6;
		struct sockaddr sx;
		struct rc_addrlist *al = NULL;
		int e;

		memset(&s4, 0, sizeof(s4)); s4.sin_family = AF_INET;
		memset(&s6, 0, sizeof(s6)); s6.sin6_family = AF_INET6;
		memset(&sx, 0, sizeof(sx)); sx.sa_family = AF_UNIX;
		chk("v4 /0 ok", rcs_prefixlen_ok((void *)&s4, 0), 1);
		chk("v4 /32 ok", rcs_prefixlen_ok((void *)&s4, 32), 1);
		chk("v4 /33 rejected", rcs_prefixlen_ok((void *)&s4, 33), 0);
		chk("v4 /64 rejected (family mismatch)",
		    rcs_prefixlen_ok((void *)&s4, 64), 0);
		chk("v4 /-1 rejected", rcs_prefixlen_ok((void *)&s4, -1), 0);
		/* 288 & 0xff == 32: must be rejected before uint8_t narrowing */
		chk("v4 /288 rejected", rcs_prefixlen_ok((void *)&s4, 288), 0);
		chk("v6 /128 ok", rcs_prefixlen_ok((void *)&s6, 128), 1);
		chk("v6 /129 rejected", rcs_prefixlen_ok((void *)&s6, 129), 0);
		chk("unknown family rejected", rcs_prefixlen_ok(&sx, 8), 0);
		chk("NULL address rejected", rcs_prefixlen_ok(NULL, 8), 0);

		e = rcs_getaddrlist("192.0.2.0/24", NULL, RCT_ADDR_INET, &al);
		chk("getaddrlist 192.0.2.0/24 ok", e == 0 && al != NULL &&
		    al->prefixlen == 24, 1);
		rcs_free_addrlist(al); al = NULL;
		e = rcs_getaddrlist("192.0.2.0/33", NULL, RCT_ADDR_INET, &al);
		chk("getaddrlist 192.0.2.0/33 rejected", e != 0 && al == NULL, 1);
		rcs_free_addrlist(al); al = NULL;
		e = rcs_getaddrlist("2001:db8::/129", NULL, RCT_ADDR_INET, &al);
		chk("getaddrlist 2001:db8::/129 rejected", e != 0 && al == NULL, 1);
		rcs_free_addrlist(al); al = NULL;
	}

	/* ---- HERMES_ADDRESS_MATCHING AM-01..04: rcs_matchaddr ---- */
	{
		struct rc_addrlist *l, *p;

		/* AM-01: full-width host prefixes match only that host */
		chk("AM-01 v4 /32 same host", match1("192.0.2.7", 32, 0, "192.0.2.7", 0), 1);
		chk("AM-01 v4 /32 other host", match1("192.0.2.7", 32, 0, "192.0.2.8", 0), 0);
		chk("AM-01 v6 /128 same host", match1("2001:db8::7", 128, 0, "2001:db8::7", 0), 1);
		chk("AM-01 v6 /128 other host", match1("2001:db8::7", 128, 0, "2001:db8::8", 0), 0);
		chk("AM-01 v4 /32 vs v6 peer", match1("192.0.2.7", 32, 0, "::ffff:192.0.2.7", 0), 0);
		chk("AM-01 v6 /128 vs v4 peer", match1("::ffff:192.0.2.7", 128, 0, "192.0.2.7", 0), 0);
		/* intermediate prefixes unchanged */
		chk("AM-01 v4 /24 in", match1("192.0.2.0", 24, 0, "192.0.2.200", 0), 1);
		chk("AM-01 v4 /24 out", match1("192.0.2.0", 24, 0, "192.0.3.1", 0), 0);
		chk("AM-01 v4 /31 edge", match1("192.0.2.6", 31, 0, "192.0.2.7", 0), 1);
		chk("AM-01 v6 /127 edge", match1("2001:db8::6", 127, 0, "2001:db8::7", 0), 1);
		chk("AM-01 v6 /64 out", match1("2001:db8::", 64, 0, "2001:db9::1", 0), 0);
		/* multi-node: only the last node (a full-width host) matches */
		l = mknode("198.51.100.0", 24, 0);
		l->next = mknode("2001:db8::7", 128, 0);
		l->next->next = mknode("192.0.2.9", 32, 0);
		l->next->next->next = mknode("192.0.2.7", 32, 0);
		p = mknode("192.0.2.7", 0, 0);
		chk("AM-01 list: trailing /32 host found", rcs_matchaddr(l, p->a.ipaddr), 1);
		rcs_free_addrlist(p);
		p = mknode("192.0.2.10", 0, 0);
		chk("AM-01 list: no host matches", rcs_matchaddr(l, p->a.ipaddr), 0);
		rcs_free_addrlist(p);
		rcs_free_addrlist(l);

		/* AM-02: documented any-address wildcard (zero address, or
		 * prefix 0) of the same family only; never cross-family */
		chk("AM-02 0.0.0.0/32 any v4", match1("0.0.0.0", 32, 0, "203.0.113.1", 0), 1);
		chk("AM-02 0.0.0.0/0 any v4", match1("0.0.0.0", 0, 0, "203.0.113.1", 0), 1);
		chk("AM-02 0.0.0.0/32 not v6", match1("0.0.0.0", 32, 0, "2001:db8::1", 0), 0);
		chk("AM-02 ::/128 any v6", match1("::", 128, 0, "2001:db8::1", 0), 1);
		chk("AM-02 ::/128 not v4", match1("::", 128, 0, "192.0.2.1", 0), 0);
		chk("AM-02 x/0 any v4", match1("192.0.2.7", 0, 0, "203.0.113.1", 0), 1);

		/* AM-03: address-prefix predicate; scope is not compared
		 * here (interface constraints are enforced by the caller's
		 * socket/kernel policy, not this helper) */
		chk("AM-03 fe80::1/128 same scope", match1("fe80::1", 128, 2, "fe80::1", 2), 1);
		chk("AM-03 fe80::1/128 other scope", match1("fe80::1", 128, 2, "fe80::1", 3), 1);
		chk("AM-03 fe80::1/128 other host", match1("fe80::1", 128, 2, "fe80::2", 2), 0);

		/* AM-04: invalid prefixes fail closed (never a wildcard) */
		chk("AM-04 v4 /33 no match", match1("192.0.2.7", 33, 0, "192.0.2.7", 0), 0);
		chk("AM-04 v4 /-1 no match", match1("192.0.2.7", -1, 0, "192.0.2.7", 0), 0);
		chk("AM-04 v6 /129 no match", match1("2001:db8::7", 129, 0, "2001:db8::7", 0), 0);
		/* an invalid node does not hide a later valid one */
		l = mknode("192.0.2.7", 40, 0);
		l->next = mknode("192.0.2.7", 32, 0);
		p = mknode("192.0.2.7", 0, 0);
		chk("AM-04 bad node then valid host", rcs_matchaddr(l, p->a.ipaddr), 1);
		rcs_free_addrlist(p);
		rcs_free_addrlist(l);
	}

	if (rbuf_init(8, 80, 4, 160, 8) != 0) {
		printf("rbuf_init failed\n");
		return 1;
	}
	test_cmpsa();
	test_ring_lifetime();
	test_extend();
	test_rvrs_args();

	printf("RC_NET_TEST_FAILS=%d\n", fails);
	return fails ? 1 : 0;
}
