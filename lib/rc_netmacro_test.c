/*
 * rc_netmacro_test.c -- lib/rc_net.c macro grammar, address parsing
 * contract and IPv6 macro filters, with the static helpers reached by
 * #including rc_net.c.
 *
 *   AM-03 (HERMES_ADDRESS_MACRO_SOURCE_NOTES) NAME[%IFNAME] grammar shared
 *         by recognizer and dispatcher: trailing '%', repeated '%',
 *         embedded NUL, case; recognizer OOM is -1, not "literal".
 *   AS-03/AS-05 (HERMES_ADDRESS_PARSING_SOURCE_NOTES) flag x input matrix
 *         (node type, port, prefix); unknown flag EAI_BADFLAGS; *al0 kept on
 *         every failure (incl. macro prefix post-validation); malloc
 *         failure sweep leaves no leak and no partial publication.
 *   VF-01..04 (HERMES_IPV6_MACRO_FILTERS) MY_IPV6_GLOBAL classification
 *         table, link-local scope ids preserved, list-shape cases (empty,
 *         all kept/rejected, leading/trailing/consecutive/alternating).
 *
 * malloc is wrapped (--wrap=malloc) for the failure sweep; plog is not
 * initialised for output.  No interface or kernel state is changed; IP_ANY
 * is the only macro expanded (no interface enumeration involved).
 */
#ifdef HAVE_CONFIG_H
#include "config.h"
#endif
#include "rc_net.c"

#include <stdio.h>
#include <arpa/inet.h>

static int g_failures;
#define CHECK(cond, name) \
	do { if (cond) printf("ok:   %s\n", name); \
	     else { printf("FAIL: %s\n", name); g_failures++; } } while (0)

extern void *__real_malloc(size_t);
static int g_fail_at, g_nmalloc;
void *__wrap_malloc(size_t n)
{
	if (g_fail_at && ++g_nmalloc == g_fail_at)
		return NULL;
	return __real_malloc(n);
}

/* IE-05: count interface enumerations */
extern int __real_getifaddrs(struct ifaddrs **);
static int g_ngetifaddrs;
int __wrap_getifaddrs(struct ifaddrs **p)
{
	g_ngetifaddrs++;
	return __real_getifaddrs(p);
}

static int ismacro(const char *s, size_t l)
{
	rc_vchar_t v;
	v.v = (caddr_t)(uintptr_t)s;
	v.l = l;
	return rcs_is_addrmacro(&v);
}

static int bymacro(const char *s, size_t l, struct rc_addrlist **out)
{
	rc_vchar_t v;
	v.v = (caddr_t)(uintptr_t)s;
	v.l = l;
	return rcs_getaddrlistbymacro(&v, out);
}

static void test_grammar(void)
{
	struct rc_addrlist sentinel, *out;

	CHECK(ismacro("MY_IP", 5) == 1, "AM-03: MY_IP is a macro");
	CHECK(ismacro("MY_IP%lo0", 9) == 1, "AM-03: NAME%IFNAME is a macro");
	CHECK(ismacro("MY_IP%", 6) == 0, "AM-03: trailing % stays in the name (not a macro)");
	CHECK(ismacro("MY_IP%a%b", 9) == 0, "AM-03: split at the last %: NAME 'MY_IP%a' unknown");
	CHECK(ismacro("MY_IP\0x", 7) == 0, "AM-03: embedded NUL is never a macro");
	CHECK(ismacro("my_ip", 5) == 0, "AM-03: names are case-sensitive");
	CHECK(ismacro("", 0) == 0, "AM-03: empty is not a macro");
	CHECK(ismacro("MY_I", 4) == 0 && ismacro("MY_IPX", 6) == 0,
	    "AM-03: exact-name match only");
	g_nmalloc = 0; g_fail_at = 1;
	CHECK(ismacro("MY_IP", 5) == -1, "AM-03: recognizer OOM is -1, not 'literal'");
	g_fail_at = 0;

	out = &sentinel;
	CHECK(bymacro("IP_ANY%", 7, &out) == EAI_NONAME && out == &sentinel,
	    "AM-03: dispatcher agrees on trailing %");
	CHECK(bymacro("IP_ANY\0", 7, &out) == EAI_NONAME && out == &sentinel,
	    "AM-03: dispatcher refuses embedded NUL");
	CHECK(bymacro("IP_ANY", 6, &out) == 0 && out != &sentinel && out != NULL,
	    "AM-03: IP_ANY expands");
	rcs_free_addrlist(out);
}

static void test_matrix(void)
{
	static const struct {
		const char *in; rc_type flag; int err; rc_type type; int n;
		int plen;
	} m[] = {
		{ "192.0.2.1/24", RCT_ADDR_INET, 0, RCT_ADDR_INET, 1, 24 },
		{ "192.0.2.1/24", RCT_ADDR_FQDN, 0, RCT_ADDR_INET, 1, 24 },
		{ "192.0.2.1/24", RCT_ADDR_MACRO, EAI_NONAME, 0, 0, 0 },
		{ "2001:db8::1", RCT_ADDR_INET, 0, RCT_ADDR_INET, 1, 128 },
		{ "2001:db8::1", RCT_ADDR_FQDN, 0, RCT_ADDR_INET, 1, 128 },
		{ "IP_ANY", RCT_ADDR_INET, 0, RCT_ADDR_INET, 2, 0 },
		{ "IP_ANY", RCT_ADDR_FQDN, 0, RCT_ADDR_MACRO, 1, 0 },
		{ "IP_ANY/8", RCT_ADDR_MACRO, 0, RCT_ADDR_MACRO, 1, 8 },
		{ "host.example", RCT_ADDR_FQDN, 0, RCT_ADDR_FQDN, 1, 0 },
		{ "host.example", RCT_ADDR_INET, EAI_NONAME, 0, 0, 0 },
		{ "host.example", RCT_ADDR_MACRO, EAI_NONAME, 0, 0, 0 },
		{ "192.0.2.1", (rc_type)0x7777, EAI_BADFLAGS, 0, 0, 0 },
		{ "IP_ANY", (rc_type)(RCT_ADDR_INET | RCT_ADDR_FQDN), EAI_BADFLAGS, 0, 0, 0 },
		{ "", RCT_ADDR_INET, -2, 0, 0, 0 },		/* any error */
		{ "IP_ANY/33", RCT_ADDR_INET, EAI_FAIL, 0, 0, 0 },
		{ "192.0.2.1/33", RCT_ADDR_INET, EAI_FAIL, 0, 0, 0 },
	};
	struct rc_addrlist sentinel, *out, *p;
	char name[160];
	unsigned i;

	for (i = 0; i < sizeof(m) / sizeof(m[0]); i++) {
		int r, ok, n = 0;

		out = &sentinel;
		r = rcs_getaddrlist(m[i].in, "500", m[i].flag, &out);
		if (m[i].err != 0) {
			ok = (m[i].err == -2 ? r != 0 : r == m[i].err) &&
			    out == &sentinel;
		} else {
			ok = r == 0 && out != &sentinel;
			for (p = (ok ? out : NULL); p; p = p->next, n++) {
				if (p->type != m[i].type || p->port != 500)
					ok = 0;
				if (m[i].plen && p->prefixlen != m[i].plen)
					ok = 0;
				if (p->type == RCT_ADDR_INET &&
				    *rcs_getsaport(p->a.ipaddr) != htons(500))
					ok = 0;
			}
			if (n != m[i].n)
				ok = 0;
			if (ok && m[i].type != RCT_ADDR_INET)
				ok = out->a.vstr->l == strcspn(m[i].in, "/") &&
				    memcmp(out->a.vstr->v, m[i].in, out->a.vstr->l) == 0;
			if (r == 0)
				rcs_free_addrlist(out);
		}
		snprintf(name, sizeof(name), "AS-03/05: '%s' flag 0x%x -> %s",
		    m[i].in, (unsigned)m[i].flag,
		    m[i].err ? "error, *al0 untouched" : "exact nodes");
		CHECK(ok, name);
	}

	/* malloc failure sweep: never a partial publication; LSan checks leaks */
	{
		int k, ok = 1, sawfail = 0;
		for (k = 1; k <= 40; k++) {
			int r;
			out = &sentinel;
			g_nmalloc = 0; g_fail_at = k;
			r = rcs_getaddrlist("IP_ANY/8", "500", RCT_ADDR_INET, &out);
			g_fail_at = 0;
			if (r != 0) {
				sawfail = 1;
				if (out != &sentinel) ok = 0;
			} else
				rcs_free_addrlist(out);
		}
		CHECK(ok && sawfail, "AS-05: malloc failure sweep keeps *al0, frees partial lists");
	}
}

static struct rc_addrlist *v6node(const char *ip, uint32_t scope)
{
	struct rc_addrlist *n = calloc(1, sizeof(*n));
	struct sockaddr_in6 *s6 = calloc(1, sizeof(*s6));

	s6->sin6_family = AF_INET6;
#ifdef HAVE_SA_LEN
	s6->sin6_len = sizeof(*s6);
#endif
	if (inet_pton(AF_INET6, ip, &s6->sin6_addr) != 1)
		exit(99);
	s6->sin6_scope_id = scope;
	s6->sin6_port = htons(500);
	n->type = RCT_ADDR_INET;
	n->port = 500;
	n->prefixlen = 128;
	n->a.ipaddr = (struct sockaddr *)s6;
	return n;
}

static struct rc_addrlist *mklist(const char **ips, int n)
{
	struct rc_addrlist *head = NULL, **tp = &head;
	int i;
	for (i = 0; i < n; i++) {
		*tp = v6node(ips[i], 0);
		tp = &(*tp)->next;
	}
	return head;
}

/* survivors as "a,b,c" */
static const char *shape(struct rc_addrlist *l)
{
	static char buf[512];
	char a[64];
	buf[0] = 0;
	for (; l; l = l->next) {
		inet_ntop(AF_INET6, &((struct sockaddr_in6 *)l->a.ipaddr)->sin6_addr, a, sizeof(a));
		if (buf[0]) strcat(buf, ",");
		strcat(buf, a);
	}
	return buf;
}

static void test_filters(void)
{
	static const struct { const char *ip; int global; } cls[] = {
		{ "::", 0 }, { "::1", 0 }, { "fe80::1", 0 }, { "fec0::1", 0 },
		{ "ff02::1", 0 }, { "ff0e::1", 0 }, { "::ffff:192.0.2.1", 0 },
		{ "::192.0.2.1", 0 }, { "fc00::1", 1 }, { "fd12:3456::1", 1 },
		{ "2001:db8::1", 1 }, { "2a00::1", 1 },
	};
	struct rc_addrlist *l, *r;
	char name[120];
	unsigned i;

	for (i = 0; i < sizeof(cls) / sizeof(cls[0]); i++) {
		l = v6node(cls[i].ip, 0);
		r = filter_addrlist(l, keep_v6_global);
		snprintf(name, sizeof(name), "VF-02: MY_IPV6_GLOBAL %s %s", cls[i].ip,
		    cls[i].global ? "kept" : "dropped");
		CHECK((r != NULL) == cls[i].global, name);
		rcs_free_addrlist(r);
	}
	{	/* an IPv4 node never survives an IPv6 filter */
		struct rc_addrlist *n = calloc(1, sizeof(*n));
		struct sockaddr_in *s4 = calloc(1, sizeof(*s4));
		s4->sin_family = AF_INET;
		n->type = RCT_ADDR_INET;
		n->a.ipaddr = (struct sockaddr *)s4;
		CHECK(filter_addrlist(n, keep_v6_global) == NULL, "VF-04: IPv4 node dropped by v6 filter");
	}

	/* VF-03: equal link-local bits, distinct scopes, both kept intact */
	l = v6node("fe80::1", 2);
	l->next = v6node("2001:db8::9", 0);
	l->next->next = v6node("fe80::1", 3);
	r = filter_addrlist(l, keep_v6_linklocal);
	CHECK(r && r->next && !r->next->next &&
	    ((struct sockaddr_in6 *)r->a.ipaddr)->sin6_scope_id == 2 &&
	    ((struct sockaddr_in6 *)r->next->a.ipaddr)->sin6_scope_id == 3 &&
	    r->port == 500 && r->prefixlen == 128 &&
	    ((struct sockaddr_in6 *)r->a.ipaddr)->sin6_port == htons(500) &&
	    rcs_cmpsa(r->a.ipaddr, r->next->a.ipaddr) != 0,
	    "VF-03: link-local scope ids, port, prefix preserved; endpoints distinct");
	rcs_free_addrlist(r);

	/* VF-04: list shapes (G = global, L = link-local) */
	{
		static const char *lead[] = { "fe80::1", "2001:db8::1", "2001:db8::2" };
		static const char *trail[] = { "2001:db8::1", "2001:db8::2", "fe80::1" };
		static const char *cons[] = { "2001:db8::1", "fe80::1", "::1", "ff02::1", "2001:db8::2" };
		static const char *alt[] = { "fe80::1", "2001:db8::1", "fe80::2", "2001:db8::2", "fe80::3" };
		static const char *all[] = { "2001:db8::1", "2001:db8::2", "2001:db8::3" };
		static const char *none[] = { "fe80::1", "::1", "ff02::1" };

		CHECK(filter_addrlist(NULL, keep_v6_global) == NULL, "VF-04: empty list -> NULL");
		r = filter_addrlist(mklist(none, 3), keep_v6_global);
		CHECK(r == NULL, "VF-04: all rejected -> NULL (each freed once)");
		r = filter_addrlist(mklist(all, 3), keep_v6_global);
		CHECK(strcmp(shape(r), "2001:db8::1,2001:db8::2,2001:db8::3") == 0, "VF-04: all kept, order");
		rcs_free_addrlist(r);
		r = filter_addrlist(mklist(lead, 3), keep_v6_global);
		CHECK(strcmp(shape(r), "2001:db8::1,2001:db8::2") == 0, "VF-04: leading rejection");
		rcs_free_addrlist(r);
		r = filter_addrlist(mklist(trail, 3), keep_v6_global);
		CHECK(strcmp(shape(r), "2001:db8::1,2001:db8::2") == 0 && r->next->next == NULL,
		    "VF-04: trailing rejection, NULL-terminated");
		rcs_free_addrlist(r);
		r = filter_addrlist(mklist(cons, 5), keep_v6_global);
		CHECK(strcmp(shape(r), "2001:db8::1,2001:db8::2") == 0, "VF-04: consecutive rejection");
		rcs_free_addrlist(r);
		r = filter_addrlist(mklist(alt, 5), keep_v6_global);
		CHECK(strcmp(shape(r), "2001:db8::1,2001:db8::2") == 0, "VF-04: alternating (global)");
		rcs_free_addrlist(r);
		r = filter_addrlist(mklist(alt, 5), keep_v6_linklocal);
		CHECK(strcmp(shape(r), "fe80::1,fe80::2,fe80::3") == 0, "VF-04: alternating (link-local)");
		rcs_free_addrlist(r);
	}
}

/* IE-05: one snapshot per expansion; order and scope kept */
static void test_ifaddr_snapshot(void)
{
	struct ifaddrs *ifa0, *ifap;
	struct rc_addrlist *l, *p;
	int n_v6 = 0, ok = 1, n = 0;

	g_ngetifaddrs = 0;
	l = getifaddrlist(AF_UNSPEC, NULL);
	CHECK(g_ngetifaddrs == 1, "IE-05: one getifaddrs() per expansion");
	if (__real_getifaddrs(&ifa0) != 0) {
		CHECK(0, "IE-05: reference enumeration");
		return;
	}
	p = l;
	for (ifap = ifa0; ifap; ifap = ifap->ifa_next) {
		const struct sockaddr *sa = ifap->ifa_addr;

		if (sa == NULL || (sa->sa_family != AF_INET &&
		    sa->sa_family != AF_INET6))
			continue;
		if (sa->sa_family == AF_INET6) {
			n_v6++;
#ifdef __linux__
			if (linux_ifaddr6_tentative(ifap->ifa_name,
			    &((const struct sockaddr_in6 *)sa)->sin6_addr))
				continue;
#else
			if (!suitable_ifaddr6(ifap->ifa_name, sa))
				continue;
#endif
		}
		if (p == NULL || p->a.ipaddr->sa_family != sa->sa_family ||
		    rcs_cmpsa_wop(p->a.ipaddr, sa) != 0) {
#ifdef __KAME__
			/* KAME scope restore rewrites link-local bytes 2..3 */
			if (p && sa->sa_family == AF_INET6) {
				p = p->next;
				n++;
				continue;
			}
#endif
			ok = 0;
			break;
		}
		p = p->next;
		n++;
	}
	CHECK(ok && p == NULL, "IE-05: snapshot order and filtering unchanged");
	printf("      (%d addresses, %d IPv6 candidates, %d enumeration)\n",
	    n, n_v6, g_ngetifaddrs);
	freeifaddrs(ifa0);
	rcs_free_addrlist(l);
}

int
main(void)
{
	if (rbuf_init(8, 80, 4, 160, 8) != 0)
		return 99;
	plog_setmode(RCT_LOGMODE_NORMAL, NULL, "rc_netmacro_test", 0, 0);
	test_grammar();
	test_matrix();
	test_filters();
	test_ifaddr_snapshot();
	printf("%s: %d failure(s)\n", g_failures ? "FAIL" : "PASS", g_failures);
	return g_failures ? 1 : 0;
}
