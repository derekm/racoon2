/* $Id$ */
/*
 * spmif_lr_test.c -- regression tests for the spmd I/F reply reader and
 * command writer in lib/if_spmd.c (HERMES_SPMD_LINE_READER LR-01/02/04,
 * HERMES_SPMD_JOB_QUEUE JQ-01..04, HERMES_SPMD_LIFECYCLE LF-01..04,
 * HERMES_SPMD_LINE_READER LR-03/05, HERMES_SPMD_REPLY_CALLBACKS RP-01..04,
 * HERMES_SPMD_COMMAND_ENCODING CE-01..04, HERMES_SPMD_LOCAL_CONNECTION
 * LC-01/02/04).  A fake spmd peer on a socketpair checks exact command
 * bytes, replies, callback counts and queue/session state.
 *
 * It #includes if_spmd.c so the static reader/writer can be driven over a
 * private socketpair; write(2) is wrapped (--wrap=write) to force one-byte
 * short writes and EINTR; read(2) (--wrap=read) to inject EINTR.  No spmd, no kernel state.
 */
#ifdef HAVE_CONFIG_H
#include "config.h"
#endif
#include "if_spmd.c"

#include <fcntl.h>
#include <signal.h>
#include <arpa/inet.h>

static int g_failures;
#define CHECK(cond, name) \
	do { if (cond) printf("ok:   %s\n", name); \
	     else { printf("FAIL: %s\n", name); g_failures++; } } while (0)

extern ssize_t __real_write(int, const void *, size_t);
static int g_short, g_eintr_once;
ssize_t __wrap_write(int fd, const void *b, size_t n)
{
	if (g_eintr_once) { g_eintr_once = 0; errno = EINTR; return -1; }
	if (g_short && n > 1) n = 1;
	return __real_write(fd, b, n);
}

static void test_continues(void)
{
	CHECK(!reply_line_continues(""), "LR-01: empty line ends the reply");
	CHECK(!reply_line_continues("2"), "LR-01: 1-char line ends the reply");
	CHECK(!reply_line_continues("25"), "LR-01: 2-char line ends the reply");
	CHECK(!reply_line_continues("250"), "LR-01: bare status ends the reply");
	CHECK(reply_line_continues("250-"), "LR-01: NNN- continues");
	CHECK(reply_line_continues("250-more"), "LR-01: NNN-text continues");
	CHECK(!reply_line_continues("250 ok"), "LR-01: NNN text ends");
}

static void test_coalesced(void)
{
	int sv[2];
	struct linereader *lr = lr_init("test");
	ssize_t n;
	static const char two[] =
	    "250-first a\r\n250 first b\r\n250 second\r\n";

	if (!lr || socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) {
		CHECK(0, "LR-02: setup");
		return;
	}
	(void)fcntl(sv[0], F_SETFL, O_NONBLOCK);
	(void)__real_write(sv[1], two, sizeof(two) - 1);
	n = read_spmif(lr, sv[0]);
	CHECK(n == 2 && strcmp(lr->lines[0], "250-first a") == 0 &&
	    strcmp(lr->lines[1], "250 first b") == 0,
	    "LR-02: first reply (2 lines) returned");
	lr_consume(lr, (size_t)n);
	/* nothing more on the socket: a read would fail with EAGAIN */
	n = read_spmif(lr, sv[0]);
	CHECK(n == 1 && strcmp(lr->lines[0], "250 second") == 0,
	    "LR-02: buffered second reply returned without another read");
	lr_consume(lr, (size_t)n);
	/* split continuation across reads */
	(void)__real_write(sv[1], "220-a\r\n22", 9);
	n = read_spmif(lr, sv[0]);
	CHECK(n == 0, "LR-02: incomplete continuation waits for more");
	(void)__real_write(sv[1], "0 b\r\n", 5);
	n = read_spmif(lr, sv[0]);
	CHECK(n == 2 && strcmp(lr->lines[1], "220 b") == 0,
	    "LR-02: continuation completed across reads");
	lr_consume(lr, (size_t)n);
	/* short lines end a reply without reading past them */
	(void)__real_write(sv[1], "\r\n25\r\n", 6);
	n = read_spmif(lr, sv[0]);
	CHECK(n == 1 && lr->lines[0][0] == '\0', "LR-01: blank line is a 1-line reply");
	lr_consume(lr, (size_t)n);
	n = read_spmif(lr, sv[0]);
	CHECK(n == 1 && strcmp(lr->lines[0], "25") == 0, "LR-01: short line is a 1-line reply");
	lr_consume(lr, (size_t)n);
	lr_free(lr);
	close(sv[0]); close(sv[1]);
}

static void test_write_all(void)
{
	int sv[2];
	char buf[256], got[256];
	size_t i, off = 0;
	ssize_t r;

	for (i = 0; i < sizeof(buf); i++)
		buf[i] = (char)('A' + i % 26);
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) {
		CHECK(0, "JQ-01: setup");
		return;
	}
	g_short = 1; g_eintr_once = 1;
	r = write_all(sv[1], buf, sizeof(buf));
	g_short = 0;
	while (off < sizeof(got)) {
		ssize_t k = read(sv[0], got + off, sizeof(got) - off);
		if (k <= 0) break;
		off += (size_t)k;
	}
	CHECK(r == (ssize_t)sizeof(buf) && off == sizeof(buf) &&
	    memcmp(buf, got, sizeof(buf)) == 0,
	    "JQ-01: 1-byte short writes + EINTR still send every byte once");
	close(sv[0]);
	r = write_all(sv[1], buf, sizeof(buf));
	CHECK(r == -1, "JQ-01: terminal write failure reported");
	close(sv[1]);
}

/* ---------------- session-level fixtures (fake spmd peer) ---------------- */

extern ssize_t __real_read(int, void *, size_t);
static int g_read_eintr_once;
ssize_t __wrap_read(int fd, void *b, size_t n)
{
	if (g_read_eintr_once) { g_read_eintr_once = 0; errno = EINTR; return -1; }
	return __real_read(fd, b, n);
}

static int sv[2] = { -1, -1 };	/* sv[0]: iked side, sv[1]: fake spmd */

static void start_session(void)
{
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0)
		exit(99);
	(void)fcntl(sv[0], F_SETFL, O_NONBLOCK);
	(void)fcntl(sv[1], F_SETFL, O_NONBLOCK);
	job_initqueue(&spmifh);			/* exactly what spmif_init sets up */
	if ((spmifh.lr = lr_init("test")) == NULL)
		exit(99);
	spmifh.active = 1;
	spmifh.fd = sv[0];
	spmifh.gen++;
}

static void end_session(void)
{
	spmif_clean(sv[0]);
	close(sv[1]);
	sv[0] = sv[1] = -1;
}

/* everything the fake spmd has received so far */
static char g_peer[8192];
static const char *peer_read(void)
{
	ssize_t n;
	size_t off = 0;

	while (off < sizeof(g_peer) - 1 &&
	    (n = __real_read(sv[1], g_peer + off, sizeof(g_peer) - 1 - off)) > 0)
		off += (size_t)n;
	g_peer[off] = '\0';
	return g_peer;
}

static int reply(const char *text)
{
	(void)__real_write(sv[1], text, strlen(text));
	return spmif_handler(sv[0]);
}

static int ncmd(const char *buf)	/* CRLF-terminated commands seen */
{
	int n = 0;
	for (; (buf = strstr(buf, "\r\n")) != NULL; buf += 2)
		n++;
	return n;
}

/* callback recorder */
static int g_ncb;
static int g_cb_res[32];
static void *g_cb_tag[32];
static char g_cb_str[32][300];
static int (*g_cb_hook)(void *);

static int cb_int(void *tag, int r)
{
	if (g_ncb < 32) { g_cb_tag[g_ncb] = tag; g_cb_res[g_ncb] = r;
		g_cb_str[g_ncb][0] = 0; }
	g_ncb++;
	return g_cb_hook ? g_cb_hook(tag) : 0;
}

static int cb_str(void *tag, const char *str)
{
	if (g_ncb < 32) { g_cb_tag[g_ncb] = tag; g_cb_res[g_ncb] = str != NULL;
		snprintf(g_cb_str[g_ncb], sizeof(g_cb_str[0]), "%s",
		    str ? str : "(null)"); }
	g_ncb++;
	return g_cb_hook ? g_cb_hook(tag) : 0;
}

static struct rc_addrlist *al_of(const char *ip, int plen)
{
	struct rc_addrlist *al = NULL;

	if (rcs_getaddrlist(ip, NULL, RCT_ADDR_INET, &al) != 0 || al == NULL)
		exit(99);
	al->prefixlen = plen;
	return al;
}

static struct rc_addrlist *g_s, *g_d, *g_ta, *g_tb, *g_s6, *g_m[4];
static rc_vchar_t *g_slid;

static void fixtures(void)
{
	static const char *m[4] = { "2001:db8::1", "2001:db8::2",
	    "2001:db8::3", "2001:db8::4" };
	int i;

	g_s = al_of("10.0.0.0", 24); g_d = al_of("10.0.1.0", 24);
	g_ta = al_of("192.0.2.1", 32); g_tb = al_of("192.0.2.2", 32);
	g_s6 = al_of("2001:db8::", 64);
	for (i = 0; i < 4; i++)
		g_m[i] = al_of(m[i], 128);
	g_slid = rc_vnew("sel1", 4);
}

static void free_fixtures(void)
{
	int i;

	rcs_free_addrlist(g_s); rcs_free_addrlist(g_d);
	rcs_free_addrlist(g_ta); rcs_free_addrlist(g_tb);
	rcs_free_addrlist(g_s6);
	for (i = 0; i < 4; i++)
		rcs_free_addrlist(g_m[i]);
	rc_vfree(g_slid);
}

static int add_t(rc_vchar_t *slid, rc_type mode, void *tag)
{
	return spmif_post_policy_add(sv[0], cb_int, tag, slid, 30, mode,
	    g_s, g_d, g_ta->a.ipaddr, g_tb->a.ipaddr);
}

/* CE-02/CE-01/CE-04: exact command bytes and refusals */
static void test_policy_encoding(void)
{
	char big[SPMIF_SLID_MAX + 2], want[1200];
	rc_vchar_t *v;
	int r;

	start_session();
	g_ncb = 0;
	CHECK(spmif_post_policy_add(sv[0], cb_int, NULL, g_slid, 30,
	    RCT_IPSM_TRANSPORT, g_s, g_d, NULL, NULL) == 0,
	    "CE-02: transport ADD accepted");
	CHECK(strcmp(peer_read(), "POLICY ADD sel1 30 transport 10.0.0.0/24 10.0.1.0/24\r\n") == 0,
	    "CE-02: exact transport ADD command");
	CHECK(reply("250 ok\r\n") == 0 && g_ncb == 1 && g_cb_res[0] == 0,
	    "CE-04: 250 reply -> callback success (0 meant 'written')");

	CHECK(add_t(g_slid, RCT_IPSM_TUNNEL, NULL) == 0, "CE-02: tunnel ADD accepted");
	CHECK(strcmp(peer_read(), "POLICY ADD sel1 30 tunnel 10.0.0.0/24 10.0.1.0/24 192.0.2.1 192.0.2.2\r\n") == 0,
	    "CE-02: exact tunnel ADD command");
	(void)reply("250 ok\r\n");
	CHECK(spmif_post_policy_delete(sv[0], cb_int, NULL, g_slid, RCT_IPSM_TUNNEL,
	    g_s, g_d, g_ta->a.ipaddr, g_tb->a.ipaddr) == 0, "CE-02: tunnel DELETE accepted");
	CHECK(strcmp(peer_read(), "POLICY DELETE sel1 tunnel 10.0.0.0/24 10.0.1.0/24 192.0.2.1 192.0.2.2\r\n") == 0,
	    "CE-02: exact tunnel DELETE command");
	(void)reply("250 ok\r\n");

	g_ncb = 0;
	CHECK(spmif_post_policy_add(sv[0], cb_int, NULL, g_slid, 30, (rc_type)0,
	    g_s, g_d, NULL, NULL) == -1, "CE-02: mode 0 ADD refused");
	CHECK(add_t(g_slid, (rc_type)9999, NULL) == -1, "CE-02: unknown mode ADD refused");
	CHECK(spmif_post_policy_delete(sv[0], cb_int, NULL, g_slid, (rc_type)9999,
	    g_s, g_d, NULL, NULL) == -1, "CE-02: unknown mode DELETE refused");
	CHECK(spmif_post_policy_add(sv[0], cb_int, NULL, g_slid, 30, RCT_IPSM_TUNNEL,
	    g_s, g_d, NULL, g_tb->a.ipaddr) == -1, "CE-02: tunnel without SA src refused");
	CHECK(spmif_post_policy_delete(sv[0], cb_int, NULL, g_slid, RCT_IPSM_TRANSPORT,
	    NULL, g_d, NULL, NULL) == -1, "CE-02: missing selector address refused");
	CHECK(spmif_post_policy_add(sv[0], cb_int, NULL, g_slid, 30,
	    RCT_IPSM_TRANSPORT, g_s6, g_d, NULL, NULL) == -1,
	    "CE-02: mixed-family selector refused");
	g_s->prefixlen = 33;
	r = spmif_post_policy_add(sv[0], cb_int, NULL, g_slid, 30,
	    RCT_IPSM_TRANSPORT, g_s, g_d, NULL, NULL);
	g_s->prefixlen = 24;
	CHECK(r == -1, "CE-02: IPv4 /33 refused");
	CHECK(spmif_post_policy_add(sv[0], cb_int, NULL, g_slid, -1,
	    RCT_IPSM_TRANSPORT, g_s, g_d, NULL, NULL) == -1,
	    "CE-02: negative lifetime refused");

	/* CE-01: selector token */
	v = rc_vnew("a b", 3);
	CHECK(add_t(v, RCT_IPSM_TUNNEL, NULL) == -1, "CE-01: space in selector refused");
	rc_vfree(v);
	v = rc_vnew("a\r\nQUIT", 7);
	CHECK(add_t(v, RCT_IPSM_TUNNEL, NULL) == -1, "CE-01: CR/LF in selector refused");
	rc_vfree(v);
	v = rc_vnew("ab\0cd", 5);
	CHECK(add_t(v, RCT_IPSM_TUNNEL, NULL) == -1, "CE-01: embedded NUL refused");
	rc_vfree(v);
	v = rc_vnew("", 0);
	CHECK(add_t(v, RCT_IPSM_TUNNEL, NULL) == -1, "CE-01: empty selector refused");
	rc_vfree(v);
	memset(big, 'x', sizeof(big));
	v = rc_vnew(big, SPMIF_SLID_MAX + 1);
	CHECK(add_t(v, RCT_IPSM_TUNNEL, NULL) == -1, "CE-01: 256-byte selector refused");
	rc_vfree(v);
	CHECK(add_t(NULL, RCT_IPSM_TUNNEL, NULL) == -1, "CE-01: NULL selector refused");
	CHECK(peer_read()[0] == '\0' && spmifh.job_head == NULL && g_ncb == 0,
	    "CE-01/02: refused requests write, queue and call back nothing");

	/* CE-04: maximum valid selector, exact bytes */
	v = rc_vnew(big, SPMIF_SLID_MAX);
	CHECK(add_t(v, RCT_IPSM_TUNNEL, NULL) == 0, "CE-04: 255-byte selector accepted");
	snprintf(want, sizeof(want), "POLICY ADD %.*s 30 tunnel 10.0.0.0/24 10.0.1.0/24 192.0.2.1 192.0.2.2\r\n",
	    SPMIF_SLID_MAX, big);
	CHECK(strcmp(peer_read(), want) == 0, "CE-04: maximum ADD command exact, not truncated");
	(void)reply("250 ok\r\n");
	CHECK(spmif_post_migrate(sv[0], cb_int, NULL, v, g_m[0]->a.ipaddr,
	    g_m[1]->a.ipaddr, g_m[2]->a.ipaddr, g_m[3]->a.ipaddr) == 0,
	    "CE-04: maximum-selector MIGRATE fits");
	snprintf(want, sizeof(want), "MIGRATE %.*s 2001:db8::1 2001:db8::2 2001:db8::3 2001:db8::4\r\n",
	    SPMIF_SLID_MAX, big);
	CHECK(strcmp(peer_read(), want) == 0, "CE-03: MIGRATE keeps four distinct addresses");
	(void)reply("250 ok\r\n");
	rc_vfree(v);
	CHECK(spmif_post_migrate(sv[0], cb_int, NULL, g_slid, g_m[3]->a.ipaddr,
	    g_m[2]->a.ipaddr, g_m[1]->a.ipaddr, g_m[0]->a.ipaddr) == 0 &&
	    strcmp(peer_read(), "MIGRATE sel1 2001:db8::4 2001:db8::3 2001:db8::2 2001:db8::1\r\n") == 0,
	    "CE-03: repeated MIGRATE, each token its own value");
	(void)reply("250 ok\r\n");
	CHECK(spmif_post_migrate(sv[0], cb_int, NULL, g_slid, NULL,
	    g_m[2]->a.ipaddr, g_m[1]->a.ipaddr, g_m[0]->a.ipaddr) == -1,
	    "CE-03: failed address conversion refused, no placeholder sent");
	end_session();
}

/* RP-01/RP-02: status and payload parsing */
static void test_replies(void)
{
	static const struct { const char *rep; int res; } pr[] = {
		{ "250 ok\r\n", 0 }, { "200 ok\r\n", 0 },
		{ "250-a\r\n250 b\r\n", 0 },
		{ "250-a\r\n550 b\r\n", -1 },	/* inconsistent multiline */
		{ "550-a\r\n250 b\r\n", -1 },	/* failure hidden by last line */
		{ "550-a\r\n550 b\r\n", -1 },
		{ "2ab x\r\n", -1 }, { "2\r\n", -1 }, { "\r\n", -1 },
		{ "250x\r\n", -1 }, { "550 no\r\n", -1 }, { "250\r\n", 0 },
	};
	static const struct { const char *rep; const char *slid; } sr[] = {
		{ "250 sel1\r\n", "sel1" }, { "250\r\n", "(null)" },
		{ "250 \r\n", "(null)" }, { "550 nope\r\n", "(null)" },
		{ "250-sel1\r\n250 sel2\r\n", "sel1" },
		{ "250-sel1\r\n550 x\r\n", "(null)" },
	};
	static const struct { const char *rep; const char *fqdn; } fr[] = {
		{ "250 host.example.\r\n", "host.example" },
		{ "250 host.example\r\n", "host.example" },
		{ "250 .\r\n", "(null)" }, { "250 a..\r\n", "a." },
		{ "250\r\n", "(null)" },
	};
	char what[120];
	unsigned i;

	start_session();
	for (i = 0; i < sizeof(pr) / sizeof(pr[0]); i++) {
		g_ncb = 0;
		(void)add_t(g_slid, RCT_IPSM_TUNNEL, NULL);
		(void)peer_read();
		snprintf(what, sizeof(what), "RP-01: POLICY ADD reply %.*s -> %d",
		    (int)strcspn(pr[i].rep, "\r"), pr[i].rep, pr[i].res);
		CHECK(reply(pr[i].rep) == 0 && g_ncb == 1 && g_cb_res[0] == pr[i].res, what);
		while (spmifh.job_head != NULL || reply_complete(spmifh.lr) > 0)
			(void)spmif_handler(sv[0]);	/* drain multi-reply leftovers */
	}
	for (i = 0; i < sizeof(sr) / sizeof(sr[0]); i++) {
		g_ncb = 0;
		(void)spmif_post_slid(sv[0], cb_str, NULL, 7);
		(void)peer_read();
		snprintf(what, sizeof(what), "RP-02: SLID reply %.*s -> %s",
		    (int)strcspn(sr[i].rep, "\r"), sr[i].rep, sr[i].slid);
		CHECK(reply(sr[i].rep) == 0 && g_ncb == 1 &&
		    strcmp(g_cb_str[0], sr[i].slid) == 0, what);
	}
	{
		struct sockaddr_in a;
		memset(&a, 0, sizeof(a));
		a.sin_family = AF_INET;
#ifdef HAVE_SA_LEN
		a.sin_len = sizeof(a);
#endif
		inet_pton(AF_INET, "192.0.2.9", &a.sin_addr);
		for (i = 0; i < sizeof(fr) / sizeof(fr[0]); i++) {
			g_ncb = 0;
			(void)spmif_post_fqdn_query(sv[0], cb_str, NULL, (struct sockaddr *)&a);
			CHECK(strcmp(peer_read(), "FQDN QUERY 192.0.2.9\r\n") == 0 || i,
			    "RP-02: exact FQDN QUERY command");
			snprintf(what, sizeof(what), "RP-02: FQDN reply %.*s -> %s",
			    (int)strcspn(fr[i].rep, "\r"), fr[i].rep, fr[i].fqdn);
			CHECK(reply(fr[i].rep) == 0 && g_ncb == 1 &&
			    strcmp(g_cb_str[0], fr[i].fqdn) == 0, what);
		}
	}
	end_session();
}

/* RP-03: callbacks posting / tearing down; JQ-02/03 */
static void *const T1 = (void *)1, *const T2 = (void *)2, *const T3 = (void *)3;
static int hook_post_slid(void *tag)
{
	g_cb_hook = NULL;
	(void)tag;
	return spmif_post_slid(sv[0], cb_str, T3, 99);
}
static int g_hook_ret;
static int hook_clean(void *tag)
{
	(void)tag;
	g_cb_hook = NULL;
	spmif_clean(sv[0]);
	return 0;
}
static int hook_post_after_clean(void *tag)
{
	(void)tag;
	g_hook_ret = spmif_post_slid(sv[0], cb_str, T3, 5);
	return 0;
}

static void test_reentrancy(void)
{
	const char *p;

	/* callback posts into the queue that its own reply just emptied */
	start_session();
	g_ncb = 0;
	(void)spmif_post_slid(sv[0], cb_str, T1, 1);
	(void)peer_read();
	g_cb_hook = hook_post_slid;
	CHECK(reply("250 s1\r\n") == 0, "RP-03: handler ok with posting callback");
	p = peer_read();
	CHECK(strcmp(p, "SLID 99\r\n") == 0,
	    "RP-03: command posted from callback into empty queue sent exactly once");
	CHECK(reply("250 s99\r\n") == 0 && g_ncb == 2 && g_cb_tag[1] == T3 &&
	    strcmp(g_cb_str[1], "s99") == 0 && spmifh.job_head == NULL,
	    "RP-03: its reply reaches its own owner");

	/* callback appends behind a queued job */
	g_ncb = 0;
	(void)spmif_post_slid(sv[0], cb_str, T1, 1);	/* in flight */
	(void)spmif_post_slid(sv[0], cb_str, T2, 2);	/* queued */
	CHECK(ncmd(peer_read()) == 1, "RP-03: only the head is in flight");
	g_cb_hook = hook_post_slid;
	(void)reply("250 a\r\n");
	p = peer_read();
	CHECK(strcmp(p, "SLID 2\r\n") == 0, "RP-03: queued job sent once, appended one waits");
	(void)reply("250 b\r\n");
	CHECK(strcmp(peer_read(), "SLID 99\r\n") == 0, "RP-03: appended job sent after its turn");
	(void)reply("250 c\r\n");
	CHECK(g_ncb == 3 && g_cb_tag[0] == T1 && g_cb_tag[1] == T2 &&
	    g_cb_tag[2] == T3 && strcmp(g_cb_str[2], "c") == 0,
	    "RP-03: replies matched to owners in order");

	/* JQ-03: cancel queued (and in-flight) jobs */
	g_ncb = 0;
	(void)spmif_post_slid(sv[0], cb_str, T1, 1);
	(void)spmif_post_slid(sv[0], cb_str, T2, 2);
	(void)spmif_post_slid(sv[0], cb_str, T2, 3);
	(void)spmif_post_slid(sv[0], cb_str, T3, 4);
	spmif_cancel_callback(T2);
	spmif_cancel_callback(T2);		/* repeated: harmless */
	(void)reply("250 one\r\n");
	CHECK(strcmp(peer_read(), "SLID 1\r\nSLID 2\r\n") == 0,
	    "JQ-03: canceled job still sent (keeps reply order)");
	(void)reply("250 two\r\n");
	CHECK(strcmp(peer_read(), "SLID 3\r\n") == 0, "JQ-03: second canceled job sent");
	(void)reply("250 three\r\n");
	(void)reply("250 four\r\n");
	CHECK(g_ncb == 2 && g_cb_tag[0] == T1 && g_cb_tag[1] == T3 &&
	    strcmp(g_cb_str[1], "four") == 0,
	    "JQ-03: no callbacks into canceled owners; others get their own reply");
	spmif_cancel_callback(T1);		/* in flight */
	g_ncb = 0;
	(void)spmif_post_slid(sv[0], cb_str, T1, 8);
	spmif_cancel_callback(T1);
	(void)reply("250 x\r\n");
	CHECK(g_ncb == 0 && spmifh.job_head == NULL, "JQ-03: canceled in-flight job: reply consumed, no callback");

	/* RP-03: callback tears the session down */
	g_ncb = 0;
	(void)spmif_post_slid(sv[0], cb_str, T1, 1);
	(void)spmif_post_policy_add(sv[0], cb_int, T2, g_slid, 1,
	    RCT_IPSM_TRANSPORT, g_s, g_d, NULL, NULL);
	g_cb_hook = hook_clean;
	CHECK(reply("250 s\r\n") == 0 && !spmifh.active && spmifh.lr == NULL,
	    "RP-03: teardown from a callback, handler touches nothing after");
	CHECK(g_ncb == 2 && g_cb_tag[1] == T2 && g_cb_res[1] == -1,
	    "LF-03: the queued job behind it settled once with failure");
	close(sv[1]);

	/* JQ-02: first write fails -> poster told, nothing queued, no callback */
	start_session();
	close(sv[1]);
	g_ncb = 0;
	CHECK(spmif_post_slid(sv[0], cb_str, T1, 1) == -1 &&
	    spmifh.job_head == NULL && g_ncb == 0,
	    "JQ-02: failed immediate write returned to the poster, no callback");
	spmif_clean(sv[0]);
	sv[0] = sv[1] = -1;
}

/* LF-02..04 */
static void test_lifecycle(void)
{
	struct linereader *lr;
	int other, old;

	start_session();
	lr = spmifh.lr;
	(void)spmif_post_slid(sv[0], cb_str, T1, 1);
	CHECK(spmif_init() == -1 && spmifh.lr == lr && spmifh.active &&
	    spmifh.job_head != NULL && spmifh.fd == sv[0],
	    "LF-02: init while active refused, live state untouched");

	other = dup(sv[1]);
	spmif_clean(other);
	CHECK(spmifh.active && fcntl(other, F_GETFD) != -1,
	    "LF-04: clean of a foreign fd is a no-op (fd not closed)");
	CHECK(spmif_handler(other) == -1 && spmif_post_slid(other, cb_str, T2, 2) == -1,
	    "LF-04: handler/post refuse a foreign fd");
	close(other);

	/* LF-03: pending jobs settled once at teardown; posts refused */
	(void)spmif_post_policy_add(sv[0], cb_int, T2, g_slid, 1,
	    RCT_IPSM_TRANSPORT, g_s, g_d, NULL, NULL);
	(void)spmif_post_slid(sv[0], cb_str, T3, 3);
	spmif_cancel_callback(T3);
	g_ncb = 0;
	g_hook_ret = 0;
	g_cb_hook = hook_post_after_clean;
	old = sv[0];
	spmif_clean(sv[0]);
	g_cb_hook = NULL;
	CHECK(g_ncb == 2 && g_cb_tag[0] == T1 && strcmp(g_cb_str[0], "(null)") == 0 &&
	    g_cb_tag[1] == T2 && g_cb_res[1] == -1,
	    "LF-03: SLID (NULL) and POLICY ADD (-1) settled once; canceled none");
	CHECK(g_hook_ret == -1, "LF-03: a callback cannot post into the dead session");
	CHECK(!spmifh.active && spmifh.job_head == NULL && spmifh.lr == NULL &&
	    fcntl(old, F_GETFD) == -1, "LF-03/04: state cleared, owned fd closed");
	g_ncb = 0;
	spmif_clean(old);
	spmif_clean(-1);
	CHECK(g_ncb == 0, "LF-04: repeated/stale clean settles nothing twice");
	close(sv[1]);
	sv[0] = sv[1] = -1;
}

/* LR-03 / LR-05 */
static void test_reader_limits(void)
{
	struct linereader *lr = lr_init("lim");
	int p[2], i;
	char line[1100];
	ssize_t n;

	if (lr == NULL || socketpair(AF_UNIX, SOCK_STREAM, 0, p) != 0)
		exit(99);
	(void)fcntl(p[0], F_SETFL, O_NONBLOCK);

	(void)__real_write(p[1], "250-a\r\n25", 9);
	CHECK(read_spmif(lr, p[0]) == 0, "LR-03: partial reply waits");
	CHECK(lr_read(lr, p[0]) == LR_WOULDBLOCK && lr->nline == 1 &&
	    lr->next - lr->bol == 2, "LR-03: would-block keeps partial state");
	(void)__real_write(p[1], "0 b\r\n", 5);
	g_read_eintr_once = 1;
	n = read_spmif(lr, p[0]);
	CHECK(n == 2 && strcmp(lr->lines[1], "250 b") == 0,
	    "LR-03: EINTR retried, reply completed");
	lr_consume(lr, (size_t)n);

	/* exact capacity: one 1022-byte line + CRLF fills the 1024 buffer */
	memset(line, 'x', sizeof(line));
	memcpy(line, "250 ", 4);
	memcpy(line + 1022, "\r\n", 2);
	(void)__real_write(p[1], line, 1024);
	n = read_spmif(lr, p[0]);
	CHECK(n == 1 && strlen(lr->lines[0]) == 1022, "LR-05: exact-capacity line accepted");
	lr_consume(lr, (size_t)n);
	CHECK(lr->next == lr->buf && lr->bol == lr->buf && lr->nline == 0,
	    "LR-05: full consume compacts to empty");

	/* consume some: retained lines and partial bytes */
	(void)__real_write(p[1], "250 a\r\n250 b\r\n25", 16);
	(void)read_spmif(lr, p[0]);
	lr_consume(lr, 1);
	CHECK(lr->nline == 1 && strcmp(lr->lines[0], "250 b") == 0 &&
	    lr->lines[0] == lr->buf && lr->next - lr->bol == 2,
	    "LR-05: partial consume keeps later line + partial bytes in-buffer");
	lr_consume(lr, 0);
	CHECK(lr->nline == 1 && strcmp(lr->lines[0], "250 b") == 0,
	    "LR-05: consuming none changes nothing");
	lr_consume(lr, 5);	/* over-consume clamps */
	CHECK(lr->nline == 0 && lr->next - lr->buf == 2, "LR-05: over-consume clamps, partial kept");
	lr_consume(lr, 0);
	lr->next = lr->bol = lr->buf;	/* discard partial */

	/* one over capacity without CRLF: terminal */
	memset(line, 'y', sizeof(line));
	(void)__real_write(p[1], line, 1025);
	CHECK(read_spmif(lr, p[0]) == 0 && read_spmif(lr, p[0]) == -1,
	    "LR-05: 1025 bytes without CRLF -> buffer exhausted (terminal)");
	lr->next = lr->bol = lr->buf; lr->nline = 0;
	{ char junk[64]; while (__real_read(p[0], junk, sizeof(junk)) > 0) ; }

	/* 11 complete continuation lines: more than the 10-line table */
	for (i = 0; i < 11; i++)
		(void)__real_write(p[1], "250-z\r\n", 7);
	CHECK(read_spmif(lr, p[0]) == -1, "LR-05: too many lines is terminal");
	lr->next = lr->bol = lr->buf; lr->nline = 0;

	/* EOF mid-line: terminal */
	(void)__real_write(p[1], "250 par", 7);
	close(p[1]);
	CHECK(read_spmif(lr, p[0]) == 0 && read_spmif(lr, p[0]) == -1,
	    "LR-03: EOF mid-line is terminal");
	close(p[0]);
	lr_free(lr);
}

/* LC-01/LC-02 */
static void test_socket_setup(void)
{
	struct timeval tv;
	socklen_t tl = sizeof(tv);
	int fd = spmif_socket(PF_UNIX, 0, "test");
	int p[2];
	struct linereader *lr;

	CHECK(fd >= 0 && (fcntl(fd, F_GETFD) & FD_CLOEXEC),
	    "LC-01: spmd I/F socket is close-on-exec");
	CHECK(getsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, &tl) == 0 &&
	    tv.tv_sec == SPMIF_LOGIN_TIMEOUT, "LC-02: login receive timeout set");
	CHECK(set_io_timeout(fd, 0) == 0 &&
	    getsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, &tl) == 0 &&
	    tv.tv_sec == 0 && tv.tv_usec == 0, "LC-02: timeout cleared after login");
	close(fd);

	/* a silent peer: login_read gives up at the timeout */
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, p) != 0 || (lr = lr_init("t")) == NULL)
		exit(99);
	(void)set_io_timeout(p[0], 1);
	{
		time_t t0 = time(NULL);
		size_t r = login_read(lr, p[0]);
		CHECK(r == (size_t)-1 && time(NULL) - t0 <= 3,
		    "LC-02: silent spmd -> login fails at the timeout (no spin, no hang)");
	}
	lr_free(lr);
	close(p[0]); close(p[1]);

	/* CE-04: QUIT written completely despite short writes */
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, p) != 0)
		exit(99);
	g_short = 1;
	CHECK(spmif_post_quit(p[0]) == 0, "CE-04: QUIT sent");
	g_short = 0;
	{
		char b[16]; ssize_t k = read(p[1], b, sizeof(b) - 1);
		b[k > 0 ? k : 0] = 0;
		CHECK(strcmp(b, "QUIT\r\n") == 0, "CE-04: QUIT bytes complete");
	}
	close(p[0]); close(p[1]);
}


int
main(void)
{
	signal(SIGPIPE, SIG_IGN);
	if (rbuf_init(8, 80, 4, 160, 4)) { printf("rbuf_init failed\n"); return 1; }
	plog_setmode(RCT_LOGMODE_NORMAL, "/dev/null", "spmif_lr_test", 0, 0);
	test_continues();
	test_coalesced();
	test_write_all();
	fixtures();
	test_policy_encoding();
	test_replies();
	test_reentrancy();
	test_lifecycle();
	test_reader_limits();
	test_socket_setup();
	free_fixtures();
	lr_free(NULL);
	spmifh.lr = NULL;
	spmif_clean(-1);
	spmif_clean(-1);
	CHECK(spmifh.lr == NULL, "LF-01: clean with no reader, twice, is safe");
	printf("%s: %d failure(s)\n", g_failures ? "FAIL" : "PASS", g_failures);
	return g_failures ? 1 : 0;
}
