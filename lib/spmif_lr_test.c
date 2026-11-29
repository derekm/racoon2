/* $Id$ */
/*
 * spmif_lr_test.c -- regression tests for the spmd I/F reply reader and
 * command writer in lib/if_spmd.c (HERMES_SPMD_LINE_READER LR-01/02/04,
 * HERMES_SPMD_JOB_QUEUE JQ-01, HERMES_SPMD_LIFECYCLE LF-01).
 *
 * It #includes if_spmd.c so the static reader/writer can be driven over a
 * private socketpair; write(2) is wrapped (--wrap=write) to force one-byte
 * short writes and EINTR.  No spmd, no kernel state.
 */
#ifdef HAVE_CONFIG_H
#include "config.h"
#endif
#include "if_spmd.c"

#include <fcntl.h>
#include <signal.h>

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

/* CE-02: exact POLICY ADD/DELETE bytes; invalid mode/endpoints refused */
static struct rc_addrlist *al_of(const char *ip, int plen)
{
	struct rc_addrlist *al = NULL;

	if (rcs_getaddrlist(ip, NULL, RCT_ADDR_INET, &al) != 0 || al == NULL)
		exit(99);
	al->prefixlen = plen;
	return al;
}

static void test_policy_encoding(void)
{
	struct rc_addrlist *s = al_of("10.0.0.0", 24), *d = al_of("10.0.1.0", 24);
	struct rc_addrlist *ta = al_of("192.0.2.1", 32), *tb = al_of("192.0.2.2", 32);
	rc_vchar_t *slid = rc_vnew("sel1", 4);
	char buf[512];
	ssize_t n;
	int sv[2];

	if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv))
		exit(99);
	fcntl(sv[1], F_SETFL, O_NONBLOCK);
	job_initqueue(&spmifh);	/* as spmif_init does */

	CHECK(spmif_post_policy_add(sv[0], NULL, NULL, slid, 30, RCT_IPSM_TRANSPORT,
	    s, d, NULL, NULL) == 0, "CE-02: transport ADD accepted");
	n = read(sv[1], buf, sizeof(buf) - 1); buf[n > 0 ? n : 0] = 0;
	CHECK(strcmp(buf, "POLICY ADD sel1 30 transport 10.0.0.0/24 10.0.1.0/24\r\n") == 0,
	    "CE-02: exact transport ADD command");
	spmif_clean(-1);

	CHECK(spmif_post_policy_add(sv[0], NULL, NULL, slid, 30, RCT_IPSM_TUNNEL,
	    s, d, ta->a.ipaddr, tb->a.ipaddr) == 0, "CE-02: tunnel ADD accepted");
	n = read(sv[1], buf, sizeof(buf) - 1); buf[n > 0 ? n : 0] = 0;
	CHECK(strcmp(buf, "POLICY ADD sel1 30 tunnel 10.0.0.0/24 10.0.1.0/24 192.0.2.1 192.0.2.2\r\n") == 0,
	    "CE-02: exact tunnel ADD command");
	spmif_clean(-1);

	CHECK(spmif_post_policy_delete(sv[0], NULL, NULL, slid, RCT_IPSM_TUNNEL,
	    s, d, ta->a.ipaddr, tb->a.ipaddr) == 0, "CE-02: tunnel DELETE accepted");
	n = read(sv[1], buf, sizeof(buf) - 1); buf[n > 0 ? n : 0] = 0;
	CHECK(strcmp(buf, "POLICY DELETE sel1 tunnel 10.0.0.0/24 10.0.1.0/24 192.0.2.1 192.0.2.2\r\n") == 0,
	    "CE-02: exact tunnel DELETE command");
	spmif_clean(-1);

	CHECK(spmif_post_policy_add(sv[0], NULL, NULL, slid, 30, (rc_type)0,
	    s, d, NULL, NULL) == -1, "CE-02: mode 0 ADD refused");
	CHECK(spmif_post_policy_add(sv[0], NULL, NULL, slid, 30, (rc_type)9999,
	    s, d, ta->a.ipaddr, tb->a.ipaddr) == -1, "CE-02: unknown mode ADD refused");
	CHECK(spmif_post_policy_delete(sv[0], NULL, NULL, slid, (rc_type)9999,
	    s, d, NULL, NULL) == -1, "CE-02: unknown mode DELETE refused");
	CHECK(spmif_post_policy_add(sv[0], NULL, NULL, slid, 30, RCT_IPSM_TUNNEL,
	    s, d, NULL, tb->a.ipaddr) == -1, "CE-02: tunnel without SA src refused");
	CHECK(spmif_post_policy_delete(sv[0], NULL, NULL, slid, RCT_IPSM_TRANSPORT,
	    NULL, d, NULL, NULL) == -1, "CE-02: missing selector address refused");
	n = read(sv[1], buf, sizeof(buf));
	CHECK(n < 0 && errno == EAGAIN, "CE-02: refused requests write nothing");
	CHECK(spmifh.job_head == NULL, "CE-02: refused requests queue nothing");

	close(sv[0]); close(sv[1]);
	rc_vfree(slid);
	rcs_free_addrlist(s); rcs_free_addrlist(d);
	rcs_free_addrlist(ta); rcs_free_addrlist(tb);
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
	test_policy_encoding();
	lr_free(NULL);
	spmifh.lr = NULL;
	spmif_clean(-1);
	spmif_clean(-1);
	CHECK(spmifh.lr == NULL, "LF-01: clean with no reader, twice, is safe");
	printf("%s: %d failure(s)\n", g_failures ? "FAIL" : "PASS", g_failures);
	return g_failures ? 1 : 0;
}
