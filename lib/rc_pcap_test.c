/*
 * rc_pcap_test.c -- lib/rc_pcap.c synthetic capture records (PC-01..05).
 *
 *   PC-01  the synthetic IPv6 header carries version 6 in the HIGH nibble
 *          (first byte 0x60), on every platform (Linux wrote 0x06).
 *   PC-02  a payload that cannot fit the 16-bit IP/UDP length fields is
 *          rejected without writing a record; lengths of a normal record
 *          are internally consistent (caplen == len == eth+ip+udp+payload,
 *          ip6_plen / ip_len / uh_ulen agree).
 *   PC-03  the file-scope stream is not left dangling after init/push,
 *          so a second rc_pcap_init succeeds.
 *   PC-05  the file header snaplen is 0xFFFF (>= every caplen written);
 *          existing files are appended to only when their header is a
 *          compatible native libpcap 2.4 DLT_EN10MB one (incompatible and
 *          malformed files are refused and left byte-identical); a path
 *          replaced after init gets a fresh header or is refused.
 *   PC-04  the records are readable through libpcap's documented reader
 *          (pcap_open_offline / pcap_next_ex), appends preserve earlier
 *          records, and injected write/close failures are reported.
 *   PC-06  synthetic fields: IPv4 header checksum valid, TTL/hop limit 64.
 *
 * plog/plog_location are wrapped to no-ops (no logging context).  The
 * on-disk record header is the 16-byte pcap one (32-bit ts_sec, ts_usec,
 * caplen, len) in host byte order.
 */
#include "config.h"
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>

#include <pcap.h>

#include "racoon.h"

static int plog_calls;
static int fwrite_fail;		/* fail the Nth fwrite from now (1 = next) */

size_t __real_fwrite(const void *, size_t, size_t, FILE *);
size_t
__wrap_fwrite(const void *p, size_t sz, size_t n, FILE *f)
{
	if (fwrite_fail > 0 && --fwrite_fail == 0) {
		errno = ENOSPC;
		return 0;
	}
	return __real_fwrite(p, sz, n, f);
}

char *__wrap_plog(int tag, const char *location, struct rc_log *plg,
    const char *fmt, ...)
{
	(void)tag; (void)location; (void)plg; (void)fmt;
	plog_calls++;
	return NULL;
}
const char *__wrap_plog_location(const char *file, int line, const char *func)
{
	(void)file; (void)line; (void)func;
	return "rc_pcap_test";
}

static int fails;

static void
ck(int ok, const char *what)
{
	printf("%s: %s\n", ok ? "ok" : "FAIL", what);
	if (!ok)
		fails++;
}

static uint32_t
rd32(const unsigned char *p)
{
	uint32_t v;

	memcpy(&v, p, 4);
	return v;
}

static uint16_t
rd16be(const unsigned char *p)
{
	return (uint16_t)((p[0] << 8) | p[1]);
}

static void
mk4(struct sockaddr_storage *ss, const char *a, int port)
{
	struct sockaddr_in *s = (struct sockaddr_in *)ss;

	memset(ss, 0, sizeof(*ss));
	s->sin_family = AF_INET;
#ifdef HAVE_SA_LEN
	s->sin_len = sizeof(*s);
#endif
	s->sin_port = htons(port);
	inet_pton(AF_INET, a, &s->sin_addr);
}

static void
mk6(struct sockaddr_storage *ss, const char *a, int port)
{
	struct sockaddr_in6 *s = (struct sockaddr_in6 *)ss;

	memset(ss, 0, sizeof(*ss));
	s->sin6_family = AF_INET6;
#ifdef HAVE_SA_LEN
	s->sin6_len = sizeof(*s);
#endif
	s->sin6_port = htons(port);
	inet_pton(AF_INET6, a, &s->sin6_addr);
}

/* read a whole file; returns its length or -1 */
static long
slurp(const char *path, unsigned char *b, size_t max)
{
	FILE *f = fopen(path, "rb");
	size_t n;

	if (!f)
		return -1;
	n = fread(b, 1, max, f);
	fclose(f);
	return (long)n;
}

static void
spit(const char *path, const void *b, size_t n)
{
	FILE *f = fopen(path, "wb");

	if (!f || fwrite(b, 1, n, f) != n) {
		perror(path);
		exit(1);
	}
	fclose(f);
}

/* records via libpcap's documented reader; -1 if it cannot open the file */
static int
pcap_count(const char *path, int *link, int *snap, size_t plen)
{
	char eb[PCAP_ERRBUF_SIZE];
	struct pcap_pkthdr *h;
	const u_char *d;
	pcap_t *p;
	int n = 0, r;

	if ((p = pcap_open_offline(path, eb)) == NULL)
		return -1;
	*link = pcap_datalink(p);
	*snap = pcap_snapshot(p);
	while ((r = pcap_next_ex(p, &h, &d)) == 1) {
		/* payload is the last plen bytes, all 0xab */
		size_t i;

		if (h->caplen != h->len || h->caplen < plen)
			n = -1000;
		for (i = h->caplen - plen; i < h->caplen; i++)
			if (d[i] != 0xab)
				n = -1000;
		n++;
	}
	pcap_close(p);
	return r == -2 ? n : -1;	/* -2 = clean end of file */
}

static void
mkhdr(unsigned char *h, uint32_t magic, uint16_t maj, uint16_t min,
    uint32_t snap, uint32_t link)
{
	memset(h, 0, 24);
	memcpy(h, &magic, 4);
	memcpy(h + 4, &maj, 2);
	memcpy(h + 6, &min, 2);
	memcpy(h + 16, &snap, 4);
	memcpy(h + 20, &link, 4);
}

static void
test_formats(const char *path, struct sockaddr *s, struct sockaddr *d,
    rc_vchar_t *pl)
{
	unsigned char h[64], b[4096], b2[4096];
	struct {
		const char *name;
		uint32_t magic;
		uint16_t maj, min;
		uint32_t snap, link;
		size_t len;
		int ok;
	} c[] = {
		{ "compatible", 0xa1b2c3d4, 2, 4, 0xFFFF, DLT_EN10MB, 24, 1 },
		{ "pre-PC-05 snaplen 0", 0xa1b2c3d4, 2, 4, 0, DLT_EN10MB, 24, 1 },
		{ "larger snaplen", 0xa1b2c3d4, 2, 4, 262144, DLT_EN10MB, 24, 1 },
		{ "swapped byte order", 0xd4c3b2a1, 2, 4, 0xFFFF, DLT_EN10MB, 24, 0 },
		{ "nanosecond magic", 0xa1b23c4d, 2, 4, 0xFFFF, DLT_EN10MB, 24, 0 },
		{ "pcapng", 0x0a0d0d0a, 2, 4, 0xFFFF, DLT_EN10MB, 24, 0 },
		{ "other link type", 0xa1b2c3d4, 2, 4, 0xFFFF, DLT_RAW, 24, 0 },
		{ "small snaplen", 0xa1b2c3d4, 2, 4, 96, DLT_EN10MB, 24, 0 },
		{ "version 1.0", 0xa1b2c3d4, 1, 0, 0xFFFF, DLT_EN10MB, 24, 0 },
		{ "short header", 0xa1b2c3d4, 2, 4, 0xFFFF, DLT_EN10MB, 10, 0 },
	};
	size_t i;
	long n0, n1;
	int link, snap;

	for (i = 0; i < sizeof(c) / sizeof(c[0]); i++) {
		char what[128];
		int pc;

		mkhdr(h, c[i].magic, c[i].maj, c[i].min, c[i].snap, c[i].link);
		spit(path, h, c[i].len);
		pc = plog_calls;
		snprintf(what, sizeof(what), "PC-05: init on %s file %s",
		    c[i].name, c[i].ok ? "accepted" : "refused + logged");
		ck((rc_pcap_init(path, "a") == 0) == c[i].ok &&
		    (c[i].ok || plog_calls > pc), what);
		n0 = slurp(path, b, sizeof(b));
		rc_pcap_push(s, d, pl);
		n1 = slurp(path, b2, sizeof(b2));
		snprintf(what, sizeof(what), "PC-05: push on %s file %s",
		    c[i].name, c[i].ok ? "appends one record" :
		    "leaves it byte-identical");
		if (c[i].ok)
			ck(n1 > n0 && memcmp(b, b2, (size_t)n0) == 0, what);
		else
			ck(n1 == n0 && memcmp(b, b2, (size_t)n0) == 0, what);
	}

	/* garbage that is not a header at all */
	memset(h, 'x', sizeof(h));
	spit(path, h, sizeof(h));
	ck(rc_pcap_init(path, "a") != 0, "PC-05: init on garbage refused");

	/* "w" truncates a foreign file and starts a fresh capture */
	ck(rc_pcap_init(path, "w") == 0, "PC-05: mode w truncates");
	rc_pcap_push(s, d, pl);
	ck(pcap_count(path, &link, &snap, pl->l) == 1,
	    "PC-05: truncated file holds exactly one record");

	/* PC-04 append preserves earlier records */
	ck(rc_pcap_init(path, "a") == 0, "PC-04: re-init in append mode");
	rc_pcap_push(s, d, pl);
	rc_pcap_push(s, d, pl);
	ck(pcap_count(path, &link, &snap, pl->l) == 3,
	    "PC-04: append keeps earlier records (3 via pcap_next_ex)");
	ck(link == DLT_EN10MB && snap == 0xFFFF,
	    "PC-04: libpcap reports DLT_EN10MB, snaplen 0xFFFF");

	/* PC-05 path replaced after init: empty -> fresh header */
	unlink(path);
	spit(path, "", 0);
	rc_pcap_push(s, d, pl);
	ck(pcap_count(path, &link, &snap, pl->l) == 1,
	    "PC-05: replaced-by-empty path gets header + record");
	/* replaced by an incompatible file -> record dropped, file intact */
	mkhdr(h, 0xd4c3b2a1, 2, 4, 0xFFFF, DLT_EN10MB);
	spit(path, h, 24);
	n0 = plog_calls;
	rc_pcap_push(s, d, pl);
	ck(slurp(path, b, sizeof(b)) == 24 && memcmp(b, h, 24) == 0 &&
	    plog_calls > n0, "PC-05: replaced-by-foreign path left intact");

	/* PC-04 injected write failures are reported, file stays parseable */
	ck(rc_pcap_init(path, "w") == 0, "fresh capture");
	n0 = plog_calls;
	fwrite_fail = 1;	/* the record write */
	rc_pcap_push(s, d, pl);
	ck(plog_calls > n0, "PC-04: record write failure logged");
	ck(slurp(path, b, sizeof(b)) == 24 &&
	    pcap_count(path, &link, &snap, pl->l) == 0,
	    "PC-04: failed write leaves a parseable capture, no partial record");
	rc_pcap_push(s, d, pl);
	ck(pcap_count(path, &link, &snap, pl->l) == 1,
	    "PC-04: next push appends normally");
	fwrite_fail = 0;
	unlink(path);
	fwrite_fail = 1;
	ck(rc_pcap_init(path, "a") != 0, "PC-04: header write failure fails init");
	fwrite_fail = 0;
	unlink(path);
	if (access("/dev/full", W_OK) == 0) {
		n0 = plog_calls;
		ck(rc_pcap_init("/dev/full", "a") != 0 && plog_calls > n0,
		    "PC-04: close-time ENOSPC (/dev/full) fails init, logged");
	}
}

int
main(void)
{
	char path[] = "/tmp/rc_pcap_test.XXXXXX";
	struct sockaddr_storage s4, d4, s6, d6;
	rc_vchar_t *pl, *big;
	unsigned char buf[4096];
	const unsigned char *r, *ip;
	FILE *f;
	size_t n, off;
	int fd;
	const size_t PL = 20, ETH = 14, IP4 = 20, IP6 = 40, UDP = 8;

	fd = mkstemp(path);
	if (fd < 0) {
		perror("mkstemp");
		return 1;
	}
	close(fd);
	unlink(path);		/* rc_pcap_init writes the header on create */

	mk4(&s4, "192.0.2.1", 500);
	mk4(&d4, "192.0.2.2", 500);
	mk6(&s6, "2001:db8::1", 500);
	mk6(&d6, "2001:db8::2", 500);
	pl = rc_vmalloc(PL);
	big = rc_vmalloc(0xFFFF);
	if (!pl || !big)
		return 1;
	memset(pl->v, 0xab, PL);

	ck(rc_pcap_init(path, "a") == 0, "init creates the capture file");
	rc_pcap_push((struct sockaddr *)&s6, (struct sockaddr *)&d6, pl);
	rc_pcap_push((struct sockaddr *)&s6, (struct sockaddr *)&d6, big);
	rc_pcap_push((struct sockaddr *)&s4, (struct sockaddr *)&d4, pl);
	rc_pcap_push((struct sockaddr *)&s4, (struct sockaddr *)&d4, big);
	ck(rc_pcap_init(path, "a") == 0,
	   "PC-03: re-init succeeds (no dangling stream)");

	f = fopen(path, "rb");
	if (!f) {
		perror("fopen");
		return 1;
	}
	n = fread(buf, 1, sizeof(buf), f);
	fclose(f);
	unlink(path);

	ck(n == 24 + (16 + ETH + IP6 + UDP + PL) + (16 + ETH + IP4 + UDP + PL),
	   "PC-02: exactly the two in-range records were written");
	if (n < 24 + 16 + ETH + IP6 + UDP + PL + 16 + ETH + IP4 + UDP + PL) {
		ck(0, "capture too short to inspect");
		goto out;
	}
	ck(rd32(buf + 16) == 0xFFFF, "PC-05: file header snaplen 0xFFFF");

	/* record 1: IPv6 */
	off = 24;
	r = buf + off;
	ck(rd32(r + 8) == ETH + IP6 + UDP + PL && rd32(r + 12) == rd32(r + 8),
	   "PC-02: v6 caplen == len == eth+ip6+udp+payload");
	ck(rd16be(r + 16 + 12) == 0x86dd, "v6 ethertype 0x86dd");
	ip = r + 16 + ETH;
	ck(ip[0] == 0x60, "PC-01: v6 first byte 0x60 (version 6 high nibble)");
	ck(rd16be(ip + 4) == UDP + PL, "PC-02: ip6_plen == udp+payload");
	ck(ip[6] == IPPROTO_UDP, "v6 next header UDP");
	ck(rd16be(ip + IP6 + 4) == UDP + PL, "PC-02: v6 uh_ulen == udp+payload");

	/* record 2: IPv4 */
	off += 16 + ETH + IP6 + UDP + PL;
	r = buf + off;
	ck(rd32(r + 8) == ETH + IP4 + UDP + PL && rd32(r + 12) == rd32(r + 8),
	   "PC-02: v4 caplen == len == eth+ip+udp+payload");
	ip = r + 16 + ETH;
	ck(ip[0] == 0x45, "v4 first byte 0x45");
	ck(rd16be(ip + 2) == IP4 + UDP + PL, "PC-02: ip_len == ip+udp+payload");
	ck(rd16be(ip + IP4 + 4) == UDP + PL, "PC-02: v4 uh_ulen == udp+payload");
	ck(ip[8] == 64, "PC-06: v4 TTL 64");
	{
		uint32_t sum = 0;
		int i;

		for (i = 0; i < IP4; i += 2)
			sum += rd16be(ip + i);
		while (sum >> 16)
			sum = (sum & 0xffff) + (sum >> 16);
		ck(sum == 0xffff, "PC-06: v4 header checksum valid");
	}
	ck(buf[24 + 16 + ETH + 7] == 64, "PC-06: v6 hop limit 64");

	test_formats(path, (struct sockaddr *)&s4, (struct sockaddr *)&d4, pl);
	unlink(path);
out:
	rc_vfree(pl);
	rc_vfree(big);
	printf("rc_pcap_test: %s\n", fails ? "FAILED" : "OK");
	return fails ? 1 : 0;
}
