/* $Id$ */
/*
 * Test for the per-connection tcp_stream transport object
 * (iked/ikev2_tcp_stream.c) over real loopback TCP: one side accepts
 * (responder, expect_prefix=1), the other connects (originator,
 * expect_prefix=0).  Verifies:
 *   - non-blocking outbound connect that completes;
 *   - the originator emits the one-time "IKETCP" prefix, the responder does
 *     not;
 *   - an IKE record sent by the originator is received (marker-stripped) by
 *     the responder's dispatch callback;
 *   - a no-prefix reply from the responder is received by the originator's
 *     dispatch callback.
 */
#ifdef HAVE_CONFIG_H
#include "config.h"
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <errno.h>
#include <poll.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/socket.h>

#include "racoon.h"
#include "vmbuf.h"
#include "ikev2_tcp_stream.h"

static int nrecv;
static unsigned char cap[8][256];
static size_t capl[8];

static int
capture(rc_vchar_t *pkt, struct sockaddr *remote, struct sockaddr *local,
	void *arg)
{
	(void)remote; (void)local; (void)arg;
	if (nrecv < 8 && pkt->l < sizeof(cap[0])) {
		memcpy(cap[nrecv], pkt->v, pkt->l);
		capl[nrecv] = pkt->l;
	}
	++nrecv;
	rc_vfree(pkt);		/* dispatch owns/frees the packet */
	return 0;
}

/* Wait for the non-blocking connect to complete: poll the fd for
 * writability (or ERR/HUP), THEN ask SO_ERROR.  A blind SO_ERROR poll
 * returns 0 both before the handshake and after it, so it cannot be used
 * as the wait itself. */
static int
wait_done(struct tcp_stream *ts, int ms)
{
	struct pollfd pfd;

	pfd.fd = ts->fd;
	pfd.events = POLLOUT;
	pfd.revents = 0;
	if (poll(&pfd, 1, ms) > 0 &&
	    (pfd.revents & (POLLOUT | POLLERR | POLLHUP)))
		return tcp_stream_connect_done(ts);
	return -1;
}

/*
 * connect() shim (-Wl,--wrap=connect): with g_sync_refuse set, wait for
 * the outcome of a non-blocking connect inside connect() and return a
 * refusal synchronously with SO_ERROR already consumed -- the FreeBSD
 * timing where the loopback RST is processed before connect() returns.
 */
int __real_connect(int, const struct sockaddr *, socklen_t);
static int g_sync_refuse, g_sync_refused;

int __wrap_connect(int, const struct sockaddr *, socklen_t);
int
__wrap_connect(int fd, const struct sockaddr *sa, socklen_t len)
{
	int r = __real_connect(fd, sa, len);
	struct pollfd p;
	int err = 0;
	socklen_t el = sizeof(err);

	if (!g_sync_refuse || r == 0 || errno != EINPROGRESS)
		return r;
	p.fd = fd;
	p.events = POLLOUT;
	p.revents = 0;
	if (poll(&p, 1, 3000) <= 0)
		return r;
	if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el) < 0 || err == 0)
		return 0;
	g_sync_refused++;
	errno = err;
	return -1;
}

static int
fails = 0;
#define CHECK(cond, why) do { if (!(cond)) { \
	printf("FAIL: %s\n", why); ++fails; } else { \
	printf("ok: %s\n", why); } } while (0)

int
main(void)
{
	struct sockaddr_in la, lr;
	struct tcp_stream *origin = NULL, *resp = NULL;
	int lfd = -1, on = 1, tries;
	socklen_t sl = sizeof(la);
	const unsigned char msg[32] = {	/* >= sizeof(ikev2_header): dispatches */
		0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,
		0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,0x10,
		0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,
		0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f,0x20 };

	memset(&la, 0, sizeof(la));
	la.sin_family = AF_INET;
	la.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	la.sin_port = 0;
	lfd = socket(AF_INET, SOCK_STREAM, 0);
	if (lfd < 0 || setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &on,
				 sizeof(on)) < 0 ||
	    bind(lfd, (struct sockaddr *)&la, sizeof(la)) < 0 ||
	    getsockname(lfd, (struct sockaddr *)&la, &sl) < 0 ||
	    listen(lfd, 8) < 0) {
		printf("FAIL: listener setup: %s\n", strerror(errno));
		return 1;
	}

	/* originator: non-blocking connect to the listener */
	memset(&lr, 0, sizeof(lr));
	lr.sin_family = AF_INET;
	lr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	lr.sin_port = la.sin_port;
	origin = tcp_stream_connect((struct sockaddr *)&lr, NULL, capture, NULL);
	CHECK(origin != NULL, "connect: stream created (EINPROGRESS)");
	if (origin == NULL) {
		printf("FAIL: connect: %s\n", strerror(errno));
		return 1;
	}
	/* responder: accept the connection (peer is the originator) */
	resp = tcp_stream_accept(lfd, capture, NULL);
	CHECK(resp != NULL, "accept: responder stream created");
	if (resp == NULL) {
		printf("FAIL: accept: %s\n", strerror(errno));
		return 1;
	}

	CHECK(wait_done(origin, 5000) == 0, "connect: non-blocking connect completed");

	/* originator sends an IKE message; the one-time prefix must precede it */
	nrecv = 0;
	CHECK(tcp_stream_send(origin, msg, sizeof(msg)) == 0, "send: originator queues+flushes");
	for (tries = 5000; tries > 0 && nrecv == 0; tries--)
		if (tcp_stream_on_readable(resp) < 0)
			break;
	CHECK(nrecv == 1 && capl[0] == 32 && cap[0][0] == 0x01 && cap[0][31] == 0x20,
	      "recv: responder dispatch got the IKE message (marker stripped)");

	/* responder replies with no prefix; originator must decode it */
	nrecv = 0;
	CHECK(tcp_stream_send(resp, msg, sizeof(msg)) == 0, "reply: responder queues+flushes");
	for (tries = 5000; tries > 0 && nrecv == 0; tries--)
		if (tcp_stream_on_readable(origin) < 0)
			break;
	CHECK(nrecv == 1 && capl[0] == 32 && cap[0][0] == 0x01,
	      "recv: originator dispatch got the no-prefix reply");

	/* --- short IKE record is DROPPED (transport rule, not framing-fatal) --- */
	nrecv = 0;
	{
		const unsigned char tiny[] = { 0x42 };	/* < sizeof(ikev2_header) */
		CHECK(tcp_stream_send(origin, tiny, sizeof(tiny)) == 0,
		      "send: short (1-byte) IKE message");
	}
	{
		struct pollfd pf;
		int waitms = 0, dead = 0;

		pf.fd = resp->fd;
		pf.events = POLLIN;
		/* The short record must be consumed: no dispatch, no -1
		 * (framing-fatal would set dead). */
		while (nrecv == 0 && waitms < 1000 && !dead) {
			int r = poll(&pf, 1, 100);
			if (r > 0) {
				int ar = tcp_stream_on_readable(resp);
				if (ar < 0)
					dead = 1;
			} else if (r < 0) {
				dead = 1;
			}
			waitms += 100;
		}
		CHECK(!dead && nrecv == 0, "recv: short IKE dropped, stream NOT closed");
	}
	/* the same stream still works after the short-IKE drop */
	nrecv = 0;
	CHECK(tcp_stream_send(origin, msg, sizeof(msg)) == 0,
	      "send: normal IKE after short drop");
	{
		struct pollfd pf;
		int waitms = 0, dead = 0;

		pf.fd = resp->fd;
		pf.events = POLLIN;
			while (nrecv == 0 && waitms < 2000 && !dead) {
			int r = poll(&pf, 1, 100);
			if (r > 0) {
				int ar = tcp_stream_on_readable(resp);
				if (ar < 0)
					dead = 1;
			} else if (r < 0) {
				dead = 1;
			}
			waitms += 100;
		}
		CHECK(!dead && nrecv == 1 && capl[0] == 32,
		      "recv: stream alive after short-IKE drop");
	}

	/* --- refused connect: poll writable/ERR, then connect_done reports
	 * ECONNREFUSED -- in both kernel timings.  mode 0: the kernel's own
	 * timing (normally EINPROGRESS, then SO_ERROR); mode 1: the connect()
	 * shim waits for the RST and returns ECONNREFUSED synchronously with
	 * SO_ERROR consumed, exactly what FreeBSD does when the loopback RST
	 * wins the race (CI 46212203086 / 46164644663).  Repeated so the
	 * natural-timing run samples the race too. --- */
	{
		int mode, it;

		for (mode = 0; mode < 2; mode++) {
			int bad_create = 0, bad_done = 0, sync_seen = 0;

			for (it = 0; it < 25; it++) {
				struct sockaddr_in cr;
				struct tcp_stream *c;
				int wd, werr;

				memset(&cr, 0, sizeof(cr));
				cr.sin_family = AF_INET;
				cr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
				cr.sin_port = htons(1);	/* nothing listens on port 1 */
				g_sync_refuse = mode;
				g_sync_refused = 0;
				c = tcp_stream_connect((struct sockaddr *)&cr,
				    NULL, capture, NULL);
				g_sync_refuse = 0;
				sync_seen += g_sync_refused;
				if (c == NULL) {
					if (!bad_create++)
						printf("refused[%d]: tcp_stream_connect: %s\n",
						    mode, strerror(errno));
					continue;
				}
				wd = wait_done(c, 3000);
				werr = errno;
				if (!(wd != 0 && werr == ECONNREFUSED)) {
					if (!bad_done++)
						printf("refused[%d]: connect_done=%d errno=%s\n",
						    mode, wd, wd != 0 ? strerror(werr) : "-");
				}
				tcp_stream_free(c);
			}
			CHECK(bad_create == 0, mode ?
			    "refused (synchronous ECONNREFUSED): stream created, 25/25" :
			    "refused: stream created, 25/25");
			CHECK(bad_done == 0, mode ?
			    "refused (synchronous ECONNREFUSED): connect_done reports ECONNREFUSED, 25/25" :
			    "refused: connect_done reports ECONNREFUSED after ERR/HUP wake, 25/25");
			if (mode)
				CHECK(sync_seen == 25,
				    "refused (synchronous): the shim really refused inside connect(), 25/25");
		}
	}

	tcp_stream_free(origin);
	tcp_stream_free(resp);
	close(lfd);
	if (!fails)
		printf("all tcp-stream-object checks passed\n");
	return fails ? 1 : 0;
}
