/* $Id$ */
/*
 * systemd LISTEN_FDS without libsystemd.
 * Copyright (C) 2026 racoon2 contributors. Same BSD license as libracoon.
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <sys/types.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <netinet/in.h>

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "sd_listenfds.h"

#define RC_LISTEN_FDS_MAX	16

/*
 * SA-04 (HERMES_SOCKET_ACTIVATION_SOURCE_NOTES): discovery is one-shot per
 * process.  iked and spmd call it from their single-threaded startup,
 * after fork-to-background (LISTEN_PID names the final daemon pid), so a
 * cached result is never an accidental early absence.  A child that
 * inherits these globals keeps the parent's answer; the only children
 * are exec'd helpers, and every adopted or unclaimed activation fd is
 * close-on-exec, so they inherit none.  A taken fd belongs to the caller
 * for good (no release): if its setup fails, the caller closes it and
 * falls back to its own socket.  Unclaimed fds stay open (close-on-exec)
 * for the life of the daemon.  The LISTEN_* environment is left as is.
 */
static int nlisten = -1;
static unsigned int used;

/*
 * Strict base-10 parse of a socket-activation metadata string.
 *
 * Returns 0 (treat as absent / inactive) on any of:
 *   - NULL or empty string
 *   - ERANGE (value out of long range), or a long that does not fit an int
 *   - negative values, a leading '+', leading/trailing whitespace
 *   - trailing text or other malformed (non-digit) input, e.g. "3junk"
 *   - input that contains no digits at all
 * Otherwise stores the parsed value in *valp and returns 1; *valp is left
 * untouched on every rejection.
 *
 * This replaces the old atoi() parsing, which silently accepted trailing
 * text ("3junk" -> 3) and int-wrapped huge LISTEN_FDS values (a huge value
 * wrapped negative and made rc_listenfds() silently return 0 via n <= 0,
 * masquerading as "inactive"). We reject all of that input deterministically
 * as "not socket-activated", so the activation metadata is handled with no
 * wrap-around and no trailing-text acceptance.
 *
 * Socket-activation policy (used by rc_listenfds):
 *   - LISTEN_PID must be a valid quoted pid equal to getpid(), else inactive.
 *   - LISTEN_FDS valid 1..16 -> active with that many descriptors (clamp
 *     > 16 to 16); malformed / trailing / overflow / negative / empty ->
 *     treated as absent (rc_listenfds returns 0, not active).
 */
int
rc_parse_act_meta(const char *s, int *valp)
{
	char *end;
	long v;
	const char *q;

	if (s == NULL || *s == '\0' || valp == NULL)
		return 0;
	/* N4: digits only.  strtol() alone also takes leading whitespace,
	 * a '+' and a '-'; systemd writes a plain decimal. */
	for (q = s; *q; q++)
		if (*q < '0' || *q > '9')
			return 0;

	errno = 0;
	v = strtol(s, &end, 10);
	if (errno == ERANGE || end == s || *end != '\0')
		return 0;

	/* strtol yields a long; keep only values representable as an int
	 * (digits only, so v >= 0 here). */
	if (v < 0 || v > (long)INT_MAX)
		return 0;

	/* N4: *valp is written only on success */
	*valp = (int)v;
	return 1;
}

int
rc_listenfds(void)
{
	const char *e;
	int n, i, nfds, pidv;

	if (nlisten >= 0)
		return nlisten;
	nlisten = 0;

	e = getenv("LISTEN_PID");
	if (!rc_parse_act_meta(e, &pidv) || (pid_t)pidv != getpid())
		return 0;

	e = getenv("LISTEN_FDS");
	if (!rc_parse_act_meta(e, &nfds))
		return 0;

	n = nfds;
	if (n <= 0)
		return 0;
	if (n > RC_LISTEN_FDS_MAX)
		n = RC_LISTEN_FDS_MAX;
	/*
	 * SA-02: close-on-exec is mandatory for an fd we may hand out.  A
	 * slot whose flags cannot be read (not an open fd) or set is marked
	 * used, so rc_take_listenfd*() never adopts a descriptor that an
	 * exec'd helper would inherit.  The count still reports what the
	 * manager passed.
	 */
	for (i = 0; i < n; i++) {
		int fd = RC_LISTEN_FDS_START + i;
		int fl = fcntl(fd, F_GETFD);

		if (fl < 0 || fcntl(fd, F_SETFD, fl | FD_CLOEXEC) < 0)
			used |= 1u << i;
	}
	nlisten = n;
	return nlisten;
}

/* SA-03: a stream socket must already be listening */
static int
listening_ok(int fd, int socktype)
{
#ifdef SO_ACCEPTCONN
	int on = 0;
	socklen_t l = sizeof(on);

	if (socktype != SOCK_STREAM && socktype != SOCK_SEQPACKET)
		return 1;
	if (getsockopt(fd, SOL_SOCKET, SO_ACCEPTCONN, &on, &l) < 0)
		return 0;
	return on != 0;
#else
	(void)fd; (void)socktype;
	return 1;
#endif
}

static int
sa_port(const struct sockaddr_storage *ss)
{
	if (ss->ss_family == AF_INET)
		return ntohs(((const struct sockaddr_in *)ss)->sin_port);
#ifdef AF_INET6
	if (ss->ss_family == AF_INET6)
		return ntohs(((const struct sockaddr_in6 *)ss)->sin6_port);
#endif
	return -1;
}

/* 2 = same address, 1 = socket bound to the wildcard, 0 = other address */
static int
addr_match(const struct sockaddr_storage *ss, const struct sockaddr *want)
{
	if (want->sa_family == AF_INET) {
		const struct in_addr *a =
		    &((const struct sockaddr_in *)ss)->sin_addr;
		const struct in_addr *w =
		    &((const struct sockaddr_in *)want)->sin_addr;

		if (a->s_addr == w->s_addr)
			return 2;
		return a->s_addr == htonl(INADDR_ANY) ? 1 : 0;
	}
#ifdef AF_INET6
	if (want->sa_family == AF_INET6) {
		const struct sockaddr_in6 *a = (const struct sockaddr_in6 *)ss;
		const struct sockaddr_in6 *w =
		    (const struct sockaddr_in6 *)want;

		if (memcmp(&a->sin6_addr, &w->sin6_addr,
		    sizeof(a->sin6_addr)) == 0 &&
		    (a->sin6_scope_id == 0 || w->sin6_scope_id == 0 ||
		     a->sin6_scope_id == w->sin6_scope_id))
			return 2;
		return IN6_IS_ADDR_UNSPECIFIED(&a->sin6_addr) ? 1 : 0;
	}
#endif
	if (want->sa_family == AF_UNIX) {
		const struct sockaddr_un *a = (const struct sockaddr_un *)ss;
		const struct sockaddr_un *w = (const struct sockaddr_un *)want;

		return strncmp(a->sun_path, w->sun_path,
		    sizeof(a->sun_path)) == 0 ? 2 : 1;
	}
	return 0;
}

/*
 * Scan the unused activation fds.  want == NULL: the original first match
 * on type, optional family and optional port.  want != NULL: same type,
 * family and (for inet) port as want; the best address match wins (exact
 * address, else a wildcard-bound socket; a socket bound to a different
 * specific address is never taken).  AF_UNIX prefers the same path but
 * falls back to any listening unix socket of the type (the unit and the
 * config may spell the run directory differently, /run vs /var/run).
 *
 * SA-05: -1 with errno ENOENT means "none suitable" (no activation, or
 * only nonmatching / unusable fds); a failed descriptor query only
 * disqualifies that fd and never leaks its errno to the caller.
 */
static int
take(int family, int socktype, int port_host, const struct sockaddr *want)
{
	int i, n, fd, stype, best = -1, bestq = 0, saved = errno;
	socklen_t slen;
	struct sockaddr_storage ss;

	n = rc_listenfds();
	for (i = 0; i < n; i++) {
		int q;

		if (used & (1u << i))
			continue;
		fd = RC_LISTEN_FDS_START + i;
		slen = sizeof(stype);
		if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &stype, &slen) < 0)
			continue;
		if (stype != socktype)
			continue;
		slen = sizeof(ss);
		memset(&ss, 0, sizeof(ss));
		if (getsockname(fd, (struct sockaddr *)&ss, &slen) < 0)
			continue;
		if (family && ss.ss_family != family)
			continue;
		if (port_host != 0 && sa_port(&ss) != port_host)
			continue;
		if (!listening_ok(fd, socktype))
			continue;
		if (want == NULL) {
			best = i;
			break;
		}
		q = addr_match(&ss, want);
		if (q > bestq) {
			best = i;
			bestq = q;
			if (q == 2)
				break;
		}
	}
	if (best < 0) {
		errno = ENOENT;
		return -1;
	}
	errno = saved;
	used |= 1u << best;
	return RC_LISTEN_FDS_START + best;
}

int
rc_take_listenfd(int family, int socktype, int port_host)
{
	return take(family, socktype, port_host, NULL);
}

int
rc_take_listenfd_addr(const struct sockaddr *want, int socktype)
{
	int port = 0;

	if (want == NULL) {
		errno = EINVAL;
		return -1;
	}
	if (want->sa_family == AF_INET)
		port = ntohs(((const struct sockaddr_in *)want)->sin_port);
#ifdef AF_INET6
	else if (want->sa_family == AF_INET6)
		port = ntohs(((const struct sockaddr_in6 *)want)->sin6_port);
#endif
	else if (want->sa_family != AF_UNIX) {
		errno = EAFNOSUPPORT;
		return -1;
	}
	return take(want->sa_family, socktype, port, want);
}
