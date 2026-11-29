/* $Id: if_spmd.c,v 1.32 2008/03/27 10:05:42 fukumoto Exp $ */
/*
 * Copyright (C) 2003, 2004 WIDE Project.
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the project nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE PROJECT AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE PROJECT OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

/*
 * XXX how to tell the caller when an critical errors (e.g. ENOMEM)
 * occur.
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <sys/types.h>
#include <sys/queue.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/time.h>

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>

#include "racoon.h"
#include "safefile.h"
#include "rc_openssl.h"


#define CRLF_STR		"\r\n"
#define MARK_REP_CONTINUE	'-'
#define MARK_REP_END		' '

#define SPMIF_SLID_MAX		255	/* CE-01: selector token bytes */
#define SPMIF_LOGIN_TIMEOUT	30	/* LC-02: seconds, connect + login */


struct spmif_handle {
#if 0
	char sendbuf[1024];
	size_t nsend;
#endif
	struct linereader *lr;

	/* job queue; I'd like to use STAILQ */
	struct spmif_job *job_head;
	struct spmif_job **job_tailp;

	/*
	 * HERMES_SPMD_LIFECYCLE LF-02/LF-04: one session at a time.  "active"
	 * and "fd" name the only descriptor this state belongs to; "gen"
	 * changes on every init/clean so a callback that tears the session
	 * down is detected by the handler that invoked it (RP-03).
	 */
	int active;
	int fd;
	unsigned int gen;
};

struct spmif_job {
	enum job_type {
		JOB_CANCELED, JOB_POLICY_ADD, JOB_POLICY_DELETE,
		JOB_FQDN_QUERY, JOB_SLID, JOB_MIGRATE
	} type;
	union {
		int (*generic)(void);
		int (*policy_add)(void *, int);
		int (*policy_delete)(void *, int);
		int (*fqdn_query)(void *, const char *);
		int (*slid)(void *, const char *);
		int (*migrate)(void *, int);
	} callback;
	void *tag;

	int fd;
	/*
	 * CE-04: MIGRATE is the longest command: "MIGRATE" + a selector
	 * token of at most SPMIF_SLID_MAX bytes + four numeric addresses of
	 * at most NI_MAXHOST bytes each (scoped IPv6 included) + CRLF.
	 * Anything longer is refused, never truncated.
	 */
	char buf[8 + SPMIF_SLID_MAX + 4 * (NI_MAXHOST + 1) + 3];

	/* job queue */
	struct spmif_job *next;
};

#ifdef ENABLE_DEBUG
static int open_spmif_fqdn(const char *host, int port);
static int open_spmif_sa(struct sockaddr *sa);
#endif
static int open_spmif_local(const char *path);
static int login_spmif(int fd);
static int set_cloexec(int fd);
static int set_io_timeout(int fd, int seconds);
static int spmif_socket(int family, int proto, const char *what);
static void parserep_policy_add(struct spmif_job *job, char **lines, int nline);
static void parserep_policy_delete(struct spmif_job *job, char **lines, int nline);
static void parserep_fqdn_query(struct spmif_job *job, char **lines, int nline);
static void parserep_slid(struct spmif_job *job, char **lines, int nline);
static int reply_status(char **lines, int nline);
static char *reply_payload(char *line);
static void parserep_migrate(struct spmif_job *job, char **lines, int nline);
static ssize_t read_spmif(struct linereader *lr, int fd);
static ssize_t reply_complete(struct linereader *lr);
static size_t login_read(struct linereader *lr, int fd);
static ssize_t write_all(int fd, const char *buf, size_t len);

static void job_initqueue(struct spmif_handle *h);
static int post_policy(enum job_type, int, int (*)(void *, int), void *,
    rc_vchar_t *, long, rc_type, struct rc_addrlist *, struct rc_addrlist *,
    struct sockaddr *, struct sockaddr *);
static struct spmif_job *job_new(enum job_type type);
static int job_post(struct spmif_handle *h, struct spmif_job *job);
static void job_next(struct spmif_handle *h);
static void job_put(struct spmif_handle *h, struct spmif_job *job);
static struct spmif_job *job_get(struct spmif_handle *h);
static int job_cancel(struct spmif_handle *h, void *tag);
static void job_settle_failed(struct spmif_job *job);
static int session_ok(int fd);
static int slid_token(const rc_vchar_t *slid, char *out, size_t outlen);
static int addr_token(const struct sockaddr *sa, char *out, size_t outlen);

static struct spmif_handle spmifh;

struct linereader {
	char buf[1024];
	char *lines[10];	/* parsed lines */
	size_t nline;
	char *next;		/* next read point */
	char *bol;		/* beginning of unparsed line */

	char *id_string;
};

#define LR_WOULDBLOCK	2	/* lr_read: no data yet, state kept */

static struct linereader *lr_init(const char *name);
static void lr_free(struct linereader *lr);
static int lr_read(struct linereader *lr, int fd);
static int find_line(struct linereader *lr);
static char *search_crlf(char *ptr, char *limit);
static void lr_consume(struct linereader *lr, size_t nline);


/*
 * connect to spmd and do some initializations
 */

/* return spmd I/F socket descriptor or -1 */
int
spmif_init(void)
{
	struct rc_addrlist *addrlist, *addr;
	int fd;

	/* LF-02: never overwrite a live session's queue or reader */
	if (spmifh.active) {
		plog(PLOG_INTERR, PLOGLOC, NULL,
		    "spmd I/F already initialized (fd %d)\n", spmifh.fd);
		return -1;
	}

	/*
	 * Unfortunately, we currently can't distinguish 'no
	 * spmd interface', 'empty spmd interface', and 'error',
	 * so can't fallback to localhost:RCN_DEFAULT_PORTSTR.
	 */
	if (rcf_get_spmd_interfaces(&addrlist) == -1) {
		plog(PLOG_INTWARN, PLOGLOC, NULL,
		    "rcf_get_spmd_interfaces failed\n");
		return -1;
	}

	fd = -1;
	for (addr = addrlist; addr != NULL; addr = addr->next) {
		switch (addr->type) {
#ifdef ENABLE_DEBUG
		case RCT_ADDR_FQDN:
			plog(PLOG_INTWARN, PLOGLOC, NULL,
			    "spmd I/F of type TCP is for debugging; "
			    "don't use it in a real environment\n");
			fd = open_spmif_fqdn(rc_vmem2str(addr->a.vstr),
			    addr->port);
			break;
		case RCT_ADDR_INET:
			plog(PLOG_INTWARN, PLOGLOC, NULL,
			    "spmd I/F of type TCP is for debugging; "
			    "don't use it in a real environment\n");
			fd = open_spmif_sa(addr->a.ipaddr);
			break;
#endif
		case RCT_ADDR_FILE:
			{
				const char *path = rc_vmem2str(addr->a.vstr);
				/* strlen(path) inside open_spmif_local cannot take NULL;
				 * treat scratch OOM as no usable interface (RB-03). */
				fd = (path != NULL) ? open_spmif_local(path) : -1;
			}
			break;
		default:
			plog(PLOG_INTWARN, PLOGLOC, NULL,
			    "%s in interface spmd is not supported\n",
			    rct2str(addr->type));
			break;
		}
		if (fd != -1)
			break;
	}
	if (addrlist != NULL)
		rcs_free_addrlist(addrlist);
#if 0
	else
		fd = open_spmif_fqdn("localhost", 0);		/* fallback */
#endif

	if (fd == -1) {
		plog(PLOG_INTERR, PLOGLOC, NULL, "no available spmd I/F\n");
		return -1;
	}

	/*
	 * initialize internal state
	 */
	job_initqueue(&spmifh);
	if ((spmifh.lr = lr_init("spmd I/F")) == NULL) {
		close(fd);
		return -1;
	}

	/*
	 * authenticate
	 */
	if (login_spmif(fd) != 0 || set_io_timeout(fd, 0) != 0) {
		lr_free(spmifh.lr);
		spmifh.lr = NULL;	/* HERMES_SPMD_LIFECYCLE LF-01 */
		close(fd);
		return -1;
	}

	spmifh.active = 1;
	spmifh.fd = fd;
	spmifh.gen++;
	return fd;
}

/*
 * LC-01: the spmd I/F is a privileged control channel; hook scripts that
 * iked/kinkd exec must not inherit it.  LC-02: bound connect and login
 * with a send/receive timeout (cleared again once logged in).
 */
static int
set_cloexec(int fd)
{
	int fl = fcntl(fd, F_GETFD);

	if (fl == -1 || fcntl(fd, F_SETFD, fl | FD_CLOEXEC) == -1)
		return -1;
	return 0;
}

static int
set_io_timeout(int fd, int seconds)
{
	struct timeval tv;

	tv.tv_sec = seconds;
	tv.tv_usec = 0;
	if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) == -1 ||
	    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) == -1) {
		plog(PLOG_INTWARN, PLOGLOC, NULL,
		    "spmd I/F: setsockopt timeout: %s\n", strerror(errno));
		return -1;
	}
	return 0;
}

/* create a stream socket that is close-on-exec and has the login budget */
static int
spmif_socket(int family, int proto, const char *what)
{
	int fd, e;

	if ((fd = socket(family, SOCK_STREAM, proto)) == -1) {
		plog(PLOG_INTWARN, PLOGLOC, NULL,
		    "socket: %s: %s\n", what, strerror(errno));
		return -1;
	}
	if (set_cloexec(fd) != 0 ||
	    set_io_timeout(fd, SPMIF_LOGIN_TIMEOUT) != 0) {
		e = errno;
		plog(PLOG_INTWARN, PLOGLOC, NULL,
		    "spmd I/F socket setup: %s: %s\n", what, strerror(e));
		close(fd);
		errno = e;
		return -1;
	}
	return fd;
}

#ifdef ENABLE_DEBUG
static int
open_spmif_fqdn(const char *host, int port)
{
	struct addrinfo hints, *res0, *res;
	int fd, gaierrno;
	const char *cause;
	char portstr[16];

	(void)snprintf(portstr, sizeof(portstr), "%d",
	    port != 0 ? port : RC_PORT_SPMD);

	memset(&hints, 0, sizeof(hints));
	hints.ai_family = PF_UNSPEC;
	hints.ai_socktype = SOCK_STREAM;
	if ((gaierrno = getaddrinfo(host, portstr, &hints, &res0)) != 0) {
		plog(PLOG_INTWARN, PLOGLOC, NULL,
		    "getaddrinfo: %s\n", gai_strerror(gaierrno));
		return -1;
	}
	fd = -1;
	cause = NULL;
	for (res = res0; res != NULL; res = res->ai_next) {
		fd = spmif_socket(res->ai_family, res->ai_protocol, host);
		if (fd == -1) {
			cause = "socket";
			continue;
		}
		if (connect(fd, res->ai_addr, res->ai_addrlen) == -1) {
			cause = "connect";
			close(fd);
			fd = -1;
			continue;
		}
		/* success */
		break;
	}
	if (fd == -1) {
		plog(PLOG_INTWARN, PLOGLOC, NULL,
		    "%s: %s\n", cause, strerror(errno));
		freeaddrinfo(res0);
		return -1;
	}
	freeaddrinfo(res0);
	return fd;
}

static int
open_spmif_sa(struct sockaddr *sa)
{
	int fd;

	if ((fd = spmif_socket(sa->sa_family, 0, "spmd I/F")) == -1)
		return -1;
	if (connect(fd, sa, SA_LEN(sa)) == -1) {
		close(fd);
		plog(PLOG_INTWARN, PLOGLOC, NULL,
		    "connect: %s\n", strerror(errno));
		return -1;
	}
	return fd;
}
#endif

static int
open_spmif_local(const char *path)
{
	struct sockaddr_un su;
	int fd, e;

	if ((fd = spmif_socket(PF_UNIX, 0, path)) == -1)
		return -1;

#ifndef SUN_LEN
#define SUN_LEN(su) ((su)->sun_path - (char *)(su) + strlen((su)->sun_path))
#endif
	memset(&su, 0, sizeof(su));
	su.sun_family = AF_UNIX;
	if (strlen(path) >= sizeof(su.sun_path)) {
		plog(PLOG_INTWARN, PLOGLOC, NULL,
		    "%s: path is too long for sockaddr_un\n", path);
		close(fd);
		return -1;
	}
	strcpy(su.sun_path, path);
#ifdef HAVE_SA_LEN
	su.sun_len = (unsigned char)SUN_LEN(&su);
#endif

	if (connect(fd, (void *)&su, (socklen_t)SUN_LEN(&su)) == -1) {
		e = errno;	/* LC-04: report and keep the connect errno */
		plog(PLOG_INTWARN, PLOGLOC, NULL,
		    "connect: %s: %s\n", path, strerror(e));
		close(fd);
		errno = e;
		return -1;
	}
	return fd;
}

/*
 * LC-02/LR-03: during login the socket has SO_RCVTIMEO; a timeout
 * (would-block) is a login failure, never a busy retry.
 */
static size_t
login_read(struct linereader *lr, int fd)
{
	ssize_t n;
	int r;

	for (;;) {
		if ((n = reply_complete(lr)) > 0)
			return (size_t)n;
		if ((r = lr_read(lr, fd)) != 0) {
			if (r == LR_WOULDBLOCK)
				plog(PLOG_INTERR, PLOGLOC, NULL,
				    "spmd I/F: no reply within %d seconds\n",
				    SPMIF_LOGIN_TIMEOUT);
			return (size_t)-1;
		}
	}
}

static int
login_spmif(int fd)
{
	ssize_t ret;
	struct linereader *lr;
	int error;
	struct spmd_cid cid;
	char cmd[200];
	rc_vchar_t *vpasswd;
	size_t i;
	char *dp;
	size_t plen, cmdlen, nline;

	error = -1;
	memset(&cid, 0, sizeof(cid));
	vpasswd = NULL;

	lr = spmifh.lr;

	/* receive initial greeting */
	if ((nline = login_read(lr, fd)) == (size_t)-1)
		goto fail;
	/* LR-01: the challenge follows "220 "; a bare "220" has none and
	 * lines[0] + 4 would point past the line's terminating NUL */
	if (strncmp(lr->lines[0], "220 ", 4) != 0) {
		plog(PLOG_INTERR, PLOGLOC, NULL,
		    "spmd I/F connection failed: %s\n", lr->lines[0]);
		goto fail;
	}
	plog(PLOG_DEBUG, PLOGLOC, NULL,
	    "spmd I/F connection ok: %s\n", lr->lines[0]);
	if ((cid.challenge =
	    rc_strdup(lr->lines[0] + strlen("220 "))) == NULL) {
		plog(PLOG_INTERR, PLOGLOC, NULL, "out of memory\n");
		goto fail;
	}
	lr_consume(lr, nline);

	/* get password from config */
	if (rcf_get_spmd_if_passwd(&vpasswd) == -1) {
		plog(PLOG_INTERR, PLOGLOC, NULL,
		    "could not get password for spmd interface");
		goto fail;
	}
	if (vpasswd == NULL) {
		/* review 2026-11-28: this used to print vpasswd->l/->s, i.e.
		 * dereference the NULL it had just tested (and would have
		 * logged the secret had it been set) */
		plog(PLOG_INTERR, PLOGLOC, NULL,
		    "no password configured for spmd interface\n");
		goto fail;
	}
	plen = vpasswd->l * 2 + 1;
	if ((cid.password = rc_malloc(plen)) == NULL) {
		plog(PLOG_INTERR, PLOGLOC, NULL, "out of memory\n");
		goto fail;
	}
	/* make it string */
	dp = cid.password;
	for (i = 0; i < vpasswd->l; i++) {
		snprintf(dp, plen, "%02X", ((unsigned char *)vpasswd->v)[i]);
		dp += 2;
		plen -= 2;
	}
	spmd_if_login_response(&cid);

	/* send LOGIN */
	cmdlen = snprintf(cmd, sizeof(cmd), "LOGIN %s" CRLF_STR, cid.hash);
	if (cmdlen >= sizeof(cmd)) {
		plog(PLOG_INTERR, PLOGLOC, NULL, "too long LOGIN command\n");
		goto fail;
	}
	ret = write_all(fd, cmd, cmdlen);	/* JQ-01: was a single write */
	if (ret == -1) {
		plog(PLOG_INTERR, PLOGLOC, NULL,
		    "write: %s\n", strerror(errno));
		goto fail;
	}

	/* receive reply of LOGIN */
	if ((nline = login_read(lr, fd)) == (size_t)-1)
		goto fail;
	if (strncmp(lr->lines[0], "250", 3) != 0) {
		plog(PLOG_INTERR, PLOGLOC, NULL,
		    "spmd LOGIN failed: %s\n", lr->lines[0]);
		goto fail;
	}
	plog(PLOG_DEBUG, PLOGLOC, NULL, "spmd LOGIN ok: %s\n", lr->lines[0]);
	lr_consume(lr, nline);

	error = 0;
fail:
	if (vpasswd != NULL)
		rc_vfree(vpasswd);
	if (cid.challenge != NULL)
		free(cid.challenge);
	if (cid.password != NULL)
		free(cid.password);
	if (cid.hash != NULL)
		free(cid.hash);

	return error;
}

/*
 * Tear down the session.  LF-04: only the descriptor this state owns is
 * closed; a stale or repeated clean is a logged no-op.  LF-03: every job
 * still queued is settled exactly once with a failure result (policy
 * add/delete/migrate: -1; FQDN/SLID: NULL) after the session is gone, so
 * owners never wait forever; canceled jobs get no callback.  Callbacks
 * run with the session inactive, so anything they post is refused.
 */
void
spmif_clean(int fd)
{
	struct spmif_job *job, *pending;

	if (!spmifh.active || fd != spmifh.fd) {
		if (spmifh.active || fd != -1)
			plog(PLOG_INTWARN, PLOGLOC, NULL,
			    "spmd I/F: ignoring clean of fd %d (active %d)\n",
			    fd, spmifh.active ? spmifh.fd : -1);
		return;
	}
	pending = spmifh.job_head;
	job_initqueue(&spmifh);
	lr_free(spmifh.lr);
	spmifh.lr = NULL;	/* LF-01: no stale reader for a later clean/init */
	spmifh.active = 0;
	spmifh.fd = -1;
	spmifh.gen++;
	close(fd);

	while ((job = pending) != NULL) {
		pending = job->next;
		if (job->callback.generic != NULL)
			job_settle_failed(job);
		rc_free(job);
	}
}

static void
job_settle_failed(struct spmif_job *job)
{
	switch (job->type) {
	case JOB_POLICY_ADD:
		(void)(*job->callback.policy_add)(job->tag, -1);
		break;
	case JOB_POLICY_DELETE:
		(void)(*job->callback.policy_delete)(job->tag, -1);
		break;
	case JOB_MIGRATE:
		(void)(*job->callback.migrate)(job->tag, -1);
		break;
	case JOB_FQDN_QUERY:
		(void)(*job->callback.fqdn_query)(job->tag, NULL);
		break;
	case JOB_SLID:
		(void)(*job->callback.slid)(job->tag, NULL);
		break;
	case JOB_CANCELED:
	default:
		break;
	}
}

/* LF-04: a post must name the live session's own descriptor */
static int
session_ok(int fd)
{
	if (spmifh.active && fd == spmifh.fd)
		return 1;
	plog(PLOG_INTERR, PLOGLOC, NULL,
	    "spmd I/F: no session for fd %d\n", fd);
	return 0;
}

/*
 * CE-01: a selector index is one protocol token: 1..SPMIF_SLID_MAX
 * printable non-space bytes (no CR/LF/NUL/whitespace).
 */
static int
slid_token(const rc_vchar_t *slid, char *out, size_t outlen)
{
	size_t i;

	if (slid == NULL || slid->l == 0 || slid->l > SPMIF_SLID_MAX ||
	    slid->l >= outlen)
		goto bad;
	for (i = 0; i < slid->l; i++) {
		unsigned char c = ((const unsigned char *)slid->v)[i];

		if (c > 0x7e || !isgraph(c))
			goto bad;
	}
	memcpy(out, slid->v, slid->l);
	out[slid->l] = '\0';
	return 0;
bad:
	plog(PLOG_INTERR, PLOGLOC, NULL,
	    "invalid selector index for spmd command\n");
	return -1;
}

/*
 * CE-03: format each address into caller-owned storage (no shared
 * scratch ring, so simultaneously live results cannot alias) and refuse
 * a failed conversion instead of sending a placeholder.
 */
static int
addr_token(const struct sockaddr *sa, char *out, size_t outlen)
{
	if (sa == NULL ||
	    getnameinfo(sa, (socklen_t)SA_LEN(sa), out, (socklen_t)outlen,
	    NULL, 0, NI_NUMERICHOST) != 0) {
		plog(PLOG_INTERR, PLOGLOC, NULL,
		    "invalid address for spmd command\n");
		return -1;
	}
	return 0;
}


/*
 * post messages to spmd
 */

static int __attribute__((__format__(__printf__, 3, 4)))
saprintf(char **p, char *e, const char *fmt, ...)
{
	size_t l = (size_t)(e - *p);
	int r;
	va_list ap;
	va_start(ap, fmt);
	r = vsnprintf(*p, l, fmt, ap);
	va_end(ap);
	if (r < 0 || (size_t)r >= l) {
		plog(PLOG_INTERR, PLOGLOC, NULL, "short of buffer\n");
		return -1;
	}
	*p += r;
	return 0;
}

int
spmif_post_policy_add(int fd, int (*callback)(void *, int), void *tag,
    rc_vchar_t *slid, long lifetime, rc_type samode,
    struct rc_addrlist *sp_src, struct rc_addrlist *sp_dst,
    /*struct sockaddr *sp_src, struct sockaddr *sp_dst, */
    struct sockaddr *sa_src, struct sockaddr *sa_dst)
{
	return post_policy(JOB_POLICY_ADD, fd, callback, tag, slid, lifetime,
	    samode, sp_src, sp_dst, sa_src, sa_dst);
}

int
spmif_post_policy_delete(int fd, int (*callback)(void *, int),
    void *tag, rc_vchar_t *slid, rc_type samode,
    struct rc_addrlist *sp_src, struct rc_addrlist *sp_dst,
    struct sockaddr *sa_src, struct sockaddr *sa_dst)
{
	return post_policy(JOB_POLICY_DELETE, fd, callback, tag, slid, 0,
	    samode, sp_src, sp_dst, sa_src, sa_dst);
}

/*
 * POLICY ADD <slid> <lifetime> <mode> <src>/<plen> <dst>/<plen> [<sa> <sa>]
 * POLICY DELETE <slid> <mode> <src>/<plen> <dst>/<plen> [<sa> <sa>]
 * Returns 0 once the complete command is written or queued behind the
 * in-flight one (not when spmd acknowledges it: that is the callback),
 * -1 if it was refused or could not be written; nothing is queued then.
 */
static int
post_policy(enum job_type type, int fd, int (*callback)(void *, int),
    void *tag, rc_vchar_t *slid, long lifetime, rc_type samode,
    struct rc_addrlist *sp_src, struct rc_addrlist *sp_dst,
    struct sockaddr *sa_src, struct sockaddr *sa_dst)
{
	char *bufend, *p;
	struct spmif_job *job;
	char sl[SPMIF_SLID_MAX + 1];
	char s[NI_MAXHOST], d[NI_MAXHOST], ss[NI_MAXHOST], sd[NI_MAXHOST];
	int splen, dplen, maxp;

	/*
	 * CE-02: only the two modes spmd speaks; never coerce an unknown
	 * mode to transport, and a tunnel needs both SA endpoints.
	 */
	if ((samode != RCT_IPSM_TRANSPORT && samode != RCT_IPSM_TUNNEL) ||
	    sp_src == NULL || sp_dst == NULL ||
	    sp_src->a.ipaddr == NULL || sp_dst->a.ipaddr == NULL ||
	    (samode == RCT_IPSM_TUNNEL && (sa_src == NULL || sa_dst == NULL))) {
		plog(PLOG_INTERR, PLOGLOC, NULL,
		    "invalid policy request (mode %d) for spmd\n", (int)samode);
		return -1;
	}
	if (!session_ok(fd) || slid_token(slid, sl, sizeof(sl)) != 0 ||
	    addr_token(sp_src->a.ipaddr, s, sizeof(s)) != 0 ||
	    addr_token(sp_dst->a.ipaddr, d, sizeof(d)) != 0)
		return -1;
	/* CE-02: one family, prefixes within it */
	maxp = sp_src->a.ipaddr->sa_family == AF_INET6 ? 128 : 32;
	splen = sp_src->prefixlen;
	dplen = sp_dst->prefixlen;
	if (sp_src->a.ipaddr->sa_family != sp_dst->a.ipaddr->sa_family ||
	    splen < 0 || splen > maxp || dplen < 0 || dplen > maxp ||
	    lifetime < 0) {
		plog(PLOG_INTERR, PLOGLOC, NULL,
		    "invalid selector addresses/lifetime for spmd command\n");
		return -1;
	}
	if (samode == RCT_IPSM_TUNNEL &&
	    (addr_token(sa_src, ss, sizeof(ss)) != 0 ||
	     addr_token(sa_dst, sd, sizeof(sd)) != 0))
		return -1;

	if ((job = job_new(type)) == NULL)
		return -1;
	if (type == JOB_POLICY_ADD)
		job->callback.policy_add = callback;
	else
		job->callback.policy_delete = callback;
	job->tag = tag;

	p = &job->buf[0];
	bufend = &job->buf[0] + sizeof(job->buf);

	if (type == JOB_POLICY_ADD) {
		if (saprintf(&p, bufend, "POLICY ADD %s %ld %s %s/%d %s/%d",
		    sl, lifetime,
		    samode == RCT_IPSM_TUNNEL ? "tunnel" : "transport",
		    s, splen, d, dplen))
			goto fail;
	} else {
		if (saprintf(&p, bufend, "POLICY DELETE %s %s %s/%d %s/%d",
		    sl, samode == RCT_IPSM_TUNNEL ? "tunnel" : "transport",
		    s, splen, d, dplen))
			goto fail;
	}
	if (samode == RCT_IPSM_TUNNEL) {
		if (saprintf(&p, bufend, " %s %s", ss, sd))
			goto fail;
	}
	if (saprintf(&p, bufend, CRLF_STR))
		goto fail;

	job->fd = fd;
	if (job_post(&spmifh, job) != 0)
		goto fail;
	return 0;

fail:
	rc_free(job);
	return -1;
}

int
spmif_post_fqdn_query(int fd, int (*callback)(void *, const char *),
    void *tag, struct sockaddr *sa)
{
	struct spmif_job *job;
	char addrstr[NI_MAXHOST];
	size_t used;
	int gai_errno;

	if (!session_ok(fd) || sa == NULL)
		return -1;
	if ((job = job_new(JOB_FQDN_QUERY)) == NULL)
		return -1;
	job->callback.fqdn_query = callback;
	job->tag = tag;

	if ((gai_errno = getnameinfo(sa, (socklen_t)SA_LEN(sa), addrstr,
	    (socklen_t)sizeof(addrstr), NULL, 0, NI_NUMERICHOST)) != 0) {
		plog(PLOG_INTERR, PLOGLOC, NULL,
		    "getnameinfo: %s\n", gai_strerror(gai_errno));
		goto fail;
	}
	used = snprintf(job->buf, sizeof(job->buf), "FQDN QUERY %s" CRLF_STR,
	    addrstr);
	if (used >= sizeof(job->buf)) {
		plog(PLOG_INTERR, PLOGLOC, NULL,
		    "address string is too long: %s\n", addrstr);
		goto fail;
	}

	job->fd = fd;
	if (job_post(&spmifh, job) != 0)
		goto fail;
	return 0;

fail:
	rc_free(job);
	return -1;
}

int
spmif_post_slid(int fd, int (*callback)(void *, const char *),
    void *tag, uint32_t spid)
{
	struct spmif_job *job;
	size_t used;

	if (!session_ok(fd))
		return -1;
	if ((job = job_new(JOB_SLID)) == NULL)
		return -1;
	job->callback.slid = callback;
	job->tag = tag;

	used = snprintf(job->buf, sizeof(job->buf),
	    "SLID %lu" CRLF_STR, (unsigned long)spid);
	if (used >= sizeof(job->buf)) {
		plog(PLOG_INTERR, PLOGLOC, NULL, "spid string is too long\n");
		goto fail;
	}

	job->fd = fd;
	if (job_post(&spmifh, job) != 0)
		goto fail;

	return 0;

fail:
	rc_free(job);
	return -1;
}

int
spmif_post_migrate(int fd, int (*callback)(void *, int),
    void *tag, rc_vchar_t *slid,
    struct sockaddr *sa_src, struct sockaddr *sa_dst,
    struct sockaddr *sa2_src, struct sockaddr *sa2_dst)
{
	char *bufend, *p;
	struct spmif_job *job;
	char sl[SPMIF_SLID_MAX + 1];
	char a[4][NI_MAXHOST];

	/* CE-01/CE-03: validated token, independently owned addresses */
	if (!session_ok(fd) || slid_token(slid, sl, sizeof(sl)) != 0 ||
	    addr_token(sa_src, a[0], sizeof(a[0])) != 0 ||
	    addr_token(sa_dst, a[1], sizeof(a[1])) != 0 ||
	    addr_token(sa2_src, a[2], sizeof(a[2])) != 0 ||
	    addr_token(sa2_dst, a[3], sizeof(a[3])) != 0)
		return -1;
	if ((job = job_new(JOB_MIGRATE)) == NULL)
		return -1;
	job->callback.migrate = callback;
	job->tag = tag;

	p = &job->buf[0];
	bufend = p + sizeof(job->buf);

	if (saprintf(&p, bufend, "MIGRATE %s %s %s %s %s",
		       sl, a[0], a[1], a[2], a[3]))
		goto fail;
	if (saprintf(&p, bufend, CRLF_STR))
		goto fail;

	job->fd = fd;
	if (job_post(&spmifh, job) != 0)
		goto fail;

	return 0;

fail:
	rc_free(job);
	return -1;
}

int
spmif_post_quit(int fd)
{
	const char *quit_cmd = "QUIT" CRLF_STR;
	ssize_t ret;

	/* send QUIT (CE-04: complete write, EINTR/short-write safe) */
	ret = write_all(fd, quit_cmd, strlen(quit_cmd));
	if (ret == -1) {
		plog(PLOG_INTERR, PLOGLOC, NULL,
		    "write: %s\n", strerror(errno));
		return -1;
	}
	return 0;
}

void
spmif_cancel_callback(void *tag)
{
	(void)job_cancel(&spmifh, tag);
}


/*
 * receive responses from spmd
 */

/*
 * Return -1 only when fatal.
 */
int
spmif_handler(int fd)
{
	struct spmif_job *job;
	struct linereader *lr;
	int nline, more;
	unsigned int gen;

	if (!spmifh.active || fd != spmifh.fd || spmifh.lr == NULL)
		return -1;	/* LF-04: not this session's descriptor */
	lr = spmifh.lr;

	nline = (int)read_spmif(lr, fd);
	if (nline == -1) {
		/* fatal */
		return -1;
	}
	if (nline == 0)
		return 0;

	if ((job = job_get(&spmifh)) == NULL) {
		/*
		 * RP-04: spmd sends no notifications; a reply without an
		 * in-flight job is logged and dropped.  Replies are matched
		 * positionally, so it cannot be handed to a later job.
		 */
		plog(PLOG_INTERR, PLOGLOC, NULL,
		     "reply from spmd while there is no job: %s\n",
		     lr->lines[0]);
		lr_consume(lr, (size_t)nline);
		return 0;		/* error but not fatal */
	}

	/*
	 * RP-03: the head of the queue was the in-flight command.  Whether
	 * another command is waiting to be sent is decided now: a callback
	 * posting into the then-empty queue writes its command itself
	 * (job_post), so sending the head again afterwards would duplicate
	 * it.  A callback that tears the session down (gen changes) leaves
	 * nothing here to touch.
	 */
	more = spmifh.job_head != NULL;
	gen = spmifh.gen;

	if (job->callback.generic != NULL) {
		switch (job->type) {
		case JOB_CANCELED:
			break;
		case JOB_POLICY_ADD:
			parserep_policy_add(job, lr->lines, nline);
			break;
		case JOB_POLICY_DELETE:
			parserep_policy_delete(job, lr->lines, nline);
			break;
		case JOB_FQDN_QUERY:
			parserep_fqdn_query(job, lr->lines, nline);
			break;
		case JOB_SLID:
			parserep_slid(job, lr->lines, nline);
			break;
		case JOB_MIGRATE:
			parserep_migrate(job, lr->lines, nline);
			break;
		default:
			plog(PLOG_INTERR, PLOGLOC, NULL,
			     "unexpected spmd job type %u\n", job->type);
			break;
		}
	}

	rc_free(job);
	if (spmifh.gen != gen)
		return 0;	/* torn down by the callback */
	lr_consume(lr, nline);

	if (more && spmifh.job_head != NULL)
		job_next(&spmifh);

	return 0;
}

/*
 * RP-01: a reply is complete (LR-01 framing) and every line must carry
 * the same three-digit status as its last line; returns that status or
 * -1 for a malformed/inconsistent reply (which is then a failure).
 */
static int
reply_status(char **lines, int nline)
{
	int i, code = -1;

	for (i = 0; i < nline; i++) {
		const char *l = lines[i];
		int c;

		if (strnlen(l, 3) < 3 || !isdigit((unsigned char)l[0]) ||
		    !isdigit((unsigned char)l[1]) ||
		    !isdigit((unsigned char)l[2]) ||
		    (l[3] != '\0' && l[3] != MARK_REP_CONTINUE &&
		     l[3] != MARK_REP_END))
			return -1;
		c = (l[0] - '0') * 100 + (l[1] - '0') * 10 + (l[2] - '0');
		if (code != -1 && c != code)
			return -1;
		code = c;
	}
	return code;
}

/* RP-02: payload text of "250 text"/"250-text"; NULL when there is none */
static char *
reply_payload(char *line)
{
	if (strnlen(line, 4) < 4 || line[4] == '\0')
		return NULL;
	return &line[4];
}

static void
/*ARGSUSED*/
parserep_policy_add(struct spmif_job *job, char **lines, int nline)
{
	int result, code;

	/* check status code */
	code = reply_status(lines, nline);
	if (code >= 200 && code <= 299) {
		plog(PLOG_DEBUG, PLOGLOC, NULL,
		    "POLICY ADD ok: %s\n", lines[0]);
		result = 0;
	} else {
		plog(PLOG_DEBUG, PLOGLOC, NULL,
		    "POLICY ADD failed: %s\n", lines[0]);
		result = -1;
	}

	/* return code is ignored, because nothing can be done here */
	(void)(*job->callback.policy_add)(job->tag, result);
}

static void
/*ARGSUSED*/
parserep_policy_delete(struct spmif_job *job, char **lines, int nline)
{
	int result, code;

	/* check status code */
	code = reply_status(lines, nline);
	if (code >= 200 && code <= 299) {
		plog(PLOG_DEBUG, PLOGLOC, NULL,
		    "POLICY DELETE ok: %s\n", lines[0]);
		result = 0;
	} else {
		plog(PLOG_DEBUG, PLOGLOC, NULL,
		    "POLICY DELETE failed: %s\n", lines[0]);
		result = -1;
	}

	/* return code is ignored, because nothing can be done here */
	(void)(*job->callback.policy_delete)(job->tag, result);
}

static void
parserep_fqdn_query(struct spmif_job *job, char **lines, int nline)
{
	char *fqdn;
	size_t fqdnlen;

	/* check status code */
	fqdn = NULL;
	if (reply_status(lines, nline) == 250 &&
	    (fqdn = reply_payload(lines[0])) != NULL) {
		if (nline > 1)
			plog(PLOG_INTWARN, PLOGLOC, NULL,
			    "more than 1 FQDN from spmd; extras ignored\n");
		plog(PLOG_DEBUG, PLOGLOC, NULL,
		    "FQDN QUERY ok: %s\n", lines[0]);
		fqdnlen = strlen(fqdn);
		/* strip DNS tree root (one dot); "." alone is no name.
		 * The callback borrows reader storage until it returns. */
		if (fqdnlen > 0 && fqdn[fqdnlen - 1] == '.')
			fqdn[fqdnlen - 1] = '\0';
		if (fqdn[0] == '\0')
			fqdn = NULL;
	}
	if (fqdn == NULL) {
		plog(PLOG_INTERR, PLOGLOC, NULL,
		    "FQDN QUERY failed: %s\n", lines[0]);
		fqdn = NULL;
	}

	/* return code is ignored, because nothing can be done here */
	(void)(*job->callback.fqdn_query)(job->tag, fqdn);
}

static void
parserep_slid(struct spmif_job *job, char **lines, int nline)
{
	char *slid;

	/* check status code; the callback borrows reader storage */
	slid = NULL;
	if (reply_status(lines, nline) == 250 &&
	    (slid = reply_payload(lines[0])) != NULL) {
		if (nline > 1)
			plog(PLOG_INTWARN, PLOGLOC, NULL,
			    "more than 1 selector index from spmd; "
			    "extras ignored\n");

		plog(PLOG_DEBUG, PLOGLOC, NULL, "SLID ok: %s\n", lines[0]);
	} else {
		plog(PLOG_INTERR, PLOGLOC, NULL, "SLID failed: %s\n", lines[0]);
		slid = NULL;
	}

	/* return code is ignored, because nothing can be done here */
	(void)(*job->callback.slid)(job->tag, slid);
}

static void
/*ARGSUSED*/
parserep_migrate(struct spmif_job *job, char **lines, int nline)
{
	int result, code;

	/* check status code */
	code = reply_status(lines, nline);
	if (code >= 200 && code <= 299) {
		plog(PLOG_DEBUG, PLOGLOC, NULL,
		    "MIGRATE ok: %s\n", lines[0]);
		result = 0;
	} else {
		plog(PLOG_DEBUG, PLOGLOC, NULL,
		    "MIGRATE failed: %s\n", lines[0]);
		result = -1;
	}

	/* return code is ignored, because nothing can be done here */
	(void)(*job->callback.migrate)(job->tag, result);
}

/*
 * return -1: read error
 * return  0: reply not completed (read more).
 * return  n: reply consisted n lines.
 */
/*
 * HERMES_SPMD_LINE_READER LR-01: a reply line is "NNN-text" (continued) or
 * "NNN text"/"NNN" (last).  Only a line of at least four characters whose
 * fourth is the continuation mark continues the reply; anything shorter
 * ends it (the consumer then rejects its status), and line[3] is never
 * read past the line's own terminating NUL.
 */
static int
reply_line_continues(const char *line)
{
	return strnlen(line, 4) == 4 && line[3] == MARK_REP_CONTINUE;
}

static ssize_t
reply_complete(struct linereader *lr)
{
	size_t i;

	for (i = 0; i < lr->nline; i++)
		if (!reply_line_continues(lr->lines[i]))
			return (ssize_t)(i + 1);	/* end of reply found */
	return 0;
}

static ssize_t
read_spmif(struct linereader *lr, int fd)
{
	ssize_t n;

	/*
	 * LR-02: a complete reply may already be buffered (two replies
	 * coalesced into one read); return it before blocking for more.
	 */
	int r;

	if ((n = reply_complete(lr)) > 0)
		return n;
	if ((r = lr_read(lr, fd)) == LR_WOULDBLOCK)
		return 0;			/* LR-03: nothing yet */
	if (r != 0)
		return -1;
	return reply_complete(lr);		/* 0: more lines to read */
}


static void
job_initqueue(struct spmif_handle *h)
{
	h->job_head = NULL;
	h->job_tailp = &h->job_head;
}

static struct spmif_job *
job_new(enum job_type type)
{
	static const struct spmif_job job0;
	struct spmif_job *job;

	if ((job = (struct spmif_job *)rc_malloc(sizeof(*job))) == NULL) {
		plog(PLOG_INTERR, PLOGLOC, NULL, "out of memory\n");
		return NULL;
	}
	*job = job0;
	job->type = type;
	return job;
}

/*
 * HERMES_SPMD_JOB_QUEUE JQ-01: a command is only sent when every byte is
 * written; retry short writes and EINTR, fail on anything else.
 */
static ssize_t
write_all(int fd, const char *buf, size_t len)
{
	size_t off = 0;
	ssize_t ret;

	while (off < len) {
		ret = write(fd, buf + off, len - off);
		if (ret == -1) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (ret == 0) {
			errno = EIO;
			return -1;
		}
		off += (size_t)ret;
	}
	return (ssize_t)off;
}

/*
 * JQ-02: an empty queue means nothing is in flight, so the command is
 * written now; a write failure is returned to the poster (which still
 * owns and frees the job, and gets no callback).  Otherwise it waits
 * behind the in-flight command and job_next sends it after the reply.
 */
static int
job_post(struct spmif_handle *h, struct spmif_job *job)
{
	ssize_t ret;

	if (h->job_head == NULL) {
		ret = write_all(job->fd, job->buf, strlen(job->buf));
		if (ret == -1) {
			plog(PLOG_INTERR, PLOGLOC, NULL,
			     "write: %s\n", strerror(errno));
			return -1;
		}
	}
	job_put(h, job);
	return 0;
}

/*
 * JQ-02: a failed send of the next queued command leaves it at the head;
 * the broken connection then fails the next read, and the owner tears
 * the session down (spmif_clean), which settles every queued job once.
 * The command is never resent on the same connection.
 */
static void
job_next(struct spmif_handle *h)
{
	struct spmif_job *job;
	ssize_t ret;

	job = h->job_head;
	if (job) {
		ret = write_all(job->fd, job->buf, strlen(job->buf));
		if (ret == -1) {
			plog(PLOG_INTERR, PLOGLOC, NULL,
			     "write: %s\n", strerror(errno));
		}
	}
}

static void
job_put(struct spmif_handle *h, struct spmif_job *job)
{
	job->next = NULL;
	*h->job_tailp = job;
	h->job_tailp = &job->next;
}

static struct spmif_job *
job_get(struct spmif_handle *h)
{
	struct spmif_job *job;

	if ((job = h->job_head) == NULL)
		return NULL;
	h->job_head = job->next;
	if (job->next == NULL)
		h->job_tailp = &h->job_head;
	return job;
}

/*
 * JQ-03: cancellation detaches the owner (no callback, tag dropped); the
 * command stays queued and is still sent and its reply consumed, so the
 * positional reply matching for later jobs is preserved.  It does not
 * retract an operation spmd may already have performed.
 * JQ-04: the queue is owned by the single iked/kinkd event-loop thread.
 */
static int
job_cancel(struct spmif_handle *h, void *tag)
{
	struct spmif_job *job;
	int count;

	count = 0;
	for (job = h->job_head; job != NULL; job = job->next) {
		if (job->tag == tag) {
			job->type = JOB_CANCELED;
			job->callback.generic = NULL;
			job->tag = NULL;
			count++;
		}
	}
	return count;
}


/*
 * line oriented reader
 */

static struct linereader *
lr_init(const char *name)
{
	struct linereader *lr;

	if ((lr = (struct linereader *)rc_malloc(sizeof(*lr))) == NULL) {
		plog(PLOG_INTERR, PLOGLOC, NULL, "out of memory\n");
		return NULL;
	}

	lr->nline = 0;
	lr->bol = lr->buf;
	lr->next = lr->buf;
	if ((lr->id_string = rc_strdup(name)) == NULL) {
		plog(PLOG_INTERR, PLOGLOC, NULL, "out of memory\n");
		rc_free(lr);	/* LR-04: was leaked */
		return NULL;
	}

	return lr;
}

static void
lr_free(struct linereader *lr)
{
	if (lr == NULL)		/* LF-01: clean before any reader existed */
		return;
	rc_free(lr->id_string);
	rc_free(lr);
}

static int
lr_read(struct linereader *lr, int fd)
{
	size_t remlen;
	ssize_t ret;

	remlen = lr->buf + sizeof(lr->buf) - lr->next;
	if (remlen == 0) {
		plog(PLOG_INTERR, PLOGLOC, NULL,
		    "%s read buffer exhausted\n", lr->id_string);
		return 1;
	}
	/* LR-03: EINTR is retried; would-block (non-blocking socket or
	 * SO_RCVTIMEO) keeps all buffered state and is reported apart from
	 * EOF and real errors, which are terminal for the session */
	do
		ret = read(fd, lr->next, remlen);
	while (ret == -1 && errno == EINTR);
	switch (ret) {
	case -1:
		if (errno == EAGAIN || errno == EWOULDBLOCK)
			return LR_WOULDBLOCK;
		plog(PLOG_INTERR, PLOGLOC, NULL,
		    "%s: read: %s\n", lr->id_string, strerror(errno));
		return 1;
	case 0:
		plog(PLOG_INTERR, PLOGLOC, NULL, "%s: closed\n", lr->id_string);
		return 1;
	default:
		lr->next += ret;
		return find_line(lr);
	}
	/* NOTREACHED */
}

static int
find_line(struct linereader *lr)
{
	char *crlf;

	while ((crlf = search_crlf(lr->bol, lr->next)) != NULL) {
		/* CRLF found */
		if (lr->nline >= ARRAYLEN(lr->lines)) {
			plog(PLOG_INTERR, PLOGLOC, NULL,
			    "%s: too many lines\n", lr->id_string);
			return 1;
		}
		lr->lines[lr->nline++] = lr->bol;
		*crlf = '\0';
		lr->bol = crlf + 2;
	}
	return 0;
}

static char *
search_crlf(char *ptr, char *limit)
{
	static const char *crlf = CRLF_STR;

	limit--;	/* make ptr[1] not slip off the buffer */
	for (; ptr < limit; ptr++)
		if (ptr[0] == crlf[0] && ptr[1] == crlf[1])
			return ptr;
	return NULL;
}

static void
lr_consume(struct linereader *lr, size_t nline)
{
	size_t usedlen, unusedlen;
	char *unused;
	size_t i;

	if (nline > lr->nline) {
		plog(PLOG_INTERR, PLOGLOC, NULL,
		    "%s: unexistent line is consumed\n", lr->id_string);
		nline = lr->nline;
	}

	/* calculate size */
	if (nline == lr->nline)
		unused = lr->bol;
	else
		unused = lr->lines[nline];
	usedlen = unused - lr->buf;
	unusedlen = lr->next - unused;

	/* copy buffer */
	memmove(lr->buf, unused, unusedlen);

	/* adjust */
	lr->bol -= usedlen;
	lr->next -= usedlen;
	for (i = 0; nline < lr->nline; i++, nline++)
		lr->lines[i] = lr->lines[nline] - usedlen;
	lr->nline = i;
}


int
spmd_if_login_response(struct spmd_cid *pci)
{
	unsigned char md[EVP_MAX_MD_SIZE];
	unsigned int md_len;
	size_t hash_len;
	size_t i, used;
	char *p;
	int error = -1;

	if (pci == NULL || pci->password == NULL || pci->challenge == NULL)
		return error;

	if (HMAC(SPMD_DIGEST_ALG,
		 (const unsigned char *)pci->password, strlen(pci->password),
		 (const unsigned char *)pci->challenge, strlen(pci->challenge),
		 md, &md_len) == NULL) {
		plog(PLOG_INTERR, PLOGLOC, NULL,
		    "failed to compute login HMAC\n");
		return error;
	}

	hash_len = md_len * 2 + 1;
	if ((pci->hash = malloc(hash_len)) == NULL) {
		plog(PLOG_INTERR, PLOGLOC, NULL, "out of memory\n");
		return error;
	}
	p = pci->hash;
	for (i = 0; i < md_len; i++) {
		used = snprintf(p, hash_len, "%.2X", md[i]);
		if (used >= hash_len) {
			plog(PLOG_INTERR, PLOGLOC, NULL,
			    "failed to stringify the Message Digest\n");
			goto fail;
		}
		p += used;
		hash_len -= used;
	}

	error = 0;
fail:
	if (error)
		free(pci->hash), pci->hash = NULL;
	return error;
}

