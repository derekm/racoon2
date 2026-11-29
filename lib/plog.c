/* $Id: plog.c,v 1.16 2008/02/06 05:49:40 mk Exp $ */
/*
 * Copyright (C) 2003 WIDE Project.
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

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <sys/types.h>
#include <sys/param.h>

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <time.h>
#ifdef HAVE_STDARG_H
#include <stdarg.h>
#else
#include <varargs.h>
#endif
#if TIME_WITH_SYS_TIME
# include <sys/time.h>
# include <time.h>
#else
# if HAVE_SYS_TIME_H
#  include <sys/time.h>
# else
#  include <time.h>
# endif
#endif
#include <ctype.h>
#include <err.h>
#include <inttypes.h>
#include <stdint.h>

#include "racoon.h"

/*
 * HERMES_LOGGING LG-02: crypto/EAP worker threads log (dh.c error paths
 * and IF_TRACE plogdump, ikev2_radius_exchange), so nothing on the plog
 * path may use the process-global, unlocked rbuf scratch ring: a worker's
 * rbuf_getvb() frees a slot the main loop may still be formatting into.
 * Location strings, message bodies and hex dumps live in per-thread
 * storage instead.  The pointer plog()/plogv()/plogdump() return (no
 * caller uses it) stays valid until the next log call on the same thread;
 * for plogdump() it is the rendering truncated to PLOG_MSGLEN (the full
 * dump goes to the sinks from a heap buffer freed before returning, so a
 * worker thread exiting leaks nothing).
 */
#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L && \
    !defined(__STDC_NO_THREADS__)
#define PLOG_TLS _Thread_local
#else
#define PLOG_TLS __thread
#endif
#define PLOG_MSGLEN	1024	/* >= the largest rbuf lbuf any daemon used */
#define PLOG_LOCLEN	256
#define PLOG_LOCNUM	4	/* PLOGLOC may be evaluated in nested calls */
static PLOG_TLS char plog_msgbuf[PLOG_MSGLEN];
static PLOG_TLS char plog_locbuf[PLOG_LOCNUM][PLOG_LOCLEN];
static PLOG_TLS unsigned plog_locidx;

static char *progname = NULL;
static int default_logmode = RCT_LOGMODE_NORMAL;
static const char *default_logfile = NULL;
static int do_output = 0;
static int output_stdout = 0;

#define PLOG_TRUNC_MARK	"...[truncated]\n"

static char *plog_getheader (int, const char *);
static int plog_fprint (const char *, const char *, ...);
static void plog_output (int, struct rc_log *, const char *);

static struct plogtags {
	int tag;
	const char *name;
	int priority;	/* syslog(3) priority */
} ptab[] = {
	{ PLOG_INFO,		"INFO",			LOG_INFO, },
	{ PLOG_PROTOERR,	"PROTO_ERR",		LOG_ERR, },
	{ PLOG_PROTOWARN,	"PROTO_WARN",		LOG_WARNING, },
	{ PLOG_INTERR,		"INTERNAL_ERR",		LOG_ERR, },
	{ PLOG_INTWARN,		"INTERNAL_WARN",	LOG_WARNING, },
	{ PLOG_DEBUG,		"DEBUG",		LOG_DEBUG, },
	{ PLOG_CRITICAL,	"CRITICAL",		LOG_CRIT, },
};

static char *
plog_getheader(int tag, const char *location)
{
	size_t n;
	const char *name;
	size_t tlen, reslen, len;
	char *buf, *p;

	name = "INTERNAL_WARN";	/* XXX */
	for (n = 0; n < ARRAYLEN(ptab); n++) {
		if (tag == ptab[n].tag) {
			name = ptab[n].name;
			break;
		}
	}

	/* "[%s]: %s: " */
	/* LG-01: size from the selected name; for an unknown tag n is
	 * ARRAYLEN(ptab) and ptab[n] is past the end of the table */
	tlen = strlen(name) + 4 + strlen(location) + 2 + 1;
	if ((buf = rc_malloc(tlen)) == NULL)
		return NULL;
	p = buf;
	reslen = tlen;

	len = snprintf(p, reslen, "[%s]: %s: ", name, location);
	if (len >= reslen) {
		rc_free(buf);
		return NULL;;
	}
	p += len;
	reslen -= len;

	return buf;
}

int
plog_need_logging(int tag, struct rc_log *plg)
{
	rc_type base;

	if (plg != 0)
		base = plg->logmode;
	else
		base = default_logmode;
	/* the all of them allways need printing in debugging */
	if (base == RCT_LOGMODE_DEBUG)
		return 1;
	/* the debug message does not need printingg in normal */
	if (base == RCT_LOGMODE_NORMAL && tag == PLOG_DEBUG)
		return 0;

	return 1;
}

/*
 * LG-05: a file sink reports open, write and close failures (-1, errno
 * from the failing call) so plog_output() can fall back without
 * recursing into plog().
 */
static int
plog_fprint(const char *fname, const char *fmt, ...)
{
	va_list ap;
	FILE *fp;
	int r, e;

	fp = fopen(fname, "a");
	if (fp == NULL)
		return -1;
	va_start(ap, fmt);
	r = vfprintf(fp, fmt, ap);
	va_end(ap);
	e = errno;
	if (fclose(fp) != 0)
		return -1;
	if (r < 0) {
		errno = e;
		return -1;
	}
	return 0;
}

static void
plog_syslog(int tag, const char *msg)
{
	int pri = LOG_NOTICE;
	size_t i;

	for (i = 0; i < ARRAYLEN(ptab); i++) {
		if (tag == ptab[i].tag) {
			pri = ptab[i].priority;
			break;
		}
	}
	openlog(progname ? progname : "", LOG_NDELAY, LOG_DAEMON);
	syslog(pri, "%s", msg);
	closelog();
}

/*
 * LG-05: a file sink that fails is reported once per failure episode,
 * directly to syslog (never through plog(), so no recursion), and the
 * record itself goes to syslog unless stdout already carried it.
 * The episode ends at the next successful write to that sink.
 */
static PLOG_TLS int plog_sink_failed[2];
static PLOG_TLS unsigned plog_sink_gen;
static unsigned plog_mode_gen;		/* bumped by plog_setmode() */

static void
plog_file_sink(int which, const char *fname, int tag, const char *ts,
    const char *msg)
{
	int e;

	if (plog_sink_gen != plog_mode_gen) {	/* new configuration */
		plog_sink_gen = plog_mode_gen;
		plog_sink_failed[0] = plog_sink_failed[1] = 0;
	}
	if (plog_fprint(fname, "%s %s", ts, msg) == 0) {
		plog_sink_failed[which] = 0;
		return;
	}
	e = errno;
	if (!plog_sink_failed[which]) {
		plog_sink_failed[which] = 1;
		openlog(progname ? progname : "", LOG_NDELAY, LOG_DAEMON);
		syslog(LOG_ERR, "log file %s: %s; records go to %s until it recovers",
		    fname, strerror(e), output_stdout ? "stdout" : "syslog");
		closelog();
	}
	if (!output_stdout)
		plog_syslog(tag, msg);
}

static void
plog_output(int tag, struct rc_log *plg, const char *msg)
{
	char timestamp[20];	/* "%Y-%m-%d %T" */
	struct tm tm, *tm_p;
	time_t t;
	int found, pri;
	size_t i;

	t = time(NULL);
#ifdef HAVE_LOCALTIME_R
	/* Worker threads (crypto/EAP jobs) and the main loop both log;
	 * localtime() returns a process-wide static struct and races.
	 * localtime_r fills the caller's stack tm instead. */
	tm_p = localtime_r(&t, &tm) == NULL ? NULL : &tm;
#else
	/* No localtime_r: copy off the static result so this function
	 * never formats the shared buffer (still races if another
	 * thread is mid-localtime(); enable HAVE_LOCALTIME_R to be safe). */
	tm_p = localtime(&t);
	if (tm_p) {
		tm = *tm_p;
		tm_p = &tm;
	}
#endif
	if (tm_p == NULL ||
	    strftime(timestamp, sizeof(timestamp), "%Y-%m-%d %T",
		     tm_p) == 0)
		timestamp[0] = '\0';

	if (output_stdout) {
		fprintf(stdout, "%s %s", timestamp, msg);
		/* stdout is a socket under systemd (not a tty), so
		 * glibc full-buffers it and journal lines would land
		 * in delayed batches with stale event times. */
		fflush(stdout);
	}

	/*
	 * LG-06: per-log and default files are independent sinks; when they
	 * name the same path (same string) the record is written once.
	 * Different spellings of one file are not detected.
	 */
	if (plg && plg->logfile &&
	    !(default_logfile && strcmp(plg->logfile->v, default_logfile) == 0))
		plog_file_sink(0, plg->logfile->v, tag, timestamp, msg);

	/* toggle printing to either log_fname or syslog(),
	 * but skip the syslog() fallback when stdout is the active
	 * sink: running foreground under systemd, stdout is captured
	 * by journald and a syslog() copy would duplicate every line */
	if (default_logfile)
		plog_file_sink(1, default_logfile, tag, timestamp, msg);
	else if (!output_stdout)
		plog_syslog(tag, msg);
}

char *
plog(int tag, const char *location, struct rc_log *plg, const char *fmt, ...)
{
	va_list ap;
	char *msg;

	if (!plog_need_logging(tag, plg))
		return NULL;

	va_start(ap, fmt);
	msg = plogv(tag, location, plg, fmt, ap);
	va_end(ap);

	return msg;
}

char *
plogv(int tag, const char *location, struct rc_log *plg,
    const char *fmt, va_list ap)
{
	char *header;
	size_t hlen;
	char *buf = plog_msgbuf;	/* per-thread (LG-02) */
	const size_t buflen = sizeof(plog_msgbuf);
	int saved_errno = errno;	/* LG-05: callers log, then test errno */

	if (!plog_need_logging(tag, plg))
		return NULL;

	if ((header = plog_getheader(tag, location)) == NULL) {
		errno = saved_errno;
		return NULL;
	}
	hlen = snprintf(buf, buflen, "%s", header);
	rc_free(header);
	if (hlen >= buflen) {
		errno = saved_errno;
		return NULL;
	}
#ifdef BROKEN_PRINTF
	{
		char *p;
		static PLOG_TLS char fbuf[PLOG_MSGLEN];
		strlcpy(fbuf, fmt, sizeof(fbuf));
		fmt = fbuf;
		while ((p = strstr(fmt, "%z")) != NULL)
			p[1] = 'l';
	}
#endif
	/*
	 * LG-05: an over-long body is truncated to the buffer; the record
	 * then ends in PLOG_TRUNC_MARK so it is visibly incomplete and the
	 * line still terminates.
	 */
	{
		int n = vsnprintf(buf + hlen, buflen - hlen, fmt, ap);

		if (n >= 0 && (size_t)n >= buflen - hlen &&
		    buflen - hlen > sizeof(PLOG_TRUNC_MARK))
			memcpy(buf + buflen - sizeof(PLOG_TRUNC_MARK),
			    PLOG_TRUNC_MARK, sizeof(PLOG_TRUNC_MARK));
	}

	if (do_output)
		plog_output(tag, plg, buf);

	errno = saved_errno;
	return buf;
}

char *
plogdump(int tag, const char *location, struct rc_log *plg,
    const void *data, size_t datalen)
{
	char *header;
	caddr_t data_buf;
	size_t i, j, data_buflen, outlen;
	size_t reslen, len;
	char *p, *out;

	if (!plog_need_logging(tag, plg))
		return NULL;

	/*
	 * 2 words a bytes + 1 space each 4 bytes +
	 *     1 newline each 32 bytes + 2 newline + '\0'
	 * LG-03: reject a length whose size arithmetic would wrap (< 3x).
	 */
	if (datalen > (SIZE_MAX - 3) / 3)
		return NULL;
	data_buflen = (datalen * 2) + (datalen / 4) + (datalen / 32) + 3;

	if ((header = plog_getheader(tag, location)) == NULL)
		return NULL;
	if ((data_buf = rc_malloc(data_buflen)) == NULL) {
		rc_free(header);	/* LG-03: was leaked */
		return NULL;
	}
	i = 0;
	j = 0;
	while (j < datalen) {
		if (j % 32 == 0)
			data_buf[i++] = '\n';
		else
		if (j % 4 == 0)
			data_buf[i++] = ' ';
		snprintf(&data_buf[i], data_buflen - i, "%02x",
			((const unsigned char *)data)[j] & 0xff);
		i += 2;
		j++;
	}
	if (data_buflen - i >= 2) {
		data_buf[i++] = '\n';
		data_buf[i] = '\0';
	}

	/* LG-02: a heap buffer owned by this thread, not an rbuf slot */
	outlen = strlen(header) + data_buflen + 1;
	if ((out = rc_malloc(outlen)) == NULL) {
		rc_free(data_buf);
		rc_free(header);
		return NULL;
	}
	p = out;
	reslen = outlen;
	len = snprintf(p, reslen, "%s", header);
	rc_free(header);
	if (len >= reslen) {
		rc_free(data_buf);
		rc_free(out);
		return NULL;
	}
	p += len;
	reslen -= len;
	len = snprintf(p, reslen, "%s", data_buf);
	rc_free(data_buf);
	if (len >= reslen) {
		rc_free(out);
		return NULL;
	}

	if (do_output) {
		int e = errno;	/* LG-05 */

		plog_output(tag, plg, out);
		errno = e;
	}
	snprintf(plog_msgbuf, sizeof(plog_msgbuf), "%s", out);
	rc_free(out);

	return plog_msgbuf;
}

void
plog_setmode(int logmode, const char *logfile, const char *pname,
    int need_output, int f_stdout)
{
	const char *p;

	default_logmode = logmode;
	plog_mode_gen++;

	if (logfile)
		default_logfile = logfile;

	if (progname != NULL)
		rc_free(progname);
	progname = NULL;
	if (pname) {
		p = strrchr(pname, '/');
		if (p)
			p++;
		else
			p = pname;
		progname = strdup(p);
	} else
		progname = strdup("");

	if (need_output)
		do_output = 1;
	else
		do_output = 0;

	/*
	 * stdout is a sink of its own (foreground / journald capture).
	 * Assign, never increment: main.c calls plog_setmode() twice
	 * (once before config parse, once after) and incremental
	 * semantics left stdout on forever, spraying every line to
	 * both stdout and syslog() and doubling the journal.
	 */
	output_stdout = f_stdout ? 1 : 0;
}

void
plog_clean(void)
{
	/* LG-04: reset, so a later plog_setmode()/plog_clean() cannot free
	 * the same pointer again */
	if (progname != NULL)
		rc_free(progname);
	progname = NULL;
	default_logfile = NULL;	/* borrowed; a later setmode starts clean */
	output_stdout = 0;
}

const char *
plog_location(const char *file, int line, const char *func)
{
	char *buf;
	const char *f;

	/* LG-02: per-thread ring, never the shared rbuf scratch */
	buf = plog_locbuf[plog_locidx++ % PLOG_LOCNUM];

	f = strrchr(file, '/');
	if (f)
		f++;
	else
		f = file;

	if (func)
		snprintf(buf, PLOG_LOCLEN, "%s:%d:%s()", f, line, func);
	else
		snprintf(buf, PLOG_LOCLEN, "%s:%d", f, line);

	return buf;
}
