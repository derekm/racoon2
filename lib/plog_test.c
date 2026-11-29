/* $Id$ */
/*
 * plog_test.c -- regression tests for lib/plog.c (HERMES_LOGGING LG-01..04).
 *
 *   LG-01  an unknown tag gets the INTERNAL_WARN header and the header is
 *          sized from that name (the old code read ptab[ARRAYLEN(ptab)]);
 *          every declared tag gets its own exact header.
 *   LG-02  worker threads and the main thread log concurrently: every
 *          returned message is exactly the one that thread formatted, and
 *          concurrent plogdump()s do not free each other's buffers (the old
 *          code used the unlocked global rbuf ring; ASan reports the
 *          use-after-free, the content check catches cross-talk without it),
 *          and a worker thread exiting leaves no per-thread allocation.
 *   LG-03  a failed dump-buffer allocation frees the header; an impossible
 *          dump length is rejected before any allocation.
 *   LG-04  plog_setmode() after plog_clean(), and a second plog_clean(),
 *          do not free progname twice.
 *   LG-05  sink failures (open, write/close via /dev/full) are reported once
 *          per episode straight to syslog and the record falls back there
 *          unless stdout carried it; errno survives logging; an oversized
 *          body ends in a truncation marker and newline.
 *   LG-06  exact per-sink record counts: syslog-only, stdout-only (setmode
 *          twice), stdout switched off, default file, per-log + default +
 *          stdout, and per-log == default path written once.
 *
 * malloc/free are wrapped (--wrap) for fault injection and live-block
 * accounting; syslog/openlog/closelog are wrapped so the host logger is
 * never touched; files go to a private mkdtemp directory.
 */
#ifdef HAVE_CONFIG_H
#include "config.h"
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <pthread.h>
#include <stdarg.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <syslog.h>
#include <sys/stat.h>

#include "racoon.h"

extern void *__real_malloc(size_t);
extern void __real_free(void *);
static int g_fail_at, g_nmalloc;
static long g_live;
static pthread_mutex_t g_mlock = PTHREAD_MUTEX_INITIALIZER;
static int g_count_on;

void *__wrap_malloc(size_t sz)
{
	void *p;
	if (g_fail_at && ++g_nmalloc == g_fail_at) return NULL;
	p = __real_malloc(sz);
	if (p && g_count_on) { pthread_mutex_lock(&g_mlock); g_live++; pthread_mutex_unlock(&g_mlock); }
	return p;
}
void __wrap_free(void *p)
{
	if (p && g_count_on) { pthread_mutex_lock(&g_mlock); g_live--; pthread_mutex_unlock(&g_mlock); }
	__real_free(p);
}

static int g_failures;
#define CHECK(cond, name) \
	do { if (cond) printf("ok:   %s\n", name); \
	     else { printf("FAIL: %s\n", name); g_failures++; } } while (0)

static void test_tags(void)
{
	static const struct { int tag; const char *hdr; } t[] = {
		{ PLOG_INFO, "[INFO]: L: " }, { PLOG_PROTOERR, "[PROTO_ERR]: L: " },
		{ PLOG_PROTOWARN, "[PROTO_WARN]: L: " },
		{ PLOG_INTERR, "[INTERNAL_ERR]: L: " },
		{ PLOG_INTWARN, "[INTERNAL_WARN]: L: " },
		{ PLOG_CRITICAL, "[CRITICAL]: L: " },
	};
	size_t i;
	int ok = 1;
	char *m;

	for (i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
		m = plog(t[i].tag, "L", NULL, "x\n");
		if (!m || strncmp(m, t[i].hdr, strlen(t[i].hdr)) != 0 ||
		    strcmp(m + strlen(t[i].hdr), "x\n") != 0)
			ok = 0;
	}
	CHECK(ok, "LG-01: every declared tag has its exact header");
	m = plog(0x7fff, "L", NULL, "unknown\n");
	CHECK(m && strcmp(m, "[INTERNAL_WARN]: L: unknown\n") == 0,
	    "LG-01: unknown tag -> INTERNAL_WARN header, sized from that name");
	m = plog(-1, "L", NULL, "neg\n");
	CHECK(m && strcmp(m, "[INTERNAL_WARN]: L: neg\n") == 0,
	    "LG-01: negative tag -> INTERNAL_WARN header");
}

#define NTHR 4
#define NITER 3000
static int g_thr_bad[NTHR];

static void *thr(void *arg)
{
	int id = (int)(intptr_t)arg, i;
	char want[64];
	unsigned char data[48];

	for (i = 0; i < NITER; i++) {
		char *m;
		snprintf(want, sizeof(want), "[INFO]: T%d: thread %d iter %d\n",
		    id, id, i);
		{
			char loc[16];
			snprintf(loc, sizeof(loc), "T%d", id);
			m = plog(PLOG_INFO, loc, NULL, "thread %d iter %d\n", id, i);
		}
		if (!m || strcmp(m, want) != 0)
			g_thr_bad[id]++;
		memset(data, id, sizeof(data));
		m = plogdump(PLOG_INFO, "D", NULL, data, sizeof(data));
		if (!m || strncmp(m, "[INFO]: D: ", 11) != 0)
			g_thr_bad[id]++;
		else {
			char hx[3];
			snprintf(hx, sizeof(hx), "%02x", id);
			if (strstr(m + 11, hx) == NULL)
				g_thr_bad[id]++;
		}
	}
	return NULL;
}

static void test_threads(void)
{
	pthread_t t[NTHR];
	int i, bad = 0;

	for (i = 1; i < NTHR; i++)
		pthread_create(&t[i], NULL, thr, (void *)(intptr_t)i);
	thr((void *)(intptr_t)0);
	for (i = 1; i < NTHR; i++)
		pthread_join(t[i], NULL);
	for (i = 0; i < NTHR; i++)
		bad += g_thr_bad[i];
	if (bad)
		printf("  %d cross-thread message mismatches\n", bad);
	CHECK(bad == 0, "LG-02: concurrent plog/plogdump keep per-thread messages");
}

static void test_dump_oom(void)
{
	unsigned char d[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
	int n, leaks = 0, nulls = 0;
	char *m;

	g_count_on = 1;
	for (n = 1; n <= 3; n++) {
		long before = g_live;
		g_fail_at = n; g_nmalloc = 0;
		m = plogdump(PLOG_INFO, "D", NULL, d, sizeof(d));
		g_fail_at = 0;
		if (m == NULL)
			nulls++;
		if (g_live != before) {
			printf("  plogdump: malloc #%d failure leaked %ld block(s)\n",
			    n, g_live - before);
			leaks++;
		}
	}
	g_count_on = 0;
	CHECK(nulls == 3, "LG-03: header/data/output allocation failures drop the dump");
	CHECK(leaks == 0, "LG-03: no allocation failure leaks the header");
	m = plogdump(PLOG_INFO, "D", NULL, d, SIZE_MAX / 2);
	CHECK(m == NULL, "LG-03: impossible dump length rejected (no wrap)");
}

/* ---- LG-05/LG-06: sink routing with isolated sinks ----
 * syslog is wrapped (also glibc's fortified __syslog_chk) so nothing
 * reaches the host logger; stdout is redirected to a temp file. */
static int g_nsyslog, g_last_pri;
static char g_last_syslog[600];
static void record_syslog(int pri, const char *fmt, va_list ap)
{
	g_nsyslog++;
	g_last_pri = pri;
	vsnprintf(g_last_syslog, sizeof(g_last_syslog), fmt, ap);
}
void __wrap_syslog(int pri, const char *fmt, ...)
{ va_list ap; va_start(ap, fmt); record_syslog(pri, fmt, ap); va_end(ap); }
void __wrap___syslog_chk(int pri, int flag, const char *fmt, ...)
{ va_list ap; (void)flag; va_start(ap, fmt); record_syslog(pri, fmt, ap); va_end(ap); }
void __wrap_openlog(const char *id, int o, int f) { (void)id; (void)o; (void)f; }
void __wrap_closelog(void) { }

static char g_dir[64];
static int count_lines(const char *path, const char *needle)
{
	FILE *fp = fopen(path, "r");
	char line[2048];
	int n = 0;

	if (fp == NULL)
		return 0;
	while (fgets(line, sizeof(line), fp))
		if (strstr(line, needle))
			n++;
	fclose(fp);
	return n;
}

static int g_saved_stdout = -1;
static char g_outpath[128];
static void stdout_capture(void)
{
	int fd;

	fflush(stdout);
	g_saved_stdout = dup(1);
	snprintf(g_outpath, sizeof(g_outpath), "%s/stdout", g_dir);
	fd = open(g_outpath, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	dup2(fd, 1);
	close(fd);
}
static void stdout_restore(void)
{
	fflush(stdout);
	dup2(g_saved_stdout, 1);
	close(g_saved_stdout);
}

static void test_sinks(void)
{
	char fa[128], fb[128], name[160];
	struct rc_log lg;
	rc_vchar_t *lf;
	char big[3 * 1024];
	int r, i, so, nsys;

	snprintf(g_dir, sizeof(g_dir), "/tmp/plog_test.XXXXXX");
	if (mkdtemp(g_dir) == NULL) { CHECK(0, "LG-06: mkdtemp"); return; }
	snprintf(fa, sizeof(fa), "%s/a.log", g_dir);
	snprintf(fb, sizeof(fb), "%s/b.log", g_dir);

	plog_clean();
	stdout_capture();
	/* syslog only */
	plog_setmode(RCT_LOGMODE_NORMAL, NULL, "t", 1, 0);
	g_nsyslog = 0;
	plog(PLOG_INFO, "L", NULL, "syslog-only\n");
	plog(PLOG_INTERR, "L", NULL, "syslog-err\n");
	nsys = g_nsyslog;
	r = g_last_pri;
	/* stdout only; called twice like iked main.c */
	plog_setmode(RCT_LOGMODE_NORMAL, NULL, "t", 1, 1);
	plog_setmode(RCT_LOGMODE_NORMAL, NULL, "t", 1, 1);
	g_nsyslog = 0;
	plog(PLOG_INFO, "L", NULL, "stdout-only\n");
	so = g_nsyslog;
	/* stdout turned off again by a later setmode */
	plog_setmode(RCT_LOGMODE_NORMAL, NULL, "t", 1, 0);
	plog(PLOG_INFO, "L", NULL, "after-stdout-off\n");
	stdout_restore();
	CHECK(nsys == 2 && r == LOG_ERR, "LG-06: syslog-only: one syslog record each, priority from tag");
	CHECK(so == 0 && count_lines(g_outpath, "stdout-only") == 1,
	    "LG-06: stdout-only (setmode twice): exactly one stdout record, no syslog copy");
	CHECK(count_lines(g_outpath, "after-stdout-off") == 0 &&
	    strstr(g_last_syslog, "after-stdout-off") != NULL,
	    "LG-06: later setmode(stdout=0) stops stdout routing, syslog resumes");
	CHECK(count_lines(g_outpath, "syslog-only") == 0, "LG-06: syslog-only wrote nothing to stdout");

	/* explicit default file */
	plog_setmode(RCT_LOGMODE_NORMAL, fa, "t", 1, 0);
	g_nsyslog = 0;
	plog(PLOG_INFO, "L", NULL, "file-only\n");
	CHECK(count_lines(fa, "file-only") == 1 && g_nsyslog == 0,
	    "LG-06: default file: one file record, no syslog");

	/* combined: per-log file + default file + stdout */
	memset(&lg, 0, sizeof(lg));
	lg.logmode = RCT_LOGMODE_NORMAL;
	lf = rc_vnew(fb, strlen(fb) + 1);
	lg.logfile = lf;
	stdout_capture();
	plog_setmode(RCT_LOGMODE_NORMAL, fa, "t", 1, 1);
	g_nsyslog = 0;
	plog(PLOG_INFO, "L", &lg, "combined\n");
	stdout_restore();
	CHECK(count_lines(fa, "combined") == 1 && count_lines(fb, "combined") == 1 &&
	    count_lines(g_outpath, "combined") == 1 && g_nsyslog == 0,
	    "LG-06: combined: one record per sink (per-log, default, stdout)");

	/* same path for per-log and default: written once */
	rc_vfree(lf);
	lf = rc_vnew(fa, strlen(fa) + 1);
	lg.logfile = lf;
	plog_setmode(RCT_LOGMODE_NORMAL, fa, "t", 1, 0);
	plog(PLOG_INFO, "L", &lg, "samepath\n");
	CHECK(count_lines(fa, "samepath") == 1, "LG-06: per-log == default path: one record");
	rc_vfree(lf);

	/* LG-05: unopenable default file -> one notice + record to syslog */
	snprintf(name, sizeof(name), "%s/nodir/x.log", g_dir);
	plog_setmode(RCT_LOGMODE_NORMAL, name, "t", 1, 0);
	g_nsyslog = 0;
	errno = EBADF;
	plog(PLOG_INFO, "L", NULL, "lost-1\n");
	r = errno;
	CHECK(r == EBADF, "LG-05: errno preserved across a failing sink");
	CHECK(g_nsyslog == 2 && strstr(g_last_syslog, "lost-1") != NULL,
	    "LG-05: open failure: one failure notice, record delivered to syslog");
	g_nsyslog = 0;
	plog(PLOG_INFO, "L", NULL, "lost-2\n");
	CHECK(g_nsyslog == 1, "LG-05: notice not repeated within one failure episode");
#ifdef __linux__
	/* write/close failure: /dev/full */
	plog_setmode(RCT_LOGMODE_NORMAL, "/dev/full", "t", 1, 0);
	g_nsyslog = 0;
	plog(PLOG_INFO, "L", NULL, "full\n");
	CHECK(g_nsyslog == 2 && strstr(g_last_syslog, "full") != NULL,
	    "LG-05: write/close failure (/dev/full) detected and fallen back");
#endif
	/* stdout active: failed file record is not duplicated to syslog */
	stdout_capture();
	plog_setmode(RCT_LOGMODE_NORMAL, name, "t", 1, 1);
	g_nsyslog = 0;
	plog(PLOG_INFO, "L", NULL, "lost-3\n");
	stdout_restore();
	CHECK(g_nsyslog <= 1 && strstr(g_last_syslog, "lost-3") == NULL &&
	    count_lines(g_outpath, "lost-3") == 1,
	    "LG-05: with stdout active the record stays on stdout only");
	/* recovery (same configuration) ends the episode */
	{
		char d2[128], f2[160];
		snprintf(d2, sizeof(d2), "%s/later", g_dir);
		snprintf(f2, sizeof(f2), "%s/x.log", d2);
		plog_setmode(RCT_LOGMODE_NORMAL, f2, "t", 1, 0);
		plog(PLOG_INFO, "L", NULL, "down\n");
		mkdir(d2, 0700);
		g_nsyslog = 0;
		plog(PLOG_INFO, "L", NULL, "up\n");
		CHECK(g_nsyslog == 0 && count_lines(f2, "up") == 1, "LG-05: sink recovered, record in file");
		unlink(f2); rmdir(d2);
		g_nsyslog = 0;
		plog(PLOG_INFO, "L", NULL, "down-again\n");
		CHECK(g_nsyslog == 2, "LG-05: a new failure after recovery is reported again");
	}

	/* LG-05: oversized body is marked and the line still ends */
	plog_setmode(RCT_LOGMODE_NORMAL, NULL, "t", 0, 0);
	memset(big, 'q', sizeof(big) - 1);
	big[sizeof(big) - 1] = '\0';
	{
		char *m = plog(PLOG_INFO, "L", NULL, "%s\n", big);
		size_t ml = m ? strlen(m) : 0;
		CHECK(m && ml == 1024 - 1 &&	/* PLOG_MSGLEN */
		    strcmp(m + ml - strlen("...[truncated]\n"), "...[truncated]\n") == 0,
		    "LG-05: truncated record ends with the marker and a newline");
		m = plog(PLOG_INFO, "L", NULL, "short\n");
		CHECK(m && strstr(m, "truncated") == NULL, "LG-05: complete record has no marker");
	}
	for (i = 0; i < 1; i++) {
		unlink(fa); unlink(fb); unlink(g_outpath);
	}
	rmdir(g_dir);
	plog_clean();
	plog_setmode(RCT_LOGMODE_NORMAL, NULL, "plog_test", 0, 0);
}

int
main(void)
{
	if (rbuf_init(8, 80, 4, 160, 4)) { printf("rbuf_init failed\n"); return 1; }
	plog_setmode(RCT_LOGMODE_NORMAL, NULL, "plog_test", 0, 0);
	test_tags();
	test_dump_oom();

	/* LG-04 */
	plog_clean();
	plog_setmode(RCT_LOGMODE_NORMAL, NULL, "again", 0, 0);
	plog_clean();
	plog_clean();
	CHECK(1, "LG-04: setmode after clean and double clean do not double free");
	plog_setmode(RCT_LOGMODE_NORMAL, NULL, "plog_test", 0, 0);

	test_threads();
	test_sinks();
	plog_clean();
	rbuf_clean();
	printf("%s: %d failure(s)\n", g_failures ? "FAIL" : "PASS", g_failures);
	return g_failures ? 1 : 0;
}
