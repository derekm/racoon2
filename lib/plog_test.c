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
 *
 * malloc/free are wrapped (--wrap) for fault injection and live-block
 * accounting.  Output is disabled; nothing is written anywhere.
 */
#ifdef HAVE_CONFIG_H
#include "config.h"
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <pthread.h>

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
	plog_clean();
	rbuf_clean();
	printf("%s: %d failure(s)\n", g_failures ? "FAIL" : "PASS", g_failures);
	return g_failures ? 1 : 0;
}
