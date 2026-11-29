/*
 * schedtest.c -- SCH-01 / SCH-03 / S7: iked timer deadlines follow
 * ELAPSED time, not the wall clock.
 *
 * time() and clock_gettime() are replaced at link time (--wrap) by an
 * injected clock with independent wall and monotonic readings, so a wall
 * step can be simulated deterministically:
 *   1. wall steps BACK one hour while 10 s elapse: a 10 s timer fires on
 *      time (the SCH-03 clamp alone stalled it for the hour);
 *   2. wall steps FORWARD one hour while 1 s elapses: a 10 s timer does
 *      NOT fire early, and sched_remaining() still reports 9 s;
 *   3. the returned select() timeout tracks the monotonic deadline;
 *   4. with no monotonic clock at sched_init the wall-clock base is used
 *      (fallback still schedules correctly).
 *
 * NetBSD's <time.h> renames time() and clock_gettime() to __time50 and
 * __clock_gettime50 (__RENAME), so the link-time symbols differ there;
 * Makefile.am wraps both spellings and step 0 fails loudly if the
 * injected clock is not in effect.
 */
#include "config.h"
#include <sys/types.h>
#include <sys/time.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <errno.h>

#include "racoon.h"
#include "schedule.h"

static time_t fake_wall = 1700000000;
static time_t fake_mono = 5000;
static int mono_broken;

time_t
__wrap_time(time_t *t)
{
	if (t)
		*t = fake_wall;
	return fake_wall;
}

int
__wrap_clock_gettime(clockid_t id, struct timespec *ts)
{
	if (id != CLOCK_MONOTONIC) {
		ts->tv_sec = fake_wall;
		ts->tv_nsec = 0;
		return 0;
	}
	if (mono_broken) {
		errno = EINVAL;
		return -1;
	}
	ts->tv_sec = fake_mono;
	ts->tv_nsec = 0;
	return 0;
}

#if defined(__NetBSD__)
time_t __wrap___time50(time_t *);
int __wrap___clock_gettime50(clockid_t, struct timespec *);

time_t
__wrap___time50(time_t *t)
{
	return __wrap_time(t);
}

int
__wrap___clock_gettime50(clockid_t id, struct timespec *ts)
{
	return __wrap_clock_gettime(id, ts);
}
#endif

static int fails;
static int fired;

static void
ck(int ok, const char *what)
{
	printf("%s: %s\n", ok ? "ok" : "FAIL", what);
	if (!ok)
		fails++;
}

static void
cb(void *p)
{
	(void)p;
	fired++;
}

static void
tick(time_t dwall, time_t dmono)
{
	fake_wall += dwall;
	fake_mono += dmono;
}

/* ---- SCH-02 / SCH-04 contract ---- */
static char order[64];
static int norder;
static struct sched *victim, *selfh;
static int rearm_count;

static void
rec(void *p)
{
	if (norder < (int)sizeof(order) - 1)
		order[norder++] = *(const char *)p;
}

static void
kill_victim(void *p)
{
	rec(p);
	SCHED_KILL(victim);
}

static void
kill_self(void *p)
{
	rec(p);
	sched_kill(selfh);	/* already dead: must be harmless */
	SCHED_INIT(selfh);
}

static void
rearm0(void *p)
{
	(void)p;
	rearm_count++;
	(void)sched_new(0, rearm0, NULL);
}

static void
nested(void *p)
{
	struct timeval *t;

	rec(p);
	t = scheduler();	/* must be refused, run nothing */
	ck(t != NULL && t->tv_sec == 0, "SCH-02: nested scheduler() refused "
	   "with a zero timeout");
}

static void
slow(void *p)
{
	rec(p);
	tick(5, 5);		/* this callback "takes" 5 s */
}

static void
add_due(void *p)
{
	rec(p);
	(void)sched_new(0, rec, (void *)"N");
}

static void
test_contract(void)
{
	struct timeval *tv;

	/* equal deadlines: creation order; earlier deadline first */
	sched_init();
	norder = 0;
	(void)sched_new(3, rec, (void *)"b");
	(void)sched_new(3, rec, (void *)"c");
	(void)sched_new(1, rec, (void *)"a");
	(void)sched_new(3, rec, (void *)"d");
	tick(3, 3);
	tv = scheduler();
	order[norder] = 0;
	ck(strcmp(order, "abcd") == 0, "SCH-04: deadline then creation order");
	ck(tv == NULL, "SCH-04: empty queue -> NULL timeout");

	/* a callback kills a later due timer: it never runs, record reaped */
	sched_init();
	norder = 0;
	(void)sched_new(1, kill_victim, (void *)"k");
	victim = sched_new(1, rec, (void *)"v");
	tick(1, 1);
	tv = scheduler();
	order[norder] = 0;
	ck(strcmp(order, "k") == 0 && victim == NULL,
	   "SCH-02: timer killed by an earlier callback does not run");
	ck(tv == NULL, "SCH-02: killed record reaped in the same pass");

	/* a callback kills itself and clears its handle */
	sched_init();
	norder = 0;
	selfh = sched_new(0, kill_self, (void *)"s");
	(void)scheduler();
	ck(norder == 1 && selfh == NULL, "SCH-02: self-kill in callback safe");
	sched_kill(NULL);
	ck(1, "SCH-02: sched_kill(NULL) is a no-op");

	/* tick-0 self re-arm: one run per pass, next pass gets timeout 0 */
	sched_init();
	rearm_count = 0;
	(void)sched_new(0, rearm0, NULL);
	tv = scheduler();
	ck(rearm_count == 1, "SCH-02: in-pass timer not run in the same pass");
	ck(tv != NULL && tv->tv_sec == 0, "SCH-02: ... but timeout is 0");
	(void)scheduler();
	ck(rearm_count == 2, "SCH-02: and it runs on the next call");
	sched_scrub_param(NULL);	/* owner teardown: kill by param */
	ck(scheduler() == NULL && rearm_count == 2,
	   "SCH-02: sched_scrub_param teardown kills and reaps the re-armer");

	/* timer added due in a callback runs next call, exactly once */
	sched_init();
	norder = 0;
	(void)sched_new(0, add_due, (void *)"A");
	(void)scheduler();
	(void)scheduler();
	(void)scheduler();
	order[norder] = 0;
	ck(strcmp(order, "AN") == 0, "SCH-04: inserted timer runs once, later");

	/* nested scheduler() refused; outer pass completes */
	sched_init();
	norder = 0;
	(void)sched_new(0, nested, (void *)"x");
	(void)sched_new(0, rec, (void *)"y");
	(void)scheduler();
	order[norder] = 0;
	ck(strcmp(order, "xy") == 0, "SCH-02: outer pass runs every due timer "
	   "once despite the nested call");

	/* slow callback: timers that fall due meanwhile wait one call,
	 * and the fresh-clock timeout is 0 */
	sched_init();
	norder = 0;
	(void)sched_new(1, slow, (void *)"S");
	(void)sched_new(4, rec, (void *)"L");
	tick(1, 1);
	tv = scheduler();
	order[norder] = 0;
	ck(strcmp(order, "S") == 0, "SCH-04: due judged at pass start");
	ck(tv != NULL && tv->tv_sec == 0, "SCH-04: overdue -> timeout 0");
	(void)scheduler();
	order[norder] = 0;
	ck(strcmp(order, "SL") == 0, "SCH-04: overdue timer runs next call");

	/* killed head does not set the timeout */
	sched_init();
	victim = sched_new(1, rec, (void *)"q");
	(void)sched_new(7, rec, (void *)"r");
	SCHED_KILL(victim);
	tv = scheduler();
	ck(tv != NULL && tv->tv_sec == 7, "SCH-02: timeout from earliest live");
}

int
main(void)
{
	struct sched *sc;
	struct timeval *tv;

	plog_setmode(RCT_LOGMODE_DEBUG, NULL, "schedtest", 1, 1);

	/* 0: the injected clock must be what the scheduler sees */
	{
		struct timespec ts;

		ck(time(NULL) == fake_wall, "0: time() is the injected clock");
		ck(clock_gettime(CLOCK_MONOTONIC, &ts) == 0 &&
		   ts.tv_sec == fake_mono,
		   "0: clock_gettime(CLOCK_MONOTONIC) is the injected clock");
		if (fails) {
			printf("schedtest: FAILED (clock wrap not in effect)\n");
			return 1;
		}
	}

	/* 1: wall steps back 1 h while 10 s elapse */
	sched_init();
	fired = 0;
	sc = sched_new(10, cb, NULL);
	tick(-3600 + 10, 10);
	(void)scheduler();
	ck(fired == 1, "1: 10 s timer fires after 10 s elapsed although the "
	   "wall clock stepped back 1 h");
	(void)sc;

	/* 2: wall steps forward 1 h while 1 s elapses */
	sched_init();
	fired = 0;
	sc = sched_new(10, cb, NULL);
	tick(3600, 1);
	tv = scheduler();
	ck(fired == 0, "2: 10 s timer does not fire early on a +1 h wall step");
	ck(sched_remaining(sc) == 9, "2: sched_remaining() is 9 s");
	/* 3: select() timeout follows the monotonic deadline */
	ck(tv != NULL && tv->tv_sec == 9, "3: scheduler timeout is 9 s");
	tick(-7200, 9);
	(void)scheduler();
	ck(fired == 1, "3: fires once 10 s have elapsed in total");

	/* 4: no monotonic clock -> wall-clock base still works */
	mono_broken = 1;
	sched_init();
	fired = 0;
	sc = sched_new(5, cb, NULL);
	tick(4, 0);
	(void)scheduler();
	ck(fired == 0 && sched_remaining(sc) == 1,
	   "4: fallback: not due after 4 s of wall time");
	tick(1, 0);
	(void)scheduler();
	ck(fired == 1, "4: fallback: fires after 5 s of wall time");

	mono_broken = 0;
	test_contract();

	printf("schedtest: %s\n", fails ? "FAILED" : "OK");
	return fails ? 1 : 0;
}
