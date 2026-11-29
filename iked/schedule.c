/* $Id: schedule.c,v 1.10 2008/02/06 05:49:39 mk Exp $ */
/*	$KAME: schedule.c,v 1.19 2001/11/05 10:53:19 sakane Exp $	*/

/*
 * Copyright (C) 1995, 1996, 1997, and 1998 WIDE Project.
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

#include <config.h>

#include <sys/types.h>
#include <sys/param.h>
#if TIME_WITH_SYS_TIME
#  include <sys/time.h>
#  include <time.h>
#else
#  if HAVE_SYS_TIME_H
#    include <sys/time.h>
#  else
#    include <time.h>
#  endif
#endif
#include <sys/queue.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <time.h>

#include "plog.h"
#include "schedule.h"
#include "var.h"
#include "gcmalloc.h"

#define FIXY2038PROBLEM

#ifndef TAILQ_FOREACH
#define TAILQ_FOREACH(elm, head, field) \
        for (elm = TAILQ_FIRST(head); elm; elm = TAILQ_NEXT(elm, field))
#endif

static struct timeval timeout;

#ifdef FIXY2038PROBLEM
#define Y2038TIME_T	0x7fffffff
static time_t launched;		/* time when the program launched. */
static time_t deltaY2038;
#endif
#ifdef CLOCK_MONOTONIC
/*
 * SCH-01: deadlines run on CLOCK_MONOTONIC (elapsed time since
 * sched_init) so a wall-clock step -- NTP correction, `date` set-back or
 * set-forward -- neither stalls nor prematurely fires timers.  Wall time
 * stays in sched->created (logging/dump only).  If the monotonic clock is
 * unavailable at sched_init the FIXY2038 wall-clock base below is used.
 */
static struct timespec launched_mono;
static int use_mono;
#endif

static TAILQ_HEAD(_schedtree, sched) sctree;

static void sched_add (struct sched *);
static time_t current_time (void);

/*
 * schedule handler
 * OUT:
 *	time to block until next event.
 *	if no entry, NULL returned.
 *
 * Contract (HERMES_SCHEDULER_SOURCE_NOTES SCH-02/SCH-04):
 *  - A record is freed by the scheduler only: right after its callback
 *    returns, or when a pass reaches it dead.  The handle sched_new()
 *    returned stays valid until then, so sched_kill() on a live handle
 *    is always safe; after the callback has run the owner must forget
 *    the handle (SCHED_INIT in the callback, or SCHED_KILL beforehand).
 *  - A callback may sched_kill() itself or any other timer and may
 *    sched_new() timers.  Timers created while a pass runs are never run
 *    in that pass (even with tick 0); they run on the next scheduler()
 *    call, and the returned timeout is 0 if one is already due.  This
 *    keeps a self-rearming tick-0 timer from spinning inside one pass.
 *  - scheduler() must not be called from a callback; a nested call is
 *    refused (logged) and returns a zero timeout without running anything.
 *  - Due timers run in deadline order; equal deadlines run in creation
 *    order (sched_add inserts after equal deadlines).  "Due" is judged
 *    against one clock reading taken at the start of the pass, so timers
 *    that fall due while slow callbacks run wait for the next call, which
 *    the returned (fresh-clock) timeout of 0 makes immediate.  The pass
 *    visits every record (dead ones are reaped wherever they are); timer
 *    counts are small (per SA / per peer), so no early break is taken.
 */
static long sched_next_id = 1;
static int sched_running;

struct timeval *
scheduler(void)
{
	time_t now, delta;
	struct sched *p, *next = NULL;
	long pass_id;

	if (sched_running) {
		plog(PLOG_INTERR, PLOGLOC, NULL,
		    "scheduler() called from a timer callback; ignored\n");
		timeout.tv_sec = 0;
		timeout.tv_usec = 0;
		return &timeout;
	}
	sched_running = 1;
	pass_id = sched_next_id;	/* ids >= this were created in-pass */

	now = current_time();

	for (p = TAILQ_FIRST(&sctree); p; p = next) {
		/* if the entry is marked as dead, just remove it */
		if (p->dead)
			goto next_schedule;

		/* if the time hasn't come, or the timer was created during
		 * this pass, proceed to the next entry */
		if (now < p->xtime || p->id >= pass_id) {
			next = TAILQ_NEXT(p, chain);
			continue;
		}

		/* mark it as dead and call the function */
		p->dead = 1;
		if (p->func != NULL)
			(p->func) (p->param);

	      next_schedule:
		next = TAILQ_NEXT(p, chain);
		TAILQ_REMOVE(&sctree, p, chain);
		racoon_free(p);
	}
	sched_running = 0;

	/* the earliest live record decides the timeout */
	for (p = TAILQ_FIRST(&sctree); p && p->dead; p = TAILQ_NEXT(p, chain))
		;
	if (p == NULL)
		return NULL;

	now = current_time();

	delta = p->xtime - now;
	timeout.tv_sec = delta < 0 ? 0 : delta;
	timeout.tv_usec = 0;

	return &timeout;
}

/*
 * add new schedule to schedule table.
 */
struct sched *
sched_new(time_t tick, void (*func) (void *), void *param)
{
	struct sched *new;

	new = (struct sched *)racoon_malloc(sizeof(*new));
	if (new == NULL)
		return NULL;

	memset(new, 0, sizeof(*new));
	new->func = func;
	new->param = param;

	new->id = sched_next_id++;
	time(&new->created);
	new->tick = tick;

	new->xtime = current_time() + tick;
	new->dead = 0;

	/* add to schedule table */
	sched_add(new);

	return (new);
}

/*
 * Seconds until this event. xtime is elapsed time since sched_init()
 * (CLOCK_MONOTONIC, or the FIXY2038PROBLEM wall base), so callers must not
 * treat xtime as time(3).
 */
time_t
sched_remaining(const struct sched *sc)
{
	time_t rem;

	if (!sc || sc->dead)
		return 0;
	rem = sc->xtime - current_time();
	return rem < 0 ? 0 : rem;
}

/* add new schedule to schedule table */
static void
sched_add(struct sched *sc)
{
	struct sched *p;

	TAILQ_FOREACH(p, &sctree, chain) {
		if (sc->xtime < p->xtime) {
			TAILQ_INSERT_BEFORE(p, sc, chain);
			return;
		}
	}
	if (p == NULL)
		TAILQ_INSERT_TAIL(&sctree, sc, chain);

	return;
}

/* get current time.
 * if defined FIXY2038PROBLEM, base time is the time when called sched_init().
 * Otherwise, conform to time(3).
 */
static time_t
current_time(void)
{
	time_t n;
#ifdef FIXY2038PROBLEM
	time_t t;
#endif

#ifdef CLOCK_MONOTONIC
	if (use_mono) {
		struct timespec ts;

		if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
			n = ts.tv_sec - launched_mono.tv_sec;
			return n < 0 ? 0 : n;
		}
	}
#endif
#ifdef FIXY2038PROBLEM
	time(&n);
	t = n - launched;
	/*
	 * deltaY2038 remaps only the genuine post-2038 wraparound of a 32-bit
	 * time_t (n far below launched, deeply negative).  An ordinary backward
	 * clock step (NTP correction, `date` set-back of seconds-to-hours)
	 * gives only a small negative t; adding ~0x7fffffff-launched (~12
	 * years) would inflate every timer deadline and stall the scheduler, so
	 * non-wraparound negatives are clamped to 0 (elapsed time never goes
	 * negative relative to launch).
	 */
	if (t <= -(deltaY2038 / 2))
		t += deltaY2038;
	if (t < 0)
		t = 0;

	return t;
#else
	return time(&n);
#endif
}

void
sched_kill(struct sched *sc)
{
	if (sc == NULL)		/* SCH-02: killing a cleared handle is a no-op */
		return;
	sc->dead = 1;

	return;
}

/* XXX this function is probably unnecessary. */
void
sched_scrub_param(void *param)
{
	struct sched *sc;

	TAILQ_FOREACH(sc, &sctree, chain) {
		if (sc->param == param) {
			if (!sc->dead) {
				plog(PLOG_DEBUG, PLOGLOC, NULL,
				     "an undead schedule has been deleted.\n");
			}
			sched_kill(sc);
		}
	}
}

/*
 * for debug
 */
int
sched_dump(caddr_t *buf, int *len)
{
	caddr_t new;
	struct sched *p;
	struct scheddump *dst;
	int cnt = 0;

	/* initialize */
	*len = 0;
	*buf = NULL;

	TAILQ_FOREACH(p, &sctree, chain)
		cnt++;

	/* no entry */
	if (cnt == 0)
		return -1;

	*len = cnt * sizeof(*dst);

	new = racoon_malloc(*len);
	if (new == NULL)
		return -1;
	dst = (struct scheddump *)new;

	p = TAILQ_FIRST(&sctree);
	while (p) {
		dst->xtime = p->xtime;
		dst->id = p->id;
		dst->created = p->created;
		dst->tick = p->tick;

		p = TAILQ_NEXT(p, chain);
		if (p == NULL)
			break;
		dst++;
	}

	*buf = new;

	return 0;
}

/* initialize schedule table */
void
sched_init(void)
{
#ifdef FIXY2038PROBLEM
	time(&launched);

	deltaY2038 = Y2038TIME_T - launched;
#endif
#ifdef CLOCK_MONOTONIC
	use_mono = (clock_gettime(CLOCK_MONOTONIC, &launched_mono) == 0);
#endif

	TAILQ_INIT(&sctree);

	return;
}

/*
 * SCH-05: the old "#ifdef STEST" interactive self-test that lived here
 * was never built (it called a nonexistent schedular()) and is removed;
 * iked/schedtest.c (make check) is the maintained scheduler test.
 */
