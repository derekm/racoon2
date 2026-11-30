/* $Id$ */
#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>

#ifdef HAVE_PTHREAD
#include <pthread.h>
#endif

#include "racoon.h"
#include "debug.h"
#include "crypto_workers.h"

struct crypto_job {
	struct crypto_job *next;
	crypto_job_fn fn;
	crypto_job_fn done;
	void *arg;
};

static int nworkers;
static int notify[2] = { -1, -1 };
static int finishing;		/* CW-04: crypto_workers_fini() is running */

#ifdef HAVE_PTHREAD
static int stopping;
static pthread_mutex_t qlock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t qcv = PTHREAD_COND_INITIALIZER;
static pthread_t *tids;
static struct crypto_job *qhead;
static struct crypto_job **qtailp = &qhead;
static struct crypto_job *dhead;
static struct crypto_job **dtailp = &dhead;

static void
notify_write(void)
{
	char c = 1;
	ssize_t n;

	do {
		n = write(notify[1], &c, 1);
	} while (n < 0 && errno == EINTR);
	/* Any other short write or error, incl. EAGAIN on a full pipe, is the
	 * intended best-effort drop: a full pipe already carries a pending byte
	 * and drain is level-triggered, so no wakeup is lost.  EINTR is
	 * retried so an interrupted 1-byte write cannot lose the only wakeup. */
	(void)n;
}

static void *
worker_main(void *arg)
{
	struct crypto_job *j;

	(void)arg;
	for (;;) {
		pthread_mutex_lock(&qlock);
		while (qhead == NULL && !stopping)
			pthread_cond_wait(&qcv, &qlock);
		if (stopping && qhead == NULL) {
			pthread_mutex_unlock(&qlock);
			return NULL;
		}
		j = qhead;
		qhead = j->next;
		if (qhead == NULL)
			qtailp = &qhead;
		pthread_mutex_unlock(&qlock);

		if (j->fn)
			j->fn(j->arg);

		pthread_mutex_lock(&qlock);
		j->next = NULL;
		*dtailp = j;
		dtailp = &j->next;
		pthread_mutex_unlock(&qlock);
		notify_write();
	}
}
#endif

int
crypto_workers_init(int nthreads)
{
#ifdef HAVE_PTHREAD
	stopping = 0;
#endif
	if (pipe(notify) < 0)
		return -1;
#ifdef F_SETFD
	(void)fcntl(notify[0], F_SETFD, FD_CLOEXEC);
	(void)fcntl(notify[1], F_SETFD, FD_CLOEXEC);
#endif
#ifdef O_NONBLOCK
	{
		/*
		 * Both ends non-blocking: the read side so drain() never
		 * blocks, the write side so a worker in notify_write()
		 * cannot stall in a full pipe (a full pipe already carries
		 * a pending byte and drain is level-triggered, so an EAGAIN
		 * drop cannot lose the wakeup).
		 *
		 * The READ end is a hard contract: crypto_workers_drain()'s
		 * loop (while (read() > 0)) would block forever on an empty
		 * blocking pipe.  If the read end cannot be made non-blocking,
		 * fail init (the caller falls back to inline) instead of
		 * risking a wedged event loop.  The write end and close-
		 * on-exec are best-effort.
		 */
		int fl = fcntl(notify[0], F_GETFL);
		if (fl < 0 || fcntl(notify[0], F_SETFL, fl | O_NONBLOCK) < 0) {
			close(notify[0]);
			close(notify[1]);
			notify[0] = notify[1] = -1;
			return -1;
		}
		fl = fcntl(notify[1], F_GETFL);
		if (fl >= 0)
			(void)fcntl(notify[1], F_SETFL, fl | O_NONBLOCK);
	}
#else
	/* O_NONBLOCK is unconditionally defined by POSIX fcntl.h; if a build
	 * truly lacks it we cannot guarantee a non-blocking read end, so fail
	 * init rather than risk wedging drain. */
	close(notify[0]);
	close(notify[1]);
	notify[0] = notify[1] = -1;
	return -1;
#endif
#ifndef HAVE_PTHREAD
	(void)nthreads;
	nworkers = 0;
	return 0;
#else
	if (nthreads <= 0) {
		nworkers = 0;
		return 0;
	}
	tids = calloc((size_t)nthreads, sizeof(*tids));
	if (tids == NULL) {
		close(notify[0]);
		close(notify[1]);
		notify[0] = notify[1] = -1;
		return -1;
	}
	nworkers = nthreads;
	{
		int i;
		for (i = 0; i < nthreads; i++) {
			if (pthread_create(&tids[i], NULL, worker_main, NULL) != 0) {
				nworkers = i;
				break;
			}
		}
	}
	plog(PLOG_INFO, PLOGLOC, NULL,
	    "crypto workers: started %d of %d requested thread%s\n",
	    nworkers, nthreads, nthreads == 1 ? "" : "s");
	if (nworkers < nthreads)
		plog(PLOG_INTWARN, PLOGLOC, NULL,
		    "crypto workers: only %d of %d requested threads started; %s\n",
		    nworkers, nthreads,
		    nworkers == 0 ? "running inline" : "running with fewer workers");
	return 0;
#endif
}

/*
 * HERMES_CRYPTO_WORKERS_SOURCE_NOTES CW-04 shutdown contract:
 *  - Workers leave only when stopping is set AND the queue is empty, so
 *    the join below first runs every job already queued: each queued
 *    job's fn runs exactly once, then its done runs exactly once here on
 *    the calling (main) thread, so the done callback keeps sole
 *    ownership of arg (dh.c frees its job wrapper, EAP releases its
 *    round and SA pin) exactly as after a normal drain.  The caller
 *    (iked_exit) calls this first, before evloop_fini/eay_cleanup, so SA
 *    and crypto-provider state touched by done is still alive.
 *  - Submissions while this runs are refused with -1 / ESHUTDOWN.
 *    finishing is published under qlock. crypto_job_submit re-checks it
 *    under that lock before queueing, so a caller that passed the
 *    unlocked check cannot append after the sweep. The caller treats
 *    -1 as "not submitted" and releases arg itself.
 *  - The qhead sweep below is defensive (a pool that failed to start
 *    every worker can still have queued jobs if all joins are skipped):
 *    those never ran fn, so done is NOT called (it would read as success)
 *    and only the wrapper is freed; arg stays with its owner.
 */
void
crypto_workers_fini(void)
{
#ifdef HAVE_PTHREAD
	int i;
	struct crypto_job *j, *n;
#endif

#ifdef HAVE_PTHREAD
	pthread_mutex_lock(&qlock);
	finishing = 1;
	if (nworkers > 0) {
		stopping = 1;
		pthread_cond_broadcast(&qcv);
		pthread_mutex_unlock(&qlock);
		for (i = 0; i < nworkers; i++)
			(void)pthread_join(tids[i], NULL);
		pthread_mutex_lock(&qlock);
		nworkers = 0;
	}
	free(tids);
	tids = NULL;
	for (j = qhead; j; j = n) {
		n = j->next;
		free(j);
	}
	qhead = NULL;
	qtailp = &qhead;
	pthread_mutex_unlock(&qlock);
	for (j = dhead; j; j = n) {
		n = j->next;
		if (j->done)
			j->done(j->arg);
		free(j);
	}
	dhead = NULL;
	dtailp = &dhead;
	stopping = 0;
#else
	finishing = 1;
#endif
	if (notify[0] >= 0)
		close(notify[0]);
	if (notify[1] >= 0)
		close(notify[1]);
	notify[0] = notify[1] = -1;
#ifdef HAVE_PTHREAD
	pthread_mutex_lock(&qlock);
	finishing = 0;
	pthread_mutex_unlock(&qlock);
#else
	finishing = 0;
#endif
}

int
crypto_workers_fd(void)
{
	return notify[0];
}

int
crypto_workers_enabled(void)
{
	return nworkers > 0;
}

int
crypto_workers_drain(void)
{
	char buf[32];

	if (notify[0] >= 0)
		while (read(notify[0], buf, sizeof(buf)) > 0)
			;
#ifndef HAVE_PTHREAD
	return 0;
#else
	{
		struct crypto_job *j, *n;

		pthread_mutex_lock(&qlock);
		j = dhead;
		dhead = NULL;
		dtailp = &dhead;
		pthread_mutex_unlock(&qlock);
		for (; j; j = n) {
			n = j->next;
			if (j->done)
				j->done(j->arg);
			free(j);
		}
		/*
		 * Re-arm: workers may have appended jobs between the
		 * detach above and now; their 1-byte notify write can
		 * race a just-emptied pipe, leaving the main loop
		 * asleep with dhead non-empty.  Level-trip the pipe
		 * again so the next drain sees them.  The decision is
		 * made under the lock but the write itself is done
		 * unlocked: a blocking write into a full pipe must not
		 * hold qlock (that would deadlock workers and the
		 * next drain, which need the same mutex).
		 */
		pthread_mutex_lock(&qlock);
		j = dhead;
		pthread_mutex_unlock(&qlock);
		if (j != NULL)
			notify_write();
	}
	return 0;
#endif
}

int
crypto_job_submit(crypto_job_fn fn, crypto_job_fn done, void *arg)
{
	struct crypto_job *j;

	if (fn == NULL)
		return -1;
	if (finishing) {	/* CW-04: no new work during teardown */
		errno = ESHUTDOWN;
		return -1;
	}
#ifndef HAVE_PTHREAD
	fn(arg);
	if (done)
		done(arg);
	return 0;
#else
	if (nworkers <= 0) {
		pthread_mutex_lock(&qlock);
		if (finishing) {
			pthread_mutex_unlock(&qlock);
			errno = ESHUTDOWN;
			return -1;
		}
		if (nworkers <= 0) {
			pthread_mutex_unlock(&qlock);
			fn(arg);
			if (done)
				done(arg);
			return 0;
		}
		pthread_mutex_unlock(&qlock);
	}
	j = calloc(1, sizeof(*j));
	if (j == NULL)
		return -1;
	j->fn = fn;
	j->done = done;
	j->arg = arg;
	pthread_mutex_lock(&qlock);
	if (finishing || nworkers <= 0) {
		int shut = finishing;

		pthread_mutex_unlock(&qlock);
		free(j);
		if (shut) {
			errno = ESHUTDOWN;
			return -1;
		}
		fn(arg);
		if (done)
			done(arg);
		return 0;
	}
	*qtailp = j;
	qtailp = &j->next;
	pthread_cond_signal(&qcv);
	pthread_mutex_unlock(&qlock);
	return 0;
#endif
}
