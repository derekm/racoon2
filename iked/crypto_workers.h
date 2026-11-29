/* $Id$ */
#ifndef _IKED_CRYPTO_WORKERS_H
#define _IKED_CRYPTO_WORKERS_H

struct crypto_job;

typedef void (*crypto_job_fn)(void *arg);

int crypto_workers_init(int nthreads);
void crypto_workers_fini(void);
int crypto_workers_fd(void);
int crypto_workers_enabled(void);
int crypto_workers_drain(void);

/*
 * Run fn(arg) on a worker. done(arg) is invoked on the main thread
 * after drain. If workers are disabled, fn+done run inline.
 * Returns -1 (arg still owned by the caller) on bad input, allocation
 * failure, or while crypto_workers_fini() runs (errno ESHUTDOWN).
 * crypto_workers_fini() completes every queued job (fn, then done on the
 * calling thread) before it returns; see crypto_workers.c (CW-04).
 */
int crypto_job_submit(crypto_job_fn fn, crypto_job_fn done, void *arg);

#endif
