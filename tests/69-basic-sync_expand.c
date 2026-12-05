/**
 * Seccomp Library test program
 *
 * Copyright (c) 2026 Red Hat <pmoore@redhat.com>
 */

/*
 * This library is free software; you can redistribute it and/or modify it
 * under the terms of version 2.1 of the GNU Lesser General Public License
 * as published by the Free Software Foundation.
 *
 * This library is distributed in the hope that it will be useful, but WITHOUT
 * ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
 * FITNESS FOR A PARTICULAR PURPOSE.  See the GNU Lesser General Public License
 * for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this library; if not, see <http://www.gnu.org/licenses>.
 */

#include <errno.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <seccomp.h>

#define EXPAND_THREADS		64

struct pool {
	pthread_mutex_t lock;
	pthread_cond_t cond;
	int stop;
	int ready;
};

static void *pool_worker(void *arg)
{
	struct pool *pool = arg;

	pthread_mutex_lock(&pool->lock);
	__atomic_add_fetch(&pool->ready, 1, __ATOMIC_RELEASE);
	while (!pool->stop)
		pthread_cond_wait(&pool->cond, &pool->lock);
	pthread_mutex_unlock(&pool->lock);

	return NULL;
}

int main(int argc, char *argv[])
{
	int rc = 0;
	unsigned int iter;
	unsigned int created = 0;
	pthread_t threads[EXPAND_THREADS];
	struct pool pool;
	struct scmp_sync_status status;
	scmp_filter_ctx ctx = NULL;

	(void)argc;
	(void)argv;

	memset(&pool, 0, sizeof(pool));
	pthread_mutex_init(&pool.lock, NULL);
	pthread_cond_init(&pool.cond, NULL);

	ctx = seccomp_init(SCMP_ACT_ALLOW);
	if (ctx == NULL)
		return ENOMEM;

	rc = seccomp_load_tsync(ctx);
	if (rc != 0)
		goto out;

	for (iter = 0; iter < EXPAND_THREADS; iter++) {
		rc = pthread_create(&threads[iter], NULL, pool_worker, &pool);
		if (rc != 0) {
			rc = -rc;
			break;
		}
		created++;
	}
	if (rc != 0)
		goto out_pool;

	while (__atomic_load_n(&pool.ready, __ATOMIC_ACQUIRE) <
	       EXPAND_THREADS)
		usleep(1000);

	rc = seccomp_sync_status(ctx, &status);
	if (rc != 0 || status.unsynced_count != 0 ||
	    status.thread_count < EXPAND_THREADS + 1) {
		rc = -EFAULT;
		goto out_pool;
	}
	if (seccomp_sync_check(ctx) != 0) {
		rc = -EFAULT;
		goto out_pool;
	}

	/* Reinstalling while the pool is at its expanded size must remain synced. */
	rc = seccomp_load_tsync(ctx);
	if (rc != 0)
		goto out_pool;
	if (seccomp_sync_check(ctx) != 0)
		rc = -EFAULT;

out_pool:
	pthread_mutex_lock(&pool.lock);
	pool.stop = 1;
	pthread_cond_broadcast(&pool.cond);
	pthread_mutex_unlock(&pool.lock);
	for (iter = 0; iter < created; iter++)
		pthread_join(threads[iter], NULL);
out:
	pthread_cond_destroy(&pool.cond);
	pthread_mutex_destroy(&pool.lock);
	seccomp_release(ctx);
	return (rc < 0 ? -rc : rc);
}
