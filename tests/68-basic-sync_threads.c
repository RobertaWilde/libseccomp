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
#include <sys/syscall.h>
#include <unistd.h>

#include <seccomp.h>

struct worker {
	pthread_mutex_t lock;
	pthread_cond_t cond;
	int stop;
	int ready;
	int tid;
};

static void *worker_start(void *arg)
{
	struct worker *worker = arg;

	pthread_mutex_lock(&worker->lock);
	worker->tid = (int)syscall(SYS_gettid);
	__atomic_store_n(&worker->ready, 1, __ATOMIC_RELEASE);
	while (!worker->stop)
		pthread_cond_wait(&worker->cond, &worker->lock);
	pthread_mutex_unlock(&worker->lock);

	return NULL;
}

static int worker_start_wait(struct worker *worker, pthread_t *thread)
{
	int rc;

	memset(worker, 0, sizeof(*worker));
	pthread_mutex_init(&worker->lock, NULL);
	pthread_cond_init(&worker->cond, NULL);

	rc = pthread_create(thread, NULL, worker_start, worker);
	if (rc != 0)
		return -rc;

	while (!__atomic_load_n(&worker->ready, __ATOMIC_ACQUIRE))
		usleep(1000);

	return 0;
}

static void worker_stop(struct worker *worker, pthread_t thread)
{
	pthread_mutex_lock(&worker->lock);
	worker->stop = 1;
	pthread_cond_signal(&worker->cond);
	pthread_mutex_unlock(&worker->lock);
	pthread_join(thread, NULL);
	pthread_cond_destroy(&worker->cond);
	pthread_mutex_destroy(&worker->lock);
}

static int has_tid(const int *tids, size_t count, int tid)
{
	size_t iter;

	for (iter = 0; iter < count; iter++) {
		if (tids[iter] == tid)
			return 1;
	}
	return 0;
}

int main(int argc, char *argv[])
{
	int rc;
	size_t count = 0;
	int *tids = NULL;
	uint64_t generation;
	scmp_filter_ctx ctx = NULL;
	pthread_t before_thread;
	pthread_t after_thread;
	struct worker before;
	struct worker after;
	struct scmp_sync_status status;
	struct scmp_thread_sync_info thread_status;

	(void)argc;
	(void)argv;

	ctx = seccomp_init(SCMP_ACT_ALLOW);
	if (ctx == NULL)
		return ENOMEM;

	rc = worker_start_wait(&before, &before_thread);
	if (rc != 0)
		goto out;

	/* A non-TSYNC load leaves the pre-existing thread unsynchronized. */
	rc = seccomp_load(ctx);
	if (rc != 0)
		goto out_thread;
	rc = seccomp_sync_status(ctx, &status);
	if (rc != 0 || status.unsynced_count < 1) {
		rc = -EFAULT;
		goto out_thread;
	}
	if (seccomp_sync_check(ctx) != -ESRCH) {
		rc = -EFAULT;
		goto out_thread;
	}

	rc = seccomp_unsynced_threads(ctx, NULL, &count);
	if (rc != 0 || count < 1) {
		rc = -EFAULT;
		goto out_thread;
	}
	tids = calloc(count, sizeof(*tids));
	if (tids == NULL) {
		rc = -ENOMEM;
		goto out_thread;
	}
	rc = seccomp_unsynced_threads(ctx, tids, &count);
	if (rc != 0 || !has_tid(tids, count, before.tid)) {
		rc = -EFAULT;
		goto out_thread;
	}
	rc = seccomp_thread_sync_status(ctx, before.tid, &thread_status);
	if (rc != 0 || thread_status.state == SCMP_SYNC_SYNCED) {
		rc = -EFAULT;
		goto out_thread;
	}

	/* A TSYNC load repairs the pre-existing thread. */
	rc = seccomp_load_tsync(ctx);
	if (rc != 0)
		goto out_thread;
	if (seccomp_sync_check(ctx) != 0) {
		rc = -EFAULT;
		goto out_thread;
	}
	rc = seccomp_sync_status(ctx, &status);
	if (rc != 0 || status.unsynced_count != 0 ||
	    status.thread_count < 2) {
		rc = -EFAULT;
		goto out_thread;
	}
	generation = status.generation;

	/* A thread created after installation inherits the synchronized filter. */
	rc = worker_start_wait(&after, &after_thread);
	if (rc != 0)
		goto out_thread;
	rc = seccomp_sync_status(ctx, &status);
	if (rc != 0 || status.unsynced_count != 0 ||
	    status.thread_count < 3) {
		rc = -EFAULT;
		goto out_thread_after;
	}

	/* Repeated installation creates a new generation without losing threads. */
	rc = seccomp_load_tsync(ctx);
	if (rc != 0)
		goto out_thread_after;
	rc = seccomp_sync_status(ctx, &status);
	if (rc != 0 || status.unsynced_count != 0 ||
	    status.generation == generation) {
		rc = -EFAULT;
		goto out_thread_after;
	}
	if (seccomp_sync_check(ctx) != 0)
		rc = -EFAULT;

out_thread_after:
	worker_stop(&after, after_thread);
out_thread:
	worker_stop(&before, before_thread);
out:
	free(tids);
	seccomp_release(ctx);
	return (rc < 0 ? -rc : rc);
}
