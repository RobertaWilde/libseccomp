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

#include "../src/db.h"
#include "../src/sync.h"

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

int main(int argc, char *argv[])
{
	int rc;
	int main_tid;
	uint64_t generation;
	scmp_filter_ctx ctx = NULL;
	struct db_filter_col *col;
	struct sync_load_state load_state;
	struct scmp_sync_status status;
	struct scmp_thread_sync_info thread_status;
	pthread_t thread;
	struct worker worker;

	(void)argc;
	(void)argv;

	memset(&worker, 0, sizeof(worker));
	pthread_mutex_init(&worker.lock, NULL);
	pthread_cond_init(&worker.cond, NULL);

	ctx = seccomp_init(SCMP_ACT_ALLOW);
	if (ctx == NULL)
		return ENOMEM;
	col = (struct db_filter_col *)ctx;

	rc = pthread_create(&thread, NULL, worker_start, &worker);
	if (rc != 0) {
		rc = -rc;
		goto out;
	}
	while (!__atomic_load_n(&worker.ready, __ATOMIC_ACQUIRE))
		usleep(1000);

	rc = seccomp_load_tsync(ctx);
	if (rc != 0)
		goto out_thread;
	rc = seccomp_sync_status(ctx, &status);
	if (rc != 0 || status.unsynced_count != 0) {
		rc = -EFAULT;
		goto out_thread;
	}
	generation = status.generation;

	/* Simulate a kernel TSYNC failure after the transaction marked rows. */
	rc = sync_load_begin(col, col->prgm_bpf, true, &load_state);
	if (rc != 0)
		goto out_thread;
	sync_load_abort(&load_state, -ESRCH, worker.tid);

	rc = seccomp_sync_status(ctx, &status);
	if (rc != 0 || status.generation != generation ||
	    status.failed_tid != worker.tid || status.failed_count != 1 ||
	    status.unsynced_count != 1 ||
	    status.synced_count + 1 != status.thread_count) {
		rc = -EFAULT;
		goto out_thread;
	}
	if (seccomp_sync_check(ctx) != -ESRCH) {
		rc = -EFAULT;
		goto out_thread;
	}

	rc = seccomp_thread_sync_status(ctx, worker.tid, &thread_status);
	if (rc != 0 || thread_status.state != SCMP_SYNC_FAILED ||
	    thread_status.generation != generation) {
		rc = -EFAULT;
		goto out_thread;
	}

	main_tid = (int)syscall(SYS_gettid);
	rc = seccomp_thread_sync_status(ctx, main_tid, &thread_status);
	if (rc != 0 || thread_status.state != SCMP_SYNC_SYNCED ||
	    thread_status.generation != generation) {
		rc = -EFAULT;
		goto out_thread;
	}

	rc = 0;
out_thread:
	worker_stop(&worker, thread);
out:
	seccomp_release(ctx);
	return (rc < 0 ? -rc : rc);
}
