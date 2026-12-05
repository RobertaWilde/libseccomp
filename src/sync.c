/**
 * Seccomp Filter Synchronization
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

#define _GNU_SOURCE

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

#include <seccomp.h>

#include "arch.h"
#include "db.h"
#include "gen_bpf.h"
#include "helper.h"
#include "sync.h"
#include "system.h"

#define STATE_BUCKETS_MIN	64U
#define STATE_BUCKETS_LOAD	3U
#define STATE_BUCKETS_DIV	4U
#define STATE_GENERATION_MAX	64U
#define STATE_STATUS_BUFFER	8192U

struct sync_gen {
	uint64_t id;
	uint64_t hash;
	size_t size;
	enum scmp_sync_state state;
	pid_t failed_tid;
	int error;

	struct sync_gen *next;
};

struct sync_thread {
	pid_t pid;
	pid_t tid;
	uint64_t generation;
	enum scmp_sync_state state;
	int error;
	uint64_t scan_epoch;

	struct sync_thread *next;
};

struct sync_prev_state {
	struct sync_thread *thread;
	uint64_t generation;
	enum scmp_sync_state state;
	int error;
};

struct sync_proc {
	pid_t pid;
	uint64_t next_generation;
	uint64_t current_generation;
	bool fully_synced;
	unsigned int filter_count;
	int last_error;
	pid_t last_failed_tid;
	uint64_t last_failed_generation;

	uint64_t scan_epoch;
	unsigned int thread_cnt;
	unsigned int bucket_cnt;
	struct sync_thread **buckets;

	unsigned int gen_cnt;
	struct sync_gen *generations;

	struct sync_proc *next;
};

static struct sync_proc *process_table;
static struct sync_proc *active_process;
static volatile pid_t state_lock;

/**
 * Acquire the synchronization table lock
 *
 */
static void _sync_lock(void)
{
	pid_t pid;
	pid_t owner;

	pid = getpid();
	while ((owner = __atomic_exchange_n(&state_lock, pid,
					   __ATOMIC_ACQUIRE)) != 0) {
		/* A forked child can inherit the lock while its parent is in a
		 * critical section; the child only has one thread so it is safe
		 * to take over the inherited lock. */
		if (owner != pid)
			__atomic_store_n(&state_lock, 0, __ATOMIC_RELAXED);
		while (__atomic_load_n(&state_lock, __ATOMIC_RELAXED) == pid)
			;
	}
}

/**
 * Release the synchronization table lock
 *
 */
static void _sync_unlock(void)
{
	__atomic_store_n(&state_lock, 0, __ATOMIC_RELEASE);
}

/**
 * Return the current thread ID
 *
 */
static pid_t _sync_tid(void)
{
	return (pid_t)syscall(SYS_gettid);
}

/**
 * Hash a thread ID into the per-process thread table
 *
 */
static unsigned int _sync_tid_hash(pid_t tid, unsigned int bucket_cnt)
{
	uint32_t value = (uint32_t)tid;

	value = (value ^ (value >> 16)) * 0x45d9f3bU;
	value = (value ^ (value >> 16)) * 0x45d9f3bU;
	value ^= value >> 16;

	return value & (bucket_cnt - 1);
}

/**
 * Allocate a new process table entry
 *
 */
static struct sync_proc *_sync_proc_new(pid_t pid)
{
	struct sync_proc *proc;

	proc = zmalloc(sizeof(*proc));
	if (proc == NULL)
		return NULL;

	proc->bucket_cnt = STATE_BUCKETS_MIN;
	proc->buckets = zmalloc(sizeof(*proc->buckets) * proc->bucket_cnt);
	if (proc->buckets == NULL) {
		free(proc);
		return NULL;
	}
	proc->pid = pid;

	return proc;
}

/**
 * Free a process table entry
 *
 */
static void _sync_proc_free(struct sync_proc *proc)
{
	unsigned int iter;
	struct sync_thread *thread;
	struct sync_gen *gen;

	if (proc == NULL)
		return;

	for (iter = 0; iter < proc->bucket_cnt; iter++) {
		while ((thread = proc->buckets[iter]) != NULL) {
			proc->buckets[iter] = thread->next;
			free(thread);
		}
	}
	free(proc->buckets);

	while ((gen = proc->generations) != NULL) {
		proc->generations = gen->next;
		free(gen);
	}

	free(proc);
}

/**
 * Find a process table entry
 *
 */
static struct sync_proc *_sync_proc_find(pid_t pid)
{
	struct sync_proc *proc;

	for (proc = process_table; proc != NULL; proc = proc->next) {
		if (proc->pid == pid)
			return proc;
	}
	return NULL;
}

/**
 * Find the first thread row for a generation
 *
 */
static bool _sync_proc_has_generation(const struct sync_proc *proc,
				      uint64_t generation)
{
	unsigned int iter;
	struct sync_thread *thread;

	for (iter = 0; iter < proc->bucket_cnt; iter++) {
		for (thread = proc->buckets[iter]; thread != NULL;
		     thread = thread->next) {
			if (thread->generation == generation)
				return true;
		}
	}
	return false;
}

/**
 * Remove stale filter generations while keeping a small history
 *
 */
static void _sync_gen_prune(struct sync_proc *proc)
{
	struct sync_gen **cursor;
	struct sync_gen *gen;
	unsigned int kept = 0;

	cursor = &proc->generations;
	while ((gen = *cursor) != NULL) {
		if (kept < STATE_GENERATION_MAX ||
		    gen->id == proc->current_generation ||
		    gen->id == proc->last_failed_generation ||
		    _sync_proc_has_generation(proc, gen->id)) {
			kept++;
			cursor = &gen->next;
		} else {
			*cursor = gen->next;
			free(gen);
			proc->gen_cnt--;
		}
	}
}

/**
 * Add a filter generation
 *
 */
static struct sync_gen *_sync_gen_add(struct sync_proc *proc, uint64_t id,
				      uint64_t hash, size_t size)
{
	struct sync_gen *gen;

	gen = zmalloc(sizeof(*gen));
	if (gen == NULL)
		return NULL;

	gen->id = id;
	gen->hash = hash;
	gen->size = size;
	gen->state = SCMP_SYNC_PENDING;
	gen->next = proc->generations;
	proc->generations = gen;
	proc->gen_cnt++;

	return gen;
}

/**
 * Find a filter generation row
 *
 */
static struct sync_gen *_sync_gen_find(struct sync_proc *proc, uint64_t id)
{
	struct sync_gen *gen;

	for (gen = proc->generations; gen != NULL; gen = gen->next) {
		if (gen->id == id)
			return gen;
	}
	return NULL;
}

/**
 * Remove a filter generation row
 *
 */
static void _sync_gen_remove(struct sync_proc *proc, struct sync_gen *gen)
{
	struct sync_gen **cursor;

	if (proc == NULL || gen == NULL)
		return;

	for (cursor = &proc->generations; *cursor != NULL;
	     cursor = &(*cursor)->next) {
		if (*cursor == gen) {
			*cursor = gen->next;
			free(gen);
			proc->gen_cnt--;
			return;
		}
	}
}

/**
 * Rebuild the per-process thread hash table
 *
 */
static int _sync_thread_rehash(struct sync_proc *proc, unsigned int bucket_cnt)
{
	struct sync_thread **buckets;
	struct sync_thread *thread;
	struct sync_thread *next;
	unsigned int iter;
	unsigned int bucket;

	buckets = zmalloc(sizeof(*buckets) * bucket_cnt);
	if (buckets == NULL)
		return -ENOMEM;

	for (iter = 0; iter < proc->bucket_cnt; iter++) {
		for (thread = proc->buckets[iter]; thread != NULL;
		     thread = next) {
			next = thread->next;
			bucket = _sync_tid_hash(thread->tid, bucket_cnt);
			thread->next = buckets[bucket];
			buckets[bucket] = thread;
		}
	}

	free(proc->buckets);
	proc->buckets = buckets;
	proc->bucket_cnt = bucket_cnt;

	return 0;
}

/**
 * Look up a thread row in a process table
 *
 */
static struct sync_thread *_sync_thread_find(struct sync_proc *proc, pid_t tid)
{
	struct sync_thread *thread;

	for (thread = proc->buckets[_sync_tid_hash(tid, proc->bucket_cnt)];
	     thread != NULL; thread = thread->next) {
		if (thread->tid == tid)
			return thread;
	}
	return NULL;
}

/**
 * Read a thread's seccomp mode and filter count from procfs
 *
 */
static int _sync_thread_procfs(pid_t tid, int *mode, int *filter_cnt)
{
	int fd;
	ssize_t rc;
	char path[64];
	char buf[STATE_STATUS_BUFFER];
	char *line;
	char *save;

	snprintf(path, sizeof(path), "/proc/self/task/%d/status", tid);
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -errno;

	rc = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (rc <= 0)
		return -EFAULT;
	buf[rc] = '\0';

	*mode = -1;
	*filter_cnt = -1;
	for (line = strtok_r(buf, "\n", &save);
	     line != NULL;
	     line = strtok_r(NULL, "\n", &save)) {
		if (sscanf(line, "Seccomp: %d", mode) == 1)
			continue;
		if (sscanf(line, "Seccomp_filters: %d", filter_cnt) == 1)
			continue;
	}

	return 0;
}

/**
 * Determine the inherited state of a newly discovered thread
 *
 */
static void _sync_thread_classify(struct sync_proc *proc,
				  struct sync_thread *thread)
{
	int mode = -1;
	int filter_cnt = -1;

	if (proc->current_generation == 0) {
		thread->state = SCMP_SYNC_UNSYNCED;
		thread->generation = 0;
		return;
	}

	if (proc->fully_synced) {
		thread->state = SCMP_SYNC_SYNCED;
		thread->generation = proc->current_generation;
		return;
	}

	if (_sync_thread_procfs(thread->tid, &mode, &filter_cnt) == 0 &&
	    mode == SECCOMP_MODE_FILTER && filter_cnt >= 0 &&
	    proc->filter_count > 0 &&
	    (unsigned int)filter_cnt >= proc->filter_count) {
		thread->state = SCMP_SYNC_SYNCED;
		thread->generation = proc->current_generation;
		return;
	}

	thread->state = SCMP_SYNC_UNSYNCED;
	thread->generation = 0;
}

/**
 * Add a thread row to a process table
 *
 */
static struct sync_thread *_sync_thread_add(struct sync_proc *proc, pid_t tid,
					    uint64_t scan_epoch)
{
	struct sync_thread *thread;
	unsigned int bucket;

	if (proc->thread_cnt + 1 >
	    proc->bucket_cnt * STATE_BUCKETS_LOAD / STATE_BUCKETS_DIV) {
		if (_sync_thread_rehash(proc, proc->bucket_cnt * 2) < 0)
			return NULL;
	}

	thread = zmalloc(sizeof(*thread));
	if (thread == NULL)
		return NULL;

	thread->pid = proc->pid;
	thread->tid = tid;
	thread->scan_epoch = scan_epoch;
	_sync_thread_classify(proc, thread);

	bucket = _sync_tid_hash(tid, proc->bucket_cnt);
	thread->next = proc->buckets[bucket];
	proc->buckets[bucket] = thread;
	proc->thread_cnt++;

	return thread;
}

/**
 * Mark a thread as seen in the current table scan
 *
 */
static int _sync_thread_touch(struct sync_proc *proc, pid_t tid,
			      uint64_t scan_epoch)
{
	struct sync_thread *thread;

	thread = _sync_thread_find(proc, tid);
	if (thread != NULL) {
		thread->scan_epoch = scan_epoch;
		return 0;
	}

	thread = _sync_thread_add(proc, tid, scan_epoch);
	if (thread == NULL)
		return -ENOMEM;

	return 0;
}

/**
 * Remove threads which are no longer present
 *
 */
static void _sync_thread_prune(struct sync_proc *proc, uint64_t scan_epoch)
{
	struct sync_thread **cursor;
	struct sync_thread *thread;
	unsigned int iter;

	for (iter = 0; iter < proc->bucket_cnt; iter++) {
		cursor = &proc->buckets[iter];
		while ((thread = *cursor) != NULL) {
			if (thread->scan_epoch != scan_epoch) {
				*cursor = thread->next;
				free(thread);
				proc->thread_cnt--;
			} else {
				cursor = &thread->next;
			}
		}
	}
}

/**
 * Refresh the per-process thread table from procfs
 *
 */
static int _sync_thread_scan(struct sync_proc *proc)
{
	DIR *dir;
	struct dirent *entry;
	char *end;
	long tid;
	int rc = 0;
	uint64_t scan_epoch;

	scan_epoch = ++proc->scan_epoch;
	dir = opendir("/proc/self/task");
	if (dir != NULL) {
		while ((entry = readdir(dir)) != NULL) {
			errno = 0;
			tid = strtol(entry->d_name, &end, 10);
			if (errno != 0 || end == entry->d_name || *end != '\0' ||
			    tid <= 0 || tid > INT_MAX)
				continue;
			if (_sync_thread_touch(proc, (pid_t)tid, scan_epoch) < 0) {
				rc = -ENOMEM;
				break;
			}
		}
		closedir(dir);
		if (rc == 0)
			_sync_thread_prune(proc, scan_epoch);
	} else {
		if (_sync_thread_touch(proc, _sync_tid(), scan_epoch) < 0)
			rc = -ENOMEM;
	}

	return rc;
}

/**
 * Seed a process table entry after fork
 *
 */
static int _sync_proc_seed_fork(struct sync_proc *proc,
				const struct sync_proc *parent)
{
	struct sync_gen *parent_gen;
	struct sync_gen *gen;
	struct sync_thread *thread;
	int rc;

	proc->next_generation = parent->next_generation;
	proc->current_generation = parent->current_generation;
	proc->fully_synced = true;
	proc->filter_count = parent->filter_count;

	if (proc->current_generation == 0)
		return 0;

	parent_gen = _sync_gen_find((struct sync_proc *)parent,
				    proc->current_generation);
	if (parent_gen == NULL)
		return 0;

	gen = _sync_gen_add(proc, parent_gen->id, parent_gen->hash,
			    parent_gen->size);
	if (gen == NULL)
		return -ENOMEM;
	gen->state = SCMP_SYNC_SYNCED;

	thread = _sync_thread_add(proc, _sync_tid(), proc->scan_epoch);
	if (thread == NULL)
		return -ENOMEM;
	thread->state = SCMP_SYNC_SYNCED;
	thread->generation = proc->current_generation;
	thread->error = 0;

	rc = _sync_thread_scan(proc);
	return rc;
}

/**
 * Get the current process table entry
 *
 */
static struct sync_proc *_sync_proc_get(void)
{
	struct sync_proc *proc;
	struct sync_proc *parent;
	struct sync_proc **cursor;
	struct sync_proc *stale;
	pid_t pid;
	int rc;

	pid = getpid();
	if (active_process != NULL && active_process->pid == pid)
		return active_process;

	proc = _sync_proc_find(pid);
	if (proc != NULL) {
		active_process = proc;
		return proc;
	}

	proc = _sync_proc_new(pid);
	if (proc == NULL)
		return NULL;

	parent = active_process;
	if (parent != NULL && parent->pid != pid)
		rc = _sync_proc_seed_fork(proc, parent);
	else
		rc = _sync_thread_scan(proc);
	if (rc < 0) {
		_sync_proc_free(proc);
		return NULL;
	}

	proc->next = process_table;
	process_table = proc;
	active_process = proc;

	/* A forked child only needs the state inherited from its parent. */
	cursor = &process_table;
	while ((stale = *cursor) != NULL) {
		if (stale == proc) {
			cursor = &stale->next;
			continue;
		}
		*cursor = stale->next;
		_sync_proc_free(stale);
	}

	return proc;
}

/**
 * Hash a generated BPF program
 *
 */
static uint64_t _sync_program_hash(const struct bpf_program *prgm)
{
	uint64_t hash = 1469598103934665603ULL;
	const unsigned char *buf;
	size_t size;
	size_t iter;

	if (prgm == NULL || prgm->blks == NULL)
		return 0;

	buf = (const unsigned char *)prgm->blks;
	size = BPF_PGM_SIZE(prgm);
	for (iter = 0; iter < size; iter++) {
		hash ^= buf[iter];
		hash *= 1099511628211ULL;
	}

	return hash;
}

/**
 * Reset the synchronization table
 *
 * This function drops all process, thread, generation, and sync state
 * information.  It is primarily used when the library's global state is reset.
 *
 */
void sync_reset_state(void)
{
	struct sync_proc *proc;

	_sync_lock();
	while ((proc = process_table) != NULL) {
		process_table = proc->next;
		_sync_proc_free(proc);
	}
	active_process = NULL;
	_sync_unlock();
}

/**
 * Begin a filter load transaction
 *
 * This function snapshots the existing thread state and marks the affected
 * rows pending.  The table lock is held until sync_load_commit() or
 * sync_load_abort() is called.
 *
 */
int sync_load_begin(struct db_filter_col *col,
		    const struct bpf_program *prgm, bool tsync,
		    struct sync_load_state *state)
{
	struct sync_proc *proc;
	struct sync_thread *thread;
	struct sync_prev_state *prev;
	struct sync_gen *gen;
	uint64_t id;
	uint64_t hash;
	unsigned int iter;
	unsigned int prev_cnt = 0;
	unsigned int prev_pos = 0;
	pid_t tid;

	if (col == NULL || prgm == NULL || state == NULL)
		return -EINVAL;

	memset(state, 0, sizeof(*state));
	_sync_lock();

	proc = _sync_proc_get();
	if (proc == NULL) {
		_sync_unlock();
		return -ENOMEM;
	}

	if (_sync_thread_scan(proc) < 0) {
		_sync_unlock();
		return -ENOMEM;
	}

	prev_cnt = tsync ? proc->thread_cnt : 1;
	prev = zmalloc(sizeof(*prev) * prev_cnt);
	if (prev == NULL) {
		_sync_unlock();
		return -ENOMEM;
	}

	id = proc->next_generation + 1;
	if (id == 0)
		id = 1;
	proc->next_generation = id;
	hash = _sync_program_hash(prgm);
	gen = _sync_gen_add(proc, id, hash, BPF_PGM_SIZE(prgm));
	if (gen == NULL) {
		free(prev);
		_sync_unlock();
		return -ENOMEM;
	}

	tid = _sync_tid();
	if (tsync) {
		for (iter = 0; iter < proc->bucket_cnt; iter++) {
			for (thread = proc->buckets[iter]; thread != NULL;
			     thread = thread->next) {
				prev[prev_pos].thread = thread;
				prev[prev_pos].generation =
					thread->generation;
				prev[prev_pos].state = thread->state;
				prev[prev_pos].error = thread->error;
				prev_pos++;

				thread->state = SCMP_SYNC_PENDING;
				thread->generation = id;
				thread->error = 0;
			}
		}
	} else {
		thread = _sync_thread_find(proc, tid);
		if (thread == NULL) {
			thread = _sync_thread_add(proc, tid, proc->scan_epoch);
			if (thread == NULL) {
				_sync_gen_remove(proc, gen);
				free(prev);
				_sync_unlock();
				return -ENOMEM;
			}
		}
		prev[prev_pos].thread = thread;
		prev[prev_pos].generation = thread->generation;
		prev[prev_pos].state = thread->state;
		prev[prev_pos].error = thread->error;
		prev_pos++;

		thread->state = SCMP_SYNC_PENDING;
		thread->generation = id;
		thread->error = 0;
	}

	state->col = col;
	state->proc = proc;
	state->gen = gen;
	state->prev = prev;
	state->prev_cnt = prev_pos;
	state->generation = id;
	state->tsync = tsync;
	state->active = true;

	return 0;
}

/**
 * Commit a filter load transaction
 *
 */
void sync_load_commit(struct sync_load_state *state)
{
	struct sync_thread *thread;
	struct sync_gen *gen;
	int mode = -1;
	int filter_cnt = -1;
	unsigned int iter;

	if (state == NULL || !state->active)
		return;

	gen = state->gen;
	gen->state = SCMP_SYNC_SYNCED;
	gen->failed_tid = 0;
	gen->error = 0;

	for (iter = 0; iter < state->prev_cnt; iter++) {
		thread = state->prev[iter].thread;
		thread->state = SCMP_SYNC_SYNCED;
		thread->generation = state->generation;
		thread->error = 0;
	}

	state->proc->current_generation = state->generation;
	state->proc->fully_synced = state->tsync;
	state->proc->last_error = 0;
	state->proc->last_failed_tid = 0;

	if (_sync_thread_procfs(_sync_tid(), &mode, &filter_cnt) == 0 &&
	    mode == SECCOMP_MODE_FILTER && filter_cnt >= 0)
		state->proc->filter_count = (unsigned int)filter_cnt;
	else if (state->proc->filter_count > 0)
		state->proc->filter_count++;
	else
		state->proc->filter_count = 1;

	_sync_thread_scan(state->proc);
	if (state->proc->thread_cnt <= 1)
		state->proc->fully_synced = true;
	_sync_gen_prune(state->proc);

	if (state->col != NULL) {
		state->col->sync_generation = state->generation;
		state->col->sync_filter_hash = gen->hash;
		state->col->sync_loaded = true;
	}

	free(state->prev);
	state->prev = NULL;
	state->prev_cnt = 0;
	state->active = false;
	_sync_unlock();
}

/**
 * Abort a filter load transaction and restore the previous thread state
 *
 */
void sync_load_abort(struct sync_load_state *state, int err, int failed_tid)
{
	struct sync_thread *failed = NULL;
	struct sync_thread *thread;
	struct sync_gen *gen;
	unsigned int iter;

	if (state == NULL || !state->active)
		return;

	gen = state->gen;
	gen->state = SCMP_SYNC_FAILED;
	gen->error = err;
	gen->failed_tid = failed_tid;

	if (failed_tid > 0)
		failed = _sync_thread_find(state->proc, failed_tid);

	for (iter = 0; iter < state->prev_cnt; iter++) {
		thread = state->prev[iter].thread;
		thread->generation = state->prev[iter].generation;
		thread->state = state->prev[iter].state;
		thread->error = state->prev[iter].error;
		if (thread == failed) {
			thread->state = SCMP_SYNC_FAILED;
			thread->error = err;
		}
	}

	state->proc->last_error = err;
	state->proc->last_failed_tid = failed_tid;
	state->proc->last_failed_generation = state->generation;
	_sync_gen_prune(state->proc);

	free(state->prev);
	state->prev = NULL;
	state->prev_cnt = 0;
	state->active = false;
	_sync_unlock();
}

/**
 * Collect synchronization status for a filter generation
 *
 */
int sync_status(const struct db_filter_col *col,
		struct scmp_sync_status *status)
{
	struct sync_proc *proc;
	struct sync_thread *thread;
	unsigned int iter;
	int failed_tid = 0;

	if (col == NULL || status == NULL)
		return -EINVAL;
	if (!col->sync_loaded || col->sync_generation == 0)
		return -ENOENT;

	memset(status, 0, sizeof(*status));
	_sync_lock();

	proc = _sync_proc_get();
	if (proc == NULL) {
		_sync_unlock();
		return -ENOMEM;
	}
	if (_sync_thread_scan(proc) < 0) {
		_sync_unlock();
		return -ENOMEM;
	}

	status->pid = proc->pid;
	status->tid = _sync_tid();
	status->generation = col->sync_generation;
	status->filter_hash = col->sync_filter_hash;
	status->thread_count = proc->thread_cnt;
	status->last_error = proc->last_error;

	for (iter = 0; iter < proc->bucket_cnt; iter++) {
		for (thread = proc->buckets[iter]; thread != NULL;
		     thread = thread->next) {
			if (thread->state == SCMP_SYNC_SYNCED &&
			    thread->generation == col->sync_generation &&
			    proc->current_generation == col->sync_generation) {
				status->synced_count++;
				continue;
			}

			status->unsynced_count++;
			if (thread->state == SCMP_SYNC_FAILED ||
			    (proc->last_failed_tid > 0 &&
			     thread->tid == proc->last_failed_tid)) {
				status->failed_count++;
				if (failed_tid == 0)
					failed_tid = thread->tid;
			}
		}
	}

	if (failed_tid == 0 && proc->last_failed_tid > 0)
		failed_tid = proc->last_failed_tid;
	status->failed_tid = failed_tid;

	_sync_unlock();
	return 0;
}

/**
 * Return the list of threads which do not have the requested filter generation
 *
 */
int sync_unsynced_threads(const struct db_filter_col *col, int *tids,
			  size_t *count)
{
	struct sync_proc *proc;
	struct sync_thread *thread;
	size_t capacity;
	size_t needed = 0;
	size_t written = 0;
	unsigned int iter;
	int rc = 0;

	if (col == NULL || count == NULL)
		return -EINVAL;
	if (!col->sync_loaded || col->sync_generation == 0)
		return -ENOENT;

	capacity = *count;
	_sync_lock();

	proc = _sync_proc_get();
	if (proc == NULL) {
		_sync_unlock();
		return -ENOMEM;
	}
	if (_sync_thread_scan(proc) < 0) {
		_sync_unlock();
		return -ENOMEM;
	}

	for (iter = 0; iter < proc->bucket_cnt; iter++) {
		for (thread = proc->buckets[iter]; thread != NULL;
		     thread = thread->next) {
			if (thread->state == SCMP_SYNC_SYNCED &&
			    thread->generation == col->sync_generation &&
			    proc->current_generation == col->sync_generation)
				continue;
			if (tids != NULL && written < capacity)
				tids[written++] = thread->tid;
			needed++;
		}
	}

	*count = needed;
	if (tids != NULL && capacity < needed)
		rc = -ERANGE;

	_sync_unlock();
	return rc;
}

/**
 * Get the synchronization state for a specific thread
 *
 */
int sync_thread_status(const struct db_filter_col *col, int tid,
		       struct scmp_thread_sync_info *status)
{
	struct sync_proc *proc;
	struct sync_thread *thread;
	int rc = 0;

	if (col == NULL || status == NULL || tid <= 0)
		return -EINVAL;
	if (!col->sync_loaded || col->sync_generation == 0)
		return -ENOENT;

	memset(status, 0, sizeof(*status));
	_sync_lock();

	proc = _sync_proc_get();
	if (proc == NULL) {
		_sync_unlock();
		return -ENOMEM;
	}
	if (_sync_thread_scan(proc) < 0) {
		_sync_unlock();
		return -ENOMEM;
	}

	thread = _sync_thread_find(proc, tid);
	if (thread == NULL) {
		rc = -ENOENT;
		goto out;
	}

	status->pid = proc->pid;
	status->tid = thread->tid;
	status->generation = thread->generation;
	status->error = thread->error;
	status->state = thread->state;
	if (status->state == SCMP_SYNC_SYNCED &&
	    (thread->generation != col->sync_generation ||
	     proc->current_generation != col->sync_generation))
		status->state = SCMP_SYNC_UNSYNCED;

out:
	_sync_unlock();
	return rc;
}
