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

#ifndef _FILTER_SYNC_H
#define _FILTER_SYNC_H

#include <inttypes.h>
#include <stdbool.h>
#include <stddef.h>

#include <seccomp.h>

struct db_filter_col;
struct bpf_program;

struct sync_load_state {
	struct db_filter_col *col;
	struct sync_proc *proc;
	struct sync_gen *gen;
	struct sync_prev_state *prev;
	unsigned int prev_cnt;
	uint64_t generation;
	bool tsync;
	bool active;
};

void sync_reset_state(void);

int sync_load_begin(struct db_filter_col *col,
		    const struct bpf_program *prgm, bool tsync,
		    struct sync_load_state *state);
void sync_load_commit(struct sync_load_state *state);
void sync_load_abort(struct sync_load_state *state, int err,
		     int failed_tid);

int sync_status(const struct db_filter_col *col,
		struct scmp_sync_status *status);
int sync_unsynced_threads(const struct db_filter_col *col, int *tids,
			  size_t *count);
int sync_thread_status(const struct db_filter_col *col, int tid,
		       struct scmp_thread_sync_info *status);

#endif
