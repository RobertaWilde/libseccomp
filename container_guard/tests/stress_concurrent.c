#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include "container_guard.h"

#define WRITERS		64
#define READERS		16
#define ROUNDS		128
#define READ_ITERS	12000
#define SAME_THREADS	8
#define SAME_ROUNDS	32

struct writer_arg {
	struct cg_registry *registry;
	int index;
	atomic_uint *loads_ok;
	atomic_uint *violations;
	pthread_barrier_t *barrier;
};

struct reader_arg {
	struct cg_registry *registry;
	int index;
	atomic_uint *reads_ok;
	atomic_uint *violations;
	atomic_bool *writers_done;
	pthread_barrier_t *barrier;
};

static void add_rule(struct cg_policy *policy, const char *syscall,
		     enum cg_action action, uint32_t errno_value,
		     uint32_t arg_cnt, const struct cg_arg_cmp *args)
{
	struct cg_rule *rule = &policy->rules[policy->rule_cnt++];

	rule->syscall = syscall;
	rule->action = action;
	rule->errno_value = errno_value;
	rule->arg_cnt = arg_cnt;
	if (arg_cnt)
		memcpy(rule->args, args, arg_cnt * sizeof(*args));
}

static void build_policy(struct cg_policy *policy, int index, int variant)
{
	struct cg_arg_cmp cmp = {
		.arg = 0,
		.op = CG_CMP_EQ,
		.datum_a = (uint64_t)index,
	};

	memset(policy, 0, sizeof(*policy));
	policy->default_action = CG_ACTION_ERRNO;
	policy->default_errno = EPERM;
	policy->flags = CG_POLICY_NNP;
	add_rule(policy, "getpid", CG_ACTION_ALLOW, 0, 0, NULL);
	add_rule(policy, "sched_getaffinity", CG_ACTION_ALLOW, 0, 1, &cmp);
	add_rule(policy, "getuid", CG_ACTION_ERRNO,
		 (uint32_t)(EPERM + variant), 0, NULL);
}

static const uint8_t stress_key[] = "container-guard-stress-key";

static void *writer_main(void *opaque)
{
	struct writer_arg *arg = opaque;
	char id[32];
	int round;

	snprintf(id, sizeof(id), "c%03d", arg->index);
	pthread_barrier_wait(arg->barrier);
	for (round = 0; round < ROUNDS; round++) {
		struct cg_policy policy;
		uint8_t *blob = NULL;
		size_t blob_len = 0;
		uint64_t generation = 0;
		int rc;

		build_policy(&policy, arg->index, round & 1);
		rc = cg_policy_seal(id, &policy, stress_key,
				    sizeof(stress_key) - 1, &blob, &blob_len);
		if (rc != CG_OK) {
			atomic_fetch_add(arg->violations, 1);
			continue;
		}
		rc = cg_registry_load(arg->registry, blob, blob_len, &generation);
		cg_blob_free(blob);
		if (rc != CG_OK || generation == 0) {
			atomic_fetch_add(arg->violations, 1);
			continue;
		}
		atomic_fetch_add(arg->loads_ok, 1);
	}
	return NULL;
}

static int check_snapshot(const struct cg_policy_snapshot *snapshot, int index)
{
	struct cg_call call;
	struct cg_decision decision;

	memset(&call, 0, sizeof(call));
	call.nr = SYS_getpid;
	if (cg_snapshot_decide(snapshot, &call, &decision) != CG_OK ||
	    decision.action != CG_ACTION_ALLOW)
		return -1;

	call.nr = SYS_sched_getaffinity;
	call.args[0] = (uint64_t)index;
	if (cg_snapshot_decide(snapshot, &call, &decision) != CG_OK ||
	    decision.action != CG_ACTION_ALLOW)
		return -2;
	call.args[0] = (uint64_t)(index + 1);
	if (cg_snapshot_decide(snapshot, &call, &decision) != CG_OK ||
	    decision.action != CG_ACTION_ERRNO ||
	    decision.errno_value != EPERM)
		return -3;

	call.nr = SYS_getuid;
	if (cg_snapshot_decide(snapshot, &call, &decision) != CG_OK ||
	    decision.action != CG_ACTION_ERRNO ||
	    (decision.errno_value != EPERM && decision.errno_value != ENOENT))
		return -4;
	return 0;
}

static void *reader_main(void *opaque)
{
	struct reader_arg *arg = opaque;
	unsigned int i = 0;

	pthread_barrier_wait(arg->barrier);
	while (i < READ_ITERS) {
		char id[32];
		struct cg_policy_snapshot *snapshot = NULL;
		int target;
		int rc;

		target = (int)((i * 17U + (unsigned int)arg->index) % WRITERS);
		snprintf(id, sizeof(id), "c%03d", target);
		rc = cg_registry_effective(arg->registry, id, &snapshot);
		if (rc == CG_ERR_NOTFOUND && !atomic_load(arg->writers_done)) {
			sched_yield();
			continue;
		}
		if (rc != CG_OK) {
			atomic_fetch_add(arg->violations, 1);
			i++;
			continue;
		}
		{
			int verr = cg_snapshot_verify(snapshot);
			int ck = check_snapshot(snapshot, target);
			int idcmp = strcmp(cg_snapshot_container_id(snapshot),
					   id);

			if (verr != CG_OK || ck != 0 || idcmp != 0) {
				atomic_fetch_add(arg->violations, 1);
				cg_snapshot_release(snapshot);
				i++;
				continue;
			}
		}
		atomic_fetch_add(arg->reads_ok, 1);
		cg_snapshot_release(snapshot);
		i++;
	}
	return NULL;
}

static int run_isolation_stress(void)
{
	struct cg_registry *registry;
	struct writer_arg writers[WRITERS];
	struct reader_arg readers[READERS];
	pthread_t writer_threads[WRITERS];
	pthread_t reader_threads[READERS];
	pthread_barrier_t barrier;
	atomic_uint loads_ok = 0, reads_ok = 0, violations = 0;
	atomic_bool writers_done = false;
	unsigned int i;
	int rc = 0;

	registry = cg_registry_create(stress_key, sizeof(stress_key) - 1);
	if (!registry) {
		fprintf(stderr, "registry create failed\n");
		return 1;
	}
	pthread_barrier_init(&barrier, NULL, WRITERS + READERS);
	for (i = 0; i < WRITERS; i++) {
		writers[i] = (struct writer_arg){
			.registry = registry,
			.index = (int)i,
			.loads_ok = &loads_ok,
			.violations = &violations,
			.barrier = &barrier,
		};
		pthread_create(&writer_threads[i], NULL, writer_main, &writers[i]);
	}
	for (i = 0; i < READERS; i++) {
		readers[i] = (struct reader_arg){
			.registry = registry,
			.index = (int)i,
			.reads_ok = &reads_ok,
			.violations = &violations,
			.writers_done = &writers_done,
			.barrier = &barrier,
		};
		pthread_create(&reader_threads[i], NULL, reader_main,
			       &readers[i]);
	}

	for (i = 0; i < WRITERS; i++)
		pthread_join(writer_threads[i], NULL);
	atomic_store(&writers_done, true);
	for (i = 0; i < READERS; i++)
		pthread_join(reader_threads[i], NULL);

	printf("isolation: containers=%d writers=%d rounds=%d reads=%d "
	       "loads_ok=%u reads_ok=%u violations=%u\n",
	       WRITERS, WRITERS, ROUNDS, READERS * READ_ITERS,
	       atomic_load(&loads_ok), atomic_load(&reads_ok),
	       atomic_load(&violations));

	if (atomic_load(&loads_ok) != WRITERS * ROUNDS)
		rc = 1;
	if (atomic_load(&reads_ok) == 0)
		rc = 1;
	if (atomic_load(&violations) != 0)
		rc = 1;
	if (cg_registry_container_count(registry) != WRITERS)
		rc = 1;

	pthread_barrier_destroy(&barrier);
	cg_registry_destroy(registry);
	return rc;
}

struct same_arg {
	struct cg_registry *registry;
	int index;
	uint64_t generation;
	uint32_t marker;
	atomic_uint *violations;
	pthread_barrier_t *barrier;
};

static void *same_writer(void *opaque)
{
	struct same_arg *arg = opaque;
	struct cg_policy policy;
	uint8_t *blob = NULL;
	size_t blob_len = 0;
	uint64_t generation = 0;
	int rc;

	pthread_barrier_wait(arg->barrier);
	memset(&policy, 0, sizeof(policy));
	policy.default_action = CG_ACTION_ALLOW;
	policy.flags = CG_POLICY_NNP;
	add_rule(&policy, "getuid", CG_ACTION_ERRNO,
		 (uint32_t)(EPERM + arg->index), 0, NULL);
	rc = cg_policy_seal("shared", &policy, stress_key,
			    sizeof(stress_key) - 1, &blob, &blob_len);
	if (rc == CG_OK)
		rc = cg_registry_load(arg->registry, blob, blob_len,
				      &generation);
	cg_blob_free(blob);
	if (rc != CG_OK || generation == 0) {
		atomic_fetch_add(arg->violations, 1);
		return NULL;
	}
	arg->generation = generation;
	return NULL;
}

static int run_same_container_stress(void)
{
	struct cg_registry *registry;
	struct same_arg args[SAME_THREADS];
	pthread_t threads[SAME_THREADS];
	pthread_barrier_t barrier;
	atomic_uint violations = 0;
	struct cg_policy_snapshot *snapshot = NULL;
	struct cg_call call = { .nr = SYS_getuid };
	struct cg_decision decision;
	int found = 0;
	unsigned int i;
	int rc = 0;

	registry = cg_registry_create(stress_key, sizeof(stress_key) - 1);
	if (!registry)
		return 1;
	pthread_barrier_init(&barrier, NULL, SAME_THREADS);
	for (i = 0; i < SAME_THREADS; i++) {
		args[i] = (struct same_arg){
			.registry = registry,
			.index = (int)i,
			.marker = (uint32_t)(EPERM + i),
			.violations = &violations,
			.barrier = &barrier,
		};
		pthread_create(&threads[i], NULL, same_writer, &args[i]);
	}
	for (i = 0; i < SAME_THREADS; i++)
		pthread_join(threads[i], NULL);
	pthread_barrier_destroy(&barrier);

	if (cg_registry_effective(registry, "shared", &snapshot) != CG_OK ||
	    cg_snapshot_verify(snapshot) != CG_OK ||
	    cg_snapshot_decide(snapshot, &call, &decision) != CG_OK) {
		rc = 1;
	} else {
		unsigned int unique = 1;

		for (i = 0; i < SAME_THREADS; i++) {
			unsigned int j;

			if (args[i].generation == 0)
				unique = 0;
			for (j = 0; j < i; j++) {
				if (args[i].generation == args[j].generation)
					unique = 0;
			}
		}
		for (i = 0; i < SAME_THREADS; i++) {
			if (args[i].generation ==
			    cg_snapshot_generation(snapshot) &&
			    args[i].marker == decision.errno_value)
				found++;
		}
		if (!unique)
			rc = 1;
	}

	printf("same-container: threads=%d generations=%llu found=%d "
	       "violations=%u\n", SAME_THREADS,
	       (unsigned long long)cg_snapshot_generation(snapshot),
	       found, atomic_load(&violations));
	if (found != 1 || atomic_load(&violations) != 0)
		rc = 1;

	cg_snapshot_release(snapshot);
	cg_registry_destroy(registry);
	return rc;
}

int main(void)
{
	struct timespec start, end;
	double elapsed;
	int rc;

	clock_gettime(CLOCK_MONOTONIC, &start);
	rc = run_isolation_stress();
	if (rc == 0)
		rc = run_same_container_stress();
	clock_gettime(CLOCK_MONOTONIC, &end);
	elapsed = (double)(end.tv_sec - start.tv_sec) +
		  (double)(end.tv_nsec - start.tv_nsec) / 1e9;

	printf("elapsed=%.3fs\n", elapsed);
	if (rc == 0) {
		printf("STRESS_CONTAINER_GUARD_PASS\n");
		return 0;
	}
	printf("STRESS_CONTAINER_GUARD_FAIL\n");
	return 1;
}
