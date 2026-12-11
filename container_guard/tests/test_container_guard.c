#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include "container_guard.h"

static int checks;
static int failures;

#define CHECK(cond) do { \
	checks++; \
	if (!(cond)) { \
		failures++; \
		fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
	} \
} while (0)

#define CHECK_ERR(expr, want) do { \
	int _rc = (expr); \
	checks++; \
	if (_rc != (want)) { \
		failures++; \
		fprintf(stderr, "FAIL %s:%d: %s -> %d (%s), want %d (%s)\n", \
			__FILE__, __LINE__, #expr, _rc, cg_strerror(_rc), \
			(want), cg_strerror(want)); \
	} \
} while (0)

static void policy_allow(struct cg_policy *policy)
{
	memset(policy, 0, sizeof(*policy));
	policy->default_action = CG_ACTION_ALLOW;
	policy->flags = CG_POLICY_NNP;
}

static void policy_deny(struct cg_policy *policy)
{
	memset(policy, 0, sizeof(*policy));
	policy->default_action = CG_ACTION_ERRNO;
	policy->default_errno = EPERM;
	policy->flags = CG_POLICY_NNP;
}

static void add_rule(struct cg_policy *policy, const char *syscall,
		     enum cg_action action, uint32_t errno_value,
		     uint32_t arg_cnt, const struct cg_arg_cmp *args)
{
	struct cg_rule *rule;

	rule = &policy->rules[policy->rule_cnt++];
	rule->syscall = syscall;
	rule->action = action;
	rule->errno_value = errno_value;
	rule->arg_cnt = arg_cnt;
	if (arg_cnt)
		memcpy(rule->args, args, arg_cnt * sizeof(*args));
}

static void add_allow(struct cg_policy *policy, const char *syscall)
{
	add_rule(policy, syscall, CG_ACTION_ALLOW, 0, 0, NULL);
}

static int seal(struct cg_policy *policy, const char *id,
		const uint8_t *key, size_t key_len,
		uint8_t **blob, size_t *blob_len)
{
	return cg_policy_seal(id, policy, key, key_len, blob, blob_len);
}

static void load_and_get(struct cg_registry *registry,
			 const uint8_t *blob, size_t blob_len,
			 const char *id,
			 struct cg_policy_snapshot **snapshot,
			 uint64_t *generation)
{
	uint64_t gen = 0;
	int rc;

	rc = cg_registry_load(registry, blob, blob_len, &gen);
	CHECK_ERR(rc, CG_OK);
	if (rc != CG_OK)
		return;
	if (generation)
		*generation = gen;
	rc = cg_registry_effective(registry, id, snapshot);
	CHECK_ERR(rc, CG_OK);
}

static void test_validation(void)
{
	struct cg_policy policy;
	struct cg_arg_cmp cmp = {
		.arg = 0,
		.op = CG_CMP_EQ,
		.datum_a = 1,
	};

	CHECK_ERR(cg_policy_validate(NULL), CG_ERR_INVAL);

	policy_allow(&policy);
	CHECK_ERR(cg_policy_validate(&policy), CG_OK);

	policy.flags = 1ULL << 63;
	CHECK_ERR(cg_policy_validate(&policy), CG_ERR_INVAL);

	policy_allow(&policy);
	policy.default_action = (enum cg_action)99;
	CHECK_ERR(cg_policy_validate(&policy), CG_ERR_INVAL);

	policy_allow(&policy);
	policy.default_errno = EPERM;
	CHECK_ERR(cg_policy_validate(&policy), CG_ERR_INVAL);

	policy_allow(&policy);
	policy.rule_cnt = CG_MAX_RULES + 1;
	CHECK_ERR(cg_policy_validate(&policy), CG_ERR_LIMIT);

	policy_allow(&policy);
	add_rule(&policy, "", CG_ACTION_ERRNO, EPERM, 0, NULL);
	CHECK_ERR(cg_policy_validate(&policy), CG_ERR_INVAL);

	policy_allow(&policy);
	add_rule(&policy,
		 "this_syscall_name_is_far_too_long_for_the_format_"
		 "XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX",
		 CG_ACTION_ALLOW, 0, 0, NULL);
	CHECK_ERR(cg_policy_validate(&policy), CG_ERR_INVAL);

	policy_allow(&policy);
	add_allow(&policy, "getpid");
	policy.rules[0].arg_cnt = CG_MAX_ARGS + 1;
	CHECK_ERR(cg_policy_validate(&policy), CG_ERR_LIMIT);

	policy_allow(&policy);
	cmp.arg = CG_MAX_ARGS;
	add_rule(&policy, "getpid", CG_ACTION_ALLOW, 0, 1, &cmp);
	CHECK_ERR(cg_policy_validate(&policy), CG_ERR_INVAL);

	policy_allow(&policy);
	cmp.arg = 0;
	cmp.op = (enum cg_cmp_op)99;
	add_rule(&policy, "getpid", CG_ACTION_ALLOW, 0, 1, &cmp);
	CHECK_ERR(cg_policy_validate(&policy), CG_ERR_INVAL);

	policy_allow(&policy);
	add_rule(&policy, "getpid", CG_ACTION_ERRNO, EPERM, 0, NULL);
	add_rule(&policy, "getpid", CG_ACTION_ALLOW, 0, 0, NULL);
	CHECK_ERR(cg_policy_validate(&policy), CG_ERR_CONFLICT);

	policy_allow(&policy);
	add_rule(&policy, "getpid", CG_ACTION_ERRNO, EPERM, 0, NULL);
	add_rule(&policy, "getpid", CG_ACTION_ERRNO, ENOSYS, 0, NULL);
	CHECK_ERR(cg_policy_validate(&policy), CG_ERR_CONFLICT);

	policy_allow(&policy);
	cmp.arg = 0;
	cmp.op = CG_CMP_EQ;
	cmp.datum_a = 0;
	add_rule(&policy, "sched_getaffinity", CG_ACTION_ALLOW, 0, 1, &cmp);
	cmp.datum_a = 1;
	add_rule(&policy, "sched_getaffinity", CG_ACTION_ALLOW, 0, 1, &cmp);
	CHECK_ERR(cg_policy_validate(&policy), CG_OK);
}

static void test_tamper(void)
{
	struct cg_policy policy;
	struct cg_registry *registry;
	struct cg_policy_snapshot *snapshot = NULL;
	uint8_t *blob = NULL, *copy;
	size_t blob_len = 0;
	uint64_t generation = 0;

	policy_allow(&policy);
	add_rule(&policy, "getpid", CG_ACTION_ERRNO, EPERM, 0, NULL);
	CHECK_ERR(seal(&policy, "alpha", NULL, 0, &blob, &blob_len), CG_OK);
	registry = cg_registry_create(NULL, 0);
	CHECK(registry != NULL);
	load_and_get(registry, blob, blob_len, "alpha", &snapshot, &generation);
	CHECK(generation > 0);
	CHECK_ERR(cg_snapshot_verify(snapshot), CG_OK);

	copy = malloc(blob_len);
	CHECK(copy != NULL);
	if (copy) {
		memcpy(copy, blob, blob_len);
		copy[blob_len - CG_SHA256_SIZE - 1] ^= 0x01;
		CHECK_ERR(cg_registry_load(registry, copy, blob_len, &generation),
			  CG_ERR_TAMPERED);
		free(copy);
	}

	copy = malloc(blob_len);
	CHECK(copy != NULL);
	if (copy) {
		memcpy(copy, blob, blob_len);
		copy[24] ^= 0x01;
		CHECK_ERR(cg_registry_load(registry, copy, blob_len, &generation),
			  CG_ERR_TAMPERED);
		free(copy);
	}

	copy = malloc(blob_len);
	CHECK(copy != NULL);
	if (copy) {
		memcpy(copy, blob, blob_len);
		copy[40] ^= 0x01;	/* first byte of the container ID */
		CHECK_ERR(cg_registry_load(registry, copy, blob_len, &generation),
			  CG_ERR_TAMPERED);
		free(copy);
	}

	copy = malloc(blob_len);
	CHECK(copy != NULL);
	if (copy) {
		memcpy(copy, blob, blob_len);
		copy[blob_len - 1] ^= 0x80;
		CHECK_ERR(cg_registry_load(registry, copy, blob_len, &generation),
			  CG_ERR_TAMPERED);
		free(copy);
	}

	CHECK_ERR(cg_registry_load(registry, blob, blob_len - 1, &generation),
		  CG_ERR_FORMAT);
	CHECK_ERR(cg_registry_load(registry, blob, blob_len - CG_SHA256_SIZE,
				   &generation), CG_ERR_INVAL);

	cg_snapshot_release(snapshot);
	cg_registry_destroy(registry);
	cg_blob_free(blob);

	{
		const uint8_t key[] = "container-key";
		const uint8_t wrong[] = "wrong-key";
		struct cg_registry *good, *bad, *plain;

		policy_allow(&policy);
		add_allow(&policy, "getpid");
		CHECK_ERR(seal(&policy, "beta", key, sizeof(key) - 1,
			       &blob, &blob_len), CG_OK);
		good = cg_registry_create(key, sizeof(key) - 1);
		bad = cg_registry_create(wrong, sizeof(wrong) - 1);
		plain = cg_registry_create(NULL, 0);
		CHECK(good && bad && plain);
		CHECK_ERR(cg_registry_load(good, blob, blob_len, &generation),
			  CG_OK);
		CHECK_ERR(cg_registry_load(bad, blob, blob_len, &generation),
			  CG_ERR_TAMPERED);
		CHECK_ERR(cg_registry_load(plain, blob, blob_len, &generation),
			  CG_ERR_TAMPERED);
		cg_registry_destroy(good);
		cg_registry_destroy(bad);
		cg_registry_destroy(plain);
		cg_blob_free(blob);
	}
}

static void test_isolation_and_supersede(void)
{
	struct cg_policy a, b, a2;
	struct cg_registry *registry;
	struct cg_policy_snapshot *sa = NULL, *sb = NULL, *sa2 = NULL;
	struct cg_call getpid_call = { .nr = SYS_getpid };
	struct cg_call getppid_call = { .nr = SYS_getppid };
	struct cg_decision decision;
	uint8_t *ba = NULL, *bb = NULL, *ba2 = NULL;
	size_t la = 0, lb = 0, la2 = 0;
	uint64_t ga = 0, ga2 = 0;
	int i;

	policy_allow(&a);
	add_rule(&a, "getpid", CG_ACTION_ERRNO, EPERM, 0, NULL);
	add_rule(&a, "getppid", CG_ACTION_ERRNO, EACCES, 0, NULL);

	policy_allow(&b);
	add_allow(&b, "getpid");
	add_allow(&b, "getppid");

	policy_allow(&a2);
	add_rule(&a2, "getpid", CG_ACTION_ERRNO, ENOSYS, 0, NULL);

	CHECK_ERR(seal(&a, "A", NULL, 0, &ba, &la), CG_OK);
	CHECK_ERR(seal(&b, "B", NULL, 0, &bb, &lb), CG_OK);
	CHECK_ERR(seal(&a2, "A", NULL, 0, &ba2, &la2), CG_OK);

	registry = cg_registry_create(NULL, 0);
	CHECK(registry != NULL);
	load_and_get(registry, ba, la, "A", &sa, &ga);
	load_and_get(registry, bb, lb, "B", &sb, NULL);
	CHECK(ga > 0);
	CHECK(strcmp(cg_snapshot_container_id(sa), "A") == 0);
	CHECK(strcmp(cg_snapshot_container_id(sb), "B") == 0);

	CHECK_ERR(cg_snapshot_decide(sa, &getpid_call, &decision), CG_OK);
	CHECK(decision.action == CG_ACTION_ERRNO && decision.errno_value == EPERM);
	CHECK_ERR(cg_snapshot_decide(sb, &getpid_call, &decision), CG_OK);
	CHECK(decision.action == CG_ACTION_ALLOW);
	CHECK_ERR(cg_snapshot_decide(sa, &getppid_call, &decision), CG_OK);
	CHECK(decision.action == CG_ACTION_ERRNO &&
	      decision.errno_value == EACCES);

	/* Loading B repeatedly, in any order, must not touch A. */
	for (i = 0; i < 200; i++)
		CHECK_ERR(cg_registry_load(registry, bb, lb, &ga2), CG_OK);
	CHECK_ERR(cg_snapshot_decide(sa, &getpid_call, &decision), CG_OK);
	CHECK(decision.action == CG_ACTION_ERRNO && decision.errno_value == EPERM);
	CHECK(cg_snapshot_rule_count(sa) == 2);
	CHECK_ERR(cg_snapshot_verify(sa), CG_OK);

	{
		const void *bpf;
		size_t bpf_cnt;
		uint8_t *raw;

		CHECK_ERR(cg_snapshot_bpf(sa, &bpf, &bpf_cnt), CG_OK);
		raw = (uint8_t *)(uintptr_t)bpf;
		raw[0] ^= 0x01;
		CHECK_ERR(cg_snapshot_verify(sa), CG_ERR_TAMPERED);
		raw[0] ^= 0x01;
		CHECK_ERR(cg_snapshot_verify(sa), CG_OK);
	}

	CHECK_ERR(cg_registry_load(registry, ba2, la2, &ga2), CG_OK);
	CHECK(ga2 > ga);
	CHECK_ERR(cg_registry_effective(registry, "A", &sa2), CG_OK);
	CHECK(cg_snapshot_generation(sa2) == ga2);
	CHECK_ERR(cg_snapshot_decide(sa2, &getpid_call, &decision), CG_OK);
	CHECK(decision.action == CG_ACTION_ERRNO &&
	      decision.errno_value == ENOSYS);
	CHECK_ERR(cg_snapshot_decide(sa, &getpid_call, &decision), CG_OK);
	CHECK(decision.action == CG_ACTION_ERRNO && decision.errno_value == EPERM);
	CHECK(cg_snapshot_generation(sa) == ga);

	CHECK_ERR(cg_registry_remove(registry, "A"), CG_OK);
	CHECK_ERR(cg_registry_effective(registry, "A", &sa2), CG_ERR_NOTFOUND);
	CHECK_ERR(cg_snapshot_decide(sa, &getpid_call, &decision), CG_OK);
	CHECK(decision.action == CG_ACTION_ERRNO && decision.errno_value == EPERM);
	CHECK(cg_registry_container_count(registry) == 1);

	cg_snapshot_release(sa);
	cg_snapshot_release(sb);
	cg_snapshot_release(sa2);
	cg_registry_destroy(registry);
	cg_blob_free(ba);
	cg_blob_free(bb);
	cg_blob_free(ba2);
}

struct child_result {
	int install_rc;
	long getpid_rc;
	int getpid_errno;
	long aff0_rc;
	int aff0_errno;
	long aff1_rc;
	int aff1_errno;
};

static int run_child(struct cg_policy_snapshot *snapshot,
		     struct child_result *out)
{
	struct child_result result = { 0 };
	int fds[2];
	pid_t pid;
	ssize_t n;

	memset(&result, 0, sizeof(result));
	if (pipe(fds) != 0)
		return -1;
	pid = fork();
	if (pid == 0) {
		cpu_set_t mask;

		close(fds[0]);
		result.install_rc = cg_snapshot_install(snapshot);
		errno = 0;
		result.getpid_rc = syscall(SYS_getpid);
		result.getpid_errno = errno;
		errno = 0;
		result.aff0_rc = syscall(SYS_sched_getaffinity, 0, sizeof(mask),
					 &mask);
		result.aff0_errno = errno;
		errno = 0;
		result.aff1_rc = syscall(SYS_sched_getaffinity, 1, sizeof(mask),
					 &mask);
		result.aff1_errno = errno;
		if (write(fds[1], &result, sizeof(result)) !=
		    (ssize_t)sizeof(result))
			_exit(2);
		_exit(0);
	}
	close(fds[1]);
	n = read(fds[0], &result, sizeof(result));
	close(fds[0]);
	waitpid(pid, NULL, 0);
	if (n != (ssize_t)sizeof(result))
		return -1;
	memcpy(out, &result, sizeof(result));
	return 0;
}

static void test_actual_effect(void)
{
	struct cg_policy allow, deny, b;
	struct cg_registry *registry;
	struct cg_policy_snapshot *sa = NULL, *sb = NULL, *sd = NULL;
	struct cg_call call;
	struct cg_decision decision;
	struct cg_arg_cmp cmp = {
		.arg = 0,
		.op = CG_CMP_EQ,
		.datum_a = 0,
	};
	struct child_result result;
	uint8_t *ba = NULL, *bb = NULL, *bd = NULL;
	size_t la = 0, lb = 0, ld = 0;
	int i;

	if (!cg_backend_available()) {
		fprintf(stderr, "libseccomp backend absent; live-effect tests skipped\n");
		return;
	}
	if (getenv("CG_TEST_SKIP_LIVE")) {
		fprintf(stderr, "live-effect tests skipped by CG_TEST_SKIP_LIVE\n");
		return;
	}

	policy_allow(&allow);
	add_rule(&allow, "getpid", CG_ACTION_ERRNO, EPERM, 0, NULL);

	policy_allow(&b);
	add_allow(&b, "getpid");
	add_allow(&b, "sched_getaffinity");

	policy_deny(&deny);
	add_allow(&deny, "getpid");
	add_allow(&deny, "write");
	add_allow(&deny, "read");
	add_allow(&deny, "close");
	add_allow(&deny, "exit");
	add_allow(&deny, "exit_group");
	add_rule(&deny, "sched_getaffinity", CG_ACTION_ALLOW, 0, 1, &cmp);

	CHECK_ERR(seal(&allow, "allow-A", NULL, 0, &ba, &la), CG_OK);
	CHECK_ERR(seal(&b, "allow-B", NULL, 0, &bb, &lb), CG_OK);
	CHECK_ERR(seal(&deny, "deny-A", NULL, 0, &bd, &ld), CG_OK);

	registry = cg_registry_create(NULL, 0);
	CHECK(registry != NULL);
	load_and_get(registry, ba, la, "allow-A", &sa, NULL);
	load_and_get(registry, bb, lb, "allow-B", &sb, NULL);
	load_and_get(registry, bd, ld, "deny-A", &sd, NULL);

	CHECK(run_child(sa, &result) == 0);
	CHECK(result.install_rc == CG_OK);
	CHECK(result.getpid_rc == -1 && result.getpid_errno == EPERM);
	CHECK_ERR(cg_snapshot_decide(sa,
		&(struct cg_call){ .nr = SYS_getpid }, &decision), CG_OK);
	CHECK(decision.action == CG_ACTION_ERRNO &&
	      decision.errno_value == EPERM);

	CHECK(run_child(sb, &result) == 0);
	CHECK(result.install_rc == CG_OK);
	CHECK(result.getpid_rc > 0 && result.getpid_errno == 0);

	/* B's broad allow rules are loaded before A is installed. */
	for (i = 0; i < 100; i++)
		CHECK_ERR(cg_registry_load(registry, bb, lb, NULL), CG_OK);
	CHECK(run_child(sa, &result) == 0);
	CHECK(result.getpid_rc == -1 && result.getpid_errno == EPERM);

	CHECK(run_child(sd, &result) == 0);
	CHECK(result.install_rc == CG_OK);
	CHECK(result.getpid_rc > 0 && result.getpid_errno == 0);
	CHECK(result.aff0_rc != -1 || result.aff0_errno != EPERM);
	CHECK(result.aff1_rc == -1 && result.aff1_errno == EPERM);

	memset(&call, 0, sizeof(call));
	call.nr = SYS_sched_getaffinity;
	call.args[0] = 0;
	CHECK_ERR(cg_snapshot_decide(sd, &call, &decision), CG_OK);
	CHECK(decision.action == CG_ACTION_ALLOW);
	call.args[0] = 1;
	CHECK_ERR(cg_snapshot_decide(sd, &call, &decision), CG_OK);
	CHECK(decision.action == CG_ACTION_ERRNO &&
	      decision.errno_value == EPERM);

	{
		const void *bpf;
		size_t bpf_cnt;
		uint8_t digest_a[CG_SHA256_SIZE], digest_b[CG_SHA256_SIZE];

		CHECK_ERR(cg_snapshot_bpf(sa, &bpf, &bpf_cnt), CG_OK);
		CHECK(bpf != NULL && bpf_cnt > 0);
		cg_snapshot_bpf_digest(sa, digest_a);
		cg_snapshot_bpf_digest(sd, digest_b);
		CHECK(memcmp(digest_a, digest_b, sizeof(digest_a)) != 0);
	}

	cg_snapshot_release(sa);
	cg_snapshot_release(sb);
	cg_snapshot_release(sd);
	cg_registry_destroy(registry);
	cg_blob_free(ba);
	cg_blob_free(bb);
	cg_blob_free(bd);
}

static void test_cmp_semantics(void)
{
	static const struct {
		enum cg_cmp_op op;
		uint64_t a;
		uint64_t b;
		uint64_t allow_arg;
		uint64_t deny_arg;
	} cases[] = {
		{ CG_CMP_EQ, 10, 0, 10, 11 },
		{ CG_CMP_NE, 10, 0, 9, 10 },
		{ CG_CMP_LT, 10, 0, 9, 10 },
		{ CG_CMP_LE, 10, 0, 10, 11 },
		{ CG_CMP_GE, 10, 0, 10, 9 },
		{ CG_CMP_GT, 10, 0, 11, 10 },
		{ CG_CMP_MASKED_EQ, 0xf0, 0x20, 0x2f, 0x30 },
	};
	struct cg_registry *registry;
	size_t i;

	if (!cg_backend_available())
		return;
	registry = cg_registry_create(NULL, 0);
	CHECK(registry != NULL);
	if (!registry)
		return;

	for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		struct cg_policy policy;
		struct cg_arg_cmp cmp = {
			.arg = 0,
			.op = cases[i].op,
			.datum_a = cases[i].a,
			.datum_b = cases[i].b,
		};
		struct cg_policy_snapshot *snapshot = NULL;
		struct cg_call call;
		struct cg_decision decision;
		uint8_t *blob = NULL;
		size_t blob_len = 0;
		char id[32];

		policy_deny(&policy);
		add_rule(&policy, "sched_getaffinity", CG_ACTION_ALLOW, 0, 1,
			 &cmp);
		snprintf(id, sizeof(id), "cmp-%zu", i);
		CHECK_ERR(seal(&policy, id, NULL, 0, &blob, &blob_len), CG_OK);
		load_and_get(registry, blob, blob_len, id, &snapshot, NULL);

		memset(&call, 0, sizeof(call));
		call.nr = SYS_sched_getaffinity;
		call.args[0] = cases[i].allow_arg;
		CHECK_ERR(cg_snapshot_decide(snapshot, &call, &decision), CG_OK);
		CHECK(decision.action == CG_ACTION_ALLOW &&
		      decision.defaulted == false);
		call.args[0] = cases[i].deny_arg;
		CHECK_ERR(cg_snapshot_decide(snapshot, &call, &decision), CG_OK);
		CHECK(decision.action == CG_ACTION_ERRNO &&
		      decision.errno_value == EPERM && decision.defaulted);

		CHECK_ERR(cg_snapshot_verify(snapshot), CG_OK);
		cg_snapshot_release(snapshot);
		cg_blob_free(blob);
	}
	cg_registry_destroy(registry);
}

int main(void)
{
	test_validation();
	test_tamper();
	test_isolation_and_supersede();
	test_actual_effect();
	test_cmp_semantics();

	printf("%d checks evaluated, %d failures\n", checks, failures);
	if (failures == 0) {
		printf("TEST_CONTAINER_GUARD_PASS\n");
		return 0;
	}
	return 1;
}
