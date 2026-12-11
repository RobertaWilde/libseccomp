#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include "container_guard.h"

static void add_rule(struct cg_policy *policy, const char *syscall,
		     enum cg_action action, uint32_t errno_value)
{
	struct cg_rule *rule = &policy->rules[policy->rule_cnt++];

	memset(rule, 0, sizeof(*rule));
	rule->syscall = syscall;
	rule->action = action;
	rule->errno_value = errno_value;
}

static int seal_policy(const char *id, struct cg_policy *policy,
		       const uint8_t *key, size_t key_len,
		       uint8_t **blob, size_t *blob_len)
{
	return cg_policy_seal(id, policy, key, key_len, blob, blob_len);
}

static int run_denied_getpid(struct cg_policy_snapshot *snapshot)
{
	int fds[2];
	pid_t pid;
	long value = 0;
	ssize_t n;

	if (pipe(fds) != 0)
		return -1;
	pid = fork();
	if (pid == 0) {
		long rc;

		close(fds[0]);
		if (cg_snapshot_install(snapshot) != CG_OK)
			_exit(2);
		errno = 0;
		rc = syscall(SYS_getpid);
		if (write(fds[1], &rc, sizeof(rc)) != (ssize_t)sizeof(rc))
			_exit(3);
		_exit(0);
	}
	close(fds[1]);
	n = read(fds[0], &value, sizeof(value));
	close(fds[0]);
	waitpid(pid, NULL, 0);
	return n == (ssize_t)sizeof(value) && value == -1;
}

int main(void)
{
	const uint8_t key[] = "runtime-example-key";
	struct cg_policy a, b;
	struct cg_registry *registry;
	struct cg_policy_snapshot *snapshot_a = NULL, *snapshot_b = NULL;
	struct cg_call call = { .nr = SYS_getpid };
	struct cg_decision decision_a, decision_b;
	uint8_t *blob_a = NULL, *blob_b = NULL;
	size_t blob_a_len = 0, blob_b_len = 0;
	uint64_t generation = 0;
	int rc = 1;

	if (!cg_backend_available()) {
		fprintf(stderr, "libseccomp backend unavailable\n");
		return 1;
	}

	memset(&a, 0, sizeof(a));
	a.default_action = CG_ACTION_ALLOW;
	a.flags = CG_POLICY_NNP;
	add_rule(&a, "getpid", CG_ACTION_ERRNO, EPERM);

	memset(&b, 0, sizeof(b));
	b.default_action = CG_ACTION_ALLOW;
	b.flags = CG_POLICY_NNP;
	add_rule(&b, "getpid", CG_ACTION_ALLOW, 0);

	if (seal_policy("container-A", &a, key, sizeof(key) - 1,
			&blob_a, &blob_a_len) != CG_OK ||
	    seal_policy("container-B", &b, key, sizeof(key) - 1,
			&blob_b, &blob_b_len) != CG_OK)
		goto out;

	registry = cg_registry_create(key, sizeof(key) - 1);
	if (!registry)
		goto out;

	if (cg_registry_load(registry, blob_a, blob_a_len, &generation) !=
	    CG_OK ||
	    cg_registry_load(registry, blob_b, blob_b_len, &generation) !=
	    CG_OK)
		goto registry_out;
	if (cg_registry_effective(registry, "container-A", &snapshot_a) !=
	    CG_OK ||
	    cg_registry_effective(registry, "container-B", &snapshot_b) !=
	    CG_OK)
		goto registry_out;

	if (cg_snapshot_decide(snapshot_a, &call, &decision_a) != CG_OK ||
	    cg_snapshot_decide(snapshot_b, &call, &decision_b) != CG_OK)
		goto registry_out;
	printf("container-A getpid: action=%d errno=%u\n",
	       decision_a.action, decision_a.errno_value);
	printf("container-A effective: gen=%llu rules=%zu deny_getpid=%s\n",
	       (unsigned long long)cg_snapshot_generation(snapshot_a),
	       cg_snapshot_rule_count(snapshot_a),
	       decision_a.action == CG_ACTION_ERRNO ? "yes" : "no");
	printf("container-B effective: gen=%llu rules=%zu deny_getpid=%s\n",
	       (unsigned long long)cg_snapshot_generation(snapshot_b),
	       cg_snapshot_rule_count(snapshot_b),
	       decision_b.action == CG_ACTION_ERRNO ? "yes" : "no");

	if (!run_denied_getpid(snapshot_a)) {
		fprintf(stderr, "container-A real filter did not deny getpid\n");
		goto registry_out;
	}
	printf("container-A real kernel filter denied getpid\n");

	{
		uint8_t *tampered = malloc(blob_a_len);

		if (!tampered)
			goto registry_out;
		memcpy(tampered, blob_a, blob_a_len);
		tampered[blob_a_len / 2] ^= 0x01;
		if (cg_registry_load(registry, tampered, blob_a_len,
				     &generation) == CG_ERR_TAMPERED)
			printf("tampered rule blob rejected\n");
		else
			fprintf(stderr, "tampered blob was not rejected\n");
		free(tampered);
	}
	printf("RUNTIME_EXAMPLE_PASS\n");
	rc = 0;

registry_out:
	cg_snapshot_release(snapshot_a);
	cg_snapshot_release(snapshot_b);
	cg_registry_destroy(registry);
out:
	cg_blob_free(blob_a);
	cg_blob_free(blob_b);
	return rc;
}
