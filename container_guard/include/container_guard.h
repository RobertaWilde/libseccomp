/**
 * Per-container seccomp policy isolation
 *
 * Container policies must never share mutable rule state.  This component
 * seals a container policy, builds an independent BPF program for it, and
 * publishes immutable, versioned snapshots through a thread-safe registry.
 */

#ifndef _CONTAINER_GUARD_H
#define _CONTAINER_GUARD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CG_MAX_RULES		256
#define CG_MAX_ARGS		6
#define CG_MAX_CONTAINER_ID	127
#define CG_MAX_SYSCALL_NAME	63
#define CG_MAX_BLOB_SIZE	(1024U * 1024U)
#define CG_MAX_KEY_SIZE		1024U
#define CG_SHA256_SIZE		32

/* Policy flags */
#define CG_POLICY_NNP		(1ULL << 0)

/* Result codes */
enum cg_error {
	CG_OK = 0,
	CG_ERR_INVAL = -1,
	CG_ERR_NOMEM = -2,
	CG_ERR_FORMAT = -3,
	CG_ERR_TAMPERED = -4,
	CG_ERR_CONFLICT = -5,
	CG_ERR_LIMIT = -6,
	CG_ERR_BACKEND = -7,
	CG_ERR_NOTFOUND = -8,
	CG_ERR_EXISTS = -9,
	CG_ERR_APPLY = -10,
	CG_ERR_STATE = -11,
};

enum cg_action {
	CG_ACTION_ALLOW = 0,
	CG_ACTION_ERRNO,
	CG_ACTION_KILL_PROCESS,
	CG_ACTION_KILL_THREAD,
	CG_ACTION_TRAP,
	CG_ACTION_LOG,
};

enum cg_cmp_op {
	CG_CMP_NE = 0,
	CG_CMP_LT,
	CG_CMP_LE,
	CG_CMP_EQ,
	CG_CMP_GE,
	CG_CMP_GT,
	CG_CMP_MASKED_EQ,
};

struct cg_arg_cmp {
	uint32_t arg;
	enum cg_cmp_op op;
	uint64_t datum_a;
	uint64_t datum_b;
};

struct cg_rule {
	const char *syscall;
	enum cg_action action;
	uint32_t errno_value;
	uint32_t arg_cnt;
	struct cg_arg_cmp args[CG_MAX_ARGS];
};

struct cg_policy {
	enum cg_action default_action;
	uint32_t default_errno;
	uint64_t flags;
	uint32_t rule_cnt;
	struct cg_rule rules[CG_MAX_RULES];
};

struct cg_call {
	int nr;
	uint64_t args[CG_MAX_ARGS];
};

struct cg_decision {
	enum cg_action action;
	uint32_t errno_value;
	int matched_rule;	/* -1 when the default action applied */
	bool defaulted;
};

struct cg_policy_snapshot;
struct cg_registry;

/* Return a stable description for a result code. */
const char *cg_strerror(int err);

/* Return true when a usable libseccomp backend is present. */
bool cg_backend_available(void);

/*
 * Validate a policy for limits, action values, argument indices, and
 * contradictory actions on one syscall.  Returns CG_OK or a negative code.
 */
int cg_policy_validate(const struct cg_policy *policy);

/*
 * Produce a canonical, sealed policy blob.
 *
 * A non-empty key selects HMAC-SHA256; an empty key selects SHA-256.  The
 * container ID and the complete rule set are inside the authenticated
 * payload.  The caller owns *blob and releases it with cg_blob_free().
 */
int cg_policy_seal(const char *container_id,
		   const struct cg_policy *policy,
		   const uint8_t *key, size_t key_len,
		   uint8_t **blob, size_t *blob_len);

/* Release a blob returned by cg_policy_seal(). */
void cg_blob_free(void *blob);

/*
 * Create a registry.  The key must match the key used to seal policies;
 * both empty selects digest mode, both non-empty selects HMAC mode.
 */
struct cg_registry *cg_registry_create(const uint8_t *key, size_t key_len);
void cg_registry_destroy(struct cg_registry *registry);

/*
 * Verify and publish a policy blob.  On success the snapshot is immutable,
 * has a unique generation, and owns its own BPF program and rule storage.
 * Loading one container never changes another container's effective policy.
 * out_generation may be NULL when the caller does not need the version.
 */
int cg_registry_load(struct cg_registry *registry,
		     const uint8_t *blob, size_t blob_len,
		     uint64_t *out_generation);

/*
 * Acquire a retained reference to a container's currently effective
 * snapshot.  Release it with cg_snapshot_release().
 */
int cg_registry_effective(struct cg_registry *registry,
			  const char *container_id,
			  struct cg_policy_snapshot **out_snapshot);

/* Remove a container.  Readers already holding a snapshot stay valid. */
int cg_registry_remove(struct cg_registry *registry,
		       const char *container_id);

/* Number of currently registered containers. */
size_t cg_registry_container_count(struct cg_registry *registry);

void cg_snapshot_retain(struct cg_policy_snapshot *snapshot);
void cg_snapshot_release(struct cg_policy_snapshot *snapshot);

/* Re-verify the snapshot's stored sealed bytes before it is trusted again. */
int cg_snapshot_verify(struct cg_policy_snapshot *snapshot);

const char *cg_snapshot_container_id(const struct cg_policy_snapshot *snapshot);
uint64_t cg_snapshot_generation(const struct cg_policy_snapshot *snapshot);
uint64_t cg_snapshot_flags(const struct cg_policy_snapshot *snapshot);
enum cg_action cg_snapshot_default_action(
	const struct cg_policy_snapshot *snapshot, uint32_t *errno_value);
size_t cg_snapshot_rule_count(const struct cg_policy_snapshot *snapshot);

/*
 * Borrowed rule view; the returned pointer and its syscall string remain
 * valid until the snapshot is released.
 */
const struct cg_rule *cg_snapshot_rule_at(
	const struct cg_policy_snapshot *snapshot, size_t index);

/* Software mirror of the sealed policy's BPF decision. */
int cg_snapshot_decide(const struct cg_policy_snapshot *snapshot,
		       const struct cg_call *call,
		       struct cg_decision *decision);

/*
 * Install the snapshot's prebuilt BPF program into the calling thread.
 * This is irreversible and intended for the process that will be confined.
 */
int cg_snapshot_install(struct cg_policy_snapshot *snapshot);

/*
 * Export the prebuilt BPF program for a runtime that installs filters
 * elsewhere.  *bpf_cnt is the instruction count, not byte count.
 */
int cg_snapshot_bpf(const struct cg_policy_snapshot *snapshot,
		    const void **bpf, size_t *bpf_cnt);

/* Digest of the sealed rule payload and of the compiled BPF program. */
void cg_snapshot_rule_digest(const struct cg_policy_snapshot *snapshot,
			     uint8_t out[CG_SHA256_SIZE]);
void cg_snapshot_bpf_digest(const struct cg_policy_snapshot *snapshot,
			    uint8_t out[CG_SHA256_SIZE]);

#ifdef __cplusplus
}
#endif

#endif /* _CONTAINER_GUARD_H */
