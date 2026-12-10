/*
 * arg_guard.h - syscall argument boundary validation component.
 *
 * A small, dependency-free C11 library intended to be called directly by a
 * sandbox at the syscall interception point (seccomp-unotify supervisor,
 * ptrace tracer or an in-process syscall wrapper).
 *
 * The component decides whether a syscall invocation is admissible by
 * validating every constrained argument against a policy built once and
 * frozen before the check phase:
 *
 *   - AG_ARG_INT    : small register integers (range / enum / bitmask);
 *   - AG_ARG_PTR    : pointer values (canonical user address, numeric
 *                     window, alignment and registered region containment);
 *   - AG_ARG_STRUCT : pointers to structured records (bounded, safe fetch of
 *                     the record image, magic/version/size and field schema);
 *   - missing args   : an argument that is absent (argc / present mask) and
 *                     required by the policy is a fail-closed denial.
 *
 * Safety contract:
 *   - the library never dereferences an untrusted pointer by itself; struct
 *     images are fetched through ag_mem_read_fn or through the bounded
 *     ag_region_t map, and every copy length is capped at AG_STRUCT_BYTES_MAX;
 *   - all policy/audit storage is fixed-capacity and embedded in ag_guard_t;
 *     the hot check path performs no heap allocation and no locking except a
 *     tiny bounded audit spinlock;
 *   - after ag_guard_finalize() the policy is immutable; ag_check() is
 *     reentrant and safe to call concurrently from many threads/processes
 *     that inherited the guard (each process gets its own copy after fork).
 */
#ifndef ARG_GUARD_H
#define ARG_GUARD_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ARG_GUARD_API_VERSION 1u
#define ARG_GUARD_VERSION_STRING "1.0.0"

/* Hard resource caps. Runtime configuration may only lower these. */
#define AG_NR_TABLE_SIZE 4096u   /* direct syscall-number dispatch window */
#define AG_RULE_MAX 256u         /* syscall rules */
#define AG_ARG_RULE_MAX 1024u    /* argument constraints in the pool */
#define AG_SCHEMA_MAX 64u        /* struct schemas */
#define AG_FIELD_POOL_MAX 1024u  /* struct field descriptors in the pool */
#define AG_FIELD_MAX_PER_SCHEMA 32u /* fields accepted in one schema */
#define AG_ENUM_MAX 8u           /* enum values per scalar constraint */
#define AG_STRUCT_BYTES_MAX 1024u/* max struct image copied per validation */
#define AG_REGION_MAX 64u        /* memory regions per call context */
#define AG_AUDIT_RING 256u       /* bounded rejection audit ring */
#define AG_ARGS_PER_CALL 6u      /* Linux syscall argument registers */
#define AG_RECURSION_MAX 2u      /* nested struct pointer depth */

/* Status / reason codes. AG_OK is zero so verdict.reason is comparable. */
typedef enum ag_status {
    AG_OK = 0,
    AG_E_NULL = 1,            /* required pointer argument was NULL */
    AG_E_BAD_CONFIG = 2,      /* invalid ag_config_t */
    AG_E_CAPACITY = 3,        /* a hard state cap was reached */
    AG_E_NOT_FINALIZED = 4,   /* check before ag_guard_finalize */
    AG_E_FINALIZED = 5,       /* policy mutated after finalize */
    AG_E_BAD_NR = 6,          /* syscall number outside the dispatch model */
    AG_E_UNKNOWN_NR = 7,      /* no rule for the syscall (fail-closed) */
    AG_E_MISSING_ARG = 8,     /* required argument was not supplied */
    AG_E_INT_RANGE = 9,       /* small integer outside [lo, hi] */
    AG_E_INT_ENUM = 10,       /* small integer not in the enum set */
    AG_E_INT_MASK = 11,       /* small integer has bits outside the mask */
    AG_E_PTR_RANGE = 12,      /* pointer outside canonical/window bounds */
    AG_E_PTR_ALIGN = 13,      /* pointer fails alignment */
    AG_E_PTR_NULL = 14,       /* NULL pointer where a non-NULL is required */
    AG_E_PTR_REGION = 15,     /* pointer span not contained in any region */
    AG_E_STRUCT_ID = 16,      /* unknown struct schema id */
    AG_E_STRUCT_SIZE = 17,     /* runtime struct size field mismatch */
    AG_E_STRUCT_TOO_LARGE = 18,/* declared image exceeds AG_STRUCT_BYTES_MAX */
    AG_E_STRUCT_READ = 19,    /* safe fetch failed (forged/unmapped) */
    AG_E_STRUCT_MAGIC = 20,   /* struct magic mismatch */
    AG_E_STRUCT_VERSION = 21,  /* struct version mismatch */
    AG_E_FIELD_BOUNDS = 22,   /* field offset/width outside the image */
    AG_E_FIELD_RANGE = 23,
    AG_E_FIELD_ENUM = 24,
    AG_E_FIELD_MASK = 25,
    AG_E_NESTED = 26,         /* nested struct/pointer validation failed */
    AG_E_BAD_ARG = 27,        /* invalid builder parameter */
    AG_E_INTERNAL = 28
} ag_status_t;

/* Return value of ag_check(); AG_ERROR means the call itself was malformed. */
typedef enum ag_decision {
    AG_DEC_ERROR = -1,
    AG_DEC_ALLOW = 0,
    AG_DEC_DENY = 1
} ag_decision_t;

/* Classification of a constrained argument. */
typedef enum ag_arg_kind {
    AG_ARG_INT = 0,    /* small integer register value */
    AG_ARG_PTR = 1,    /* pointer register value */
    AG_ARG_STRUCT = 2, /* pointer to a validated structure */
    AG_ARG_ANY = 3     /* registered but unconstrained */
} ag_arg_kind_t;

/* Predicate used by integer constraints and struct scalar fields. */
typedef enum ag_pred_kind {
    AG_PRED_NONE = 0,
    AG_PRED_RANGE = 1, /* lo <= value <= hi */
    AG_PRED_ENUM = 2,  /* value equals one of enum_vals[0..enum_n) */
    AG_PRED_MASK = 3   /* (value & ~hi) == 0, hi is the allowed bitmask */
} ag_pred_kind_t;

/* Field wire types inside a struct schema. */
typedef enum ag_field_type {
    AG_FT_UINT = 0,  /* unsigned scalar, width 1/2/4/8, predicate attached */
    AG_FT_PTR = 1    /* nested pointer; optional nested schema validation */
} ag_field_type_t;

/* Configuration flags. */
#define AG_CFG_FAIL_CLOSED_UNKNOWN 0x1u /* deny syscalls without a rule */
#define AG_CFG_AUDIT_RING          0x2u /* record rejections in the ring */
#define AG_CFG_F_TELEMETRY         0x4u /* atomic stats/sequence counters */

/*
 * A registered readable interval in the target address space.
 *
 * In an in-process sandbox the base is a real mapped address in the
 * current process and the built-in reader copies from it only after the
 * requested [addr, addr+len) interval is proven to lie inside one region.
 * A cross-process supervisor (ptrace/seccomp-unotify) should instead supply
 * ag_mem_t.read backed by process_vm_readv(2) or /proc/pid/mem.
 */
typedef struct ag_region {
    uint64_t base;
    uint64_t len;
} ag_region_t;

/*
 * Safe memory access context for one syscall invocation.
 * read, when non-NULL, is the authoritative fetch path and must return 0 on
 * success and non-zero when [addr, addr+len) cannot be read (forged/unmapped
 * address). When read is NULL the bounded region map is used.
 */
typedef int (*ag_mem_read_fn)(void *ctx, uint64_t addr, void *dst, size_t len);

typedef struct ag_mem {
    ag_mem_read_fn read;
    void *ctx;
    const ag_region_t *regions;
    uint32_t nregions;
} ag_mem_t;

/*
 * One syscall invocation as seen by the sandbox.
 * nr is the syscall number; args[] holds the six register values.
 * argc is the number of contiguous present arguments (0..6). When
 * present_mask is non-zero, bit i states whether argument i is present
 * (this also covers non-contiguous/descriptor-style call shapes).
 */
typedef struct ag_call {
    uint32_t nr;
    uint8_t argc;
    uint8_t present_mask;
    uint8_t reserved[2];
    uint64_t args[AG_ARGS_PER_CALL];
    const ag_mem_t *mem;
} ag_call_t;

/* Detailed, observable verdict for one check. */
typedef struct ag_verdict {
    int decision;        /* ag_decision_t */
    int reason;          /* ag_status_t */
    uint32_t nr;
    int8_t arg_index;    /* 0..5, or -1 when not tied to one argument */
    uint8_t kind;        /* ag_arg_kind_t involved */
    uint8_t reserved[2];
    uint64_t value;      /* offending observed value */
    uint64_t limit;      /* applicable bound/mask/window */
    uint64_t sequence;    /* monotonically increasing check sequence */
} ag_verdict_t;

/* Called synchronously for every DENY/ERROR; must not call back into the
 * same guard in a way that deadlocks (the audit lock is not held). */
typedef void (*ag_reject_fn)(void *ctx, const ag_verdict_t *verdict);

typedef struct ag_config {
    uint32_t struct_size;   /* set to sizeof(ag_config_t) for ABI checks */
    uint32_t max_rules;     /* 0 => AG_RULE_MAX; never above the hard cap */
    uint32_t max_arg_rules; /* 0 => AG_ARG_RULE_MAX */
    uint32_t max_schemas;   /* 0 => AG_SCHEMA_MAX */
    uint64_t user_addr_max; /* canonical user-address ceiling; 0 => default */
    uint32_t flags;         /* AG_CFG_* */
    uint32_t reserved;
    ag_reject_fn on_reject;
    void *reject_ctx;
} ag_config_t;

typedef struct ag_guard ag_guard_t;

typedef struct ag_stats {
    uint64_t checks;
    uint64_t allows;
    uint64_t denies;
    uint64_t errors;
    uint64_t denied_missing;
    uint64_t denied_int;
    uint64_t denied_ptr;
    uint64_t denied_struct;
    uint64_t read_faults;
    uint64_t capacity_rejects;
    uint32_t rules_used;
    uint32_t arg_rules_used;
    uint32_t schemas_used;
    uint32_t fields_used;
    uint32_t rules_cap;
    uint32_t arg_rules_cap;
    uint32_t schemas_cap;
    size_t state_bytes;       /* sizeof(ag_guard_t) */
    size_t state_hard_limit;  /* AG_GUARD_STATE_HARD_BYTES */
} ag_stats_t;

typedef struct ag_audit_event {
    uint64_t sequence;
    uint32_t nr;
    int32_t reason;
    int8_t arg_index;
    uint8_t kind;
    uint8_t reserved[2];
    uint64_t value;
} ag_audit_event_t;

/* Schema field descriptor used while building a struct schema. The enums
 * pointer (when AG_PRED_ENUM) is copied into the guard's fixed pool, so the
 * caller's array need only live until the builder call returns. */
typedef struct ag_field_desc {
    uint8_t offset;             /* byte offset inside the struct image */
    uint8_t width;              /* scalar width: 1, 2, 4 or 8 */
    uint8_t ftype;              /* ag_field_type_t */
    ag_pred_kind_t pred;        /* scalar predicate */
    uint8_t enum_n;             /* 0..AG_ENUM_MAX */
    uint8_t ptr_align;          /* pointer alignment bytes (0/1 = none) */
    uint8_t reserved;
    uint64_t lo;                /* RANGE low bound / PTR window low */
    uint64_t hi;                /* RANGE high bound / MASK / PTR window high */
    const uint64_t *enums;
    uint32_t ptr_span;          /* bytes covered by a pointer field */
    uint16_t nested_schema;     /* schema id for AG_FT_PTR, AG_NO_SCHEMA */
    uint8_t ptr_windowed;       /* 1: apply [lo, hi] numeric window to PTR */
} ag_field_desc_t;

#define AG_SIZE_FIELD_NONE 0xffu
#define AG_NO_SCHEMA 0xffffu

/* Fill cfg with secure defaults: fail-closed unknown syscalls, audit on. */
void ag_config_init(ag_config_t *cfg);

/* Create a guard with embedded fixed-capacity storage. The returned handle
 * is owned by the caller and released with ag_guard_destroy(). Returns
 * AG_OK and *guard on success. */
ag_status_t ag_guard_create(const ag_config_t *cfg, ag_guard_t **guard);
void ag_guard_destroy(ag_guard_t *guard);

/* Freeze the policy and build the direct syscall-number dispatch table.
 * Builder calls are rejected afterwards. */
ag_status_t ag_guard_finalize(ag_guard_t *guard);

/* Add a syscall rule. default_decision (AG_DEC_ALLOW/AG_DEC_DENY) is the
 * verdict when the number is known and every constrained argument passes. */
ag_status_t ag_rule_add(ag_guard_t *guard, uint32_t nr, int default_decision);

/* Constrain a small-integer argument (register value). */
ag_status_t ag_arg_int(ag_guard_t *guard, uint32_t nr, uint8_t index,
                      int required, ag_pred_kind_t pred, uint64_t lo,
                      uint64_t hi, const uint64_t *enums, uint8_t enum_n);

/* Constrain a pointer argument. A numeric window [addr_lo, addr_hi] is
 * applied when windowed is non-zero; pass 0, UINT64_MAX with windowed=0 to
 * use only the canonical user-address ceiling. align_bytes must be a power
 * of two (0/1 disables). span is the number of bytes the pointer references
 * (used for region containment); allow_null permits value 0. */
ag_status_t ag_arg_ptr(ag_guard_t *guard, uint32_t nr, uint8_t index,
                      int required, int windowed, uint64_t addr_lo,
                      uint64_t addr_hi, uint32_t align_bytes, uint32_t span,
                      int allow_null);

/* Constrain an argument as a pointer to a struct described by schema_id. */
ag_status_t ag_arg_struct(ag_guard_t *guard, uint32_t nr, uint8_t index,
                         int required, uint32_t schema_id);

/* Register a struct schema. magic==0 disables the magic check; version
 * AG_STRUCT_VERSION_ANY disables the version check. size is the exact image
 * length fetched and must be <= AG_STRUCT_BYTES_MAX. */
#define AG_STRUCT_VERSION_ANY 0xffffu
ag_status_t ag_schema_add(ag_guard_t *guard, uint32_t schema_id,
                         uint32_t magic, uint32_t magic_offset,
                         uint16_t version, uint16_t version_offset,
                         uint32_t size, uint8_t size_field_offset,
                         const ag_field_desc_t *fields, uint8_t nfields);

/*
 * Validate one syscall invocation. Returns AG_DEC_ALLOW / AG_DEC_DENY /
 * AG_DEC_ERROR. When verdict is non-NULL it is filled with the detailed
 * reason; the call is reentrant and thread-safe after finalize.
 */
ag_decision_t ag_check(ag_guard_t *guard, const ag_call_t *call,
                       ag_verdict_t *verdict);

/* Snapshot process-wide counters (atomic reads). */
void ag_stats_snapshot(const ag_guard_t *guard, ag_stats_t *out);

/* Copy up to max_events newest audit events (oldest first into out).
 * Returns the number of events written. */
size_t ag_audit_snapshot(const ag_guard_t *guard, ag_audit_event_t *out,
                        size_t max_events);

/* Human-readable name for a status/reason code (static strings). */
const char *ag_status_string(ag_status_t status);

/* Compile-time hard state bound for the embedded guard storage. */
size_t ag_guard_state_hard_limit(void);

#ifdef __cplusplus
}
#endif
#endif /* ARG_GUARD_H */
