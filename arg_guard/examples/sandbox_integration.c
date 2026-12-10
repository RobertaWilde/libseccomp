/*
 * sandbox_integration.c - minimal sandbox wiring example.
 *
 * Shows the intended integration point: a sandbox intercepts a syscall
 * (ptrace/seccomp-unotify/in-process wrapper), materializes the six
 * register arguments into ag_call_t and calls ag_check(). The memory
 * reader is backed by process_vm_readv(2), exactly like a supervisor
 * reading the tracee's address space; the component never dereferences the
 * target pointers itself.
 *
 * The demo runs against its own process (pid == getpid()) so the legitimate
 * struct is readable, and additionally feeds a forged pointer that makes the
 * reader fail with EFAULT. Expected verdicts are asserted and the program
 * exits non-zero if the wiring or the component misbehaves.
 *
 * Build: make sandbox_demo  (or: gcc -std=c11 -D_GNU_SOURCE -Iinclude \
 *          examples/sandbox_integration.c src/arg_guard.c -o /tmp/demo)
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "arg_guard.h"

#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/uio.h>
#include <unistd.h>

#define DEMO_MAGIC 0x53424431u /* "SBD1" */

typedef struct demo_how {
    uint32_t magic;   /* 0 */
    uint32_t flags;   /* 4 */
    uint64_t mode;    /* 8 */
    uint32_t resolve; /* 16 */
    uint32_t pad;    /* 20 */
} demo_how_t;        /* sizeof 24 */

/* Safe cross-address-space fetch used by the sandbox supervisor. */
static int pv_read(void *ctx, uint64_t addr, void *dst, size_t len)
{
    pid_t pid = *(const pid_t *)ctx;
    struct iovec local = {.iov_base = dst, .iov_len = len};
    struct iovec remote = {.iov_base = (void *)(uintptr_t)addr, .iov_len = len};
    ssize_t n = process_vm_readv(pid, &local, 1, &remote, 1, 0);
    return n == (ssize_t)len ? 0 : -1;
}

static ag_guard_t *build_sandbox_policy(void)
{
    ag_config_t cfg;
    ag_guard_t *g = NULL;
    static const uint64_t resolve_enums[] = {0, 1, 2, 3};
    static const ag_field_desc_t how_fields[] = {
        {.offset = 0, .width = 4, .ftype = AG_FT_UINT,
         .pred = AG_PRED_NONE},
        {.offset = 4, .width = 4, .ftype = AG_FT_UINT,
         .pred = AG_PRED_MASK,
         .hi = (uint64_t)(O_ACCMODE | O_CLOEXEC | O_CREAT | O_EXCL |
                          O_TRUNC | O_APPEND | O_DIRECTORY)},
        {.offset = 8, .width = 8, .ftype = AG_FT_UINT,
         .pred = AG_PRED_RANGE, .lo = 0, .hi = 0777},
        {.offset = 16, .width = 4, .ftype = AG_FT_UINT,
         .pred = AG_PRED_ENUM, .enum_n = 4, .enums = resolve_enums},
    };

    ag_config_init(&cfg);
    if (ag_guard_create(&cfg, &g) != AG_OK)
        return NULL;
    if (ag_schema_add(g, 1, DEMO_MAGIC, 0, AG_STRUCT_VERSION_ANY, 0,
                      (uint32_t)sizeof(demo_how_t), AG_SIZE_FIELD_NONE,
                      how_fields,
                      (uint8_t)(sizeof(how_fields) / sizeof(how_fields[0]))) !=
        AG_OK)
        goto fail;

    /* write(fd, buf, count): fd/count are small integers, buf a pointer. */
    if (ag_rule_add(g, 1, AG_DEC_ALLOW) != AG_OK) goto fail;
    if (ag_arg_int(g, 1, 0, 1, AG_PRED_RANGE, 0, 1023, NULL, 0) != AG_OK)
        goto fail;
    if (ag_arg_ptr(g, 1, 1, 1, 0, 0, 0, 0, 0, 0) != AG_OK) goto fail;
    if (ag_arg_int(g, 1, 2, 1, AG_PRED_RANGE, 0, 1u << 20, NULL, 0) != AG_OK)
        goto fail;

    /* open(path, flags): number-only filtering would allow every flags. */
    if (ag_rule_add(g, 2, AG_DEC_ALLOW) != AG_OK) goto fail;
    if (ag_arg_ptr(g, 2, 0, 1, 0, 0, 0, 0, 0, 0) != AG_OK) goto fail;
    if (ag_arg_int(g, 2, 1, 1, AG_PRED_MASK, 0,
                   (uint64_t)(O_ACCMODE | O_CREAT | O_EXCL | O_TRUNC |
                              O_APPEND | O_CLOEXEC),
                   NULL, 0) != AG_OK)
        goto fail;

    /* openat2(dfd, path, how, size): how is a validated struct. */
    if (ag_rule_add(g, 437, AG_DEC_ALLOW) != AG_OK) goto fail;
    if (ag_arg_int(g, 437, 0, 1, AG_PRED_RANGE, 0, 0x7fffffff, NULL, 0) !=
        AG_OK)
        goto fail;
    if (ag_arg_ptr(g, 437, 1, 1, 0, 0, 0, 0, 0, 0) != AG_OK) goto fail;
    if (ag_arg_struct(g, 437, 2, 1, 1) != AG_OK) goto fail;
    if (ag_arg_int(g, 437, 3, 1, AG_PRED_RANGE,
                   (uint64_t)sizeof(demo_how_t),
                   (uint64_t)sizeof(demo_how_t), NULL, 0) != AG_OK)
        goto fail;

    if (ag_guard_finalize(g) != AG_OK)
        goto fail;
    return g;
fail:
    ag_guard_destroy(g);
    return NULL;
}

static int handle(ag_guard_t *g, pid_t pid, uint32_t nr,
                 const uint64_t args[6])
{
    ag_mem_t mem = {.read = pv_read, .ctx = &pid, .regions = NULL,
                    .nregions = 0};
    ag_call_t call;
    ag_verdict_t verdict;
    ag_decision_t decision;

    memset(&call, 0, sizeof(call));
    call.nr = nr;
    call.argc = 6;
    memcpy(call.args, args, sizeof(call.args));
    call.mem = &mem;

    decision = ag_check(g, &call, &verdict);
    printf("sandbox: nr=%-3u -> %-5s reason=%s", nr,
           decision == AG_DEC_ALLOW ? "ALLOW"
                                    : decision == AG_DEC_DENY ? "DENY"
                                                              : "ERROR",
           ag_status_string((ag_status_t)verdict.reason));
    if (decision == AG_DEC_DENY)
        printf(" (arg=%d value=0x%llx)", verdict.arg_index,
               (unsigned long long)verdict.value);
    printf("\n");
    return decision;
}

int main(void)
{
    ag_guard_t *g = build_sandbox_policy();
    demo_how_t how;
    uint64_t args[6];
    pid_t self = getpid();
    int failures = 0;

    if (g == NULL) {
        printf("SANDBOX_DEMO_FAIL: policy build\n");
        return 1;
    }

    /* 1) Benign write from the sandboxed process. */
    memset(args, 0, sizeof(args));
    args[0] = 1;
    args[1] = (uint64_t)(uintptr_t)&how; /* stack address, canonical */
    args[2] = 32;
    if (handle(g, self, 1, args) != AG_DEC_ALLOW)
        failures++;

    /* 2) The parameter-bypass: same open syscall number, hostile flags. */
    memset(args, 0, sizeof(args));
    args[0] = (uint64_t)(uintptr_t)" /tmp/ok";
    args[1] = (uint64_t)(O_RDONLY | O_PATH);
    if (handle(g, self, 2, args) != AG_DEC_DENY)
        failures++;

    /* 3) Legitimate openat2 with a well-formed struct read via the reader. */
    memset(&how, 0, sizeof(how));
    how.magic = DEMO_MAGIC;
    how.flags = O_CLOEXEC;
    how.mode = 0644;
    how.resolve = 0;
    memset(args, 0, sizeof(args));
    args[0] = 3;
    args[1] = (uint64_t)(uintptr_t)"/tmp/ok";
    args[2] = (uint64_t)(uintptr_t)&how;
    args[3] = sizeof(how);
    if (handle(g, self, 437, args) != AG_DEC_ALLOW)
        failures++;

    /* 4) Forged struct pointer: the reader faults, the component denies
     *    observably and never touches the invalid address itself. */
    memset(args, 0, sizeof(args));
    args[0] = 3;
    args[1] = (uint64_t)(uintptr_t)"/tmp/ok";
    args[2] = 0x0000000000001234ull;
    args[3] = sizeof(how);
    if (handle(g, self, 437, args) != AG_DEC_DENY)
        failures++;

    ag_guard_destroy(g);
    if (failures != 0) {
        printf("SANDBOX_DEMO_FAIL failures=%d\n", failures);
        return 1;
    }
    printf("SANDBOX_DEMO_PASS\n");
    return 0;
}
