/*
 * stress_1000_processes.c - 1000-process concurrency acceptance.
 *
 * The parent builds the immutable policy once; every child forks and inherits
 * the finalized guard (copy-on-write, each process gets its own atomic
 * counters). All children run the same deterministic mixed workload of
 * benign calls and attacks (out-of-range integers, mask bypass, forged
 * structs, unregistered pointers). Each child writes one result record to a
 * pipe and exits with a status derived from its own mismatch count. The
 * parent aggregates the records and wait statuses and fails unless every
 * process:
 *   - exited normally with status 0 (no crash / signal),
 *   - observed exactly the expected decision/reason for every call,
 *   - and the global totals match the declared workload exactly
 *     (no missed denial, no spurious allow).
 *
 * Usage: stress_1000_processes [nprocs=1000] [iters=2000]
 */
#include "arg_guard.h"

#include <fcntl.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#define STRESS_MAGIC 0x53545231u /* "STR1" */
#define STRESS_NESTED_MAGIC 0x53544e31u /* "STN1" */

typedef struct stress_nested {
    uint32_t magic;
    uint32_t limit;
} stress_nested_t;

typedef struct stress_record {
    uint32_t magic;
    uint16_t version;
    uint16_t flags;
    uint32_t size_field;
    uint32_t mode;
    uint64_t cap_mask;
    uint32_t kind;
    uint32_t pad0;
    uint64_t nested_ptr;
    uint32_t extra;
    uint32_t pad1;
} stress_record_t;

struct child_result {
    pid_t pid;
    uint64_t checks;
    uint64_t allows;
    uint64_t denies;
    uint64_t violations;
};

static const uint64_t kind_enums[] = {1, 2, 3};

static ag_status_t build_policy(ag_guard_t *g)
{
    static const ag_field_desc_t nested_fields[] = {
        {.offset = 4, .width = 4, .ftype = AG_FT_UINT,
         .pred = AG_PRED_RANGE, .lo = 1, .hi = 1024},
    };
    static const ag_field_desc_t record_fields[] = {
        {.offset = 4, .width = 2, .ftype = AG_FT_UINT,
         .pred = AG_PRED_RANGE, .lo = 1, .hi = 1},
        {.offset = 8, .width = 4, .ftype = AG_FT_UINT,
         .pred = AG_PRED_RANGE, .lo = sizeof(stress_record_t),
         .hi = sizeof(stress_record_t)},
        {.offset = 12, .width = 4, .ftype = AG_FT_UINT,
         .pred = AG_PRED_RANGE, .lo = 0, .hi = 0777},
        {.offset = 16, .width = 8, .ftype = AG_FT_UINT,
         .pred = AG_PRED_MASK, .hi = 0x7ull},
        {.offset = 24, .width = 4, .ftype = AG_FT_UINT,
         .pred = AG_PRED_ENUM, .enum_n = 3, .enums = kind_enums},
        {.offset = 32, .width = 8, .ftype = AG_FT_PTR, .ptr_align = 4,
         .ptr_span = sizeof(stress_nested_t), .nested_schema = 2},
        {.offset = 40, .width = 4, .ftype = AG_FT_UINT,
         .pred = AG_PRED_RANGE, .lo = 0, .hi = 100},
    };
    ag_status_t s;

    s = ag_schema_add(g, 2, STRESS_NESTED_MAGIC, 0, AG_STRUCT_VERSION_ANY, 0,
                      (uint32_t)sizeof(stress_nested_t), AG_SIZE_FIELD_NONE,
                      nested_fields,
                      (uint8_t)(sizeof(nested_fields) /
                                sizeof(nested_fields[0])));
    if (s != AG_OK)
        return s;
    s = ag_schema_add(g, 1, STRESS_MAGIC, 0, 1, 4,
                      (uint32_t)sizeof(stress_record_t), 8, record_fields,
                      (uint8_t)(sizeof(record_fields) /
                                sizeof(record_fields[0])));
    if (s != AG_OK)
        return s;

    s = ag_rule_add(g, 1, AG_DEC_ALLOW); /* write */
    if (s != AG_OK) return s;
    s = ag_arg_int(g, 1, 0, 1, AG_PRED_RANGE, 0, 1023, NULL, 0);
    if (s != AG_OK) return s;
    s = ag_arg_ptr(g, 1, 1, 1, 0, 0, 0, 0, 0, 0);
    if (s != AG_OK) return s;
    s = ag_arg_int(g, 1, 2, 1, AG_PRED_RANGE, 0, 1u << 20, NULL, 0);
    if (s != AG_OK) return s;

    s = ag_rule_add(g, 2, AG_DEC_ALLOW); /* open */
    if (s != AG_OK) return s;
    s = ag_arg_ptr(g, 2, 0, 1, 0, 0, 0, 0, 0, 0);
    if (s != AG_OK) return s;
    s = ag_arg_int(g, 2, 1, 1, AG_PRED_MASK, 0,
                   (uint64_t)(O_ACCMODE | O_CREAT | O_EXCL | O_TRUNC |
                              O_APPEND | O_DIRECTORY | O_CLOEXEC |
                              O_NOFOLLOW),
                   NULL, 0);
    if (s != AG_OK) return s;

    s = ag_rule_add(g, 437, AG_DEC_ALLOW); /* openat2 */
    if (s != AG_OK) return s;
    s = ag_arg_struct(g, 437, 3, 1, 1);
    if (s != AG_OK) return s;
    return ag_guard_finalize(g);
}

static void fill_record(stress_record_t *r, stress_nested_t *n)
{
    memset(r, 0, sizeof(*r));
    r->magic = STRESS_MAGIC;
    r->version = 1;
    r->size_field = (uint32_t)sizeof(*r);
    r->mode = 0644;
    r->cap_mask = 0x5;
    r->kind = 2;
    r->nested_ptr = (uint64_t)(uintptr_t)n;
    r->extra = 7;
    memset(n, 0, sizeof(*n));
    n->magic = STRESS_NESTED_MAGIC;
    n->limit = 128;
}

/* One deterministic round. Returns the number of mismatched verdicts. */
static uint64_t run_round(ag_guard_t *g, stress_record_t *rec,
                        stress_nested_t *nested, ag_mem_t *mem)
{
    uint64_t mismatches = 0;
    uint64_t a[6];
    ag_verdict_t v;

    /* 1) benign write: ALLOW */
    memset(a, 0, sizeof(a));
    a[0] = 1;
    a[1] = (uint64_t)(uintptr_t)rec;
    a[2] = 16;
    if (ag_check(g, &(ag_call_t){.nr = 1, .argc = 3, .args = {a[0], a[1], a[2]}},
                 &v) != AG_DEC_ALLOW)
        mismatches++;

    /* 2) write count out of range: DENY/INT_RANGE */
    a[2] = 2000000;
    {
        ag_call_t c;
        memset(&c, 0, sizeof(c));
        c.nr = 1; c.argc = 3;
        c.args[0] = a[0]; c.args[1] = a[1]; c.args[2] = a[2];
        if (ag_check(g, &c, &v) != AG_DEC_DENY ||
            v.reason != AG_E_INT_RANGE)
            mismatches++;
    }

    /* 3) open flags with O_PATH outside the mask: DENY/INT_MASK */
    memset(a, 0, sizeof(a));
    a[0] = (uint64_t)(uintptr_t)rec;
    a[1] = (uint64_t)(O_RDONLY | O_PATH);
    {
        ag_call_t c;
        memset(&c, 0, sizeof(c));
        c.nr = 2; c.argc = 2;
        c.args[0] = a[0]; c.args[1] = a[1];
        if (ag_check(g, &c, &v) != AG_DEC_DENY ||
            v.reason != AG_E_INT_MASK)
            mismatches++;
    }

    /* 4) valid openat2 struct: ALLOW */
    fill_record(rec, nested);
    memset(a, 0, sizeof(a));
    a[3] = (uint64_t)(uintptr_t)rec;
    a[4] = (uint64_t)sizeof(*rec);
    {
        ag_call_t c;
        memset(&c, 0, sizeof(c));
        c.nr = 437; c.argc = 5; c.mem = mem;
        c.args[3] = a[3]; c.args[4] = a[4];
        if (ag_check(g, &c, &v) != AG_DEC_ALLOW)
            mismatches++;
    }

    /* 5) forged struct magic: DENY/STRUCT_MAGIC */
    rec->magic = 0;
    {
        ag_call_t c;
        memset(&c, 0, sizeof(c));
        c.nr = 437; c.argc = 5; c.mem = mem;
        c.args[3] = (uint64_t)(uintptr_t)rec;
        c.args[4] = (uint64_t)sizeof(*rec);
        if (ag_check(g, &c, &v) != AG_DEC_DENY ||
            v.reason != AG_E_STRUCT_MAGIC)
            mismatches++;
    }
    rec->magic = STRESS_MAGIC;

    /* 6) unregistered pointer on open: DENY/PTR_REGION */
    {
        ag_call_t c;
        memset(&c, 0, sizeof(c));
        c.nr = 2; c.argc = 1; c.mem = mem;
        c.args[0] = 0x700000000000ull;
        if (ag_check(g, &c, &v) != AG_DEC_DENY ||
            v.reason != AG_E_PTR_REGION)
            mismatches++;
    }

    return mismatches;
}

static int child_main(ag_guard_t *g, int iters, int pipe_fd)
{
    stress_record_t rec;
    stress_nested_t nested;
    ag_region_t regions[2];
    ag_mem_t mem;
    struct child_result result;
    ag_stats_t stats;
    uint64_t violations = 0;
    int i;

    fill_record(&rec, &nested);
    regions[0].base = (uint64_t)(uintptr_t)&rec;
    regions[0].len = sizeof(rec);
    regions[1].base = (uint64_t)(uintptr_t)&nested;
    regions[1].len = sizeof(nested);
    memset(&mem, 0, sizeof(mem));
    mem.regions = regions;
    mem.nregions = 2;

    for (i = 0; i < iters; i++)
        violations += run_round(g, &rec, &nested, &mem);

    ag_stats_snapshot(g, &stats);
    memset(&result, 0, sizeof(result));
    result.pid = getpid();
    result.checks = stats.checks;
    result.allows = stats.allows;
    result.denies = stats.denies;
    result.violations = violations;
    {
        ssize_t written = write(pipe_fd, &result, sizeof(result));
        (void)written;
    }
    return violations == 0 ? 0 : 1;
}

int main(int argc, char **argv)
{
    int nprocs = argc > 1 ? atoi(argv[1]) : 1000;
    int iters = argc > 2 ? atoi(argv[2]) : 2000;
    ag_config_t cfg;
    ag_guard_t *g = NULL;
    int pipefd[2];
    pid_t *pids;
    struct child_result *results;
    int created = 0;
    int i;
    int failures = 0;
    uint64_t total_checks = 0, total_allows = 0, total_denies = 0;
    uint64_t total_violations = 0;

    if (nprocs < 1 || nprocs > 4096 || iters < 1 || iters > 100000) {
        fprintf(stderr, "usage: %s [1..4096] [1..100000]\n", argv[0]);
        return 2;
    }

    ag_config_init(&cfg);
    if (ag_guard_create(&cfg, &g) != AG_OK || build_policy(g) != AG_OK) {
        fprintf(stderr, "stress: policy build failed\n");
        return 2;
    }

    if (pipe(pipefd) != 0) {
        perror("pipe");
        return 2;
    }
    pids = calloc((size_t)nprocs, sizeof(pid_t));
    results = calloc((size_t)nprocs, sizeof(struct child_result));
    if (pids == NULL || results == NULL) {
        perror("calloc");
        return 2;
    }

    for (i = 0; i < nprocs; i++) {
        pid_t pid = fork();
        if (pid < 0) {
            perror("fork");
            break;
        }
        if (pid == 0) {
            close(pipefd[0]);
            int rc = child_main(g, iters, pipefd[1]);
            close(pipefd[1]);
            _exit(rc);
        }
        pids[i] = pid;
        created++;
    }
    close(pipefd[1]);

    /* Read exactly one result per child; records are small single writes. */
    {
        size_t got = 0;
        char *buf = (char *)results;
        while (got < (size_t)created * sizeof(struct child_result)) {
            ssize_t r = read(pipefd[0], buf + got,
                             (size_t)created * sizeof(struct child_result) -
                                 got);
            if (r <= 0)
                break;
            got += (size_t)r;
        }
        if (got != (size_t)created * sizeof(struct child_result)) {
            printf("STRESS_FAIL: short result read %zu/%zu\n", got,
                   (size_t)created * sizeof(struct child_result));
            failures++;
        }
    }
    close(pipefd[0]);

    for (i = 0; i < created; i++) {
        int status = 0;
        pid_t w = waitpid(pids[i], &status, 0);
        if (w < 0) {
            perror("waitpid");
            failures++;
            continue;
        }
        if (WIFSIGNALED(status) || !WIFEXITED(status) ||
            WEXITSTATUS(status) != 0) {
            printf("STRESS_FAIL: child %d (pid %d) abnormal status=0x%x\n",
                   i, (int)pids[i], status);
            failures++;
        }
    }

    for (i = 0; i < created; i++) {
        struct child_result *r = &results[i];
        if (r->pid == 0)
            continue;
        total_checks += r->checks;
        total_allows += r->allows;
        total_denies += r->denies;
        total_violations += r->violations;
        if (r->violations != 0) {
            printf("STRESS_FAIL: pid %d reported %llu verdict mismatches\n",
                   (int)r->pid, (unsigned long long)r->violations);
            failures++;
        }
    }

    {
        uint64_t expect_checks = (uint64_t)created * iters * 6;
        uint64_t expect_allows = (uint64_t)created * iters * 2;
        uint64_t expect_denies = (uint64_t)created * iters * 4;
        printf("processes=%d iters=%d checks=%llu (expect %llu)\n",
               created, iters, (unsigned long long)total_checks,
               (unsigned long long)expect_checks);
        printf("allows=%llu (expect %llu) denies=%llu (expect %llu) "
               "violations=%llu\n",
               (unsigned long long)total_allows,
               (unsigned long long)expect_allows,
               (unsigned long long)total_denies,
               (unsigned long long)expect_denies,
               (unsigned long long)total_violations);
        if (total_checks != expect_checks || total_allows != expect_allows ||
            total_denies != expect_denies || total_violations != 0) {
            failures++;
        }
    }

    free(pids);
    free(results);
    ag_guard_destroy(g);

    if (failures != 0) {
        printf("STRESS_1000_PROCESSES_FAIL failures=%d\n", failures);
        return 1;
    }
    printf("STRESS_1000_PROCESSES_PASS\n");
    return 0;
}
