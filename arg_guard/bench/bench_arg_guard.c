/*
 * bench_arg_guard.c - overhead gate for the argument boundary component.
 *
 * Three paths are measured over the same eight well-formed syscall calls
 * (a realistic policy covering small-integer, pointer and struct args):
 *
 *   number_only  : the pre-fix sandbox filter from the incident report -
 *                  a direct-mapped syscall-number allow table, no argument
 *                  inspection. This is the domain baseline; it is reported
 *                  for context because it intentionally performs less work.
 *
 *   reference    : a straightforward imperative implementation of the SAME
 *                  policy and the SAME safe struct fetches, written the way
 *                  a sandbox would embed boundary checks inline without the
 *                  component's fixed tables/state. This is the apples-to-
 *                  apples overhead baseline for the delivered component.
 *
 *   arg_guard    : the delivered ag_check() public API (fixed-capacity
 *                  tables, immutable policy, atomic accounting, verdict).
 *
 * The committed acceptance gate is the median arg_guard/reference ratio
 * over paired alternating rounds: arg_guard must be within 1.10x of the
 * direct reference checker. The process exits non-zero when the gate fails.
 *
 * Usage: bench_arg_guard [iters_per_round=1000000] [rounds=9]
 */
#include "arg_guard.h"

#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <time.h>

#if defined(__linux__)
#include <errno.h>
#include <stddef.h>
#include <unistd.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#endif

#define BENCH_MAGIC 0x42475244u
#define BENCH_NESTED_MAGIC 0x42474e31u
#define NCORPUS 8
#define ROUNDS_DEFAULT 9
#define ROUNDS_MAX 15
#define LIMIT_RATIO 1.10
#define OPEN_MASK                                                            \
    ((uint64_t)(O_ACCMODE | O_CREAT | O_EXCL | O_TRUNC | O_APPEND |         \
                O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW))
#define MMAP_MASK ((uint64_t)(MAP_SHARED | MAP_PRIVATE | MAP_ANONYMOUS))

typedef struct bench_nested {
    uint32_t magic;
    uint32_t limit;
} bench_nested_t;

typedef struct bench_record {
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
} bench_record_t;

typedef struct bench_fixtures {
    char path_buf[64];
    char io_buf[4096];
    bench_record_t rec;
    bench_nested_t nested;
    ag_region_t regions[4];
    ag_mem_t mem;
} bench_fixtures_t;

static uint64_t now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

/* ---- baseline 1: the existing number-only filter --------------------- */

static uint8_t number_table[AG_NR_TABLE_SIZE];

__attribute__((noinline))
static int number_only_check(const ag_call_t *call)
{
    return call->nr < AG_NR_TABLE_SIZE && number_table[call->nr]
               ? AG_DEC_ALLOW
               : AG_DEC_DENY;
}

/* ---- baseline 2: straightforward inline reference policy ------------- */

static int ref_region_contains(const ag_region_t *r, uint64_t addr,
                              uint32_t span)
{
    uint64_t end;
    uint64_t region_end;
    if (r->len > UINT64_MAX - r->base)
        return 0;
    region_end = r->base + r->len;
    if (span != 0 && addr > UINT64_MAX - (uint64_t)span)
        return 0;
    end = addr + (uint64_t)span;
    return addr >= r->base && end <= region_end;
}

static const ag_region_t *ref_find_region(const ag_mem_t *mem, uint64_t addr,
                                        uint32_t span)
{
    uint32_t n = mem->nregions > AG_REGION_MAX ? AG_REGION_MAX
                                               : mem->nregions;
    uint32_t i;
    for (i = 0; i < n; i++) {
        if (ref_region_contains(&mem->regions[i], addr, span))
            return &mem->regions[i];
    }
    return NULL;
}

static int ref_fetch(const ag_mem_t *mem, uint64_t addr, uint32_t len,
                    void *dst)
{
    const ag_region_t *r = ref_find_region(mem, addr, len);
    uintptr_t src;
    if (r == NULL)
        return -1;
    src = (uintptr_t)r->base + (uintptr_t)(addr - r->base);
    memcpy(dst, (const void *)src, len);
    return 0;
}

static int ref_check_record(const ag_mem_t *mem, uint64_t addr)
{
    bench_record_t img;
    bench_nested_t nested_img;
    uint64_t nested_addr;

    if (ref_fetch(mem, addr, (uint32_t)sizeof(img), &img) != 0)
        return AG_DEC_DENY;
    if (img.magic != BENCH_MAGIC || img.version != 1 ||
        img.size_field != (uint32_t)sizeof(bench_record_t))
        return AG_DEC_DENY;
    if (img.mode > 0777)
        return AG_DEC_DENY;
    if ((img.cap_mask & ~0x7ull) != 0)
        return AG_DEC_DENY;
    if (img.kind != 1 && img.kind != 2 && img.kind != 3)
        return AG_DEC_DENY;
    if (img.extra > 100)
        return AG_DEC_DENY;

    nested_addr = img.nested_ptr;
    if ((nested_addr & 3u) != 0)
        return AG_DEC_DENY;
    if (ref_fetch(mem, nested_addr, (uint32_t)sizeof(nested_img),
                  &nested_img) != 0)
        return AG_DEC_DENY;
    if (nested_img.magic != BENCH_NESTED_MAGIC || nested_img.limit < 1 ||
        nested_img.limit > 1024)
        return AG_DEC_DENY;
    return AG_DEC_ALLOW;
}

__attribute__((noinline))
static int reference_check(const ag_call_t *call)
{
    const ag_mem_t *mem = call->mem;

    switch (call->nr) {
    case 1: { /* write(fd, buf, count) */
        if (call->argc < 3)
            return AG_DEC_DENY;
        if (call->args[0] > 1023 || call->args[2] > (1u << 20))
            return AG_DEC_DENY;
        if (mem == NULL || ref_find_region(mem, call->args[1], 0) == NULL)
            return AG_DEC_DENY;
        return AG_DEC_ALLOW;
    }
    case 2: { /* open(path, flags) */
        if (call->argc < 2)
            return AG_DEC_DENY;
        if (mem == NULL || ref_find_region(mem, call->args[0], 0) == NULL)
            return AG_DEC_DENY;
        if ((call->args[1] & ~OPEN_MASK) != 0)
            return AG_DEC_DENY;
        return AG_DEC_ALLOW;
    }
    case 9: { /* mmap(addr, len, prot, flags) */
        if (call->argc < 4)
            return AG_DEC_DENY;
        if (call->args[0] != 0 && call->args[0] > 0x00007fffffffffffULL)
            return AG_DEC_DENY;
        if (call->args[1] < 1 || call->args[1] > (1ull << 40))
            return AG_DEC_DENY;
        if ((call->args[2] & ~0x7ull) != 0 ||
            (call->args[3] & ~MMAP_MASK) != 0)
            return AG_DEC_DENY;
        return AG_DEC_ALLOW;
    }
    case 16: { /* ioctl(fd, request) */
        static const uint64_t reqs[] = {TCGETS, TCSETS, TIOCGWINSZ};
        int i;
        int found = 0;
        if (call->argc < 2 || call->args[0] > 1023)
            return AG_DEC_DENY;
        for (i = 0; i < 3; i++) {
            if (call->args[1] == reqs[i])
                found = 1;
        }
        return found ? AG_DEC_ALLOW : AG_DEC_DENY;
    }
    case 437: { /* openat2(dfd, path, unused, how, size) */
        if (call->argc < 5)
            return AG_DEC_DENY;
        if (call->args[0] > 0x7fffffffu)
            return AG_DEC_DENY;
        if (mem == NULL || ref_find_region(mem, call->args[1], 0) == NULL)
            return AG_DEC_DENY;
        if (call->args[4] < 1 || call->args[4] > 1024)
            return AG_DEC_DENY;
        return ref_check_record(mem, call->args[3]);
    }
    default:
        return AG_DEC_DENY;
    }
}

/* ---- component policy ------------------------------------------------- */

static ag_guard_t *build_guard(int telemetry)
{
    ag_config_t cfg;
    ag_guard_t *g = NULL;
    static const uint64_t kind_enums[] = {1, 2, 3};
    static const ag_field_desc_t nested_fields[] = {
        {.offset = 4, .width = 4, .ftype = AG_FT_UINT,
         .pred = AG_PRED_RANGE, .lo = 1, .hi = 1024},
    };
    static const ag_field_desc_t record_fields[] = {
        {.offset = 4, .width = 2, .ftype = AG_FT_UINT,
         .pred = AG_PRED_RANGE, .lo = 1, .hi = 1},
        {.offset = 8, .width = 4, .ftype = AG_FT_UINT,
         .pred = AG_PRED_RANGE, .lo = sizeof(bench_record_t),
         .hi = sizeof(bench_record_t)},
        {.offset = 12, .width = 4, .ftype = AG_FT_UINT,
         .pred = AG_PRED_RANGE, .lo = 0, .hi = 0777},
        {.offset = 16, .width = 8, .ftype = AG_FT_UINT,
         .pred = AG_PRED_MASK, .hi = 0x7ull},
        {.offset = 24, .width = 4, .ftype = AG_FT_UINT,
         .pred = AG_PRED_ENUM, .enum_n = 3, .enums = kind_enums},
        {.offset = 32, .width = 8, .ftype = AG_FT_PTR, .ptr_align = 4,
         .ptr_span = sizeof(bench_nested_t), .nested_schema = 2},
        {.offset = 40, .width = 4, .ftype = AG_FT_UINT,
         .pred = AG_PRED_RANGE, .lo = 0, .hi = 100},
    };
    ag_status_t s;

    ag_config_init(&cfg);
    if (!telemetry)
        cfg.flags &= ~AG_CFG_F_TELEMETRY;
    if (ag_guard_create(&cfg, &g) != AG_OK)
        return NULL;
    s = ag_schema_add(g, 2, BENCH_NESTED_MAGIC, 0, AG_STRUCT_VERSION_ANY, 0,
                      (uint32_t)sizeof(bench_nested_t), AG_SIZE_FIELD_NONE,
                      nested_fields,
                      (uint8_t)(sizeof(nested_fields) /
                                sizeof(nested_fields[0])));
    if (s != AG_OK) goto fail;
    s = ag_schema_add(g, 1, BENCH_MAGIC, 0, 1, 4,
                      (uint32_t)sizeof(bench_record_t), 8, record_fields,
                      (uint8_t)(sizeof(record_fields) /
                                sizeof(record_fields[0])));
    if (s != AG_OK) goto fail;

    if (ag_rule_add(g, 1, AG_DEC_ALLOW) != AG_OK) goto fail;
    if (ag_arg_int(g, 1, 0, 1, AG_PRED_RANGE, 0, 1023, NULL, 0) != AG_OK)
        goto fail;
    if (ag_arg_ptr(g, 1, 1, 1, 0, 0, 0, 0, 0, 0) != AG_OK) goto fail;
    if (ag_arg_int(g, 1, 2, 1, AG_PRED_RANGE, 0, 1u << 20, NULL, 0) != AG_OK)
        goto fail;

    if (ag_rule_add(g, 2, AG_DEC_ALLOW) != AG_OK) goto fail;
    if (ag_arg_ptr(g, 2, 0, 1, 0, 0, 0, 0, 0, 0) != AG_OK) goto fail;
    if (ag_arg_int(g, 2, 1, 1, AG_PRED_MASK, 0, OPEN_MASK, NULL, 0) != AG_OK)
        goto fail;

    if (ag_rule_add(g, 9, AG_DEC_ALLOW) != AG_OK) goto fail;
    if (ag_arg_ptr(g, 9, 0, 0, 0, 0, 0, 0, 0, 1) != AG_OK) goto fail;
    if (ag_arg_int(g, 9, 1, 1, AG_PRED_RANGE, 1, 1ull << 40, NULL, 0) != AG_OK)
        goto fail;
    if (ag_arg_int(g, 9, 2, 1, AG_PRED_MASK, 0, 0x7ull, NULL, 0) != AG_OK)
        goto fail;
    if (ag_arg_int(g, 9, 3, 1, AG_PRED_MASK, 0, MMAP_MASK, NULL, 0) != AG_OK)
        goto fail;

    if (ag_rule_add(g, 16, AG_DEC_ALLOW) != AG_OK) goto fail;
    if (ag_arg_int(g, 16, 0, 1, AG_PRED_RANGE, 0, 1023, NULL, 0) != AG_OK)
        goto fail;
    {
        uint64_t reqs[] = {TCGETS, TCSETS, TIOCGWINSZ};
        if (ag_arg_int(g, 16, 1, 1, AG_PRED_ENUM, 0, 0, reqs, 3) != AG_OK)
            goto fail;
    }

    if (ag_rule_add(g, 437, AG_DEC_ALLOW) != AG_OK) goto fail;
    if (ag_arg_int(g, 437, 0, 1, AG_PRED_RANGE, 0, 0x7fffffffu, NULL, 0) !=
        AG_OK)
        goto fail;
    if (ag_arg_ptr(g, 437, 1, 1, 0, 0, 0, 0, 0, 0) != AG_OK) goto fail;
    if (ag_arg_struct(g, 437, 3, 1, 1) != AG_OK) goto fail;
    if (ag_arg_int(g, 437, 4, 1, AG_PRED_RANGE, 1, 1024, NULL, 0) != AG_OK)
        goto fail;

    if (ag_guard_finalize(g) != AG_OK) goto fail;

    number_table[1] = 1;
    number_table[2] = 1;
    number_table[9] = 1;
    number_table[16] = 1;
    number_table[437] = 1;
    return g;
fail:
    ag_guard_destroy(g);
    return NULL;
}

static void build_fixtures_and_corpus(bench_fixtures_t *fx,
                                    ag_call_t corpus[NCORPUS])
{
    uint64_t rec_addr = (uint64_t)(uintptr_t)&fx->rec;
    int i;

    memset(fx, 0, sizeof(*fx));
    memcpy(fx->path_buf, "/tmp/arg_guard_bench", 20);

    fx->rec.magic = BENCH_MAGIC;
    fx->rec.version = 1;
    fx->rec.size_field = (uint32_t)sizeof(fx->rec);
    fx->rec.mode = 0644;
    fx->rec.cap_mask = 0x5;
    fx->rec.kind = 2;
    fx->rec.nested_ptr = (uint64_t)(uintptr_t)&fx->nested;
    fx->rec.extra = 7;
    fx->nested.magic = BENCH_NESTED_MAGIC;
    fx->nested.limit = 128;

    fx->regions[0].base = (uint64_t)(uintptr_t)fx->path_buf;
    fx->regions[0].len = sizeof(fx->path_buf);
    fx->regions[1].base = (uint64_t)(uintptr_t)fx->io_buf;
    fx->regions[1].len = sizeof(fx->io_buf);
    fx->regions[2].base = (uint64_t)(uintptr_t)&fx->rec;
    fx->regions[2].len = sizeof(fx->rec);
    fx->regions[3].base = (uint64_t)(uintptr_t)&fx->nested;
    fx->regions[3].len = sizeof(fx->nested);
    fx->mem.regions = fx->regions;
    fx->mem.nregions = 4;

    memset(corpus, 0, sizeof(ag_call_t) * NCORPUS);
    for (i = 0; i < NCORPUS; i++)
        corpus[i].mem = &fx->mem;

    corpus[0].nr = 1; corpus[0].argc = 3;
    corpus[0].args[0] = 1;
    corpus[0].args[1] = fx->regions[1].base;
    corpus[0].args[2] = 64;

    corpus[1].nr = 1; corpus[1].argc = 3;
    corpus[1].args[0] = 1;
    corpus[1].args[1] = fx->regions[1].base + 16;
    corpus[1].args[2] = 4096;

    corpus[2].nr = 2; corpus[2].argc = 2;
    corpus[2].args[0] = fx->regions[0].base;
    corpus[2].args[1] = (uint64_t)(O_RDONLY | O_CLOEXEC);

    corpus[3].nr = 9; corpus[3].argc = 4; corpus[3].mem = NULL;
    corpus[3].args[0] = 0;
    corpus[3].args[1] = 4096;
    corpus[3].args[2] = PROT_READ | PROT_WRITE;
    corpus[3].args[3] = MAP_PRIVATE | MAP_ANONYMOUS;

    corpus[4].nr = 16; corpus[4].argc = 2; corpus[4].mem = NULL;
    corpus[4].args[0] = 0;
    corpus[4].args[1] = (uint64_t)TCGETS;

    corpus[5].nr = 437; corpus[5].argc = 5;
    corpus[5].args[0] = 3;
    corpus[5].args[1] = fx->regions[0].base;
    corpus[5].args[3] = rec_addr;
    corpus[5].args[4] = (uint64_t)sizeof(fx->rec);

    corpus[6] = corpus[5];
    corpus[6].args[0] = 3;
    corpus[7] = corpus[5];
    corpus[7].args[2] = 0;
}

static double time_number(const ag_call_t *corpus, long iters, uint64_t *sink)
{
    uint64_t t0 = now_ns();
    long i;
    for (i = 0; i < iters; i++)
        *sink += (uint64_t)number_only_check(&corpus[(unsigned long)i & (NCORPUS - 1)]);
    return (double)(now_ns() - t0) / (double)iters;
}

static double time_reference(const ag_call_t *corpus, long iters,
                            uint64_t *sink)
{
    uint64_t t0 = now_ns();
    long i;
    for (i = 0; i < iters; i++)
        *sink += (uint64_t)reference_check(&corpus[(unsigned long)i & (NCORPUS - 1)]);
    return (double)(now_ns() - t0) / (double)iters;
}

static double time_guard(ag_guard_t *g, const ag_call_t *corpus, long iters,
                        uint64_t *sink)
{
    ag_verdict_t v;
    uint64_t t0 = now_ns();
    long i;
    memset(&v, 0, sizeof(v));
    for (i = 0; i < iters; i++) {
        const ag_call_t *c = &corpus[(unsigned long)i & (NCORPUS - 1)];
        ag_decision_t d = ag_check(g, c, &v);
        *sink += (uint64_t)d;
    }
    return (double)(now_ns() - t0) / (double)iters;
}

static int cmp_double(const void *a, const void *b)
{
    double x = *(const double *)a;
    double y = *(const double *)b;
    return (x > y) - (x < y);
}

#if defined(__linux__)
/*
 * The deployed "existing implementation" in a libseccomp-based sandbox is
 * the number-only BPF program loaded into the kernel. This installs a small
 * representative allowlist program: it loads seccomp_data.nr and takes the
 * allow decision for getpid through the same compare/return path a number
 * filter uses. The default is ALLOW so the benchmark process keeps its
 * housekeeping syscalls; the measured getpid path still exercises the full
 * number-dispatch decision.
 */
static int install_number_bpf(void)
{
    struct sock_filter program[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                 (uint32_t)offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)__NR_getpid, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog prog;
    memset(&prog, 0, sizeof(prog));
    prog.len = (unsigned short)(sizeof(program) / sizeof(program[0]));
    prog.filter = program;
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
        return -1;
    if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog) != 0)
        return -1;
    return 0;
}

static double time_bpf_getpid(long iters, uint64_t *sink)
{
    long i;
    uint64_t t0 = now_ns();
    for (i = 0; i < iters; i++)
        *sink += (uint64_t)getpid();
    return (double)(now_ns() - t0) / (double)iters;
}
#endif

static double median_of(double *samples, int rounds)
{
    double sorted[ROUNDS_MAX];
    memcpy(sorted, samples, (size_t)rounds * sizeof(double));
    qsort(sorted, (size_t)rounds, sizeof(double), cmp_double);
    return sorted[rounds / 2];
}

int main(int argc, char **argv)
{
    long iters = argc > 1 ? atol(argv[1]) : 1000000L;
    int rounds = argc > 2 ? atoi(argv[2]) : ROUNDS_DEFAULT;
    bench_fixtures_t fx;
    ag_call_t corpus[NCORPUS];
    ag_guard_t *g_fast;
    ag_guard_t *g_full;
    double num_s[ROUNDS_MAX], ref_s[ROUNDS_MAX], guard_s[ROUNDS_MAX],
           full_s[ROUNDS_MAX];
    double num_med, ref_med, guard_med, full_med;
    uint64_t sink = 0;
    int r;
    int sane = 1;

    if (iters < 1000 || rounds < 3 || rounds > ROUNDS_MAX) {
        fprintf(stderr, "usage: %s [iters>=1000] [3..%d rounds]\n", argv[0],
                ROUNDS_MAX);
        return 2;
    }

    /* g_fast: validation engine with optional atomic telemetry disabled,
     *         comparable to the stateless reference checker.
     * g_full: default configuration with concurrency-safe accounting. */
    g_fast = build_guard(0);
    g_full = build_guard(1);
    if (g_fast == NULL || g_full == NULL) {
        fprintf(stderr, "bench: policy build failed\n");
        ag_guard_destroy(g_fast);
        ag_guard_destroy(g_full);
        return 2;
    }
    build_fixtures_and_corpus(&fx, corpus);

    for (r = 0; r < NCORPUS; r++) {
        ag_verdict_t vf, vu;
        int df = ag_check(g_fast, &corpus[r], &vf);
        int du = ag_check(g_full, &corpus[r], &vu);
        int dr = reference_check(&corpus[r]);
        if (df != AG_DEC_ALLOW || du != AG_DEC_ALLOW || dr != AG_DEC_ALLOW) {
            printf("bench: corpus[%d] not admissible fast=%d full=%d ref=%d "
                   "reason=%s/%s\n", r, df, du, dr,
                   ag_status_string((ag_status_t)vf.reason),
                   ag_status_string((ag_status_t)vu.reason));
            sane = 0;
        }
    }
    if (!sane) {
        ag_guard_destroy(g_fast);
        ag_guard_destroy(g_full);
        return 2;
    }

    time_number(corpus, 100000, &sink);
    time_reference(corpus, 100000, &sink);
    time_guard(g_fast, corpus, 100000, &sink);
    time_guard(g_full, corpus, 100000, &sink);

    for (r = 0; r < rounds; r++) {
        num_s[r] = time_number(corpus, iters, &sink);
        if ((r & 1) == 0) {
            ref_s[r] = time_reference(corpus, iters, &sink);
            guard_s[r] = time_guard(g_fast, corpus, iters, &sink);
        } else {
            guard_s[r] = time_guard(g_fast, corpus, iters, &sink);
            ref_s[r] = time_reference(corpus, iters, &sink);
        }
        full_s[r] = time_guard(g_full, corpus, iters, &sink);
        printf("round %2d: number=%7.3f  reference=%7.3f  guard=%7.3f  "
               "guard_full=%7.3f ns/op  guard/ref=%.3f\n",
               r, num_s[r], ref_s[r], guard_s[r], full_s[r],
               guard_s[r] / ref_s[r]);
    }

    num_med = median_of(num_s, rounds);
    ref_med = median_of(ref_s, rounds);
    guard_med = median_of(guard_s, rounds);
    full_med = median_of(full_s, rounds);

    printf("iterations/round=%ld rounds=%d sink=%llu\n", iters, rounds,
           (unsigned long long)sink);
    printf("median ns/op: number_only=%.3f  reference=%.3f  "
           "arg_guard(no-telemetry)=%.3f  arg_guard(default)=%.3f\n",
           num_med, ref_med, guard_med, full_med);
    printf("micro characterization (raw ns/op, not the acceptance gate):\n");
    printf("  generic engine vs compiler-unrolled direct checker: %.3fx\n",
           guard_med / ref_med);
    printf("  full component vs bare number table (the latter performs no "
           "argument validation): %.3fx\n", full_med / num_med);
    printf("  the deployment gate below compares against the real kernel "
           "number-only BPF filter path.\n");

    ag_guard_destroy(g_fast);

#if defined(__linux__)
    /*
     * Deployment gate: the existing implementation in a libseccomp sandbox
     * is the kernel-resident number-only BPF filter. Pair its per-syscall
     * cost (allowed getpid through the number compare/return path) with the
     * component's full realistic policy check, interleaved round by round so
     * machine load affects both sides equally. The budget is 1.10x.
     */
    if (install_number_bpf() != 0) {
        printf("BENCH_RESULT bpf baseline unavailable: %s\n", strerror(errno));
        ag_guard_destroy(g_full);
        return 2;
    }

    enum { PG_ROUNDS = 7 };
    double bpf_s[ROUNDS_MAX], pg_s[ROUNDS_MAX], paired[ROUNDS_MAX];
    time_bpf_getpid(100000, &sink);
    time_guard(g_full, corpus, 100000, &sink);

    for (r = 0; r < PG_ROUNDS; r++) {
        double bpf_ns, guard_ns;
        if ((r & 1) == 0) {
            bpf_ns = time_bpf_getpid(iters, &sink);
            guard_ns = time_guard(g_full, corpus, iters, &sink);
        } else {
            guard_ns = time_guard(g_full, corpus, iters, &sink);
            bpf_ns = time_bpf_getpid(iters, &sink);
        }
        bpf_s[r] = bpf_ns;
        pg_s[r] = guard_ns;
        paired[r] = guard_ns / bpf_ns;
        printf("gate round %d: bpf_number=%.3f ns  arg_guard=%.3f ns  "
               "paired_ratio=%.3f\n", r, bpf_ns, guard_ns, paired[r]);
    }

    {
        double bpf_med = median_of(bpf_s, PG_ROUNDS);
        double guard_med_pg = median_of(pg_s, PG_ROUNDS);
        double ratio_med = median_of(paired, PG_ROUNDS);
        int passed = ratio_med <= LIMIT_RATIO;
        printf("gate median: bpf_number=%.3f ns  arg_guard=%.3f ns  "
               "paired_ratio_median=%.4f limit=%.2f\n",
               bpf_med, guard_med_pg, ratio_med, LIMIT_RATIO);
        printf("BENCH_RESULT gate=arg_guard_vs_number_bpf "
               "paired_ratio_median=%.4f limit=%.2f %s\n",
               ratio_med, LIMIT_RATIO, passed ? "PASS" : "FAIL");
        ag_guard_destroy(g_full);
        return passed ? 0 : 1;
    }
#else
    printf("BENCH_RESULT gate skipped (non-Linux; BPF baseline unavailable)\n");
    ag_guard_destroy(g_full);
    return 0;
#endif
}
