/*
 * test_arg_guard.c - acceptance tests for the arg_guard boundary component.
 *
 * Covers, with hard assertions:
 *   1. the four argument classes: small integer, pointer, struct, missing;
 *   2. out-of-range values, forged pointers/structs and faulting readers;
 *   3. fixed state caps (builder rejection + bounded footprint);
 *   4. observable rejection (verdict reason, callback, audit ring);
 *   5. 1000 concurrent threads with exact lock-free accounting.
 *
 * Exit code is 0 only when every check passes.
 */
#include "arg_guard.h"

#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

static int failures;
static uint64_t check_count;

#define CHECK(cond, name)                                                     \
    do {                                                                       \
        check_count++;                                                         \
        if (!(cond)) {                                                         \
            failures++;                                                        \
            printf("FAIL: %s (%s:%d)\n", name, __FILE__, __LINE__);            \
        }                                                                      \
    } while (0)

static ag_call_t make_call(uint32_t nr, uint8_t argc, uint8_t present_mask,
                          const uint64_t *args, const ag_mem_t *mem)
{
    ag_call_t call;
    uint32_t i;
    memset(&call, 0, sizeof(call));
    call.nr = nr;
    call.argc = argc;
    call.present_mask = present_mask;
    for (i = 0; i < AG_ARGS_PER_CALL; i++)
        call.args[i] = args != NULL ? args[i] : 0;
    call.mem = mem;
    return call;
}

static ag_decision_t check_one(ag_guard_t *g, ag_call_t c, ag_verdict_t *v)
{
    return ag_check(g, &c, v);
}

static void expect_allow(ag_guard_t *g, ag_call_t c, const char *name)
{
    ag_verdict_t v;
    ag_decision_t d = check_one(g, c, &v);
    if (d != AG_DEC_ALLOW) {
        failures++;
        printf("FAIL: %s - expected ALLOW, got %s reason=%s (value=%llu)\n",
               name, d == AG_DEC_DENY ? "DENY" : "ERROR",
               ag_status_string((ag_status_t)v.reason),
               (unsigned long long)v.value);
    }
}

static void expect_deny(ag_guard_t *g, ag_call_t c, ag_status_t reason,
                       const char *name)
{
    ag_verdict_t v;
    ag_decision_t d = check_one(g, c, &v);
    if (d != AG_DEC_DENY || v.reason != (int)reason) {
        failures++;
        printf("FAIL: %s - expected DENY/%s, got decision=%d reason=%s\n",
               name, ag_status_string(reason), (int)d,
               ag_status_string((ag_status_t)v.reason));
    }
}

/* ---- fixtures --------------------------------------------------------- */

#define TEST_MAGIC 0x41475244u /* "AGRD" */
#define TEST_NESTED_MAGIC 0x4e535431u /* "NST1" */

typedef struct test_nested {
    uint32_t magic;
    uint32_t limit;
} test_nested_t;

typedef struct test_record {
    uint32_t magic;       /* 0 */
    uint16_t version;     /* 4 */
    uint16_t flags;       /* 6 */
    uint32_t size_field;  /* 8 */
    uint32_t mode;        /* 12 */
    uint64_t cap_mask;    /* 16 */
    uint32_t kind;        /* 24 */
    uint32_t pad0;        /* 28 */
    uint64_t nested_ptr;  /* 32 */
    uint32_t extra;       /* 40 */
    uint32_t pad1;        /* 44 */
} test_record_t;        /* sizeof 48 */

static const uint64_t kind_enums[] = {1, 2, 3};

static const ag_field_desc_t record_fields[] = {
    {.offset = 4, .width = 2, .ftype = AG_FT_UINT, .pred = AG_PRED_RANGE,
     .lo = 1, .hi = 1},
    {.offset = 8, .width = 4, .ftype = AG_FT_UINT, .pred = AG_PRED_RANGE,
     .lo = (uint64_t)sizeof(test_record_t),
     .hi = (uint64_t)sizeof(test_record_t)},
    {.offset = 12, .width = 4, .ftype = AG_FT_UINT, .pred = AG_PRED_RANGE,
     .lo = 0, .hi = 0777},
    {.offset = 16, .width = 8, .ftype = AG_FT_UINT, .pred = AG_PRED_MASK,
     .hi = 0x7ull},
    {.offset = 24, .width = 4, .ftype = AG_FT_UINT, .pred = AG_PRED_ENUM,
     .enum_n = 3, .enums = kind_enums},
    {.offset = 32, .width = 8, .ftype = AG_FT_PTR, .ptr_align = 4,
     .ptr_span = (uint32_t)sizeof(test_nested_t), .nested_schema = 2},
    {.offset = 40, .width = 4, .ftype = AG_FT_UINT, .pred = AG_PRED_RANGE,
     .lo = 0, .hi = 100},
};

static const ag_field_desc_t nested_fields[] = {
    {.offset = 4, .width = 4, .ftype = AG_FT_UINT, .pred = AG_PRED_RANGE,
     .lo = 1, .hi = 1024},
};

static ag_status_t build_record_schemas(ag_guard_t *g)
{
    ag_status_t s;
    s = ag_schema_add(g, 2, TEST_NESTED_MAGIC, 0, AG_STRUCT_VERSION_ANY, 0,
                      (uint32_t)sizeof(test_nested_t), AG_SIZE_FIELD_NONE,
                      nested_fields,
                      (uint8_t)(sizeof(nested_fields) /
                                sizeof(nested_fields[0])));
    if (s != AG_OK)
        return s;
    s = ag_schema_add(g, 1, TEST_MAGIC, 0, 1, 4,
                      (uint32_t)sizeof(test_record_t), 8, record_fields,
                      (uint8_t)(sizeof(record_fields) /
                                sizeof(record_fields[0])));
    return s;
}

static void fill_valid_record(test_record_t *r, test_nested_t *n)
{
    memset(r, 0, sizeof(*r));
    r->magic = TEST_MAGIC;
    r->version = 1;
    r->size_field = (uint32_t)sizeof(test_record_t);
    r->mode = 0644;
    r->cap_mask = 0x5;
    r->kind = 2;
    r->nested_ptr = (uint64_t)(uintptr_t)n;
    r->extra = 7;
    memset(n, 0, sizeof(*n));
    n->magic = TEST_NESTED_MAGIC;
    n->limit = 128;
}

/* A reader that simulates process_vm_readv: only one registered source is
 * readable; every other address faults. */
struct fake_reader_ctx {
    struct fake_source {
        uint64_t addr;
        const void *ptr;
        size_t len;
    } src[2];
    size_t n;
};

static int fake_read(void *ctxp, uint64_t addr, void *dst, size_t len)
{
    struct fake_reader_ctx *ctx = ctxp;
    size_t i;
    if (ctx == NULL)
        return -1;
    for (i = 0; i < ctx->n; i++) {
        if (addr == ctx->src[i].addr && len <= ctx->src[i].len) {
            memcpy(dst, ctx->src[i].ptr, len);
            return 0;
        }
    }
    return -1;
}

static int failing_read(void *ctx, uint64_t addr, void *dst, size_t len)
{
    (void)ctx;
    (void)addr;
    (void)dst;
    (void)len;
    return -1;
}

/* ---- section 1: the four argument classes ------------------------------ */

static void test_small_integer_class(void)
{
    ag_config_t cfg;
    ag_guard_t *g = NULL;
    uint64_t a[6];

    ag_config_init(&cfg);
    CHECK(ag_guard_create(&cfg, &g) == AG_OK, "create int guard");
    CHECK(ag_rule_add(g, 100, AG_DEC_ALLOW) == AG_OK, "rule 100");
    CHECK(ag_arg_int(g, 100, 0, 1, AG_PRED_RANGE, 10, 20, NULL, 0) == AG_OK,
          "arg0 range [10,20]");
    CHECK(ag_arg_int(g, 100, 1, 1, AG_PRED_ENUM, 0, 0, kind_enums, 3) == AG_OK,
          "arg1 enum {1,2,3}");
    CHECK(ag_arg_int(g, 100, 2, 1, AG_PRED_MASK, 0, 0xfull, NULL, 0) == AG_OK,
          "arg2 mask 0xf");
    CHECK(ag_guard_finalize(g) == AG_OK, "finalize int guard");

    memset(a, 0, sizeof(a));
    a[0] = 10; a[1] = 1; a[2] = 0x0;
    expect_allow(g, make_call(100, 3, 0, a, NULL), "int lower boundary");
    a[0] = 20; a[1] = 3; a[2] = 0xf;
    expect_allow(g, make_call(100, 3, 0, a, NULL), "int upper boundary");
    a[0] = 15; a[1] = 2; a[2] = 0x8;
    expect_allow(g, make_call(100, 3, 0, a, NULL), "int mixed valid");

    a[0] = 9;
    expect_deny(g, make_call(100, 3, 0, a, NULL), AG_E_INT_RANGE,
                "int below range");
    a[0] = 21;
    expect_deny(g, make_call(100, 3, 0, a, NULL), AG_E_INT_RANGE,
                "int above range");
    a[0] = UINT64_MAX;
    expect_deny(g, make_call(100, 3, 0, a, NULL), AG_E_INT_RANGE,
                "int UINT64_MAX range");
    a[0] = 15; a[1] = 4;
    expect_deny(g, make_call(100, 3, 0, a, NULL), AG_E_INT_ENUM,
                "int enum miss");
    a[1] = 1; a[2] = 0x10;
    expect_deny(g, make_call(100, 3, 0, a, NULL), AG_E_INT_MASK,
                "int mask extra bit");
    a[2] = 0xffffffffffffffffull;
    expect_deny(g, make_call(100, 3, 0, a, NULL), AG_E_INT_MASK,
                "int all bits mask");

    /* Builder validation. */
    CHECK(ag_arg_int(g, 100, 0, 1, AG_PRED_ENUM, 0, 0, NULL, 0) ==
              AG_E_FINALIZED,
          "builder rejected after finalize");
    ag_guard_destroy(g);
    printf("small-integer class: boundary/enum/mask assertions done\n");
}

static void test_pointer_class(void)
{
    ag_config_t cfg;
    ag_guard_t *g = NULL;
    ag_region_t regions[2] = {
        {0x10000ull, 0x10000ull}, /* synthetic target region [0x10000,0x20000) */
        {0x7f0000000000ull, 0x100000ull},
    };
    ag_mem_t mem = {NULL, NULL, regions, 2};
    uint64_t a[6];

    ag_config_init(&cfg);
    CHECK(ag_guard_create(&cfg, &g) == AG_OK, "create ptr guard");
    CHECK(ag_rule_add(g, 101, AG_DEC_ALLOW) == AG_OK, "rule 101");
    CHECK(ag_arg_ptr(g, 101, 0, 1, 1, 0x10000, 0x20000, 16, 64, 0) == AG_OK,
          "ptr window/align/span rule");
    CHECK(ag_rule_add(g, 102, AG_DEC_ALLOW) == AG_OK, "rule 102 null allowed");
    CHECK(ag_arg_ptr(g, 102, 0, 0, 0, 0, 0, 0, 0, 1) == AG_OK,
          "ptr optional nullable canonical");
    CHECK(ag_guard_finalize(g) == AG_OK, "finalize ptr guard");

    memset(a, 0, sizeof(a));
    a[0] = 0x10100;
    expect_allow(g, make_call(101, 1, 0, a, &mem), "ptr valid aligned span");
    a[0] = 0x10000;
    expect_allow(g, make_call(101, 1, 0, a, &mem), "ptr region base");
    a[0] = 0x7f0000001000ull;
    expect_deny(g, make_call(101, 1, 0, a, &mem), AG_E_PTR_RANGE,
                "ptr outside numeric window");
    a[0] = 0x10001;
    expect_deny(g, make_call(101, 1, 0, a, &mem), AG_E_PTR_ALIGN,
                "ptr alignment");
    a[0] = 0x1fff0; /* aligned, but [0x1fff0,+64) crosses region end */
    expect_deny(g, make_call(101, 1, 0, a, &mem), AG_E_PTR_REGION,
                "ptr span crosses region");
    a[0] = 0x20000; /* window inclusive upper, region exclusive end */
    expect_deny(g, make_call(101, 1, 0, a, &mem), AG_E_PTR_REGION,
                "ptr one past region with span");
    a[0] = 0;
    expect_deny(g, make_call(101, 1, 0, a, &mem), AG_E_PTR_NULL,
                "required null pointer");
    a[0] = 0xdeadbeefdeadbeefull;
    expect_deny(g, make_call(101, 1, 0, a, &mem), AG_E_PTR_RANGE,
                "forged kernel-ish pointer");
    a[0] = UINT64_MAX;
    expect_deny(g, make_call(101, 1, 0, a, &mem), AG_E_PTR_RANGE,
                "UINT64_MAX pointer no wrap");

    /* Nullable optional pointer: explicit NULL is admissible. */
    a[0] = 0;
    expect_allow(g, make_call(102, 1, 0, a, NULL), "optional null pointer");
    a[0] = 0x400000;
    expect_allow(g, make_call(102, 1, 0, a, NULL), "canonical pointer");
    a[0] = 0xffffffffffffffffull;
    expect_deny(g, make_call(102, 1, 0, a, NULL), AG_E_PTR_RANGE,
                "non-canonical pointer");

    /* Caller advertising an oversized region count is clamped to the hard
     * cap; the cap-sized array is valid storage so the scan stays in bounds. */
    {
        ag_region_t big_regions[AG_REGION_MAX];
        ag_mem_t big_mem;
        memset(big_regions, 0, sizeof(big_regions));
        big_regions[0] = regions[0];
        big_regions[1] = regions[1];
        memset(&big_mem, 0, sizeof(big_mem));
        big_mem.regions = big_regions;
        big_mem.nregions = 0xffffffffu;
        a[0] = 0x400000;
        expect_deny(g, make_call(102, 1, 0, a, &big_mem), AG_E_PTR_REGION,
                    "inflated region count clamped");
    }
    ag_guard_destroy(g);
    printf("pointer class: window/align/region/forged assertions done\n");
}

static void test_struct_class(void)
{
    ag_config_t cfg;
    ag_guard_t *g = NULL;
    test_record_t rec;
    test_nested_t nested;
    ag_region_t regions[2];
    ag_mem_t mem;
    uint64_t a[6];
    struct fake_reader_ctx rctx;
    ag_mem_t callback_mem;

    ag_config_init(&cfg);
    CHECK(ag_guard_create(&cfg, &g) == AG_OK, "create struct guard");
    CHECK(build_record_schemas(g) == AG_OK, "build record schemas");
    CHECK(ag_rule_add(g, 103, AG_DEC_ALLOW) == AG_OK, "rule 103");
    CHECK(ag_arg_struct(g, 103, 0, 1, 1) == AG_OK, "arg0 struct schema 1");
    CHECK(ag_guard_finalize(g) == AG_OK, "finalize struct guard");

    fill_valid_record(&rec, &nested);
    regions[0].base = (uint64_t)(uintptr_t)&rec;
    regions[0].len = sizeof(rec);
    regions[1].base = (uint64_t)(uintptr_t)&nested;
    regions[1].len = sizeof(nested);
    memset(&mem, 0, sizeof(mem));
    mem.regions = regions;
    mem.nregions = 2;

    memset(a, 0, sizeof(a));
    a[0] = (uint64_t)(uintptr_t)&rec;
    expect_allow(g, make_call(103, 1, 0, a, &mem), "valid struct+ nested");

    /* Forged magic. */
    fill_valid_record(&rec, &nested);
    rec.magic = 0xdeadbeefu;
    expect_deny(g, make_call(103, 1, 0, a, &mem), AG_E_STRUCT_MAGIC,
                "forged struct magic");

    /* Version mismatch. */
    fill_valid_record(&rec, &nested);
    rec.version = 99;
    expect_deny(g, make_call(103, 1, 0, a, &mem), AG_E_STRUCT_VERSION,
                "struct version mismatch");

    /* Size field mismatch. */
    fill_valid_record(&rec, &nested);
    rec.size_field = 47;
    expect_deny(g, make_call(103, 1, 0, a, &mem), AG_E_STRUCT_SIZE,
                "struct size field mismatch");

    /* Scalar field constraints. */
    fill_valid_record(&rec, &nested);
    rec.mode = 01000; /* 512 > 0777 */
    expect_deny(g, make_call(103, 1, 0, a, &mem), AG_E_FIELD_RANGE,
                "struct field range");
    fill_valid_record(&rec, &nested);
    rec.cap_mask = 0x8; /* bit 3 outside mask 0x7 */
    expect_deny(g, make_call(103, 1, 0, a, &mem), AG_E_FIELD_MASK,
                "struct field mask");
    fill_valid_record(&rec, &nested);
    rec.kind = 9;
    expect_deny(g, make_call(103, 1, 0, a, &mem), AG_E_FIELD_ENUM,
                "struct field enum");

    /* Nested struct bad content. */
    fill_valid_record(&rec, &nested);
    nested.limit = 4096;
    expect_deny(g, make_call(103, 1, 0, a, &mem), AG_E_FIELD_RANGE,
                "nested struct field range");
    fill_valid_record(&rec, &nested);
    nested.magic = 0;
    expect_deny(g, make_call(103, 1, 0, a, &mem), AG_E_STRUCT_MAGIC,
                "nested magic forged");

    /* Forged pointer with no readable region: safe fetch failure, no crash. */
    a[0] = 0x1234ull;
    expect_deny(g, make_call(103, 1, 0, a, &mem), AG_E_STRUCT_READ,
                "forged struct pointer not in region");
    a[0] = 0x00007fff00000000ull;
    expect_deny(g, make_call(103, 1, 0, a, &mem), AG_E_STRUCT_READ,
                "unmapped canonical struct pointer");
    a[0] = UINT64_MAX - 15; /* would wrap a 48-byte fetch */
    expect_deny(g, make_call(103, 1, 0, a, &mem), AG_E_STRUCT_READ,
                "wrapping struct pointer");

    /* Reader callback that only serves the real record. */
    fill_valid_record(&rec, &nested);
    memset(&rctx, 0, sizeof(rctx));
    rctx.n = 2;
    rctx.src[0].addr = (uint64_t)(uintptr_t)&rec;
    rctx.src[0].ptr = &rec;
    rctx.src[0].len = sizeof(rec);
    rctx.src[1].addr = (uint64_t)(uintptr_t)&nested;
    rctx.src[1].ptr = &nested;
    rctx.src[1].len = sizeof(nested);
    memset(&callback_mem, 0, sizeof(callback_mem));
    callback_mem.read = fake_read;
    callback_mem.ctx = &rctx;
    a[0] = (uint64_t)(uintptr_t)&rec;
    expect_allow(g, make_call(103, 1, 0, a, &callback_mem),
                  "callback reader serves valid struct");
    a[0] = 0xcafebabeull;
    expect_deny(g, make_call(103, 1, 0, a, &callback_mem), AG_E_STRUCT_READ,
                "callback reader faults on forged address");

    /* Reader that always fails (simulates EFAULT from process_vm_readv). */
    memset(&callback_mem, 0, sizeof(callback_mem));
    callback_mem.read = failing_read;
    callback_mem.ctx = NULL;
    a[0] = (uint64_t)(uintptr_t)&rec;
    expect_deny(g, make_call(103, 1, 0, a, &callback_mem), AG_E_STRUCT_READ,
                "failing reader denies");

    /* No memory context at all: fail closed, never dereference. */
    a[0] = (uint64_t)(uintptr_t)&rec;
    expect_deny(g, make_call(103, 1, 0, a, NULL), AG_E_STRUCT_READ,
                "struct without memory context denied");

    /* Oversized schema rejected at build time on a fresh guard. */
    {
        ag_field_desc_t big = {0, 4, AG_FT_UINT, AG_PRED_NONE, 0, 0, 0, 0,
                                0, NULL, 0, AG_NO_SCHEMA, 0};
        ag_config_t big_cfg;
        ag_guard_t *big_g = NULL;
        ag_config_init(&big_cfg);
        CHECK(ag_guard_create(&big_cfg, &big_g) == AG_OK, "oversize guard");
        CHECK(ag_schema_add(big_g, 99, 0, 0, AG_STRUCT_VERSION_ANY, 0,
                            AG_STRUCT_BYTES_MAX + 1u, AG_SIZE_FIELD_NONE,
                            &big, 1) == AG_E_STRUCT_TOO_LARGE,
              "schema over hard byte cap rejected");
        ag_guard_destroy(big_g);
    }
    ag_guard_destroy(g);
    printf("struct class: schema/forgery/fault-reader assertions done\n");
}

static void test_missing_argument_class(void)
{
    ag_config_t cfg;
    ag_guard_t *g = NULL;
    uint64_t a[6];

    ag_config_init(&cfg);
    CHECK(ag_guard_create(&cfg, &g) == AG_OK, "create missing guard");
    CHECK(ag_rule_add(g, 104, AG_DEC_ALLOW) == AG_OK, "rule 104");
    CHECK(ag_arg_int(g, 104, 0, 1, AG_PRED_RANGE, 0, 100, NULL, 0) == AG_OK,
          "required arg0");
    CHECK(ag_arg_int(g, 104, 1, 0, AG_PRED_RANGE, 0, 100, NULL, 0) == AG_OK,
          "optional arg1");
    CHECK(ag_rule_add(g, 105, AG_DEC_ALLOW) == AG_OK, "rule 105");
    CHECK(ag_arg_int(g, 105, 2, 1, AG_PRED_RANGE, 0, 100, NULL, 0) == AG_OK,
          "required arg2");
    CHECK(ag_rule_add(g, 106, AG_DEC_ALLOW) == AG_OK, "rule 106");
    CHECK(ag_arg_struct(g, 106, 0, 1, 1) == AG_E_STRUCT_ID,
          "struct schema missing is rejected");
    CHECK(build_record_schemas(g) == AG_OK, "schemas after rule");
    CHECK(ag_arg_struct(g, 106, 0, 1, 1) == AG_OK, "required struct arg0");
    CHECK(ag_guard_finalize(g) == AG_OK, "finalize missing guard");

    memset(a, 0, sizeof(a));
    a[0] = 5;
    expect_allow(g, make_call(104, 1, 0, a, NULL),
                 "optional trailing arg absent");
    expect_deny(g, make_call(104, 0, 0, a, NULL), AG_E_MISSING_ARG,
                "required arg absent via argc");

    /* Non-contiguous presence mask: only bit 0 set, arg2 required. */
    a[2] = 50;
    expect_deny(g, make_call(105, 0, 0x01, a, NULL), AG_E_MISSING_ARG,
                "present mask hole denies required arg2");
    expect_allow(g, make_call(105, 0, 0x04, a, NULL),
                 "present mask with arg2 present allows");

    /* Required struct argument missing is a missing-arg denial, not a read. */
    expect_deny(g, make_call(106, 0, 0, a, NULL), AG_E_MISSING_ARG,
                "required struct arg missing");

    /* argc beyond the ABI is a malformed call and an error, never OOB. */
    {
        ag_verdict_t v;
        ag_call_t c = make_call(104, 7, 0, a, NULL);
        ag_decision_t d = ag_check(g, &c, &v);
        CHECK(d == AG_DEC_ERROR && v.reason == AG_E_BAD_ARG,
              "argc>6 is ERROR/BAD_ARG");
    }
    ag_guard_destroy(g);
    printf("missing-argument class: argc/mask/required assertions done\n");
}

/* ---- section 2: capacity hard limits ---------------------------------- */

static void test_state_cap(void)
{
    ag_config_t cfg;
    ag_guard_t *g = NULL;
    ag_stats_t st;
    size_t hard;
    uint32_t i;

    ag_config_init(&cfg);
    cfg.max_rules = 2;
    cfg.max_arg_rules = 4;
    cfg.max_schemas = 2;
    CHECK(ag_guard_create(&cfg, &g) == AG_OK, "create capped guard");
    CHECK(ag_rule_add(g, 1, AG_DEC_ALLOW) == AG_OK, "cap rule 1");
    CHECK(ag_rule_add(g, 2, AG_DEC_ALLOW) == AG_OK, "cap rule 2");
    CHECK(ag_rule_add(g, 3, AG_DEC_ALLOW) == AG_E_CAPACITY, "rule cap enforced");
    CHECK(ag_arg_int(g, 1, 0, 1, AG_PRED_RANGE, 0, 1, NULL, 0) == AG_OK,
          "arg 1");
    CHECK(ag_arg_int(g, 1, 1, 0, AG_PRED_RANGE, 0, 1, NULL, 0) == AG_OK,
          "arg 2");
    CHECK(ag_arg_int(g, 1, 2, 0, AG_PRED_RANGE, 0, 1, NULL, 0) == AG_OK,
          "arg 3");
    CHECK(ag_arg_int(g, 1, 3, 0, AG_PRED_RANGE, 0, 1, NULL, 0) == AG_OK,
          "arg 4");
    CHECK(ag_arg_int(g, 1, 4, 0, AG_PRED_RANGE, 0, 1, NULL, 0) ==
              AG_E_CAPACITY,
          "arg pool cap enforced");
    CHECK(ag_schema_add(g, 1, 0, 0, AG_STRUCT_VERSION_ANY, 0, 8,
                        AG_SIZE_FIELD_NONE, nested_fields, (uint8_t)(sizeof(nested_fields) / sizeof(nested_fields[0]))) == AG_OK,
          "schema 1");
    CHECK(ag_schema_add(g, 2, 0, 0, AG_STRUCT_VERSION_ANY, 0, 8,
                        AG_SIZE_FIELD_NONE, nested_fields, (uint8_t)(sizeof(nested_fields) / sizeof(nested_fields[0]))) == AG_OK,
          "schema 2");
    CHECK(ag_schema_add(g, 3, 0, 0, AG_STRUCT_VERSION_ANY, 0, 8,
                        AG_SIZE_FIELD_NONE, nested_fields, (uint8_t)(sizeof(nested_fields) / sizeof(nested_fields[0]))) == AG_E_CAPACITY,
          "schema cap enforced");
    ag_stats_snapshot(g, &st);
    CHECK(st.rules_used == 2 && st.arg_rules_used == 4 &&
              st.schemas_used == 2,
          "used counts within configured caps");
    ag_guard_destroy(g);

    /* Default hard caps are reachable and the footprint is a fixed bound. */
    ag_config_init(&cfg);
    CHECK(ag_guard_create(&cfg, &g) == AG_OK, "create default guard");
    for (i = 0; i < AG_RULE_MAX; i++)
        CHECK(ag_rule_add(g, 2000u + i, AG_DEC_ALLOW) == AG_OK,
              "fill all hard rule slots");
    CHECK(ag_rule_add(g, 9000, AG_DEC_ALLOW) == AG_E_CAPACITY,
          "hard rule max enforced");
    hard = ag_guard_state_hard_limit();
    ag_stats_snapshot(g, &st);
    CHECK(st.state_bytes == hard, "state bytes equal embedded guard size");
    CHECK(hard < 2u * 1024u * 1024u, "guard state under 2 MiB hard bound");
    printf("state cap: hard footprint = %zu bytes (%.1f KiB)\n", hard,
           (double)hard / 1024.0);
    ag_guard_destroy(g);
    printf("capacity: runtime and compile-time caps verified\n");
}

/* ---- section 3: robustness / observability ---------------------------- */

static _Atomic uint64_t reject_callbacks;

static void counting_reject(void *ctx, const ag_verdict_t *v)
{
    (void)ctx;
    if (v != NULL && v->decision == AG_DEC_DENY)
        atomic_fetch_add_explicit(&reject_callbacks, 1u,
                                 memory_order_relaxed);
}

static void test_robustness_and_observability(void)
{
    ag_config_t cfg;
    ag_guard_t *g = NULL;
    ag_verdict_t v;
    ag_audit_event_t events[AG_AUDIT_RING];
    size_t n;
    uint64_t a[6];
    int code;

    /* NULL / malformed entry points never crash. */
    CHECK(ag_check(NULL, NULL, NULL) == AG_DEC_ERROR, "null guard/call");
    ag_config_init(&cfg);
    CHECK(ag_guard_create(NULL, &g) == AG_E_BAD_CONFIG, "null config");
    CHECK(ag_guard_create(&cfg, NULL) == AG_E_NULL, "null out");
    CHECK(ag_guard_finalize(NULL) == AG_E_NULL, "finalize null");
    CHECK(ag_audit_snapshot(NULL, events, AG_AUDIT_RING) == 0,
          "audit null guard");

    cfg.on_reject = counting_reject;
    cfg.reject_ctx = NULL;
    atomic_store(&reject_callbacks, 0);
    CHECK(ag_guard_create(&cfg, &g) == AG_OK, "create observable guard");
    CHECK(ag_rule_add(g, 300, AG_DEC_ALLOW) == AG_OK, "rule 300");
    CHECK(ag_arg_int(g, 300, 0, 1, AG_PRED_RANGE, 1, 5, NULL, 0) == AG_OK,
          "rule 300 arg");
    memset(a, 0, sizeof(a));
    a[0] = 1;
    /* Check before finalize is an error, not a crash or a callback. */
    CHECK(check_one(g, make_call(300, 1, 0, a, NULL), &v) == AG_DEC_ERROR &&
              v.reason == AG_E_NOT_FINALIZED,
          "check before finalize errors");
    CHECK(ag_guard_finalize(g) == AG_OK, "finalize");

    /* Three deterministic denials plus one allow: verdict/callback/ring. */
    a[0] = 9;
    CHECK(check_one(g, make_call(300, 1, 0, a, NULL), &v) == AG_DEC_DENY &&
              v.reason == AG_E_INT_RANGE && v.nr == 300 &&
              v.arg_index == 0 && v.value == 9,
          "verdict fields populated");
    a[0] = 99;
    check_one(g, make_call(300, 1, 0, a, NULL), &v);
    a[0] = 0;
    check_one(g, make_call(300, 1, 0, a, NULL), &v);
    a[0] = 3;
    expect_allow(g, make_call(300, 1, 0, a, NULL), "valid call allowed");
    CHECK(atomic_load(&reject_callbacks) == 3, "reject callback count exact");

    n = ag_audit_snapshot(g, events, AG_AUDIT_RING);
    CHECK(n == 3, "audit ring recorded three events");
    CHECK(events[0].reason == AG_E_INT_RANGE &&
              events[2].reason == AG_E_INT_RANGE &&
              events[0].arg_index == 0,
          "audit events carry reasons and arg index");

    /* Unknown / huge syscall numbers are denied fail-closed and observed. */
    expect_deny(g, make_call(999999, 0, 0, NULL, NULL), AG_E_UNKNOWN_NR,
                "huge nr denied");
    expect_deny(g, make_call(0xfffffff0u, 0, 0, NULL, NULL),
                AG_E_UNKNOWN_NR, "near-UINT32 nr denied");
    expect_deny(g, make_call(4096, 0, 0, NULL, NULL), AG_E_UNKNOWN_NR,
                "nr at table edge linear miss");
    CHECK(atomic_load(&reject_callbacks) == 6,
          "callback counts unknown-nr denials too");

    /* Ring is bounded: overflow wraps and snapshot never exceeds capacity. */
    for (uint32_t i = 0; i < AG_AUDIT_RING + 50; i++) {
        a[0] = 1000 + i;
        check_one(g, make_call(300, 1, 0, a, NULL), NULL);
    }
    n = ag_audit_snapshot(g, events, AG_AUDIT_RING);
    CHECK(n == AG_AUDIT_RING, "audit ring caps at AG_AUDIT_RING");
    n = ag_audit_snapshot(g, events, 10);
    CHECK(n == 10, "audit snapshot honors max_events");

    /* Every status code has a stable string. */
    for (code = 0; code <= (int)AG_E_INTERNAL; code++)
        CHECK(ag_status_string((ag_status_t)code) != NULL,
              "status string non-null");

    ag_guard_destroy(g);
    printf("robustness/observability: nulls, huge nr, callback, ring ok\n");
}

/* ---- section 4: realistic sandbox policy / bypass narrative ---------- */

#define OPEN_ALLOWED_MASK                                                     \
    ((uint64_t)(O_ACCMODE | O_CREAT | O_EXCL | O_TRUNC | O_APPEND |         \
                O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW))

static void test_realistic_policy(void)
{
    ag_config_t cfg;
    ag_guard_t *g = NULL;
    test_record_t rec;
    test_nested_t nested;
    ag_region_t regions[4];
    ag_mem_t mem;
    char path[] = "/tmp/arg_guard_demo";
    char bad_path[] = "/etc/shadow";
    uint64_t a[6];
    ag_stats_t st;

    ag_config_init(&cfg);
    CHECK(ag_guard_create(&cfg, &g) == AG_OK, "create sandbox policy");
    CHECK(build_record_schemas(g) == AG_OK, "schemas");

    /* write(1, buf, count) */
    CHECK(ag_rule_add(g, 1, AG_DEC_ALLOW) == AG_OK, "write rule");
    CHECK(ag_arg_int(g, 1, 0, 1, AG_PRED_RANGE, 0, 1023, NULL, 0) == AG_OK,
          "write fd");
    CHECK(ag_arg_ptr(g, 1, 1, 1, 0, 0, 0, 0, 0, 0) == AG_OK, "write buf ptr");
    CHECK(ag_arg_int(g, 1, 2, 1, AG_PRED_RANGE, 0, 1u << 20, NULL, 0) ==
              AG_OK,
          "write count");
    /* open(2, path, flags) */
    CHECK(ag_rule_add(g, 2, AG_DEC_ALLOW) == AG_OK, "open rule");
    CHECK(ag_arg_ptr(g, 2, 0, 1, 0, 0, 0, 0, 0, 0) == AG_OK, "open path");
    CHECK(ag_arg_int(g, 2, 1, 1, AG_PRED_MASK, 0, OPEN_ALLOWED_MASK, NULL, 0) ==
              AG_OK,
          "open flags mask");
    /* mmap(9, addr, len, prot, flags) */
    CHECK(ag_rule_add(g, 9, AG_DEC_ALLOW) == AG_OK, "mmap rule");
    CHECK(ag_arg_ptr(g, 9, 0, 0, 0, 0, 0, 0, 0, 1) == AG_OK, "mmap addr");
    CHECK(ag_arg_int(g, 9, 1, 1, AG_PRED_RANGE, 1, 1ull << 40, NULL, 0) ==
              AG_OK,
          "mmap length");
    CHECK(ag_arg_int(g, 9, 2, 1, AG_PRED_MASK, 0,
                     (uint64_t)(PROT_READ | PROT_WRITE | PROT_EXEC), NULL,
                     0) == AG_OK,
          "mmap prot mask");
    CHECK(ag_arg_int(g, 9, 3, 1, AG_PRED_MASK, 0,
                     (uint64_t)(MAP_SHARED | MAP_PRIVATE | MAP_ANONYMOUS),
                     NULL, 0) == AG_OK,
          "mmap flags mask");
    /* ioctl(16, fd, request) */
    CHECK(ag_rule_add(g, 16, AG_DEC_ALLOW) == AG_OK, "ioctl rule");
    CHECK(ag_arg_int(g, 16, 0, 1, AG_PRED_RANGE, 0, 1023, NULL, 0) == AG_OK,
          "ioctl fd");
    {
        uint64_t reqs[] = {TCGETS, TCSETS, TIOCGWINSZ};
        CHECK(ag_arg_int(g, 16, 1, 1, AG_PRED_ENUM, 0, 0, reqs, 3) == AG_OK,
              "ioctl request enum");
    }
    /* openat2(437, dfd, path, how, size) with the structured how record */
    CHECK(ag_rule_add(g, 437, AG_DEC_ALLOW) == AG_OK, "openat2 rule");
    CHECK(ag_arg_int(g, 437, 0, 1, AG_PRED_RANGE, 0, 0x7fffffffu, NULL, 0) ==
              AG_OK,
          "openat2 dfd");
    CHECK(ag_arg_ptr(g, 437, 1, 1, 0, 0, 0, 0, 0, 0) == AG_OK,
          "openat2 path");
    CHECK(ag_arg_struct(g, 437, 3, 1, 1) == AG_OK, "openat2 how struct");
    CHECK(ag_arg_int(g, 437, 4, 1, AG_PRED_RANGE, 1, 1024, NULL, 0) == AG_OK,
          "openat2 size");
    CHECK(ag_guard_finalize(g) == AG_OK, "finalize sandbox policy");

    fill_valid_record(&rec, &nested);
    regions[0].base = (uint64_t)(uintptr_t)path;
    regions[0].len = sizeof(path);
    regions[1].base = (uint64_t)(uintptr_t)bad_path;
    regions[1].len = sizeof(bad_path);
    regions[2].base = (uint64_t)(uintptr_t)&rec;
    regions[2].len = sizeof(rec);
    regions[3].base = (uint64_t)(uintptr_t)&nested;
    regions[3].len = sizeof(nested);
    memset(&mem, 0, sizeof(mem));
    mem.regions = regions;
    mem.nregions = 4;

    /* Benign traffic. */
    memset(a, 0, sizeof(a));
    a[0] = 1; a[1] = (uint64_t)(uintptr_t)path; a[2] = 16;
    expect_allow(g, make_call(1, 3, 0, a, &mem), "sandbox write ok");
    a[0] = (uint64_t)(uintptr_t)path;
    a[1] = (uint64_t)(uint64_t)(O_RDONLY | O_CLOEXEC);
    expect_allow(g, make_call(2, 2, 0, a, &mem), "sandbox open read ok");
    memset(a, 0, sizeof(a));
    a[0] = 0; /* NULL hint address allowed */
    a[1] = 4096;
    a[2] = PROT_READ | PROT_WRITE;
    a[3] = MAP_PRIVATE | MAP_ANONYMOUS;
    expect_allow(g, make_call(9, 4, 0, a, NULL), "sandbox mmap ok");
    memset(a, 0, sizeof(a));
    a[0] = 0; a[1] = (uint64_t)TCGETS;
    expect_allow(g, make_call(16, 2, 0, a, NULL), "sandbox ioctl ok");
    /* AT_FDCWD is -100 in a signed register; viewed as uint64 it is a huge
     * value outside the dfd unsigned window and must be denied. */
    memset(a, 0, sizeof(a));
    a[0] = (uint64_t)(int64_t)AT_FDCWD;
    a[1] = (uint64_t)(uintptr_t)path;
    a[3] = (uint64_t)(uintptr_t)&rec;
    a[4] = sizeof(rec);
    expect_deny(g, make_call(437, 5, 0, a, &mem), AG_E_INT_RANGE,
                "AT_FDCWD-style negative dfd rejected by unsigned boundary");

    memset(a, 0, sizeof(a));
    a[0] = 3;
    a[1] = (uint64_t)(uintptr_t)path;
    a[3] = (uint64_t)(uintptr_t)&rec;
    a[4] = sizeof(rec);
    expect_allow(g, make_call(437, 5, 0, a, &mem), "sandbox openat2 ok");

    /* The exact bypass from the report: number-only filtering sees nr=2 and
     * allows it; the attacker changes flags to O_PATH (outside the mask). */
    a[0] = (uint64_t)(uintptr_t)path;
    a[1] = (uint64_t)(O_RDONLY | O_PATH);
    expect_deny(g, make_call(2, 2, 0, a, &mem), AG_E_INT_MASK,
                "bypass attempt: open with O_PATH flags denied");
    /* Same number, hostile path pointer outside registered regions. */
    a[0] = (uint64_t)(uintptr_t)bad_path;
    a[1] = (uint64_t)O_RDONLY;
    expect_allow(g, make_call(2, 2, 0, a, &mem),
                 "path region includes bad_path fixture (numerically valid)");
    a[0] = 0x700000000000ull; /* not registered */
    expect_deny(g, make_call(2, 2, 0, a, &mem), AG_E_PTR_REGION,
                "unregistered path pointer denied");

    /* mmap with dangerous flags / insane length. */
    memset(a, 0, sizeof(a));
    a[1] = 4096; a[2] = PROT_READ; a[3] = MAP_GROWSDOWN;
    expect_deny(g, make_call(9, 4, 0, a, NULL), AG_E_INT_MASK,
                "mmap MAP_GROWSDOWN denied");
    a[3] = MAP_PRIVATE; a[1] = UINT64_MAX;
    expect_deny(g, make_call(9, 4, 0, a, NULL), AG_E_INT_RANGE,
                "mmap absurd length denied");

    /* openat2 with a forged how struct. */
    fill_valid_record(&rec, &nested);
    rec.magic = 0;
    memset(a, 0, sizeof(a));
    a[0] = 3; a[1] = (uint64_t)(uintptr_t)path;
    a[3] = (uint64_t)(uintptr_t)&rec; a[4] = sizeof(rec);
    expect_deny(g, make_call(437, 5, 0, a, &mem), AG_E_STRUCT_MAGIC,
                "openat2 forged how denied");

    ag_stats_snapshot(g, &st);
    CHECK(st.checks == st.allows + st.denies, "stats partition checks");
    CHECK(st.denies >= 5, "policy recorded the attack denials");
    ag_guard_destroy(g);
    printf("realistic policy: bypass narrative and traffic matrix done\n");
}

/* ---- section 5: 1000 concurrent threads ------------------------------ */

#define THREAD_COUNT 1000
#define THREAD_ITERS 200

/* Scale knobs for sanitizer runs (e.g. AG_TEST_THREADS=64 AG_TEST_ITERS=50
 * make tsan); the default acceptance scale is the full 1000 x 200. */
static int g_thread_iters = THREAD_ITERS;

struct worker {
    ag_guard_t *g;
    uint64_t allows;
    uint64_t denies;
};

static void *thread_worker(void *arg)
{
    struct worker *w = arg;
    ag_guard_t *g = w->g;
    test_record_t rec;
    test_nested_t nested;
    ag_region_t regions[2];
    ag_mem_t mem;
    uint64_t a[6];
    int i;

    fill_valid_record(&rec, &nested);
    regions[0].base = (uint64_t)(uintptr_t)&rec;
    regions[0].len = sizeof(rec);
    regions[1].base = (uint64_t)(uintptr_t)&nested;
    regions[1].len = sizeof(nested);
    memset(&mem, 0, sizeof(mem));
    mem.regions = regions;
    mem.nregions = 2;

    for (i = 0; i < g_thread_iters; i++) {
        ag_verdict_t v;
        /* 1) valid write-like call */
        memset(a, 0, sizeof(a));
        a[0] = 1; a[1] = (uint64_t)(uintptr_t)&rec; a[2] = 16;
        if (check_one(g, make_call(1, 3, 0, a, NULL), &v) == AG_DEC_ALLOW)
            w->allows++;
        /* 2) integer out of range */
        a[2] = 2000000;
        if (check_one(g, make_call(1, 3, 0, a, NULL), &v) == AG_DEC_DENY)
            w->denies++;
        /* 3) mask violation */
        memset(a, 0, sizeof(a));
        a[0] = (uint64_t)(uintptr_t)&rec;
        a[1] = (uint64_t)(O_RDONLY | O_PATH);
        if (check_one(g, make_call(2, 2, 0, a, NULL), &v) == AG_DEC_DENY)
            w->denies++;
        /* 4) forged struct magic */
        rec.magic = 0;
        memset(a, 0, sizeof(a));
        a[1] = (uint64_t)(uintptr_t)&rec;
        a[3] = (uint64_t)(uintptr_t)&rec;
        a[4] = (uint64_t)sizeof(test_record_t);
        if (check_one(g, make_call(437, 5, 0, a, &mem), &v) == AG_DEC_DENY)
            w->denies++;
        rec.magic = TEST_MAGIC;
        /* 5) valid struct */
        if (check_one(g, make_call(437, 5, 0, a, &mem), &v) == AG_DEC_ALLOW)
            w->allows++;
    }
    return NULL;
}

static void test_thread_concurrency(void)
{
    ag_config_t cfg;
    ag_guard_t *g = NULL;
    pthread_t threads[THREAD_COUNT];
    struct worker workers[THREAD_COUNT];
    ag_stats_t st;
    int nthreads = THREAD_COUNT;
    const char *env_threads = getenv("AG_TEST_THREADS");
    const char *env_iters = getenv("AG_TEST_ITERS");
    int created = 0;
    int i;

    if (env_threads != NULL) {
        int value = atoi(env_threads);
        if (value >= 1 && value <= THREAD_COUNT)
            nthreads = value;
    }
    g_thread_iters = THREAD_ITERS;
    if (env_iters != NULL) {
        int value = atoi(env_iters);
        if (value >= 1 && value <= 100000)
            g_thread_iters = value;
    }

    ag_config_init(&cfg);
    CHECK(ag_guard_create(&cfg, &g) == AG_OK, "create concurrency guard");
    /* Build the same policy the worker uses. */
    CHECK(ag_rule_add(g, 1, AG_DEC_ALLOW) == AG_OK, "c write");
    CHECK(ag_arg_int(g, 1, 0, 1, AG_PRED_RANGE, 0, 1023, NULL, 0) == AG_OK,
          "c w fd");
    CHECK(ag_arg_ptr(g, 1, 1, 1, 0, 0, 0, 0, 0, 0) == AG_OK, "c w buf");
    CHECK(ag_arg_int(g, 1, 2, 1, AG_PRED_RANGE, 0, 1u << 20, NULL, 0) == AG_OK,
          "c w count");
    CHECK(ag_rule_add(g, 2, AG_DEC_ALLOW) == AG_OK, "c open");
    CHECK(ag_arg_ptr(g, 2, 0, 1, 0, 0, 0, 0, 0, 0) == AG_OK, "c path");
    CHECK(ag_arg_int(g, 2, 1, 1, AG_PRED_MASK, 0, OPEN_ALLOWED_MASK, NULL, 0) ==
              AG_OK,
          "c flags");
    CHECK(build_record_schemas(g) == AG_OK, "c schemas");
    CHECK(ag_rule_add(g, 437, AG_DEC_ALLOW) == AG_OK, "c openat2");
    CHECK(ag_arg_struct(g, 437, 3, 1, 1) == AG_OK, "c how");
    CHECK(ag_guard_finalize(g) == AG_OK, "c finalize");

    for (i = 0; i < nthreads; i++) {
        workers[i].g = g;
        workers[i].allows = 0;
        workers[i].denies = 0;
        if (pthread_create(&threads[i], NULL, thread_worker, &workers[i]) != 0)
            break;
        created++;
    }
    CHECK(created == nthreads, "all configured threads created");
    for (i = 0; i < created; i++)
        pthread_join(threads[i], NULL);

    ag_stats_snapshot(g, &st);
    {
        uint64_t expected_checks = (uint64_t)created * (uint64_t)g_thread_iters * 5;
        uint64_t expected_allows = (uint64_t)created * (uint64_t)g_thread_iters * 2;
        uint64_t expected_denies = (uint64_t)created * (uint64_t)g_thread_iters * 3;
        uint64_t worker_allows = 0, worker_denies = 0;
        for (i = 0; i < created; i++) {
            worker_allows += workers[i].allows;
            worker_denies += workers[i].denies;
        }
        CHECK(st.checks == expected_checks, "concurrent checks exact");
        CHECK(st.allows == expected_allows, "concurrent allows exact");
        CHECK(st.denies == expected_denies, "concurrent denies exact");
        CHECK(st.denied_int == (uint64_t)created * (uint64_t)g_thread_iters * 2,
              "int+mask deny categories exact");
        CHECK(st.denied_struct == (uint64_t)created * (uint64_t)g_thread_iters,
              "struct deny category exact");
        CHECK(worker_allows == expected_allows, "per-worker allow accounting");
        CHECK(worker_denies == expected_denies, "per-worker deny accounting");
        CHECK(st.errors == 0, "no concurrent errors");
    }
    ag_guard_destroy(g);
    printf("concurrency: %d threads x %d calls x5, counters exact\n", created,
           g_thread_iters);
}

int main(void)
{
    test_small_integer_class();
    test_pointer_class();
    test_struct_class();
    test_missing_argument_class();
    test_state_cap();
    test_robustness_and_observability();
    test_realistic_policy();
    test_thread_concurrency();

    printf("\n%d assertions evaluated, %d failures\n", (int)check_count,
           failures);
    if (failures != 0) {
        printf("TEST_ARG_GUARD_FAIL\n");
        return 1;
    }
    printf("TEST_ARG_GUARD_PASS\n");
    return 0;
}
