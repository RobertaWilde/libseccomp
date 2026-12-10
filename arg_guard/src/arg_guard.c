/*
 * arg_guard.c - implementation of the syscall argument boundary guard.
 *
 * See arg_guard.h for the safety and concurrency contract. The check path
 * is table driven, allocation free and never dereferences an address that
 * was not proven readable through the memory context.
 */
#include "arg_guard.h"

#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

/* ---- internal fixed-capacity representation --------------------------- */

typedef struct pred {
    uint8_t kind;            /* ag_pred_kind_t */
    uint8_t enum_n;
    uint8_t width;           /* scalar width for register predicates (8) */
    uint8_t flags;
    uint64_t lo;
    uint64_t hi;
    uint64_t enums[AG_ENUM_MAX];
} pred_t;

typedef struct ptr_spec {
    int windowed;
    int allow_null;
    uint32_t align_bytes;
    uint32_t span;
    uint64_t win_lo;
    uint64_t win_hi;
} ptr_spec_t;

typedef struct arg_rule {
    uint8_t index;           /* argument register index 0..5 */
    uint8_t kind;            /* ag_arg_kind_t */
    uint8_t required;
    uint8_t windowed;
    uint8_t allow_null;
    uint8_t reserved[3];
    uint32_t ptr_align_b;
    uint32_t ptr_span;
    uint32_t schema_id;       /* logical schema id for AG_ARG_STRUCT */
    uint64_t win_lo;
    uint64_t win_hi;
    pred_t pred;
} arg_rule_t;

typedef struct rule {
    uint32_t nr;
    uint16_t arg_start;     /* index into guard->args */
    uint8_t arg_count;
    int8_t default_decision;
} rule_t;

typedef struct schema {
    uint32_t id;
    uint32_t magic;
    uint32_t magic_off;
    uint16_t version;
    uint16_t version_off;
    uint32_t size;
    uint16_t field_start;
    uint8_t field_count;
    uint8_t size_field_off;  /* AG_SIZE_FIELD_NONE when absent */
} schema_t;

typedef struct field {
    uint8_t offset;
    uint8_t width;
    uint8_t ftype;           /* ag_field_type_t */
    uint8_t pred_kind;
    uint8_t enum_n;
    uint8_t ptr_align;
    uint8_t reserved[2];
    uint64_t lo;
    uint64_t hi;
    uint64_t enums[AG_ENUM_MAX];
    uint32_t ptr_span;
    uint32_t nested_id;     /* AG_NO_SCHEMA_ID when none */
    uint64_t win_lo;
    uint64_t win_hi;
    uint8_t ptr_windowed;
} field_t;

#define AG_NO_SCHEMA_ID UINT32_MAX

struct ag_guard {
    ag_config_t cfg;
    int finalized;
    uint32_t cap_rules;
    uint32_t cap_args;
    uint32_t cap_schemas;
    uint32_t rule_count;
    uint32_t arg_count;
    uint32_t schema_count;
    uint32_t field_count;
    int32_t nr_index[AG_NR_TABLE_SIZE];
    rule_t rules[AG_RULE_MAX];
    arg_rule_t args[AG_ARG_RULE_MAX];
    schema_t schemas[AG_SCHEMA_MAX];
    field_t fields[AG_FIELD_POOL_MAX];
    ag_audit_event_t audit[AG_AUDIT_RING];
    uint32_t audit_head;
    _Atomic uint32_t audit_lock;
    _Atomic uint64_t seq;
    _Atomic uint64_t st_checks;
    _Atomic uint64_t st_allows;
    _Atomic uint64_t st_denies;
    _Atomic uint64_t st_errors;
    _Atomic uint64_t st_missing;
    _Atomic uint64_t st_int;
    _Atomic uint64_t st_ptr;
    _Atomic uint64_t st_struct;
    _Atomic uint64_t st_readfault;
    _Atomic uint64_t st_capacity;
};

/* ---- small helpers ---------------------------------------------------- */

static uint64_t default_user_addr_max(void)
{
#if UINTPTR_MAX == 0xffffffffffffffffULL
    /* Linux user addresses on the common 47-bit virtual-address layouts. */
    return 0x00007fffffffffffULL;
#else
    return UINT32_MAX;
#endif
}

static void counter_inc(_Atomic uint64_t *c)
{
    atomic_fetch_add_explicit(c, 1u, memory_order_relaxed);
}

/* Hot-path accounting is optional: embedded deployments and the pure
 * validation benchmark can disable the atomic telemetry counters. */
static void stats_inc(ag_guard_t *g, _Atomic uint64_t *c)
{
    if ((g->cfg.flags & AG_CFG_F_TELEMETRY) != 0)
        counter_inc(c);
}

static rule_t *find_rule(ag_guard_t *g, uint32_t nr)
{
    uint32_t i;
    for (i = 0; i < g->rule_count; i++) {
        if (g->rules[i].nr == nr)
            return &g->rules[i];
    }
    return NULL;
}

static const schema_t *find_schema(const ag_guard_t *g, uint32_t id)
{
    uint32_t i;
    for (i = 0; i < g->schema_count; i++) {
        if (g->schemas[i].id == id)
            return &g->schemas[i];
    }
    return NULL;
}

static ag_status_t validate_pred_args(ag_pred_kind_t kind, uint8_t enum_n,
                                    const uint64_t *enums)
{
    if (kind == AG_PRED_NONE || kind == AG_PRED_RANGE ||
        kind == AG_PRED_MASK)
        return AG_OK;
    if (kind == AG_PRED_ENUM) {
        if (enum_n == 0 || enum_n > AG_ENUM_MAX || enums == NULL)
            return AG_E_BAD_ARG;
        return AG_OK;
    }
    return AG_E_BAD_ARG;
}

static void pred_init(pred_t *p, ag_pred_kind_t kind, uint64_t lo,
                     uint64_t hi, const uint64_t *enums, uint8_t enum_n)
{
    memset(p, 0, sizeof(*p));
    p->kind = (uint8_t)kind;
    p->enum_n = enum_n;
    p->width = 8;
    p->lo = lo;
    p->hi = hi;
    if (kind == AG_PRED_ENUM && enums != NULL)
        memcpy(p->enums, enums, (size_t)enum_n * sizeof(uint64_t));
}

/* Returns AG_OK or one of the AG_E_INT_* reasons. */
static ag_status_t pred_eval(const pred_t *p, uint64_t value,
                            uint64_t *limit)
{
    uint8_t i;
    switch ((ag_pred_kind_t)p->kind) {
    case AG_PRED_NONE:
        return AG_OK;
    case AG_PRED_RANGE:
        if (value < p->lo || value > p->hi) {
            if (limit != NULL)
                *limit = p->hi;
            return AG_E_INT_RANGE;
        }
        return AG_OK;
    case AG_PRED_ENUM:
        for (i = 0; i < p->enum_n; i++) {
            if (value == p->enums[i])
                return AG_OK;
        }
        if (limit != NULL && p->enum_n > 0)
            *limit = p->enums[0];
        return AG_E_INT_ENUM;
    case AG_PRED_MASK:
        if ((value & ~p->hi) != 0) {
            if (limit != NULL)
                *limit = p->hi;
            return AG_E_INT_MASK;
        }
        return AG_OK;
    }
    return AG_E_BAD_ARG;
}

static ag_status_t field_reason(ag_status_t status)
{
    switch (status) {
    case AG_E_INT_RANGE:
        return AG_E_FIELD_RANGE;
    case AG_E_INT_ENUM:
        return AG_E_FIELD_ENUM;
    case AG_E_INT_MASK:
        return AG_E_FIELD_MASK;
    default:
        return status;
    }
}

static uint64_t load_le(const uint8_t *p, unsigned width)
{
    uint64_t value = 0;
    /* The caller proved [p, p+width) is inside the copied image and
     * width <= 8. memcpy lowers to a single unaligned word load on the
     * little-endian Linux targets; bytes are little-endian by ABI. */
    memcpy(&value, p, width);
#if defined(__BYTE_ORDER__) && defined(__ORDER_BIG_ENDIAN__) &&                  \
    __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
    if (width == 2)
        value = (uint64_t)__builtin_bswap16((uint16_t)value);
    else if (width == 4)
        value = (uint64_t)__builtin_bswap32((uint32_t)value);
    else if (width == 8)
        value = __builtin_bswap64(value);
#endif
    return value;
}

static ag_status_t image_load(const uint8_t *img, uint32_t len,
                             uint8_t offset, uint8_t width, uint64_t *out)
{
    if (width != 1 && width != 2 && width != 4 && width != 8)
        return AG_E_FIELD_BOUNDS;
    if ((uint64_t)offset + width > len)
        return AG_E_FIELD_BOUNDS;
    *out = load_le(img + offset, width);
    return AG_OK;
}

/* Overflow-safe containment of [addr, addr+span) in one region. */
static int region_contains(const ag_region_t *r, uint64_t addr,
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

static const ag_region_t *find_region(const ag_mem_t *mem, uint64_t addr,
                                    uint32_t span)
{
    uint32_t n;
    uint32_t i;
    if (mem == NULL || mem->regions == NULL || mem->nregions == 0)
        return NULL;
    /* The contract caps the region map; never trust a larger caller count. */
    n = mem->nregions > AG_REGION_MAX ? AG_REGION_MAX : mem->nregions;
    for (i = 0; i < n; i++) {
        if (region_contains(&mem->regions[i], addr, span))
            return &mem->regions[i];
    }
    return NULL;
}

/*
 * Fetch exactly len bytes of a possibly hostile target address into img.
 * The component never dereferences addr directly: either the sandbox reader
 * callback performs the cross-address-space read, or the address is proven
 * inside a registered region and the copy is bounded by that region.
 */
static ag_status_t fetch_image(ag_guard_t *g, const ag_call_t *call,
                              uint64_t addr, uint32_t len, uint8_t *img)
{
    const ag_mem_t *mem = call->mem;
    const ag_region_t *region;
    uintptr_t src;

    if (len == 0 || len > AG_STRUCT_BYTES_MAX)
        return AG_E_STRUCT_TOO_LARGE;
    if (mem != NULL && mem->read != NULL) {
        if (mem->read(mem->ctx, addr, img, (size_t)len) == 0)
            return AG_OK;
        stats_inc(g, &g->st_readfault);
        return AG_E_STRUCT_READ;
    }
    region = find_region(mem, addr, len);
    if (region == NULL) {
        stats_inc(g, &g->st_readfault);
        return AG_E_STRUCT_READ;
    }
    src = (uintptr_t)region->base + (uintptr_t)(addr - region->base);
    memcpy(img, (const void *)src, (size_t)len);
    return AG_OK;
}

static ag_status_t check_pointer(ag_guard_t *g, const ag_call_t *call,
                                const ptr_spec_t *spec, uint64_t value,
                                uint64_t *limit)
{
    const ag_mem_t *mem = call->mem;

    if (value == 0) {
        if (spec->allow_null)
            return AG_OK;
        if (limit != NULL)
            *limit = 0;
        return AG_E_PTR_NULL;
    }
    if (value > g->cfg.user_addr_max) {
        if (limit != NULL)
            *limit = g->cfg.user_addr_max;
        return AG_E_PTR_RANGE;
    }
    if (spec->windowed &&
        (value < spec->win_lo || value > spec->win_hi)) {
        if (limit != NULL)
            *limit = spec->win_hi;
        return AG_E_PTR_RANGE;
    }
    if (spec->align_bytes >= 2 &&
        (spec->align_bytes & (spec->align_bytes - 1)) == 0) {
        if ((value & (uint64_t)(spec->align_bytes - 1)) != 0) {
            if (limit != NULL)
                *limit = spec->align_bytes;
            return AG_E_PTR_ALIGN;
        }
    }
    if (mem != NULL && mem->regions != NULL && mem->nregions != 0) {
        if (find_region(mem, value, spec->span) == NULL) {
            if (limit != NULL)
                *limit = spec->span;
            return AG_E_PTR_REGION;
        }
    }
    return AG_OK;
}

static ptr_spec_t arg_ptr_spec(const arg_rule_t *ar)
{
    ptr_spec_t spec;
    memset(&spec, 0, sizeof(spec));
    spec.windowed = ar->windowed;
    spec.allow_null = ar->allow_null;
    spec.align_bytes = ar->ptr_align_b;
    spec.span = ar->ptr_span;
    spec.win_lo = ar->win_lo;
    spec.win_hi = ar->win_hi;
    return spec;
}

/* Forward declaration: struct fields may reference nested schemas. */
static ag_status_t validate_struct(ag_guard_t *g, const ag_call_t *call,
                                 const schema_t *sc, uint64_t addr,
                                 unsigned depth, ag_verdict_t *v);

static ag_status_t validate_struct(ag_guard_t *g, const ag_call_t *call,
                                 const schema_t *sc, uint64_t addr,
                                 unsigned depth, ag_verdict_t *v)
{
    uint8_t image[AG_STRUCT_BYTES_MAX];
    uint64_t word;
    uint16_t i;
    ag_status_t status;

    if (depth > AG_RECURSION_MAX)
        return AG_E_NESTED;
    if (sc->size == 0 || sc->size > AG_STRUCT_BYTES_MAX)
        return AG_E_STRUCT_TOO_LARGE;

    status = fetch_image(g, call, addr, sc->size, image);
    if (status != AG_OK)
        return status;

    if (sc->magic != 0) {
        status = image_load(image, sc->size, (uint8_t)sc->magic_off, 4, &word);
        if (status != AG_OK)
            return status;
        if ((uint32_t)word != sc->magic) {
            v->value = word;
            v->limit = sc->magic;
            return AG_E_STRUCT_MAGIC;
        }
    }
    if (sc->version != AG_STRUCT_VERSION_ANY) {
        status = image_load(image, sc->size, (uint8_t)sc->version_off, 2, &word);
        if (status != AG_OK)
            return status;
        if ((uint16_t)word != sc->version) {
            v->value = word;
            v->limit = sc->version;
            return AG_E_STRUCT_VERSION;
        }
    }
    if (sc->size_field_off != AG_SIZE_FIELD_NONE) {
        status = image_load(image, sc->size, sc->size_field_off, 4, &word);
        if (status != AG_OK)
            return status;
        if ((uint32_t)word != sc->size) {
            v->value = word;
            v->limit = sc->size;
            return AG_E_STRUCT_SIZE;
        }
    }

    for (i = 0; i < sc->field_count; i++) {
        const field_t *f = &g->fields[sc->field_start + i];

        if (f->ftype == AG_FT_UINT) {
            status = image_load(image, sc->size, f->offset, f->width, &word);
            if (status != AG_OK)
                return status;
            {
                pred_t p;
                memset(&p, 0, sizeof(p));
                p.kind = f->pred_kind;
                p.enum_n = f->enum_n;
                p.lo = f->lo;
                p.hi = f->hi;
                memcpy(p.enums, f->enums, sizeof(f->enums));
                status = pred_eval(&p, word, &v->limit);
                if (status != AG_OK) {
                    v->value = word;
                    return field_reason(status);
                }
            }
        } else {
            ptr_spec_t spec;
            const schema_t *nested;
            status = image_load(image, sc->size, f->offset,
                               f->width == 0 ? 8 : f->width, &word);
            if (status != AG_OK)
                return status;
            memset(&spec, 0, sizeof(spec));
            spec.windowed = f->ptr_windowed != 0;
            spec.align_bytes = f->ptr_align;
            spec.span = f->ptr_span;
            spec.win_lo = f->win_lo;
            spec.win_hi = f->win_hi;
            status = check_pointer(g, call, &spec, word, &v->limit);
            if (status != AG_OK) {
                v->value = word;
                return status;
            }
            if (f->nested_id != AG_NO_SCHEMA_ID) {
                nested = find_schema(g, f->nested_id);
                if (nested == NULL)
                    return AG_E_NESTED;
                status = validate_struct(g, call, nested, word, depth + 1, v);
                if (status != AG_OK)
                    return status;
            }
        }
    }
    return AG_OK;
}

/* ---- lifecycle -------------------------------------------------------- */

void ag_config_init(ag_config_t *cfg)
{
    if (cfg == NULL)
        return;
    memset(cfg, 0, sizeof(*cfg));
    cfg->struct_size = (uint32_t)sizeof(*cfg);
    cfg->flags = AG_CFG_FAIL_CLOSED_UNKNOWN | AG_CFG_AUDIT_RING |
                 AG_CFG_F_TELEMETRY;
    cfg->user_addr_max = default_user_addr_max();
}

ag_status_t ag_guard_create(const ag_config_t *cfg, ag_guard_t **out)
{
    ag_guard_t *g;
    uint32_t i;

    if (out == NULL)
        return AG_E_NULL;
    *out = NULL;
    if (cfg == NULL || cfg->struct_size != (uint32_t)sizeof(ag_config_t))
        return AG_E_BAD_CONFIG;

    g = calloc(1, sizeof(*g));
    if (g == NULL)
        return AG_E_INTERNAL;
    g->cfg = *cfg;
    if (g->cfg.user_addr_max == 0)
        g->cfg.user_addr_max = default_user_addr_max();

    g->cap_rules = cfg->max_rules != 0 ? cfg->max_rules : AG_RULE_MAX;
    g->cap_args = cfg->max_arg_rules != 0 ? cfg->max_arg_rules
                                          : AG_ARG_RULE_MAX;
    g->cap_schemas = cfg->max_schemas != 0 ? cfg->max_schemas
                                           : AG_SCHEMA_MAX;
    if (g->cap_rules > AG_RULE_MAX)
        g->cap_rules = AG_RULE_MAX;
    if (g->cap_args > AG_ARG_RULE_MAX)
        g->cap_args = AG_ARG_RULE_MAX;
    if (g->cap_schemas > AG_SCHEMA_MAX)
        g->cap_schemas = AG_SCHEMA_MAX;

    for (i = 0; i < AG_NR_TABLE_SIZE; i++)
        g->nr_index[i] = -1;
    atomic_init(&g->audit_lock, 0u);
    atomic_init(&g->seq, 0);
    atomic_init(&g->st_checks, 0);
    atomic_init(&g->st_allows, 0);
    atomic_init(&g->st_denies, 0);
    atomic_init(&g->st_errors, 0);
    atomic_init(&g->st_missing, 0);
    atomic_init(&g->st_int, 0);
    atomic_init(&g->st_ptr, 0);
    atomic_init(&g->st_struct, 0);
    atomic_init(&g->st_readfault, 0);
    atomic_init(&g->st_capacity, 0);

    *out = g;
    return AG_OK;
}

void ag_guard_destroy(ag_guard_t *guard)
{
    free(guard);
}

ag_status_t ag_guard_finalize(ag_guard_t *g)
{
    uint32_t i;
    if (g == NULL)
        return AG_E_NULL;
    if (g->finalized)
        return AG_E_FINALIZED;
    for (i = 0; i < g->rule_count; i++) {
        uint32_t nr = g->rules[i].nr;
        if (nr < AG_NR_TABLE_SIZE)
            g->nr_index[nr] = (int32_t)(i + 1);
    }
    g->finalized = 1;
    return AG_OK;
}

/* ---- policy builders -------------------------------------------------- */

static ag_status_t builder_ready(ag_guard_t *g)
{
    if (g == NULL)
        return AG_E_NULL;
    if (g->finalized)
        return AG_E_FINALIZED;
    return AG_OK;
}

ag_status_t ag_rule_add(ag_guard_t *g, uint32_t nr, int default_decision)
{
    ag_status_t status = builder_ready(g);
    rule_t *rule;
    if (status != AG_OK)
        return status;
    if (default_decision != AG_DEC_ALLOW)
        return AG_E_BAD_ARG;
    if (find_rule(g, nr) != NULL)
        return AG_E_BAD_ARG;
    if (g->rule_count >= g->cap_rules || g->rule_count >= AG_RULE_MAX) {
        counter_inc(&g->st_capacity);
        return AG_E_CAPACITY;
    }
    rule = &g->rules[g->rule_count++];
    rule->nr = nr;
    rule->arg_start = (uint16_t)g->arg_count;
    rule->arg_count = 0;
    rule->default_decision = (int8_t)AG_DEC_ALLOW;
    return AG_OK;
}

/* Append one argument constraint to the rule for nr. */
static ag_status_t add_arg_rule(ag_guard_t *g, uint32_t nr, uint8_t index,
                                uint8_t kind, int required, arg_rule_t **out)
{
    rule_t *rule;
    uint8_t k;
    arg_rule_t *ar;

    if (index >= AG_ARGS_PER_CALL)
        return AG_E_BAD_ARG;
    rule = find_rule(g, nr);
    if (rule == NULL)
        return AG_E_BAD_ARG; /* add the syscall rule first */
    for (k = 0; k < rule->arg_count; k++) {
        if (g->args[rule->arg_start + k].index == index)
            return AG_E_BAD_ARG; /* one constraint per argument */
    }
    if (g->arg_count >= g->cap_args || g->arg_count >= AG_ARG_RULE_MAX) {
        counter_inc(&g->st_capacity);
        return AG_E_CAPACITY;
    }
    ar = &g->args[g->arg_count++];
    memset(ar, 0, sizeof(*ar));
    ar->index = index;
    ar->kind = kind;
    ar->required = required ? 1u : 0u;
    rule->arg_count++;
    if (out != NULL)
        *out = ar;
    return AG_OK;
}

ag_status_t ag_arg_int(ag_guard_t *g, uint32_t nr, uint8_t index,
                     int required, ag_pred_kind_t pred, uint64_t lo,
                     uint64_t hi, const uint64_t *enums, uint8_t enum_n)
{
    arg_rule_t *ar;
    ag_status_t status;

    status = builder_ready(g);
    if (status != AG_OK)
        return status;
    status = validate_pred_args(pred, enum_n, enums);
    if (status != AG_OK)
        return status;
    status = add_arg_rule(g, nr, index, AG_ARG_INT, required, &ar);
    if (status != AG_OK)
        return status;
    pred_init(&ar->pred, pred, lo, hi, enums, enum_n);
    return AG_OK;
}

ag_status_t ag_arg_ptr(ag_guard_t *g, uint32_t nr, uint8_t index,
                      int required, int windowed, uint64_t addr_lo,
                      uint64_t addr_hi, uint32_t align_bytes, uint32_t span,
                      int allow_null)
{
    arg_rule_t *ar;
    ag_status_t status;

    status = builder_ready(g);
    if (status != AG_OK)
        return status;
    if (align_bytes != 0 && align_bytes != 1 &&
        (align_bytes & (align_bytes - 1)) != 0)
        return AG_E_BAD_ARG;
    if (windowed && addr_lo > addr_hi)
        return AG_E_BAD_ARG;
    status = add_arg_rule(g, nr, index, AG_ARG_PTR, required, &ar);
    if (status != AG_OK)
        return status;
    ar->windowed = windowed ? 1u : 0u;
    ar->allow_null = allow_null ? 1u : 0u;
    ar->ptr_align_b = align_bytes;
    ar->ptr_span = span;
    ar->win_lo = addr_lo;
    ar->win_hi = addr_hi;
    return AG_OK;
}

ag_status_t ag_arg_struct(ag_guard_t *g, uint32_t nr, uint8_t index,
                         int required, uint32_t schema_id)
{
    arg_rule_t *ar;
    ag_status_t status;

    status = builder_ready(g);
    if (status != AG_OK)
        return status;
    if (find_schema(g, schema_id) == NULL)
        return AG_E_STRUCT_ID;
    status = add_arg_rule(g, nr, index, AG_ARG_STRUCT, required, &ar);
    if (status != AG_OK)
        return status;
    ar->schema_id = schema_id;
    return AG_OK;
}

ag_status_t ag_schema_add(ag_guard_t *g, uint32_t schema_id, uint32_t magic,
                         uint32_t magic_offset, uint16_t version,
                         uint16_t version_offset, uint32_t size,
                         uint8_t size_field_offset,
                         const ag_field_desc_t *fields, uint8_t nfields)
{
    schema_t *sc;
    uint8_t i;

    ag_status_t status = builder_ready(g);
    if (status != AG_OK)
        return status;
    if (find_schema(g, schema_id) != NULL)
        return AG_E_BAD_ARG;
    if (size == 0 || size > AG_STRUCT_BYTES_MAX)
        return AG_E_STRUCT_TOO_LARGE;
    if (nfields > AG_FIELD_MAX_PER_SCHEMA ||
        (uint32_t)g->field_count + nfields > AG_FIELD_POOL_MAX) {
        counter_inc(&g->st_capacity);
        return AG_E_CAPACITY;
    }
    if (g->schema_count >= g->cap_schemas ||
        g->schema_count >= AG_SCHEMA_MAX) {
        counter_inc(&g->st_capacity);
        return AG_E_CAPACITY;
    }
    if (size_field_offset != AG_SIZE_FIELD_NONE &&
        ((uint32_t)size_field_offset + 4u > size))
        return AG_E_BAD_ARG;
    if (magic != 0 && (uint32_t)magic_offset + 4u > size)
        return AG_E_BAD_ARG;
    if (version != AG_STRUCT_VERSION_ANY &&
        (uint32_t)version_offset + 2u > size)
        return AG_E_BAD_ARG;

    for (i = 0; i < nfields; i++) {
        const ag_field_desc_t *d = &fields[i];
        if (d->ftype != AG_FT_UINT && d->ftype != AG_FT_PTR)
            return AG_E_BAD_ARG;
        if (d->ftype == AG_FT_UINT) {
            if (d->width != 1 && d->width != 2 && d->width != 4 &&
                d->width != 8)
                return AG_E_BAD_ARG;
            if ((uint32_t)d->offset + d->width > size)
                return AG_E_BAD_ARG;
            if (validate_pred_args(d->pred, d->enum_n, d->enums) != AG_OK)
                return AG_E_BAD_ARG;
        } else {
            uint8_t w = d->width == 0 ? 8 : d->width;
            if (w != 1 && w != 2 && w != 4 && w != 8)
                return AG_E_BAD_ARG;
            if ((uint32_t)d->offset + w > size)
                return AG_E_BAD_ARG;
            if (d->ptr_align != 0 && d->ptr_align != 1 &&
                (d->ptr_align & (d->ptr_align - 1)) != 0)
                return AG_E_BAD_ARG;
            if (d->nested_schema != AG_NO_SCHEMA &&
                find_schema(g, (uint32_t)d->nested_schema) == NULL)
                return AG_E_STRUCT_ID;
        }
    }

    sc = &g->schemas[g->schema_count++];
    memset(sc, 0, sizeof(*sc));
    sc->id = schema_id;
    sc->magic = magic;
    sc->magic_off = magic_offset;
    sc->version = version;
    sc->version_off = version_offset;
    sc->size = size;
    sc->size_field_off = size_field_offset;
    sc->field_start = (uint16_t)g->field_count;
    sc->field_count = nfields;

    for (i = 0; i < nfields; i++) {
        const ag_field_desc_t *d = &fields[i];
        field_t *f = &g->fields[g->field_count++];
        memset(f, 0, sizeof(*f));
        f->offset = d->offset;
        f->width = d->ftype == AG_FT_PTR ? (d->width == 0 ? 8 : d->width)
                                         : d->width;
        f->ftype = d->ftype;
        f->pred_kind = (uint8_t)d->pred;
        f->enum_n = d->enum_n;
        f->ptr_align = d->ptr_align;
        f->lo = d->lo;
        f->hi = d->hi;
        if (d->pred == AG_PRED_ENUM && d->enums != NULL)
            memcpy(f->enums, d->enums, (size_t)d->enum_n * sizeof(uint64_t));
        f->ptr_span = d->ptr_span;
        f->nested_id = d->nested_schema == AG_NO_SCHEMA
                           ? AG_NO_SCHEMA_ID
                           : (uint32_t)d->nested_schema;
        f->win_lo = d->lo;
        f->win_hi = d->hi;
        f->ptr_windowed = d->ptr_windowed ? 1u : 0u;
    }
    return AG_OK;
}

/* ---- observability ---------------------------------------------------- */

static void audit_push(ag_guard_t *g, const ag_verdict_t *v)
{
    ag_audit_event_t *e;
    uint32_t head;

    if ((g->cfg.flags & AG_CFG_AUDIT_RING) == 0)
        return;
    while (atomic_exchange_explicit(&g->audit_lock, 1u,
                                   memory_order_acquire) != 0) {
        /* bounded spin; the critical section is a fixed-size copy */
    }
    head = g->audit_head;
    e = &g->audit[head % AG_AUDIT_RING];
    e->sequence = v->sequence;
    e->nr = v->nr;
    e->reason = (int32_t)v->reason;
    e->arg_index = v->arg_index;
    e->kind = v->kind;
    e->value = v->value;
    g->audit_head = head + 1;
    atomic_store_explicit(&g->audit_lock, 0u, memory_order_release);
}

void ag_stats_snapshot(const ag_guard_t *guard, ag_stats_t *out)
{
    if (guard == NULL || out == NULL)
        return;
    memset(out, 0, sizeof(*out));
    out->checks = atomic_load_explicit(&guard->st_checks, memory_order_relaxed);
    out->allows = atomic_load_explicit(&guard->st_allows, memory_order_relaxed);
    out->denies = atomic_load_explicit(&guard->st_denies, memory_order_relaxed);
    out->errors = atomic_load_explicit(&guard->st_errors, memory_order_relaxed);
    out->denied_missing =
        atomic_load_explicit(&guard->st_missing, memory_order_relaxed);
    out->denied_int = atomic_load_explicit(&guard->st_int, memory_order_relaxed);
    out->denied_ptr = atomic_load_explicit(&guard->st_ptr, memory_order_relaxed);
    out->denied_struct =
        atomic_load_explicit(&guard->st_struct, memory_order_relaxed);
    out->read_faults =
        atomic_load_explicit(&guard->st_readfault, memory_order_relaxed);
    out->capacity_rejects =
        atomic_load_explicit(&guard->st_capacity, memory_order_relaxed);
    out->rules_used = guard->rule_count;
    out->arg_rules_used = guard->arg_count;
    out->schemas_used = guard->schema_count;
    out->fields_used = guard->field_count;
    out->rules_cap = guard->cap_rules;
    out->arg_rules_cap = guard->cap_args;
    out->schemas_cap = guard->cap_schemas;
    out->state_bytes = sizeof(*guard);
    out->state_hard_limit = sizeof(ag_guard_t);
}

size_t ag_audit_snapshot(const ag_guard_t *guard, ag_audit_event_t *out,
                        size_t max_events)
{
    ag_guard_t *g = (ag_guard_t *)guard; /* lock is internal mutable state */
    uint32_t head;
    uint32_t first;
    size_t count;
    size_t i;

    if (g == NULL || out == NULL || max_events == 0)
        return 0;
    while (atomic_exchange_explicit(&g->audit_lock, 1u,
                                   memory_order_acquire) != 0) {
    }
    head = g->audit_head;
    first = head > AG_AUDIT_RING ? head - AG_AUDIT_RING : 0;
    count = (size_t)(head - first);
    if (count > max_events) {
        first = head - (uint32_t)max_events;
        count = max_events;
    }
    for (i = 0; i < count; i++)
        out[i] = g->audit[(first + (uint32_t)i) % AG_AUDIT_RING];
    atomic_store_explicit(&g->audit_lock, 0u, memory_order_release);
    return count;
}

const char *ag_status_string(ag_status_t status)
{
    switch (status) {
    case AG_OK: return "ok";
    case AG_E_NULL: return "null argument";
    case AG_E_BAD_CONFIG: return "bad config";
    case AG_E_CAPACITY: return "state capacity exceeded";
    case AG_E_NOT_FINALIZED: return "guard not finalized";
    case AG_E_FINALIZED: return "guard already finalized";
    case AG_E_BAD_NR: return "bad syscall number";
    case AG_E_UNKNOWN_NR: return "syscall number not allowed by policy";
    case AG_E_MISSING_ARG: return "required argument missing";
    case AG_E_INT_RANGE: return "integer outside allowed range";
    case AG_E_INT_ENUM: return "integer not in allowed enum";
    case AG_E_INT_MASK: return "integer has disallowed mask bits";
    case AG_E_PTR_RANGE: return "pointer outside allowed address range";
    case AG_E_PTR_ALIGN: return "pointer alignment violation";
    case AG_E_PTR_NULL: return "null pointer rejected";
    case AG_E_PTR_REGION: return "pointer span outside registered regions";
    case AG_E_STRUCT_ID: return "unknown struct schema";
    case AG_E_STRUCT_SIZE: return "struct size mismatch";
    case AG_E_STRUCT_TOO_LARGE: return "struct image exceeds hard cap";
    case AG_E_STRUCT_READ: return "struct memory fetch failed";
    case AG_E_STRUCT_MAGIC: return "struct magic mismatch";
    case AG_E_STRUCT_VERSION: return "struct version mismatch";
    case AG_E_FIELD_BOUNDS: return "struct field outside image bounds";
    case AG_E_FIELD_RANGE: return "struct field outside range";
    case AG_E_FIELD_ENUM: return "struct field not in enum";
    case AG_E_FIELD_MASK: return "struct field mask violation";
    case AG_E_NESTED: return "nested struct validation failed";
    case AG_E_BAD_ARG: return "invalid builder argument";
    case AG_E_INTERNAL: return "internal error";
    }
    return "unknown status";
}

size_t ag_guard_state_hard_limit(void)
{
    return sizeof(ag_guard_t);
}

/* ---- check hot path --------------------------------------------------- */

static void account_decision(ag_guard_t *g, const ag_verdict_t *v)
{
    if (v->decision == AG_DEC_ALLOW) {
        stats_inc(g, &g->st_allows);
        return;
    }
    if (v->decision == AG_DEC_ERROR) {
        stats_inc(g, &g->st_errors);
        return;
    }
    stats_inc(g, &g->st_denies);
    switch (v->reason) {
    case AG_E_MISSING_ARG:
        stats_inc(g, &g->st_missing);
        break;
    case AG_E_INT_RANGE:
    case AG_E_INT_ENUM:
    case AG_E_INT_MASK:
        stats_inc(g, &g->st_int);
        break;
    case AG_E_PTR_RANGE:
    case AG_E_PTR_ALIGN:
    case AG_E_PTR_NULL:
    case AG_E_PTR_REGION:
        stats_inc(g, &g->st_ptr);
        break;
    case AG_E_STRUCT_ID:
    case AG_E_STRUCT_SIZE:
    case AG_E_STRUCT_TOO_LARGE:
    case AG_E_STRUCT_READ:
    case AG_E_STRUCT_MAGIC:
    case AG_E_STRUCT_VERSION:
    case AG_E_FIELD_BOUNDS:
    case AG_E_FIELD_RANGE:
    case AG_E_FIELD_ENUM:
    case AG_E_FIELD_MASK:
    case AG_E_NESTED:
        stats_inc(g, &g->st_struct);
        break;
    default:
        break;
    }
}

ag_decision_t ag_check(ag_guard_t *g, const ag_call_t *call,
                       ag_verdict_t *out)
{
    ag_verdict_t verdict;
    ag_verdict_t *v = out != NULL ? out : &verdict;
    const rule_t *rule;
    uint8_t k;
    ag_status_t reason = AG_OK;

    /* Initialize every field explicitly: the hot path must not clear the
     * whole verdict on every call. */
    v->decision = AG_DEC_ALLOW;
    v->reason = AG_OK;
    v->nr = 0;
    v->arg_index = -1;
    v->kind = 0;
    v->reserved[0] = 0;
    v->reserved[1] = 0;
    v->value = 0;
    v->limit = 0;
    v->sequence = 0;

    if (g == NULL || call == NULL) {
        v->decision = AG_DEC_ERROR;
        v->reason = AG_E_NULL;
        return AG_DEC_ERROR;
    }
    if (!g->finalized) {
        v->decision = AG_DEC_ERROR;
        v->reason = AG_E_NOT_FINALIZED;
        stats_inc(g, &g->st_errors);
        return AG_DEC_ERROR;
    }
    if (call->argc > AG_ARGS_PER_CALL) {
        v->nr = call->nr;
        v->decision = AG_DEC_ERROR;
        v->reason = AG_E_BAD_ARG;
        stats_inc(g, &g->st_errors);
        return AG_DEC_ERROR;
    }

    v->nr = call->nr;
    if ((g->cfg.flags & AG_CFG_F_TELEMETRY) != 0) {
        v->sequence = (uint64_t)atomic_fetch_add_explicit(&g->seq, 1u,
                                                         memory_order_relaxed) + 1;
        stats_inc(g, &g->st_checks);
    }

    rule = NULL;
    if (call->nr < AG_NR_TABLE_SIZE) {
        int32_t slot = g->nr_index[call->nr];
        if (slot > 0)
            rule = &g->rules[slot - 1];
    } else {
        for (k = 0; k < g->rule_count; k++) {
            if (g->rules[k].nr == call->nr) {
                rule = &g->rules[k];
                break;
            }
        }
    }

    if (rule == NULL) {
        if ((g->cfg.flags & AG_CFG_FAIL_CLOSED_UNKNOWN) != 0) {
            reason = AG_E_UNKNOWN_NR;
        } else {
            v->decision = AG_DEC_ALLOW;
            v->reason = AG_OK;
            account_decision(g, v);
            return AG_DEC_ALLOW;
        }
    } else {
        for (k = 0; k < rule->arg_count; k++) {
            const arg_rule_t *ar = &g->args[rule->arg_start + k];
            unsigned idx = ar->index;
            int present;
            uint64_t value;
            ag_status_t status;

            if (call->present_mask != 0)
                present = (call->present_mask & (1u << idx)) != 0;
            else
                present = idx < call->argc;

            v->arg_index = (int8_t)idx;
            v->kind = ar->kind;

            if (!present) {
                if (ar->required) {
                    reason = AG_E_MISSING_ARG;
                    break;
                }
                continue;
            }

            value = call->args[idx];
            v->value = value;
            status = AG_OK;

            switch ((ag_arg_kind_t)ar->kind) {
            case AG_ARG_INT:
                status = pred_eval(&ar->pred, value, &v->limit);
                break;
            case AG_ARG_PTR:
                {
                    ptr_spec_t pspec = arg_ptr_spec(ar);
                    status = check_pointer(g, call, &pspec, value, &v->limit);
                }
                break;
            case AG_ARG_STRUCT: {
                const schema_t *sc = find_schema(g, ar->schema_id);
                if (sc == NULL) {
                    status = AG_E_STRUCT_ID;
                } else {
                    status = validate_struct(g, call, sc, value, 0, v);
                }
                break;
            }
            case AG_ARG_ANY:
            default:
                status = AG_OK;
                break;
            }
            if (status != AG_OK) {
                reason = status;
                break;
            }
        }

        if (reason == AG_OK) {
            v->decision = AG_DEC_ALLOW;
            v->reason = AG_OK;
            account_decision(g, v);
            return AG_DEC_ALLOW;
        }
    }

    v->decision = AG_DEC_DENY;
    v->reason = reason;
    account_decision(g, v);
    audit_push(g, v);
    if (g->cfg.on_reject != NULL)
        g->cfg.on_reject(g->cfg.reject_ctx, v);
    return AG_DEC_DENY;
}
