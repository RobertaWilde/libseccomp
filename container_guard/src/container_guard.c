#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <dlfcn.h>
#include <errno.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "container_guard.h"

#ifndef __NR_seccomp
#define __NR_seccomp 317
#endif

#define CG_MAGIC		"CGPOL01"
#define CG_MAGIC_LEN		8
#define CG_VERSION		1U
#define CG_HDR_SIZE		40U
#define CG_TRAILER_SIZE		CG_SHA256_SIZE
#define CG_MAX_ERRNO		4095U

#define CG_BLOB_FLAG_HMAC	(1U << 0)
#define CG_BLOB_FLAG_NNP	(1U << 1)

/* Minimal libseccomp ABI used through dlopen(). */
typedef void *scmp_filter_ctx;

struct scmp_arg_cmp_compat {
	unsigned int arg;
	int op;
	uint64_t datum_a;
	uint64_t datum_b;
};

#define SCMP_ACT_KILL_PROCESS	0x80000000U
#define SCMP_ACT_KILL_THREAD	0x00000000U
#define SCMP_ACT_TRAP		0x00030000U
#define SCMP_ACT_ERRNO(x)	(0x00050000U | ((x) & 0x0000ffffU))
#define SCMP_ACT_LOG		0x7ffc0000U
#define SCMP_ACT_ALLOW		0x7fff0000U

#define SCMP_CMP_NE		1
#define SCMP_CMP_LT		2
#define SCMP_CMP_LE		3
#define SCMP_CMP_EQ		4
#define SCMP_CMP_GE		5
#define SCMP_CMP_GT		6
#define SCMP_CMP_MASKED_EQ	7

static const char *cg_error_strings[] = {
	[0] = "success",
	[1] = "invalid argument",
	[2] = "out of memory",
	[3] = "malformed policy",
	[4] = "policy authentication failed",
	[5] = "conflicting rule actions",
	[6] = "policy limit exceeded",
	[7] = "seccomp backend unavailable",
	[8] = "container not found",
	[9] = "container already exists",
	[10] = "filter installation failed",
	[11] = "invalid state",
};

const char *cg_strerror(int err)
{
	unsigned int idx;

	if (err > 0)
		err = -err;
	idx = (unsigned int)(-err);
	if (idx >= sizeof(cg_error_strings) / sizeof(cg_error_strings[0]))
		return "unknown error";
	return cg_error_strings[idx];
}

/* ------------------------------------------------------------------ */
/* SHA-256 and HMAC-SHA256                                            */
/* ------------------------------------------------------------------ */

struct sha256_ctx {
	uint32_t h[8];
	uint64_t len;
	uint8_t buf[64];
	size_t used;
};

static const uint32_t sha256_k[64] = {
	0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U,
	0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
	0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
	0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
	0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
	0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
	0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
	0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
	0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
	0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
	0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U,
	0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
	0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U,
	0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
	0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
	0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U,
};

static uint32_t rotr32(uint32_t x, uint32_t n)
{
	return (x >> n) | (x << (32U - n));
}

static void sha256_compress(struct sha256_ctx *ctx, const uint8_t *block)
{
	uint32_t w[64];
	uint32_t a, b, c, d, e, f, g, h;
	unsigned int i;

	for (i = 0; i < 16; i++) {
		w[i] = ((uint32_t)block[i * 4] << 24) |
		       ((uint32_t)block[i * 4 + 1] << 16) |
		       ((uint32_t)block[i * 4 + 2] << 8) |
		       (uint32_t)block[i * 4 + 3];
	}
	for (i = 16; i < 64; i++) {
		uint32_t s0 = rotr32(w[i - 15], 7) ^
			      rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
		uint32_t s1 = rotr32(w[i - 2], 17) ^
			      rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
		w[i] = w[i - 16] + s0 + w[i - 7] + s1;
	}

	a = ctx->h[0];
	b = ctx->h[1];
	c = ctx->h[2];
	d = ctx->h[3];
	e = ctx->h[4];
	f = ctx->h[5];
	g = ctx->h[6];
	h = ctx->h[7];

	for (i = 0; i < 64; i++) {
		uint32_t s1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
		uint32_t ch = (e & f) ^ ((~e) & g);
		uint32_t t1 = h + s1 + ch + sha256_k[i] + w[i];
		uint32_t s0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
		uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
		uint32_t t2 = s0 + maj;

		h = g;
		g = f;
		f = e;
		e = d + t1;
		d = c;
		c = b;
		b = a;
		a = t1 + t2;
	}

	ctx->h[0] += a;
	ctx->h[1] += b;
	ctx->h[2] += c;
	ctx->h[3] += d;
	ctx->h[4] += e;
	ctx->h[5] += f;
	ctx->h[6] += g;
	ctx->h[7] += h;
}

static void sha256_init(struct sha256_ctx *ctx)
{
	ctx->h[0] = 0x6a09e667U;
	ctx->h[1] = 0xbb67ae85U;
	ctx->h[2] = 0x3c6ef372U;
	ctx->h[3] = 0xa54ff53aU;
	ctx->h[4] = 0x510e527fU;
	ctx->h[5] = 0x9b05688cU;
	ctx->h[6] = 0x1f83d9abU;
	ctx->h[7] = 0x5be0cd19U;
	ctx->len = 0;
	ctx->used = 0;
}

static void sha256_update(struct sha256_ctx *ctx, const void *data, size_t len)
{
	const uint8_t *ptr = data;

	ctx->len += len;
	while (len > 0) {
		size_t room = sizeof(ctx->buf) - ctx->used;
		size_t take = len < room ? len : room;

		memcpy(ctx->buf + ctx->used, ptr, take);
		ctx->used += take;
		ptr += take;
		len -= take;
		if (ctx->used == sizeof(ctx->buf)) {
			sha256_compress(ctx, ctx->buf);
			ctx->used = 0;
		}
	}
}

static void sha256_final(struct sha256_ctx *ctx, uint8_t out[CG_SHA256_SIZE])
{
	uint8_t pad[64];
	uint64_t bits = ctx->len * 8U;
	size_t pad_len;
	unsigned int i;

	pad_len = ctx->used < 56 ? 56 - ctx->used : 120 - ctx->used;
	memset(pad, 0, sizeof(pad));
	pad[0] = 0x80;
	sha256_update(ctx, pad, pad_len);
	for (i = 0; i < 8; i++)
		pad[i] = (uint8_t)(bits >> (56U - i * 8U));
	sha256_update(ctx, pad, 8);

	for (i = 0; i < 8; i++) {
		out[i * 4] = (uint8_t)(ctx->h[i] >> 24);
		out[i * 4 + 1] = (uint8_t)(ctx->h[i] >> 16);
		out[i * 4 + 2] = (uint8_t)(ctx->h[i] >> 8);
		out[i * 4 + 3] = (uint8_t)ctx->h[i];
	}
}

static void sha256_digest(const void *data, size_t len,
			  uint8_t out[CG_SHA256_SIZE])
{
	struct sha256_ctx ctx;

	sha256_init(&ctx);
	sha256_update(&ctx, data, len);
	sha256_final(&ctx, out);
}

static void hmac_sha256(const uint8_t *key, size_t key_len,
			const void *data, size_t len,
			uint8_t out[CG_SHA256_SIZE])
{
	uint8_t key_block[64];
	uint8_t inner[CG_SHA256_SIZE];
	uint8_t outer_pad[64];
	uint8_t inner_pad[64];
	struct sha256_ctx ctx;
	unsigned int i;

	memset(key_block, 0, sizeof(key_block));
	if (key_len > sizeof(key_block))
		sha256_digest(key, key_len, key_block);
	else if (key_len > 0)
		memcpy(key_block, key, key_len);

	for (i = 0; i < 64; i++) {
		inner_pad[i] = key_block[i] ^ 0x36U;
		outer_pad[i] = key_block[i] ^ 0x5cU;
	}

	sha256_init(&ctx);
	sha256_update(&ctx, inner_pad, sizeof(inner_pad));
	sha256_update(&ctx, data, len);
	sha256_final(&ctx, inner);

	sha256_init(&ctx);
	sha256_update(&ctx, outer_pad, sizeof(outer_pad));
	sha256_update(&ctx, inner, sizeof(inner));
	sha256_final(&ctx, out);
}

static bool ct_equal(const uint8_t *a, const uint8_t *b, size_t len)
{
	uint8_t diff = 0;
	size_t i;

	for (i = 0; i < len; i++)
		diff |= (uint8_t)(a[i] ^ b[i]);
	return diff == 0;
}

/* ------------------------------------------------------------------ */
/* Little-endian canonical encoding                                   */
/* ------------------------------------------------------------------ */

static uint32_t load_le32(const uint8_t *p)
{
	return ((uint32_t)p[0]) | ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t load_le64(const uint8_t *p)
{
	return ((uint64_t)load_le32(p)) | ((uint64_t)load_le32(p + 4) << 32);
}

static void store_le32(uint8_t *p, uint32_t value)
{
	p[0] = (uint8_t)value;
	p[1] = (uint8_t)(value >> 8);
	p[2] = (uint8_t)(value >> 16);
	p[3] = (uint8_t)(value >> 24);
}

static void store_le64(uint8_t *p, uint64_t value)
{
	store_le32(p, (uint32_t)value);
	store_le32(p + 4, (uint32_t)(value >> 32));
}

/* ------------------------------------------------------------------ */
/* libseccomp backend                                                 */
/* ------------------------------------------------------------------ */

struct cg_backend {
	void *handle;
	scmp_filter_ctx (*init)(uint32_t);
	int (*rule_add_array)(scmp_filter_ctx, uint32_t, int, unsigned int,
			      const struct scmp_arg_cmp_compat *);
	int (*export_bpf_mem)(const scmp_filter_ctx, void *, size_t *);
	void (*release)(scmp_filter_ctx);
	int (*resolve_name)(const char *);
};

static struct cg_backend backend;
static pthread_once_t backend_once = PTHREAD_ONCE_INIT;
static pthread_mutex_t backend_lock = PTHREAD_MUTEX_INITIALIZER;
static bool backend_ready;

static void backend_init(void)
{
	backend.handle = dlopen("libseccomp.so.2", RTLD_NOW | RTLD_LOCAL);
	if (!backend.handle)
		return;

#define LOAD_SYM(field, name) \
	do { \
		void *sym = dlsym(backend.handle, name); \
		if (!sym) \
			goto failed; \
		*(void **)(&backend.field) = sym; \
	} while (0)

	LOAD_SYM(init, "seccomp_init");
	LOAD_SYM(rule_add_array, "seccomp_rule_add_array");
	LOAD_SYM(export_bpf_mem, "seccomp_export_bpf_mem");
	LOAD_SYM(release, "seccomp_release");
	LOAD_SYM(resolve_name, "seccomp_syscall_resolve_name");

#undef LOAD_SYM
	backend_ready = true;
	return;

failed:
	dlclose(backend.handle);
	backend.handle = NULL;
}

static bool backend_get(void)
{
	pthread_once(&backend_once, backend_init);
	return backend_ready;
}

bool cg_backend_available(void)
{
	return backend_get();
}

static uint32_t action_to_libseccomp(enum cg_action action,
				     uint32_t errno_value)
{
	switch (action) {
	case CG_ACTION_ALLOW:
		return SCMP_ACT_ALLOW;
	case CG_ACTION_ERRNO:
		return SCMP_ACT_ERRNO(errno_value);
	case CG_ACTION_KILL_PROCESS:
		return SCMP_ACT_KILL_PROCESS;
	case CG_ACTION_KILL_THREAD:
		return SCMP_ACT_KILL_THREAD;
	case CG_ACTION_TRAP:
		return SCMP_ACT_TRAP;
	case CG_ACTION_LOG:
		return SCMP_ACT_LOG;
	default:
		return 0;
	}
}

static int cmp_to_libseccomp(enum cg_cmp_op op)
{
	switch (op) {
	case CG_CMP_NE:
		return SCMP_CMP_NE;
	case CG_CMP_LT:
		return SCMP_CMP_LT;
	case CG_CMP_LE:
		return SCMP_CMP_LE;
	case CG_CMP_EQ:
		return SCMP_CMP_EQ;
	case CG_CMP_GE:
		return SCMP_CMP_GE;
	case CG_CMP_GT:
		return SCMP_CMP_GT;
	case CG_CMP_MASKED_EQ:
		return SCMP_CMP_MASKED_EQ;
	default:
		return 0;
	}
}

/* ------------------------------------------------------------------ */
/* Validation                                                         */
/* ------------------------------------------------------------------ */

static bool action_valid(enum cg_action action)
{
	return action >= CG_ACTION_ALLOW && action <= CG_ACTION_LOG;
}

static bool cmp_valid(enum cg_cmp_op op)
{
	return op >= CG_CMP_NE && op <= CG_CMP_MASKED_EQ;
}

static bool action_same(enum cg_action a, uint32_t a_errno,
			enum cg_action b, uint32_t b_errno)
{
	if (a != b)
		return false;
	if (a == CG_ACTION_ERRNO)
		return a_errno == b_errno;
	return true;
}

int cg_policy_validate(const struct cg_policy *policy)
{
	uint32_t i, j;

	if (!policy)
		return CG_ERR_INVAL;
	if (policy->flags & ~CG_POLICY_NNP)
		return CG_ERR_INVAL;
	if (!action_valid(policy->default_action))
		return CG_ERR_INVAL;
	if (policy->default_action == CG_ACTION_ERRNO) {
		if (policy->default_errno > CG_MAX_ERRNO)
			return CG_ERR_INVAL;
	} else if (policy->default_errno != 0) {
		return CG_ERR_INVAL;
	}
	if (policy->rule_cnt > CG_MAX_RULES)
		return CG_ERR_LIMIT;

	for (i = 0; i < policy->rule_cnt; i++) {
		const struct cg_rule *rule = &policy->rules[i];
		size_t name_len;

		if (!rule->syscall)
			return CG_ERR_INVAL;
		name_len = strlen(rule->syscall);
		if (name_len == 0 || name_len > CG_MAX_SYSCALL_NAME)
			return CG_ERR_INVAL;
		if (!action_valid(rule->action))
			return CG_ERR_INVAL;
		if (rule->action == CG_ACTION_ERRNO) {
			if (rule->errno_value > CG_MAX_ERRNO)
				return CG_ERR_INVAL;
		} else if (rule->errno_value != 0) {
			return CG_ERR_INVAL;
		}
		if (rule->arg_cnt > CG_MAX_ARGS)
			return CG_ERR_LIMIT;
		for (j = 0; j < rule->arg_cnt; j++) {
			if (rule->args[j].arg >= CG_MAX_ARGS)
				return CG_ERR_INVAL;
			if (!cmp_valid(rule->args[j].op))
				return CG_ERR_INVAL;
		}
		for (j = 0; j < i; j++) {
			const struct cg_rule *prev = &policy->rules[j];

			if (strcmp(prev->syscall, rule->syscall) != 0)
				continue;
			if (!action_same(prev->action, prev->errno_value,
					 rule->action, rule->errno_value))
				return CG_ERR_CONFLICT;
		}
	}

	return CG_OK;
}

/* ------------------------------------------------------------------ */
/* Canonical sealing/parsing                                          */
/* ------------------------------------------------------------------ */

static size_t rule_encoded_size(const struct cg_rule *rule)
{
	return 16U + strlen(rule->syscall) + rule->arg_cnt * 24U;
}

static int seal_policy(const char *container_id,
		       const struct cg_policy *policy,
		       const uint8_t *key, size_t key_len,
		       uint8_t **blob_out, size_t *blob_len_out)
{
	uint8_t *blob;
	size_t id_len;
	size_t total;
	size_t cursor;
	uint32_t flags = 0;
	uint32_t i, j;
	int rc;

	if (!container_id || !policy || !blob_out || !blob_len_out)
		return CG_ERR_INVAL;
	if (key_len > 0 && !key)
		return CG_ERR_INVAL;
	id_len = strlen(container_id);
	if (id_len == 0 || id_len > CG_MAX_CONTAINER_ID)
		return CG_ERR_INVAL;
	if (key_len > CG_MAX_KEY_SIZE)
		return CG_ERR_LIMIT;
	rc = cg_policy_validate(policy);
	if (rc != CG_OK)
		return rc;

	total = CG_HDR_SIZE + id_len + CG_TRAILER_SIZE;
	for (i = 0; i < policy->rule_cnt; i++) {
		size_t add = rule_encoded_size(&policy->rules[i]);

		if (total > CG_MAX_BLOB_SIZE - add)
			return CG_ERR_LIMIT;
		total += add;
	}

	blob = calloc(1, total);
	if (!blob)
		return CG_ERR_NOMEM;

	if (key_len > 0)
		flags |= CG_BLOB_FLAG_HMAC;
	if (policy->flags & CG_POLICY_NNP)
		flags |= CG_BLOB_FLAG_NNP;

	memcpy(blob, CG_MAGIC, CG_MAGIC_LEN);
	store_le32(blob + 8, CG_VERSION);
	store_le32(blob + 12, flags);
	store_le32(blob + 16, (uint32_t)policy->default_action);
	store_le32(blob + 20, policy->default_errno);
	store_le32(blob + 24, policy->rule_cnt);
	store_le32(blob + 28, (uint32_t)id_len);
	store_le64(blob + 32, (uint64_t)(total - CG_TRAILER_SIZE));

	cursor = CG_HDR_SIZE;
	memcpy(blob + cursor, container_id, id_len);
	cursor += id_len;

	for (i = 0; i < policy->rule_cnt; i++) {
		const struct cg_rule *rule = &policy->rules[i];
		size_t name_len = strlen(rule->syscall);

		store_le32(blob + cursor, (uint32_t)name_len);
		cursor += 4;
		memcpy(blob + cursor, rule->syscall, name_len);
		cursor += name_len;
		store_le32(blob + cursor, (uint32_t)rule->action);
		store_le32(blob + cursor + 4, rule->errno_value);
		store_le32(blob + cursor + 8, rule->arg_cnt);
		cursor += 12;

		for (j = 0; j < rule->arg_cnt; j++) {
			store_le32(blob + cursor, rule->args[j].arg);
			store_le32(blob + cursor + 4,
				   (uint32_t)rule->args[j].op);
			store_le64(blob + cursor + 8, rule->args[j].datum_a);
			store_le64(blob + cursor + 16, rule->args[j].datum_b);
			cursor += 24;
		}
	}

	if (key_len > 0)
		hmac_sha256(key, key_len, blob, total - CG_TRAILER_SIZE,
			    blob + total - CG_TRAILER_SIZE);
	else
		sha256_digest(blob, total - CG_TRAILER_SIZE,
			      blob + total - CG_TRAILER_SIZE);

	*blob_out = blob;
	*blob_len_out = total;
	return CG_OK;
}

int cg_policy_seal(const char *container_id,
		   const struct cg_policy *policy,
		   const uint8_t *key, size_t key_len,
		   uint8_t **blob, size_t *blob_len)
{
	return seal_policy(container_id, policy, key, key_len, blob, blob_len);
}

void cg_blob_free(void *blob)
{
	free(blob);
}

static int verify_blob_auth(const uint8_t *blob, size_t len,
			    uint32_t flags,
			    const uint8_t *key, size_t key_len)
{
	uint8_t expected[CG_SHA256_SIZE];
	bool want_hmac = (flags & CG_BLOB_FLAG_HMAC) != 0;
	bool have_key = key_len > 0;

	if (want_hmac != have_key)
		return CG_ERR_TAMPERED;
	if (want_hmac)
		hmac_sha256(key, key_len, blob, len - CG_TRAILER_SIZE, expected);
	else
		sha256_digest(blob, len - CG_TRAILER_SIZE, expected);
	if (!ct_equal(expected, blob + len - CG_TRAILER_SIZE, CG_TRAILER_SIZE))
		return CG_ERR_TAMPERED;
	return CG_OK;
}

static void policy_free_names(struct cg_policy *policy)
{
	uint32_t i;

	for (i = 0; i < policy->rule_cnt; i++)
		free((char *)policy->rules[i].syscall);
	memset(policy, 0, sizeof(*policy));
}

static int parse_policy(const uint8_t *blob, size_t len,
			const uint8_t *key, size_t key_len,
			char *id_out, size_t id_cap,
			struct cg_policy *policy_out)
{
	size_t cursor;
	size_t end;
	size_t id_len;
	uint32_t flags;
	uint32_t rule_cnt;
	uint32_t i, j;

	if (!blob || len < CG_HDR_SIZE + CG_TRAILER_SIZE || !policy_out ||
	    !id_out || id_cap == 0)
		return CG_ERR_INVAL;
	if (len > CG_MAX_BLOB_SIZE)
		return CG_ERR_LIMIT;
	if (memcmp(blob, CG_MAGIC, CG_MAGIC_LEN) != 0)
		return CG_ERR_FORMAT;
	if (load_le32(blob + 8) != CG_VERSION)
		return CG_ERR_FORMAT;
	flags = load_le32(blob + 12);
	if (flags & ~(CG_BLOB_FLAG_HMAC | CG_BLOB_FLAG_NNP))
		return CG_ERR_FORMAT;
	if (load_le32(blob + 16) > CG_ACTION_LOG)
		return CG_ERR_FORMAT;
	if (load_le32(blob + 20) > CG_MAX_ERRNO)
		return CG_ERR_FORMAT;
	rule_cnt = load_le32(blob + 24);
	if (rule_cnt > CG_MAX_RULES)
		return CG_ERR_LIMIT;
	id_len = load_le32(blob + 28);
	if (id_len == 0 || id_len > CG_MAX_CONTAINER_ID || id_len >= id_cap)
		return CG_ERR_FORMAT;
	if (load_le64(blob + 32) != len - CG_TRAILER_SIZE)
		return CG_ERR_FORMAT;

	if (verify_blob_auth(blob, len, flags, key, key_len) != CG_OK)
		return CG_ERR_TAMPERED;

	memset(policy_out, 0, sizeof(*policy_out));
	policy_out->default_action = (enum cg_action)load_le32(blob + 16);
	policy_out->default_errno = load_le32(blob + 20);
	policy_out->flags = (flags & CG_BLOB_FLAG_NNP) ? CG_POLICY_NNP : 0;
	policy_out->rule_cnt = rule_cnt;

	cursor = CG_HDR_SIZE;
	end = len - CG_TRAILER_SIZE;
	if (cursor + id_len > end)
		goto truncated;
	memcpy(id_out, blob + cursor, id_len);
	id_out[id_len] = '\0';
	cursor += id_len;

	for (i = 0; i < rule_cnt; i++) {
		struct cg_rule *rule = &policy_out->rules[i];
		uint32_t name_len;
		uint32_t action;
		uint32_t arg_cnt;

		if (cursor + 4 > end)
			goto truncated;
		name_len = load_le32(blob + cursor);
		cursor += 4;
		if (name_len == 0 || name_len > CG_MAX_SYSCALL_NAME)
			goto malformed;
		if (cursor + name_len + 12 > end)
			goto truncated;
		rule->syscall = strndup((const char *)blob + cursor, name_len);
		if (!rule->syscall)
			goto nomem;
		if (strlen(rule->syscall) != name_len)
			goto malformed;
		cursor += name_len;
		action = load_le32(blob + cursor);
		rule->action = (enum cg_action)action;
		rule->errno_value = load_le32(blob + cursor + 4);
		arg_cnt = load_le32(blob + cursor + 8);
		cursor += 12;
		if (arg_cnt > CG_MAX_ARGS)
			goto malformed;
		rule->arg_cnt = arg_cnt;
		if (cursor + arg_cnt * 24U > end)
			goto truncated;
		for (j = 0; j < arg_cnt; j++) {
			rule->args[j].arg = load_le32(blob + cursor);
			rule->args[j].op = (enum cg_cmp_op)
				load_le32(blob + cursor + 4);
			rule->args[j].datum_a = load_le64(blob + cursor + 8);
			rule->args[j].datum_b = load_le64(blob + cursor + 16);
			cursor += 24;
		}
	}
	if (cursor != end)
		goto malformed;
	if (cg_policy_validate(policy_out) != CG_OK)
		goto malformed;
	return CG_OK;

truncated:
	policy_free_names(policy_out);
	return CG_ERR_FORMAT;
nomem:
	policy_free_names(policy_out);
	return CG_ERR_NOMEM;
malformed:
	policy_free_names(policy_out);
	return CG_ERR_FORMAT;
}

/* ------------------------------------------------------------------ */
/* Snapshot construction                                              */
/* ------------------------------------------------------------------ */

struct cg_policy_snapshot {
	atomic_uint refs;
	char id[CG_MAX_CONTAINER_ID + 1];
	uint64_t generation;
	struct cg_policy policy;
	int *rule_nr;
	struct sock_filter *bpf;
	size_t bpf_bytes;
	uint8_t rule_digest[CG_SHA256_SIZE];
	uint8_t bpf_digest[CG_SHA256_SIZE];
	uint8_t *sealed;
	size_t sealed_len;
	uint8_t *key;
	size_t key_len;
};

static int resolve_and_check_rules(struct cg_policy_snapshot *snapshot)
{
	uint32_t i, j;

	snapshot->rule_nr = calloc(snapshot->policy.rule_cnt,
				   sizeof(*snapshot->rule_nr));
	if (snapshot->policy.rule_cnt > 0 && !snapshot->rule_nr)
		return CG_ERR_NOMEM;

	for (i = 0; i < snapshot->policy.rule_cnt; i++) {
		struct cg_rule *rule = &snapshot->policy.rules[i];
		int nr = backend.resolve_name(rule->syscall);

		if (nr < 0)
			return CG_ERR_FORMAT;
		snapshot->rule_nr[i] = nr;
	}

	for (i = 0; i < snapshot->policy.rule_cnt; i++) {
		for (j = 0; j < i; j++) {
			struct cg_rule *a = &snapshot->policy.rules[i];
			struct cg_rule *b = &snapshot->policy.rules[j];

			if (snapshot->rule_nr[i] != snapshot->rule_nr[j])
				continue;
			if (!action_same(a->action, a->errno_value,
					 b->action, b->errno_value))
				return CG_ERR_CONFLICT;
		}
	}
	return CG_OK;
}

static int compile_bpf(struct cg_policy_snapshot *snapshot)
{
	scmp_filter_ctx ctx;
	size_t len = 0;
	void *buf;
	uint32_t i, j;
	int rc;

	if (!backend_get())
		return CG_ERR_BACKEND;

	ctx = backend.init(action_to_libseccomp(snapshot->policy.default_action,
						snapshot->policy.default_errno));
	if (!ctx)
		return CG_ERR_BACKEND;

	for (i = 0; i < snapshot->policy.rule_cnt; i++) {
		const struct cg_rule *rule = &snapshot->policy.rules[i];
		struct scmp_arg_cmp_compat cmps[CG_MAX_ARGS];
		uint32_t action;

		/* libseccomp rejects a rule whose action is the default action;
		 * it is already represented by the default branch. */
		if (action_same(rule->action, rule->errno_value,
				snapshot->policy.default_action,
				snapshot->policy.default_errno))
			continue;

		for (j = 0; j < rule->arg_cnt; j++) {
			cmps[j].arg = rule->args[j].arg;
			cmps[j].op = cmp_to_libseccomp(rule->args[j].op);
			cmps[j].datum_a = rule->args[j].datum_a;
			cmps[j].datum_b = rule->args[j].datum_b;
		}
		action = action_to_libseccomp(rule->action, rule->errno_value);
		rc = backend.rule_add_array(ctx, action,
					    snapshot->rule_nr[i],
					    rule->arg_cnt,
					    rule->arg_cnt ? cmps : NULL);
		if (rc != 0) {
			backend.release(ctx);
			return CG_ERR_BACKEND;
		}
	}

	rc = backend.export_bpf_mem(ctx, NULL, &len);
	if (rc != 0 || len == 0 || len % sizeof(struct sock_filter) != 0) {
		backend.release(ctx);
		return CG_ERR_BACKEND;
	}
	buf = malloc(len);
	if (!buf) {
		backend.release(ctx);
		return CG_ERR_NOMEM;
	}
	rc = backend.export_bpf_mem(ctx, buf, &len);
	backend.release(ctx);
	if (rc != 0) {
		free(buf);
		return CG_ERR_BACKEND;
	}
	snapshot->bpf = buf;
	snapshot->bpf_bytes = len;
	sha256_digest(buf, len, snapshot->bpf_digest);
	return CG_OK;
}

static void snapshot_free(struct cg_policy_snapshot *snapshot)
{
	if (!snapshot)
		return;
	policy_free_names(&snapshot->policy);
	free(snapshot->rule_nr);
	free(snapshot->bpf);
	free(snapshot->sealed);
	free(snapshot->key);
	free(snapshot);
}

static void snapshot_unref(struct cg_policy_snapshot *snapshot)
{
	if (!snapshot)
		return;
	if (atomic_fetch_sub_explicit(&snapshot->refs, 1,
				      memory_order_acq_rel) == 1)
		snapshot_free(snapshot);
}

static int snapshot_build(const uint8_t *blob, size_t blob_len,
			  const uint8_t *key, size_t key_len,
			  struct cg_policy_snapshot **out)
{
	struct cg_policy_snapshot *snapshot;
	int rc;

	if (!out)
		return CG_ERR_INVAL;
	snapshot = calloc(1, sizeof(*snapshot));
	if (!snapshot)
		return CG_ERR_NOMEM;
	atomic_init(&snapshot->refs, 1);

	rc = parse_policy(blob, blob_len, key, key_len,
			  snapshot->id, sizeof(snapshot->id),
			  &snapshot->policy);
	if (rc != CG_OK)
		goto failed;

	snapshot->sealed = malloc(blob_len);
	if (!snapshot->sealed) {
		rc = CG_ERR_NOMEM;
		goto failed;
	}
	memcpy(snapshot->sealed, blob, blob_len);
	snapshot->sealed_len = blob_len;
	if (key_len > 0) {
		snapshot->key = malloc(key_len);
		if (!snapshot->key) {
			rc = CG_ERR_NOMEM;
			goto failed;
		}
		memcpy(snapshot->key, key, key_len);
		snapshot->key_len = key_len;
	}
	sha256_digest(blob, blob_len - CG_TRAILER_SIZE,
		      snapshot->rule_digest);

	if (!backend_get()) {
		rc = CG_ERR_BACKEND;
		goto failed;
	}
	pthread_mutex_lock(&backend_lock);
	rc = resolve_and_check_rules(snapshot);
	if (rc != CG_OK)
		goto backend_failed;
	rc = compile_bpf(snapshot);
	pthread_mutex_unlock(&backend_lock);
	if (rc != CG_OK)
		goto failed;

	*out = snapshot;
	return CG_OK;

backend_failed:
	pthread_mutex_unlock(&backend_lock);
failed:
	snapshot_free(snapshot);
	return rc;
}

void cg_snapshot_retain(struct cg_policy_snapshot *snapshot)
{
	if (snapshot)
		atomic_fetch_add_explicit(&snapshot->refs, 1,
					  memory_order_relaxed);
}

void cg_snapshot_release(struct cg_policy_snapshot *snapshot)
{
	snapshot_unref(snapshot);
}

int cg_snapshot_verify(struct cg_policy_snapshot *snapshot)
{
	uint8_t digest[CG_SHA256_SIZE];
	uint8_t bpf_digest[CG_SHA256_SIZE];
	uint32_t flags = 0;

	if (!snapshot || !snapshot->sealed)
		return CG_ERR_INVAL;
	if (snapshot->key_len > 0)
		flags |= CG_BLOB_FLAG_HMAC;
	if (snapshot->policy.flags & CG_POLICY_NNP)
		flags |= CG_BLOB_FLAG_NNP;
	if (verify_blob_auth(snapshot->sealed, snapshot->sealed_len, flags,
			     snapshot->key, snapshot->key_len) != CG_OK)
		return CG_ERR_TAMPERED;
	sha256_digest(snapshot->sealed,
		      snapshot->sealed_len - CG_TRAILER_SIZE, digest);
	if (!ct_equal(digest, snapshot->rule_digest, CG_SHA256_SIZE))
		return CG_ERR_TAMPERED;
	sha256_digest(snapshot->bpf, snapshot->bpf_bytes, bpf_digest);
	if (!ct_equal(bpf_digest, snapshot->bpf_digest, CG_SHA256_SIZE))
		return CG_ERR_TAMPERED;
	return CG_OK;
}

const char *cg_snapshot_container_id(const struct cg_policy_snapshot *snapshot)
{
	return snapshot ? snapshot->id : NULL;
}

uint64_t cg_snapshot_generation(const struct cg_policy_snapshot *snapshot)
{
	return snapshot ? snapshot->generation : 0;
}

uint64_t cg_snapshot_flags(const struct cg_policy_snapshot *snapshot)
{
	return snapshot ? snapshot->policy.flags : 0;
}

enum cg_action cg_snapshot_default_action(
	const struct cg_policy_snapshot *snapshot, uint32_t *errno_value)
{
	if (!snapshot)
		return CG_ACTION_ALLOW;
	if (errno_value)
		*errno_value = snapshot->policy.default_errno;
	return snapshot->policy.default_action;
}

size_t cg_snapshot_rule_count(const struct cg_policy_snapshot *snapshot)
{
	return snapshot ? snapshot->policy.rule_cnt : 0;
}

const struct cg_rule *cg_snapshot_rule_at(
	const struct cg_policy_snapshot *snapshot, size_t index)
{
	if (!snapshot || index >= snapshot->policy.rule_cnt)
		return NULL;
	return &snapshot->policy.rules[index];
}

/* ------------------------------------------------------------------ */
/* Software decision mirror                                           */
/* ------------------------------------------------------------------ */

static bool cmp_match(const struct cg_arg_cmp *cmp, uint64_t value)
{
	switch (cmp->op) {
	case CG_CMP_NE:
		return value != cmp->datum_a;
	case CG_CMP_LT:
		return value < cmp->datum_a;
	case CG_CMP_LE:
		return value <= cmp->datum_a;
	case CG_CMP_EQ:
		return value == cmp->datum_a;
	case CG_CMP_GE:
		return value >= cmp->datum_a;
	case CG_CMP_GT:
		return value > cmp->datum_a;
	case CG_CMP_MASKED_EQ:
		return (value & cmp->datum_a) == cmp->datum_b;
	default:
		return false;
	}
}

static bool rule_match(const struct cg_rule *rule, const struct cg_call *call)
{
	uint32_t i;

	for (i = 0; i < rule->arg_cnt; i++) {
		if (!cmp_match(&rule->args[i], call->args[rule->args[i].arg]))
			return false;
	}
	return true;
}

int cg_snapshot_decide(const struct cg_policy_snapshot *snapshot,
		       const struct cg_call *call,
		       struct cg_decision *decision)
{
	uint32_t i;

	if (!snapshot || !call || !decision)
		return CG_ERR_INVAL;
	decision->matched_rule = -1;
	decision->defaulted = true;
	decision->action = snapshot->policy.default_action;
	decision->errno_value = snapshot->policy.default_errno;

	for (i = 0; i < snapshot->policy.rule_cnt; i++) {
		const struct cg_rule *rule = &snapshot->policy.rules[i];

		if (snapshot->rule_nr[i] != call->nr)
			continue;
		if (!rule_match(rule, call))
			continue;
		decision->matched_rule = (int)i;
		decision->defaulted = false;
		decision->action = rule->action;
		decision->errno_value = rule->errno_value;
		break;
	}
	return CG_OK;
}

int cg_snapshot_install(struct cg_policy_snapshot *snapshot)
{
	struct sock_fprog prog;
	size_t insn_cnt;
	long rc;

	if (!snapshot || !snapshot->bpf)
		return CG_ERR_INVAL;
	if (cg_snapshot_verify(snapshot) != CG_OK)
		return CG_ERR_TAMPERED;
	insn_cnt = snapshot->bpf_bytes / sizeof(struct sock_filter);
	if (insn_cnt == 0 || insn_cnt > UINT16_MAX)
		return CG_ERR_STATE;

	if (snapshot->policy.flags & CG_POLICY_NNP) {
		if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
			return CG_ERR_APPLY;
	}

	prog.len = (uint16_t)insn_cnt;
	prog.filter = snapshot->bpf;
	rc = syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog);
	if (rc == 0)
		return CG_OK;
	if (errno == EINVAL || errno == ENOSYS) {
		if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) == 0)
			return CG_OK;
	}
	return CG_ERR_APPLY;
}

int cg_snapshot_bpf(const struct cg_policy_snapshot *snapshot,
		    const void **bpf, size_t *bpf_cnt)
{
	if (!snapshot || !bpf || !bpf_cnt || !snapshot->bpf)
		return CG_ERR_INVAL;
	*bpf = snapshot->bpf;
	*bpf_cnt = snapshot->bpf_bytes / sizeof(struct sock_filter);
	return CG_OK;
}

void cg_snapshot_rule_digest(const struct cg_policy_snapshot *snapshot,
			     uint8_t out[CG_SHA256_SIZE])
{
	if (!snapshot || !out)
		return;
	memcpy(out, snapshot->rule_digest, CG_SHA256_SIZE);
}

void cg_snapshot_bpf_digest(const struct cg_policy_snapshot *snapshot,
			    uint8_t out[CG_SHA256_SIZE])
{
	if (!snapshot || !out)
		return;
	memcpy(out, snapshot->bpf_digest, CG_SHA256_SIZE);
}

/* ------------------------------------------------------------------ */
/* Registry                                                           */
/* ------------------------------------------------------------------ */

struct cg_entry {
	char id[CG_MAX_CONTAINER_ID + 1];
	struct cg_policy_snapshot *current;
	struct cg_entry *next;
};

struct cg_registry {
	pthread_mutex_t lock;
	struct cg_entry *entries;
	uint64_t next_generation;
	uint8_t *key;
	size_t key_len;
};

static struct cg_entry *entry_find(struct cg_registry *registry,
				   const char *container_id)
{
	struct cg_entry *entry;

	for (entry = registry->entries; entry; entry = entry->next) {
		if (strcmp(entry->id, container_id) == 0)
			return entry;
	}
	return NULL;
}

struct cg_registry *cg_registry_create(const uint8_t *key, size_t key_len)
{
	struct cg_registry *registry;

	if (key_len > CG_MAX_KEY_SIZE)
		return NULL;
	if (key_len > 0 && !key)
		return NULL;
	registry = calloc(1, sizeof(*registry));
	if (!registry)
		return NULL;
	if (pthread_mutex_init(&registry->lock, NULL) != 0) {
		free(registry);
		return NULL;
	}
	if (key_len > 0) {
		registry->key = malloc(key_len);
		if (!registry->key) {
			pthread_mutex_destroy(&registry->lock);
			free(registry);
			return NULL;
		}
		memcpy(registry->key, key, key_len);
		registry->key_len = key_len;
	}
	registry->next_generation = 1;
	return registry;
}

void cg_registry_destroy(struct cg_registry *registry)
{
	struct cg_entry *entry, *next;

	if (!registry)
		return;
	pthread_mutex_lock(&registry->lock);
	entry = registry->entries;
	registry->entries = NULL;
	pthread_mutex_unlock(&registry->lock);
	while (entry) {
		next = entry->next;
		snapshot_unref(entry->current);
		free(entry);
		entry = next;
	}
	pthread_mutex_destroy(&registry->lock);
	free(registry->key);
	free(registry);
}

int cg_registry_load(struct cg_registry *registry,
		     const uint8_t *blob, size_t blob_len,
		     uint64_t *out_generation)
{
	struct cg_policy_snapshot *snapshot;
	struct cg_entry *entry;
	uint64_t generation;
	int rc;

	if (!registry || !blob)
		return CG_ERR_INVAL;
	rc = snapshot_build(blob, blob_len, registry->key, registry->key_len,
			    &snapshot);
	if (rc != CG_OK)
		return rc;

	pthread_mutex_lock(&registry->lock);
	entry = entry_find(registry, snapshot->id);
	if (!entry) {
		entry = calloc(1, sizeof(*entry));
		if (!entry) {
			pthread_mutex_unlock(&registry->lock);
			snapshot_unref(snapshot);
			return CG_ERR_NOMEM;
		}
		memcpy(entry->id, snapshot->id, sizeof(entry->id));
		entry->next = registry->entries;
		registry->entries = entry;
	}

	generation = registry->next_generation++;
	if (generation == 0)
		generation = registry->next_generation++;
	snapshot->generation = generation;
	if (entry->current)
		snapshot_unref(entry->current);
	entry->current = snapshot;
	pthread_mutex_unlock(&registry->lock);

	if (out_generation)
		*out_generation = generation;
	return CG_OK;
}

int cg_registry_effective(struct cg_registry *registry,
			  const char *container_id,
			  struct cg_policy_snapshot **out_snapshot)
{
	struct cg_entry *entry;

	if (!registry || !container_id || !out_snapshot)
		return CG_ERR_INVAL;
	pthread_mutex_lock(&registry->lock);
	entry = entry_find(registry, container_id);
	if (!entry || !entry->current) {
		pthread_mutex_unlock(&registry->lock);
		return CG_ERR_NOTFOUND;
	}
	cg_snapshot_retain(entry->current);
	*out_snapshot = entry->current;
	pthread_mutex_unlock(&registry->lock);
	return CG_OK;
}

int cg_registry_remove(struct cg_registry *registry,
		       const char *container_id)
{
	struct cg_entry **link;
	struct cg_entry *entry;

	if (!registry || !container_id)
		return CG_ERR_INVAL;
	pthread_mutex_lock(&registry->lock);
	link = &registry->entries;
	while (*link) {
		if (strcmp((*link)->id, container_id) == 0)
			break;
		link = &(*link)->next;
	}
	entry = *link;
	if (!entry) {
		pthread_mutex_unlock(&registry->lock);
		return CG_ERR_NOTFOUND;
	}
	*link = entry->next;
	pthread_mutex_unlock(&registry->lock);

	snapshot_unref(entry->current);
	free(entry);
	return CG_OK;
}

size_t cg_registry_container_count(struct cg_registry *registry)
{
	struct cg_entry *entry;
	size_t count = 0;

	if (!registry)
		return 0;
	pthread_mutex_lock(&registry->lock);
	for (entry = registry->entries; entry; entry = entry->next)
		count++;
	pthread_mutex_unlock(&registry->lock);
	return count;
}
