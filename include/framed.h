/* SPDX-License-Identifier: Apache-2.0 */
/* Freestanding header-only Part 1 framed-value codec (128/80/16 LE, no libc, no libgcc 64-bit shifts/clz).
 *
 * Wire format (`SPEC.md §1`):
 *   0x00..0x7F (128): inline unsigned int 0..127 (single sign-bit check b < 0x80)
 *   0x80..0xCF (80):  inline raw bytes 0..79 B (len = b & 0x7F; fits 64 B Ed25519 signatures)
 *   0xD0..0xDF (16):  inline negative int -1..-16 (-1 - (b & 0x0F); covers small error codes)
 *   0xE0..0xEB: multi-byte primitives:
 *     0xE0..0xE3 UINT_1/2/4/8 (LE, min 128), 0xE4..0xE7 NEG_1/2/4/8 (LE, min 16, arg < 2^63),
 *     0xE8..0xEA BYTES_1/2/4 (LE len, min 80), 0xEB BYTES_CHUNKED (definite chunks..0xFF).
 *   0xEC..0xEF: reserved (4 slots)
 *   0xF0..0xFF: structural extensions:
 *     0xF0 NONE, 0xF1 LIST, 0xF2 SET, 0xF3 MAP, 0xF4 TAGGED (tags 1..2^29-1; unsorted by default),
 *     0xF5 VEC (stride, count, raw), 0xF7 F32 (4 B LE), 0xF8 F64 (8 B LE),
 *     0xF9 FALSE, 0xFA TRUE, 0xFE EOM, 0xFF BREAK.
 */
#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define FVAL_OP_UINT_1        0xE0u
#define FVAL_OP_UINT_2        0xE1u
#define FVAL_OP_UINT_4        0xE2u
#define FVAL_OP_UINT_8        0xE3u
#define FVAL_OP_NEG_1         0xE4u
#define FVAL_OP_NEG_2         0xE5u
#define FVAL_OP_NEG_4         0xE6u
#define FVAL_OP_NEG_8         0xE7u
#define FVAL_OP_BYTES_1       0xE8u
#define FVAL_OP_BYTES_2       0xE9u
#define FVAL_OP_BYTES_4       0xEAu
#define FVAL_OP_BYTES_CHUNKED 0xEBu
#define FVAL_OP_NONE          0xF0u
#define FVAL_OP_LIST   0xF1u
#define FVAL_OP_SET    0xF2u
#define FVAL_OP_MAP    0xF3u
#define FVAL_OP_TAGGED 0xF4u
#define FVAL_OP_VEC    0xF5u
#define FVAL_OP_F32    0xF7u
#define FVAL_OP_F64    0xF8u
#define FVAL_OP_FALSE  0xF9u
#define FVAL_OP_TRUE   0xFAu
#define FVAL_OP_EOM    0xFEu
#define FVAL_OP_BREAK  0xFFu

#define FVAL_MAX_TAG   0x1FFFFFFFu /* 2^29 - 1 */
#define FVAL_MAX_DEPTH 64u

#define FVAL_UINT    0u
#define FVAL_NEG     1u
#define FVAL_BYTES   2u
#define FVAL_CHUNKED 3u
#define FVAL_NONE    4u
#define FVAL_LIST    5u
#define FVAL_SET     6u
#define FVAL_MAP     7u
#define FVAL_TAGGED  8u
#define FVAL_VEC     9u
#define FVAL_F32     10u
#define FVAL_F64     11u
#define FVAL_BREAK   12u
#define FVAL_EOM     13u
#define FVAL_BOOL    14u

#ifndef FVAL_OK
#define FVAL_OK              0
#endif
#define FVAL_ERR_NEED_MORE  -1
#define FVAL_ERR_INVALID    -2
#define FVAL_ERR_TYPE       -3
#define FVAL_ERR_TAG_ORDER  -4
#define FVAL_ERR_BOUNDS     -5
#define FVAL_ERR_DEPTH      -6
#define FVAL_ERR_UNSUPP     -7
#define FVAL_ERR_BUF_FULL   -8 /* buffer full / size limit */

/* ---- encoder: writes into caller buffer; overflow is sticky and reported by fval_done ---- */
typedef struct {
    uint8_t *p;
    size_t cap;
    size_t len;
    int overflow;
} fval_w;

static inline void fval_init(fval_w *w, uint8_t *buf, size_t cap)
{
    w->p = buf;
    w->cap = cap;
    w->len = 0;
    w->overflow = 0;
}

static inline void fval_put(fval_w *w, const void *data, size_t n)
{
    if (w->overflow || n > w->cap - w->len) {
        w->overflow = 1;
        return;
    }
    const uint8_t *s = (const uint8_t *)data;
    uint8_t *d = w->p + w->len;
    for (size_t i = 0; i < n; i++) d[i] = s[i];
    w->len += n;
}

static inline void fval_put1(fval_w *w, uint8_t b)
{
    if (w->overflow || w->len >= w->cap) {
        w->overflow = 1;
        return;
    }
    w->p[w->len++] = b;
}

static inline size_t fval_uint_len(uint64_t arg)
{
    const uint32_t hi = (uint32_t)(arg >> 32), lo = (uint32_t)arg;
    if (hi != 0) return 9;
    if (lo <= 127u) return 1;
    if (lo <= 0xFFu) return 2;
    if (lo <= 0xFFFFu) return 3;
    return 5;
}

/* 32-bit word operations only: safe on RV32IMAC / Xtensa without libgcc helpers. */
static inline void fval_ext(fval_w *w, uint8_t base, uint64_t arg)
{
    const uint32_t hi = (uint32_t)(arg >> 32), lo = (uint32_t)arg;
    uint8_t h[9];
    size_t n;
    if (hi == 0 && lo <= 0xFFu) {
        h[0] = base;
        h[1] = (uint8_t)lo;
        n = 2;
    } else if (hi == 0 && lo <= 0xFFFFu) {
        h[0] = (uint8_t)(base | 1u);
        h[1] = (uint8_t)lo;
        h[2] = (uint8_t)(lo >> 8);
        n = 3;
    } else if (hi == 0) {
        h[0] = (uint8_t)(base | 2u);
        h[1] = (uint8_t)lo;
        h[2] = (uint8_t)(lo >> 8);
        h[3] = (uint8_t)(lo >> 16);
        h[4] = (uint8_t)(lo >> 24);
        n = 5;
    } else {
        h[0] = (uint8_t)(base | 3u);
        h[1] = (uint8_t)lo;
        h[2] = (uint8_t)(lo >> 8);
        h[3] = (uint8_t)(lo >> 16);
        h[4] = (uint8_t)(lo >> 24);
        h[5] = (uint8_t)hi;
        h[6] = (uint8_t)(hi >> 8);
        h[7] = (uint8_t)(hi >> 16);
        h[8] = (uint8_t)(hi >> 24);
        n = 9;
    }
    fval_put(w, h, n);
}

static inline void fval_uint(fval_w *w, uint64_t v)
{
    if (v <= 127u) fval_put1(w, (uint8_t)v);
    else fval_ext(w, FVAL_OP_UINT_1, v);
}

static inline void fval_int(fval_w *w, int64_t v)
{
    if (v >= 0) {
        fval_uint(w, (uint64_t)v);
    } else {
        const uint64_t arg = (uint64_t)(-(v + 1));
        if (arg <= 15u) fval_put1(w, (uint8_t)(0xD0u | arg));
        else fval_ext(w, FVAL_OP_NEG_1, arg);
    }
}

static inline void fval_f32(fval_w *w, float v)
{
    union { float f; uint32_t u; } u;
    u.f = v;
    if ((u.u & 0x7F800000u) == 0x7F800000u && (u.u & 0x007FFFFFu) != 0) u.u = 0x7FC00000u;
    uint8_t b[5];
    b[0] = FVAL_OP_F32;
    b[1] = (uint8_t)u.u;
    b[2] = (uint8_t)(u.u >> 8);
    b[3] = (uint8_t)(u.u >> 16);
    b[4] = (uint8_t)(u.u >> 24);
    fval_put(w, b, 5);
}

static inline void fval_f64(fval_w *w, double v)
{
    union { double d; uint64_t u; } u;
    u.d = v;
    const uint32_t hi = (uint32_t)(u.u >> 32), lo = (uint32_t)u.u;
    if ((hi & 0x7FF00000u) == 0x7FF00000u && ((hi & 0x000FFFFFu) != 0 || lo != 0)) {
        u.u = 0x7FF8000000000000ULL;
    }
    const uint32_t nh = (uint32_t)(u.u >> 32), nl = (uint32_t)u.u;
    uint8_t b[9];
    b[0] = FVAL_OP_F64;
    b[1] = (uint8_t)nl;
    b[2] = (uint8_t)(nl >> 8);
    b[3] = (uint8_t)(nl >> 16);
    b[4] = (uint8_t)(nl >> 24);
    b[5] = (uint8_t)nh;
    b[6] = (uint8_t)(nh >> 8);
    b[7] = (uint8_t)(nh >> 16);
    b[8] = (uint8_t)(nh >> 24);
    fval_put(w, b, 9);
}

static inline void fval_bytes(fval_w *w, const void *data, size_t n)
{
#if SIZE_MAX > 0xFFFFFFFFu
    if ((uint64_t)n > 0xFFFFFFFFULL) {
        w->overflow = 1;
        return;
    }
#endif
    if (n <= 79u) fval_put1(w, (uint8_t)(0x80u | n));
    else fval_ext(w, FVAL_OP_BYTES_1, (uint64_t)n);
    fval_put(w, data, n);
}

static inline void fval_none(fval_w *w)         { fval_put1(w, FVAL_OP_NONE); }
static inline void fval_bool(fval_w *w, int v)  { fval_put1(w, v ? FVAL_OP_TRUE : FVAL_OP_FALSE); }
static inline void fval_begin_list(fval_w *w)   { fval_put1(w, FVAL_OP_LIST); }
static inline void fval_begin_set(fval_w *w)    { fval_put1(w, FVAL_OP_SET); }
static inline void fval_begin_map(fval_w *w)    { fval_put1(w, FVAL_OP_MAP); }
static inline void fval_begin_tagged(fval_w *w) { fval_put1(w, FVAL_OP_TAGGED); }
static inline void fval_end(fval_w *w)          { fval_put1(w, FVAL_OP_BREAK); }
static inline void fval_eom(fval_w *w)          { fval_put1(w, FVAL_OP_EOM); }

static inline void fval_vec(fval_w *w, uint32_t stride, uint32_t count, const void *raw)
{
    if (stride == 0 || (count != 0 && (size_t)stride > ((size_t)-1) / (size_t)count)) {
        w->overflow = 1;
        return;
    }
    fval_put1(w, FVAL_OP_VEC);
    fval_uint(w, stride);
    fval_uint(w, count);
    fval_put(w, raw, (size_t)stride * (size_t)count);
}

/* Encoded length, or FVAL_ERR_BUF_FULL (-8) on overflow. */
static inline int fval_done(const fval_w *w) { return w->overflow ? FVAL_ERR_BUF_FULL : (int)w->len; }

/* ---- decoder ---- */
typedef struct {
    const uint8_t *p;
    size_t len;
} fval_r;

typedef struct {
    uint8_t type;         /* FVAL_* */
    uint64_t arg;         /* UINT: value; NEG: raw ~val (< 2^63); F32/F64: raw IEEE-754 bits */
    const uint8_t *data;  /* BYTES / VEC payload pointer into input */
    size_t n;             /* BYTES length; VEC byte length */
    uint32_t stride;      /* VEC element stride */
    uint32_t count;       /* VEC element count */
} fval_item;

static inline void fval_reader(fval_r *r, const uint8_t *data, size_t len)
{
    r->p = data;
    r->len = len;
}

static inline uint32_t fval_rd32_le(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline int fval_read_ext_arg(fval_r *r, uint8_t w, uint8_t min_u8, uint64_t *out)
{
    if (w == 0u) {
        if (r->len < 1u) return FVAL_ERR_NEED_MORE;
        const uint8_t v = r->p[0];
        if (v < min_u8) return FVAL_ERR_INVALID;
        r->p += 1u;
        r->len -= 1u;
        *out = v;
        return FVAL_OK;
    }
    if (w == 1u) {
        if (r->len < 2u) return FVAL_ERR_NEED_MORE;
        const uint32_t v = (uint32_t)r->p[0] | ((uint32_t)r->p[1] << 8);
        if (v <= 0xFFu) return FVAL_ERR_INVALID;
        r->p += 2u;
        r->len -= 2u;
        *out = v;
        return FVAL_OK;
    }
    if (w == 2u) {
        if (r->len < 4u) return FVAL_ERR_NEED_MORE;
        const uint32_t v = fval_rd32_le(r->p);
        if (v <= 0xFFFFu) return FVAL_ERR_INVALID;
        r->p += 4u;
        r->len -= 4u;
        *out = v;
        return FVAL_OK;
    }
    if (r->len < 8u) return FVAL_ERR_NEED_MORE;
    const uint32_t lo = fval_rd32_le(r->p);
    const uint32_t hi = fval_rd32_le(r->p + 4);
    if (hi == 0) return FVAL_ERR_INVALID;
    r->p += 8u;
    r->len -= 8u;
    *out = ((uint64_t)hi << 32) | lo;
    return FVAL_OK;
}

/* Decode one framed uint head directly without recursing into fval_next (safe against F5 F5... bombs). */
static inline int fval_read_uint_head(fval_r *r, uint64_t *out)
{
    if (r->len == 0) return FVAL_ERR_NEED_MORE;
    const uint8_t b = *r->p++;
    r->len--;
    if (b < 0x80u) {
        *out = (uint64_t)b;
        return FVAL_OK;
    }
    if (b >= FVAL_OP_UINT_1 && b <= FVAL_OP_UINT_8) {
        return fval_read_ext_arg(r, (uint8_t)(b & 3u), 128u, out);
    }
    return FVAL_ERR_INVALID;
}

static inline int fval_next(fval_r *r, fval_item *it)
{
    if (r->len == 0) return FVAL_ERR_NEED_MORE;
    uint8_t b = *r->p++;
    r->len--;
    it->arg = 0;
    it->data = 0;
    it->n = 0;
    it->stride = 0;
    it->count = 0;

    if (b < 0x80u) {
        it->type = FVAL_UINT;
        it->arg = b;
        return FVAL_OK;
    }
    if (b < 0xD0u) {
        const size_t n = (size_t)(b & 0x7Fu);
        if (n > r->len) return FVAL_ERR_NEED_MORE;
        it->type = FVAL_BYTES;
        it->data = r->p;
        it->n = n;
        r->p += n;
        r->len -= n;
        return FVAL_OK;
    }
    if (b < 0xE0u) {
        it->type = FVAL_NEG;
        it->arg = (uint8_t)(b & 0x0Fu);
        return FVAL_OK;
    }

    if (b >= FVAL_OP_UINT_1 && b <= FVAL_OP_BYTES_CHUNKED) {
        if (b == FVAL_OP_BYTES_CHUNKED) {
            it->type = FVAL_CHUNKED;
            return FVAL_OK;
        }
        const uint8_t m = (uint8_t)((b - FVAL_OP_UINT_1) >> 2);
        const uint8_t min_u8 = (m == 0u) ? 128u : ((m == 1u) ? 16u : 80u);
        uint64_t v = 0;
        const int rc = fval_read_ext_arg(r, (uint8_t)(b & 3u), min_u8, &v);
        if (rc != FVAL_OK) return rc;
        if (m == 0u) {
            it->type = FVAL_UINT;
            it->arg = v;
            return FVAL_OK;
        }
        if (m == 1u) {
            if ((uint32_t)(v >> 32) >= 0x80000000u) return FVAL_ERR_INVALID;
            it->type = FVAL_NEG;
            it->arg = v;
            return FVAL_OK;
        }
        if (v > (uint64_t)r->len) return FVAL_ERR_NEED_MORE;
        it->type = FVAL_BYTES;
        it->data = r->p;
        it->n = (size_t)v;
        r->p += it->n;
        r->len -= it->n;
        return FVAL_OK;
    }

    switch (b) {
    case FVAL_OP_NONE:   it->type = FVAL_NONE;   return FVAL_OK;
    case FVAL_OP_FALSE:  it->type = FVAL_BOOL;   it->arg = 0; return FVAL_OK;
    case FVAL_OP_TRUE:   it->type = FVAL_BOOL;   it->arg = 1; return FVAL_OK;
    case FVAL_OP_LIST:   it->type = FVAL_LIST;   return FVAL_OK;
    case FVAL_OP_SET:    it->type = FVAL_SET;    return FVAL_OK;
    case FVAL_OP_MAP:    it->type = FVAL_MAP;    return FVAL_OK;
    case FVAL_OP_TAGGED: it->type = FVAL_TAGGED; return FVAL_OK;
    case FVAL_OP_BREAK:  it->type = FVAL_BREAK;  return FVAL_OK;
    case FVAL_OP_EOM:    it->type = FVAL_EOM;    return FVAL_OK;
    case FVAL_OP_F32:
        if (r->len < 4u) return FVAL_ERR_NEED_MORE;
        it->type = FVAL_F32;
        it->arg = fval_rd32_le(r->p);
        r->p += 4u;
        r->len -= 4u;
        return FVAL_OK;
    case FVAL_OP_F64:
        if (r->len < 8u) return FVAL_ERR_NEED_MORE;
        it->type = FVAL_F64;
        it->arg = ((uint64_t)fval_rd32_le(r->p + 4) << 32) | fval_rd32_le(r->p);
        r->p += 8u;
        r->len -= 8u;
        return FVAL_OK;
    case FVAL_OP_VEC: {
        uint64_t stride64 = 0, count64 = 0;
        int rc = fval_read_uint_head(r, &stride64);
        if (rc != FVAL_OK) return rc;
        if (stride64 == 0 || stride64 > 0xFFFFFFFFULL) return FVAL_ERR_INVALID;
        rc = fval_read_uint_head(r, &count64);
        if (rc != FVAL_OK) return rc;
        if (count64 > 0xFFFFFFFFULL) return FVAL_ERR_BOUNDS;
        const uint32_t stride = (uint32_t)stride64;
        const uint32_t count = (uint32_t)count64;
        if (count > r->len / stride) return (count > ((size_t)-1) / stride) ? FVAL_ERR_BOUNDS : FVAL_ERR_NEED_MORE;
        const size_t total = (size_t)stride * (size_t)count;
        it->type = FVAL_VEC;
        it->stride = stride;
        it->count = count;
        it->data = r->p;
        it->n = total;
        r->p += total;
        r->len -= total;
        return FVAL_OK;
    }
    default:
        return FVAL_ERR_UNSUPP;
    }
}

/* Read one definite chunk inside an open 0xEB sequence. Returns 1 on chunk, 0 on BREAK, < 0 on error. */
static inline int fval_next_chunk(fval_r *r, const uint8_t **ptr, size_t *len)
{
    if (r->len == 0) return FVAL_ERR_NEED_MORE;
    const uint8_t b = *r->p++;
    r->len--;
    if (b == FVAL_OP_BREAK) return 0;
    uint64_t n = 0;
    if (b >= 0x80u && b < 0xD0u) {
        n = (uint64_t)(b & 0x7Fu);
    } else if (b >= FVAL_OP_BYTES_1 && b <= FVAL_OP_BYTES_4) {
        const int rc = fval_read_ext_arg(r, (uint8_t)(b & 3u), 80u, &n);
        if (rc != FVAL_OK) return rc;
    } else {
        return FVAL_ERR_INVALID;
    }
    if (n > (uint64_t)r->len) return FVAL_ERR_NEED_MORE;
    *ptr = r->p;
    *len = (size_t)n;
    r->p += *len;
    r->len -= *len;
    return 1;
}

static inline int fval_as_uint(const fval_item *it, uint64_t *out)
{
    if (it->type != FVAL_UINT) return FVAL_ERR_TYPE;
    *out = it->arg;
    return FVAL_OK;
}

static inline int fval_as_int(const fval_item *it, int64_t *out)
{
    if (it->type == FVAL_UINT) {
        if ((uint32_t)(it->arg >> 32) >= 0x80000000u) return FVAL_ERR_BOUNDS;
        *out = (int64_t)it->arg;
        return FVAL_OK;
    }
    if (it->type == FVAL_NEG) {
        *out = -(int64_t)it->arg - 1;
        return FVAL_OK;
    }
    return FVAL_ERR_TYPE;
}

static inline int fval_as_bool(const fval_item *it, int *out)
{
    if (it->type != FVAL_BOOL) return FVAL_ERR_TYPE;
    *out = it->arg != 0 ? 1 : 0;
    return FVAL_OK;
}

static inline int fval_as_f32(const fval_item *it, float *out)
{
    if (it->type != FVAL_F32) return FVAL_ERR_TYPE;
    union { uint32_t u; float f; } u;
    u.u = (uint32_t)it->arg;
    *out = u.f;
    return FVAL_OK;
}

static inline int fval_as_f64(const fval_item *it, double *out)
{
    if (it->type != FVAL_F64) return FVAL_ERR_TYPE;
    union { uint64_t u; double d; } u;
    u.u = it->arg;
    *out = u.d;
    return FVAL_OK;
}

/* Iterative skip & wire validation (no recursion).
 * When `allow_eom` is nonzero, a nested 0xFE EOM closes all open frames and is left unconsumed
 * so outer containers also terminate. When `allow_eom` is zero (standalone/forwarded values),
 * 0xFE is rejected. */
static inline int fval_skip_ex(fval_r *r, int allow_eom)
{
    struct { uint8_t kind; uint8_t expect_val; uint32_t prev_tag; } stack[FVAL_MAX_DEPTH];
    size_t depth = 0;
    for (;;) {
        if (depth > 0) {
            if (r->len == 0) return FVAL_ERR_NEED_MORE;
            const uint8_t peek = r->p[0];
            if (peek == FVAL_OP_BREAK) {
                if ((stack[depth - 1].kind == FVAL_MAP || stack[depth - 1].kind == FVAL_TAGGED) &&
                    stack[depth - 1].expect_val) {
                    return FVAL_ERR_INVALID;
                }
                r->p++;
                r->len--;
                depth--;
                if (depth == 0) return FVAL_OK;
                continue;
            }
            if (peek == FVAL_OP_EOM) {
                if (!allow_eom) return FVAL_ERR_INVALID;
                for (size_t i = 0; i < depth; i++) {
                    if ((stack[i].kind == FVAL_MAP || stack[i].kind == FVAL_TAGGED) && stack[i].expect_val) {
                        return FVAL_ERR_INVALID;
                    }
                }
                /* Leave 0xFE unconsumed so outer containers also terminate. */
                return FVAL_OK;
            }
        }
        fval_item it;
        const int rc = fval_next(r, &it);
        if (rc != FVAL_OK) return rc;

        if (depth > 0) {
            uint8_t k = stack[depth - 1].kind;
            if (k == FVAL_TAGGED && !stack[depth - 1].expect_val) {
                if (it.type != FVAL_UINT) return FVAL_ERR_INVALID;
                if (it.arg == 0 || it.arg > FVAL_MAX_TAG) {
                    return FVAL_ERR_TAG_ORDER;
                }
                stack[depth - 1].expect_val = 1;
                continue;
            }
            if (k == FVAL_TAGGED) {
                stack[depth - 1].expect_val = 0;
            } else if (k == FVAL_MAP && !stack[depth - 1].expect_val) {
                if (it.type == FVAL_CHUNKED) {
                    const uint8_t *cp; size_t cl; int crc;
                    while ((crc = fval_next_chunk(r, &cp, &cl)) > 0) {}
                    if (crc < 0) return crc;
                } else if (it.type != FVAL_UINT && it.type != FVAL_NEG && it.type != FVAL_BYTES && it.type != FVAL_BOOL) {
                    return FVAL_ERR_INVALID;
                }
                stack[depth - 1].expect_val = 1;
                continue;
            } else if (k == FVAL_MAP) {
                stack[depth - 1].expect_val = 0;
            } else if (k == FVAL_SET) {
                if (it.type == FVAL_CHUNKED) {
                    const uint8_t *cp; size_t cl; int crc;
                    while ((crc = fval_next_chunk(r, &cp, &cl)) > 0) {}
                    if (crc < 0) return crc;
                } else if (it.type != FVAL_UINT && it.type != FVAL_NEG && it.type != FVAL_BYTES && it.type != FVAL_BOOL) {
                    return FVAL_ERR_INVALID;
                }
                continue;
            }
        }

        if (it.type == FVAL_CHUNKED) {
            const uint8_t *cp; size_t cl; int crc;
            while ((crc = fval_next_chunk(r, &cp, &cl)) > 0) {}
            if (crc < 0) return crc;
            if (depth == 0) return FVAL_OK;
        } else if (it.type == FVAL_LIST || it.type == FVAL_SET || it.type == FVAL_MAP || it.type == FVAL_TAGGED) {
            if (depth >= FVAL_MAX_DEPTH) return FVAL_ERR_DEPTH;
            stack[depth].kind = it.type;
            stack[depth].expect_val = 0;
            stack[depth].prev_tag = 0;
            depth++;
        } else if (it.type == FVAL_BREAK || it.type == FVAL_EOM) {
            return FVAL_ERR_INVALID;
        } else {
            if (depth == 0) return FVAL_OK;
        }
    }
}

static inline int fval_skip(fval_r *r) { return fval_skip_ex(r, 1); }
static inline int fval_validate_value(fval_r *r) { return fval_skip_ex(r, 0); }

/* Look up 1-based field `tag` (1..=FVAL_MAX_TAG) in a TAGGED, MAP, or dense LIST container
 * using last-value-wins semantics on duplicate entries.
 * Returns 0 if found (out positioned at value), 1 if absent/NONE, < 0 on error. */
static inline int fval_get(const uint8_t *data, size_t len, uint32_t tag, fval_r *out)
{
    if (tag == 0 || tag > FVAL_MAX_TAG) return FVAL_ERR_TAG_ORDER;
    fval_r r;
    fval_reader(&r, data, len);
    fval_item head;
    int rc = fval_next(&r, &head);
    if (rc != FVAL_OK) return rc;
    if (head.type == FVAL_TAGGED) {
        int has_match = 0;
        fval_r last_r = r;
        for (;;) {
            if (r.len == 0) return FVAL_ERR_NEED_MORE;
            if (r.p[0] == FVAL_OP_BREAK || r.p[0] == FVAL_OP_EOM) break;
            fval_item k;
            rc = fval_next(&r, &k);
            if (rc != FVAL_OK) return rc;
            if (k.type != FVAL_UINT || k.arg == 0 || k.arg > FVAL_MAX_TAG) {
                return FVAL_ERR_TAG_ORDER;
            }
            if ((uint32_t)k.arg == tag) {
                has_match = 1;
                last_r = r;
            }
            rc = fval_skip(&r);
            if (rc != FVAL_OK) return rc;
        }
        if (!has_match || (last_r.len > 0 && last_r.p[0] == FVAL_OP_NONE)) return 1;
        *out = last_r;
        return 0;
    }
    if (head.type == FVAL_MAP) {
        int has_match = 0;
        fval_r last_r = r;
        for (;;) {
            if (r.len == 0) return FVAL_ERR_NEED_MORE;
            if (r.p[0] == FVAL_OP_BREAK || r.p[0] == FVAL_OP_EOM) break;
            fval_item k;
            rc = fval_next(&r, &k);
            if (rc != FVAL_OK) return rc;
            if (k.type == FVAL_CHUNKED) {
                const uint8_t *cp; size_t cl; int crc;
                while ((crc = fval_next_chunk(&r, &cp, &cl)) > 0) {}
                if (crc < 0) return crc;
            } else if (k.type != FVAL_UINT && k.type != FVAL_NEG && k.type != FVAL_BYTES && k.type != FVAL_BOOL) {
                return FVAL_ERR_INVALID;
            }
            if (k.type == FVAL_UINT && k.arg == (uint64_t)tag) {
                has_match = 1;
                last_r = r;
            }
            rc = fval_skip(&r);
            if (rc != FVAL_OK) return rc;
        }
        if (!has_match || (last_r.len > 0 && last_r.p[0] == FVAL_OP_NONE)) return 1;
        *out = last_r;
        return 0;
    }
    if (head.type == FVAL_LIST) {
        uint32_t idx = 1;
        for (;;) {
            if (r.len == 0) return FVAL_ERR_NEED_MORE;
            if (r.p[0] == FVAL_OP_BREAK || r.p[0] == FVAL_OP_EOM) return 1;
            if (idx == tag) {
                if (r.p[0] == FVAL_OP_NONE) return 1;
                *out = r;
                return 0;
            }
            rc = fval_skip(&r);
            if (rc != FVAL_OK) return rc;
            idx++;
        }
    }
    return FVAL_ERR_TYPE;
}

#ifdef __cplusplus
}
#endif
