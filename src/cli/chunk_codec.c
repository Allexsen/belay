/*
 *  The chunk store's codec (test/expect/state-chunks.md, "The byte layout"):
 *  the object header, names, varints, the entry codec, a frame's items, and
 *  deflate through the vendored miniz (NOTICE).
 */
#include "chunk_internal.h"

#include <inttypes.h>
#include <stdlib.h>
#include <string.h>

#include "belay/error.h"
#include "belay/hash.h"
#include "schema/entry.h"

/* As the Makefile builds miniz (MINIZ_DEFS): its zip, stdio and zlib parts out. */
#define MINIZ_NO_STDIO
#define MINIZ_NO_TIME
#define MINIZ_NO_ARCHIVE_APIS
#define MINIZ_NO_ZLIB_APIS
#define MINIZ_NO_ZLIB_COMPATIBLE_NAMES
#include "vendor/miniz/miniz.h"

/* ---- buffers --------------------------------------------------------------- */

int cb_reserve(struct cbuf *b, size_t extra) {
    if (b->n + extra <= b->cap) return 0;
    size_t cap = b->cap ? b->cap : 256;
    while (cap < b->n + extra) cap *= 2;
    uint8_t *p = realloc(b->p, cap);
    if (p == NULL) {
        belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
        return -1;
    }
    if (b->acct != NULL) {
        b->acct->held += cap - b->cap;
        if (b->acct->held > b->acct->peak) b->acct->peak = b->acct->held;
    }
    b->p = p;
    b->cap = cap;
    return 0;
}

int cb_put(struct cbuf *b, const void *p, size_t n) {
    if (n == 0) return 0;
    if (cb_reserve(b, n) == -1) return -1;
    memcpy(b->p + b->n, p, n);
    b->n += n;
    return 0;
}

int cb_byte(struct cbuf *b, uint8_t c) { return cb_put(b, &c, 1); }

int cb_varint(struct cbuf *b, uint64_t v) {
    uint8_t t[10];
    size_t n = 0;
    while (v >= 0x80) {
        t[n++] = (uint8_t)(v | 0x80);
        v >>= 7;
    }
    t[n++] = (uint8_t)v;
    return cb_put(b, t, n);
}

void cb_free(struct cbuf *b) {
    if (b->acct != NULL) b->acct->held -= b->cap;
    free(b->p);
    b->p = NULL;
    b->n = b->cap = 0;
}

static int corrupt(const char *why) {
    belay_err_set(BELAY_ERR_CORRUPT, 0, "an object of the chunk store: %s", why);
    return -1;
}

int cur_take(struct cur *c, size_t n, const uint8_t **out) {
    if (n > (size_t)(c->end - c->p)) return corrupt("an item runs past its end");
    *out = c->p;
    c->p += n;
    return 0;
}

int cur_varint(struct cur *c, uint64_t *v) {
    uint64_t r = 0;
    for (int i = 0; i < 10; i++) {
        if (c->p >= c->end) return corrupt("a number runs past its end");
        const uint8_t b = *c->p++;
        if (i == 9 && b > 1) return corrupt("a number over 64 bits");
        r |= (uint64_t)(b & 0x7f) << (7 * i);
        if (b < 0x80) {
            *v = r;
            return 0;
        }
    }
    return corrupt("a number over 10 bytes");
}

/* A signed difference d as the varint of 2d or -2d-1: up to 65 bits, the
 * magnitude and the sign apart. */
static int cb_zz(struct cbuf *b, uint64_t mag, bool neg) {
    uint64_t hi = mag >> 63, lo = mag << 1;
    if (neg) {                      /* 2 mag - 1; mag >= 1 */
        if (lo == 0) hi--;
        lo--;
    }
    uint8_t t[10];
    size_t n = 0;
    while (hi != 0 || lo >= 0x80) {
        t[n++] = (uint8_t)(lo | 0x80);
        lo = (lo >> 7) | (hi << 57);
        hi >>= 7;
    }
    t[n++] = (uint8_t)lo;
    return cb_put(b, t, n);
}

static int cur_zz(struct cur *c, uint64_t *mag, bool *neg) {
    uint64_t lo = 0, hi = 0;
    for (int i = 0;; i++) {
        if (i == 10) return corrupt("a number over 10 bytes");
        if (c->p >= c->end) return corrupt("a number runs past its end");
        const uint64_t b = *c->p++, v = b & 0x7f;
        const int s = 7 * i;
        if (s < 64) {
            lo |= v << s;
            if (s > 57) hi |= v >> (64 - s);
        } else {
            hi |= v << (s - 64);
        }
        if (b < 0x80) break;
    }
    if (hi > 1) return corrupt("a difference over 65 bits");
    *neg = (lo & 1) != 0;
    if (*neg) {                     /* (v + 1) / 2 */
        lo++;
        if (lo == 0) hi++;
        if (hi > 1) return corrupt("a difference over 64 bits");
    }
    *mag = (lo >> 1) | (hi << 63);
    return 0;
}

/* a - b of two 64-bit values, unsigned (`sign`: as signed ones). */
static void diff64(uint64_t a, uint64_t b, bool sign, uint64_t *mag, bool *neg) {
    if (sign) {
        a ^= 1ULL << 63;
        b ^= 1ULL << 63;
    }
    *neg = a < b;
    *mag = *neg ? b - a : a - b;
}
static int add64(uint64_t base, uint64_t mag, bool neg, bool sign, uint64_t *out) {
    if (sign) base ^= 1ULL << 63;
    if (neg ? mag > base : mag > UINT64_MAX - base) return corrupt("a difference out of range");
    *out = neg ? base - mag : base + mag;
    if (sign) *out ^= 1ULL << 63;
    return 0;
}

/* ---- names, the header ------------------------------------------------------- */

size_t chunk_zbound(size_t n) { return n + (n >> 12) + (n >> 14) + (n >> 25) + 13 + 64; }

uint32_t chunk_crc32(const void *p, size_t n) {
    return (uint32_t)mz_crc32(MZ_CRC32_INIT, (const unsigned char *)p, n);
}

void chunk_name(enum chunk_kind kind, const void *payload, size_t len, uint8_t out[CHUNK_NAME_LEN]) {
    struct belay_sha256 c;
    const uint8_t k = (uint8_t)kind;
    belay_sha256_init(&c);
    belay_sha256_update(&c, &k, 1);
    belay_sha256_update(&c, payload, len);
    belay_sha256_final(&c, out);
}

void chunk_hex(const uint8_t name[CHUNK_NAME_LEN], char out[65]) { belay_hex_encode(out, name, CHUNK_NAME_LEN); }

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}
int chunk_unhex(const char *hex, uint8_t name[CHUNK_NAME_LEN]) {
    for (size_t i = 0; i < CHUNK_NAME_LEN; i++) {
        const int a = hexval(hex[2 * i]), b = a < 0 ? -1 : hexval(hex[2 * i + 1]);
        if (b < 0) return -1;
        name[i] = (uint8_t)(a << 4 | b);
    }
    return 0;
}

void chunk_sha_hex(const void *p, size_t n, char out[65]) {
    struct belay_sha256 c;
    uint8_t d[32];
    belay_sha256_init(&c);
    belay_sha256_update(&c, p, n);
    belay_sha256_final(&c, d);
    belay_hex_encode(out, d, sizeof d);
}

static void le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}
static uint32_t get32(const uint8_t *p) {
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

void chunk_hdr_put(uint8_t out[CHUNK_HDR_LEN], const struct chunk_hdr *h) {
    memcpy(out, "BLYO", 4);
    out[4] = 1;
    out[5] = h->kind;
    out[6] = out[7] = 0;
    le32(out + 8, h->len);
    le32(out + 12, h->nitems);
    le32(out + 16, h->crc);
    le32(out + 20, h->zlen);
}

int chunk_hdr_get(const uint8_t in[CHUNK_HDR_LEN], const char *what, struct chunk_hdr *h) {
    if (memcmp(in, "BLYO", 4) != 0 || in[4] != 1 || in[6] != 0 || in[7] != 0 ||
        in[5] < CHUNK_KIND_D || in[5] > CHUNK_KIND_P) {
        belay_err_set(BELAY_ERR_CORRUPT, 0, "%s: not an object header belay writes", what);
        return -1;
    }
    h->kind = in[5];
    h->len = get32(in + 8);
    h->nitems = get32(in + 12);
    h->crc = get32(in + 16);
    h->zlen = get32(in + 20);
    if (h->len > CHUNK_M) {
        belay_err_set(BELAY_ERR_CORRUPT, 0, "%s: its declared length, %" PRIu32 " bytes, is over %u", what,
                      h->len, CHUNK_M);
        return -1;
    }
    if (h->zlen > chunk_zbound(CHUNK_M)) {
        belay_err_set(BELAY_ERR_CORRUPT, 0, "%s: its declared compressed length, %" PRIu32 " bytes, is over %zu",
                      what, h->zlen, chunk_zbound(CHUNK_M));
        return -1;
    }
    return 0;
}

/* ---- deflate ---------------------------------------------------------------- */

struct chunk_deflater { tdefl_compressor c; };

struct chunk_deflater *chunk_deflater_new(void) {
    struct chunk_deflater *d = malloc(sizeof *d);
    if (d == NULL) belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
    return d;
}
void chunk_deflater_free(struct chunk_deflater *d) { free(d); }

/* zlib's level 6, raw (no zlib wrapper: the header carries the crc). */
static int level_flags(void) { return (int)tdefl_create_comp_flags_from_zip_params(6, -15, MZ_DEFAULT_STRATEGY); }

int chunk_deflate_into(struct chunk_deflater *d, const void *in, size_t len, uint8_t *out, size_t cap,
                       size_t *zlen) {
    /* Incompressible bytes in stored blocks if the first try does not fit. */
    const int tries[2] = { level_flags(), level_flags() | TDEFL_FORCE_ALL_RAW_BLOCKS };
    for (int t = 0; t < 2; t++) {
        if (tdefl_init(&d->c, NULL, NULL, tries[t]) != TDEFL_STATUS_OKAY) break;
        size_t isz = len, osz = cap;
        if (tdefl_compress(&d->c, in, &isz, out, &osz, TDEFL_FINISH) == TDEFL_STATUS_DONE && isz == len) {
            *zlen = osz;
            return 0;
        }
    }
    belay_err_set(BELAY_ERR_INTERNAL, 0, "internal error: %zu bytes do not deflate within %zu", len, cap);
    return -1;
}

int chunk_deflate(const void *in, size_t len, uint8_t **out, size_t *out_len) {
    *out = tdefl_compress_mem_to_heap(in, len, out_len, level_flags());
    if (*out == NULL) {
        belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
        return -1;
    }
    return 0;
}

int chunk_inflate(const uint8_t *z, size_t zlen, uint8_t *out, size_t len, const char *what) {
    tinfl_decompressor *d = malloc(sizeof *d);
    if (d == NULL) {
        belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
        return -1;
    }
    tinfl_init(d);
    uint8_t one;
    uint8_t *o = len > 0 ? out : &one;
    size_t isz = zlen, osz = len;
    const tinfl_status st = tinfl_decompress(d, z, &isz, o, o, &osz, TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF);
    free(d);
    if (st == TINFL_STATUS_HAS_MORE_OUTPUT) {
        belay_err_set(BELAY_ERR_CORRUPT, 0, "%s: its stream inflates past its declared length", what);
        return -1;
    }
    if (st != TINFL_STATUS_DONE || osz != len) {
        belay_err_set(BELAY_ERR_CORRUPT, 0, "%s: its stream does not inflate to its declared length", what);
        return -1;
    }
    if (isz != zlen) {
        belay_err_set(BELAY_ERR_CORRUPT, 0, "%s: bytes after its stream", what);
        return -1;
    }
    return 0;
}

int chunk_object_build(enum chunk_kind kind, const void *payload, size_t len, uint32_t nitems,
                       uint8_t **out, size_t *out_len) {
    if (len > CHUNK_M) {
        belay_err_set(BELAY_ERR_RANGE, 0, "an object of %zu bytes is over %u", len, CHUNK_M);
        return -1;
    }
    struct chunk_deflater *d = chunk_deflater_new();
    const size_t cap = chunk_zbound(len);
    uint8_t *f = malloc(CHUNK_HDR_LEN + cap);
    size_t zlen = 0;
    if (d == NULL || f == NULL || chunk_deflate_into(d, payload, len, f + CHUNK_HDR_LEN, cap, &zlen) == -1) {
        if (f == NULL) belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
        chunk_deflater_free(d);
        free(f);
        return -1;
    }
    chunk_deflater_free(d);
    const struct chunk_hdr h = { (uint8_t)kind, (uint32_t)len, nitems, chunk_crc32(payload, len), (uint32_t)zlen };
    chunk_hdr_put(f, &h);
    *out = f;
    *out_len = CHUNK_HDR_LEN + zlen;
    return 0;
}

/* ---- the entry codec ------------------------------------------------------------ */

enum {
    SAME_MODE = 1, SAME_UID = 2, SAME_GID = 4, SAME_NLINK = 8, SAME_DEV = 16, SAME_CTIME = 32,
    SAME_IFLAGS = 64, SAME_STORED = 128, SAME_ALL = 255
};
#define PRES(f) ((uint64_t)1 << ((f) - F_IFLAGS))

void chunk_estate_init(struct chunk_estate *st) { memset(st, 0, sizeof *st); }

static int hex32(const char *hex, uint8_t out[32]) {
    if (strlen(hex) != 64) return -1;
    return chunk_unhex(hex, out);
}

int chunk_put_name(struct cbuf *b, const uint8_t *prev, size_t prev_len, const uint8_t *name, size_t len) {
    size_t k = 0;
    while (k < prev_len && k < len && prev[k] == name[k]) k++;
    if (cb_varint(b, k) == -1 || cb_varint(b, len - k) == -1) return -1;
    return cb_put(b, name + k, len - k);
}

void (*chunk_entry_fault)(uint8_t *bytes, size_t n);

int chunk_entry_put(struct cbuf *b, struct chunk_estate *st, const struct belay_entry *e) {
    const size_t start = b->n;
    const uint32_t present = entry_present(e);
    uint8_t sha[32], xsha[32], stored[32];
    if ((present & FBIT(F_SHA256)) && hex32(e->sha256_hex, sha) == -1) return 1;
    if ((present & FBIT(F_XATTRS_SHA256)) && hex32(e->xattrs_sha256_hex, xsha) == -1) return 1;
    if ((present & FBIT(F_STORED)) && hex32(e->stored_hex, stored) == -1) return 1;
    if ((unsigned)e->type >= ENTRY_TYPE_COUNT) return 1;
    unsigned same = 0;
    if (st->have && e->mode == st->mode) same |= SAME_MODE;
    if (st->have && e->uid == st->uid) same |= SAME_UID;
    if (st->have && e->gid == st->gid) same |= SAME_GID;
    if (st->have && e->nlink == st->nlink) same |= SAME_NLINK;
    if (st->have_dev0 && e->dev == st->dev0) same |= SAME_DEV;
    if (e->ctime_ns == e->mtime_ns) same |= SAME_CTIME;
    if ((present & FBIT(F_IFLAGS)) && st->have_iflags && e->iflags == st->iflags) same |= SAME_IFLAGS;
    if ((present & FBIT(F_STORED)) && (present & FBIT(F_SHA256)) && memcmp(sha, stored, 32) == 0)
        same |= SAME_STORED;
    uint64_t mag;
    bool neg;
    if (cb_varint(b, present >> F_IFLAGS) == -1 || cb_byte(b, (uint8_t)e->type) == -1 || cb_varint(b, same) == -1)
        return -1;
    if (!(same & SAME_MODE) && cb_varint(b, e->mode) == -1) return -1;
    if (!(same & SAME_UID) && cb_varint(b, e->uid) == -1) return -1;
    if (!(same & SAME_GID) && cb_varint(b, e->gid) == -1) return -1;
    if (!(same & SAME_NLINK) && cb_varint(b, e->nlink) == -1) return -1;
    if (!(same & SAME_DEV) && cb_varint(b, e->dev) == -1) return -1;
    if (cb_varint(b, e->size) == -1) return -1;
    const int64_t mbase = st->have && st->mtime != -1 ? st->mtime : 0;
    diff64((uint64_t)e->mtime_ns, (uint64_t)mbase, true, &mag, &neg);
    if (cb_zz(b, mag, neg) == -1) return -1;
    if (!(same & SAME_CTIME)) {
        diff64((uint64_t)e->ctime_ns, (uint64_t)e->mtime_ns, true, &mag, &neg);
        if (cb_zz(b, mag, neg) == -1) return -1;
    }
    diff64(e->ino, st->have ? st->ino : 0, false, &mag, &neg);
    if (cb_zz(b, mag, neg) == -1) return -1;
    if ((present & FBIT(F_IFLAGS)) && !(same & SAME_IFLAGS) && cb_varint(b, e->iflags) == -1) return -1;
    if ((present & FBIT(F_RDEV)) && cb_varint(b, e->rdev) == -1) return -1;
    if (present & FBIT(F_CAPS)) {
        const size_t n = strlen(e->caps_hex);
        if (cb_varint(b, n) == -1 || cb_put(b, e->caps_hex, n) == -1) return -1;
    }
    if (present & FBIT(F_XATTRS)) {
        if (cb_varint(b, e->xattrs_len + 2) == -1 || cb_byte(b, '[') == -1 ||
            cb_put(b, e->xattrs, e->xattrs_len) == -1 || cb_byte(b, ']') == -1)
            return -1;
    }
    if ((present & FBIT(F_LINK_TARGET)) &&
        (cb_varint(b, e->link_target_len) == -1 || cb_put(b, e->link_target, e->link_target_len) == -1))
        return -1;
    if ((present & FBIT(F_XATTRS_SHA256)) && cb_put(b, xsha, 32) == -1) return -1;
    if ((present & FBIT(F_SHA256)) && cb_put(b, sha, 32) == -1) return -1;
    if ((present & FBIT(F_STORED)) && !(same & SAME_STORED) && cb_put(b, stored, 32) == -1) return -1;
    if (chunk_entry_fault != NULL) chunk_entry_fault(b->p + start, b->n - start);
    st->have = true;
    st->mode = e->mode;
    st->uid = e->uid;
    st->gid = e->gid;
    st->nlink = e->nlink;
    st->mtime = e->mtime_ns;
    st->ino = e->ino;
    if (present & FBIT(F_IFLAGS)) {
        st->have_iflags = true;
        st->iflags = e->iflags;
    }
    if (!st->have_dev0) {
        st->have_dev0 = true;
        st->dev0 = e->dev;
    }
    return 0;
}

static int u32_of(uint64_t v, uint32_t *out) {
    if (v > UINT32_MAX) return corrupt("a 32-bit field over 32 bits");
    *out = (uint32_t)v;
    return 0;
}

/* `n` bytes of `c` as a string of `cap` bytes, NUL-terminated. */
static int take_text(struct cur *c, char *out, size_t cap, size_t *len) {
    uint64_t n;
    const uint8_t *p;
    if (cur_varint(c, &n) == -1) return -1;
    if (n >= cap) return corrupt("a field longer than an entry holds");
    if (cur_take(c, (size_t)n, &p) == -1) return -1;
    memcpy(out, p, (size_t)n);
    out[n] = '\0';
    if (len != NULL) *len = (size_t)n;
    return 0;
}

static int take_hex(struct cur *c, char out[65]) {
    const uint8_t *p;
    if (cur_take(c, 32, &p) == -1) return -1;
    belay_hex_encode(out, p, 32);
    return 0;
}

int chunk_entry_get(struct cur *c, struct chunk_estate *st, struct belay_entry *e) {
    uint64_t pres, type, same, v, mag;
    bool neg;
    if (cur_varint(c, &pres) == -1) return -1;
    if (pres >> (F_COUNT - F_IFLAGS)) return corrupt("an entry's presence bits past the schema");
    if (c->p >= c->end) return corrupt("an entry runs past its end");
    type = *c->p++;
    if (type >= ENTRY_TYPE_COUNT) return corrupt("an entry of no known type");
    if (cur_varint(c, &same) == -1) return -1;
    if (same & ~(uint64_t)SAME_ALL) return corrupt("an entry's same-as bits past the layout");
    if ((same & (SAME_MODE | SAME_UID | SAME_GID | SAME_NLINK)) && !st->have)
        return corrupt("an entry the same as no previous one");
    if ((same & SAME_DEV) && !st->have_dev0) return corrupt("an entry's dev the same as no first one");
    if ((same & SAME_IFLAGS) && !st->have_iflags) return corrupt("an entry's iflags the same as none");
    e->type = (enum belay_entry_type)type;
    if (same & SAME_MODE) e->mode = st->mode;
    else if (cur_varint(c, &v) == -1 || u32_of(v, &e->mode) == -1) return -1;
    if (same & SAME_UID) e->uid = st->uid;
    else if (cur_varint(c, &v) == -1 || u32_of(v, &e->uid) == -1) return -1;
    if (same & SAME_GID) e->gid = st->gid;
    else if (cur_varint(c, &v) == -1 || u32_of(v, &e->gid) == -1) return -1;
    if (same & SAME_NLINK) e->nlink = st->nlink;
    else if (cur_varint(c, &e->nlink) == -1) return -1;
    if (same & SAME_DEV) e->dev = st->dev0;
    else if (cur_varint(c, &e->dev) == -1) return -1;
    if (cur_varint(c, &e->size) == -1) return -1;
    const int64_t mbase = st->have && st->mtime != -1 ? st->mtime : 0;
    if (cur_zz(c, &mag, &neg) == -1 || add64((uint64_t)mbase, mag, neg, true, &v) == -1) return -1;
    e->mtime_ns = (int64_t)v;
    if (same & SAME_CTIME) {
        e->ctime_ns = e->mtime_ns;
    } else {
        if (cur_zz(c, &mag, &neg) == -1 || add64((uint64_t)e->mtime_ns, mag, neg, true, &v) == -1) return -1;
        e->ctime_ns = (int64_t)v;
    }
    if (cur_zz(c, &mag, &neg) == -1 || add64(st->have ? st->ino : 0, mag, neg, false, &e->ino) == -1) return -1;
    if (pres & PRES(F_IFLAGS)) {
        e->has_iflags = true;
        if (same & SAME_IFLAGS) e->iflags = st->iflags;
        else if (cur_varint(c, &e->iflags) == -1) return -1;
    }
    if (pres & PRES(F_RDEV)) {
        e->has_rdev = true;
        if (cur_varint(c, &e->rdev) == -1) return -1;
    }
    if (pres & PRES(F_CAPS)) {
        e->has_caps = true;
        if (take_text(c, e->caps_hex, sizeof e->caps_hex, NULL) == -1) return -1;
    }
    if (pres & PRES(F_XATTRS)) {
        const uint8_t *x;
        if (cur_varint(c, &v) == -1) return -1;
        if (v < 2 || v - 2 >= sizeof e->xattrs) return corrupt("an entry's xattrs longer than an entry holds");
        if (cur_take(c, (size_t)v, &x) == -1) return -1;
        if (x[0] != '[' || x[v - 1] != ']') return corrupt("an entry's xattrs not an array");
        e->has_xattrs = e->xattrs_inline = true;
        e->xattrs_len = (size_t)v - 2;
        memcpy(e->xattrs, x + 1, e->xattrs_len);
        e->xattrs[e->xattrs_len] = '\0';
    }
    if (pres & PRES(F_LINK_TARGET)) {
        e->has_link_target = true;
        if (take_text(c, e->link_target, sizeof e->link_target, &e->link_target_len) == -1) return -1;
    }
    if (pres & PRES(F_XATTRS_SHA256)) {
        if (pres & PRES(F_XATTRS)) return corrupt("an entry with both forms of xattrs");
        e->has_xattrs = true;
        if (take_hex(c, e->xattrs_sha256_hex) == -1) return -1;
    }
    if (pres & PRES(F_SHA256)) {
        e->has_hash = true;
        if (take_hex(c, e->sha256_hex) == -1) return -1;
    }
    if (pres & PRES(F_STORED)) {
        e->has_stored = true;
        if ((same & SAME_STORED) && e->has_hash) memcpy(e->stored_hex, e->sha256_hex, 65);
        else if (take_hex(c, e->stored_hex) == -1) return -1;
    }
    e->xattrs_unknown = (pres & PRES(F_XATTRS_UNKNOWN)) != 0;
    e->unverified = (pres & PRES(F_UNVERIFIED)) != 0;
    e->unstable = (pres & PRES(F_UNSTABLE)) != 0;
    e->target_outside_scope = (pres & PRES(F_TARGET_OUTSIDE)) != 0;
    e->is_mount = (pres & PRES(F_MOUNT)) != 0;
    e->unreadable = (pres & PRES(F_UNREADABLE)) != 0;
    e->raced = (pres & PRES(F_RACED)) != 0;
    e->writer_open = (pres & PRES(F_WRITER_OPEN)) != 0;
    e->not_read = (pres & PRES(F_NOT_READ)) != 0;
    e->partial = (pres & PRES(F_PARTIAL)) != 0;
    e->meta = (pres & PRES(F_META)) != 0;
    e->sealed = (pres & PRES(F_SEALED)) != 0;
    if ((entry_present(e) >> F_IFLAGS) != pres) return corrupt("an entry's presence bits are not its fields");
    st->have = true;
    st->mode = e->mode;
    st->uid = e->uid;
    st->gid = e->gid;
    st->nlink = e->nlink;
    st->mtime = e->mtime_ns;
    st->ino = e->ino;
    if (e->has_iflags) {
        st->have_iflags = true;
        st->iflags = e->iflags;
    }
    if (!st->have_dev0) {
        st->have_dev0 = true;
        st->dev0 = e->dev;
    }
    return 0;
}

/* ---- a frame's items ------------------------------------------------------------- */

int chunk_items_begin(struct chunk_items *it, const uint8_t *frame, size_t len) {
    struct cur c = { frame, frame + len };
    if (cur_varint(&c, &it->left) == -1) return -1;
    it->p = c.p;
    it->end = c.end;
    chunk_estate_init(&it->st);
    it->name_len = 0;
    return 0;
}

int chunk_items_next(struct chunk_items *it, struct chunk_item *item, struct belay_entry *e) {
    if (it->left == 0) {
        if (it->p != it->end) return corrupt("bytes after a frame's last item");
        return 0;
    }
    struct cur c = { it->p, it->end };
    uint64_t k, m;
    const uint8_t *p = NULL;
    if (c.p >= c.end) return corrupt("a frame ends before its last item");
    const uint8_t tag = *c.p++;
    if (tag > CHUNK_I) return corrupt("an item of no known kind");
    if (cur_varint(&c, &k) == -1 || cur_varint(&c, &m) == -1) return -1;
    if (k > it->name_len || m > sizeof it->name - 1 - k) return corrupt("an item's name out of range");
    if (cur_take(&c, (size_t)m, &p) == -1) return -1;
    memcpy(it->name + k, p, (size_t)m);
    it->name_len = (size_t)(k + m);
    if (it->name_len == 0 || memchr(it->name, '/', it->name_len) != NULL || memchr(it->name, '\0', it->name_len) != NULL)
        return corrupt("an item's name is not one path component");
    item->tag = (enum chunk_tag)tag;
    item->name = it->name;
    item->name_len = it->name_len;
    const uint8_t *body = c.p;
    switch (item->tag) {
    case CHUNK_E:
        if (e == NULL) return corrupt("an entry where none is read");
        memset(e, 0, sizeof *e);
        if (chunk_entry_get(&c, &it->st, e) == -1) return -1;
        break;
    case CHUNK_V:
        if (cur_varint(&c, &m) == -1) return -1;
        if (m > BELAY_MANIFEST_LINE_MAX) return corrupt("a line over the limit");
        if (cur_take(&c, (size_t)m, &body) == -1) return -1;
        break;
    case CHUNK_S:
        if (cur_take(&c, CHUNK_NAME_LEN, &body) == -1) return -1;
        break;
    case CHUNK_I:
        if (cur_varint(&c, &m) == -1) return -1;
        if (cur_take(&c, (size_t)m, &body) == -1) return -1;
        break;
    }
    item->body = body;
    item->body_len = (size_t)(c.p - body);
    it->p = c.p;
    it->left--;
    return 1;
}
