#include "watch/gitindex.h"

#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

#include "belay/hash.h"

static uint32_t be32(const uint8_t *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }

/* git's index-format: a header, `count` entries, extensions, and the hash of all that. */
int gitindex_each(const uint8_t *p, size_t n, size_t oid, void (*entry)(void *ctx, const struct gitindex_entry *e), void *ctx) {
    if (n < 12 + oid || memcmp(p, "DIRC", 4) != 0) return -1;
    const uint32_t version = be32(p + 4), count = be32(p + 8);
    if (version < 2 || version > 4) return -1;
    const size_t end = n - oid;
    size_t at = 12;
    static uint8_t path[8192];
    size_t pl = 0;
    for (uint32_t i = 0; i < count; i++) {
        const size_t start = at;
        if (end - at < 40 + oid + 2) return -1;
        const uint8_t *mode = p + at + 24, *name = p + at + 40;
        at += 40 + oid;
        uint8_t flags[4] = { p[at] & 0xf0, 0, 0, 0 };       /* assume-valid, extended, stage; the name's length left out */
        const bool extended = p[at] & 0x40;
        at += 2;
        if (extended) {
            if (version < 3 || end - at < 2) return -1;
            flags[2] = p[at];
            flags[3] = p[at + 1];
            at += 2;
        }
        size_t keep = 0;
        if (version == 4) {             /* the bytes to take off the path before, then what follows it */
            size_t strip = 0;
            uint8_t b;
            if (at >= end) return -1;
            b = p[at++];
            strip = b & 0x7f;
            while (b & 0x80) {
                if (at >= end || strip > sizeof path) return -1;
                b = p[at++];
                strip = ((strip + 1) << 7) | (b & 0x7f);
            }
            if (strip > pl) return -1;
            keep = pl - strip;
        }
        const uint8_t *nul = memchr(p + at, 0, end - at);
        if (nul == NULL) return -1;
        const size_t more = (size_t)(nul - (p + at));
        if (keep + more == 0 || keep + more > sizeof path) return -1;
        memcpy(path + keep, p + at, more);
        pl = keep + more;
        at += more + 1;
        if (version != 4) at = start + ((at - 1 - start + 8) & ~(size_t)7);     /* one to eight zero bytes, to a multiple of 8 */
        if (at > end) return -1;
        const struct gitindex_entry e = { path, pl, mode, name, oid, { flags[0], flags[1], flags[2], flags[3] } };
        entry(ctx, &e);
    }
    while (at < end) {                  /* the extensions: caches, but for `link`, whose entries are in another file */
        if (end - at < 8) return -1;
        if (memcmp(p + at, "link", 4) == 0) return -1;
        const uint32_t len = be32(p + at + 4);
        if (len > end - at - 8) return -1;
        at += 8 + len;
    }
    return 0;
}

static void feed(void *ctx, const struct gitindex_entry *e) {
    struct belay_sha256 *c = ctx;
    const uint8_t len[4] = { (uint8_t)(e->len >> 24), (uint8_t)(e->len >> 16), (uint8_t)(e->len >> 8), (uint8_t)e->len };
    belay_sha256_update(c, len, 4);
    belay_sha256_update(c, e->path, e->len);
    belay_sha256_update(c, e->mode, 4);
    belay_sha256_update(c, e->oid, e->oid_len);
    belay_sha256_update(c, e->flags, 4);
}

static int digest(const uint8_t *p, size_t n, size_t oid, char hex[65]) {
    struct belay_sha256 c;
    uint8_t d[BELAY_SHA256_DIGEST_LEN];
    belay_sha256_init(&c);
    if (gitindex_each(p, n, oid, feed, &c) == -1) return -1;
    belay_sha256_final(&c, d);
    belay_hex_encode(hex, d, sizeof d);
    return 0;
}

int gitindex_digest(const uint8_t *p, size_t n, char hex[65]) {
    return digest(p, n, 20, hex) == 0 ? 0 : digest(p, n, 32, hex);
}
