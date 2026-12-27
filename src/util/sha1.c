/*
 *  SHA-1 (FIPS 180-4), for one thing: the name git gives a file's bytes
 *  (test/expect/undo.md UN-K6). Nothing is trusted for having it: what comes
 *  out of git is checked by its sha256.
 */
#include "belay/hash.h"

#include <string.h>

static uint32_t rol(uint32_t x, int n) { return (x << n) | (x >> (32 - n)); }

static void block(uint32_t h[5], const uint8_t *p) {
    uint32_t w[80];
    for (int i = 0; i < 16; i++)
        w[i] = (uint32_t)p[4 * i] << 24 | (uint32_t)p[4 * i + 1] << 16 | (uint32_t)p[4 * i + 2] << 8 | p[4 * i + 3];
    for (int i = 16; i < 80; i++) w[i] = rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
#define ROUND(f, k)                                             \
    do {                                                        \
        const uint32_t t = rol(a, 5) + (f) + e + (k) + w[i];    \
        e = d;                                                  \
        d = c;                                                  \
        c = rol(b, 30);                                         \
        b = a;                                                  \
        a = t;                                                  \
    } while (0)
    int i = 0;
    for (; i < 20; i++) ROUND((b & c) | (~b & d), 0x5a827999u);
    for (; i < 40; i++) ROUND(b ^ c ^ d, 0x6ed9eba1u);
    for (; i < 60; i++) ROUND((b & c) | (b & d) | (c & d), 0x8f1bbcdcu);
    for (; i < 80; i++) ROUND(b ^ c ^ d, 0xca62c1d6u);
#undef ROUND
    h[0] += a;
    h[1] += b;
    h[2] += c;
    h[3] += d;
    h[4] += e;
}

void belay_sha1_init(struct belay_sha1 *c) {
    memset(c, 0, sizeof *c);
    c->state[0] = 0x67452301u;
    c->state[1] = 0xefcdab89u;
    c->state[2] = 0x98badcfeu;
    c->state[3] = 0x10325476u;
    c->state[4] = 0xc3d2e1f0u;
}

void belay_sha1_update(struct belay_sha1 *c, const void *data, size_t len) {
    const uint8_t *p = data;
    c->bitlen += (uint64_t)len * 8;
    if (c->buflen > 0) {
        const size_t k = len < 64 - c->buflen ? len : 64 - c->buflen;
        memcpy(c->buf + c->buflen, p, k);
        c->buflen += k;
        p += k;
        len -= k;
        if (c->buflen < 64) return;
        block(c->state, c->buf);
        c->buflen = 0;
    }
    for (; len >= 64; p += 64, len -= 64) block(c->state, p);
    if (len > 0) memcpy(c->buf, p, len);
    c->buflen = len;
}

void belay_sha1_final(struct belay_sha1 *c, uint8_t out[BELAY_SHA1_DIGEST_LEN]) {
    const uint64_t bits = c->bitlen;
    static const uint8_t pad[64] = { 0x80 };
    uint8_t len[8];
    for (int i = 0; i < 8; i++) len[i] = (uint8_t)(bits >> (56 - 8 * i));
    belay_sha1_update(c, pad, c->buflen < 56 ? 56 - c->buflen : 120 - c->buflen);
    belay_sha1_update(c, len, sizeof len);
    for (int i = 0; i < 5; i++)
        for (int j = 0; j < 4; j++) out[4 * i + j] = (uint8_t)(c->state[i] >> (24 - 8 * j));
}
