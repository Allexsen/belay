/*
 *  SHA-1 (FIPS 180-4), for one thing: the name git gives a file's bytes
 *  (test/expect/undo.md UN-K6). Nothing is trusted for having it: what comes
 *  out of git is checked by its sha256.
 */
#include "belay/hash.h"
#include "util/sha_ways.h"

#include <string.h>

static uint32_t rol(uint32_t x, int n) { return (x << n) | (x >> (32 - n)); }

static void block_plain(uint32_t h[5], const uint8_t *p) {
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

static void blocks_plain(uint32_t h[5], const uint8_t *p, size_t n) {
    for (; n > 0; n--, p += 64) block_plain(h, p);
}

/* The same by the processor's own instructions, as util/sha256.c has it: four rounds a step, twenty steps, the round's
 * function and constant another every five. */
#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
#include <cpuid.h>
#include <immintrin.h>

__attribute__((target("sha,sse4.1,ssse3")))
static void blocks_fast(uint32_t h[5], const uint8_t *p, size_t n) {
    const __m128i be = _mm_set_epi64x(0x0001020304050607LL, 0x08090a0b0c0d0e0fLL);
    __m128i abcd = _mm_shuffle_epi32(_mm_loadu_si128((const __m128i *)(const void *)h), 0x1B);
    __m128i e = _mm_set_epi32((int)h[4], 0, 0, 0);
    for (; n > 0; n--, p += 64) {
        const __m128i was = abcd, was_e = e;
        __m128i m[4], before = abcd;
        for (int i = 0; i < 20; i++) {
            __m128i *const w = &m[i & 3];
            if (i < 4) *w = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(const void *)(p + 16 * i)), be);
            else *w = _mm_sha1msg2_epu32(_mm_xor_si128(_mm_sha1msg1_epu32(*w, m[(i + 1) & 3]), m[(i + 2) & 3]), m[(i + 3) & 3]);
            const __m128i ew = i == 0 ? _mm_add_epi32(e, *w) : _mm_sha1nexte_epu32(before, *w);
            before = abcd;
            abcd = i < 5 ? _mm_sha1rnds4_epu32(abcd, ew, 0) : i < 10 ? _mm_sha1rnds4_epu32(abcd, ew, 1)
                 : i < 15 ? _mm_sha1rnds4_epu32(abcd, ew, 2) : _mm_sha1rnds4_epu32(abcd, ew, 3);
        }
        e = _mm_sha1nexte_epu32(before, was_e);
        abcd = _mm_add_epi32(abcd, was);
    }
    _mm_storeu_si128((__m128i *)(void *)h, _mm_shuffle_epi32(abcd, 0x1B));
    h[4] = (uint32_t)_mm_extract_epi32(e, 3);
}

static bool have_fast(void) { return belay_sha256_has_fast(); }         /* one flag of the processor's for both */
#elif defined(__aarch64__) && (defined(__linux__) || defined(__APPLE__)) && defined(__ARM_NEON)
#include <arm_neon.h>
#ifdef __linux__
#include <sys/auxv.h>
#endif
#ifdef __clang__
#define ARM_SHA1 __attribute__((target("sha2")))
#else
#define ARM_SHA1 __attribute__((target("+crypto")))
#endif

ARM_SHA1 static void blocks_fast(uint32_t h[5], const uint8_t *p, size_t n) {
    static const uint32_t K[4] = { 0x5a827999u, 0x6ed9eba1u, 0x8f1bbcdcu, 0xca62c1d6u };
    uint32x4_t abcd = vld1q_u32(h);
    uint32_t e = h[4];
    for (; n > 0; n--, p += 64) {
        const uint32x4_t was = abcd;
        const uint32_t was_e = e;
        uint32x4_t m[4];
        for (int i = 0; i < 20; i++) {
            uint32x4_t *const w = &m[i & 3];
            if (i < 4) *w = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p + 16 * i)));
            else *w = vsha1su1q_u32(vsha1su0q_u32(*w, m[(i + 1) & 3], m[(i + 2) & 3]), m[(i + 3) & 3]);
            const uint32x4_t kw = vaddq_u32(*w, vdupq_n_u32(K[i / 5]));
            const uint32_t next = vsha1h_u32(vgetq_lane_u32(abcd, 0));
            abcd = i < 5 ? vsha1cq_u32(abcd, e, kw) : i >= 10 && i < 15 ? vsha1mq_u32(abcd, e, kw) : vsha1pq_u32(abcd, e, kw);
            e = next;
        }
        abcd = vaddq_u32(abcd, was);
        e += was_e;
    }
    vst1q_u32(h, abcd);
    h[4] = e;
}

static bool have_fast(void) {
#ifdef __APPLE__
    return true;                                        /* every arm64 Mac has them */
#else
    return (getauxval(AT_HWCAP) & 1u << 5) != 0;        /* HWCAP_SHA1 */
#endif
}
#else
#define blocks_fast blocks_plain
static bool have_fast(void) { return false; }
#endif

bool belay_sha1_plain;
bool belay_sha1_has_fast(void) { return have_fast(); }

static void blocks(struct belay_sha1 *c, const uint8_t *p, size_t n) {
    static int fast;                                    /* 0: not asked yet; the answer is the same for whoever asks */
    if (fast == 0) fast = have_fast() ? 1 : -1;
    if (fast == 1 && !belay_sha1_plain) blocks_fast(c->state, p, n);
    else blocks_plain(c->state, p, n);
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
        blocks(c, c->buf, 1);
        c->buflen = 0;
    }
    if (len >= 64) blocks(c, p, len / 64);
    p += len & ~(size_t)63;
    len &= 63;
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
