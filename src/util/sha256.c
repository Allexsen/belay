/*
 *  SHA-256 (FIPS 180-4).
 *
 *  Written from the specification. Public domain / CC0 — no third-party code
 *  is vendored here, so there is no upstream license to carry.
 *
 *  Endian-independent: all word access goes through explicit big-endian
 *  load/store helpers rather than casting the input buffer, so this is correct
 *  on both x86_64 and arm64 (§9.1 tests both). Where the processor has
 *  instructions for it they are used; the tests hold the two to each other.
 */
#include "belay/hash.h"
#include "util/sha_ways.h"

#include <stdbool.h>
#include <string.h>

#define ROR32(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

#define CH(x, y, z)   (((x) & (y)) ^ (~(x) & (z)))
#define MAJ(x, y, z)  (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define BSIG0(x)      (ROR32(x, 2) ^ ROR32(x, 13) ^ ROR32(x, 22))
#define BSIG1(x)      (ROR32(x, 6) ^ ROR32(x, 11) ^ ROR32(x, 25))
#define SSIG0(x)      (ROR32(x, 7) ^ ROR32(x, 18) ^ ((x) >> 3))
#define SSIG1(x)      (ROR32(x, 17) ^ ROR32(x, 19) ^ ((x) >> 10))

static const uint32_t K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
    0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
    0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

static uint32_t load_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
}

static void store_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

/* `n` blocks at p into the state. */
typedef void (*blocks_fn)(uint32_t st[8], const uint8_t *p, size_t n);

static void blocks_plain(uint32_t st[8], const uint8_t *p, size_t n) {
    for (; n > 0; n--, p += 64) {
        uint32_t w[64];

        for (int i = 0; i < 16; i++) w[i] = load_be32(p + i * 4);
        for (int i = 16; i < 64; i++)
            w[i] = SSIG1(w[i - 2]) + w[i - 7] + SSIG0(w[i - 15]) + w[i - 16];

        uint32_t a = st[0], b = st[1], cc = st[2], d = st[3];
        uint32_t e = st[4], f = st[5], g = st[6], h = st[7];

        for (int i = 0; i < 64; i++) {
            uint32_t t1 = h + BSIG1(e) + CH(e, f, g) + K[i] + w[i];
            uint32_t t2 = BSIG0(a) + MAJ(a, b, cc);
            h = g; g = f; f = e;
            e = d + t1;
            d = cc; cc = b; b = a;
            a = t1 + t2;
        }

        st[0] += a; st[1] += b; st[2] += cc; st[3] += d;
        st[4] += e; st[5] += f; st[6] += g; st[7] += h;
    }
}

/*
 *  The same by the processor's own instructions, where it has them, asked
 *  of it once at run time: a binary runs on every processor of its kind.
 *  Four rounds a step; m[] is a ring of the last sixteen message words, the
 *  oldest four replaced by the next.
 */
#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
#include <cpuid.h>
#include <immintrin.h>

__attribute__((target("sha,sse4.1,ssse3")))
static void blocks_fast(uint32_t st[8], const uint8_t *p, size_t n) {
    const __m128i be = _mm_set_epi64x(0x0c0d0e0f08090a0bLL, 0x0405060700010203LL);
    __m128i t = _mm_shuffle_epi32(_mm_loadu_si128((const __m128i *)(const void *)&st[0]), 0xB1);
    __m128i s1 = _mm_shuffle_epi32(_mm_loadu_si128((const __m128i *)(const void *)&st[4]), 0x1B);
    __m128i s0 = _mm_alignr_epi8(t, s1, 8);             /* ABEF */
    s1 = _mm_blend_epi16(s1, t, 0xF0);                  /* CDGH */
    for (; n > 0; n--, p += 64) {
        const __m128i was0 = s0, was1 = s1;
        __m128i m[4];
        for (int i = 0; i < 16; i++) {
            __m128i *const w = &m[i & 3];
            if (i < 4) {
                *w = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(const void *)(p + 16 * i)), be);
            } else {
                const __m128i w2 = m[(i + 2) & 3], w3 = m[(i + 3) & 3];
                *w = _mm_sha256msg2_epu32(_mm_add_epi32(_mm_sha256msg1_epu32(*w, m[(i + 1) & 3]), _mm_alignr_epi8(w3, w2, 4)), w3);
            }
            const __m128i k = _mm_add_epi32(*w, _mm_loadu_si128((const __m128i *)(const void *)&K[4 * i]));
            s1 = _mm_sha256rnds2_epu32(s1, s0, k);
            s0 = _mm_sha256rnds2_epu32(s0, s1, _mm_shuffle_epi32(k, 0x0E));
        }
        s0 = _mm_add_epi32(s0, was0);
        s1 = _mm_add_epi32(s1, was1);
    }
    t = _mm_shuffle_epi32(s0, 0x1B);                    /* FEBA */
    s1 = _mm_shuffle_epi32(s1, 0xB1);                   /* DCHG */
    _mm_storeu_si128((__m128i *)(void *)&st[0], _mm_blend_epi16(t, s1, 0xF0));
    _mm_storeu_si128((__m128i *)(void *)&st[4], _mm_alignr_epi8(s1, t, 8));
}

static bool have_fast(void) {
    unsigned a, b, c, d;
    if (!__get_cpuid(1, &a, &b, &c, &d) || !(c & 1u << 9) || !(c & 1u << 19)) return false;       /* SSSE3, SSE4.1 */
    return __get_cpuid_count(7, 0, &a, &b, &c, &d) && (b & 1u << 29) != 0;                          /* SHA */
}
#elif defined(__aarch64__) && (defined(__linux__) || defined(__APPLE__)) && defined(__ARM_NEON)
#include <arm_neon.h>
#ifdef __linux__
#include <sys/auxv.h>
#endif
#ifdef __clang__
#define ARM_SHA2 __attribute__((target("sha2")))
#else
#define ARM_SHA2 __attribute__((target("+crypto")))
#endif

ARM_SHA2 static void blocks_fast(uint32_t st[8], const uint8_t *p, size_t n) {
    uint32x4_t s0 = vld1q_u32(&st[0]), s1 = vld1q_u32(&st[4]);
    for (; n > 0; n--, p += 64) {
        const uint32x4_t was0 = s0, was1 = s1;
        uint32x4_t m[4];
        for (int i = 0; i < 16; i++) {
            uint32x4_t *const w = &m[i & 3];
            if (i < 4) *w = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p + 16 * i)));
            else *w = vsha256su1q_u32(vsha256su0q_u32(*w, m[(i + 1) & 3]), m[(i + 2) & 3], m[(i + 3) & 3]);
            const uint32x4_t k = vaddq_u32(*w, vld1q_u32(&K[4 * i])), abcd = s0;
            s0 = vsha256hq_u32(s0, s1, k);
            s1 = vsha256h2q_u32(s1, abcd, k);
        }
        s0 = vaddq_u32(s0, was0);
        s1 = vaddq_u32(s1, was1);
    }
    vst1q_u32(&st[0], s0);
    vst1q_u32(&st[4], s1);
}

static bool have_fast(void) {
#ifdef __APPLE__
    return true;                                        /* every arm64 Mac has them */
#else
    return (getauxval(AT_HWCAP) & 1u << 6) != 0;        /* HWCAP_SHA2 */
#endif
}
#else
#define blocks_fast blocks_plain
static bool have_fast(void) { return false; }
#endif

bool belay_sha256_plain;
bool belay_sha256_has_fast(void) { return have_fast(); }

static void blocks(struct belay_sha256 *c, const uint8_t *p, size_t n) {
    static int fast;                                    /* 0: not asked yet; the answer is the same for whoever asks */
    if (fast == 0) fast = have_fast() ? 1 : -1;
    const blocks_fn fn = fast == 1 && !belay_sha256_plain ? blocks_fast : blocks_plain;
    fn(c->state, p, n);
}

void belay_sha256_init(struct belay_sha256 *c) {
    c->state[0] = 0x6a09e667; c->state[1] = 0xbb67ae85;
    c->state[2] = 0x3c6ef372; c->state[3] = 0xa54ff53a;
    c->state[4] = 0x510e527f; c->state[5] = 0x9b05688c;
    c->state[6] = 0x1f83d9ab; c->state[7] = 0x5be0cd19;
    c->bitlen = 0;
    c->buflen = 0;
}

void belay_sha256_update(struct belay_sha256 *c, const void *data, size_t len) {
    const uint8_t *p = data;

    /* bitlen counts the message, not the buffer: it must advance even for
     * bytes that only land in buf and are processed by a later call. */
    c->bitlen += (uint64_t)len * 8;

    if (c->buflen > 0) {
        size_t need = 64 - c->buflen;
        size_t take = len < need ? len : need;
        memcpy(c->buf + c->buflen, p, take);
        c->buflen += take;
        p += take;
        len -= take;
        if (c->buflen == 64) {
            blocks(c, c->buf, 1);
            c->buflen = 0;
        }
    }

    if (len >= 64) {
        blocks(c, p, len / 64);
        p += len / 64 * 64;
        len %= 64;
    }

    if (len > 0) {
        memcpy(c->buf, p, len);
        c->buflen = len;
    }
}

void belay_sha256_final(struct belay_sha256 *c, uint8_t out[BELAY_SHA256_DIGEST_LEN]) {
    const uint64_t bits = c->bitlen;

    /* Pad: 0x80, then zeros, then the 64-bit big-endian bit count. If the
     * length field does not fit in this block, one extra block is emitted --
     * that is the 55/56/57-byte boundary the tests exercise. */
    c->buf[c->buflen++] = 0x80;
    if (c->buflen > 56) {
        memset(c->buf + c->buflen, 0, 64 - c->buflen);
        blocks(c, c->buf, 1);
        c->buflen = 0;
    }
    memset(c->buf + c->buflen, 0, 56 - c->buflen);

    store_be32(c->buf + 56, (uint32_t)(bits >> 32));
    store_be32(c->buf + 60, (uint32_t)bits);
    blocks(c, c->buf, 1);

    for (int i = 0; i < 8; i++) store_be32(out + i * 4, c->state[i]);
}

void belay_hex_encode(char *out, const uint8_t *digest, size_t digest_len) {
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < digest_len; i++) {
        out[i * 2]     = hex[digest[i] >> 4];
        out[i * 2 + 1] = hex[digest[i] & 0x0f];
    }
    out[digest_len * 2] = '\0';
}
