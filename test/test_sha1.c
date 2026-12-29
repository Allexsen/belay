/*
 *  SHA-1 tests: FIPS 180-4's examples, and every way the padding can fall.
 *  It is only git's name for a file's bytes (test/expect/undo.md UN-K6).
 */
#include "belay_test.h"
#include "belay/hash.h"
#include "util/sha_ways.h"

#include <stdlib.h>
#include <string.h>

/* In pieces of `piece` bytes. */
static const char *sha1_hex(const void *data, size_t len, size_t piece) {
    static char hex[2 * BELAY_SHA1_DIGEST_LEN + 1];
    uint8_t d[BELAY_SHA1_DIGEST_LEN];
    struct belay_sha1 c;
    belay_sha1_init(&c);
    for (size_t at = 0; at < len; at += piece) belay_sha1_update(&c, (const uint8_t *)data + at, len - at < piece ? len - at : piece);
    belay_sha1_final(&c, d);
    belay_hex_encode(hex, d, sizeof d);
    return hex;
}

TEST(the_standards_examples) {
    ASSERT_EQ_STR("a9993e364706816aba3e25717850c26c9cd0d89d", sha1_hex("abc", 3, 3));
    ASSERT_EQ_STR("84983e441c3bd26ebaae4aa1f95129e5e54670f1",
                  sha1_hex("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 56, 56));
    char *a = malloc(1000000);
    REQUIRE(a != NULL);
    memset(a, 'a', 1000000);
    ASSERT_EQ_STR("34aa973cd4c4daa4f61eeb2bdbad27316534016f", sha1_hex(a, 1000000, 65536));
    free(a);
}

/* Expected values from Python's hashlib. */
TEST(every_padding_and_any_pieces) {
    static const struct { size_t n; const char *hex; } WANT[] = {
        { 0, "da39a3ee5e6b4b0d3255bfef95601890afd80709" },
        { 1, "9842926af7ca0a8cca12604f945414f07b01e13d" },
        { 55, "ddf57317ef34bfee3b6df83d359098930eb278bc" },
        { 56, "a0d492bb0fc889d0eca3bc137066ab6f4f74f369" },
        { 57, "11a02dcf95859677a62e75024067c22b165d890f" },
        { 63, "c55856749bef509bdfe6bfebfc7bf4e793e82132" },
        { 64, "bede92be29c3874e1b54ddc77988d606fc857a8e" },
        { 65, "b05a80522b053d6dc7e0a517d0e70212c7dad11f" },
        { 119, "504e27376a6e0f0dba8295b85cb25dc4dfa17d23" },
        { 120, "82134b02fb3f702491be9bed581eeab59334acb2" },
        { 127, "34d5e582029e9b9b85b2febe31da3db7cdabaaea" },
        { 128, "a09133e6730ffe899efb70204cb5646cd5dc24ee" },
        { 1000, "4231a8a50a10fa9758db8ec71fdef855b751048a" },
    };
    uint8_t data[1000];
    for (size_t i = 0; i < sizeof data; i++) data[i] = (uint8_t)(i * 7 + 3);
    for (size_t k = 0; k < sizeof WANT / sizeof WANT[0]; k++)
        for (size_t piece = 1; piece <= 130; piece += 3) ASSERT_EQ_STR(WANT[k].hex, sha1_hex(data, WANT[k].n, piece));
}

TEST(both_ways_known_answers_plain) {
    belay_test_the_standards_examples();
    belay_test_every_padding_and_any_pieces();
}

/* Every length around the block's, at every alignment, both ways; and long ones, in pieces. */
TEST(the_processors_instructions_give_the_same) {
    if (!belay_sha1_has_fast()) SKIP("this processor has no instructions for SHA-1");
    static uint8_t buf[70000];
    unsigned seed = 11;
    for (size_t i = 0; i < sizeof buf; i++) { seed = seed * 1103515245u + 12345u; buf[i] = (uint8_t)(seed >> 16); }
    for (size_t k = 0; k < 1200; k++) {
        const size_t off = k % 17, len = k < 1000 ? k % 331 : (k * 7919) % (sizeof buf - 17), cut = len ? (k * 31) % len : 0;
        uint8_t d[2][BELAY_SHA1_DIGEST_LEN];
        for (int way = 0; way < 2; way++) {
            struct belay_sha1 c;
            belay_sha1_plain = way == 1;
            belay_sha1_init(&c);
            belay_sha1_update(&c, buf + off, cut);
            belay_sha1_update(&c, buf + off + cut, len - cut);
            belay_sha1_final(&c, d[way]);
        }
        belay_sha1_plain = false;
        if (memcmp(d[0], d[1], sizeof d[0]) != 0) { BELAY_FAIL("%zu bytes at %zu differ", len, off); k = 1200; }
    }
}

int main(void) {
    RUN(the_standards_examples);
    RUN(every_padding_and_any_pieces);
    belay_sha1_plain = true;                    /* the known answers once more, the other way */
    printf("the plain way:\n");
    RUN(both_ways_known_answers_plain);
    belay_sha1_plain = false;
    RUN(the_processors_instructions_give_the_same);
    return belay_test_report();
}
