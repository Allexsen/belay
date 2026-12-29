/*
 *  Packed copies (test/expect/store-packs.md): the pack file and its reader
 *  (PK-4, PK-5), what a capture puts in one (PK-2, PK-3), how it is written
 *  (PK-6), that no output tells (PK-1), and prune (PK-7 to PK-9, PK-11). The
 *  scope and the state are throwaway directories under /tmp.
 */
#define _GNU_SOURCE
#include "belay_test.h"
#include "copies.h"
#include "belay/error.h"
#include "belay/interp.h"
#include "belay/manifest.h"
#include "capture/capture.h"
#include "capture/store_internal.h"
#include "cli/chunk_file.h"
#include "cli/cli.h"
#include "cli/packsweep.h"
#include "cli/state.h"
#include "watch/undo_apply.h"
#include "vendor/miniz/miniz.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <sys/wait.h>

static char g_dir[256], g_scope[400], g_state[400], g_copies[400];
static char *g_out, *g_err;
static size_t g_out_n;

static int belay(const char *a0, ...) {
    char *argv[32] = { "belay", (char *)a0 };
    int argc = 2;
    va_list ap;
    va_start(ap, a0);
    const char *a;
    while (argc < 31 && (a = va_arg(ap, const char *)) != NULL) argv[argc++] = (char *)a;
    va_end(ap);
    free(g_out);
    free(g_err);
    g_out = g_err = NULL;
    size_t en;
    FILE *out = open_memstream(&g_out, &g_out_n), *err = open_memstream(&g_err, &en);
    const int rc = cli_main(argc, argv, out, err);
    fclose(out);
    fclose(err);
    return rc;
}

static int sh(const char *fmt, ...) {
    char cmd[4096];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(cmd, sizeof cmd, fmt, ap);
    va_end(ap);
    return system(cmd);
}

/* A number a command prints, run in the scope's state directory. */
static int num(const char *fmt, ...) {
    char body[2048], cmd[2600];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(body, sizeof body, fmt, ap);
    va_end(ap);
    snprintf(cmd, sizeof cmd, "cd '%s'/scopes/* && { %s; }", g_state, body);
    int n = -1;
    FILE *p = popen(cmd, "r");
    if (p == NULL) return -1;
    if (fscanf(p, "%d", &n) != 1) n = -1;
    pclose(p);
    return n;
}
#define PACKS() num("ls store/pack 2>/dev/null | wc -l")
#define FILES() num("find store -type f -path 'store/[0-9a-f][0-9a-f]/*' | wc -l")
#define TEMPS() num("find store -name '.tmp-*' | wc -l")

/* How many copies packs hold. */
static int packed(void) { return copies_out(g_state, g_copies); }

static void fresh(void) {
    sh("rm -rf '%s' '%s' '%s'; mkdir -p '%s' '%s' && chmod 700 '%s'", g_scope, g_state, g_copies, g_scope, g_state, g_state);
}
/* Files `from` to `to` of a directory, each its own text of a few hundred bytes. */
static void files(const char *dir, int from, int to) {
    sh("mkdir -p '%s/%s' && cd '%s/%s' && awk -v a=%d -v b=%d 'BEGIN { for (i = a; i <= b; i++) { f = sprintf(\"f%%04d\", i); "
       "for (k = 0; k < 20; k++) print \"line\", k, \"of file\", i, \"of %s\" > f; close(f) } }'", g_scope, dir, g_scope, dir, from, to, dir);
}

static void sha_of(const void *p, size_t n, uint8_t d[32]) {
    struct belay_sha256 c;
    belay_sha256_init(&c);
    belay_sha256_update(&c, p, n);
    belay_sha256_final(&c, d);
}

static uint32_t le32(const uint8_t *b) { return (uint32_t)b[0] | (uint32_t)b[1] << 8 | (uint32_t)b[2] << 16 | (uint32_t)b[3] << 24; }
static uint64_t le64(const uint8_t *b) { return le32(b) | (uint64_t)le32(b + 4) << 32; }

/* ---- the file --------------------------------------------------------------- */

static char g_store[300];
static int store_fd(void) {
    snprintf(g_store, sizeof g_store, "%s/unit", g_dir);
    sh("rm -rf '%s'; mkdir -m 700 '%s'", g_store, g_store);
    return open(g_store, O_RDONLY | O_DIRECTORY);
}

/* The bytes of copy i: length and texture vary, 1 and 65,536 bytes and what does not compress among them. */
static unsigned char g_copy[PACK_COPY_MAX];
static size_t copy_bytes(int i) {
    const size_t len = i == 3 ? 1 : i % 40 == 7 ? PACK_COPY_MAX : (size_t)(i * 7919) % 9000 + 1;
    uint32_t x = (uint32_t)i * 2654435761u + 1;
    for (size_t k = 0; k < len; k++) {
        x ^= x << 13; x ^= x >> 17; x ^= x << 5;
        g_copy[k] = (unsigned char)(i % 5 == 2 ? x : (unsigned char)"belay \n"[x % 7]);
    }
    if (len >= 4) memcpy(g_copy, &i, 4);
    return len;
}

/* A pack of copies 0 to n-1 in the store `fd`; its name. */
static bool make_pack(int fd, int from, int n, char name[65]) {
    struct pack_writer *w = pack_begin(fd);
    bool ok = w != NULL;
    for (int i = from; ok && i < from + n; i++) {
        uint8_t d[32];
        const size_t len = copy_bytes(i);
        sha_of(g_copy, len, d);
        ok = pack_add(w, d, g_copy, len) == 0 && pack_add(w, d, g_copy, len) == 0 && pack_holds(w, d);
    }
    if (!ok) { pack_abort(w); return false; }
    return pack_finish(w, name) == 0;
}

static uint8_t *slurp(const char *path, size_t *n) {
    FILE *f = fopen(path, "r");
    if (f == NULL) return NULL;
    fseek(f, 0, SEEK_END);
    *n = (size_t)ftell(f);
    rewind(f);
    uint8_t *b = malloc(*n + 1);
    if (fread(b, 1, *n, f) != *n) *n = 0;
    fclose(f);
    return b;
}

/* PK-4, read here from the page's words and not through pack.c: header, blocks, tables, name. */
static void layout_holds(const char *path, const char *name, int copies) {
    size_t n = 0;
    uint8_t *b = slurp(path, &n), d[32];
    char hex[65];
    REQUIRE(b != NULL && n >= 32);
    ASSERT_TRUE(memcmp(b, "BLYP\1\0\0\0", 8) == 0 && memcmp(b + 24, "\0\0\0\0\0\0\0\0", 8) == 0);
    const uint32_t nb = le32(b + 8), nc = le32(b + 12);
    const uint64_t at = le64(b + 16);
    ASSERT_EQ_INT(copies, (int)nc);
    ASSERT_TRUE(at + 16ull * nb + 44ull * nc == n);
    uint8_t *tables = malloc(32 + n - at);
    memcpy(tables, b, 32);
    memcpy(tables + 32, b + at, n - at);
    sha_of(tables, 32 + n - at, d);
    belay_hex_encode(hex, d, 32);
    ASSERT_EQ_STR(name, hex);
    free(tables);
    const uint8_t *blocks = b + at, *c = blocks + 16ull * nb;
    uint64_t next = 32, whole = 0, sum = 0;
    uint8_t **raw = calloc(nb, sizeof *raw);
    for (uint32_t i = 0; i < nb; i++) {
        const uint8_t *r = blocks + 16ull * i;
        const uint32_t zlen = le32(r + 8), len = le32(r + 12);
        size_t got = 0;
        ASSERT_TRUE(le64(r) == next && len <= 131072 && (i + 1 == nb || len >= 65536));
        raw[i] = tinfl_decompress_mem_to_heap(b + le64(r), zlen, &got, 0);
        ASSERT_TRUE(raw[i] != NULL && got == len);
        next += zlen;
        whole += len;
    }
    ASSERT_TRUE(next == at);
    for (uint32_t i = 0; i < nc; i++, c += 44) {
        const uint32_t blk = le32(c + 32), off = le32(c + 36), len = le32(c + 40);
        if (i > 0) ASSERT_TRUE(memcmp(c - 44, c, 32) < 0);
        ASSERT_TRUE(blk < nb && len > 0 && len <= 65536 && off + len <= le32(blocks + 16ull * blk + 12));
        sha_of(raw[blk] + off, len, d);
        ASSERT_TRUE(memcmp(d, c, 32) == 0);
        sum += len;
    }
    ASSERT_TRUE(sum == whole);          /* every byte is a copy's */
    for (uint32_t i = 0; i < nb; i++) free(raw[i]);
    free(raw);
    free(b);
}

TEST(a_pack_is_laid_out_as_the_page_says_and_reads_back) {
    const int fd = store_fd();
    char name[65], path[500];
    ASSERT_TRUE(make_pack(fd, 0, 200, name));
    snprintf(path, sizeof path, "%s/pack/%s", g_store, name);
    layout_holds(path, name, 200);
    struct packs *p = packs_open(fd);
    REQUIRE(p != NULL && packs_count(p) == 1);
    for (int i = 199; i >= 0; i--) {
        uint8_t d[32];
        uint64_t says = 0;
        const unsigned char *b = NULL;
        size_t len = 0;
        const size_t n = copy_bytes(i);
        sha_of(g_copy, n, d);
        ASSERT_TRUE(packs_find(p, d, &says) && says == n && packs_have(p, d, n) && !packs_have(p, d, n + 1));
        ASSERT_TRUE(packs_read(p, d, &b, &len) == 1 && len == n && memcmp(b, g_copy, n) == 0);
        d[5] ^= 1;
        ASSERT_TRUE(!packs_find(p, d, &says) && !packs_have(p, d, n) && packs_read(p, d, &b, &len) == 0);
    }
    packs_close(p);
    /* the same copies laid out the same: the same name */
    char again[65];
    ASSERT_TRUE(make_pack(fd, 0, 200, again));
    ASSERT_EQ_STR(name, again);
    /* what does not go into one */
    struct pack_writer *w = pack_begin(fd);
    uint8_t d[32] = { 0 };
    ASSERT_EQ_INT(-1, pack_add(w, d, g_copy, 0));
    ASSERT_EQ_INT(-1, pack_add(w, d, g_copy, PACK_COPY_MAX + 1));
    /* and one without a copy is none */
    ASSERT_EQ_INT(0, pack_finish(w, again));
    ASSERT_EQ_STR("", again);
    ASSERT_EQ_INT(0, sh("[ $(ls '%s/pack' | wc -l) -eq 1 ] && [ -z \"$(find '%s' -name '.tmp-*')\" ]", g_store, g_store));
    close(fd);
}

/* A diff goes back and forth between blocks: each of the last PACK_KEEP is inflated once. */
static bool whole_copy(struct packs *p, int i) {
    const unsigned char *b;
    size_t len;
    uint8_t d[32];
    memset(g_copy, 'x', sizeof g_copy);
    memcpy(g_copy, &i, sizeof i);
    sha_of(g_copy, sizeof g_copy, d);
    return packs_read(p, d, &b, &len) == 1 && len == sizeof g_copy && memcmp(b, g_copy, len) == 0;
}
TEST(a_block_read_again_is_not_inflated_again) {
    enum { N = (int)PACK_KEEP + 8 };
    const int fd = store_fd();
    for (int from = 0; from < N; from += N / 2) {       /* in two packs, a block to each copy */
        struct pack_writer *w = pack_begin(fd);
        char name[65];
        REQUIRE(w != NULL);
        for (int i = from; i < from + N / 2; i++) {
            uint8_t d[32];
            memset(g_copy, 'x', sizeof g_copy);
            memcpy(g_copy, &i, sizeof i);
            sha_of(g_copy, sizeof g_copy, d);
            ASSERT_EQ_INT(0, pack_add(w, d, g_copy, sizeof g_copy));
        }
        REQUIRE(pack_finish(w, name) == 0);
    }
    struct packs *p = packs_open(fd);
    REQUIRE(p != NULL);
    unsigned long was = pack_inflated;
    for (int round = 0; round < 3; round++)
        for (int i = 0; i < (int)PACK_KEEP; i++) ASSERT_TRUE(whole_copy(p, i));
    ASSERT_EQ_INT((int)PACK_KEEP, (int)(pack_inflated - was));
    /* the one not read the longest makes room */
    was = pack_inflated;
    ASSERT_TRUE(whole_copy(p, 0) && whole_copy(p, N - 1) && whole_copy(p, 0));
    ASSERT_EQ_INT(1, (int)(pack_inflated - was));
    ASSERT_TRUE(whole_copy(p, 1));
    ASSERT_EQ_INT(2, (int)(pack_inflated - was));
    /* listed again, nothing of the packs before is taken for theirs */
    char name[65];
    ASSERT_TRUE(make_pack(fd, 0, 3, name));
    ASSERT_TRUE(packs_again(p));
    was = pack_inflated;
    for (int i = 0; i < 4; i++) ASSERT_TRUE(whole_copy(p, i));
    ASSERT_EQ_INT(4, (int)(pack_inflated - was));
    packs_close(p);
    close(fd);
}

TEST(a_pack_is_full_at_65536_copies) {
    const int fd = store_fd();
    struct pack_writer *w = pack_begin(fd);
    REQUIRE(w != NULL);
    for (uint32_t i = 0; i < PACK_COPIES_MAX; i++) {
        uint8_t d[32];
        if (pack_full(w, 1)) BELAY_FAIL("full at %u copies", i);
        if (!pack_full(w, PACK_COPIES_MAX - i + 1)) BELAY_FAIL("room for one too many at %u", i);
        sha_of(&i, sizeof i, d);
        if (pack_add(w, d, &i, sizeof i) != 0) BELAY_FAIL("copy %u: %s", i, belay_err_msg());
    }
    ASSERT_TRUE(pack_full(w, 1));
    char name[65], path[500];
    ASSERT_EQ_INT(0, pack_finish(w, name));
    snprintf(path, sizeof path, "%s/pack/%s", g_store, name);
    layout_holds(path, name, (int)PACK_COPIES_MAX);
    close(fd);
}

/* PK-5: whatever is wrong with a pack, a read gives a copy's own bytes or none. */
static int g_read, g_refused, g_gone;
static void every_copy_right_or_none(int fd, int n) {
    static unsigned char buf[PACK_COPY_MAX];
    struct packs *p = packs_open(fd);
    REQUIRE(p != NULL);
    for (int i = 0; i < n; i++) {
        uint8_t d[32];
        const unsigned char *b = NULL;
        size_t len = 0;
        const size_t size = copy_bytes(i);
        sha_of(g_copy, size, d);
        const int got = packs_read(p, d, &b, &len);
        if (got == 1 && (len != size || memcmp(b, g_copy, size) != 0)) BELAY_FAIL("copy %d: other bytes", i);
        if (got == 1) g_read++;
        else if (got == 0) g_gone++;
        else g_refused++;
    }
    for (size_t k = 0; packs_count(p) > 0 && k < packs_copies(p, 0); k++) (void)packs_read_at(p, 0, k, buf);
    packs_close(p);
}
TEST(a_damaged_pack_gives_a_copys_own_bytes_or_none) {
    const int fd = store_fd();
    char name[65], path[500];
    ASSERT_TRUE(make_pack(fd, 0, 9, name));
    snprintf(path, sizeof path, "%s/pack/%s", g_store, name);
    size_t n = 0;
    uint8_t *b = slurp(path, &n);
    REQUIRE(b != NULL);
    const size_t tables = (size_t)le64(b + 16);
    g_read = g_refused = g_gone = 0;
    /* every byte of the header and the tables, each way it can be off by a bit; some of the blocks' */
    for (size_t at = 0; at < n; at = at < 32 || at >= tables ? at + 1 : at + 1 + tables / 60 < tables ? at + 1 + tables / 60 : tables) {
        for (int bit = 0; bit < 8; bit += at < 32 || at >= tables ? 1 : 5) {
            const uint8_t was = b[at];
            b[at] ^= (uint8_t)(1u << bit);
            FILE *f = fopen(path, "w");
            fwrite(b, 1, n, f);
            fclose(f);
            b[at] = was;
            every_copy_right_or_none(fd, 9);
        }
    }
    ASSERT_TRUE(g_read > 0 && g_refused > 0 && g_gone > 0);
    /* cut short, and with more after it: not a pack */
    for (size_t len = 0; len <= n + 1; len += len < 40 || len > tables ? 1 : 97) {
        if (len == n) continue;
        FILE *f = fopen(path, "w");
        fwrite(b, 1, len < n ? len : n, f);
        if (len > n) fputc(0, f);
        fclose(f);
        struct packs *p = packs_open(fd);
        ASSERT_TRUE(p != NULL && packs_count(p) == 0);
        packs_close(p);
    }
    /* not a regular file */
    sh("rm '%s' && mkfifo '%s' && ln -s /etc/passwd '%s/pack/%064d' && mkdir '%s/pack/%063d1'", path, path, g_store, 0, g_store, 0);
    struct packs *p = packs_open(fd);
    ASSERT_TRUE(p != NULL && packs_count(p) == 0 && packs_unread(p) == 0);
    packs_close(p);
    free(b);
    close(fd);
}

/* PK-5: a block that inflates past 131,072 bytes is not inflated, whatever the tables say of it. */
TEST(a_block_over_its_limit_is_not_inflated) {
    const int fd = store_fd();
    unsigned char *zeros = calloc(1, 1 << 20);
    size_t zn = 0;
    void *z = tdefl_compress_mem_to_heap(zeros, 1 << 20, &zn, (int)tdefl_create_comp_flags_from_zip_params(1, -15, 0));
    REQUIRE(z != NULL);
    uint8_t h[32] = "BLYP\1", t[16 + 44] = { 0 }, d[32];
    const uint64_t at = 32 + zn;
    h[8] = h[12] = 1;
    for (int i = 0; i < 8; i++) h[16 + i] = (uint8_t)(at >> (8 * i));
    t[0] = 32;
    for (int i = 0; i < 4; i++) t[8 + i] = (uint8_t)(zn >> (8 * i));
    t[14] = 0x10;                                   /* 1 MiB */
    sha_of(zeros, 100, d);
    memcpy(t + 16, d, 32);
    t[16 + 40] = 100;
    char path[500];
    snprintf(path, sizeof path, "mkdir '%s/pack'", g_store);
    sh("%s", path);
    snprintf(path, sizeof path, "%s/pack/%064d", g_store, 1);
    FILE *f = fopen(path, "w");
    REQUIRE(f != NULL);
    fwrite(h, 1, 32, f);
    fwrite(z, 1, zn, f);
    fwrite(t, 1, sizeof t, f);
    fclose(f);
    struct packs *p = packs_open(fd);
    uint64_t len = 0;
    ASSERT_TRUE(p != NULL && packs_count(p) == 1 && packs_find(p, d, &len) && len == 100);
    const unsigned char *b = NULL;
    size_t got = 0;
    ASSERT_EQ_INT(-1, packs_read(p, d, &b, &got));
    packs_close(p);
    free(zeros);
    mz_free(z);
    close(fd);
}

/* PK-5: a copy two packs list, one of them with a wrong length or a wrong place: it is the other's, whole, to every
 * reader, and the store has it. Which of the two is asked first is the disk's order, so each is damaged in turn. */
TEST(a_copy_wrong_in_one_pack_is_read_whole_from_another) {
    const int fd = store_fd();
    char name[2][65], hex[65];
    uint8_t d[32];
    ASSERT_TRUE(make_pack(fd, 10, 3, name[0]) && make_pack(fd, 10, 4, name[1]));
    const size_t n = copy_bytes(11);                /* in both */
    sha_of(g_copy, n, d);
    belay_hex_encode(hex, d, 32);
    /* the store as a state's, for undo's reader */
    char dir[400];
    snprintf(dir, sizeof dir, "%s/ustate", g_dir);
    sh("rm -rf '%s'; mkdir '%s' && mv '%s' '%s/store'", dir, dir, g_store, dir);
    struct state st = { .dir_fd = open(dir, O_RDONLY | O_DIRECTORY) };
    snprintf(st.dir, sizeof st.dir, "%s", dir);
    static const struct { int at; uint32_t add; } WRONG[] = {   /* the length: one more, one less, over the limit; the offset */
        { 40, 1 }, { 40, 0xffffffffu }, { 40, 70000 }, { 36, 0x80000000u } };
    for (int i = 0; i < 2; i++) {
        char path[600];
        size_t size = 0;
        snprintf(path, sizeof path, "%s/store/pack/%s", dir, name[i]);
        uint8_t *b = slurp(path, &size);
        REQUIRE(b != NULL);
        size_t at = (size_t)le64(b + 16) + 16ull * le32(b + 8);
        while (at < size && memcmp(b + at, d, 32) != 0) at += 44;
        REQUIRE(at < size);
        for (int k = 0; k < 4; k++) {
            uint8_t *field = b + at + WRONG[k].at, was[4];
            memcpy(was, field, 4);
            const uint32_t v = le32(was) + WRONG[k].add;
            for (int x = 0; x < 4; x++) field[x] = (uint8_t)(v >> (8 * x));
            FILE *f = fopen(path, "w");
            REQUIRE(f != NULL);
            fwrite(b, 1, size, f);
            fclose(f);
            memcpy(field, was, 4);

            struct belay_content *c = NULL;
            unsigned char *got = NULL;
            size_t len = 0;
            char store[500];
            snprintf(store, sizeof store, "%s/store", dir);
            ASSERT_EQ_INT(0, belay_content_open(store, &c));
            if (belay_content_get(c, hex, 1 << 20, &got, &len) != 0) BELAY_FAIL("pack %d, damage %d: %s", i, k, belay_err_msg());
            if (len != n || memcmp(got, g_copy, n) != 0) BELAY_FAIL("pack %d, damage %d: %zu bytes of %zu", i, k, len, n);
            free(got);
            belay_content_close(c);

            ucopy_done();
            static unsigned char back[PACK_COPY_MAX];
            const int u = ucopy_open(&st, hex, n);
            if (u < 0) BELAY_FAIL("pack %d, damage %d: undo has no copy (%d)", i, k, u);
            ASSERT_TRUE(read(u, back, sizeof back) == (ssize_t)n && memcmp(back, g_copy, n) == 0);
            close(u);
            ucopy_done();

            struct belay_store *s = NULL;
            ASSERT_TRUE(belay_store_open(store, &s) == 0 && store_pack(s) == 0);
            ASSERT_TRUE(store_has(s, hex, n));
            for (int held = 0; held < 2; held++) {              /* not copied again */
                struct belay_store_tx tx;
                store_loose_first = held ? 0 : 64;
                ASSERT_TRUE(belay_store_begin(s, &tx) == 0 && belay_store_write(&tx, g_copy, n) == 0 && belay_store_commit(&tx, hex) == 0);
                store_loose_first = 64;
            }
            ASSERT_EQ_INT(0, belay_store_sync(s));
            belay_store_close(s);
            ASSERT_EQ_INT(0, sh("[ $(ls '%s/pack' | wc -l) -eq 2 ] && [ $(ls '%s' | wc -l) -eq 1 ]", store, store));
        }
        FILE *f = fopen(path, "w");
        fwrite(b, 1, size, f);
        fclose(f);
        free(b);
    }
    close(st.dir_fd);
    close(fd);
}

/* PK-6 */
static char g_steps[4096];
static const char *g_fail_step;
static int g_fail_at;
static bool note_step(const char *step) {
    if (strlen(g_steps) + strlen(step) + 2 < sizeof g_steps) strcat(strcat(g_steps, step), " ");
    return !(g_fail_step != NULL && strcmp(step, g_fail_step) == 0 && --g_fail_at < 0);
}
TEST(a_pack_is_on_the_disk_before_it_has_its_name) {
    const int fd = store_fd();
    char name[65];
    g_steps[0] = '\0';
    g_fail_step = NULL;
    pack_step_hook = note_step;
    ASSERT_TRUE(make_pack(fd, 0, 3, name));
    ASSERT_EQ_STR("write write write write sync name syncdir ", g_steps);     /* a block, two tables, the header */
    static const char *const EACH[] = { "write", "write", "write", "write", "sync", "name" };
    for (int i = 0; i < 6; i++) {
        g_fail_step = EACH[i];
        g_fail_at = i < 4 ? i : 0;
        sh("rm -rf '%s'/pack", g_store);
        ASSERT_TRUE(!make_pack(fd, 0, 3, name));
        ASSERT_EQ_INT(0, sh("[ -z \"$(ls -A '%s/pack' 2>/dev/null)\" ] && [ -z \"$(find '%s' -name '.tmp-*')\" ]", g_store, g_store));
    }
    pack_step_hook = NULL;
    close(fd);
}

/* PK-6: what is synced, and when: the pack's own bytes while it has no name, then pack/ and the store directory. */
static struct { ino_t ino; int packs; } g_synced[64];
static int g_nsynced;
static int note_fsync(int fd) {
    struct stat st;
    if (fstat(fd, &st) == 0 && g_nsynced < 64) {
        g_synced[g_nsynced].ino = st.st_ino;
        FILE *p = NULL;
        char cmd[400];
        snprintf(cmd, sizeof cmd, "ls '%s/pack' 2>/dev/null | wc -l", g_store);
        if ((p = popen(cmd, "r")) == NULL || fscanf(p, "%d", &g_synced[g_nsynced].packs) != 1) g_synced[g_nsynced].packs = -1;
        if (p != NULL) pclose(p);
        g_nsynced++;
    }
    return fsync(fd);
}
static ino_t inode(const char *rel) {
    char path[600];
    struct stat st;
    snprintf(path, sizeof path, "%s/%s", g_store, rel);
    return stat(path, &st) == 0 ? st.st_ino : 0;
}
TEST(a_pack_is_synced_and_so_is_every_name_on_its_way) {
    const int fd = store_fd();
    char name[65], rel[80];
    g_nsynced = 0;
    pack_fsync = note_fsync;
    const bool ok = make_pack(fd, 0, 3, name);
    pack_fsync = fsync;
    ASSERT_TRUE(ok);
    snprintf(rel, sizeof rel, "pack/%s", name);
    ASSERT_EQ_INT(3, g_nsynced);
    ASSERT_TRUE(g_synced[0].ino == inode(rel) && g_synced[0].packs == 0);
    ASSERT_TRUE(g_synced[1].ino == inode("pack") && g_synced[1].packs == 1);
    ASSERT_TRUE(g_synced[2].ino == inode("."));
    close(fd);
}

/* ---- captures ---------------------------------------------------------------- */

TEST(the_first_64_copies_are_files) {
    fresh();
    files("a", 1, 64);
    ASSERT_EQ_INT(0, belay("check", "--scope", g_scope, NULL));
    ASSERT_EQ_INT(0, PACKS());
    ASSERT_EQ_INT(64, FILES());
    ASSERT_EQ_INT(1, num("grep -c 'belay state 2, chunk manifests' scope"));     /* PK-11 */
    fresh();
    files("a", 1, 65);
    ASSERT_EQ_INT(0, belay("check", "--scope", g_scope, NULL));
    ASSERT_EQ_INT(1, PACKS());
    ASSERT_EQ_INT(64, FILES());
    ASSERT_EQ_INT(1, packed());
    ASSERT_EQ_INT(0, TEMPS());
    ASSERT_EQ_INT(1, num("grep -c '(belay state 3, packed copies: this needs belay " STATE_PACKED_SINCE " or later)$' scope"));
    /* a step that changes a few files makes none */
    files("b", 1, 5);
    ASSERT_EQ_INT(0, belay("mark", "--scope", g_scope, NULL));
    ASSERT_EQ_INT(1, PACKS());
    ASSERT_EQ_INT(69, FILES());
}

TEST(a_copy_is_made_once_wherever_it_is) {
    fresh();
    files("a", 1, 100);
    sh("cd '%s' && mkdir b && for i in 1 2 3 4 5 6 7 8 9; do cp a/f0010 b/x$i && cp a/f0090 b/y$i && echo same > b/z$i; done", g_scope);
    ASSERT_EQ_INT(0, belay("check", "--scope", g_scope, NULL));
    ASSERT_EQ_INT(64, FILES());
    ASSERT_EQ_INT(37, packed());
    /* read again whole, and in another place: nothing new */
    sh("cp -R '%s/a' '%s/again'", g_scope, g_scope);
    ASSERT_EQ_INT(0, belay("mark", "--scope", g_scope, "--full", NULL));
    ASSERT_EQ_INT(64, FILES());
    ASSERT_EQ_INT(1, PACKS());
    ASSERT_EQ_INT(37, packed());
}

TEST(an_empty_copy_and_a_large_one_are_files) {
    fresh();
    files("a", 1, 70);
    sh("cd '%s' && : > b && mkdir -p z/.git/logs z/.git/objects z/.git/refs && echo 'ref: refs/heads/main' > z/.git/HEAD && "
       "awk 'BEGIN { for (i = 0; i < 700; i++) printf \"%%040d %%040d A <a@b.c> 1700000000 +0000\\tcommit: %%d\\n\", i, i + 1, i }' > z/.git/logs/HEAD", g_scope);
    /* A directory is read in the disk's order, so which copies are the first 64 is not known here. */
    store_loose_first = 0;
    const int rc = belay("check", "--scope", g_scope, NULL);
    store_loose_first = 64;
    ASSERT_EQ_INT(0, rc);
    ASSERT_EQ_INT(1, PACKS());
    ASSERT_EQ_INT(71, packed());                                                /* the 70, and z/.git/HEAD */
    ASSERT_EQ_INT(2, FILES());
    ASSERT_EQ_INT(1, num("find store -type f -size +64k -path 'store/[0-9a-f][0-9a-f]/*' | wc -l"));
    ASSERT_EQ_INT(1, num("find store -type f -size 0 | wc -l"));
}

/* PK-6: a capture whose pack cannot be written is none. */
TEST(a_capture_whose_pack_fails_leaves_no_checkpoint) {
    static const char *const EACH[] = { "write", "write", "sync", "name", "syncdir" };
    for (int i = 0; i < 5; i++) {
        fresh();
        files("a", 1, 300);
        g_steps[0] = '\0';
        g_fail_step = EACH[i];
        g_fail_at = i == 1;
        pack_step_hook = note_step;
        const int rc = belay("check", "--scope", g_scope, NULL);
        pack_step_hook = NULL;
        if (rc != 4) BELAY_FAIL("%s fails: exit %d", EACH[i], rc);
        ASSERT_TRUE(strstr(g_err, "cannot write a pack") != NULL);
        ASSERT_EQ_INT(0, TEMPS());
        ASSERT_EQ_INT(0, num("ls checkpoints/*/meta.json 2>/dev/null | wc -l"));
        ASSERT_EQ_INT(0, belay("check", "--scope", g_scope, NULL));
        ASSERT_EQ_INT(1, PACKS());
        ASSERT_EQ_INT(300, FILES() + packed());
    }
}

/* PK-1: a history captured into two states, one without packs; every answer is the same. */
static void history(void) {
    fresh();
    files("src", 1, 220);
    files("lib", 1, 40);
    sh("cd '%s' && printf 'src/f0001\\n' > .belay-donttouch && echo 'K=SECRET' > .env && mkdir tests && "
       "printf 'def test_a():\\n    assert 1\\n' > tests/test_a.py", g_scope);
}
static void change(int n) {
    if (n == 1) sh("cd '%s/src' && echo more >> f0200 && rm f0150 && mv f0160 g0160 && printf 'x\\n' > f0100", g_scope);
    if (n == 2) sh("cd '%s' && printf 'def test_a():\\n    pass\\n' > tests/test_a.py && sed -i.bak 's/line 3/LINE 3/' src/f02* && rm -f src/*.bak && echo 1 > new", g_scope);
}
static char *answers(const char *state) {
    char *all = NULL;
    size_t n;
    FILE *f = open_memstream(&all, &n);
    setenv("BELAY_STATE_DIR", state, 1);
    static const char *const PAIR[][2] = { { "1", "2" }, { "2", "3" }, { "1", "3" } };
    for (int i = 0; i < 3; i++) {
        for (int json = 0; json < 2; json++) {
            const int rc = belay("diff", "--scope", g_scope, "--since", PAIR[i][0], "--to", PAIR[i][1], json ? "--json" : NULL, NULL);
            fprintf(f, "== diff %s %s: %d\n%s%s", PAIR[i][0], PAIR[i][1], rc, g_out, g_err);
        }
    }
    for (int id = 1; id <= 3; id++) {
        char s[4] = { (char)('0' + id), 0 };
        const int rc = belay("manifest", "--scope", g_scope, "--id", s, NULL);
        fprintf(f, "== manifest %d: %d\n%s", id, rc, g_out);
    }
    fclose(f);
    setenv("BELAY_STATE_DIR", g_state, 1);
    return all;
}
/* What two captures of the same tree may differ in: their own times and ids. */
static void neutral(char *s) {
    static const char *const KEY[] = { "walk_start_ns\":", "created_ns\":", "\"before_sha256\":\"", "\"after_sha256\":\"" };   /* the last two: the manifests' */
    for (int k = 0; k < 4; k++)
        for (char *p = s; (p = strstr(p, KEY[k])) != NULL;)
            for (p += strlen(KEY[k]); (*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'f'); p++) *p = '#';
}
TEST(no_answer_tells_a_packed_copy_from_a_file) {
    history();
    char other[500];
    snprintf(other, sizeof other, "%s/state-files", g_dir);
    sh("rm -rf '%s' && mkdir '%s' && chmod 700 '%s'", other, other, other);
    for (int i = 0; i < 3; i++) {
        change(i);
        sh("sleep 0.1");                        /* past the tick the files were made in (the racy rule) */
        for (int k = 0; k < 2; k++) {
            setenv("BELAY_STATE_DIR", k ? other : g_state, 1);
            state_no_packs = k == 1;
            ASSERT_EQ_INT(0, belay(i == 0 ? "check" : "mark", "--scope", g_scope, NULL));
        }
        state_no_packs = false;
    }
    ASSERT_EQ_INT(0, sh("[ ! -e '%s'/scopes/*/store/pack ]", other));
    setenv("BELAY_STATE_DIR", g_state, 1);
    ASSERT_TRUE(packed() > 190);
    char *a = answers(g_state), *b = answers(other);
    ASSERT_TRUE(strstr(a, "== diff 1 2: 0") != NULL || strstr(a, "== diff 1 2: 1") != NULL);
    ASSERT_TRUE(strstr(a, "content_unavailable") == NULL);
    neutral(a);
    neutral(b);
    if (strcmp(a, b) != 0) {
        size_t i = 0;
        while (a[i] == b[i]) i++;
        BELAY_FAIL("they part at byte %zu: %.200s | %.200s", i, a + (i > 60 ? i - 60 : 0), b + (i > 60 ? i - 60 : 0));
    }
    free(a);
    free(b);
}

/* ---- prune -------------------------------------------------------------------- */

struct names { char (*v)[65]; size_t n, cap; };
static void name_add(struct names *l, const char *hex) {
    if (l->n == l->cap) l->v = realloc(l->v, (l->cap = l->cap ? l->cap * 2 : 1024) * sizeof *l->v);
    snprintf(l->v[l->n++], 65, "%.64s", hex);
}
static int by_hex(const void *a, const void *b) { return strcmp(a, b); }
/* Sorted, each once: how many there were more. */
static size_t names_once(struct names *l) {
    size_t k = 0;
    const size_t n = l->n;
    if (n > 0) qsort(l->v, n, sizeof *l->v, by_hex);
    for (size_t i = 0; i < n; i++)
        if (k == 0 || strcmp(l->v[k - 1], l->v[i]) != 0) memmove(l->v[k++], l->v[i], 65);
    l->n = k;
    return n - k;
}

/* Each copy a remaining checkpoint names reads; with `exact`, no other is there, and none twice. */
static bool kept_right(bool exact) {
    struct names want = { 0 }, have = { 0 };
    bool ok = true;
    for (int id = 1; id < 20 && ok; id++) {
        char s[8];
        snprintf(s, sizeof s, "%d", id);
        if (num("ls checkpoints/%d/meta.json 2>/dev/null | wc -l", id) != 1) continue;
        ok = belay("manifest", "--scope", g_scope, "--id", s, NULL) == 0;
        for (const char *p = g_out; ok && (p = strstr(p, "\"stored\":\"")) != NULL; p += 10) name_add(&want, p + 10);
    }
    names_once(&want);
    const int in_packs = packed(), in_files = FILES();
    for (int b = 0; b < 256; b++) {             /* the copies that are their names' bytes */
        char path[700], hex[65], got[65];
        snprintf(path, sizeof path, "%s/%02x", g_copies, b);
        DIR *d = opendir(path);
        for (struct dirent *e; d != NULL && (e = readdir(d)) != NULL;) {
            size_t n = 0;
            uint8_t h[32];
            if (strlen(e->d_name) != 62) continue;
            snprintf(hex, sizeof hex, "%02x%.62s", b, e->d_name);
            snprintf(path, sizeof path, "%s/%02x/%s", g_copies, b, e->d_name);
            uint8_t *t = slurp(path, &n);
            sha_of(t, n, h);
            free(t);
            belay_hex_encode(got, h, 32);
            if (strcmp(got, hex) == 0) name_add(&have, hex);
        }
        if (d != NULL) closedir(d);
    }
    names_once(&have);
    size_t missing = 0;
    for (size_t i = 0; i < want.n; i++) missing += have.n == 0 || bsearch(want.v[i], have.v, have.n, 65, by_hex) == NULL;
    if (!ok || missing > 0 || (exact && (have.n != want.n || have.n != (size_t)(in_packs + in_files)))) {
        printf("      %zu named, %zu missing; %zu there, %d in packs, %d in files\n", want.n, missing, have.n, in_packs, in_files);
        ok = false;
    }
    free(want.v);
    free(have.v);
    return ok;
}
/* Every pack is as PK-4 says, no byte in it that is no copy's. */
static void packs_right(void) {
    char dir[600], path[800];
    snprintf(dir, sizeof dir, "%s/packs", g_dir);
    sh("rm -rf '%s' && mkdir '%s' && cp '%s'/scopes/*/store/pack/* '%s/' 2>/dev/null", dir, dir, g_state, dir);
    DIR *d = opendir(dir);
    for (struct dirent *e; d != NULL && (e = readdir(d)) != NULL;) {
        if (strlen(e->d_name) != 64) continue;
        snprintf(path, sizeof path, "%s/%s", dir, e->d_name);
        size_t n = 0;
        uint8_t *b = slurp(path, &n), h[32];
        REQUIRE(b != NULL && n > 32);
        const uint32_t nb = le32(b + 8), nc = le32(b + 12);
        const uint64_t at = le64(b + 16);
        uint64_t whole = 0, sum = 0;
        for (uint32_t i = 0; i < nb; i++) whole += le32(b + at + 16ull * i + 12);
        for (uint32_t i = 0; i < nc; i++) sum += le32(b + at + 16ull * nb + 44ull * i + 40);
        if (whole != sum) BELAY_FAIL("%llu bytes in blocks, %llu of copies", (unsigned long long)whole, (unsigned long long)sum);
        uint8_t *t = malloc(32 + n - at);
        memcpy(t, b, 32);
        memcpy(t + 32, b + at, n - at);
        sha_of(t, 32 + n - at, h);
        char hex[65];
        belay_hex_encode(hex, h, 32);
        ASSERT_EQ_STR(e->d_name, hex);
        free(t);
        free(b);
    }
    if (d != NULL) closedir(d);
}
/* Four checkpoints: 1 has 300 files, 2 changes every tenth, 3 has another 150, 4 none of the first 100. */
static void four(void) {
    fresh();
    files("a", 1, 300);
    belay("check", "--scope", g_scope, NULL);
    sh("cd '%s/a' && for f in f0*0; do echo two >> $f; done", g_scope);
    belay("mark", "--scope", g_scope, NULL);
    files("b", 1, 150);
    belay("mark", "--scope", g_scope, NULL);
    sh("rm -f '%s'/a/f00*", g_scope);
    belay("mark", "--scope", g_scope, NULL);
}

TEST(prune_leaves_what_the_checkpoints_name_and_no_byte_more) {
    static const char *const KEEP[] = { "1", "2", "3" };
    for (int i = 0; i < 3; i++) {
        four();
        ASSERT_TRUE(kept_right(true));
        ASSERT_EQ_INT(0, belay("prune", "--scope", g_scope, "--keep-last", KEEP[i], "--dry-run", "--json", NULL));
        char *said = strstr(g_out, "\"store_objects\":") != NULL ? strdup(strstr(g_out, "\"store_objects\":")) : strdup("");
        const int before = FILES() + packed();
        ASSERT_EQ_INT(0, belay("prune", "--scope", g_scope, "--keep-last", KEEP[i], "--json", NULL));
        ASSERT_EQ_STR(said, strstr(g_out, "\"store_objects\":"));
        ASSERT_EQ_INT(atoi(said + 16), before - FILES() - packed());
        ASSERT_TRUE(kept_right(true));
        packs_right();
        ASSERT_EQ_INT(0, TEMPS());
        free(said);
    }
    /* a pack nothing of which stays goes */
    four();
    sh("rm -rf '%s'/a '%s'/b && echo left > '%s/x'", g_scope, g_scope, g_scope);
    ASSERT_EQ_INT(0, belay("mark", "--scope", g_scope, NULL));
    ASSERT_EQ_INT(0, belay("prune", "--scope", g_scope, "--keep-last", "1", NULL));
    ASSERT_EQ_INT(0, PACKS());
    ASSERT_EQ_INT(1, FILES());
}

/* PR-6'': a credentials file's copy an older release packed is in no block afterwards. */
TEST(prune_takes_a_credentials_copy_out_of_its_pack) {
    fresh();
    files("a", 1, 200);
    sh("printf 'K=SECRET-IN-A-PACK\\n' > '%s/b.env' && mkdir '%s/z' && printf 'K=SECRET-IN-A-PACK-TOO\\n' > '%s/z/.env'", g_scope, g_scope, g_scope);
    capture_keeps_credentials = true;
    store_loose_first = 0;                              /* z/.env in the pack, whatever order the disk has */
    const int rc = belay("check", "--scope", g_scope, NULL);
    store_loose_first = 64;
    capture_keeps_credentials = false;
    ASSERT_EQ_INT(0, rc);
    ASSERT_EQ_INT(202, packed());
    ASSERT_EQ_INT(0, sh("[ $(grep -rl SECRET-IN-A-PACK-TOO '%s' | wc -l) -eq 1 ]", g_copies));
    ASSERT_EQ_INT(0, belay("prune", "--scope", g_scope, "--keep-last", "9", "--json", NULL));
    ASSERT_TRUE(strstr(g_out, "\"store_objects\":1,\"store_temps\":0,\"store_bytes\":23,") != NULL);
    ASSERT_EQ_INT(201, packed());
    ASSERT_EQ_INT(0, sh("! grep -rq SECRET-IN-A-PACK-TOO '%s'", g_copies));
    packs_right();
}

/* PK-8 */
TEST(prune_gathers_the_files_of_an_older_release) {
    fresh();
    files("a", 1, 200);
    state_no_packs = true;
    ASSERT_EQ_INT(0, belay("check", "--scope", g_scope, NULL));
    sh("echo more >> '%s/a/f0007'", g_scope);
    ASSERT_EQ_INT(0, belay("mark", "--scope", g_scope, NULL));
    state_no_packs = false;
    ASSERT_EQ_INT(201, FILES());
    ASSERT_EQ_INT(0, belay("diff", "--scope", g_scope, "--since", "1", "--to", "2", "--json", NULL));
    char *before = strdup(g_out);
    /* one that is not its name's bytes stays as it is */
    const int bad = num("f=$(ls store/*/* | sed -n 50p) && printf x >> $f && ls store/*/* | wc -l");
    ASSERT_EQ_INT(201, bad);
    ASSERT_EQ_INT(0, belay("prune", "--scope", g_scope, "--keep-last", "9", "--dry-run", NULL));
    ASSERT_EQ_INT(0, PACKS());
    ASSERT_EQ_INT(1, num("grep -c 'belay state 2' scope"));
    ASSERT_EQ_INT(0, belay("prune", "--scope", g_scope, "--keep-last", "9", "--json", NULL));
    ASSERT_TRUE(strstr(g_out, "\"store_objects\":0,") != NULL);
    ASSERT_EQ_INT(1, PACKS());
    ASSERT_EQ_INT(1, FILES());
    ASSERT_EQ_INT(200, packed());
    ASSERT_EQ_INT(1, num("grep -c 'belay state 3' scope"));
    packs_right();
    ASSERT_EQ_INT(0, belay("diff", "--scope", g_scope, "--since", "1", "--to", "2", "--json", NULL));
    ASSERT_EQ_STR(before, g_out);
    free(before);
    /* 63 are left alone */
    fresh();
    files("a", 1, 63);
    ASSERT_EQ_INT(0, belay("check", "--scope", g_scope, NULL));
    ASSERT_EQ_INT(0, belay("prune", "--scope", g_scope, "--keep-last", "9", NULL));
    ASSERT_EQ_INT(0, PACKS());
}

TEST(prune_makes_nine_small_packs_one) {
    fresh();
    for (int i = 0; i < 9; i++) {
        files("a", 1 + 100 * i, 100 + 100 * i);
        ASSERT_EQ_INT(0, belay(i == 0 ? "check" : "mark", "--scope", g_scope, NULL));
        if (i == 7) {                   /* eight are left alone; so are the files, 64 a step, gathered into one more */
            ASSERT_EQ_INT(8, PACKS());
        }
    }
    ASSERT_EQ_INT(9, PACKS());
    ASSERT_EQ_INT(0, belay("prune", "--scope", g_scope, "--keep-last", "99", NULL));
    ASSERT_EQ_INT(1, PACKS());
    ASSERT_EQ_INT(0, FILES());
    ASSERT_EQ_INT(900, packed());
    ASSERT_TRUE(kept_right(true));
    packs_right();
}

/* How many copies each pack has: the most, and the packs. */
static int most_in_a_pack(int *packs) {
    char dir[600] = "";
    int most = 0;
    snprintf(dir, sizeof dir, "ls -d '%s'/scopes/*/store", g_state);
    FILE *f = popen(dir, "r");
    if (f == NULL || fgets(dir, sizeof dir, f) == NULL) dir[0] = '\0';
    if (f != NULL) pclose(f);
    dir[strcspn(dir, "\n")] = '\0';
    const int fd = open(dir, O_RDONLY | O_DIRECTORY);
    struct packs *p = packs_open(fd);
    *packs = p == NULL ? -1 : (int)packs_count(p);
    for (int i = 0; i < *packs; i++) most = (int)packs_copies(p, (size_t)i) > most ? (int)packs_copies(p, (size_t)i) : most;
    packs_close(p);
    close(fd);
    return most;
}

/* The blocks of every pack there now, a pack's end to end; or, given such a list, how many of them the packs there now
 * have as they were. */
struct blocks { uint8_t *b[9]; size_t n[9]; int packs; };
static int blocks_of(struct blocks *was, bool look) {
    char dir[600], path[800];
    int found = 0;
    bool seen[9] = { false };
    if (!look) *was = (struct blocks){ 0 };
    snprintf(dir, sizeof dir, "%s/blocks", g_dir);
    sh("rm -rf '%s' && mkdir '%s' && cp '%s'/scopes/*/store/pack/* '%s/'", dir, dir, g_state, dir);
    DIR *d = opendir(dir);
    for (struct dirent *e; d != NULL && (e = readdir(d)) != NULL;) {
        if (strlen(e->d_name) != 64) continue;
        size_t n = 0;
        snprintf(path, sizeof path, "%s/%s", dir, e->d_name);
        uint8_t *b = slurp(path, &n);
        const size_t end = (size_t)le64(b + 16);
        if (!look && was->packs < 9) {
            memmove(b, b + 32, end - 32);
            was->b[was->packs] = b;
            was->n[was->packs++] = end - 32;
            continue;
        }
        for (int i = 0; i < was->packs; i++) {
            for (size_t at = 32; !seen[i] && at + was->n[i] <= end; at++) seen[i] = memcmp(b + at, was->b[i], was->n[i]) == 0;
        }
        free(b);
    }
    if (d != NULL) closedir(d);
    for (int i = 0; look && i < was->packs; i++) {
        found += seen[i];
        free(was->b[i]);
    }
    return found;
}

/* PK-4's limit in a prune, here 100 and 30 for 65,536: packs made one of, whose blocks are taken over whole where the
 * pack has room for all their copies, and files gathered. */
TEST(prune_fills_no_pack_over_its_limit_and_leaves_no_file) {
    int packs = 0, rc;
    static const int MAX[] = { 100, 30 };
    for (int m = 0; m < 2; m++) {
        const int max = MAX[m];
        fresh();
        for (int i = 0; i < 9; i++) {                   /* nine packs of 36 copies, a block each */
            files("a", 1 + 100 * i, 100 + 100 * i);
            ASSERT_EQ_INT(0, belay(i == 0 ? "check" : "mark", "--scope", g_scope, NULL));
        }
        ASSERT_EQ_INT(9, PACKS());
        struct blocks was;
        blocks_of(&was, false);
        pack_copies_max = (unsigned)max;
        rc = belay("prune", "--scope", g_scope, "--keep-last", "99", NULL);
        pack_copies_max = PACK_COPIES_MAX;
        ASSERT_EQ_INT(0, rc);
        ASSERT_EQ_INT(max == 100 ? 9 : 0, blocks_of(&was, true));      /* PK-7: none is cut up where a pack ends */
        const int most = most_in_a_pack(&packs);
        if (most != max) BELAY_FAIL("%d copies in a pack, of %d", most, max);
        ASSERT_EQ_INT(0, FILES());
        ASSERT_EQ_INT(900, packed());
        ASSERT_TRUE(packs >= 900 / max && packs <= 1400 / max);
        ASSERT_TRUE(kept_right(true));
        packs_right();
    }

    fresh();
    files("a", 1, 250);
    state_no_packs = true;
    ASSERT_EQ_INT(0, belay("check", "--scope", g_scope, NULL));
    state_no_packs = false;
    ASSERT_EQ_INT(250, FILES());
    pack_copies_max = 100;
    rc = belay("prune", "--scope", g_scope, "--keep-last", "9", NULL);
    pack_copies_max = PACK_COPIES_MAX;
    ASSERT_EQ_INT(0, rc);
    ASSERT_EQ_INT(0, FILES());
    ASSERT_TRUE(most_in_a_pack(&packs) == 100 && packs == 3);
    ASSERT_TRUE(kept_right(true));
    packs_right();
}

/* PK-9: a pack whose capture was cut short before its name was synced is synced before a file goes for it. */
static int g_files_then = -1;
static bool count_files(const char *step) {
    if (g_files_then == -1 && strcmp(step, "syncdir") == 0) g_files_then = FILES();
    return true;
}
TEST(prune_syncs_the_packs_it_finds_before_a_file_goes_for_one) {
    fresh();
    files("a", 1, 100);
    ASSERT_EQ_INT(0, belay("check", "--scope", g_scope, NULL));
    ASSERT_EQ_INT(36, packed());
    sh("cd '%s'/scopes/*/store && cp -R '%s'/* . ", g_state, g_copies);
    ASSERT_EQ_INT(100, FILES());
    g_files_then = -1;
    pack_step_hook = count_files;
    ASSERT_EQ_INT(0, belay("prune", "--scope", g_scope, "--keep-last", "9", NULL));
    pack_step_hook = NULL;
    ASSERT_EQ_INT(100, g_files_then);
    ASSERT_TRUE(kept_right(true));
}

/* PK-9: killed after each step in turn, everything named reads, and the next prune ends as an uncut one. */
static int g_kill_at;
static void kill_sweep(const char *step) {
    (void)step;
    if (--g_kill_at < 0) _exit(9);
}
TEST(a_prune_cut_short_loses_no_copy) {
    for (int shape = 0; shape < 4; shape++) {
        int cut = 0;
        for (int at = 0; at < 400; at += at < 6 ? 1 : 97) {
            if (shape == 0) four();
            if (shape == 1) {                       /* files alone */
                state_no_packs = true;
                fresh();
                files("a", 1, 130);
                belay("check", "--scope", g_scope, NULL);
                state_no_packs = false;
            }
            if (shape == 2) {                       /* an old pack that, written again, is as it was made */
                fresh();
                files("a", 1, 400);
                belay("check", "--scope", g_scope, NULL);
                sh("rm '%s'/a/f03*", g_scope);
                belay("mark", "--scope", g_scope, NULL);
            }
            if (shape == 3) {                       /* small packs, some of which stay when it is cut */
                fresh();
                for (int i = 0; i < 9; i++) {
                    files("a", 1 + 70 * i, 70 + 70 * i);
                    belay(i == 0 ? "check" : "mark", "--scope", g_scope, NULL);
                }
            }
            fflush(NULL);
            const pid_t pid = fork();
            if (pid == 0) {
                g_kill_at = at;
                packsweep_step = kill_sweep;
                belay("prune", "--scope", g_scope, "--keep-last", "1", NULL);
                _exit(0);
            }
            int status = 0;
            waitpid(pid, &status, 0);
            cut += WIFEXITED(status) && WEXITSTATUS(status) == 9;
            if (!kept_right(false)) BELAY_FAIL("shape %d, cut at step %d", shape, at);
            if (belay("prune", "--scope", g_scope, "--keep-last", "1", "--json", NULL) != 0) BELAY_FAIL("shape %d, cut at %d: %s", shape, at, g_err);
            if (!kept_right(true)) BELAY_FAIL("shape %d, cut at step %d, then a whole one", shape, at);
            if (PACKS() > 0 && num("grep -c 'belay state 3' scope") != 1) BELAY_FAIL("shape %d, cut at %d: a pack and no marker", shape, at);
            if (!(WIFEXITED(status) && WEXITSTATUS(status) == 9)) break;    /* it had no more steps */
        }
        ASSERT_TRUE(cut >= 2);
    }
}

/* PK-9: of a copy in two places the one that reads right stays. */
TEST(of_two_copies_the_right_one_stays) {
    for (int bad = 0; bad < 2; bad++) {
        fresh();
        files("a", 1, 100);
        ASSERT_EQ_INT(0, belay("check", "--scope", g_scope, NULL));
        ASSERT_EQ_INT(36, packed());
        /* every packed copy a file too, as a prune cut short leaves it */
        sh("cd '%s'/scopes/*/store && cp -R '%s'/* . ", g_state, g_copies);
        ASSERT_EQ_INT(100, FILES());
        if (bad) {                                  /* and the pack's one block damaged: nothing of it is left */
            ASSERT_EQ_INT(0, num("f=$(ls store/pack/*) && chmod u+w $f && printf 'XXXXXXXX' | dd of=$f bs=1 seek=40 conv=notrunc 2>/dev/null; echo $?"));
            ASSERT_EQ_INT(0, belay("diff", "--scope", g_scope, "--since", "1", NULL));
        }
        ASSERT_EQ_INT(0, belay("prune", "--scope", g_scope, "--keep-last", "9", "--json", NULL));
        ASSERT_TRUE(strstr(g_out, "\"store_objects\":0,") != NULL);
        ASSERT_TRUE(kept_right(true));
    }
}

/* PK-9 for a capture: killed between its pack and its checkpoint, before the marker and after it. */
static const char *g_kill_step;
static void kill_capture(const char *step) {
    if (strcmp(step, g_kill_step) == 0) _exit(9);
}
TEST(a_capture_cut_short_leaves_what_the_next_uses) {
    for (int marked = 0; marked < 2; marked++) {
        fresh();
        files("a", 1, 200);
        fflush(NULL);
        const pid_t pid = fork();
        if (pid == 0) {
            g_kill_step = marked ? "marked" : "meta";
            chunk_capture_step = kill_capture;
            belay("check", "--scope", g_scope, NULL);
            _exit(0);
        }
        int status = 0;
        waitpid(pid, &status, 0);
        ASSERT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 9);
        ASSERT_EQ_INT(1, PACKS());
        /* PK-11: no checkpoint yet, and the marker is there first */
        ASSERT_EQ_INT(0, num("ls checkpoints/*/meta.json 2>/dev/null | wc -l"));
        ASSERT_EQ_INT(marked, num("grep -c 'belay state 3' scope"));
        ASSERT_EQ_INT(0, belay("check", "--scope", g_scope, NULL));
        ASSERT_EQ_INT(1, PACKS());
        ASSERT_TRUE(kept_right(true));
        ASSERT_EQ_INT(1, num("grep -c 'belay state 3' scope"));
    }
}

/* PK-10: a reader that opened the store before a prune gathered its files. */
TEST(a_reader_looks_once_more_before_it_says_missing) {
    fresh();
    files("a", 1, 100);
    state_no_packs = true;
    ASSERT_EQ_INT(0, belay("check", "--scope", g_scope, NULL));
    state_no_packs = false;
    ASSERT_EQ_INT(0, packed());
    char dir[600] = "", hex[65];
    FILE *p = popen("true", "r");
    if (p != NULL) pclose(p);
    snprintf(dir, sizeof dir, "ls -d '%s'/scopes/*/store", g_state);
    p = popen(dir, "r");
    REQUIRE(p != NULL && fgets(dir, sizeof dir, p) != NULL);
    pclose(p);
    dir[strcspn(dir, "\n")] = '\0';
    struct belay_content *c = NULL;
    ASSERT_EQ_INT(0, belay_content_open(dir, &c));
    ASSERT_EQ_INT(0, belay("prune", "--scope", g_scope, "--keep-last", "1", NULL));
    ASSERT_EQ_INT(0, FILES());
    size_t n = 0, len = 0;
    char path[500];
    snprintf(path, sizeof path, "%s/a/f0042", g_scope);
    uint8_t *want = slurp(path, &n), d[32];
    unsigned char *got = NULL;
    sha_of(want, n, d);
    belay_hex_encode(hex, d, 32);
    ASSERT_EQ_INT(0, belay_content_get(c, hex, 1 << 20, &got, &len));
    ASSERT_TRUE(got != NULL && len == n && memcmp(got, want, n) == 0);
    free(got);
    /* its limit, and one that is nowhere */
    ASSERT_EQ_INT(-1, belay_content_get(c, hex, n - 1, &got, &len));
    ASSERT_EQ_INT(BELAY_ERR_RANGE, belay_err_code());
    hex[0] = hex[0] == '0' ? '1' : '0';
    ASSERT_EQ_INT(-1, belay_content_get(c, hex, 1 << 20, &got, &len));
    ASSERT_TRUE(belay_err_code() == BELAY_ERR_CORRUPT && belay_err_errno() == ENOENT);
    belay_content_close(c);
    free(want);
}

/* PK-10 for undo, which keeps the packs open from one copy to the next. */
TEST(undo_looks_once_more_before_it_says_missing) {
    const int unit = store_fd();
    char dir[400], hex[2][65], name[65];
    uint8_t d[32];
    size_t n[2];
    for (int i = 0; i < 2; i++) {
        n[i] = copy_bytes(20 + i);
        sha_of(g_copy, n[i], d);
        belay_hex_encode(hex[i], d, 32);
    }
    snprintf(dir, sizeof dir, "%s/ustate", g_dir);
    sh("rm -rf '%s'; mkdir '%s' && mv '%s' '%s/store'", dir, dir, g_store, dir);
    struct state st = { .dir_fd = open(dir, O_RDONLY | O_DIRECTORY) };
    snprintf(st.dir, sizeof st.dir, "%s", dir);
    ASSERT_TRUE(make_pack(unit, 20, 1, name));
    ucopy_done();
    ASSERT_EQ_INT(UCOPY_NONE, ucopy_open(&st, hex[1], n[1]));
    ASSERT_TRUE(make_pack(unit, 21, 1, name));                  /* gathered by a prune since */
    const int fd = ucopy_open(&st, hex[1], n[1]);
    ASSERT_TRUE(fd >= 0 && lseek(fd, 0, SEEK_END) == (off_t)n[1]);
    if (fd >= 0) close(fd);
    const int was = ucopy_open(&st, hex[0], n[0]);
    ASSERT_TRUE(was >= 0);
    if (was >= 0) close(was);
    ucopy_done();
    close(st.dir_fd);
    close(unit);
}

/* PK-5: a file whose copy a pack no longer gives is copied again by the next capture that reads it. */
TEST(a_lost_pack_is_made_up_for) {
    fresh();
    files("a", 1, 100);
    ASSERT_EQ_INT(0, belay("check", "--scope", g_scope, NULL));
    ASSERT_EQ_INT(0, num("printf x >> $(ls store/pack/*); echo $?"));       /* its size and its header disagree */
    ASSERT_EQ_INT(0, packed());
    ASSERT_EQ_INT(0, belay("mark", "--scope", g_scope, NULL));
    ASSERT_EQ_INT(100, FILES() + packed());
    ASSERT_TRUE(kept_right(true));
}

int main(void) {
    snprintf(g_dir, sizeof g_dir, "/tmp/belay_packs_%ld", (long)getpid());
    snprintf(g_scope, sizeof g_scope, "%s/proj", g_dir);
    snprintf(g_state, sizeof g_state, "%s/state", g_dir);
    snprintf(g_copies, sizeof g_copies, "%s/copies", g_dir);
    if (mkdir(g_dir, 0700) == -1) return 1;
    setenv("BELAY_STATE_DIR", g_state, 1);
    RUN(a_pack_is_laid_out_as_the_page_says_and_reads_back);
    RUN(a_block_read_again_is_not_inflated_again);
    RUN(a_pack_is_full_at_65536_copies);
    RUN(a_damaged_pack_gives_a_copys_own_bytes_or_none);
    RUN(a_block_over_its_limit_is_not_inflated);
    RUN(a_copy_wrong_in_one_pack_is_read_whole_from_another);
    RUN(a_pack_is_on_the_disk_before_it_has_its_name);
    RUN(a_pack_is_synced_and_so_is_every_name_on_its_way);
    RUN(the_first_64_copies_are_files);
    RUN(a_copy_is_made_once_wherever_it_is);
    RUN(an_empty_copy_and_a_large_one_are_files);
    RUN(a_capture_whose_pack_fails_leaves_no_checkpoint);
    RUN(no_answer_tells_a_packed_copy_from_a_file);
    RUN(prune_leaves_what_the_checkpoints_name_and_no_byte_more);
    RUN(prune_takes_a_credentials_copy_out_of_its_pack);
    RUN(prune_gathers_the_files_of_an_older_release);
    RUN(prune_makes_nine_small_packs_one);
    RUN(prune_fills_no_pack_over_its_limit_and_leaves_no_file);
    RUN(prune_syncs_the_packs_it_finds_before_a_file_goes_for_one);
    RUN(a_prune_cut_short_loses_no_copy);
    RUN(of_two_copies_the_right_one_stays);
    RUN(a_capture_cut_short_leaves_what_the_next_uses);
    RUN(a_reader_looks_once_more_before_it_says_missing);
    RUN(undo_looks_once_more_before_it_says_missing);
    RUN(a_lost_pack_is_made_up_for);
    sh("rm -rf '%s'", g_dir);
    return belay_test_report();
}
