/*
 *  Chunk manifests (test/expect/state-chunks.md): the object format and its
 *  codec, the object store, the root record, the encoder and the streaming
 *  reader. Every test works in a throwaway directory under /tmp, which
 *  stands for a scope's state directory (§0.4d).
 *
 *  Manifests here are made line by line: entries through the capture's own
 *  serializer (so they are lines a capture could write), and the lines a
 *  structural entry cannot hold written out by hand. What is read back must
 *  be those bytes exactly.
 */
#define _GNU_SOURCE

#include "belay_test.h"
#include "belay/error.h"
#include "belay/hash.h"
#include "belay/manifest.h"
#include "capture/manifest_decode.h"
#include "capture/manifest_lex.h"
#include "capture/serialize.h"
#include "cli/chunk.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static char g_base[256];
static char g_dir[512];
static int g_seq;

/* A fresh state directory for one test. */
static int fresh(void) {
    snprintf(g_dir, sizeof g_dir, "%s/s%d", g_base, ++g_seq);
    if (mkdir(g_dir, 0700) == -1) return -1;
    return open(g_dir, O_RDONLY | O_DIRECTORY);
}

static struct chunk_store *store_at(int fd) {
    struct chunk_store *s = NULL;
    if (chunk_store_open(fd, g_dir, true, &s) == -1) {
        printf("      chunk_store_open: %s\n", belay_err_msg());
        return NULL;
    }
    return s;
}

/* ---- a manifest as text --------------------------------------------------- */

struct mf { char *p; size_t n, cap, lines; };

static void mf_put(struct mf *m, const char *l, size_t n) {
    if (m->n + n + 1 > m->cap) {
        m->cap = (m->n + n + 1) * 2;
        m->p = realloc(m->p, m->cap);
        if (m->p == NULL) abort();
    }
    memcpy(m->p + m->n, l, n);
    m->n += n;
    m->p[m->n++] = '\n';
    m->lines++;
}
static void mf_str(struct mf *m, const char *l) { mf_put(m, l, strlen(l)); }
static void mf_free(struct mf *m) { free(m->p); memset(m, 0, sizeof *m); }

static void hexof(const void *data, size_t n, char out[65]) {
    struct belay_sha256 c;
    uint8_t d[32];
    belay_sha256_init(&c);
    belay_sha256_update(&c, data, n);
    belay_sha256_final(&c, d);
    belay_hex_encode(out, d, sizeof d);
}

/* An entry's line, as the capture writes it. */
static void mf_entry(struct mf *m, const struct belay_entry *e) {
    static char line[BELAY_MANIFEST_LINE_MAX + 2];
    size_t n;
    if (entry_serialize(e, line, sizeof line, &n) == -1) abort();
    mf_put(m, line, n - 1);
}

/* A plausible entry for `path`: deterministic in `i`. */
static void plain_entry(struct belay_entry *e, const char *path, bool dir, uint64_t i) {
    memset(e, 0, sizeof *e);
    e->path_len = strlen(path);
    memcpy(e->path, path, e->path_len);
    e->type = dir ? BELAY_T_DIR : BELAY_T_REG;
    e->mode = dir ? 040755 : 0100644;
    e->uid = 1000;
    e->gid = 1000;
    e->size = dir ? 4096 : i % 5000;
    e->mtime_ns = 1700000000000000000LL + (int64_t)i * 1000003;
    e->ctime_ns = e->mtime_ns + (int64_t)(i % 3);
    e->ino = 5000 + i;
    e->dev = 2049;
    e->nlink = dir ? 2 : 1;
    if (!dir) {
        e->has_hash = true;
        hexof(path, strlen(path), e->sha256_hex);
        if (i % 4 == 0) {
            e->has_stored = true;
            memcpy(e->stored_hex, e->sha256_hex, 65);
        }
    }
}

static void put_plain(struct mf *m, const char *path, bool dir, uint64_t i) {
    static struct belay_entry e;
    plain_entry(&e, path, dir, i);
    mf_entry(m, &e);
}

static void put_header(struct mf *m, int version) {
    char h[64];
    snprintf(h, sizeof h, "{\"belay_manifest\":%d}", version);
    mf_str(m, h);
}

/* ---- a tree: paths sorted as a manifest sorts them --------------------------- */

struct tent { char *path; bool dir; };
struct tree { struct tent *e; size_t n, cap; };

static void t_add(struct tree *t, const char *path, bool dir) {
    if (t->n == t->cap) {
        t->cap = t->cap ? t->cap * 2 : 64;
        t->e = realloc(t->e, t->cap * sizeof *t->e);
        if (t->e == NULL) abort();
    }
    t->e[t->n].path = strdup(path);
    t->e[t->n].dir = dir;
    t->n++;
}
/* A directory and `n` files in it. */
static void t_dir(struct tree *t, const char *dir, int n) {
    char p[512];
    t_add(t, dir, true);
    for (int i = 0; i < n; i++) {
        snprintf(p, sizeof p, "%s/f%04d", dir, i);
        t_add(t, p, false);
    }
}
static int t_cmp(const void *a, const void *b) {
    const char *x = ((const struct tent *)a)->path, *y = ((const struct tent *)b)->path;
    const size_t lx = strlen(x), ly = strlen(y);
    const int c = memcmp(x, y, lx < ly ? lx : ly);
    return c != 0 ? c : (lx < ly ? -1 : lx > ly);
}
static void t_free(struct tree *t) {
    for (size_t i = 0; i < t->n; i++) free(t->e[i].path);
    free(t->e);
    memset(t, 0, sizeof *t);
}
/* A number of the path's own, so an entry's fields do not move when another
 * entry is added before it. */
static uint64_t path_key(const char *p) {
    uint64_t k = 1469598103934665603ULL;
    for (; *p; p++) k = (k ^ (unsigned char)*p) * 1099511628211ULL;
    return k % 1000000 + 1;
}

/* The tree's manifest: a header, ".", every entry in order, a trailer. */
static void t_manifest(struct tree *t, struct mf *m) {
    qsort(t->e, t->n, sizeof *t->e, t_cmp);
    put_header(m, 5);
    put_plain(m, ".", true, 0);
    for (size_t i = 0; i < t->n; i++) put_plain(m, t->e[i].path, t->e[i].dir, path_key(t->e[i].path));
    mf_str(m, "{\"belay_manifest_end\":0}");
}

/* ---- encoding and reading back ----------------------------------------------- */

static int encode(struct chunk_store *s, const struct mf *m, struct chunk_root *r, struct chunk_enc_stats *st) {
    struct chunk_enc *e = chunk_enc_new(s);
    if (e == NULL) return -1;
    int rc = 0;
    for (size_t i = 0; i < m->n && rc == 0;) {
        const char *nl = memchr(m->p + i, '\n', m->n - i);
        rc = chunk_enc_line(e, m->p + i, (size_t)(nl - (m->p + i)));
        i = (size_t)(nl - m->p) + 1;
    }
    if (rc == 0) rc = chunk_enc_finish(e, r);
    if (rc == -1) printf("      encode: %s\n", belay_err_msg());
    if (st != NULL) {
        const struct chunk_enc_stats *x = chunk_enc_stats(e);
        if (x != NULL) *st = *x;
    }
    chunk_enc_free(e);
    return rc;
}

/* The root's lines into `out`: 0, or -1 (the error kept). *peak: the reader's. */
static int read_back(struct chunk_store *s, const struct chunk_root *r, struct mf *out, size_t *peak) {
    struct chunk_reader *rd = chunk_reader_open(s, r);
    if (rd == NULL) return -1;
    const char *l;
    size_t n;
    int k;
    while ((k = chunk_reader_next(rd, &l, &n)) == 1)
        if (out != NULL) mf_put(out, l, n);
    if (peak != NULL) *peak = chunk_reader_peak(rd);
    chunk_reader_free(rd);
    return k == 0 ? 0 : -1;
}

/* Encodes `m` into a store and requires it back byte for byte. */
static bool round_trip(struct chunk_store *s, const struct mf *m, struct chunk_root *r, struct chunk_enc_stats *st) {
    if (encode(s, m, r, st) == -1) return false;
    struct mf got = { 0 };
    const int rc = read_back(s, r, &got, NULL);
    if (rc == -1) printf("      read back: %s\n", belay_err_msg());
    const bool same = rc == 0 && got.n == m->n && memcmp(got.p, m->p, m->n) == 0;
    if (rc == 0 && !same) printf("      read back %zu bytes, wrote %zu\n", got.n, m->n);
    mf_free(&got);
    return same;
}

static void obj_path(const uint8_t name[32], char *out, size_t cap) {
    char hex[65];
    chunk_hex(name, hex);
    snprintf(out, cap, "%s/objects/%.2s/%s", g_dir, hex, hex + 2);
}

/* The object's payload (checked by the store). */
static bool payload_of(struct chunk_store *s, const uint8_t name[32], struct chunk_obj *o) {
    if (chunk_store_get(s, name, o) != 0) {
        printf("      get: %s\n", belay_err_msg());
        return false;
    }
    return true;
}

/* The items of the root frame (a D object) whose name is `name`, in order:
 * their tags into tags[] and copies of their bodies. */
struct found { int n; enum chunk_tag tag[4]; uint8_t *body[4]; size_t len[4]; };
static void found_free(struct found *f) {
    for (int i = 0; i < f->n; i++) free(f->body[i]);
    f->n = 0;
}
static bool items_named(const uint8_t *frame, size_t len, const char *name, struct found *f) {
    static struct chunk_items it;
    static struct belay_entry e;
    struct chunk_item item;
    f->n = 0;
    if (chunk_items_begin(&it, frame, len) == -1) return false;
    int k;
    while ((k = chunk_items_next(&it, &item, &e)) == 1) {
        if (item.name_len != strlen(name) || memcmp(item.name, name, item.name_len) != 0 || f->n == 4) continue;
        f->tag[f->n] = item.tag;
        f->body[f->n] = malloc(item.body_len + 1);
        memcpy(f->body[f->n], item.body, item.body_len);
        f->len[f->n] = item.body_len;
        f->n++;
    }
    return k == 0;
}

static int count_files(const char *dir) {
    char cmd[800];
    snprintf(cmd, sizeof cmd, "find '%s' -type f | wc -l", dir);
    FILE *p = popen(cmd, "r");
    int n = -1;
    if (p != NULL) {
        if (fscanf(p, "%d", &n) != 1) n = -1;
        pclose(p);
    }
    return n;
}

static void flip_byte(const char *path, long at) {
    const int fd = open(path, O_RDWR);
    if (fd == -1) return;
    struct stat st;
    fstat(fd, &st);
    const long off = at >= 0 ? at : (long)st.st_size + at;
    unsigned char b;
    if (pread(fd, &b, 1, off) == 1) {
        b ^= 0x5a;
        if (pwrite(fd, &b, 1, off) != 1) abort();
    }
    close(fd);
}

/* ======================================================================= */
/* CH-2 and the byte layout: what one object is.                            */

/* The pin's layout, field by field, for two entries of one frame. */
TEST(two_entries_encode_to_the_pins_bytes) {
    const int fd = fresh();
    struct chunk_store *s = store_at(fd);
    REQUIRE(s != NULL);
    struct mf m = { 0 };
    put_header(&m, 5);
    static struct belay_entry e;
    memset(&e, 0, sizeof e);
    e.path[0] = 'a';
    e.path_len = 1;
    e.type = BELAY_T_REG;
    e.mode = 0100644;
    e.uid = e.gid = 1000;
    e.size = 5;
    e.mtime_ns = e.ctime_ns = 1700000000000000000LL;
    e.ino = 42;
    e.dev = 2049;
    e.nlink = 1;
    e.has_hash = e.has_stored = true;
    memset(e.sha256_hex, '1', 64);
    memset(e.stored_hex, '1', 64);
    mf_entry(&m, &e);
    e.path[1] = 'b';
    e.path_len = 2;
    e.size = 6;
    e.mtime_ns = e.ctime_ns = 1700000000000001000LL;
    e.ino = 43;
    e.has_stored = false;
    memset(e.sha256_hex, '2', 64);
    mf_entry(&m, &e);
    mf_str(&m, "{\"belay_manifest_end\":2}");
    struct chunk_root r = { 0 };
    REQUIRE(round_trip(s, &m, &r, NULL));

    uint8_t want[200];
    size_t w = 0;
    const uint8_t one[] = {
        0x02,                               /* two items */
        0x00, 0x00, 0x01, 'a',              /* E, a name sharing 0 bytes, 1 byte: "a" */
        0xa0, 0x10,                         /* presence: sha256 (bit 5), stored (bit 11) */
        0x00,                               /* reg */
        0xa0, 0x01,                         /* same: ctime = mtime (32), stored = sha256 (128) */
        0xa4, 0x83, 0x02,                   /* mode 33188 */
        0xe8, 0x07, 0xe8, 0x07,             /* uid, gid 1000 */
        0x01,                               /* nlink */
        0x81, 0x10,                         /* dev 2049 */
        0x05,                               /* size */
        0x80, 0x80, 0xd0, 0xe2, 0xc6, 0xbf, 0xce, 0x97, 0x2f,   /* mtime: 2 x 1.7e18 */
        0x54,                               /* ino: 2 x 42 */
    };
    memcpy(want, one, sizeof one);
    w = sizeof one;
    memset(want + w, 0x11, 32);
    w += 32;                                /* sha256; stored is the same */
    const uint8_t two[] = {
        0x00, 0x01, 0x01, 'b',              /* E, sharing "a", then "b" */
        0x20,                               /* presence: sha256 */
        0x00,
        0x3f,                               /* same: mode uid gid nlink dev, ctime = mtime */
        0x06,                               /* size */
        0xd0, 0x0f,                         /* mtime: 2 x 1000 */
        0x02,                               /* ino: 2 x 1 */
    };
    memcpy(want + w, two, sizeof two);
    w += sizeof two;
    memset(want + w, 0x22, 32);
    w += 32;

    struct chunk_obj o = { 0 };
    REQUIRE(payload_of(s, r.object, &o));
    ASSERT_EQ_INT(CHUNK_KIND_D, o.kind);
    ASSERT_EQ_INT(2, o.nitems);
    ASSERT_EQ_INT(w, o.len);
    ASSERT_TRUE(o.len == w && memcmp(o.payload, want, w) == 0);
    /* Named by sha256(kind byte || payload), filed under its first two digits. */
    uint8_t buf[201];
    buf[0] = CHUNK_KIND_D;
    memcpy(buf + 1, want, w);
    char hex[65], got[65];
    hexof(buf, w + 1, hex);
    chunk_hex(r.object, got);
    ASSERT_EQ_STR(hex, got);
    char path[700];
    obj_path(r.object, path, sizeof path);
    struct stat st;
    ASSERT_EQ_INT(0, stat(path, &st));
    chunk_obj_free(&o);
    chunk_root_free(&r);
    mf_free(&m);
    chunk_store_close(s);
    close(fd);
}

/* The header: BLYO, version 1, the kind, 0, then four 32-bit fields, little
 * endian; the file is exactly the header and the compressed length. */
TEST(object_file_is_header_and_its_compressed_length) {
    const int fd = fresh();
    struct chunk_store *s = store_at(fd);
    REQUIRE(s != NULL);
    struct tree t = { 0 };
    t_dir(&t, "d", 10);
    struct mf m = { 0 };
    t_manifest(&t, &m);
    struct chunk_root r = { 0 };
    REQUIRE(round_trip(s, &m, &r, NULL));
    char path[700];
    obj_path(r.object, path, sizeof path);
    FILE *f = fopen(path, "rb");
    REQUIRE(f != NULL);
    uint8_t h[24];
    REQUIRE(fread(h, 1, 24, f) == 24);
    fseek(f, 0, SEEK_END);
    const long size = ftell(f);
    fclose(f);
    ASSERT_TRUE(memcmp(h, "BLYO", 4) == 0);
    ASSERT_EQ_INT(1, h[4]);
    ASSERT_EQ_INT(CHUNK_KIND_D, h[5]);
    ASSERT_EQ_INT(0, h[6] | h[7]);
    const uint32_t len = (uint32_t)h[8] | (uint32_t)h[9] << 8 | (uint32_t)h[10] << 16 | (uint32_t)h[11] << 24;
    const uint32_t zlen = (uint32_t)h[20] | (uint32_t)h[21] << 8 | (uint32_t)h[22] << 16 | (uint32_t)h[23] << 24;
    ASSERT_EQ_INT(24 + (long)zlen, size);
    struct chunk_obj o = { 0 };
    REQUIRE(payload_of(s, r.object, &o));
    ASSERT_EQ_INT(o.len, len);
    const uint32_t crc = (uint32_t)h[16] | (uint32_t)h[17] << 8 | (uint32_t)h[18] << 16 | (uint32_t)h[19] << 24;
    ASSERT_EQ_INT(chunk_crc32(o.payload, o.len), crc);
    /* zlib's CRC-32 of "123456789" is cbf43926. */
    ASSERT_EQ_INT(0xcbf43926u, chunk_crc32("123456789", 9));
    chunk_obj_free(&o);
    chunk_root_free(&r);
    mf_free(&m);
    t_free(&t);
    chunk_store_close(s);
    close(fd);
}

/* CH-1, CH-2: a reader written from the pin alone (scripts/chunk-model/,
 * Python, -I) hashes every object in the store against its name and rebuilds
 * every root, byte for byte. The fixtures between them hold every item kind,
 * segments and lists, root and racy lines, a path that is not UTF-8 and lines
 * kept verbatim. */
static void fixture_mixed(struct mf *m);
static void fixture_big(struct mf *m, int n, const char *extra);
TEST(independent_reader_rebuilds_every_root) {
    if (system("python3 -c 'import zlib' >/dev/null 2>&1") != 0) SKIP("python3 is not installed");
    const int fd = fresh();
    struct chunk_store *s = store_at(fd);
    REQUIRE(s != NULL);
    struct mf ms[3] = { { 0 } };
    fixture_mixed(&ms[0]);
    fixture_big(&ms[1], 40000, NULL);
    struct tree t = { 0 };
    t_dir(&t, "x", 3);
    t_dir(&t, "x/y", 70);
    t_manifest(&t, &ms[2]);
    for (int i = 0; i < 3; i++) {
        struct chunk_root r = { 0 };
        REQUIRE(round_trip(s, &ms[i], &r, NULL));
        char p[700];
        snprintf(p, sizeof p, "%s/root%d", g_dir, i);
        FILE *f = fopen(p, "wb");
        REQUIRE(f != NULL);
        fwrite(r.rec, 1, r.rec_len, f);
        fclose(f);
        snprintf(p, sizeof p, "%s/expect%d", g_dir, i);
        f = fopen(p, "wb");
        REQUIRE(f != NULL);
        fwrite(ms[i].p, 1, ms[i].n, f);
        fclose(f);
        chunk_root_free(&r);
        mf_free(&ms[i]);
    }
    char cmd[4800];
    snprintf(cmd, sizeof cmd,
             "python3 -I -B scripts/chunk-model/reader.py '%s' '%s/root0' '%s/expect0' '%s/root1' '%s/expect1' "
             "'%s/root2' '%s/expect2' > '%s/model.out' 2>&1",
             g_dir, g_dir, g_dir, g_dir, g_dir, g_dir, g_dir, g_dir);
    const int rc = system(cmd);
    if (rc != 0) {
        snprintf(cmd, sizeof cmd, "sed 's/^/      model: /' '%s/model.out' | head -20", g_dir);
        if (system(cmd) != 0) printf("      (no model output)\n");
    }
    ASSERT_EQ_INT(0, rc);
    t_free(&t);
    chunk_store_close(s);
    close(fd);
}

/* CH-2: names are relative and `dev` is the frame's, so a directory moved
 * elsewhere is the same objects: renaming one of 1,000 entries, whose frame
 * holds a subtree of its own, writes its ancestors' objects alone. */
static void rename_fixture(struct mf *m, const char *name) {
    struct tree t = { 0 };
    char p[256];
    t_add(&t, "a.txt", false);
    t_add(&t, "z.txt", false);
    t_dir(&t, name, 99);
    snprintf(p, sizeof p, "%s/s", name);
    t_dir(&t, p, 899);
    qsort(t.e, t.n, sizeof *t.e, t_cmp);
    put_header(m, 5);
    put_plain(m, ".", true, 0);
    /* Each entry's fields by its path below the renamed directory, so the
     * rename changes the paths alone (and the directory's own line). */
    for (size_t i = 0; i < t.n; i++) {
        const char *q = t.e[i].path;
        const size_t nl = strlen(name);
        const char *rel = strncmp(q, name, nl) == 0 && (q[nl] == '/' || q[nl] == '\0') ? q + nl : q;
        uint64_t k = 0;
        for (const char *c = rel; *c; c++) k = k * 31 + (unsigned char)*c;
        static struct belay_entry e;
        plain_entry(&e, q, t.e[i].dir, k % 100000);
        if (rel != q) hexof(rel, strlen(rel), e.sha256_hex);
        if (e.has_stored) memcpy(e.stored_hex, e.sha256_hex, 65);
        mf_entry(m, &e);
    }
    mf_str(m, "{\"belay_manifest_end\":0}");
    t_free(&t);
}
TEST(renamed_directory_writes_only_its_ancestors) {
    const int fd = fresh();
    struct chunk_store *s = store_at(fd);
    REQUIRE(s != NULL);
    struct mf a = { 0 }, b = { 0 };
    rename_fixture(&a, "D");
    rename_fixture(&b, "renamed_directory");
    struct chunk_root ra = { 0 }, rb = { 0 };
    REQUIRE(round_trip(s, &a, &ra, NULL));
    const size_t before = chunk_store_stats(s)->written;
    ASSERT_TRUE(before >= 3);   /* the root, D's frame, D/s's (at least) */
    REQUIRE(round_trip(s, &b, &rb, NULL));
    /* The root's frame holds D's item: the one object an ancestor has. */
    ASSERT_EQ_INT(1, chunk_store_stats(s)->written - before);
    chunk_root_free(&ra);
    chunk_root_free(&rb);
    mf_free(&a);
    mf_free(&b);
    chunk_store_close(s);
    close(fd);
}

/* ======================================================================= */
/* CH-3: structural only when it reproduces the line, else verbatim.         */

static uint64_t g_rng = 88172645463325252ULL;
static uint64_t rnd(void) {
    g_rng ^= g_rng << 13;
    g_rng ^= g_rng >> 7;
    g_rng ^= g_rng << 17;
    return g_rng;
}
static void rnd_hex(char *out, size_t digits) {
    for (size_t i = 0; i < digits; i++) out[i] = "0123456789abcdef"[rnd() % 16];
    out[digits] = '\0';
}
static const int64_t T_EDGE[] = { 0, -1, 1, INT64_MIN, INT64_MAX, -1000000007, 1700000000123456789LL };
static const uint64_t U_EDGE[] = { 0, 1, UINT64_MAX, UINT64_MAX - 1, 1ULL << 63, 4294967295ULL, 12345 };

/* A random entry that the schema accepts, of every type and shape. */
static void random_entry(struct belay_entry *e, const char *path) {
    memset(e, 0, sizeof *e);
    e->path_len = strlen(path);
    memcpy(e->path, path, e->path_len);
    e->type = (enum belay_entry_type)(rnd() % 7);
    static const uint32_t ifmt[7] = { 0100000, 040000, 0120000, 010000, 0140000, 060000, 020000 };
    e->mode = ifmt[e->type] | (uint32_t)(rnd() % 07777);
    e->uid = rnd() % 3 ? 1000 : (uint32_t)rnd();
    e->gid = rnd() % 3 ? 1000 : (uint32_t)rnd();
    e->size = rnd() % 4 ? rnd() % 100000 : U_EDGE[rnd() % 7];
    e->mtime_ns = rnd() % 3 ? 1700000000000000000LL + (int64_t)(rnd() % 1000000000) : T_EDGE[rnd() % 7];
    e->ctime_ns = rnd() % 2 ? e->mtime_ns : rnd() % 2 ? T_EDGE[rnd() % 7] : e->mtime_ns > 0 ? e->mtime_ns - 17 : e->mtime_ns + 17;
    e->ino = rnd() % 3 ? rnd() % 1000000 : U_EDGE[rnd() % 7];
    e->dev = rnd() % 4 ? 2049 : U_EDGE[rnd() % 7];
    e->nlink = rnd() % 3 ? 1 : U_EDGE[rnd() % 7];
    const bool extras = rnd() % 2;
    if (extras && rnd() % 2) { e->has_iflags = true; e->iflags = rnd() % 2 ? 0x80000 : U_EDGE[rnd() % 7]; }
    if (extras && rnd() % 3 == 0) {
        e->has_xattrs = true;
        rnd_hex(e->xattrs_sha256_hex, 64);
        if (rnd() % 2) {
            char h1[65], h2[65];
            rnd_hex(h1, 64);
            rnd_hex(h2, 64);
            e->xattrs_inline = true;
            e->xattrs_len = (size_t)snprintf(e->xattrs, sizeof e->xattrs, "\"system.posix_acl_access=%s\",\"user.x=%s\"", h1, h2);
        }
    } else if (extras && rnd() % 5 == 0) {
        e->xattrs_unknown = true;
    }
    switch (e->type) {
    case BELAY_T_REG:
        if (extras && !e->xattrs_unknown && rnd() % 4 == 0) {
            e->has_caps = true;
            rnd_hex(e->caps_hex, 2 * (1 + rnd() % 20));
        }
        switch (rnd() % 5) {
        case 0: e->unverified = true; if (rnd() % 2) e->unstable = true; break;
        case 1: e->meta = true; break;
        case 2: e->has_hash = true; rnd_hex(e->sha256_hex, 64); e->writer_open = true; break;
        case 3: e->has_hash = true; rnd_hex(e->sha256_hex, 64); e->sealed = true; break;
        default:
            e->has_hash = true;
            rnd_hex(e->sha256_hex, 64);
            if (rnd() % 2) { e->has_stored = true; memcpy(e->stored_hex, e->sha256_hex, 65); }
            break;
        }
        if (rnd() % 7 == 0) e->raced = true;
        break;
    case BELAY_T_DIR:
        switch (rnd() % 6) {
        case 0: e->unreadable = true; if (rnd() % 2) e->raced = true; break;
        case 1: e->unstable = true; break;
        case 2: e->not_read = true; e->size = 0; e->mtime_ns = e->ctime_ns = 0; e->nlink = 0; break;
        case 3: e->partial = true; break;
        default: break;
        }
        break;
    case BELAY_T_LNK: {
        e->has_link_target = true;
        e->link_target_len = 1 + rnd() % 40;
        for (size_t i = 0; i < e->link_target_len; i++) {
            const uint64_t c = rnd() % 10;
            e->link_target[i] = c == 0 ? (char)0xff : c == 1 ? '\n' : c == 2 ? '"' : (char)('a' + rnd() % 26);
        }
        e->size = e->link_target_len;
        if (rnd() % 3 == 0) e->target_outside_scope = true;
        break;
    }
    case BELAY_T_BLK: case BELAY_T_CHR:
        e->has_rdev = true;
        e->rdev = rnd() % 2 ? 0x801 : U_EDGE[rnd() % 7];
        break;
    case BELAY_T_FIFO: case BELAY_T_SOCK:
        break;
    }
}

/* ES-1: every entry the reader gives decoded is the one its line gives, byte
 * for byte, or is refused as its line is. How many it gave. */
static size_t items_are_their_lines(struct chunk_store *s, const struct chunk_root *r) {
    struct chunk_reader *items = chunk_reader_open(s, r), *lines = chunk_reader_open(s, r);
    static struct belay_entry e;
    static char copy[BELAY_MANIFEST_LINE_MAX + 2];
    size_t given = 0;
    for (;;) {
        const struct belay_entry *d = NULL;
        const char *l1 = NULL, *l2 = NULL;
        size_t n1 = 0, n2 = 0;
        const int a = chunk_reader_item(items, &d, &l1, &n1), b = chunk_reader_next(lines, &l2, &n2);
        if ((a != 0) != (b != 0) || a < 0 || b < 0) { BELAY_FAIL("%s", "an item where no line is, or a line where no item is"); break; }
        if (a == 0) break;
        if (a == CHUNK_LINE) {
            if (n1 != n2 || memcmp(l1, l2, n1) != 0) { BELAY_FAIL("a line given as another: %.*s", (int)n2, l2); break; }
            continue;
        }
        struct obj o;
        memcpy(copy, l2, n2);
        copy[n2] = '\0';
        const int by_line = lex_object(copy, n2, &o) == -1 ? -1 : decode_entry(&o, 5, &e), by_item = check_entry(5, d);
        if (by_line != by_item || (by_line == 0 && memcmp(d, &e, sizeof e) != 0)) { BELAY_FAIL("an entry is not its line's: %s", copy); break; }
        given++;
    }
    belay_err_clear();
    chunk_reader_free(items);
    chunk_reader_free(lines);
    return given;
}

/* ES-1: an entry no line may be is refused decoded too, whichever rule it
 * breaks: `break_it` breaks a plain file's. */
static void no_dots(struct belay_entry *e) { memcpy(e->path, "d/..", 5); e->path_len = 4; }
static void meta_and_hash(struct belay_entry *e) { e->meta = true; }
static void partial_file(struct belay_entry *e) { e->partial = true; }
static void odd_caps(struct belay_entry *e) { e->has_caps = true; memcpy(e->caps_hex, "abc", 4); }
static void file_as_link(struct belay_entry *e) { e->has_link_target = true; memcpy(e->link_target, "x", 2); e->link_target_len = 1; }
static void unsorted_xattrs(struct belay_entry *e) {
    e->has_xattrs = e->xattrs_inline = true;
    char h[65];
    hexof("v", 1, h);
    hexof("v", 1, e->xattrs_sha256_hex);
    e->xattrs_len = (size_t)snprintf(e->xattrs, sizeof e->xattrs, "\"user.b=%s\",\"user.a=%s\"", h, h);
}
/* A source of three entries, the last as a case breaks it. */
static struct belay_entry g_src[3];
static int g_src_at;
static int src_next(void *c, const struct belay_entry **e, const char **line, size_t *len) {
    (void)c;
    static const char HEAD[] = "{\"belay_manifest\":5,\"created_ns\":1,\"scopes\":[\"/s\"],\"hash\":\"sha256\",\"hash_max_bytes\":67108864,"
                               "\"store_max_bytes\":65536,\"excluded\":[],\"walk_start_ns\":1,\"source\":null,\"roots\":0,\"basis\":\"walk\"}";
    const int at = g_src_at++;
    if (at >= 1 && at <= 3) { *e = &g_src[at - 1]; return BELAY_SRC_ENTRY; }
    static const char END[] = "{\"belay_manifest_end\":3,\"vanished\":0,\"unreadable\":0,\"unstable\":0,\"mounts\":0,\"raced\":0,"
                              "\"trusted\":0,\"reference\":\"none\",\"read_all\":\"check\",\"writer_open\":0,\"unguarded\":0,"
                              "\"not_read\":0,\"meta\":0,\"sealed\":0,\"carried\":0,\"racy\":0}";
    *line = at == 0 ? HEAD : END;
    *len = at == 0 ? sizeof HEAD - 1 : sizeof END - 1;
    return at == 0 || at == 4 ? BELAY_SRC_LINE : 0;
}
static int src_open(const char *path, struct belay_manifest_source *out) {
    (void)path;
    g_src_at = 0;
    *out = (struct belay_manifest_source){ .next = src_next };
    return 0;
}

TEST(an_entry_no_line_may_be_is_refused_decoded_too) {
    static void (*const BREAK[])(struct belay_entry *) = { no_dots, meta_and_hash, partial_file, odd_caps, file_as_link, unsorted_xattrs };
    enum { N = sizeof BREAK / sizeof *BREAK };
    char path[600];
    close(fresh());
    snprintf(path, sizeof path, "%s/root", g_dir);
    FILE *f = fopen(path, "w");
    REQUIRE(f != NULL);
    fputs("{\"belay_root\":1}\n", f);
    fclose(f);
    int (*const was)(const char *, struct belay_manifest_source *) = belay_manifest_root_open;
    belay_manifest_root_open = src_open;
    for (size_t k = 0; k <= N; k++) {           /* the last: nothing broken */
        static struct belay_entry e;
        static char line[BELAY_MANIFEST_LINE_MAX + 2];
        plain_entry(&g_src[0], ".", true, 0);
        plain_entry(&g_src[1], "d", true, 1);
        plain_entry(&g_src[2], "d/f", false, 3);
        if (k < N) BREAK[k](&g_src[2]);
        size_t n;
        struct obj o;
        REQUIRE(entry_serialize(&g_src[2], line, sizeof line, &n) == 0);
        const bool line_ok = lex_object(line, n - 1, &o) == 0 && decode_entry(&o, 5, &e) == 0;
        const bool xattrs_ok = entry_xattrs(&g_src[2]) == 0;
        struct belay_manifest_reader *r = NULL;
        REQUIRE(belay_manifest_open(path, &r) == 0);
        int got;
        while ((got = belay_manifest_next(r, &e)) == 1) {}
        if (line_ok != (k == N) || (got == 0 && xattrs_ok) != line_ok)
            BELAY_FAIL("case %zu: its line is %s, it is %s: %s", k, line_ok ? "read" : "refused", got == 0 ? "read" : "refused", belay_err_msg());
        belay_manifest_close(r);
        belay_err_clear();
    }
    belay_manifest_root_open = was;
}

/* Generated entries of every type and edge value, in directories of every
 * size: each read back byte for byte, nearly all of them structurally. */
TEST(generated_entries_round_trip) {
    const int fd = fresh();
    struct chunk_store *s = store_at(fd);
    REQUIRE(s != NULL);
    for (int round = 0; round < 4; round++) {
        struct tree t = { 0 };
        char p[512];
        for (int d = 0; d < 30; d++) {
            snprintf(p, sizeof p, "d%02d", d);
            t_add(&t, p, true);
            const int n = (int)(rnd() % (d % 5 == 0 ? 400 : 70));
            for (int i = 0; i < n; i++) {
                const bool odd = rnd() % 17 == 0;
                snprintf(p, sizeof p, "d%02d/%s%05d%s", d, odd ? "\xff" : "n", i, odd ? "\x01\"" : "");
                t_add(&t, p, false);
            }
        }
        qsort(t.e, t.n, sizeof *t.e, t_cmp);
        struct mf m = { 0 };
        put_header(&m, 5);
        put_plain(&m, ".", true, 0);
        size_t entries = 1;
        for (size_t i = 0; i < t.n; i++) {
            static struct belay_entry e;
            if (t.e[i].dir) plain_entry(&e, t.e[i].path, true, i);
            else random_entry(&e, t.e[i].path);
            mf_entry(&m, &e);
            entries++;
        }
        mf_str(&m, "{\"belay_manifest_end\":0}");
        struct chunk_root r = { 0 };
        struct chunk_enc_stats st = { 0 };
        ASSERT_TRUE(round_trip(s, &m, &r, &st));
        ASSERT_EQ_INT(entries, st.e_items + st.v_items);
        ASSERT_TRUE(st.e_items * 100 >= entries * 99);
        ASSERT_TRUE(items_are_their_lines(s, &r) * 100 >= entries * 99);
        chunk_root_free(&r);
        mf_free(&m);
        t_free(&t);
    }
    chunk_store_close(s);
    close(fd);
}

/* A line the structural form does not reproduce is kept as it is: a
 * version-4 key in a version-3 manifest (the reader of v3 does not know it),
 * an unknown key, a key out of order. */
TEST(lines_the_codec_cannot_reproduce_are_kept_verbatim) {
    const int fd = fresh();
    struct chunk_store *s = store_at(fd);
    REQUIRE(s != NULL);
    struct mf m = { 0 };
    put_header(&m, 3);
    put_plain(&m, ".", true, 0);
    static struct belay_entry e;
    plain_entry(&e, "a", false, 1);
    e.writer_open = true;
    e.has_stored = false;
    mf_entry(&m, &e);                                       /* writer_open: v4's */
    plain_entry(&e, "b", false, 2);
    static char line[BELAY_MANIFEST_LINE_MAX + 2];
    size_t n;
    REQUIRE(entry_serialize(&e, line, sizeof line, &n) == 0);
    memcpy(line + n - 2, ",\"later\":7}", 11);
    mf_put(&m, line, n - 2 + 11);                           /* a key from the future */
    mf_str(&m, "{\"path\":\"c\",\"mode\":33188,\"type\":\"reg\",\"uid\":0,\"gid\":0,\"size\":0,\"mtime_ns\":0,"
               "\"ctime_ns\":0,\"ino\":1,\"dev\":1,\"nlink\":1,\"unverified\":true}");  /* out of order */
    plain_entry(&e, "d", false, 3);
    mf_entry(&m, &e);                                       /* an ordinary one */
    mf_str(&m, "{\"belay_manifest_end\":4}");
    struct chunk_root r = { 0 };
    struct chunk_enc_stats st = { 0 };
    ASSERT_TRUE(round_trip(s, &m, &r, &st));
    ASSERT_EQ_INT(3, st.v_items);
    ASSERT_EQ_INT(2, st.e_items);
    chunk_root_free(&r);
    mf_free(&m);
    chunk_store_close(s);
    close(fd);
}

/* The round trip guards the codec against itself: an entry whose coded bytes
 * do not give its line back (a codec that drifted, stood for by a hook that
 * changes the type byte) is kept verbatim, and reads back the same. */
static void flip_type(uint8_t *bytes, size_t n) {
    if (n > 1) bytes[1] ^= 1;   /* the type, or the presence bitmap's second byte: either changes the line */
}
TEST(an_entry_the_codec_does_not_give_back_is_kept_verbatim) {
    const int fd = fresh();
    struct chunk_store *s = store_at(fd);
    REQUIRE(s != NULL);
    struct tree t = { 0 };
    t_dir(&t, "d", 5);
    struct mf m = { 0 };
    t_manifest(&t, &m);
    struct chunk_root r = { 0 };
    struct chunk_enc_stats st = { 0 };
    chunk_entry_fault = flip_type;
    const bool same = round_trip(s, &m, &r, &st);
    chunk_entry_fault = NULL;
    ASSERT_TRUE(same);
    ASSERT_EQ_INT(0, st.e_items);
    ASSERT_EQ_INT(7, st.v_items);
    chunk_root_free(&r);
    mf_free(&m);
    t_free(&t);
    chunk_store_close(s);
    close(fd);
}

/* ======================================================================= */
/* CH-4, IN-1: inlined when at most T entries and B bytes, from the subtree alone. */

TEST(subtree_of_64_entries_is_inlined_65_is_an_object) {
    const int fd = fresh();
    struct chunk_store *s = store_at(fd);
    REQUIRE(s != NULL);
    struct tree t = { 0 };
    t_dir(&t, "a", 64);
    t_dir(&t, "b", 65);
    t_dir(&t, "c", 40);
    t_dir(&t, "c/d", 23);       /* c's subtree: 40 + 1 + 23 = 64 lines */
    struct mf m = { 0 };
    t_manifest(&t, &m);
    struct chunk_root r = { 0 };
    struct chunk_enc_stats st = { 0 };
    REQUIRE(round_trip(s, &m, &r, &st));
    struct chunk_obj o = { 0 };
    REQUIRE(payload_of(s, r.object, &o));
    struct found f = { 0 };
    REQUIRE(items_named(o.payload, o.len, "a", &f));
    ASSERT_EQ_INT(2, f.n);
    if (f.n == 2) { ASSERT_EQ_INT(CHUNK_E, f.tag[0]); ASSERT_EQ_INT(CHUNK_I, f.tag[1]); }
    found_free(&f);
    REQUIRE(items_named(o.payload, o.len, "b", &f));
    ASSERT_EQ_INT(2, f.n);
    if (f.n == 2) ASSERT_EQ_INT(CHUNK_S, f.tag[1]);
    found_free(&f);
    REQUIRE(items_named(o.payload, o.len, "c", &f));
    ASSERT_EQ_INT(2, f.n);
    if (f.n == 2) ASSERT_EQ_INT(CHUNK_I, f.tag[1]);
    found_free(&f);
    ASSERT_EQ_INT(3, st.inlined);   /* a, c, c/d */
    chunk_obj_free(&o);
    chunk_root_free(&r);
    mf_free(&m);
    t_free(&t);
    chunk_store_close(s);
    close(fd);
}

/* B: a subtree of 10 entries with one line of 20 KiB is an object. */
TEST(subtree_over_16k_is_an_object) {
    const int fd = fresh();
    struct chunk_store *s = store_at(fd);
    REQUIRE(s != NULL);
    struct mf m = { 0 };
    put_header(&m, 5);
    put_plain(&m, ".", true, 0);
    put_plain(&m, "e", true, 1);
    char p[64];
    for (int i = 0; i < 9; i++) {
        snprintf(p, sizeof p, "e/f%d", i);
        put_plain(&m, p, false, (uint64_t)i + 2);
    }
    static char big[20 * 1024 + 64];
    int k = snprintf(big, sizeof big, "{\"path\":\"e/g\",\"pad\":\"");
    memset(big + k, 'x', 20 * 1024);
    k += 20 * 1024;
    k += snprintf(big + k, sizeof big - (size_t)k, "\"}");
    mf_put(&m, big, (size_t)k);
    mf_str(&m, "{\"belay_manifest_end\":0}");
    struct chunk_root r = { 0 };
    REQUIRE(round_trip(s, &m, &r, NULL));
    struct chunk_obj o = { 0 };
    REQUIRE(payload_of(s, r.object, &o));
    struct found f = { 0 };
    REQUIRE(items_named(o.payload, o.len, "e", &f));
    ASSERT_EQ_INT(2, f.n);
    if (f.n == 2) ASSERT_EQ_INT(CHUNK_S, f.tag[1]);
    found_free(&f);
    chunk_obj_free(&o);
    chunk_root_free(&r);
    mf_free(&m);
    chunk_store_close(s);
    close(fd);
}

/* Stability: one file added to a 64-entry subtree flips that subtree alone;
 * every sibling's items are the same bytes. */
static void siblings(struct mf *m, int first) {
    struct tree t = { 0 };
    char p[32];
    t_dir(&t, "a", first);
    for (int i = 1; i <= 5; i++) {
        snprintf(p, sizeof p, "s%d", i);
        t_dir(&t, p, 30);
    }
    t_manifest(&t, m);
    t_free(&t);
}
TEST(one_file_added_changes_no_siblings_item) {
    const int fd = fresh();
    struct chunk_store *s = store_at(fd);
    REQUIRE(s != NULL);
    struct mf a = { 0 }, b = { 0 };
    siblings(&a, 64);
    siblings(&b, 65);
    struct chunk_root ra = { 0 }, rb = { 0 };
    REQUIRE(round_trip(s, &a, &ra, NULL));
    REQUIRE(round_trip(s, &b, &rb, NULL));
    struct chunk_obj oa = { 0 }, ob = { 0 };
    REQUIRE(payload_of(s, ra.object, &oa));
    REQUIRE(payload_of(s, rb.object, &ob));
    struct found fa = { 0 }, fb = { 0 };
    REQUIRE(items_named(oa.payload, oa.len, "a", &fa));
    REQUIRE(items_named(ob.payload, ob.len, "a", &fb));
    ASSERT_TRUE(fa.n == 2 && fb.n == 2 && fa.tag[1] == CHUNK_I && fb.tag[1] == CHUNK_S);
    found_free(&fa);
    found_free(&fb);
    for (int i = 1; i <= 5; i++) {
        char nm[16];
        snprintf(nm, sizeof nm, "s%d", i);
        REQUIRE(items_named(oa.payload, oa.len, nm, &fa));
        REQUIRE(items_named(ob.payload, ob.len, nm, &fb));
        ASSERT_EQ_INT(fa.n, fb.n);
        for (int j = 0; j < fa.n && j < fb.n; j++) {
            ASSERT_EQ_INT(fa.tag[j], fb.tag[j]);
            ASSERT_TRUE(fa.len[j] == fb.len[j] && memcmp(fa.body[j], fb.body[j], fa.len[j]) == 0);
        }
        found_free(&fa);
        found_free(&fb);
    }
    chunk_obj_free(&oa);
    chunk_obj_free(&ob);
    chunk_root_free(&ra);
    chunk_root_free(&rb);
    mf_free(&a);
    mf_free(&b);
    chunk_store_close(s);
    close(fd);
}

/* ======================================================================= */
/* CH-4a, SP-1: segments, lists, and M.                                       */

/* A header, ".", "big" and n files in it; `extra`, a name, added in order. */
static void fixture_big(struct mf *m, int n, const char *extra) {
    put_header(m, 5);
    put_plain(m, ".", true, 0);
    put_plain(m, "big", true, 1);
    char p[64];
    for (int i = 0; i < n; i++) {
        snprintf(p, sizeof p, "big/f%07d", i);
        put_plain(m, p, false, (uint64_t)i + 2);
        if (extra != NULL && i == n / 2) {
            snprintf(p, sizeof p, "big/f%07d%s", i, extra);
            put_plain(m, p, false, 999999999);
        }
    }
    put_plain(m, "zz", false, (uint64_t)n + 5);
    mf_str(m, "{\"belay_manifest_end\":0}");
}

/* Every object of the store at most M, its header's word for it. */
static int largest_payload(struct chunk_store *s, size_t *largest) {
    char dir[700];
    snprintf(dir, sizeof dir, "%s/objects", g_dir);
    DIR *d = opendir(dir);
    if (d == NULL) return -1;
    int n = 0;
    *largest = 0;
    for (struct dirent *x; (x = readdir(d)) != NULL;) {
        if (strlen(x->d_name) != 2) continue;
        char sub[1100];
        snprintf(sub, sizeof sub, "%s/%s", dir, x->d_name);
        DIR *e = opendir(sub);
        if (e == NULL) continue;
        for (struct dirent *y; (y = readdir(e)) != NULL;) {
            if (strlen(y->d_name) != 62) continue;
            char hex[65];
            uint8_t name[32];
            snprintf(hex, sizeof hex, "%.2s%.62s", x->d_name, y->d_name);
            if (chunk_unhex(hex, name) == -1) { n = -1; break; }
            struct chunk_obj o = { 0 };
            if (chunk_store_get(s, name, &o) != 0) { n = -1; break; }
            if (o.len > *largest) *largest = o.len;
            chunk_obj_free(&o);
            n++;
        }
        closedir(e);
        if (n < 0) break;
    }
    closedir(d);
    return n;
}

/* One file added to a 200,000-entry directory writes one segment and the
 * list, and the root above them: at most 2 segment or list objects plus the
 * ancestors. */
TEST(one_file_added_to_a_huge_directory_writes_a_few_objects) {
    const int fd = fresh();
    struct chunk_store *s = store_at(fd);
    REQUIRE(s != NULL);
    struct mf a = { 0 }, b = { 0 };
    fixture_big(&a, 200000, NULL);
    fixture_big(&b, 200000, "x");
    struct chunk_root ra = { 0 }, rb = { 0 };
    struct chunk_enc_stats st = { 0 };
    REQUIRE(round_trip(s, &a, &ra, &st));
    const size_t first = chunk_store_stats(s)->written;
    ASSERT_TRUE(first > 400);   /* about 200,000 / K segments */
    REQUIRE(round_trip(s, &b, &rb, NULL));
    /* f0100000x is no natural cut, so it lands in one segment. */
    ASSERT_TRUE(chunk_crc32("f0100000x", 9) % CHUNK_K >= 1);
    const size_t added = chunk_store_stats(s)->written - first;
    ASSERT_EQ_INT(3, added);
    size_t largest = 0;
    ASSERT_TRUE(largest_payload(s, &largest) > 0);
    ASSERT_TRUE(largest <= CHUNK_M);
    chunk_root_free(&ra);
    chunk_root_free(&rb);
    mf_free(&a);
    mf_free(&b);
    chunk_store_close(s);
    close(fd);
}

/* Lines of 65,536 bytes everywhere, and a frame that only M cuts: no payload
 * passes M, and each is read back. */
static void fixture_deep(struct mf *m, int depth) {
    static char path[4096], line[BELAY_MANIFEST_LINE_MAX + 1];
    put_header(m, 5);
    put_plain(m, ".", true, 0);
    size_t pl = 0;
    for (int d = 0; d < depth; d++) {
        if (pl > 0) path[pl++] = '/';
        path[pl++] = 'd';
        path[pl] = '\0';
        put_plain(m, path, true, (uint64_t)d + 1);
        /* path/a (before path/d): a line of exactly 65,536 bytes, kept verbatim */
        int k = snprintf(line, sizeof line, "{\"path\":\"%s/a\",\"pad\":\"", path);
        const int fill = BELAY_MANIFEST_LINE_MAX - k - 2;
        memset(line + k, 'q' + d % 5, (size_t)fill);
        k += fill;
        line[k++] = '"';
        line[k++] = '}';
        mf_put(m, line, (size_t)k);
    }
    mf_str(m, "{\"belay_manifest_end\":0}");
}
TEST(no_payload_passes_m) {
    const int fd = fresh();
    struct chunk_store *s = store_at(fd);
    REQUIRE(s != NULL);
    struct mf m = { 0 };
    fixture_deep(&m, 127);
    struct chunk_root r = { 0 };
    REQUIRE(round_trip(s, &m, &r, NULL));
    mf_free(&m);
    /* One directory of lines that compress to nothing and never cut by name:
     * M alone cuts it. */
    put_header(&m, 5);
    put_plain(&m, ".", true, 0);
    static char line[BELAY_MANIFEST_LINE_MAX + 1];
    for (int i = 0; i < 12; i++) {
        int k = snprintf(line, sizeof line, "{\"path\":\"w%02d\",\"pad\":\"", i);
        const int fill = 60000;
        memset(line + k, 'w', (size_t)fill);
        k += fill;
        line[k++] = '"';
        line[k++] = '}';
        mf_put(&m, line, (size_t)k);
    }
    mf_str(&m, "{\"belay_manifest_end\":0}");
    struct chunk_root r2 = { 0 };
    REQUIRE(round_trip(s, &m, &r2, NULL));
    size_t largest = 0;
    ASSERT_TRUE(largest_payload(s, &largest) > 0);
    ASSERT_TRUE(largest <= CHUNK_M);
    ASSERT_TRUE(largest > CHUNK_M / 2);
    chunk_root_free(&r);
    chunk_root_free(&r2);
    mf_free(&m);
    chunk_store_close(s);
    close(fd);
}

/* ======================================================================= */
/* CH-5: the root record.                                                     */

/* A v5 manifest with 195 root lines (V5-A1) and one with 65,536 racy lines
 * (V5-A2): each read back byte for byte, through P objects. */
TEST(root_and_racy_lines_round_trip) {
    const int fd = fresh();
    struct chunk_store *s = store_at(fd);
    REQUIRE(s != NULL);
    struct mf m = { 0 };
    mf_str(&m, "{\"belay_manifest\":5,\"roots\":195}");
    char l[256];
    for (int i = 0; i < 195; i++) {
        snprintf(l, sizeof l, "{\"root\":\"home/u%03d/.config\",\"class\":\"%s\",\"found\":%s}", i,
                 i % 3 ? "content" : "metadata", i % 4 ? "true" : "false");
        mf_str(&m, l);
    }
    put_plain(&m, ".", true, 0);
    put_plain(&m, "home", true, 1);
    mf_str(&m, "{\"belay_manifest_end\":2}");
    struct chunk_root r = { 0 };
    REQUIRE(round_trip(s, &m, &r, NULL));
    ASSERT_TRUE(r.has_pre);
    ASSERT_FALSE(r.has_post);
    chunk_root_free(&r);
    mf_free(&m);

    put_header(&m, 5);
    put_plain(&m, ".", true, 0);
    put_plain(&m, "r", true, 1);
    for (int i = 0; i < 65536; i++) {
        snprintf(l, sizeof l, "r/f%05d", i);
        put_plain(&m, l, false, (uint64_t)i + 2);
    }
    for (int i = 0; i < 65536; i++) {
        snprintf(l, sizeof l, "{\"racy\":\"r/f%05d\"}", i);
        mf_str(&m, l);
    }
    mf_str(&m, "{\"belay_manifest_end\":65538,\"racy\":65536}");
    REQUIRE(round_trip(s, &m, &r, NULL));
    ASSERT_FALSE(r.has_pre);
    ASSERT_TRUE(r.has_post);
    chunk_root_free(&r);
    mf_free(&m);
    chunk_store_close(s);
    close(fd);
}

/* Three lines: the record, the header, the trailer; written through a
 * temporary, read back the same, and read with no object opened. */
TEST(root_record_is_three_lines_and_opens_no_object) {
    const int fd = fresh();
    struct chunk_store *s = store_at(fd);
    REQUIRE(s != NULL);
    struct tree t = { 0 };
    t_dir(&t, "d", 100);
    struct mf m = { 0 };
    t_manifest(&t, &m);
    struct chunk_root r = { 0 };
    REQUIRE(round_trip(s, &m, &r, NULL));
    char want_sha[65];
    hexof(m.p, m.n, want_sha);
    char obj[65];
    chunk_hex(r.object, obj);
    char line1[512];
    snprintf(line1, sizeof line1,
             "{\"belay_root\":1,\"object\":\"%s\",\"pre\":null,\"post\":null,\"sha256\":\"%s\",\"size\":%zu,"
             "\"lines\":%zu,\"codec\":\"deflate\"}\n{\"belay_manifest\":5}\n{\"belay_manifest_end\":0}\n",
             obj, want_sha, m.n, m.lines);
    ASSERT_EQ_INT(strlen(line1), r.rec_len);
    ASSERT_TRUE(r.rec_len == strlen(line1) && memcmp(r.rec, line1, r.rec_len) == 0);
    REQUIRE(mkdirat(fd, "cp", 0700) == 0);
    const int cp = openat(fd, "cp", O_RDONLY | O_DIRECTORY);
    REQUIRE(chunk_root_publish(cp, "manifest.root", "cp", &r) == 0);
    char cpdir[700];
    snprintf(cpdir, sizeof cpdir, "%s/cp", g_dir);
    ASSERT_EQ_INT(1, count_files(cpdir));   /* no temporary left */
    char sha[65];
    chunk_root_sha256(&r, sha);
    struct chunk_store *s2 = store_at(fd);
    REQUIRE(s2 != NULL);
    struct chunk_root back = { 0 };
    REQUIRE(chunk_root_load(cp, "manifest.root", "cp", sha, &back) == 0);
    ASSERT_TRUE(back.rec_len == r.rec_len && memcmp(back.rec, r.rec, r.rec_len) == 0);
    ASSERT_TRUE(back.header_len == 20 && memcmp(back.header, "{\"belay_manifest\":5}", 20) == 0);
    ASSERT_TRUE(back.trailer_len == 24 && memcmp(back.trailer, "{\"belay_manifest_end\":0}", 24) == 0);
    ASSERT_EQ_INT(m.n, back.size);
    ASSERT_EQ_INT(m.lines, back.lines);
    ASSERT_EQ_INT(0, chunk_store_stats(s2)->opened);
    chunk_root_free(&back);
    ASSERT_EQ_INT(CHUNK_GONE, chunk_root_load(cp, "missing.root", "cp", NULL, &back));
    chunk_root_free(&back);
    chunk_store_close(s2);
    close(cp);
    chunk_root_free(&r);
    mf_free(&m);
    t_free(&t);
    chunk_store_close(s);
    close(fd);
}

/* ======================================================================= */
/* CH-8': reuse compares; a bad object is replaced.                           */

TEST(unchanged_manifest_writes_no_object) {
    const int fd = fresh();
    struct chunk_store *s = store_at(fd);
    REQUIRE(s != NULL);
    struct mf m = { 0 };
    fixture_mixed(&m);
    struct chunk_root r = { 0 };
    REQUIRE(round_trip(s, &m, &r, NULL));
    const size_t w = chunk_store_stats(s)->written;
    ASSERT_TRUE(w > 0);
    chunk_root_free(&r);
    REQUIRE(round_trip(s, &m, &r, NULL));
    ASSERT_EQ_INT(w, chunk_store_stats(s)->written);
    ASSERT_TRUE(chunk_store_stats(s)->reused >= w);
    ASSERT_EQ_INT(0, chunk_store_stats(s)->healed);
    chunk_root_free(&r);
    mf_free(&m);
    chunk_store_close(s);
    close(fd);
}

/* One flipped byte of an object two checkpoints share: the next capture that
 * produces it replaces it, says so, and both read back. A removed object is
 * written again. */
TEST(flipped_shared_object_is_healed) {
    const int fd = fresh();
    struct chunk_store *s = store_at(fd);
    REQUIRE(s != NULL);
    struct tree t = { 0 };
    t_dir(&t, "shared", 300);
    t_dir(&t, "other", 5);
    struct mf a = { 0 }, b = { 0 };
    t_manifest(&t, &a);
    t_add(&t, "other/new", false);
    t_manifest(&t, &b);
    struct chunk_root ra = { 0 }, rb = { 0 };
    REQUIRE(round_trip(s, &a, &ra, NULL));
    REQUIRE(round_trip(s, &b, &rb, NULL));
    struct chunk_obj o = { 0 };
    REQUIRE(payload_of(s, ra.object, &o));
    struct found f = { 0 };
    REQUIRE(items_named(o.payload, o.len, "shared", &f));
    REQUIRE(f.n == 2 && f.tag[1] == CHUNK_S);
    uint8_t shared[32];
    memcpy(shared, f.body[1], 32);
    found_free(&f);
    chunk_obj_free(&o);
    char path[700];
    obj_path(shared, path, sizeof path);
    flip_byte(path, -3);
    ASSERT_EQ_INT(-1, read_back(s, &ra, NULL, NULL));
    ASSERT_EQ_INT(BELAY_ERR_CORRUPT, belay_err_code());

    const size_t w = chunk_store_stats(s)->written;
    chunk_root_free(&rb);
    REQUIRE(round_trip(s, &b, &rb, NULL));
    ASSERT_EQ_INT(1, chunk_store_stats(s)->healed);
    ASSERT_EQ_INT(w + 1, chunk_store_stats(s)->written);
    char hex[65];
    chunk_hex(shared, hex);
    ASSERT_EQ_STR(hex, chunk_store_stats(s)->healed_first);
    struct mf got = { 0 };
    ASSERT_EQ_INT(0, read_back(s, &ra, &got, NULL));
    ASSERT_TRUE(got.n == a.n && memcmp(got.p, a.p, a.n) == 0);
    mf_free(&got);

    REQUIRE(unlink(path) == 0);
    chunk_root_free(&rb);
    REQUIRE(round_trip(s, &b, &rb, NULL));
    ASSERT_EQ_INT(w + 2, chunk_store_stats(s)->written);
    ASSERT_EQ_INT(1, chunk_store_stats(s)->healed);
    chunk_root_free(&ra);
    chunk_root_free(&rb);
    mf_free(&a);
    mf_free(&b);
    t_free(&t);
    chunk_store_close(s);
    close(fd);
}

/* ======================================================================= */
/* CH-9: the reader checks first and hashes objects alone.                    */

/* A flipped byte of the root's object: nothing past the header comes out. */
TEST(flipped_object_byte_stops_the_reader_before_its_items) {
    const int fd = fresh();
    struct chunk_store *s = store_at(fd);
    REQUIRE(s != NULL);
    struct mf m = { 0 };
    fixture_mixed(&m);
    struct chunk_root r = { 0 };
    REQUIRE(round_trip(s, &m, &r, NULL));
    char path[700];
    obj_path(r.object, path, sizeof path);
    flip_byte(path, 30);
    struct chunk_store *s2 = store_at(fd);
    REQUIRE(s2 != NULL);
    struct mf got = { 0 };
    ASSERT_EQ_INT(-1, read_back(s2, &r, &got, NULL));
    ASSERT_EQ_INT(BELAY_ERR_CORRUPT, belay_err_code());
    ASSERT_EQ_INT(1, got.lines);    /* the header, from the record */
    ASSERT_EQ_INT(-1, chunk_root_check(s2, &r));
    mf_free(&got);
    chunk_store_close(s2);
    chunk_root_free(&r);
    mf_free(&m);
    chunk_store_close(s);
    close(fd);
}

/* The root record is checked against the sha256 recorded for it before
 * anything is read from it: one byte of its trailer line changed refuses it. */
TEST(root_record_is_checked_against_its_sha256) {
    const int fd = fresh();
    struct chunk_store *s = store_at(fd);
    REQUIRE(s != NULL);
    struct mf m = { 0 };
    fixture_mixed(&m);
    struct chunk_root r = { 0 };
    REQUIRE(round_trip(s, &m, &r, NULL));
    REQUIRE(chunk_root_publish(fd, "manifest.root", g_dir, &r) == 0);
    char sha[65];
    chunk_root_sha256(&r, sha);
    char path[700];
    snprintf(path, sizeof path, "%s/manifest.root", g_dir);
    flip_byte(path, -4);    /* in the trailer line */
    struct chunk_root back = { 0 };
    ASSERT_EQ_INT(-1, chunk_root_load(fd, "manifest.root", g_dir, sha, &back));
    ASSERT_EQ_INT(BELAY_ERR_CORRUPT, belay_err_code());
    chunk_root_free(&back);
    chunk_root_free(&r);
    mf_free(&m);
    chunk_store_close(s);
    close(fd);
}

/* CH-5: a record's second line is the manifest's header and its third its
 * trailer; the two swapped is no record belay wrote. */
TEST(root_record_with_header_and_trailer_swapped_is_refused) {
    const int fd = fresh();
    struct chunk_store *s = store_at(fd);
    REQUIRE(s != NULL);
    struct mf m = { 0 };
    fixture_mixed(&m);
    struct chunk_root r = { 0 };
    REQUIRE(round_trip(s, &m, &r, NULL));
    const size_t first = (size_t)(r.header - r.rec);
    char *sw = malloc(r.rec_len);
    memcpy(sw, r.rec, first);
    memcpy(sw + first, r.trailer, r.trailer_len);
    sw[first + r.trailer_len] = '\n';
    memcpy(sw + first + r.trailer_len + 1, r.header, r.header_len);
    sw[r.rec_len - 1] = '\n';
    struct chunk_root back = { 0 };
    ASSERT_EQ_INT(-1, chunk_root_parse(sw, r.rec_len, "swapped", &back));
    ASSERT_EQ_INT(BELAY_ERR_CORRUPT, belay_err_code());
    ASSERT_EQ_INT(0, chunk_root_parse(r.rec, r.rec_len, "as written", &back));
    chunk_root_free(&back);
    free(sw);
    chunk_root_free(&r);
    mf_free(&m);
    chunk_store_close(s);
    close(fd);
}

/* Readers hash no stream (Q13): a root whose logical sha256 is wrong still
 * streams, every object checked (the bytes hashed are the objects' alone);
 * the capture's read-back, chunk_root_check, refuses it. */
TEST(reader_hashes_objects_alone_and_read_back_checks_the_stream) {
    const int fd = fresh();
    struct chunk_store *s = store_at(fd);
    REQUIRE(s != NULL);
    struct mf m = { 0 };
    fixture_big(&m, 20000, NULL);
    struct chunk_root r = { 0 };
    REQUIRE(round_trip(s, &m, &r, NULL));
    ASSERT_EQ_INT(0, chunk_root_check(s, &r));
    struct chunk_store *s2 = store_at(fd);
    REQUIRE(s2 != NULL);
    struct mf got = { 0 };
    r.sha256[0] = r.sha256[0] == '0' ? '1' : '0';
    ASSERT_EQ_INT(0, read_back(s2, &r, &got, NULL));
    ASSERT_TRUE(got.n == m.n);
    const struct chunk_store_stats *x = chunk_store_stats(s2);
    ASSERT_TRUE(x->opened > 50);
    /* Objects are a sixth of the stream here or less: had the stream been
     * hashed, the bytes hashed would pass its size. */
    ASSERT_TRUE(x->hashed_bytes < m.n / 2);
    ASSERT_EQ_INT(-1, chunk_root_check(s2, &r));
    ASSERT_EQ_INT(BELAY_ERR_CORRUPT, belay_err_code());
    r.sha256[0] = r.sha256[0] == '0' ? '1' : '0';
    r.size++;
    ASSERT_EQ_INT(-1, chunk_root_check(s2, &r));
    mf_free(&got);
    chunk_store_close(s2);
    chunk_root_free(&r);
    mf_free(&m);
    chunk_store_close(s);
    close(fd);
}

/* ======================================================================= */
/* CH-9a: the reader's caps, before anything is allocated.                    */

static void put32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
static int plant(const uint8_t name[32], const uint8_t *data, size_t n) {
    char path[700], hex[65];
    chunk_hex(name, hex);
    snprintf(path, sizeof path, "%s/objects/%.2s", g_dir, hex);
    mkdir(path, 0700);
    obj_path(name, path, sizeof path);
    unlink(path);
    FILE *f = fopen(path, "wb");
    if (f == NULL) return -1;
    const size_t w = fwrite(data, 1, n, f);
    fclose(f);
    return w == n ? 0 : -1;
}
/* What get says of a planted file: its code, and whether `words` are in the message. */
static int refused(struct chunk_store *s, const uint8_t name[32], const char *words) {
    struct chunk_obj o = { 0 };
    const int rc = chunk_store_get(s, name, &o);
    if (rc == 0) { chunk_obj_free(&o); return 0; }
    if (belay_err_code() != BELAY_ERR_CORRUPT) return 0;
    if (strstr(belay_err_msg(), words) == NULL) {
        printf("      want \"%s\" in: %s\n", words, belay_err_msg());
        return 0;
    }
    return 1;
}
static int hostile_cases(struct chunk_store *s) {
    int ok = 0;
    uint8_t payload[1000], name[32];
    for (int i = 0; i < 1000; i++) payload[i] = (uint8_t)(i * 7);
    chunk_name(CHUNK_KIND_P, payload, sizeof payload, name);
    uint8_t *file;
    size_t flen;
    if (chunk_object_build(CHUNK_KIND_P, payload, sizeof payload, 1, &file, &flen) == -1) return -1;

    /* A header declaring 2 GiB. */
    uint8_t *bad = malloc(flen + 1);
    memcpy(bad, file, flen);
    put32(bad + 8, 0x80000000u);
    if (plant(name, bad, flen) == 0) ok += refused(s, name, "declared");
    /* A compressed length past deflate's bound for M. */
    memcpy(bad, file, flen);
    put32(bad + 20, (uint32_t)chunk_zbound(CHUNK_M) + 1);
    if (plant(name, bad, flen) == 0) ok += refused(s, name, "declared");
    /* A payload inflating past its declared length. */
    memcpy(bad, file, flen);
    put32(bad + 8, 500);
    if (plant(name, bad, flen) == 0) ok += refused(s, name, "declared length");
    /* A file one byte longer than declared, and one a byte long. */
    memcpy(bad, file, flen);
    bad[flen] = 0;
    if (plant(name, bad, flen + 1) == 0) ok += refused(s, name, "size");
    if (plant(name, bad, 1) == 0) ok += refused(s, name, "header");
    /* One flipped byte of the stream: the stream, its crc or its name refuses it. */
    memcpy(bad, file, flen);
    bad[flen - 2] ^= 0x10;
    if (plant(name, bad, flen) == 0) ok += refused(s, name, "");
    /* The right bytes under another name. */
    uint8_t other[32];
    memcpy(other, name, 32);
    other[31] ^= 1;
    if (plant(other, file, flen) == 0) ok += refused(s, other, "name");
    free(bad);
    free(file);
    /* 8 MiB of zeros declared as M. */
    static uint8_t zeros[8u << 20];
    uint8_t *z;
    size_t zlen;
    if (chunk_deflate(zeros, sizeof zeros, &z, &zlen) == -1) return -1;
    uint8_t *zf = malloc(24 + zlen);
    struct chunk_hdr h = { CHUNK_KIND_P, CHUNK_M, 1, 0, (uint32_t)zlen };
    chunk_hdr_put(zf, &h);
    memcpy(zf + 24, z, zlen);
    if (plant(name, zf, 24 + zlen) == 0) ok += refused(s, name, "declared length");
    free(zf);
    free(z);
    return ok;
}
TEST(hostile_objects_are_refused_within_64_mib) {
    const int fd = fresh();
    struct chunk_store *s = store_at(fd);
    REQUIRE(s != NULL);
#if defined(__linux__) && !defined(__SANITIZE_ADDRESS__)
    fflush(stdout);
    const pid_t pid = fork();
    REQUIRE(pid != -1);
    if (pid == 0) {
        /* 64 MiB more than this process already maps: what the refusals
         * may allocate between them. */
        unsigned long pages = 0;
        FILE *sm = fopen("/proc/self/statm", "r");
        if (sm == NULL || fscanf(sm, "%lu", &pages) != 1) _exit(2);
        fclose(sm);
        const rlim_t cap = (rlim_t)pages * (rlim_t)sysconf(_SC_PAGESIZE) + (64u << 20);
        struct rlimit lim = { cap, cap };
        if (setrlimit(RLIMIT_AS, &lim) == -1) _exit(2);
        const int n = hostile_cases(s);
        fflush(stdout);
        _exit(n == 8 ? 0 : 1);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    ASSERT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 0);
#else
    ASSERT_EQ_INT(8, hostile_cases(s));
#endif
    chunk_store_close(s);
    close(fd);
}

/* ======================================================================= */
/* CH-13: one decompressed object a level.                                    */

/* 127 nested directories each holding a line of 65,536 bytes: the reader
 * holds at most depth x M (it measured 8.3 MB in the prototype). A
 * 200,000-entry directory: a list and a segment, nothing like the
 * manifest's 40 MB; the encoder, likewise, its open frames alone. */
TEST(reader_and_encoder_hold_one_object_a_level) {
    const int fd = fresh();
    struct chunk_store *s = store_at(fd);
    REQUIRE(s != NULL);
    struct mf m = { 0 };
    fixture_deep(&m, 127);
    struct chunk_root r = { 0 };
    struct chunk_enc_stats st = { 0 };
    REQUIRE(encode(s, &m, &r, &st) == 0);
    size_t peak = 0;
    REQUIRE(read_back(s, &r, NULL, &peak) == 0);
    ASSERT_TRUE(peak <= (size_t)CHUNK_DEPTH_MAX * CHUNK_M);
    ASSERT_TRUE(st.peak <= (size_t)CHUNK_DEPTH_MAX * 3 * CHUNK_M);
    ASSERT_TRUE(peak > 0 && st.peak > 0);
    chunk_root_free(&r);
    mf_free(&m);

    fixture_big(&m, 200000, NULL);
    REQUIRE(encode(s, &m, &r, &st) == 0);
    REQUIRE(read_back(s, &r, NULL, &peak) == 0);
    ASSERT_TRUE(m.n > 30u << 20);
    ASSERT_TRUE(peak <= 3 * CHUNK_M);
    ASSERT_TRUE(st.peak <= 4 * CHUNK_M);
    if (peak > 3 * CHUNK_M || st.peak > 4 * CHUNK_M) printf("      reader %zu, encoder %zu bytes\n", peak, st.peak);
    chunk_root_free(&r);
    mf_free(&m);
    chunk_store_close(s);
    close(fd);
}

/* ======================================================================= */
/* The encoder refuses what no manifest holds.                                */

TEST(encoder_refuses_lines_out_of_order_and_entries_after_racy_lines) {
    const int fd = fresh();
    struct chunk_store *s = store_at(fd);
    REQUIRE(s != NULL);
    struct mf m = { 0 };
    struct chunk_root r = { 0 };
    put_header(&m, 5);
    put_plain(&m, "b", false, 1);
    put_plain(&m, "a", false, 2);
    mf_str(&m, "{\"belay_manifest_end\":2}");
    ASSERT_EQ_INT(-1, encode(s, &m, &r, NULL));
    ASSERT_EQ_INT(BELAY_ERR_INVALID, belay_err_code());
    mf_free(&m);
    put_header(&m, 5);
    put_plain(&m, "a", false, 1);
    mf_str(&m, "{\"racy\":\"a\"}");
    put_plain(&m, "b", false, 2);
    mf_str(&m, "{\"belay_manifest_end\":2}");
    ASSERT_EQ_INT(-1, encode(s, &m, &r, NULL));
    ASSERT_EQ_INT(BELAY_ERR_INVALID, belay_err_code());
    mf_free(&m);
    /* Too deep for a reader: refused when written, never found when read. */
    put_header(&m, 5);
    char p[1024];
    size_t pl = 0;
    for (int d = 0; d < CHUNK_DEPTH_MAX + 2; d++) {
        if (pl) p[pl++] = '/';
        p[pl++] = 'x';
        p[pl] = '\0';
        put_plain(&m, p, true, (uint64_t)d);
    }
    mf_str(&m, "{\"belay_manifest_end\":0}");
    ASSERT_EQ_INT(-1, encode(s, &m, &r, NULL));
    mf_free(&m);
    chunk_store_close(s);
    close(fd);
}

/* ======================================================================= */

/* Every item kind, a path that is not UTF-8, a verbatim line, a segmented
 * frame and an inlined grandchild. */
static void fixture_mixed(struct mf *m) {
    put_header(m, 5);
    put_plain(m, "-x", false, 1);           /* sorts before "." */
    put_plain(m, ".", true, 0);
    static struct belay_entry e;
    plain_entry(&e, "a", true, 2);
    mf_entry(m, &e);
    put_plain(m, "a-b", false, 3);          /* between "a" and "a/" */
    put_plain(m, "a.txt", false, 4);
    put_plain(m, "a/inner", true, 5);
    put_plain(m, "a/inner/x", false, 6);
    char p[64];
    for (int i = 0; i < 300; i++) {
        snprintf(p, sizeof p, "a/many%04d", i);
        put_plain(m, p, false, (uint64_t)i + 7);
    }
    plain_entry(&e, "b\xff\xfe", false, 400);
    mf_entry(m, &e);
    plain_entry(&e, "c", false, 401);
    e.type = BELAY_T_LNK;
    e.mode = 0120777;
    e.has_hash = e.has_stored = false;
    e.has_link_target = true;
    memcpy(e.link_target, "../\xff", 4);
    e.link_target_len = 4;
    e.size = 4;
    mf_entry(m, &e);
    mf_str(m, "{\"path\":\"d\",\"unknown\":1}");
    mf_str(m, "{\"belay_manifest_end\":306}");
}

int main(void) {
    snprintf(g_base, sizeof g_base, "/tmp/belay-chunks-XXXXXX");
    if (mkdtemp(g_base) == NULL) return 1;
    RUN(two_entries_encode_to_the_pins_bytes);
    RUN(object_file_is_header_and_its_compressed_length);
    RUN(independent_reader_rebuilds_every_root);
    RUN(renamed_directory_writes_only_its_ancestors);
    RUN(generated_entries_round_trip);
    RUN(an_entry_no_line_may_be_is_refused_decoded_too);
    RUN(lines_the_codec_cannot_reproduce_are_kept_verbatim);
    RUN(an_entry_the_codec_does_not_give_back_is_kept_verbatim);
    RUN(subtree_of_64_entries_is_inlined_65_is_an_object);
    RUN(subtree_over_16k_is_an_object);
    RUN(one_file_added_changes_no_siblings_item);
    RUN(one_file_added_to_a_huge_directory_writes_a_few_objects);
    RUN(no_payload_passes_m);
    RUN(root_and_racy_lines_round_trip);
    RUN(root_record_is_three_lines_and_opens_no_object);
    RUN(unchanged_manifest_writes_no_object);
    RUN(flipped_shared_object_is_healed);
    RUN(flipped_object_byte_stops_the_reader_before_its_items);
    RUN(root_record_is_checked_against_its_sha256);
    RUN(root_record_with_header_and_trailer_swapped_is_refused);
    RUN(reader_hashes_objects_alone_and_read_back_checks_the_stream);
    RUN(hostile_objects_are_refused_within_64_mib);
    RUN(reader_and_encoder_hold_one_object_a_level);
    RUN(encoder_refuses_lines_out_of_order_and_entries_after_racy_lines);
    char cmd[400];
    snprintf(cmd, sizeof cmd, "rm -rf '%s'", g_base);
    if (system(cmd) != 0) printf("cannot remove %s\n", g_base);
    return belay_test_report();
}
