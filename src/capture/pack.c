/* Packs (pack.h, test/expect/store-packs.md). */
#define _GNU_SOURCE

#include "pack.h"
#include "belay/error.h"
#include "belay/hash.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

/* As the Makefile builds miniz (MINIZ_DEFS): its zip, stdio and zlib parts out. */
#define MINIZ_NO_STDIO
#define MINIZ_NO_TIME
#define MINIZ_NO_ARCHIVE_APIS
#define MINIZ_NO_ZLIB_APIS
#define MINIZ_NO_ZLIB_COMPATIBLE_NAMES
#include "vendor/miniz/miniz.h"

/* PK-4 */
#define HEADER     32u
#define BLOCK_REC  16u          /* offset u64, compressed length u32, length u32 */
#define COPY_REC   44u          /* sha256, block u32, offset u32, length u32 */
#define Z_MAX      (PACK_BLOCK_MAX + PACK_BLOCK_MAX / 1000 + 512)    /* stored blocks' overhead, and more */
static const uint8_t MAGIC[8] = { 'B', 'L', 'Y', 'P', 1, 0, 0, 0 };

bool (*pack_step_hook)(const char *step) = NULL;
int (*pack_fsync)(int fd) = fsync;
unsigned pack_copies_max = PACK_COPIES_MAX;

static bool step(const char *name) {
    if (pack_step_hook == NULL || pack_step_hook(name)) return true;
    errno = EIO;
    return false;
}

static void put32(uint8_t *b, uint32_t v) {
    for (int i = 0; i < 4; i++) b[i] = (uint8_t)(v >> (8 * i));
}
static void put64(uint8_t *b, uint64_t v) {
    put32(b, (uint32_t)v);
    put32(b + 4, (uint32_t)(v >> 32));
}
static uint32_t get32(const uint8_t *b) {
    return (uint32_t)b[0] | (uint32_t)b[1] << 8 | (uint32_t)b[2] << 16 | (uint32_t)b[3] << 24;
}
static uint64_t get64(const uint8_t *b) { return get32(b) | (uint64_t)get32(b + 4) << 32; }

bool pack_unhex(const char *hex, uint8_t sha[32]) {
    for (int i = 0; i < 64; i++) {
        const char c = hex[i];
        const int v = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
        if (v < 0) return false;
        sha[i / 2] = (uint8_t)(i % 2 ? sha[i / 2] | v : v << 4);
    }
    return hex[64] == '\0';
}

/* ---- writing ---------------------------------------------------------------- */

struct pack_writer {
    int dfd, fd;
    char tmp[64];
    uint8_t *raw, *z;           /* the open block's bytes; its stream */
    size_t nraw;
    uint8_t *copies, *blocks;   /* the tables, as they are written */
    size_t ncopies, cap_copies, nblocks, cap_blocks;
    uint32_t *slot;             /* by sha256, open addressing: a copy's index + 1 */
    size_t nslots;              /* a power of two, over twice the copies */
    uint64_t off;               /* where the next block goes */
    tdefl_compressor c;
};

static void writer_free(struct pack_writer *w) {
    free(w->raw);
    free(w->z);
    free(w->copies);
    free(w->blocks);
    free(w->slot);
    free(w);
}

void pack_abort(struct pack_writer *w) {
    if (w == NULL) return;
    if (w->fd != -1) {
        close(w->fd);
        unlinkat(w->dfd, w->tmp, 0);
    }
    writer_free(w);
}

struct pack_writer *pack_begin(int store_dfd) {
    static unsigned long counter;
    struct pack_writer *w = calloc(1, sizeof *w);
    if (w == NULL) goto no_memory;
    w->dfd = store_dfd;
    w->fd = -1;
    w->off = HEADER;
    w->nslots = 1024;
    w->raw = malloc(PACK_BLOCK_MAX);
    w->z = malloc(Z_MAX);
    w->slot = calloc(w->nslots, sizeof *w->slot);
    if (w->raw == NULL || w->z == NULL || w->slot == NULL) goto no_memory;
    /* O_EXCL and O_NOFOLLOW as for any staged copy (store.c) */
    for (int tries = 0; w->fd == -1 && tries < 100; tries++) {
        snprintf(w->tmp, sizeof w->tmp, ".tmp-%ld-pack%lu", (long)getpid(), counter++);
        w->fd = openat(store_dfd, w->tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (w->fd == -1 && errno != EEXIST) break;
    }
    if (w->fd == -1 || lseek(w->fd, HEADER, SEEK_SET) == -1) {
        belay_err_set(BELAY_ERR_IO, errno, "store: cannot begin a pack");
        pack_abort(w);
        return NULL;
    }
    return w;
no_memory:
    belay_err_set(BELAY_ERR_NOMEM, 0, "store: out of memory");
    pack_abort(w);
    return NULL;
}

static size_t slot_of(const struct pack_writer *w, const uint8_t sha[32]) {
    size_t i = (size_t)get64(sha) & (w->nslots - 1);
    while (w->slot[i] != 0 && memcmp(w->copies + (size_t)(w->slot[i] - 1) * COPY_REC, sha, 32) != 0)
        i = (i + 1) & (w->nslots - 1);
    return i;
}

bool pack_holds(const struct pack_writer *w, const uint8_t sha[32]) { return w->slot[slot_of(w, sha)] != 0; }

bool pack_full(const struct pack_writer *w, size_t n) {
    return w->ncopies + n > pack_copies_max || w->off - HEADER >= PACK_BYTES_MAX;
}

static int write_all(int fd, const void *buf, size_t n) {
    const uint8_t *p = buf;
    if (!step("write")) return -1;
    while (n > 0) {
        const ssize_t k = write(fd, p, n);
        if (k == -1 && errno == EINTR) continue;
        if (k <= 0) return -1;
        p += k;
        n -= (size_t)k;
    }
    return 0;
}

static int cannot_write(void) {
    belay_err_set(BELAY_ERR_IO, errno, "store: cannot write a pack");
    return -1;
}

/* Room for one more record of `size` bytes in a table. */
static int grow(uint8_t **table, size_t n, size_t *cap, size_t size) {
    if (n < *cap) return 0;
    const size_t want = *cap ? *cap * 2 : 1024;
    uint8_t *g = realloc(*table, want * size);
    if (g == NULL) {
        belay_err_set(BELAY_ERR_NOMEM, 0, "store: out of memory");
        return -1;
    }
    *table = g;
    *cap = want;
    return 0;
}

/* A block's bytes at the end of the file, and its record. */
static int block_put(struct pack_writer *w, const uint8_t *z, size_t zlen, uint32_t len) {
    if (grow(&w->blocks, w->nblocks, &w->cap_blocks, BLOCK_REC) == -1) return -1;
    if (write_all(w->fd, z, zlen) == -1) return cannot_write();
    uint8_t *b = w->blocks + w->nblocks * BLOCK_REC;
    put64(b, w->off);
    put32(b + 8, (uint32_t)zlen);
    put32(b + 12, len);
    w->off += zlen;
    w->nblocks++;
    return 0;
}

/* The open block closed. Level 1: a first checkpoint waits for it. */
static int block_close(struct pack_writer *w) {
    if (w->nraw == 0) return 0;
    const int level = (int)tdefl_create_comp_flags_from_zip_params(1, -15, MZ_DEFAULT_STRATEGY);
    const int tries[2] = { level, level | TDEFL_FORCE_ALL_RAW_BLOCKS };    /* what does not compress, stored */
    for (int t = 0; t < 2; t++) {
        size_t in = w->nraw, out = Z_MAX;
        if (tdefl_init(&w->c, NULL, NULL, tries[t]) != TDEFL_STATUS_OKAY) break;
        if (tdefl_compress(&w->c, w->raw, &in, w->z, &out, TDEFL_FINISH) != TDEFL_STATUS_DONE || in != w->nraw) continue;
        const uint32_t len = (uint32_t)w->nraw;
        w->nraw = 0;
        return block_put(w, w->z, out, len);
    }
    belay_err_set(BELAY_ERR_INTERNAL, 0, "internal error: a pack's block does not deflate");
    return -1;
}

/* A copy's record, once: 1 when there was one, 0, or -1. */
static int copy_put(struct pack_writer *w, const uint8_t sha[32], uint32_t block, uint32_t off, uint32_t len) {
    if (pack_holds(w, sha)) return 1;
    if (grow(&w->copies, w->ncopies, &w->cap_copies, COPY_REC) == -1) return -1;
    if ((w->ncopies + 1) * 2 > w->nslots) {
        uint32_t *g = calloc(w->nslots * 2, sizeof *g);
        if (g == NULL) {
            belay_err_set(BELAY_ERR_NOMEM, 0, "store: out of memory");
            return -1;
        }
        free(w->slot);
        w->slot = g;
        w->nslots *= 2;
        for (size_t i = 0; i < w->ncopies; i++) w->slot[slot_of(w, w->copies + i * COPY_REC)] = (uint32_t)i + 1;
    }
    const size_t s = slot_of(w, sha);
    uint8_t *c = w->copies + w->ncopies * COPY_REC;
    memcpy(c, sha, 32);
    put32(c + 32, block);
    put32(c + 36, off);
    put32(c + 40, len);
    w->slot[s] = (uint32_t)++w->ncopies;
    return 0;
}

int pack_add(struct pack_writer *w, const uint8_t sha[32], const void *buf, size_t len) {
    if (len == 0 || len > PACK_COPY_MAX) {
        belay_err_set(BELAY_ERR_RANGE, 0, "store: a copy of %zu bytes does not go into a pack", len);
        return -1;
    }
    const int got = copy_put(w, sha, (uint32_t)w->nblocks, (uint32_t)w->nraw, (uint32_t)len);
    if (got != 0) return got == 1 ? 0 : -1;
    memcpy(w->raw + w->nraw, buf, len);
    w->nraw += len;
    return w->nraw >= PACK_BLOCK ? block_close(w) : 0;
}

static int by_sha(const void *a, const void *b) { return memcmp(a, b, 32); }

int pack_sync_names(int store_dfd) {
    const int pfd = openat(store_dfd, "pack", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    const bool ok = pfd != -1 && step("syncdir") && pack_fsync(pfd) == 0 && pack_fsync(store_dfd) == 0;
    if (!ok) cannot_write();
    if (pfd != -1) close(pfd);
    return ok ? 0 : -1;
}

int pack_finish(struct pack_writer *w, char out[65]) {
    uint8_t h[HEADER] = { 0 }, d[BELAY_SHA256_DIGEST_LEN];
    char name[5 + BELAY_SHA256_HEX_LEN + 1] = "pack/";
    if (w->ncopies == 0) {              /* nothing to keep: no pack */
        if (out != NULL) out[0] = '\0';
        pack_abort(w);
        return 0;
    }
    if (block_close(w) == -1) goto fail;
    qsort(w->copies, w->ncopies, COPY_REC, by_sha);
    memcpy(h, MAGIC, sizeof MAGIC);
    put32(h + 8, (uint32_t)w->nblocks);
    put32(h + 12, (uint32_t)w->ncopies);
    put64(h + 16, w->off);
    struct belay_sha256 c;
    belay_sha256_init(&c);
    belay_sha256_update(&c, h, HEADER);
    belay_sha256_update(&c, w->blocks, w->nblocks * BLOCK_REC);
    belay_sha256_update(&c, w->copies, w->ncopies * COPY_REC);
    belay_sha256_final(&c, d);
    belay_hex_encode(name + 5, d, sizeof d);
    if (write_all(w->fd, w->blocks, w->nblocks * BLOCK_REC) == -1 ||
        write_all(w->fd, w->copies, w->ncopies * COPY_REC) == -1 ||
        lseek(w->fd, 0, SEEK_SET) == -1 || write_all(w->fd, h, HEADER) == -1 || !step("sync") ||
        pack_fsync(w->fd) == -1 || (mkdirat(w->dfd, "pack", 0700) == -1 && errno != EEXIST) || !step("name") ||
        renameat(w->dfd, w->tmp, w->dfd, name) == -1) {
        cannot_write();
        goto fail;
    }
    if (out != NULL) memcpy(out, name + 5, BELAY_SHA256_HEX_LEN + 1);
    close(w->fd);
    w->fd = -1;                 /* it has its name: nothing left to take away */
    if (pack_sync_names(w->dfd) == -1) goto fail;
    writer_free(w);
    return 0;
fail:
    pack_abort(w);
    return -1;
}

/* ---- reading ---------------------------------------------------------------- */

struct one {
    const uint8_t *map, *blocks, *copies;
    size_t size;                /* of the file */
    uint32_t nblocks, ncopies;
    char name[BELAY_SHA256_HEX_LEN + 1];
};

struct packs {
    int dfd;                    /* the store's, its opener's */
    struct one *v;
    size_t n;
    int unread;
    /* The blocks inflated last: block `b` of the pack mapped at `in`, NULL for none. A diff reads a tree's copies in the
     * tree's order and each of what several files share lies in the first one's block: of an npm install's 485 blocks, one
     * kept meant 4,740 inflated, and 32 mean 713. */
    struct inflated { const uint8_t *in; uint32_t b; size_t len; unsigned long used; uint8_t *raw; } last[PACK_KEEP];
    unsigned long reads;
    tinfl_decompressor d;
};
unsigned long pack_inflated = 0;

static void drop_all(struct packs *p) {
    for (size_t i = 0; i < p->n; i++) munmap((void *)(uintptr_t)p->v[i].map, p->v[i].size);
    free(p->v);
    p->v = NULL;
    p->n = 0;
    for (size_t i = 0; i < PACK_KEEP; i++) p->last[i].in = NULL;
    p->unread = 0;
}

/* A file mapped as a pack, or false: not a regular file, or its header and its
 * size do not agree (PK-5). */
static bool map_one(int pfd, const char *name, struct one *o, int *unread) {
    struct stat st;
    if (fstatat(pfd, name, &st, AT_SYMLINK_NOFOLLOW) == -1 || !S_ISREG(st.st_mode)) return false;
    const int fd = openat(pfd, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd == -1) {
        if (errno != ENOENT && errno != ELOOP) *unread = errno;
        return false;
    }
    bool ok = false;
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size >= (off_t)HEADER && (uint64_t)st.st_size <= SIZE_MAX / 2) {
        const size_t size = (size_t)st.st_size;
        const uint8_t *m = mmap(NULL, size, PROT_READ, MAP_PRIVATE, fd, 0);
        if (m == MAP_FAILED) *unread = errno;
        else {
            const uint32_t nb = get32(m + 8), nc = get32(m + 12);
            const uint64_t at = get64(m + 16), tables = (uint64_t)nb * BLOCK_REC + (uint64_t)nc * COPY_REC;
            ok = memcmp(m, MAGIC, sizeof MAGIC) == 0 && at >= HEADER && at <= size && size - at == tables;
            if (ok) {
                *o = (struct one){ .map = m, .blocks = m + at, .copies = m + at + (size_t)nb * BLOCK_REC,
                                   .size = size, .nblocks = nb, .ncopies = nc };
                memcpy(o->name, name, sizeof o->name);
            } else munmap((void *)(uintptr_t)m, size);
        }
    }
    close(fd);
    return ok;
}

/* Those there now into p. 0, or -1: out of memory. */
static int list(struct packs *p) {
    const int pfd = openat(p->dfd, "pack", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    DIR *d = pfd == -1 ? NULL : fdopendir(pfd);
    if (d == NULL) {
        if (errno != ENOENT && errno != ENOTDIR && errno != ELOOP) p->unread = errno;
        if (pfd != -1) close(pfd);
        return 0;
    }
    size_t cap = 0;
    int rc = 0;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        uint8_t sha[32];
        if (strlen(e->d_name) != BELAY_SHA256_HEX_LEN || !pack_unhex(e->d_name, sha)) continue;
        if (p->n == cap) {
            cap = cap ? cap * 2 : 8;
            struct one *g = realloc(p->v, cap * sizeof *g);
            if (g == NULL) {
                rc = -1;
                break;
            }
            p->v = g;
        }
        if (map_one(pfd, e->d_name, &p->v[p->n], &p->unread)) p->n++;
    }
    closedir(d);
    return rc;
}

struct packs *packs_open(int store_dfd) {
    struct packs *p = calloc(1, sizeof *p);
    if (p != NULL) {
        p->dfd = store_dfd;
        if (list(p) == 0) return p;
        packs_close(p);
    }
    belay_err_set(BELAY_ERR_NOMEM, 0, "store: out of memory");
    return NULL;
}

void packs_close(struct packs *p) {
    if (p == NULL) return;
    drop_all(p);
    for (size_t i = 0; i < PACK_KEEP; i++) free(p->last[i].raw);
    free(p);
}

bool packs_again(struct packs *p) {
    struct packs now = { .dfd = p->dfd };
    if (list(&now) == -1) now.unread = ENOMEM;
    bool more = false;
    for (size_t i = 0; i < now.n && !more; i++) {
        more = true;
        for (size_t j = 0; j < p->n && more; j++) more = strcmp(now.v[i].name, p->v[j].name) != 0;
    }
    if (!more) {
        const int unread = now.unread;
        drop_all(&now);
        if (unread != 0) p->unread = unread;
        return false;
    }
    drop_all(p);
    p->v = now.v;
    p->n = now.n;
    p->unread = now.unread;
    return true;
}

int packs_unread(const struct packs *p) { return p->unread; }

static const uint8_t *in_pack(const struct one *o, const uint8_t sha[32]) {
    size_t lo = 0, hi = o->ncopies;
    while (lo < hi) {
        const size_t mid = lo + (hi - lo) / 2;
        const uint8_t *c = o->copies + mid * COPY_REC;
        const int k = memcmp(c, sha, 32);
        if (k == 0) return c;
        if (k < 0) lo = mid + 1;
        else hi = mid;
    }
    return NULL;
}

bool packs_find(const struct packs *p, const uint8_t sha[32], uint64_t *len) {
    for (size_t i = 0; i < p->n; i++) {
        const uint8_t *c = in_pack(&p->v[i], sha);
        if (c == NULL) continue;
        *len = get32(c + 40);
        return true;
    }
    return false;
}

bool packs_have(const struct packs *p, const uint8_t sha[32], uint64_t len) {
    for (size_t i = 0; i < p->n; i++) {
        const uint8_t *c = in_pack(&p->v[i], sha);
        if (c != NULL && get32(c + 40) == len) return true;
    }
    return false;
}

/* The block a copy lies in, inflated; NULL when it cannot be. */
static const struct inflated *open_block(struct packs *p, const struct one *o, uint32_t b) {
    struct inflated *to = &p->last[0];
    p->reads++;
    for (size_t i = 0; i < PACK_KEEP; i++) {
        struct inflated *q = &p->last[i];
        if (q->in == o->map && q->b == b) { q->used = p->reads; return q; }
        if (to->in != NULL && (q->in == NULL || q->used < to->used)) to = q;
    }
    if (b >= o->nblocks) return NULL;
    const uint8_t *r = o->blocks + (size_t)b * BLOCK_REC;
    const uint64_t at = get64(r), end = (uint64_t)(o->blocks - o->map);
    const uint32_t zlen = get32(r + 8), len = get32(r + 12);
    if (at < HEADER || at > end || zlen > end - at || len > PACK_BLOCK_MAX) return NULL;
    if (to->raw == NULL && (to->raw = malloc(PACK_BLOCK_MAX)) == NULL) return NULL;
    to->in = NULL;
    pack_inflated++;
    size_t in = zlen, out = len;
    tinfl_init(&p->d);
    if (tinfl_decompress(&p->d, o->map + at, &in, to->raw, to->raw, &out, TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF) !=
            TINFL_STATUS_DONE || out != len || in != zlen)
        return NULL;
    to->in = o->map;
    to->b = b;
    to->len = len;
    to->used = p->reads;
    return to;
}

/* A copy's bytes, in its block, or NULL when they are not its sha256's. */
static const unsigned char *read_copy(struct packs *p, const struct one *o, const uint8_t *c, size_t *n) {
    const uint32_t b = get32(c + 32), off = get32(c + 36), len = get32(c + 40);
    const struct inflated *q = len <= PACK_COPY_MAX ? open_block(p, o, b) : NULL;
    if (q == NULL || off > q->len || len > q->len - off) return NULL;
    struct belay_sha256 h;
    uint8_t d[BELAY_SHA256_DIGEST_LEN];
    belay_sha256_init(&h);
    belay_sha256_update(&h, q->raw + off, len);
    belay_sha256_final(&h, d);
    *n = len;
    return memcmp(d, c, sizeof d) == 0 ? q->raw + off : NULL;
}

int packs_read(struct packs *p, const uint8_t sha[32], const unsigned char **bytes, size_t *len) {
    int got = 0;
    for (size_t i = 0; i < p->n; i++) {
        const uint8_t *c = in_pack(&p->v[i], sha);
        if (c == NULL) continue;
        if ((*bytes = read_copy(p, &p->v[i], c, len)) != NULL) return 1;
        got = -1;
    }
    return got;
}

size_t packs_count(const struct packs *p) { return p->n; }
const char *packs_name(const struct packs *p, size_t i) { return p->v[i].name; }
uint64_t packs_size(const struct packs *p, size_t i) { return p->v[i].size; }
size_t packs_copies(const struct packs *p, size_t i) { return p->v[i].ncopies; }

void packs_copy(const struct packs *p, size_t i, size_t k, struct pack_copy *out) {
    const uint8_t *c = p->v[i].copies + k * COPY_REC;
    *out = (struct pack_copy){ .sha = c, .block = get32(c + 32), .off = get32(c + 36), .len = get32(c + 40) };
}

int packs_read_at(struct packs *p, size_t i, size_t k, unsigned char *buf) {
    size_t len = 0;
    const unsigned char *b = read_copy(p, &p->v[i], p->v[i].copies + k * COPY_REC, &len);
    if (b == NULL) return -1;
    memcpy(buf, b, len);
    return 1;
}

size_t packs_from(const struct packs *p, size_t i, unsigned b) {
    size_t lo = 0, hi = p->v[i].ncopies;
    while (lo < hi) {
        const size_t mid = lo + (hi - lo) / 2;
        if (p->v[i].copies[mid * COPY_REC] < b) lo = mid + 1;
        else hi = mid;
    }
    return lo;
}

int pack_take(struct pack_writer *w, const struct packs *p, size_t i, uint32_t b, const uint32_t *at, size_t n) {
    const struct one *o = &p->v[i];
    if (b >= o->nblocks || w->ncopies + n > pack_copies_max) return 1;
    const uint8_t *r = o->blocks + (size_t)b * BLOCK_REC;
    const uint64_t from = get64(r), end = (uint64_t)(o->blocks - o->map);
    const uint32_t zlen = get32(r + 8), len = get32(r + 12);
    if (from < HEADER || from > end || zlen > end - from || len > PACK_BLOCK_MAX) return 1;
    /* Whole copies end to end and nothing else, or a byte no copy names would
     * come along (PK-7). `at` is in the order of their places. */
    uint64_t next = 0;
    struct pack_copy c;
    for (size_t k = 0; k < n; k++) {
        packs_copy(p, i, at[k], &c);
        if (c.block != b || c.off != next || pack_holds(w, c.sha)) return 1;
        next += c.len;
    }
    if (next != len) return 1;
    if (block_close(w) == -1) return -1;
    const uint32_t to = (uint32_t)w->nblocks;
    if (block_put(w, o->map + from, zlen, len) == -1) return -1;
    for (size_t k = 0; k < n; k++) {
        packs_copy(p, i, at[k], &c);
        if (copy_put(w, c.sha, to, c.off, c.len) == -1) return -1;
    }
    return 0;
}
