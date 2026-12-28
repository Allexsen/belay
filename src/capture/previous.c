#define _GNU_SOURCE
#include "previous.h"

#include "fsops.h"
#include "ident.h"

#include "belay/error.h"
#include "belay/hash.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

/* The first bytes of each file. `order` is 0x0102030405060708 as the writer
 * held it: an index of another byte order, record size or version is not
 * this build's, and is made again. */
struct ix_head {
    char     magic[8];
    uint64_t order;
    uint32_t rec_size, head_size;
    uint64_t n;                     /* entries */
    uint64_t paths_bytes;           /* the paths file's, after its header */
    int64_t  newest_validated_ns;   /* over every entry: nothing excluded */
    uint64_t files;
    uint32_t fine;                  /* some recorded ctime has a nanosecond part */
    uint32_t pad;
    char     sha256[72];            /* the manifest's, 64 hex digits and NULs */
};
#define ORDER_PROBE 0x0102030405060708ULL
static const char MAGIC_RECS[8] = { 'b', 'e', 'l', 'a', 'y', 'i', 'x', '1' };
static const char MAGIC_PATHS[8] = { 'b', 'e', 'l', 'a', 'y', 'p', 't', '1' };

struct prev_index {
    void *map_recs, *map_paths;
    size_t len_recs, len_paths;
    const struct ix_head *head;
    const struct prev_rec *rec;     /* n of them */
    const uint64_t *order;          /* n: the record of each sequence number */
    const char *paths;              /* head->paths_bytes */
    size_t n;
    FILE *keep[2];                  /* temporaries that live as long as the index */
    /* An overlay (IX-1): the whole index it is on, its own records above,
     * and the paths removed since the base, sorted, each NUL-terminated. */
    struct prev_index *base;
    void *map_over;
    size_t len_over;
    const uint64_t *tomb_off;
    const char *tomb;
    size_t n_tomb;
    uint64_t tomb_bytes, written;
    struct ix_head synth;           /* an overlay's counts, as a head */
    char sha[65];                   /* the manifest it is the index of */
};

/* An overlay's file, index/<sha>.over: this head, then its records sorted
 * as a whole index's, the record of each sequence number (its own, in path
 * order), the offsets of its tombstones (aligned, as everything before
 * them), the paths of its records and its tombstones' paths. Its own manifest's sha256 is its name alone, so a capture that
 * changed nothing links it under its own. */
struct ov_head {
    char     magic[8];
    uint64_t order;
    uint32_t rec_size, head_size;
    uint64_t n, paths_bytes, n_tomb, tomb_bytes;
    int64_t  newest_validated_ns;
    uint64_t files;
    uint32_t fine, pad;
    uint64_t written;               /* overlay bytes written since the base, this file's included */
    char     base_sha256[72];
};
_Static_assert(sizeof(struct ov_head) % 8 == 0, "what follows an overlay's head is aligned");
static const char MAGIC_OVER[8] = { 'b', 'e', 'l', 'a', 'y', 'o', 'v', '1' };

static int nomem(void) {
    belay_err_set(BELAY_ERR_NOMEM, 0, "mark: out of memory");
    return -1;
}

/* ---- reading ---- */

/* The index a record is of: an overlay's base, or the overlay. */
static const struct prev_index *owner(const struct prev_index *p, const struct prev_rec *r) {
    return p->base != NULL && r >= p->base->rec && r < p->base->rec + p->base->n ? p->base : p;
}

static bool rec_ok(const struct prev_index *p, const struct prev_rec *r) {
    p = owner(p, r);
    const uint64_t end = r->path_off + r->path_len + 1 + (uint64_t)r->tail_len;
    const uint64_t digest = r->flags & PF_HAS_XATTRS ? 64 : 0;
    const size_t link = sizeof ((struct belay_entry *)0)->link_target, caps = sizeof ((struct belay_entry *)0)->caps_hex,
                 xattrs = sizeof ((struct belay_entry *)0)->xattrs;
    return r->path_off <= p->head->paths_bytes && end <= p->head->paths_bytes && end >= r->path_off &&
           r->link_len < link && r->caps_len < caps && r->tail_len >= (uint64_t)r->link_len + r->caps_len + digest &&
           r->tail_len - r->link_len - r->caps_len - digest < xattrs && p->paths[r->path_off + r->path_len] == '\0';
}

static const struct prev_rec *path_in(const struct prev_index *p, const char *path, size_t len);
static bool tombstoned(const struct prev_index *p, const char *path, size_t len);
/* An overlay's record or tombstone stands for `path`: the base's is hidden. */
static bool hidden(const struct prev_index *p, const char *path, size_t len) {
    return path_in(p, path, len) != NULL || tombstoned(p, path, len);
}

size_t prev_count(const struct prev_index *p) { return p == NULL ? 0 : p->n + (p->base != NULL ? p->base->n : 0); }
const struct prev_rec *prev_at(const struct prev_index *p, size_t i) {
    if (i < p->n) return &p->rec[i];
    if (p->base == NULL || i - p->n >= p->base->n) return NULL;
    const struct prev_rec *r = &p->base->rec[i - p->n];
    return rec_ok(p->base, r) && hidden(p, p->base->paths + r->path_off, r->path_len) ? NULL : r;
}
const char *prev_path(const struct prev_index *p, const struct prev_rec *r) { return owner(p, r)->paths + r->path_off; }

/*
 *  SEAM (capture-scale SC-M3a): an event capture will write the index of its
 *  result as the previous index and an overlay of the records it changed,
 *  "looked up first". Nothing writes one yet. When something does, the
 *  overlay is a second prev_index held here, and prev_find and
 *  prev_find_path ask it before the base (a record there for an inode or a
 *  path hides the base's).
 */
/* The first of p's own records of this inode, and how many there are. */
static size_t inode_range(const struct prev_index *p, uint64_t dev, uint64_t ino, size_t *first) {
    size_t lo = 0, hi = p->n;
    while (lo < hi) {
        const size_t mid = lo + (hi - lo) / 2;
        const struct prev_rec *r = &p->rec[mid];
        if (r->dev < dev || (r->dev == dev && r->ino < ino)) lo = mid + 1;
        else hi = mid;
    }
    *first = lo;
    size_t k = 0;
    while (lo + k < p->n && p->rec[lo + k].dev == dev && p->rec[lo + k].ino == ino) k++;
    return k;
}

const struct prev_rec *prev_find(const struct prev_index *p, uint64_t dev, uint64_t ino) {
    if (p == NULL) return NULL;
    size_t at;
    size_t k = inode_range(p, dev, ino, &at);
    const struct prev_rec *r = k > 0 ? &p->rec[at] : NULL;
    if (p->base != NULL && k < 2) {
        /* The base's entries of the inode that no record or tombstone above
         * stands for: an inode the overlay moved or removed is not found. */
        size_t bat;
        const size_t bk = inode_range(p->base, dev, ino, &bat);
        for (size_t i = 0; i < bk && k < 2; i++) {
            const struct prev_rec *b = &p->base->rec[bat + i];
            if (!rec_ok(p->base, b)) return NULL;
            if (hidden(p, p->base->paths + b->path_off, b->path_len)) continue;
            r = b;
            k++;
        }
    }
    /* Two entries, one inode: trusted by neither (SC-M4). */
    if (k != 1) return NULL;
    const uint32_t no = PF_RACED | PF_UNSTABLE | PF_WRITER_OPEN | PF_DISTRUST;
    if (r->type != BELAY_T_REG || !(r->flags & PF_HAS_HASH) || (r->flags & no) || !rec_ok(p, r)) return NULL;
    return r;
}

static bool path_is(const struct prev_index *p, const struct prev_rec *r, const char *path, size_t len) {
    return r->path_len == len && memcmp(p->paths + r->path_off, path, len) == 0;
}

const struct prev_rec *prev_find_at(const struct prev_index *p, uint64_t dev, uint64_t ino, const char *path, size_t len) {
    if (p == NULL) return NULL;
    size_t at, k = inode_range(p, dev, ino, &at);
    for (size_t i = 0; i < k; i++) {
        const struct prev_rec *r = &p->rec[at + i];
        if (!rec_ok(p, r)) return NULL;
        if (path_is(p, r, path, len)) return r;
    }
    if (p->base == NULL) return NULL;
    k = inode_range(p->base, dev, ino, &at);
    for (size_t i = 0; i < k; i++) {
        const struct prev_rec *r = &p->base->rec[at + i];
        if (!rec_ok(p->base, r)) return NULL;
        if (path_is(p->base, r, path, len)) return hidden(p, path, len) ? NULL : r;
    }
    return NULL;
}

/* An overlay's tombstone for `path`, by bisection. */
static bool tombstoned(const struct prev_index *p, const char *path, size_t len) {
    size_t lo = 0, hi = p->n_tomb;
    while (lo < hi) {
        const size_t mid = lo + (hi - lo) / 2;
        const uint64_t off = p->tomb_off[mid];
        if (off >= p->tomb_bytes) return false;
        const char *t = p->tomb + off;
        const char *nul = memchr(t, '\0', (size_t)(p->tomb_bytes - off));
        if (nul == NULL) return false;
        const size_t tl = (size_t)(nul - t), m = tl < len ? tl : len;
        int c = memcmp(t, path, m);
        if (c == 0) c = (tl > len) - (tl < len);
        if (c == 0) return true;
        if (c < 0) lo = mid + 1;
        else hi = mid;
    }
    return false;
}

const struct prev_rec *prev_find_path(const struct prev_index *p, const char *path, size_t len) {
    if (p == NULL) return NULL;
    const struct prev_rec *r = path_in(p, path, len);
    if (r != NULL || p->base == NULL) return r;
    return tombstoned(p, path, len) ? NULL : path_in(p->base, path, len);
}

static const struct prev_rec *path_in(const struct prev_index *p, const char *path, size_t len) {
    size_t lo = 0, hi = p->n;
    while (lo < hi) {
        const size_t mid = lo + (hi - lo) / 2;
        if (p->order[mid] >= p->n) return NULL;
        const struct prev_rec *r = &p->rec[p->order[mid]];
        if (!rec_ok(p, r)) return NULL;
        const size_t m = r->path_len < len ? r->path_len : len;
        int c = memcmp(p->paths + r->path_off, path, m);
        if (c == 0) c = (r->path_len > len) - (r->path_len < len);
        if (c == 0) return r;
        if (c < 0) lo = mid + 1;
        else hi = mid;
    }
    return NULL;
}

static void hex_of(const uint8_t *d, char out[65]) {
    static const char H[] = "0123456789abcdef";
    for (int i = 0; i < 32; i++) { out[2 * i] = H[d[i] >> 4]; out[2 * i + 1] = H[d[i] & 15]; }
    out[64] = '\0';
}
static int hexv(char c) { return c <= '9' ? c - '0' : c - 'a' + 10; }

void prev_hex(const struct prev_rec *r, char out[65]) { hex_of(r->sha256, out); }

/* Times as the manifest records them (ident.c: saturated, portable). */
bool prev_trusted(const struct prev_rec *r, const struct stat *st, int64_t reference_ns) {
    if (r == NULL) return false;
    const struct ident s = ident_of_stat(st);
    return r->dev == s.dev && r->ino == s.ino && r->mode == s.mode && r->size == s.size &&
           r->mtime_ns == s.mtime_ns && r->ctime_ns == s.ctime_ns && r->ctime_ns < reference_ns;
}

/* A record with one of these is not of one state that was read, or of an
 * entry a stat does not describe. */
#define NOT_BY_STAT (PF_XATTRS_UNKNOWN | PF_UNVERIFIED | PF_MOUNT | PF_UNSTABLE | PF_UNREADABLE | PF_RACED | \
                     PF_WRITER_OPEN | PF_NOT_READ | PF_PARTIAL | PF_META | PF_SEALED | PF_DISTRUST)

bool prev_stands(const struct prev_rec *r, const struct stat *st, int64_t reference_ns) {
    const struct ident s = ident_of_stat(st);
    const uint32_t needs = r->type == BELAY_T_REG ? PF_HAS_HASH : r->type == BELAY_T_LNK ? PF_HAS_LINK : 0;
    return (needs != 0 || r->type == BELAY_T_DIR) && (r->flags & needs) == needs && !(r->flags & NOT_BY_STAT) &&
           r->dev == s.dev && r->ino == s.ino && r->mode == s.mode && r->uid == (uint32_t)st->st_uid &&
           r->gid == (uint32_t)st->st_gid && r->nlink == (uint64_t)st->st_nlink && r->size == s.size &&
           r->mtime_ns == s.mtime_ns && r->ctime_ns == s.ctime_ns && r->ctime_ns < reference_ns;
}

void prev_fill(const struct prev_index *p, const struct prev_rec *r, struct belay_entry *e) {
    const char *t = prev_path(p, r) + r->path_len + 1;
    const size_t digest = r->flags & PF_HAS_XATTRS ? 64 : 0;
    e->has_iflags = r->flags & PF_HAS_IFLAGS;
    e->iflags = r->iflags;
    if (r->flags & PF_HAS_LINK) {
        e->has_link_target = true;
        e->link_target_len = r->link_len;
        memcpy(e->link_target, t, r->link_len);
        e->target_outside_scope = r->flags & PF_TARGET_OUTSIDE;
    }
    t += r->link_len;
    e->has_caps = r->flags & PF_HAS_CAPS;
    memcpy(e->caps_hex, t, r->caps_len);
    t += r->caps_len;
    e->has_xattrs = digest != 0;
    memcpy(e->xattrs_sha256_hex, t, digest);
    t += digest;
    if (r->flags & PF_XATTRS_INLINE) {
        e->xattrs_inline = true;
        e->xattrs_len = r->tail_len - r->link_len - r->caps_len - digest;
        memcpy(e->xattrs, t, e->xattrs_len);
    }
    if (r->flags & PF_HAS_HASH) {
        e->has_hash = true;
        prev_hex(r, e->sha256_hex);
    }
    if (r->flags & PF_HAS_STORED) {
        e->has_stored = true;
        memcpy(e->stored_hex, e->sha256_hex, sizeof e->stored_hex);
    }
}

void prev_free(struct prev_index *p) {
    if (p == NULL) return;
    prev_free(p->base);
    if (p->map_over != NULL) munmap(p->map_over, p->len_over);
    if (p->map_recs != NULL) munmap(p->map_recs, p->len_recs);
    if (p->map_paths != NULL) munmap(p->map_paths, p->len_paths);
    for (int i = 0; i < 2; i++)
        if (p->keep[i] != NULL) fclose(p->keep[i]);
    free(p);
}

static bool head_ok(const struct ix_head *h, const char magic[8], const char *sha256) {
    return memcmp(h->magic, magic, 8) == 0 && h->order == ORDER_PROBE && h->rec_size == sizeof(struct prev_rec) &&
           h->head_size == sizeof *h && h->sha256[64] == '\0' && (sha256 == NULL || strcmp(h->sha256, sha256) == 0);
}

/* The two files as an index, when they are one of the manifest `sha256`
 * (NULL: of any) and each is as long as its header says: else NULL, and
 * nothing is said -- a file that is not an index is made again. */
static struct prev_index *map_index(int rfd, int pfd, const char *sha256) {
    struct stat rs, ps;
    if (fstat(rfd, &rs) == -1 || fstat(pfd, &ps) == -1 || !S_ISREG(rs.st_mode) || !S_ISREG(ps.st_mode)) return NULL;
    if ((uint64_t)rs.st_size < sizeof(struct ix_head) || (uint64_t)ps.st_size < sizeof(struct ix_head)) return NULL;
    struct prev_index *p = calloc(1, sizeof *p);
    if (p == NULL) return NULL;
    p->len_recs = (size_t)rs.st_size;
    p->len_paths = (size_t)ps.st_size;
    p->map_recs = mmap(NULL, p->len_recs, PROT_READ, MAP_SHARED, rfd, 0);
    p->map_paths = mmap(NULL, p->len_paths, PROT_READ, MAP_SHARED, pfd, 0);
    if (p->map_recs == MAP_FAILED) p->map_recs = NULL;
    if (p->map_paths == MAP_FAILED) p->map_paths = NULL;
    if (p->map_recs == NULL || p->map_paths == NULL) { prev_free(p); return NULL; }
    const struct ix_head *h = p->map_recs, *hp = p->map_paths;
    const uint64_t per = sizeof(struct prev_rec) + sizeof(uint64_t);
    if (!head_ok(h, MAGIC_RECS, sha256) || !head_ok(hp, MAGIC_PATHS, h->sha256) || h->n != hp->n ||
        h->paths_bytes != hp->paths_bytes || h->n > (UINT64_MAX - sizeof *h) / per ||
        (uint64_t)p->len_recs != sizeof *h + h->n * per || (uint64_t)p->len_paths != sizeof *hp + h->paths_bytes) {
        prev_free(p);
        return NULL;
    }
    p->head = h;
    p->n = (size_t)h->n;
    p->rec = (const struct prev_rec *)(h + 1);
    p->order = (const uint64_t *)(const void *)((const char *)(h + 1) + p->n * sizeof(struct prev_rec));
    p->paths = (const char *)(hp + 1);
    return p;
}

static struct prev_index *open_named(const char *dir, const char *sha256) {
    char rp[PATH_MAX + 96], pp[PATH_MAX + 96];
    snprintf(rp, sizeof rp, "%s/%s.recs", dir, sha256);
    snprintf(pp, sizeof pp, "%s/%s.paths", dir, sha256);
    const int rfd = open(rp, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    const int pfd = rfd == -1 ? -1 : open(pp, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    struct prev_index *p = pfd == -1 ? NULL : map_index(rfd, pfd, sha256);
    if (rfd != -1) close(rfd);
    if (pfd != -1) close(pfd);
    if (p != NULL) memcpy(p->sha, sha256, 64);
    return p;
}

/* index/<sha>.over and the whole index it names, or NULL: nothing is said
 * of a file that is not one, as of an index (a capture builds what it needs). */
static struct prev_index *open_overlay(const char *dir, const char *sha256) {
    char op[PATH_MAX + 96];
    snprintf(op, sizeof op, "%s/%s.over", dir, sha256);
    const int fd = open(op, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    struct stat st;
    if (fd == -1) return NULL;
    struct prev_index *p = NULL;
    void *map = MAP_FAILED;
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && (uint64_t)st.st_size >= sizeof(struct ov_head))
        map = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_SHARED, fd, 0);
    close(fd);
    if (map == MAP_FAILED) return NULL;
    const struct ov_head *h = map;
    const uint64_t len = (uint64_t)st.st_size, per = sizeof(struct prev_rec) + sizeof(uint64_t);
    const bool ok = memcmp(h->magic, MAGIC_OVER, 8) == 0 && h->order == ORDER_PROBE &&
                    h->rec_size == sizeof(struct prev_rec) && h->head_size == sizeof *h && h->base_sha256[64] == '\0' &&
                    strlen(h->base_sha256) == 64 && h->n <= len / per && h->n_tomb <= len / 8 &&
                    h->paths_bytes <= len && h->tomb_bytes <= len &&
                    len == sizeof *h + h->n * per + h->paths_bytes + h->n_tomb * 8 + h->tomb_bytes;
    if (ok && (p = calloc(1, sizeof *p)) != NULL) {
        p->map_over = map;
        p->len_over = (size_t)len;
        p->n = (size_t)h->n;
        p->rec = (const struct prev_rec *)(const void *)(h + 1);
        p->order = (const uint64_t *)(const void *)((const char *)(h + 1) + p->n * sizeof(struct prev_rec));
        p->n_tomb = (size_t)h->n_tomb;
        p->tomb_off = p->order + p->n;
        p->paths = (const char *)(p->tomb_off + p->n_tomb);
        p->tomb = p->paths + h->paths_bytes;
        p->tomb_bytes = h->tomb_bytes;
        p->written = h->written;
        memcpy(p->synth.magic, MAGIC_OVER, 8);
        p->synth.n = h->n;
        p->synth.paths_bytes = h->paths_bytes;
        p->synth.newest_validated_ns = h->newest_validated_ns;
        p->synth.files = h->files;
        p->synth.fine = h->fine;
        p->head = &p->synth;
        memcpy(p->sha, sha256, 64);
        p->base = open_named(dir, h->base_sha256);
        if (p->base == NULL || p->base->base != NULL) {
            prev_free(p);
            return NULL;
        }
        return p;
    }
    munmap(map, (size_t)len);
    return NULL;
}

struct prev_index *prev_open(const char *dir, const char *sha256) {
    struct prev_index *p = open_overlay(dir, sha256);
    return p != NULL ? p : open_named(dir, sha256);
}

int prev_overlay_info(const char *dir, const char *sha256, uint64_t *records, uint64_t *tombstones, char base[65]) {
    struct prev_index *p = open_overlay(dir, sha256);
    if (p == NULL) return -1;
    *records = p->n;
    *tombstones = p->n_tomb;
    memcpy(base, p->base->sha, 64);
    base[64] = '\0';
    prev_free(p);
    return 0;
}

int prev_file_sha256(const char *path, char hex[65]) {
    const int fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    static const size_t CHUNK = 1u << 18;
    unsigned char *buf = fd == -1 ? NULL : malloc(CHUNK);
    if (buf == NULL) {
        if (fd != -1) close(fd);
        belay_err_set(fd == -1 ? BELAY_ERR_IO : BELAY_ERR_NOMEM, errno, "mark: cannot read %s", path);
        return -1;
    }
    struct belay_sha256 c;
    belay_sha256_init(&c);
    ssize_t k;
    for (;;) {
        k = read(fd, buf, CHUNK);
        if (k == -1 && errno == EINTR) continue;
        if (k <= 0) break;
        belay_sha256_update(&c, buf, (size_t)k);
    }
    const int e = errno;
    close(fd);
    free(buf);
    if (k == -1) {
        belay_err_set(BELAY_ERR_IO, e, "mark: cannot read %s", path);
        return -1;
    }
    uint8_t d[BELAY_SHA256_DIGEST_LEN];
    belay_sha256_final(&c, d);
    hex_of(d, hex);
    return 0;
}

/* ---- building ---- */

struct ixb {
    char dir[PATH_MAX];
    bool named;
    char tmp_recs[PATH_MAX + 64], tmp_paths[PATH_MAX + 64];
    bool live_recs, live_paths;
    FILE *paths, *recs;
    struct runs *runs;
    runs_tmpfile_fn tmp;
    void *tmp_ctx;
    struct ix_head h;
    uint64_t at;                /* bytes of the paths file so far, its header aside */
};

/* Everything in the directory but `keep_a` and `keep_b`: an index of
 * another manifest, what a killed run left. */
static void sweep(const char *dir, const char *keep_a, const char *keep_b, const char *keep_c) {
    DIR *d = opendir(dir);
    if (d == NULL) return;
    for (struct dirent *e; (e = readdir(d)) != NULL;) {
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0) continue;
        if ((keep_a != NULL && strcmp(e->d_name, keep_a) == 0) || (keep_b != NULL && strcmp(e->d_name, keep_b) == 0) ||
            (keep_c != NULL && strcmp(e->d_name, keep_c) == 0))
            continue;
        char p[PATH_MAX + 300];
        snprintf(p, sizeof p, "%s/%s", dir, e->d_name);
        unlink(p);
    }
    closedir(d);
}

static FILE *create_in(const char *path) {
    unlink(path);
    const int fd = open(path, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    FILE *f = fd == -1 ? NULL : fdopen(fd, "w+b");
    if (f == NULL && fd != -1) close(fd);
    return f;
}

struct ixb *ixb_new(const char *dir, runs_tmpfile_fn tmp, void *tmp_ctx, size_t run_bytes) {
    struct ixb *b = calloc(1, sizeof *b);
    if (b == NULL) { nomem(); return NULL; }
    b->tmp = tmp;
    b->tmp_ctx = tmp_ctx;
    b->h.newest_validated_ns = INT64_MIN;
    if (dir != NULL) {
        if (strlen(dir) >= sizeof b->dir) {
            belay_err_set(BELAY_ERR_RANGE, 0, "mark: the index directory's path is too long");
            free(b);
            return NULL;
        }
        snprintf(b->dir, sizeof b->dir, "%s", dir);
        b->named = true;
        if (mkdir(dir, 0700) == -1 && errno != EEXIST) {
            belay_err_set(BELAY_ERR_IO, errno, "mark: cannot create %s", dir);
            free(b);
            return NULL;
        }
        snprintf(b->tmp_recs, sizeof b->tmp_recs, "%s/tmp.%ld.recs", dir, (long)getpid());
        snprintf(b->tmp_paths, sizeof b->tmp_paths, "%s/tmp.%ld.paths", dir, (long)getpid());
        b->paths = create_in(b->tmp_paths);
        b->live_paths = b->paths != NULL;
        b->recs = b->paths == NULL ? NULL : create_in(b->tmp_recs);
        b->live_recs = b->recs != NULL;
    } else {
        b->paths = tmp(tmp_ctx);
        b->recs = b->paths == NULL ? NULL : tmp(tmp_ctx);
    }
    if (b->recs == NULL) {
        belay_err_set(BELAY_ERR_IO, errno, "mark: cannot create the previous checkpoint's index%s%s",
                      dir != NULL ? " in " : "", dir != NULL ? dir : "");
        ixb_free(b);
        return NULL;
    }
    b->runs = runs_new(run_bytes == 0 ? (size_t)4 << 20 : run_bytes, 24, sizeof(struct prev_rec), tmp, tmp_ctx);
    if (b->runs == NULL || fwrite(&b->h, sizeof b->h, 1, b->paths) != 1) {
        if (b->runs != NULL) belay_err_set(BELAY_ERR_IO, errno, "mark: cannot write the previous checkpoint's index");
        ixb_free(b);
        return NULL;
    }
    return b;
}

void ixb_free(struct ixb *b) {
    if (b == NULL) return;
    if (b->paths != NULL) fclose(b->paths);
    if (b->recs != NULL) fclose(b->recs);
    if (b->live_paths) unlink(b->tmp_paths);
    if (b->live_recs) unlink(b->tmp_recs);
    runs_free(b->runs);
    free(b);
}

static void be64(unsigned char *o, uint64_t v) {
    for (int i = 7; i >= 0; i--) { o[i] = (unsigned char)v; v >>= 8; }
}

/* An entry as a record: its place (seq, path_off) left to the caller. */
static void rec_of(const struct belay_entry *e, struct prev_rec *out) {
    struct prev_rec r;
    memset(&r, 0, sizeof r);
    r.dev = e->dev;
    r.ino = e->ino;
    r.size = e->size;
    r.mtime_ns = e->mtime_ns;
    r.ctime_ns = e->ctime_ns;
    r.nlink = e->nlink;
    r.iflags = e->iflags;
    r.rdev = e->rdev;
    r.path_len = (uint32_t)e->path_len;
    r.mode = e->mode;
    r.uid = e->uid;
    r.gid = e->gid;
    r.type = (uint16_t)e->type;
    r.flags = (e->has_iflags ? PF_HAS_IFLAGS : 0) | (e->has_caps ? PF_HAS_CAPS : 0) | (e->has_xattrs ? PF_HAS_XATTRS : 0) |
              (e->xattrs_inline ? PF_XATTRS_INLINE : 0) | (e->xattrs_unknown ? PF_XATTRS_UNKNOWN : 0) |
              (e->has_hash ? PF_HAS_HASH : 0) | (e->unverified ? PF_UNVERIFIED : 0) |
              (e->has_link_target ? PF_HAS_LINK : 0) | (e->target_outside_scope ? PF_TARGET_OUTSIDE : 0) |
              (e->has_stored ? PF_HAS_STORED : 0) | (e->is_mount ? PF_MOUNT : 0) | (e->has_rdev ? PF_HAS_RDEV : 0) |
              (e->unstable ? PF_UNSTABLE : 0) | (e->unreadable ? PF_UNREADABLE : 0) | (e->raced ? PF_RACED : 0) |
              (e->writer_open ? PF_WRITER_OPEN : 0) | (e->not_read ? PF_NOT_READ : 0) | (e->partial ? PF_PARTIAL : 0) |
              (e->meta ? PF_META : 0) | (e->sealed ? PF_SEALED : 0);
    if (e->has_hash)                        /* the reader and the writer checked: 64 lowercase hex digits */
        for (int k = 0; k < 32; k++)
            r.sha256[k] = (uint8_t)(hexv(e->sha256_hex[2 * k]) << 4 | hexv(e->sha256_hex[2 * k + 1]));
    const size_t caps = e->has_caps ? strlen(e->caps_hex) : 0;
    const size_t link = e->has_link_target ? e->link_target_len : 0;
    const size_t xsha = e->has_xattrs ? 64 : 0, xin = e->xattrs_inline ? e->xattrs_len : 0;
    r.link_len = (uint32_t)link;
    r.caps_len = (uint16_t)caps;
    r.tail_len = (uint32_t)(link + caps + xsha + xin);
    *out = r;
}

int ixb_add(struct ixb *b, const struct belay_entry *e) {
    /* A mount root's times are the mounted filesystem's (manifest-v1): they
     * say nothing of the scope's clock, as R or as its grain (review
     * 2026-11-01, D1). */
    if (!e->is_mount && e->ctime_ns % 1000000000 != 0) b->h.fine = 1;
    if (!e->is_mount && !e->raced && !e->unstable && !e->unreadable && e->ctime_ns > b->h.newest_validated_ns)
        b->h.newest_validated_ns = e->ctime_ns;
    struct prev_rec r;
    rec_of(e, &r);
    r.seq = b->h.n;
    r.path_off = b->at;
    const size_t caps = r.caps_len, link = r.link_len;
    const size_t xsha = e->has_xattrs ? 64 : 0, xin = e->xattrs_inline ? e->xattrs_len : 0;
    if (e->type == BELAY_T_REG && e->has_hash && !e->raced && !e->unstable && !e->writer_open) b->h.files++;
    if (fwrite(e->path, 1, e->path_len, b->paths) != e->path_len || fputc('\0', b->paths) == EOF ||
        fwrite(e->link_target, 1, link, b->paths) != link || fwrite(e->caps_hex, 1, caps, b->paths) != caps ||
        fwrite(e->xattrs_sha256_hex, 1, xsha, b->paths) != xsha || fwrite(e->xattrs, 1, xin, b->paths) != xin) {
        belay_err_set(BELAY_ERR_IO, errno, "mark: cannot write the previous checkpoint's index");
        return -1;
    }
    b->at += e->path_len + 1 + r.tail_len;
    unsigned char key[24];
    be64(key, r.dev);
    be64(key + 8, r.ino);
    be64(key + 16, r.seq);
    if (runs_add(b->runs, key, sizeof key, &r, sizeof r) == -1) return -1;
    b->h.n++;
    return 0;
}

static int cannot_write(void) {
    belay_err_set(BELAY_ERR_IO, errno, "mark: cannot write the previous checkpoint's index");
    return -1;
}

int ixb_finish(struct ixb *b, const char *sha256, ixb_racy_fn racy, void *racy_ctx, struct prev_index **out) {
    if (out != NULL) *out = NULL;
    if (strlen(sha256) != 64) {
        belay_err_set(BELAY_ERR_INTERNAL, 0, "mark: internal error: an index of no manifest");
        return -1;
    }
    memcpy(b->h.sha256, sha256, 64);
    b->h.order = ORDER_PROBE;
    b->h.rec_size = sizeof(struct prev_rec);
    b->h.head_size = sizeof b->h;
    b->h.paths_bytes = b->at;
    /* The paths file: its header now that it is known. */
    memcpy(b->h.magic, MAGIC_PATHS, 8);
    if (fflush(b->paths) != 0 || fseek(b->paths, 0, SEEK_SET) != 0 || fwrite(&b->h, sizeof b->h, 1, b->paths) != 1 ||
        fflush(b->paths) != 0)
        return cannot_write();
    /* The records file, written through a mapping of it: each record at its
     * place in the sort, and at its sequence number where that is. A
     * mapping of a file is no heap. */
    memcpy(b->h.magic, MAGIC_RECS, 8);
    const size_t n = (size_t)b->h.n;
    const size_t len = sizeof b->h + n * (sizeof(struct prev_rec) + sizeof(uint64_t));
    const int rfd = fileno(b->recs);
    if (ftruncate(rfd, (off_t)len) == -1) return cannot_write();
#ifdef __wasi__
    /* WASI has no writable shared mapping: a heap buffer, pwritten to the file. */
    char *map = calloc(1, len ? len : 1);
    if (map == NULL) return cannot_write();
#define WASI_FLUSH() (pwrite(rfd, map, len, 0) == (ssize_t)len ? 0 : -1)
#else
    char *map = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_SHARED, rfd, 0);
    if (map == MAP_FAILED) return cannot_write();
#define WASI_FLUSH() 0
#endif
    memcpy(map, &b->h, sizeof b->h);
    struct prev_rec *rec = (struct prev_rec *)(void *)(map + sizeof b->h);
    uint64_t *order = (uint64_t *)(void *)(map + sizeof b->h + n * sizeof(struct prev_rec));
    int rc = -1;
    if (runs_seal(b->runs) == -1 || runs_rewind(b->runs) == -1) goto unmap;
    const unsigned char *key, *val;
    uint32_t klen, vlen;
    size_t i = 0;
    int got;
    while ((got = runs_next(b->runs, &key, &klen, &val, &vlen)) == 1) {
        if (i >= n || vlen != sizeof(struct prev_rec)) {
            belay_err_set(BELAY_ERR_INTERNAL, 0, "mark: internal error: the index's sort gave another count");
            goto unmap;
        }
        memcpy(&rec[i], val, sizeof rec[i]);
        if (rec[i].seq >= n) {
            belay_err_set(BELAY_ERR_INTERNAL, 0, "mark: internal error: an index record out of sequence");
            goto unmap;
        }
        order[rec[i].seq] = i;
        i++;
    }
    if (got == -1) goto unmap;
    if (i != n) {
        belay_err_set(BELAY_ERR_INTERNAL, 0, "mark: internal error: the index's sort gave another count");
        goto unmap;
    }
    /* V5-E7, V5-A2: an entry the manifest names racy is never trusted. The
     * racy lines follow the entries, so each is found by its path now. */
    if (racy != NULL) {
        if (WASI_FLUSH() != 0) { cannot_write(); goto unmap; }
        struct prev_index *w = map_index(rfd, fileno(b->paths), NULL);
        if (w == NULL) { cannot_write(); goto unmap; }
        const char *path;
        size_t pl;
        for (size_t k = 0; (pl = racy(racy_ctx, k, &path)) != 0; k++) {
            const struct prev_rec *r = prev_find_path(w, path, pl);
            if (r != NULL) rec[r - w->rec].flags |= PF_DISTRUST;
        }
        prev_free(w);
    }
    rc = 0;
unmap:
#ifdef __wasi__
    if (rc == 0 && WASI_FLUSH() != 0) rc = cannot_write();
    free(map);
#else
    if (rc == 0 && b->named && msync(map, len, MS_SYNC) != 0) rc = cannot_write();
    munmap(map, len);
#endif
    if (rc == -1) return -1;
    if (!b->named) {
        if (out == NULL) return 0;
        *out = map_index(rfd, fileno(b->paths), sha256);
        if (*out == NULL) return cannot_write();
        (*out)->keep[0] = b->recs;              /* anonymous: they live as long as the index */
        (*out)->keep[1] = b->paths;
        b->recs = b->paths = NULL;
        return 0;
    }
    /* Durable before they have their names: an index is trusted for hashes. */
    char rn[80], pn[80], rp[PATH_MAX + 96], pp[PATH_MAX + 96];
    snprintf(rn, sizeof rn, "%s.recs", sha256);
    snprintf(pn, sizeof pn, "%s.paths", sha256);
    snprintf(rp, sizeof rp, "%s/%s", b->dir, rn);
    snprintf(pp, sizeof pp, "%s/%s", b->dir, pn);
    if (fsync(rfd) != 0 || fsync(fileno(b->paths)) != 0) return cannot_write();
    if (rename(b->tmp_paths, pp) != 0) return cannot_write();
    b->live_paths = false;
    if (rename(b->tmp_recs, rp) != 0) {
        cannot_write();
        unlink(pp);
        return -1;
    }
    b->live_recs = false;
    const int dfd = open(b->dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd != -1) {
        if (fsync(dfd) != 0) { /* in place; only its durability is in doubt */ }
        close(dfd);
    }
    sweep(b->dir, rn, pn, NULL);
    if (out != NULL) {
        *out = open_named(b->dir, sha256);
        if (*out == NULL) return cannot_write();
    }
    return 0;
}

static size_t racy_of_reader(void *ctx, size_t i, const char **path);

/* ---- an overlay (IX-1) ---- */

struct ovb {
    const struct prev_index *base, *prev;
    size_t at;                      /* the base's next sequence number */
    struct ixb *recs;               /* the records that differ from the base's, anonymous */
    FILE *tomb, *tomb_off;          /* the paths the base has and this manifest has not */
    uint64_t n_tomb, tomb_bytes;
    struct prev_index *rec_index;   /* the records, sorted, once finished */
};

void ovb_free(struct ovb *o) {
    if (o == NULL) return;
    ixb_free(o->recs);
    prev_free(o->rec_index);
    if (o->tomb != NULL) fclose(o->tomb);
    if (o->tomb_off != NULL) fclose(o->tomb_off);
    free(o);
}

struct ovb *ovb_new(const struct prev_index *prev, runs_tmpfile_fn tmp, void *tmp_ctx) {
    if (prev == NULL) return NULL;
    const struct prev_index *base = prev->base != NULL ? prev->base : prev;
    if (base->map_recs == NULL || base->keep[0] != NULL) return NULL;    /* a named whole index alone is a base */
    struct ovb *o = calloc(1, sizeof *o);
    if (o == NULL) return NULL;
    o->base = base;
    o->prev = prev;
    o->recs = ixb_new(NULL, tmp, tmp_ctx, (size_t)1 << 20);
    o->tomb = o->recs != NULL ? tmp(tmp_ctx) : NULL;
    o->tomb_off = o->tomb != NULL ? tmp(tmp_ctx) : NULL;
    if (o->tomb_off == NULL) {
        belay_err_clear();
        ovb_free(o);
        return NULL;
    }
    return o;
}

static int path_cmp(const char *a, size_t al, const char *b, size_t bl) {
    const int c = memcmp(a, b, al < bl ? al : bl);
    return c != 0 ? c : (al > bl) - (al < bl);
}

static int tomb_add(struct ovb *o, const struct prev_rec *r) {
    const char *path = o->base->paths + r->path_off;
    if (fwrite(&o->tomb_bytes, sizeof o->tomb_bytes, 1, o->tomb_off) != 1 || fwrite(path, 1, r->path_len, o->tomb) != r->path_len ||
        fputc('\0', o->tomb) == EOF)
        return cannot_write();
    o->tomb_bytes += r->path_len + 1;
    o->n_tomb++;
    return 0;
}

/* Is the base's record `b` the entry `e`, every field and its tail? */
static bool same_as(const struct prev_index *base, const struct prev_rec *b, const struct belay_entry *e) {
    struct prev_rec r;
    rec_of(e, &r);
    if (r.dev != b->dev || r.ino != b->ino || r.size != b->size || r.mtime_ns != b->mtime_ns || r.ctime_ns != b->ctime_ns ||
        r.nlink != b->nlink || r.iflags != b->iflags || r.rdev != b->rdev || r.path_len != b->path_len ||
        r.tail_len != b->tail_len || r.mode != b->mode || r.uid != b->uid || r.gid != b->gid || r.flags != b->flags ||
        r.link_len != b->link_len || r.caps_len != b->caps_len || r.type != b->type || memcmp(r.sha256, b->sha256, 32) != 0)
        return false;
    const char *t = base->paths + b->path_off + b->path_len + 1;
    const size_t link = r.link_len, caps = r.caps_len, xsha = e->has_xattrs ? 64 : 0;
    const size_t xin = e->xattrs_inline ? e->xattrs_len : 0;
    return memcmp(t, e->link_target, link) == 0 && memcmp(t + link, e->caps_hex, caps) == 0 &&
           memcmp(t + link + caps, e->xattrs_sha256_hex, xsha) == 0 && memcmp(t + link + caps + xsha, e->xattrs, xin) == 0;
}

bool prev_same_look(const struct prev_index *p, const struct prev_rec *r, const struct belay_entry *e) {
    if (p == NULL || r == NULL) return false;
    const struct prev_index *o = owner(p, r);
    if (!rec_ok(o, r)) return false;
    struct prev_rec b = *r;
    b.flags &= ~(uint32_t)PF_HAS_STORED;
    if (r->type == BELAY_T_DIR) {
        b.mtime_ns = e->mtime_ns;
        b.ctime_ns = e->ctime_ns;
        b.size = e->size;
        b.nlink = e->nlink;
    }
    return !e->has_stored && same_as(o, &b, e);
}

bool prev_same(const struct prev_index *p, const struct prev_rec *r, const struct belay_entry *e) {
    if (p == NULL || r == NULL) return false;
    const struct prev_index *o = owner(p, r);
    return rec_ok(o, r) && same_as(o, r, e);
}

void prev_cursor_init(struct prev_cursor *c, const struct prev_index *p) { *c = (struct prev_cursor){ p, 0, 0, 0 }; }

/* The record of p's own at sequence `at` in path order, or NULL past the end
 * (or for a record that is not one). */
static const struct prev_rec *in_order(const struct prev_index *p, size_t at) {
    if (at >= p->n || p->order[at] >= p->n) return NULL;
    const struct prev_rec *r = &p->rec[p->order[at]];
    return rec_ok(p, r) ? r : NULL;
}

/* Moves *at past every record of p's whose path sorts before `path`: the
 * comparison with the one there, or 1 past the end. */
static int seek_in(const struct prev_index *p, size_t *at, const char *path, size_t len, const struct prev_rec **r) {
    for (;;) {
        *r = in_order(p, *at);
        if (*r == NULL) return 1;
        const int c = path_cmp(p->paths + (*r)->path_off, (*r)->path_len, path, len);
        if (c >= 0) return c;
        (*at)++;
    }
}

const struct prev_rec *prev_cursor_find(struct prev_cursor *c, const char *path, size_t len) {
    const struct prev_index *p = c->p;
    if (p == NULL) return NULL;
    const struct prev_rec *r;
    if (seek_in(p, &c->own, path, len, &r) == 0) return r;
    if (p->base == NULL) return NULL;
    /* the base's, unless a tombstone stands for the path */
    while (c->tomb < p->n_tomb) {
        const uint64_t off = p->tomb_off[c->tomb];
        if (off >= p->tomb_bytes) return NULL;
        const char *t = p->tomb + off;
        const char *nul = memchr(t, '\0', (size_t)(p->tomb_bytes - off));
        if (nul == NULL) return NULL;
        const int k = path_cmp(t, (size_t)(nul - t), path, len);
        if (k == 0) return NULL;
        if (k > 0) break;
        c->tomb++;
    }
    return seek_in(p->base, &c->base, path, len, &r) == 0 ? r : NULL;
}

int ovb_add(struct ovb *o, const struct belay_entry *e) {
    const struct prev_index *b = o->base;
    while (o->at < b->n) {
        if (b->order[o->at] >= b->n) return cannot_write();
        const struct prev_rec *r = &b->rec[b->order[o->at]];
        if (!rec_ok(b, r)) return cannot_write();
        const int c = path_cmp(b->paths + r->path_off, r->path_len, e->path, e->path_len);
        if (c > 0) break;
        o->at++;
        if (c < 0) {
            if (tomb_add(o, r) == -1) return -1;
            continue;
        }
        return same_as(b, r, e) ? 0 : ixb_add(o->recs, e);
    }
    return ixb_add(o->recs, e);
}

/* `n` bytes of `src` from its start onto `dst`. */
static int copy_out(FILE *src, int dst, uint64_t n) {
    char buf[1 << 16];
    if (fflush(src) != 0 || fseek(src, 0, SEEK_SET) != 0) return -1;
    while (n > 0) {
        const size_t k = fread(buf, 1, n < sizeof buf ? (size_t)n : sizeof buf, src);
        if (k == 0) return -1;
        for (size_t w = 0; w < k;) {
            const ssize_t x = write(dst, buf + w, k - w);
            if (x == -1 && errno == EINTR) continue;
            if (x <= 0) return -1;
            w += (size_t)x;
        }
        n -= k;
    }
    return 0;
}

static int write_all(int fd, const void *p, size_t n) {
    const char *c = p;
    while (n > 0) {
        const ssize_t k = write(fd, c, n);
        if (k == -1 && errno == EINTR) continue;
        if (k <= 0) return -1;
        c += k;
        n -= (size_t)k;
    }
    return 0;
}

int ovb_finish(struct ovb *o, const struct ixb *whole, const char *dir, const char *sha256) {
    const struct prev_index *b = o->base;
    while (o->at < b->n) {
        if (b->order[o->at] >= b->n) return cannot_write();
        const struct prev_rec *r = &b->rec[b->order[o->at++]];
        if (!rec_ok(b, r) || tomb_add(o, r) == -1) return cannot_write();
    }
    if (ixb_finish(o->recs, b->sha, NULL, NULL, &o->rec_index) == -1) return -1;
    const struct prev_index *ri = o->rec_index;
    struct ov_head h;
    memset(&h, 0, sizeof h);
    memcpy(h.magic, MAGIC_OVER, 8);
    h.order = ORDER_PROBE;
    h.rec_size = sizeof(struct prev_rec);
    h.head_size = sizeof h;
    h.n = ri->n;
    h.paths_bytes = ri->head->paths_bytes;
    h.n_tomb = o->n_tomb;
    h.tomb_bytes = o->tomb_bytes;
    h.newest_validated_ns = whole->h.newest_validated_ns;
    h.files = whole->h.files;
    h.fine = whole->h.fine;
    memcpy(h.base_sha256, b->sha, 64);
    const uint64_t size = sizeof h + h.n * (sizeof(struct prev_rec) + sizeof(uint64_t)) + h.paths_bytes + h.n_tomb * 8 +
                          h.tomb_bytes;
    const struct prev_index *pv = o->prev->base == b ? o->prev : NULL;     /* the predecessor's overlay on this base */
    h.written = (pv != NULL ? pv->written : 0) + size;
    /* Rent or buy: past the whole index's size, the whole index. */
    if (h.written > (uint64_t)b->len_recs + b->len_paths) return 1;
    char name[80], path[PATH_MAX + 96], tmp[PATH_MAX + 96], bn[80], bp[80];
    snprintf(name, sizeof name, "%s.over", sha256);
    snprintf(path, sizeof path, "%s/%s", dir, name);
    snprintf(bn, sizeof bn, "%s.recs", b->sha);
    snprintf(bp, sizeof bp, "%s.paths", b->sha);
    /* Nothing changed since the predecessor: its overlay is this one's, linked. */
    if (pv != NULL && pv->n == h.n && pv->n_tomb == h.n_tomb && pv->head->paths_bytes == h.paths_bytes &&
        pv->tomb_bytes == h.tomb_bytes && pv->head->files == h.files && pv->head->newest_validated_ns == h.newest_validated_ns &&
        pv->head->fine == h.fine && memcmp(pv->rec, ri->rec, h.n * sizeof *ri->rec) == 0 &&
        memcmp(pv->order, ri->order, h.n * sizeof *ri->order) == 0 && memcmp(pv->paths, ri->paths, h.paths_bytes) == 0) {
        char pp[PATH_MAX + 96];
        snprintf(pp, sizeof pp, "%s/%s.over", dir, pv->sha);
        bool same = true;
        const int tf = fileno(o->tomb);
        char *tb = h.tomb_bytes > 0 ? malloc(h.tomb_bytes) : NULL;
        same = h.tomb_bytes == 0 || (tb != NULL && fflush(o->tomb) == 0 && pread(tf, tb, h.tomb_bytes, 0) == (ssize_t)h.tomb_bytes &&
                                     memcmp(tb, pv->tomb, h.tomb_bytes) == 0);
        free(tb);
        if (same && strcmp(pp, path) != 0 && (unlink(path), link(pp, path)) == 0) {
            sweep(dir, name, bn, bp);
            return 0;
        }
    }
    snprintf(tmp, sizeof tmp, "%s/tmp.%ld.over", dir, (long)getpid());
    unlink(tmp);
    const int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd == -1) return cannot_write();
    int rc = write_all(fd, &h, sizeof h) == 0 && write_all(fd, ri->rec, h.n * sizeof *ri->rec) == 0 &&
             write_all(fd, ri->order, h.n * sizeof *ri->order) == 0 && copy_out(o->tomb_off, fd, h.n_tomb * 8) == 0 &&
             write_all(fd, ri->paths, h.paths_bytes) == 0 && copy_out(o->tomb, fd, h.tomb_bytes) == 0 && fsync(fd) == 0
                 ? 0 : -1;
    close(fd);
    if (rc == 0 && rename(tmp, path) != 0) rc = -1;
    if (rc == -1) {
        unlink(tmp);
        return cannot_write();
    }
    const int dfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd != -1) {
        if (fsync(dfd) != 0) { /* in place; only its durability is in doubt */ }
        close(dfd);
    }
    sweep(dir, name, bn, bp);
    return 0;
}

static FILE *anon_tmp(void *ctx) {
    (void)ctx;
    return tmpfile();
}

int prev_build_manifest(const char *path, struct prev_index **out) {
    *out = NULL;
    struct belay_manifest_reader *rd = NULL;
    if (belay_manifest_open(path, &rd) == -1) return -1;
    struct ixb *b = ixb_new(NULL, anon_tmp, NULL, 0);
    struct belay_entry *e = b == NULL ? NULL : malloc(sizeof *e);
    int got = -1, rc = -1;
    if (e != NULL) {
        while ((got = belay_manifest_next(rd, e)) == 1)
            if (ixb_add(b, e) == -1) break;
        char sha[65];
        if (got == 0 && belay_manifest_digest(rd, sha) == 0) rc = ixb_finish(b, sha, racy_of_reader, rd, out);
    }
    free(e);
    ixb_free(b);
    belay_manifest_close(rd);
    return rc;
}

/* ---- the previous manifest's ---- */

/* Whether `path` is at or below a path this capture excludes (opts). */
static bool now_excluded(const struct belay_manifest_opts *opts, const char *path, size_t len) {
    for (size_t i = 0; i < opts->n_exclude_paths; i++) {
        const size_t n = strlen(opts->exclude_paths[i]);
        if (len >= n && memcmp(path, opts->exclude_paths[i], n) == 0 && (len == n || path[n] == '/'))
            return true;
    }
    return false;
}

static size_t racy_of_reader(void *ctx, size_t i, const char **path) { return belay_manifest_racy(ctx, i, path); }

/* Whether the index of `sha256` in `dir` is missing or was written before
 * the manifest at `path` last was. */
static bool index_older(const char *dir, const char *sha256, const char *path) {
    static const char *const PART[] = { "recs", "paths" };
    struct stat ms, is;
    if (stat(path, &ms) == -1) return true;
    const struct ident m = ident_of_stat(&ms);
    /* An overlay linked under a new name keeps its mtime: the link is its ctime. */
    char op[PATH_MAX + 96];
    snprintf(op, sizeof op, "%s/%s.over", dir, sha256);
    if (lstat(op, &is) == 0) {
        const struct ident o = ident_of_stat(&is);
        return (o.mtime_ns > o.ctime_ns ? o.mtime_ns : o.ctime_ns) < m.mtime_ns;
    }
    for (int i = 0; i < 2; i++) {
        char ip[PATH_MAX + 96];
        snprintf(ip, sizeof ip, "%s/%s.%s", dir, sha256, PART[i]);
        if (lstat(ip, &is) == -1 || ident_of_stat(&is).mtime_ns < m.mtime_ns) return true;
    }
    return false;
}

/* The index of the manifest `rd` reads, built from its entries. 0; 1 when
 * the manifest cannot be read; -1. */
static int build(struct belay_manifest_reader *rd, const struct belay_manifest_opts *opts, runs_tmpfile_fn tmp,
                 void *tmp_ctx, struct prev_index **out) {
    struct ixb *b = ixb_new(opts->index_dir, tmp, tmp_ctx, opts->run_bytes);     /* 0: the default budget */
    struct belay_entry *e = b == NULL ? NULL : malloc(sizeof *e);
    if (e == NULL) {
        if (b != NULL) nomem();
        ixb_free(b);
        return -1;
    }
    int got, rc = 0;
    while ((got = belay_manifest_next(rd, e)) == 1)
        if (ixb_add(b, e) == -1) { rc = -1; break; }
    free(e);
    char sha[65];
    if (rc == 0 && (got == -1 || belay_manifest_digest(rd, sha) == -1)) {
        belay_err_clear();
        rc = 1;
    }
    if (rc == 0) rc = ixb_finish(b, sha, racy_of_reader, rd, out);
    ixb_free(b);
    return rc;
}

int prev_load(const struct fsops *ops, const char *path, const char *scope, uint64_t root_dev,
              const struct belay_manifest_opts *opts, runs_tmpfile_fn tmp, void *tmp_ctx,
              struct prev_index **out, struct prev_info *info, const char **why) {
    (void)ops;
    (void)root_dev;
    *out = NULL;
    *why = NULL;
    memset(info, 0, sizeof *info);
    info->newest_validated_ns = INT64_MIN;
    struct belay_manifest_reader *rd = NULL;
    if (belay_manifest_open(path, &rd) == -1) {
        belay_err_clear();
        *why = "the previous checkpoint cannot be read";
        return 1;
    }
    const struct belay_manifest_header *h = belay_manifest_header(rd);
    if (strcmp(h->scope, scope) != 0) { *why = "the previous checkpoint is of another scope"; goto refuse; }
    if (h->hash_max_bytes != opts->hash_max_bytes || h->store_max_bytes != opts->store_max_bytes) {
        *why = "the previous checkpoint used other limits";
        goto refuse;
    }
    info->hash_max_bytes = h->hash_max_bytes;
    info->walk_start_ns = h->walk_start_ns;              /* v2's header; 0 for v1 (one source) */
    info->store_max_bytes = h->store_max_bytes;
    memcpy(info->sealed_key, h->sealed_key, sizeof info->sealed_key);

    /* The index kept for this very manifest, or one built now (SC-M3a). The
     * sha256 the caller has recorded for the manifest is taken for the
     * file's only while the index is not older than the file (SC-M3): a
     * manifest written since is read for its own. */
    struct prev_index *p = NULL;
    if (opts->index_dir != NULL) {
        char sha[65];
        if (opts->previous_sha256 != NULL && strlen(opts->previous_sha256) == 64 &&
            !index_older(opts->index_dir, opts->previous_sha256, path))
            memcpy(sha, opts->previous_sha256, 65);
        else if (prev_file_sha256(path, sha) == -1) {
            belay_err_clear();
            *why = "the previous checkpoint cannot be read";
            goto refuse;
        }
        p = prev_open(opts->index_dir, sha);
    }
    if (p == NULL && tmp == NULL) { *why = "the previous checkpoint has no index"; goto refuse; }
    if (p == NULL) {
        const int rc = build(rd, opts, tmp, tmp_ctx, &p);
        if (rc != 0) {
            belay_manifest_close(rd);
            if (rc == 1) *why = "the previous checkpoint cannot be read";
            return rc;
        }
        info->built = true;
    }
    belay_manifest_close(rd);

    info->files = (size_t)p->head->files;
    info->newest_validated_ns = p->head->newest_validated_ns;
    /* A path excluded now is not walked now: its ctime cannot be this
     * walk's newest, so it is no measure of the clock going backwards
     * (review 2026-11-02, S2: an exclude added after the newest file read
     * as "ctime went backwards"). The header's newest is over every entry. */
    if (opts->n_exclude_paths > 0) {
        info->newest_validated_ns = INT64_MIN;
        for (size_t i = 0; i < prev_count(p); i++) {
            const struct prev_rec *r = prev_at(p, i);
            if (r == NULL || (r->flags & (PF_MOUNT | PF_RACED | PF_UNSTABLE | PF_UNREADABLE)) ||
                r->ctime_ns <= info->newest_validated_ns)
                continue;
            if (rec_ok(p, r) && !now_excluded(opts, prev_path(p, r), r->path_len)) info->newest_validated_ns = r->ctime_ns;
        }
    }
    /* R: the previous walk's start on the scope's clock, when its header says (v2);
     * else its newest validated ctime (decision Q2's fallback). That fallback
     * misses a same-size rewrite made during the previous walk in its file's
     * own tick, which needs coarse timestamps: when every recorded ctime has
     * a zero nanosecond part (whole seconds), every file is read instead
     * (decision 2026-11-01, 2). Timestamps coarse at a kernel tick or 10 ms
     * carry a nanosecond part and are not caught: there the fallback can
     * still miss that rewrite (review 2026-11-01, D1; left to the author). */
    if (info->walk_start_ns <= 0 && !p->head->fine) {
        prev_free(p);
        *why = "the previous walk's start is unknown and the scope's timestamps are coarse";
        return 1;
    }
    info->reference_ns = info->walk_start_ns > 0 ? info->walk_start_ns : info->newest_validated_ns;
    *out = p;
    return 0;
refuse:
    belay_manifest_close(rd);
    return 1;
}
