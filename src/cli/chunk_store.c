/*
 *  The chunk store's objects on disk (chunk.h): objects/<2 hex>/<62 hex>
 *  under the scope's state directory, every one opened from a directory
 *  descriptor without following links. A new object is written to tmp/ (a
 *  name of delta.c's form, <pid>.<n>.<random>, held locked while it is
 *  written, so tmp/'s sweep takes only a killed run's) and linked into place
 *  with no replace; a bad one is replaced by a rename over it (CH-8').
 */
#define _GNU_SOURCE

#include "chunk_internal.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/syscall.h>
#include <sys/utsname.h>
#endif

#include "belay/error.h"
#include "belay/hash.h"

struct chunk_store {
    int dir_fd, obj_fd, tmp_fd;
    char dir[PATH_MAX + 64];
    bool write;
    struct chunk_store_stats st;
    struct chunk_deflater *defl;
    uint8_t *zbuf;              /* chunk_zbound(M): a compressed stream, read or written */
    uint8_t (*written)[CHUNK_NAME_LEN];
    size_t n_written, cap_written;
    uint8_t shards[256 / 8];    /* shard directories written into */
    bool found;                 /* found equal an object it did not write (DU-1') */
    unsigned long counter;
};

const struct chunk_store_stats *chunk_store_stats(const struct chunk_store *s) { return &s->st; }

static int open_objects(struct chunk_store *s) {
    if (s->obj_fd != -1) return 0;
    if (s->write && mkdirat(s->dir_fd, "objects", 0700) == -1 && errno != EEXIST) {
        belay_err_set(BELAY_ERR_IO, errno, "cannot create %s/objects", s->dir);
        return -1;
    }
    s->obj_fd = openat(s->dir_fd, "objects", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (s->obj_fd == -1 && errno == ENOENT && !s->write) return 0;
    if (s->obj_fd == -1) {
        belay_err_set(BELAY_ERR_CORRUPT, errno, "%s/objects is not a directory belay made", s->dir);
        return -1;
    }
    return 0;
}

int chunk_store_open(int dir_fd, const char *dir, bool write, struct chunk_store **out) {
    struct chunk_store *s = calloc(1, sizeof *s);
    if (s == NULL) {
        belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
        return -1;
    }
    s->dir_fd = dir_fd;
    s->obj_fd = s->tmp_fd = -1;
    s->write = write;
    snprintf(s->dir, sizeof s->dir, "%s", dir);
    s->zbuf = malloc(chunk_zbound(CHUNK_M));
    if (s->zbuf == NULL) {
        belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
        chunk_store_close(s);
        return -1;
    }
    if (open_objects(s) == -1) {
        chunk_store_close(s);
        return -1;
    }
    *out = s;
    return 0;
}

void chunk_store_close(struct chunk_store *s) {
    if (s == NULL) return;
    if (s->obj_fd != -1) close(s->obj_fd);
    if (s->tmp_fd != -1) close(s->tmp_fd);
    chunk_deflater_free(s->defl);
    free(s->zbuf);
    free(s->written);
    free(s);
}

void chunk_obj_free(struct chunk_obj *o) {
    free(o->payload);
    o->payload = NULL;
    o->len = 0;
}

/* "xx/<62 hex>" and the whole name, for messages. */
static void rel_of(const uint8_t name[CHUNK_NAME_LEN], char rel[66], char hex[65]) {
    chunk_hex(name, hex);
    snprintf(rel, 66, "%.2s/%s", hex, hex + 2);
}

static int read_full(int fd, uint8_t *p, size_t n, off_t off) {
    while (n > 0) {
        const ssize_t k = pread(fd, p, n, off);
        if (k == -1 && errno == EINTR) continue;
        if (k <= 0) return -1;
        p += k;
        n -= (size_t)k;
        off += k;
    }
    return 0;
}

/* The payload's shape against its header: a D or L begins with its count; an
 * L is that many names exactly; a P that many lines exactly. */
static int check_shape(const struct chunk_obj *o, const char *what) {
    struct cur c = { o->payload, o->payload + o->len };
    uint64_t n;
    if (o->kind == CHUNK_KIND_P) {
        for (uint32_t i = 0; i < o->nitems; i++) {
            const uint8_t *p;
            if (cur_varint(&c, &n) == -1 || n > BELAY_MANIFEST_LINE_MAX || cur_take(&c, (size_t)n, &p) == -1)
                goto bad;
        }
        if (c.p != c.end) goto bad;
        return 0;
    }
    if (cur_varint(&c, &n) == -1 || n != o->nitems) goto bad;
    if (o->kind == CHUNK_KIND_L && (size_t)(c.end - c.p) != (size_t)n * CHUNK_NAME_LEN) goto bad;
    return 0;
bad:
    belay_err_set(BELAY_ERR_CORRUPT, 0, "%s: its payload is not what its header says", what);
    return -1;
}

size_t chunk_store_gets;

int chunk_store_get(struct chunk_store *s, const uint8_t name[CHUNK_NAME_LEN], struct chunk_obj *o) {
    char rel[66], hex[65], what[PATH_MAX + 160];
    chunk_store_gets++;
    rel_of(name, rel, hex);
    snprintf(what, sizeof what, "%s/objects/%s", s->dir, rel);
    memset(o, 0, sizeof *o);
    s->st.opened++;
    const int fd = s->obj_fd == -1 ? -1 : openat(s->obj_fd, rel, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd == -1) {
        if (s->obj_fd == -1 || errno == ENOENT) {
            belay_err_set(BELAY_ERR_CORRUPT, 0, "%s: missing", what);
            return CHUNK_GONE;
        }
        belay_err_set(BELAY_ERR_CORRUPT, errno, "%s: not a file belay wrote", what);
        return -1;
    }
    struct stat st;
    uint8_t h[CHUNK_HDR_LEN];
    struct chunk_hdr hd;
    int rc = -1;
    if (fstat(fd, &st) == -1 || !S_ISREG(st.st_mode)) {
        belay_err_set(BELAY_ERR_CORRUPT, 0, "%s: not a file belay wrote", what);
        goto out;
    }
    if (st.st_size < CHUNK_HDR_LEN || read_full(fd, h, sizeof h, 0) == -1) {
        belay_err_set(BELAY_ERR_CORRUPT, 0, "%s: shorter than its header", what);
        goto out;
    }
    /* Every length checked against the limits before anything is allocated. */
    if (chunk_hdr_get(h, what, &hd) == -1) goto out;
    if ((uint64_t)st.st_size != CHUNK_HDR_LEN + (uint64_t)hd.zlen) {
        belay_err_set(BELAY_ERR_CORRUPT, 0, "%s: its size is not its header and its declared compressed length", what);
        goto out;
    }
    if (read_full(fd, s->zbuf, hd.zlen, CHUNK_HDR_LEN) == -1) {
        belay_err_set(BELAY_ERR_IO, errno, "%s: cannot be read", what);
        goto out;
    }
    o->payload = malloc(hd.len > 0 ? hd.len : 1);
    if (o->payload == NULL) {
        belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
        goto out;
    }
    if (chunk_inflate(s->zbuf, hd.zlen, o->payload, hd.len, what) == -1) goto out;
    if (chunk_crc32(o->payload, hd.len) != hd.crc) {
        belay_err_set(BELAY_ERR_CORRUPT, 0, "%s: its crc32 does not match", what);
        goto out;
    }
    uint8_t got[CHUNK_NAME_LEN];
    chunk_name((enum chunk_kind)hd.kind, o->payload, hd.len, got);
    s->st.hashed_bytes += 1 + (uint64_t)hd.len;
    if (memcmp(got, name, sizeof got) != 0) {
        belay_err_set(BELAY_ERR_CORRUPT, 0, "%s: does not hash to its name", what);
        goto out;
    }
    o->kind = (enum chunk_kind)hd.kind;
    o->nitems = hd.nitems;
    o->len = hd.len;
    rc = check_shape(o, what);
out:
    close(fd);
    if (rc == -1) chunk_obj_free(o);
    return rc;
}

/* ---- writing ---------------------------------------------------------------- */

/* A locked temporary under tmp/ (delta.c's protocol: <pid>.<n>.<random>, a
 * sweep removes only what no process holds locked). */
static int tmp_open(struct chunk_store *s, char name[64]) {
    if (s->tmp_fd == -1) {
        if (mkdirat(s->dir_fd, "tmp", 0700) == -1 && errno != EEXIST) {
            belay_err_set(BELAY_ERR_IO, errno, "cannot create %s/tmp", s->dir);
            return -1;
        }
        s->tmp_fd = openat(s->dir_fd, "tmp", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (s->tmp_fd == -1) {
            belay_err_set(BELAY_ERR_CORRUPT, errno, "%s/tmp is not a directory belay made", s->dir);
            return -1;
        }
    }
    for (int tries = 0; tries < 16; tries++) {
        struct timespec ts = { 0, 0 };
        clock_gettime(CLOCK_REALTIME, &ts);
        const unsigned long rnd = (unsigned long)ts.tv_sec ^ ((unsigned long)ts.tv_nsec * 2654435761UL);
        snprintf(name, 64, "%ld.o%lu.%08lx", (long)getpid(), s->counter++, rnd & 0xffffffffUL);
        const int fd = openat(s->tmp_fd, name, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd == -1 && errno == EEXIST) continue;
        if (fd == -1) break;
        struct stat st;
        if (flock(fd, LOCK_EX) == 0 && fstat(fd, &st) == 0 && st.st_nlink > 0) return fd;
        close(fd);
    }
    belay_err_set(BELAY_ERR_IO, errno, "cannot create a temporary object in %s/tmp", s->dir);
    return -1;
}

static int write_full(int fd, const uint8_t *p, size_t n) {
    while (n > 0) {
        const ssize_t k = write(fd, p, n);
        if (k == -1 && errno == EINTR) continue;
        if (k <= 0) return -1;
        p += k;
        n -= (size_t)k;
    }
    return 0;
}

/* tmp/<t> to objects/<rel> with no replace: renameat2 where there is one,
 * else link and unlink. An object already there is one an equal capture
 * wrote: success. */
static int place(struct chunk_store *s, const char *t, const char *rel) {
#if defined(__linux__) && defined(SYS_renameat2)
    if (syscall(SYS_renameat2, s->tmp_fd, t, s->obj_fd, rel, 1 /* RENAME_NOREPLACE */) == 0) return 0;
    if (errno == EEXIST) {
        unlinkat(s->tmp_fd, t, 0);
        return 0;
    }
    if (errno != EINVAL && errno != ENOSYS) return -1;
#endif
    if (linkat(s->tmp_fd, t, s->obj_fd, rel, 0) == -1 && errno != EEXIST) return -1;
    unlinkat(s->tmp_fd, t, 0);
    return 0;
}

static int write_object(struct chunk_store *s, enum chunk_kind kind, const void *payload, size_t len,
                        uint32_t nitems, const uint8_t name[CHUNK_NAME_LEN], bool replace) {
    char rel[66], hex[65], t[64];
    rel_of(name, rel, hex);
    if (s->defl == NULL && (s->defl = chunk_deflater_new()) == NULL) return -1;
    size_t zlen = 0;
    if (chunk_deflate_into(s->defl, payload, len, s->zbuf, chunk_zbound(len), &zlen) == -1) return -1;
    uint8_t h[CHUNK_HDR_LEN];
    const struct chunk_hdr hd = { (uint8_t)kind, (uint32_t)len, nitems, chunk_crc32(payload, len), (uint32_t)zlen };
    chunk_hdr_put(h, &hd);
    const int fd = tmp_open(s, t);
    if (fd == -1) return -1;
    int rc = -1;
    if (write_full(fd, h, sizeof h) == -1 || write_full(fd, s->zbuf, zlen) == -1) {
        belay_err_set(BELAY_ERR_IO, errno, "cannot write %s/tmp/%s", s->dir, t);
        goto out;
    }
    char shard[3] = { hex[0], hex[1], '\0' };
    if (mkdirat(s->obj_fd, shard, 0700) == -1 && errno != EEXIST) {
        belay_err_set(BELAY_ERR_IO, errno, "cannot create %s/objects/%s", s->dir, shard);
        goto out;
    }
    const int sh = name[0];     /* the shard: the first two hex digits */
    s->shards[sh / 8] |= (uint8_t)(1u << (sh % 8));
    if (replace ? renameat(s->tmp_fd, t, s->obj_fd, rel) : place(s, t, rel)) {
        belay_err_set(BELAY_ERR_IO, errno, "cannot write %s/objects/%s", s->dir, rel);
        goto out;
    }
    rc = 0;
out:
    if (rc == -1) unlinkat(s->tmp_fd, t, 0);
    close(fd);
    if (rc == -1) return -1;
    if (s->n_written == s->cap_written) {
        const size_t cap = s->cap_written ? s->cap_written * 2 : 64;
        void *w = realloc(s->written, cap * sizeof *s->written);
        if (w == NULL) {
            belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
            return -1;
        }
        s->written = w;
        s->cap_written = cap;
    }
    memcpy(s->written[s->n_written++], name, CHUNK_NAME_LEN);
    s->st.written++;
    s->st.written_bytes += sizeof h + zlen;
    if (replace) {
        if (s->st.healed++ == 0) memcpy(s->st.healed_first, hex, sizeof hex);
    }
    return 0;
}

/* DU-1': whether this store wrote `name` since its last durability step. Past
 * CHUNK_FSYNC_MAX written it does not look and says no: the step is one
 * syncfs then on Linux 5.8 or later, and the look would cost a pass over
 * every name written for each one found. */
static bool wrote(const struct chunk_store *s, const uint8_t name[CHUNK_NAME_LEN]) {
    if (s->n_written > CHUNK_FSYNC_MAX) return false;
    for (size_t i = 0; i < s->n_written; i++)
        if (memcmp(s->written[i], name, CHUNK_NAME_LEN) == 0) return true;
    return false;
}

int chunk_store_put(struct chunk_store *s, enum chunk_kind kind, const void *payload, size_t len,
                    uint32_t nitems, uint8_t name[CHUNK_NAME_LEN]) {
    if (len > CHUNK_M) {
        belay_err_set(BELAY_ERR_INTERNAL, 0, "internal error: an object of %zu bytes is over %u", len, CHUNK_M);
        return -1;
    }
    if (!s->write || s->obj_fd == -1) {
        belay_err_set(BELAY_ERR_INTERNAL, 0, "internal error: %s: the chunk store is not open to write", s->dir);
        return -1;
    }
    chunk_name(kind, payload, len, name);
    struct chunk_obj o;
    const int got = chunk_store_get(s, name, &o);
    if (got == 0) {
        const bool equal = o.kind == kind && o.nitems == nitems && o.len == len && memcmp(o.payload, payload, len) == 0;
        chunk_obj_free(&o);
        if (equal) {
            s->st.reused++;
            if (!s->found) s->found = !wrote(s, name);
            return 0;
        }
    } else if (belay_err_code() == BELAY_ERR_NOMEM) {
        return -1;
    }
    belay_err_clear();
    /* Missing: written with no replace. Different or unreadable: replaced. */
    return write_object(s, kind, payload, len, nitems, name, got != CHUNK_GONE);
}

void (*chunk_sync_hook)(const char *call);

static int sync_fd(int fd) {
    if (chunk_sync_hook != NULL) chunk_sync_hook("fsync");
    return fsync(fd);
}

int chunk_store_sync(struct chunk_store *s) {
    char rel[66], hex[65];
    for (size_t i = 0; i < s->n_written; i++) {
        rel_of(s->written[i], rel, hex);
        const int fd = openat(s->obj_fd, rel, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (fd == -1 || sync_fd(fd) == -1) {
            belay_err_set(BELAY_ERR_IO, errno, "cannot sync %s/objects/%s", s->dir, rel);
            if (fd != -1) close(fd);
            return -1;
        }
        close(fd);
    }
    for (int sh = 0; sh < 256; sh++) {
        if (!(s->shards[sh / 8] & (1u << (sh % 8)))) continue;
        char name[3];
        snprintf(name, sizeof name, "%02x", sh);
        const int fd = openat(s->obj_fd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (fd == -1 || sync_fd(fd) == -1) {
            belay_err_set(BELAY_ERR_IO, errno, "cannot sync %s/objects/%s", s->dir, name);
            if (fd != -1) close(fd);
            return -1;
        }
        close(fd);
    }
    if (s->n_written > 0 && sync_fd(s->obj_fd) == -1) {
        belay_err_set(BELAY_ERR_IO, errno, "cannot sync %s/objects", s->dir);
        return -1;
    }
    s->n_written = 0;
    memset(s->shards, 0, sizeof s->shards);
    return 0;
}

#ifdef __linux__
/* Linux 5.8 or later: syncfs(2) reports a writeback error of the filesystem
 * (before it, it returned 0 whatever happened). */
static bool syncfs_reports(void) {
    struct utsname u;
    unsigned major = 0, minor = 0;
    if (uname(&u) == -1 || sscanf(u.release, "%u.%u", &major, &minor) != 2) return false;
    return major > 5 || (major == 5 && minor >= 8);
}

static int sync_filesystem(struct chunk_store *s) {
    if (chunk_sync_hook != NULL) chunk_sync_hook("syncfs");
    if (syncfs(s->obj_fd) == -1) {
        belay_err_set(BELAY_ERR_IO, errno, "cannot sync %s/objects", s->dir);
        return -1;
    }
    return 0;
}
#endif

/* DU-1': an object found equal and not written by this store (a killed
 * capture's, never synced) is published by this capture as much as one it
 * wrote, so a step that found one ends with one syncfs of the filesystem,
 * which takes it to disk with the rest. On Linux 5.8 or later that syncfs is
 * the whole step; before, it follows the fsync of each (it reports no
 * writeback error there, but writes back). Off Linux there is no syncfs: what
 * was found is not synced. */
int chunk_durable(struct chunk_store *s) {
#ifdef __linux__
    const bool found = s->found;
    s->found = false;
    if ((s->n_written > CHUNK_FSYNC_MAX || found) && syncfs_reports()) {
        if (sync_filesystem(s) == -1) return -1;
        s->n_written = 0;
        memset(s->shards, 0, sizeof s->shards);
        return 0;
    }
    if (chunk_store_sync(s) == -1) return -1;
    return found ? sync_filesystem(s) : 0;
#else
    s->found = false;
    return chunk_store_sync(s);
#endif
}
