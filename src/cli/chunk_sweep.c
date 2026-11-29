/*
 *  Prune's mark (state-retention.md PR-6', as amended by state-chunks.md):
 *  the listings of objects/ and store/ as sorted 32-byte names in a mapped
 *  file under tmp/, a bitmap of marks beside them, and the walk from a root
 *  that marks what it reaches. Memory is the bitmap (a bit a name), the
 *  walk's pending names, and one decompressed object at a time: no heap per
 *  listed name, whatever the number of objects or store copies.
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
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <dirent.h>

#include "belay/error.h"
#include "capture/manifest_lex.h"

struct chunk_listing {
    int fd;                     /* the unnamed file under tmp/ */
    uint8_t (*names)[CHUNK_NAME_LEN];   /* mapped */
    size_t n;
    size_t shard[257];          /* names[shard[b] .. shard[b + 1]) begin with the byte b */
    uint8_t *marks;             /* a bit a name */
};

size_t chunk_listing_count(const struct chunk_listing *l) { return l == NULL ? 0 : l->n; }
const uint8_t *chunk_listing_name(const struct chunk_listing *l, size_t i) { return l->names[i]; }
bool chunk_listing_marked(const struct chunk_listing *l, size_t i) { return (l->marks[i / 8] >> (i % 8)) & 1; }

void chunk_listing_free(struct chunk_listing *l) {
    if (l == NULL) return;
    if (l->names != NULL) munmap(l->names, l->n * CHUNK_NAME_LEN);
    if (l->fd != -1) close(l->fd);
    free(l->marks);
    free(l);
}

/* A file under tmp/ that no one else sees: O_TMPFILE where the system has
 * it, else one of delta.c's names, locked, unlinked as soon as it is made.
 * tmp/ is made when missing, as a capture or a delta's rebuild makes it. */
static int unnamed_file(int dir_fd, const char *dir) {
    if (mkdirat(dir_fd, "tmp", 0700) == -1 && errno != EEXIST) {
        belay_err_set(BELAY_ERR_IO, errno, "cannot create %s/tmp", dir);
        return -1;
    }
    const int tfd = openat(dir_fd, "tmp", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (tfd == -1) {
        belay_err_set(BELAY_ERR_CORRUPT, errno, "%s/tmp is not a directory belay made", dir);
        return -1;
    }
    int fd = -1;
#ifdef O_TMPFILE
    fd = openat(tfd, ".", O_TMPFILE | O_RDWR | O_CLOEXEC, 0600);
#endif
    static unsigned long counter;
    for (int tries = 0; fd == -1 && tries < 16; tries++) {
        struct timespec ts = { 0, 0 };
        char name[64];
        clock_gettime(CLOCK_REALTIME, &ts);
        const unsigned long rnd = (unsigned long)ts.tv_sec ^ ((unsigned long)ts.tv_nsec * 2654435761UL);
        snprintf(name, sizeof name, "%ld.l%lu.%08lx", (long)getpid(), counter++, rnd & 0xffffffffUL);
        fd = openat(tfd, name, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd == -1 && errno == EEXIST) continue;
        if (fd == -1) break;
        if (flock(fd, LOCK_EX) == -1 || unlinkat(tfd, name, 0) == -1) {
            unlinkat(tfd, name, 0);
            close(fd);
            fd = -1;
            break;
        }
    }
    if (fd == -1) belay_err_set(BELAY_ERR_IO, errno, "cannot create a temporary file in %s/tmp", dir);
    close(tfd);
    return fd;
}

static int write_all(int fd, const uint8_t *p, size_t n) {
    while (n > 0) {
        const ssize_t k = write(fd, p, n);
        if (k == -1 && errno == EINTR) continue;
        if (k <= 0) return -1;
        p += k;
        n -= (size_t)k;
    }
    return 0;
}

static int by_name(const void *a, const void *b) { return memcmp(a, b, CHUNK_NAME_LEN); }

int chunk_listing_make(int dir_fd, const char *dir, const char *sub, struct chunk_listing **out) {
    *out = NULL;
    struct chunk_listing *l = calloc(1, sizeof *l);
    if (l == NULL) {
        belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
        return -1;
    }
    l->fd = -1;
    const int sfd = openat(dir_fd, sub, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (sfd == -1) {
        if (errno == ENOENT) {          /* nothing there: an empty listing */
            l->marks = calloc(1, 1);
            if (l->marks == NULL) {
                chunk_listing_free(l);
                belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
                return -1;
            }
            *out = l;
            return 0;
        }
        belay_err_set(BELAY_ERR_CORRUPT, errno, "%s/%s is not a directory belay made", dir, sub);
        chunk_listing_free(l);
        return -1;
    }
    static uint8_t buf[64 * 1024];
    size_t used = 0;
    int rc = -1;
    if ((l->fd = unnamed_file(dir_fd, dir)) == -1) goto out;
    /* The shards in order, 00 to ff: sorted within each, sorted throughout. */
    for (int b = 0; b < 256; b++) {
        char shard[3];
        snprintf(shard, sizeof shard, "%02x", b);
        l->shard[b] = l->n;
        const int ffd = openat(sfd, shard, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (ffd == -1 && errno == ENOENT) continue;
        DIR *d = ffd == -1 ? NULL : fdopendir(ffd);
        if (d == NULL) {
            if (ffd != -1) close(ffd);
            belay_err_set(BELAY_ERR_CORRUPT, errno, "%s/%s/%s is not a directory belay made", dir, sub, shard);
            goto out;
        }
        struct dirent *e;
        while ((e = readdir(d)) != NULL) {
            char hex[65];
            struct stat st;
            if (strlen(e->d_name) != 62) continue;
            memcpy(hex, shard, 2);
            memcpy(hex + 2, e->d_name, 63);
            if (chunk_unhex(hex, buf + used) == -1) continue;
            /* lowercase only: the name belay writes */
            bool lower = true;
            for (int i = 0; i < 62 && lower; i++) lower = !(e->d_name[i] >= 'A' && e->d_name[i] <= 'F');
            if (!lower) continue;
            if (fstatat(ffd, e->d_name, &st, AT_SYMLINK_NOFOLLOW) == -1 || !S_ISREG(st.st_mode)) continue;
            used += CHUNK_NAME_LEN;
            l->n++;
            if (used == sizeof buf) {
                if (write_all(l->fd, buf, used) == -1) {
                    closedir(d);
                    belay_err_set(BELAY_ERR_IO, errno, "cannot write a listing in %s/tmp", dir);
                    goto out;
                }
                used = 0;
            }
        }
        closedir(d);
    }
    l->shard[256] = l->n;
    if (used > 0 && write_all(l->fd, buf, used) == -1) {
        belay_err_set(BELAY_ERR_IO, errno, "cannot write a listing in %s/tmp", dir);
        goto out;
    }
    l->marks = calloc(l->n / 8 + 1, 1);
    if (l->marks == NULL) {
        belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
        goto out;
    }
    if (l->n > 0) {
        void *m = mmap(NULL, l->n * CHUNK_NAME_LEN, PROT_READ | PROT_WRITE, MAP_SHARED, l->fd, 0);
        if (m == MAP_FAILED) {
            belay_err_set(BELAY_ERR_IO, errno, "cannot map a listing in %s/tmp", dir);
            goto out;
        }
        l->names = m;
        for (int b = 0; b < 256; b++)
            if (l->shard[b + 1] - l->shard[b] > 1)
                qsort(l->names[l->shard[b]], l->shard[b + 1] - l->shard[b], CHUNK_NAME_LEN, by_name);
    }
    rc = 0;
out:
    close(sfd);
    if (rc == 0) *out = l;
    else chunk_listing_free(l);
    return rc;
}

int chunk_listing_mark(struct chunk_listing *l, const uint8_t name[CHUNK_NAME_LEN]) {
    size_t lo = l->shard[name[0]], hi = l->shard[name[0] + 1];
    while (lo < hi) {
        const size_t mid = lo + (hi - lo) / 2;
        const int c = memcmp(l->names[mid], name, CHUNK_NAME_LEN);
        if (c == 0) {
            if (chunk_listing_marked(l, mid)) return 0;
            l->marks[mid / 8] |= (uint8_t)(1u << (mid % 8));
            return 1;
        }
        if (c < 0) lo = mid + 1;
        else hi = mid;
    }
    return -1;
}

/* ---- the walk ------------------------------------------------------------------ */

struct pend {
    uint8_t name[CHUNK_NAME_LEN];
    bool lines;                 /* the root or racy lines (P), not the tree (D) */
    uint8_t list_level;
    uint16_t depth;
};

struct walk {
    struct chunk_store *s;
    struct chunk_listing *objects, *store;
    struct pend *stack;
    size_t n, cap;
    struct belay_entry e;
    struct obj lx;
};

static int pend_push(struct walk *w, const uint8_t name[CHUNK_NAME_LEN], bool lines, int list_level, int depth) {
    if (w->n == w->cap) {
        const size_t cap = w->cap ? w->cap * 2 : 64;
        struct pend *p = realloc(w->stack, cap * sizeof *p);
        if (p == NULL) {
            belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
            return -1;
        }
        w->stack = p;
        w->cap = cap;
    }
    struct pend *p = &w->stack[w->n++];
    memcpy(p->name, name, CHUNK_NAME_LEN);
    p->lines = lines;
    p->list_level = (uint8_t)list_level;
    p->depth = (uint16_t)depth;
    return 0;
}

static int bad(const char *what, const char *why) {
    belay_err_set(BELAY_ERR_CORRUPT, 0, "%s: %s", what, why);
    return -1;
}

static void mark_stored(struct walk *w, const char *hex) {
    uint8_t name[CHUNK_NAME_LEN];
    if (w->store != NULL && chunk_unhex(hex, name) == 0) chunk_listing_mark(w->store, name);
}

/* A frame's items (an object's, or one inlined in it). */
static int walk_frame(struct walk *w, const uint8_t *p, size_t n, int depth, const char *what) {
    struct chunk_items it;
    struct chunk_item item;
    if (chunk_items_begin(&it, p, n) == -1) return -1;
    int k;
    while ((k = chunk_items_next(&it, &item, &w->e)) == 1) {
        switch (item.tag) {
        case CHUNK_E:
            if (w->e.has_stored) mark_stored(w, w->e.stored_hex);
            break;
        case CHUNK_V: {
            /* A line kept verbatim (CH-3): its own `stored`, if it has one. */
            if (lex_object((const char *)item.body, item.body_len, &w->lx) == -1)
                return bad(what, "a verbatim line that is no manifest line");
            const struct pair *st = lex_get(&w->lx, "stored");
            if (st != NULL) {
                char hex[65];
                if (st->vlen != 64) return bad(what, "a verbatim line whose stored is no sha256");
                memcpy(hex, st->val, 64);
                hex[64] = '\0';
                mark_stored(w, hex);
            }
            break;
        }
        case CHUNK_S:
            if (depth + 1 > CHUNK_DEPTH_MAX) return bad(what, "directories nested past the limit");
            if (pend_push(w, item.body, false, 0, depth + 1) == -1) return -1;
            break;
        case CHUNK_I:
            if (depth + 1 > CHUNK_DEPTH_MAX) return bad(what, "directories nested past the limit");
            if (walk_frame(w, item.body, item.body_len, depth + 1, what) == -1) return -1;
            break;
        }
    }
    return k == 0 ? 0 : -1;
}

/* One pending object: entered once (its mark), read and checked, its
 * children pending. */
static int walk_one(struct walk *w, const struct pend *p) {
    if (chunk_listing_mark(w->objects, p->name) == 0) return 0;     /* reached before */
    struct chunk_obj o;
    const int got = chunk_store_get(w->s, p->name, &o);
    if (got != 0) return got;
    char hex[65], what[96];
    chunk_hex(p->name, hex);
    snprintf(what, sizeof what, "objects/%.2s/%s", hex, hex + 2);
    int rc = 0;
    const bool ok = o.kind == CHUNK_KIND_L ? p->list_level < CHUNK_LIST_LEVELS
                                           : o.kind == (p->lines ? CHUNK_KIND_P : CHUNK_KIND_D);
    if (!ok) {
        rc = bad(what, o.kind == CHUNK_KIND_L ? "lists nested past the limit" : "an object of the wrong kind");
    } else if (o.kind == CHUNK_KIND_L) {
        struct cur c = { o.payload, o.payload + o.len };
        uint64_t count;
        const uint8_t *name;
        rc = cur_varint(&c, &count);      /* checked against the header by the store */
        for (uint64_t i = 0; rc == 0 && i < count; i++)
            rc = cur_take(&c, CHUNK_NAME_LEN, &name) == -1 ? -1 : pend_push(w, name, p->lines, p->list_level + 1, p->depth);
    } else if (o.kind == CHUNK_KIND_D) {
        rc = walk_frame(w, o.payload, o.len, p->depth, what);
    }
    chunk_obj_free(&o);
    return rc;
}

int chunk_mark_root(struct chunk_store *s, const struct chunk_root *r, struct chunk_listing *objects,
                    struct chunk_listing *store) {
    struct walk *w = calloc(1, sizeof *w);
    if (w == NULL) {
        belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
        return -1;
    }
    w->s = s;
    w->objects = objects;
    w->store = store;
    int rc = pend_push(w, r->object, false, 0, 0);
    if (rc == 0 && r->has_pre) rc = pend_push(w, r->pre, true, 0, 0);
    if (rc == 0 && r->has_post) rc = pend_push(w, r->post, true, 0, 0);
    while (rc == 0 && w->n > 0) {
        const struct pend p = w->stack[--w->n];
        rc = walk_one(w, &p);
    }
    free(w->stack);
    free(w);
    return rc;
}
