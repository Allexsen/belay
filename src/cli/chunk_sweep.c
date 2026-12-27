/*
 *  Prune's mark (state-retention.md PR-6', as amended by state-chunks.md):
 *  the listings of objects/ and store/ as sorted 32-byte names in a mapped
 *  file under tmp/ (a dry run's under $TMPDIR, PR-7''), a bitmap of marks
 *  beside them, and the walk from a root that marks what it reaches. Memory
 *  is the bitmap (a bit a name), the walk's pending names, and one
 *  decompressed object at a time: no heap per listed name, whatever the
 *  number of objects or store copies.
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
#include "belay/interp.h"
#include "capture/manifest_lex.h"
#include "capture/pack.h"

struct chunk_listing {
    int fd;                     /* the unnamed file (chunk_unnamed) */
    uint8_t (*names)[CHUNK_NAME_LEN];   /* mapped */
    size_t n, mapped;           /* names; bytes of the mapping */
    size_t shard[257];          /* names[shard[b] .. shard[b + 1]) begin with the byte b */
    uint8_t *marks;             /* a bit a name */
    /* PR-6'': for an objects listing marked with paths -- the hash of the
     * directory path each object was first read at, and a bit for one whose
     * every copy below is kept (reached at another path). NULL until then. */
    uint64_t *first;
    uint8_t *keep_all;
};

size_t chunk_listing_count(const struct chunk_listing *l) { return l == NULL ? 0 : l->n; }
const uint8_t *chunk_listing_name(const struct chunk_listing *l, size_t i) { return l->names[i]; }
bool chunk_listing_marked(const struct chunk_listing *l, size_t i) { return (l->marks[i / 8] >> (i % 8)) & 1; }

uint8_t *chunk_listing_marks(struct chunk_listing *l, size_t *len) {
    *len = l->n / 8 + 1;
    return l->marks;
}

void chunk_listing_free(struct chunk_listing *l) {
    if (l == NULL) return;
    if (l->names != NULL) munmap(l->names, l->mapped);
    if (l->fd != -1) close(l->fd);
    free(l->marks);
    free(l->first);
    free(l->keep_all);
    free(l);
}

/* A file that no one else sees: O_TMPFILE where the system has it, else one
 * of delta.c's names, locked, unlinked as soon as it is made. Under the
 * state's tmp/ (made when missing, as a capture or a delta's rebuild makes
 * it); `outside`, a dry run's, under $TMPDIR, else /tmp, so the state is not
 * written (PR-7''). `where` names the directory used, for messages. */
int chunk_unnamed(int dir_fd, const char *dir, bool outside, char *where, size_t where_n) {
    int tfd;
    if (outside) {
        const char *t = getenv("TMPDIR");
        snprintf(where, where_n, "%s", t != NULL && t[0] != '\0' ? t : "/tmp");
        tfd = open(where, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (tfd == -1) {
            belay_err_set(BELAY_ERR_IO, errno, "cannot open %s for a temporary file", where);
            return -1;
        }
    } else {
        snprintf(where, where_n, "%s/tmp", dir);
        if (mkdirat(dir_fd, "tmp", 0700) == -1 && errno != EEXIST) {
            belay_err_set(BELAY_ERR_IO, errno, "cannot create %s/tmp", dir);
            return -1;
        }
        tfd = openat(dir_fd, "tmp", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (tfd == -1) {
            belay_err_set(BELAY_ERR_CORRUPT, errno, "%s/tmp is not a directory belay made", dir);
            return -1;
        }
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
        snprintf(name, sizeof name, "%s%ld.l%lu.%08lx", outside ? "belay-listing." : "", (long)getpid(), counter++,
                 rnd & 0xffffffffUL);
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
    if (fd == -1) belay_err_set(BELAY_ERR_IO, errno, "cannot create a temporary file in %s", where);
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

int chunk_listing_make(int dir_fd, const char *dir, const char *sub, bool outside, struct chunk_listing **out) {
    return chunk_listing_make_with(dir_fd, dir, sub, outside, NULL, 0, out);
}

/* A listing being written: names buffered, then its file. */
struct lister {
    struct chunk_listing *l;
    uint8_t buf[64 * 1024];
    size_t used;
};

static int lister_flush(struct lister *w) {
    if (w->used > 0 && write_all(w->l->fd, w->buf, w->used) == -1) {
        belay_err_set(BELAY_ERR_IO, errno, "cannot write a listing");
        return -1;
    }
    w->used = 0;
    return 0;
}

static int lister_put(struct lister *w, const uint8_t name[CHUNK_NAME_LEN]) {
    memcpy(w->buf + w->used, name, CHUNK_NAME_LEN);
    w->used += CHUNK_NAME_LEN;
    w->l->n++;
    return w->used == sizeof w->buf ? lister_flush(w) : 0;
}

static int listing_make(int dir_fd, const char *dir, const char *sub, bool outside, const uint8_t (*more)[CHUNK_NAME_LEN],
                        size_t n_more, bool packed, struct chunk_listing **out);

int chunk_listing_make_with(int dir_fd, const char *dir, const char *sub, bool outside, const uint8_t (*more)[CHUNK_NAME_LEN],
                            size_t n_more, struct chunk_listing **out) {
    return listing_make(dir_fd, dir, sub, outside, more, n_more, false, out);
}

int chunk_listing_make_store(int dir_fd, const char *dir, bool outside, struct chunk_listing **out) {
    return listing_make(dir_fd, dir, "store", outside, NULL, 0, true, out);
}

/* Each shard's names in order, and those met twice (a copy in a file and in a
 * pack, PK-9) once: the names move down, the mapping stays. */
static void order_names(struct chunk_listing *l) {
    size_t to = 0;
    for (int b = 0; b < 256; b++) {
        const size_t from = l->shard[b], end = l->shard[b + 1];
        if (end - from > 1) qsort(l->names[from], end - from, CHUNK_NAME_LEN, by_name);
        l->shard[b] = to;
        for (size_t i = from; i < end; i++) {
            if (to > l->shard[b] && memcmp(l->names[to - 1], l->names[i], CHUNK_NAME_LEN) == 0) continue;
            if (to != i) memcpy(l->names[to], l->names[i], CHUNK_NAME_LEN);
            to++;
        }
    }
    l->shard[256] = l->n = to;
}

static int listing_make(int dir_fd, const char *dir, const char *sub, bool outside, const uint8_t (*more)[CHUNK_NAME_LEN],
                        size_t n_more, bool packed, struct chunk_listing **out) {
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
    static struct lister w;
    w.l = l;
    w.used = 0;
    struct packs *packs = NULL;
    int rc = -1;
    char where[PATH_MAX + 64];
    if ((l->fd = chunk_unnamed(dir_fd, dir, outside, where, sizeof where)) == -1) goto out;
    if (packed && (packs = packs_open(sfd)) == NULL) goto out;
    if (packs != NULL && packs_unread(packs) != 0) {
        belay_err_set(BELAY_ERR_IO, packs_unread(packs), "cannot read a pack of %s/%s", dir, sub);
        goto out;
    }
    /* The shards in order, 00 to ff: sorted within each, sorted throughout. */
    for (int b = 0; b < 256; b++) {
        char shard[3];
        snprintf(shard, sizeof shard, "%02x", b);
        l->shard[b] = l->n;
        for (size_t i = 0; i < n_more; i++) {       /* those with a file are met below */
            char hex[65], rel[66];
            struct stat st;
            if (more[i][0] != b) continue;
            chunk_hex(more[i], hex);
            snprintf(rel, sizeof rel, "%.2s/%s", hex, hex + 2);
            if (fstatat(sfd, rel, &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISREG(st.st_mode)) continue;
            if (lister_put(&w, more[i]) == -1) goto out;
        }
        for (size_t p = 0; packs != NULL && p < packs_count(packs); p++) {
            struct pack_copy c;
            for (size_t k = packs_from(packs, p, (unsigned)b); k < packs_copies(packs, p); k++) {
                packs_copy(packs, p, k, &c);
                if (c.sha[0] != b) break;
                if (lister_put(&w, c.sha) == -1) goto out;
            }
        }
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
            uint8_t name[CHUNK_NAME_LEN];
            struct stat st;
            if (strlen(e->d_name) != 62) continue;
            memcpy(hex, shard, 2);
            memcpy(hex + 2, e->d_name, 63);
            if (chunk_unhex(hex, name) == -1) continue;
            /* lowercase only: the name belay writes */
            bool lower = true;
            for (int i = 0; i < 62 && lower; i++) lower = !(e->d_name[i] >= 'A' && e->d_name[i] <= 'F');
            if (!lower) continue;
            if (fstatat(ffd, e->d_name, &st, AT_SYMLINK_NOFOLLOW) == -1 || !S_ISREG(st.st_mode)) continue;
            if (lister_put(&w, name) == -1) {
                closedir(d);
                goto out;
            }
        }
        closedir(d);
    }
    l->shard[256] = l->n;
    if (lister_flush(&w) == -1) goto out;
    l->marks = calloc(l->n / 8 + 1, 1);
    if (l->marks == NULL) {
        belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
        goto out;
    }
    if (l->n > 0) {
        const size_t size = l->n * CHUNK_NAME_LEN;
        void *m = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, l->fd, 0);
        if (m == MAP_FAILED) {
            belay_err_set(BELAY_ERR_IO, errno, "cannot map a listing in %s", where);
            goto out;
        }
        l->names = m;
        l->mapped = size;
        order_names(l);
    }
    rc = 0;
out:
    packs_close(packs);
    close(sfd);
    if (rc == 0) *out = l;
    else chunk_listing_free(l);
    return rc;
}

/* A name's place in the listing, or -1. */
static long listing_index(const struct chunk_listing *l, const uint8_t name[CHUNK_NAME_LEN]) {
    size_t lo = l->shard[name[0]], hi = l->shard[name[0] + 1];
    while (lo < hi) {
        const size_t mid = lo + (hi - lo) / 2;
        const int c = memcmp(l->names[mid], name, CHUNK_NAME_LEN);
        if (c == 0) return (long)mid;
        if (c < 0) lo = mid + 1;
        else hi = mid;
    }
    return -1;
}

int chunk_listing_marked_name(const struct chunk_listing *l, const uint8_t name[CHUNK_NAME_LEN]) {
    const long i = listing_index(l, name);
    return i < 0 ? -1 : chunk_listing_marked(l, (size_t)i);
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
    char *dir;                  /* the directory's path in the scope (malloc'd; "" the top), with a scope */
    size_t dir_len;
    bool keep_all;              /* PR-6'': every copy below kept */
    bool lines;                 /* the root or racy lines (P), not the tree (D) */
    uint8_t list_level;
    uint16_t depth;
};

struct walk {
    struct chunk_store *s;
    struct chunk_listing *objects, *store, *keep;
    struct pend *stack;
    size_t n, cap;
    struct belay_entry e;
    struct obj lx;
    const char *scope;          /* PR-6'': judge each entry's path (V5-A8); NULL: mark every copy */
};

/* `dir`/`name` (or `name` at the top), malloc'd; NULL with belay_err. */
static char *joined(const char *dir, size_t dl, const uint8_t *name, size_t nl, size_t *len) {
    char *p = malloc(dl + 1 + nl + 1);
    if (p == NULL) {
        belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
        return NULL;
    }
    size_t k = 0;
    if (dl > 0) {
        memcpy(p, dir, dl);
        p[dl] = '/';
        k = dl + 1;
    }
    memcpy(p + k, name, nl);
    p[k + nl] = '\0';
    *len = k + nl;
    return p;
}

static int pend_push(struct walk *w, const uint8_t name[CHUNK_NAME_LEN], bool lines, int list_level, int depth,
                     char *dir, size_t dir_len, bool keep_all) {
    if (w->n == w->cap) {
        const size_t cap = w->cap ? w->cap * 2 : 64;
        struct pend *p = realloc(w->stack, cap * sizeof *p);
        if (p == NULL) {
            free(dir);
            belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
            return -1;
        }
        w->stack = p;
        w->cap = cap;
    }
    struct pend *p = &w->stack[w->n++];
    memcpy(p->name, name, CHUNK_NAME_LEN);
    p->dir = dir;               /* taken over */
    p->dir_len = dir_len;
    p->keep_all = keep_all;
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

/* undo.md UN-K4: a copy for undo is reached by the sha256 of an entry, which
 * does not say there is one. */
static void mark_keep(struct walk *w, const char *hex) {
    uint8_t name[CHUNK_NAME_LEN];
    if (w->keep != NULL && chunk_unhex(hex, name) == 0) chunk_listing_mark(w->keep, name);
}

/* Whether an entry's copy is marked: always without a scope or below an
 * object reached at another path; else unless its path is hash-only (V5-A8). */
static bool marks_copy(const struct walk *w, const char *dir, size_t dl, const struct chunk_item *item, bool keep_all) {
    if (w->scope == NULL || keep_all) return true;
    char path[8192];
    if (dl + 1 + item->name_len >= sizeof path) return true;
    size_t k = 0;
    if (dl > 0) {
        memcpy(path, dir, dl);
        path[dl] = '/';
        k = dl + 1;
    }
    memcpy(path + k, item->name, item->name_len);
    return !belay_hash_only_path(w->scope, path, k + item->name_len);
}

/* A child pended or walked: its path, with a scope. */
static int child_dir(const struct walk *w, const char *dir, size_t dl, const struct chunk_item *item, char **out, size_t *len) {
    *out = NULL;
    *len = 0;
    if (w->scope == NULL) return 0;
    return (*out = joined(dir, dl, item->name, item->name_len, len)) == NULL ? -1 : 0;
}

/* A frame's items (an object's, or one inlined in it). */
static int walk_frame(struct walk *w, const uint8_t *p, size_t n, int depth, const char *what, const char *dir, size_t dl,
                      bool keep_all) {
    struct chunk_items it;
    struct chunk_item item;
    if (chunk_items_begin(&it, p, n) == -1) return -1;
    int k;
    while ((k = chunk_items_next(&it, &item, &w->e)) == 1) {
        switch (item.tag) {
        case CHUNK_E:
            if ((w->e.has_stored || (w->keep != NULL && w->e.has_hash && !w->e.sealed)) && marks_copy(w, dir, dl, &item, keep_all)) {
                if (w->e.has_stored) mark_stored(w, w->e.stored_hex);
                if (w->e.has_hash && !w->e.sealed) mark_keep(w, w->e.sha256_hex);           /* UN-K4 */
            }
            break;
        case CHUNK_V: {
            /* A line kept verbatim (CH-3): its own `stored`, if it has one. */
            if (lex_object((const char *)item.body, item.body_len, &w->lx) == -1)
                return bad(what, "a verbatim line that is no manifest line");
            const struct pair *st = lex_get(&w->lx, "stored"), *sh = lex_get(&w->lx, "sha256");
            const bool copy = (st != NULL || sh != NULL) && marks_copy(w, dir, dl, &item, keep_all);
            if (sh != NULL && sh->vlen == 64 && copy) {
                char hex[65];
                memcpy(hex, sh->val, 64);
                hex[64] = '\0';
                mark_keep(w, hex);
            }
            if (st != NULL) {
                char hex[65];
                if (st->vlen != 64) return bad(what, "a verbatim line whose stored is no sha256");
                memcpy(hex, st->val, 64);
                hex[64] = '\0';
                if (copy) mark_stored(w, hex);
            }
            break;
        }
        case CHUNK_S: {
            if (depth + 1 > CHUNK_DEPTH_MAX) return bad(what, "directories nested past the limit");
            char *sub;
            size_t sl;
            if (child_dir(w, dir, dl, &item, &sub, &sl) == -1) return -1;
            /* not keep_all: reached at another path than its first, enter() keeps all below it */
            if (pend_push(w, item.body, false, 0, depth + 1, sub, sl, false) == -1) return -1;
            break;
        }
        case CHUNK_I: {
            if (depth + 1 > CHUNK_DEPTH_MAX) return bad(what, "directories nested past the limit");
            char *sub;
            size_t sl;
            if (child_dir(w, dir, dl, &item, &sub, &sl) == -1) return -1;
            /* an inlined directory is this object's: kept as it is (it has no mark of its own) */
            const int r = walk_frame(w, item.body, item.body_len, depth + 1, what, sub, sl, keep_all);
            free(sub);
            if (r == -1) return -1;
            break;
        }
        }
    }
    return k == 0 ? 0 : -1;
}

/* One pending object: entered once (its mark), read and checked, its
 * children pending. */
/* PR-6'': with a scope, whether to read an object reached at `p`'s path: 1,
 * and p->keep_all set when every copy below it is to be kept; 0 when it was
 * read at that path before, or with every copy kept; -1 (memory). */
static uint64_t path_hash(const char *s, size_t n) {
    uint64_t h = 14695981039346656037ull;           /* FNV-1a */
    for (size_t i = 0; i < n; i++) h = (h ^ (uint8_t)s[i]) * 1099511628211ull;
    return h;
}
static int enter(struct walk *w, struct pend *p) {
    struct chunk_listing *l = w->objects;
    const long i = listing_index(l, p->name);
    if (i < 0) return 1;                            /* not listed: read, and the store says what it is */
    if (l->first == NULL) {
        l->first = calloc(l->n ? l->n : 1, sizeof *l->first);
        l->keep_all = calloc(l->n / 8 + 1, 1);
        if (l->first == NULL || l->keep_all == NULL) {
            belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
            return -1;
        }
    }
    const uint64_t h = path_hash(p->dir, p->dir_len);
    const uint8_t bit = (uint8_t)(1u << (i % 8));
    if (chunk_listing_mark(l, p->name) == 1) {      /* first reached */
        l->first[i] = h;
        if (p->keep_all) l->keep_all[i / 8] |= bit;
        return 1;
    }
    if (l->keep_all[i / 8] & bit) return 0;
    if (!p->keep_all && l->first[i] == h) return 0;
    l->keep_all[i / 8] |= bit;                      /* another path: every copy below kept, read once */
    p->keep_all = true;
    return 1;
}

static int walk_one(struct walk *w, struct pend *p) {
    if (w->scope == NULL) {
        if (chunk_listing_mark(w->objects, p->name) == 0) return 0;     /* reached before */
    } else {
        const int k = enter(w, p);
        if (k <= 0) return k;
    }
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
        for (uint64_t i = 0; rc == 0 && i < count; i++) {
            char *d = NULL;                         /* a list's items are the same directory's */
            if (w->scope != NULL) {
                if ((d = malloc(p->dir_len + 1)) == NULL) {
                    belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
                    rc = -1;
                    break;
                }
                memcpy(d, p->dir, p->dir_len);
                d[p->dir_len] = '\0';
            }
            rc = cur_take(&c, CHUNK_NAME_LEN, &name) == -1 ? (free(d), -1)
                                                           : pend_push(w, name, p->lines, p->list_level + 1, p->depth, d,
                                                                       p->dir_len, false);
        }
    } else if (o.kind == CHUNK_KIND_D) {
        rc = walk_frame(w, o.payload, o.len, p->depth, what, p->dir, p->dir_len, p->keep_all);
    }
    chunk_obj_free(&o);
    return rc;
}

int chunk_mark_root(struct chunk_store *s, const struct chunk_root *r, struct chunk_listing *objects,
                    struct chunk_listing *store, struct chunk_listing *keep, const char *scope) {
    struct walk *w = calloc(1, sizeof *w);
    if (w == NULL) {
        belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
        return -1;
    }
    w->s = s;
    w->objects = objects;
    w->store = store;
    w->keep = keep;
    w->scope = scope;
    int rc = 0;
    const uint8_t *top[3] = { r->object, r->has_pre ? r->pre : NULL, r->has_post ? r->post : NULL };
    for (int t = 0; rc == 0 && t < 3; t++) {
        if (top[t] == NULL) continue;
        char *d = NULL;
        if (scope != NULL && (d = calloc(1, 1)) == NULL) {
            belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
            rc = -1;
            break;
        }
        rc = pend_push(w, top[t], t > 0, 0, 0, d, 0, false);
    }
    while (rc == 0 && w->n > 0) {
        struct pend p = w->stack[--w->n];
        rc = walk_one(w, &p);
        free(p.dir);
    }
    while (w->n > 0) free(w->stack[--w->n].dir);
    free(w->stack);
    free(w);
    return rc;
}
