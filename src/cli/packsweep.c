#define _GNU_SOURCE

#include "packsweep.h"
#include "belay/error.h"
#include "belay/hash.h"
#include "capture/pack.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

void (*packsweep_step)(const char *step) = NULL;

#define SMALL_PACK  (8u << 20)  /* PK-8 */
#define SMALL_PACKS 8u

struct one {
    uint8_t *drop;              /* a bit a copy: it does not go along */
    size_t n_drop;
    size_t next;                /* the merge's place in it */
    bool again;                 /* to be written again, or removed */
    bool taken;                 /* what stays of it is in packs begun since */
};

struct sweep {
    const struct state *st;
    const struct chunk_listing *l;
    int sfd;                    /* store/ */
    struct packs *p;
    struct one *v;
    struct pack_writer *w;
    uint8_t (*files)[CHUNK_NAME_LEN];   /* files whose copies are in w */
    size_t n_files;
    char (*made)[65];           /* the names of those written by this run */
    size_t n_made;
};

static void step(const char *name) {
    if (packsweep_step != NULL) packsweep_step(name);
}

static int no_memory(void) {
    belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
    return -1;
}

static bool dropped(const struct one *o, size_t k) { return (o->drop[k / 8] >> (k % 8)) & 1; }
static void drop(struct one *o, size_t k) {
    if (dropped(o, k)) return;
    o->drop[k / 8] |= (uint8_t)(1u << (k % 8));
    o->n_drop++;
}

static int cannot_remove(const struct sweep *s, const char *rel) {
    belay_err_set(BELAY_ERR_IO, errno, "cannot remove %s/store/%s", s->st->dir, rel);
    return -1;
}

/* What the marks say of each copy, and one of two packs that hold the same
 * (PK-9): all packs' copies in one order. */
static void plan_packs(struct sweep *s) {
    static unsigned char buf[PACK_COPY_MAX];
    const size_t n = packs_count(s->p);
    for (;;) {
        struct pack_copy c, least = { 0 };
        size_t first = n;
        for (size_t i = 0; i < n; i++) {
            if (s->v[i].next >= packs_copies(s->p, i)) continue;
            packs_copy(s->p, i, s->v[i].next, &c);
            if (first < n && memcmp(c.sha, least.sha, CHUNK_NAME_LEN) >= 0) continue;
            first = i;
            least = c;
        }
        if (first == n) return;
        const bool goes = chunk_listing_marked_name(s->l, least.sha) == 0;
        size_t good = n;        /* the pack that keeps it, once there are two */
        bool twice = false;
        for (size_t i = first + 1; i < n && !twice; i++) {
            if (s->v[i].next >= packs_copies(s->p, i)) continue;
            packs_copy(s->p, i, s->v[i].next, &c);
            twice = memcmp(c.sha, least.sha, CHUNK_NAME_LEN) == 0;
        }
        for (size_t i = first; i < n; i++) {
            const size_t k = s->v[i].next;
            if (k >= packs_copies(s->p, i)) continue;
            packs_copy(s->p, i, k, &c);
            if (memcmp(c.sha, least.sha, CHUNK_NAME_LEN) != 0) continue;
            s->v[i].next++;
            if (goes || (good < n)) drop(&s->v[i], k);
            else if (twice && packs_read_at(s->p, i, k, buf) == 1) good = i;
        }
        if (!twice || goes || good == n) continue;
        /* those before the good one did not read right */
        for (size_t i = first; i < good; i++) {
            if (s->v[i].next == 0) continue;
            const size_t k = s->v[i].next - 1;
            packs_copy(s->p, i, k, &c);
            if (memcmp(c.sha, least.sha, CHUNK_NAME_LEN) == 0) drop(&s->v[i], k);
        }
    }
}

/* The copy `sha` of a pack: its place, or false. */
static bool find(const struct sweep *s, const uint8_t sha[CHUNK_NAME_LEN], size_t *i, size_t *k) {
    for (*i = 0; *i < packs_count(s->p); (*i)++) {
        size_t lo = 0, hi = packs_copies(s->p, *i);
        while (lo < hi) {
            const size_t mid = lo + (hi - lo) / 2;
            struct pack_copy c;
            packs_copy(s->p, *i, mid, &c);
            const int d = memcmp(c.sha, sha, CHUNK_NAME_LEN);
            if (d == 0 && dropped(&s->v[*i], mid)) break;
            if (d == 0) {
                *k = mid;
                return true;
            }
            if (d < 0) lo = mid + 1;
            else hi = mid;
        }
    }
    return false;
}

/* Every copy that is a file of its own, `each` called with its name, its
 * shard's fd and its size. 0, or -1. */
static int files(struct sweep *s, int (*each)(struct sweep *, const uint8_t *, const char *, int, uint64_t)) {
    for (int b = 0; b < 256; b++) {
        char shard[3], hex[65];
        uint8_t sha[CHUNK_NAME_LEN];
        struct stat st;
        snprintf(shard, sizeof shard, "%02x", b);
        const int fd = openat(s->sfd, shard, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (fd == -1 && errno == ENOENT) continue;
        DIR *d = fd == -1 ? NULL : fdopendir(fd);
        if (d == NULL) {
            if (fd != -1) close(fd);
            belay_err_set(BELAY_ERR_CORRUPT, errno, "%s/store/%s is not a directory belay made", s->st->dir, shard);
            return -1;
        }
        int rc = 0;
        for (const struct dirent *e; rc == 0 && (e = readdir(d)) != NULL;) {
            if (strlen(e->d_name) != 62) continue;
            memcpy(hex, shard, 2);
            memcpy(hex + 2, e->d_name, 63);
            if (!pack_unhex(hex, sha) || fstatat(fd, e->d_name, &st, AT_SYMLINK_NOFOLLOW) == -1 || !S_ISREG(st.st_mode)) continue;
            rc = each(s, sha, e->d_name, fd, (uint64_t)st.st_size);
        }
        closedir(d);
        if (rc != 0) return -1;
    }
    return 0;
}

static size_t n_small;

/* A copy in a file and in a pack is in one of them from now on (PK-9): the
 * pack, when it reads right there. */
static int look_at_file(struct sweep *s, const uint8_t *sha, const char *name, int fd, uint64_t size) {
    static unsigned char buf[PACK_COPY_MAX];
    size_t i, k;
    if (find(s, sha, &i, &k)) {
        if (packs_read_at(s->p, i, k, buf) == 1) {
            if (unlinkat(fd, name, 0) == -1 && errno != ENOENT) return cannot_remove(s, name);
            step("gone");
            return 0;
        }
        drop(&s->v[i], k);
    }
    if (size > 0 && size <= PACK_COPY_MAX) n_small++;
    return 0;
}

static bool made(const struct sweep *s, const char *name) {
    for (size_t i = 0; i < s->n_made; i++)
        if (strcmp(s->made[i], name) == 0) return true;
    return false;
}

/* The pack being written gets its name; then what it replaces goes. One that
 * is as an old one was has the old one's name, and is not removed for it: a
 * prune cut short before has made it already. */
static int publish(struct sweep *s) {
    struct pack_writer *w = s->w;
    s->w = NULL;
    if (w != NULL) {
        char (*g)[65] = realloc(s->made, (s->n_made + 1) * sizeof *g);
        if (g == NULL) {
            pack_abort(w);
            return no_memory();
        }
        s->made = g;
        if (pack_finish(w, s->made[s->n_made]) == -1) return -1;
        s->n_made++;
        step("packed");
        if (state_mark_packed(s->st) == -1) return -1;          /* PK-11 */
    }
    for (size_t i = 0; i < packs_count(s->p); i++) {
        char rel[80];
        if (!s->v[i].taken) continue;
        s->v[i].taken = false;
        if (made(s, packs_name(s->p, i))) continue;
        snprintf(rel, sizeof rel, "pack/%s", packs_name(s->p, i));
        if (unlinkat(s->sfd, rel, 0) == -1 && errno != ENOENT) return cannot_remove(s, rel);
        step("gone");
    }
    for (size_t i = 0; i < s->n_files; i++) {
        char hex[65], rel[80];
        chunk_hex(s->files[i], hex);
        snprintf(rel, sizeof rel, "%.2s/%s", hex, hex + 2);
        if (unlinkat(s->sfd, rel, 0) == -1 && errno != ENOENT) return cannot_remove(s, rel);
        step("gone");
    }
    s->n_files = 0;
    return 0;
}

/* The writer, with room for n more copies. */
static struct pack_writer *writer(struct sweep *s, size_t n) {
    if (s->w != NULL && pack_full(s->w, n) && publish(s) == -1) return NULL;
    if (s->w == NULL) s->w = pack_begin(s->sfd);
    return s->w;
}

static const struct packs *by_place_p;
static size_t by_place_i;
static int by_place(const void *a, const void *b) {
    struct pack_copy x, y;
    packs_copy(by_place_p, by_place_i, *(const uint32_t *)a, &x);
    packs_copy(by_place_p, by_place_i, *(const uint32_t *)b, &y);
    if (x.block != y.block) return x.block < y.block ? -1 : 1;
    return x.off < y.off ? -1 : x.off > y.off;
}

/* What stays of pack i, into the pack being written: blocks that stay whole
 * as they are, then the other copies one by one (PK-7). */
static int take_pack(struct sweep *s, size_t i) {
    static unsigned char buf[PACK_COPY_MAX];
    const size_t n = packs_copies(s->p, i);
    uint32_t *at = malloc((n ? n : 1) * sizeof *at);
    if (at == NULL) return no_memory();
    size_t live = 0, rest = 0;
    for (size_t k = 0; k < n; k++)
        if (!dropped(&s->v[i], k)) at[live++] = (uint32_t)k;
    by_place_p = s->p;
    by_place_i = i;
    qsort(at, live, sizeof *at, by_place);
    int rc = 0;
    for (size_t from = 0, to; rc == 0 && from < live; from = to) {
        struct pack_copy c, d;
        packs_copy(s->p, i, at[from], &c);
        for (to = from + 1; to < live; to++) {
            packs_copy(s->p, i, at[to], &d);
            if (d.block != c.block) break;
        }
        struct pack_writer *w = writer(s, to - from);
        const int took = w == NULL ? -1 : pack_take(w, s->p, i, c.block, at + from, to - from);
        if (took == -1) rc = -1;
        if (took == 1) {        /* kept in the front of `at`, which is read past here */
            memmove(at + rest, at + from, (to - from) * sizeof *at);
            rest += to - from;
        }
    }
    for (size_t k = 0; rc == 0 && k < rest; k++) {
        struct pack_copy c;
        packs_copy(s->p, i, at[k], &c);
        if (c.len == 0 || packs_read_at(s->p, i, at[k], buf) != 1) continue;     /* damaged: not taken along */
        struct pack_writer *w = writer(s, 1);
        rc = w == NULL ? -1 : pack_add(w, c.sha, buf, c.len);
    }
    free(at);
    if (rc == 0) s->v[i].taken = true;
    return rc;
}

static int take_file(struct sweep *s, const uint8_t *sha, const char *name, int fd, uint64_t size) {
    static unsigned char buf[PACK_COPY_MAX + 1];
    if (size == 0 || size > PACK_COPY_MAX) return 0;
    const int f = openat(fd, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (f == -1) return 0;
    size_t n = 0;
    ssize_t k;
    while (n < sizeof buf && ((k = read(f, buf + n, sizeof buf - n)) > 0 || (k == -1 && errno == EINTR))) n += k > 0 ? (size_t)k : 0;
    close(f);
    struct belay_sha256 h;
    uint8_t d[BELAY_SHA256_DIGEST_LEN];
    belay_sha256_init(&h);
    belay_sha256_update(&h, buf, n);
    belay_sha256_final(&h, d);
    if (n != size || memcmp(d, sha, sizeof d) != 0) return 0;       /* not its name's bytes: left as it is */
    struct pack_writer *w = writer(s, 1);
    if (w == NULL) return -1;
    if (s->n_files == PACK_COPIES_MAX) return 0;                    /* one for each copy in w at most: never so */
    if (pack_add(w, sha, buf, n) == -1) return -1;
    memcpy(s->files[s->n_files++], sha, CHUNK_NAME_LEN);
    return 0;
}

int packsweep(const struct state *st, const struct chunk_listing *l) {
    struct sweep s = { .st = st, .l = l };
    int rc = -1;
    s.sfd = openat(st->dir_fd, "store", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (s.sfd == -1) {
        if (errno == ENOENT) return 0;
        belay_err_set(BELAY_ERR_CORRUPT, errno, "%s/store is not a directory belay made", st->dir);
        return -1;
    }
    if ((s.p = packs_open(s.sfd)) == NULL) goto out;
    if (packs_unread(s.p) != 0) {
        belay_err_set(BELAY_ERR_IO, packs_unread(s.p), "cannot read a pack of %s/store", st->dir);
        goto out;
    }
    const size_t n = packs_count(s.p);
    if (n > 0 && state_mark_packed(st) == -1) goto out;         /* a capture cut short before it did */
    if (n > 0 && pack_sync_names(s.sfd) == -1) goto out;        /* or before it synced their names, for which files go */
    s.v = calloc(n ? n : 1, sizeof *s.v);
    if (s.v == NULL) { no_memory(); goto out; }
    for (size_t i = 0; i < n; i++)
        if ((s.v[i].drop = calloc(packs_copies(s.p, i) / 8 + 1, 1)) == NULL) { no_memory(); goto out; }
    plan_packs(&s);
    n_small = 0;
    if (files(&s, look_at_file) == -1) goto out;
    size_t smalls = 0;
    for (size_t i = 0; i < n; i++) smalls += packs_size(s.p, i) < SMALL_PACK;
    for (size_t i = 0; i < n; i++) {
        s.v[i].again = s.v[i].n_drop > 0 || (smalls > SMALL_PACKS && packs_size(s.p, i) < SMALL_PACK);
        if (s.v[i].again && take_pack(&s, i) == -1) goto out;
    }
    if (n_small >= PACK_LOOSE) {
        /* a pack ends at PACK_COPIES_MAX: no more files are in one */
        if ((s.files = malloc((size_t)PACK_COPIES_MAX * sizeof *s.files)) == NULL) { no_memory(); goto out; }
        if (files(&s, take_file) == -1) goto out;
    }
    if (publish(&s) == -1) goto out;
    rc = 0;
out:
    pack_abort(s.w);
    for (size_t i = 0; s.v != NULL && i < packs_count(s.p); i++) free(s.v[i].drop);
    free(s.v);
    free(s.files);
    free(s.made);
    packs_close(s.p);
    close(s.sfd);
    return rc;
}
