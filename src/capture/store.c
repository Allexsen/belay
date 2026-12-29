/*
 *  Content store. BLAST RADIUS -- see belay/store.h.
 *
 *  Every operation is relative to `dfd`, the store directory opened once with
 *  O_DIRECTORY|O_NOFOLLOW. No path string is resolved after open.
 */
#define _GNU_SOURCE

#include "belay/store.h"
#include "belay/error.h"
#include "belay/hash.h"
#include "pack.h"
#include "store_internal.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

struct belay_store {
    int dfd;
    unsigned long counter;
    const struct fsops *ops;
    bool named[256];    /* fan-out directories holding a name a commit returned, since the sync */
    /* A scope's store (store_pack); NULL and 0 otherwise. */
    struct packs *packs;        /* those it had, and those finished since */
    struct pack_writer *pack;   /* the one being written */
    unsigned made;              /* copies made as files of their own */
    unsigned char *held;        /* one staged copy (belay_store_tx.held) */
    bool pack_named;            /* pack/ holds a name a commit relied on, since the sync */
    bool holding;
    int broken;                 /* a pack could not be written: its errno, or -1 */
};

/* The fan-out directory of a valid hex name, as an index. */
static int prefix_index(const char *hex) {
    const char *digits = "0123456789abcdef";
    return (int)((strchr(digits, hex[0]) - digits) * 16 + (strchr(digits, hex[1]) - digits));
}

/* Exactly 64 lowercase hex characters. Checked before `hex` is ever used to
 * build a name, so it cannot carry "/", "..", or a NUL. */
static bool valid_hex(const char *hex) {
    if (hex == NULL) return false;
    for (int i = 0; i < 64; i++) {
        const char c = hex[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return hex[64] == '\0';
}

int belay_store_open(const char *dir, struct belay_store **out) {
    return store_open(fsops_default(), dir, out);
}

int store_open(const struct fsops *ops, const char *dir, struct belay_store **out) {
    if (ops == NULL || dir == NULL || out == NULL) {
        belay_err_set(BELAY_ERR_INVALID, 0, "store_open: null argument");
        return -1;
    }
    *out = NULL;

    if (mkdir(dir, 0700) == -1 && errno != EEXIST) {
        belay_err_set(BELAY_ERR_IO, errno, "store: cannot create %s", dir);
        return -1;
    }
    /* O_NOFOLLOW on the final component: a store directory replaced by a
     * symlink would otherwise redirect every write elsewhere. */
    const int dfd = open(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd == -1) {
        belay_err_set(BELAY_ERR_IO, errno, "store: cannot open %s%s", dir,
                      errno == ELOOP ? " (it is a symlink)" : "");
        return -1;
    }

    /* An existing store must be ours and writable only by us. Otherwise
     * another user could plant objects that dedup would keep; verify-on-read
     * would still catch them, but nothing should be able to put them there. */
    struct stat st;
    if (fstat(dfd, &st) == -1) {
        belay_err_set(BELAY_ERR_IO, errno, "store: cannot stat %s", dir);
        close(dfd);
        return -1;
    }
    if (st.st_uid != geteuid() || (st.st_mode & 022) != 0) {
        belay_err_set(BELAY_ERR_INVALID, 0,
                      "store: %s must be owned by this user and not group/other-writable "
                      "(mode %03o)", dir, (unsigned)(st.st_mode & 0777));
        close(dfd);
        return -1;
    }

    struct belay_store *s = calloc(1, sizeof *s);
    if (s == NULL) {
        close(dfd);
        belay_err_set(BELAY_ERR_NOMEM, 0, "store: out of memory");
        return -1;
    }
    s->dfd = dfd;
    s->ops = ops;
    *out = s;
    return 0;
}

void belay_store_close(struct belay_store *s) {
    if (s == NULL) return;
    pack_abort(s->pack);
    packs_close(s->packs);
    free(s->held);
    close(s->dfd);
    free(s);
}

unsigned store_loose_first = PACK_LOOSE;

int store_pack(struct belay_store *s) {
    if ((s->held = malloc(PACK_COPY_MAX)) == NULL) {
        belay_err_set(BELAY_ERR_NOMEM, 0, "store: out of memory");
        return -1;
    }
    return (s->packs = packs_open(s->dfd)) == NULL ? -1 : 0;
}

static int stage_file(struct belay_store *s, struct belay_store_tx *tx);

unsigned long *store_begun;

int belay_store_begin(struct belay_store *s, struct belay_store_tx *tx) {
    memset(tx, 0, sizeof *tx);
    tx->fd = -1;
    if (s == NULL) {
        belay_err_set(BELAY_ERR_INVALID, 0, "store_begin: null store");
        return -1;
    }
    tx->s = s;
    if (store_begun != NULL) ++*store_begun;
    if (s->packs != NULL && s->made >= store_loose_first && !s->holding && !s->broken) {      /* PK-2 */
        tx->held = tx->live = s->holding = true;
        return 0;
    }
    return stage_file(s, tx);
}

/* The transaction's staging file in `s`. */
static int stage_file(struct belay_store *s, struct belay_store_tx *tx) {
    /* O_EXCL + O_NOFOLLOW: never reuse or follow anything already at the
     * name. Retry on collision with another process using the same name. */
    for (int attempt = 0; attempt < 100; attempt++) {
        snprintf(tx->tmp, sizeof tx->tmp, ".tmp-%ld-%lu", (long)getpid(), s->counter++);
        tx->fd = openat(s->dfd, tx->tmp,
                        O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (tx->fd != -1) {
            tx->live = true;
            return 0;
        }
        if (errno != EEXIST) break;
    }
    belay_err_set(BELAY_ERR_IO, errno, "store: cannot create a staging file");
    return -1;
}

/* A copy held in memory, into a staging file of `to` after all: over a pack's
 * limit, or another store's. 0, or -1 and it is over. */
static int unhold(struct belay_store_tx *tx, struct belay_store *to) {
    struct belay_store *from = tx->s;
    tx->held = tx->live = from->holding = false;
    tx->s = to;
    if (stage_file(to, tx) == 0 && belay_store_write(tx, from->held, tx->n) == 0) return 0;
    belay_store_abort(tx);
    return -1;
}

int belay_store_write(struct belay_store_tx *tx, const void *buf, size_t n) {
    if (tx == NULL || !tx->live) {
        belay_err_set(BELAY_ERR_INVALID, 0, "store_write: no open transaction");
        return -1;
    }
    if (tx->held) {
        if (n <= PACK_COPY_MAX - tx->n) {
            memcpy(tx->s->held + tx->n, buf, n);
            tx->n += n;
            return 0;
        }
        if (unhold(tx, tx->s) == -1) return -1;
    }
    const unsigned char *p = buf;
    while (n > 0) {
        const ssize_t w = write(tx->fd, p, n);
        if (w < 0) {
            if (errno == EINTR) continue;
            belay_err_set(BELAY_ERR_IO, errno, "store: write failed");
            return -1;
        }
        p += w;
        n -= (size_t)w;
    }
    return 0;
}

void belay_store_abort(struct belay_store_tx *tx) {
    if (tx == NULL || !tx->live) return;
    if (tx->held) {
        tx->held = tx->live = tx->s->holding = false;
        return;
    }
    close(tx->fd);
    unlinkat(tx->s->dfd, tx->tmp, 0);
    tx->fd = -1;
    tx->live = false;
}

/* Opens (creating if needed) the fan-out directory for `hex`. */
static int open_prefix(struct belay_store *s, const char *hex) {
    const char prefix[3] = { hex[0], hex[1], '\0' };
    if (mkdirat(s->dfd, prefix, 0700) == -1 && errno != EEXIST) {
        belay_err_set(BELAY_ERR_IO, errno, "store: cannot create %s/", prefix);
        return -1;
    }
    const int pfd = openat(s->dfd, prefix, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (pfd == -1)
        belay_err_set(BELAY_ERR_IO, errno, "store: cannot open %s/%s", prefix,
                      errno == ELOOP || errno == ENOTDIR ? " (not a directory)" : "");
    return pfd;
}

/* The pack being written, finished; its copies are there from now on. */
static int pack_broken(struct belay_store *s) {
    s->broken = belay_err_errno() != 0 ? belay_err_errno() : -1;
    return -1;
}
static int pack_done(struct belay_store *s) {
    struct pack_writer *w = s->pack;
    s->pack = NULL;
    if (pack_finish(w, NULL) == -1) return pack_broken(s);
    s->pack_named = true;
    packs_again(s->packs);
    return 0;
}

/* The copy held in memory, into the pack being written, once (PK-3). */
static int commit_held(struct belay_store_tx *tx, const char *hex) {
    struct belay_store *s = tx->s;
    const size_t n = tx->n;
    uint8_t sha[32];
    if (n == 0) {                       /* PK-2: an empty copy is a file */
        if (unhold(tx, s) == -1) return -1;
        return belay_store_commit(tx, hex);
    }
    belay_store_abort(tx);              /* the bytes stay in s->held until the next begin */
    pack_unhex(hex, sha);
    if (s->pack != NULL && pack_holds(s->pack, sha)) return 0;
    if (store_has(s, hex, n)) {         /* its name perhaps never synced, as in belay_store_commit */
        if (packs_have(s->packs, sha, n)) s->pack_named = true;
        else s->named[prefix_index(hex)] = true;
        return 0;
    }
    if (s->pack == NULL && (s->pack = pack_begin(s->dfd)) == NULL) return -1;
    if (pack_add(s->pack, sha, s->held, n) == -1) {
        pack_abort(s->pack);
        s->pack = NULL;
        return pack_broken(s);          /* entries written already name its copies: PK-6 */
    }
    return pack_full(s->pack, 1) ? pack_done(s) : 0;
}

int belay_store_commit(struct belay_store_tx *tx, const char *hex) {
    if (tx == NULL || !tx->live) {
        belay_err_set(BELAY_ERR_INVALID, 0, "store_commit: no open transaction");
        return -1;
    }
    if (!valid_hex(hex)) {
        belay_store_abort(tx);
        belay_err_set(BELAY_ERR_INVALID, 0, "store: object name is not a sha256 hex digest");
        return -1;
    }
    if (tx->held) return commit_held(tx, hex);

    if (close(tx->fd) == -1) {
        tx->fd = -1;
        const int e = errno;
        unlinkat(tx->s->dfd, tx->tmp, 0);
        tx->live = false;
        belay_err_set(BELAY_ERR_IO, e, "store: close failed");
        return -1;
    }
    tx->fd = -1;

    if (tx->s->packs != NULL) {         /* PK-3: one a pack has is not copied again */
        uint8_t sha[32];
        struct stat staged;
        if (pack_unhex(hex, sha) && fstatat(tx->s->dfd, tx->tmp, &staged, AT_SYMLINK_NOFOLLOW) == 0 &&
            packs_have(tx->s->packs, sha, (uint64_t)staged.st_size)) {
            unlinkat(tx->s->dfd, tx->tmp, 0);
            tx->s->pack_named = true;
            tx->live = false;
            return 0;
        }
    }

    const int pfd = open_prefix(tx->s, hex);
    if (pfd == -1) {
        unlinkat(tx->s->dfd, tx->tmp, 0);
        tx->live = false;
        return -1;
    }

    int rc = 0;
    struct stat st;
    if (fstatat(pfd, hex + 2, &st, AT_SYMLINK_NOFOLLOW) == 0) {
        struct stat staged;
        if (S_ISREG(st.st_mode) &&
            fstatat(tx->s->dfd, tx->tmp, &staged, AT_SYMLINK_NOFOLLOW) == 0 &&
            staged.st_size != st.st_size) {
            /* An object of another size than these bytes, which hash to its
             * name: a copy a power loss emptied or cut short (its name was
             * synced, its bytes never are). Replaced, or it would stay lost
             * for every later capture (review r3, F3). */
            if (renameat(tx->s->dfd, tx->tmp, pfd, hex + 2) == -1) {
                const int e = errno;
                unlinkat(tx->s->dfd, tx->tmp, 0);
                belay_err_set(BELAY_ERR_IO, e, "store: cannot replace object");
                rc = -1;
            } else {
                tx->s->named[prefix_index(hex)] = true;
                tx->s->made++;
            }
        } else if (S_ISREG(st.st_mode)) {
            /* Dedup: keep the existing object, never rewrite it. Its content
             * is not trusted here -- verify-on-read is what checks it (a
             * same-size forgery included). Its name may be one an earlier
             * capture renamed and never synced. */
            unlinkat(tx->s->dfd, tx->tmp, 0);
            tx->s->named[prefix_index(hex)] = true;         /* for belay_store_sync */
        } else {
            /* A symlink or directory at an object's name was put there by
             * something other than belay. Refuse rather than replace: a
             * rename would silently move a planted symlink out of the way. */
            unlinkat(tx->s->dfd, tx->tmp, 0);
            belay_err_set(BELAY_ERR_CORRUPT, 0,
                          "store: %.2s/%s exists and is not a regular file", hex, hex + 2);
            rc = -1;
        }
    } else if (errno == ENOENT) {
        if (renameat(tx->s->dfd, tx->tmp, pfd, hex + 2) == -1) {
            const int e = errno;
            unlinkat(tx->s->dfd, tx->tmp, 0);
            belay_err_set(BELAY_ERR_IO, e, "store: cannot publish object");
            rc = -1;
        } else {
            tx->s->named[prefix_index(hex)] = true;
            tx->s->made++;
        }
    } else {
        const int e = errno;
        unlinkat(tx->s->dfd, tx->tmp, 0);
        belay_err_set(BELAY_ERR_IO, e, "store: cannot stat object");
        rc = -1;
    }

    close(pfd);
    tx->live = false;
    return rc;
}

/* Syncs directory `name`, relative to `dfd` -- with the adapter's barrier
 * when `last` -- or fails naming it. */
static int sync_one(const struct belay_store *s, int dfd, const char *name, const char *what,
                    bool last) {
#ifdef __wasi__
    /* No durability to buy in a WASI sandbox, and ".." is refused to a directory fd there. */
    if (strcmp(name, "..") == 0) return 0;
#endif
    const int fd = openat(dfd, name, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd == -1) {
        belay_err_set(BELAY_ERR_IO, errno, "store: cannot open %s to sync it", what);
        return -1;
    }
    if ((last ? s->ops->barrier : s->ops->fsync)(s->ops->ctx, fd) != 0) {
        const int e = errno;
        close(fd);
        belay_err_set(BELAY_ERR_IO, e, "store: cannot sync %s", what);
        return -1;
    }
    close(fd);
    return 0;
}

/* A name a commit returned -- renamed in, or found there, perhaps renamed by
 * an earlier capture that failed before its sync -- survives a crash only
 * once every directory on its way up is synced: its fan-out directory, the
 * store directory, whose fan-out names a failed commit may have made, and
 * the parent, which holds the store directory's own name. Each is synced
 * once, however many names it holds: one sync per object made a first
 * capture of 2,000 small files 40 times slower, and the first sync commits
 * the journal for the rest. A sync that fails, or a directory that cannot
 * be opened for it, is an error naming the directory: the caller publishes
 * nothing (decided 2026-10-31). */
int belay_store_sync(struct belay_store *s) {
    if (s == NULL) return 0;
    if (s->pack != NULL) pack_done(s);
    if (s->broken) {                    /* PK-6 */
        belay_err_set(BELAY_ERR_IO, s->broken > 0 ? s->broken : 0, "store: cannot write a pack");
        return -1;
    }
    bool any = false;
    for (int i = 0; i < 256; i++) {
        if (!s->named[i]) continue;
        any = true;
        char prefix[3], what[32];
        snprintf(prefix, sizeof prefix, "%02x", i);
        snprintf(what, sizeof what, "fan-out directory %s/", prefix);
        if (sync_one(s, s->dfd, prefix, what, false) == -1) return -1;
        s->named[i] = false;
    }
    if (s->pack_named) {                /* a pack is a name like a file's, found there or made (PK-6) */
        any = true;
        if (sync_one(s, s->dfd, "pack", "the directory of its packs", false) == -1) return -1;
        s->pack_named = false;
    }
    if (!any) return 0;
    /* The last sync before the manifest's rename carries the barrier: on
     * macOS, where fsync reaches neither the disk nor an order, it puts these
     * names on the disk ahead of the rename, on this device. */
    if (sync_one(s, s->dfd, ".", "the store directory", false) == -1 ||
        sync_one(s, s->dfd, "..", "the store directory's parent", true) == -1)
        return -1;
    return 0;
}

int store_dfd(const struct belay_store *s) { return s->dfd; }

bool store_has(struct belay_store *s, const char *hex, uint64_t size) {
    if (s == NULL || !valid_hex(hex)) return false;
    uint8_t sha[32];
    if (s->packs != NULL && pack_unhex(hex, sha) && packs_have(s->packs, sha, size)) return true;
    const char prefix[3] = { hex[0], hex[1], '\0' };
    const int pfd = openat(s->dfd, prefix, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (pfd == -1) return false;
    struct stat st;
    const bool ok = fstatat(pfd, hex + 2, &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISREG(st.st_mode) &&
                    (uint64_t)st.st_size == size;
    close(pfd);
    return ok;
}

bool store_keeps(struct belay_store *s, const char *hex, uint64_t size) {
    uint8_t sha[32];
    if (!store_has(s, hex, size)) return false;
    if (s->packs != NULL && pack_unhex(hex, sha) && packs_have(s->packs, sha, size)) s->pack_named = true;
    else s->named[prefix_index(hex)] = true;            /* perhaps never synced, as in belay_store_commit */
    return true;
}

int store_move(struct belay_store_tx *tx, struct belay_store *to) {
    if (tx->live && tx->held) return unhold(tx, to);
    char tmp[sizeof tx->tmp];
    snprintf(tmp, sizeof tmp, ".tmp-%ld-%lu", (long)getpid(), to->counter++);
    if (!tx->live || renameat(tx->s->dfd, tx->tmp, to->dfd, tmp) == -1) {
        belay_store_abort(tx);
        return -1;
    }
    memcpy(tx->tmp, tmp, sizeof tmp);
    tx->s = to;
    return 0;
}

uint64_t store_size(struct belay_store *s, bool *listed) {
    *listed = false;
    char buf[32] = "";
    const int fd = openat(s->dfd, "size", O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd != -1) {
        const ssize_t n = read(fd, buf, sizeof buf - 1);
        close(fd);
        char *end = buf;
        const unsigned long long v = n > 0 ? strtoull(buf, &end, 10) : 0;
        if (n > 0 && buf[0] >= '0' && buf[0] <= '9' && *end == '\n') return v;
    }
    *listed = true;
    uint64_t sum = 0;
    for (int b = 0; b < 256; b++) {
        char prefix[3];
        snprintf(prefix, sizeof prefix, "%02x", b);
        const int pfd = openat(s->dfd, prefix, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        DIR *d = pfd == -1 ? NULL : fdopendir(pfd);
        if (d == NULL) {
            if (pfd != -1) close(pfd);
            continue;
        }
        struct dirent *e;
        struct stat st;
        while ((e = readdir(d)) != NULL)
            if (fstatat(pfd, e->d_name, &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISREG(st.st_mode)) sum += (uint64_t)st.st_size;
        closedir(d);
    }
    return sum;
}

void store_size_write(struct belay_store *s, uint64_t bytes) {
    char tmp[40], text[32];
    snprintf(tmp, sizeof tmp, ".tmp-%ld-size", (long)getpid());
    const int n = snprintf(text, sizeof text, "%llu\n", (unsigned long long)bytes);
    const int fd = openat(s->dfd, tmp, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd == -1) return;
    const bool ok = write(fd, text, (size_t)n) == n;
    if (close(fd) == -1 || !ok || renameat(s->dfd, tmp, s->dfd, "size") == -1) {
        unlinkat(s->dfd, tmp, 0);
        unlinkat(s->dfd, "size", 0);        /* none: listed next time */
    }
}

int belay_store_verify(struct belay_store *s, const char *hex) {
    if (s == NULL || !valid_hex(hex)) {
        belay_err_set(BELAY_ERR_INVALID, 0, "store_verify: bad argument");
        return -1;
    }
    const char prefix[3] = { hex[0], hex[1], '\0' };
    const int pfd = openat(s->dfd, prefix, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (pfd == -1) {
        if (errno == ENOENT) {
            belay_err_set(BELAY_ERR_CORRUPT, 0, "store: object %s is missing", hex);
            return 0;
        }
        belay_err_set(BELAY_ERR_IO, errno, "store: cannot open %s/", prefix);
        return -1;
    }
    const int fd = openat(pfd, hex + 2, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    close(pfd);
    if (fd == -1) {
        if (errno == ENOENT || errno == ELOOP) {
            belay_err_set(BELAY_ERR_CORRUPT, 0, "store: object %s is %s", hex,
                          errno == ENOENT ? "missing" : "a symlink");
            return 0;
        }
        belay_err_set(BELAY_ERR_IO, errno, "store: cannot open object %s", hex);
        return -1;
    }

    struct stat st;
    if (fstat(fd, &st) == -1 || !S_ISREG(st.st_mode)) {
        close(fd);
        belay_err_set(BELAY_ERR_CORRUPT, 0, "store: object %s is not a regular file", hex);
        return 0;
    }

    struct belay_sha256 c;
    belay_sha256_init(&c);
    unsigned char buf[65536];
    for (;;) {
        const ssize_t n = read(fd, buf, sizeof buf);
        if (n == 0) break;
        if (n < 0) {
            if (errno == EINTR) continue;
            belay_err_set(BELAY_ERR_IO, errno, "store: read failed");
            close(fd);
            return -1;
        }
        belay_sha256_update(&c, buf, (size_t)n);
    }
    close(fd);

    uint8_t d[BELAY_SHA256_DIGEST_LEN];
    char got[BELAY_SHA256_HEX_LEN + 1];
    belay_sha256_final(&c, d);
    belay_hex_encode(got, d, sizeof d);
    if (strcmp(got, hex) != 0) {
        belay_err_set(BELAY_ERR_CORRUPT, 0, "store: object %s has content hashing to %s", hex, got);
        return 0;
    }
    return 1;
}
