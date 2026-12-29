#define _GNU_SOURCE
#include "watch/undo_apply.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#if defined(__linux__) || defined(__APPLE__)
#include <sys/xattr.h>
#endif

#include "belay/error.h"
#include "belay/hash.h"
#include "capture/pack.h"
#include "cli/chunk.h"

void (*uapply_before)(const char *path) = NULL;

#define SINCE "changed since"

#ifdef __APPLE__
#define MTIM st_mtimespec
#define CTIM st_ctimespec
#else
#define MTIM st_mtim
#define CTIM st_ctim
#endif

static int64_t ns_of(struct timespec t) { return (int64_t)t.tv_sec * 1000000000LL + t.tv_nsec; }

static int left(char why[160], const char *fmt) {
    snprintf(why, 160, "%s", fmt);
    return 1;
}

/* The system's words, and that it may go another time. */
static int left_errno(struct uroot *r, char why[160], int e) {
    if (e == ENOENT || e == EEXIST || e == ENOTDIR || e == ELOOP || e == EISDIR) return left(why, SINCE);
    r->failed = true;
    snprintf(why, 160, "%s", strerror(e));
    return 1;
}

int uroot_open(struct uroot *r, const struct state *st) {
    memset(r, 0, sizeof *r);
    r->st = st;
    r->dir = -1;
    r->fd = open(st->scope.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    struct stat s;
    if (r->fd == -1 || fstat(r->fd, &s) == -1 || (uint64_t)s.st_dev != st->scope.dev || (uint64_t)s.st_ino != st->scope.ino) {
        belay_err_set(BELAY_ERR_IO, r->fd == -1 ? errno : 0, "%s is not the directory it was", st->scope.path);
        if (r->fd != -1) close(r->fd);
        r->fd = -1;
        return -1;
    }
    return 0;
}

void uroot_close(struct uroot *r) {
    if (r->dir != -1) close(r->dir);
    if (r->fd != -1) close(r->fd);
    r->dir = r->fd = -1;
}

/* The directory `path` is in, reached a component at a time from the scope's
 * with no link followed and no mount crossed, anew for every path; *base its
 * last component. The fd is good until the next one. -1 with why. */
static int parent(struct uroot *r, const char *path, const char **base, char why[160]) {
    const char *slash = strrchr(path, '/');
    *base = slash != NULL ? slash + 1 : path;
    const size_t n = slash != NULL ? (size_t)(slash - path) : 0;
    if (n == 0) return r->fd;
    if (r->dir != -1) close(r->dir);
    r->dir = -1;
    int fd = r->fd;
    for (size_t at = 0; at < n;) {
        char name[NAME_MAX + 1];
        const char *end = memchr(path + at, '/', n - at);
        const size_t len = end != NULL ? (size_t)(end - path) - at : n - at;
        if (len > NAME_MAX) { left(why, strerror(ENAMETOOLONG)); goto fail; }
        memcpy(name, path + at, len);
        name[len] = '\0';
        const int next = openat(fd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        const int e = errno;
        if (fd != r->fd) close(fd);
        fd = next;
        if (fd == -1) { left_errno(r, why, e); return -1; }
        struct stat s;
        if (fstat(fd, &s) == -1 || (uint64_t)s.st_dev != r->st->scope.dev) { left(why, "on another filesystem"); goto fail; }
        at += len + 1;
    }
    r->dir = fd;
    return fd;
fail:
    if (fd != r->fd) close(fd);
    return -1;
}

/* UN-9: whether what is at the name is still what the last step read. */
bool uapply_still(int dfd, const char *base, const struct urec *now, int *e) {
    struct stat s;
    *e = 0;
    if (fstatat(dfd, base, &s, AT_SYMLINK_NOFOLLOW) == -1) {
        *e = errno == ENOENT || errno == ENOTDIR ? 0 : errno;       /* or what it was in is a file now */
        return now->kind == U_ABSENT && *e == 0;
    }
    const enum ukind k = S_ISREG(s.st_mode) ? U_REG : S_ISDIR(s.st_mode) ? U_DIR : S_ISLNK(s.st_mode) ? U_LNK : U_OTHER;
    if (k != now->kind || (uint64_t)s.st_dev != now->dev || (uint64_t)s.st_ino != now->ino) return false;
    if (k == U_DIR) return true;            /* its listing moves as its files are put back */
    /* the ctime of a file with other names moves when one of them goes */
    return (uint64_t)s.st_size == now->size && ns_of(s.MTIM) == now->mtime_ns &&
           (now->nlink > 1 || ns_of(s.CTIM) == now->ctime_ns) && (k == U_LNK || (s.st_mode & 07777) == now->mode);
}

int64_t uapply_mtime(const struct stat *s) { return ns_of(s->MTIM); }

void uapply_stat(const struct stat *s, struct urec *r) {
    r->mode = (uint32_t)(s->st_mode & 07777);
    r->size = (uint64_t)s->st_size;
    r->dev = (uint64_t)s->st_dev;
    r->ino = (uint64_t)s->st_ino;
    r->nlink = (uint64_t)s->st_nlink;
    r->mtime_ns = ns_of(s->MTIM);
    r->ctime_ns = ns_of(s->CTIM);
}

static int look(struct uroot *r, const char *path, const struct urec *now, int *dfd, const char **base, char why[160]) {
    int e;
    if ((*dfd = parent(r, path, base, why)) == -1) return 1;
    if (uapply_before != NULL) uapply_before(path);
    if (!uapply_still(*dfd, *base, now, &e)) return e != 0 ? left_errno(r, why, e) : left(why, SINCE);
    return 0;
}

/* Whether what the fd has is `sha`'s content; it is read to its end and wound back. */
static bool right(int fd, const char *sha) {
    static unsigned char buf[256 * 1024];
    struct belay_sha256 c;
    uint8_t d[BELAY_SHA256_DIGEST_LEN];
    char hex[65];
    ssize_t n;
    belay_sha256_init(&c);
    while ((n = read(fd, buf, sizeof buf)) != 0) {
        if (n == -1 && errno == EINTR) continue;
        if (n == -1) return false;
        belay_sha256_update(&c, buf, (size_t)n);
    }
    belay_sha256_final(&c, d);
    belay_hex_encode(hex, d, sizeof d);
    return strcmp(hex, sha) == 0 && lseek(fd, 0, SEEK_SET) == 0;
}

/* The packs of the state asked last (store-packs PK-1): an undo reads many copies, often of one block. */
static struct { struct packs *p; int fd; uint64_t dev, ino; } held = { NULL, -1, 0, 0 };

void ucopy_done(void) {
    packs_close(held.p);
    if (held.fd != -1) close(held.fd);
    held.p = NULL;
    held.fd = -1;
}

/* A copy in a pack, as an unnamed file under the state's tmp/. */
static int from_pack(const struct state *st, const char *sha, uint64_t size) {
    const unsigned char *buf;
    struct stat s;
    uint8_t name[32];
    size_t len;
    char where[PATH_MAX + 64];
    const int sfd = openat(st->dir_fd, "store", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (sfd == -1 || fstat(sfd, &s) == -1 || !pack_unhex(sha, name)) {
        if (sfd != -1) close(sfd);
        return UCOPY_NONE;
    }
    if (held.p != NULL && held.dev == (uint64_t)s.st_dev && held.ino == (uint64_t)s.st_ino) {
        close(sfd);
    } else {
        ucopy_done();
        held.fd = sfd;
        held.dev = (uint64_t)s.st_dev;
        held.ino = (uint64_t)s.st_ino;
        if ((held.p = packs_open(sfd)) == NULL) return UCOPY_NONE;
    }
    int got = packs_read(held.p, name, &buf, &len);
    if (got == 0 && packs_again(held.p)) got = packs_read(held.p, name, &buf, &len);        /* PK-10 */
    if (got == 0) return UCOPY_NONE;
    if (got == -1 || len != size) return UCOPY_DAMAGED;
    const int fd = chunk_unnamed(st->dir_fd, st->dir, false, where, sizeof where);
    for (size_t at = 0; fd != -1 && at < len;) {
        const ssize_t k = write(fd, buf + at, len - at);
        if (k == -1 && errno == EINTR) continue;
        if (k <= 0) {
            close(fd);
            return UCOPY_NONE;
        }
        at += (size_t)k;
    }
    if (fd != -1 && lseek(fd, 0, SEEK_SET) == 0) return fd;
    if (fd != -1) close(fd);
    return UCOPY_NONE;
}

int ucopy_open(const struct state *st, const char *sha, uint64_t size) {
    static const char *const IN[] = { "store", "keep" };
    int none = UCOPY_NONE;
    for (int i = 0; i < 2; i++) {
        char rel[96];
        struct stat s;
        snprintf(rel, sizeof rel, "%s/%.2s/%s", IN[i], sha, sha + 2);
        const int fd = openat(st->dir_fd, rel, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
        if (fd == -1) continue;
        if (fstat(fd, &s) == 0 && S_ISREG(s.st_mode) && (uint64_t)s.st_size == size && right(fd, sha)) return fd;
        none = UCOPY_DAMAGED;
        close(fd);
    }
    const int fd = from_pack(st, sha, size);
    return fd >= 0 || none == UCOPY_NONE ? fd : none;
}

/* The extended attributes of the file being replaced, onto the new one: what
 * cannot be read or set is not. */
static void attributes(int from, int to) {
#if defined(__linux__) || defined(__APPLE__)
    static char names[65536], value[65536];
#ifdef __APPLE__
    const ssize_t n = flistxattr(from, names, sizeof names, 0);
#else
    const ssize_t n = flistxattr(from, names, sizeof names);
#endif
    for (ssize_t at = 0; at < n; at += (ssize_t)strlen(names + at) + 1) {
#ifdef __APPLE__
        const ssize_t v = fgetxattr(from, names + at, value, sizeof value, 0, 0);
        if (v >= 0) (void)!fsetxattr(to, names + at, value, (size_t)v, 0, 0);
#else
        if (strcmp(names + at, "security.capability") == 0) continue;       /* it was the other content's */
        const ssize_t v = fgetxattr(from, names + at, value, sizeof value);
        if (v >= 0) (void)!fsetxattr(to, names + at, value, (size_t)v, 0);
#endif
    }
#else
    (void)from;
    (void)to;
#endif
}

/* The owner and group it had, onto what was just made, where the system lets
 * this user: root may be undoing in another user's directory. */
static void owned(int dfd, const char *name, const struct urec *to) {
    struct stat s;
    if (fstatat(dfd, name, &s, AT_SYMLINK_NOFOLLOW) == -1) return;
    const uid_t uid = (uint32_t)s.st_uid == to->uid ? (uid_t)-1 : (uid_t)to->uid;
    const gid_t gid = (uint32_t)s.st_gid == to->gid ? (gid_t)-1 : (gid_t)to->gid;
    if (uid != (uid_t)-1 || gid != (gid_t)-1) (void)!fchownat(dfd, name, uid, gid, AT_SYMLINK_NOFOLLOW);
}

int uapply_remove(struct uroot *r, const char *path, const struct urec *now, char why[160]) {
    int dfd;
    const char *base;
    if (look(r, path, now, &dfd, &base, why)) return 1;
    if (unlinkat(dfd, base, now->kind == U_DIR ? AT_REMOVEDIR : 0) == 0) return 0;
    if (now->kind == U_DIR && (errno == ENOTEMPTY || errno == EEXIST)) return left(why, "");
    return left_errno(r, why, errno);
}

int uapply_mkdir(struct uroot *r, const char *path, const struct urec *now, const struct urec *to, char why[160]) {
    int dfd;
    const char *base;
    if (look(r, path, now, &dfd, &base, why)) return 1;
    /* its bits from the start: cut short after this, it is as it was before (UN-16) */
    const mode_t mask = umask(0);
    const int rc = mkdirat(dfd, base, (mode_t)((to->mode & 0777) | 0700)), e = errno;
    umask(mask);
    if (rc == -1) return left_errno(r, why, e);
    owned(dfd, base, to);
    return 0;
}

int uapply_mode(struct uroot *r, const char *path, const struct urec *now, uint32_t mode, char why[160]) {
    int dfd;
    const char *base;
    if (look(r, path, now, &dfd, &base, why)) return 1;
    if (fchmodat(dfd, base, (mode_t)mode, AT_SYMLINK_NOFOLLOW) == 0) return 0;
    /* a C library or kernel without the flag */
    const int fd = openat(dfd, base, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    const int rc = fd != -1 ? fchmod(fd, (mode_t)mode) : -1, e = errno;
    if (fd != -1) close(fd);
    return rc == 0 ? 0 : left_errno(r, why, e);
}

int uapply_look(struct uroot *r, const char *path, const struct urec *now, char why[160]) {
    int dfd;
    const char *base;
    if (look(r, path, now, &dfd, &base, why)) return 1;
    return faccessat(dfd, ".", W_OK | X_OK, AT_EACCESS) == 0 ? 0 : left_errno(r, why, errno);
}

/* Whether its owner can open it again, to sync it with the others. */
static bool readable(const struct urec *to) { return (to->mode & 0400) != 0; }

int uapply_stage(struct uroot *r, const char *in, const char *path, const struct urec *now, const struct urec *to, char **staged, char why[160]) {
    char tmp[PATH_MAX];
    const char *base, *slash = strrchr(path, '/');
    int old = -1, dfd, e = 0;
    const size_t n = in != NULL ? strlen(in) : slash != NULL ? (size_t)(slash - path) : 0;
    if (snprintf(tmp, sizeof tmp, "%.*s%s" UNDO_TEMP "%ld-%lu", (int)n, in != NULL ? in : path, n > 0 ? "/" : "", (long)getpid(), r->tmp++) >= (int)sizeof tmp)
        return left(why, strerror(ENAMETOOLONG));
    if (to->kind == U_REG && now->kind == U_REG) {
        if ((dfd = parent(r, path, &base, why)) == -1) return 1;
        old = openat(dfd, base, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    }
    if ((dfd = parent(r, tmp, &base, why)) == -1) {
        if (old != -1) close(old);
        return 1;
    }
    if (to->kind == U_LNK) {
        if (symlinkat(to->link, dfd, base) == -1) return left_errno(r, why, errno);
        owned(dfd, base, to);
    } else {
        const int from = ucopy_open(r->st, to->sha, to->size);
        const int out = from < 0 ? -1 : openat(dfd, base, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (out == -1) {
            e = errno;
            if (old != -1) close(old);
            if (from < 0) return left(why, from == UCOPY_DAMAGED ? COPY_DAMAGED : "no copy was kept");
            close(from);
            return left_errno(r, why, e);
        }
        static unsigned char buf[256 * 1024];
        uint64_t total = 0;
        ssize_t got;
        while (e == 0 && (got = read(from, buf, sizeof buf)) != 0) {
            if (got == -1) { if (errno != EINTR) e = errno; continue; }
            total += (uint64_t)got;
            for (ssize_t at = 0; at < got && e == 0;) {
                const ssize_t w = write(out, buf + at, (size_t)(got - at));
                if (w == -1) { if (errno != EINTR) e = errno; }
                else at += w;
            }
        }
        close(from);
        if (e == 0 && total != to->size) e = EIO;
        if (old != -1) {
            if (e == 0) attributes(old, out);
            close(old);
        }
        if (e == 0) owned(dfd, base, to);
        if (e == 0 && fchmod(out, (mode_t)to->mode) == -1) e = errno;      /* last: a new owner clears bits, an ACL sets them */
        if (e == 0 && to->own_time) {
            const struct timespec t = { (time_t)(to->mtime_ns / 1000000000LL), (long)(to->mtime_ns % 1000000000LL) };
            if (futimens(out, (const struct timespec[2]){ t, t }) == -1) e = errno;
        }
#ifdef __linux__
        /* the disk is told of all of them before the first is waited for: 0.2 s for 1,000 files, and not 1.2 */
        if (e == 0) (void)sync_file_range(out, 0, 0, SYNC_FILE_RANGE_WRITE);
#endif
        if (e == 0 && !readable(to) && fsync(out) == -1) e = errno;
        if (close(out) == -1 && e == 0) e = errno;
    }
    if (e == 0 && (*staged = strdup(tmp)) == NULL) e = ENOMEM;
    if (e != 0) {
        unlinkat(dfd, base, 0);
        return left_errno(r, why, e);
    }
    return 0;
}

int uapply_sync(struct uroot *r, const struct urec *to, char **staged, char why[160]) {
    const char *base;
    if (*staged == NULL || to->kind != U_REG || !readable(to)) return 0;
    const int dfd = parent(r, *staged, &base, why);
    if (dfd != -1) {
        const int fd = openat(dfd, base, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
        const int e = fd == -1 || fsync(fd) == -1 ? errno : 0;
        if (fd != -1) close(fd);
        if (e == 0) return 0;
        left_errno(r, why, e);
    }
    uapply_unstage(r, staged);
    return 1;
}

void uapply_unstage(struct uroot *r, char **staged) {
    char why[160];
    const char *base;
    char *path = *staged;
    *staged = NULL;
    if (path == NULL) return;
    const int dfd = parent(r, path, &base, why);
    if (dfd != -1) unlinkat(dfd, base, 0);
    free(path);
}

int uapply_put(struct uroot *r, const char *path, const struct urec *now, char **staged, char why[160]) {
    int sfd, dfd, rc = 0, e;
    const char *sbase, *base;
    if ((sfd = parent(r, *staged, &sbase, why)) != -1 && (sfd = fcntl(sfd, F_DUPFD_CLOEXEC, 0)) == -1) left_errno(r, why, errno);
    if (sfd == -1) {
        uapply_unstage(r, staged);
        return 1;
    }
    if ((dfd = parent(r, path, &base, why)) == -1) {
        rc = 1;
    } else {
        if (uapply_before != NULL) uapply_before(path);
        if (!uapply_still(dfd, base, now, &e)) {
            rc = e != 0 ? left_errno(r, why, e) : left(why, SINCE);
        } else if (now->kind != U_ABSENT) {
            if (renameat(sfd, sbase, dfd, base) == -1) rc = left_errno(r, why, errno);
        } else if (linkat(sfd, sbase, dfd, base, 0) == 0) {
            /* only where the name is still free; a filesystem without hard links has the look above */
            unlinkat(sfd, sbase, 0);
        } else if (errno == EEXIST) {
            rc = left(why, SINCE);
        } else if (renameat(sfd, sbase, dfd, base) == -1) {
            rc = left_errno(r, why, errno);
        }
    }
    if (rc != 0) unlinkat(sfd, sbase, 0);
    close(sfd);
    free(*staged);
    *staged = NULL;
    return rc;
}

int uapply_move(struct uroot *r, const char *from, const struct urec *there, const char *path, const struct urec *to, char why[160]) {
    static const struct urec nothing = { .kind = U_ABSENT };
    int sfd, dfd, rc = 0, e;
    const char *sbase, *dbase;
    if (look(r, from, there, &sfd, &sbase, why)) return 1;
    if ((sfd = fcntl(sfd, F_DUPFD_CLOEXEC, 0)) == -1) return left_errno(r, why, errno);
    if (look(r, path, &nothing, &dfd, &dbase, why)) {
        rc = 1;
    } else if (!uapply_still(sfd, sbase, there, &e)) {
        rc = left(why, SINCE);
    } else if (linkat(sfd, sbase, dfd, dbase, 0) == 0) {
        /* both names are there until the old one goes: cut short here, nothing is lost */
        if (unlinkat(sfd, sbase, 0) == -1) {
            rc = left_errno(r, why, errno);
            unlinkat(dfd, dbase, 0);
        }
    } else if (errno == EEXIST || renameat(sfd, sbase, dfd, dbase) == -1) {
        rc = left_errno(r, why, errno);
    }
    if (rc == 0 && there->mode != to->mode && fchmodat(dfd, dbase, (mode_t)to->mode, AT_SYMLINK_NOFOLLOW) == -1) {
        const int fd = openat(dfd, dbase, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
        if (fd != -1) {
            (void)!fchmod(fd, (mode_t)to->mode);
            close(fd);
        }
    }
    close(sfd);
    return rc;
}

/* ---- git's index.lock (UN-13) ---- */

#define LOCK_WORDS "belay undo "
#define LOCK_WAITS 20                   /* of 50 ms */

bool uapply_dead(const char *pid) {
    char *end;
    errno = 0;
    const long n = strtol(pid, &end, 10);
    if (end == pid || n <= 0 || errno != 0 || (*end != '\n' && *end != '-')) return false;
    return n == (long)getpid() || (kill((pid_t)n, 0) == -1 && errno == ESRCH);
}

bool uapply_left_lock(int dfd, const char *name) {
    char buf[64];
    const int fd = openat(dfd, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    const ssize_t n = fd == -1 ? -1 : read(fd, buf, sizeof buf - 1);
    if (fd != -1) close(fd);
    if (n < (ssize_t)sizeof LOCK_WORDS || memcmp(buf, LOCK_WORDS, sizeof LOCK_WORDS - 1) != 0) return false;
    buf[n] = '\0';
    return uapply_dead(buf + sizeof LOCK_WORDS - 1);
}

bool uapply_lockable(int dfd, const char *name) {
    struct stat s;
    for (int i = 0;; i++) {
        if (fstatat(dfd, name, &s, AT_SYMLINK_NOFOLLOW) == -1 || uapply_left_lock(dfd, name)) return true;
        if (i == LOCK_WAITS) return false;
        nanosleep(&(struct timespec){ 0, 50000000 }, NULL);
    }
}

/* A lock file that says whose it is, at `name`; 0 or errno. */
static int lock_file(int dfd, const char *name) {
    const int fd = openat(dfd, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd == -1) return errno;
    const int e = dprintf(fd, LOCK_WORDS "%ld\n", (long)getpid()) > 0 && fsync(fd) == 0 ? 0 : errno;
    close(fd);
    if (e != 0) unlinkat(dfd, name, 0);
    return e;
}

int uapply_lock(struct uroot *r, const char *path, char why[160]) {
    const char *base;
    const int dfd = parent(r, path, &base, why);
    if (dfd == -1) return 1;
    /* written under a name of its own first: one without its words is git's for good (UN-16) */
    char tmp[64];
    snprintf(tmp, sizeof tmp, UNDO_TEMP "%ld-%lu", (long)getpid(), r->tmp++);
    int e = lock_file(dfd, tmp);
    if (e != 0) return left_errno(r, why, e);
    for (int i = 0; i < LOCK_WAITS; i++) {
        if (uapply_before != NULL) uapply_before(path);
        e = linkat(dfd, tmp, dfd, base, 0) == 0 ? 0 : errno;
        if (e != 0 && e != EEXIST) e = lock_file(dfd, base);            /* a filesystem without hard links */
        if (e != EEXIST) {
            unlinkat(dfd, tmp, 0);
            return e == 0 ? 0 : left_errno(r, why, e);
        }
        if (!uapply_lockable(dfd, base)) break;
        if (uapply_left_lock(dfd, base)) unlinkat(dfd, base, 0);
    }
    unlinkat(dfd, tmp, 0);
    r->failed = true;
    return left(why, GIT_BUSY);
}

void uapply_unlock(struct uroot *r, const char *path) {
    char why[160];
    const char *base;
    const int dfd = parent(r, path, &base, why);
    if (dfd != -1) unlinkat(dfd, base, 0);
}
