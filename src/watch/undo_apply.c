#define _GNU_SOURCE
#include "watch/undo_apply.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#if defined(__linux__) || defined(__APPLE__)
#include <sys/xattr.h>
#endif

#include "belay/error.h"
#include "belay/hash.h"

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

static int left_errno(char why[160], int e) {
    if (e == ENOENT || e == EEXIST || e == ENOTDIR || e == ELOOP || e == EISDIR) return left(why, SINCE);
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
        if (fd == -1) { left_errno(why, e); return -1; }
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
static bool still(int dfd, const char *base, const struct urec *now, int *e) {
    struct stat s;
    *e = 0;
    if (fstatat(dfd, base, &s, AT_SYMLINK_NOFOLLOW) == -1) {
        *e = errno == ENOENT ? 0 : errno;
        return now->kind == U_ABSENT && errno == ENOENT;
    }
    const enum ukind k = S_ISREG(s.st_mode) ? U_REG : S_ISDIR(s.st_mode) ? U_DIR : S_ISLNK(s.st_mode) ? U_LNK : U_OTHER;
    if (k != now->kind || (uint64_t)s.st_dev != now->dev || (uint64_t)s.st_ino != now->ino) return false;
    if (k == U_DIR) return true;            /* its listing moves as its files are put back */
    /* the ctime of a file with other names moves when one of them goes */
    return (uint64_t)s.st_size == now->size && ns_of(s.MTIM) == now->mtime_ns &&
           (now->nlink > 1 || ns_of(s.CTIM) == now->ctime_ns) && (k == U_LNK || (s.st_mode & 07777) == now->mode);
}

static int look(struct uroot *r, const char *path, const struct urec *now, int *dfd, const char **base, char why[160]) {
    int e;
    if ((*dfd = parent(r, path, base, why)) == -1) return 1;
    if (uapply_before != NULL) uapply_before(path);
    if (!still(*dfd, *base, now, &e)) return e != 0 ? left_errno(why, e) : left(why, SINCE);
    return 0;
}

int ucopy_open(const struct state *st, const char *sha, uint64_t size) {
    static const char *const IN[] = { "store", "keep" };
    for (int i = 0; i < 2; i++) {
        char rel[96];
        struct stat s;
        snprintf(rel, sizeof rel, "%s/%.2s/%s", IN[i], sha, sha + 2);
        const int fd = openat(st->dir_fd, rel, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
        if (fd == -1) continue;
        if (fstat(fd, &s) == 0 && S_ISREG(s.st_mode) && (uint64_t)s.st_size == size) return fd;
        close(fd);
    }
    return -1;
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
    return left_errno(why, errno);
}

int uapply_mkdir(struct uroot *r, const char *path, const struct urec *now, const struct urec *to, char why[160]) {
    int dfd;
    const char *base;
    if (look(r, path, now, &dfd, &base, why)) return 1;
    /* its bits from the start: cut short after this, it is as it was before (UN-16) */
    const mode_t mask = umask(0);
    const int rc = mkdirat(dfd, base, (mode_t)((to->mode & 0777) | 0700)), e = errno;
    umask(mask);
    if (rc == -1) return left_errno(why, e);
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
    return rc == 0 ? 0 : left_errno(why, e);
}

int uapply_put(struct uroot *r, const char *path, const struct urec *now, const struct urec *to, char why[160]) {
    int dfd;
    const char *base;
    char tmp[64];
    if ((dfd = parent(r, path, &base, why)) == -1) return 1;
    snprintf(tmp, sizeof tmp, ".belay-undo-%ld-%lu", (long)getpid(), r->tmp++);
    if (to->kind == U_LNK) {
        if (symlinkat(to->link, dfd, tmp) == -1) return left_errno(why, errno);
        owned(dfd, tmp, to);
    } else {
        const int in = ucopy_open(r->st, to->sha, to->size);
        if (in == -1) return left(why, "no copy was kept");
        const int out = openat(dfd, tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (out == -1) {
            const int e = errno;
            close(in);
            return left_errno(why, e);
        }
        static unsigned char buf[256 * 1024];
        struct belay_sha256 c;
        belay_sha256_init(&c);
        uint64_t total = 0;
        ssize_t n;
        int e = 0;
        while (e == 0 && (n = read(in, buf, sizeof buf)) != 0) {
            if (n == -1) { if (errno != EINTR) e = errno; continue; }
            belay_sha256_update(&c, buf, (size_t)n);
            total += (uint64_t)n;
            for (ssize_t at = 0; at < n && e == 0;) {
                const ssize_t w = write(out, buf + at, (size_t)(n - at));
                if (w == -1) { if (errno != EINTR) e = errno; }
                else at += w;
            }
        }
        close(in);
        uint8_t d[BELAY_SHA256_DIGEST_LEN];
        char hex[65];
        belay_sha256_final(&c, d);
        belay_hex_encode(hex, d, sizeof d);
        const bool right = total == to->size && strcmp(hex, to->sha) == 0;
        if (e == 0 && right && now->kind == U_REG) {
            const int old = openat(dfd, base, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
            if (old != -1) {
                attributes(old, out);
                close(old);
            }
        }
        if (e == 0 && right) owned(dfd, tmp, to);
        if (e == 0 && right && fchmod(out, (mode_t)to->mode) == -1) e = errno;      /* last: a new owner clears bits, an ACL sets them */
        if (e == 0 && right && to->own_time) {
            const struct timespec t = { (time_t)(to->mtime_ns / 1000000000LL), (long)(to->mtime_ns % 1000000000LL) };
            if (futimens(out, (const struct timespec[2]){ t, t }) == -1) e = errno;
        }
        if (close(out) == -1 && e == 0) e = errno;
        if (e != 0 || !right) {
            unlinkat(dfd, tmp, 0);
            return e != 0 ? left_errno(why, e) : left(why, "its copy is damaged");
        }
    }
    int rc = 0, e;
    if (uapply_before != NULL) uapply_before(path);
    if (!still(dfd, base, now, &e)) {
        rc = e != 0 ? left_errno(why, e) : left(why, SINCE);
    } else if (now->kind == U_ABSENT) {
        /* only where the name is still free; a filesystem without hard links has the look above */
        if (linkat(dfd, tmp, dfd, base, 0) == -1) {
            if (errno == EEXIST) rc = left(why, SINCE);
            else if (renameat(dfd, tmp, dfd, base) == -1) rc = left_errno(why, errno);
            else return 0;
        }
    } else if (renameat(dfd, tmp, dfd, base) == -1) {
        rc = left_errno(why, errno);
    } else {
        return 0;
    }
    unlinkat(dfd, tmp, 0);
    return rc;
}

int uapply_move(struct uroot *r, const char *from, const struct urec *there, const char *path, const struct urec *to, char why[160]) {
    static const struct urec nothing = { .kind = U_ABSENT };
    int sfd, dfd, rc = 0, e;
    const char *sbase, *dbase;
    if (look(r, from, there, &sfd, &sbase, why)) return 1;
    if ((sfd = fcntl(sfd, F_DUPFD_CLOEXEC, 0)) == -1) return left_errno(why, errno);
    if (look(r, path, &nothing, &dfd, &dbase, why)) {
        rc = 1;
    } else if (!still(sfd, sbase, there, &e)) {
        rc = left(why, SINCE);
    } else if (linkat(sfd, sbase, dfd, dbase, 0) == 0) {
        /* both names are there until the old one goes: cut short here, nothing is lost */
        if (unlinkat(sfd, sbase, 0) == -1) {
            rc = left_errno(why, errno);
            unlinkat(dfd, dbase, 0);
        }
    } else if (errno == EEXIST || renameat(sfd, sbase, dfd, dbase) == -1) {
        rc = left_errno(why, errno);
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
