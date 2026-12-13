/*
 *  Platform adapter, WASI preview 1 (test/expect/platform-wasi.md). Like
 *  macOS: no statx, so a mount root is decided by st_dev (WA-R4); no writer
 *  probe (WA-R3); and, as preview 1 has no call that reads either, no inode
 *  flags and no extended attributes, for every type (WA-R2): "none here",
 *  never "could not read".
 */
#define _POSIX_C_SOURCE 200809L
#include "fsops_posix.h"

#include <dirent.h>
#include <stdarg.h>
#include <sys/stat.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <time.h>

static int wasi_stat_mount(void *ctx, int dfd, const char *name, struct stat *st,
                           bool *mount_root, bool *mount_known) {
    (void)ctx; (void)dfd; (void)name; (void)st;
    *mount_root = *mount_known = false;
    errno = ENOSYS;
    return -1;
}
/* Reached for an entry with no fd of its own (a link): nothing to open,
 * and the list below says there is nothing. */
static int wasi_xattr_source_open(void *ctx, int pfd, const char *name, const struct stat *st,
                                  struct xsrc *x) {
    (void)ctx; (void)pfd; (void)name; (void)st;
    x->fd = -1; x->path = NULL; x->own = -1;
    return 0;
}
static void wasi_xattr_source_close(void *ctx, struct xsrc *x) { (void)ctx; (void)x; }
static ssize_t wasi_xattr_list(void *ctx, const struct xsrc *x, char *buf, size_t n) {
    (void)ctx; (void)x; (void)buf; (void)n;
    return 0;   /* no attributes */
}
static ssize_t wasi_xattr_get(void *ctx, const struct xsrc *x, const char *name, void *buf, size_t n) {
    (void)ctx; (void)x; (void)name; (void)buf; (void)n;
    errno = ENOTSUP;
    return -1;
}
const uint64_t belay_iflags_locking = 0x10 | 0x20;   /* Linux's FS_IMMUTABLE_FL | FS_APPEND_FL */
static int wasi_inode_flags(void *ctx, int fd, const struct stat *st, uint64_t *out) {
    (void)ctx; (void)fd; (void)st; (void)out;
    return -1;
}
static int wasi_mount_id(void *ctx, int dfd, const char *name, uint64_t *id) {
    (void)ctx; (void)dfd; (void)name; (void)id;
    return -1;
}
static char *wasi_mountinfo(void *ctx) { (void)ctx; return NULL; }
static bool wasi_is_overlay(void *ctx, int root_fd) { (void)ctx; (void)root_fd; return false; }
static int wasi_writer_present(void *ctx, int fd) { (void)ctx; (void)fd; return -1; }
static void wasi_probe_noop(void *ctx) { (void)ctx; }
static int wasi_clock(void *ctx, struct timespec *ts) {
    (void)ctx;
    return clock_gettime(CLOCK_REALTIME, ts);
}
static FILE *wasi_tmpfile_in(void *ctx, const char *dir, const char *tmpl) {
    (void)ctx; (void)dir;
    return posix_tmpfile_named(tmpl);
}
/* No dup in WASI preview 1: reopen the directory instead. */
static void *wasi_dir_open(void *ctx, int dfd) {
    (void)ctx;
    const int d = openat(dfd, ".", O_RDONLY | O_DIRECTORY);
    if (d == -1) return NULL;
    DIR *dir = fdopendir(d);
    if (dir == NULL) { const int err = errno; close(d); errno = err; }
    return dir;
}

/*
 *  WA-H4: belay does not rely on the host's no-follow flag. node:wasi (Node
 *  v24.22.3) follows a link at the last component of path_open whatever the
 *  lookup flags, so O_NOFOLLOW alone would let a link be followed where a
 *  native build refuses it (ELOOP). Every open and openat of the build is
 *  linked to these (make wasm: -Wl,--wrap=open, -Wl,--wrap=openat); one with
 *  O_NOFOLLOW is made so: the path lstat'ed, a link refused before anything
 *  is opened (an O_TRUNC never reaches what it names); then opened; then the
 *  descriptor must be the inode lstat finds at the path now, else ELOOP.
 */
int __real_open(const char *path, int flags, ...);
int __real_openat(int dfd, const char *path, int flags, ...);

static int nofollow_lstat(int dfd, const char *path, struct stat *st) {
    return dfd == AT_FDCWD ? lstat(path, st) : fstatat(dfd, path, st, AT_SYMLINK_NOFOLLOW);
}

static int nofollow_open(int dfd, const char *path, int flags, mode_t mode) {
    struct stat ls, os;
    if (nofollow_lstat(dfd, path, &ls) == 0 && S_ISLNK(ls.st_mode)) {
        errno = ELOOP;
        return -1;
    }
    const int fd = dfd == AT_FDCWD ? __real_open(path, flags, mode) : __real_openat(dfd, path, flags, mode);
    if (fd == -1) return -1;
    if (nofollow_lstat(dfd, path, &ls) == -1 || S_ISLNK(ls.st_mode) || fstat(fd, &os) == -1 ||
        os.st_dev != ls.st_dev || os.st_ino != ls.st_ino) {
        close(fd);
        errno = ELOOP;
        return -1;
    }
    return fd;
}

static mode_t mode_of(int flags, va_list ap) { return (flags & O_CREAT) ? (mode_t)va_arg(ap, int) : 0; }

int __wrap_open(const char *path, int flags, ...) {
    va_list ap;
    va_start(ap, flags);
    const mode_t mode = mode_of(flags, ap);
    va_end(ap);
    return (flags & O_NOFOLLOW) ? nofollow_open(AT_FDCWD, path, flags, mode) : __real_open(path, flags, mode);
}

int __wrap_openat(int dfd, const char *path, int flags, ...) {
    va_list ap;
    va_start(ap, flags);
    const mode_t mode = mode_of(flags, ap);
    va_end(ap);
    return (flags & O_NOFOLLOW) ? nofollow_open(dfd, path, flags, mode) : __real_openat(dfd, path, flags, mode);
}

static const struct fsops wasi_ops = {
    .ctx = NULL,
    .stat_mount = wasi_stat_mount,
    .fstatat = posix_fstatat,
    .fstat = posix_fstat,
    .openat = posix_openat,
    .readlinkat = posix_readlinkat,
    .read = posix_read,
    .dir_open = wasi_dir_open,
    .dir_next = posix_dir_next,
    .dir_close = posix_dir_close,
    .xattr_source_open = wasi_xattr_source_open,
    .xattr_source_close = wasi_xattr_source_close,
    .xattr_list = wasi_xattr_list,
    .xattr_get = wasi_xattr_get,
    .inode_flags = wasi_inode_flags,
    .is_overlay = wasi_is_overlay,
    .mount_id = wasi_mount_id,
    .mountinfo = wasi_mountinfo,
    .writer_present = wasi_writer_present,
    .probe_begin = wasi_probe_noop,
    .probe_end = wasi_probe_noop,
    .clock = wasi_clock,
    .tmpfile_in = wasi_tmpfile_in,
    .fsync = posix_fsync,
    .barrier = posix_fsync,
};

const struct fsops *fsops_default(void) { return &wasi_ops; }
