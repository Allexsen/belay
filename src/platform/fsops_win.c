/*
 *  Platform adapter, Windows (test/expect/platform-windows.md). The calls
 *  are POSIX's, over NT (win/). Like WASI's: no inode flags and no extended
 *  attributes, for every type: "none here", never "could not read" (WN-R2).
 *  A mount point is a link to belay (WN-L2), so none is ever entered.
 */
#include "fsops_posix.h"

#include <errno.h>
#include <fcntl.h>
#include <unistd.h>

static int win_stat_mount(void *ctx, int dfd, const char *name, struct stat *st, bool *mount_root, bool *mount_known) {
    (void)ctx; (void)dfd; (void)name; (void)st;
    *mount_root = *mount_known = false;
    errno = ENOSYS;
    return -1;
}
static int win_xattr_source_open(void *ctx, int pfd, const char *name, const struct stat *st, struct xsrc *x) {
    (void)ctx; (void)pfd; (void)name; (void)st;
    x->fd = -1;
    x->path = NULL;
    x->own = -1;
    return 0;
}
static void win_xattr_source_close(void *ctx, struct xsrc *x) { (void)ctx; (void)x; }
static ssize_t win_xattr_list(void *ctx, const struct xsrc *x, char *buf, size_t n) { (void)ctx; (void)x; (void)buf; (void)n; return 0; }
static ssize_t win_xattr_get(void *ctx, const struct xsrc *x, const char *name, void *buf, size_t n) {
    (void)ctx; (void)x; (void)name; (void)buf; (void)n;
    errno = ENOTSUP;
    return -1;
}
const uint64_t belay_iflags_locking = 0x10 | 0x20;      /* Linux's FS_IMMUTABLE_FL | FS_APPEND_FL */
static int win_inode_flags(void *ctx, int fd, const struct stat *st, uint64_t *out) { (void)ctx; (void)fd; (void)st; (void)out; return -1; }
static int win_mount_id(void *ctx, int dfd, const char *name, uint64_t *id) { (void)ctx; (void)dfd; (void)name; (void)id; return -1; }
static char *win_mountinfo(void *ctx) { (void)ctx; return NULL; }
static bool win_is_overlay(void *ctx, int root_fd) { (void)ctx; (void)root_fd; return false; }
static int win_writer_present(void *ctx, int fd) { (void)ctx; (void)fd; return -1; }
static void win_probe_noop(void *ctx) { (void)ctx; }
static int win_clock(void *ctx, struct timespec *ts) { (void)ctx; return clock_gettime(CLOCK_REALTIME, ts); }
static int win_barrier(void *ctx, int fd) { (void)ctx; return fcntl(fd, F_BARRIERFSYNC); }
static FILE *win_tmpfile_in(void *ctx, const char *dir, const char *tmpl) { (void)ctx; (void)dir; return posix_tmpfile_named(tmpl); }

static const struct fsops win_ops = {
    .ctx = NULL,
    .stat_mount = win_stat_mount,
    .fstatat = posix_fstatat,
    .fstat = posix_fstat,
    .openat = posix_openat,
    .readlinkat = posix_readlinkat,
    .read = posix_read,
    .dir_open = posix_dir_open,
    .dir_next = posix_dir_next,
    .dir_close = posix_dir_close,
    .xattr_source_open = win_xattr_source_open,
    .xattr_source_close = win_xattr_source_close,
    .xattr_list = win_xattr_list,
    .xattr_get = win_xattr_get,
    .inode_flags = win_inode_flags,
    .is_overlay = win_is_overlay,
    .mount_id = win_mount_id,
    .mountinfo = win_mountinfo,
    .writer_present = win_writer_present,
    .probe_begin = win_probe_noop,
    .probe_end = win_probe_noop,
    .clock = win_clock,
    .tmpfile_in = win_tmpfile_in,
    .fsync = posix_fsync,
    .barrier = win_barrier,          /* one a capture, as on macOS (WN-D1) */
};

const struct fsops *fsops_default(void) { return &win_ops; }
