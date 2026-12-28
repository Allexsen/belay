/*
 *  Filesystem scenarios (gap b, 2026-10-26). Each race fires at an exact
 *  point through a decorated platform adapter, as in test/test_races.c.
 *
 *  The class that produced every HIGH review finding -- a change during the
 *  walk that the manifest does not show -- was fixed for NFS, SMB, FUSE and
 *  coarse-timestamp filesystems without ever running on one. CI mounts
 *  loopback btrfs and FAT images and a loopback NFS export and runs this
 *  driver on each:
 *
 *    fs_scenarios <dir-on-target-fs> [--coarse] [--subvol NAME]
 *
 *  --coarse: the filesystem's timestamps are coarser than the time between a
 *            fixture's creation and the change (FAT: 2 s). The "fresh"
 *            variants of a same-size rewrite then hit known issue R4-F1
 *            (equality cannot see a change in the same timestamp slot) and
 *            are expected to escape. A move into a listed directory is caught
 *            whatever the timestamps: the end-of-walk re-list compares names.
 *            That is XFAIL only when the capture itself worked -- written,
 *            read back, the change made -- and nothing was flagged; a failed
 *            capture is FAIL, and so is XPASS (the escape did not happen, so
 *            the expectation is stale). Each fresh fixture starts at the
 *            beginning of a 2 s slot, so the escape happens every run.
 *  --subvol: NAME is a btrfs subvolume created inside <dir> by the caller; it
 *            must be walked into, not recorded as a mount (review round 3, F4).
 *
 *  Exit status: 0 when every scenario met its expectation.
 */
#define _GNU_SOURCE
#include "belay/manifest.h"
#include "belay/error.h"
#include "capture/capture.h"

#include <errno.h>
#include <fcntl.h>
#ifdef __linux__
#include <linux/fs.h>
#include <sys/ioctl.h>
#include <sys/xattr.h>
#endif
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static char g_dir[512], g_scope[700], g_m[700];
static enum { NONE, MOVE_INTO_LISTED, CHANGE_AFTER_READ } g_arm;
static bool g_append, g_fired;
static int g_fail;

/* ---- interposition: a decorated platform adapter ---- */

static const struct fsops *g_real;
static struct fsops g_ops;

static void *g_root;
static char g_walked[8];
static const char *t_dir_next(void *ctx, void *d) {
    (void)ctx;
    const char *e = g_real->dir_next(g_real->ctx, d);
    if (g_root == NULL) g_root = d;
    /* When the root listing returns the second of A/B, move its file into the
     * first, which is fully walked by now. */
    if (g_arm == MOVE_INTO_LISTED && !g_fired && e != NULL && d == g_root &&
        (strcmp(e, "A") == 0 || strcmp(e, "B") == 0)) {
        if (g_walked[0] == '\0') {
            snprintf(g_walked, sizeof g_walked, "%.7s", e);
        } else {
            char from[1600], to[1600];
            snprintf(from, sizeof from, "%s/%s/m_%s", g_scope, e, e);
            snprintf(to, sizeof to, "%s/%s/m_%s", g_scope, g_walked, e);
            if (rename(from, to) == 0) g_fired = true;
        }
    }
    return e;
}

static char g_first[256];
static int t_openat(void *ctx, int fd, const char *name, int flags) {
    (void)ctx;
    /* On the second regular file opened, change the first one. */
    if (g_arm == CHANGE_AFTER_READ && !g_fired && !(flags & O_DIRECTORY) &&
        (flags & O_ACCMODE) == O_RDONLY) {
        if (g_first[0] == '\0') {
            snprintf(g_first, sizeof g_first, "%s", name);
        } else {
            char p[1600];
            snprintf(p, sizeof p, "%s/%s", g_scope, g_first);
            const int w = openat(AT_FDCWD, p, O_WRONLY | (g_append ? O_APPEND : 0), 0);
            if (w >= 0) {
                if (write(w, "Z", 1) == 1) g_fired = true;   /* same size unless appending */
                close(w);
            }
        }
    }
    return g_real->openat(g_real->ctx, fd, name, flags);
}

/* ---- helpers ---- */

static void fresh_scope(const char *name) {
    snprintf(g_scope, sizeof g_scope, "%s/%s", g_dir, name);
    char cmd[1600];
    snprintf(cmd, sizeof cmd, "rm -rf '%s'", g_scope);
    if (system(cmd) != 0) { /* best effort */ }
    mkdir(g_scope, 0755);
}

static void put(const char *rel, const char *content) {
    char p[1600];
    snprintf(p, sizeof p, "%s/%s", g_scope, rel);
    FILE *f = fopen(p, "wb");
    if (f) { fputs(content, f); fclose(f); }
}

static void sub(const char *rel) {
    char p[1600];
    snprintf(p, sizeof p, "%s/%s", g_scope, rel);
    mkdir(p, 0755);
}

static struct belay_manifest_stats g_st;
static int noop(const struct belay_entry *e, void *c) { (void)e; (void)c; return 0; }
static bool check(void) {
    struct belay_manifest_opts o = {
        .hash_max_bytes = BELAY_HASH_MAX_BYTES_DEFAULT,
        .store_max_bytes = BELAY_STORE_MAX_BYTES_DEFAULT,
    };
    g_root = NULL;
    const int rc = capture_write(&g_ops, g_m, g_scope, &o, &g_st);
    g_arm = NONE;
    if (rc != 0) { printf("    write failed: %s\n", belay_err_msg()); belay_err_clear(); return false; }
    if (belay_manifest_read(g_m, noop, NULL) != 0) {           /* must read back */
        printf("    reader rejected the manifest: %s\n", belay_err_msg());
        belay_err_clear();
        return false;
    }
    return true;
}

static bool flagged(void) {
    return g_st.vanished || g_st.unreadable || g_st.unstable || g_st.raced;
}

/* PASS / FAIL, and XFAIL / XPASS for an expected escape. `ran`: the capture
 * was written and read back and the hook fired; `caught`: the change was
 * flagged. Only "ran, not caught" is an XFAIL (audit 2026-10, adversarial L3:
 * a write failure or a reader rejection used to print XFAIL and pass). */
static void verdict(const char *name, bool ran, bool caught, bool expect_escape) {
    const char *v;
    bool failed;
    if (!ran) {
        v = "FAIL ";
        failed = true;
    } else if (expect_escape) {
        v = caught ? "XPASS" : "XFAIL";
        failed = caught;
    } else {
        v = caught ? "PASS " : "FAIL ";
        failed = !caught;
    }
    printf("  %s %s  (unstable %zu, raced %zu, vanished %zu)%s\n", v, name, g_st.unstable,
           g_st.raced, g_st.vanished,
           ran && expect_escape && !caught ? "  known issue R4-F1"
           : ran && expect_escape ? "  expected escape did not happen: update R4-F1" : "");
    if (failed) g_fail++;
}

/* Waits until just past the start of a 2-second slot (FAT keeps mtime to 2 s),
 * so a fresh fixture and the change made during its walk share one slot. */
static void align_to_slot(void) {
    struct timespec now;
    clock_gettime(CLOCK_REALTIME, &now);
    const long long into = (long long)(now.tv_sec % 2) * 1000000000LL + now.tv_nsec;
    const long long wait = 2000000000LL - into + 20000000LL;
    const struct timespec w = { (time_t)(wait / 1000000000LL), (long)(wait % 1000000000LL) };
    nanosleep(&w, NULL);
}

/* ---- scenarios ---- */

static void s_clean(void) {
    fresh_scope("clean");
    sub("A"); sub("B");
    put("A/x", "one"); put("B/y", "two");
    sleep(3);                       /* older than any coarse timestamp slot */
    const bool a = check() && !flagged();
    const bool b = check() && !flagged();
    verdict("clean tree, checked twice: no flags", true, a && b, false);
}

static void s_move(bool aged, bool coarse) {
    fresh_scope(aged ? "move_aged" : "move_fresh");
    if (coarse && !aged) align_to_slot();
    sub("A"); sub("B");
    put("A/m_A", ""); put("B/m_B", "");
    if (aged) sleep(3);
    g_arm = MOVE_INTO_LISTED; g_fired = false; g_walked[0] = '\0';
    const bool ran = check() && g_fired;
    (void)coarse;      /* caught on any filesystem: the re-list needs no timestamp */
    verdict(aged ? "move into a listed directory (aged fixture)"
                 : "move into a listed directory (fresh fixture)", ran, ran && flagged(), false);
}

static void s_change(bool append, bool aged, bool coarse) {
    fresh_scope(append ? (aged ? "append_aged" : "append_fresh")
                       : (aged ? "rewrite_aged" : "rewrite_fresh"));
    if (coarse && !aged) align_to_slot();
    put("f1", "one"); put("f2", "two");
    if (aged) sleep(3);
    g_arm = CHANGE_AFTER_READ; g_append = append; g_fired = false; g_first[0] = '\0';
    const bool ran = check() && g_fired;
    char name[128];
    snprintf(name, sizeof name, "file %s after it was read (%s fixture)",
             append ? "appended to" : "rewritten, same size", aged ? "aged" : "fresh");
    /* A size change is seen at any granularity; a same-size rewrite in the
     * same timestamp slot is not. */
    verdict(name, ran, ran && g_st.raced >= 1, coarse && !aged && !append);
}

static int g_sub_found, g_sub_child, g_sub_mount;
static int find_sub(const struct belay_entry *e, void *ctx) {
    const char *n = ctx;
    const size_t l = strlen(n);
    if (e->path_len == l && memcmp(e->path, n, l) == 0) { g_sub_found = 1; g_sub_mount = e->is_mount; }
    if (e->path_len > l && memcmp(e->path, n, l) == 0 && e->path[l] == '/') g_sub_child = 1;
    return 0;
}

static void s_subvol(const char *name) {
    snprintf(g_scope, sizeof g_scope, "%s", g_dir);
    char p[1600];
    snprintf(p, sizeof p, "%s/%s/inside", g_dir, name);
    FILE *f = fopen(p, "wb");
    if (f) { fputs("in a subvolume", f); fclose(f); }
    g_sub_found = g_sub_child = g_sub_mount = 0;
    bool ok = check() && belay_manifest_read(g_m, find_sub, (void *)name) == 0;
    verdict("btrfs subvolume is walked, not a mount", true,
            ok && g_sub_found && g_sub_child && !g_sub_mount, false);
}

/* ---- what a stat tells (quiet-step.md QS-3, edit-step.md ES-4) ---- */

/* A file whose stat is as recorded is not opened: whatever is done to one, to
 * its content, its mode, its attributes or its inode flags, must move its
 * stat, its ctime when nothing else. */
static const char *const TELLS[] = { "same-size rewrite, mtime put back", "same-size rewrite through a mapping", "chmod",
                                     "an attribute set", "an attribute removed", "an inode flag" };
static int touch_it(int k, const char *p, int fd, const struct timespec t[2]) {
    switch (k) {
    case 0: return pwrite(fd, "X", 1, 0) == 1 && futimens(fd, t) == 0 ? 0 : -1;
    case 1: {
        char *m = mmap(NULL, 1, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        if (m == MAP_FAILED) return -1;
        m[0] = 'Y';
        const int rc = msync(m, 1, MS_SYNC);
        munmap(m, 1);
        return rc == 0 ? futimens(fd, t) : -1;
    }
    case 2: return chmod(p, 0600);
#ifdef __linux__
    case 3: return setxattr(p, "user.belay", "1", 1, 0);
    case 4: return removexattr(p, "user.belay");
    case 5: {
        int f = 0;
        if (ioctl(fd, FS_IOC_GETFLAGS, &f) == -1) return -1;
        f ^= FS_NODUMP_FL;
        return ioctl(fd, FS_IOC_SETFLAGS, &f);
    }
#endif
    default: return -1;
    }
}

static void s_stat_tells(bool coarse) {
    fresh_scope("tells");
    put("f", "one");
    char p[1600];
    snprintf(p, sizeof p, "%s/f", g_scope);
    for (int k = 0; k < (int)(sizeof TELLS / sizeof TELLS[0]); k++) {
        if (coarse) sleep(3);
        else usleep(30000);                             /* past a tick of the kernel's clock */
        struct stat a, b;
        const int fd = open(p, O_RDWR);
        if (fd == -1 || fstat(fd, &a) == -1) { verdict(TELLS[k], false, false, false); if (fd != -1) close(fd); continue; }
        const struct timespec t[2] = { a.st_atim, a.st_mtim };
        errno = 0;
        const int rc = touch_it(k, p, fd, t), err = errno;
        fsync(fd);
        close(fd);
        if (rc == -1) { printf("  n/a   %s: %s\n", TELLS[k], strerror(err)); continue; }
        const bool ran = lstat(p, &b) == 0;
        if (k == 2 && a.st_mode == b.st_mode) { printf("  n/a   %s: this filesystem keeps no mode\n", TELLS[k]); continue; }
        const bool told = a.st_ctim.tv_sec != b.st_ctim.tv_sec || a.st_ctim.tv_nsec != b.st_ctim.tv_nsec ||
                          a.st_mtim.tv_sec != b.st_mtim.tv_sec || a.st_mtim.tv_nsec != b.st_mtim.tv_nsec;
        /* FAT keeps no ctime of its own: it is the mtime, and goes back with it. */
        if (coarse && !told) printf("  n/a   %s: this filesystem's ctime is its mtime\n", TELLS[k]);
        else verdict(TELLS[k], ran, told, false);
    }
}

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: fs_scenarios <dir> [--coarse] [--subvol NAME]\n"); return 2; }
    snprintf(g_dir, sizeof g_dir, "%s", argv[1]);
    g_real = fsops_default();
    g_ops = *g_real;
    g_ops.dir_next = t_dir_next;
    g_ops.openat = t_openat;
    bool coarse = false;
    const char *subvol = NULL;
    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--coarse") == 0) coarse = true;
        else if (strcmp(argv[i], "--subvol") == 0 && i + 1 < argc) subvol = argv[++i];
    }
    snprintf(g_m, sizeof g_m, "/tmp/belay_fs_%d.ndjson", (int)getpid());
    printf("fs_scenarios on %s%s\n", g_dir, coarse ? " (coarse timestamps)" : "");

    s_clean();
    s_move(true, coarse);
    s_move(false, coarse);
    s_change(true, true, coarse);
    s_change(true, false, coarse);
    s_change(false, true, coarse);
    s_change(false, false, coarse);
    if (subvol != NULL) s_subvol(subvol);
    s_stat_tells(coarse);

    unlink(g_m);
    printf("%s: %d unexpected failure(s)\n", g_fail ? "FAILED" : "ok", g_fail);
    return g_fail ? 1 : 0;
}
