/*
 *  The state's rules of a WASI build (test/expect/platform-wasi.md): no host
 *  without a file clock (WA-H3), chunk state only (WA-S8), at most
 *  BELAY_WASI_MAX_ENTRIES entries a capture, a fresh state left as it was
 *  when refused (WA-S6).
 */
#define _POSIX_C_SOURCE 200809L
#include "belay_wasi.h"
#include "cli/state.h"

#include "belay/error.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

int belay_wasi_host_times(const char *scope) {
    struct stat st;
    if (stat(scope, &st) == -1) return 0;               /* said by whoever opens it next */
    if (st.st_ctim.tv_sec == 0 && st.st_ctim.tv_nsec == 0) {
        belay_err_set(BELAY_ERR_INVALID, 0, "the WASI host reports no file times");
        return -1;
    }
    return 0;
}

#define FRESH_MAX 8
static char fresh_key[PATH_MAX], fresh_dir[FRESH_MAX][PATH_MAX];
static int n_fresh = -1;                                 /* -1: nothing to undo */

void belay_wasi_note_fresh(const char *root, const char *key) {
    struct stat st;
    n_fresh = -1;
    if (snprintf(fresh_key, sizeof fresh_key, "%s/scopes/%s", root, key) >= (int)sizeof fresh_key ||
        lstat(fresh_key, &st) == 0)
        return;                                          /* not a fresh state */
    n_fresh = 0;
    snprintf(fresh_dir[0], sizeof fresh_dir[0], "%s/scopes", root);
    if (lstat(fresh_dir[0], &st) == -1) n_fresh++;
    char p[PATH_MAX];
    snprintf(p, sizeof p, "%s", root);
    while (n_fresh < FRESH_MAX && p[0] != '\0' && lstat(p, &st) == -1) {   /* mkdir_p's, deepest first */
        snprintf(fresh_dir[n_fresh++], sizeof fresh_dir[0], "%s", p);
        char *slash = strrchr(p, '/');
        if (slash == NULL || slash == p) break;
        *slash = '\0';
    }
}

void belay_wasi_undo_fresh(void) {
    if (n_fresh < 0) return;
    char p[PATH_MAX + 16];
    static const char *const FILES[] = { "lock", "scope" };
    for (int i = 0; i < 2; i++) {
        snprintf(p, sizeof p, "%s/%s", fresh_key, FILES[i]);
        unlink(p);
    }
    snprintf(p, sizeof p, "%s/checkpoints", fresh_key);
    rmdir(p);
    rmdir(fresh_key);
    for (int i = 0; i < n_fresh; i++) rmdir(fresh_dir[i]);   /* each only if this command made it */
    n_fresh = -1;
}

int belay_wasi_chunk_state_only(int cp_fd) {
    const int d = openat(cp_fd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);     /* no dup() in preview 1 */
    DIR *dir = d == -1 ? NULL : fdopendir(d);
    if (dir == NULL) {
        belay_err_set(BELAY_ERR_IO, errno, "cannot list the checkpoints");
        if (d != -1) close(d);
        return -1;
    }
    int rc = 0;
    for (struct dirent *de; rc == 0 && (de = readdir(dir)) != NULL;) {
        if (de->d_name[0] == '.' || strspn(de->d_name, "0123456789") != strlen(de->d_name)) continue;
        static const char *const LEGACY[] = { "manifest.ndjson", "manifest.delta" };
        for (int i = 0; i < 2 && rc == 0; i++) {
            char p[64];
            struct stat st;
            snprintf(p, sizeof p, "%.32s/%s", de->d_name, LEGACY[i]);
            if (fstatat(cp_fd, p, &st, AT_SYMLINK_NOFOLLOW) == 0) {
                belay_err_set(BELAY_ERR_INVALID, 0, "a WASI build reads chunk state only: checkpoint %s is stored %s",
                              de->d_name, i == 0 ? "whole" : "as a delta");
                rc = -1;
            }
        }
    }
    closedir(dir);
    return rc;
}

struct count {
    const struct state *st;
    const struct excludes *x;
    uint64_t root_dev;
    size_t n;
    char rel[PATH_MAX];
};

static bool excluded(const struct count *c, size_t len) {
    for (size_t i = 0; i < c->x->n; i++)
        if (strlen(c->x->path[i]) == len && memcmp(c->x->path[i], c->rel, len) == 0) return true;
    return false;
}

/* The entries below the directory `dfd` (rel, `len` bytes), its own counted
 * already. -1 past the cap. */
static int count_below(struct count *c, int dfd, size_t len) {
    const int d = openat(dfd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    DIR *dir = d == -1 ? NULL : fdopendir(d);
    if (dir == NULL) {                                   /* unreadable: the walk records it so */
        if (d != -1) close(d);
        return 0;
    }
    int rc = 0;
    for (struct dirent *de; rc == 0 && (de = readdir(dir)) != NULL;) {
        const char *name = de->d_name;
        if (!strcmp(name, ".") || !strcmp(name, "..")) continue;
        const size_t nl = strlen(name), at = len ? len + 1 : 0;
        if (at + nl >= sizeof c->rel) continue;          /* the walk refuses it */
        if (len) c->rel[len] = '/';
        memcpy(c->rel + at, name, nl + 1);
        struct stat st;
        if (fstatat(dfd, name, &st, AT_SYMLINK_NOFOLLOW) == -1) continue;
        if (S_ISDIR(st.st_mode) && (uint64_t)st.st_dev == c->st->root_dev && (uint64_t)st.st_ino == c->st->root_ino)
            continue;                                    /* the state directory */
        if (excluded(c, at + nl)) continue;
        if (++c->n > BELAY_WASI_MAX_ENTRIES) {
            rc = -1;
            break;
        }
        if (!S_ISDIR(st.st_mode) || (uint64_t)st.st_dev != c->root_dev) continue;   /* a mount: not entered */
        const int sub = openat(dfd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (sub == -1) continue;
        rc = count_below(c, sub, at + nl);
        close(sub);
    }
    closedir(dir);
    c->rel[len] = '\0';
    return rc;
}

int belay_wasi_entry_cap(const struct state *st) {
    struct excludes *x = malloc(sizeof *x);
    if (x == NULL) {
        belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
        return -1;
    }
    if (state_excludes_read(st, x) == -1) {
        free(x);
        return -1;
    }
    struct count *c = calloc(1, sizeof *c);
    const int fd = c == NULL ? -1 : open(st->scope.path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    struct stat rs;
    int rc = 0;
    if (fd != -1 && fstat(fd, &rs) == 0) {               /* else the capture says why */
        c->st = st;
        c->x = x;
        c->root_dev = (uint64_t)rs.st_dev;
        c->n = 1;                                        /* the root */
        if (count_below(c, fd, 0) == -1) {
            belay_err_set(BELAY_ERR_INVALID, 0, "a WASI build captures at most %d entries", BELAY_WASI_MAX_ENTRIES);
            rc = -1;
        }
    }
    if (fd != -1) close(fd);
    free(c);
    free(x);
    return rc;
}
