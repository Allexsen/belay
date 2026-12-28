#define _GNU_SOURCE
#include "delta.h"
#include "chunk_file.h"
#include "state.h"
#include "docker.h"

#include "util/jsonr.h"
#include "receipt.h"
#include "../utils.h"

#include "belay/error.h"
#include "belay/hash.h"
#include "belay/json.h"
#include "belay/manifest.h"
#include "belay/runtime.h"
#include "keepgit.h"
#include "watch/readwatch.h"
#include "capture/capture.h"
#include "capture/settled.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#ifdef __wasi__
#include <wasi/libc-find-relpath.h>
#include "belay_wasi.h"
#endif

/* Every path here is built from the state root, which state_root() refuses
 * within 128 bytes of PATH_MAX; GCC cannot see that bound through the
 * struct, so its truncation warning is noise in this file only. */
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic ignored "-Wformat-truncation"
#endif

/* Ancestors need only search permission (review 2026-10-31, Phase 5, 13). */
#if defined(O_PATH)
#define DIR_WALK O_PATH
#elif defined(O_SEARCH)
#define DIR_WALK O_SEARCH
#else
#define DIR_WALK O_RDONLY
#endif

void (*scope_resolve_hook)(const char *resolved) = NULL;
void (*state_capture_hook)(const char *scope) = NULL;
uint64_t state_keep_total = BELAY_KEEP_TOTAL_DEFAULT;
bool state_no_stand;
const struct fsops *state_fsops;

int scope_resolve(const char *arg, struct scope *out) {
    memset(out, 0, sizeof *out);                    /* the walker's: no container */
    if (arg == NULL || arg[0] == '\0') {
        belay_err_set(BELAY_ERR_INVALID, 0, "the scope is empty");
        return -1;
    }
    /* realpath() once (§5.1.1): "..", ".", "//" and symlinks resolved
     * against the real filesystem, never lexically. */
    char *real = realpath(arg, NULL);
    if (real == NULL) {
        const int e = errno;          /* missing, not a directory, unreadable, too long, a loop */
        belay_err_set(e == ENOENT || e == ENOTDIR || e == EACCES || e == ENAMETOOLONG || e == ELOOP
                          ? BELAY_ERR_INVALID : BELAY_ERR_IO, e, "cannot resolve the scope %s", arg);
        return -1;
    }
#ifdef __wasi__
    /* WA-S1: the preopened directory that holds it, the longest that is a
     * prefix; none, and the scope is outside what the host gave. */
    const char *pre_name = NULL, *pre_rel = NULL;
    const int pre_fd = __wasilibc_find_abspath(real, &pre_name, &pre_rel);
    if (pre_fd == -1) {
        belay_err_set(BELAY_ERR_INVALID, ENOENT, "cannot resolve the scope %s", arg);
        free(real);
        return -1;
    }
#endif
    if (strlen(real) >= sizeof out->path) {
        belay_err_set(BELAY_ERR_RANGE, 0, "the scope's path is too long");
        free(real);
        return -1;
    }
    struct stat st;
    if (stat(real, &st) == -1 || !S_ISDIR(st.st_mode)) {
        belay_err_set(BELAY_ERR_INVALID, 0, "the scope %s is not a directory", real);
        free(real);
        return -1;
    }
    if (scope_resolve_hook != NULL) scope_resolve_hook(real);

    /* The resolved path, one component at a time, never following a link:
     * anything swapped in since realpath() is refused. */
#ifdef __wasi__
    /* WASI has no "/" to walk from: from the preopened directory, then the
     * same way (WA-S1). */
    int fd = openat(pre_fd, ".", DIR_WALK | O_DIRECTORY | O_CLOEXEC);
    char *save = NULL, *copy = strdup(strcmp(pre_rel, ".") == 0 ? "" : pre_rel);
#else
    int fd = open("/", DIR_WALK | O_DIRECTORY | O_CLOEXEC);
    char *save = NULL, *copy = strdup(real);
#endif
    if (fd == -1 || copy == NULL) {
        belay_err_set(BELAY_ERR_IO, errno, "cannot open /");
        if (fd != -1) close(fd);
        free(copy);
        free(real);
        return -1;
    }
    for (char *c = strtok_r(copy, "/", &save); c != NULL; c = strtok_r(NULL, "/", &save)) {
        const int next = openat(fd, c, DIR_WALK | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        const int e = errno;
        close(fd);
        if (next == -1) {
            if (e == ELOOP || e == ENOTDIR || e == ENOENT)
                belay_err_set(BELAY_ERR_INVALID, e, "the scope %s changed during resolution", real);
            else
                belay_err_set(e == EACCES ? BELAY_ERR_INVALID : BELAY_ERR_IO, e, "cannot open the scope %s", real);
            free(copy);
            free(real);
            return -1;
        }
        fd = next;
    }
    free(copy);
    if (fstat(fd, &st) == -1) {
        belay_err_set(BELAY_ERR_IO, errno, "cannot stat the scope %s", real);
        close(fd);
        free(real);
        return -1;
    }
    close(fd);
    snprintf(out->path, sizeof out->path, "%s", real);
    out->dev = (uint64_t)st.st_dev;
    out->ino = (uint64_t)st.st_ino;
    free(real);
    return 0;
}

/* ---- the state directory ---- */

const char *state_root_override;
long state_lock_wait_ms = -1;
bool state_lock_timed_out = false;

static int state_root(char *buf, size_t cap) {
    const char *d = state_root_override != NULL ? state_root_override : getenv("BELAY_STATE_DIR");
    int n;
    if (d != NULL && d[0] != '\0' && d[0] != '/') {
        belay_err_set(BELAY_ERR_INVALID, 0, "BELAY_STATE_DIR must be an absolute path");
        return -1;
    }
    if (d != NULL && d[0] != '\0') n = snprintf(buf, cap, "%s", d);
    else if ((d = getenv("XDG_STATE_HOME")) != NULL && d[0] == '/') n = snprintf(buf, cap, "%s/belay", d);
    else if ((d = getenv("HOME")) != NULL && d[0] == '/') n = snprintf(buf, cap, "%s/.local/state/belay", d);
    else {
        belay_err_set(BELAY_ERR_INVALID, 0, "no state directory: set HOME, XDG_STATE_HOME or BELAY_STATE_DIR");
        return -1;
    }
    if (n < 0 || (size_t)n >= cap - 128) {
        belay_err_set(BELAY_ERR_INVALID, 0, "the state directory's path is too long");
        return -1;
    }
    return 0;
}

bool state_root_unnamed(void) {
    char buf[PATH_MAX];
    if (state_root(buf, sizeof buf) == 0) return false;
    const char *d = state_root_override != NULL ? state_root_override : getenv("BELAY_STATE_DIR");
    belay_err_clear();
    return d == NULL || d[0] == '\0';           /* else: set, not absolute, or too long */
}

/* The directory `name` under `pfd`, made first when `create`; never through
 * a symlink. The fd, or -1: errno ENOENT when it is not there and not made,
 * else belay_err. */
static int dir_at(int pfd, const char *name, bool create, const char *shown) {
    if (create && mkdirat(pfd, name, 0700) == -1 && errno != EEXIST) {
        belay_err_set(BELAY_ERR_IO, errno, "cannot create %s", shown);
        return -1;
    }
    const int fd = openat(pfd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd == -1) {
        const int e = errno;
        if (e == ENOENT && !create) return -1;
        if (e == ELOOP || e == ENOTDIR)
            belay_err_set(BELAY_ERR_CORRUPT, e, "%s is not a directory belay made (a symlink?)", shown);
        else
            belay_err_set(BELAY_ERR_IO, e, "cannot open %s", shown);
        errno = e;
        return -1;
    }
    return fd;
}

/* A file under `dfd` read whole, at most `cap` - 1 bytes: a regular file
 * opened without following a symlink or waiting on a FIFO. Its length, or
 * -1 with belay_err (CORRUPT: not a regular file, larger than that); errno
 * ENOENT, with no belay_err, when it is not there. */
static ssize_t read_small(int dfd, const char *name, char *buf, size_t cap, const char *shown) {
    const int fd = openat(dfd, name, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (fd == -1) {
        const int e = errno;
        if (e == ENOENT) return -1;
        belay_err_set(e == ELOOP ? BELAY_ERR_CORRUPT : BELAY_ERR_IO, e, "cannot read %s", shown);
        errno = e;
        return -1;
    }
    struct stat fs;
    if (fstat(fd, &fs) == -1 || !S_ISREG(fs.st_mode) || (uint64_t)fs.st_size >= cap) {
        belay_err_set(BELAY_ERR_CORRUPT, 0, "%s is not a file belay wrote", shown);
        close(fd);
        errno = EINVAL;
        return -1;
    }
    size_t n = 0;
    for (;;) {
        const ssize_t k = read(fd, buf + n, cap - 1 - n);
        if (k == -1 && errno == EINTR) continue;
        if (k == -1) {
            belay_err_set(BELAY_ERR_IO, errno, "cannot read %s", shown);
            close(fd);
            return -1;
        }
        if (k == 0) break;
        n += (size_t)k;
        if (n == cap - 1) {
            char c;
            if (read(fd, &c, 1) == 1) {         /* it grew past the bound */
                belay_err_set(BELAY_ERR_CORRUPT, 0, "%s is not a file belay wrote", shown);
                close(fd);
                errno = EINVAL;
                return -1;
            }
            break;
        }
    }
    close(fd);
    buf[n] = '\0';
    return (ssize_t)n;
}

/* `name` under `dfd`, replaced whole by `len` bytes: a temporary made
 * O_EXCL|O_NOFOLLOW (any stale one, or anything planted there, unlinked
 * first, never followed), synced, renamed over it, the directory synced.
 * Called with the lock held. 0, or -1 with belay_err. */
static int write_whole(int dfd, const char *name, const char *data, size_t len, const char *shown) {
    char tmp[64];
    snprintf(tmp, sizeof tmp, "%s.tmp", name);
    if (unlinkat(dfd, tmp, 0) == -1 && errno != ENOENT) {
        belay_err_set(BELAY_ERR_IO, errno, "cannot write %s", shown);
        return -1;
    }
    const int fd = openat(dfd, tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd == -1) {
        belay_err_set(BELAY_ERR_IO, errno, "cannot write %s", shown);
        return -1;
    }
    size_t w = 0;
    while (w < len) {
        const ssize_t k = write(fd, data + w, len - w);
        if (k == -1 && errno == EINTR) continue;
        if (k <= 0) break;
        w += (size_t)k;
    }
    if (w != len || fsync(fd) != 0) {
        belay_err_set(BELAY_ERR_IO, errno, "cannot write %s", shown);
        close(fd);
        unlinkat(dfd, tmp, 0);
        return -1;
    }
    close(fd);
    if (renameat(dfd, tmp, dfd, name) == -1) {
        belay_err_set(BELAY_ERR_IO, errno, "cannot write %s", shown);
        unlinkat(dfd, tmp, 0);
        return -1;
    }
    if (fsync(dfd) != 0) { /* in place; only its durability is in doubt */ }
    return 0;
}

/* FM-1: the scope file's line (`len` bytes, its newline aside) names `path`:
 * the path alone (legacy), or the path and the marker of chunk manifests or
 * of packs (PK-11). */
static bool scope_file_names(const char *line, size_t len, const char *path) {
    static const char *const HEADS[] = { STATE_SCOPE_MARK_HEAD, STATE_SCOPE_PACK_HEAD };
    const size_t pl = strlen(path), tl = sizeof STATE_SCOPE_MARK_TAIL - 1;
    size_t hl = 0;
    if (len < pl || memcmp(line, path, pl) != 0) return false;
    if (len == pl) return true;
    for (size_t i = 0; i < 2 && hl == 0; i++)
        if (len - pl > strlen(HEADS[i]) && memcmp(line + pl, HEADS[i], strlen(HEADS[i])) == 0) hl = strlen(HEADS[i]);
    if (hl == 0 || len <= pl + hl + tl || memcmp(line + len - tl, STATE_SCOPE_MARK_TAIL, tl) != 0) return false;
    for (size_t i = pl + hl; i < len - tl; i++)            /* a version: no space, no parenthesis */
        if (line[i] == ' ' || line[i] == '(' || line[i] == ')' || (unsigned char)line[i] < 0x21) return false;
    return true;
}

/* Every directory above `real` (resolved) must be the user's or root's, and
 * writable by no one else unless sticky: whoever can rename one of them can
 * put another directory where the state root was checked to be (second
 * review 2026-10-31, D2). Group write is allowed for the user's own group.
 * 0, or -1 with belay_err INVALID. */
static int ancestors_safe(const char *real) {
#ifdef __wasi__
    (void)real;      /* no "/" and no owners in WASI: the host's sandbox is the boundary */
    return 0;
#endif
    char p[PATH_MAX];
    snprintf(p, sizeof p, "%s", real);
    for (char *slash = strrchr(p, '/'); slash != NULL; slash = strrchr(p, '/')) {
        if (slash == p) slash[1] = '\0';
        else *slash = '\0';
        struct stat a;
        if (lstat(p, &a) == -1) {
            belay_err_set(BELAY_ERR_INVALID, errno, "cannot check %s, above the state directory", p);
            return -1;
        }
        const bool sticky = (a.st_mode & S_ISVTX) != 0;
        if (a.st_uid != geteuid() && a.st_uid != 0) {
            belay_err_set(BELAY_ERR_INVALID, 0, "%s, above the state directory, belongs to uid %lu", p,
                          (unsigned long)a.st_uid);
            return -1;
        }
        if (!sticky && ((a.st_mode & 002) || ((a.st_mode & 020) && a.st_gid != getegid()))) {
            belay_err_set(BELAY_ERR_INVALID, 0, "%s, above the state directory, is writable by others (mode %04o)",
                          p, (unsigned)(a.st_mode & 07777));
            return -1;
        }
        if (strcmp(p, "/") == 0) break;
    }
    return 0;
}

/* Whether `path` is `dir` or below it, both resolved. */
static bool within(const char *path, const char *dir) {
    const size_t n = strlen(dir);
    if (n == 1 && dir[0] == '/') return true;
    return strncmp(path, dir, n) == 0 && (path[n] == '\0' || path[n] == '/');
}

const char *state_rel(const struct state *st) {
    if (st->scope.docker[0] != '\0') return NULL;  /* the state is on the host, the scope in a container */
    const size_t n = strlen(st->scope.path);
    if (strcmp(st->root, st->scope.path) == 0 || !within(st->root, st->scope.path)) return NULL;
    return st->root + (n == 1 ? 1 : n + 1);
}

int state_open(const struct scope *sc, bool create, struct state *st, FILE *note) {
    memset(st, 0, sizeof *st);
    st->dir_fd = st->cp_fd = st->lock_fd = -1;
    st->scope = *sc;
    st->note = note;
    chunk_file_init();              /* a root record is read through its source (state-chunks.md 4.2) */
    if (state_root(st->root, sizeof st->root) == -1) return -1;
    char hex[65];
    {
        struct belay_sha256 h;
        uint8_t d[32];
        belay_sha256_init(&h);
        if (sc->docker_id[0] != '\0') {              /* a container's scope: by its id and its path */
            belay_sha256_update(&h, "docker", 7);
            belay_sha256_update(&h, sc->docker_id, strlen(sc->docker_id) + 1);
        }
        belay_sha256_update(&h, sc->path, strlen(sc->path));
        belay_sha256_final(&h, d);
        belay_hex_encode(hex, d, sizeof d);
    }
    hex[16] = '\0';
    snprintf(st->dir, sizeof st->dir, "%s/scopes/%s", st->root, hex);   /* resolved below, once the root is */
    snprintf(st->store, sizeof st->store, "%s/store", st->dir);
#ifdef __wasi__
    if (create && belay_wasi_host_times(sc->path) == -1) return -1;       /* WA-H3: before anything is written */
    if (create) belay_wasi_note_fresh(st->root, hex);                     /* WA-S6: what is made below */
#endif
    if (create && mkdir_p(st->root, 0700) == -1) {
        belay_err_set(BELAY_ERR_IO, errno, "cannot create the state directory %s", st->root);
        return -1;
    }
    /* The root is named by the environment, so it is followed; everything
     * below it is opened from it. */
    const int rfd = open(st->root, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (rfd == -1) {
        if (errno == ENOENT && !create) return 0;              /* nothing recorded yet */
        belay_err_set(BELAY_ERR_IO, errno, "cannot open the state directory %s", st->root);
        return -1;
    }
    struct stat rs;
    if (fstat(rfd, &rs) == -1) {
        belay_err_set(BELAY_ERR_IO, errno, "cannot stat the state directory %s", st->root);
        close(rfd);
        return -1;
    }
    /* Another user's root, or one others can write, could hold links that
     * send belay's writes elsewhere: refused (review 2026-10-31, Phase 5, 1). */
    if (rs.st_uid != geteuid()) {
        belay_err_set(BELAY_ERR_INVALID, 0, "the state directory %s belongs to uid %lu, not to uid %lu",
                      st->root, (unsigned long)rs.st_uid, (unsigned long)geteuid());
        close(rfd);
        return -1;
    }
    if (rs.st_mode & 022) {
        belay_err_set(BELAY_ERR_INVALID, 0, "the state directory %s is writable by others (mode %04o)",
                      st->root, (unsigned)(rs.st_mode & 07777));
        close(rfd);
        return -1;
    }
    st->root_dev = (uint64_t)rs.st_dev;
    st->root_ino = (uint64_t)rs.st_ino;
    /* From here the root is its resolved path, its ancestors checked, and it
     * must still be the directory checked above: the manifest writer and
     * diff reach their files by path (second review 2026-10-31, D1, D2). */
    {
        char *rr = realpath(st->root, NULL);
        struct stat again;
        if (rr == NULL || strlen(rr) >= sizeof st->root - 128 || stat(rr, &again) == -1 ||
            again.st_dev != rs.st_dev || again.st_ino != rs.st_ino) {
            belay_err_set(BELAY_ERR_INVALID, 0, "the state directory %s changed while it was opened", st->root);
            free(rr);
            close(rfd);
            return -1;
        }
        snprintf(st->root, sizeof st->root, "%s", rr);
        free(rr);
    }
    if (ancestors_safe(st->root) == -1) {
        close(rfd);
        return -1;
    }
    snprintf(st->dir, sizeof st->dir, "%s/scopes/%s", st->root, hex);
    snprintf(st->store, sizeof st->store, "%s/store", st->dir);
    /* A scope that is the state directory, or inside it, would record
     * belay's own writes (review 2026-10-31, Phase 5, 9). */
    if (within(sc->path, st->root) || (sc->dev == st->root_dev && sc->ino == st->root_ino)) {
        belay_err_set(BELAY_ERR_INVALID, 0, "the scope %s is belay's state directory %s or inside it",
                      sc->path, st->root);
        close(rfd);
        return -1;
    }
    char shown[PATH_MAX + 96];
    snprintf(shown, sizeof shown, "%s/scopes", st->root);
    const int sfd = dir_at(rfd, "scopes", create, shown);
    close(rfd);
    if (sfd == -1) return errno == ENOENT && !create ? 0 : -1;
    st->dir_fd = dir_at(sfd, hex, create, st->dir);
    close(sfd);
    if (st->dir_fd == -1) return errno == ENOENT && !create ? 0 : -1;

    /* The lock first: nothing in the directory is written without it. */
    if (create) {
        snprintf(shown, sizeof shown, "%s/lock", st->dir);
        /* Made O_EXCL, else the one there opened: captures racing on a
         * first use each made it with a plain O_CREAT, and on macOS some of
         * those opens failed (CI, 2026-10-31: "cannot open .../lock"). */
        for (int tries = 0; tries < 8; tries++) {
            st->lock_fd = openat(st->dir_fd, "lock", O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC,
                                 0600);
            if (st->lock_fd != -1 || errno != EEXIST) break;
            st->lock_fd = openat(st->dir_fd, "lock", O_RDWR | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
            if (st->lock_fd != -1 || errno != ENOENT) break;
        }
        struct stat ls;
        if (st->lock_fd == -1 || fstat(st->lock_fd, &ls) == -1 || !S_ISREG(ls.st_mode)) {
            belay_err_set(errno == ELOOP ? BELAY_ERR_CORRUPT : BELAY_ERR_IO, errno, "cannot open %s", shown);
            return -1;
        }
        /* O_NONBLOCK kept a FIFO from hanging the open; a regular file now,
         * it goes, so the blocking flock below does not depend on what a
         * platform does with a nonblocking descriptor. */
        const int fl = fcntl(st->lock_fd, F_GETFL);
        if (fl == -1 || fcntl(st->lock_fd, F_SETFL, fl & ~O_NONBLOCK) == -1) {
            belay_err_set(BELAY_ERR_IO, errno, "cannot lock %s", shown);
            return -1;
        }
        if (flock(st->lock_fd, LOCK_EX | LOCK_NB) == -1) {
            if (errno != EWOULDBLOCK) {
                belay_err_set(BELAY_ERR_IO, errno, "cannot lock %s", shown);
                return -1;
            }
            if (note != NULL && state_lock_wait_ms < 0) {
                fputs("belay: waiting for another belay working on ", note);
                receipt_fputs(note, sc->path);
                fputs("\n", note);
                fflush(note);
            }
            if (state_lock_wait_ms >= 0) {
                long waited = 0;
                while (flock(st->lock_fd, LOCK_EX | LOCK_NB) == -1) {
                    if (errno != EWOULDBLOCK && errno != EINTR) {
                        belay_err_set(BELAY_ERR_IO, errno, "cannot lock %s", shown);
                        return -1;
                    }
                    if (waited >= state_lock_wait_ms) {
                        state_lock_timed_out = true;
                        belay_err_set(BELAY_ERR_IO, 0, "another belay holds %s", shown);
                        return -1;
                    }
                    nanosleep(&(struct timespec){ 0, 20 * 1000000L }, NULL);
                    waited += 20;
                }
            } else while (flock(st->lock_fd, LOCK_EX) == -1) {
                if (errno == EINTR) continue;
                belay_err_set(BELAY_ERR_IO, errno, "cannot lock %s", shown);
                return -1;
            }
        }
    }

    /* The scope file names the scope this directory is for: a hash collision,
     * or a directory moved, would be two scopes in one directory, refused. */
    char have[PATH_MAX + 160];
    snprintf(shown, sizeof shown, "%s/scope", st->dir);
    const ssize_t hn = read_small(st->dir_fd, "scope", have, sizeof have, shown);
    if (hn >= 0) {
        if (hn == 0 || have[hn - 1] != '\n' || !scope_file_names(have, (size_t)hn - 1, sc->path)) {
            have[strcspn(have, "\n")] = '\0';
            belay_err_set(BELAY_ERR_CORRUPT, 0, "%s belongs to the scope %s", st->dir, have);
            return -1;
        }
    } else if (errno != ENOENT) {
        return -1;
    } else if (create) {
        const size_t pl = strlen(sc->path);
        memcpy(have, sc->path, pl);
        have[pl] = '\n';
        if (write_whole(st->dir_fd, "scope", have, pl + 1, shown) == -1) return -1;
    }
    snprintf(shown, sizeof shown, "%s/checkpoints", st->dir);
    st->cp_fd = dir_at(st->dir_fd, "checkpoints", create, shown);
    if (st->cp_fd == -1) return errno == ENOENT && !create ? 0 : -1;
#ifdef __wasi__
    if (belay_wasi_chunk_state_only(st->cp_fd) == -1) return -1;          /* WA-S8 */
#endif
    return 0;
}

void state_close(struct state *st) {
    if (st->lock_fd != -1) close(st->lock_fd);       /* releases the lock */
    if (st->cp_fd != -1) close(st->cp_fd);
    if (st->dir_fd != -1) close(st->dir_fd);
    st->lock_fd = st->cp_fd = st->dir_fd = -1;
}

static int read_meta(const struct state *st, const char *name, long id, struct checkpoint *c);

/* A file beside checkpoint `id`'s manifest whose sha256 its meta.json
 * records (`digest` of that record, "" when it has none): 1 with its path
 * in buf when it hashes to what is recorded; 0 when none is recorded; -1
 * with belay_err (CORRUPT: recorded and not there, not a regular file, or
 * other bytes -- never compared, never skipped in silence). */
static int side_file(const struct state *st, long id, const char *file, bool runtime, const char *what, char *buf,
                     size_t cap) {
    char name[16], shown[PATH_MAX + 200];
    struct checkpoint c;
    snprintf(name, sizeof name, "%ld", id);
    const int got = read_meta(st, name, id, &c);
    if (got != 1) {
        if (got == 0) belay_err_set(BELAY_ERR_CORRUPT, 0, "%s/checkpoints/%ld has no meta.json", st->dir, id);
        return -1;
    }
    const char *want = runtime ? c.runtime : c.shadow_lines;
    if (want[0] == '\0') return 0;
    snprintf(shown, sizeof shown, "%s/checkpoints/%ld/%s", st->dir, id, file);
    const int dfd = dir_at(st->cp_fd, name, false, shown);
    if (dfd == -1) return -1;
    /* Opened from the fds, never followed or waited on; hashed as it is read. */
    const int fd = openat(dfd, file, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    close(dfd);
    struct stat sb;
    struct belay_sha256 h;
    uint8_t d[BELAY_SHA256_DIGEST_LEN];
    char hex[2 * BELAY_SHA256_DIGEST_LEN + 1] = "";
    bool ok = fd != -1 && fstat(fd, &sb) == 0 && S_ISREG(sb.st_mode);
    if (ok) {
        static char chunk[65536];
        ssize_t n;
        belay_sha256_init(&h);
        while ((n = read(fd, chunk, sizeof chunk)) > 0 || (n == -1 && errno == EINTR))
            if (n > 0) belay_sha256_update(&h, chunk, (size_t)n);
        ok = n == 0;
        belay_sha256_final(&h, d);
        belay_hex_encode(hex, d, sizeof d);
    }
    if (fd != -1) close(fd);
    if (!ok || strcmp(hex, want) != 0) {
        belay_err_set(BELAY_ERR_CORRUPT, 0, "%s is not the %s checkpoint %ld recorded", shown, what, id);
        return -1;
    }
    if ((size_t)snprintf(buf, cap, "%s", shown) >= cap) {
        belay_err_set(BELAY_ERR_RANGE, 0, "%s: too long", shown);
        return -1;
    }
    return 1;
}

int state_shadow_lines(const struct state *st, long id, char *buf, size_t cap) {
    return side_file(st, id, "shadow.lines", false, "per-line digest file", buf, cap);
}

int state_runtime(const struct state *st, long id, char *buf, size_t cap) {
    return side_file(st, id, "runtime.ndjson", true, "runtime record", buf, cap);
}

long state_id_parse(const char *s) {
    if (s == NULL || s[0] < '1' || s[0] > '9') return 0;
    long id = 0;
    for (size_t i = 0; s[i] != '\0'; i++) {
        if (i >= STATE_ID_DIGITS || s[i] < '0' || s[i] > '9') return 0;
        id = id * 10 + (s[i] - '0');
    }
    return id;
}

/* ---- checkpoints ---- */

#define META_MAX 65536      /* a meta.json: a scope path escaped, twice over, fits */

/* Checkpoint `name`'s meta.json into *c. 1; 0 when it has none (a capture
 * that never finished); -1 with belay_err. */
static int read_meta(const struct state *st, const char *name, long id, struct checkpoint *c) {
    char shown[PATH_MAX + 160];
    snprintf(shown, sizeof shown, "%s/checkpoints/%s", st->dir, name);
    const int dfd = dir_at(st->cp_fd, name, false, shown);
    if (dfd == -1) return errno == ENOENT ? 0 : -1;
    const int rc = state_meta_at(dfd, shown, id, c);
    close(dfd);
    return rc;
}

/* 64 lowercase hex digits. */
static bool hex64(const struct jval *v) {
    bool ok = v != NULL && v->t == J_STR && strlen(v->s) == 64;
    for (size_t i = 0; ok && i < 64; i++) ok = (v->s[i] >= '0' && v->s[i] <= '9') || (v->s[i] >= 'a' && v->s[i] <= 'f');
    return ok;
}

int state_meta_at(int dfd, const char *dir_shown, long id, struct checkpoint *c) {
    char shown[PATH_MAX + 200];
    static char buf[META_MAX];
    snprintf(shown, sizeof shown, "%s/meta.json", dir_shown);
    const ssize_t n = read_small(dfd, "meta.json", buf, sizeof buf, shown);
    if (n == -1) return errno == ENOENT ? 0 : -1;
    struct jval v;
    if (jsonr_parse(buf, (size_t)n, &v) == -1 || v.t != J_OBJ) {
        if (v.t != J_OBJ) jsonr_free(&v);
        belay_err_set(BELAY_ERR_CORRUPT, 0, "%s is not a checkpoint's meta.json", shown);
        return -1;
    }
    memset(c, 0, sizeof *c);
    c->id = (long)jint(&v, "id", -1);
    const struct jval *jid = jget(&v, "id");
    const char *kind = jstr(&v, "kind");
    const struct jval *pf = jget(&v, "prefilter");
    const char *reason = jstr(pf, "full_reason");
    /* What is printed back must be what belay wrote (second review
     * 2026-10-31, D5): an integral id, a known kind, a UTF-8 reason. */
    if (jid == NULL || jid->t != J_NUM || jid->num != (double)jid->i ||
        (strcmp(kind, "check") && strcmp(kind, "mark") && strcmp(kind, "diff")) ||
        !belay_utf8_valid(reason, strlen(reason))) {
        jsonr_free(&v);
        belay_err_set(BELAY_ERR_CORRUPT, 0, "%s is not a checkpoint's meta.json", shown);
        return -1;
    }
    snprintf(c->kind, sizeof c->kind, "%s", kind);
    c->created_ns = jint(&v, "created_ns", 0);
    c->entries = (uint64_t)jint(&v, "entries", 0);
    c->raced = (uint64_t)jint(&v, "raced", 0);
    c->unstable = (uint64_t)jint(&v, "unstable", 0);
    c->vanished = (uint64_t)jint(&v, "vanished", 0);
    c->excluded = (uint64_t)jint(&v, "excluded", 0);
    /* checkpoint.v3: both or neither; a checkpoint made before it has neither
     * and stays so (C3-8). One of the two, or a value that is not a
     * non-negative integer, is not what belay wrote: corrupt, as an id is,
     * never read as "not recorded". */
    const struct jval *ur = jget(&v, "unreadable"), *sl = jget(&v, "sealing");
    const struct jval *const counts[2] = { ur, sl };
    bool counts_bad = (ur == NULL) != (sl == NULL);
    for (int i = 0; i < 2 && ur != NULL && sl != NULL; i++)
        counts_bad = counts_bad || counts[i]->t != J_NUM || counts[i]->num != (double)counts[i]->i || counts[i]->i < 0;
    if (counts_bad) {
        jsonr_free(&v);
        belay_err_set(BELAY_ERR_CORRUPT, 0, "%s is not a checkpoint's meta.json", shown);
        return -1;
    }
    c->counts_unread = ur != NULL;
    c->unreadable = c->counts_unread ? (uint64_t)ur->i : 0;
    c->sealing = c->counts_unread ? (uint64_t)sl->i : 0;
    const struct jval *p = jget(&v, "provisional");
    c->provisional = p != NULL && p->t == J_BOOL && p->b;
    const struct jval *used = jget(pf, "used");
    c->walk_start_reference = strcmp(jstr(pf, "reference"), "walk_start") == 0;
    c->full = !(used != NULL && used->t == J_BOOL && used->b);
    snprintf(c->full_reason, sizeof c->full_reason, "%s", jstr(pf, "full_reason"));
    c->trusted = (uint64_t)jint(pf, "trusted", 0);
    c->racy = (uint64_t)jint(pf, "racy", 0);
    const struct jval *kept = jget(&v, "kept");
    c->kept = kept != NULL && kept->t == J_BOOL && kept->b;
    const struct jval *watch = jget(&v, "watch");
    c->watch = watch != NULL && watch->t == J_BOOL && watch->b;
    /* Each written only when there is one: 64 hex digits. */
    static const char *const SIDE[2] = { "shadow_lines_sha256", "runtime_sha256" };
    for (int k = 0; k < 2; k++) {
        const struct jval *d256 = jget(&v, SIDE[k]);
        if (d256 == NULL) continue;
        bool ok = d256->t == J_STR && strlen(d256->s) == 64;
        for (size_t i = 0; ok && i < 64; i++)
            ok = (d256->s[i] >= '0' && d256->s[i] <= '9') || (d256->s[i] >= 'a' && d256->s[i] <= 'f');
        if (!ok) {
            jsonr_free(&v);
            belay_err_set(BELAY_ERR_CORRUPT, 0, "%s is not a checkpoint's meta.json", shown);
            return -1;
        }
        memcpy(k ? c->runtime : c->shadow_lines, d256->s, 65);
    }
    const struct jval *sf = jget(&v, "since_full");
    c->has_since_full = sf != NULL && sf->t == J_NUM;
    c->since_full = c->has_since_full ? (long)sf->i : 0;
    /* CH-6: the three together or none; anything else is not what belay wrote. */
    const struct jval *ms = jget(&v, "manifest_sha256"), *mz = jget(&v, "manifest_size"), *rs = jget(&v, "root_sha256");
    c->chunked = ms != NULL || mz != NULL || rs != NULL;
    if (c->chunked && !(hex64(ms) && hex64(rs) && mz != NULL && mz->t == J_NUM && mz->integer && mz->i >= 0 &&
                        mz->num == (double)mz->i)) {
        jsonr_free(&v);
        belay_err_set(BELAY_ERR_CORRUPT, 0, "%s is not a checkpoint's meta.json", shown);
        return -1;
    }
    if (c->chunked) {
        memcpy(c->manifest_sha256, ms->s, 65);
        memcpy(c->root_sha256, rs->s, 65);
        c->manifest_size = (uint64_t)mz->i;
    }
    jsonr_free(&v);
    if (c->id != id) {
        belay_err_set(BELAY_ERR_CORRUPT, 0, "%s names checkpoint %ld", shown, c->id);
        return -1;
    }
    return 1;
}

static int by_id(const void *a, const void *b) {
    const long x = ((const struct checkpoint *)a)->id, y = ((const struct checkpoint *)b)->id;
    return (x > y) - (x < y);
}

/* checkpoints/, read: each id directory once. The highest id seen, complete
 * or not, into *hi -- the next id is past them all, so a capture that failed
 * half way is never reused; with `list`, the complete ones too. */
static int scan(const struct state *st, struct checkpoint **out, size_t *n, long *hi) {
    if (out != NULL) { *out = NULL; *n = 0; }
    *hi = 0;
    if (st->cp_fd == -1) return 0;
    const int fd = dup(st->cp_fd);
    DIR *d = fd == -1 ? NULL : fdopendir(fd);
    if (d == NULL) {
        if (fd != -1) close(fd);
        belay_err_set(BELAY_ERR_IO, errno, "cannot list %s/checkpoints", st->dir);
        return -1;
    }
    rewinddir(d);
    size_t cap = 0;
    struct dirent *de;
    int rc = 0;
    while ((de = readdir(d)) != NULL) {
        const long id = state_id_parse(de->d_name);    /* "05", "+5", 20 digits: not ids */
        if (id == 0) continue;
        if (id > *hi) *hi = id;
        if (out == NULL) continue;
        struct checkpoint c;
        const int got = read_meta(st, de->d_name, id, &c);
        if (got == -1) { rc = -1; break; }
        if (got == 0) continue;                         /* not complete: not a checkpoint */
        if (*n == cap) {
            cap = cap ? cap * 2 : 16;
            struct checkpoint *q = realloc(*out, cap * sizeof *q);
            if (q == NULL) {
                belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
                rc = -1;
                break;
            }
            *out = q;
        }
        (*out)[(*n)++] = c;
    }
    closedir(d);
    if (rc == -1 && out != NULL) {
        free(*out);
        *out = NULL;
        *n = 0;
    }
    if (rc == 0 && out != NULL && *n > 1) qsort(*out, *n, sizeof **out, by_id);
    return rc;
}

static int down(const void *a, const void *b) {
    const long x = *(const long *)a, y = *(const long *)b;
    return (x < y) - (x > y);
}

/* The newest complete checkpoint into *c, and scan's *hi, reading no other
 * complete one: what a capture costs does not grow with what is kept. 1; 0
 * when there is none; -1. */
static int newest(const struct state *st, struct checkpoint *c, long *hi) {
    *hi = 0;
    if (st->cp_fd == -1) return 0;
    const int fd = dup(st->cp_fd);
    DIR *d = fd == -1 ? NULL : fdopendir(fd);
    if (d == NULL) {
        if (fd != -1) close(fd);
        belay_err_set(BELAY_ERR_IO, errno, "cannot list %s/checkpoints", st->dir);
        return -1;
    }
    rewinddir(d);
    long *ids = NULL;
    size_t n = 0, cap = 0;
    int got = 0;
    for (struct dirent *de; (de = readdir(d)) != NULL;) {
        const long id = state_id_parse(de->d_name);
        if (id == 0) continue;
        if (n == cap) {
            cap = cap ? cap * 2 : 256;
            long *q = realloc(ids, cap * sizeof *q);
            if (q == NULL) {
                belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
                got = -1;
                break;
            }
            ids = q;
        }
        ids[n++] = id;
    }
    closedir(d);
    if (got == 0 && n > 0) {
        qsort(ids, n, sizeof *ids, down);
        *hi = ids[0];
        for (size_t i = 0; i < n && got == 0; i++) got = state_checkpoint(st, ids[i], c);
    }
    free(ids);
    return got;
}

int state_list(const struct state *st, struct checkpoint **out, size_t *n) {
    long hi;
    return scan(st, out, n, &hi);
}

/* `s` as a JSON string member: "key":"..." when UTF-8, else
 * "key_b64":"..." (review 2026-10-31, Phase 5, 12). Into buf; -1 when it
 * does not fit. */
int state_json_member(char *buf, size_t cap, const char *key, const char *s) {
    const size_t len = strlen(s);
    const bool utf8 = belay_utf8_valid(s, len);
    const int k = snprintf(buf, cap, "\"%s%s\":\"", key, utf8 ? "" : "_b64");
    if (k < 0 || (size_t)k >= cap) return -1;
    if ((utf8 ? belay_json_escape(buf + k, cap - (size_t)k - 1, s, len)
              : belay_base64_encode(buf + k, cap - (size_t)k - 1, s, len)) == -1) return -1;
    strcat(buf, "\"");
    return 0;
}

const char *state_reference(const struct checkpoint *c) {
    return c->full ? "none" : c->walk_start_reference ? "walk_start" : "newest_ctime";
}

static int write_meta(const struct state *st, int dfd, const struct checkpoint *c);

int state_write_whole(int dfd, const char *name, const char *data, size_t len, const char *shown) {
    return write_whole(dfd, name, data, len, shown);
}

int state_checkpoint(const struct state *st, long id, struct checkpoint *c) {
    char name[16];
    if (st->cp_fd == -1) return 0;
    snprintf(name, sizeof name, "%ld", id);
    return read_meta(st, name, id, c);
}

int state_checkpoint_exists(const struct state *st, long id) {
    struct checkpoint c;
    return state_checkpoint(st, id, &c);
}

int state_keep(const struct state *st, long id) {
    char name[16], shown[PATH_MAX + 160];
    struct checkpoint c;
    snprintf(name, sizeof name, "%ld", id);
    snprintf(shown, sizeof shown, "%s/checkpoints/%ld", st->dir, id);
    if (read_meta(st, name, id, &c) != 1) {
        if (belay_err_code() == BELAY_OK) belay_err_set(BELAY_ERR_CORRUPT, 0, "%s has no meta.json", shown);
        return -1;
    }
    const int dfd = dir_at(st->cp_fd, name, false, shown);
    if (dfd == -1) return -1;
    c.kept = true;
    const int rc = write_meta(st, dfd, &c);
    close(dfd);
    return rc;
}

int state_check_manifest(const struct state *st, long id) {
    char name[16], shown[PATH_MAX + 160];
    snprintf(name, sizeof name, "%ld", id);
    snprintf(shown, sizeof shown, "%s/checkpoints/%ld", st->dir, id);
    if (st->cp_fd == -1) {
        belay_err_set(BELAY_ERR_CORRUPT, 0, "%s is missing", shown);
        return -1;
    }
    const int dfd = dir_at(st->cp_fd, name, false, shown);
    if (dfd == -1) {
        if (errno == ENOENT) belay_err_set(BELAY_ERR_CORRUPT, 0, "%s is missing", shown);
        return -1;
    }
    snprintf(shown, sizeof shown, "%s/checkpoints/%ld/" CHUNK_ROOT_NAME, st->dir, id);
    int fd = openat(dfd, CHUNK_ROOT_NAME, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (fd == -1 && errno == ENOENT) {      /* legacy: a whole file (ST-1) */
        snprintf(shown, sizeof shown, "%s/checkpoints/%ld/manifest.ndjson", st->dir, id);
        fd = openat(dfd, "manifest.ndjson", O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    }
    if (fd == -1 && errno == ENOENT) {      /* stored as a delta (ST-2) */
        snprintf(shown, sizeof shown, "%s/checkpoints/%ld/manifest.delta", st->dir, id);
        fd = openat(dfd, "manifest.delta", O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    }
    const int e = errno;
    close(dfd);
    struct stat fs;
    if (fd == -1 || fstat(fd, &fs) == -1 || !S_ISREG(fs.st_mode)) {
        belay_err_set(fd == -1 && e == ENOENT ? BELAY_ERR_CORRUPT : fd == -1 && e != ELOOP ? BELAY_ERR_IO
                                                                                            : BELAY_ERR_CORRUPT,
                      fd == -1 ? e : 0, "%s is not a manifest belay wrote", shown);
        if (fd != -1) close(fd);
        return -1;
    }
    close(fd);
    return 0;
}

static int write_meta(const struct state *st, int dfd, const struct checkpoint *c) {
    static char scope[6 * PATH_MAX + 32], why[6 * 160 + 8], buf[META_MAX];
    char shown[PATH_MAX + 128];
    snprintf(shown, sizeof shown, "%s/checkpoints/%ld/meta.json", st->dir, c->id);
    if (state_json_member(scope, sizeof scope, "scope", st->scope.path) == -1 ||
        belay_json_escape(why, sizeof why, c->full_reason, strlen(c->full_reason)) == -1)
        return -1;
    char since[40] = "", unread[96] = "", lines[100] = "", rt[100] = "", chunks[200] = "";
    if (c->chunked)
        snprintf(chunks, sizeof chunks, ",\"manifest_sha256\":\"%s\",\"manifest_size\":%llu,\"root_sha256\":\"%s\"",
                 c->manifest_sha256, (unsigned long long)c->manifest_size, c->root_sha256);
    if (c->has_since_full) snprintf(since, sizeof since, ",\"since_full\":%ld", c->since_full);
    if (c->shadow_lines[0] != '\0') snprintf(lines, sizeof lines, ",\"shadow_lines_sha256\":\"%s\"", c->shadow_lines);
    if (c->runtime[0] != '\0') snprintf(rt, sizeof rt, ",\"runtime_sha256\":\"%s\"", c->runtime);
    if (c->counts_unread)
        snprintf(unread, sizeof unread, ",\"unreadable\":%llu,\"sealing\":%llu",
                 (unsigned long long)c->unreadable, (unsigned long long)c->sealing);
    const int n = snprintf(buf, sizeof buf,
            "{\"id\":%ld,\"kind\":\"%s\",\"created_ns\":%lld,%s,\"entries\":%llu,"
            "\"raced\":%llu,\"unstable\":%llu,\"vanished\":%llu,\"provisional\":%s,\"excluded\":%llu,"
            "\"prefilter\":{\"used\":%s,\"reference\":\"%s\",\"trusted\":%llu,\"racy\":%llu,\"full_reason\":\"%s\"}%s%s%s%s%s%s%s}\n",
            c->id, c->kind, (long long)c->created_ns, scope, (unsigned long long)c->entries,
            (unsigned long long)c->raced, (unsigned long long)c->unstable, (unsigned long long)c->vanished,
            c->provisional ? "true" : "false", (unsigned long long)c->excluded,
            c->full ? "false" : "true", state_reference(c), (unsigned long long)c->trusted,
            (unsigned long long)c->racy, why, since, c->kept ? ",\"kept\":true" : "",
            c->watch ? ",\"watch\":true" : "", unread, lines, rt, chunks);
    if (n < 0 || (size_t)n >= sizeof buf) {
        belay_err_set(BELAY_ERR_RANGE, 0, "%s: too large", shown);
        return -1;
    }
    return write_whole(dfd, "meta.json", buf, (size_t)n, shown);
}

static int64_t now_ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_REALTIME, &t);
    return (int64_t)t.tv_sec * 1000000000LL + t.tv_nsec;
}

bool state_exclude_valid(const char *p) {
    const size_t n = strlen(p);
    if (n == 0 || n >= PATH_MAX || p[0] == '/' || p[n - 1] == '/') return false;
    /* No control byte: a CR from a hand edit made an exclude that matched
     * nothing (review 2026-11-02, D4); a newline would split a line. */
    for (size_t i = 0; i < n; i++)
        if ((unsigned char)p[i] < 0x20 || p[i] == 0x7f) return false;
    for (const char *c = p; *c != '\0';) {
        const size_t k = strcspn(c, "/");
        if (k == 0 || (k == 1 && c[0] == '.') || (k == 2 && c[0] == '.' && c[1] == '.')) return false;
        c += k;
        if (*c == '/') c++;
    }
    return true;
}

int state_excludes_read(const struct state *st, struct excludes *x) {
    x->n = 0;
    if (st->dir_fd == -1) return 0;
    static char buf[STATE_EXCLUDES_MAX * PATH_MAX + 1];
    char shown[PATH_MAX + 96];
    snprintf(shown, sizeof shown, "%s/excludes", st->dir);
    const ssize_t got = read_small(st->dir_fd, "excludes", buf, sizeof buf, shown);
    if (got == -1) return errno == ENOENT ? 0 : -1;
    /* A NUL ended the loop below early, dropping every line after it in
     * silence (review 2026-11-02, D3): refused instead. */
    if (memchr(buf, '\0', (size_t)got) != NULL) {
        belay_err_set(BELAY_ERR_CORRUPT, 0, "%s is not a file belay wrote", shown);
        return -1;
    }
    for (char *line = buf, *nl; *line != '\0'; line = nl + 1) {
        nl = strchr(line, '\n');
        if (nl == NULL || x->n == STATE_EXCLUDES_MAX) {
            belay_err_set(BELAY_ERR_CORRUPT, 0, "%s is not a file belay wrote", shown);
            return -1;
        }
        *nl = '\0';
        if (!state_exclude_valid(line)) {
            belay_err_set(BELAY_ERR_CORRUPT, 0, "%s holds a line that is not an exclude", shown);
            return -1;
        }
        for (size_t i = 0; i < x->n; i++)          /* belay writes each once (D5) */
            if (strcmp(x->path[i], line) == 0) {
                belay_err_set(BELAY_ERR_CORRUPT, 0, "%s holds an exclude twice", shown);
                return -1;
            }
        snprintf(x->path[x->n++], PATH_MAX, "%s", line);
    }
    return 0;
}

int state_excludes_write(const struct state *st, const struct excludes *x) {
    static char buf[STATE_EXCLUDES_MAX * PATH_MAX + 1];
    char shown[PATH_MAX + 96];
    snprintf(shown, sizeof shown, "%s/excludes", st->dir);
    size_t w = 0;
    for (size_t i = 0; i < x->n; i++) w += (size_t)snprintf(buf + w, sizeof buf - w, "%s\n", x->path[i]);
    return write_whole(st->dir_fd, "excludes", buf, w, shown);
}

/* runtime-v1 RT-12: a container's record, read by the host reader while
 * the container is the one it inspected. */
struct docker_rt { const char *path; char *sha256; };
static int docker_runtime(void *ctx, const struct docker_info *d) {
    const struct docker_rt *r = ctx;
    char src[200];
    docker_source_json(d, src, sizeof src);
    const struct belay_runtime_opts ro = { .proc_root = docker_proc, .net_pid = d->pid, .source_json = src,
                                           .root = -1, .container = true };
    struct belay_runtime_stats rs;
    const int got = belay_runtime_capture(&ro, r->path, &rs);
    if (got == 1) memcpy(r->sha256, rs.sha256, sizeof rs.sha256);
    if (got == 0) {
        belay_err_set(BELAY_ERR_IO, 0, "--docker: no %s/%ld/net to read the container's runtime record from",
                      docker_proc, d->pid);
        return -1;
    }
    return got == 1 ? 0 : -1;
}

/* The walker, or for a container the host reader (host-reader.md); `sys`
 * not NULL: a container's system capture (watch-system WS-1). */
static int capture_scope(struct state *st, const char *manifest, struct belay_manifest_opts *o,
                         struct belay_manifest_stats *s, const struct docker_system *sys, FILE *warn) {
    if (st->scope.docker[0] == '\0') return capture_write(state_fsops != NULL ? state_fsops : fsops_default(), manifest, st->scope.path, o, s);
    return docker_capture(st->scope.docker, st->scope.path, st->scope.need_paused, manifest, o, s, warn, sys);
}

int scope_resolve_docker(const char *name, const char *path, bool need_paused, struct scope *out, FILE *warn) {
    memset(out, 0, sizeof *out);
    struct docker_info d;
    struct union_fs *u;
    if (docker_open(name, need_paused, &d, &u, warn) == -1) return -1;
    char canon[PATH_MAX];
    const int fd = union_open_scope(u, path, canon, sizeof canon);
    struct stat st;
    const int r = fd == -1 ? -1 : fstat(fd, &st);
    if (fd != -1) close(fd);
    union_free(u);
    if (r == -1) {
        if (fd != -1) belay_err_set(BELAY_ERR_IO, errno, "--docker %s: cannot stat the scope", name);
        return -1;
    }
    snprintf(out->path, sizeof out->path, "%s", canon);
    out->dev = (uint64_t)st.st_dev;
    out->ino = (uint64_t)st.st_ino;
    snprintf(out->docker, sizeof out->docker, "%s", name);
    snprintf(out->docker_id, sizeof out->docker_id, "%s", d.id);
    out->need_paused = need_paused;
    return 0;
}

int scope_resolve_in(const char *docker, const char *path, struct scope *out) {
    return docker != NULL ? scope_resolve_docker(docker, path, false, out, NULL) : scope_resolve(path, out);
}

bool state_legacy_write;
bool state_no_packs;

/* The scope file with a marker (`head`, `since`), under the lock, through tmp/
 * and a rename. 0, or -1 with belay_err. */
static int scope_mark(const struct state *st, const char *head, const char *since) {
    char have[PATH_MAX + 160], shown[PATH_MAX + 96];
    snprintf(shown, sizeof shown, "%s/scope", st->dir);
    const int n = snprintf(have, sizeof have, "%s%s%s" STATE_SCOPE_MARK_TAIL "\n", st->scope.path, head, since);
    char name[64];
    int tfd = -1;
    const int fd = (n > 0 && (size_t)n < sizeof have) ? manifest_tmp_create(st, name, &tfd) : -1;
    if (fd == -1) {
        if (belay_err_code() == BELAY_OK) belay_err_set(BELAY_ERR_RANGE, 0, "%s: too long", shown);
        return -1;
    }
    size_t w = 0;
    while (w < (size_t)n) {
        const ssize_t k = write(fd, have + w, (size_t)n - w);
        if (k == -1 && errno == EINTR) continue;
        if (k <= 0) break;
        w += (size_t)k;
    }
    int rc = 0;
    if (w != (size_t)n || fsync(fd) != 0 || renameat(tfd, name, st->dir_fd, "scope") == -1) {
        belay_err_set(BELAY_ERR_IO, errno, "cannot write %s", shown);
        unlinkat(tfd, name, 0);
        rc = -1;
    } else if (fsync(st->dir_fd) != 0) { /* in place; only its durability is in doubt */ }
    close(fd);
    close(tfd);
    return rc;
}

/* What follows the path in the scope file, "" when nothing does: state_open checked it. */
static void scope_marked(const struct state *st, char *mark, size_t cap) {
    char have[PATH_MAX + 160], shown[PATH_MAX + 96];
    snprintf(shown, sizeof shown, "%s/scope", st->dir);
    const ssize_t n = read_small(st->dir_fd, "scope", have, sizeof have - 1, shown);
    const size_t pl = strlen(st->scope.path);
    have[n > 0 ? (size_t)n : 0] = '\0';
    snprintf(mark, cap, "%s", n > 0 && (size_t)n > pl + 1 ? have + pl : "");
}

/* FM-1: the first capture that writes a root marks the scope file. */
static int scope_mark_chunked(const struct state *st) {
    char mark[160];
    scope_marked(st, mark, sizeof mark);
    return mark[0] != '\0' ? 0 : scope_mark(st, STATE_SCOPE_MARK_HEAD, STATE_CHUNKED_SINCE);
}

int state_mark_packed(const struct state *st) {
    char mark[160];
    struct stat s;
    if (fstatat(st->dir_fd, "store/pack", &s, AT_SYMLINK_NOFOLLOW) == -1 || !S_ISDIR(s.st_mode)) return 0;
    scope_marked(st, mark, sizeof mark);
    if (strncmp(mark, STATE_SCOPE_PACK_HEAD, strlen(STATE_SCOPE_PACK_HEAD)) == 0) return 0;
    return scope_mark(st, STATE_SCOPE_PACK_HEAD, STATE_PACKED_SINCE);
}

/* A capture, made once more when the chunk sink took names by the index and
 * that failed it (state-chunks.md CH-7): the second takes none. A
 * container's is read again from the start, its system roots resolved
 * again; what the first take warned is not said twice. */
static int capture_once(struct state *st, const char *manifest, struct belay_manifest_opts *o,
                        struct belay_manifest_stats *s, const struct docker_system *dsp, struct chunk_sink *sink) {
    const int rc = capture_scope(st, manifest, o, s, dsp, stderr);
    if (rc == 0 || sink == NULL || !chunk_sink_again(sink)) return rc;
    if (dsp != NULL) belay_system_roots_free(dsp->roots);
    return capture_scope(st, manifest, o, s, dsp, NULL);
}

static int capture(struct state *st, const struct capture_req *req, struct checkpoint *out) {
    struct checkpoint last;             /* the newest there is, with `have` */
    long hi;
    const int found = newest(st, &last, &hi);
    if (found == -1) return -1;
    const bool have = found == 1;
    if (hi >= 999999999L) {
        belay_err_set(BELAY_ERR_RANGE, 0, "%s: no checkpoint ids left", st->dir);
        return -1;
    }
    /* "System" is the state's, not one command line's (manifest-v5 V5-R4's
     * "a scope whose manifest has roots", for every capture): a scope whose
     * latest checkpoint has roots is captured only as a system scope -- a
     * capture of the whole of it would keep in the store what those sealed --
     * and a scope captured whole does not become a system watch in silence.
     * Refused before anything is made or stored. */
    if (have) {
        struct manifest_file mf;
        struct belay_manifest_reader *lr = NULL;
        if (manifest_acquire_header(st, last.id, &mf) == -1) return -1;
        const int opened = belay_manifest_open_header_at(mf.path, mf.skip, &lr);
        const bool has_roots = opened == 0 && belay_manifest_header(lr)->n_roots > 0;
        belay_manifest_close(lr);
        manifest_release(&mf);
        if (opened == -1) return -1;
        if (has_roots != req->system) {
            belay_err_set(BELAY_ERR_INVALID, 0, has_roots
                          ? "this scope is a system watch's (its checkpoints were taken with --system): "
                            "capture it with --system, not --scope"
                          : "this scope is not a system watch's (its checkpoints were taken with --scope): "
                            "--system starts on a scope with no checkpoint");
            return -1;
        }
    }
#ifdef __wasi__
    if (belay_wasi_entry_cap(st) == -1) {               /* WA-S6, refused before anything is written */
        belay_wasi_undo_fresh();
        return -1;
    }
#endif
    const long id = hi + 1;
    char name[16], dir[PATH_MAX + 128], manifest[PATH_MAX + 160], prev[PATH_MAX + 160];
    snprintf(name, sizeof name, "%ld", id);
    snprintf(dir, sizeof dir, "%s/checkpoints/%ld", st->dir, id);
    if (mkdirat(st->cp_fd, name, 0700) == -1) {
        belay_err_set(BELAY_ERR_IO, errno, "cannot create %s", dir);
        return -1;
    }
    const int dfd = dir_at(st->cp_fd, name, false, dir);
    if (dfd == -1) {
        return -1;
    }
    /* The manifest's lines go to the chunk store's sink (state-chunks.md
     * 3.1); its output path only places the walk's temporaries. */
    struct chunk_sink *sink = NULL;
    snprintf(manifest, sizeof manifest, "%s/%s", dir, state_legacy_write ? "manifest.ndjson" : CHUNK_ROOT_NAME);
    if (!state_legacy_write && ((sink = chunk_sink_new(st, dfd, dir)) == NULL || scope_mark_chunked(st) == -1)) {
        chunk_sink_free(sink);
        close(dfd);
        return -1;
    }

    struct checkpoint c = { 0 };
    c.id = id;
    snprintf(c.kind, sizeof c.kind, "%s", req->kind);
    c.created_ns = now_ns();
    c.full = true;
    c.kept = req->keep;
    c.watch = req->watch;

    /* Prefilter against the latest checkpoint unless a full walk is due
     * (Q8): asked for, none before, or N marks since the last full one. */
    const char *previous = NULL;
    struct manifest_file prev_mf = { .temporary = false };
    char prev_sha[65], index_dir[PATH_MAX + 80], keep[PATH_MAX + 80];
    snprintf(keep, sizeof keep, "%s/keep", st->dir);
    bool have_prev_sha = false;
    const long prev_id = have ? last.id : 0;
    const bool prev_chunked = have && last.chunked;
    long since_full = 0;
    if (have && last.has_since_full) {
        since_full = last.since_full;
    } else if (have) {                  /* an older release's: counted */
        struct checkpoint *list = NULL;
        size_t n = 0;
        if (state_list(st, &list, &n) == -1) {
            chunk_sink_free(sink);
            close(dfd);
            return -1;
        }
        while (n-- > 0 && !list[n].full) since_full++;
        free(list);
    }
    /* The newest checkpoint's manifest sha256: its index is the base of
     * this capture's overlay (IX-1), prefiltered or not. */
    if (have && last.chunked) {
        memcpy(prev_sha, last.manifest_sha256, sizeof prev_sha);
        have_prev_sha = true;
    } else if (have) {
        have_prev_sha = manifest_recorded_sha256(st, last.id, prev_sha);
    }
    if (req->prefilter && have) {
        if (req->force_full) snprintf(c.full_reason, sizeof c.full_reason, "asked for (--full)");
        else if (req->full_every > 0 && since_full + req->looked + 1 >= req->full_every)
            snprintf(c.full_reason, sizeof c.full_reason, "every %ld marks", req->full_every);
        else {
            /* Opened from the fds first: a link or FIFO planted there is
             * corrupt state, not a manifest to trust (second review, D1). */
            if (state_check_manifest(st, last.id) == -1 || manifest_acquire(st, last.id, &prev_mf) == -1) {
                chunk_sink_free(sink);
                close(dfd);
                return -1;
            }
            snprintf(prev, sizeof prev, "%s", prev_mf.path);
            previous = prev;
        }
    } else if (req->prefilter) {
        snprintf(c.full_reason, sizeof c.full_reason, "no checkpoint before");
    }
    /* CH-17: a prefiltered capture takes unchanged directories from the root
     * of the checkpoint its index is of. */
    if (sink != NULL && previous != NULL && prev_chunked && have_prev_sha) chunk_sink_previous(sink, st, prev_id, prev_sha);

    static struct excludes ex;
    static const char *exp[STATE_EXCLUDES_MAX];
    if (state_excludes_read(st, &ex) == -1) {
        manifest_release(&prev_mf);
        chunk_sink_free(sink);
        close(dfd);
        return -1;
    }
    for (size_t i = 0; i < ex.n; i++) exp[i] = ex.path[i];
    struct belay_manifest_opts o = {
        .exclude_paths = exp, .n_exclude_paths = ex.n,
        .hash_max_bytes = req->hash_max_bytes ? req->hash_max_bytes : BELAY_HASH_MAX_BYTES_DEFAULT,
        .store_max_bytes = BELAY_STORE_MAX_BYTES_DEFAULT,
        .store_dir = st->store, .pack_copies = !state_no_packs, .previous = previous,
        /* UN-K1: a project's watch keeps what undo needs */
        .keep_dir = req->watch && !req->system && st->scope.docker[0] == '\0' && state_keep_total > 0 ? keep : NULL,
        .keep_max_bytes = BELAY_KEEP_MAX_BYTES_DEFAULT, .keep_total_max = state_keep_total, .keep_gits = keepgit_proof(st),
        .full_reason = c.full_reason[0] != '\0' ? c.full_reason : NULL,   /* the trailer's read_all */
        .exclude = st->root_ino != 0 && st->scope.docker[0] == '\0',
        .exclude_dev = st->root_dev, .exclude_ino = st->root_ino,
        .exclude_rel = state_rel(st),
        .expect_root = true, .root_dev = st->scope.dev, .root_ino = st->scope.ino,
        .sink = sink != NULL ? chunk_sink_iface(sink) : NULL,
    };
    /* The newest manifest's index is kept in the scope's directory, written
     * under its lock (capture-scale SC-M3). The walker's: a container's
     * captures are not prefiltered. */
    if (st->scope.docker[0] == '\0' && !req->no_index) {
        snprintf(index_dir, sizeof index_dir, "%s/index", st->dir);
        o.index_dir = index_dir;
        if (have_prev_sha) o.previous_sha256 = prev_sha;
    }
    if (o.keep_dir != NULL && previous != NULL && have_prev_sha && !state_no_stand) {       /* ES-4 */
        const int kfd = openat(st->dir_fd, "keep", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        o.previous_stands = kfd != -1 && settled_of(kfd, prev_sha);
        if (kfd != -1) close(kfd);
    }
    struct belay_manifest_stats s;
    struct belay_system_roots sys = { 0 };
    char key[PATH_MAX + 80], lines[PATH_MAX + 160], rt[PATH_MAX + 160];
    int rc = -1;
    const bool docker = st->scope.docker[0] != '\0';
    snprintf(rt, sizeof rt, "%s/runtime.ndjson", dir);
    struct docker_rt drt = { rt, c.runtime };
    const struct docker_system dsys = { &sys, docker_runtime, &drt };
    const struct docker_system *dsp = req->system && docker ? &dsys : NULL;
    if (req->system) {
        /* The roots as the machine is now (WS-6: etc/passwd as it is when the
         * capture starts), and where the state's sealing key is, or will be
         * once a file must be sealed (manifest-v5 V5-R3). */
        if (docker) {
            /* WS-1: the container's `/`, its roots resolved there by the
             * host reader, inside docker_capture (dsys) */
        } else {
            if (belay_system_roots(st->scope.path, &sys) == -1) goto out;
            o.roots = sys.roots;
            o.n_roots = sys.n_roots;
            o.not_read = sys.not_read;
            o.n_not_read = sys.n_not_read;
        }
        snprintf(key, sizeof key, "%s/sealing.key", st->dir);
        o.sealing_key_path = key;
        /* SA-6: the per-line digests of shadow and gshadow, beside the manifest. */
        snprintf(lines, sizeof lines, "%s/shadow.lines", dir);
        o.shadow_lines_path = lines;
    }
    if (state_capture_hook != NULL) state_capture_hook(st->scope.path);
    if (capture_once(st, manifest, &o, &s, dsp, sink) == -1) goto failed;
    if (previous != NULL && !s.prefilter && s.prefilter_skipped != NULL) {
        snprintf(c.full_reason, sizeof c.full_reason, "%s", s.prefilter_skipped);
    } else if (previous != NULL && s.prefilter && s.previous_newest_ns != INT64_MIN &&
               s.newest_ctime_ns < s.previous_newest_ns) {
        /* Q8: ctime went backwards -- nothing read on trust is trusted; the
         * walk is done again, reading every file. */
        snprintf(c.full_reason, sizeof c.full_reason,
                 "ctime went backwards: newest %lld below the previous %lld",
                 (long long)s.newest_ctime_ns, (long long)s.previous_newest_ns);
        o.previous = NULL;
        o.full_reason = c.full_reason;
        if (dsp != NULL) {                              /* resolved again by the capture */
            belay_system_roots_free(&sys);
            c.runtime[0] = '\0';
        }
        if (capture_once(st, manifest, &o, &s, dsp, sink) == -1) goto failed;
    } else if (previous != NULL) {
        c.full = false;
        c.trusted = s.trusted;
        c.racy = s.racy;
        c.walk_start_reference = strcmp(s.reference, "walk_start") == 0;   /* as the trailer says */
    }
    c.entries = s.entries;
    c.raced = s.raced;
    c.unstable = s.unstable;
    c.vanished = s.vanished;
    c.excluded = s.excluded;
    c.counts_unread = true;
    c.unreadable = s.unreadable;
    c.sealing = s.sealing;
    memcpy(c.shadow_lines, s.shadow_lines_sha256, sizeof c.shadow_lines);
    c.provisional = s.raced || s.unstable || s.vanished;
    if (req->system && !docker) {
        /* runtime-v1.md: what is listening and which services have
         * processes, from the scope's proc (`/proc`; the system root's,
         * a tree shaped like it, under --system-root), beside the manifest.
         * None where there is no proc file system (macOS). A container's
         * was read by the host reader (docker_runtime). */
        char proc[PATH_MAX + 8];
        struct belay_runtime_stats rs;
        snprintf(proc, sizeof proc, "%s/proc", strcmp(st->scope.path, "/") == 0 ? "" : st->scope.path);
        const struct belay_runtime_opts ro = { .proc_root = proc, .root = -1 };
        const int got = belay_runtime_capture(&ro, rt, &rs);
        if (got == -1) goto out;
        if (got == 1) memcpy(c.runtime, rs.sha256, sizeof c.runtime);
    }
    c.has_since_full = true;
    c.since_full = c.full ? 0 : since_full + req->looked + 1;
    if (sink != NULL) {                 /* CH-6 */
        const struct chunk_root *r = chunk_sink_root(sink, c.root_sha256);
        c.chunked = true;
        memcpy(c.manifest_sha256, r->sha256, sizeof c.manifest_sha256);
        c.manifest_size = r->size;
        /* CH-8': an object found different or unreadable and replaced is
         * said, once a capture. */
        const struct chunk_store_stats *cs = chunk_sink_stats(sink);
        if (cs->healed > 0)
            fprintf(st->note != NULL ? st->note : stderr,
                    "belay: replaced %zu object%s of %s/objects that did not hold what %s named (the first: %s)\n",
                    cs->healed, cs->healed == 1 ? "" : "s", st->dir, cs->healed == 1 ? "its name" : "their names",
                    cs->healed_first);
    }
    if (chunk_capture_step != NULL && sink != NULL) chunk_capture_step("meta");
    if (state_mark_packed(st) == -1) goto out;      /* PK-11: before the checkpoint is one */
    if (chunk_capture_step != NULL && sink != NULL) chunk_capture_step("marked");
    if (write_meta(st, dfd, &c) == -1) goto out;
    if (sink == NULL) manifest_store_delta(st, prev_id, id);     /* legacy (state_legacy_write) */
    *out = c;
    rc = 0;
    goto out;
failed:
    if (sink != NULL) chunk_sink_error(sink);
out:
    if (rc == -1) {                     /* a capture that failed keeps nothing beside its manifest either (H-C5) */
        unlinkat(dfd, "runtime.ndjson", 0);
        unlinkat(dfd, "shadow.lines", 0);
    }
    belay_system_roots_free(&sys);
    manifest_release(&prev_mf);
    chunk_sink_free(sink);
    close(dfd);
    return rc;
}

bool state_no_look;

int state_look(struct state *st, const struct capture_req *req, long id, int64_t created_ns) {
    if (state_no_look || state_legacy_write || req->system || req->force_full || st->scope.docker[0] != '\0') return 0;
    long hi;
    struct checkpoint c;
    char name[16], index_dir[PATH_MAX + 80];
    snprintf(name, sizeof name, "%ld", id);
    int rc = 0;
    struct manifest_file mf = { .temporary = false };
    static struct excludes ex;
    static const char *exp[STATE_EXCLUDES_MAX];
    /* the newest, complete or not: a capture that did not end left a
     * directory past it, and the next one must be told apart from it */
    if (scan(st, NULL, NULL, &hi) == -1 || hi != id || read_meta(st, name, id, &c) != 1 || c.created_ns != created_ns ||
        !c.chunked || !c.has_since_full || (req->full_every > 0 && c.since_full + req->looked + 1 >= req->full_every) ||
        state_check_manifest(st, id) == -1 || manifest_acquire(st, id, &mf) == -1 || state_excludes_read(st, &ex) == -1)
        goto out;
    if (req->watch && state_keep_total > 0) {           /* QS-9: a copy for undo may be due though nothing changed */
        const int kfd = openat(st->dir_fd, "keep", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        const bool settled = kfd != -1 && settled_holds(kfd, c.manifest_sha256, state_keep_total, keepgit_proof(st));
        if (kfd != -1) close(kfd);
        if (!settled) goto out;
    }
    for (size_t i = 0; i < ex.n; i++) exp[i] = ex.path[i];
    snprintf(index_dir, sizeof index_dir, "%s/index", st->dir);
    const struct belay_manifest_opts o = {
        .exclude_paths = exp, .n_exclude_paths = ex.n,
        .hash_max_bytes = req->hash_max_bytes ? req->hash_max_bytes : BELAY_HASH_MAX_BYTES_DEFAULT,
        .store_max_bytes = BELAY_STORE_MAX_BYTES_DEFAULT,
        .previous = mf.path, .previous_sha256 = c.manifest_sha256, .index_dir = index_dir,
        .exclude = st->root_ino != 0, .exclude_dev = st->root_dev, .exclude_ino = st->root_ino, .exclude_rel = state_rel(st),
        .expect_root = true, .root_dev = st->scope.dev, .root_ino = st->scope.ino,
    };
    const struct fsops *ops = state_fsops != NULL ? state_fsops : fsops_default();
    const int root_fd = ops->openat(ops->ctx, AT_FDCWD, st->scope.path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (root_fd == -1) goto out;
    struct own_read own;
    readwatch_own_begin(&own, st->dir_fd, "..", st->scope.path);         /* QS-7, as a capture's */
    rc = capture_look(ops, st->scope.path, root_fd, &o, c.entries);
    readwatch_own_end(&own);
out:
    manifest_release(&mf);
    belay_err_clear();
    return rc;
}

int state_capture(struct state *st, const struct capture_req *req, struct checkpoint *out) {
    if (st->scope.docker[0] != '\0') return capture(st, req, out);       /* a container's files: no call's marks are on them */
    struct own_read own;
    readwatch_own_begin(&own, st->dir_fd, "..", st->scope.path);         /* what belay reads is no command's (watch-access AC-2) */
    const int rc = capture(st, req, out);
    if (rc == 0 && req->watch && !req->system) state_keep_room(st);
    readwatch_own_end(&own);
    return rc;
}
