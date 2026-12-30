/*
 *  gitclass: see gitclass.h. Each git behaviour relied on was checked against
 *  git 2.43.0 first (2026-11-04): check-ignore matches a path below an
 *  ignored directory, existing or not, and a directory given with a trailing
 *  slash; a path below a symlink makes the whole call fail ("pathspec ... is
 *  beyond a symbolic link", exit 128), as one in a submodule does; ls-files
 *  and ls-tree print paths from the top when run there; rev-parse
 *  --show-prefix is the scope's path below the top, "" at the top.
 */
#define _GNU_SOURCE
#include "cli/gitclass.h"

#include "capture/gitobj.h"
#include "watch/gitindex.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

/* What git writes: into p, or handed to `feed` as it comes. */
struct buf { char *p; size_t n, cap; int (*feed)(void *ctx, const char *d, size_t n); void *ctx; };

static int put(struct buf *b, const void *d, size_t k) {
    if (b->n + k + 1 > b->cap) {
        size_t c = b->cap ? b->cap : 4096;
        while (b->n + k + 1 > c) c *= 2;
        char *q = realloc(b->p, c);
        if (q == NULL) return -1;
        b->p = q;
        b->cap = c;
    }
    memcpy(b->p + b->n, d, k);
    b->n += k;
    b->p[b->n] = '\0';
    return 0;
}

/* The caller's environment without what would point git at another
 * repository or index, and with optional locks off (no opportunistic index
 * write). NULL on memory. */
static char **child_env(void) {
    static const char *const DROP[] = { "GIT_DIR=", "GIT_WORK_TREE=", "GIT_INDEX_FILE=", "GIT_OBJECT_DIRECTORY=",
                                        "GIT_COMMON_DIR=", "GIT_NAMESPACE=", "GIT_ALTERNATE_OBJECT_DIRECTORIES=",
                                        "GIT_OPTIONAL_LOCKS=", "GIT_ALLOW_PROTOCOL=" };
    size_t n = 0;
    while (environ[n] != NULL) n++;
    char **e = malloc((n + 3) * sizeof *e);
    if (e == NULL) return NULL;
    size_t k = 0;
    for (size_t i = 0; i < n; i++) {
        bool drop = false;
        for (size_t d = 0; d < sizeof DROP / sizeof DROP[0]; d++)
            drop |= strncmp(environ[i], DROP[d], strlen(DROP[d])) == 0;
        if (!drop) e[k++] = environ[i];
    }
    e[k++] = "GIT_OPTIONAL_LOCKS=0";
    e[k++] = "GIT_ALLOW_PROTOCOL=";             /* none: in a partial clone git would fetch what it misses */
    e[k] = NULL;
    return e;
}

unsigned gitclass_runs;
bool gitclass_all_asked;

static long g_limit;
static bool g_silent;
void gitclass_limit(long ms) {
    g_limit = ms;
    g_silent = false;
}

/* Waits until one of git's pipes has something, or has ended; false: it was silent for too long, or poll fails. */
static bool speaks(struct pollfd *p, nfds_t n) {
    int r;
    while ((r = poll(p, n, g_limit > 0 ? (int)g_limit : -1)) == -1 && errno == EINTR) {}
    g_silent |= r == 0;
    return r > 0;
}

/* The status of a git that is done or was silent; one that has to be killed is not waited for. */
static int ended(pid_t pid) {
    int st = 0;
    for (long ms = 0; g_limit > 0 && !g_silent; ms++) {
        const pid_t r = waitpid(pid, &st, WNOHANG);
        if (r == pid) return st;
        g_silent |= r == 0 && ms >= g_limit;
        if (!g_silent) poll(NULL, 0, 1);
    }
    if (g_silent) {
        kill(pid, SIGKILL);
        waitpid(pid, &st, WNOHANG);
        return SIGKILL;
    }
    while (waitpid(pid, &st, 0) == -1 && errno == EINTR) {}
    return st;
}

/* git argv (argv[0] "git"), standard input from in_fd (-1: /dev/null), its
 * output in *out, the start of its errors in err: its exit status, or -1. */
static int run_git(char *const argv[], int in_fd, struct buf *out, char *err, size_t errcap) {
    int po[2] = { -1, -1 }, pe[2] = { -1, -1 }, nul = -1, rc = -1;
    size_t en = 0;
    err[0] = '\0';
    if (g_silent) return -1;
    gitclass_runs++;
    if (pipe(po) != 0) return -1;
    if (pipe(pe) != 0) { close(po[0]); close(po[1]); return -1; }
    for (int i = 0; i < 2; i++) { fcntl(po[i], F_SETFD, FD_CLOEXEC); fcntl(pe[i], F_SETFD, FD_CLOEXEC); }
    if (in_fd < 0 && (nul = open("/dev/null", O_RDONLY | O_CLOEXEC)) == -1) goto closeall;
    char **env = child_env();
    if (env == NULL) goto closeall;
    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_adddup2(&fa, in_fd >= 0 ? in_fd : nul, 0);
    posix_spawn_file_actions_adddup2(&fa, po[1], 1);
    posix_spawn_file_actions_adddup2(&fa, pe[1], 2);
    pid_t pid;
    const int sr = posix_spawnp(&pid, "git", &fa, NULL, argv, env);
    posix_spawn_file_actions_destroy(&fa);
    free(env);
    close(po[1]);
    close(pe[1]);
    po[1] = pe[1] = -1;
    if (sr != 0) goto closeall;
    bool bad = false;
    struct pollfd pf[2] = { { po[0], POLLIN, 0 }, { pe[0], POLLIN, 0 } };
    while (pf[0].fd >= 0 || pf[1].fd >= 0) {
        if (!speaks(pf, 2)) {
            bad = true;
            break;
        }
        for (int i = 0; i < 2; i++) {
            if (pf[i].fd < 0 || !(pf[i].revents & (POLLIN | POLLHUP | POLLERR))) continue;
            char b[65536];
            const ssize_t r = read(pf[i].fd, b, sizeof b);
            if (r > 0 && i == 0) bad |= (out->feed != NULL ? out->feed(out->ctx, b, (size_t)r) : put(out, b, (size_t)r)) == -1;
            else if (r > 0) {
                const size_t k = (size_t)r < errcap - 1 - en ? (size_t)r : errcap - 1 - en;
                memcpy(err + en, b, k);
                en += k;
                err[en] = '\0';
            } else if (r == 0 || errno != EINTR) {
                pf[i].fd = -1;
            }
        }
    }
    const int st = ended(pid);
    rc = bad || !WIFEXITED(st) ? -1 : WEXITSTATUS(st);
closeall:
    for (int i = 0; i < 2; i++) {
        if (po[i] >= 0) close(po[i]);
        if (pe[i] >= 0) close(pe[i]);
    }
    if (nul >= 0) close(nul);
    return rc;
}

static int cmp(const void *a, const void *b) { return strcmp(*(char *const *)a, *(char *const *)b); }

/* Pointers to the NUL-separated strings of b, appended to *v. */
static int split(struct buf *b, char ***v, size_t *n, size_t *cap) {
    for (size_t i = 0; i < b->n;) {
        const size_t k = strlen(b->p + i);
        if (k > 0) {
            if (*n == *cap) {
                const size_t c = *cap ? *cap * 2 : 1024;
                char **q = realloc(*v, c * sizeof *q);
                if (q == NULL) return -1;
                *v = q;
                *cap = c;
            }
            (*v)[(*n)++] = b->p + i;
        }
        i += k + 1;
    }
    return 0;
}

static bool has(char *const *v, size_t n, const char *s) {
    return n > 0 && bsearch(&s, v, n, sizeof *v, cmp) != NULL;
}

/* Whether a sorted list holds an entry below directory `d` (with its "/"). */
static bool holds(char *const *v, size_t n, const char *d, size_t dl) {
    size_t lo = 0, hi = n;
    while (lo < hi) {
        const size_t m = lo + (hi - lo) / 2;
        if (strcmp(v[m], d) < 0) lo = m + 1;
        else hi = m;
    }
    return lo < n && strncmp(v[lo], d, dl) == 0;
}

/* ---- without starting git ---- */

/* A whole file, malloc'd, with a NUL after it; NULL when there is none, or more than `max`. */
static char *whole(const char *path, size_t max, size_t *n) {
    struct stat st;
    char *b = NULL;
    const int fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd == -1) return NULL;
    *n = 0;
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && (uint64_t)st.st_size <= max && (b = malloc((size_t)st.st_size + 1)) != NULL) {
        ssize_t r;
        while (*n < (size_t)st.st_size && ((r = read(fd, b + *n, (size_t)st.st_size - *n)) > 0 || (r == -1 && errno == EINTR))) *n += r > 0 ? (size_t)r : 0;
        b[*n] = '\0';
        if (*n != (size_t)st.st_size) { free(b); b = NULL; }
    }
    close(fd);
    return b;
}

static bool is_there(const char *dir, const char *name) {
    char p[PATH_MAX + 32];
    struct stat s;
    return snprintf(p, sizeof p, "%s/%s", dir, name) < (int)sizeof p && stat(p, &s) == 0;
}

/* Whether the repository's configuration leaves the work tree where its `.git` is: nothing that may move it, or say
 * there is none. (A file it includes does not count: git finds the work tree without reading that.) */
static bool config_is_plain(const char *common) {
    char p[PATH_MAX + 32];
    size_t n;
    snprintf(p, sizeof p, "%s/config", common);
    char *c = whole(p, 1 << 20, &n);
    bool plain = c != NULL && strlen(c) == n;
    for (const char *at = c; plain && *at != '\0'; at++) {
        if (strncasecmp(at, "worktree", 8) == 0) plain = false;
        else if (strncasecmp(at, "bare", 4) == 0) {
            const char *v = at + 4 + strspn(at + 4, " \t");
            plain = *v == '=' && strncasecmp(v + 1 + strspn(v + 1, " \t"), "false", 5) == 0;
        }
    }
    free(c);
    return plain;
}

/* The repository a scope is in, as git would find it: its top, and the directory its index is in. ASK: something here
 * may make git answer otherwise. */
enum where { NONE, HERE, ASK };
static enum where repo_of(const char *scope, char top[PATH_MAX], char git[PATH_MAX]) {
#ifdef __wasi__
    (void)scope; (void)top; (void)git;
    return NONE;                            /* WA-R6: the receipt keeps path order */
#endif
    struct stat s, at;
    char p[PATH_MAX + 32], common[PATH_MAX], *line;
    const size_t n = strlen(scope);
    if (scope[0] != '/' || n >= PATH_MAX || stat(scope, &at) == -1) return ASK;
    memcpy(top, scope, n + 1);
    for (;;) {
        const char *const dir = top[1] == '\0' ? "" : top;
        snprintf(p, sizeof p, "%s/.git", dir);
        if (lstat(p, &s) == 0) break;
        if (errno != ENOENT) return ASK;
        snprintf(p, sizeof p, "%s/HEAD", dir);
        if (lstat(p, &s) == 0 || errno != ENOENT) return ASK;       /* perhaps a repository without a work tree, or inside `.git` */
        if (top[1] == '\0') return NONE;
        char *slash = strrchr(top, '/');
        slash[slash == top] = '\0';
    }
    /* git refuses one of another user's, and does not look past where another filesystem is mounted */
    if (s.st_uid != geteuid() || stat(top, &s) == -1 || s.st_uid != geteuid() || s.st_dev != at.st_dev || !gitobj_dir_above(top, git)) return ASK;
    memcpy(common, git, PATH_MAX);
    snprintf(p, sizeof p, "%s/commondir", git);
    size_t k;
    if ((line = whole(p, PATH_MAX, &k)) != NULL) {                  /* a worktree's */
        line[strcspn(line, "\r\n")] = '\0';
        const bool ok = snprintf(p, sizeof p, "%s%s%s", line[0] == '/' ? "" : git, line[0] == '/' ? "" : "/", line) < (int)sizeof p &&
                        realpath(p, common) != NULL;
        free(line);
        if (!ok) return ASK;
    }
    return is_there(git, "HEAD") && is_there(common, "objects") && is_there(common, "refs") && config_is_plain(common) ? HERE : ASK;
}

/* A name asked of the index: a path, or with `below` a directory and its "/", for whatever is in it. */
struct key { const char *p; size_t n, i; bool below; };
struct keys { struct key *v; size_t n, at; unsigned char *cls; bool dirs; };

static int bytes_cmp(const void *a, size_t an, const void *b, size_t bn) {
    const int c = memcmp(a, b, an < bn ? an : bn);
    return c != 0 ? c : (an > bn) - (an < bn);
}
static int key_cmp(const void *a, const void *b) {
    const struct key *x = a, *y = b;
    return bytes_cmp(x->p, x->n, y->p, y->n);
}

/* Both are in order, so each key is judged at the first entry that is not before it. */
static void in_index(void *ctx, const struct gitindex_entry *e) {
    struct keys *k = ctx;
    k->dirs |= (e->mode[2] & 0xf0) == 0x40;                         /* a sparse index: a directory in place of its files */
    for (; k->at < k->n; k->at++) {
        const struct key *x = &k->v[k->at];
        const int c = bytes_cmp(x->p, x->n, e->path, e->len);
        if (c > 0) return;
        if (c == 0 || (x->below && x->n <= e->len && memcmp(x->p, e->path, x->n) == 0)) k->cls[x->i] = GC_TRACKED;
    }
}

/* Which of the names are in the index in `git`, or have something of theirs in it. False when it cannot be told. */
static bool from_index(const char *git, const char *prefix, const char *const *paths, const size_t *lens, const bool *dir, size_t n, unsigned char *cls) {
    char p[PATH_MAX + 32];
    size_t len = 0, bytes = 0;
    const size_t pl = strlen(prefix);
    snprintf(p, sizeof p, "%s/index", git);
    char *ix = whole(p, (size_t)2 << 30, &len);
    if (ix == NULL) return !is_there(git, "index");                 /* none yet: nothing is tracked */
    for (size_t i = 0; i < n; i++) bytes += pl + lens[i] + 1;
    struct keys k = { .cls = cls };
    char *names = malloc(bytes);
    bool ok = names != NULL && (k.v = malloc(2 * n * sizeof *k.v)) != NULL;
    for (size_t i = 0, at = 0; ok && i < n; i++) {
        const size_t l = pl + lens[i];
        memcpy(names + at, prefix, pl);
        memcpy(names + at + pl, paths[i], lens[i]);
        names[at + l] = '/';
        k.v[k.n++] = (struct key){ names + at, l, i, false };
        if (dir[i]) k.v[k.n++] = (struct key){ names + at, l + 1, i, true };
        at += l + 1;
    }
    if (ok) {
        qsort(k.v, k.n, sizeof *k.v, key_cmp);
        ok = gitindex_each((const uint8_t *)ix, len, 20, in_index, &k) == 0;
        if (!ok) {                                                  /* perhaps its names are sha256 */
            memset(cls, GC_UNTRACKED, n);
            k.at = 0;
            k.dirs = false;
            ok = gitindex_each((const uint8_t *)ix, len, 32, in_index, &k) == 0;
        }
        ok = ok && !k.dirs;
        if (!ok) memset(cls, GC_UNTRACKED, n);
    }
    free(k.v);
    free(names);
    free(ix);
    return ok;
}

/* ---- with git ---- */

#define ARGS_MAX 400            /* paths in one command's arguments, and their bytes: Windows takes 32 KB */
#define ARGS_BYTES 24000

/* Those of the names, none of them in the index, that HEAD has: a file it has at that name, or for a directory one
 * below it. `todo` keeps the others. -1 on memory; no HEAD yet has nothing. */
static int from_head(char *top, const char *prefix, const char *const *paths, const size_t *lens, const bool *dir, size_t *todo, size_t *n_todo, unsigned char *cls) {
    const size_t pl = strlen(prefix);
    char *argv[ARGS_MAX + 12] = { "git", "-c", "core.fsmonitor=false", "--literal-pathspecs", "-C", top, "ls-tree", "-z", "HEAD", "--" }, err[256];
    size_t bytes = 0, na = 10, nt = 0, ct = 0;
    struct buf names = { 0 }, out = { 0 };
    char **has_them = NULL;
    int rc = -1;
    for (size_t t = 0; t < *n_todo; t++) bytes += pl + lens[todo[t]] + 1;
    const bool few = *n_todo <= ARGS_MAX && bytes <= ARGS_BYTES;
    if (few) {
        if ((names.p = malloc(bytes + 1)) == NULL) return -1;
        for (size_t t = 0; t < *n_todo; t++) {
            argv[na++] = names.p + names.n;
            memcpy(names.p + names.n, prefix, pl);
            memcpy(names.p + names.n + pl, paths[todo[t]], lens[todo[t]]);
            names.n += pl + lens[todo[t]] + 1;
            names.p[names.n - 1] = '\0';
        }
    } else {
        argv[7] = "-r";
        argv[8] = "-z";
        argv[9] = "HEAD";
    }
    argv[na] = NULL;
    if (run_git(argv, -1, &out, err, sizeof err) != 0) out.n = 0;
    /* "MODE TYPE NAME\tPATH": from here on the type's first letter and the path */
    if (split(&out, &has_them, &nt, &ct) == -1) goto done;
    size_t kept = 0;
    for (size_t t = 0; t < nt; t++) {
        char *const tab = strchr(has_them[t], '\t'), *const type = strchr(has_them[t], ' ');
        if (tab == NULL || type == NULL) continue;
        tab[0] = type[1] == 't' ? '/' : ' ';                        /* a tree: "/PATH", else " PATH" */
        has_them[kept++] = tab;
    }
    nt = kept;
    if (nt > 0) qsort(has_them, nt, sizeof *has_them, cmp);
    struct buf full = { 0 };
    kept = 0;
    for (size_t t = 0; t < *n_todo; t++) {
        const size_t i = todo[t];
        full.n = 0;
        if (put(&full, " ", 1) == -1 || put(&full, prefix, pl) == -1 || put(&full, paths[i], lens[i]) == -1) { free(full.p); goto done; }
        bool got = has(has_them, nt, full.p);
        if (!got && dir[i]) {           /* itself, or when something below it was asked too, what is in it */
            full.p[0] = '/';
            got = has(has_them, nt, full.p);
            if (put(&full, "/", 1) == -1) { free(full.p); goto done; }
            got = got || holds(has_them, nt, full.p, full.n);
            full.p[0] = ' ';
            got = got || holds(has_them, nt, full.p, full.n);
        }
        if (got) cls[i] = GC_TRACKED;
        else todo[kept++] = i;
    }
    *n_todo = kept;
    free(full.p);
    rc = 0;
done:
    free(names.p);
    free(out.p);
    free(has_them);
    return rc;
}

int gitclass(const char *scope, const char *const *paths, const size_t *lens, const bool *dir, size_t n,
             unsigned char *out) {
    if (n == 0) return 0;
    char here[PATH_MAX], git[PATH_MAX];
    enum where at = gitclass_all_asked ? ASK : repo_of(scope, here, git);
    if (at == NONE) return -1;
    int rc = -1;
    char err[4096], *top = NULL, *prefix = NULL;
    struct buf rp = { 0 }, lf = { 0 }, lt = { 0 }, in = { 0 }, ci = { 0 }, full = { 0 };
    char **tr = NULL, **ig = NULL;
    size_t ntr = 0, ctr = 0, nig = 0, cig = 0;
    size_t *ask = NULL;                 /* indices still to ask check-ignore about */
    size_t nask = 0, n_todo = 0;
    size_t *todo = NULL;                /* those not tracked, as far as is known */
    unsigned char *cls = calloc(n, 1);
    char *last = NULL;                  /* the last parent checked for a symlink, and its answer */
    bool last_link = false;
    if (cls == NULL || (ask = malloc(n * sizeof *ask)) == NULL || (todo = malloc(n * sizeof *todo)) == NULL) goto done;

    if (at == HERE) {
        const size_t tl = here[1] == '\0' ? 0 : strlen(here), sl = strlen(scope);
        if (sl > tl + 1 && (put(&rp, scope + tl + 1, sl - tl - 1) == -1 || put(&rp, "/", 1) == -1)) goto done;
        if (rp.p == NULL && put(&rp, "", 0) == -1) goto done;
        top = here;
        prefix = rp.p;
        if (!from_index(git, prefix, paths, lens, dir, n, cls)) {
            at = ASK;
            rp.n = 0;
        }
    }
    if (at == ASK) {
        char *rpa[] = { "git", "-c", "core.fsmonitor=false", "-C", (char *)scope, "rev-parse", "--show-toplevel",
                        "--show-prefix", NULL };
        if (run_git(rpa, -1, &rp, err, sizeof err) != 0 || rp.p == NULL) goto done;
        char *nl = strchr(rp.p, '\n');
        if (nl == NULL) goto done;
        *nl = '\0';
        top = rp.p;
        prefix = nl + 1;
        if ((nl = strchr(prefix, '\n')) != NULL) *nl = '\0';
#ifdef _WIN32
        w_path_here(top, strlen(top) + 1);              /* git says C:/... */
#endif
        if (top[0] != '/') goto done;

        char *lfa[] = { "git", "-c", "core.fsmonitor=false", "-C", top, "ls-files", "-z", NULL };
        if (run_git(lfa, -1, &lf, err, sizeof err) != 0) goto done;
        char *lta[] = { "git", "-c", "core.fsmonitor=false", "-C", top, "ls-tree", "-r", "-z", "--name-only", "HEAD", NULL };
        if (run_git(lta, -1, &lt, err, sizeof err) != 0) lt.n = 0;          /* no commit yet: nothing in HEAD */
        if (split(&lf, &tr, &ntr, &ctr) == -1 || split(&lt, &tr, &ntr, &ctr) == -1) goto done;
        if (ntr > 0) qsort(tr, ntr, sizeof *tr, cmp);         /* none tracked: no array to sort */
    }

    const size_t pl = strlen(prefix);
    for (size_t i = 0; i < n; i++) {
        if (memchr(paths[i], '\0', lens[i]) != NULL) { cls[i] = GC_UNTRACKED; continue; }
        if (cls[i] == GC_TRACKED) continue;
        full.n = 0;
        if (put(&full, prefix, pl) == -1 || put(&full, paths[i], lens[i]) == -1) goto done;
        if (has(tr, ntr, full.p)) { cls[i] = GC_TRACKED; continue; }
        if (dir[i]) {
            if (put(&full, "/", 1) == -1) goto done;
            if (holds(tr, ntr, full.p, full.n)) { cls[i] = GC_TRACKED; continue; }
        }
        todo[n_todo++] = i;
    }
    if (at == HERE && n_todo > 0 && from_head(top, prefix, paths, lens, dir, todo, &n_todo, cls) == -1) goto done;
    for (size_t t = 0; t < n_todo; t++) {
        const size_t i = todo[t];
        /* below a symlink now: git would refuse the whole call; shown, not
         * folded. The answer for a path's nearest parent is kept: paths
         * arrive in order, so its siblings follow it. */
        bool link = false;
        size_t np = lens[i];
        while (np > 0 && paths[i][np - 1] != '/') np--;
        if (np > 0) {
            np--;                                           /* the nearest parent: paths[i][0..np) */
            char *near = malloc(strlen(scope) + np + 2);
            if (near == NULL) goto done;
            sprintf(near, "%s/%.*s", scope, (int)np, paths[i]);
            if (last != NULL && strcmp(last, near) == 0) {
                link = last_link;
                free(near);
            } else {
                const size_t sc = strlen(scope);
                for (size_t k = strlen(near); k > sc && !link;) {
                    struct stat s;
                    near[k] = '\0';
                    link = lstat(near, &s) == 0 && S_ISLNK(s.st_mode);
                    while (k > sc && near[k - 1] != '/') k--;
                    if (k > sc) k--;                        /* the next parent up */
                }
                sprintf(near, "%s/%.*s", scope, (int)np, paths[i]);
                free(last);
                last = near;
                last_link = link;
            }
        }
        if (link) { cls[i] = GC_UNTRACKED; continue; }
        ask[nask++] = i;
    }

    for (int tries = 0; nask > 0; tries++) {
        if (tries == 8) goto done;
        in.n = 0;
        for (size_t a = 0; a < nask; a++) {
            const size_t i = ask[a];
            if (put(&in, prefix, pl) == -1 || put(&in, paths[i], lens[i]) == -1 ||
                (dir[i] && put(&in, "/", 1) == -1) || put(&in, "", 1) == -1)
                goto done;
        }
        const char *tmp = getenv("TMPDIR");
        char tpl[PATH_MAX];
        snprintf(tpl, sizeof tpl, "%s/belay-gitclass.XXXXXX", tmp != NULL && tmp[0] == '/' ? tmp : "/tmp");
        const int fd = mkstemp(tpl);
        if (fd == -1) goto done;
        unlink(tpl);
        size_t w = 0;
        while (w < in.n) {
            const ssize_t r = write(fd, in.p + w, in.n - w);
            if (r <= 0) break;
            w += (size_t)r;
        }
        if (w != in.n || lseek(fd, 0, SEEK_SET) != 0) { close(fd); goto done; }
        char *cia[] = { "git", "-c", "core.fsmonitor=false", "-C", top, "check-ignore", "-z", "--stdin", NULL };
        ci.n = 0;
        const int r = run_git(cia, fd, &ci, err, sizeof err);
        close(fd);
        if (r == 0 || r == 1) {
            nig = 0;
            if (split(&ci, &ig, &nig, &cig) == -1) goto done;
            if (nig > 0) qsort(ig, nig, sizeof *ig, cmp);
            for (size_t a = 0; a < nask; a++) {
                const size_t i = ask[a];
                full.n = 0;
                if (put(&full, prefix, pl) == -1 || put(&full, paths[i], lens[i]) == -1 ||
                    (dir[i] && put(&full, "/", 1) == -1))
                    goto done;
                cls[ask[a]] = has(ig, nig, full.p) ? GC_IGNORED : GC_UNTRACKED;
            }
            nask = 0;
            break;
        }
        /* a path git refuses: it alone is untracked, the rest asked again */
        const char *q = strstr(err, "athspec '");
        if (q == NULL) goto done;
        q += 9;
        const char *e = strchr(q, '\'');
        if (e == NULL) goto done;
        size_t ql = (size_t)(e - q), found = nask;
        while (ql > 0 && q[ql - 1] == '/') ql--;
        for (size_t a = 0; a < nask && found == nask; a++) {
            const size_t i = ask[a];
            size_t fl = pl + lens[i];
            if (fl == ql && memcmp(q, prefix, pl < ql ? pl : ql) == 0 && memcmp(q + pl, paths[i], lens[i]) == 0)
                found = a;
        }
        if (found == nask) goto done;
        cls[ask[found]] = GC_UNTRACKED;
        ask[found] = ask[--nask];
    }
    memcpy(out, cls, n);
    rc = 0;
done:
    free(cls);
    free(todo);
    free(ask);
    free(last);
    free(tr);
    free(ig);
    free(rp.p);
    free(lf.p);
    free(lt.p);
    free(in.p);
    free(ci.p);
    free(full.p);
    return rc;
}

/* The stream of `cat-file --batch`: "NAME blob SIZE", the bytes and a newline,
 * or "NAME missing", one after another. */
struct batch {
    const struct git_blobs *to;
    size_t i, n;
    char line[160];
    size_t at;                  /* in line */
    bool body;                  /* in an object's bytes */
    uint64_t left;              /* of them, and the newline after */
};

static int batch_feed(void *ctx, const char *d, size_t n) {
    struct batch *b = ctx;
    while (n > 0) {
        if (b->body) {
            const uint64_t bytes = b->left - 1;                 /* without the newline */
            const size_t k = (uint64_t)n < b->left ? n : (size_t)b->left, k_bytes = (uint64_t)k < bytes ? k : (size_t)bytes;
            if (k_bytes > 0) b->to->data(b->to->ctx, b->i, d, k_bytes);
            b->left -= k;
            d += k;
            n -= k;
            if (b->left > 0) continue;
            b->to->end(b->to->ctx, b->i);
            b->body = false;
            b->i++;
            continue;
        }
        const char c = *d++;
        n--;
        if (c != '\n') {
            if (b->at + 1 >= sizeof b->line) return -1;
            b->line[b->at++] = c;
            continue;
        }
        b->line[b->at] = '\0';
        b->at = 0;
        if (b->i >= b->n) return -1;
        char name[72], type[16];
        unsigned long long size;
        const int got = sscanf(b->line, "%71s %15s %llu", name, type, &size);
        if (got < 3 || size > INT64_MAX) { b->i++; continue; }          /* missing */
        b->body = true;
        b->left = (uint64_t)size + 1;
        b->to->begin(b->to->ctx, b->i, (uint64_t)size);
    }
    return 0;
}

int git_told(const char *dir, const char *const *args, const char *in, size_t n, char **said) {
    int p[2];
    char err[256], *argv[24] = { "git", "-c", "core.fsmonitor=false", "-C", (char *)(uintptr_t)dir, "--no-replace-objects" };
    size_t k = 6;
    struct buf out = { 0 };
    while (*args != NULL && k + 1 < sizeof argv / sizeof argv[0]) argv[k++] = (char *)(uintptr_t)*args++;
    *said = NULL;
    if (*args != NULL || n > GIT_TOLD_MAX || pipe(p) != 0) return -1;
    for (int i = 0; i < 2; i++) fcntl(p[i], F_SETFD, FD_CLOEXEC);
    size_t at = 0;                              /* a pipe holds that much with nobody reading */
    for (ssize_t w; at < n && ((w = write(p[1], in + at, n - at)) > 0 || (w == -1 && errno == EINTR));) at += w > 0 ? (size_t)w : 0;
    close(p[1]);
    const int rc = at == n ? run_git(argv, p[0], &out, err, sizeof err) : -1;
    close(p[0]);
    if (out.n > 0 && put(&out, "", 1) == 0) *said = out.p;
    else free(out.p);
    return rc;
}

int git_blobs(const char *dir, const char (*oids)[41], size_t n, const struct git_blobs *to) {
    const char *tmp = getenv("TMPDIR");
    char tpl[PATH_MAX], git_dir[PATH_MAX + 32], err[256];
    if (snprintf(tpl, sizeof tpl, "%s/belay-git.XXXXXX", tmp != NULL && tmp[0] == '/' ? tmp : "/tmp") >= (int)sizeof tpl ||
        snprintf(git_dir, sizeof git_dir, "--git-dir=%s/.git", dir) >= (int)sizeof git_dir)
        return -1;
    const int fd = mkstemp(tpl);
    if (fd == -1) return -1;
    unlink(tpl);
    fcntl(fd, F_SETFD, FD_CLOEXEC);
    struct batch b = { .to = to, .n = n };
    struct buf out = { .feed = batch_feed, .ctx = &b };
    char *argv[] = { "git", git_dir, "-c", "core.fsmonitor=false", "--no-replace-objects", "cat-file", "--batch", NULL };
    int rc = 0;
    for (size_t i = 0; i < n && rc == 0; i++) {
        char line[42];
        snprintf(line, sizeof line, "%.40s\n", oids[i]);
        for (size_t at = 0; at < 41 && rc == 0;) {
            const ssize_t w = write(fd, line + at, 41 - at);
            if (w > 0) at += (size_t)w;
            else if (w == -1 && errno != EINTR) rc = -1;
        }
    }
    if (rc == 0 && lseek(fd, 0, SEEK_SET) == -1) rc = -1;
    if (rc == 0 && run_git(argv, fd, &out, err, sizeof err) != 0) rc = -1;
    close(fd);
    return rc;
}

char *git_says(const char *dir, const char *const *args, const char *in, size_t in_n, size_t *n) {
    const char *tmp = getenv("TMPDIR");
    char tpl[PATH_MAX], err[256], *argv[24] = { "git", "-c", "core.fsmonitor=false", "-C", (char *)(uintptr_t)dir, "--no-replace-objects" };
    size_t k = 6;
    struct buf out = { 0 };
    int fd = -1;
    *n = 0;
    while (*args != NULL && k + 1 < sizeof argv / sizeof argv[0]) argv[k++] = (char *)(uintptr_t)*args++;
    if (*args != NULL) return NULL;
    if (in_n > 0) {
        if (snprintf(tpl, sizeof tpl, "%s/belay-git.XXXXXX", tmp != NULL && tmp[0] == '/' ? tmp : "/tmp") >= (int)sizeof tpl || (fd = mkstemp(tpl)) == -1) return NULL;
        unlink(tpl);
        fcntl(fd, F_SETFD, FD_CLOEXEC);
        for (size_t at = 0; at < in_n;) {
            const ssize_t w = write(fd, in + at, in_n - at);
            if (w > 0) at += (size_t)w;
            else if (w == -1 && errno != EINTR) { close(fd); return NULL; }
        }
        if (lseek(fd, 0, SEEK_SET) == -1) { close(fd); return NULL; }
    }
    const int rc = run_git(argv, fd, &out, err, sizeof err);
    if (fd >= 0) close(fd);
    if (rc != 0 || put(&out, "", 1) == -1) { free(out.p); return NULL; }
    *n = out.n - 1;
    return out.p;
}

/* ---- one question at a time ---- */

struct git_ask {
    pid_t pid;                                  /* 0: not started */
    int in, out;                                /* our ends; -1: no answer any more */
    size_t at, n;                               /* of `got`, what is not read yet */
    char got[4096], dir[];
};

struct git_ask *git_ask_open(const char *dir) {
    const size_t k = strlen(dir) + 1;
    struct git_ask *g = malloc(sizeof *g + k);
    if (g == NULL) return NULL;
    *g = (struct git_ask){ .in = -1, .out = -1 };
    memcpy(g->dir, dir, k);
    return g;
}

static void ask_end(struct git_ask *g) {
    if (g->in >= 0) close(g->in);
    if (g->out >= 0) close(g->out);
    g->in = g->out = -1;
    if (g->pid > 0) ended(g->pid);
    g->pid = -1;
}

static void ask_begin(struct git_ask *g) {
    int in[2] = { -1, -1 }, out[2] = { -1, -1 };
    char *argv[] = { "git", "-c", "core.fsmonitor=false", "-C", g->dir, "--no-replace-objects", "cat-file", "--batch-check", NULL };
    char **env = child_env();
    const int nul = open("/dev/null", O_WRONLY | O_CLOEXEC);
    g->pid = -1;
    gitclass_runs++;
    if (env != NULL && nul >= 0 && pipe(in) == 0 && pipe(out) == 0) {
        fcntl(in[1], F_SETFD, FD_CLOEXEC);
        fcntl(out[0], F_SETFD, FD_CLOEXEC);
        fcntl(in[0], F_SETFD, FD_CLOEXEC);
        fcntl(out[1], F_SETFD, FD_CLOEXEC);
        posix_spawn_file_actions_t fa;
        posix_spawn_file_actions_init(&fa);
        posix_spawn_file_actions_adddup2(&fa, in[0], 0);
        posix_spawn_file_actions_adddup2(&fa, out[1], 1);
        posix_spawn_file_actions_adddup2(&fa, nul, 2);
        if (posix_spawnp(&g->pid, "git", &fa, NULL, argv, env) != 0) g->pid = -1;
        posix_spawn_file_actions_destroy(&fa);
    }
    if (g->pid > 0) { g->in = in[1]; g->out = out[0]; in[1] = out[0] = -1; }
    for (int i = 0; i < 2; i++) {
        if (in[i] >= 0) close(in[i]);
        if (out[i] >= 0) close(out[i]);
    }
    if (nul >= 0) close(nul);
    free(env);
}

/* The next line of git's, without its end; -1: there is none. */
static int ask_line(struct git_ask *g, char *line, size_t cap) {
    for (size_t k = 0;;) {
        while (g->at < g->n) {
            const char c = g->got[g->at++];
            if (c == '\n') { line[k] = '\0'; return 0; }
            if (k + 1 < cap) line[k++] = c;
        }
        struct pollfd p = { g->out, POLLIN, 0 };
        if (!speaks(&p, 1)) return -1;
        const ssize_t r = read(g->out, g->got, sizeof g->got);
        if (r == 0 || (r == -1 && errno != EINTR)) return -1;
        g->at = 0;
        g->n = r > 0 ? (size_t)r : 0;
    }
}

int git_ask(struct git_ask *g, const char *name, char oid[65]) {
    const size_t n = strlen(name);
    char line[128], type[16];
    unsigned long long size;
    int end = 0;
    if (g->pid == 0 && !g_silent) ask_begin(g);
    if (g->in < 0 || g_silent || n == 0 || strchr(name, '\n') != NULL) return -1;
    char *q = malloc(n + 1);
    if (q == NULL) return -1;
    memcpy(q, name, n);
    q[n] = '\n';
    bool ok = true;
    for (size_t at = 0; at <= n && ok;) {
        const ssize_t w = write(g->in, q + at, n + 1 - at);
        if (w > 0) at += (size_t)w;
        else ok = w == -1 && errno == EINTR;
    }
    free(q);
    if (!ok || ask_line(g, line, sizeof line) == -1) { ask_end(g); return -1; }
    /* `OID TYPE SIZE`; or the name again, which may look like anything, and `missing` */
    const size_t k = strcspn(line, " ");
    if ((k != 40 && k != 64) || strspn(line, "0123456789abcdef") != k || sscanf(line + k, " %15s %llu%n", type, &size, &end) != 2 ||
        line[k + (size_t)end] != '\0')
        return 0;
    memcpy(oid, line, k);
    oid[k] = '\0';
    return 1;
}

void git_ask_close(struct git_ask *g) {
    if (g != NULL && g->pid > 0) ask_end(g);
    free(g);
}
