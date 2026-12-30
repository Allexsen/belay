#define _GNU_SOURCE
#include "watch/lost_int.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "belay/error.h"
#include "belay/hash.h"
#include "interp/gitfmt.h"
#include "util/derived.h"
#include "watch/gitindex.h"
#include "watch/undo_apply.h"

/* ---- SH-4 ---- */

static bool ends(const char *s, size_t n, const char *w) {
    const size_t k = strlen(w);
    return n >= k && memcmp(s + n - k, w, k) == 0;
}

static bool is(const char *s, size_t n, const char *w) { return strlen(w) == n && memcmp(s, w, n) == 0; }

bool made_dir(const char *path, size_t n) {
    static const char *const DIRS[] = {
        ".git", "build", "_build", ".build", "dist", "out", "target", "obj", "Debug", "Release", "CMakeFiles", "DerivedData",
        "coverage", "htmlcov", "test-results", "playwright-report", ".cache", ".nyc_output", ".output", ".eggs", ".vite", ".astro",
        ".angular", ".docusaurus", ".dart_tool", ".stack-work", ".hypothesis", ".ipynb_checkpoints", ".vs", "vendor", "Pods",
        "tmp", "temp", ".tmp",
    };
    size_t at = 0;
    for (const char *sl; (sl = memchr(path + at, '/', n - at)) != NULL; at = (size_t)(sl - path) + 1) {
        const char *d = path + at;
        const size_t dn = (size_t)(sl - d);
        if (derived_name(d, dn) || ends(d, dn, ".egg-info") || ends(d, dn, ".dSYM") || (dn > 12 && memcmp(d, "cmake-build-", 12) == 0)) return true;
        for (size_t i = 0; i < sizeof DIRS / sizeof DIRS[0]; i++)
            if (is(d, dn, DIRS[i])) return true;
        if (at >= 6 && memcmp(d - 6, ".yarn/", 6) == 0 && (at == 6 || d[-7] == '/') && (is(d, dn, "cache") || is(d, dn, "unplugged"))) return true;
    }
    return false;
}

bool made_again(const char *path, size_t n) {
    static const char *const ENDS[] = {
        ".log", ".tmp", ".temp", ".swp", ".swo", ".pid", ".lock", ".pyc", ".pyo", ".o", ".obj", ".lo", ".la", ".a", ".lib", ".so",
        ".dylib", ".dll", ".exe", ".pdb", ".ilk", ".gch", ".pch", ".dwo", ".rlib", ".rmeta", ".class", ".beam", ".hi", ".gcda",
        ".gcno", ".gcov", ".profraw", ".profdata", ".lcov", ".coverprofile", ".tsbuildinfo", ".js.map", ".css.map", ".aux", ".bbl",
        ".blg", ".fls", ".fdb_latexmk", ".synctex.gz", ".toc", ".lof", ".lot", "-journal", "-wal", "-shm", "~",
    };
    static const char *const NAMES[] = {
        ".DS_Store", ".coverage", "coverage.xml", "coverage.out", ".eslintcache", ".stylelintcache", "CMakeCache.txt",
        "cmake_install.cmake", "compile_commands.json", "install_manifest.txt",
    };
    size_t fn = 0;
    while (fn < n && path[n - 1 - fn] != '/') fn++;
    const char *f = path + n - fn;
    if (made_dir(path, n) || is(f, fn, ".git")) return true;
    for (size_t i = 0; i < sizeof ENDS / sizeof ENDS[0]; i++)
        if (ends(f, fn, ENDS[i])) return true;
    for (size_t i = 0; i < sizeof NAMES / sizeof NAMES[0]; i++)
        if (is(f, fn, NAMES[i])) return true;
    return false;
}

/* What a compiler wrote, by the content's first bytes: a program or a library, or in a `.d` file, what an object is made of. */
static bool compiled(const char *path, size_t n, const uint8_t *p, size_t len) {
    static const struct { const char *at; size_t n; } MARKS[] = {
        { "\x7f" "ELF", 4 }, { "MZ", 2 }, { "!<arch>", 7 }, { "\0asm", 4 }, { "\xfe\xed\xfa\xce", 4 }, { "\xce\xfa\xed\xfe", 4 },
        { "\xfe\xed\xfa\xcf", 4 }, { "\xcf\xfa\xed\xfe", 4 }, { "\xca\xfe\xba\xbe", 4 }, { "\xbe\xba\xfe\xca", 4 },
    };
    for (size_t i = 0; i < sizeof MARKS / sizeof MARKS[0]; i++)
        if (len >= MARKS[i].n && memcmp(p, MARKS[i].at, MARKS[i].n) == 0) return true;
    if (!ends(path, n, ".d")) return false;
    const uint8_t *nl = memchr(p, '\n', len);
    const size_t line = nl != NULL ? (size_t)(nl - p) : len;
    for (size_t i = 0; i + 3 <= line; i++)
        if (memcmp(p + i, ".o:", 3) == 0 || (i + 5 <= line && memcmp(p + i, ".obj:", 5) == 0)) return true;
    return false;
}

/* ---- the paths an index lists, with git's names for their contents ---- */

static void idx_free(struct widx *x) {
    free(x->v);
    free(x->bytes);
    memset(x, 0, sizeof *x);
}

static void idx_entry(void *ctx, const struct gitindex_entry *e) {
    struct widx *x = ctx;
    if (x->n == x->cap) {
        const size_t c = x->cap ? x->cap * 2 : 1024;
        struct wname *q = realloc(x->v, c * sizeof *q);
        if (q == NULL) { x->bad = true; return; }
        x->v = q;
        x->cap = c;
    }
    if (x->len + e->len > x->room) {
        const size_t c = (x->room + e->len) * 2;
        char *q = realloc(x->bytes, c);
        if (q == NULL) { x->bad = true; return; }
        x->bytes = q;
        x->room = c;
    }
    memcpy(x->bytes + x->len, e->path, e->len);
    struct wname *w = &x->v[x->n++];
    *w = (struct wname){ .n = (uint32_t)e->len, .len = (uint8_t)e->oid_len };       /* .p: once no name moves */
    memcpy(w->oid, e->oid, e->oid_len);
    x->len += e->len;
}

static int name_cmp(const void *a, const void *b) {
    const struct wname *x = a, *y = b;
    const int c = memcmp(x->p, y->p, x->n < y->n ? x->n : y->n);
    return c ? c : (x->n > y->n) - (x->n < y->n);
}

/* The index in the fd, closed. */
#define INDEX_MAX ((off_t)512 << 20)
static void idx_read(struct widx *x, int fd) {
    struct stat s;
    uint8_t *buf = NULL;
    size_t got = 0;
    ssize_t k = 0;
    if (fd < 0) return;
    if (fstat(fd, &s) == 0 && S_ISREG(s.st_mode) && s.st_size > 0 && s.st_size < INDEX_MAX && (buf = malloc((size_t)s.st_size)) != NULL)
        while (got < (size_t)s.st_size && ((k = read(fd, buf + got, (size_t)s.st_size - got)) > 0 || (k == -1 && errno == EINTR)))
            got += k > 0 ? (size_t)k : 0;
    close(fd);
    for (size_t oid = 20; buf != NULL && oid <= 32 && !x->read; oid += 12) {
        x->n = x->len = 0;
        x->bad = false;
        x->read = gitindex_each(buf, got, oid, idx_entry, x) == 0 && !x->bad;
    }
    free(buf);
    if (!x->read) x->n = 0;
    size_t at = 0;
    for (size_t i = 0; i < x->n; i++) { x->v[i].p = x->bytes + at; at += x->v[i].n; }
    if (x->n > 1) qsort(x->v, x->n, sizeof *x->v, name_cmp);
}

/* What the index says of the path, `n` bytes below its root. */
static const struct wname *idx_find(const struct widx *x, const char *rel, size_t n) {
    const struct wname key = { .p = rel, .n = (uint32_t)n };
    return x->n == 0 ? NULL : bsearch(&key, x->v, x->n, sizeof *x->v, name_cmp);
}

/* ---- the step ---- */

static int nomem(void) {
    belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
    return -1;
}

struct wlost *lost_open(const struct state *st, long then, int64_t then_ns, const char *before, int64_t before_ns, const char *after,
                        lost_users users, void *users_ctx) {
    struct wlost *l = calloc(1, sizeof *l);
    if (l == NULL) { nomem(); return NULL; }
    l->st = st;
    l->before = before;
    l->before_ns = before_ns;
    l->users = users;
    l->users_ctx = users_ctx;
    l->in_then.paths = true;
    l->after = after;
    l->then_id = then;
    l->then_ns = then_ns;
    return l;
}

/* Whether what was there when the user last spoke can be read. */
bool lost_then_on(struct wlost *l) {
    struct checkpoint c;
    if (l->asked) return l->on;
    l->asked = true;
    if (l->then_id > 0 && state_checkpoint(l->st, l->then_id, &c) == 1 && c.created_ns == l->then_ns &&
        state_check_manifest(l->st, l->then_id) == 0 && manifest_acquire(l->st, l->then_id, &l->mf) == 0) {
        l->on = belay_manifest_open(l->mf.path, &l->then.r) == 0;
        if (!l->on) l->then.r = NULL;
    }
    belay_err_clear();
    return l->on;
}

/* keep/git, read when first asked: a line for each content of a repository. */
static struct gitsrc *git_of(struct wlost *l) {
    if (!l->git_open && gitsrc_open(l->st, &l->git) == -1) belay_err_clear();
    l->git_open = true;
    return &l->git;
}

void lost_close(struct wlost *l) {
    if (l == NULL) return;
    belay_manifest_close(l->then.r);
    manifest_release(&l->mf);
    gitsrc_close(&l->git);
    for (size_t i = 0; i < l->n_repo; i++) free(l->repo[i].root);
    free(l->repo);
    idx_free(&l->was);
    for (int i = 0; i < 2; i++) git_ask_close(l->ask[i].git);
    free(l->own);
    contents_free(&l->in_after);
    contents_free(&l->in_then);
    finder_free(&l->at_after);
    for (size_t i = 0; i < l->n_tree; i++) free(l->tree[i]);
    free(l->tree);
    for (size_t i = 0; i < l->n_ref; i++) free(l->ref[i]);
    free(l->ref);
    ucopy_done();
    free(l);
}

/* The entry of one path, from a manifest read to it. */
bool lost_entry_at(const char *manifest, const char *path, struct belay_entry *out) {
    struct cli_cursor c = { 0 };
    const struct belay_entry *e = belay_manifest_open(manifest, &c.r) == 0 ? cli_entry_of(&c, path, strlen(path)) : NULL;
    if (e != NULL) memcpy(out, e, sizeof *out);
    belay_manifest_close(c.r);
    belay_err_clear();
    return e != NULL;
}

/* belay's copy of a small file as a checkpoint has it: malloc'd, a NUL after it; NULL with *len 0 when there is none. */
#define LOG_MAX (16u << 20)
static char *text_of(struct wlost *l, const struct belay_entry *e, size_t *len) {
    *len = 0;
    if (!content_whole(e) || e->size == 0 || e->size > LOG_MAX) return NULL;
    const int fd = ucopy_open(l->st, e->sha256_hex, e->size);
    char *p = fd >= 0 ? malloc((size_t)e->size + 1) : NULL;
    ssize_t k = 0;
    while (p != NULL && *len < e->size && ((k = read(fd, p + *len, (size_t)e->size - *len)) > 0 || (k == -1 && errno == EINTR))) *len += k > 0 ? (size_t)k : 0;
    if (fd >= 0) close(fd);
    if (p != NULL && *len == e->size) { p[*len] = '\0'; return p; }
    free(p);
    *len = 0;
    return NULL;
}

char *lost_text_at(struct wlost *l, const char *manifest, const char *path, size_t *len) {
    static struct belay_entry e;
    *len = 0;
    return lost_entry_at(manifest, path, &e) ? text_of(l, &e, len) : NULL;
}

/* ---- the repositories of before the step ---- */

/* The root of the repository whose index `path` is, malloc'd: what `.git/index` is below. For a submodule's,
 * `.git/modules/NAME/index`, *module, and the root is where its config says its files are (module_root). NULL: no index. */
static char *root_of(const char *path, bool *module) {
    static const char END[] = "/index";
    const size_t n = strlen(path);
    if (n < sizeof ".git/index" - 1 || strcmp(path + n - (sizeof END - 1), END) != 0) return NULL;
    const char *git = strncmp(path, ".git/", 5) == 0 ? path : strstr(path, "/.git/");
    if (git == NULL) return NULL;
    size_t top = (size_t)(git - path);
    git += *git == '/';
    *module = strncmp(git, ".git/modules/", 13) == 0;
    if (!*module && strcmp(git, ".git/index") != 0) return NULL;
    if (*module) top = n - (sizeof END - 1);                            /* its own `.git`, till its config is read */
    char *root = malloc(top + 1);
    if (root == NULL) return NULL;
    memcpy(root, path, top);
    root[top] = '\0';
    return root;
}

/* `rel`, as seen from the directory `from`, both below the top: into out. false when it leads out of it. */
static bool joined(const char *from, const char *rel, char out[PATH_MAX * 2]) {
    size_t n = strlen(from);
    if (n + strlen(rel) + 2 > PATH_MAX * 2 || rel[0] == '/') return false;
    memcpy(out, from, n + 1);
    while (*rel != '\0') {
        const size_t c = strcspn(rel, "/");
        if (c == 2 && rel[0] == '.' && rel[1] == '.') {
            if (n == 0) return false;
            while (n > 0 && out[n - 1] != '/') n--;
            if (n > 0) n--;
        } else if (c > 0 && !(c == 1 && rel[0] == '.')) {
            if (n > 0) out[n++] = '/';
            memcpy(out + n, rel, c);
            n += c;
        }
        rel += c + (rel[c] == '/');
    }
    out[n] = '\0';
    return true;
}

/* A submodule's root, from `worktree = PATH` in the config of its `.git/modules/NAME` before the step. */
static void module_root(struct wlost *l, struct wrepo *q) {
    char at[PATH_MAX * 2], to[PATH_MAX * 2];
    size_t len;
    snprintf(at, sizeof at, "%s/config", q->root);
    char *text = lost_text_at(l, l->before, at, &len);
    char *w = text != NULL ? strstr(text, "worktree = ") : NULL;
    if (w != NULL) {
        w += sizeof "worktree = " - 1;
        w[strcspn(w, "\r\n")] = '\0';
        char *root = joined(q->root, w, to) ? strdup(to) : NULL;
        if (root != NULL) { free(q->root); q->root = root; }
    }
    free(text);
}

static int deeper(const void *a, const void *b) {
    const size_t x = strlen(((const struct wrepo *)a)->root), y = strlen(((const struct wrepo *)b)->root);
    return (x < y) - (x > y);
}

/* 0, or -1 with belay_err. */
int lost_repos(struct wlost *l) {
    struct belay_manifest_reader *r;
    const struct belay_entry *e;
    int got;
    if (l->have_repo) return 0;
    if (belay_manifest_open(l->before, &r) == -1) return -1;
    while ((got = belay_manifest_next_ref(r, &e)) == 1) {
        const size_t n = e->type == BELAY_T_REG ? strlen(e->path) : 0;
        if (n < 10 || strcmp(e->path + n - 6, "/index") != 0) continue;
        bool module;
        char *root = root_of(e->path, &module);
        if (root == NULL) continue;
        struct wrepo *q = realloc(l->repo, (l->n_repo + 1) * sizeof *q);
        if (q == NULL) { free(root); got = nomem(); break; }
        l->repo = q;
        q += l->n_repo++;
        *q = (struct wrepo){ .root = root, .module = module, .whole = content_whole(e), .size = e->size };
        if (e->has_hash) memcpy(q->sha, e->sha256_hex, sizeof q->sha);
    }
    belay_manifest_close(r);
    if (got == -1) return -1;
    for (size_t i = 0; i < l->n_repo; i++)
        if (l->repo[i].module) module_root(l, &l->repo[i]);
    if (l->n_repo > 1) qsort(l->repo, l->n_repo, sizeof *l->repo, deeper);
    l->have_repo = true;
    return 0;
}

static bool under(const char *path, const char *root) {
    const size_t n = strlen(root);
    return n == 0 || (strncmp(path, root, n) == 0 && path[n] == '/');
}

void lost_in_repo(const char *root, const char *rel, char out[PATH_MAX * 2]) {
    snprintf(out, PATH_MAX * 2, "%s%s%s", root, root[0] != '\0' ? "/" : "", rel);
}

/* The commit HEAD's log names last, hex; "" when it says none. */
static void last_commit(const char *log, size_t len, char hex[65]) {
    hex[0] = '\0';
    while (len > 0 && log[len - 1] == '\n') len--;
    size_t at = len;
    while (at > 0 && log[at - 1] != '\n') at--;
    const char *sp = memchr(log + at, ' ', len - at);
    if (sp == NULL) return;
    const size_t n = strspn(sp + 1, "0123456789abcdef");
    if ((n == 40 || n == 64) && sp[1 + n] == ' ') { memcpy(hex, sp + 1, n); hex[n] = '\0'; }
}

/* Whether the after checkpoint has the log of HEAD `sha` under another path than `at`. */
static bool log_elsewhere(struct wlost *l, const char *at, const char *sha) {
    struct belay_manifest_reader *r;
    const struct belay_entry *e;
    bool found = false;
    if (belay_manifest_open(l->after, &r) == -1) { belay_err_clear(); return false; }
    while (!found && belay_manifest_next_ref(r, &e) == 1) {
        const size_t n = strlen(e->path);
        found = n > 10 && strcmp(e->path + n - 10, "/logs/HEAD") == 0 && e->has_hash && strcmp(e->sha256_hex, sha) == 0 && strcmp(e->path, at) != 0;
    }
    belay_manifest_close(r);
    belay_err_clear();
    return found;
}

/* Whether what the commit names is to be had again: a remote-tracking branch named it before the step, or, in a repository
 * that has a remote, a tag. */
static bool on_remote(struct wlost *l, const char *root, const char *commit) {
    char at[PATH_MAX * 2], packed[PATH_MAX * 2];
    struct belay_manifest_reader *r;
    const struct belay_entry *e;
    bool found = false;
    size_t len;
    lost_in_repo(root, ".git/config", at);
    char *config = lost_text_at(l, l->before, at, &len);
    const bool remote = config != NULL && strstr(config, "[remote \"") != NULL;
    free(config);
    if (!remote) return false;
    lost_in_repo(root, ".git/refs/", at);
    lost_in_repo(root, ".git/packed-refs", packed);
    if (belay_manifest_open(l->before, &r) == -1) { belay_err_clear(); return false; }
    while (!found && belay_manifest_next_ref(r, &e) == 1) {
        if (e->type != BELAY_T_REG) continue;
        const bool pack = strcmp(e->path, packed) == 0;
        if (!pack && (strncmp(e->path, at, strlen(at)) != 0 || strncmp(e->path + strlen(at), "heads/", 6) == 0)) continue;
        char *p = text_of(l, e, &len);
        for (const char *c = p; c != NULL && !found && (c = strstr(c, commit)) != NULL; c++)
            found = !pack || (c > p && c[-1] == '^') ||                         /* what an annotated tag names */
                    strncmp(c + strlen(commit), " refs/remotes/", 14) == 0 || strncmp(c + strlen(commit), " refs/tags/", 11) == 0;
        free(p);
    }
    belay_manifest_close(r);
    belay_err_clear();
    return found;
}

/* The one kept open for the repository in `dir`; NULL on memory. */
struct asker *lost_asker(struct wlost *l, const char *dir) {
    for (int i = 0; i < 2; i++)
        if (l->ask[i].git != NULL && strcmp(l->ask[i].dir, dir) == 0) return &l->ask[i];
    struct git_ask *g = strlen(dir) < PATH_MAX ? git_ask_open(dir) : NULL;
    if (g == NULL) return NULL;
    struct asker *a = &l->ask[l->ask_next];
    l->ask_next = !l->ask_next;
    git_ask_close(a->git);
    *a = (struct asker){ .git = g, .wide = NOT_ASKED };
    memcpy(a->dir, dir, strlen(dir) + 1);
    return a;
}

/* SH-5: whether the repository in `dir` has the commit, or it cannot be told. */
static bool commit_there(struct wlost *l, const char *dir, const char *commit) {
    struct asker *a = lost_asker(l, dir);
    char said[65];
    const int has = a != NULL ? git_ask(a->git, commit, said) : -1;
    if (has != -1) return has == 1;
    uint8_t oid[GIT_OID_LEN];                           /* no answer: belay's own look, among sha1 names of its own objects */
    struct gitobj *o = strlen(commit) == 2 * GIT_OID_LEN && git_unhex(commit, 2 * GIT_OID_LEN, oid) == 0 ? gitsrc_repo(git_of(l), dir) : NULL;
    return o == NULL || !gitobj_tells(o) || gitobj_has(o, oid);
}

/* SH-5: what became of the repository whose `.git` is `root`'s. Asked once for each. */
void lost_fate_of(struct wlost *l, struct wrepo *q) {
    static struct belay_entry b, a, log_b;
    char git[PATH_MAX * 2], log[PATH_MAX * 2], abs[PATH_MAX * 2], commit[65] = "";
    if (q->fate != REPO_UNASKED) return;
    q->fate = REPO_THERE;
    lost_in_repo(q->root, ".git", git);
    lost_in_repo(q->root, ".git/logs/HEAD", log);
    if (q->module || !lost_entry_at(l->before, git, &b) || b.type != BELAY_T_DIR) return;        /* its objects are elsewhere */
    const bool there = lost_entry_at(l->after, git, &a) && a.type == BELAY_T_DIR;
    size_t len = 0;
    char *was = lost_entry_at(l->before, log, &log_b) ? text_of(l, &log_b, &len) : NULL;
    if (was != NULL) last_commit(was, len, commit);
    if (!there) {
        q->fate = REPO_GONE;
        q->history = commit[0] != '\0';
    } else if (commit[0] != '\0') {
        size_t n;
        char *is = lost_text_at(l, l->after, log, &n);
        const size_t line = strcspn(was, "\n");
        const bool anew = !lost_entry_at(l->after, log, &a) || (is != NULL && is[strspn(is, "0")] == ' ' && strncmp(is, was, line + 1) != 0);      /* its first entry comes from no commit */
        free(is);
        snprintf(abs, sizeof abs, "%s%s%s", l->st->scope.path, q->root[0] != '\0' ? "/" : "", q->root);
        if (anew && !commit_there(l, abs, commit)) {
            q->fate = REPO_REPLACED;
            q->history = true;
        }
    }
    if (q->history && log_elsewhere(l, log, log_b.sha256_hex)) {
        q->fate = REPO_MOVED;
        q->history = false;
    }
    if (q->history && q->root[0] != '\0' && on_remote(l, q->root, commit)) q->history = false;
    free(was);
}

/* The nearest repository above the path before the step, or NULL. */
static struct wrepo *repo_above(struct wlost *l, const char *path) {
    if (lost_repos(l) == -1) { belay_err_clear(); return NULL; }
    for (size_t i = 0; i < l->n_repo; i++)
        if (under(path, l->repo[i].root)) return &l->repo[i];
    return NULL;
}

/* ---- SH-4a ---- */

/* git's name for a content, in either of its hashes. */
struct blob { bool wide; struct belay_sha1 a; struct belay_sha256 b; };
static void blob_put(struct blob *c, const void *p, size_t n) {
    if (c->wide) belay_sha256_update(&c->b, p, n);
    else belay_sha1_update(&c->a, p, n);
}
static void blob_begin(struct blob *c, bool wide, uint64_t size) {
    char head[32];
    c->wide = wide;
    if (wide) belay_sha256_init(&c->b);
    else belay_sha1_init(&c->a);
    blob_put(c, head, (size_t)snprintf(head, sizeof head, "blob %llu", (unsigned long long)size) + 1);
}
static void blob_end(struct blob *c, uint8_t oid[32]) {
    if (c->wide) belay_sha256_final(&c->b, oid);
    else belay_sha1_final(&c->a, oid);
}

/* Of the `size` bytes in the fd, read from its start; with `less` of them left out: the CR of each CRLF. *crlf: how many of
 * those there are. */
static bool named_by_git(int fd, uint64_t size, uint64_t less, bool wide, uint8_t oid[32], uint64_t *crlf) {
    static unsigned char buf[256 * 1024];
    struct blob c;
    uint64_t got = 0;
    ssize_t k;
    bool cr = false;                                    /* the last byte was one, and is not yet hashed */
    if (lseek(fd, 0, SEEK_SET) == -1) return false;
    *crlf = 0;
    blob_begin(&c, wide, size - less);
    while ((k = read(fd, buf, sizeof buf)) != 0) {
        if (k == -1) { if (errno == EINTR) continue; break; }
        got += (uint64_t)k;
        for (size_t i = 0; i < (size_t)k; i++) {
            if (cr) {
                if (buf[i] == '\n') ++*crlf;
                if (buf[i] != '\n' || less == 0) blob_put(&c, "\r", 1);
                cr = false;
            }
            const unsigned char *at = memchr(buf + i, '\r', (size_t)k - i);
            const size_t end = at != NULL ? (size_t)(at - buf) : (size_t)k;
            blob_put(&c, buf + i, end - i);
            cr = at != NULL;
            i = end;
        }
    }
    if (cr) blob_put(&c, "\r", 1);
    blob_end(&c, oid);
    return k == 0 && got == size;
}

void lost_names_of(struct wlost *l, const char *path, const struct belay_entry *e, bool wide, struct names *w, bool *copy) {
    w->n = 0;
    w->own = false;
    *copy = false;
    if (e->type == BELAY_T_LNK && e->has_link_target) {
        struct blob c;
        blob_begin(&c, wide, e->link_target_len);
        blob_put(&c, e->link_target, e->link_target_len);
        blob_end(&c, w->oid[w->n++]);
        w->own = true;
        return;
    }
    if (!content_whole(e)) return;
    int fd = ucopy_open(l->st, e->sha256_hex, e->size);
    *copy = fd >= 0;
    if (fd < 0 && path != NULL) fd = content_now(l->st->scope.path, path, e);
    if (fd >= 0) {
        uint64_t crlf, again;
        w->own = named_by_git(fd, e->size, 0, wide, w->oid[0], &crlf);
        w->n = w->own;
        if (w->own && crlf > 0 && named_by_git(fd, e->size, crlf, wide, w->oid[1], &again)) w->n = 2;
        close(fd);
    } else if (!wide) {
        const struct gitrec *g = gitsrc_find(git_of(l), e->sha256_hex);
        if (g != NULL) { memcpy(w->oid[0], g->oid, sizeof g->oid); w->own = true; w->n = 1; }
    }
    char p[200];
    const int n = snprintf(p, sizeof p, "version https://git-lfs.github.com/spec/v1\noid sha256:%s\nsize %llu\n", e->sha256_hex,
                           (unsigned long long)e->size);
    struct blob c;
    blob_begin(&c, wide, (uint64_t)n);
    blob_put(&c, p, (size_t)n);
    blob_end(&c, w->oid[w->n++]);
}

/* ---- git, asked (SH-4a) ---- */

/* The path on the disk, for next_repo. */
static bool on_disk(const struct wlost *l, const char *path, char dir[PATH_MAX * 2]) {
    return snprintf(dir, PATH_MAX * 2, "%s/%s", l->st->scope.path, path) < PATH_MAX * 2;
}

/* The next directory above `dir` that has a `.git` now, into it. */
bool lost_next_repo(char dir[PATH_MAX * 2]) {
    for (char *sl; (sl = strrchr(dir, '/')) != NULL && sl != dir;) {
        char git[PATH_MAX * 2 + 8];
        struct stat s;
        *sl = '\0';
        snprintf(git, sizeof git, "%s/.git", dir);
        if (lstat(git, &s) == 0) return true;
    }
    return false;
}

bool lost_repo_of(struct wlost *l, const char *path, char dir[PATH_MAX * 2], const char **rel, char commit[65]) {
    if (!on_disk(l, path, dir) || !lost_next_repo(dir)) return false;
    const size_t top = strlen(l->st->scope.path), n = strlen(dir);
    commit[0] = '\0';
    if (n < top) {
        *rel = l->st->scope.path + n + 1;               /* the watched directory's own path in it, and the file's below */
        static char at[PATH_MAX * 2];
        snprintf(at, sizeof at, "%s/%s", *rel, path);
        *rel = at;
        memcpy(commit, "HEAD", 5);
        return true;
    }
    *rel = path + (n > top ? n - top : 0);
    char log[PATH_MAX * 2];
    size_t len;
    lost_in_repo(n > top ? dir + top + 1 : "", ".git/logs/HEAD", log);
    char *t = lost_text_at(l, l->before, log, &len);
    if (t != NULL) last_commit(t, len, commit);
    belay_err_clear();
    free(t);
    return true;
}

/* What `commit` has at the path `rel`, "" the index: git_ask's answer. */
static int at_path(struct asker *a, const char *commit, const char *rel, char oid[65]) {
    static char name[PATH_MAX * 2 + 80];
    return a != NULL && snprintf(name, sizeof name, "%s:%s", commit, rel) < (int)sizeof name ? git_ask(a->git, name, oid) : -1;
}

/* Whether its names are of sha256: such a repository knows the empty tree by this one. */
bool lost_names_wide(struct asker *a) {
    char oid[65];
    if (a->wide == NOT_ASKED) a->wide = git_ask(a->git, "6ef19b41225c5369f1c104d45d8d85efa9b057b53b14b4b9b939dd74decc5321", oid) == 1 ? YES : NO;
    return a->wide == YES;
}

/* What is at the path is in the index or in HEAD's commit, by git's answer. *above: there is a repository above it. */
static bool listed_now(struct wlost *l, const char *path, bool *above) {
    char dir[PATH_MAX * 2];
    char oid[65];
    *above = on_disk(l, path, dir) && lost_next_repo(dir);
    if (!*above) return false;
    char abs[PATH_MAX * 2];
    on_disk(l, path, abs);
    struct asker *a = lost_asker(l, dir);
    return at_path(a, "", abs + strlen(dir) + 1, oid) == 1 || at_path(a, "HEAD", abs + strlen(dir) + 1, oid) == 1;
}

/* What the path had in the index of before the step. *had: there was one; *unread: it is not at hand. */
static const struct wname *listed_before(struct wlost *l, const char *path, bool *had, bool *unread) {
    struct wrepo *q = repo_above(l, path);
    *had = *unread = false;
    if (q == NULL) return NULL;
    *had = true;
    if (q->root[0] == '\0') {
        lost_fate_of(l, q);
        if (q->fate != REPO_THERE) return NULL;         /* it lists nothing any more */
    }
    if (!l->was.asked || strcmp(l->was.root, q->root) != 0) {
        idx_free(&l->was);
        l->was.asked = true;
        snprintf(l->was.root, sizeof l->was.root, "%s", q->root);
        if (q->whole) idx_read(&l->was, ucopy_open(l->st, q->sha, q->size));
    }
    *unread = !l->was.read;
    const size_t skip = strlen(q->root) + (q->root[0] != '\0');
    return idx_find(&l->was, path + skip, strlen(path) - skip);
}

/* Whether git has the content of the entry, which is at `path`. *copy: whether belay does. */
enum has { HAS_NOT, HAS, HAS_UNSURE };
static bool looked_up(struct wlost *l, const char *path, const struct names *nm) {
    static char dir[PATH_MAX * 2];
    for (size_t i = 0; i < nm->n; i++)
        if (gitsrc_above(l->st, git_of(l), path, nm->oid[i], dir)) return true;
    return false;
}
static enum has objects_have(struct wlost *l, const char *path, const struct belay_entry *e, const struct names *nm) {
    static char dir[PATH_MAX * 2];
    enum has has = HAS_NOT;
    if (looked_up(l, path, nm)) return HAS;                     /* belay's own look: what it finds is there */
    if (!on_disk(l, path, dir)) return HAS_NOT;
    while (lost_next_repo(dir)) {                                    /* what it does not, git may have all the same */
        struct asker *a = lost_asker(l, dir);
        struct names wide;
        bool copy;
        const bool w = a != NULL && lost_names_wide(a);
        if (w) lost_names_of(l, path, e, true, &wide, &copy);
        const struct names *by = w ? &wide : nm;
        int said = 0;
        for (size_t i = 0; i < by->n && said != -1; i++) {
            char hex[65], oid[65];
            belay_hex_encode(hex, by->oid[i], w ? 32 : GIT_OID_LEN);
            said = a != NULL ? git_ask(a->git, hex, oid) : -1;
            if (said == 1) return HAS;
        }
        if (said == -1 && !gitobj_tells(gitsrc_repo(git_of(l), dir))) has = HAS_UNSURE;
    }
    return has;
}
#define READ_MOST (64u << 20)
int lost_content_is(const char *dir, const char *oid, const struct belay_entry *e) {
    const char *const size[] = { "cat-file", "-s", oid, NULL }, *const blob[] = { "cat-file", "blob", oid, NULL };
    uint8_t is[2][BELAY_SHA256_DIGEST_LEN];
    char hex[65];
    size_t n;
    char *p = git_says(dir, size, NULL, 0, &n);
    const unsigned long long len = p != NULL ? strtoull(p, NULL, 10) : 0;
    free(p);
    if (len == 0 || len > e->size) return 0;
    if (len > READ_MOST) return len == e->size ? -1 : 0;
    if ((p = git_says(dir, blob, NULL, 0, &n)) == NULL) return 0;
    struct belay_sha256 c[2];                                   /* as it is, and as `core.autocrlf` brings it back */
    for (int k = 0; k < 2; k++) belay_sha256_init(&c[k]);
    belay_sha256_update(&c[0], p, n);
    for (size_t i = 0, to; i < n; i = to) {
        const char *nl = memchr(p + i, '\n', n - i);
        to = nl != NULL ? (size_t)(nl - p) + 1 : n;
        const bool lone = nl != NULL && (nl == p || nl[-1] != '\r');
        belay_sha256_update(&c[1], p + i, to - i - lone);
        if (lone) belay_sha256_update(&c[1], "\r\n", 2);
    }
    for (volatile char *q = p; n > 0; n--) *q++ = 0;            /* it may be a file of keys */
    free(p);
    bool same = false;
    for (int k = 0; k < 2; k++) {
        belay_sha256_final(&c[k], is[k]);
        belay_hex_encode(hex, is[k], sizeof is[k]);
        same |= strcmp(hex, e->sha256_hex) == 0;
    }
    return same;
}

/* SH-4a: whether git took the content in the step, or it is stashed: 1, 0, or -1. */
#define TOOK_MAX 16u
static const char *home_of(struct wlost *l, const char *path);
static bool inside(const struct wlost *l, const char *home, const char *name, char out[PATH_MAX * 2]);
static char *outside_log(const char *path, size_t *n);
struct took { char v[TOOK_MAX][65]; size_t n; };                /* the last ones, in a ring */
static int took_line(const struct git_reflog_entry *e, void *ctx) {
    struct took *t = ctx;
    if (e->oid_len <= 64) snprintf(t->v[t->n++ % TOOK_MAX], sizeof t->v[0], "%.*s", (int)e->oid_len, e->new_oid);
    return 0;
}
/* The entries of the stash of `home`'s repository, whose worktrees share it, as a checkpoint has them; of a log that lies outside
 * the directory, as it is now: false. */
static bool stashed(struct wlost *l, const char *home, const char *manifest, struct took *t) {
    static char at[PATH_MAX * 2], git[PATH_MAX];
    size_t n = 0;
    snprintf(git, sizeof git, "%s", home);
    char *w = strstr(git, "/.git/worktrees/");
    if (w != NULL) w[sizeof "/.git" - 1] = '\0';
    const bool in = inside(l, git, "logs/refs/stash", at);
    char *log = in ? lost_text_at(l, manifest, at, &n) : snprintf(at, sizeof at, "%s/logs/refs/stash", git) < (int)sizeof at ? outside_log(at, &n) : NULL;
    t->n = 0;
    if (log != NULL) git_reflog_each(log, n, took_line, t, NULL);
    free(log);
    return in;
}
static int took(struct wlost *l, const char *path, const struct belay_entry *e) {
    static struct took t[2];                                    /* HEAD's; the stash's */
    static char dir[PATH_MAX * 2];
    const char *home = home_of(l, path);
    if (home == NULL || !content_whole(e) || !on_disk(l, path, dir) || !lost_next_repo(dir)) return 0;
    t[0].n = 0;
    size_t from, n;
    char *log = lost_log_gained(l, home, &from, &n);
    if (log != NULL) git_reflog_each(log + from, n, took_line, &t[0], NULL);
    free(log);
    stashed(l, home, l->after, &t[1]);
    belay_err_clear();
    struct asker *a = lost_asker(l, dir);
    char abs[PATH_MAX * 2], oid[65], name[72];
    on_disk(l, path, abs);
    int is = 0;
    for (size_t i = 0; i < 2; i++)
        for (size_t j = 0; j < t[i].n && j < TOOK_MAX && is != 1; j++)
            for (int third = 0; third <= (int)i && is != 1; third++) {      /* of an entry of the stash: the untracked files */
                snprintf(name, sizeof name, "%.64s%s", t[i].v[j], third ? "^3" : "");
                const int k = at_path(a, name, abs + strlen(dir) + 1, oid) == 1 ? lost_content_is(dir, oid, e) : 0;
                if (k != 0) is = k;
            }
    return is;
}

static enum has git_has(struct wlost *l, const char *path, const struct belay_entry *e, bool *copy) {
    struct names nm;
    lost_names_of(l, path, e, false, &nm, copy);
    const enum has has = objects_have(l, path, e, &nm);
    if (has == HAS) return HAS;
    bool above, had, unread;
    if (!nm.own && listed_now(l, path, &above)) return HAS;
    const struct wname *was = listed_before(l, path, &had, &unread);
    if (!nm.own) {
        const int by = was != NULL ? 1 : took(l, path, e);
        return by == 1 ? HAS : by == -1 || (had && unread) || (above && !had) ? HAS_UNSURE : has;
    }
    if (was == NULL) return has;
    if (was->len == 32) { bool again; lost_names_of(l, path, e, true, &nm, &again); }
    for (size_t i = 0; i < nm.n; i++)
        if (memcmp(nm.oid[i], was->oid, was->len) == 0) return HAS;
    return has;
}

/* Whether the after checkpoint has the content somewhere: 1, 0 or -1. */
static int elsewhere(struct wlost *l, const char *hex) {
    const struct content *at;
    size_t n;
    return contents_find(&l->in_after, l->after, hex, &at, &n) == -1 ? -1 : n > 0;
}

/* SH-2: a path that was not there when the user last spoke, with this content before the step: whether it is a file of the
 * user's of then, moved or copied since, whose own path is there no more; for edits (SH-3), whoever's. 1, 0 or -1. */
static int was_named(struct wlost *l, const char *hex, bool edits) {
    const struct belay_entry *e;
    const struct content *at;
    size_t n;
    if (contents_find(&l->in_then, l->mf.path, hex, &at, &n) == -1) return -1;
    for (size_t i = 0; i < n; i++) {
        const int there = finder_at(&l->at_after, l->after, at[i].path, &e);
        if (there == -1) return -1;
        if (there == 1) continue;
        const int u = edits ? 1 : l->users(l->users_ctx, at[i].path);
        if (u != 0) return u;
    }
    return 0;
}

/* ---- where the repository of a path keeps its log and index ---- */

/* The `.git` the path's repository is kept in, on the disk now: a worktree's own, a submodule's in .git/modules. */
static const char *home_of(struct wlost *l, const char *path) {
    char dir[PATH_MAX * 2];
    if (snprintf(dir, sizeof dir, "%s/%s", l->st->scope.path, path) >= (int)sizeof dir) return NULL;
    char *sl = strrchr(dir, '/');
    if (sl == NULL) return NULL;
    *sl = '\0';
    if (!l->home_asked || strcmp(l->home_of, dir) != 0) {
        l->home_asked = true;
        snprintf(l->home_of, sizeof l->home_of, "%s", dir);
        if (!gitobj_dir_above(dir, l->home)) l->home[0] = '\0';
    }
    return l->home[0] != '\0' ? l->home : NULL;
}

/* `name` in it, as a path of the watched directory; false when it lies outside. */
static bool inside(const struct wlost *l, const char *home, const char *name, char out[PATH_MAX * 2]) {
    const size_t n = strlen(l->st->scope.path);
    if (strncmp(home, l->st->scope.path, n) != 0 || home[n] != '/') return false;
    return snprintf(out, PATH_MAX * 2, "%s/%s", home + n + 1, name) < PATH_MAX * 2;
}

/* Whether what lies outside the directory was written since the before checkpoint. */
static bool written_since(const struct wlost *l, const char *abs) {
    struct stat s;
    if (stat(abs, &s) == -1) return false;
#ifdef __APPLE__
    return (int64_t)s.st_mtimespec.tv_sec * 1000000000LL + s.st_mtimespec.tv_nsec >= l->before_ns;
#else
    return (int64_t)s.st_mtim.tv_sec * 1000000000LL + s.st_mtim.tv_nsec >= l->before_ns;
#endif
}

/* SH-3: whether git wrote the index of the path's repository in the step, as `checkout`, `restore` and `reset` do. */
static bool index_of(struct wlost *l, const char *home) {
    static struct belay_entry b, a;
    char at[PATH_MAX * 2];
    if (inside(l, home, "index", at)) {
        const bool was = lost_entry_at(l->before, at, &b), is = lost_entry_at(l->after, at, &a);
        return is && (!was || b.mtime_ns != a.mtime_ns || b.ctime_ns != a.ctime_ns || b.ino != a.ino || b.size != a.size);
    }
    snprintf(at, sizeof at, "%s/index", home);
    return written_since(l, at);
}

static bool index_written(struct wlost *l, const char *path) {
    const char *home = home_of(l, path);
    if (home == NULL) return false;
    if (l->indexed == NOT_ASKED || strcmp(l->index_in, home) != 0) {
        snprintf(l->index_in, sizeof l->index_in, "%s", home);
        l->indexed = index_of(l, home) ? YES : NO;
    }
    return l->indexed == YES;
}

/* ---- a database (SH-3a) ---- */

/* The bytes in use of the database in the fd, closed: its size less its free pages. false: it is none. */
static bool in_use(int fd, uint64_t size, uint64_t *used) {
    uint8_t h[40];
    size_t got = 0;
    ssize_t k = 0;
    if (lseek(fd, 0, SEEK_SET) == 0)
        while (got < sizeof h && ((k = read(fd, h + got, sizeof h - got)) > 0 || (k == -1 && errno == EINTR))) got += k > 0 ? (size_t)k : 0;
    close(fd);
    if (got < sizeof h || memcmp(h, "SQLite format 3", 16) != 0) return false;
    const uint64_t page = h[16] == 0 && h[17] == 1 ? 65536 : (uint64_t)h[16] << 8 | h[17];
    const uint64_t unused = ((uint64_t)h[36] << 24 | (uint64_t)h[37] << 16 | (uint64_t)h[38] << 8 | h[39]) * page;
    *used = size > unused ? size - unused : 0;
    return true;
}

/* Whether `used` is at most half of what the content has in use, `least` or more; all of one that belay has no copy of. */
static bool halved(struct wlost *l, const struct belay_entry *was, uint64_t used, uint64_t least) {
    uint64_t had = was->size;
    if (had < least || used > had / 2) return false;
    const int fd = content_whole(was) ? ucopy_open(l->st, was->sha256_hex, was->size) : -1;
    return (fd < 0 || in_use(fd, was->size, &had)) && had >= least && used <= had / 2;
}

/* Whether the step took half of what a database had in use, or more; *used: what is left. */
#define DATA_LEAST 65536u
static bool data_gone(struct wlost *l, const char *path, const struct belay_entry *before, const struct belay_entry *after, uint64_t *used) {
    if (before->size == 0 || before->size % 512 != 0 || after->size % 512 != 0) return false;         /* most files are done with here */
    int fd = content_now(l->st->scope.path, path, after);
    if (fd < 0 && content_whole(after)) fd = ucopy_open(l->st, after->sha256_hex, after->size);
    return fd >= 0 && in_use(fd, after->size, used) && halved(l, before, *used, 1);
}

/* ---- an item ---- */

static const char REPO_WHY[] = "the repository and its history";

static int item(struct wflag *f, const char *path, size_t n, const char *what, const char *why) {
    char *shown = flag_shown(path, n);
    const size_t cap = (shown != NULL ? strlen(shown) : 0) + 64;
    char *text = shown != NULL ? malloc(cap) : NULL;
    if (text == NULL) { free(shown); return nomem(); }
    snprintf(text, cap, "%s %s (%s)", shown, what, why);
    *f = (struct wflag){ .kind = WK_LOST, .note = false, .text = text, .path_len = strlen(shown), .path = path_id(path, n) };
    free(shown);
    return 1;
}

bool lost_undoable(const struct wflag *f) {
    const int w = lost_words(f);
    return w >= 0 ? w % 3 == 0 : f->kind == WK_LOST && !lost_repo(f) && f->path_len == 0 && strncmp(f->text, "push ", 5) != 0;
}

bool lost_repo(const struct wflag *f) { return f->kind == WK_LOST && strstr(f->text, REPO_WHY) != NULL; }

int lost_words(const struct wflag *f) {
    if (f->kind != WK_LOST || lost_repo(f) || f->path_len == 0) return -1;
    const char *w = f->text + f->path_len;
    const int what = strncmp(w, " removed", 8) == 0 ? 0 : strncmp(w, " emptied", 8) == 0 ? 1 : strncmp(w, " lost data", 10) == 0 ? 3 : 2;
    return 3 * what + (strstr(w, "not in git)") != NULL ? 0 : strstr(w, "not in git, no copy)") != NULL ? 1 : 2);
}

/* SH-5: a `.git` removed, or one whose log of HEAD begins again. */
static int repo_record(struct wlost *l, const char *path, size_t n, const char *word, struct wflag *f) {
    static const char LOG[] = "/logs/HEAD";
    const size_t ln = sizeof LOG - 1;
    const bool gone = strcmp(word, "removed") == 0, log = ends(path, n, LOG);
    const size_t g = log ? n - ln : n;                                  /* the `.git`'s */
    if ((!gone && !(log && strcmp(word, "modified") == 0)) || !ends(path, g, ".git") || (g > 4 && path[g - 5] != '/')) return 0;
    if (lost_repos(l) == -1) return -1;
    for (size_t i = 0; i < l->n_repo; i++) {
        struct wrepo *q = &l->repo[i];
        const size_t rn = strlen(q->root);
        if (q->module || rn != (g > 4 ? g - 5 : 0) || memcmp(q->root, path, rn) != 0) continue;
        lost_fate_of(l, q);
        if (!q->history || (q->fate == REPO_GONE) == log) return 0;     /* said of the `.git`, once */
        if (rn > 0) {                       /* below the top: one the user had, and no call of the session's made */
            static struct belay_entry e;
            char git[PATH_MAX * 2];
            lost_in_repo(q->root, ".git", git);
            if (!lost_then_on(l) || !lost_entry_at(l->mf.path, git, &e)) return 0;
            const int u = l->users(l->users_ctx, git);
            if (u != 1) return u;
        }
        return item(f, path, g, q->fate == REPO_GONE ? "removed" : "replaced", REPO_WHY);
    }
    return 0;
}

int lost_record(struct wlost *l, const char *path, size_t n, const char *word, const struct belay_entry *before,
                const struct belay_entry *after, struct wflag *f) {
    const int repo = repo_record(l, path, n, word, f);
    if (repo != 0) return repo;
    const bool removed = strcmp(word, "removed") == 0, modified = strcmp(word, "modified") == 0;
    if ((!removed && !modified) || made_again(path, n) || before == NULL || before->type != BELAY_T_REG) return 0;
    const bool emptied = modified && after != NULL && after->type == BELAY_T_REG && after->size == 0 && before->size > 0;
    const bool gone = removed || emptied;
    bool copy = false, other, data = false;
    uint64_t used = 0;
    if (!gone) {
        if (after == NULL || after->type != BELAY_T_REG) return 0;
        const bool back = content_whole(after) && content_whole(before) && strcmp(after->sha256_hex, before->sha256_hex) != 0 && index_written(l, path) &&
                          git_has(l, path, before, &other) != HAS && git_has(l, path, after, &other) == HAS;            /* SH-3 */
        if (!back && !(data = data_gone(l, path, before, after, &used))) return 0;                                        /* SH-3a */
    }
    if (!lost_then_on(l)) return 0;
    /* what was there when the user last spoke, here or under another name */
    const struct belay_entry *then = cli_entry_of(&l->then, path, n);
    const bool renamed = then == NULL;
    if (renamed) {
        if (!content_whole(before) || before->size == 0) return 0;
        const int was = was_named(l, before->sha256_hex, !gone && !data);
        if (was != 1) return was;
        then = before;
    }
    if (then->type != BELAY_T_REG || then->size == 0 || (data && !halved(l, then, used, DATA_LEAST))) return 0;
    const enum has has = git_has(l, path, then, &copy);
    if (has == HAS || (has == HAS_UNSURE && (!gone || copy))) return 0;
    for (int i = 0; i < 2; i++) {                               /* moved or copied, as it was or as it has become */
        const struct belay_entry *e = i == 0 ? then : before;
        const int moved = content_whole(e) && e->size > 0 ? elsewhere(l, e->sha256_hex) : 0;
        if (moved != 0) return moved == 1 ? 0 : -1;
    }
    if (copy) {                                                 /* SH-4, by its content */
        uint8_t head[512];
        const int fd = ucopy_open(l->st, then->sha256_hex, then->size);
        const ssize_t k = fd >= 0 && lseek(fd, 0, SEEK_SET) == 0 ? read(fd, head, sizeof head) : 0;
        if (fd >= 0) close(fd);
        if (k > 0 && compiled(path, n, head, (size_t)k)) return 0;
    } else if (!data && then->size > BELAY_KEEP_MAX_BYTES_DEFAULT && (then->mode & S_IXUSR)) return 0;
    if ((gone || data) && !renamed) {                                     /* one that a call of the session's made is the session's */
        const int u = l->users(l->users_ctx, path);
        if (u != 1) return u;
    }
    return item(f, path, n, removed ? "removed" : emptied ? "emptied" : data ? "lost data" : "changed back",
                has == HAS_UNSURE ? "no copy" : gone || data ? copy ? "not in git" : "not in git, no copy" : copy ? "edits not in git" : "edits not in git, no copy");
}

/* ---- SH-6 ---- */

/* An entry of the step's log: git's, by an operation that brings what a commit has, or one of the others. */
#define OWN_MAX 256u
static int log_entry(const struct git_reflog_entry *e, void *ctx) {
    static const char *const OPS[] = { "pull", "merge", "checkout", "rebase", "reset", "cherry-pick", "am", "clone" };
    struct wlost *l = ctx;
    size_t w = 0;
    while (w < e->operation_len && e->operation[w] != ' ') w++;
    for (size_t i = 0; i < sizeof OPS / sizeof OPS[0]; i++)
        if (is(e->operation, w, OPS[i])) { l->moved = YES; return 0; }
    const bool merge = is(e->operation, e->operation_len, "commit (merge)");
    if (merge) l->moved = YES;
    if (e->operation_len == 0 && strspn(e->old_oid, "0") >= e->oid_len) return 0;           /* where a new worktree's begins */
    struct own *q = l->n_own <= OWN_MAX ? realloc(l->own, (l->n_own + 1) * sizeof *q) : NULL;
    if (q == NULL) return 1;
    l->own = q;
    q += l->n_own++;
    *q = (struct own){ .merge = merge };
    memcpy(q->from, e->old_oid, e->oid_len);
    memcpy(q->to, e->new_oid, e->oid_len);
    return 0;
}

static int str_cmp(const void *a, const void *b) { return strcmp(*(char *const *)a, *(char *const *)b); }

/* The directories of the worktrees one checkpoint has: those with a `.git` that is a file naming a `.git/worktrees/`. */
static int trees_of(struct wlost *l, const char *manifest, char ***out, size_t *n) {
    struct belay_manifest_reader *r;
    const struct belay_entry *e;
    int got;
    if (belay_manifest_open(manifest, &r) == -1) return -1;
    while ((got = belay_manifest_next_ref(r, &e)) == 1) {
        const size_t k = e->type == BELAY_T_REG ? strlen(e->path) : 0;
        if (k < 6 || strcmp(e->path + k - 5, "/.git") != 0) continue;
        size_t len;
        char *p = text_of(l, e, &len);
        const bool tree = p != NULL && strncmp(p, "gitdir: ", 8) == 0 && strstr(p, ".git/worktrees/") != NULL;
        free(p);
        char **q = tree ? realloc(*out, (*n + 1) * sizeof *q) : NULL;
        if (!tree) continue;
        if (q != NULL) *out = q;
        if (q == NULL || (q[*n] = strndup(e->path, k - 5)) == NULL) { belay_manifest_close(r); return nomem(); }
        ++*n;
    }
    belay_manifest_close(r);
    if (*n > 1) qsort(*out, *n, sizeof **out, str_cmp);
    return got;
}

/* Whether the path is below a worktree of git's that the step made or removed. */
static bool in_new_worktree(struct wlost *l, const char *path) {
    if (!l->have_tree) {
        char **was = NULL, **is = NULL;
        size_t n = 0, m = 0;
        l->have_tree = true;
        if (trees_of(l, l->before, &was, &n) == -1 || trees_of(l, l->after, &is, &m) == -1) belay_err_clear();
        l->tree = calloc(n + m + 1, sizeof *l->tree);
        for (size_t i = 0, j = 0; l->tree != NULL && (i < n || j < m);) {
            const int c = i == n ? 1 : j == m ? -1 : strcmp(was[i], is[j]);
            if (c == 0) { i++; j++; continue; }
            char **one = c < 0 ? &was[i++] : &is[j++];
            l->tree[l->n_tree++] = *one;
            *one = NULL;
        }
        for (size_t i = 0; i < n; i++) free(was[i]);
        for (size_t i = 0; i < m; i++) free(is[i]);
        free(was);
        free(is);
    }
    for (size_t i = 0; i < l->n_tree; i++)
        if (under(path, l->tree[i])) return true;
    return false;
}

bool lost_with_repo(struct wlost *l, const char *path) {
    const char *g = strncmp(path, ".git/", 5) == 0 ? path : strstr(path, "/.git/");
    if (g == NULL || lost_repos(l) == -1) { belay_err_clear(); return false; }
    const size_t rn = (size_t)(g - path);
    for (size_t i = 0; i < l->n_repo; i++) {
        struct wrepo *q = &l->repo[i];
        if (q->module || strlen(q->root) != rn || memcmp(q->root, path, rn) != 0) continue;
        lost_fate_of(l, q);
        return q->fate != REPO_THERE;
    }
    return false;
}

/* The log's entries made at `since` or later: where they begin. An entry: two ids, who, `> `, the seconds. */
static size_t since_of(const char *log, size_t len, int64_t since) {
    size_t at = 0;
    while (at < len) {
        const char *nl = memchr(log + at, '\n', len - at);
        const size_t end = nl != NULL ? (size_t)(nl - log) : len;
        const char *who = memchr(log + at, '>', end - at);
        if (who != NULL && strtoll(who + 1, NULL, 10) >= since) return at;
        at = end + 1;
    }
    return len;
}

/* Whether something was stashed or taken out again in the step: the stash's log, which a repository's worktrees share. */
static bool stash_moved(struct wlost *l, const char *home) {
    static struct belay_entry b, a;
    char git[PATH_MAX], at[PATH_MAX * 2];
    snprintf(git, sizeof git, "%s", home);
    char *w = strstr(git, "/.git/worktrees/");
    if (w != NULL) w[sizeof "/.git" - 1] = '\0';
    if (inside(l, git, "logs/refs/stash", at)) {
        const bool was = lost_entry_at(l->before, at, &b), is = lost_entry_at(l->after, at, &a);
        return was != is || (was && (b.size != a.size || (b.has_hash && a.has_hash && strcmp(b.sha256_hex, a.sha256_hex) != 0)));
    }
    snprintf(at, sizeof at, "%s/logs/refs/stash", git);
    if (written_since(l, at)) return true;
    snprintf(at, sizeof at, "%s/logs/refs", git);               /* with the last one taken out, the log goes */
    return written_since(l, at);
}

/* The end of a log that lies outside the directory; its first line may be cut. */
static char *outside_log(const char *path, size_t *n) {
    struct stat s;
    char *b = NULL;
    *n = 0;
    const int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd >= 0 && fstat(fd, &s) == 0 && S_ISREG(s.st_mode) && s.st_size > 0) {
        const off_t at = s.st_size > 65536 ? s.st_size - 65536 : 0;
        const size_t want = (size_t)(s.st_size - at);
        ssize_t k = 0;
        if (lseek(fd, at, SEEK_SET) == at && (b = malloc(want + 1)) != NULL)
            while (*n < want && ((k = read(fd, b + *n, want - *n)) > 0 || (k == -1 && errno == EINTR))) *n += k > 0 ? (size_t)k : 0;
        if (b != NULL) b[*n] = '\0';
    }
    if (fd >= 0) close(fd);
    return b;
}

/* `home`'s own as an absolute path, for one of the watched directory. */
char *lost_log_gained(struct wlost *l, const char *home, size_t *from, size_t *n) {
    char log[PATH_MAX * 2];
    size_t nb = 0, na = 0;
    char *b = NULL;
    bool grew = false;
    if (inside(l, home, "logs/HEAD", log)) {
        char *a = lost_text_at(l, l->before, log, &nb);
        b = lost_text_at(l, l->after, log, &na);
        grew = b != NULL && na > nb && (nb == 0 || memcmp(a, b, nb) == 0);
        free(a);
    } else {                                            /* it lies outside the directory: by the times in it */
        if (snprintf(log, sizeof log, "%s/logs/HEAD", home) >= (int)sizeof log) return NULL;
        b = outside_log(log, &na);
        nb = b != NULL ? since_of(b, na, l->before_ns / 1000000000LL) : 0;
        grew = na > nb;
    }
    *from = nb;
    *n = na - nb;
    if (grew) return b;
    free(b);
    return NULL;
}

/* Whether git moved the HEAD of the path's repository in the step by what brings a commit's files, or the stash; the log's other
 * entries into `own`. */
static bool git_moved(struct wlost *l, const char *path) {
    const char *home = home_of(l, path);
    if (home == NULL) return false;
    if (l->moved != NOT_ASKED && strcmp(l->moved_in, home) == 0) return l->moved == YES;
    snprintf(l->moved_in, sizeof l->moved_in, "%s", home);
    l->moved = NO;
    l->n_own = 0;
    l->stash = stash_moved(l, home);
    size_t from, n;
    char *log = lost_log_gained(l, home, &from, &n);
    snprintf(l->head_was, sizeof l->head_was, "%.*s", log != NULL ? (int)strspn(log + from, "0123456789abcdef") : 0, log != NULL ? log + from : "");
    if (l->stash) l->moved = YES;
    if (log != NULL && git_reflog_each(log + from, n, log_entry, l, NULL) != 0) l->moved = NO;          /* more than can be asked of */
    free(log);
    return l->moved == YES;
}

/* Whether the entry changed what is at the path `rel`. */
static bool changed_it(struct asker *a, const struct own *o, const char *rel) {
    char was[65], is[65], two[65], second[72];
    const int from = at_path(a, o->from, rel, was), to = at_path(a, o->to, rel, is);        /* from no commit: not there */
    if (from == -1 || to == -1) return true;
    if (from == to && (to == 0 || strcmp(was, is) == 0)) return false;
    if (!o->merge) return true;
    snprintf(second, sizeof second, "%s^2", o->to);
    return at_path(a, second, rel, two) != to || (to == 1 && strcmp(two, is) != 0);
}

/* Whether `commit` has at `rel` what is there after the step, or nothing where nothing is; and where git gives no answer. */
static bool as_in(struct asker *a, const char *commit, const char *rel, const struct names *nm, const struct belay_entry *after) {
    char oid[65], hex[65];
    const int k = at_path(a, commit, rel, oid);
    if (k == -1 || after == NULL || k == 0) return k == -1 || (after == NULL && k == 0);
    for (size_t i = 0; i < nm->n; i++) {
        belay_hex_encode(hex, nm->oid[i], strlen(oid) / 2);
        if (strcmp(hex, oid) == 0) return true;
    }
    return false;
}

/* Whether two commits have another thing at `rel`. */
static bool other(struct asker *a, const char *one, const char *two, const char *rel) {
    char x[65], y[65];
    const int i = at_path(a, one, rel, x), j = at_path(a, two, rel, y);
    return i != j || (i == 1 && strcmp(x, y) != 0);
}

bool lost_git_wrote(struct wlost *l, const char *path, bool as_it_was, const struct belay_entry *before, const struct belay_entry *after) {
    static char abs[PATH_MAX * 2], dir[PATH_MAX * 2];
    const struct belay_entry *e = after != NULL ? after : before;
    if (e == NULL || (!git_moved(l, path) && !in_new_worktree(l, path))) return false;
    if (e->type == BELAY_T_DIR) return true;            /* its files say for themselves */
    bool copy;
    if (git_has(l, path, e, &copy) != HAS) return false;
    if (as_it_was || !on_disk(l, path, dir) || !lost_next_repo(dir)) return true;
    /* and none of it is a call's own: committed, or staged beside it */
    struct asker *a = lost_asker(l, dir);
    on_disk(l, path, abs);
    const char *rel = abs + strlen(dir) + 1;
    for (size_t i = 0; i < l->n_own; i++)
        if (changed_it(a, &l->own[i], rel)) return false;
    struct names nm = { .n = 0 };
    if (after != NULL) lost_names_of(l, path, after, a != NULL && lost_names_wide(a), &nm, &copy);
    if (as_in(a, "HEAD", rel, &nm, after)) return true;
    if (after != NULL && l->head_was[0] != '\0' && other(a, l->head_was, "HEAD", rel)) {      /* an edit of the path, and a newer version: a merge */
        struct names was = { .n = 0 };
        if (before != NULL) lost_names_of(l, path, before, a != NULL && lost_names_wide(a), &was, &copy);
        if (!as_in(a, l->head_was, rel, &was, before)) return true;
    }
    if (!l->stash) return false;
    static struct took t;
    char name[72], parent[72];
    if (!stashed(l, home_of(l, path), l->before, &t)) return true;
    for (size_t j = 0; j < t.n && j < TOOK_MAX; j++) {
        snprintf(parent, sizeof parent, "%.64s^1", t.v[j]);
        if (other(a, t.v[j], parent, rel) && (as_in(a, t.v[j], rel, &nm, after) || (after != NULL && other(a, parent, "HEAD", rel)))) return true;
        snprintf(name, sizeof name, "%.64s^3", t.v[j]);
        if (after != NULL && as_in(a, name, rel, &nm, after)) return true;
    }
    return false;
}
