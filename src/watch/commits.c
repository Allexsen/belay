#define _GNU_SOURCE
#include "watch/commits.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "belay/error.h"
#include "belay/hash.h"
#include "interp/gitfmt.h"
#include "watch/lines.h"
#include "watch/lost_int.h"

/* A commit a call let go of, and what is asked of it. */
struct gone {
    struct wlost *l;
    const char *root;
    struct asker *git;
    bool wide;
    char base[80];                      /* what it is compared with; "": nothing */
    bool stash, theirs;                 /* theirs: this entry of the stash was there when the user last spoke */
    bool have_since;
    struct had { char *path; char oid[65]; } *since;            /* each content a commit made since `base` left at a path */
    size_t n_since;
    char *name[3];                      /* the paths whose content is nowhere */
    size_t n;
};

static int nomem(void) {
    belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
    return -1;
}

/* ---- the paths that say where commits are ---- */

/* What a path has after a `.git/`; NULL when there is none. *root: the bytes before the `.git`, its slash left out. */
static const char *in_git(const char *path, size_t *root) {
    const char *g = strncmp(path, ".git/", 5) == 0 ? path : strstr(path, "/.git/");
    if (g == NULL) return NULL;
    *root = (size_t)(g - path);
    return g + (*g == '/') + 5;
}

int commits_saw(struct wlost *l, const char *path) {
    size_t root;
    const char *p = in_git(path, &root);
    if (p == NULL || (strncmp(p, "refs/heads/", 11) != 0 && strncmp(p, "refs/remotes/", 13) != 0 && strcmp(p, "packed-refs") != 0 && strcmp(p, "logs/refs/stash") != 0)) return 0;
    char **q = realloc(l->ref, (l->n_ref + 1) * sizeof *q);
    if (q != NULL) l->ref = q;
    if (q == NULL || (q[l->n_ref] = strdup(path)) == NULL) return nomem();
    l->n_ref++;
    return 0;
}

/* ---- refs, as a checkpoint has them ---- */

struct sought { const char *ref; size_t n; char *oid; };
static int packed_is(const char *ref, size_t n, const char *oid, size_t oid_len, void *ctx) {
    struct sought *s = ctx;
    if (n != s->n || memcmp(ref, s->ref, n) != 0 || oid_len > 64) return 0;
    memcpy(s->oid, oid, oid_len);
    s->oid[oid_len] = '\0';
    return 1;
}

/* What the ref (`refs/heads/x`) is at. false: it is not there, or names another. */
static bool ref_at(struct wlost *l, const char *root, const char *manifest, const char *ref, char oid[65]) {
    char rel[PATH_MAX + 8], at[PATH_MAX * 2];
    const char *v;
    size_t n, k;
    bool sym;
    oid[0] = '\0';
    if (snprintf(rel, sizeof rel, ".git/%s", ref) >= (int)sizeof rel) return false;
    lost_in_repo(root, rel, at);
    char *t = lost_text_at(l, manifest, at, &n);
    if (t != NULL) {
        const bool is = git_ref_value(t, n, &sym, &v, &k) == 0 && !sym && k <= 64;
        if (is) { memcpy(oid, v, k); oid[k] = '\0'; }
        belay_err_clear();
        free(t);
        return is;
    }
    lost_in_repo(root, ".git/packed-refs", at);
    t = lost_text_at(l, manifest, at, &n);
    struct sought s = { ref, strlen(ref), oid };
    if (t != NULL) git_packed_each(t, n, packed_is, &s);
    belay_err_clear();
    free(t);
    return oid[0] != '\0';
}

/* ---- the log of a ref ---- */

struct log { bool reset, push; };

static bool begins(const char *s, size_t n, const char *w) { return n >= strlen(w) && memcmp(s, w, strlen(w)) == 0; }

static int log_line(const struct git_reflog_entry *e, void *ctx) {
    struct log *g = ctx;
    const char *op = e->operation;
    const size_t n = e->operation_len;
    g->reset |= (n == 5 && memcmp(op, "reset", 5) == 0) || begins(e->message, e->message_len, "branch: Reset to");
    g->push |= e->message_len == 14 && memcmp(e->message, "update by push", 14) == 0;
    return 0;
}

/* What the ref's log gained in the step. */
static struct log log_of(struct wlost *l, const char *root, const char *ref) {
    char rel[PATH_MAX + 16], at[PATH_MAX * 2];
    struct log g = { false, false };
    size_t nb, na;
    if (snprintf(rel, sizeof rel, ".git/logs/%s", ref) >= (int)sizeof rel) return g;
    lost_in_repo(root, rel, at);
    char *b = lost_text_at(l, l->before, at, &nb), *a = lost_text_at(l, l->after, at, &na);
    if (a != NULL && na > nb && (nb == 0 || memcmp(a, b, nb) == 0)) git_reflog_each(a + nb, na - nb, log_line, &g, NULL);
    free(a);
    free(b);
    return g;
}

/* ---- git, asked once ---- */

/* The number a git command prints, or -1. */
static long number(const char *dir, const char *const *args) {
    size_t n;
    char *out = git_says(dir, args, NULL, 0, &n), *end;
    const long k = out != NULL ? strtol(out, &end, 10) : -1;
    const bool is = out != NULL && end != out && *end == '\n';
    free(out);
    return is ? k : -1;
}

/* ---- whether its work is there ---- */

static int by_path(const void *a, const void *b) {
    const struct had *x = a, *y = b;
    const int c = strcmp(x->path, y->path);
    return c != 0 ? c : strcmp(x->oid, y->oid);
}

/* `:MODE MODE OID OID STATUS`, a NUL, the path and a NUL, one after another: the next one's contents, NULL for none, and path. */
static bool next_raw(char **at, const char *end, char **old, char **oid, char **path) {
    char *p = *at, *f[5];
    if (p >= end || *p != ':') return false;
    const size_t n = strlen(p);
    f[0] = p + 1;
    for (int i = 1; i < 5; i++) {
        if ((f[i] = strchr(f[i - 1], ' ')) == NULL) return false;
        *f[i]++ = '\0';
    }
    *path = p + n + 1;
    if (*path >= end) return false;
    *at = *path + strlen(*path) + 1;
    *old = strcmp(f[0], "160000") != 0 && strspn(f[2], "0") != strlen(f[2]) ? f[2] : NULL;             /* a submodule's, or not there */
    *oid = strcmp(f[1], "160000") != 0 && strspn(f[3], "0") != strlen(f[3]) ? f[3] : NULL;
    return true;
}

/* Each content that a commit since `base`, reached by what points to anything now, left at a path. 0, or -1. */
#define SINCE_MAX "--max-count=10000"
static int since(struct gone *g) {
    if (g->have_since) return 0;
    g->have_since = true;
    const char *const revs[] = { "rev-list", SINCE_MAX, "--all", g->base[0] != '\0' ? "--not" : NULL, g->base, NULL };
    const char *const tree[] = { "diff-tree", "--stdin", "--no-commit-id", "-r", "-m", "--root", "--raw", "--no-abbrev", "--no-renames", "-z", NULL };
    size_t n, k, cap = 0;
    char *ids = git_says(g->git->dir, revs, NULL, 0, &n);
    char *raw = ids != NULL && n > 0 ? git_says(g->git->dir, tree, ids, n, &k) : NULL, *at = raw, *old, *oid, *path;
    const bool none = ids != NULL && n == 0;
    free(ids);
    if (none) return 0;
    if (raw == NULL) return -1;
    while (next_raw(&at, raw + k, &old, &oid, &path)) {
        if (oid == NULL || strlen(oid) > 64) continue;
        if (g->n_since == cap) {
            struct had *q = realloc(g->since, (cap = cap ? cap * 2 : 256) * sizeof *q);
            if (q == NULL) { free(raw); return -1; }
            g->since = q;
        }
        struct had *h = &g->since[g->n_since];
        if ((h->path = strdup(path)) == NULL) { free(raw); return -1; }
        snprintf(h->oid, sizeof h->oid, "%s", oid);
        g->n_since++;
    }
    free(raw);
    if (g->n_since > 1) qsort(g->since, g->n_since, sizeof *g->since, by_path);
    return 0;
}

/* Whether the entry's content is git's `oid`. */
static bool is_content(struct gone *g, const struct belay_entry *e, const char *oid) {
    struct names nm;
    char hex[65];
    bool copy;
    lost_names_of(g->l, e, g->wide, &nm, &copy);
    for (size_t i = 0; i < nm.n; i++) {
        belay_hex_encode(hex, nm.oid[i], g->wide ? 32 : 20);
        if (strcmp(hex, oid) == 0) return true;
    }
    return false;
}

static bool same_entry(const struct belay_entry *a, const struct belay_entry *b) {
    return a->type == b->type && a->has_hash == b->has_hash && (!a->has_hash || strcmp(a->sha256_hex, b->sha256_hex) == 0);
}

/* ---- by its lines ---- */

/* A text's lines, as numbers: without the spaces around them, each once, the empty ones left out; LONG: four bytes or more. */
#define LONG (UINT64_C(1) << 63)
#define TEXT_MAX (1u << 20)
struct lines { uint64_t *v; size_t n; bool text; };
static int by_number(const void *a, const void *b) {
    const uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}
static bool space(char c) { return c == ' ' || (c >= '\t' && c <= '\r'); }
static struct lines lines_of(const char *p, size_t n) {
    struct lines l = { NULL, 0, n <= TEXT_MAX && memchr(p, '\0', n < 8000 ? n : 8000) == NULL };
    size_t cap = 0, to = 0;
    for (size_t at = 0; l.text && at < n;) {
        const char *nl = memchr(p + at, '\n', n - at);
        size_t b = at, e = nl != NULL ? (size_t)(nl - p) : n;
        at = e + 1;
        while (b < e && space(p[b])) b++;
        while (e > b && space(p[e - 1])) e--;
        if (b == e) continue;
        if (l.n == cap) {
            uint64_t *q = realloc(l.v, (cap = cap ? cap * 2 : 256) * sizeof *q);
            if (q == NULL) { l.text = false; break; }
            l.v = q;
        }
        l.v[l.n++] = path_id(p + b, e - b) | (e - b >= 4 ? LONG : 0);
    }
    if (l.n > 1) qsort(l.v, l.n, sizeof *l.v, by_number);
    for (size_t i = 0; i < l.n; i++)
        if (i == 0 || l.v[i] != l.v[i - 1]) l.v[to++] = l.v[i];
    l.n = to;
    return l;
}
static bool in_lines(const struct lines *l, uint64_t x) { return l->n > 0 && bsearch(&x, l->v, l->n, sizeof x, by_number) != NULL; }

/* `added` becomes what it has and `old` has not; of those the long ones, when there are any. */
static void take_out(struct lines *added, const struct lines *old) {
    size_t to = 0, k = 0;
    for (size_t i = 0; i < added->n; i++)
        if (!in_lines(old, added->v[i])) added->v[to++] = added->v[i];
    while (k < to && !(added->v[k] & LONG)) k++;            /* sorted: the long ones are last */
    added->n = k < to ? to - k : to;
    if (k < to) memmove(added->v, added->v + k, added->n * sizeof *added->v);
}

/* Whether the text has more than half of them. */
static bool has_most(const char *p, size_t n, const struct lines *added) {
    struct lines l = lines_of(p, n);
    size_t k = 0;
    for (size_t i = 0; l.text && i < added->n; i++) k += in_lines(&l, added->v[i]);
    free(l.v);
    return 2 * k > added->n;
}

/* The next of what `cat-file --batch` prints: `OID blob SIZE`, the bytes and a newline. */
static bool next_blob(const char **at, const char *end, const char **p, size_t *n) {
    const char *nl = *at < end ? memchr(*at, '\n', (size_t)(end - *at)) : NULL;
    unsigned long long size;
    if (nl == NULL || sscanf(*at, "%*s blob %llu", &size) != 1 || size >= (size_t)(end - nl)) return false;
    *p = nl + 1;
    *n = (size_t)size;
    *at = *p + size + 1;
    return true;
}

/* Whether what `oid` added to `old` at the path is in a later version of it: 1, 0, or -1. `path`: the file, as belay has it. */
#define VERSIONS_MAX 500u
static int lines_there(struct gone *g, const char *rel, const char *path, const char *old, const char *oid, const char *index) {
    struct wsb ids = { 0 };
    size_t n = 0, lo = 0, hi = g->n_since, k;
    while (lo < hi) {                                       /* the first of the path's */
        const size_t mid = lo + (hi - lo) / 2;
        if (strcmp(g->since[mid].path, rel) < 0) lo = mid + 1;
        else hi = mid;
    }
    wsb_f(&ids, "%s\n", oid);
    if (old != NULL) wsb_f(&ids, "%s\n", old);
    if (index != NULL) wsb_f(&ids, "%s\n", index);
    for (; lo < g->n_since && strcmp(g->since[lo].path, rel) == 0; lo++) {
        wsb_f(&ids, "%s\n", g->since[lo].oid);
        if (++n > VERSIONS_MAX) break;
    }
    const char *const args[] = { "cat-file", "--batch", NULL };
    char *out = !ids.bad && n <= VERSIONS_MAX ? git_says(g->git->dir, args, ids.p, ids.n, &k) : NULL;
    free(ids.p);
    if (out == NULL) return -1;
    const char *at = out, *p;
    size_t len;
    int there = -1;
    struct lines added = { 0 }, was = { .text = true };
    if (next_blob(&at, out + k, &p, &len)) {
        added = lines_of(p, len);
        there = 0;
        if (old != NULL) {
            if (next_blob(&at, out + k, &p, &len)) was = lines_of(p, len);
            else there = -1;                            /* a partial clone's, not fetched */
        }
    }
    if (there == 0 && added.text && was.text) {
        take_out(&added, &was);
        there = added.n == 0;
        while (!there && next_blob(&at, out + k, &p, &len)) there = has_most(p, len, &added);
        char *disk = there ? NULL : lost_text_at(g->l, g->l->after, path, &len);
        if (disk != NULL) there = has_most(disk, len, &added);
        free(disk);
        if (!there && at < out + k) there = -1;
    }
    free(added.v);
    free(was.v);
    free(out);
    return there;
}

/* Whether what it left at `rel`, where what it is compared with has `old`, is nowhere now: 1, 0, or -1 (nobody can tell). */
static int nowhere(struct gone *g, const char *rel, const char *old, const char *oid) {
    static struct belay_entry a, b, t;
    char path[PATH_MAX * 2], name[PATH_MAX + 2], is[65];
    struct wlost *l = g->l;
    lost_in_repo(g->root, rel, path);
    const bool there = lost_entry_at(l->after, path, &a);
    if (there && is_content(g, &a, oid)) return 0;
    if (g->stash) {
        const bool was = lost_entry_at(l->before, path, &b);
        if (was != there || (was && !same_entry(&b, &a))) return 0;             /* taken out, onto something newer */
        if (!g->theirs && !(lost_entry_at(l->mf.path, path, &t) && is_content(g, &t, oid))) return 0;
    }
    if (snprintf(name, sizeof name, ":%s", rel) >= (int)sizeof name) return -1;
    const int in = git_ask(g->git->git, name, is);
    if (in == -1) return -1;
    if (in == 1 && strcmp(is, oid) == 0) return 0;
    if (since(g) == -1) return -1;
    struct had key = { .path = (char *)(uintptr_t)rel };
    snprintf(key.oid, sizeof key.oid, "%s", oid);
    if (g->n_since > 0 && bsearch(&key, g->since, g->n_since, sizeof key, by_path) != NULL) return 0;
    const int by_lines = lines_there(g, rel, path, old, oid, in == 1 ? is : NULL);
    return by_lines == -1 ? -1 : !by_lines;
}

/* The paths a comparison names, asked one by one into g->name and g->n; of a branch, one is enough. 0; -1: nobody can tell. */
#define PATHS_MAX 5000u
static int asked(struct gone *g, const char *const *args) {
    size_t n, k = 0;
    char at_top[PATH_MAX * 2];
    char *raw = git_says(g->git->dir, args, NULL, 0, &n), *at = raw, *old, *oid, *path;
    if (raw == NULL) return -1;
    int rc = 0;
    while (rc == 0 && (g->stash || g->n == 0) && next_raw(&at, raw + n, &old, &oid, &path)) {
        if (++k > PATHS_MAX) rc = -1;
        if (oid == NULL || rc == -1) continue;
        const int no = nowhere(g, path, old, oid);
        if (no == -1) rc = -1;
        if (no != 1) continue;
        lost_in_repo(g->root, path, at_top);
        if (g->n < 3 && (g->name[g->n] = flag_shown(at_top, strlen(at_top))) == NULL) rc = -1;
        g->n++;
    }
    free(raw);
    return rc;
}

static void gone_free(struct gone *g) {
    for (size_t i = 0; i < g->n_since; i++) free(g->since[i].path);
    free(g->since);
    for (size_t i = 0; i < 3; i++) free(g->name[i]);
}

/* The merge base of the two into g->base, "" when they have no commit in common, or `HEAD` has none. false: git gives none. */
static bool based(struct gone *g, const char *commit, const char *other) {
    char both[160], oid[65];
    size_t n;
    if (strcmp(other, "HEAD") == 0 && git_ask(g->git->git, "HEAD", oid) == 0) return true;
    snprintf(both, sizeof both, "%s...%s", commit, other);
    const char *const args[] = { "rev-parse", both, NULL };             /* the two, and a `^` before each base */
    char *out = git_says(g->git->dir, args, NULL, 0, &n);
    if (out == NULL) return false;
    const char *at = strchr(out, '^');
    if (at != NULL) snprintf(g->base, sizeof g->base, "%.*s", (int)strcspn(at + 1, "\n"), at + 1);
    free(out);
    return true;
}

/* Whether the work of the commit, compared with its merge base with `other`, is nowhere. */
static bool work_gone(struct gone *g, const char *commit, const char *other) {
    static const char *const NOTHING[] = { "4b825dc642cb6eb9a060e54bf8d69288fbee4904", "6ef19b41225c5369f1c104d45d8d85efa9b057b53b14b4b9b939dd74decc5321" };     /* a tree git has always */
    if (!based(g, commit, other)) return false;
    const char *const diff[] = { "diff-tree", "-r", "--raw", "--no-abbrev", "--no-renames", "-z", g->base[0] != '\0' ? g->base : NOTHING[g->wide], commit, NULL };
    return asked(g, diff) == 0 && g->n > 0;
}

/* ---- what is said ---- */

static int say(const char *root, const char *what, char *text, commits_add add, void *ctx) {
    char at[PATH_MAX * 2];
    lost_in_repo(root, what, at);
    struct wflag f = { .kind = WK_LOST, .text = text, .path = path_id(at, strlen(at)) };
    if (text == NULL) return nomem();
    if (add(ctx, &f) == 0) return 0;
    free(text);
    return nomem();
}

static char *words(struct wsb *b) {
    if (!b->bad) return b->p;
    free(b->p);
    return NULL;
}

static char *counted(const char *before, long n, const char *after, const char *name, const char *root) {
    char *shown = flag_shown(name, strlen(name)), *in = flag_shown(root, strlen(root));
    struct wsb b = { 0 };
    if (shown != NULL && in != NULL)
        wsb_f(&b, "%s%ld commit%s %s%s%s%s%s", before, n, n == 1 ? "" : "s", after, shown, root[0] != '\0' ? " in " : "", in, root[0] != '\0' ? "/" : "");
    free(shown);
    free(in);
    return words(&b);
}

/* git, in the repository at `root`: one that was there when the user last spoke and is there still, the same. NULL: none. */
static struct asker *git_in(struct wlost *l, const char *root) {
    static struct belay_entry e;
    char at[PATH_MAX * 2], dir[PATH_MAX * 2];
    lost_in_repo(root, ".git", at);
    if (!lost_entry_at(l->mf.path, at, &e) || e.type != BELAY_T_DIR || lost_repos(l) == -1) { belay_err_clear(); return NULL; }
    for (size_t i = 0; i < l->n_repo; i++) {
        if (l->repo[i].module || strcmp(l->repo[i].root, root) != 0) continue;
        lost_fate_of(l, &l->repo[i]);
        if (l->repo[i].fate != REPO_THERE || snprintf(dir, sizeof dir, "%s%s%s", l->st->scope.path, root[0] != '\0' ? "/" : "", root) >= (int)sizeof dir) return NULL;
        return lost_asker(l, dir);
    }
    return NULL;
}

/* ---- a branch ---- */

/* The upstream the config gives the branch: its remote-tracking ref. */
static bool upstream(struct wlost *l, const char *root, const char *name, char ref[PATH_MAX]) {
    char at[PATH_MAX * 2], head[PATH_MAX + 16], remote[256] = "", merge[PATH_MAX] = "";
    size_t n;
    lost_in_repo(root, ".git/config", at);
    char *t = lost_text_at(l, l->before, at, &n);
    if (t == NULL || snprintf(head, sizeof head, "[branch \"%s\"]", name) >= (int)sizeof head) { free(t); return false; }
    bool in = false;
    for (char *line = t, *next; line != NULL; line = next) {
        if ((next = strchr(line, '\n')) != NULL) *next++ = '\0';
        line[strcspn(line, "\r")] = '\0';
        line += strspn(line, " \t");
        if (line[0] == '[') in = strcmp(line, head) == 0;
        else if (in && strncmp(line, "remote = ", 9) == 0) snprintf(remote, sizeof remote, "%s", line + 9);
        else if (in && strncmp(line, "merge = refs/heads/", 19) == 0) snprintf(merge, sizeof merge, "%s", line + 19);
    }
    free(t);
    return remote[0] != '\0' && strcmp(remote, ".") != 0 && merge[0] != '\0' && snprintf(ref, PATH_MAX, "refs/remotes/%s/%s", remote, merge) < PATH_MAX;
}

static int branch(struct wlost *l, const char *root, const char *ref, commits_add add, void *ctx) {
    char was[65], is[65], theirs[65], up[PATH_MAX], what[PATH_MAX + 8], got[65];
    const bool remote = strncmp(ref, "refs/remotes/", 13) == 0;
    const char *name = ref + (remote ? 13 : 11);
    if (!ref_at(l, root, l->before, ref, was)) return 0;
    const bool there = ref_at(l, root, l->after, ref, is);
    if ((there && strcmp(was, is) == 0) || (remote && !there) || !ref_at(l, root, l->mf.path, ref, theirs)) return 0;
    if (there) {
        const struct log g = log_of(l, root, ref);
        if (remote ? !g.push : !g.reset) return 0;
    } else if (upstream(l, root, name, up) && !ref_at(l, root, l->mf.path, up, got) && !ref_at(l, root, l->after, up, got)) return 0;     /* merged there, and gone from there */
    struct asker *git = git_in(l, root);
    if (git == NULL) return 0;
    const char *const all[] = { "rev-list", "--count", theirs, "--not", "--all", NULL }, *const now[] = { "rev-list", "--count", theirs, "--not", is, NULL };
    const long n = number(git->dir, remote ? now : all);
    if (n <= 0) return 0;
    if (remote) {                                       /* one's own, made again? */
        char mine[65], head[PATH_MAX + 16];
        const char *sl = strchr(name, '/');
        if (sl == NULL || snprintf(head, sizeof head, "refs/heads/%s", sl + 1) >= (int)sizeof head) return 0;
        const char *const own[] = { "rev-list", "--count", theirs, "--not", mine, NULL };
        if (ref_at(l, root, l->mf.path, head, mine) && number(git->dir, own) == 0) return 0;
    }
    struct gone g = { .l = l, .root = root, .git = git, .wide = lost_names_wide(git) };
    const bool gone = work_gone(&g, theirs, there ? is : "HEAD");
    gone_free(&g);
    if (!gone) return 0;
    snprintf(what, sizeof what, ".git/%s", ref);
    return say(root, what, remote ? counted("push replaced ", n, "on ", name, root) : there ? counted("", n, "reset away from ", name, root) :
                                                                                        counted("branch deleted with ", n, "nowhere else: ", name, root), add, ctx);
}

/* ---- the stash ---- */

struct stash { char (*v)[65]; size_t n; };
static int stash_line(const struct git_reflog_entry *e, void *ctx) {
    struct stash *s = ctx;
    char (*q)[65] = realloc(s->v, (s->n + 1) * sizeof *q);
    if (q == NULL || e->oid_len > 64) return 1;
    s->v = q;
    memcpy(q[s->n], e->new_oid, e->oid_len);
    q[s->n++][e->oid_len] = '\0';
    return 0;
}
static struct stash stash_at(struct wlost *l, const char *root, const char *manifest) {
    struct stash s = { NULL, 0 };
    char at[PATH_MAX * 2];
    size_t n;
    lost_in_repo(root, ".git/logs/refs/stash", at);
    char *t = lost_text_at(l, manifest, at, &n);
    if (t != NULL) git_reflog_each(t, n, stash_line, &s, NULL);
    free(t);
    return s;
}
static bool has(const struct stash *s, const char *oid) {
    for (size_t i = 0; i < s->n; i++)
        if (strcmp(s->v[i], oid) == 0) return true;
    return false;
}

static int stashes(struct wlost *l, const char *root, commits_add add, void *ctx) {
    struct stash was = stash_at(l, root, l->before), is = stash_at(l, root, l->after), then = stash_at(l, root, l->mf.path);
    struct asker *git = NULL;
    int rc = 0;
    for (size_t i = was.n; rc == 0 && i-- > 0;) {                       /* the newest first, as git names them */
        const char *s = was.v[i];
        if (has(&is, s)) continue;
        if (git == NULL && (git = git_in(l, root)) == NULL) break;
        struct gone g = { .l = l, .root = root, .git = git, .wide = lost_names_wide(git), .stash = true, .theirs = has(&then, s) };
        char name[80], third[65], what[128];
        snprintf(g.base, sizeof g.base, "%s^1", s);
        const char *const diff[] = { "diff-tree", "-r", "--raw", "--no-abbrev", "--no-renames", "-z", g.base, s, NULL };
        bool sure = asked(&g, diff) == 0;
        snprintf(name, sizeof name, "%s^3", s);
        const char *const all[] = { "diff-tree", "-r", "--root", "--no-commit-id", "--raw", "--no-abbrev", "--no-renames", "-z", third, NULL };
        if (sure && git_ask(git->git, name, third) == 1) sure = asked(&g, all) == 0;           /* the untracked files */
        if (sure && g.n > 0) {
            struct wsb b = { 0 };
            wsb_f(&b, "stash dropped, its changes nowhere else: ");
            for (size_t k = 0; k < g.n && k < 3; k++) wsb_f(&b, "%s%s", k ? ", " : "", g.name[k]);
            if (g.n > 3) wsb_f(&b, " and %zu more", g.n - 3);
            snprintf(what, sizeof what, ".git/logs/refs/stash/%s", s);
            rc = say(root, what, words(&b), add, ctx);
        }
        gone_free(&g);
    }
    free(was.v);
    free(is.v);
    free(then.v);
    return rc;
}

/* ---- the step ---- */

/* The branches one side's packed-refs has that it has elsewhere, or not, on the other: into l->ref, as their loose paths. */
struct moved { struct wlost *l; const char *root; int rc; };
static int packed_ref(const char *ref, size_t n, const char *oid, size_t oid_len, void *ctx) {
    struct moved *m = ctx;
    char name[PATH_MAX], rel[PATH_MAX + 8], at[PATH_MAX * 2], is[65];
    if (n >= sizeof name || (!begins(ref, n, "refs/heads/") && !begins(ref, n, "refs/remotes/"))) return 0;
    memcpy(name, ref, n);
    name[n] = '\0';
    if (ref_at(m->l, m->root, m->l->after, name, is) && strlen(is) == oid_len && memcmp(is, oid, oid_len) == 0) return 0;
    snprintf(rel, sizeof rel, ".git/%s", name);
    lost_in_repo(m->root, rel, at);
    for (size_t i = 0; i < m->l->n_ref; i++)
        if (strcmp(m->l->ref[i], at) == 0) return 0;
    m->rc = commits_saw(m->l, at);
    return m->rc;
}

int commits_lost(struct wlost *l, commits_add add, void *ctx) {
    int rc = 0;
    if (l->n_ref == 0 || !lost_then_on(l)) return 0;
    for (size_t k = 0; k < l->n_ref && rc == 0; k++) {          /* it grows: what packed-refs had is asked after it */
        size_t n;
        char root[PATH_MAX], ref[PATH_MAX];
        const char *p = in_git(l->ref[k], &n);
        if (n >= sizeof root || snprintf(ref, sizeof ref, "%s", p) >= (int)sizeof ref) continue;
        memcpy(root, l->ref[k], n);
        root[n] = '\0';
        if (strncmp(ref, "refs/", 5) == 0) rc = branch(l, root, ref, add, ctx);
        else if (strcmp(ref, "logs/refs/stash") == 0) rc = stashes(l, root, add, ctx);
        else {
            struct moved m = { l, root, 0 };
            char *t = lost_text_at(l, l->before, l->ref[k], &n);
            if (t != NULL) git_packed_each(t, n, packed_ref, &m);
            belay_err_clear();
            free(t);
            rc = m.rc;
        }
    }
    return rc;
}
