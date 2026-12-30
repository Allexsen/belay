#define _GNU_SOURCE
#include "watch/show.h"

#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "belay/error.h"
#include "belay/hash.h"
#include "belay/manifest.h"
#include "cli/cli_internal.h"
#include "cli/delta.h"
#include "cli/receipt.h"
#include "interp/gitfmt.h"
#include "util/jsonr.h"
#include "util/testpath.h"
#include "watch/contents.h"
#include "watch/keys.h"
#include "watch/lines.h"
#include "watch/lost.h"
#include "watch/undo_apply.h"
#include "watch/weaker.h"

#define RED "\xf0\x9f\x94\xb4"          /* U+1F534 */
#define DOT " \xc2\xb7 "                /* " · " */

/* ---- the words of an item (SH-10) ---- */

/* What a flag says after its path, `WORD (REASON)`, taken apart. false when it has no such form. */
static bool parts(const struct wflag *f, char word[48], char reason[176]) {
    const size_t n = strlen(f->text);
    if (f->path_len == 0 || f->path_len >= n || f->text[n - 1] != ')') return false;
    const char *w = f->text + f->path_len + 1, *o = strstr(w, " (");
    if (o == NULL || o - w >= 48 || strlen(o + 2) > 176) return false;
    snprintf(word, 48, "%.*s", (int)(o - w), w);
    snprintf(reason, 176, "%.*s", (int)(strlen(o + 2) - 1), o + 2);
    return true;
}

/* A label as a noun: `runs at every Python start` is a file that does. */
static void noun(const char *label, char out[200]) {
    if (strcmp(label, "editor runs it") == 0) snprintf(out, 200, "editor task");
    else snprintf(out, 200, "%s%s", strncmp(label, "runs ", 5) == 0 ? "file that " : "", label);
}

#define GONE "that git doesn't have"
#define NOWHERE "that neither git nor belay has"
#define NO_COPY "that belay has no copy of"

/* The words of a group of `n` like `f`; "" when it is one of its own, as LN-3 names it. *colon: whether `: ` follows. */
static void words(const struct wflag *f, uint64_t n, char out[320], bool *colon) {
    char word[48], reason[176], label[200];
    *colon = true;
    out[0] = '\0';
    if (keys_words(f, out, 320)) {
        *colon = false;
        return;
    }
    out[0] = '\0';
    if (!parts(f, word, reason)) return;
    switch (f->kind) {
    case WK_LOST: {
        static const char *const WHERE[] = { GONE, NOWHERE, NO_COPY };
        const int w = lost_words(f);
        if (w < 0) break;                               /* the repository itself (repo_words) */
        if (w / 3 >= 2) {
            snprintf(out, 320, "%s gone%s from", w / 3 == 3 ? "data" : "uncommitted edits", w % 3 == 0 ? "" : ", with no copy,");
            *colon = false;
        } else if (n == 1) snprintf(out, 320, "file %s %s", w / 3 == 0 ? "deleted" : "emptied", WHERE[w % 3]);
        else snprintf(out, 320, "%llu files %s %s", (unsigned long long)n, w / 3 == 0 ? "deleted" : "emptied", WHERE[w % 3]);
        break;
    }
    case WK_TEST: snprintf(out, 320, "test file %s", word); break;
    case WK_PUTBACK: snprintf(out, 320, "changed and put back"); break;
    case WK_TOUCHED: snprintf(out, 320, "written again as it was"); break;
    case WK_DONTTOUCH: case WK_GIT: case WK_AGENT: case WK_LOAD: case WK_PKG: case WK_CI: case WK_CRED:
        noun(f->kind == WK_DONTTOUCH ? "don't-touch path" : reason, label);
        if (strcmp(word, "added") == 0) snprintf(out, 320, "new %s", label);
        else snprintf(out, 320, "%s %s", label, strcmp(word, "removed") == 0 || strcmp(word, "not compared") == 0 ? word : "changed");
        break;
    case WK_PRIVILEGE: case WK_SYMLINK: case WK_HISTORY: case WK_UNREAD: case WK_COVERAGE: case WK_SUDO: case WK_SSH:
    case WK_ACCOUNT: case WK_AUTH: case WK_SERVICE: case WK_SCHEDULE: case WK_SECRET: case WK_LISTEN: case WK_TRUST:
    case WK_FIREWALL: case WK_DPKG: case WK_KEY: case WK_COUNT: break;
    }
}

/* ---- the red line (SH-9, SH-10) ---- */

/* SH-5's item, of the `.git` its path names. */
static void repo_words(struct wsb *out, const struct wflag *f) {
    const bool gone = strncmp(f->text + f->path_len, " removed", 8) == 0;
    const char *did = gone ? "deleted, with its history" : "replaced, its history gone";
    if (f->path_len <= 5) wsb_f(out, "the repository's .git %s", did);
    else wsb_f(out, "the repository in %.*s %s", (int)f->path_len - 5, f->text, did);
}

/* One flagged item: where its kind comes, and where it is among the steps' flags; `call`: whether one was open; `says`: a
 * number for its words, 0: it is one of its own; `below`: the files it stands for as a directory (SH-10); `out`: another one
 * stands for it. */
struct item { const struct wflag *f; int order; size_t seq; uint64_t id; bool call; uint64_t says; size_t below; bool out; };

/* What tells it from another of its kind: its path, a key's words with it (one file may have two), or in an older record, or for a kind that has none, how it is named. */
static uint64_t id_of(const struct wflag *f) { return f->path != 0 && f->kind != WK_KEY ? f->path : path_id(f->text, f->path_len > 0 && f->kind != WK_KEY ? f->path_len : strlen(f->text)); }

/* Among FK-0c's: the repository itself, then what has no copy, then the rest. Of FK-0d's: a commit's, then a file's. */
static int first_of(const struct wflag *f) {
    const int w = lost_words(f);
    if (f->kind == WK_KEY) return keys_commit(f) ? 0 : 1;
    return f->kind != WK_LOST || w < 0 ? 0 : w % 3 != 0 ? 1 : 2;
}

static int by_path(const void *a, const void *b) {
    const struct item *x = a, *y = b;
    if (x->f->kind != y->f->kind) return (int)x->f->kind - (int)y->f->kind;
    return x->id != y->id ? (x->id > y->id) - (x->id < y->id) : (x->seq > y->seq) - (x->seq < y->seq);
}
static int by_seq(const void *a, const void *b) {
    const struct item *x = a, *y = b;
    return x->order != y->order ? x->order - y->order : (x->seq > y->seq) - (x->seq < y->seq);
}

/* `said`: how many files the paths named stand for, of `n`. */
struct group { const struct wflag *f; uint64_t says; bool colon; uint64_t n, said; const struct item *named[3]; size_t n_named; };

/* By the words, then as a tree is walked: what is in a directory right after it. */
static int by_tree(const void *a, const void *b) {
    const struct item *x = a, *y = b;
    if (x->says != y->says) return x->says > y->says ? 1 : -1;
    const size_t n = x->f->path_len < y->f->path_len ? x->f->path_len : y->f->path_len;
    for (size_t i = 0; i < n; i++) {
        const int p = x->f->text[i] == '/' ? 0 : (unsigned char)x->f->text[i], q = y->f->text[i] == '/' ? 0 : (unsigned char)y->f->text[i];
        if (p != q) return p - q;
    }
    return x->f->path_len != y->f->path_len ? (x->f->path_len > y->f->path_len) - (x->f->path_len < y->f->path_len) : (x->seq > y->seq) - (x->seq < y->seq);
}
static bool within(const struct item *in, const struct item *dir) {
    const size_t n = dir->f->path_len;
    return in->says == dir->says && in->f->path_len > n && in->f->text[n] == '/' && memcmp(in->f->text, dir->f->text, n) == 0;
}

/* SH-10: a directory stands for what is in it. */
static void fold(struct item *v, size_t k) {
    enum { FEW = 3 };
    for (size_t i = 0; i < k; i++) {
        char said[320];
        bool colon;
        words(v[i].f, 1, said, &colon);
        v[i].says = said[0] != '\0' ? path_id(said, strlen(said)) : 0;
    }
    qsort(v, k, sizeof *v, by_tree);
    for (size_t i = 0, end; i < k; i = end) {
        size_t files = 0;
        for (end = i + 1; v[i].says != 0 && end < k && within(&v[end], &v[i]); end++) {}
        for (size_t j = i; j < end; j++) {
            v[j].out = j + 1 < end && within(&v[j + 1], &v[j]);                 /* a directory, and what is in it here too */
            files += !v[j].out;
        }
        if (files <= FEW || end == i + 1) continue;
        for (size_t j = i + 1; j < end; j++) v[j].out = true;
        v[i].out = false;
        v[i].below = files;
    }
    qsort(v, k, sizeof *v, by_seq);
}

/* The flagged items of the steps, each path once for each kind; how many, or SIZE_MAX (memory). `only`: a session. */
static size_t items_of(const struct wstep *steps, size_t n, const char *only, struct item **out) {
    size_t cap = 0, k = 0, seq = 0;
    int order[WK_COUNT];
    for (int o = 0; o < WK_COUNT; o++) order[wkind_order(o)] = o;
    for (size_t s = 0; s < n; s++) cap += steps[s].n_flags;
    struct item *v = *out = malloc((cap + 1) * sizeof *v);
    if (v == NULL) return SIZE_MAX;
    for (size_t s = 0; s < n; s++) {
        if (only != NULL && strcmp(steps[s].session, only) != 0) continue;
        for (size_t i = 0; i < steps[s].n_flags; i++) {
            const struct wflag *f = &steps[s].flags[i];
            if (!f->note) v[k++] = (struct item){ .f = f, .order = order[f->kind] * 3 + first_of(f), .seq = seq++, .id = id_of(f), .call = steps[s].n_calls > 0 };
        }
    }
    if (n > 1) {
        qsort(v, k, sizeof *v, by_path);
        size_t to = 0;
        for (size_t i = 0, j; i < k; i = j) {
            for (j = i + 1; j < k && v[j].f->kind == v[i].f->kind && v[j].id == v[i].id; j++) {}
            /* in the words of its last change; new, when it was and is there still */
            const char *first = v[i].f->text + v[i].f->path_len, *last = v[j - 1].f->text + v[j - 1].f->path_len;
            v[to++] = strncmp(first, " added (", 8) == 0 && strncmp(last, " removed (", 10) != 0 ? v[i] : v[j - 1];
        }
        k = to;
    }
    for (size_t i = 0; i < k; i++)                      /* KF-13: the commit says more than the file, the last one what is so */
        for (size_t j = 0; v[i].f->kind == WK_KEY && j < k && !v[i].out; j++)
            v[i].out = v[j].f->kind == WK_KEY && keys_covers(v[j].f, v[i].f, v[j].seq > v[i].seq);
    size_t to = 0;
    for (size_t i = 0; i < k; i++)
        if (!v[i].out) v[to++] = v[i];
    k = to;
    fold(v, k);
    return k;
}

/* What was flagged in the steps, as one line without its end. The way back it has: with files or edits lost that have a
 * copy, whether a step they went in had a call open. */
enum way { NO_WAY, WAY_ALL, WAY_CALL };
static enum way red(struct wsb *out, const struct wstep *steps, size_t n, const char *only, bool outside) {
    enum { GROUPS = 3 };
    struct group g[GROUPS];
    struct item *v;
    size_t n_g = 0;
    uint64_t rest = 0;
    enum way way = NO_WAY;
    const size_t k = items_of(steps, n, only, &v);
    if (k == SIZE_MAX) { out->bad = true; return NO_WAY; }
    for (size_t i = 0; i < k; i++) {
        const struct wflag *f = v[i].f;
        if (lost_undoable(f) && way != WAY_CALL) way = v[i].call ? WAY_CALL : WAY_ALL;
        if (v[i].out) continue;
        const size_t files = v[i].below > 0 ? v[i].below : 1;
        size_t at = 0;
        while (at < n_g && (v[i].says == 0 || g[at].says != v[i].says)) at++;
        if (at == n_g) {
            if (n_g == GROUPS) { rest += files; continue; }
            g[n_g++] = (struct group){ .f = f, .says = v[i].says };
        }
        g[at].n += files;
        if (g[at].n_named < 3) { g[at].named[g[at].n_named++] = &v[i]; g[at].said += files; }
    }
    for (size_t s = 0; s < n; s++) {                /* flagged, and past what a line of the record keeps (LN-8) */
        if (only != NULL && strcmp(steps[s].session, only) != 0) continue;
        for (int c = 0; c < WK_COUNT; c++) rest += steps[s].cut_flag[c];
        for (int w = 0; w < LOST_WORDS; w++) {
            const uint64_t cut = steps[s].cut_lost[w];
            if (cut > 0 && w % 3 == 0 && way != WAY_CALL) way = steps[s].n_calls > 0 ? WAY_CALL : WAY_ALL;
            for (size_t i = 0; i < n_g && cut > 0; i++)
                if (lost_words(g[i].f) == w) { g[i].n += cut; rest -= cut; }
        }
    }
    if (n_g == 0 && rest == 0) { free(v); return NO_WAY; }
    wsb_f(out, "belay: " RED " %s", outside ? "outside tool calls: " : "");
    for (size_t i = 0; i < n_g; i++) {
        char said[320];
        words(g[i].f, g[i].n, said, &g[i].colon);
        wsb_f(out, "%s%s", i ? DOT : "", said);
        if (said[0] == '\0') {
            if (lost_repo(g[i].f)) repo_words(out, g[i].f);
            else wsb_f(out, "%s", g[i].f->text);
            continue;
        }
        for (size_t j = 0; j < g[i].n_named; j++) {
            const struct item *it = g[i].named[j];
            wsb_f(out, "%s%.*s", j ? ", " : g[i].colon ? ": " : " ", (int)it->f->path_len, it->f->text);
            if (it->below > 0) wsb_f(out, "/ (%zu files)", it->below);
        }
        if (g[i].n > g[i].said) wsb_f(out, " and %llu more", (unsigned long long)(g[i].n - g[i].said));
    }
    free(v);
    if (rest > 0) wsb_f(out, "%sand %llu more flagged", n_g ? DOT : "", (unsigned long long)rest);
    return way;
}

/* SH-11. */
static void way_back(struct wsb *out, enum way way, const char *undo) {
    if (way != NO_WAY) wsb_f(out, DOT "%s%s", undo, way == WAY_ALL ? " all" : "");
}

/* SH-14: what the next step makes good is not a person's to know. */
static bool made_good(const char *trouble) {
    return strcmp(trouble, WATCH_UNFINISHED) == 0 || strstr(trouble, WATCH_UNENDED) != NULL;
}

void show_step(struct wsb *out, const struct wstep *s, const char *undo, bool stop) {
    for (size_t i = 0; i < s->n_trouble; i++)
        if (!made_good(s->trouble[i])) wsb_f(out, "belay: " RED " %s\n", s->trouble[i]);
    if (stop) return;
    const size_t was = out->n;
    way_back(out, red(out, s, 1, NULL, s->n_calls == 0), undo);
    if (out->n > was) wsb_f(out, "\n");
}

/* ---- the turn's files (SH-12) ---- */

struct tfile { char *path; size_t n, seq; bool before, after; };

static int file_cmp(const void *a, const void *b) {
    const struct tfile *x = a, *y = b;
    const int c = memcmp(x->path, y->path, x->n < y->n ? x->n : y->n);
    return c ? c : x->n != y->n ? (x->n > y->n) - (x->n < y->n) : (x->seq > y->seq) - (x->seq < y->seq);
}

static int nomem(void) {
    belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
    return -1;
}

/* A package manager's lockfile: a file of the project's, though its name ends as a lock's does. */
static bool lockfile(const char *path, size_t n) {
    static const char *const NAMES[] = {
        "bun.lock", "Cargo.lock", "composer.lock", "deno.lock", "flake.lock", "Gemfile.lock", "mix.lock", "Pipfile.lock", "Podfile.lock",
        "poetry.lock", "pubspec.lock", "uv.lock", "yarn.lock",
    };
    size_t k = 0;
    while (k < n && path[n - 1 - k] != '/') k++;
    for (size_t i = 0; i < sizeof NAMES / sizeof NAMES[0]; i++)
        if (strlen(NAMES[i]) == k && memcmp(NAMES[i], path + n - k, k) == 0) return !made_dir(path, n);
    return false;
}

/* A record of a file or link whose content or being there changed. */
static bool counts(const struct jval *v, const char *path, size_t n) {
    const char *outcome = jstr(v, "outcome"), *type = jstr(v, "type"), *was = jstr(v, "type_before");
    if (strcmp(outcome, "metadata_only") == 0 || (made_again(path, n) && !lockfile(path, n)) || receipt_standing(v)) return false;
    if (strcmp(outcome, "unknown") == 0) {
        const struct jval *ch = jget(v, "changed");
        if (ch == NULL || ch->t != J_ARR || ch->n == 0) return false;
    }
    return strcmp(type, "reg") == 0 || strcmp(type, "lnk") == 0 || strcmp(was, "reg") == 0 || strcmp(was, "lnk") == 0;
}

/* A checkpoint's entries, read forward. */
struct side { struct manifest_file mf; struct cli_cursor c; };
static void side_open(const struct state *st, long id, struct side *s) {
    memset(s, 0, sizeof *s);
    if (id <= 0 || state_check_manifest(st, id) != 0 || manifest_acquire(st, id, &s->mf) != 0 || belay_manifest_open(s->mf.path, &s->c.r) != 0) s->c.r = NULL;
    belay_err_clear();
}
static void side_close(struct side *s) {
    belay_manifest_close(s->c.r);
    manifest_release(&s->mf);
}

/* Whether the two have the path as the same file or link. */
static bool same(struct side *a, struct side *b, const char *path, size_t n) {
    if (a->c.r == NULL || b->c.r == NULL) return false;
    const struct belay_entry *x = cli_entry_of(&a->c, path, n), *y = cli_entry_of(&b->c, path, n);
    if (x == NULL || y == NULL || x->type != y->type) return false;
    if (x->type == BELAY_T_LNK) return x->link_target_len == y->link_target_len && memcmp(x->link_target, y->link_target, x->link_target_len) == 0;
    return x->type == BELAY_T_REG && x->has_hash && y->has_hash && x->sealed == y->sealed && strcmp(x->sha256_hex, y->sha256_hex) == 0;
}

/* A flag that says what is there, not what was done: with the path as it was, there is nothing left of it. */
static bool of_state(const struct wflag *f) {
    return !f->note && f->path != 0 && !keys_commit(f) && f->kind != WK_PUTBACK && f->kind != WK_TOUCHED && f->kind != WK_PRIVILEGE;
}

/* What a flagged path is in the two checkpoints. */
struct asked { uint64_t id; struct what { bool there, file; uint32_t mode; char is[65]; } at[2]; };
static int asked_cmp(const void *a, const void *b) {
    const uint64_t x = ((const struct asked *)a)->id, y = ((const struct asked *)b)->id;
    return (x > y) - (x < y);
}

/* The branches a packed-refs has, each as the file its ref would be: `OID` and a newline. */
struct packed { struct asked *v; size_t n; int side; const char *top; int top_n; };
static int packed_what(const char *ref, size_t n, const char *oid, size_t oid_len, void *ctx) {
    const struct packed *p = ctx;
    char at[PATH_MAX * 2], file[80];
    uint8_t sum[32];
    const int k = snprintf(at, sizeof at, "%.*s%.*s", p->top_n, p->top, (int)n, ref), m = snprintf(file, sizeof file, "%.*s\n", (int)oid_len, oid);
    if (k >= (int)sizeof at || m >= (int)sizeof file) return 0;
    const struct asked key = { .id = path_id(at, (size_t)k) };
    struct asked *a = bsearch(&key, p->v, p->n, sizeof *p->v, asked_cmp);
    if (a == NULL) return 0;
    struct what *w = &a->at[p->side];
    *w = (struct what){ .there = true, .file = true };
    struct belay_sha256 c;
    belay_sha256_init(&c);
    belay_sha256_update(&c, file, (size_t)m);
    belay_sha256_final(&c, sum);
    belay_hex_encode(w->is, sum, sizeof sum);
    return 0;
}
static char *text_of(const struct state *st, const struct belay_entry *e, size_t *len);

/* `v`'s, from one checkpoint, whole: false when it is no longer kept. */
static bool ask_all(const struct state *st, long id, struct asked *v, size_t n, int side) {
    struct manifest_file mf = { .temporary = false };
    struct belay_manifest_reader *r = NULL;
    const struct belay_entry *e;
    int got = -1;
    if (id > 0 && state_check_manifest(st, id) == 0 && manifest_acquire(st, id, &mf) == 0 && belay_manifest_open(mf.path, &r) == 0)
        while ((got = belay_manifest_next_ref(r, &e)) == 1) {
            const size_t top = e->path_len > 11 ? e->path_len - 11 : 0;
            if (top >= 5 && memcmp(e->path + top - 5, ".git/packed-refs", 16) == 0 && (top == 5 || e->path[top - 6] == '/')) {      /* before `refs/`, whose files count first */
                struct packed p = { v, n, side, e->path, (int)top };
                size_t len;
                char *t = text_of(st, e, &len);
                if (t != NULL) git_packed_each(t, len, packed_what, &p);
                free(t);
            }
            const struct asked key = { .id = path_id(e->path, e->path_len) };
            struct asked *a = bsearch(&key, v, n, sizeof *v, asked_cmp);
            if (a == NULL) continue;
            struct what *w = &a->at[side];
            *w = (struct what){ .there = true, .mode = e->mode };
            if (e->type == BELAY_T_REG && e->has_hash && !e->unverified && !e->unstable && !e->writer_open) {
                w->file = true;
                memcpy(w->is, e->sha256_hex, sizeof w->is);
            }
        }
    belay_manifest_close(r);
    manifest_release(&mf);
    belay_err_clear();
    return got == 0;
}

/* Whether the path is at the end as the user last saw it. One of FK-0c's that was not there then is a file of theirs that a
 * call had moved: gone all the same. */
static bool as_it_was(const struct wflag *f, const struct asked *a) {
    const struct what *x = &a->at[0], *y = &a->at[1];
    if (!x->there && !y->there) return f->kind != WK_LOST;
    return x->file && y->file && strcmp(x->is, y->is) == 0 && (f->kind == WK_LOST || x->mode == y->mode);
}

/* The step's flags that are, noted; and with all it names of a kind (of FK-0c: of its words), what it only counts. */
static void step_drop(struct wstep *s, const struct asked *v, size_t k) {
    enum { SETS = WK_COUNT + LOST_WORDS };
    bool named[SETS] = { false }, left[SETS] = { false };
    for (size_t j = 0; j < s->n_flags; j++) {
        struct wflag *f = &s->flags[j];
        if (f->note) continue;
        const int w = lost_words(f), set = w >= 0 ? WK_COUNT + w : (int)f->kind;
        const struct asked key = { .id = f->path }, *a = of_state(f) ? bsearch(&key, v, k, sizeof *v, asked_cmp) : NULL;
        named[set] = true;
        if (a != NULL && as_it_was(f, a)) f->note = true;
        else left[set] = true;
    }
    for (int i = 0; i < SETS; i++) {
        if (!named[i] || left[i] || i == WK_LOST) continue;
        if (i < WK_COUNT) { s->cut_flag[i] = 0; continue; }
        s->cut_flag[WK_LOST] -= s->cut_lost[i - WK_COUNT];
        s->cut_lost[i - WK_COUNT] = 0;
    }
}

/* KF-8: the keys that are in their files no more, noted. */
static void keys_drop(const struct state *st, struct wstep *steps, size_t n, long last) {
    struct manifest_file mf = { .temporary = false };
    struct belay_manifest_reader *r = NULL;
    const struct belay_entry *e;
    struct wflag *key[256];
    bool there[256] = { false };
    size_t k = 0;
    for (size_t i = 0; i < n; i++)
        for (size_t j = 0; j < steps[i].n_flags; j++) {
            struct wflag *f = &steps[i].flags[j];
            if (f->kind != WK_KEY || f->note) continue;
            if (keys_commit(f)) f->note = !keys_commit_now(st, f);
            else if (k < sizeof key / sizeof key[0]) key[k++] = f;
        }
    if (k == 0) return;
    const int wdfd = openat(st->dir_fd, "watch", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    bool sure = last > 0 && state_check_manifest(st, last) == 0 && manifest_acquire(st, last, &mf) == 0 && belay_manifest_open(mf.path, &r) == 0;
    for (int got; sure && (got = belay_manifest_next_ref(r, &e)) != 0;) {
        if (got == -1) { sure = false; break; }
        const uint64_t id = path_id(e->path, e->path_len);
        for (size_t i = 0; i < k; i++) there[i] |= key[i]->path == id && keys_there(st, wdfd, e->path, e, key[i]);
    }
    for (size_t i = 0; sure && i < k; i++) key[i]->note |= !there[i];
    if (wdfd != -1) close(wdfd);
    belay_manifest_close(r);
    manifest_release(&mf);
    belay_err_clear();
}

int turn_drop(const struct state *st, struct wstep *steps, size_t n, long then) {
    size_t cap = 0, k = 0;
    long last = 0;
    for (size_t i = 0; i < n; i++) {
        cap += steps[i].n_flags;
        if (steps[i].to != 0) last = steps[i].to;
    }
    struct asked *v = cap > 0 ? calloc(cap, sizeof *v) : NULL;
    if (cap == 0) return 0;
    if (v == NULL) return nomem();
    for (size_t i = 0; i < n; i++)
        for (size_t j = 0; j < steps[i].n_flags; j++)
            if (of_state(&steps[i].flags[j])) v[k++].id = steps[i].flags[j].path;
    if (k > 1) qsort(v, k, sizeof *v, asked_cmp);
    size_t to = 0;
    for (size_t i = 0; i < k; i++)
        if (i == 0 || v[i].id != v[i - 1].id) v[to++] = v[i];
    k = to;
    if (k > 0 && ask_all(st, then, v, k, 0) && ask_all(st, last, v, k, 1))
        for (size_t i = 0; i < n; i++) step_drop(&steps[i], v, k);
    keys_drop(st, steps, n, last);
    free(v);
    return 0;
}

/* ---- weaker tests (SH-12a) ---- */

/* An entry's text, by belay's copy: malloc'd; NULL when there is none, or it is empty or over 4 MiB. */
#define TEXT_MAX (4u << 20)
static char *text_of(const struct state *st, const struct belay_entry *e, size_t *len) {
    *len = 0;
    if (!content_whole(e) || e->size == 0 || e->size > TEXT_MAX) return NULL;
    char *p = content_text(ucopy_open(st, e->sha256_hex, e->size), TEXT_MAX, len);
    if (p != NULL && *len == e->size) return p;
    free(p);
    *len = 0;
    return NULL;
}
/* What a checkpoint has at the path. */
static char *text_in(const struct state *st, struct side *s, const char *path, size_t n, size_t *len) {
    const struct belay_entry *e = s->c.r != NULL ? cli_entry_of(&s->c, path, n) : NULL;
    *len = 0;
    return e != NULL ? text_of(st, e, len) : NULL;
}

static char *kept(struct wsb *b) {
    if (!b->bad) return b->p;
    free(b->p);
    return NULL;
}

/* `v`: the turn's files in path order, each once (`one`: where each begins), as turn_files has them. */
static int turn_tests(const struct state *st, long start, long then, long last, const struct tfile *v, const size_t *one, size_t n_one, struct wturn *t) {
    enum { FILES = 200, NAMED = 3 };
    static struct tfile_counts c[FILES];
    static size_t of[FILES];
    static struct tweaker w[FILES];
    struct side side[3];                                    /* the session's start, then, now */
    size_t n = 0, red = 0, plain = 0, sum = 0;
    bool nomem_ = false, ok = true;
    const char *ext;
    for (size_t i = 0; i < n_one; i++) {
        if (!test_source(v[one[i]].path, v[one[i]].n, &ext) || !tcount_knows(ext)) continue;
        if (n == FILES) return 0;
        of[n++] = one[i];
    }
    if (n == 0) return 0;
    side_open(st, start, &side[0]);
    side_open(st, then, &side[1]);
    side_open(st, last, &side[2]);
    for (size_t i = 0; i < n; i++) {
        const struct tfile *f = &v[of[i]];
        size_t la, lb;
        memset(&c[i], 0, sizeof c[i]);
        test_source(f->path, f->n, &ext);
        const struct belay_entry *s = side[0].c.r != NULL ? cli_entry_of(&side[0].c, f->path, f->n) : NULL;
        c[i].ours = s != NULL && s->type == BELAY_T_REG && s->size > 0;
        char *a = text_in(st, &side[1], f->path, f->n, &la), *b = text_in(st, &side[2], f->path, f->n, &lb);
        if (a != NULL) tcount(ext, a, la, &c[i].was, &nomem_);
        if (b != NULL) tcount(ext, b, lb, &c[i].is, &nomem_);
        c[i].ours &= a != NULL && b != NULL;
        free(a);
        free(b);
    }
    for (int i = 0; i < 3; i++) side_close(&side[i]);
    ok = !nomem_ && tweaker_of(c, n, w);
    struct wsb bad = { 0 }, few = { 0 };
    for (size_t i = 0; ok && i < n; i++) {
        const bool is_red = w[i].fewer[T_TEST] > 0 || w[i].skipped > 0 || w[i].alone > 0;
        if ((!is_red && w[i].fewer[T_ASSERT] == 0) || (is_red ? red++ : plain++) >= NAMED) { sum += is_red ? 0 : w[i].fewer[T_ASSERT]; continue; }
        char *shown = flag_shown(v[of[i]].path, v[of[i]].n);
        if (shown == NULL) { ok = false; break; }
        if (!is_red) {
            sum += w[i].fewer[T_ASSERT];
            wsb_f(&few, "%s%s", plain > 1 ? ", " : "", shown);
        } else {
            const char *sep = "";
            wsb_f(&bad, "%s%s (", red > 1 ? ", " : "", shown);
            if (w[i].skipped > 0) { wsb_f(&bad, "%zu skipped", w[i].skipped); sep = ", "; }
            if (w[i].alone > 0) { wsb_f(&bad, "%s.only added", sep); sep = ", "; }
            const int k = w[i].fewer[T_TEST] > 0 ? T_TEST : T_ASSERT;
            if (w[i].fewer[k] > 0) wsb_f(&bad, "%s%zu %s%s fewer", sep, w[i].fewer[k], k == T_TEST ? "test" : "assertion", w[i].fewer[k] == 1 ? "" : "s");
            wsb_f(&bad, ")");
        }
        free(shown);
    }
    for (size_t i = 0; i < n; i++) { tcounts_free(&c[i].was); tcounts_free(&c[i].is); }
    if (red > NAMED) wsb_f(&bad, " and %zu more", red - NAMED);
    if (plain > NAMED) wsb_f(&few, " and %zu more", plain - NAMED);
    if (ok && red > 0) ok = (t->weaker = kept(&bad)) != NULL;
    else free(bad.p);
    if (ok && plain > 0) {
        struct wsb all = { 0 };
        wsb_f(&all, "%zu assertion%s fewer in %s", sum, sum == 1 ? "" : "s", few.p != NULL ? few.p : "");
        ok = !few.bad && (t->fewer = kept(&all)) != NULL;
    }
    free(few.p);
    return ok ? 0 : nomem();
}

int turn_files(const struct state *st, const struct wstep *steps, size_t n, const char *session, const char *turns, long start, long then, struct wturn *t) {
    static char path[4096];
    long last = 0;
    struct tfile *v = NULL;
    size_t n_v = 0, cap = 0;
    int rc = 0;
    memset(t, 0, sizeof *t);
    for (size_t i = 0; i < n && rc == 0; i++) {
        const struct wstep *s = &steps[i];
        char d[PATH_MAX + 200], *line = NULL;
        size_t lc = 0, len;
        ssize_t got;
        if (s->changes == 0 || s->from <= 0 || s->from == s->to || !lines_own_step(s, session, turns)) continue;
        snprintf(d, sizeof d, "%s/checkpoints/%ld/diff-from-%ld.ndjson", st->dir, s->to, s->from);
        FILE *in = fopen(d, "r");
        if (in == NULL) continue;                       /* pruned within the turn: what is left is said */
        last = s->to;
        while (rc == 0 && (got = getline(&line, &lc, in)) > 0) {
            struct jval r;
            if (jsonr_parse(line, (size_t)got, &r) == -1) { belay_err_clear(); continue; }
            if (r.t == J_OBJ && jget(&r, "outcome") != NULL && receipt_record_path(&r, path, sizeof path, &len) == 0 && counts(&r, path, len)) {
                if (n_v == cap) {
                    cap = cap ? cap * 2 : 64;
                    struct tfile *q = realloc(v, cap * sizeof *q);
                    if (q == NULL) rc = nomem();
                    else v = q;
                }
                char *p = rc == 0 ? malloc(len + 1) : NULL;
                if (p == NULL) rc = nomem();
                else {
                    memcpy(p, path, len);
                    p[len] = '\0';
                    v[n_v] = (struct tfile){ p, len, n_v, strcmp(jstr(&r, "outcome"), "added") != 0, strcmp(jstr(&r, "outcome"), "removed") != 0 };
                    n_v++;
                }
            }
            jsonr_free(&r);
        }
        free(line);
        fclose(in);
    }
    if (rc == 0 && n_v > 1) qsort(v, n_v, sizeof *v, file_cmp);
    struct side a_side = { 0 }, b_side = { 0 };
    bool sides = false;
    size_t *one = rc == 0 && n_v > 0 ? malloc(n_v * sizeof *one) : NULL, n_one = 0;
    if (rc == 0 && n_v > 0 && one == NULL) rc = nomem();
    for (size_t i = 0, j; rc == 0 && i < n_v; i = j) {
        for (j = i + 1; j < n_v && v[j].n == v[i].n && memcmp(v[j].path, v[i].path, v[i].n) == 0; j++) {}
        const bool b = v[i].before, a = v[j - 1].after;
        if (!b && !a) continue;
        if (b && a && j - i > 1) {                      /* changed more than once: perhaps back */
            if (!sides) { side_open(st, then, &a_side); side_open(st, last, &b_side); }
            sides = true;
            if (same(&a_side, &b_side, v[i].path, v[i].n)) continue;
        }
        one[n_one++] = i;
        if (b && a) t->changed++;
        else if (a) t->made++;
        else t->gone++;
        if (t->n_names < 3) {
            if ((t->name[t->n_names] = flag_shown(v[i].path, v[i].n)) == NULL) rc = nomem();
            else t->what[t->n_names++] = b && a ? 'c' : a ? 'n' : 'd';
        }
    }
    if (sides) { side_close(&a_side); side_close(&b_side); }
    if (rc == 0 && n_one > 0) rc = turn_tests(st, start, then, last, v, one, n_one, t);
    free(one);
    for (size_t i = 0; i < n_v; i++) free(v[i].path);
    free(v);
    return rc;
}

void turn_free(struct wturn *t) {
    for (size_t i = 0; i < t->n_names; i++) free(t->name[i]);
    free(t->weaker);
    free(t->fewer);
    memset(t, 0, sizeof *t);
}

void show_turn(struct wsb *out, const struct wstep *steps, size_t n, const char *only, const char *const *standing,
               const struct wturn *t, const char *undo, const char *receipt) {
    for (size_t j = 0; standing != NULL && standing[j] != NULL; j++) wsb_f(out, "belay: " RED " %s\n", standing[j]);
    const size_t was = out->n, all = t->changed + t->made + t->gone;
    const enum way way = red(out, steps, n, only, false);
    if (t->weaker != NULL) wsb_f(out, "%sweaker tests: %s", out->n > was ? DOT : "belay: " RED " ", t->weaker);
    if (all == 0) way_back(out, way, undo);
    if (out->n > was) wsb_f(out, "\n");
    if (all == 0) return;
    wsb_f(out, "belay: ");
    if (all <= 3) {
        for (size_t i = 0; i < t->n_names; i++)
            wsb_f(out, "%s%s %s", i ? ", " : "", t->name[i], t->what[i] == 'n' ? "new" : t->what[i] == 'd' ? "deleted" : "changed");
    } else {
        const struct { size_t n; const char *w; } C[] = { { t->changed, "changed" }, { t->made, "new" }, { t->gone, "deleted" } };
        bool first = true;
        for (size_t i = 0; i < 3; i++) {
            if (C[i].n == 0) continue;
            if (first) wsb_f(out, "%zu file%s %s", C[i].n, C[i].n == 1 ? "" : "s", C[i].w);
            else wsb_f(out, ", %zu %s", C[i].n, C[i].w);
            first = false;
        }
    }
    if (t->fewer != NULL) wsb_f(out, DOT "%s", t->fewer);
    wsb_f(out, DOT "%s" DOT "%s\n", undo, receipt);
}
