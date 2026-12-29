#define _GNU_SOURCE
#include "watch/keys.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "belay/error.h"
#include "util/credpath.h"
#include "watch/lost_int.h"
#include "watch/secrets.h"
#include "watch/undo_apply.h"

#define TEXT_LEAST 1u
#define TEXT_MOST  (1u << 20)
#define FILES_MAX  2000u
#define BYTES_MAX  (UINT64_C(64) << 20)
#define REASON     " (key in a file)"

static int nomem(void) {
    belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
    return -1;
}

/* explicit_bzero is not every system's */
static void wipe(char *p, size_t n) { for (volatile char *q = p; q != NULL && n-- > 0;) *q++ = 0; }

/* ---- KF-3, KF-5: a name, a dummy ---- */

static bool low(char c) { return c >= 'a' && c <= 'z'; }
static bool up(char c) { return c >= 'A' && c <= 'Z'; }
static bool dig(char c) { return c >= '0' && c <= '9'; }

static bool one_of(const char *w, size_t n, const char *const *list) {
    for (; *list != NULL; list++)
        if (strlen(*list) == n && strncasecmp(*list, w, n) == 0) return true;
    return false;
}

bool key_named(const char *name, size_t n) {
    static const char *const SAYS[] = { "KEY", "KEYS", "APIKEY", "TOKEN", "TOKENS", "SECRET", "SECRETS", "PASSWORD", "PASSWD", "PASS", "PWD", "CREDENTIAL", "CREDENTIALS",
                                        "PRIVATE", "SALT", "AUTH", NULL },
                     *const OPEN[] = { "PUBLIC", "PUBLISHABLE", "ANON", "VITE", "REACT", "EXPO", NULL },
                     *const ABOUT[] = { "NAME", "PATH", "FILE", "DIR", "PREFIX", "HOST", "PORT", "USER", "TYPE", "ALG", "ALGORITHM", NULL };
    bool says = false, about = false;
    for (size_t b = 0, e; b < n; b = e) {
        while (b < n && !low(name[b]) && !up(name[b]) && !dig(name[b])) b++;
        for (e = b; e < n && (low(name[e]) || up(name[e]) || dig(name[e])); e++)
            if (e > b && up(name[e]) && !up(name[e - 1])) break;
        if (e == b) break;
        size_t w = e - b;
        while (w > 0 && dig(name[b + w - 1])) w--;          /* KEY2 */
        if (one_of(name + b, w, OPEN)) return false;
        says |= one_of(name + b, w, SAYS);
        about = one_of(name + b, w, ABOUT);
    }
    return says && !about;
}

bool key_dummy(const char *p, size_t n) {
    bool had[256] = { false };
    size_t kinds = 0, run = 1;
    for (size_t i = 0; i < n; i++) {
        const unsigned char c = (unsigned char)p[i];
        kinds += !had[c];
        had[c] = true;
        run = i > 0 && c == (unsigned char)p[i - 1] + 1 ? run + 1 : 1;
        if (run == 8 || (n - i >= 7 && strncasecmp(p + i, "EXAMPLE", 7) == 0)) return true;
    }
    return kinds < 8;
}

/* ---- KF-4: the shapes ---- */

enum { LOW = 1, UP = 2, DIG = 4, UND = 8, DASH = 16, B32 = 32, HEXL = 64, HEXU = 128, ALNUM = LOW | UP | DIG, WORDY = ALNUM | UND | DASH };
/* A literal, or `min` to `most` (0: any number) of a class. */
struct part { const char *lit; unsigned cls; size_t min, most; };
struct shape { const char *name; struct part part[7]; };
static const struct shape SHAPES[] = {
    { "Anthropic key", { { "sk-ant-", 0, 0, 0 }, { NULL, LOW, 1, 0 }, { NULL, DIG, 1, 0 }, { "-", 0, 0, 0 }, { NULL, WORDY, 80, 0 } } },
    { "OpenAI key", { { "sk-proj-", 0, 0, 0 }, { NULL, WORDY, 40, 0 } } },
    { "OpenAI key", { { "sk-svcacct-", 0, 0, 0 }, { NULL, WORDY, 40, 0 } } },
    { "OpenAI key", { { "sk-admin-", 0, 0, 0 }, { NULL, WORDY, 40, 0 } } },
    { "OpenAI key", { { "sk-", 0, 0, 0 }, { NULL, ALNUM, 20, 20 }, { "T3BlbkFJ", 0, 0, 0 }, { NULL, ALNUM, 20, 20 } } },
    { "GitHub token", { { "ghp_", 0, 0, 0 }, { NULL, ALNUM, 36, 0 } } },
    { "GitHub token", { { "gho_", 0, 0, 0 }, { NULL, ALNUM, 36, 0 } } },
    { "GitHub token", { { "ghu_", 0, 0, 0 }, { NULL, ALNUM, 36, 0 } } },
    { "GitHub token", { { "ghs_", 0, 0, 0 }, { NULL, ALNUM, 36, 0 } } },
    { "GitHub token", { { "ghr_", 0, 0, 0 }, { NULL, ALNUM, 36, 0 } } },
    { "GitHub token", { { "github_pat_", 0, 0, 0 }, { NULL, ALNUM | UND, 82, 82 } } },
    { "GitLab token", { { "glpat-", 0, 0, 0 }, { NULL, WORDY, 20, 0 } } },
    { "AWS key", { { "AKIA", 0, 0, 0 }, { NULL, B32, 16, 16 } } },
    { "AWS key", { { "ASIA", 0, 0, 0 }, { NULL, B32, 16, 16 } } },
    { "Stripe live key", { { "sk_live_", 0, 0, 0 }, { NULL, ALNUM, 20, 0 } } },
    { "Stripe live key", { { "rk_live_", 0, 0, 0 }, { NULL, ALNUM, 20, 0 } } },
#define SLACK(c) { "Slack token", { { "xox" c "-", 0, 0, 0 }, { NULL, DIG, 10, 13 }, { "-", 0, 0, 0 }, { NULL, ALNUM | DASH, 20, 0 } } }
    SLACK("a"), SLACK("b"), SLACK("e"), SLACK("p"), SLACK("r"), SLACK("s"),
    { "Slack webhook", { { "hooks.slack.com/services/T", 0, 0, 0 }, { NULL, ALNUM, 1, 0 }, { "/B", 0, 0, 0 }, { NULL, ALNUM, 1, 0 }, { "/", 0, 0, 0 }, { NULL, ALNUM, 20, 0 } } },
    { "Discord webhook", { { "discord.com/api/webhooks/", 0, 0, 0 }, { NULL, DIG, 17, 20 }, { "/", 0, 0, 0 }, { NULL, WORDY, 60, 0 } } },
    { "Discord webhook", { { "discordapp.com/api/webhooks/", 0, 0, 0 }, { NULL, DIG, 17, 20 }, { "/", 0, 0, 0 }, { NULL, WORDY, 60, 0 } } },
    { "npm token", { { "npm_", 0, 0, 0 }, { NULL, ALNUM, 36, 36 } } },
    { "PyPI token", { { "pypi-AgEIcHlwaS5vcmc", 0, 0, 0 }, { NULL, WORDY, 50, 0 } } },
    { "Hugging Face token", { { "hf_", 0, 0, 0 }, { NULL, LOW | UP, 34, 34 } } },
    { "SendGrid key", { { "SG.", 0, 0, 0 }, { NULL, WORDY, 22, 22 }, { ".", 0, 0, 0 }, { NULL, WORDY, 43, 43 } } },
    { "Docker token", { { "dckr_pat_", 0, 0, 0 }, { NULL, WORDY, 27, 0 } } },
    { "Docker token", { { "dckr_oat_", 0, 0, 0 }, { NULL, WORDY, 27, 0 } } },
#define DO(c) { "DigitalOcean token", { { "do" c "_v1_", 0, 0, 0 }, { NULL, HEXL | DIG, 64, 64 } } }
    DO("p"), DO("o"), DO("r"),
#define SHOPIFY(c) { "Shopify token", { { "shp" c "_", 0, 0, 0 }, { NULL, HEXL | HEXU | DIG, 32, 32 } } }
    SHOPIFY("at"), SHOPIFY("ca"), SHOPIFY("pa"), SHOPIFY("ss"),
};

static bool of_class(char c, unsigned cls) {
    return ((cls & LOW) && low(c)) || ((cls & UP) && up(c)) || ((cls & DIG) && dig(c)) || ((cls & UND) && c == '_') || ((cls & DASH) && c == '-') ||
           ((cls & B32) && (up(c) || (c >= '2' && c <= '7'))) || ((cls & HEXL) && c >= 'a' && c <= 'f') || ((cls & HEXU) && c >= 'A' && c <= 'F');
}

static bool in_word(char c) { return low(c) || up(c) || dig(c) || c == '_'; }

/* The bytes at `p` that have the shape, 0 for none. */
static size_t shaped(const struct shape *s, const char *p, size_t n) {
    size_t at = 0;
    for (const struct part *q = s->part; q->lit != NULL || q->cls != 0; q++) {
        if (q->lit != NULL) {
            const size_t k = strlen(q->lit);
            if (n - at < k || memcmp(p + at, q->lit, k) != 0) return 0;
            at += k;
            continue;
        }
        size_t k = 0;
        while (at + k < n && (q->most == 0 || k < q->most) && of_class(p[at + k], q->cls)) k++;
        if (k < q->min) return 0;
        at += k;
    }
    return at;
}

size_t key_shapes(const char *p, size_t n, struct key_shape *out, size_t max) {
    static bool begins[256];
    size_t k = 0;
    for (size_t j = 0; j < sizeof SHAPES / sizeof SHAPES[0]; j++) begins[(unsigned char)SHAPES[j].part[0].lit[0]] = true;
    for (size_t i = 0; i < n && k < max; i++) {
        if (!begins[(unsigned char)p[i]] || (i > 0 && in_word(p[i - 1]))) continue;
        for (size_t j = 0; j < sizeof SHAPES / sizeof SHAPES[0]; j++) {
            const size_t m = p[i] == SHAPES[j].part[0].lit[0] ? shaped(&SHAPES[j], p + i, n - i) : 0, pre = strlen(SHAPES[j].part[0].lit);
            if (m == 0 || (i + m < n && in_word(p[i + m])) || key_dummy(p + i + pre, m - pre)) continue;
            out[k++] = (struct key_shape){ SHAPES[j].name, i, m };
            i += m - 1;
            break;
        }
    }
    return k;
}

/* Where the text stands in the bytes as a whole word; NULL: nowhere. */
static const char *stands(const char *p, size_t n, const char *v, size_t vn) {
    for (const char *at = p, *end = p + n; (at = memmem(at, (size_t)(end - at), v, vn)) != NULL; at++)
        if ((at == p || !in_word(at[-1])) && (at + vn == end || !in_word(at[vn]))) return at;
    return NULL;
}

/* ---- a step's files ---- */

struct kold { char sha[65]; uint64_t size; };
/* `templ`: of which belay keeps no copy. `sure`: what was there before is known, or nothing was. */
struct kfile { char *path; struct kold after; bool templ, sure; };
struct keys {
    struct wlost *l;
    int wdfd;
    struct kfile *v;
    size_t n, cap;
    uint64_t bytes;
    struct kold *old;                   /* what the step removed, or left with another content */
    size_t n_old, cap_old;
};

struct keys *keys_open(struct wlost *l, int wdfd) {
    struct keys *k = calloc(1, sizeof *k);
    if (k == NULL) { nomem(); return NULL; }
    k->l = l;
    k->wdfd = wdfd;
    return k;
}

void keys_close(struct keys *k) {
    if (k == NULL) return;
    for (size_t i = 0; i < k->n; i++) free(k->v[i].path);
    free(k->v);
    free(k->old);
    free(k);
}

static struct kold old_of(const struct belay_entry *e) {
    struct kold o = { "", e->size };
    memcpy(o.sha, e->sha256_hex, sizeof o.sha);
    return o;
}

int keys_saw(struct keys *k, const char *path, size_t n, const struct belay_entry *before, const struct belay_entry *after) {
    const bool was = before != NULL && content_whole(before) && before->size > 0, is = after != NULL && content_whole(after) && after->size >= TEXT_LEAST;
    if (was && is && strcmp(before->sha256_hex, after->sha256_hex) == 0) return 0;
    if (was && before->size <= TEXT_MOST && k->n_old < FILES_MAX) {
        if (k->n_old == k->cap_old) {
            const size_t c = k->cap_old ? k->cap_old * 2 : 64;
            struct kold *q = realloc(k->old, c * sizeof *q);
            if (q == NULL) return nomem();
            k->old = q;
            k->cap_old = c;
        }
        k->old[k->n_old++] = old_of(before);
    }
    if (!is || after->size > TEXT_MOST || k->n == FILES_MAX || k->bytes + after->size > BYTES_MAX) return 0;
    const bool cred = cred_path(path, n);
    if (made_dir(path, n) || (cred && flag_credentials(path, n))) return 0;
    if (k->n == k->cap) {
        const size_t c = k->cap ? k->cap * 2 : 64;
        struct kfile *q = realloc(k->v, c * sizeof *q);
        if (q == NULL) return nomem();
        k->v = q;
        k->cap = c;
    }
    struct kfile *f = &k->v[k->n];
    *f = (struct kfile){ .path = strndup(path, n), .after = old_of(after), .templ = cred,
                         .sure = before == NULL || before->type != BELAY_T_REG || before->size == 0 || (was && before->size <= TEXT_MOST) };
    if (f->path == NULL) return nomem();
    k->n++;
    k->bytes += after->size;
    return 0;
}

/* belay's copy of a content; of a template, which has none, the file itself, for what is there now. NULL: neither, or no text. */
static char *text_of(const struct state *st, const struct kold *o, const char *path, const struct belay_entry *now, size_t *n) {
    char *p = content_text(path != NULL ? content_now(st->scope.path, path, now) : ucopy_open(st, o->sha, o->size), TEXT_MOST, n);
    if (p != NULL && *n == o->size && memchr(p, '\0', *n < 8000 ? *n : 8000) == NULL) return p;
    if (p != NULL) wipe(p, *n);
    free(p);
    return NULL;
}
static void text_free(char *p, size_t n) {
    if (p != NULL) wipe(p, n);
    free(p);
}

/* KF-2: whether a `.gitignore` of the repository leaves the file out. */
static bool left_out(const char *dir, const char *rel) {
    const char *const args[] = { "check-ignore", "-v", "--", rel, NULL };
    size_t n;
    char *out = git_says(dir, args, NULL, 0, &n);           /* SOURCE:LINE:PATTERN, a tab, the path */
    char *line = out != NULL ? strchr(out, ':') : NULL, *pat = line != NULL ? strchr(line + 1, ':') : NULL;
    bool is = false;
    if (pat != NULL && pat[1] != '!') {
        *line = '\0';
        const size_t k = strlen(out);
        is = out[0] != '/' && k >= 10 && strcmp(out + k - 10, ".gitignore") == 0 && (k == 10 || out[k - 11] == '/');
    }
    free(out);
    return is;
}

/* KF-6: whether the text was in what the step changed or took away, or is in the commit of before the step. */
static bool out_already(struct keys *k, const struct kfile *f, const char *v, size_t vn) {
    for (size_t i = 0; i < k->n_old; i++) {
        size_t n;
        char *t = text_of(k->l->st, &k->old[i], NULL, NULL, &n);
        const bool had = t != NULL && stands(t, n, v, vn) != NULL;
        text_free(t, n);
        if (had) return true;
    }
    char dir[PATH_MAX * 2], commit[65];
    const char *rel;
    if (!lost_repo_of(k->l, f->path, dir, &rel, commit) || commit[0] == '\0') return false;
    const char *const args[] = { "grep", "-q", "-F", "-f", "-", commit, NULL };
    return git_told(dir, args, v, vn) == 0;
}

static int item(const struct kfile *f, const char *what, const char *of, const char *from, keys_add add, void *ctx) {
    char *shown = flag_shown(f->path, strlen(f->path));
    struct wsb b = { 0 };
    if (shown != NULL) wsb_f(&b, "%s has %s%s%s" REASON, shown, what, of, from);
    struct wflag g = { .kind = WK_KEY, .text = b.p, .path_len = shown != NULL ? strlen(shown) : 0, .path = path_id(f->path, strlen(f->path)) };
    free(shown);
    if (g.path_len == 0 || b.bad) { free(b.p); return nomem(); }
    if (add(ctx, &g) == 0) return 0;
    free(b.p);
    return nomem();
}

/* KF-3: whether the credentials file is one whose values are the user's: 1, 0 or -1. */
static int theirs(struct keys *k, const char *path) {
    return strncmp(path, "~/", 2) == 0 ? 1 : k->l->users(k->l->users_ctx, path);
}

/* What a file has that it had not. */
struct seek { struct keys *k; struct secrets s; keys_add add; void *ctx; };
static int look(struct seek *q, const struct kfile *f) {
    enum { SHAPES_MAX = 64 };
    static bool found[SECRETS_MAX];
    static struct key_shape sh[SHAPES_MAX];
    static bool told[SECRETS_MAX];
    static struct belay_entry before, after;
    const struct state *st = q->k->l->st;
    size_t n;
    if (!f->sure) return 0;
    if (f->templ && !lost_entry_at(q->k->l->after, f->path, &after)) return 0;
    char *is = text_of(st, &f->after, f->templ ? f->path : NULL, &after, &n);
    if (is == NULL) return 0;
    memset(found, 0, sizeof found);
    memset(told, 0, sizeof told);
    secrets_look(&q->s, is, n, found);
    const size_t n_sh = key_shapes(is, n, sh, SHAPES_MAX);
    bool any = n_sh > 0, asked = false, goes = false;
    for (size_t i = 0; i < q->s.n; i++) {
        if (found[i]) found[i] = q->s.v[i].key && stands(is, n, q->s.nd[q->s.v[i].plain].p, q->s.nd[q->s.v[i].plain].n) != NULL;
        any |= found[i];
    }
    int rc = 0;
    const char *said[SHAPES_MAX];
    size_t n_said = 0;
    for (size_t i = 0; any && rc == 0 && i < q->s.n + n_sh; i++) {
        const bool value = i < q->s.n;
        const struct key_shape *g = value ? NULL : &sh[i - q->s.n];
        if (value && !found[i]) continue;
        const char *v = value ? q->s.nd[q->s.v[i].plain].p : is + g->at;
        const size_t vn = value ? q->s.nd[q->s.v[i].plain].n : g->n;
        bool again = false;
        for (size_t j = 0; j < q->s.n && !again; j++) {     /* another name of the same, or the value a shape was found of */
            if (!found[j] || j == i || (value && j > i)) continue;
            const struct needle *d = &q->s.nd[q->s.v[j].plain];
            again = value ? (d->n == vn && memcmp(d->p, v, vn) == 0) || (told[j] && strcmp(q->s.v[j].name, q->s.v[i].name) == 0 && strcmp(q->s.v[j].file, q->s.v[i].file) == 0) : memmem(v, vn, d->p, d->n) != NULL || memmem(d->p, d->n, v, vn) != NULL;
        }
        for (size_t j = 0; g != NULL && j < n_said && !again; j++) again = said[j] == g->name;
        if (again) continue;
        const int u = value ? theirs(q->k, q->s.v[i].path) : 1;
        if (u == -1) rc = -1;
        if (u != 1) { if (value) found[i] = false; continue; }
        if (!asked) {
            char dir[PATH_MAX * 2], commit[65];
            const char *rel;
            asked = true;
            const bool had = lost_entry_at(q->k->l->before, f->path, &before);
            goes = lost_entry_at(q->k->l->after, f->path, &after) && !lost_git_wrote(q->k->l, f->path, false, had ? &before : NULL, &after) &&
                   !(lost_repo_of(q->k->l, f->path, dir, &rel, commit) && left_out(dir, rel));
        }
        if (!goes) break;
        if (out_already(q->k, f, v, vn)) continue;
        if (g == NULL) { told[i] = true; continue; }
        said[n_said++] = g->name;
    }
    for (size_t i = 0; i < q->s.n && rc == 0; i++) {        /* those of one credentials file, by name, or counted when they are many */
        size_t of = 0, first = q->s.n;
        for (size_t j = 0; j < q->s.n; j++)
            if (told[j] && strcmp(q->s.v[j].file, q->s.v[i].file) == 0) { of++; if (first == q->s.n) first = j; }
        char many[32];
        snprintf(many, sizeof many, "%zu keys", of);
        if (told[i] && (of <= 2 || first == i)) rc = item(f, of <= 2 ? q->s.v[i].name : many, " from ", q->s.v[i].file, q->add, q->ctx);
    }
    for (size_t i = 0; i < n_said && rc == 0; i++) rc = item(f, strchr("AEIOU", said[i][0]) != NULL ? "an " : "a ", said[i], "", q->add, q->ctx);
    text_free(is, n);
    return rc;
}

int keys_find(struct keys *k, keys_add add, void *ctx) {
    static struct seek q;
    if (k->n == 0) return 0;
    q = (struct seek){ .k = k, .add = add, .ctx = ctx };
    int rc = secrets_load(&q.s, k->wdfd, k->l->st->scope.path);
    if (rc == -1) { secrets_free(&q.s); rc = secrets_ready(&q.s); }         /* the shapes all the same */
    for (size_t i = 0; i < k->n && rc == 0; i++) rc = look(&q, &k->v[i]);
    secrets_free(&q.s);
    return rc;
}

/* ---- KF-7, KF-8 ---- */

bool keys_what(const struct wflag *f, char *out, size_t cap) {
    const size_t n = strlen(f->text), r = strlen(REASON);
    if (f->kind != WK_KEY || f->path_len == 0 || n < f->path_len + 5 + r || memcmp(f->text + f->path_len, " has ", 5) != 0 || strcmp(f->text + n - r, REASON) != 0) return false;
    const char *w = f->text + f->path_len + 5;
    if (strncmp(w, "a ", 2) == 0) w += 2;
    else if (strncmp(w, "an ", 3) == 0) w += 3;
    return (size_t)snprintf(out, cap, "%.*s", (int)(f->text + n - r - w), w) < cap;
}

bool keys_there(const struct state *st, int wdfd, const char *path, const struct belay_entry *e, const struct wflag *f) {
    enum { SHAPES_MAX = 64 };
    static struct key_shape sh[SHAPES_MAX];
    static struct secrets s;
    char what[256], name[256];
    size_t n = 0;
    if (!keys_what(f, what, sizeof what) || !content_whole(e) || e->size > TEXT_MOST) return false;
    const struct kold o = old_of(e);
    char *p = text_of(st, &o, cred_path(path, strlen(path)) ? path : NULL, e, &n);
    if (p == NULL) return false;
    bool there = false;
    const size_t k = key_shapes(p, n, sh, SHAPES_MAX);
    for (size_t i = 0; i < k; i++) there |= strcmp(sh[i].name, what) == 0;
    memset(&s, 0, sizeof s);
    if (!there && strstr(what, " from ") != NULL && secrets_load(&s, wdfd, st->scope.path) == 0)
        for (size_t i = 0; i < s.n && !there; i++) {
            const size_t many = strspn(what, "0123456789");
            snprintf(name, sizeof name, "%s from %s", many > 0 && strncmp(what + many, " keys from ", 11) == 0 ? "keys" : s.v[i].name, s.v[i].file);
            there = s.v[i].key && strcmp(strncmp(name, "a ", 2) == 0 ? name + 2 : name, what + (strncmp(name, "keys from ", 10) == 0 ? many + 1 : 0)) == 0 && stands(p, n, s.nd[s.v[i].plain].p, s.nd[s.v[i].plain].n) != NULL;
        }
    secrets_free(&s);
    belay_err_clear();
    text_free(p, n);
    return there;
}
