#define _GNU_SOURCE
#include "watch/keys.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "belay/error.h"
#include "interp/gitfmt.h"
#include "util/credpath.h"
#include "util/testpath.h"
#include "watch/lost_int.h"
#include "watch/secrets.h"
#include "watch/undo_apply.h"

#define TEXT_LEAST 1u
#define TEXT_MOST  (1u << 20)
#define FILES_MAX  2000u
#define BYTES_MAX  (UINT64_C(64) << 20)
#define COMMITS_MAX 100u
#define ASKED_MAX  50u                  /* git is asked a few questions of each */
#define REASON     " (key in a file)"
#define COMMITTED  " (key in commit "
#define PUSHED     ", pushed)"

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
        if (w == 0) continue;                               /* KEY_2 */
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

enum { LOW = 1, UP = 2, DIG = 4, UND = 8, DASH = 16, B32 = 32, HEXL = 64, HEXU = 128, PEM = 256, ALNUM = LOW | UP | DIG, WORDY = ALNUM | UND | DASH };
/* A literal, or `min` to `most` (0: any number) of a class. */
struct part { const char *lit; unsigned cls; size_t min, most; };
struct shape { const char *name; struct part part[7]; };
static const char PRIVATE[] = "private key";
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
#define ONE_LINE(of) { PRIVATE, { { "-----BEGIN " of "PRIVATE KEY-----\\n", 0, 0, 0 }, { NULL, ALNUM | PEM, 40, 0 } } }     /* its lines' ends written out */
    ONE_LINE(""), ONE_LINE("RSA "), ONE_LINE("EC "), ONE_LINE("OPENSSH "),
};

static bool of_class(char c, unsigned cls) {
    return ((cls & LOW) && low(c)) || ((cls & UP) && up(c)) || ((cls & DIG) && dig(c)) || ((cls & UND) && c == '_') || ((cls & DASH) && c == '-') ||
           ((cls & B32) && (up(c) || (c >= '2' && c <= '7'))) || ((cls & HEXL) && c >= 'a' && c <= 'f') || ((cls & HEXU) && c >= 'A' && c <= 'F') || ((cls & PEM) && (c == '+' || c == '/' || c == '=' || c == '\\'));
}

static bool in_word(char c) { return low(c) || up(c) || dig(c) || c == '_'; }
/* Whether a word may begin at `at`: a line's end or a tab written out before it is none of its letters. */
static bool may_begin(const char *p, size_t at) {
    return at == 0 || !in_word(p[at - 1]) || (at > 1 && p[at - 2] == '\\' && (p[at - 1] == 'n' || p[at - 1] == 'r' || p[at - 1] == 't'));
}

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
        if (!begins[(unsigned char)p[i]] || !may_begin(p, i)) continue;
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
        if (may_begin(p, (size_t)(at - p)) && (at + vn == end || !in_word(at[vn]))) return at;
    return NULL;
}

/* ---- a step's files ---- */

/* `path`: of a file as it was before the step, whose it was. */
struct kold { char sha[65]; uint64_t size; char *path; };
/* `templ`: of which belay keeps no copy. `sure`: what was there before is known, or nothing was. */
struct kfile { char *path; struct kold after; bool templ, sure; };
struct keys {
    struct wlost *l;
    int wdfd;
    struct kfile *v;
    size_t n, cap;
    uint64_t bytes;
    size_t of_commits;                  /* files of commits, looked into */
    size_t asked;                       /* files with a key in them; of commits, once it comes to them */
    struct kold *old;                   /* what the step removed, or left with another content */
    size_t n_old, cap_old;
    struct kold *cred;                  /* the credentials files it removed or changed, as they were */
    size_t n_cred;
    char **log;                         /* the logs of `HEAD` it changed (KF-11) */
    size_t n_log;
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
    for (size_t i = 0; i < k->n_log; i++) free(k->log[i]);
    for (size_t i = 0; i < k->n_old; i++) free(k->old[i].path);
    for (size_t i = 0; i < k->n_cred; i++) free(k->cred[i].path);
    free(k->cred);
    free(k->log);
    free(k->v);
    free(k->old);
    free(k);
}

static struct kold old_of(const struct belay_entry *e) {
    struct kold o = { "", e->size, NULL };
    memcpy(o.sha, e->sha256_hex, sizeof o.sha);
    return o;
}

/* A `.git/logs/HEAD`, or a worktree's own: where the `.git` ends in the path; 0 when it is neither. */
static size_t head_log(const char *path) {
    const char *g = strncmp(path, ".git/", 5) == 0 ? path : strstr(path, "/.git/");
    if (g == NULL) return 0;
    const char *p = g + (*g == '/') + 5, *sl;
    const size_t end = (size_t)(p - path) - 1;
    if (strncmp(p, "worktrees/", 10) == 0 && (sl = strchr(p + 10, '/')) != NULL) p = sl + 1;
    return strcmp(p, "logs/HEAD") == 0 ? end : 0;
}

int keys_saw(struct keys *k, const char *path, size_t n, const struct belay_entry *before, const struct belay_entry *after) {
    if (after != NULL && after->type == BELAY_T_REG && head_log(path) > 0) {
        char **q = realloc(k->log, (k->n_log + 1) * sizeof *q);
        if (q != NULL) k->log = q;
        if (q == NULL || (q[k->n_log] = strdup(path)) == NULL) return nomem();
        k->n_log++;
    }
    const bool was = before != NULL && content_whole(before) && before->size > 0, is = after != NULL && content_whole(after) && after->size >= TEXT_LEAST;
    if (was && is && strcmp(before->sha256_hex, after->sha256_hex) == 0) return 0;
    const bool cred = cred_path(path, n), keys = cred && flag_credentials(path, n);
    if (was && keys && before->size <= TEXT_MOST) {
        struct kold *q = realloc(k->cred, (k->n_cred + 1) * sizeof *q);
        if (q == NULL) return nomem();
        k->cred = q;
        q[k->n_cred] = old_of(before);
        if ((q[k->n_cred].path = strndup(path, n)) == NULL) return nomem();
        k->n_cred++;
    } else if (was && !cred && before->size <= TEXT_MOST && k->n_old < FILES_MAX) {
        if (k->n_old == k->cap_old) {
            const size_t c = k->cap_old ? k->cap_old * 2 : 64;
            struct kold *q = realloc(k->old, c * sizeof *q);
            if (q == NULL) return nomem();
            k->old = q;
            k->cap_old = c;
        }
        k->old[k->n_old] = old_of(before);
        if ((k->old[k->n_old].path = strndup(path, n)) == NULL) return nomem();
        k->n_old++;
    }
    if (!is || after->size > TEXT_MOST || k->n == FILES_MAX || k->bytes + after->size > BYTES_MAX) return 0;
    if (made_dir(path, n) || keys) return 0;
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

/* belay's copy of a content; of a template, which has none, the file itself, for what is there now. NULL: neither. */
static char *bytes_of(const struct state *st, const struct kold *o, const char *path, const struct belay_entry *now, size_t *n) {
    char *p = content_text(path != NULL ? content_now(st->scope.path, path, now) : ucopy_open(st, o->sha, o->size), TEXT_MOST, n);
    if (p != NULL && *n == o->size) return p;
    if (p != NULL) wipe(p, *n);
    free(p);
    return NULL;
}
static void text_free(char *p, size_t n) {
    if (p != NULL) wipe(p, n);
    free(p);
}
/* The same; NULL when it is no text either. */
static char *text_of(const struct state *st, const struct kold *o, const char *path, const struct belay_entry *now, size_t *n) {
    char *p = bytes_of(st, o, path, now, n);
    if (p == NULL || memchr(p, '\0', *n < 8000 ? *n : 8000) == NULL) return p;
    text_free(p, *n);
    return NULL;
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

/* KF-12: a file for a test's sake. */
static bool for_tests(const char *path) {
    static const char *const NAMES[] = { ".env.test", ".env.testing", ".env.ci" }, *const DIRS[] = { "testdata/", "fixtures/" };
    const char *sl = strrchr(path, '/'), *name = sl != NULL ? sl + 1 : path;
    if (test_file(path, strlen(path))) return true;
    for (size_t i = 0; i < sizeof NAMES / sizeof NAMES[0]; i++) {
        const size_t k = strlen(NAMES[i]);
        if (strncmp(name, NAMES[i], k) == 0 && (name[k] == '\0' || name[k] == '.')) return true;
    }
    for (size_t i = 0; i < sizeof DIRS / sizeof DIRS[0]; i++)
        for (const char *p = path; (p = strstr(p, DIRS[i])) != NULL; p++)
            if (p == path || p[-1] == '/') return true;
    return false;
}

/* KF-3: whether the credentials file is one whose values are the user's, and none of a test's: 1, 0 or -1. */
static int theirs(struct keys *k, const char *path) {
    return strncmp(path, "~/", 2) == 0 ? 1 : for_tests(path) ? 0 : k->l->users(k->l->users_ctx, path);
}

/* A text that is a key: what it is called; `of`, whose value it is: a file as it is shown, "" the one that is looked into, NULL a shape. */
struct cand { const char *name, *of, *v; size_t n; uint64_t id; bool out; };
struct cands { struct cand v[SECRETS_MAX * 2 + 64]; size_t n; struct secrets own; };
/* `asked`: what git said a commit has, by a number of the repository, the commit and the text. */
struct asked { uint64_t id; bool had; };
struct seek { struct keys *k; struct secrets s; keys_add add; void *ctx; struct cands c; struct asked asked[512]; size_t n_asked; };

static bool same(const struct cand *a, const struct cand *b) { return a->n == b->n && memcmp(a->v, b->v, a->n) == 0; }
static void cand_add(struct cands *c, struct cand x) {
    for (size_t i = 0; i < c->n; i++) {                 /* another name of the same, or the value that a shape was found of */
        const struct cand *y = &c->v[i];
        if (same(y, &x) || (x.of == NULL && y->of != NULL && (memmem(x.v, x.n, y->v, y->n) != NULL || memmem(y->v, y->n, x.v, x.n) != NULL))) return;
    }
    if (c->n < sizeof c->v / sizeof c->v[0]) c->v[c->n++] = x;
}

/* KF-3 to KF-5: the keys in a text; `path`: whose it is; `own`: those that a credentials file has itself are asked too (KF-12). 0, or -1. */
static int collect(struct seek *q, const char *path, const char *is, size_t n, bool own) {
    enum { SHAPES_MAX = 64 };
    static bool found[SECRETS_MAX];
    static struct key_shape sh[SHAPES_MAX];
    struct cands *c = &q->c;
    const size_t len = strlen(path);
    const bool tests = for_tests(path);
    c->n = 0;
    secrets_free(&c->own);
    if (own && !tests && cred_path(path, len) && flag_credentials(path, len) && secrets_text(&c->own, "", is, n) == -1) return nomem();
    for (size_t i = 0; i < c->own.n; i++) {
        const struct needle *d = &c->own.nd[c->own.v[i].plain];
        if (c->own.v[i].key) cand_add(c, (struct cand){ .name = c->own.v[i].name, .of = "", .v = d->p, .n = d->n });
    }
    memset(found, 0, sizeof found);
    secrets_look(&q->s, is, n, found);
    for (size_t i = 0; i < q->s.n; i++) {
        const struct needle *d = &q->s.nd[q->s.v[i].plain];
        if (!found[i] || !q->s.v[i].key || stands(is, n, d->p, d->n) == NULL) continue;
        const int u = theirs(q->k, q->s.v[i].path);
        if (u == -1) return -1;
        if (u == 1) cand_add(c, (struct cand){ .name = q->s.v[i].name, .of = q->s.v[i].file, .v = d->p, .n = d->n });
    }
    const size_t n_sh = key_shapes(is, n, sh, SHAPES_MAX);
    for (size_t i = 0; i < n_sh; i++) if (!tests || sh[i].name != PRIVATE) cand_add(c, (struct cand){ .name = sh[i].name, .v = is + sh[i].at, .n = sh[i].n });
    return 0;
}

/* KF-6, KF-12: which of them a file of the commit has, all asked at once, and each once in a step: a search of a large repository takes
 * its time, and one key is often in many files. */
static void in_commit(struct seek *q, const char *dir, const char *commit) {
    const char *const args[] = { "grep", "--no-color", "--no-line-number", "--no-column", "-a", "-h", "-o", "-F", "-f", "-", commit, NULL };
    static char all[GIT_TOLD_MAX];
    struct cands *c = &q->c;
    struct cand *ask[sizeof c->v / sizeof c->v[0]];
    const uint64_t at = path_id(dir, strlen(dir)) * 31 + path_id(commit, strlen(commit));
    size_t n_ask = 0;
    for (size_t i = 0; i < c->n; i++) {
        struct cand *x = &c->v[i];
        x->id = at * 31 + path_id(x->v, x->n);
        size_t j = 0;
        while (j < q->n_asked && q->asked[j].id != x->id) j++;
        if (j < q->n_asked) x->out |= q->asked[j].had;
        else if (!x->out && x->n < sizeof all) ask[n_ask++] = x;        /* one that is longer cannot be asked of: not there */
    }
    for (size_t i = 0, end; i < n_ask; i = end) {
        size_t n = 0;
        char *had;
        for (end = i; end < n_ask && n + ask[end]->n + 1 <= sizeof all; end++) {
            memcpy(all + n, ask[end]->v, ask[end]->n);
            n += ask[end]->n;
            all[n++] = '\n';
        }
        git_told(dir, args, all, n, &had);
        for (const char *p = had, *nl; p != NULL && (nl = strchr(p, '\n')) != NULL; p = nl + 1)
            for (size_t j = i; j < end; j++) ask[j]->out |= ask[j]->n == (size_t)(nl - p) && memcmp(ask[j]->v, p, ask[j]->n) == 0;
        text_free(had, had != NULL ? strlen(had) : 0);
        for (size_t j = i; j < end; j++) {              /* one within another, where git names the longer: by itself */
            bool within = false;
            for (size_t o = i; o < end && !within; o++) within = o != j && memmem(ask[o]->v, ask[o]->n, ask[j]->v, ask[j]->n) != NULL;
            if (within && !ask[j]->out) {
                ask[j]->out = git_told(dir, args, ask[j]->v, ask[j]->n, &had) == 0;
                text_free(had, had != NULL ? strlen(had) : 0);
            }
            if (q->n_asked < sizeof q->asked / sizeof q->asked[0]) q->asked[q->n_asked++] = (struct asked){ ask[j]->id, ask[j]->out };
        }
    }
    wipe(all, sizeof all);
}

static int item(struct seek *q, const char *path, const char *what, const char *of, const char *reason) {
    char *shown = flag_shown(path, strlen(path));
    struct wsb b = { 0 };
    if (shown != NULL) wsb_f(&b, "%s has %s%s%s%s", shown, what, of != NULL && of[0] != '\0' ? " from " : "", of != NULL ? of : "", reason);
    struct wflag g = { .kind = WK_KEY, .text = b.p, .path_len = shown != NULL ? strlen(shown) : 0, .path = path_id(path, strlen(path)) };
    free(shown);
    if (g.path_len == 0 || b.bad) { free(b.p); return nomem(); }
    if (q->add(q->ctx, &g) == 0) return 0;
    free(b.p);
    return nomem();
}

/* KF-7, KF-13: those that are not out: of one file's by name, or counted when they are many; and each shape. */
static int say(struct seek *q, const char *path, const char *reason) {
    struct cands *c = &q->c;
    int rc = 0;
    for (size_t i = 0; i < c->n; i++)                   /* a name, or a shape, once */
        for (size_t j = 0; j < i && !c->v[i].out; j++)
            c->v[i].out = !c->v[j].out && (c->v[j].of == NULL) == (c->v[i].of == NULL) && strcmp(c->v[j].name, c->v[i].name) == 0 &&
                          (c->v[i].of == NULL || strcmp(c->v[j].of, c->v[i].of) == 0);
    for (size_t i = 0; i < c->n && rc == 0; i++) {
        const struct cand *x = &c->v[i];
        size_t of = 0, first = c->n;
        char what[96];
        if (x->out) continue;
        for (size_t j = 0; x->of != NULL && j < c->n; j++)
            if (!c->v[j].out && c->v[j].of != NULL && strcmp(c->v[j].of, x->of) == 0) { of++; if (first == c->n) first = j; }
        if (x->of == NULL) snprintf(what, sizeof what, "%s %s", strchr("AEIOU", x->name[0]) != NULL ? "an" : "a", x->name);
        else if (of <= 2) snprintf(what, sizeof what, "%s", x->name);
        else snprintf(what, sizeof what, "%zu keys", of);
        if (of <= 2 || first == i) rc = item(q, path, what, x->of, reason);
    }
    return rc;
}

/* KF-6: which of them the file at `path`, or another one that had them when the user last spoke, had before the step. */
static void was_in(struct seek *q, const struct kold *o, const char *path) {
    static struct belay_entry then;
    static bool had[sizeof q->c.v / sizeof q->c.v[0]];
    struct wlost *l = q->k->l;
    struct cands *c = &q->c;
    bool any = false;
    size_t n;
    if (c->n == 0) return;
    char *t = bytes_of(l->st, o, NULL, NULL, &n);
    for (size_t j = 0; j < c->n; j++) any |= had[j] = t != NULL && !c->v[j].out && memmem(t, n, c->v[j].v, c->v[j].n) != NULL;
    text_free(t, n);
    if (!any) return;
    if (strcmp(o->path, path) != 0 && lost_then_on(l)) {
        const bool there = lost_entry_at(l->mf.path, o->path, &then) && content_whole(&then) && then.size > 0 && then.size <= TEXT_MOST;
        const struct kold w = there ? old_of(&then) : (struct kold){ "", 0, NULL };
        t = there ? bytes_of(l->st, &w, NULL, NULL, &n) : NULL;
        for (size_t j = 0; j < c->n; j++) had[j] = had[j] && t != NULL && memmem(t, n, c->v[j].v, c->v[j].n) != NULL;
        text_free(t, there ? n : 0);
    }
    for (size_t j = 0; j < c->n; j++) c->v[j].out |= had[j];
}

/* What a file of the step has that it had not. */
static int look(struct seek *q, const struct kfile *f) {
    static struct belay_entry before, after;
    const struct state *st = q->k->l->st;
    struct cands *c = &q->c;
    char dir[PATH_MAX * 2], commit[65];
    const char *rel;
    size_t n;
    if (!f->sure) return 0;
    if (f->templ && !lost_entry_at(q->k->l->after, f->path, &after)) return 0;
    char *is = text_of(st, &f->after, f->templ ? f->path : NULL, &after, &n);
    if (is == NULL) return 0;
    int rc = collect(q, f->path, is, n, false);
    if (rc == 0 && c->n > 0 && q->k->asked++ < ASKED_MAX) {
        const bool had = lost_entry_at(q->k->l->before, f->path, &before), repo = lost_repo_of(q->k->l, f->path, dir, &rel, commit);
        if (!lost_entry_at(q->k->l->after, f->path, &after) || lost_git_wrote(q->k->l, f->path, false, had ? &before : NULL, &after) ||
            (repo && left_out(dir, rel))) c->n = 0;
        for (size_t i = 0; i < q->k->n_old; i++) was_in(q, &q->k->old[i], f->path);
        if (repo && commit[0] != '\0') in_commit(q, dir, commit);
        rc = say(q, f->path, REASON);
    }
    text_free(is, n);
    return rc;
}

/* ---- KF-11 to KF-14: a commit's files ---- */

/* The commit's first parent as git takes it for a name; "" when it has none. */
static void parent_of(const char *dir, const char *commit, char out[72]) {
    char name[72];
    snprintf(name, sizeof name, "%s^", commit);
    const char *const args[] = { "rev-parse", "--verify", "-q", name, NULL };
    size_t n;
    char *is = git_says(dir, args, NULL, 0, &n);
    snprintf(out, 72, "%.*s", is != NULL ? (int)strcspn(is, "\n") : 0, is != NULL ? is : "");
    free(is);
}

/* Whether what one of `all` points to has, since `parent`, a commit that brings the content: the one asked about, or what an amended
 * message or a rebase made of it. */
static bool brought(const char *dir, const char *parent, const char *oid, const char *all) {
    char find[96];
    snprintf(find, sizeof find, "--find-object=%s", oid);
    const char *const args[] = { "log", "-1", "--format=%H", "--no-show-signature", "--root", find, all, parent[0] != '\0' ? "--not" : NULL, parent, NULL };
    size_t n = 0;
    char *out = git_says(dir, args, NULL, 0, &n);
    free(out);
    return n > 0;
}

/* The absolute path `abs` as seen from the directory watched. */
static bool seen_from(const char *scope, const char *abs, char out[PATH_MAX * 2]) {
    size_t same = 0, w = 0;
    for (size_t i = 0;; i++) {
        if ((scope[i] == '\0' || scope[i] == '/') && (abs[i] == '\0' || abs[i] == '/')) same = i;
        if (scope[i] != abs[i] || scope[i] == '\0') break;
    }
    out[0] = '\0';
    for (const char *p = scope + same; *p != '\0'; p++)
        if (*p == '/' && w + 4 < PATH_MAX * 2) w += (size_t)snprintf(out + w, PATH_MAX * 2 - w, "../");
    const char *rest = abs + same + (abs[same] == '/');
    return snprintf(out + w, PATH_MAX * 2 - w, "%s", rest) < (int)(PATH_MAX * 2 - w);
}

struct mades { char v[COMMITS_MAX][65]; size_t n; };            /* the last ones, in a ring */
static int made_line(const struct git_reflog_entry *e, void *ctx) {
    static const char *const OPS[] = { "commit", "commit (initial)", "commit (amend)" };
    struct mades *m = ctx;
    bool is = false;
    for (size_t i = 0; i < sizeof OPS / sizeof OPS[0]; i++) is |= strlen(OPS[i]) == e->operation_len && memcmp(OPS[i], e->operation, e->operation_len) == 0;
    if (!is || e->oid_len > 64) return 0;
    snprintf(m->v[m->n++ % COMMITS_MAX], sizeof m->v[0], "%.*s", (int)e->oid_len, e->new_oid);
    return 0;
}

struct blob { char *oid, *path; };
struct taken { struct blob *v; size_t n; char *raw; };
/* A path of the commit, as seen from the directory watched: `tree`, where its files are. */
static bool in_tree(const struct keys *k, const char *tree, const char *path, char out[PATH_MAX * 2]) {
    char abs[PATH_MAX * 2];
    return snprintf(abs, sizeof abs, "%s/%s", tree, path) < (int)sizeof abs && seen_from(k->l->st->scope.path, abs, out);
}

/* The regular files the commit left with another content, not below a directory of SH-4's. */
static struct taken taken_in(struct keys *k, const char *dir, const char *commit, const char *tree) {
    const char *const args[] = { "diff-tree", "--root", "--no-commit-id", "-r", "--raw", "--no-abbrev", "--no-renames", "-z", commit, NULL };
    struct taken t = { .v = calloc(FILES_MAX, sizeof *t.v) };
    size_t len, on = 0;
    struct wsb ids = { 0 };
    char seen[PATH_MAX * 2];
    t.raw = t.v != NULL ? git_says(dir, args, NULL, 0, &len) : NULL;
    for (char *at = t.raw, *old, *oid, *path; at != NULL && k->of_commits + t.n < FILES_MAX;) {
        const char *mode = at + 8;                              /* `:MODE `, each six digits */
        if (!git_next_raw(&at, t.raw + len, &old, &oid, &path)) break;
        if (oid == NULL || strncmp(mode, "100", 3) != 0 || !in_tree(k, tree, path, seen) || made_dir(path, strlen(path))) continue;
        t.v[t.n++] = (struct blob){ oid, path };
        wsb_f(&ids, "%s\n", oid);
    }
    const char *const sizes[] = { "cat-file", "--batch-check", NULL };
    size_t got;
    char *out = t.n > 0 && !ids.bad ? git_says(dir, sizes, ids.p, ids.n, &got) : NULL;
    const char *p = out;
    for (size_t i = 0; i < t.n; i++) {                          /* `OID blob SIZE` */
        unsigned long long size = 0;
        const bool is = p != NULL && sscanf(p, "%*s blob %llu", &size) == 1;
        if (p != NULL && (p = strchr(p, '\n')) != NULL) p++;
        if (!is || size < TEXT_LEAST || size > TEXT_MOST || k->bytes + size > BYTES_MAX) continue;
        k->bytes += size;
        t.v[on++] = t.v[i];
    }
    t.n = on;
    free(out);
    free(ids.p);
    return t;
}

static int commit_keys(struct seek *q, const char *dir, const char *tree, const char *commit) {
    char reason[80], path[PATH_MAX * 2], parent[72] = "";
    struct wsb ids = { 0 };
    size_t len, n;
    int rc = 0;
    struct taken t = taken_in(q->k, dir, commit, tree);
    for (size_t i = 0; i < t.n; i++) wsb_f(&ids, "%s\n", t.v[i].oid);
    const char *const args[] = { "cat-file", "--batch", NULL };
    char *out = t.n > 0 && !ids.bad ? git_says(dir, args, ids.p, ids.n, &len) : NULL;
    const char *at = out, *is;
    bool asked = false;
    for (size_t i = 0; out != NULL && rc == 0 && i < t.n && git_next_blob(&at, out + len, &is, &n); i++) {
        if (memchr(is, '\0', n < 8000 ? n : 8000) != NULL) continue;
        rc = collect(q, t.v[i].path, is, n, true);
        if (rc != 0 || q->c.n == 0 || !in_tree(q->k, tree, t.v[i].path, path) || q->k->asked++ >= ASKED_MAX) continue;
        if (!asked) parent_of(dir, commit, parent);
        asked = true;
        if (!brought(dir, parent, t.v[i].oid, "--all")) continue;
        if (parent[0] != '\0') in_commit(q, dir, parent);
        snprintf(reason, sizeof reason, COMMITTED "%.12s%s", commit, brought(dir, parent, t.v[i].oid, "--remotes") ? PUSHED : ")");
        rc = say(q, path, reason);
    }
    text_free(out, out != NULL ? len : 0);
    q->k->of_commits += t.n;
    free(ids.p);
    free(t.raw);
    free(t.v);
    return rc;
}

/* The commits of one log: the absolute `home` it is in, and the repository's directory. */
static int log_keys(struct seek *q, const char *home, const char *dir) {
    static struct mades m;
    static char tree[PATH_MAX * 2], real[PATH_MAX];
    struct wlost *l = q->k->l;
    size_t from, n;
    int rc = 0;
    char *log = lost_log_gained(l, home, &from, &n);
    m.n = 0;
    if (log != NULL) git_reflog_each(log + from, n, made_line, &m, NULL);
    free(log);
    if (m.n == 0) return 0;
    const bool apart = strstr(home, "/.git/worktrees/") != NULL;
    const char *top = apart && gitobj_worktree(home, tree) && realpath(tree, real) != NULL ? real : dir;
    for (size_t i = m.n > COMMITS_MAX ? m.n - COMMITS_MAX : 0; i < m.n && rc == 0; i++) rc = commit_keys(q, dir, top, m.v[i % COMMITS_MAX]);
    return rc;
}

static int commits_keys(struct seek *q) {
    static char dir[PATH_MAX * 2], home[PATH_MAX * 2], above[PATH_MAX];
    const char *top = q->k->l->st->scope.path;
    int rc = 0;
    for (size_t i = 0; i < q->k->n_log && rc == 0; i++) {
        const char *log = q->k->log[i];
        const size_t end = head_log(log), root = end > 5 ? end - 5 : 0;         /* before its `/.git` */
        if (snprintf(home, sizeof home, "%s/%.*s", top, (int)(strlen(log) - strlen("/logs/HEAD")), log) >= (int)sizeof home) continue;
        snprintf(dir, sizeof dir, "%s%s%.*s", top, root > 0 ? "/" : "", (int)root, log);
        rc = log_keys(q, home, dir);
    }
    /* the one the directory is in, whose log lies outside: no change of the step says that it grew */
    const size_t n = strlen(top);
    if (rc != 0 || !gitobj_dir_above(top, above) || (strncmp(above, top, n) == 0 && above[n] == '/')) return rc;
    snprintf(dir, sizeof dir, "%s/x", top);
    return lost_next_repo(dir) ? log_keys(q, above, dir) : 0;
}

/* A credentials file as it was before the step: belay's copy, or a template that has the content now. */
static char *cred_before(const struct keys *k, const struct kold *o, size_t *n) {
    static struct belay_entry now;
    char *t = bytes_of(k->l->st, o, NULL, NULL, n);
    for (size_t j = 0; t == NULL && j < k->n; j++)
        if (k->v[j].templ && strcmp(o->sha, k->v[j].after.sha) == 0 && lost_entry_at(k->l->after, k->v[j].path, &now))
            t = bytes_of(k->l->st, o, k->v[j].path, &now, n);
    return t;
}

/* KF-3: its values. */
static int moved_keys(struct seek *q) {
    struct keys *k = q->k;
    int rc = 0;
    bool more = false;
    for (size_t i = 0; i < k->n_cred && rc == 0; i++) {
        size_t n, had = q->s.n;
        char *t = cred_before(k, &k->cred[i], &n), *shown = t != NULL ? flag_shown(k->cred[i].path, strlen(k->cred[i].path)) : NULL;
        if (t == NULL) continue;
        rc = shown == NULL || secrets_text(&q->s, shown, t, n) == -1 ? nomem() : 0;
        for (; had < q->s.n && rc == 0; had++) if ((q->s.v[had].path = strdup(k->cred[i].path)) == NULL) rc = nomem();
        text_free(t, n);
        free(shown);
        more = true;
    }
    return rc == 0 && more && secrets_ready(&q->s) == -1 ? nomem() : rc;
}

int keys_find(struct keys *k, keys_add add, void *ctx) {
    static struct seek q;
    q = (struct seek){ .k = k, .add = add, .ctx = ctx };
    int rc = secrets_load(&q.s, k->wdfd, k->l->st->scope.path);
    if (rc == -1) { secrets_free(&q.s); rc = secrets_ready(&q.s); }         /* the shapes all the same */
    if (rc == 0) rc = moved_keys(&q);
    for (size_t i = 0; i < k->n && rc == 0; i++) rc = look(&q, &k->v[i]);
    k->bytes = k->asked = 0;                            /* as much of its commits (KF-10) */
    if (rc == 0) rc = commits_keys(&q);
    secrets_free(&q.s);
    secrets_free(&q.c.own);
    return rc;
}

/* ---- what an item says ---- */

/* The words between ` has ` and the reason, and which reason it is. */
enum why { NO_KEY, WRITTEN, IN_COMMIT, IN_PUSHED };
static enum why parts(const struct wflag *f, const char **what, size_t *n) {
    const size_t len = f->text != NULL ? strlen(f->text) : 0;
    if (f->kind != WK_KEY || f->path_len == 0 || len < f->path_len + 5 || memcmp(f->text + f->path_len, " has ", 5) != 0) return NO_KEY;
    const char *w = f->text + f->path_len + 5, *at = NULL, *end = f->text + len;
    for (const char *p = w; (p = strstr(p, " (key in ")) != NULL; p++) at = p;
    if (at == NULL) return NO_KEY;
    const enum why is = strcmp(at, REASON) == 0 ? WRITTEN : strncmp(at, COMMITTED, strlen(COMMITTED)) != 0 ? NO_KEY :
                        (size_t)(end - at) > strlen(PUSHED) && strcmp(end - strlen(PUSHED), PUSHED) == 0 ? IN_PUSHED : IN_COMMIT;
    w += strncmp(w, "a ", 2) == 0 ? 2 : strncmp(w, "an ", 3) == 0 ? 3 : 0;
    *what = w;
    *n = at > w ? (size_t)(at - w) : 0;
    return is;
}

bool keys_words(const struct wflag *f, char *out, size_t cap) {
    static const char *const DID[] = { "", "written into", "committed in", "committed and pushed in" };
    const char *w;
    size_t n;
    const enum why is = parts(f, &w, &n);
    return is != NO_KEY && (size_t)snprintf(out, cap, "%.*s %s", (int)n, w, DID[is]) < cap;
}

bool keys_commit(const struct wflag *f) {
    const char *w;
    size_t n;
    return parts(f, &w, &n) >= IN_COMMIT;
}

bool keys_covers(const struct wflag *f, const struct wflag *g, bool later) {
    const char *a, *b;
    size_t n, m;
    const enum why is = parts(g, &b, &m);
    return parts(f, &a, &n) >= IN_COMMIT && (is == WRITTEN || (is >= IN_COMMIT && later)) && f->path == g->path && n == m && memcmp(a, b, n) == 0;
}

bool keys_commit_now(const struct state *st, struct wflag *f) {
    char dir[PATH_MAX * 2], abs[PATH_MAX * 2], commit[13] = "", parent[72], name[PATH_MAX * 2 + 16], oid[65] = "";
    const char *at = NULL;
    if (!keys_commit(f) || snprintf(dir, sizeof dir, "%s/%.*s", st->scope.path, (int)f->path_len, f->text) >= (int)sizeof dir) return false;
    memcpy(abs, dir, strlen(dir) + 1);
    for (const char *p = f->text; (p = strstr(p, COMMITTED)) != NULL; p++) at = p;
    if (at == NULL || sscanf(at + strlen(COMMITTED), "%12[0-9a-f]", commit) != 1 || !lost_next_repo(dir)) return false;
    /* the file's content there, by its path from the repository's top */
    const char *const args[] = { "rev-parse", "--verify", "-q", name, NULL };
    size_t n;
    snprintf(name, sizeof name, "%s:%s", commit, abs + strlen(dir) + 1);
    char *is = git_says(dir, args, NULL, 0, &n);
    if (is != NULL) snprintf(oid, sizeof oid, "%.*s", (int)strcspn(is, "\n"), is);
    free(is);
    if (oid[0] == '\0') return true;                           /* a name that LN-7 writes in another way: as it was said */
    parent_of(dir, commit, parent);
    if (!brought(dir, parent, oid, "--all")) return false;
    const bool pushed = brought(dir, parent, oid, "--remotes");
    struct wsb b = { 0 };
    wsb_f(&b, "%.*s" COMMITTED "%s%s", (int)(at - f->text), f->text, commit, pushed ? PUSHED : ")");
    if (b.bad || b.p == NULL) { free(b.p); return true; }       /* as it was said */
    free(f->text);
    f->text = b.p;
    return true;
}

bool keys_there(const struct state *st, int wdfd, const char *path, const struct belay_entry *e, const struct wflag *f) {
    enum { SHAPES_MAX = 64 };
    static struct key_shape sh[SHAPES_MAX];
    static struct secrets s;
    char what[256], name[256];
    const char *w;
    size_t n = 0, wn;
    if (parts(f, &w, &wn) != WRITTEN || (size_t)snprintf(what, sizeof what, "%.*s", (int)wn, w) >= sizeof what || !content_whole(e) || e->size > TEXT_MOST) return false;
    const struct kold o = old_of(e);
    char *p = text_of(st, &o, cred_path(path, strlen(path)) ? path : NULL, e, &n);
    if (p == NULL) return false;
    bool there = false, known = strstr(what, " from ") == NULL;
    const size_t k = key_shapes(p, n, sh, SHAPES_MAX);
    for (size_t i = 0; i < k; i++) there |= strcmp(sh[i].name, what) == 0;
    memset(&s, 0, sizeof s);
    if (!there && !known && secrets_load(&s, wdfd, st->scope.path) == 0)
        for (size_t i = 0; i < s.n && !there; i++) {
            const size_t many = strspn(what, "0123456789");
            snprintf(name, sizeof name, "%s from %s", many > 0 && strncmp(what + many, " keys from ", 11) == 0 ? "keys" : s.v[i].name, s.v[i].file);
            const bool it = strcmp(strncmp(name, "a ", 2) == 0 ? name + 2 : name, what + (strncmp(name, "keys from ", 10) == 0 ? many + 1 : 0)) == 0;
            known |= it;
            there = s.v[i].key && it && stands(p, n, s.nd[s.v[i].plain].p, s.nd[s.v[i].plain].n) != NULL;
        }
    secrets_free(&s);
    belay_err_clear();
    text_free(p, n);
    return there || !known;             /* the name has no value any more: nobody can ask */
}
