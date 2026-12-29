#include "watch/weaker.h"

#include <stdlib.h>
#include <string.h>

#include "policy/pytests.h"
#include "watch/flag.h"

/* ---- words ---- */

static bool letter(char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'; }

/* A line, and which of its characters a word is made of: `$` too in JavaScript, where a `.` before a name makes it another's. */
struct line { const char *s; size_t n; bool js; };
static bool in_word(const struct line *l, size_t i) { return i < l->n && (letter(l->s[i]) || (l->js && l->s[i] == '$')); }
static bool begins(const struct line *l, size_t i) { return i == 0 || !(in_word(l, i - 1) || (l->js && l->s[i - 1] == '.')); }
static bool at(const struct line *l, size_t i, const char *w) { const size_t k = strlen(w); return i + k <= l->n && memcmp(l->s + i, w, k) == 0; }
static size_t word_end(const struct line *l, size_t i) { while (in_word(l, i)) i++; return i; }
/* The word at `i` is `w`, whole. */
static bool is_word(const struct line *l, size_t i, const char *w) { return at(l, i, w) && word_end(l, i) == i + strlen(w); }
static bool one_of(const struct line *l, size_t i, const char *const *w) {
    for (; *w != NULL; w++) if (is_word(l, i, *w)) return true;
    return false;
}

/* ---- each language's ---- */

typedef void (*rules)(const struct line *l, size_t k[T_KINDS]);

static void javascript(const struct line *l, size_t k[T_KINDS]) {
    static const char *const ANY[] = { "it", "test", "describe", "context", "suite", NULL }, *const OFF[] = { "skip", "todo", "fixme", "failing", NULL };
    for (size_t i = 0; i < l->n; i++) {
        if (!begins(l, i)) continue;
        size_t e = word_end(l, i);
        if (at(l, i, "expect") || at(l, i, "assert")) {
            const size_t dot = e < l->n && l->s[e] == '.' ? word_end(l, e + 1) : e;
            k[T_ASSERT] += dot < l->n && l->s[dot] == '(' && (dot == e || dot > e + 1);
        }
        k[T_SKIP] += at(l, i, "xit(") || at(l, i, "xtest(") || at(l, i, "xdescribe(");
        k[T_ONLY] += at(l, i, "fit(") || at(l, i, "fdescribe(");
        if (!one_of(l, i, ANY)) continue;
        bool off = false, only = false;
        while (e < l->n && l->s[e] == '.' && word_end(l, e + 1) > e + 1) {
            off |= one_of(l, e + 1, OFF);
            only |= is_word(l, e + 1, "only");
            e = word_end(l, e + 1);
        }
        if (e >= l->n || (l->s[e] != '(' && l->s[e] != '`')) continue;
        k[T_TEST] += i == 0 && (is_word(l, 0, "it") || is_word(l, 0, "test"));
        k[off ? T_SKIP : T_ONLY] += off || only;
    }
}

static void go(const struct line *l, size_t k[T_KINDS]) {
    static const char *const FAILS[] = { "t.Error(", "t.Errorf(", "t.Fatal(", "t.Fatalf(", "t.Fail(", "t.FailNow(" }, *const SKIPS[] = { "t.Skip(", "t.Skipf(", "t.SkipNow(" };
    for (size_t i = 0; i < l->n; i++) {
        k[T_ASSERT] += at(l, i, ".Assert(");
        if (!begins(l, i)) continue;
        for (size_t j = 0; j < sizeof FAILS / sizeof FAILS[0]; j++) k[T_ASSERT] += at(l, i, FAILS[j]);
        for (size_t j = 0; j < sizeof SKIPS / sizeof SKIPS[0]; j++) k[T_SKIP] += at(l, i, SKIPS[j]);
        k[T_TEST] += at(l, i, "t.Run(");
        if (at(l, i, "assert.") || at(l, i, "require.")) {
            const size_t w = i + (l->s[i] == 'a' ? 7 : 8), e = word_end(l, w);
            k[T_ASSERT] += e > w && e < l->n && l->s[e] == '(';
        }
    }
    if (at(l, 0, "func Test") || at(l, 0, "func Fuzz")) {
        const size_t e = word_end(l, 5);
        k[T_TEST] += e < l->n && l->s[e] == '(';
    }
}

static void rust(const struct line *l, size_t k[T_KINDS]) {
    for (size_t i = 0; i < l->n; i++) {
        if (!begins(l, i) || (!at(l, i, "assert") && !at(l, i, "debug_assert"))) continue;
        const size_t e = word_end(l, i);
        k[T_ASSERT] += e < l->n && l->s[e] == '!';
    }
    if (!at(l, 0, "#[")) return;
    k[T_SKIP] += is_word(l, 2, "ignore");
    size_t i = 2;
    for (size_t e; (e = word_end(l, i)) > i && at(l, e, "::");) i = e + 2;
    k[T_TEST] += is_word(l, i, "test");
}

static void ruby(const struct line *l, size_t k[T_KINDS]) {
    static const char *const TEST[] = { "it", "specify", "test", NULL }, *const OFF[] = { "xit", "xdescribe", "xcontext", "xspecify", "skip", "pending", NULL };
    for (size_t i = 0; i < l->n; i++) k[T_ASSERT] += begins(l, i) && (at(l, i, "expect") || at(l, i, "assert") || at(l, i, "refute"));
    k[T_TEST] += one_of(l, 0, TEST) || at(l, 0, "def test_");
    k[T_SKIP] += one_of(l, 0, OFF);
}

static void java(const struct line *l, size_t k[T_KINDS]) {
    static const char *const TEST[] = { "Test", "ParameterizedTest", "RepeatedTest", NULL }, *const OFF[] = { "Disabled", "Ignore", NULL };
    for (size_t i = 0; i < l->n; i++) {
        if (l->s[i] == '@') {
            k[T_TEST] += one_of(l, i + 1, TEST);
            k[T_SKIP] += one_of(l, i + 1, OFF);
        }
        if (!begins(l, i) || !(at(l, i, "assert") || at(l, i, "verify") || is_word(l, i, "fail"))) continue;
        const size_t e = word_end(l, i);
        k[T_ASSERT] += e < l->n && l->s[e] == '(';
    }
}

/* policy-v1's own count, of the one line. */
static void python(const struct line *l, size_t k[T_KINDS]) {
    struct pycount c;
    if (pycount(l->s, l->n, &c) == -1) return;
    k[T_ASSERT] = (size_t)c.assertions;
    k[T_TEST] = (size_t)c.tests;
    k[T_SKIP] = c.n_markers;
    pycount_free(&c);
}

static rules rules_of(const char *ext, bool *hash, bool *js) {
    static const char *const JS[] = { ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs" };
    *hash = strcmp(ext, ".py") == 0 || strcmp(ext, ".rb") == 0;
    *js = false;
    for (size_t i = 0; i < sizeof JS / sizeof JS[0]; i++) *js |= strcmp(ext, JS[i]) == 0;
    return *js ? javascript : strcmp(ext, ".py") == 0 ? python : strcmp(ext, ".rb") == 0 ? ruby : strcmp(ext, ".go") == 0 ? go : strcmp(ext, ".rs") == 0 ? rust :
           strcmp(ext, ".java") == 0 || strcmp(ext, ".kt") == 0 ? java : NULL;
}

bool tcount_knows(const char *ext) {
    bool hash, js;
    return rules_of(ext, &hash, &js) != NULL;
}

/* ---- a file ---- */

static int by_number(const void *a, const void *b) {
    const uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

static bool add(struct tlines *l, uint64_t x) {
    if ((l->n & (l->n - 1)) == 0) {                         /* full at each power of two */
        uint64_t *q = realloc(l->v, (l->n ? l->n * 2 : 1) * sizeof *q);
        if (q == NULL) return false;
        l->v = q;
    }
    l->v[l->n++] = x;
    return true;
}

static bool space(char c) { return c == ' ' || (c >= '\t' && c <= '\r'); }

bool tcount(const char *ext, const char *text, size_t len, struct tcounts *out, bool *nomem) {
    bool hash, js;
    const rules of = rules_of(ext, &hash, &js);
    memset(out, 0, sizeof *out);
    if (of == NULL) return false;
    for (size_t i = 0; i < len;) {
        const char *nl = memchr(text + i, '\n', len - i);
        size_t e = nl != NULL ? (size_t)(nl - text) : len;
        const size_t next = e + 1;
        while (i < e && space(text[i])) i++;
        while (e > i && space(text[e - 1])) e--;
        const struct line l = { text + i, e - i, js };
        i = next;
        if (l.n == 0 || (hash ? l.s[0] == '#' : l.s[0] == '*' || at(&l, 0, "//") || at(&l, 0, "/*"))) continue;
        size_t k[T_KINDS] = { 0 };
        of(&l, k);
        for (int t = 0; t < T_KINDS; t++)
            for (size_t j = 0; j < k[t]; j++)
                if (!add(&out->of[t], path_id(l.s, l.n))) { tcounts_free(out); *nomem = true; return false; }
    }
    for (int t = 0; t < T_KINDS; t++)
        if (out->of[t].n > 1) qsort(out->of[t].v, out->of[t].n, sizeof *out->of[t].v, by_number);
    return true;
}

void tcounts_free(struct tcounts *c) {
    for (int t = 0; t < T_KINDS; t++) free(c->of[t].v);
    memset(c, 0, sizeof *c);
}

/* ---- a turn's files ---- */

/* What `a` has more of than `b`, each as often, added to `out`. */
static bool more_of(const struct tlines *a, const struct tlines *b, struct tlines *out) {
    for (size_t i = 0, j = 0; i < a->n; i++) {
        while (j < b->n && b->v[j] < a->v[i]) j++;
        if (j < b->n && b->v[j] == a->v[i]) { j++; continue; }
        if (!add(out, a->v[i])) return false;
    }
    return true;
}
/* What `b` has of `a`, each as often, taken out of `b`: how many. */
static size_t take(const struct tlines *a, struct tlines *b) {
    size_t left = 0;
    for (size_t i = 0, j = 0; j < b->n; j++) {
        while (i < a->n && a->v[i] < b->v[j]) i++;
        if (i < a->n && a->v[i] == b->v[j]) i++;
        else b->v[left++] = b->v[j];
    }
    const size_t k = b->n - left;
    b->n = left;
    return k;
}

bool tweaker_of(const struct tfile_counts *v, size_t n, struct tweaker *out) {
    struct tlines moved[T_KINDS] = { { NULL, 0 } };         /* of assertions and tests what the files gained; of the others what they lost */
    bool ok = true;
    memset(out, 0, n * sizeof *out);
    for (size_t i = 0; ok && i < n; i++)
        for (int t = 0; ok && t < T_KINDS; t++) {
            const bool gain = t <= T_TEST;
            ok = more_of(gain ? &v[i].is.of[t] : &v[i].was.of[t], gain ? &v[i].was.of[t] : &v[i].is.of[t], &moved[t]);
        }
    for (int t = 0; t < T_KINDS; t++)
        if (moved[t].n > 1) qsort(moved[t].v, moved[t].n, sizeof *moved[t].v, by_number);
    for (size_t i = 0; ok && i < n; i++) {
        for (int t = 0; ok && t < T_KINDS; t++) {
            const bool gain = t <= T_TEST;
            const struct tlines *a = gain ? &v[i].was.of[t] : &v[i].is.of[t], *b = gain ? &v[i].is.of[t] : &v[i].was.of[t];
            struct tlines own = { NULL, 0 };
            if (a->n <= b->n) continue;
            ok = more_of(a, b, &own);
            const size_t by = a->n - b->n, away = take(&own, &moved[t]), k = by > away ? by - away : 0;
            free(own.v);
            if (!v[i].ours) continue;                       /* it has had what it moved */
            if (gain) out[i].fewer[t] = k;
            else if (t == T_SKIP) out[i].skipped = k;
            else out[i].alone = k;
        }
    }
    for (int t = 0; t < T_KINDS; t++) free(moved[t].v);
    return ok;
}
