#define _GNU_SOURCE
#include "watch/bigadd.h"

#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "cli/receipt.h"
#include "watch/watch.h"

static int grow(void **p, size_t *cap, size_t need, size_t size) {
    if (need <= *cap) return 0;
    size_t c = *cap ? *cap * 2 : 16;
    while (c < need) c *= 2;
    void *q = realloc(*p, c * size);
    if (q == NULL) return -1;
    *p = q;
    *cap = c;
    return 0;
}

/* Candidates that can no longer hold more than half: the step's additions
 * only grow. What is left nests, so it is at most a path's depth. */
static void prune(struct wbig *b) {
    size_t k = 0;
    for (size_t i = 0; i < b->n_cand; i++) {
        if (b->cand[i].n * 2 > b->added) b->cand[k++] = b->cand[i];
        else free(b->cand[i].p);
    }
    b->n_cand = k;
}

/* The deepest open directory is complete: what is below it goes to its
 * parent, and it is a candidate when it holds the limit and more than
 * half of what was added so far. */
static int close_top(struct wbig *b) {
    const struct wbig_lv l = b->lv[--b->n_lv];
    if (b->n_lv > 0) {
        b->lv[b->n_lv - 1].n += l.n;
        b->lv[b->n_lv - 1].marked |= l.marked;
    }
    if (l.n >= WATCH_BIG_ADD && l.n * 2 > b->added) {
        char *p = malloc(l.len);
        if (p == NULL || grow((void **)&b->cand, &b->cap_cand, b->n_cand + 1, sizeof *b->cand) == -1) {
            free(p);
            return -1;
        }
        memcpy(p, b->dir, l.len);
        b->cand[b->n_cand++] = (struct wbig_cand){ p, l.len, l.n, l.marked };
    }
    prune(b);
    return 0;
}

int wbig_record(struct wbig *b, const char *path, size_t len, bool added, bool marked) {
    /* the open directories this record is not below close, deepest first */
    while (b->n_lv > 0) {
        const size_t l = b->lv[b->n_lv - 1].len;
        if (len > l && path[l] == '/' && memcmp(path, b->dir, l) == 0) break;
        if (close_top(b) == -1) return -1;
    }
    /* the rest of its parents open; records come in bytewise path order, so
     * everything below a directory comes together */
    for (size_t i = b->n_lv > 0 ? b->lv[b->n_lv - 1].len + 1 : 0; i < len; i++) {
        if (path[i] != '/') continue;
        if (grow((void **)&b->lv, &b->cap_lv, b->n_lv + 1, sizeof *b->lv) == -1) return -1;
        b->lv[b->n_lv++] = (struct wbig_lv){ i, 0, false };
    }
    if (grow((void **)&b->dir, &b->cap, len, 1) == -1) return -1;
    memcpy(b->dir, path, len);
    if (added) {
        b->added++;
        if (b->n_lv > 0) b->lv[b->n_lv - 1].n++;
    }
    if (marked && b->n_lv > 0) b->lv[b->n_lv - 1].marked = true;
    return 0;
}

/* A component `.git`, in any case. */
static bool has_git(const char *p, size_t n) {
    for (size_t i = 0, s = 0; i <= n; i++) {
        if (i < n && p[i] != '/') continue;
        if (i - s == 4 && strncasecmp(p + s, ".git", 4) == 0) return true;
        s = i + 1;
    }
    return false;
}

/* `n` bytes as one word for a shell: as they are when every byte is plain,
 * else in single quotes, a quote written '\''. */
static void quoted(struct wsb *t, const char *s, size_t n) {
    static const char PLAIN[] = "_@%+=:,./-";
    bool plain = true;
    for (size_t i = 0; i < n && plain; i++) {
        const char c = s[i];
        plain = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || (c != '\0' && strchr(PLAIN, c) != NULL);
    }
    if (plain) {
        wsb_f(t, "%.*s", (int)n, s);
        return;
    }
    wsb_f(t, "'");
    for (size_t i = 0, k; i < n; i += k + 1) {
        const char *q = memchr(s + i, '\'', n - i);
        k = q != NULL ? (size_t)(q - (s + i)) : n - i;
        wsb_f(t, "%.*s%s", (int)k, s + i, q != NULL ? "'\\''" : "");
    }
    wsb_f(t, "'");
}

/* Whether LN-7's escaping leaves the bytes as they are. */
static int as_is(const char *s, size_t n) {
    char *e = receipt_escaped(s, n);
    if (e == NULL) return -1;
    const int same = strlen(e) == n && memcmp(e, s, n) == 0;
    free(e);
    return same;
}

int wbig_end(struct wbig *b, const char *scope, const struct dtlist *const lists[2], char **out) {
    *out = NULL;
    while (b->n_lv > 0)
        if (close_top(b) == -1) return -1;
    prune(b);
    const struct wbig_cand *d = NULL;
    for (size_t i = 0; i < b->n_cand; i++)              /* they nest: the deepest is the longest */
        if (d == NULL || b->cand[i].len > d->len) d = &b->cand[i];
    if (d == NULL || d->marked || has_git(d->p, d->len)) return 0;
    if (flag_covers(lists[0], d->p, d->len) || (lists[1] != NULL && flag_covers(lists[1], d->p, d->len))) return 0;  /* CV-3 */
    char *shown = flag_shown(d->p, d->len);
    const int a = as_is(d->p, d->len), c = a == 1 ? as_is(scope, strlen(scope)) : a;
    if (shown == NULL || a == -1 || c == -1) {
        free(shown);
        return -1;
    }
    struct wsb t = { 0 };
    wsb_f(&t, "%s: %llu added", shown, (unsigned long long)d->n);
    free(shown);
    if (a == 1 && c == 1) {
        wsb_f(&t, "; to stop recording it: belay exclude --scope ");
        quoted(&t, scope, strlen(scope));
        wsb_f(&t, " --add ");
        quoted(&t, d->p, d->len);
    }
    if (t.bad) {
        free(t.p);
        return -1;
    }
    *out = t.p;
    return 0;
}

void wbig_free(struct wbig *b) {
    free(b->dir);
    free(b->lv);
    for (size_t i = 0; i < b->n_cand; i++) free(b->cand[i].p);
    free(b->cand);
    memset(b, 0, sizeof *b);
}
