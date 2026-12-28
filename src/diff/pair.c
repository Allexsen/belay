#include "pair.h"

#include "belay/error.h"

#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

struct side {
    struct belay_manifest_reader *r;
    const struct belay_entry *e;    /* the entry read and not yet given: the reader's */
    enum { UNREAD, HELD, BEFORE_DIR, ENDED } at;
    const char *dir;                /* BEFORE_DIR: everything it gives next is below this prefix */
    size_t dir_len;
};

struct pair_state {
    struct side s[2];
    bool shared;                /* inside a directory both have */
    char last[4096];            /* the path given last, to re-assert order */
    size_t last_len;
    bool have_last;
};

bool pair_share = true;

static int path_cmp(const char *a, size_t al, const char *b, size_t bl) {
    const size_t n = al < bl ? al : bl;
    const int r = memcmp(a, b, n);
    if (r != 0) return r;
    return (al > bl) - (al < bl);
}

struct pair_state *pair_new(struct belay_manifest_reader *before,
                            struct belay_manifest_reader *after) {
    struct pair_state *p = calloc(1, sizeof *p);
    if (p == NULL) return NULL;
    p->s[0].r = before;
    p->s[1].r = after;
    return p;
}

void pair_free(struct pair_state *p) { free(p); }

static int read_entry(struct side *s) {
    const int got = belay_manifest_next_ref(s->r, &s->e);
    s->at = got == 1 ? HELD : ENDED;
    return got == -1 ? -1 : 0;
}

/* Where an UNREAD side is: before a directory's record, or its next entry. */
static int look(struct side *s) {
    if (s->at != UNREAD) return 0;
    const int got = pair_share ? belay_manifest_at(s->r, &s->dir, &s->dir_len) : 0;
    if (got == 1) s->at = BEFORE_DIR;
    return got == 0 ? read_entry(s) : got == -1 ? -1 : 0;
}

/* Each path once: the merge of two strictly increasing sequences is one too.
 * Re-asserted, since every pairing rests on it. */
static int give(struct pair_state *p, const struct belay_entry *b, const struct belay_entry *a,
                const struct belay_entry **before, const struct belay_entry **after) {
    const struct belay_entry *e = b != NULL ? b : a;
    if (p->have_last && path_cmp(p->last, p->last_len, e->path, e->path_len) >= 0) {
        belay_err_set(BELAY_ERR_CORRUPT, 0, "diff: paths out of order");
        return -1;
    }
    memcpy(p->last, e->path, e->path_len);
    p->last_len = e->path_len;
    p->have_last = true;
    *before = b;
    *after = a;
    return 1;
}

int pair_next(struct pair_state *p, const struct belay_entry **before,
              const struct belay_entry **after) {
    struct side *const b = &p->s[0], *const a = &p->s[1];
    for (;;) {
        if (p->shared) {
            const struct belay_entry *e;
            const int got = belay_manifest_next_shared(b->r, a->r, &e);
            if (got == -1) return -1;
            if (got == 1) return give(p, e, e, before, after);
            p->shared = false;
        }
        if (look(b) == -1 || look(a) == -1) return -1;
        if (b->at == BEFORE_DIR && a->at == BEFORE_DIR) {
            const int got = belay_manifest_shared(b->r, a->r);
            if (got == -1) return -1;
            if (got == 1) {
                p->shared = true;
                b->at = a->at = UNREAD;
                continue;
            }
            /* The same directory, changed below: into both. Else the first in order. */
            const int c = path_cmp(b->dir, b->dir_len, a->dir, a->dir_len);
            if ((c <= 0 && read_entry(b) == -1) || (c >= 0 && read_entry(a) == -1)) return -1;
            continue;
        }
        if (b->at == ENDED && a->at == ENDED) return 0;
        /* One side before a directory: it lacks an entry of the other that
         * sorts before everything below it; else it is read on. */
        for (int i = 0; i < 2; i++) {
            struct side *const d = &p->s[i], *const o = &p->s[1 - i];
            if (d->at != BEFORE_DIR) continue;
            if (o->at == HELD && path_cmp(o->e->path, o->e->path_len, d->dir, d->dir_len) < 0) {
                o->at = UNREAD;
                return i == 0 ? give(p, NULL, o->e, before, after) : give(p, o->e, NULL, before, after);
            }
            if (read_entry(d) == -1) return -1;
        }
        int c = 0;
        if (b->at == HELD && a->at == HELD) c = path_cmp(b->e->path, b->e->path_len, a->e->path, a->e->path_len);
        else c = b->at == HELD ? -1 : 1;
        if (b->at != HELD && a->at != HELD) return 0;
        if (c <= 0) b->at = UNREAD;
        if (c >= 0) a->at = UNREAD;
        return give(p, c <= 0 ? b->e : NULL, c >= 0 ? a->e : NULL, before, after);
    }
}
