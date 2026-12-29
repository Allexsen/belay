#define _GNU_SOURCE
#include "watch/whose.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "belay/error.h"
#include "belay/manifest.h"
#include "cli/cli_internal.h"
#include "cli/delta.h"
#include "cli/receipt.h"
#include "util/jsonr.h"
#include "watch/contents.h"
#include "watch/flag.h"

/* A step made the path, or changed it with no call of the session's open. `older`: the path's next one. */
#define NONE UINT32_MAX
struct event { uint32_t step, older; bool own; };
struct place { uint64_t id; uint32_t newest, oldest; };             /* id 0: free */

struct whose {
    const struct state *st;
    const char *after;
    whose_steps load;
    void *ctx;
    struct whose_step *step;            /* once asked for */
    size_t n_step, left;                /* left: those not read yet, from the oldest */
    bool loaded;
    struct event *event;
    size_t n_event, cap_event;
    struct place *place;                /* open addressing */
    size_t n_place, slots;
    struct manifest_file mf[2];         /* one step's two checkpoints */
    uint32_t of;                        /* that step; NONE */
    struct contents from;               /* the files of the first, */
    struct finder made, now;            /* those of the second, and of `after` */
};

static int nomem(void) {
    belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
    return -1;
}

struct whose *whose_open(const struct state *st, const char *after, whose_steps load, void *ctx) {
    struct whose *w = calloc(1, sizeof *w);
    if (w == NULL) { nomem(); return NULL; }
    w->st = st;
    w->after = after;
    w->load = load;
    w->ctx = ctx;
    w->of = NONE;
    w->from.paths = true;
    return w;
}

static void step_close(struct whose *w) {
    contents_free(&w->from);
    finder_free(&w->made);
    for (int i = 0; i < 2; i++) manifest_release(&w->mf[i]);
    w->of = NONE;
}

/* The two checkpoints of the step; false when one is no longer kept. */
static bool step_open(struct whose *w, uint32_t step) {
    const long id[2] = { w->step[step].from, w->step[step].to };
    if (w->of == step) return true;
    step_close(w);
    for (int i = 0; i < 2; i++)
        if (state_check_manifest(w->st, id[i]) != 0 || manifest_acquire(w->st, id[i], &w->mf[i]) != 0) { belay_err_clear(); step_close(w); return false; }
    w->of = step;
    return true;
}

void whose_close(struct whose *w) {
    if (w == NULL) return;
    free(w->step);
    free(w->event);
    free(w->place);
    step_close(w);
    finder_free(&w->now);
    free(w);
}

static struct place *place_of(struct whose *w, uint64_t id) {
    size_t i = (size_t)(id * 0x9E3779B97F4A7C15ull) & (w->slots - 1);
    while (w->place[i].id != 0 && w->place[i].id != id) i = (i + 1) & (w->slots - 1);
    return &w->place[i];
}

/* An event older than all there are. */
static int put(struct whose *w, uint64_t id, bool own, uint32_t step) {
    if ((w->n_place + 1) * 2 > w->slots) {
        struct place *old = w->place;
        const size_t had = w->slots;
        struct place *v = calloc(had ? had * 2 : 256, sizeof *v);
        if (v == NULL) return nomem();
        w->place = v;
        w->slots = had ? had * 2 : 256;
        for (size_t i = 0; i < had; i++)
            if (old[i].id != 0) *place_of(w, old[i].id) = old[i];
        free(old);
    }
    if (w->n_event == w->cap_event) {
        const size_t c = w->cap_event ? w->cap_event * 2 : 256;
        struct event *q = c < NONE ? realloc(w->event, c * sizeof *q) : NULL;
        if (q == NULL) return nomem();
        w->event = q;
        w->cap_event = c;
    }
    const uint32_t at = (uint32_t)w->n_event++;
    w->event[at] = (struct event){ .step = step, .older = NONE, .own = own };
    struct place *k = place_of(w, id);
    if (k->id == 0) { *k = (struct place){ id, at, at }; w->n_place++; }
    else { w->event[k->oldest].older = at; k->oldest = at; }
    return 0;
}

/* The path's newest event of a step before `step`; NONE. */
static uint32_t event_before(struct whose *w, uint64_t id, uint32_t step) {
    const struct place *k = w->slots > 0 ? place_of(w, id) : NULL;
    uint32_t at = k != NULL && k->id != 0 ? k->newest : NONE;
    while (at != NONE && w->event[at].step >= step) at = w->event[at].older;
    return at;
}

/* One step's diff: what it added is its maker's, and what it changed with none of the session's calls open, the user's. */
static int read_step(struct whose *w, size_t at) {
    static char path[4096];
    const struct whose_step *s = &w->step[at];
    char d[PATH_MAX + 200], *line = NULL;
    size_t cap = 0, len;
    ssize_t got;
    int rc = 0;
    snprintf(d, sizeof d, "%s/checkpoints/%ld/diff-from-%ld.ndjson", w->st->dir, s->to, s->from);
    FILE *in = fopen(d, "r");
    if (in == NULL) { w->left = 0; return 0; }          /* pruned: nothing older is known */
    while (rc == 0 && (got = getline(&line, &cap, in)) > 0) {
        struct jval v;
        if (jsonr_parse(line, (size_t)got, &v) == -1) { belay_err_clear(); continue; }
        const char *outcome = v.t == J_OBJ ? jstr(&v, "outcome") : "";
        const bool added = strcmp(outcome, "added") == 0;
        if (outcome[0] != '\0' && (added || (!s->own && strcmp(outcome, "metadata_only") != 0)) &&
            receipt_record_path(&v, path, sizeof path, &len) == 0)
            rc = put(w, path_id(path, len), s->own, (uint32_t)at);
        jsonr_free(&v);
    }
    free(line);
    fclose(in);
    return rc;
}

static int ask(struct whose *w, const char *path, uint32_t step, int depth);

/* A file that a call of the session's made in the step: whether it is one that was there, moved or copied, whose own path is
 * there no more, and that one the user's. */
static int was_users(struct whose *w, const char *path, uint32_t step, int depth) {
    const struct belay_entry *e;
    const struct content *at;
    size_t n, m = 0;
    if (depth == 0 || !step_open(w, step)) return 0;
    const int made = finder_at(&w->made, w->mf[1].path, path, &e);
    if (made != 1 || !content_whole(e)) return made == -1 ? -1 : 0;
    if (contents_find(&w->from, w->mf[0].path, e->sha256_hex, &at, &n) == -1) return -1;
    char *was[8];
    int rc = 0;
    for (size_t i = 0; i < n && m < sizeof was / sizeof was[0] && rc == 0; i++) {
        const int there = finder_at(&w->now, w->after, at[i].path, &e);
        if (there == -1) rc = -1;
        else if (there == 0 && (was[m++] = strdup(at[i].path)) == NULL) { m--; rc = nomem(); }
    }
    for (size_t i = 0; i < m && rc == 0; i++) rc = ask(w, was[i], step, depth - 1);     /* another step may be open after it */
    for (size_t i = 0; i < m; i++) free(was[i]);
    return rc;
}

/* Of the steps before `step`. */
static int ask(struct whose *w, const char *path, uint32_t step, int depth) {
    const uint64_t id = path_id(path, strlen(path));
    uint32_t at;
    while ((at = event_before(w, id, step)) == NONE && w->left > 0)
        if (read_step(w, --w->left) == -1) return -1;
    if (at == NONE || !w->event[at].own) return 1;      /* there when the session began, or as far as is known */
    return was_users(w, path, w->event[at].step, depth);
}

int whose_user(void *ctx, const char *path) {
    struct whose *w = ctx;
    if (!w->loaded) {
        w->loaded = true;
        if (w->load(w->ctx, &w->step, &w->n_step) == -1) return -1;
        w->left = w->n_step;
    }
    return ask(w, path, (uint32_t)w->n_step, 8);
}
