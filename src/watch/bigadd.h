/*
 *  A large addition under one directory (test/expect/watch-v1.md LN-16):
 *  the deepest directory a step added most of its entries below, and the
 *  exclude that would stop recording it. Pure: the diff's path records in,
 *  the line's words out. It excludes nothing.
 */
#ifndef BELAY_WATCH_BIGADD_H
#define BELAY_WATCH_BIGADD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "watch/flag.h"

#define WATCH_BIG_ADD 10000u    /* entries added below one directory in one step (LN-16) */

struct wbig {
    char *dir;                  /* the open directories: the last record's parent */
    size_t cap;
    struct wbig_lv { size_t len; uint64_t n; bool marked; } *lv;    /* each a prefix of `dir`, shallowest first */
    size_t n_lv, cap_lv;
    struct wbig_cand { char *p; size_t len; uint64_t n; bool marked; } *cand;   /* past the limit, more than half so far */
    size_t n_cand, cap_cand;
    uint64_t added;             /* the step's added records */
    bool bad;                   /* memory ran out: nothing is said */
};

/* One path record of the diff, in its order (bytewise by path). `marked`:
 * the step flagged or noted it. 0, or -1 (memory). */
int  wbig_record(struct wbig *b, const char *path, size_t len, bool added, bool marked);

/* After the last record: *out the words after the line's ` · ` (malloc'd),
 * or NULL when nothing is said. `scope` as the step was given it; `lists`
 * the don't-touch lists in force (CV-3), NULL each when none. 0, or -1. */
int  wbig_end(struct wbig *b, const char *scope, const struct dtlist *const lists[2], char **out);
void wbig_free(struct wbig *b);

#endif
