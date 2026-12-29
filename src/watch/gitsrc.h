/*
 *  Whether git has a content (test/expect/undo.md UN-K6, watch-show.md SH-4a):
 *  git's name for it, from keep/git or worked out from belay's copy, looked
 *  for in the repositories above a path. Undo asks it, and what is lost.
 */
#ifndef BELAY_WATCH_GITSRC_H
#define BELAY_WATCH_GITSRC_H

#include <limits.h>
#include <stdbool.h>
#include <stdint.h>

#include "capture/gitobj.h"
#include "cli/state.h"

/* keep/git, and the repositories looked into last: paths come in order, so most are in one of these. */
struct gitsrc {
    struct gitmap map;
    struct { char dir[PATH_MAX]; struct gitobj *obj; } repo[2];
    int next;
};

int  gitsrc_open(const struct state *st, struct gitsrc *g);     /* 0, or -1 with belay_err (memory) */
void gitsrc_close(struct gitsrc *g);
/* What keep/git says of the content with this sha256; NULL: nothing. */
const struct gitrec *gitsrc_find(const struct gitsrc *g, const char *hex);
/* The repository in the directory `dir`, kept open; NULL: none there. */
struct gitobj *gitsrc_repo(struct gitsrc *g, const char *dir);
/* UN-K6b: whether a repository above `path` (relative to the scope) has the object, the nearest first: its directory into
 * `dir`. */
bool gitsrc_above(const struct state *st, struct gitsrc *g, const char *path, const uint8_t oid[GIT_OID_LEN], char dir[PATH_MAX * 2]);

#endif
