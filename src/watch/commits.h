/*
 *  Commits that nothing has any more: a branch deleted or reset, a stash
 *  dropped, a push that replaced what the server had, when the work in them
 *  is nowhere now (test/expect/watch-show.md SH-5a). Asked of git once a
 *  step's records are read, and only when one of them says where a commit is.
 */
#ifndef BELAY_WATCH_COMMITS_H
#define BELAY_WATCH_COMMITS_H

#include "watch/lost.h"

/* A path of the step's diff: kept when it is a branch's, `packed-refs` or the stash's log. 0, or -1 with belay_err. */
int commits_saw(struct wlost *l, const char *path);

/* One found: takes f->text over and gives 0, or -1 (memory). */
typedef int (*commits_add)(void *ctx, struct wflag *f);
/* The step's, each into `add`. 0, or -1 with belay_err. */
int commits_lost(struct wlost *l, commits_add add, void *ctx);

#endif
