/*
 *  Whose a file is: made by a call of the session, or the user's
 *  (test/expect/watch-show.md SH-2a). From the diffs of the steps on record,
 *  the newest first, read only as far as the answer needs.
 */
#ifndef BELAY_WATCH_WHOSE_H
#define BELAY_WATCH_WHOSE_H

#include "cli/state.h"

struct whose;

/* A step on record that changed something: its two checkpoints, and whether a call of the session's was open in it. */
struct whose_step { long from, to; bool own; };

/* Those since the session began, oldest first, malloc'd. 0, or -1 with belay_err. */
typedef int (*whose_steps)(void *ctx, struct whose_step **steps, size_t *n);

/* `after`: the manifest of the checkpoint the step made. `load` is asked once, at the first question. NULL on memory, with
 * belay_err. */
struct whose *whose_open(const struct state *st, const char *after, whose_steps load, void *ctx);
void whose_close(struct whose *w);

/* 1: the user's; 0: a call of the session's made it; -1 with belay_err. A lost_users. */
int whose_user(void *w, const char *path);

#endif
