/*
 *  What the agents' adapters show of the steps (test/expect/watch-show.md
 *  SH-9 to SH-12, SH-16): what is red, in words, and at a turn's end the
 *  files it changed. lines.c words every line there is; this, what a person
 *  is told unasked. Pure, but for turn_files.
 */
#ifndef BELAY_WATCH_SHOW_H
#define BELAY_WATCH_SHOW_H

#include "cli/state.h"
#include "watch/watch.h"

/* SH-9 to SH-11: a step at a call. `undo`: what the user types for one ("/belay:undo"). At a Stop (SH-12 has what is flagged)
 * only what could not be kept. */
void show_step(struct wsb *out, const struct wstep *s, const char *undo, bool stop);

/* SH-12's files. */
struct wturn {
    size_t changed, made, gone;
    char *name[3];                      /* the first three in path order, shown */
    char what[3];                       /* c, n or d */
    size_t n_names;
    char *weaker, *fewer;               /* SH-12a's words, red and not; NULL: none */
};

/* Takes out of the steps' flags what is at the last of them as it was in the checkpoint `then`, of when the user last spoke
 * (SH-12): nothing when either is no longer kept. 0, or -1 with belay_err (memory). */
int  turn_drop(const struct state *st, struct wstep *steps, size_t n, long then);

/* `start`: the session's start checkpoint (SH-12a). The files the turn's own steps changed (SM-10; every step of the session's when its turns are not known), from the
 * steps' diffs; of one in several of them, whether it is again as it was in `then`. 0, or -1 with belay_err (memory). */
int  turn_files(const struct state *st, const struct wstep *steps, size_t n, const char *session, const char *turns, long start, long then, struct wturn *t);
void turn_free(struct wturn *t);

/* SH-12: the troubles that last, what was flagged, the files. `only`: of that session's steps alone; NULL: of all. */
void show_turn(struct wsb *out, const struct wstep *steps, size_t n, const char *only, const char *const *standing,
               const struct wturn *t, const char *undo, const char *receipt);

#endif
