/*
 *  belay undo (test/expect/undo.md): a turn's changes put back.
 *    undo.c        which steps, what each path was and is, what is done with it, the words
 *    undo_apply.c  the writes in the project
 *    gitindex.c    whether two git indexes say the same
 */
#ifndef BELAY_WATCH_UNDO_H
#define BELAY_WATCH_UNDO_H

#include <stdbool.h>
#include <stdio.h>

#include "watch/watch.h"

#define UNDO_CALL "belay-undo-"         /* UN-4: the call an undo is recorded as */
#define UNDO_SESSION "belay-undo"        /* its steps', when none is named */

struct undo_req {
    const char *scope;
    const char *session;                /* NULL: any (UN-2) */
    long step;                          /* 0: a whole turn */
    bool redo, all, preview;
    bool agent;                         /* asked in Claude Code: the main thread's calls are over (UN-5) */
    const char *again;                  /* how to take it back, as the user types it */
};

/* Does it, or with `preview` says what it would do. Its words into `out`;
 * into `told`, when not NULL, what the agent is to know (UN-15), empty when
 * nothing was put back. The exit status of UN-17. */
int undo_run(const struct undo_req *q, struct wsb *out, struct wsb *told);

int cmd_undo(int argc, char **argv, FILE *out, FILE *err);

#endif
