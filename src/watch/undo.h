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
    const char *cmd;                    /* the command as an agent's user types it; NULL: `belay undo`, in a terminal */
};

/* Does it, or with `preview` says what it would do. Its words into `out`. The exit status of UN-17. */
int undo_run(const struct undo_req *q, struct wsb *out);

/* Whether an undo runs now, by its lock in the record's directory: an open call of one that does not is of one cut
 * short (UN-16). True when that cannot be told. */
bool undo_running(int dfd);

/* UN-15: what a session's agent is to know of undos since it was last asked, malloc'd; NULL: nothing. From the
 * record's directory, and then no longer there. */
char *undo_told(int dfd, const char *session);

/* UN-K7: belay's own copies of what git has, kept from now on or no more. */
int undo_git_proof(const struct undo_req *q, bool on, struct wsb *out);
/* "188 MB". */
void undo_size(uint64_t bytes, char out[24]);

int cmd_undo(int argc, char **argv, FILE *out, FILE *err);

#endif
