/*
 *  The marks of one call (watch-access AC-2, AC-2a, AC-4): inotify marks on
 *  the credentials files, held by a process of their own from the call's
 *  PreToolUse to its end. No root, and nothing in the command's own process.
 *
 *  It talks through files in `watch/calls/`, a directory it has a mark on
 *  too, so that what it hears is in the order it happened: `w-KEY` says it is
 *  there, `s-KEY` asks it to end, `r-KEY` is its answer; `own` is there while
 *  belay itself reads the project's files.
 */
#ifndef BELAY_WATCH_READWATCH_H
#define BELAY_WATCH_READWATCH_H

#include <stdbool.h>

#include "watch/access.h"

/* Whether marks can be set on this system. */
bool readwatch_here(void);

/* Sets the marks for a call, and returns once they are set. `wdfd`: `watch/`,
 * open; `scope`: the project, resolved. 0; -1 when they are not. */
int readwatch_start(int wdfd, const char *scope, const char *session, const char *agent, const char *call);

/* Ends a call's marks: what was read is added to *a, and a->lost set when the
 * answer does not come. true when the call had any. */
bool readwatch_stop(int wdfd, const char *call, struct waccess *a);

/* The same for every call of the session (agent NULL), or of one agent of it. */
void readwatch_stop_all(int wdfd, const char *session, const char *agent, struct waccess *a);

/* Around belay's own reading, in the worker that holds the lock. */
void readwatch_own(int wdfd, bool begins);

#endif
