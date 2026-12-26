/*
 *  The marks of one call (watch-access AC-2, AC-2a, AC-4): inotify marks on
 *  the credentials files, held by a process of their own from the call's
 *  PreToolUse to its end. No root, and nothing in the command's own process.
 *
 *  It talks through files in `watch/calls/`, a directory it has a mark on
 *  too, so that what it hears is in the order it happened: `w-KEY` says it is
 *  there, `s-KEY` asks it to end, `r-KEY` is its answer; an `own-PID-N` is
 *  there while a belay process reads files the marks are on.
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

/* Around belay's own reading (AC-2): said to the calls of every project whose
 * files it may be, each reading under a name of its own. */
struct own_read {
    int scopes;
    char name[40];
};
/* `scopes`: the path from the open directory `dfd` to the state's `scopes/`.
 * `path`: the project read, resolved; its files are also those of a project
 * inside it or around it. NULL: files of the home directory, every project's. */
void readwatch_own_begin(struct own_read *o, int dfd, const char *scopes, const char *path);
void readwatch_own_end(struct own_read *o);
/* Test hook: how long a reading goes on before its process is looked for. */
extern int readwatch_own_ms;

#endif
