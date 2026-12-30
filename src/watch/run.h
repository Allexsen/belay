/*
 *  One event of `belay watch`: a list of operations run by one worker,
 *  under one supervisor, one hold of the scope's lock and one deadline
 *  (test/expect/watch-v1.md TM; NOTES/watch-structure.md sections 3 to 5).
 *  The commands of watch_cmd.c and the Claude Code adapter both come here.
 */
#ifndef BELAY_WATCH_RUN_H
#define BELAY_WATCH_RUN_H

#include "watch/access.h"
#include "watch/lines.h"
#include "watch/watch.h"

enum wop_kind {
    WOP_STEP,           /* capture, diff against the cursor, record; arg: a call id for how 1 and 2 */
    WOP_CLOSE,          /* calls that will never finish; arg: their ids, separated by a space */
    WOP_CLOSE_SESSION,  /* every open call of the session */
    WOP_CLOSE_AGENT,    /* the session's open calls of one agent; arg: the agent, "" the main thread */
    WOP_CLOSE_GONE,     /* the session's open calls of every subagent not running (TM-5); arg: the running ones' ids,
                           separated by a space */
    WOP_CLOSE_TURN,     /* the session's open calls of the main thread begun in a turn other than the event's (TM-5) */
    WOP_TURN_ADD,       /* the event's turn is the span's too (SM-10); arg: the marker's name */
    WOP_MARK,           /* a named marker; arg: its name */
    WOP_FORGET,         /* the session is over: its markers and counters go */
    WOP_ACCESS,         /* what a call read (watch-access AC-3, AC-13), wreq's `access`; arg: the call, or NULL */
    WOP_SUMMARY,        /* the steps since a marker; arg: its name */
    WOP_START,          /* a system watch starts: refused when one is running (watch-system WS-2) */
    WOP_RECEIPT,        /* after a step: a system watch's receipt; how 1: and the watch ends (`stop`) */
};

enum { WSTEP_PLAIN, WSTEP_BEGIN, WSTEP_FINISH };

struct wop { enum wop_kind op; const char *arg; int how; };

#define WATCH_OPS_MAX 8
#define WATCH_DEADLINE_S 45     /* TM-1 */
#define WATCH_SECOND_S   10     /* TM-2: 55 s, counted from the deadline */
#define WATCH_BACKOFF    3      /* TM-3 */
#define WATCH_BACKOFF_S  600

struct wreq {
    const char *scope;          /* as given; resolved by the worker */
    const char *session;
    const char *agent;          /* of a call begun by this event; "" the main thread */
    const char *prompt;         /* the event's turn (Claude Code's `prompt_id`); NULL or "": not known */
    struct wop ops[WATCH_OPS_MAX];
    size_t n_ops;
    bool first_ok;              /* a first step is expected: the session is starting (TL-1) */
    bool fresh;                 /* an agent's session starts, new or resumed: tried whatever the back-off (TM-3) */
    long deadline_s;            /* 0: none (watch-system WS-3: start, receipt, stop) */
    struct wwords words;
    bool system;                /* the scope is a machine's `/` (watch-system.md) */
    const char *docker;         /* with system: the container whose `/` it is (WS-1); NULL: the host */
    FILE *progress;             /* with no deadline: a line every watch_progress_ms (WS-3); NULL: none */
    bool all;                   /* a system receipt's: every record and root named (WS-10) */
    char *over;                 /* LN-17: where a session's first step's words on files past the hash limit go,
                                   "" when it has none; NULL: they are a line of their own after the step's */
    size_t over_cap;
    const struct waccess *access;   /* WOP_ACCESS's; NULL: none */
    bool undoing;               /* an undo's own event: another undo's call still open is one cut short (undo UN-16) */
    const char *undo, *receipt; /* the lines are watch-show.md's, with what the user types for the two ("/belay:undo"); both
                                   NULL: every line (lines.h) */
    bool creds;                 /* keep `watch/creds`, the project's credentials files, as the newest checkpoint has them: a call's marks are set on them, and
                                   their values are looked for in a URL */
};

/* Runs the event. Its lines, each ending in '\n', are appended to `out`:
 * always at least the line that says why nothing could be recorded. 0 when
 * the record was kept; 3 when the directory is refused; 4 otherwise. */
int watch_run(const struct wreq *q, struct wsb *out);

/* `belay watch summary`: the steps since the session's marker `name`, read
 * without the lock; nothing is written. 0, or -1 with belay_err. */
int watch_summary(const struct wreq *q, const char *name, struct wsb *out);

/* LN-10a: a project step's section as `watch receipt --all` prints it, rendered
 * again from the step's diff with nothing under .git/ folded. 0 (*text
 * malloc'd); 1 when the step's diff or a checkpoint is no longer kept; -1
 * with belay_err. */
struct state;
int watch_section_all(struct state *st, const struct wstep *s, char **text, size_t *len);

/* LN-15: whether a regular file's two entries of one step prove it was
 * touched within it, its content as before: content, type, mode, owner,
 * links, inode flags and attributes as before, each side with a ctime
 * recorded, and the ctime moved or the inode another on the same device. */
struct belay_entry;
bool watch_touched(const struct belay_entry *before, const struct belay_entry *after);

/* Whether a resolved directory is too wide to watch (TL-14): "/", $HOME,
 * or one $HOME is inside. */
bool watch_too_wide(const char *resolved);

/* Test hooks, NULL in the binary: called in the worker when it reaches a
 * stage ("waiting for the lock", "capturing", "matching", "rendering",
 * "committing" before it asks, "writing the record" after the answer), so a test can
 * stall or kill it there. */
extern void (*watch_stage_hook)(const char *stage);
/* Test hooks: the clock a step reads (NULL: the system's), and the second
 * limit in milliseconds past the deadline. */
extern int64_t (*watch_clock)(void);
extern long watch_second_ms;
extern long watch_git_ms;       /* TM-1a */
extern long watch_deadline_s;        /* what the hook and undo ask for */
/* Test hook: the supervisor never answers a request to commit, so the
 * deadline kills a worker that is waiting for the answer. */
extern bool watch_withhold_go;
extern void (*watch_back_read)(void);   /* before an earlier step's diff is read for LN-12's K */
/* Test hook: the progress line's period in milliseconds (WS-3: 10 s). */
extern long watch_progress_ms;

#endif
