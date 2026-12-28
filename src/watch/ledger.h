/*
 *  The watch record (test/expect/state-retention-watch.md WR-1, WR-2;
 *  NOTES/watch-structure.md section 4): `watch/` in the scope's state
 *  directory, holding per UTC day a ledger file (one JSON line per attempt,
 *  step, close, marker or kill) and a receipt file (each step's full
 *  section), and the don't-touch list in force as a file named by its
 *  sha256. The format is belay's own: nothing outside belay reads it.
 *
 *  Every line carries the running state, so the newest line that parses
 *  says where the record stands. A writer holds the scope's lock; readers
 *  take none and ignore a torn last line. It does not know what a flag is.
 */
#ifndef BELAY_WATCH_LEDGER_H
#define BELAY_WATCH_LEDGER_H

#include <limits.h>

#include "cli/state.h"
#include "util/jsonr.h"
#include "watch/watch.h"

#define LEDGER_VERSION 1
#define W_OPEN_MAX 48
#define W_MARK_MAX 32
#define W_KILL_MAX 16
#define W_TOLD_MAX 32
#define W_LATE_MAX 16
#define W_SESS_MAX 16
#define W_LATE_SHOWN 3          /* WS-3c: the receipt names three, then counts */

/* prompt: the turn the call began in, as the agent's hook names it (Claude Code's `prompt_id`; a subagent's calls
 * carry the turn that started it); "": not known (SM-10, TM-5) */
struct wcall { char id[WATCH_ID_MAX + 1], session[WATCH_ID_MAX + 1], agent[WATCH_ID_MAX + 1], prompt[WATCH_ID_MAX + 1]; int64_t ns; };
/* ns: when the marker was set; seen_ns: when its session last fired (TM-4); prompts: the turns since it, their ids
 * separated by a space ("": not known), whose calls are the span's own (SM-10) */
#define W_MARK_PROMPTS 1024
struct wmark { char session[WATCH_ID_MAX + 1], name[WATCH_ID_MAX + 1], day[11]; long off; int64_t ns, seen_ns;
               char prompts[W_MARK_PROMPTS]; };
struct wkill { char session[WATCH_ID_MAX + 1]; long n; };
/* A session's start (LN-12, LN-13): the checkpoint its first step wrote, where
 * that step's line begins, how many of its steps changed something, and when
 * it last fired (the least recently seen gives way when the table is full) */
struct wsess { char session[WATCH_ID_MAX + 1], day[11]; long start, off, n; int64_t start_ns, seen_ns; };

struct wstate {
    long cursor;                        /* WR-2: the checkpoint the next step diffs against; 0: none */
    long looked;                        /* the steps since it was made that found nothing changed (QS-1) */
    int64_t cursor_ns;                  /* when it was made: an id is used again once its checkpoint is gone */
    char list[65];                      /* the don't-touch list in force, by sha256; "": none */
    char list_trouble[200];             /* TL-9 or TL-10 while it lasts; "": none */
    struct wcall open[W_OPEN_MAX];
    size_t n_open;
    struct wmark marks[W_MARK_MAX];
    size_t n_marks;
    struct wkill kills[W_KILL_MAX];     /* steps killed at the deadline in a row, by session (TM-3) */
    size_t n_kills;
    char told[W_TOLD_MAX][WATCH_ID_MAX + 1];    /* sessions told what is not read (CV-2) */
    size_t n_told;
    struct wsess sess[W_SESS_MAX];
    size_t n_sess;
    /* A system watch's own (watch-system.md WS-2, WS-3a to WS-3c), written
     * only when one of them is not zero: */
    int64_t sys_started_ns;             /* `watch start`: when; 0: not started, or stopped */
    long sys_start;                     /* its checkpoint, the receipt's first side */
    int64_t walk_ns;                    /* a walk under the lock began then; 0: none */
    char walk_reason[64];               /* why the capture is a walk */
    long pending;                       /* a walk that ended after its step's limit: its checkpoint, not yet reported; 0: none */
    int64_t pending_ns;                 /* that checkpoint's created_ns */
    int64_t pending_walk_ns;            /* when its walk began */
    long late[W_LATE_MAX];              /* the seconds of the walks reported one step late (WS-3c), the first W_LATE_MAX */
    size_t n_late;                      /* how many, all of them */
};

struct ledger {
    int dfd;                    /* watch/; -1: there is none */
    bool write;
    char day[11];               /* the newest ledger file's day; "": no ledger file */
    struct wstate st;
    bool unreadable;            /* ledger files, and no line of any parses (TL-12) */
    bool unfinished;            /* the newest line is an attempt: a step that did not finish (TL-8) */
    char unfinished_of[WATCH_ID_MAX + 1];       /* and that step's session */
    bool unconfirmed;           /* a line was written, its sync failed, and it could not be taken back: it stands (TL-6) */
    char dir[PATH_MAX + 80];    /* for messages */
};

/* Whether `s` can be an id or a marker's name: 1 to WATCH_ID_MAX bytes,
 * printable ASCII, no space, quote or backslash. */
bool ledger_id_valid(const char *s);
/* A name for a file about an id, which may hold what a file's name may not. */
uint64_t ledger_id_hash(const char *id);

/* Opens the record. `write` (the caller holds the lock): `watch/` is made,
 * and the newest ledger file is cut back to its last line that parses.
 * 0; -1 with belay_err. With no record, 0 and dfd -1 (read) or an empty one. */
int  ledger_open(const struct state *st, bool write, struct ledger *l);
void ledger_close(struct ledger *l);

/* The day a line written at `ns` goes to: today, or the newest file's day
 * when the clock is behind it. */
void ledger_day(const struct ledger *l, int64_t ns, char day[11]);

/* Appends one line with the state as it is now, and syncs it; an `attempt`,
 * which says only that a step began, is synced with the line after it that is
 * (quiet-step.md QS-10). `body`: the
 * line's own members, each followed by a comma ("\"name\":\"x\","), or "".
 * *off: where the next line will start in that day's file. 0, or -1. */
int ledger_append(struct ledger *l, const char *type, const char *session, int64_t ns, const char *body, long *off);

/* A step's line, synced unless the step is quiet: from a checkpoint to
 * itself, and nothing to say (QS-10). Flags that do not fit a line are
 * counted into the step's cut_flag and cut_note (LN-8), which this changes. */
int ledger_append_step(struct ledger *l, struct wstep *s);

/* A step's section of the receipt, appended to its day's file and synced
 * before its line is written; fills the step's sec_ fields. 0, or -1. */
int ledger_section_write(struct ledger *l, struct wstep *s, const char *text, size_t len);

/* The section a step line names: malloc'd, *len bytes; NULL when it is
 * missing or does not hash to what the line says (TL-13). */
char *ledger_section_read(const struct ledger *l, const struct wstep *s, size_t *len);

/* The list in force, kept as watch/list-<sha256>. */
int   ledger_list_write(struct ledger *l, const char *bytes, size_t len, char hex[65]);
char *ledger_list_read(const struct ledger *l, const char *hex, size_t *len);

/* The days that have a ledger file, ascending; *n of them, malloc'd. 0, or -1. */
int ledger_days(const struct ledger *l, char (**days)[11], size_t *n);

/* Every line that parses of `day`'s ledger file from offset `from`, in
 * order: fn(ctx, line, type) -- 0 to go on, anything else stops and is
 * returned. 0 at the end; -1 with belay_err when the file cannot be read. */
typedef int (*ledger_line_fn)(void *ctx, const struct jval *line, const char *type);
int ledger_read(const struct ledger *l, const char *day, long from, ledger_line_fn fn, void *ctx);

/* A line's running state into *s; false when it has none that belay wrote. */
bool ledger_state(const struct jval *line, struct wstate *s);

/* A step line into *s (wstep_free it). 0, or -1 when it is not one. */
int ledger_step(const struct jval *line, struct wstep *s);

/* Test hook: called after a step's section is synced and before its line is
 * written. NULL in the binary. */
extern void (*ledger_before_line)(void);
/* Test hook: the Nth line from now fails as a full disk would (1: the next), and it is 0 again. 0 in the binary. */
extern long ledger_fail_at;
/* Test hook: the Nth line synced from now is written, and its sync then fails (EIO); it is 0 again. 0 in the binary. */
extern long ledger_fail_sync_at;
/* Test hook: a new day's file is written and renamed into place, and the sync of its directory then fails. */
extern bool ledger_fail_dirsync;

#endif
