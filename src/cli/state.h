/*
 *  belay's state directory (NOTES/phase5-structure.md §2; decisions Q1, Q3,
 *  Q6, Q8): one directory per scope under the state root, holding one
 *  content store shared by its checkpoints, the checkpoints in order, and a
 *  lock. Only `belay prune` deletes from it (test/expect/state-retention.md).
 *
 *    <root>/scopes/<16 hex of sha256(scope)>/
 *        scope                   the scope's resolved path, and which release reads the state
 *                                (state-chunks FM-1, store-packs PK-11)
 *        store/                  content copies, shared (Q1): files, and
 *        store/pack/             packs of them (capture/pack.h; test/expect/store-packs.md)
 *        lock                    flock(2): one writer at a time
 *        checkpoints/<n>/manifest.ndjson
 *        checkpoints/<n>/meta.json   written last: a checkpoint exists once it does
 *        index/                  the newest manifest's index, named by its sha256: a cache
 *                                (capture/previous.h; capture-scale SC-M3, SC-M3a)
 *        tmp/                    rebuilt manifests while a command reads them (delta.h)
 *
 *  The root: $BELAY_STATE_DIR, else $XDG_STATE_HOME/belay, else
 *  $HOME/.local/state/belay. It must be owned by the user belay runs as and
 *  writable by no one else; everything under it is opened from directory
 *  descriptors without following symlinks, and files are created O_EXCL
 *  (review 2026-10-31, Phase 5, 1 and 2). A scope that is the root or
 *  inside it is refused (9).
 */
#ifndef BELAY_CLI_STATE_H
#define BELAY_CLI_STATE_H

#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

/* The scope as resolved once (§5.1.1): its path and its identity. */
struct scope {
    char path[PATH_MAX];
    uint64_t dev, ino;
    /* --docker (host-reader.md): the container as given, and its id; the
     * path is inside it. Paused required for export and verify (H-C4). */
    char docker[256];
    char docker_id[65];
    bool need_paused;
};

/* --docker: `path` resolved inside the container `name` (H-C3), every check
 * of host-reader.md made on the way; a warning (H-C9) on `warn`. */
int scope_resolve_docker(const char *name, const char *path, bool need_paused, struct scope *out, FILE *warn);
/* scope_resolve, or with `docker` not NULL scope_resolve_docker, the
 * container running or paused (the watch's: watch-system WS-1). */
int scope_resolve_in(const char *docker, const char *path, struct scope *out);

/* The state root to use instead of the environment's, when not NULL:
 * `belay verify` sets it to a directory it has just created, so no state a
 * policy prepared is ever read (structure §6, 4). */
extern const char *state_root_override;

/* True when the environment names no state root at all: no override, no
 * BELAY_STATE_DIR, no absolute XDG_STATE_HOME or HOME (state_open then fails,
 * "no state directory"). A BELAY_STATE_DIR that is set but not absolute is
 * named, wrongly: false. */
bool state_root_unnamed(void);

/* Test hook: called between realpath() and the open that checks it, so a
 * test can swap a component in the window. NULL in the binary. */
extern void (*scope_resolve_hook)(const char *resolved);
/* Test hook: called after the scope was resolved and just before the walk
 * opens it again. NULL in the binary. */
extern void (*state_capture_hook)(const char *scope);
/* Test hook: the most bytes of undo's copies in a scope (undo.md UN-K3). */
extern uint64_t state_keep_total;

/* Resolves `arg` once: realpath(), then the result opened
 * one component at a time from "/" with O_NOFOLLOW (O_PATH or O_SEARCH
 * where there is one: search permission is enough) -- a component swapped
 * for a symlink after realpath() is refused, never followed. 0; -1 with
 * belay_err: INVALID (missing, not a directory, unreadable, changed during
 * resolution), IO (anything else), RANGE (too long). */
int scope_resolve(const char *arg, struct scope *out);

struct state {
    char root[PATH_MAX];        /* the state root */
    char dir[PATH_MAX + 64];    /* the scope's directory */
    char store[PATH_MAX + 128];
    struct scope scope;
    uint64_t root_dev, root_ino;   /* the state root's identity: excluded from walks (Q6) */
    int dir_fd, cp_fd;          /* the scope's directory and checkpoints/; -1: none yet (log, no create) */
    int lock_fd;
    FILE *note;                 /* state_open's: where a capture says what it must (an object replaced) */
};

/* FM-1 (test/expect/state-chunks.md): the `scope` file of a state holding
 * chunk manifests, after the scope's path. Older binaries compare the whole
 * file with the path and refuse it; this one accepts it or the path alone.
 * PK-11 (store-packs.md): of one holding packs too, the second. */
#define STATE_CHUNKED_SINCE "0.1.0-alpha.12"
#define STATE_PACKED_SINCE "0.1.0-beta.1"
#define STATE_SCOPE_MARK " (belay state "            /* how each begins */
#define STATE_SCOPE_MARK_HEAD STATE_SCOPE_MARK "2, chunk manifests: this needs belay "
#define STATE_SCOPE_PACK_HEAD STATE_SCOPE_MARK "3, packed copies: this needs belay "
#define STATE_SCOPE_MARK_TAIL " or later)"
/* PK-11: the second marker, when the store has packs: before a checkpoint, or
 * the removal of a file, relies on one. Under the lock. 0, or -1 with belay_err. */
int state_mark_packed(const struct state *st);

/* Opens (creating when `create`) the state for a resolved scope, and takes
 * its lock when `create` -- before anything in the scope's directory is
 * written (review 2026-10-31, Phase 5, 3); when another belay holds it, one
 * line on `note` says belay is waiting. 0; -1 with belay_err: INVALID
 * (refused: the root is another user's or writable by others, the scope is
 * the root or inside it), CORRUPT (the directory is another scope's, a
 * symlink or not what belay wrote), IO. state_close always. */
int state_open(const struct scope *sc, bool create, struct state *st, FILE *note);

/* How long state_open waits for the lock, in milliseconds; -1 (the
 * default): until it is free. Past it, state_open fails with belay_err IO
 * and state_lock_timed_out set. Used by `belay watch`'s supervisor only,
 * which must never hang on a lock (watch-v1 TL-2). */
extern long state_lock_wait_ms;
extern bool state_lock_timed_out;
void state_close(struct state *st);

/* A checkpoint id from its decimal text: digits only, no leading zero, at
 * most STATE_ID_DIGITS of them. The id, or 0 when `s` is not one. */
#define STATE_ID_DIGITS 9
long state_id_parse(const char *s);

struct checkpoint {
    long id;
    char kind[8];               /* "check", "mark", "diff" */
    int64_t created_ns;
    uint64_t entries, raced, unstable, vanished, excluded;
    bool counts_unread;         /* checkpoint.v3: the two below were recorded (C3-8: an
                                   older checkpoint's were not, which is not 0) */
    uint64_t unreadable;        /* entries whose content or listing could not be read */
    uint64_t sealing;           /* directories nothing below which was looked at */
    bool provisional;
    bool full;                  /* every file read (no prefilter) */
    char full_reason[160];      /* why a mark read every file */
    uint64_t trusted, racy;
    bool walk_start_reference;  /* prefiltered against the previous walk's start, not its newest ctime */
    bool kept;                  /* never pruned (state-retention KP-1) */
    bool watch;                 /* written by a step of `belay watch` (state-retention-watch WR-14) */
    char shadow_lines[65];      /* the sha256 of its `shadow.lines` (system-interpreters.md SA-6,
                                   checkpoint-v3 C3-6b); "": it has none */
    char runtime[65];           /* the sha256 of its `runtime.ndjson` (runtime-v1.md,
                                   checkpoint-v3 C3-6); "": it has none */
    bool has_since_full;        /* meta.json says since_full (older ones don't) */
    long since_full;            /* marks since the last full one: pruning can't reset it */
    /* A chunked checkpoint's (state-chunks.md CH-6): the manifest's sha256
     * and size, equal to its root's, and the sha256 of its manifest.root. */
    bool chunked;
    char manifest_sha256[65], root_sha256[65];
    uint64_t manifest_size;
};

/* Checkpoint `id`'s meta.json in its directory `dfd` (`shown` names it) into
 * *c: 1; 0 when it has none; -1 with belay_err (CORRUPT: not what belay
 * wrote). */
int state_meta_at(int dfd, const char *shown, long id, struct checkpoint *c);

/* Test hook: captures write whole files and deltas, as releases before chunk
 * manifests did (a legacy state for CH-12's tests). False in the binary. */
extern bool state_legacy_write;
/* Test hook: every copy a file of its own, as releases before packs made them. */
extern bool state_no_packs;

/* How a checkpoint's prefilter was referenced: "none" (every file read),
 * "walk_start" or "newest_ctime" (the previous walk's start was not known:
 * belay's state is on another filesystem than the scope). */
const char *state_reference(const struct checkpoint *c);

/* Checkpoint `id`'s manifest -- its root record, else its whole file, else
 * its delta -- opened from the directory fds without following a link or
 * waiting on a FIFO: 0 when it is a regular file; -1 with belay_err
 * (CORRUPT) otherwise. Before its path is handed on. */
int state_check_manifest(const struct state *st, long id);

/* The checkpoints that exist (meta.json written), ascending by id; *n of
 * them in a malloc'd array the caller frees. A directory without meta.json
 * is a capture that never finished and is skipped; a meta.json that is not
 * a regular file, is too large, or does not parse is CORRUPT -- never
 * skipped in silence, never waited on. 0, or -1. */
int state_list(const struct state *st, struct checkpoint **out, size_t *n);

/* 1 when checkpoint `id` exists (its meta.json is written), 0 when not, -1
 * with belay_err. */
int state_checkpoint_exists(const struct state *st, long id);
/* The same, with what its meta.json says into *c. */
int state_checkpoint(const struct state *st, long id, struct checkpoint *c);

/* Test hook: called between prune's unlocked pass and the locked one. NULL
 * in the binary. */
extern void (*prune_between_passes)(void);
/* Test hook: called between the removal of a watch day's ledger file and of
 * its receipt file (state-retention-watch WR-7). NULL in the binary. */
extern void (*prune_between_days)(void);
/* Test hook: called after each step of a prune's removals, in PR-8''s order
 * (state-retention.md): "rewrites", "checkpoints", "fsync", "store",
 * "object" after each object removed, "objects", "watch". NULL in the binary. */
extern void (*prune_step)(const char *step);
/* Test hook: the clock each pass of a prune reads for `--keep-days`, in
 * nanoseconds since the epoch, so a test can step it back between the passes.
 * NULL in the binary (CLOCK_REALTIME). */
extern int64_t (*prune_clock)(void);

/* undo.md UN-K3a: makes room in keep/ when it is over 7/8 full, under the
 * lock, once a watch's checkpoint is written. Nothing is said of a failure:
 * it costs copies, never the step (UN-K5). */
void state_keep_room(const struct state *st);

/* Makes checkpoint `id` kept, for good (KP-3). 0, or -1 with belay_err. */
int state_keep(const struct state *st, long id);

/* `s` as one JSON member into buf: "key":"..." when it is UTF-8, else
 * "key_b64":"..." in base64, as the manifest does for paths. 0, or -1 when
 * it does not fit. */
int state_json_member(char *buf, size_t cap, const char *key, const char *s);

/* `data` as `name` in the directory `dfd`, whole or not at all. 0, or -1 with
 * belay_err; `shown` names it in the error. */
int state_write_whole(int dfd, const char *name, const char *data, size_t len, const char *shown);

/* Checkpoint `id`'s per-line digest file for shadow and gshadow (SA-6), for
 * a diff: 1 with its path in buf when the checkpoint has one and the file
 * hashes to what its meta.json records; 0 when it has none; -1 with
 * belay_err (CORRUPT: recorded and not there, not a regular file, or other
 * bytes -- never compared, never skipped in silence). */
int state_shadow_lines(const struct state *st, long id, char *buf, size_t cap);
/* Its runtime record (runtime-v1.md), likewise. */
int state_runtime(const struct state *st, long id, char *buf, size_t cap);

/* How a capture runs. */
struct capture_req {
    const char *kind;           /* "check", "mark", "diff" */
    bool prefilter;             /* mark and diff: against the latest checkpoint */
    bool force_full;            /* --full */
    long full_every;            /* a full mark every N marks (Q8); 0: never */
    uint64_t hash_max_bytes;    /* 0: the default; raised with a protect spec (protect-spec PS-C3) */
    bool keep;                  /* mark --keep (KP-1) */
    bool watch;                 /* a step of `belay watch`: the checkpoint is the watch's (WR-14) */
    bool system;                /* --system: the scope is a machine's `/`, read by its roots
                                   (watch-system.md WS-6 to WS-9), resolved at every capture */
    bool no_index;              /* no capture follows this one in this state (verify's own):
                                   the index of its manifest is not written */
    long looked;                /* the steps since the latest checkpoint that found nothing changed
                                   and wrote none: each counts as a mark for full_every (QS-2) */
};

/*
 *  Whether the scope is as checkpoint `id`, made at `created_ns`, recorded
 *  it (quiet-step.md). 1: it is. 0: a capture must tell -- something is not,
 *  or a look is not made: `id` is not the newest checkpoint, its index is
 *  not there, the excludes are not its, or every file is due to be read
 *  after `req`'s full_every. Writes nothing; belay_err is not set.
 */
int state_look(struct state *st, const struct capture_req *req, long id, int64_t created_ns);
/* Test hook: true, and no step looks: each captures (QS-5). */
extern bool state_no_look;
/* Test switch, false in the binary: every file is opened by a capture (edit-step.md ES-4 off). */
extern bool state_no_stand;
/* Test hook: the file system a look and a capture go through; NULL: the platform's. */
struct fsops;
extern const struct fsops *state_fsops;

/* The state root's path relative to the scope, when its resolved path is
 * inside the scope's (both are resolved); NULL otherwise. The walk counts
 * the state directory once, there: met again through a bind mount, it is a
 * mount root like any other (review of #33, S1). */
const char *state_rel(const struct state *st);

/* Captures the scope into a new checkpoint. 0 with *out; -1 with belay_err. */
int state_capture(struct state *st, const struct capture_req *req, struct checkpoint *out);

/*
 *  User excludes (decision 2026-11-01, 3; manifest v2's `excluded`, reason
 *  `user`): paths relative to the scope that captures do not walk, kept in
 *  the scope's directory as `excludes`, one a line. Each is a blind spot,
 *  named in every manifest's header and every receipt. Protected paths
 *  (M2) will never be excludable.
 */
#define STATE_EXCLUDES_MAX 31          /* BELAY_EXCLUDED_MAX, less the state directory */
struct excludes {
    char path[STATE_EXCLUDES_MAX][PATH_MAX];
    size_t n;
};

/* Whether `p` can be an exclude: relative, canonical (no "", ".", ".."
 * component, no leading or trailing '/'), no newline, under PATH_MAX. */
bool state_exclude_valid(const char *p);

/* The scope's excludes (none when there is no file). 0, or -1 with belay_err
 * (CORRUPT: not a file belay wrote, or a line that is not an exclude). */
int state_excludes_read(const struct state *st, struct excludes *x);

/* Replaces them, under the lock (state_open with create). 0, or -1. */
int state_excludes_write(const struct state *st, const struct excludes *x);

#endif
