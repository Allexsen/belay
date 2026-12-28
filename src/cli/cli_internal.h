/*
 *  What cli.c shares with the M2 commands in verify.c: the one-line usage
 *  and failure conventions (cli.h's exit codes) and the scope opened as
 *  every command opens it.
 */
#ifndef BELAY_CLI_INTERNAL_H
#define BELAY_CLI_INTERNAL_H

#include <stdbool.h>
#include <stdio.h>

#include "state.h"
#include "receipt.h"

#include "belay/manifest.h"

int  cli_usage(FILE *err, const char *why);     /* one line; EXIT_USAGE */
int  cli_failed(FILE *err);                     /* belay_err as one line; EXIT_REFUSED for INVALID, else EXIT_FAILED */
void cli_err_line(FILE *err);                   /* belay_err as one line */
/* 0, or an exit code; docker NULL: the host; need_paused: H-C4's export and verify */
int  cli_open_scope(const char *scope, const char *docker, bool need_paused, bool create, struct state *st, FILE *err);

/* --system (watch-system.md WS-1): it takes the place of --scope, and the
 * scope is `/`. `system_root` is the undocumented --system-root DIR, which
 * points the system scope at a directory instead: for tests, which must
 * never capture the machine they run on. With `docker` the scope is the
 * container's `/`. Sets *scope; 0, or an exit code with one line on `err`
 * (--scope given too; --system-root with --docker). */
int  cli_system_scope(bool system, const char *system_root, const char **scope, const char *docker, FILE *err);
/* manifest-v5 V5-R4: 0, or EXIT_REFUSED with its line when the scope's
 * latest checkpoint -- or checkpoint `id`, when not 0 -- has a manifest
 * with roots: `what` is not designed for a system watch. */
int  cli_refuse_system(const struct state *st, long id, const char *what, FILE *err);
/* watch-system WS-1: `--scope /` without --system is refused for a command
 * that captures (check, mark, diff): 0, or EXIT_REFUSED with its line.
 * `resolved` is the scope as resolved; `docker` not NULL: a container's. */
int  cli_refuse_root(const char *resolved, bool system, const char *docker, FILE *err);
#define CLI_NOT_FOR_SYSTEM "belay: refused: %s is not designed for a system watch\n"
/* watch-system WS-0: one line, the same text everywhere */
#define CLI_SYSTEM_EXPERIMENTAL "experimental: the system watch is new, slow on large machines, and its output may change"

/* The receipt's mode lookup: a forward-only cursor on each manifest, as
 * records arrive in path order; its classifier (git on the scope as it is
 * now); and every path either side of a diff did not walk, once. */
struct cli_cursor { struct belay_manifest_reader *r; };
struct cli_modes { struct cli_cursor side[2]; };
/* The manifest's entry of a path, of paths asked for in order: valid until the
 * cursor is asked again; NULL when it has none, or cannot be read. */
const struct belay_entry *cli_entry_of(struct cli_cursor *c, const char *path, size_t len);
int  cli_mode_of(void *ctx, int side, const char *path, size_t len, struct receipt_meta *m);
/* The receipt's owners by dpkg's lists of each side (SD-3), and what it asks
 * the after manifest about timers and lingering (SY-3a, SY-4). */
struct cli_owners { const char *manifest[2]; const char *store; };
int  cli_owner_of(void *ctx, int side, const char *const *paths, const size_t *lens, size_t n, char **owner);
struct cli_system { const char *manifest; const char *store; };
int  cli_system_of(void *ctx, struct receipt_system *q);
int  cli_classify(void *ctx, const char *const *paths, const size_t *lens, const bool *dir, size_t n, unsigned char *out);
void cli_not_compared(FILE *out, const struct belay_manifest_header *hb, const struct belay_manifest_header *ha,
                      const char *prefix);

int  cmd_baseline(int argc, char **argv, FILE *out, FILE *err);
int  cmd_watch(int argc, char **argv, FILE *out, FILE *err);
int  cmd_hook(int argc, char **argv, FILE *out, FILE *err);

/* The Claude Code adapter (hook_claude.c). What it reads of a hook's input:
 * the top level of one JSON object, however deep its values are. `calls`:
 * the ids of tool_calls, separated by a space, malloc'd or NULL. */
struct hook_claude_in {
    char session[97], call[97], agent[97], source[32], command[64], args[128], tool[64], cwd[PATH_MAX];
    char prompt[97];            /* `prompt_id`: the turn ("" none) */
    char task[97];              /* `tool_input.task_id` ("" none) */
    char file[PATH_MAX];        /* `tool_input.file_path`, or its `path` ("" none) */
    bool failed;                /* `hook_event_name` is PostToolUseFailure */
    char url[2048];             /* `tool_input.url` ("" none, or longer) */
    bool background;            /* `tool_input.run_in_background` */
    bool notification;          /* the prompt is a background task's, not the user's */
    bool undo, receipt;         /* the prompt is that command of belay's */
    char turn[97], target[97], project[PATH_MAX], text[PATH_MAX + 200];     /* Codex's `turn_id`, `tool_input.target`, `workspace_cwd`,
                                   and the prompt's first bytes */
    bool review;                /* Codex's `review_only` */
    char *calls;
    bool have_tasks;            /* `background_tasks` was there, an array */
    bool workflow;              /* and one of them is a workflow, whose agents it does not list */
    char *tasks;                /* their ids, separated by a space; the caller frees it */
};
int hook_claude_parse(const char *buf, size_t len, struct hook_claude_in *out);    /* 0, or -1 when it is not such an object */
int hook_claude(const char *event, const char *scope, FILE *in, FILE *out);
int hook_codex(const char *event, const char *scope, FILE *in, FILE *out);       /* the same for Codex (codex-hook.md) */
extern bool hook_claude_prunes;      /* test hook: false, and a Stop starts no detached prune */         /* always 0 */
int  cmd_verify(int argc, char **argv, FILE *out, FILE *err);
int  cmd_prune(int argc, char **argv, FILE *out, FILE *err);
int  cmd_manifest(int argc, char **argv, FILE *out, FILE *err);

#endif
