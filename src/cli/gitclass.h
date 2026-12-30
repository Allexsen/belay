/*
 *  What git says of a scope's paths, for the human receipt only (2026-11-04):
 *  each one tracked (in the index, or in HEAD), ignored (git check-ignore) or
 *  untracked -- as the repository is now, not as it was when a checkpoint
 *  was captured. NDJSON and policy output never use it.
 *
 *  An agent waits for this after every edit, so git is started only for what
 *  its index does not answer. belay finds the repository and looks the names
 *  up in the index itself: no repository above, or every name in the index,
 *  and no program runs. For the names that are not there it runs `git ls-tree
 *  HEAD` on them (gone from the index, still in the last commit) and `git
 *  check-ignore --stdin`. Where git may see the repository another way (a
 *  work tree elsewhere, an index that is split or sparse, another user's
 *  repository) git is asked for everything: `rev-parse`, `ls-files`,
 *  `ls-tree -r HEAD`. The answers are the same either way.
 *
 *  git runs with optional locks off, no fsmonitor and none of the caller's
 *  GIT_DIR-like variables: nothing it runs writes to the repository. No git
 *  when it is needed, no repository, or any failure: -1, and the receipt
 *  keeps path order.
 */
#ifndef BELAY_CLI_GITCLASS_H
#define BELAY_CLI_GITCLASS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum { GC_UNTRACKED = 0, GC_TRACKED = 1, GC_IGNORED = 2 };

/* n paths relative to `scope` (bytes, lens[i] long; dir[i] when the entry
 * is a directory on either side): out[i] set to a GC_ value. 0; -1 when git
 * cannot say (out untouched). Never sets belay_err. */
int gitclass(const char *scope, const char *const *paths, const size_t *lens, const bool *dir, size_t n,
             unsigned char *out);

/* From here on a git that says nothing for `ms`, or that does not end so long after its last word, is killed, and none is started any
 * more (test/expect/watch-v1.md TM-1a): no answer. 0: each is waited for. */
void gitclass_limit(long ms);

/* For tests: how often git was started; and with true, git is asked for everything. */
extern unsigned gitclass_runs;
extern bool gitclass_all_asked;

/*
 *  Objects out of a repository, for undo (test/expect/undo.md UN-K6b):
 *  `git cat-file --batch` in the one whose `.git` is in `dir`, asked for the n
 *  names `oids` in order. What comes is handed on: begin with the object's
 *  size, data, end; an object git does not have, or one that is no file,
 *  brings none of them. git may not fetch what is missing. 0 when git ran to
 *  its end; -1 otherwise, with what came before handed on.
 */
struct git_blobs {
    void *ctx;
    void (*begin)(void *ctx, size_t i, uint64_t size);
    void (*data)(void *ctx, size_t i, const void *p, size_t n);
    void (*end)(void *ctx, size_t i);
};
int git_blobs(const char *dir, const char (*oids)[41], size_t n, const struct git_blobs *to);

/*
 *  What one git command prints, run in `dir` with `args` (NULL-ended, the
 *  command first) and `in` for its input: malloc'd, *n bytes and a NUL after
 *  them. NULL when it cannot be run or fails. For commands that read only,
 *  and start nothing a repository's config names: plumbing.
 */
char *git_says(const char *dir, const char *const *args, const char *in, size_t in_n, size_t *n);

/*
 *  One question at a time (test/expect/watch-show.md SH-4a): `git cat-file
 *  --batch-check` in the directory `dir`, started by the first question and
 *  kept open. A name is what git takes for one: an object's, `:PATH` (the
 *  index), `HEAD:PATH`, `COMMIT:PATH`, PATH from the repository's top. The
 *  caller ignores SIGPIPE: git ends at what a partial clone lacks.
 */
/* git's exit status, or -1, with `in` as its input: by a pipe, so that it is never in a file. What it prints is malloc'd into *out, a NUL
 * after it; NULL when that is nothing. */
#define GIT_TOLD_MAX 4096u
int git_told(const char *dir, const char *const *args, const char *in, size_t n, char **out);
struct git_ask;
struct git_ask *git_ask_open(const char *dir);                                  /* NULL: no memory */
int  git_ask(struct git_ask *g, const char *name, char oid[65]);     /* 1 with the object's name, 0 not there, -1 no answer */
void git_ask_close(struct git_ask *g);

#endif
