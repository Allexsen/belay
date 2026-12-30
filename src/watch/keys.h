/*
 *  A key that lands in a file that is no place for it, or that a commit
 *  takes into git (test/expect/watch-keys.md). It reads the credentials
 *  files' values, the files a step changed and those of its commits; what
 *  leaves is a name, a shape and a path.
 */
#ifndef BELAY_WATCH_KEYS_H
#define BELAY_WATCH_KEYS_H

#include <stdbool.h>
#include <stddef.h>

#include "watch/watch.h"

struct belay_entry;
struct state;
struct wlost;
struct keys;

/* ---- texts alone ---- */

/* KF-3: whether the name of a value says that it is a key. */
bool key_named(const char *name, size_t n);
/* KF-5: whether the text only stands for one. */
bool key_dummy(const char *p, size_t n);
/* KF-4, KF-5: the texts in the bytes that have a shape of the table, in their order: how many, `max` at most. */
struct key_shape { const char *name; size_t at, n; };
size_t key_shapes(const char *p, size_t n, struct key_shape *out, size_t max);

/* ---- a step's files ---- */

/* `l`: the step's, for what git and the user had; `wdfd`: the record's directory. NULL on memory. */
struct keys *keys_open(struct wlost *l, int wdfd);
/* A change of the step, in the diff's path order, with its entries, NULL for none. 0, or -1 on memory. */
int  keys_saw(struct keys *k, const char *path, size_t n, const struct belay_entry *before, const struct belay_entry *after);
/* After the last: each item of KF-7 and KF-13 to `add`, which takes its text over. 0, or -1 with belay_err. */
typedef int (*keys_add)(void *ctx, struct wflag *f);
int  keys_find(struct keys *k, keys_add add, void *ctx);
void keys_close(struct keys *k);

/* SH-10's words of an item, up to its path; false when it is none. */
bool keys_words(const struct wflag *f, char *out, size_t cap);
/* KF-13: whether it is of a commit, and whether it says all that `g` says, one of a file or, when `f` is the `later`, of a commit. */
bool keys_commit(const struct wflag *f);
bool keys_covers(const struct wflag *f, const struct wflag *g, bool later);
/* KF-14: whether git has it still; its text then says whether it is pushed. */
bool keys_commit_now(const struct state *st, struct wflag *f);
/* KF-8: whether the file, as the checkpoint has it at `path`, has that still. */
bool keys_there(const struct state *st, int wdfd, const char *path, const struct belay_entry *e, const struct wflag *f);

#endif
