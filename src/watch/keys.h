/*
 *  A key that lands in a file that is no place for it
 *  (test/expect/watch-keys.md). It reads the credentials files' values and
 *  the files a step changed; what leaves is a name, a shape and a path.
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
/* After the last: each item of KF-7 to `add`, which takes its text over. 0, or -1 with belay_err. */
typedef int (*keys_add)(void *ctx, struct wflag *f);
int  keys_find(struct keys *k, keys_add add, void *ctx);
void keys_close(struct keys *k);

/* KF-7: what an item says is there, without the `a ` before a shape; false when it is none. */
bool keys_what(const struct wflag *f, char *out, size_t cap);
/* KF-8: whether the file, as the checkpoint has it at `path`, has that still. */
bool keys_there(const struct state *st, int wdfd, const char *path, const struct belay_entry *e, const struct wflag *f);

#endif
