/*
 *  What a step took that git does not have, and what git did by itself
 *  (test/expect/watch-show.md SH-2 to SH-6). It reads the checkpoint of when
 *  the user last spoke, the step's two, belay's copies and git's files; it
 *  words the flag and decides nothing else of the line.
 */
#ifndef BELAY_WATCH_LOST_H
#define BELAY_WATCH_LOST_H

#include "cli/state.h"
#include "watch/watch.h"

struct belay_entry;
struct wlost;

/* SH-2: whether what is at the path is the user's: not made by a call of the session whose step it is. 1, 0, or -1 with
 * belay_err. */
typedef int (*lost_users)(void *ctx, const char *path);

/* `then`: the checkpoint of when the user last spoke, `then_ns` its time; 0, or one no longer kept: nothing is lost.
 * `before`, `after`: the step's, the paths of their manifests; `before_ns`: the time of the first. NULL on memory, with
 * belay_err. */
struct wlost *lost_open(const struct state *st, long then, int64_t then_ns, const char *before, int64_t before_ns, const char *after,
                        lost_users users, void *users_ctx);
void lost_close(struct wlost *l);

/* A change of the step, in the diff's path order: 1 with *f (its text malloc'd) when it is one of SH-2 to SH-3a, or SH-5,
 * else 0; -1 with belay_err. `word`: LN-3's; `before`, `after`: its entries, NULL for none. */
int lost_record(struct wlost *l, const char *path, size_t n, const char *word, const struct belay_entry *before,
                const struct belay_entry *after, struct wflag *f);

/* Which of FK-0c's words an item has: 3 * (removed, emptied, changed back, lost data) + (not in git; and no copy; no copy), below
 * LOST_WORDS; -1 for SH-5's and SH-5a's, and for another kind's. */
int lost_words(const struct wflag *f);
/* SH-11: whether an undo brings it back: with a copy, or commits git has still. */
bool lost_undoable(const struct wflag *f);
/* Whether it is SH-5's: the repository itself. */
bool lost_repo(const struct wflag *f);

/* SH-5: whether the path is under a `.git` that the step removed or replaced. */
bool lost_with_repo(struct wlost *l, const char *path);

/* SH-6: whether git itself wrote the change; `as_it_was`: of a file that ends as it began. */
bool lost_git_wrote(struct wlost *l, const char *path, bool as_it_was, const struct belay_entry *before, const struct belay_entry *after);

/* SH-4: whether what is at the path is made again. */
bool made_again(const char *path, size_t n);
/* And by a directory it is below alone. */
bool made_dir(const char *path, size_t n);

#endif
