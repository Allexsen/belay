/*
 *  What lost.c, commits.c and keys.c share of one step (watch-show.md SH-2 to SH-6): the checkpoints, the repositories in them, and
 *  git, asked. For no other file.
 */
#ifndef BELAY_WATCH_LOST_INT_H
#define BELAY_WATCH_LOST_INT_H

#include <limits.h>

#include "belay/manifest.h"
#include "cli/cli_internal.h"
#include "cli/delta.h"
#include "cli/gitclass.h"
#include "watch/contents.h"
#include "watch/gitsrc.h"
#include "watch/lost.h"

struct wname { const char *p; uint32_t n; uint8_t len, oid[32]; };
struct widx {
    bool asked, read;                   /* read: it was there, and could be */
    char root[PATH_MAX];                /* the directory its paths are relative to; no slash at the end */
    struct wname *v;
    size_t n, cap;
    char *bytes;                        /* the names, one after another */
    size_t len, room;
    bool bad;
};

/* A repository of the before checkpoint: where its paths begin, "" the directory's top, and its index. */
enum repo_fate { REPO_UNASKED, REPO_THERE, REPO_GONE, REPO_REPLACED, REPO_MOVED };
struct wrepo { char *root; bool module, whole; char sha[65]; uint64_t size; enum repo_fate fate; bool history; };

enum { NOT_ASKED, NO, YES };

/* An entry of the step's log that is not git bringing what a commit has: a commit of the agent's. */
struct own { char from[65], to[65]; bool merge; };

struct wlost {
    const struct state *st;
    long then_id;
    int64_t then_ns;
    bool asked, on;                     /* whether the checkpoint of `then` is there */
    struct cli_cursor then;
    struct manifest_file mf;
    const char *before, *after;
    int64_t before_ns;
    lost_users users;
    void *users_ctx;
    struct gitsrc git;
    bool git_open;
    struct wrepo *repo;                 /* those of the before checkpoint, the deepest first */
    size_t n_repo;
    bool have_repo;
    struct widx was;                    /* the index of before the step, above the path asked last */
    struct asker { char dir[PATH_MAX]; struct git_ask *git; int wide; } ask[2];         /* git itself, in the repositories asked last */
    int ask_next;
    struct contents in_after, in_then;  /* once asked for */
    struct finder at_after;
    char home[PATH_MAX], home_of[PATH_MAX * 2];         /* the `.git` of the directory asked last; "" none */
    bool home_asked;
    char moved_in[PATH_MAX], index_in[PATH_MAX];        /* of which `.git` the next (SH-6) and `indexed` (SH-3) are */
    int moved, indexed;                 /* git brought a commit's files, or the stash's */
    bool stash;                         /* the stash's log changed */
    struct own *own;                    /* the step's other entries */
    size_t n_own;
    char **tree;                        /* the worktrees the step made or removed: their directories, sorted */
    size_t n_tree;
    bool have_tree;
    char **ref;                         /* the paths the step changed that say where commits are (SH-5a) */
    size_t n_ref;
};

/* 0, or -1 with belay_err. */
int  lost_repos(struct wlost *l);
/* SH-5: what became of the repository whose `.git` is `root`'s. Asked once for each. */
void lost_fate_of(struct wlost *l, struct wrepo *q);
/* Whether what was there when the user last spoke can be read. */
bool lost_then_on(struct wlost *l);
/* The entry of one path, from a manifest read to it. */
bool lost_entry_at(const char *manifest, const char *path, struct belay_entry *out);
/* belay's copy of a small file as a checkpoint has it: malloc'd, a NUL after it; NULL with *len 0 when there is none. */
char *lost_text_at(struct wlost *l, const char *manifest, const char *path, size_t *len);
/* The nearest repository above the path now: its directory, the path in it, and the commit `HEAD` was at before the step, "" when
 * there was none; of one whose top is above the directory watched, `HEAD`. false: no repository. */
bool lost_repo_of(struct wlost *l, const char *path, char dir[PATH_MAX * 2], const char **rel, char commit[65]);
void lost_in_repo(const char *root, const char *rel, char out[PATH_MAX * 2]);
/* The one kept open for the repository in `dir`; NULL on memory. */
struct asker *lost_asker(struct wlost *l, const char *dir);
/* Whether its names are of sha256. */
bool lost_names_wide(struct asker *a);

/* The names git may have the entry's content under: as it is, its line ends as LF, and as Git LFS points to it. */
struct names { size_t n; bool own; uint8_t oid[3][32]; };
void lost_names_of(struct wlost *l, const struct belay_entry *e, bool wide, struct names *w, bool *copy);

#endif
