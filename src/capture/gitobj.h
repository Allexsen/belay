/*
 *  What git has already (test/expect/undo.md UN-K6): whether an object is in
 *  a repository, and keep/git, which remembers git's name for a content.
 *  It reads git's files and runs no git; nothing is written in a repository.
 *  That an object is listed is all it says: its bytes are checked by their
 *  sha256 when they are wanted.
 */
#ifndef BELAY_CAPTURE_GITOBJ_H
#define BELAY_CAPTURE_GITOBJ_H

#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define GIT_OID_LEN 20

struct gitobj;

/* The repository whose `.git` is in `dir`, relative to dfd ("." for its own):
 * a directory, or the file of a worktree or a submodule, followed. NULL when
 * there is none, or none whose objects can be read. */
struct gitobj *gitobj_open(int dfd, const char *dir);
/* The nearest one at the absolute path `dir` or above it. */
struct gitobj *gitobj_above(const char *dir);
/* Where the nearest `.git` at the absolute path `dir` or above it keeps a branch and its log: resolved, a worktree's
 * its own. */
bool gitobj_dir_above(const char *dir, char out[PATH_MAX]);
/* The directory of the worktree whose own is the absolute `home`, a `.git/worktrees/NAME`. */
bool gitobj_worktree(const char *home, char out[PATH_MAX * 2]);
bool gitobj_has(struct gitobj *g, const uint8_t oid[GIT_OID_LEN]);
/* Whether all its objects are its own: false when some may be in another repository, or g is NULL. */
bool gitobj_alone(struct gitobj *g);
/* Whether what gitobj_has does not find is not there: they are all its own, by names of sha1. */
bool gitobj_tells(struct gitobj *g);
void gitobj_close(struct gitobj *g);
/* Its objects directory: open, and resolved, `base` being the absolute path of the directory it was opened from (not
 * asked when that was one). False when it cannot be resolved. */
int  gitobj_fd(const struct gitobj *g);
bool gitobj_objects(const struct gitobj *g, const char *base, char out[PATH_MAX]);

/* keep/git (UN-K6a) in memory, by the content's sha256. */
struct gitrec {
    uint8_t sha[32], oid[GIT_OID_LEN];
    bool had;                   /* git had it at the last look */
    bool counted;               /* the caller's: seen in this capture */
};
struct gitmap {
    struct gitrec *v;
    size_t n;
    uint32_t *slot;             /* open addressing: an index into v, + 1 */
    size_t slots;
    bool dirty;                 /* not as the file says */
};

/* From keep/, the directory `dfd`. No file, or not one of this form: empty. -1 on memory. */
int  gitmap_load(struct gitmap *m, int dfd);
struct gitrec *gitmap_find(const struct gitmap *m, const uint8_t sha[32]);
/* Adds what is not there, else renames it. NULL on memory. The records move. */
struct gitrec *gitmap_put(struct gitmap *m, const uint8_t sha[32], const uint8_t oid[GIT_OID_LEN]);
/* Writes it whole, in place of the old one, sorted: then it can only be freed. -1 with errno. */
int  gitmap_save(struct gitmap *m, int dfd);
void gitmap_free(struct gitmap *m);

/* 64 or 40 lowercase hex digits as bytes: 0, or -1. */
int  git_unhex(const char *hex, size_t digits, uint8_t *out);

#endif
