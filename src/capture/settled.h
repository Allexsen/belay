/*
 *  What the copies undo needs rest on after a capture (test/expect/quiet-
 *  step.md QS-9): keep/settled, written when a capture ends. A capture makes
 *  every copy it can; what it left out for want of room, and what it left to
 *  git, may be due at a later step though no file has changed. A step looks
 *  instead of capturing only while nothing is due. A file that is absent or
 *  not of this form says that something may be.
 */
#ifndef BELAY_CAPTURE_SETTLED_H
#define BELAY_CAPTURE_SETTLED_H

#include "capture/gitobj.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct settled {
    uint64_t left_out;          /* the smallest file with no copy for want of room; 0: none */
    bool failed;                /* a copy could not be written */
    bool proof;                 /* what git has was copied too (UN-K7) */
    char *repos;                /* a line for each repository asked whose objects the walk does not record */
    size_t repos_len;
    bool bad;                   /* out of memory: nothing is written */
};

/* A file of `size` bytes has no copy for want of room. */
void settled_left_out(struct settled *s, uint64_t size);
/* The repository `g`, opened from the absolute directory `base`, was asked.
 * With `scope` non-NULL, not when its objects lie inside it. */
void settled_repo(struct settled *s, const struct gitobj *g, const char *base, const char *scope);
/* keep/settled in the directory `dfd`: written, or removed when it cannot be. */
void settled_write(const struct settled *s, int dfd);
void settled_free(struct settled *s);
/* Whether nothing is due: every copy is made that would be, with `total`
 * bytes allowed, git-proof as `proof`, and `dfd` the directory keep/. */
bool settled_holds(int dfd, uint64_t total, bool proof);

#endif
