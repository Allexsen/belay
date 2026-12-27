/*
 *  The only thing in belay that writes a user's own files
 *  (test/expect/undo.md UN-8 to UN-11): one path at a time put back to an
 *  entry recorded before, from a verified copy, and only while it is still
 *  the entry the step before read. BLAST RADIUS: every operation is relative
 *  to a directory fd reached from the scope's own without following a link.
 */
#ifndef BELAY_WATCH_UNDO_APPLY_H
#define BELAY_WATCH_UNDO_APPLY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/stat.h>

#include "cli/state.h"

enum ukind { U_ABSENT, U_REG, U_DIR, U_LNK, U_OTHER };

/* A path at one checkpoint. */
struct urec {
    enum ukind kind;
    bool unread;                /* U_ABSENT: not in the record because it was not looked for (UN-6a), so it is not known */
    bool whole;                 /* U_REG: sha is its content's; U_LNK: the target is known */
    bool mount;
    int type;                   /* U_OTHER: which (enum belay_entry_type) */
    uint32_t mode, uid, gid;    /* mode: the permission bits, 07777 */
    uint64_t size, dev, ino, nlink;
    int64_t mtime_ns, ctime_ns;
    bool own_time;              /* put back with mtime_ns, not now: git's index (UN-9) */
    char sha[65];
    int copy;                   /* of the content, once looked for: UCOPY_GOOD, _NONE or _DAMAGED; 0 not yet */
    char *link;                 /* U_LNK: malloc'd */
};

struct uroot {
    const struct state *st;
    int fd;                     /* the scope's directory */
    int dir;                    /* the directory opened last */
    unsigned long tmp;
    bool failed;                /* the last 1 was the system's: it may go another time. The caller's to set back */
};

/* The scope's directory, when it is still the one of the state. 0, or -1 with belay_err. */
int  uroot_open(struct uroot *r, const struct state *st);
void uroot_close(struct uroot *r);

/* A copy of `sha` in store/ or keep/, read and found to be it: an fd at its start, or one of the two. */
enum { UCOPY_GOOD = 1, UCOPY_NONE = -1, UCOPY_DAMAGED = -2 };
#define COPY_DAMAGED "its copy is damaged"
int ucopy_open(const struct state *st, const char *sha, uint64_t size);
/* The packs ucopy_open keeps open between two copies, closed: once an undo is over. */
void ucopy_done(void);

/* Each: 0 done; 1 left, with why in `why` (a word of UN-6 to UN-11, or the
 * system's); never a partly written file. `now`: the path as the last step
 * read it; `to`: as it is to be. */
int uapply_remove(struct uroot *r, const char *path, const struct urec *now, char why[160]);   /* a directory not empty: 1, why "" */
/* With its mode at once, and the owner's rwx besides until uapply_mode, last. */
int uapply_mkdir(struct uroot *r, const char *path, const struct urec *now, const struct urec *to, char why[160]);
/* A file or link in two parts, so that all that are to be written are on the disk before the first is put in place.
 * Stage: written whole under a temporary name in the directory `in`, NULL for its own; that path into *staged,
 * malloc'd. Sync: waits until the disk has it. Put: moves it to its name. After a 1, and after put, *staged is NULL
 * and nothing is there. */
#define UNDO_TEMP ".belay-undo-"        /* then the process, `-`, a number */
int uapply_stage(struct uroot *r, const char *in, const char *path, const struct urec *now, const struct urec *to, char **staged, char why[160]);
int uapply_sync(struct uroot *r, const struct urec *to, char **staged, char why[160]);
int uapply_put(struct uroot *r, const char *path, const struct urec *now, char **staged, char why[160]);
void uapply_unstage(struct uroot *r, char **staged);
/* Whether it is still `now`, in a directory that can be written. */
int uapply_look(struct uroot *r, const char *path, const struct urec *now, char why[160]);
/* A file whose content is only at another path now, moved from there (UN-8a). */
int uapply_move(struct uroot *r, const char *from, const struct urec *there, const char *path, const struct urec *to, char why[160]);
int uapply_mode(struct uroot *r, const char *path, const struct urec *now, uint32_t mode, char why[160]);

/* Whether what is at the name in dfd is `now`, by all a stat tells; a directory, whatever its bits. *e: errno, when that is why not. */
bool uapply_still(int dfd, const char *base, const struct urec *now, int *e);

/* The fields of `r` that a stat tells, from one. */
void uapply_stat(const struct stat *s, struct urec *r);
int64_t uapply_mtime(const struct stat *s);

/* git's index.lock at `path`, so that no git writes the repository's state meanwhile. One that is there is waited for
 * for a second; one of an undo that was killed is taken away. */
#define GIT_BUSY "git is running, or left index.lock behind"
int  uapply_lock(struct uroot *r, const char *path, char why[160]);
void uapply_unlock(struct uroot *r, const char *path);
/* Whether it could be taken, after the same wait. */
bool uapply_lockable(int dfd, const char *name);
/* Whether it is that of an undo that was killed. */
bool uapply_left_lock(int dfd, const char *name);
/* Whether no process has the number `pid` starts with, up to a `-` or the line's end: what is named by it is left over. */
bool uapply_dead(const char *pid);

/* Test hook: called just before a path is looked at again and written. NULL in the binary. */
extern void (*uapply_before)(const char *path);

#endif
