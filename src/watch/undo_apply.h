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

#include "cli/state.h"

enum ukind { U_ABSENT, U_REG, U_DIR, U_LNK, U_OTHER };

/* A path at one checkpoint. */
struct urec {
    enum ukind kind;
    bool whole;                 /* U_REG: sha is its content's; U_LNK: the target is known */
    bool mount;
    uint32_t mode, uid, gid;    /* mode: the permission bits, 07777 */
    uint64_t size, dev, ino, nlink;
    int64_t mtime_ns, ctime_ns;
    bool own_time;              /* put back with mtime_ns, not now: git's index (UN-9) */
    char sha[65];
    char *link;                 /* U_LNK: malloc'd */
};

struct uroot {
    const struct state *st;
    int fd;                     /* the scope's directory */
    int dir;                    /* the directory opened last */
    unsigned long tmp;
};

/* The scope's directory, when it is still the one of the state. 0, or -1 with belay_err. */
int  uroot_open(struct uroot *r, const struct state *st);
void uroot_close(struct uroot *r);

/* A copy of `sha` at its size, in store/ or keep/: an fd, or -1. */
int ucopy_open(const struct state *st, const char *sha, uint64_t size);

/* Each: 0 done; 1 left, with why in `why` (a word of UN-6 to UN-11, or the
 * system's); never a partly written file. `now`: the path as the last step
 * read it; `to`: as it is to be. */
int uapply_remove(struct uroot *r, const char *path, const struct urec *now, char why[160]);   /* a directory not empty: 1, why "" */
/* With its mode at once, and the owner's rwx besides until uapply_mode, last. */
int uapply_mkdir(struct uroot *r, const char *path, const struct urec *now, const struct urec *to, char why[160]);
int uapply_put(struct uroot *r, const char *path, const struct urec *now, const struct urec *to, char why[160]);
/* A file whose content is only at another path now, moved from there (UN-8a). */
int uapply_move(struct uroot *r, const char *from, const struct urec *there, const char *path, const struct urec *to, char why[160]);
int uapply_mode(struct uroot *r, const char *path, const struct urec *now, uint32_t mode, char why[160]);

/* Test hook: called just before a path is looked at again and written. NULL in the binary. */
extern void (*uapply_before)(const char *path);

#endif
