/*
 *  Traversal: lists each directory and visits each name, depth first; a
 *  directory is emitted after its subtree, so a listing that failed part way
 *  can still be recorded on it.
 */
#define _GNU_SOURCE
#include "capture_internal.h"
#include "ident.h"
#include "util/check.h"

#include "belay/error.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static ssize_t rel_join(char *rel, size_t relsz, size_t rel_len, const char *name) {
    const size_t nlen = strlen(name);
    const size_t need = rel_len + (rel_len ? 1 : 0) + nlen;
    if (need >= relsz) {
        belay_err_set(BELAY_ERR_RANGE, 0, "manifest: path exceeds %zu bytes", relsz);
        return -1;
    }
    size_t w = rel_len;
    if (rel_len) rel[w++] = '/';
    memcpy(rel + w, name, nlen);
    w += nlen;
    rel[w] = '\0';
    return (ssize_t)w;
}

int cap_emit_scratch(struct walk_ctx *wc) { return cap_emit(wc, &wc->e, NULL); }

/* What visit() did with one name. Only a RECORDED name goes into its
 * directory's listing (`seen`), which the end-of-walk re-list must match: a
 * name that vanished and came back before the walk ended is then a listing
 * change, never a file missing from a directory recorded as complete. */
enum visited { VISIT_RECORDED = 1, VISIT_GONE, VISIT_INCOMPLETE,
               VISIT_EXCLUDED, /* belay's own state directory (opts->exclude): listed, not walked */
               VISIT_SKIPPED   /* a partial directory's child that is not recorded (V5-E3): not in
                                  its listing either, which the re-check filters the same way */ };

/* V5-E3, for a child already stat'ed: a root, a directory, or a link
 * directly under the scope root -- or (manifest-v5-addendum V5-A4) a link
 * standing where a directory on the way to a root is looked for: recorded as
 * the link it is, never followed, so the roots below it are not found. */
static bool partial_records(int match, const struct stat *st, bool top) {
    return match == RM_EXACT || S_ISDIR(st->st_mode) || (S_ISLNK(st->st_mode) && (top || match == RM_ABOVE));
}

bool cap_partial_records(const struct walk_ctx *wc, int dfd, const char *dir, size_t dir_len, const char *name) {
    char rel[PATH_CAP];
    const size_t nl = strlen(name), need = dir_len + (dir_len ? 1 : 0) + nl;
    if (need >= sizeof rel) return false;           /* the walk could not name it either */
    memcpy(rel, dir, dir_len);
    if (dir_len) rel[dir_len] = '/';
    memcpy(rel + dir_len + (dir_len ? 1 : 0), name, nl);
    size_t idx;
    bool below;
    const int m = roots_match(wc->opts, rel, need, &idx, &below);
    if (m == RM_EXACT) return true;
    struct stat st;
    bool mr, mk;
    if (cap_stat_entry(wc, dfd, name, &st, &mr, &mk) == -1) return false;
    return partial_records(m, &st, dir_len == 0);
}

/* A look at a directory whose own entry is as recorded: opened for its names,
 * which are looked at in turn. What a capture would flag is a difference. */
static int look_into(int parent_fd, const char *name, const struct stat *st, char *rel, size_t relsz, size_t rel_len,
                     int depth, struct walk_ctx *wc, const struct zone *cz) {
    if (depth >= MAX_DEPTH || rel_len > PATH_CAP - 2 - NAME_BYTES) return look_differs(wc);
    const int cfd = wc->ops->openat(wc->ops->ctx, parent_fd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (cfd == -1) return look_differs(wc);
    struct stat cs;
    struct listing unused = { 0, 0, 0 };
    int r = -1;
    if (wc->ops->fstat(wc->ops->ctx, cfd, &cs) == -1 || cons_dir_opened(st, &cs) != OUT_OK) look_differs(wc);
    else if ((r = cap_walk(cfd, rel, relsz, rel_len, depth + 1, wc, &unused, cz)) == W_INCOMPLETE) r = look_differs(wc);
    close(cfd);
    return r == 0 ? VISIT_RECORDED : -1;
}

/* Records one entry and, for directories, recurses. Takes the parent dirfd and
 * the entry name; never a path string. Returns an enum visited, or -1. */
static int visit(int parent_fd, const char *name, char *rel, size_t relsz,
                 size_t rel_len, int depth, struct walk_ctx *wc, const struct zone *z) {
    struct belay_entry *e = &wc->e;
    int cfd = -1;
    struct zone cz = *z;            /* the entry's own zone, when it is a directory */

    for (int attempt = 0; ; attempt++) {
        struct stat st;
        bool mount_root, mount_known;
        if (cap_stat_entry(wc, parent_fd, name, &st, &mount_root, &mount_known) == -1) {
            /* Vanished between readdir and stat: the tree changed under us. */
            if (errno == ENOENT) {
                outcome_apply(NULL, FACET_ENTRY, OUT_GONE, &wc->tally);
                return VISIT_GONE;
            }
            if (cap_fatal_errno(errno)) {
                belay_err_set(BELAY_ERR_IO, errno, "manifest: stat %s", rel);
                return -1;
            }
            /* EIO, or EACCES from an LSM: this entry cannot be recorded at all,
             * so the PARENT's listing is incomplete -- reported to cap_walk(). */
            return VISIT_INCOMPLETE;
        }

        /*
         *  Version 5, a capture of roots (manifest-v5.md): what this entry
         *  is by the roots. In a partial directory only the roots, the
         *  directories and (under the scope root) the links are recorded
         *  (V5-E3): a file's name in a home directory is nobody's business.
         *  A longer root wins over a shorter (watch-system WS-9): its class
         *  holds from its own path down.
         */
        bool rule_not_read = false, plain = false, is_root = false;
        size_t root_at = 0;
        cz = *z;
        cz.top = false;
        if (wc->keep != NULL && S_ISDIR(st.st_mode)) cap_keep_zone(wc, parent_fd, name, z, &cz);
        if (wc->opts->n_roots > 0) {
            size_t ri = 0;
            bool below = false;
            const int m = z->partial || z->below ? roots_match(wc->opts, rel, rel_len, &ri, &below) : RM_NONE;
            if (z->partial && !partial_records(m, &st, z->top)) return VISIT_SKIPPED;
            cz.partial = false;
            if (m == RM_EXACT) {
                is_root = true;             /* found, unless the scope excludes it (below) */
                root_at = ri;
                cz.cls = wc->opts->roots[ri].cls == BELAY_ROOT_METADATA ? CLS_METADATA : CLS_CONTENT;
                plain = wc->opts->roots[ri].plain;
            } else if (z->partial) {
                /* On the way to a root: partial in its turn. Any other
                 * directory is not entered. (A link is recorded as it is.) */
                if (m == RM_ABOVE && S_ISDIR(st.st_mode)) cz.partial = true;
                else if (S_ISDIR(st.st_mode)) rule_not_read = true;
            }
            /* watch-system WS-8: the directories under the roots that are not entered. */
            if (!cz.partial && S_ISDIR(st.st_mode) && roots_not_read(wc->opts, rel, rel_len)) rule_not_read = true;
            cz.below = below && S_ISDIR(st.st_mode);
            cz.closed = z->closed || (S_ISDIR(st.st_mode) && !(st.st_mode & S_IXOTH));
        }

        /* Not walked: belay's own state directory (Q6), by identity, or a
         * path configured for the scope, exactly. Each is named in the v2
         * header with what was there -- never excluded silently. */
        int reason = -1;
        if (wc->opts->exclude && S_ISDIR(st.st_mode) && (uint64_t)st.st_dev == wc->opts->exclude_dev &&
            (uint64_t)st.st_ino == wc->opts->exclude_ino) {
            /* The state directory is counted once (S1): at its own path, or,
             * when it is not inside the scope by path, where it is first met.
             * Met again at a mount root -- a bind mount of it -- it is a
             * boundary like any other, recorded below and never entered. */
            const char *own = wc->opts->exclude_rel;
            const bool its_own = own != NULL ? strlen(own) == rel_len && memcmp(own, rel, rel_len) == 0
                                             : wc->state_dirs == 0;
            if (its_own || !cap_crossed(wc, &st, mount_root, mount_known)) reason = BELAY_EXCLUDE_STATE_DIR;
        }
        for (size_t i = 0; reason == -1 && i < wc->opts->n_exclude_paths; i++)
            if (wc->xlen[i] == rel_len && memcmp(wc->opts->exclude_paths[i], rel, rel_len) == 0)
                reason = BELAY_EXCLUDE_USER;
        if (reason != -1) {
            if (rel_len >= sizeof wc->xs[0].path) {
                belay_err_set(BELAY_ERR_RANGE, 0, "manifest: path too long");
                return -1;
            }
            if (wc->excluded >= BELAY_EXCLUDED_MAX) {
                /* belay keeps at most BELAY_EXCLUDED_MAX - 1 configured
                 * excludes, so only the state directory met again where no
                 * mount root can be recognised (a directory hard link, a
                 * same-filesystem bind mount without statx) overflows. */
                const size_t states = wc->state_dirs + (reason == BELAY_EXCLUDE_STATE_DIR);
                const char *at[2] = { "", reason == BELAY_EXCLUDE_STATE_DIR ? rel : "" };
                for (size_t i = 0, k = 0; i < wc->excluded && k < 2; i++)
                    if (wc->xs[i].reason == BELAY_EXCLUDE_STATE_DIR) at[k++] = wc->xs[i].path;
                if (states > 1)
                    belay_err_set(BELAY_ERR_RANGE, 0, "manifest: more than %d excluded entries: belay's own state "
                                  "directory is inside the scope at %zu paths (%s and %s%s), not each recognisable "
                                  "as a mount root, besides %zu configured excludes", BELAY_EXCLUDED_MAX, states,
                                  at[0], at[1], states > 2 ? ", ..." : "", wc->opts->n_exclude_paths);
                else
                    belay_err_set(BELAY_ERR_RANGE, 0, "manifest: more than %d excluded entries "
                                  "(%zu configured excludes)", BELAY_EXCLUDED_MAX, wc->opts->n_exclude_paths);
                return -1;
            }
            if (reason == BELAY_EXCLUDE_STATE_DIR) wc->state_dirs++;
            struct belay_excluded *x = &wc->xs[wc->excluded++];
            memcpy(x->path, rel, rel_len);
            x->path[rel_len] = '\0';
            x->path_len = rel_len;
            x->reason = (enum belay_exclude_reason)reason;
            x->dev = (uint64_t)st.st_dev;
            x->ino = (uint64_t)st.st_ino;
            return VISIT_EXCLUDED;
        }
        /* A link standing where a root is looked for is recorded as a link,
         * below, and never followed: what was looked for -- a directory, or
         * a root's one file -- is not there (manifest-v5-addendum V5-A4). */
        if (is_root && !S_ISLNK(st.st_mode)) wc->root_found[root_at] = true;
        if (wc->look != NULL && !rule_not_read) {
            const int q = look_stat(wc, &st, mount_root, rel, rel_len);
            if (q == LOOK_NO) return -1;
            if (q == LOOK_SAME) return VISIT_RECORDED;
            if (q == LOOK_ENTER) return look_into(parent_fd, name, &st, rel, relsz, rel_len, depth, wc, &cz);
        }
        if (!rule_not_read) {       /* a not_read directory's ctime is not recorded (V5-4) */
            const int64_t ct = ident_of_stat(&st).ctime_ns;
            if (ct > wc->newest_ctime_ns) wc->newest_ctime_ns = ct;
        }
        memset(e, 0, sizeof *e);
        wc->extras_done = false;
        wc->cls = cz.cls;
        wc->closed = z->closed;     /* the directories above it: its own mode is the file's */
        wc->plain = plain;
        wc->nokeep = z->nokeep;
        wc->repo = z->git ? NULL : z->repo;             /* what is in .git is no object */
        if (rel_len >= sizeof e->path) {
            belay_err_set(BELAY_ERR_RANGE, 0, "manifest: path too long");
            return -1;
        }
        memcpy(e->path, rel, rel_len);
        e->path_len = rel_len;
        cap_fill_from_stat(e, &st);

        /* V5-4: not entered, by rule. No listing, no open, nothing read: its
         * type, mode, owner and identity are what is recorded; the four
         * fields that move with every file made inside are not. Whether it
         * is a mount is not asked: belay does not look inside either way. */
        if (rule_not_read) {
            e->not_read = true;
            e->size = e->nlink = 0;
            e->mtime_ns = e->ctime_ns = 0;
            return cap_emit_scratch(wc) == -1 ? -1 : VISIT_RECORDED;
        }

        /* A mount root of any type is a capture boundary (cap_crossed),
         * unless the capture has roots and enters its filesystem (V5-E6). */
        const bool crossed = cap_boundary(wc, parent_fd, name, &st, mount_root, mount_known);

        wc->as_recorded = NULL;
        if (wc->stands && !crossed && !mount_root) {
            const struct prev_rec *p = prev_find_at(wc->prev, e->dev, e->ino, rel, rel_len);
            if (p != NULL && prev_stands(p, &st, wc->reference_ns)) wc->as_recorded = p;
        }

        int r = V_OK;
        if (e->type != BELAY_T_DIR && wc->as_recorded != NULL && cap_as_recorded(wc)) {
            /* the record's entry, not opened (ES-4) */
        } else if (crossed) {
            outcome_apply(e, FACET_ENTRY, OUT_BOUNDARY, &wc->tally);
            if (e->type == BELAY_T_LNK) r = cap_read_link(parent_fd, name, &st, rel, wc);
        } else if (e->type == BELAY_T_LNK) {
            r = cap_read_link(parent_fd, name, &st, rel, wc);
        } else if (e->type == BELAY_T_REG) {
            r = cap_read_file(parent_fd, name, &st, rel, rel_len, wc);
        } else if (e->type == BELAY_T_DIR) {
            r = cap_open_dir(parent_fd, name, &st, rel, rel_len, depth, wc, &cfd);
        }

        if (r == -1) return -1;
        if (r == V_VANISHED) {
            outcome_apply(NULL, FACET_ENTRY, OUT_GONE, &wc->tally);
            return VISIT_GONE;
        }
        if (r == V_RACED && attempt + 1 < MAX_RACE_RETRIES) continue;   /* stat again */
        /* A symlink whose target could not be read reliably -- an I/O error, a
         * target too long, or still changing after several tries -- is
         * recorded unreadable, never dropped: dropping a link that never went
         * away would read as a deletion. Its target is recorded empty, which
         * no real symlink can have, so "unknown" stays unambiguous -- or, after
         * the retries ran out, the last one read. */
        if (r == V_UNREADABLE) outcome_apply(e, FACET_TARGET, OUT_DENIED, &wc->tally);
        if (r == V_RACED)      outcome_apply(e, FACET_TARGET, OUT_CHANGED, &wc->tally);
        /* Entries not reached through an open fd -- symlinks, FIFOs,
         * devices, anything that could not be opened -- get their extras
         * through O_PATH. Mount points are never read. */
        if (!e->is_mount && !wc->extras_done &&
            cap_read_extras(wc, -1, parent_fd, name, &st) == -1) {
            if (cfd != -1) close(cfd);
            return -1;
        }
        break;
    }

    if (cfd == -1) return cap_emit_scratch(wc) == -1 ? -1 : VISIT_RECORDED;

    /*
     *  A walked directory is emitted AFTER its subtree (order is fixed by the
     *  sort, so this costs nothing) so that a listing that failed part way can
     *  still be recorded on it. Whether it changed after it was recorded is
     *  the end-of-walk validator's question (consistency.c). The scratch
     *  entry is reused by the children, so keep a copy.
     */
    struct belay_entry *dir = malloc(sizeof *dir);
    if (dir == NULL) {
        belay_err_set(BELAY_ERR_NOMEM, 0, "manifest: out of memory");
        close(cfd);
        return -1;
    }
    e->partial = cz.partial;        /* opened: not unreadable, not a mount (V5-4b) */
    memcpy(dir, e, sizeof *dir);

    struct listing seen = { 0, 0, 0 };
    int r = cap_walk(cfd, rel, relsz, rel_len, depth + 1, wc, &seen, &cz);
    if (r == W_INCOMPLETE) {
        outcome_apply(dir, FACET_LISTING, OUT_CHANGED, &wc->tally);
        r = 0;
    }
    close(cfd);
    if (r == 0) r = cap_emit(wc, dir, &seen);
    free(dir);
    return r == 0 ? VISIT_RECORDED : -1;
}

/*
 *  Lists one directory and visits each entry, adding each recorded name to
 *  `seen`.
 *  Returns 0, -1 (fatal: belay's
 *  own resource exhaustion or an output error), or W_INCOMPLETE when the
 *  listing could not be fully captured -- a readdir error part way through,
 *  or a child that could not even be stat'ed. The caller then flags the
 *  directory unstable rather than failing the whole check.
 */
int cap_walk(int dfd, char *rel, size_t relsz, size_t rel_len,
                int depth, struct walk_ctx *wc, struct listing *seen, const struct zone *z) {
    const struct fsops *ops = wc->ops;
    void *d = ops->dir_open(ops->ctx, dfd);
    if (d == NULL) {
        if (cap_fatal_errno(errno)) {
            belay_err_set(BELAY_ERR_IO, errno, "manifest: fdopendir");
            return -1;
        }
        return W_INCOMPLETE;
    }

    /* UN-K6: what is in a repository is asked of it, the nearest one's */
    struct zone zone = *z;
    if (wc->keep != NULL && !z->git && !z->nokeep) {
        struct gitobj *own = gitobj_open(dfd, ".");
        if (own != NULL) {
            zone.repo = own;
            char base[PATH_CAP + PATH_MAX];
            snprintf(base, sizeof base, "%s/%.*s", wc->scope, (int)rel_len, rel);
            cap_asked(wc, own, base);
        }
    }

    int rc = 0;
    bool incomplete = false;
    for (;;) {
        const char *dname = ops->dir_next(ops->ctx, d);
        if (dname == NULL) {
            if (errno != 0) {
                if (cap_fatal_errno(errno)) {
                    belay_err_set(BELAY_ERR_IO, errno, "manifest: readdir");
                    rc = -1;
                } else {
                    incomplete = true;         /* EIO part way through */
                }
            }
            break;
        }
        if (strcmp(dname, ".") == 0 || strcmp(dname, "..") == 0) continue;

        const ssize_t nlen = rel_join(rel, relsz, rel_len, dname);
        if (nlen == -1) {
            belay_err_clear();
            incomplete = true;                 /* cannot be named within PATH_CAP */
            continue;
        }

        const int v = visit(dfd, dname, rel, relsz, (size_t)nlen, depth, wc, &zone);
        rel[rel_len] = '\0';
        if (v == -1) { rc = -1; break; }
        if (v == VISIT_RECORDED || v == VISIT_EXCLUDED)
            cons_listing_add(seen, dname);                     /* what the re-list must match */
        else if (v == VISIT_INCOMPLETE) incomplete = true;
        else BELAY_CHECK(v == VISIT_GONE || v == VISIT_SKIPPED, (ops->dir_close(ops->ctx, d), -1));
    }

    if (zone.repo != z->repo) gitobj_close(zone.repo);
    ops->dir_close(ops->ctx, d);
    if (rc != 0) return rc;
    return incomplete ? W_INCOMPLETE : 0;
}
