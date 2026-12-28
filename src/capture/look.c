/*
 *  A look: does the tree hold what the previous manifest recorded, entry for
 *  entry (test/expect/quiet-step.md)? The walk is the capture's own
 *  (walk.c), so what is walked, excluded or a boundary is decided once; here
 *  is only the comparison. An entry whose stat is its record's, older than
 *  the reference point, is taken as recorded without being opened: any
 *  change of its content, flags or attributes would have moved its ctime.
 *  Any other is captured as ever, into no store, and compared field by
 *  field. One difference, and the answer is no: what differs is for a
 *  capture and a diff to say.
 */
#define _GNU_SOURCE
#include "capture.h"
#include "capture_internal.h"
#include "ident.h"
#include "previous.h"

#include "belay/error.h"

#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* A record with one of these is not of one state that was read, or of an
 * entry a stat does not describe: captured again, whatever its stat. */
#define LOOK_NOT_BY_STAT (PF_XATTRS_UNKNOWN | PF_UNVERIFIED | PF_MOUNT | PF_UNSTABLE | PF_UNREADABLE | PF_RACED | \
                          PF_WRITER_OPEN | PF_NOT_READ | PF_PARTIAL | PF_META | PF_SEALED | PF_DISTRUST)

int look_stat(struct walk_ctx *wc, const struct stat *st, bool mount_root, const char *rel, size_t rel_len) {
    const struct ident s = ident_of_stat(st);
    size_t names;
    const struct prev_rec *r = prev_find_at(wc->prev, s.dev, s.ino, rel, rel_len, &names);
    /* New, another object, or one whose type, mode, owner, size or time of
     * writing is not the record's: no capture makes it as recorded. Of a
     * directory a time and the size are not asked (QS-4), nor is the size
     * of what is no file or link. */
    if (r == NULL || r->mode != s.mode || r->uid != (uint32_t)st->st_uid || r->gid != (uint32_t)st->st_gid ||
        (r->type == BELAY_T_REG && (r->size != s.size || r->mtime_ns != s.mtime_ns || r->ctime_ns != s.ctime_ns))) {
        look_differs(wc);
        return LOOK_NO;
    }
    if (mount_root || (r->flags & LOOK_NOT_BY_STAT) || r->mtime_ns != s.mtime_ns || r->ctime_ns != s.ctime_ns ||
        r->size != s.size || r->nlink != (uint64_t)st->st_nlink || r->ctime_ns >= wc->reference_ns)
        return LOOK_ASK;
    switch (r->type) {
    case BELAY_T_REG:                       /* SC-M4: an inode with two names is trusted by neither */
        if (names != 1 || !(r->flags & PF_HAS_HASH)) return LOOK_ASK;
        break;
    case BELAY_T_LNK:
        if (!(r->flags & PF_HAS_LINK)) return LOOK_ASK;
        break;
    case BELAY_T_DIR:
        wc->look->seen++;
        return LOOK_ENTER;
    default:
        return LOOK_ASK;                    /* its ctime is not compared (diff-fields) */
    }
    wc->look->seen++;
    return LOOK_SAME;
}

int look_entry(struct walk_ctx *wc, const struct belay_entry *e) {
    size_t names;
    const struct prev_rec *r = prev_find_at(wc->prev, e->dev, e->ino, e->path, e->path_len, &names);
    if (r == NULL || !prev_same_look(wc->prev, r, e)) return look_differs(wc);
    wc->look->seen++;
    return 0;
}

static bool same_excludes(const struct belay_manifest_header *h, const struct walk_ctx *wc) {
    if (h->n_excluded != wc->excluded) return false;
    for (size_t i = 0; i < wc->excluded; i++) {
        const struct belay_excluded *x = &wc->xs[i];
        bool found = false;
        for (size_t k = 0; k < h->n_excluded && !found; k++) {
            const struct belay_excluded *y = &h->excluded[k];
            found = x->reason == y->reason && x->dev == y->dev && x->ino == y->ino && x->path_len == y->path_len &&
                    memcmp(x->path, y->path, x->path_len) == 0;
        }
        if (!found) return false;
    }
    return true;
}

static struct walk_ctx *look_new(const struct fsops *ops, const char *real, const struct stat *rst,
                                 const struct belay_manifest_opts *opts) {
    struct walk_ctx *wc = calloc(1, sizeof *wc);
    if (wc == NULL) return NULL;
    wc->ops = ops;
    wc->opts = opts;
    wc->scope = real;
    wc->scope_len = strlen(real);
    wc->root_dev = (uint64_t)rst->st_dev;
    wc->readbuf = malloc(READ_CHUNK);
    wc->xlist = malloc(XLIST_CAP + 1);
    wc->xnames = malloc((XLIST_CAP / 2 + 1) * sizeof *wc->xnames);
    wc->xs = calloc(BELAY_EXCLUDED_MAX, sizeof *wc->xs);
    wc->xlen = calloc(opts->n_exclude_paths + 1, sizeof *wc->xlen);
    wc->entered = calloc(1, sizeof *wc->entered);
    for (size_t i = 0; wc->xlen != NULL && i < opts->n_exclude_paths; i++) wc->xlen[i] = strlen(opts->exclude_paths[i]);
    return wc;
}

static void look_free(struct walk_ctx *wc) {
    if (wc == NULL) return;
    free(wc->readbuf);
    free(wc->xlist);
    free(wc->xnames);
    free(wc->xs);
    free(wc->xlen);
    if (wc->entered != NULL) free(wc->entered->table);
    free(wc->entered);
    prev_free(wc->prev);
    free(wc);
}

int capture_look(const struct fsops *ops, const char *real, int root_fd, const struct belay_manifest_opts *with,
                 uint64_t entries) {
    /* What a capture of the same options records, less what it would keep. */
    struct belay_manifest_opts opts = *with;
    opts.store_dir = opts.keep_dir = NULL;
    struct look look = { 0, false };
    struct belay_manifest_reader *rd = NULL;
    struct walk_ctx *wc = NULL;
    char *rel = NULL;
    struct stat rst;
    struct prev_info info;
    const char *why;
    int rc = 0;                                 /* 0: a capture must tell */
    if (opts.previous == NULL || opts.index_dir == NULL || opts.previous_sha256 == NULL || opts.n_roots > 0 ||
        ops->fstat(ops->ctx, root_fd, &rst) == -1 ||
        (opts.expect_root && ((uint64_t)rst.st_dev != opts.root_dev || (uint64_t)rst.st_ino != opts.root_ino)))
        goto done;
    if ((wc = look_new(ops, real, &rst, &opts)) == NULL || (rel = malloc(PATH_CAP)) == NULL || wc->readbuf == NULL ||
        wc->xlist == NULL || wc->xnames == NULL || wc->xs == NULL || wc->xlen == NULL || wc->entered == NULL)
        goto done;
    wc->look = &look;
    if (prev_load(ops, opts.previous, real, wc->root_dev, &opts, NULL, NULL, &wc->prev, &info, &why) != 0) goto done;
    wc->reference_ns = info.reference_ns;
    {
        struct stat probe;
        bool mr, mk;
        wc->statx_ok = ops->stat_mount(ops->ctx, root_fd, "", &probe, &mr, &mk) == 0;
        wc->scope_overlay = ops->is_overlay(ops->ctx, root_fd);
    }
    ops->probe_begin(ops->ctx);
    rel[0] = '\0';
    const struct zone top = { .top = true, .cls = CLS_WHOLE };
    struct listing unused = { 0, 0, 0 };
    /* The top is an entry like any other, "."; only its mount is not asked. */
    int q = look_stat(wc, &rst, false, ".", 1);
    if (q == LOOK_ASK && !look.differs) {
        memset(&wc->e, 0, sizeof wc->e);
        cap_fill_from_stat(&wc->e, &rst);
        wc->e.path[0] = '.';
        wc->e.path_len = 1;
        if (cap_read_extras(wc, root_fd, -1, ".", &rst) == 0) look_entry(wc, &wc->e);
        else look.differs = true;
    }
    if (!look.differs && cap_walk(root_fd, rel, PATH_CAP, 0, 0, wc, &unused, &top) == 0 && !look.differs &&
        look.seen == entries && belay_manifest_open(opts.previous, &rd) == 0 && same_excludes(belay_manifest_header(rd), wc))
        rc = 1;
    ops->probe_end(ops->ctx);
done:
    belay_manifest_close(rd);
    look_free(wc);
    free(rel);
    close(root_fd);
    belay_err_clear();
    return rc;
}
