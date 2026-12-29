/*
 *  Manifest writer: the capture pipeline.
 *
 *    walk -> capture -> sorter -> consistency -> serializer -> publish
 *
 *  walk.c visits the scope; capture.c records each entry, reporting what it
 *  found through outcome_apply; runs.c holds every entry, packed and sorted
 *  by path, in bounded memory; consistency.c re-checks every entry once the
 *  walk is over; serialize.c writes each entry as one canonical line; the
 *  output goes to a temporary name and is renamed into place, so a crash or
 *  a full disk never leaves a partial manifest at `out_path`. Every OS call
 *  goes through the platform adapter (fsops.h).
 *
 *  BLAST RADIUS. Reads the user's real filesystem; writes only its own
 *  manifest file, anonymous temporaries beside it, and store objects.
 *  Containment is by construction (BELAY_DESIGN.md §5.1.1):
 *
 *    - realpath() runs exactly once, on the scope, then the result is opened
 *      as a dirfd and never used as a string again.
 *    - Every descent is openat(parent_fd, name, O_DIRECTORY|O_NOFOLLOW|...),
 *      so a directory replaced by a symlink mid-walk fails rather than
 *      redirecting the walk; every stat is relative to a held dirfd, with
 *      AT_SYMLINK_NOFOLLOW.
 *    - A mount root is a boundary: recorded, never read or descended.
 */
#define _GNU_SOURCE

#include "belay/manifest.h"
#include "belay/error.h"
#include "belay/json.h"
#include "belay/path.h"
#include "belay/store.h"

#include "capture.h"
#include "capture_internal.h"
#include "ident.h"
#include "serialize.h"
#include "store_internal.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* The rename into place survives a crash only once its directory is synced.
 * Done where the directory can be opened; never a failure: the manifest is
 * already complete and in place (decided 2026-10-30, as the diff's output,
 * review F3). */
static void sync_dir_of(const struct fsops *ops, const char *path) {
    char dir[PATH_MAX];
    const char *slash = strrchr(path, '/');
    if (slash == NULL) snprintf(dir, sizeof dir, ".");
    else if (slash == path) snprintf(dir, sizeof dir, "/");
    else snprintf(dir, sizeof dir, "%.*s", (int)(slash - path), path);
    const int fd = ops->openat(ops->ctx, AT_FDCWD, dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd == -1) return;
    if (ops->fsync(ops->ctx, fd) != 0) { /* nothing left to undo: see above */ }
    close(fd);
}

int capture_write(const struct fsops *ops, const char *out_path, const char *scope,
                  const struct belay_manifest_opts *opts, struct belay_manifest_stats *stats) {
    if (out_path == NULL || scope == NULL || opts == NULL) {
        belay_err_set(BELAY_ERR_INVALID, 0, "manifest_write: null argument");
        return -1;
    }
    if (strlen(out_path) > PATH_MAX - 32) {
        belay_err_set(BELAY_ERR_RANGE, 0, "manifest_write: output path too long");
        return -1;
    }

    /* Lexical validation first, so a ".." scope never reaches realpath. */
    char nscope[4096];
    if (belay_path_normalize(nscope, sizeof nscope, scope) == -1) return -1;

    char *real = realpath(nscope, NULL);
    if (real == NULL) {
        belay_err_set(BELAY_ERR_IO, errno, "manifest: cannot resolve scope %s", nscope);
        return -1;
    }
    const int root_fd = ops->openat(ops->ctx, AT_FDCWD, real, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (root_fd == -1) {
        belay_err_set(BELAY_ERR_IO, errno, "manifest: cannot open scope %s", real);
        free(real);
        return -1;
    }
    const int rc = capture_write_root(ops, out_path, real, root_fd, opts, stats);
    free(real);
    return rc;
}

/* keep/git and keep/git-bytes as this capture leaves them, each when it says something else now. */
static void keep_git_written(struct walk_ctx *wc) {
    const int dfd = store_dfd(wc->keep);
    char was[32] = "", now[32], tmp[40];
    if (wc->gitmap.dirty) gitmap_save(&wc->gitmap, dfd);
    int fd = openat(dfd, "git-bytes", O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd != -1) {
        const ssize_t n = read(fd, was, sizeof was - 1);
        close(fd);
        was[n > 0 ? n : 0] = '\0';
    }
    const int n = snprintf(now, sizeof now, "%llu\n", (unsigned long long)wc->git_bytes);
    if (strcmp(was, now) == 0 || (was[0] == '\0' && wc->git_bytes == 0)) return;
    snprintf(tmp, sizeof tmp, ".tmp-%ld-bytes", (long)getpid());
    fd = openat(dfd, tmp, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd == -1) return;
    const bool ok = write(fd, now, (size_t)n) == n;
    if (close(fd) == -1 || !ok || renameat(dfd, tmp, dfd, "git-bytes") == -1) unlinkat(dfd, tmp, 0);
}

int capture_write_root(const struct fsops *ops, const char *out_path, const char *real, int root_fd,
                       const struct belay_manifest_opts *opts, struct belay_manifest_stats *stats) {
    struct stat rst;
    if (ops->fstat(ops->ctx, root_fd, &rst) == -1) {
        belay_err_set(BELAY_ERR_IO, errno, "manifest: fstat scope");
        close(root_fd);
        return -1;
    }
    if (opts->expect_root && ((uint64_t)rst.st_dev != opts->root_dev || (uint64_t)rst.st_ino != opts->root_ino)) {
        belay_err_set(BELAY_ERR_INVALID, 0, "manifest: the scope %s changed during resolution", real);
        close(root_fd);
        return -1;
    }

    struct gitobj *above = NULL;        /* the repository the scope is in */
    int rc = -1;
    struct tmpdir td = { .ops = ops };
    snprintf(td.tmpl, sizeof td.tmpl, "%s.run.XXXXXX", out_path);
    {
        const char *slash = strrchr(out_path, '/');
        if (slash == NULL)            snprintf(td.dir, sizeof td.dir, ".");
        else if (slash == out_path)   snprintf(td.dir, sizeof td.dir, "/");
        else snprintf(td.dir, sizeof td.dir, "%.*s", (int)(slash - out_path), out_path);
    }
    FILE *verdicts = NULL;
    struct ixb *index = NULL;
    struct ovb *ov = NULL;
    struct belay_entry *ebuf = malloc(sizeof *ebuf);

    struct walk_ctx *wc = calloc(1, sizeof *wc);
    char *rel = malloc(PATH_CAP);
    char outtmp[PATH_MAX + 32];
    bool outtmp_live = false;   /* a temp output exists on disk and must go */
    bool probing = false;       /* ops->probe_begin ran: end it */
    char published[65] = "";    /* a sink's manifest's sha256 */
    FILE *out = NULL;
    snprintf(outtmp, sizeof outtmp, "%s.tmp.XXXXXX", out_path);

    if (wc == NULL || rel == NULL || ebuf == NULL) {
        belay_err_set(BELAY_ERR_NOMEM, 0, "manifest: out of memory");
        goto cleanup;
    }
    /* The budget is raised to hold at least one maximal record. */
    wc->runs = runs_new(opts->run_bytes == 0 ? RUN_BYTES : opts->run_bytes, PATH_CAP,
                        RECORD_MAX, cap_tmpfile, &td);
    if (wc->runs == NULL) goto cleanup;
    wc->pack = malloc(RECORD_MAX);
    wc->line = malloc(LINE_CAP);
    wc->readbuf = malloc(READ_CHUNK);
    wc->xlist = malloc(XLIST_CAP + 1);
    wc->xnames = malloc((XLIST_CAP / 2 + 1) * sizeof *wc->xnames);
    wc->xs = calloc(BELAY_EXCLUDED_MAX, sizeof *wc->xs);
    wc->xlen = calloc(opts->n_exclude_paths + 1, sizeof *wc->xlen);
    for (size_t i = 0; wc->xlen != NULL && i < opts->n_exclude_paths; i++) wc->xlen[i] = strlen(opts->exclude_paths[i]);
    wc->root_found = calloc(opts->n_roots + 1, sizeof *wc->root_found);
    wc->entered = calloc(1, sizeof *wc->entered);
    if (wc->pack == NULL || wc->line == NULL || wc->readbuf == NULL || wc->xlist == NULL ||
        wc->xnames == NULL || wc->xs == NULL || wc->xlen == NULL || wc->root_found == NULL || wc->entered == NULL) {
        belay_err_set(BELAY_ERR_NOMEM, 0, "manifest: out of memory");
        goto cleanup;
    }
    if (roots_check(opts) == -1) goto cleanup;
    wc->ops = ops;
    wc->opts = opts;
    wc->root_dev = (uint64_t)rst.st_dev;
    wc->scope = real;
    wc->scope_len = strlen(real);
    /* The root's own ctime counts: a change directly in the root moves it
     * (review 2026-10-31, Phase 5, 4: without it, mark read every file again
     * and said the clock went backwards). */
    wc->newest_ctime_ns = ident_of_stat(&rst).ctime_ns;

    /* When the walk began, on the scope filesystem's clock: the ctime of a
     * probe file beside the output, when that is on the scope's device. A
     * later mark trusts only files whose ctime is before it (previous.h). */
    int64_t walk_start_ns = 0;
    {
        FILE *probe = cap_tmpfile(&td);
        struct stat ps;
        if (probe != NULL && ops->fstat(ops->ctx, fileno(probe), &ps) == 0 &&
            (uint64_t)ps.st_dev == wc->root_dev)
            walk_start_ns = ident_of_stat(&ps).ctime_ns;
        if (probe != NULL) fclose(probe);
    }

    struct prev_info pinfo = { 0 };
    const char *prev_why = NULL;
    if (opts->previous != NULL) {
        const int pr = prev_load(ops, opts->previous, real, wc->root_dev, opts, cap_tmpfile, &td, &wc->prev, &pinfo,
                                 &prev_why);
        if (pr == -1) goto cleanup;
        wc->reference_ns = pinfo.reference_ns;
        /* V5-E7: a sealed entry is trusted only when the previous
         * manifest's sealed_key is this state's. No key here: it is not. */
        if (wc->prev != NULL && pinfo.sealed_key[0] != '\0') {
            if (opts->sealing_key_path != NULL && cap_seal_key(wc, false) == 0)
                wc->prev_key_same = strcmp(wc->sealed_key_id, pinfo.sealed_key) == 0;
            else
                belay_err_clear();      /* unreadable or absent: said when a file needs it */
        }
    }

    /* IX-1: the predecessor's index, when it is not read for the prefilter: the overlay is made from it, and a file
     * whose copy is held is hashed without writing it again (cap_file). */
    if (opts->index_dir != NULL && wc->prev == NULL && opts->previous_sha256 != NULL && strlen(opts->previous_sha256) == 64)
        wc->last = prev_open(opts->index_dir, opts->previous_sha256);

    /* Once per walk: can statx be used here, and is the scope on overlayfs?
     * (See stat_entry and the crossing rule in visit.) */
    {
        struct stat probe_st;
        bool mr, mk;
        wc->statx_ok = ops->stat_mount(ops->ctx, root_fd, "", &probe_st, &mr, &mk) == 0;
        wc->scope_overlay = ops->is_overlay(ops->ctx, root_fd);
    }

    if (opts->shadow_lines_path != NULL && opts->n_roots > 0 && opts->sealing_key_path != NULL &&
        (wc->lines = cap_lines_new()) == NULL) {
        belay_err_set(BELAY_ERR_NOMEM, 0, "manifest: out of memory");
        goto cleanup;
    }
    if (opts->store_dir != NULL || opts->n_roots > 0) {     /* claims are asked for sealing too (V5-E5) */
        wc->abs = malloc(PATH_MAX * 2);
        if (wc->abs == NULL) {
            belay_err_set(BELAY_ERR_NOMEM, 0, "manifest: out of memory");
            goto cleanup;
        }
        memcpy(wc->abs, real, wc->scope_len);
        if (opts->store_dir != NULL && store_open(ops, opts->store_dir, &wc->store) == -1) goto cleanup;
        if (opts->pack_copies && wc->store != NULL && store_pack(wc->store) == -1) goto cleanup;
        if (wc->store != NULL && opts->keep_dir != NULL) {      /* UN-K5: without it, a capture without undo's copies */
            if (store_open(ops, opts->keep_dir, &wc->keep) == -1) belay_err_clear();
            else wc->keep_total = store_size(wc->keep, &wc->keep_unwritten);
            if (wc->keep != NULL && gitmap_load(&wc->gitmap, store_dfd(wc->keep)) == -1) {
                belay_err_set(BELAY_ERR_NOMEM, 0, "manifest: out of memory");
                goto cleanup;
            }
        }
    }
    wc->stands = opts->previous_stands && wc->prev != NULL && wc->store != NULL && wc->keep != NULL && opts->n_roots == 0;
    /* Every file hashed is probed for a writer (capture.c), which needs the
     * platform prepared for it until the capture is over. */
    ops->probe_begin(ops->ctx);
    probing = true;

    /* The scope root itself is an entry, path ".". Without it a chmod or
     * chown on the root is invisible. Like every directory it is emitted
     * after its listing, so a listing that failed part way is recorded on it. */
    memset(&wc->e, 0, sizeof wc->e);
    cap_fill_from_stat(&wc->e, &rst);
    wc->extras_done = false;
    if (cap_read_extras(wc, root_fd, -1, ".", &rst) == -1) goto cleanup;
    wc->e.path[0] = '.';
    wc->e.path_len = 1;
    struct belay_entry root_e;
    memcpy(&root_e, &wc->e, sizeof root_e);
    struct listing root_seen = { 0, 0, 0 };

    /* A scope root that can be listed but not searched has contents belay
     * cannot stat: flag it, rather than fail on its first child. */
    struct stat probe;
    if (ops->fstatat(ops->ctx, root_fd, ".", &probe, AT_SYMLINK_NOFOLLOW) != 0) {
        outcome_apply(&root_e, FACET_LISTING, OUT_DENIED, &wc->tally);
    } else {
        /* With roots the scope root is on the way to them: partial, as far
         * as it could be listed (V5-E3). Its search bit counts for sealing
         * like any directory's above a file (V5-E5). */
        const struct zone top = {
            .partial = opts->n_roots > 0, .top = true, .below = opts->n_roots > 0,
            .cls = opts->n_roots > 0 ? CLS_CONTENT : CLS_WHOLE,
            .closed = opts->n_roots > 0 && !(rst.st_mode & S_IXOTH),
            .repo = wc->keep != NULL ? (above = gitobj_above(real)) : NULL,
        };
        if (above != NULL) cap_asked(wc, above, real);
        root_e.partial = top.partial;
        rel[0] = '\0';
        const int wr = cap_walk(root_fd, rel, PATH_CAP, 0, 0, wc, &root_seen, &top);
        if (wr == -1) goto cleanup;

        if (wr == W_INCOMPLETE) outcome_apply(&root_e, FACET_LISTING, OUT_CHANGED, &wc->tally);
    }
    if (cap_emit(wc, &root_e, &root_seen) == -1) goto cleanup;

    /* Every entry is recorded. Re-check them all before the output file
     * exists, so belay's own output is never seen as a change. */
    if (runs_seal(wc->runs) == -1) goto cleanup;
    verdicts = cap_tmpfile(&td);
    if (verdicts == NULL) {
        belay_err_set(BELAY_ERR_IO, errno, "manifest: cannot create temporary file");
        goto cleanup;
    }
    if (cap_recheck(wc, root_fd, ebuf, verdicts) == -1) goto cleanup;

    /* Output goes to a temporary name and is renamed into place, or to the
     * caller's sink. */
    if (opts->sink != NULL) {
        out = opts->sink->open(opts->sink->ctx);
        if (out == NULL) goto cleanup;
    } else {
        const int ofd = mkstemp(outtmp);
        if (ofd == -1) {
            belay_err_set(BELAY_ERR_IO, errno, "manifest: cannot create %s", outtmp);
            goto cleanup;
        }
        outtmp_live = true;
        out = fdopen(ofd, "wb");
        if (out == NULL) {
            belay_err_set(BELAY_ERR_IO, errno, "manifest: fdopen");
            close(ofd);
            goto cleanup;
        }
    }
    /* The header says `sealed_key` exactly when an entry is sealed (V5-3).
     * The re-check only adds `raced` or `unstable`, never takes a hash away,
     * so the entries sealed during the walk are the ones written; the output
     * pass checks the two counts agree. */
    const struct header5 v5 = { opts->roots, wc->root_found, opts->n_roots,
                                wc->sealed_entries > 0 ? wc->sealed_key_id : NULL };
    if (cap_write_header(ops, out, real, wc->xs, wc->excluded, walk_start_ns, opts, &v5, wc->line) == -1 ||
        cap_write_roots(out, &v5, wc->line) == -1)
        goto cleanup;

    /* The output pass: each entry with its re-check verdict applied, counted
     * as emitted, serialized once. */
    struct belay_manifest_stats tally = { 0 };
    struct belay_manifest_header hdr = { .hash_max_bytes = opts->hash_max_bytes };
    snprintf(hdr.scope, sizeof hdr.scope, "%s", real);
    if (runs_rewind(wc->runs) == -1) goto cleanup;
    /* A walk leaves the index of what it wrote (capture-scale SC-M3a), built
     * from the entries as they go out. It is a cache: when it cannot be
     * made, the capture is no worse, and the next one builds it. */
    if (opts->index_dir != NULL) {
        index = ixb_new(opts->index_dir, cap_tmpfile, &td, opts->run_bytes);
        if (index == NULL) belay_err_clear();
        /* IX-1: and the records that differ from the predecessor's base, an
         * overlay on it, when there is one. */
        if (index != NULL) ov = ovb_new(wc->prev != NULL ? wc->prev : wc->last, cap_tmpfile, &td);
    }
    const unsigned char *key, *val;
    uint32_t klen, vlen;
    int got;
    /* CH-17: what the previous manifest's index says of each entry, to a
     * sink that asks, in the order the lines go out. */
    struct prev_cursor pcur;
    const bool hint = opts->sink != NULL && opts->sink->entry != NULL && wc->prev != NULL;
    if (hint) prev_cursor_init(&pcur, wc->prev);
    while ((got = runs_next(wc->runs, &key, &klen, &val, &vlen)) == 1) {
        struct listing unused;
        if (cap_record_unpack(val, vlen, key, klen, ebuf, &unused) == -1) goto cleanup;
        const int v = cons_verdict_get(verdicts, key, klen);
        if (v == -1) goto cleanup;
        if (v == VERDICT_LISTING) outcome_apply(ebuf, FACET_LISTING, OUT_CHANGED, &wc->tally);
        if (v == VERDICT_ENTRY)   outcome_apply(ebuf, FACET_ENTRY, OUT_CHANGED, &wc->tally);
        /* The schema the reader enforces, enforced here first: a writer bug
         * fails this write instead of producing a manifest nothing can read. */
        if (entry_check(ebuf, entry_present(ebuf)) == -1 || entry_check_header(&hdr, ebuf) == -1) {
            char why[512];
            snprintf(why, sizeof why, "%s", belay_err_msg());
            belay_err_set(BELAY_ERR_CORRUPT, 0, "manifest: internal error, entry \"%.*s\": %s",
                          (int)ebuf->path_len, ebuf->path, why);
            goto cleanup;
        }
        outcome_count(&tally, ebuf);
        size_t llen;
        if (entry_serialize(ebuf, wc->line, LINE_CAP, &llen) == -1) goto cleanup;
        if (hint) {
            if (fflush(out) != 0) {
                belay_err_set(BELAY_ERR_IO, errno, "manifest: write failed");
                goto cleanup;
            }
            const struct prev_rec *r = prev_cursor_find(&pcur, ebuf->path, ebuf->path_len);
            const bool stored_ok = !ebuf->has_stored || (ebuf->has_hash && strcmp(ebuf->stored_hex, ebuf->sha256_hex) == 0);
            unsigned flags = 0;
            if (r != NULL && stored_ok && prev_same(wc->prev, r, ebuf)) {
                flags = BELAY_SINK_SAME;
                if (ebuf->type == BELAY_T_DIR && r->ctime_ns < wc->reference_ns) flags |= BELAY_SINK_LISTING_SAME;
            }
            opts->sink->entry(opts->sink->ctx, ebuf, flags);
        }
        if (fwrite(wc->line, 1, llen, out) != llen) {
            belay_err_set(BELAY_ERR_IO, errno, "manifest: write failed");
            goto cleanup;
        }
        if (index != NULL && ixb_add(index, ebuf) == -1) {
            belay_err_clear();
            ixb_free(index);
            index = NULL;
        }
        if (ov != NULL && (index == NULL || ovb_add(ov, ebuf) == -1)) {
            belay_err_clear();
            ovb_free(ov);
            ov = NULL;
        }
    }
    if (got == -1) goto cleanup;
    if (fgetc(verdicts) != EOF) {
        belay_err_set(BELAY_ERR_INTERNAL, 0,
                      "manifest: internal error: more re-check verdicts than records");
        goto cleanup;
    }
    if (wc->tally.invalid != 0) {
        belay_err_set(BELAY_ERR_INTERNAL, 0,
                      "manifest: internal error: %zu outcome(s) the effect table does not define",
                      wc->tally.invalid);
        goto cleanup;
    }
    if (tally.entries != runs_count(wc->runs)) {
        belay_err_set(BELAY_ERR_CORRUPT, 0,
                      "manifest: internal error, %zu entries walked but %zu written",
                      runs_count(wc->runs), tally.entries);
        goto cleanup;
    }

    /* The trailer makes a manifest self-delimiting: a file cut off at a line
     * boundary would otherwise be indistinguishable from a complete one with
     * fewer entries. It also records what the walk could not capture. */
    const size_t tv[TR_COUNT] = {
        [TR_ENTRIES] = tally.entries, [TR_VANISHED] = wc->tally.vanished,
        [TR_UNREADABLE] = tally.unreadable, [TR_UNSTABLE] = tally.unstable,
        [TR_MOUNTS] = tally.mounts, [TR_RACED] = tally.raced,
    };
    int tw = fputc('{', out) == EOF ? -1 : 0;
    for (size_t i = 0; i < TR_COUNT && tw >= 0; i++)
        tw = fprintf(out, "%s\"%s\":%zu", i ? "," : "", TRAILER_FIELDS[i].name, tv[i]);
    /* Version 2: how the walk read (test/expect/manifest-v2.md, V2-4..6).
     * The prefilter was used, or every file was read and read_all says why:
     * the previous manifest's unusability, the caller's reason, or a check. */
    const char *reference = wc->prev == NULL ? "none"
                          : pinfo.walk_start_ns > 0 ? "walk_start" : "newest_ctime";
    const char *read_all = wc->prev != NULL ? ""
                         : prev_why != NULL ? prev_why
                         : opts->full_reason != NULL ? opts->full_reason : "check";
    if (tw >= 0) {
        const size_t rl = strlen(read_all);
        if (rl >= LINE_CAP / 8 || !belay_utf8_valid(read_all, rl) ||
            belay_json_escape(wc->line, LINE_CAP, read_all, rl) == -1) {
            belay_err_set(BELAY_ERR_INVALID, 0, "manifest: the read_all reason is not short UTF-8 text");
            goto cleanup;
        }
        tw = fprintf(out, ",\"%s\":%zu,\"%s\":\"%s\",\"%s\":\"%s\"", TRAILER2_FIELDS[TR2_TRUSTED].name,
                     wc->trusted, TRAILER2_FIELDS[TR2_REFERENCE].name, reference,
                     TRAILER2_FIELDS[TR2_READ_ALL].name, wc->line);
    }
    /* Version 4: what the writer probe found, and what it could not ask. */
    if (tw >= 0)
        tw = fprintf(out, ",\"%s\":%zu,\"%s\":%zu", TRAILER4_FIELDS[TR4_WRITER_OPEN].name, tally.writer_open,
                     TRAILER4_FIELDS[TR4_UNGUARDED].name, wc->unguarded);
    /* Version 5 (V5-7 to V5-12, V5-A2): the flags counted, and a walk's
     * constants: nothing carried, no racy line. */
    if (tw >= 0)
        tw = fprintf(out, ",\"%s\":%zu,\"%s\":%zu,\"%s\":%zu,\"%s\":0,\"%s\":0", TRAILER5_FIELDS[TR5_NOT_READ].name,
                     tally.not_read, TRAILER5_FIELDS[TR5_META].name, tally.meta, TRAILER5_FIELDS[TR5_SEALED].name,
                     tally.sealed, TRAILER5_FIELDS[TR5_CARRIED].name, TRAILER5_FIELDS[TR5_RACY].name);
    if (tw >= 0 && tally.sealed != wc->sealed_entries) {
        belay_err_set(BELAY_ERR_INTERNAL, 0, "manifest: internal error: %zu sealed entries written, %zu counted",
                      tally.sealed, wc->sealed_entries);
        goto cleanup;
    }
    if (tw < 0 || fputs("}\n", out) == EOF) {
        belay_err_set(BELAY_ERR_IO, errno, "manifest: trailer write failed");
        goto cleanup;
    }

    if (opts->sink == NULL) {
        if (fflush(out) != 0 || ops->fsync(ops->ctx, fileno(out)) != 0) {
            belay_err_set(BELAY_ERR_IO, errno, "manifest: flush failed");
            goto cleanup;
        }
        const int cerr = fclose(out);
        out = NULL;
        if (cerr != 0) {
            belay_err_set(BELAY_ERR_IO, errno, "manifest: close failed");
            goto cleanup;
        }
    }
    /* The names of the copies it records survive a crash before it does, or
     * it is not published (decided 2026-10-31); their bytes are verified on
     * read (store.h). */
    if (belay_store_sync(wc->store) == -1) goto cleanup;
    /* SA-6: the per-line digests of shadow and gshadow, before the manifest
     * they belong to is published. One that cannot be written is none: a
     * diff then names no entry, and the manifest stands (R11). */
    char lines_sha[65] = "";
    if (wc->lines != NULL &&
        cap_lines_write(wc->lines, opts->shadow_lines_path, wc->have_key ? wc->sealed_key_id : "", lines_sha) == -1) {
        lines_sha[0] = '\0';
        unlink(opts->shadow_lines_path);
    }
    char sha[65] = "";
    if (opts->sink != NULL) {
        FILE *f = out;
        out = NULL;
        if (opts->sink->publish(opts->sink->ctx, f, sha) == -1) goto cleanup;
    } else {
        if (rename(outtmp, out_path) != 0) {
            belay_err_set(BELAY_ERR_IO, errno, "manifest: cannot rename into %s", out_path);
            goto cleanup;
        }
        outtmp_live = false;
        sync_dir_of(ops, out_path);
    }
    memcpy(published, sha, sizeof published);
    if (index != NULL) {                    /* named by the bytes just published */
        int whole = 1;
        if (opts->sink == NULL && prev_file_sha256(out_path, sha) == -1) whole = -1;
        else if (ov != NULL) whole = ovb_finish(ov, index, opts->index_dir, sha);
        if (whole == -1) belay_err_clear();
        if (whole == 1 && ixb_finish(index, sha, NULL, NULL, NULL) == -1) belay_err_clear();
    }

    if (stats != NULL) {
        *stats = tally;
        stats->vanished = wc->tally.vanished;
        stats->store_failed = wc->store_failed;
        memcpy(stats->shadow_lines_sha256, lines_sha, sizeof lines_sha);
        stats->excluded = wc->excluded;
        stats->prefilter = wc->prev != NULL;
        stats->prefilter_skipped = prev_why;
        stats->trusted = wc->trusted;
        stats->unguarded = wc->unguarded;
        stats->racy = wc->racy;
        stats->newest_ctime_ns = wc->newest_ctime_ns;
        stats->previous_newest_ns = wc->prev != NULL ? pinfo.newest_validated_ns : INT64_MIN;
        stats->reference_ns = wc->reference_ns;
        stats->walk_start_ns = walk_start_ns;
        snprintf(stats->reference, sizeof stats->reference, "%s", reference);
        snprintf(stats->read_all, sizeof stats->read_all, "%s", read_all);
    }
    rc = 0;

cleanup:
    if (probing) ops->probe_end(ops->ctx);
    if (out != NULL && opts->sink != NULL) opts->sink->abandon(opts->sink->ctx, out);
    else if (out != NULL) fclose(out);
    if (outtmp_live) unlink(outtmp);
    if (verdicts != NULL) fclose(verdicts);
    ovb_free(ov);
    ixb_free(index);
    free(ebuf);
    if (wc != NULL) {
        runs_free(wc->runs);
        free(wc->pack);
        free(wc->line);
        free(wc->readbuf);
        free(wc->xlist);
        free(wc->xnames);
        free(wc->xs);
        free(wc->xlen);
        free(wc->root_found);
        if (wc->entered != NULL) free(wc->entered->table);
        free(wc->entered);
        cap_wipe(wc->key, sizeof wc->key);      /* the sealing key does not outlive the capture */
        cap_lines_free(wc->lines);
        free(wc->abs);
        prev_free(wc->prev);
        prev_free(wc->last);
        belay_store_close(wc->store);
        /* undo's copies are not synced: one a power loss takes is not found at
         * its size, or not with its sha256, when it is wanted (UN-8) */
        if (wc->keep_unwritten) store_size_write(wc->keep, wc->keep_total);
        if (rc == 0 && wc->keep != NULL) {
            keep_git_written(wc);
            wc->settled.failed |= wc->store_failed > 0;
            wc->settled.proof = opts->keep_gits;
            memcpy(wc->settled.of, published, sizeof published);
            settled_write(&wc->settled, store_dfd(wc->keep));
        }
        settled_free(&wc->settled);
        belay_store_close(wc->keep);
        gitmap_free(&wc->gitmap);
    }
    free(wc);
    free(rel);
    gitobj_close(above);
    close(root_fd);
    return rc;
}

int belay_manifest_write(const char *out_path, const char *scope,
                         const struct belay_manifest_opts *opts,
                         struct belay_manifest_stats *stats) {
    return capture_write(fsops_default(), out_path, scope, opts, stats);
}
