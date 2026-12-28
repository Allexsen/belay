/*
 *  mark's prefilter (NOTES/phase5-structure.md §4; decisions Q2, Q6, Q8) at
 *  the capture level. The proof the proposal promised: a differential test
 *  -- random changes to a tree, and after each a prefiltered capture and a
 *  full one, whose entries must be the same bytes -- run with the
 *  filesystem's own timestamps and through an adapter that rounds every
 *  stat's times to 1 s and to 2 s (coarse filesystems), changing files
 *  within one tick of the previous capture, where only the racy rule
 *  catches a same-size rewrite. Then the exclusion and the root identity.
 */
#define _GNU_SOURCE
#include "belay_test.h"
#include "capture/capture.h"
#include "capture/fsops.h"

#include "belay/error.h"
#include "belay/diff.h"
#include "belay/manifest.h"
#include "capture/previous.h"

#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static char g_dir[256], g_tree[300];
static const struct fsops *g_real;
static struct fsops g_ops;
static long g_round_ns;          /* 0: the filesystem's own times */

static void round_st(struct stat *st) {
    if (g_round_ns == 0) return;
#ifdef __APPLE__
    struct timespec *m = &st->st_mtimespec, *c = &st->st_ctimespec;
#else
    struct timespec *m = &st->st_mtim, *c = &st->st_ctim;
#endif
    const long long gm = ((long long)m->tv_sec * 1000000000LL + m->tv_nsec) / g_round_ns * g_round_ns;
    const long long gc = ((long long)c->tv_sec * 1000000000LL + c->tv_nsec) / g_round_ns * g_round_ns;
    m->tv_sec = (time_t)(gm / 1000000000LL);
    m->tv_nsec = (long)(gm % 1000000000LL);
    c->tv_sec = (time_t)(gc / 1000000000LL);
    c->tv_nsec = (long)(gc % 1000000000LL);
}
static int r_stat_mount(void *ctx, int dfd, const char *name, struct stat *st, bool *mr, bool *mk) {
    const int r = g_real->stat_mount(ctx, dfd, name, st, mr, mk);
    if (r == 0) round_st(st);
    return r;
}
static int r_fstatat(void *ctx, int dfd, const char *name, struct stat *st, int flags) {
    const int r = g_real->fstatat(ctx, dfd, name, st, flags);
    if (r == 0) round_st(st);
    return r;
}
static int r_fstat(void *ctx, int fd, struct stat *st) {
    const int r = g_real->fstat(ctx, fd, st);
    if (r == 0) round_st(st);
    return r;
}

static void decorate(void) {
    g_real = fsops_default();
    g_ops = *g_real;
    g_ops.stat_mount = r_stat_mount;
    g_ops.fstatat = r_fstatat;
    g_ops.fstat = r_fstat;
}

static void writef(const char *rel, const char *data, size_t n) {
    char p[600];
    snprintf(p, sizeof p, "%s/%s", g_tree, rel);
    FILE *f = fopen(p, "wb");
    if (f == NULL) return;
    if (n && fwrite(data, 1, n, f) != n) { /* the assertions say */ }
    fclose(f);
}

/* A capture of g_tree into `out`, with `previous` (NULL: full); the previous
 * walk's start comes from its manifest's header (v2). */
static const char *g_index_dir;     /* where a prefiltered capture keeps its index; NULL: nowhere */
static int capture(const char *out, const char *previous, struct belay_manifest_stats *st) {
    char store[300];
    snprintf(store, sizeof store, "%s/store", g_dir);
    const struct belay_manifest_opts o = { .hash_max_bytes = 1u << 20, .store_max_bytes = 4096,
                                           .store_dir = store, .previous = previous,
                                           .index_dir = previous != NULL ? g_index_dir : NULL };
    return capture_write(&g_ops, out, g_tree, &o, st);
}

/* The manifest's entry lines (everything but the header). */
static char *body(const char *path) {
    FILE *f = fopen(path, "rb");
    if (f == NULL) return NULL;
    char *all = NULL;
    size_t cap = 0;
    if (getline(&all, &cap, f) == -1) { fclose(f); free(all); return NULL; }   /* the header */
    size_t n = 0, sz = 1 << 16;
    char *b = malloc(sz);
    size_t k;
    while ((k = fread(b + n, 1, sz - n, f)) > 0) {
        n += k;
        if (n == sz) b = realloc(b, sz *= 2);
    }
    b[n] = '\0';
    /* The entries only: the trailer (v2) also says how the walk read --
     * trusted, reference, read_all -- which a mark and a check differ in. */
    if (n > 0 && b[n - 1] == '\n') b[n - 1] = '\0';
    char *last = strrchr(b, '\n');
    if (last != NULL) last[1] = '\0';
    fclose(f);
    free(all);
    return b;
}

static unsigned g_seed = 20261031;
static unsigned rnd(void) { g_seed = g_seed * 1103515245u + 12345u; return g_seed >> 8; }

/* One random change to the tree: the kinds a prefilter can get wrong. */
static void mutate(void) {
    char rel[64], data[64];
    const unsigned f = rnd() % 12;
    snprintf(rel, sizeof rel, "d%u/f%u", f % 3, f);
    const unsigned op = rnd() % 7;
    if (op == 0) {                                   /* same size, new bytes: only a read sees it */
        snprintf(data, sizeof data, "content %08u", rnd() % 100000000u);
        writef(rel, data, strlen(data));
    } else if (op == 1) {                            /* another size */
        const size_t n = rnd() % 60;
        memset(data, 'a' + (int)(rnd() % 26), n);
        writef(rel, data, n);
    } else if (op == 2) {
        char p[600];
        snprintf(p, sizeof p, "%s/%s", g_tree, rel);
        if (chmod(p, (rnd() & 1) ? 0600 : 0644) != 0) { /* absent: fine */ }
    } else if (op == 3) {                            /* gone */
        char p[600];
        snprintf(p, sizeof p, "%s/%s", g_tree, rel);
        unlink(p);
    } else if (op == 4) {                            /* renamed over another */
        char a[600], b[600];
        snprintf(a, sizeof a, "%s/%s", g_tree, rel);
        snprintf(b, sizeof b, "%s/d%u/f%u", g_tree, (f + 1) % 3, (f + 5) % 12);
        if (rename(a, b) != 0) { /* absent: fine */ }
    } else if (op == 6) {                            /* the root itself: a file at its top level */
        char p[600];
        snprintf(p, sizeof p, "%s/top%u", g_tree, f % 3);
        if (rnd() & 1) unlink(p);
        else { FILE *t = fopen(p, "w"); if (t) { fputs("top", t); fclose(t); } }
    } else {                                         /* the same bytes written again */
        snprintf(data, sizeof data, "content %08u", f);
        writef(rel, data, strlen(data));
    }
}

/* A look at the tree by the index the capture `prev` left (quiet-step.md):
 * 1 when it finds everything as recorded there. */
static int look(const char *prev, uint64_t entries) {
    char sha[65];
    if (prev_file_sha256(prev, sha) == -1) return -1;
    const struct belay_manifest_opts o = { .hash_max_bytes = 1u << 20, .store_max_bytes = 4096, .previous = prev,
                                           .previous_sha256 = sha, .index_dir = g_index_dir };
    char real[PATH_MAX];
    const int fd = realpath(g_tree, real) == NULL ? -1 : open(real, O_RDONLY | O_DIRECTORY);
    return fd == -1 ? -1 : capture_look(&g_ops, real, fd, &o, entries);
}

/* Whether a diff of the two has a record. */
static bool recorded(const char *a, const char *b) {
    char out[400];
    struct belay_diff_stats ds;
    snprintf(out, sizeof out, "%s/look.diff", g_dir);
    if (belay_diff(a, b, out, NULL, &ds) == -1) { BELAY_FAIL("diff: %s", belay_err_msg()); return true; }
    return ds.records > 0;
}

/* The previous walk's start made unknown, as a capture whose output was on
 * another filesystem writes it: the header's walk_start_ns set to 0. 0, or -1. */
static int unknown_start(const char *path) {
    FILE *in = fopen(path, "r");
    if (in == NULL) return -1;
    static char text[1 << 20];
    const size_t n = fread(text, 1, sizeof text - 1, in);
    fclose(in);
    text[n] = '\0';
    char *k = strstr(text, "\"walk_start_ns\":"), *nl = strchr(text, '\n');
    if (k == NULL || nl == NULL || k > nl) return -1;
    char *d = k + strlen("\"walk_start_ns\":"), *e = d + strspn(d, "0123456789");
    if (e == d) return -1;
    *d = '0';
    memmove(d + 1, e, strlen(e) + 1);
    FILE *out = fopen(path, "w");
    if (out == NULL) return -1;
    const size_t m = strlen(text);
    const int ok = fwrite(text, 1, m, out) == m;
    return fclose(out) == 0 && ok ? 0 : -1;
}

static void fresh_tree(void) {
    char cmd[2000];
    snprintf(cmd, sizeof cmd, "rm -rf '%s' '%s/store' '%s'/*.ndjson && mkdir -p '%s/d0' '%s/d1' '%s/d2'",
             g_tree, g_dir, g_dir, g_tree, g_tree, g_tree);
    if (system(cmd) != 0) { /* the assertions say */ }
    for (unsigned f = 0; f < 12; f++) {
        char rel[32], data[32];
        snprintf(rel, sizeof rel, "d%u/f%u", f % 3, f);
        snprintf(data, sizeof data, "content %08u", f);
        writef(rel, data, strlen(data));
    }
}

/* Each step: a change, then mark against the previous manifest and a full
 * check; the two must agree on every entry. */
/* Waits for the next tick of `ns`, so the tree just written is older than
 * any capture after it: without that, a coarse run inside one tick trusts
 * nothing (correctly) and the test proves nothing. */
static void next_tick(long ns) {
    if (ns == 0) return;
    struct timespec t;
    clock_gettime(CLOCK_REALTIME, &t);
    const long long now = (long long)t.tv_sec * 1000000000LL + t.tv_nsec;
    const long long wait = ns - now % ns + 10000000LL;
    const struct timespec d = { (time_t)(wait / 1000000000LL), (long)(wait % 1000000000LL) };
    nanosleep(&d, NULL);
}

static void differential(long round_ns, int steps) {
    g_round_ns = round_ns;
    fresh_tree();
    next_tick(round_ns);
    char prev[400], mark[400], full[400];
    snprintf(prev, sizeof prev, "%s/m0.ndjson", g_dir);
    struct belay_manifest_stats st;
    REQUIRE(capture(prev, NULL, &st) == 0);
    size_t trusted = 0, racy = 0, quiet = 0;
    uint64_t entries = 0;
    for (int i = 1; i <= steps; i++) {
        /* a look needs the index the mark before it left */
        const bool looks = g_index_dir != NULL && i > 1;
        if (looks && look(prev, entries) != 1) BELAY_FAIL("step %d (round %ld ns): a look at what nobody touched", i, round_ns);
        if (rnd() % 4) mutate();
        if (rnd() % 2) mutate();
        const int as_was = looks ? look(prev, entries) : -1;
        snprintf(mark, sizeof mark, "%s/m%d.ndjson", g_dir, i);
        snprintf(full, sizeof full, "%s/f%d.ndjson", g_dir, i);
        if (capture(mark, prev, &st) != 0) { BELAY_FAIL("mark %d: %s", i, belay_err_msg()); return; }
        if (!st.prefilter) BELAY_FAIL("step %d: the prefilter was not used (%s)", i,
                                      st.prefilter_skipped ? st.prefilter_skipped : "?");
        trusted += st.trusted;
        racy += st.racy;
        entries = st.entries;
        if (capture(full, NULL, &st) != 0) { BELAY_FAIL("check %d: %s", i, belay_err_msg()); return; }
        char *a = body(mark), *b = body(full);
        if (a == NULL || b == NULL || strcmp(a, b) != 0) {
            BELAY_FAIL("step %d (round %ld ns): mark and check differ", i, round_ns);
            if (getenv("MARK_DEBUG")) {
                char cmd[1000];
                snprintf(cmd, sizeof cmd, "diff %s %s | cut -c1-400 | head -12", mark, full);
                if (system(cmd) != 0) { /* shown */ }
            }
            free(a);
            free(b);
            return;
        }
        free(a);
        free(b);
        if (looks && as_was != !recorded(prev, full))
            BELAY_FAIL("step %d (round %ld ns): a look said %d, and a diff has %s", i, round_ns, as_was, as_was ? "records" : "none");
        quiet += as_was == 1;
        snprintf(prev, sizeof prev, "%s", mark);
    }
    if (g_index_dir != NULL && (quiet == 0 || quiet == (size_t)steps - 1)) BELAY_FAIL("%zu of %d looks found nothing", quiet, steps);
    /* Not vacuous: files were trusted, and (coarse) some were racy. */
    if (trusted == 0) BELAY_FAIL("round %ld ns: no file was ever trusted", round_ns);
    if (round_ns >= 1000000000L && racy == 0) BELAY_FAIL("round %ld ns: no file was ever racy", round_ns);
}

TEST(mark_agrees_with_check_on_every_change) { differential(0, 40); }
TEST(mark_agrees_with_check_on_one_second_timestamps) { differential(1000000000L, 40); }
TEST(mark_agrees_with_check_on_two_second_timestamps) { differential(2000000000L, 40); }
/* The same with the index kept from one mark to the next (capture-scale
 * SC-M3): each mark trusts by the index the mark before it left. */
TEST(mark_agrees_with_check_by_the_index_the_last_mark_left) {
    char dir[400];
    snprintf(dir, sizeof dir, "%s/index", g_dir);
    g_index_dir = dir;
    differential(0, 120);
    differential(1000000000L, 60);
    differential(2000000000L, 60);
    g_index_dir = NULL;
    char cmd[900];
    /* one index, the last mark's: its two files, or its overlay and the
     * base's two (state-chunks.md IX-1) */
    snprintf(cmd, sizeof cmd, "x='%s' && n=$(ls \"$x\" | wc -l | tr -d ' ') && o=$(ls \"$x\" | grep -c '[.]over$' || :) && "
             "case $n.$o in 2.0|3.1) ;; *) false;; esac && rm -rf \"$x\"", dir);
    ASSERT_EQ_INT(0, system(cmd));
}

/* The rule's clauses, each: a stat field that differs, or a ctime at the
 * reference point, means the file is read. */
TEST(an_unchanged_file_is_trusted_and_a_racy_one_read) {
    g_round_ns = 0;
    fresh_tree();
    char prev[400], next[400];
    snprintf(prev, sizeof prev, "%s/p.ndjson", g_dir);
    snprintf(next, sizeof next, "%s/n.ndjson", g_dir);
    struct belay_manifest_stats st;
    /* The kernel stamps ctimes from a coarse clock (a few ms): a file
     * written in the tick the walk began is at R and read, correctly. */
    const struct timespec tick = { 0, 50000000L };
    nanosleep(&tick, NULL);
    REQUIRE(capture(prev, NULL, &st) == 0);
    REQUIRE(capture(next, prev, &st) == 0);
    ASSERT_TRUE(st.prefilter);
    ASSERT_EQ_INT(12, (int)st.trusted);                 /* all older than the previous walk's start */
    ASSERT_TRUE(st.reference_ns > st.previous_newest_ns);
    /* Coarse: the files were written in the tick the previous walk began:
     * at the reference point, so read. */
    g_round_ns = 2000000000L;
    fresh_tree();
    REQUIRE(capture(prev, NULL, &st) == 0);
    REQUIRE(capture(next, prev, &st) == 0);
    ASSERT_EQ_INT(12, (int)(st.trusted + st.racy));
    g_round_ns = 0;
}

/* Review 2026-10-31, Phase 5, 4: a change directly in the scope root moves
 * the newest ctime the walk reports -- else mark read every file again and
 * said the clock went backwards. */
TEST(a_change_in_the_root_is_the_newest_ctime) {
    g_round_ns = 0;
    fresh_tree();
    char prev[400], next[400], p[600];
    snprintf(prev, sizeof prev, "%s/p.ndjson", g_dir);
    snprintf(next, sizeof next, "%s/n.ndjson", g_dir);
    struct belay_manifest_stats st;
    snprintf(p, sizeof p, "%s/top", g_tree);
    FILE *f = fopen(p, "w");
    if (f) { fputs("t", f); fclose(f); }
    REQUIRE(capture(prev, NULL, &st) == 0);
    unlink(p);                                               /* the root's ctime moves; no file's does */
    REQUIRE(capture(next, prev, &st) == 0);
    ASSERT_TRUE(st.newest_ctime_ns >= st.previous_newest_ns);
}

/* Review 2026-10-31, Phase 5, 5: on 1-second timestamps, a file rewritten at
 * the same size during the walk, after it was read and within its own
 * ctime tick, keeps the stat the walk recorded. Every mark after must read
 * it: its ctime is not before the walk began. */
static int g_rewrite_armed;   /* 1: waiting for f0's open; 2: f0 read, rewrite at the next open */
static int rewriting_openat(void *ctx, int dfd, const char *name, int flags) {
    if (g_rewrite_armed == 2) {                              /* the walk is past d0/f0 */
        g_rewrite_armed = 0;
        writef("d0/f0", "content 9999999X", 16);
    }
    if (g_rewrite_armed == 1 && strcmp(name, "f0") == 0) g_rewrite_armed = 2;
    return g_real->openat(ctx, dfd, name, flags);
}

TEST(a_rewrite_during_the_walk_after_its_read_is_read_by_every_mark) {
    g_round_ns = 1000000000L;
    next_tick(g_round_ns);                                   /* tree, walk and rewrite in one tick */
    fresh_tree();
    char prev[400], next[400], full[400];
    snprintf(prev, sizeof prev, "%s/p.ndjson", g_dir);
    snprintf(next, sizeof next, "%s/n.ndjson", g_dir);
    snprintf(full, sizeof full, "%s/f.ndjson", g_dir);
    struct belay_manifest_stats st;
    g_ops.openat = rewriting_openat;
    g_rewrite_armed = 1;
    const int r = capture(prev, NULL, &st);
    g_ops.openat = g_real->openat;
    REQUIRE(r == 0);
    if (g_rewrite_armed) BELAY_FAIL("%s", "the rewrite never happened: the test proves nothing");
    next_tick(g_round_ns);
    REQUIRE(capture(next, prev, &st) == 0);
    REQUIRE(capture(full, NULL, &st) == 0);
    char *a = body(next), *b = body(full);
    if (a == NULL || b == NULL || strcmp(a, b) != 0) BELAY_FAIL("%s", "mark trusted a file rewritten during the walk");
    free(a);
    free(b);
    g_round_ns = 0;
}

/* Review 2026-10-31, Phase 5, 6: only the hash is reused; whether a copy is
 * kept is decided anew. A writer present at the first capture kept the copy
 * out; a store object deleted since; a claim that changed by a directory
 * rename (the file's ctime unmoved): each mark must keep the copy a full
 * capture would. */
static int g_writer_on;
static int w_writer(void *ctx, int fd) { return g_writer_on ? 1 : g_real->writer_present(ctx, fd); }

/* What the probe answers at each read's two calls, and what that records
 * (manifest-v4 V4-2, V4-4, V4-R5): `g_answers` holds the start and the end. */
static int g_answers[2], g_call;
static int scripted(void *ctx, int fd) { (void)ctx; (void)fd; return g_answers[g_call++ & 1]; }
static bool g_overlay;
static bool scripted_overlay(void *ctx, int fd) { (void)ctx; (void)fd; return g_overlay; }

TEST(the_probe_marks_on_a_writer_and_counts_what_it_could_not_ask) {
    static const struct { int start, end; bool overlay; size_t marked, unguarded; } cases[] = {
        { 0, 0, false, 0, 0 },   { 1, 0, false, 13, 0 },  { 0, 1, false, 13, 0 },  { 1, 1, false, 13, 0 },
        { -1, -1, false, 0, 13 }, { 0, -1, false, 0, 13 }, { -1, 0, false, 0, 13 },
        { -1, 1, false, 13, 0 }, { 1, -1, false, 13, 0 }, /* a writer seen outranks "cannot tell" */
        { 0, 0, true, 0, 13 },   { 1, 0, true, 13, 0 },
    };
    g_round_ns = 0;
    fresh_tree();
    static char big[8192];                  /* over store_max_bytes: no copy wanted, probed all the same */
    memset(big, 'x', sizeof big);
    writef("d0/big", big, sizeof big);
    char out[400];
    snprintf(out, sizeof out, "%s/o.ndjson", g_dir);
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        struct belay_manifest_stats st;
        g_answers[0] = cases[i].start;
        g_answers[1] = cases[i].end;
        g_call = 0;
        g_overlay = cases[i].overlay;
        g_ops.writer_present = scripted;
        g_ops.is_overlay = scripted_overlay;
        const int r = capture(out, NULL, &st);
        g_ops.writer_present = g_real->writer_present;
        g_ops.is_overlay = g_real->is_overlay;
        REQUIRE(r == 0);
        ASSERT_EQ_INT((int)cases[i].marked, (int)st.writer_open);
        ASSERT_EQ_INT((int)cases[i].unguarded, (int)st.unguarded);
    }
}

/* A hash a writer may have torn never outlives the writer through the
 * prefilter: the stat does not move under a dirty mapping (V4-R6). */
TEST(a_marked_entry_is_never_trusted_by_a_mark) {
    g_round_ns = 0;
    fresh_tree();
    static char big[8192];                  /* too large to store: a text file without a copy is read anyway */
    memset(big, 'x', sizeof big);
    writef("d0/big", big, sizeof big);
    usleep(30000);                     /* before the walk's start, whatever the tick: not racy */
    char prev[400], next[400];
    snprintf(prev, sizeof prev, "%s/p.ndjson", g_dir);
    snprintf(next, sizeof next, "%s/n.ndjson", g_dir);
    struct belay_manifest_stats st;
    g_ops.writer_present = w_writer;
    g_writer_on = 1;
    const int r = capture(prev, NULL, &st);
    g_writer_on = 0;
    g_ops.writer_present = g_real->writer_present;
    REQUIRE(r == 0);
    ASSERT_EQ_INT(13, (int)st.writer_open);
    usleep(30000);                     /* past the reference point, whatever the tick */
    REQUIRE(capture(next, prev, &st) == 0);
    ASSERT_EQ_INT(0, (int)st.trusted);
    ASSERT_EQ_INT(0, (int)st.writer_open);
}

/* A hard link's unmarked name does not speak for the inode (V4-R6), whichever
 * name was read first, nor when the marked name is raced as well. */
static ino_t g_watch_ino;
static int g_watch_calls, g_watch_from;
static int nth_read_of_ino(void *ctx, int fd) {
    (void)ctx;
    struct stat s;
    if (fstat(fd, &s) != 0 || s.st_ino != g_watch_ino) return 0;
    const int k = g_watch_calls++;
    return k >= g_watch_from && k < g_watch_from + 2;
}
TEST(a_hard_link_of_a_marked_entry_is_not_trusted_either) {
    static const struct { int from; bool raced; } cases[] = { { 0, false }, { 2, false }, { 0, true }, { 2, true } };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        g_round_ns = 0;
        fresh_tree();
        static char big[8192];
        memset(big, 'x', sizeof big);
        writef("d0/big", big, sizeof big);
        char a[500], b[500], prev[400], next[400], cmd[1400];
        snprintf(a, sizeof a, "%s/d0/big", g_tree);
        snprintf(b, sizeof b, "%s/d1/big", g_tree);
        REQUIRE(link(a, b) == 0);
        usleep(30000);
        struct stat s;
        REQUIRE(stat(a, &s) == 0);
        snprintf(prev, sizeof prev, "%s/p.ndjson", g_dir);
        snprintf(next, sizeof next, "%s/n.ndjson", g_dir);
        struct belay_manifest_stats st;
        g_watch_ino = s.st_ino;
        g_watch_calls = 0;
        g_watch_from = cases[i].from;
        g_ops.writer_present = nth_read_of_ino;
        const int r = capture(prev, NULL, &st);
        g_ops.writer_present = g_real->writer_present;
        REQUIRE(r == 0);
        ASSERT_EQ_INT(1, (int)st.writer_open);
        if (cases[i].raced) {           /* no real writer makes this: the format allows it */
            snprintf(cmd, sizeof cmd, "sed -e 's/\"writer_open\":true/\"raced\":true,\"writer_open\":true/' "
                     "-e 's/\"raced\":0,\"trusted\"/\"raced\":1,\"trusted\"/' '%s' > '%s.new' && mv '%s.new' '%s'",
                     prev, prev, prev, prev);
            REQUIRE(system(cmd) == 0);
        }
        usleep(30000);
        REQUIRE(capture(next, prev, &st) == 0);
        ASSERT_EQ_INT(12, (int)st.trusted);         /* the small files; neither name of the inode */
    }
}

TEST(a_mark_keeps_the_copies_a_full_capture_would) {
    g_round_ns = 0;
    fresh_tree();
    char prev[400], next[400], full[400], cmd[1400];
    snprintf(prev, sizeof prev, "%s/p.ndjson", g_dir);
    snprintf(next, sizeof next, "%s/n.ndjson", g_dir);
    snprintf(full, sizeof full, "%s/f.ndjson", g_dir);
    struct belay_manifest_stats st;
    g_ops.writer_present = w_writer;
    g_writer_on = 1;                                         /* every copy kept out */
    const int r = capture(prev, NULL, &st);
    g_writer_on = 0;
    g_ops.writer_present = g_real->writer_present;
    REQUIRE(r == 0);
    REQUIRE(capture(next, prev, &st) == 0);
    REQUIRE(capture(full, NULL, &st) == 0);
    char *a = body(next), *b = body(full);
    if (a == NULL || b == NULL || strcmp(a, b) != 0) BELAY_FAIL("%s", "a writer at the first capture: mark differs");
    free(a); free(b);

    snprintf(cmd, sizeof cmd, "rm -rf '%s/store'", g_dir);    /* every object gone */
    if (system(cmd) != 0) { /* the assertions say */ }
    snprintf(prev, sizeof prev, "%s", full);
    REQUIRE(capture(next, prev, &st) == 0);
    REQUIRE(capture(full, NULL, &st) == 0);
    a = body(next); b = body(full);
    if (a == NULL || b == NULL || strcmp(a, b) != 0) BELAY_FAIL("%s", "store objects gone: mark differs");
    free(a); free(b);

    /* A writer present at the mark, not at the capture before it: no copy
     * recorded, as a full capture with that writer records none. */
    REQUIRE(capture(prev, NULL, &st) == 0);
    g_ops.writer_present = w_writer;
    g_writer_on = 1;
    const int rm = capture(next, prev, &st);
    const int rf = capture(full, NULL, &st);
    g_writer_on = 0;
    g_ops.writer_present = g_real->writer_present;
    REQUIRE(rm == 0 && rf == 0);
    a = body(next); b = body(full);
    if (a == NULL || b == NULL || strcmp(a, b) != 0) BELAY_FAIL("%s", "a writer at the mark: mark differs");
    free(a); free(b);

    /* A large file, unclaimed, then claimed by pip's RECORD rule through a
     * directory rename: stored whatever its size once claimed. */
    snprintf(cmd, sizeof cmd, "mkdir -p '%s/staging' && head -c 9000 /dev/zero | tr '\\\\0' x > '%s/staging/RECORD'",
             g_tree, g_tree);
    if (system(cmd) != 0) { /* the assertions say */ }
    REQUIRE(capture(full, NULL, &st) == 0);
    snprintf(prev, sizeof prev, "%s", full);
    snprintf(cmd, sizeof cmd, "mv '%s/staging' '%s/foo-1.0.dist-info'", g_tree, g_tree);
    if (system(cmd) != 0) { /* the assertions say */ }
    REQUIRE(capture(next, prev, &st) == 0);
    REQUIRE(capture(full, NULL, &st) == 0);
    a = body(next); b = body(full);
    if (a == NULL || b == NULL || strcmp(a, b) != 0) BELAY_FAIL("%s", "a claim by rename: mark differs");
    if (b != NULL && strstr(b, "\"path\":\"foo-1.0.dist-info/RECORD\"") != NULL && strstr(b, "\"stored\"") == NULL)
        BELAY_FAIL("%s", "the claimed RECORD was not stored by the full capture either");
    free(a); free(b);
}

/* A small unclaimed binary file has no copy, as a full capture keeps none:
 * mark trusts it after reading its first SNIFF_BYTES, not the whole file
 * (measured 2026-10-31: the Go tree's 756 such files were read on every
 * mark). A small text file without a copy is read whole and stored. */
TEST(a_small_binary_file_without_a_copy_is_trusted) {
    g_round_ns = 0;
    fresh_tree();
    writef("d0/bin", "ab\0cd", 5);
    const struct timespec tick = { 0, 50000000L };
    nanosleep(&tick, NULL);
    char prev[400], next[400], full[400];
    snprintf(prev, sizeof prev, "%s/p.ndjson", g_dir);
    snprintf(next, sizeof next, "%s/n.ndjson", g_dir);
    snprintf(full, sizeof full, "%s/f.ndjson", g_dir);
    struct belay_manifest_stats st;
    REQUIRE(capture(prev, NULL, &st) == 0);
    REQUIRE(capture(next, prev, &st) == 0);
    ASSERT_EQ_INT(13, (int)st.trusted);
    REQUIRE(capture(full, NULL, &st) == 0);
    char *a = body(next), *b = body(full);
    if (a == NULL || b == NULL || strcmp(a, b) != 0) BELAY_FAIL("%s", "mark and check differ");
    free(a);
    free(b);
}

/* Decision 2026-11-01, 2: without the previous walk's start (belay's
 * state on another filesystem), mark falls back to the newest recorded
 * ctime -- sound on fine-grained timestamps, not on coarse ones. When every
 * recorded ctime has a zero nanosecond part, it reads every file, and says
 * why. */
TEST(the_fallback_reads_everything_on_coarse_timestamps) {
    char prev[400], next[400];
    snprintf(prev, sizeof prev, "%s/p.ndjson", g_dir);
    snprintf(next, sizeof next, "%s/n.ndjson", g_dir);
    struct belay_manifest_stats st;
    g_round_ns = 1000000000L;
    fresh_tree();
    next_tick(g_round_ns);
    REQUIRE(capture(prev, NULL, &st) == 0);
    REQUIRE(unknown_start(prev) == 0);                  /* the walk's start unknown */
    REQUIRE(capture(next, prev, &st) == 0);
    ASSERT_TRUE(!st.prefilter);
    ASSERT_TRUE(st.prefilter_skipped != NULL && strstr(st.prefilter_skipped, "coarse") != NULL);
    g_round_ns = 0;
    fresh_tree();
    const struct timespec tick = { 0, 50000000L };
    nanosleep(&tick, NULL);
    REQUIRE(capture(prev, NULL, &st) == 0);
    REQUIRE(unknown_start(prev) == 0);
    REQUIRE(capture(next, prev, &st) == 0);
    ASSERT_TRUE(st.prefilter);                          /* fine-grained: the fallback stands */
    ASSERT_TRUE(st.reference_ns == st.previous_newest_ns);
}

/* Decision 2026-11-01, 6: a reflog is kept up to 16 MiB, whatever
 * store_max_bytes says (4,096 here): a 100,000-byte reflog is stored. */
TEST(a_reflog_is_kept_past_the_store_limit) {
    g_round_ns = 0;
    fresh_tree();
    char cmd[1400], out[400];
    snprintf(cmd, sizeof cmd, "mkdir -p '%s/r/.git/logs' && head -c 100000 /dev/zero | tr '\\0' x > '%s/r/.git/logs/HEAD' "
             "&& head -c 100000 /dev/zero | tr '\\0' y > '%s/r/plain.txt'", g_tree, g_tree, g_tree);
    if (system(cmd) != 0) { /* the assertions say */ }
    snprintf(out, sizeof out, "%s/c.ndjson", g_dir);
    struct belay_manifest_stats st;
    REQUIRE(capture(out, NULL, &st) == 0);
    char *b = body(out);
    REQUIRE(b != NULL);
    const char *log = strstr(b, "\"path\":\"r/.git/logs/HEAD\""), *plain = strstr(b, "\"path\":\"r/plain.txt\"");
    REQUIRE(log != NULL && plain != NULL);
    const char *log_end = strchr(log, '\n'), *plain_end = strchr(plain, '\n');
    const char *ls = strstr(log, "\"stored\""), *ps = strstr(plain, "\"stored\"");
    ASSERT_TRUE(ls != NULL && ls < log_end);                      /* claimed: kept */
    ASSERT_TRUE(ps == NULL || ps > plain_end);                    /* unclaimed, over 4,096: not */
    free(b);
    /* The bound itself (review 2026-11-01): exactly 16 MiB is kept, a byte
     * more is not. */
    snprintf(cmd, sizeof cmd, "mkdir -p '%s/r/.git/logs/refs/heads' && "
             "head -c 16777216 /dev/zero | tr '\\0' x > '%s/r/.git/logs/refs/heads/at' && "
             "head -c 16777217 /dev/zero | tr '\\0' x > '%s/r/.git/logs/refs/heads/over'", g_tree, g_tree, g_tree);
    if (system(cmd) != 0) { /* the assertions say */ }
    char store[300];
    snprintf(store, sizeof store, "%s/store", g_dir);
    const struct belay_manifest_opts cli = { .hash_max_bytes = BELAY_HASH_MAX_BYTES_DEFAULT,   /* the CLI's limits */
                                             .store_max_bytes = 4096, .store_dir = store };
    REQUIRE(capture_write(&g_ops, out, g_tree, &cli, &st) == 0);
    b = body(out);
    REQUIRE(b != NULL);
    const char *at = strstr(b, "\"path\":\"r/.git/logs/refs/heads/at\""),
               *over = strstr(b, "\"path\":\"r/.git/logs/refs/heads/over\"");
    REQUIRE(at != NULL && over != NULL);
    const char *at_s = strstr(at, "\"stored\""), *over_s = strstr(over, "\"stored\"");
    ASSERT_TRUE(at_s != NULL && at_s < strchr(at, '\n'));
    ASSERT_TRUE(over_s == NULL || over_s > strchr(over, '\n'));
    free(b);
}

/* The edit the next test makes, in C (BSD sed has no portable -i): the
 * line of path "m" gets a ctime with a nanosecond part, loses its iflags
 * (a mount root carries none) and gains "mount":true; the trailer counts it.
 * 0, or -1. */
static int mount_edit(const char *path) {
    FILE *in = fopen(path, "r");
    if (in == NULL) return -1;
    static char text[1 << 16], line[4096];
    size_t w = 0;
    int edited = 0;
    while (fgets(line, sizeof line, in) != NULL) {
        char *nl = strchr(line, '\n');
        if (nl != NULL) *nl = '\0';
        if (strstr(line, "\"path\":\"m\"") != NULL) {
            char *c = strstr(line, "\"ctime_ns\":"), *f = strstr(line, ",\"iflags\":");
            if (c == NULL) break;
            c += strlen("\"ctime_ns\":");
            char *end = c + strspn(c, "0123456789");
            if (end - c < 9) break;
            memcpy(end - 3, "123", 3);                       /* ...000000000 -> ...000000123 */
            if (f != NULL) memmove(f, f + 1 + strcspn(f + 1, ",}"), strlen(f + 1 + strcspn(f + 1, ",}")) + 1);
            const size_t l = strlen(line);
            if (l == 0 || line[l - 1] != '}') break;
            snprintf(line + l - 1, sizeof line - l + 1, ",\"mount\":true}");
            edited++;
        } else {
            char *m = strstr(line, "\"mounts\":0");
            if (m != NULL) { m[9] = '1'; edited++; }
        }
        w += (size_t)snprintf(text + w, sizeof text - w, "%s\n", line);
        if (w >= sizeof text) break;
    }
    fclose(in);
    if (edited != 2 || w >= sizeof text) return -1;
    FILE *out = fopen(path, "w");
    if (out == NULL) return -1;
    const int ok = fwrite(text, 1, w, out) == w;
    return fclose(out) == 0 && ok ? 0 : -1;
}

/* Review 2026-11-01, D1: a mount root's ctime is the mounted filesystem's,
 * so a fine one does not make a coarse scope fine. The previous manifest is
 * edited by hand: its leaf directory m becomes a mount root with a ctime
 * that has a nanosecond part. */
TEST(a_mount_root_does_not_make_a_coarse_scope_fine) {
    char prev[400], next[400], cmd[2000];
    snprintf(prev, sizeof prev, "%s/p.ndjson", g_dir);
    snprintf(next, sizeof next, "%s/n.ndjson", g_dir);
    struct belay_manifest_stats st;
    g_round_ns = 1000000000L;
    fresh_tree();
    snprintf(cmd, sizeof cmd, "mkdir '%s/m'", g_tree);
    if (system(cmd) != 0) { /* the assertions say */ }
    next_tick(g_round_ns);
    REQUIRE(capture(prev, NULL, &st) == 0);
    REQUIRE(mount_edit(prev) == 0);
    struct belay_manifest_reader *rd = NULL;                  /* still a valid manifest */
    REQUIRE(belay_manifest_open(prev, &rd) == 0);
    static struct belay_entry e;
    int got;
    while ((got = belay_manifest_next(rd, &e)) == 1) { }
    belay_manifest_close(rd);
    if (got != 0) { BELAY_FAIL("the edited manifest: %s", belay_err_msg()); belay_err_clear(); }
    REQUIRE(got == 0);
    snprintf(cmd, sizeof cmd, "grep -q '\"path\":\"m\".*000000123.*\"mount\":true' '%s'", prev);
    REQUIRE(system(cmd) == 0);
    REQUIRE(unknown_start(prev) == 0);
    REQUIRE(capture(next, prev, &st) == 0);
    ASSERT_TRUE(!st.prefilter);
    if (st.prefilter_skipped == NULL || strstr(st.prefilter_skipped, "coarse") == NULL)
        BELAY_FAIL("not refused as coarse: %s", st.prefilter_skipped ? st.prefilter_skipped : "(used)");
    g_round_ns = 0;
}

/* The first and last lines of a manifest, into h and t. */
static void ends(const char *path, char *h, size_t hc, char *t, size_t tc) {
    h[0] = t[0] = '\0';
    FILE *f = fopen(path, "r");
    if (f == NULL) return;
    static char line[1 << 16];
    bool first = true;
    while (fgets(line, sizeof line, f) != NULL) {
        const size_t l = strlen(line);
        if (first) { memcpy(h, line, l < hc ? l : hc - 1); h[l < hc ? l : hc - 1] = '\0'; }
        memcpy(t, line, l < tc ? l : tc - 1);
        t[l < tc ? l : tc - 1] = '\0';
        first = false;
    }
    fclose(f);
}

/* Manifest v2 (test/expect/manifest-v2.md, V2-3..6): the trailer says how
 * the walk read, the header when it began -- for a check, a full walk with
 * the caller's reason, and a mark. */
TEST(the_v2_trailer_says_how_the_walk_read) {
    g_round_ns = 0;
    fresh_tree();
    const struct timespec tick = { 0, 50000000L };
    nanosleep(&tick, NULL);
    char prev[400], next[400], h[4096], t[4096], store[300];
    snprintf(prev, sizeof prev, "%s/p.ndjson", g_dir);
    snprintf(next, sizeof next, "%s/n.ndjson", g_dir);
    snprintf(store, sizeof store, "%s/store", g_dir);
    struct belay_manifest_stats st;
    REQUIRE(capture(prev, NULL, &st) == 0);
    ends(prev, h, sizeof h, t, sizeof t);
    ASSERT_TRUE(strstr(h, "{\"belay_manifest\":5,") == h);
    ASSERT_TRUE(strstr(h, ",\"excluded\":[],\"walk_start_ns\":") != NULL && strstr(h, "\"walk_start_ns\":0}") == NULL);
    ASSERT_TRUE(strstr(t, ",\"trusted\":0,\"reference\":\"none\",\"read_all\":\"check\",\"writer_open\":0,\"unguarded\":") != NULL);
    REQUIRE(capture(next, prev, &st) == 0);
    ends(next, h, sizeof h, t, sizeof t);
    ASSERT_TRUE(strstr(t, ",\"trusted\":12,\"reference\":\"walk_start\",\"read_all\":\"\",\"writer_open\":0,") != NULL);
    ASSERT_EQ_STR("walk_start", st.reference);
    const struct belay_manifest_opts why = { .hash_max_bytes = 1u << 20, .store_max_bytes = 4096,
                                             .store_dir = store, .full_reason = "asked for (--full)" };
    REQUIRE(capture_write(&g_ops, next, g_tree, &why, &st) == 0);
    ends(next, h, sizeof h, t, sizeof t);
    ASSERT_TRUE(strstr(t, ",\"trusted\":0,\"reference\":\"none\",\"read_all\":\"asked for (--full)\",\"writer_open\":0,") != NULL);
    /* without the walk's start: the newest-ctime reference, said */
    REQUIRE(unknown_start(prev) == 0);
    REQUIRE(capture(next, prev, &st) == 0);
    ends(next, h, sizeof h, t, sizeof t);
    ASSERT_TRUE(strstr(t, "\"reference\":\"newest_ctime\",\"read_all\":\"\",\"writer_open\":0,") != NULL);
}

/* V2-2 (excluded's reason): a path configured for the scope is not walked,
 * nor anything below it, and is named in the header with what was there --
 * beside belay's own state directory. */
TEST(an_excluded_path_is_not_walked_and_is_named) {
    g_round_ns = 0;
    fresh_tree();
    char out[400], h[4096], t[4096], store[300], sd[700];
    snprintf(out, sizeof out, "%s/x.ndjson", g_dir);
    snprintf(store, sizeof store, "%s/store", g_dir);
    snprintf(sd, sizeof sd, "%s/d2", g_tree);
    struct stat sds;
    REQUIRE(stat(sd, &sds) == 0);
    static const char *const ex[] = { "d1", "d0/f3", "nothing/here" };
    const struct belay_manifest_opts o = { .hash_max_bytes = 1u << 20, .store_max_bytes = 4096, .store_dir = store,
                                           .exclude = true, .exclude_dev = (uint64_t)sds.st_dev,
                                           .exclude_ino = (uint64_t)sds.st_ino,
                                           .exclude_paths = ex, .n_exclude_paths = 3 };
    struct belay_manifest_stats st;
    REQUIRE(capture_write(&g_ops, out, g_tree, &o, &st) == 0);
    ends(out, h, sizeof h, t, sizeof t);
    char want[400];
    snprintf(want, sizeof want, "\"excluded\":[{\"path\":\"d0/f3\",\"reason\":\"user\",\"dev\":%llu,\"ino\":",
             (unsigned long long)sds.st_dev);
    ASSERT_TRUE(strstr(h, want) != NULL);
    ASSERT_TRUE(strstr(h, "{\"path\":\"d1\",\"reason\":\"user\",") != NULL);
    ASSERT_TRUE(strstr(h, "{\"path\":\"d2\",\"reason\":\"state_dir\",") != NULL);
    ASSERT_TRUE(strstr(h, "nothing/here") == NULL);                    /* nothing was there: no blind spot */
    char *b = body(out);
    REQUIRE(b != NULL);
    ASSERT_TRUE(strstr(b, "\"path\":\"d1") == NULL && strstr(b, "\"path\":\"d2") == NULL);
    ASSERT_TRUE(strstr(b, "\"path\":\"d0/f3\"") == NULL && strstr(b, "\"path\":\"d0/f0\"") != NULL);
    free(b);
    ASSERT_EQ_INT(3, (int)st.excluded);
    struct belay_manifest_reader *rd = NULL;                          /* and it reads back */
    REQUIRE(belay_manifest_open(out, &rd) == 0);
    ASSERT_EQ_INT(3, (int)belay_manifest_header(rd)->n_excluded);
    static struct belay_entry e;
    int got;
    while ((got = belay_manifest_next(rd, &e)) == 1) { }
    ASSERT_EQ_INT(0, got);
    belay_manifest_close(rd);
}

/* S3 (M3): a file rewritten at the same size with its mtime put back -- the
 * classic case only ctime reveals -- is read, and its new hash recorded. */
TEST(a_same_size_rewrite_with_its_mtime_restored_is_read) {
    g_round_ns = 0;
    fresh_tree();
    char prev[400], next[400], full[400], p[600];
    snprintf(prev, sizeof prev, "%s/p.ndjson", g_dir);
    snprintf(next, sizeof next, "%s/n.ndjson", g_dir);
    snprintf(full, sizeof full, "%s/f.ndjson", g_dir);
    struct belay_manifest_stats st;
    REQUIRE(capture(prev, NULL, &st) == 0);
    snprintf(p, sizeof p, "%s/d0/f0", g_tree);
    struct stat before;
    REQUIRE(stat(p, &before) == 0);
    writef("d0/f0", "CONTENT 0000000X", 16);                 /* same size, other bytes */
#ifdef __APPLE__
    const struct timespec t[2] = { before.st_atimespec, before.st_mtimespec };
#else
    const struct timespec t[2] = { before.st_atim, before.st_mtim };
#endif
    REQUIRE(utimensat(AT_FDCWD, p, t, 0) == 0);               /* mtime put back; ctime moves */
    REQUIRE(capture(next, prev, &st) == 0);
    REQUIRE(capture(full, NULL, &st) == 0);
    char *a = body(next), *b = body(full);
    ASSERT_TRUE(a != NULL && b != NULL && strcmp(a, b) == 0);
    free(a);
    free(b);
}

/* A previous manifest with other limits, or another scope's, is not used:
 * a full walk, said. */
TEST(an_unusable_previous_manifest_means_a_full_walk) {
    g_round_ns = 0;
    fresh_tree();
    char prev[400], next[400], store[300];
    snprintf(prev, sizeof prev, "%s/p.ndjson", g_dir);
    snprintf(next, sizeof next, "%s/n.ndjson", g_dir);
    snprintf(store, sizeof store, "%s/store", g_dir);
    struct belay_manifest_stats st;
    const struct belay_manifest_opts other = { .hash_max_bytes = 100, .store_max_bytes = 4096, .store_dir = store };
    REQUIRE(capture_write(&g_ops, prev, g_tree, &other, &st) == 0);
    REQUIRE(capture(next, prev, &st) == 0);
    ASSERT_FALSE(st.prefilter);
    ASSERT_TRUE(st.prefilter_skipped != NULL && strstr(st.prefilter_skipped, "limits") != NULL);
    ASSERT_EQ_INT(0, (int)st.trusted);
}

/* Q8's inputs: the walk reports the newest ctime it saw and the previous
 * manifest's, so a caller can tell ctime went backwards. */
TEST(the_walk_reports_the_newest_ctime_it_saw) {
    g_round_ns = 0;
    fresh_tree();
    char prev[400], next[400];
    snprintf(prev, sizeof prev, "%s/p.ndjson", g_dir);
    snprintf(next, sizeof next, "%s/n.ndjson", g_dir);
    struct belay_manifest_stats st;
    REQUIRE(capture(prev, NULL, &st) == 0);
    const int64_t first = st.newest_ctime_ns;
    REQUIRE(capture(next, prev, &st) == 0);
    ASSERT_TRUE(first > 0 && st.newest_ctime_ns == first);
    ASSERT_TRUE(st.previous_newest_ns == first);
}

/* Q6: a directory excluded by identity is not walked; its name stays in its
 * parent's listing, so the parent is not "unstable". */
TEST(an_excluded_directory_is_not_recorded) {
    g_round_ns = 0;
    fresh_tree();
    char p[600], out[400];
    snprintf(p, sizeof p, "%s/.belay-state", g_tree);
    mkdir(p, 0700);
    snprintf(p, sizeof p, "%s/.belay-state/secret", g_tree);
    FILE *f = fopen(p, "w");
    if (f) { fputs("x", f); fclose(f); }
    snprintf(p, sizeof p, "%s/.belay-state", g_tree);
    struct stat sd;
    REQUIRE(stat(p, &sd) == 0);
    snprintf(out, sizeof out, "%s/x.ndjson", g_dir);
    const struct belay_manifest_opts o = { .hash_max_bytes = 1u << 20, .exclude = true,
                                           .exclude_dev = (uint64_t)sd.st_dev, .exclude_ino = (uint64_t)sd.st_ino };
    struct belay_manifest_stats st;
    REQUIRE(capture_write(&g_ops, out, g_tree, &o, &st) == 0);
    ASSERT_EQ_INT(1, (int)st.excluded);
    ASSERT_EQ_INT(0, (int)st.unstable);
    char *b = body(out);
    REQUIRE(b != NULL);
    ASSERT_TRUE(strstr(b, ".belay-state") == NULL);
    free(b);
}

/* §5.1.1: the root the caller resolved must be the one the walk opens. */
TEST(a_root_that_is_not_the_one_resolved_is_refused) {
    g_round_ns = 0;
    fresh_tree();
    struct stat sd;
    REQUIRE(stat(g_tree, &sd) == 0);
    char out[400];
    snprintf(out, sizeof out, "%s/r.ndjson", g_dir);
    const struct belay_manifest_opts o = { .hash_max_bytes = 1u << 20, .expect_root = true,
                                           .root_dev = (uint64_t)sd.st_dev, .root_ino = (uint64_t)sd.st_ino + 1 };
    ASSERT_EQ_INT(-1, capture_write(&g_ops, out, g_tree, &o, NULL));
    ASSERT_EQ_INT(BELAY_ERR_INVALID, belay_err_code());
    ASSERT_TRUE(strstr(belay_err_msg(), "changed during resolution") != NULL);
    ASSERT_TRUE(access(out, F_OK) != 0);
    belay_err_clear();
}

int main(void) {
    snprintf(g_dir, sizeof g_dir, "/tmp/belay_mark_%d", (int)getpid());
    snprintf(g_tree, sizeof g_tree, "%s/by/tree", g_dir);   /* through a link, as macOS's /tmp is */
    mkdir(g_dir, 0700);
    char by[300];
    snprintf(by, sizeof by, "%s/by", g_dir);
    if (symlink(".", by) == -1) return 1;
    decorate();
    RUN(mark_agrees_with_check_on_every_change);
    RUN(mark_agrees_with_check_on_one_second_timestamps);
    RUN(mark_agrees_with_check_on_two_second_timestamps);
    RUN(mark_agrees_with_check_by_the_index_the_last_mark_left);
    RUN(an_unchanged_file_is_trusted_and_a_racy_one_read);
    RUN(a_same_size_rewrite_with_its_mtime_restored_is_read);
    RUN(a_change_in_the_root_is_the_newest_ctime);
    RUN(a_rewrite_during_the_walk_after_its_read_is_read_by_every_mark);
    RUN(a_mark_keeps_the_copies_a_full_capture_would);
    RUN(the_probe_marks_on_a_writer_and_counts_what_it_could_not_ask);
    RUN(a_marked_entry_is_never_trusted_by_a_mark);
    RUN(a_hard_link_of_a_marked_entry_is_not_trusted_either);
    RUN(a_small_binary_file_without_a_copy_is_trusted);
    RUN(the_fallback_reads_everything_on_coarse_timestamps);
    RUN(a_reflog_is_kept_past_the_store_limit);
    RUN(a_mount_root_does_not_make_a_coarse_scope_fine);
    RUN(the_v2_trailer_says_how_the_walk_read);
    RUN(an_excluded_path_is_not_walked_and_is_named);
    RUN(an_unusable_previous_manifest_means_a_full_walk);
    RUN(the_walk_reports_the_newest_ctime_it_saw);
    RUN(an_excluded_directory_is_not_recorded);
    RUN(a_root_that_is_not_the_one_resolved_is_refused);
    char cmd[300];
    snprintf(cmd, sizeof cmd, "rm -rf '%s'", g_dir);
    if (system(cmd) != 0) { /* best effort */ }
    return belay_test_report();
}
