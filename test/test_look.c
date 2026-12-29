/*
 *  A step that finds nothing changed (test/expect/quiet-step.md), and what
 *  a capture does not open (test/expect/edit-step.md ES-4). Two records of
 *  one tree are kept side by side: in one every step captures and opens every
 *  file, as before the pins, in the other a step looks first and a capture
 *  takes what the record before stands for. Whatever is done to the tree, the
 *  two must say the same at every step, and record the same entries.
 */
#define _GNU_SOURCE
#include "belay_test.h"
#include "belay/error.h"
#include "belay/hash.h"
#include "capture/capture.h"
#include "capture/fsops.h"
#include "capture/store_internal.h"
#include "cli/cli.h"
#include "cli/state.h"
#include "watch/ledger.h"
#include "watch/run.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>

#ifdef __APPLE__
#define st_atim st_atimespec
#define st_mtim st_mtimespec
#endif

static char g_dir[256], g_scope[300], g_state[2][300];
static char *g_out, *g_err;

static int belay(int state, ...) {
    char *argv[32] = { "belay" };
    int argc = 1;
    va_list ap;
    va_start(ap, state);
    const char *a;
    while (argc < 31 && (a = va_arg(ap, const char *)) != NULL) argv[argc++] = (char *)a;
    va_end(ap);
    free(g_out);
    free(g_err);
    size_t on, en;
    FILE *out = open_memstream(&g_out, &on), *err = open_memstream(&g_err, &en);
    setenv("BELAY_STATE_DIR", g_state[state], 1);
    state_no_look = state_no_stand = state == 1;
    const int rc = cli_main(argc, argv, out, err);
    state_no_look = state_no_stand = false;
    fclose(out);
    fclose(err);
    return rc;
}
#define STEP(state, session, ...) belay(state, "watch", "step", "--scope", g_scope, "--session", session, ##__VA_ARGS__, NULL)

static void sh(const char *fmt, ...) {
    char cmd[4096];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(cmd, sizeof cmd, fmt, ap);
    va_end(ap);
    if (system(cmd) != 0) { /* the assertions say */ }
}

static long number_of(const char *fmt, ...) {
    char cmd[4096], buf[64] = "";
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(cmd, sizeof cmd, fmt, ap);
    va_end(ap);
    FILE *p = popen(cmd, "r");
    if (p != NULL) {
        if (fgets(buf, sizeof buf, p) == NULL) buf[0] = '\0';
        pclose(p);
    }
    return atol(buf);
}

static long checkpoints(int state) { return number_of("ls '%s'/scopes/*/checkpoints | wc -l", g_state[state]); }

static void fresh(void) {
    sh("chmod -R u+rwx '%s' 2>/dev/null; rm -rf '%s' '%s' '%s'; mkdir -p '%s/src/deep' '%s/lib' && mkdir -m 700 '%s' '%s'", g_dir, g_scope,
       g_state[0], g_state[1], g_scope, g_scope, g_state[0], g_state[1]);
    sh("cd '%s' && for i in 1 2 3 4 5; do echo a$i > src/f$i; echo b$i > src/deep/g$i; done; echo l > lib/l; ln -s src/f1 link; ln -s ../elsewhere out; echo top > top", g_scope);
}

/* A record whose session has begun, and a tree older than its checkpoint. */
static void started(void) {
    fresh();
    usleep(20000);
    STEP(0, "s", "--first-ok");
}

/* ---- QS-1, QS-4, QS-7 ---- */

TEST(a_step_that_finds_nothing_changed_writes_no_checkpoint) {
    started();
    const long was = checkpoints(0);
    char before[4200];
    snprintf(before, sizeof before, "cd '%s'/scopes/* && find . -path ./watch -prune -o -type f -exec cksum {} + | sort | cksum | cut -d' ' -f1 | tail -c 9", g_state[0]);
    const long sum = number_of("%s", before);
    for (int i = 0; i < 20; i++) {
        ASSERT_EQ_INT(0, STEP(0, "s"));
        ASSERT_EQ_STR("", g_out);
        ASSERT_EQ_STR("", g_err);
    }
    ASSERT_EQ_INT((int)was, (int)checkpoints(0));
    ASSERT_TRUE(sum == number_of("%s", before));
    ASSERT_EQ_INT(21, (int)number_of("cat '%s'/scopes/*/watch/ledger-* | grep -c '\"t\":\"step\"'", g_state[0]));
    /* and what comes after it is found, and is its own step's */
    ASSERT_EQ_INT(0, STEP(0, "s", "--begin", "c1"));
    sh("echo more >> '%s/top'", g_scope);
    ASSERT_EQ_INT(0, STEP(0, "s", "--finish", "c1"));
    ASSERT_EQ_STR("belay: 1 change: top modified\n", g_out);
    ASSERT_EQ_INT((int)was + 1, (int)checkpoints(0));
}

TEST(a_directorys_times_alone_are_nothing) {
    started();
    const long was = checkpoints(0);
    sh("cd '%s/src' && echo x > tmp1 && rm tmp1", g_scope);
    ASSERT_EQ_INT(0, STEP(0, "s"));
    ASSERT_EQ_STR("", g_out);
    ASSERT_EQ_INT((int)was, (int)checkpoints(0));
    /* its mode is something */
    sh("chmod 700 '%s/src'", g_scope);
    ASSERT_EQ_INT(0, STEP(0, "s"));
    ASSERT_TRUE(strstr(g_out, "src metadata changed") != NULL);
}

/* QS-10: a step that says nothing waits for no disk. A sync here would fail. */
TEST(a_quiet_step_syncs_nothing) {
    started();
    STEP(0, "s");
    ledger_fail_sync_at = 1;
    ASSERT_EQ_INT(0, STEP(0, "s"));
    ledger_fail_sync_at = 0;
    ASSERT_EQ_STR("", g_err);
    ASSERT_EQ_INT(3, (int)number_of("cat '%s'/scopes/*/watch/ledger-* | grep -c '\"t\":\"step\"'", g_state[0]));
    /* one that says something does, and says when it could not */
    sh("echo more >> '%s/top'", g_scope);
    ledger_fail_sync_at = 1;
    ASSERT_TRUE(STEP(0, "s") != 0);
    ledger_fail_sync_at = 0;
}

/* The same rule on the line alone: each thing a step can say makes it one
 * that is synced, and so does each other type of line. */
TEST(each_thing_a_step_says_is_synced) {
    started();
    struct scope sc;
    struct state st;
    struct ledger l;
    setenv("BELAY_STATE_DIR", g_state[0], 1);
    REQUIRE(scope_resolve(g_scope, &sc) == 0 && state_open(&sc, true, &st, NULL) == 0 && ledger_open(&st, true, &l) == 0);
    static struct wflag flag = { .text = (char *)"a flag" };
    static char *trouble[] = { (char *)"a trouble" };
    enum { QUIET, FIRST, CHANGED, FLAG, CUT_FLAG, CUT_NOTE, TROUBLE, ROOTS, SECTION, ROWS };
    for (int row = QUIET; row < ROWS; row++) {
        struct wstep s = { .session = "s", .ns = l.st.cursor_ns, .from = 1, .to = 1 };
        if (row == FIRST) s.from = 0;       /* no checkpoint before */
        if (row == CHANGED) s.to = 2;
        if (row == FLAG) { s.flags = &flag; s.n_flags = 1; }
        if (row == CUT_FLAG) s.cut_flag[0] = 1;
        if (row == CUT_NOTE) s.cut_note[WK_COUNT - 1] = 1;
        if (row == TROUBLE) { s.trouble = trouble; s.n_trouble = 1; }
        if (row == ROOTS) s.roots = (char *)"+etc";
        if (row == SECTION) { snprintf(s.sec_file, sizeof s.sec_file, "receipt"); s.sec_len = 1; }
        ledger_fail_sync_at = 1;
        const int rc = ledger_append_step(&l, &s);
        ledger_fail_sync_at = 0;
        if (rc != (row == QUIET ? 0 : -1)) BELAY_FAIL("row %d: %d", row, rc);
    }
    static const char *const TYPES[] = { "attempt", "open", "close", "mark", "shown", "undo", "trouble", "walk" };
    for (size_t i = 0; i < sizeof TYPES / sizeof *TYPES; i++) {
        ledger_fail_sync_at = 1;
        const int rc = ledger_append(&l, TYPES[i], "s", l.st.cursor_ns, "", NULL);
        ledger_fail_sync_at = 0;
        if (rc != (i == 0 ? 0 : -1)) BELAY_FAIL("%s: %d", TYPES[i], rc);
    }
    belay_err_clear();
    ledger_close(&l);
    state_close(&st);
}

/* LN-12: "put back" is said of the checkpoint the session began at, and of no
 * other that has its number. */
TEST(a_start_checkpoint_that_is_another_one_puts_nothing_back) {
    for (int other = 0; other < 2; other++) {
        started();
        sh("cp '%s/top' '%s.top'; echo more >> '%s/top'", g_scope, g_scope, g_scope);
        STEP(0, "s");
        if (other) sh("cd '%s'/scopes/*/checkpoints/1 && chmod u+w meta.json && sed -i.was 's/\"created_ns\":[0-9]*/\"created_ns\":5/' meta.json", g_state[0]);
        sh("cat '%s.top' > '%s/top'", g_scope, g_scope);
        ASSERT_EQ_INT(0, STEP(0, "s"));
        ASSERT_EQ_STR("", g_err);
        ASSERT_EQ_STR(other ? "belay: outside tool calls: 1 change: top modified\n" : "belay: outside tool calls: top put back (as before step 1)\n", g_out);
    }
}

/* ES-6: a step reads the checkpoints it names, whatever else is kept: one
 * whose meta.json is damaged stops what lists them, not a step. */
TEST(a_step_reads_only_the_checkpoints_it_names) {
    started();
    for (int i = 0; i < 4; i++) { sh("echo %d >> '%s/top'", i, g_scope); STEP(0, "s"); }
    ASSERT_EQ_INT(5, (int)checkpoints(0));
    sh("cd '%s'/scopes/*/checkpoints && chmod u+w 3/meta.json && echo '{' > 3/meta.json", g_state[0]);
    ASSERT_EQ_INT(4, belay(0, "log", "--scope", g_scope, NULL));
    ASSERT_EQ_INT(0, STEP(0, "s"));
    ASSERT_EQ_STR("", g_err);
    sh("echo again >> '%s/top'", g_scope);
    ASSERT_EQ_INT(0, STEP(0, "s"));
    ASSERT_EQ_STR("belay: outside tool calls: 1 change: top modified\n", g_out);
    /* another session's first step too, and one that puts a file back as its session's start had it */
    ASSERT_EQ_INT(0, STEP(0, "t", "--first-ok"));
    ASSERT_EQ_INT(0, STEP(0, "t"));
    ASSERT_EQ_STR("", g_err);
}

/* ---- QS-2: when a step captures though nothing changed ---- */

TEST(a_step_that_must_capture_does) {
    started();
    long was = checkpoints(0);
#define CAPTURES(why) do { if (checkpoints(0) != was + 1) BELAY_FAIL("no checkpoint: %s", why); was = checkpoints(0); } while (0)
    STEP(0, "other", "--first-ok");
    CAPTURES("a session's first step");
    belay(0, "mark", "--scope", g_scope, NULL);
    was = checkpoints(0);
    STEP(0, "s");
    CAPTURES("the cursor's is not the newest checkpoint");
    STEP(0, "s");
    ASSERT_EQ_INT((int)was, (int)checkpoints(0));
    sh("rm '%s'/scopes/*/index/*", g_state[0]);
    STEP(0, "s");
    CAPTURES("no index");
    belay(0, "exclude", "--scope", g_scope, "--add", "lib", NULL);
    STEP(0, "s");
    CAPTURES("other excludes");
    STEP(0, "s");
    ASSERT_EQ_INT((int)was, (int)checkpoints(0));
    /* what is excluded is not looked at */
    sh("echo x >> '%s/lib/l'", g_scope);
    STEP(0, "s");
    ASSERT_EQ_INT((int)was, (int)checkpoints(0));
    /* nor is it nothing that another directory, or none, is where it was */
    sh("mv '%s/lib' '%s/away' && mkdir '%s/lib'", g_scope, g_dir, g_scope);
    STEP(0, "s");
    CAPTURES("another directory at an excluded path");
    sh("rmdir '%s/lib'", g_scope);
    STEP(0, "s");
    CAPTURES("nothing at an excluded path");
    /* a capture cut short, whose directory has no meta.json */
    sh("cd '%s'/scopes/*/checkpoints && mkdir $(($(ls | sort -n | tail -1) + 1))", g_state[0]);
    was = checkpoints(0);
    STEP(0, "s");
    CAPTURES("a capture that did not end");
#undef CAPTURES
}

TEST(every_file_is_still_read_every_fifty_steps) {
    started();
    for (int i = 0; i < 49; i++) STEP(0, "s");
    ASSERT_EQ_INT(1, (int)checkpoints(0));
    STEP(0, "s");
    ASSERT_EQ_INT(2, (int)checkpoints(0));
    belay(0, "log", "--scope", g_scope, NULL);
    ASSERT_TRUE(strstr(g_out, "every file read (every 50 marks)") != NULL);
}

/* ---- QS-5: whatever is done, the two records say the same ---- */

static unsigned g_seed;
static unsigned rnd(unsigned n) {
    g_seed = g_seed * 1103515245u + 12345u;
    return (g_seed >> 16) % n;
}

static const char *const NAMES[] = { "top", "link", "out", "src/f1", "src/f2", "src/f3", "src/deep/g1", "src/deep/g2", "lib/l", "lib/new", "src/new", "src/deep/new", "new" };
#define N_NAMES (sizeof NAMES / sizeof NAMES[0])

static void put(const char *p, const char *bytes, int flags) {
    const int fd = open(p, O_WRONLY | O_CREAT | O_NOFOLLOW | flags, 0644);
    if (fd == -1) return;
    if (write(fd, bytes, strlen(bytes)) == -1) { /* the records say */ }
    close(fd);
}

static const char *const OPS[] = {
    "nothing", "append", "same size, mtime put back", "rewritten as it was", "chmod", "attribute", "attribute gone", "removed", "made", "renamed",
    "swapped", "hard link", "link retargeted", "temporary", "directory made", "directory gone", "directory's times", "written through a mapping",
    "removed and made again", "a file's directory", "touched", "replaced by a link", "unreadable", "readable" };
#define N_OPS (sizeof OPS / sizeof OPS[0])

static void act(unsigned op, const char *p, const char *q) {
    struct stat st;
    char buf[600];
    switch (op) {
    case 0: break;
    case 1: put(p, "more\n", O_APPEND); break;
    case 2:
        if (lstat(p, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0) {
            const struct timespec t[2] = { st.st_atim, st.st_mtim };
            const int fd = open(p, O_WRONLY | O_NOFOLLOW);
            const char c = (char)('A' + rnd(26));
            if (fd != -1) { if (pwrite(fd, &c, 1, 0) != 1) { /* said */ } futimens(fd, t); close(fd); }
        }
        break;
    case 3: snprintf(buf, sizeof buf, "test -f '%s' && cp '%s' '%s/copy' && cat '%s/copy' > '%s'", p, p, g_dir, g_dir, p); sh("%s", buf); break;
    case 4: chmod(p, rnd(2) ? 0644 : 0755); break;
#ifdef __APPLE__
    case 5: snprintf(buf, sizeof buf, "%u", rnd(3)); setxattr(p, "user.a", buf, 1, 0, XATTR_NOFOLLOW); break;
    case 6: removexattr(p, "user.a", XATTR_NOFOLLOW); break;
#else
    case 5: snprintf(buf, sizeof buf, "%u", rnd(3)); lsetxattr(p, "user.a", buf, 1, 0); break;
    case 6: lremovexattr(p, "user.a"); break;
#endif
    case 7: unlink(p); break;
    case 8: put(p, "made\n", O_EXCL); break;
    case 9: if (lstat(p, &st) == 0 && !S_ISDIR(st.st_mode)) rename(p, q); break;
    case 10: snprintf(buf, sizeof buf, "%s/x", g_scope); if (access(p, F_OK) == 0 && access(q, F_OK) == 0) { rename(p, buf); rename(q, p); rename(buf, q); } break;
    case 11: if (link(p, q) == -1) { /* there is one */ } break;
    case 12: if (lstat(p, &st) == 0 && S_ISLNK(st.st_mode)) { unlink(p); if (symlink(rnd(2) ? "src/f1" : "src/f2", p) == -1) { /* said */ } } break;
    case 13: snprintf(buf, sizeof buf, "%s.tmp", p); put(buf, "t\n", 0); unlink(buf); break;
    case 14: snprintf(buf, sizeof buf, "%s/dir%u", g_scope, rnd(2)); mkdir(buf, 0755); break;
    case 15: snprintf(buf, sizeof buf, "%s/dir%u", g_scope, rnd(2)); rmdir(buf); break;
    case 16: snprintf(buf, sizeof buf, "%s/src", g_scope); utimes(buf, NULL); break;
    case 17: {
        const int fd = open(p, O_RDWR | O_NOFOLLOW);
        if (fd != -1 && fstat(fd, &st) == 0 && st.st_size > 0) {
            char *m = mmap(NULL, (size_t)st.st_size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
            if (m != MAP_FAILED) { m[0] = (char)('a' + rnd(26)); msync(m, (size_t)st.st_size, MS_SYNC); munmap(m, (size_t)st.st_size); }
        }
        if (fd != -1) close(fd);
        break;
    }
    case 18: snprintf(buf, sizeof buf, "test -f '%s' && cp '%s' '%s/copy' && rm '%s' && cp '%s/copy' '%s'", p, p, g_dir, p, g_dir, p); sh("%s", buf); break;
    case 19: snprintf(buf, sizeof buf, "%s/src/deep", g_scope); if (rnd(2)) sh("mv '%s' '%s/moved' 2>/dev/null", buf, g_scope); else sh("mv '%s/moved' '%s' 2>/dev/null", g_scope, buf); break;
    case 20: utimes(p, NULL); break;
    case 21: if (lstat(p, &st) == 0 && S_ISREG(st.st_mode)) { unlink(p); if (symlink("src/f1", p) == -1) { /* said */ } } break;
    case 22: if (lstat(p, &st) == 0 && S_ISREG(st.st_mode)) chmod(p, 0); break;
    case 23: if (lstat(p, &st) == 0 && S_ISREG(st.st_mode)) chmod(p, 0644); break;
    default: break;
    }
}

TEST(two_records_of_one_tree_say_the_same) {
    const char *more = getenv("BELAY_LOOK_ROUNDS");
    const int rounds = more != NULL ? atoi(more) : 400;
    const char *seed = getenv("BELAY_LOOK_SEED");
    g_seed = seed != NULL ? (unsigned)strtoul(seed, NULL, 10) : 1;
    fresh();
    for (int s = 0; s < 2; s++) STEP(s, "s", "--first-ok");
    int quiet = 0;
    for (int i = 0; i < rounds; i++) {
        char p[400], q[400], did[256] = "";
        for (unsigned k = 1 + rnd(2); k > 0; k--) {     /* at the pace of a program: within a tick of the last capture too */
            const unsigned op = rnd(3) == 0 ? 0 : rnd(N_OPS), a = rnd(N_NAMES), b = rnd(N_NAMES);
            snprintf(p, sizeof p, "%s/%s", g_scope, NAMES[a]);
            snprintf(q, sizeof q, "%s/%s", g_scope, NAMES[b]);
            act(op, p, q);
            snprintf(did + strlen(did), sizeof did - strlen(did), "%s (%s, %s); ", OPS[op], NAMES[a], NAMES[b]);
        }
        char *said[2];
        const long was = checkpoints(0);
        for (int s = 0; s < 2; s++) {
            STEP(s, "s");
            said[s] = strdup(g_out);
        }
        if (said[0][0] != '\0' && checkpoints(0) == was) BELAY_FAIL("round %d, %s: a line and no checkpoint", i, did);
        if (strcmp(said[0], said[1]) != 0)
            BELAY_FAIL("round %d, %s\nwith a look: %swithout:     %s", i, did, said[0][0] != '\0' ? said[0] : "nothing\n", said[1][0] != '\0' ? said[1] : "nothing\n");
        if (checkpoints(0) != was) {                    /* ES-4: entry for entry the same record, `stored` too */
            for (int s = 0; s < 2; s++) {
                belay(s, "manifest", "--scope", g_scope, NULL);
                char *e = strchr(g_out, '\n');           /* the header has the capture's time; the trailer its counts */
                e = e != NULL ? strdup(e) : strdup("");
                char *t = strstr(e, "\n{\"belay_manifest_end\"");
                if (t != NULL) *t = '\0';
                free(said[s]);
                said[s] = e;
            }
            if (strcmp(said[0], said[1]) != 0) BELAY_FAIL("round %d, %s: the two records differ\n%s\n%s", i, did, said[0], said[1]);
        } else {
            quiet++;
        }
        free(said[0]);
        free(said[1]);
        if (belay_current_failed) i = rounds;
    }
    if (quiet < rounds / 5) BELAY_FAIL("only %d of %d steps were quiet", quiet, rounds);
    /* and the receipts, but for when and which checkpoints */
    for (int s = 0; s < 2; s++) {
        belay(s, "watch", "receipt", "--scope", g_scope, NULL);
        char path[400];
        snprintf(path, sizeof path, "%s/receipt%d", g_dir, s);
        FILE *f = fopen(path, "w");
        fputs(g_out, f);
        fclose(f);
        /* where there are no leases a receipt says how many files each capture hashed without one: the
         * capture's own work, not the tree's state, and a capture that opens less hashes fewer (QS-1) */
        sh("sed -e 's/checkpoint [0-9]*//g' -e 's/^==== [^ ]*//' -e '/^  hashed with no check for a concurrent writer: /d' '%s' > '%s.n'", path, path);
    }
    if (number_of("cmp -s '%s/receipt0.n' '%s/receipt1.n'; echo $?", g_dir, g_dir) != 0) {
        BELAY_FAIL("the receipts differ%s", ":");
        sh("diff '%s/receipt0.n' '%s/receipt1.n' | head -20", g_dir, g_dir);
    }
    ASSERT_TRUE(checkpoints(0) < checkpoints(1));
}

/* ---- QS-6, QS-8: through a file system that counts, and acts at a call ---- */

static const struct fsops *g_real;
static struct fsops g_ops;
/* The step looks in a process of its own: what is counted there is read here. */
static struct counts { long stats, opens, reads, at; unsigned long copies; } *g_n;
static char g_act[400];

/* Each entry is asked for by one of two calls: where there is no statx, as on
 * macOS or an old kernel (here: made so), by fstatat. */
static bool g_no_statx;

static void counted(void) { if (++g_n->stats == g_n->at) sh("%s", g_act); }
static int o_stat_mount(void *c, int dfd, const char *n, struct stat *st, bool *mr, bool *mk) {
    if (g_no_statx) { errno = ENOSYS; return -1; }
    counted();
    return g_real->stat_mount(c, dfd, n, st, mr, mk);
}
static int o_fstatat(void *c, int dfd, const char *n, struct stat *st, int f) {
    if (g_no_statx) counted();
    return g_real->fstatat(c, dfd, n, st, f);
}
static int o_openat(void *c, int dfd, const char *n, int f) { g_n->opens++; return g_real->openat(c, dfd, n, f); }
static ssize_t o_read(void *c, int fd, void *b, size_t n) { g_n->reads++; return g_real->read(c, fd, b, n); }

static void through_ops(bool statx) {
    struct stat st;
    bool mr, mk;
    g_real = fsops_default();
    g_no_statx = !statx || (g_real->stat_mount(g_real->ctx, AT_FDCWD, "/", &st, &mr, &mk) == -1 && errno == ENOSYS);
    g_ops = *g_real;
    g_ops.stat_mount = o_stat_mount;
    g_ops.fstatat = o_fstatat;
    g_ops.openat = o_openat;
    g_ops.read = o_read;
    if (g_n == NULL) g_n = mmap(NULL, sizeof *g_n, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    memset(g_n, 0, sizeof *g_n);
    state_fsops = &g_ops;
}

TEST(a_file_as_recorded_costs_one_call) {
    fresh();
    sh("cd '%s' && mkdir many && cd many && for i in $(seq 1 300); do echo $i > $i; done", g_scope);
    usleep(20000);
    STEP(0, "s", "--first-ok");
    for (int statx = 1; statx >= 0; statx--) {
        through_ops(statx);
        STEP(0, "s");
        state_fsops = NULL;
        ASSERT_EQ_INT(1, (int)checkpoints(0));
        /* the tree: 311 files, 2 links, 4 directories, the top; one more call asks whether statx is there */
        if (g_n->stats < 317 || g_n->stats > 319) BELAY_FAIL("%ld calls, statx %d", g_n->stats, statx);
        ASSERT_EQ_INT(5, (int)g_n->opens);         /* the top and each directory */
        ASSERT_EQ_INT(0, (int)g_n->reads);
    }
}

TEST(a_change_while_it_looks_is_the_next_steps) {
    int during = 0;
    for (int at = 1; at <= 36; at++) {              /* each call, with statx and without */
        for (int file = 0; file < 3; file++) {
            static const char *const F[] = { "top", "src/f3", "src/deep/g5" };
            started();
            through_ops(at <= 18);
            g_n->at = at <= 18 ? at : at - 18;
            snprintf(g_act, sizeof g_act, "echo changed >> '%s/%s'", g_scope, F[file]);
            STEP(0, "s");
            state_fsops = NULL;
            char *first = strdup(g_out);
            STEP(0, "s");
            /* in the step it happened in, or in the next: once, and never in neither */
            const bool a = strstr(first, F[file]) != NULL, b = strstr(g_out, F[file]) != NULL;
            during += g_n->stats >= g_n->at;
            if (g_n->stats >= g_n->at && a == b) BELAY_FAIL("%s changed at call %d: %s", F[file], at, a ? "said twice" : "said by no step");
            free(first);
            if (belay_current_failed) at = file = 99;
        }
    }
    if (!belay_current_failed) ASSERT_TRUE(during >= 90);       /* 17 or 18 calls a look: nearly every one was hit */
}

/* ---- QS-9: a copy for undo that is due ---- */

TEST(an_object_git_drops_outside_the_directory_is_copied_at_the_next_step) {
    char top[400];
    fresh();
    snprintf(top, sizeof top, "%s/repo", g_dir);
    sh("rm -rf '%s'; mkdir -p '%s/in' && cd '%s' && git init -q && git config user.name t && git config user.email t@example.invalid && "
       "head -c 70000 /dev/zero | tr '\\0' x > in/big && printf '\\0' >> in/big && git add -A && git commit -qm one", top, top, top);
    char scope[500];
    snprintf(scope, sizeof scope, "%s", g_scope);
    snprintf(g_scope, sizeof g_scope, "%s/in", top);
    usleep(20000);
    STEP(0, "s", "--first-ok");
    STEP(0, "s");
    static const char *const COPIES = "find '%s'/scopes/*/keep -path '*/[0-9a-f][0-9a-f]/*' -type f | wc -l";
    ASSERT_EQ_INT(1, (int)checkpoints(0));
    ASSERT_EQ_INT(0, (int)number_of(COPIES, g_state[0]));
    sh("cd '%s' && f=$(git rev-parse HEAD:in/big) && rm -f .git/objects/$(echo $f | cut -c1-2)/$(echo $f | cut -c3-)", top);
    STEP(0, "s");
    ASSERT_EQ_INT(2, (int)checkpoints(0));
    ASSERT_EQ_INT(1, (int)number_of(COPIES, g_state[0]));
    STEP(0, "s");
    ASSERT_EQ_INT(2, (int)checkpoints(0));
    snprintf(g_scope, sizeof g_scope, "%s", scope);
}

/* ---- ES-4: what a capture does not open ---- */

/* The files opened by a step after one edit of `top`, through the counting file system. */
static long opens_of_an_edit(void) {
    sh("echo more >> '%s/top'", g_scope);
    through_ops(true);
    ASSERT_EQ_INT(0, STEP(0, "s"));
    state_fsops = NULL;
    ASSERT_EQ_STR("belay: outside tool calls: 1 change: top modified\n", g_out);
    return g_n->opens;
}

TEST(a_capture_opens_what_changed_and_the_directories) {
    fresh();
    sh("cd '%s' && mkdir many && cd many && for i in $(seq 1 300); do echo $i > $i; done; printf 'b\\0b' > bin", g_scope);
    usleep(20000);
    STEP(0, "s", "--first-ok");
    usleep(20000);
    const long few = opens_of_an_edit();
    /* the look and the capture each open the top and 4 directories; the capture `top`, the re-check the
     * directories again, a few of the state's; none of the other 312 files */
    if (few > 40) BELAY_FAIL("%ld files opened", few);
    belay(0, "log", "--scope", g_scope, "--json", NULL);
    ASSERT_TRUE(strstr(g_out, "\"trusted\":312") != NULL);
    /* not when another release's rules said what is kept: every file is asked again, once */
    sh("cd '%s'/scopes/*/keep && sed -i.was 's/^rules .*/rules 0.0.0/' settled && rm settled.was", g_state[0]);
    if (opens_of_an_edit() < 300) BELAY_FAIL("%ld files opened under another release's record", g_n->opens);
    if (opens_of_an_edit() > 40) BELAY_FAIL("%ld files opened after it", g_n->opens);
    /* nor when the record is not the previous manifest's */
    belay(0, "mark", "--scope", g_scope, NULL);
    if (opens_of_an_edit() < 300) BELAY_FAIL("%ld files opened after a mark between", g_n->opens);
}

TEST(a_copy_that_is_gone_is_made_again_by_the_next_capture) {
    static const char *const BOTH[] = { "store", "keep" };
    fresh();
    sh("printf 'b\\0inary' > '%s/lib/bin'", g_scope);
    usleep(20000);
    STEP(0, "s", "--first-ok");
    ASSERT_EQ_INT(12, (int)number_of("find '%s' -path '*/store/[0-9a-f][0-9a-f]/*' -type f | wc -l", g_state[0]));
    ASSERT_EQ_INT(1, (int)number_of("find '%s' -path '*/keep/[0-9a-f][0-9a-f]/*' -type f | wc -l", g_state[0]));
    for (int k = 0; k < 2; k++) {
        /* every copy of that store but the edited file's */
        sh("find '%s' -path '*/%s/*' -path '*/[0-9a-f][0-9a-f]/*' -type f -exec chmod u+w {} + -exec rm {} +", g_state[0], BOTH[k]);
        usleep(20000);
        sh("echo again%d >> '%s/top'", k, g_scope);
        ASSERT_EQ_INT(0, STEP(0, "s"));
        /* the store has its 12 and the edited one again; undo's store the binary file's */
        ASSERT_EQ_INT(k == 0 ? 12 : 1, (int)number_of("find '%s' -path '*/%s/[0-9a-f][0-9a-f]/*' -type f | wc -l", g_state[0], BOTH[k]));
    }
}

/* The files of each store, by name and size, as one number a `long` of 32 bits holds. */
static long copies_sum(void) {
    return number_of("cd '%s'/scopes/*/ && find store keep -path '*/[0-9a-f][0-9a-f]/*' -type f -exec cksum {} + | sort | cksum | cut -d' ' -f1 | tail -c 9", g_state[0]);
}

/* A full read (every 50th step) finds the copies it wants by the bytes' name and writes none of them again: a project of
 * 66,000 files wrote 3.4 GB each time and threw it away. It still reads every file once, and copies what is missing. */
TEST(a_full_read_writes_no_copy_that_is_there) {
    fresh();
    sh("cd '%s' && for i in 1 2 3 4 5 6; do printf 'b\\000%%s' $i > lib/bin$i; done && head -c 300000 /dev/zero > lib/zeros && "
       "git init -q && git config user.name t && git config user.email t@example.invalid && git add lib/bin1 lib/bin2 && git commit -qm one", g_scope);
    usleep(20000);
    STEP(0, "s", "--first-ok");
    const long sum = copies_sum(), named = number_of("cat '%s'/scopes/*/keep/git | wc -l", g_state[0]);
    REQUIRE(named >= 7);
    REQUIRE(number_of("find '%s' -path '*/keep/[0-9a-f][0-9a-f]/*' -type f | wc -l", g_state[0]) > 4);
    for (int round = 0; round < 3; round++) {
        for (int i = 0; i < 49; i++) STEP(0, "s");
        if (round == 1) {               /* two copies gone, one of each store: made again, and nothing else */
            sh("cd '%s'/scopes/*/ && for d in store keep; do rm -f \"$(find $d -path '*/[0-9a-f][0-9a-f]/*' -type f | sort | head -1)\"; done", g_state[0]);
            ASSERT_TRUE(copies_sum() != sum);
        }
        if (round == 2) sh("rm '%s'/scopes/*/keep/git", g_state[0]);     /* what git calls each content: worked out again */
        through_ops(true);
        store_begun = &g_n->copies;
        STEP(0, "s");
        store_begun = NULL;
        state_fsops = NULL;
        belay(0, "log", "--scope", g_scope, NULL);
        ASSERT_EQ_INT(round + 1, (int)number_of("cat '%s'/scopes/*/checkpoints/*/meta.json | grep -c 'every 50 marks'", g_state[0]));
        if (round < 2) ASSERT_EQ_INT(round == 1 ? 2 : 0, (int)g_n->copies);
        ASSERT_EQ_INT((int)named, (int)number_of("cat '%s'/scopes/*/keep/git | wc -l", g_state[0]));
        ASSERT_TRUE(g_n->reads > 20);
        ASSERT_TRUE(copies_sum() == sum);
    }
}

/* What the full read is for: a file whose bytes changed and nothing else of it did. The file system here says of `top`
 * what it said before, so the copy it had looks right until the bytes are read. */
static struct stat g_was;
static bool g_lie;
static void lied(struct stat *st) {
    if (g_lie && st->st_ino == g_was.st_ino && st->st_dev == g_was.st_dev) *st = g_was;
}
static int l_fstat(void *c, int fd, struct stat *st) { const int r = g_real->fstat(c, fd, st); if (r == 0) lied(st); return r; }
static int l_fstatat(void *c, int dfd, const char *n, struct stat *st, int f) { const int r = g_real->fstatat(c, dfd, n, st, f); if (r == 0) lied(st); return r; }
static int l_stat_mount(void *c, int dfd, const char *n, struct stat *st, bool *mr, bool *mk) {
    const int r = g_real->stat_mount(c, dfd, n, st, mr, mk);
    if (r == 0) lied(st);
    return r;
}

TEST(a_full_read_copies_a_change_nothing_else_shows) {
    for (int binary = 0; binary < 2; binary++) {
        fresh();
        char top[400];
        snprintf(top, sizeof top, "%s/top", g_scope);
        sh("printf '%s' > '%s'", binary ? "a\\0one" : "a one", top);
        usleep(20000);
        STEP(0, "s", "--first-ok");
        REQUIRE(stat(top, &g_was) == 0);
        sh("printf '%s' > '%s'", binary ? "a\\0two" : "a two", top);
        through_ops(true);
        g_ops = *g_real;
        g_ops.fstat = l_fstat;
        g_ops.fstatat = l_fstatat;
        g_ops.stat_mount = l_stat_mount;
        g_lie = true;
        state_fsops = &g_ops;
        for (int i = 0; i < 49; i++) STEP(0, "s");
        ASSERT_EQ_INT(1, (int)checkpoints(0));
        g_n->copies = 0;
        store_begun = &g_n->copies;
        STEP(0, "s");
        store_begun = NULL;
        g_lie = false;
        state_fsops = NULL;
        ASSERT_TRUE(strstr(g_out, "top modified") != NULL);
        ASSERT_EQ_INT(1, (int)g_n->copies);
        char hex[65];
        uint8_t d[BELAY_SHA256_DIGEST_LEN];
        struct belay_sha256 c;
        belay_sha256_init(&c);
        belay_sha256_update(&c, binary ? "a\0two" : "a two", 5);
        belay_sha256_final(&c, d);
        belay_hex_encode(hex, d, sizeof d);
        ASSERT_EQ_INT(1, (int)number_of("ls '%s'/scopes/*/%s/%.2s/%s | wc -l", g_state[0], binary ? "keep" : "store", hex, hex + 2));
    }
}

/* A file someone holds open for writing and has not written since the record:
 * no write can have happened without its ctime (manifest-v4), so it is as it was. */
TEST(a_file_held_open_and_not_written_is_as_recorded) {
    started();
    char p[400];
    snprintf(p, sizeof p, "%s/src/f2", g_scope);
    const int fd = open(p, O_WRONLY | O_APPEND);
    REQUIRE(fd != -1);
    sh("echo more >> '%s/top'", g_scope);
    ASSERT_EQ_INT(0, STEP(0, "s"));
    ASSERT_EQ_STR("belay: outside tool calls: 1 change: top modified\n", g_out);
    /* written: said */
    if (write(fd, "x", 1) != 1) BELAY_FAIL("%s", "write");
    ASSERT_EQ_INT(0, STEP(0, "s"));
    ASSERT_TRUE(strstr(g_out, "src/f2") != NULL);
    close(fd);
}

int main(void) {
    snprintf(g_dir, sizeof g_dir, "/tmp/belay_look_%ld", (long)getpid());
    if (mkdir(g_dir, 0700) == -1) return 1;
    snprintf(g_scope, sizeof g_scope, "%s/proj", g_dir);
    for (int s = 0; s < 2; s++) snprintf(g_state[s], sizeof g_state[s], "%s/state%d", g_dir, s);
    RUN(a_step_that_finds_nothing_changed_writes_no_checkpoint);
    RUN(a_directorys_times_alone_are_nothing);
    RUN(a_quiet_step_syncs_nothing);
    RUN(each_thing_a_step_says_is_synced);
    RUN(a_start_checkpoint_that_is_another_one_puts_nothing_back);
    RUN(a_step_reads_only_the_checkpoints_it_names);
    RUN(a_step_that_must_capture_does);
    RUN(every_file_is_still_read_every_fifty_steps);
    RUN(two_records_of_one_tree_say_the_same);
    RUN(a_file_as_recorded_costs_one_call);
    RUN(a_change_while_it_looks_is_the_next_steps);
    RUN(an_object_git_drops_outside_the_directory_is_copied_at_the_next_step);
    RUN(a_capture_opens_what_changed_and_the_directories);
    RUN(a_copy_that_is_gone_is_made_again_by_the_next_capture);
    RUN(a_full_read_writes_no_copy_that_is_there);
    RUN(a_full_read_copies_a_change_nothing_else_shows);
    RUN(a_file_held_open_and_not_written_is_as_recorded);
    sh("chmod -R u+rwx '%s'; rm -rf '%s'", g_dir, g_dir);
    return belay_test_report();
}
