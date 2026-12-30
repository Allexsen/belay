/*
 *  `belay watch` and `belay hook claude-code` end to end, through cli_main,
 *  on a real directory and a real state directory (test/expect/watch-v1.md;
 *  test/expect/state-retention-watch.md). What a line says is test_watch.c's;
 *  here: that a step is recorded once and only once, whatever kills it and
 *  wherever; that there is always a line; and that prune takes the record
 *  as the pin says.
 */
#define _GNU_SOURCE
#include "belay_test.h"
#include "copies.h"
#include "cli/cli.h"
#include "cli/cli_internal.h"
#include "cli/state.h"
#include "watch/ledger.h"
#include "watch/readwatch.h"
#include "watch/run.h"
#include "belay/manifest.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define RED "\xf0\x9f\x94\xb4"

static char g_dir[256], g_scope[400], g_state[400];
static char *g_out, *g_err;

static int belay_v(int argc, char **argv) {
    free(g_out);
    free(g_err);
    g_out = g_err = NULL;
    size_t on, en;
    FILE *out = open_memstream(&g_out, &on), *err = open_memstream(&g_err, &en);
    const int rc = cli_main(argc, argv, out, err);
    fclose(out);
    fclose(err);
    return rc;
}

/* Runs `belay <args...>` (NULL-terminated); the exit code, output in g_out, g_err. */
static int belay(const char *a0, ...) {
    char *argv[32] = { "belay", (char *)a0 };
    int argc = 2;
    va_list ap;
    va_start(ap, a0);
    const char *a;
    while (argc < 31 && (a = va_arg(ap, const char *)) != NULL) argv[argc++] = (char *)a;
    va_end(ap);
    return belay_v(argc, argv);
}

/* belay watch step --scope <scope> --session S [more...] */
static int step(const char *session, ...) {
    char *argv[32] = { "belay", "watch", "step", "--scope", g_scope, "--session", (char *)session };
    int argc = 7;
    va_list ap;
    va_start(ap, session);
    const char *a;
    while (argc < 31 && (a = va_arg(ap, const char *)) != NULL) argv[argc++] = (char *)a;
    va_end(ap);
    return belay_v(argc, argv);
}

static void sh(const char *fmt, ...) {
    char cmd[4096];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(cmd, sizeof cmd, fmt, ap);
    va_end(ap);
    if (system(cmd) != 0) { /* the assertions say */ }
}

/* What a shell command prints, at most 1 MiB; freed by the next call. */
static const char *out_of(const char *fmt, ...) {
    static char *buf;
    char cmd[4096];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(cmd, sizeof cmd, fmt, ap);
    va_end(ap);
    free(buf);
    buf = calloc(1, 1 << 20);
    FILE *p = popen(cmd, "r");
    if (p != NULL && buf != NULL) {
        const size_t n = fread(buf, 1, (1 << 20) - 1, p);
        buf[n] = '\0';
    }
    if (p != NULL) pclose(p);
    return buf != NULL ? buf : "";
}

static size_t count(const char *hay, const char *needle) {
    size_t n = 0;
    for (const char *p = hay; (p = strstr(p, needle)) != NULL; p += strlen(needle)) n++;
    return n;
}

#define HAS(hay, needle) \
    do { const char *h_ = (hay); if (h_ == NULL || strstr(h_, (needle)) == NULL) BELAY_FAIL("wanted \"%s\" in:\n%s", (needle), h_ ? h_ : "(null)"); } while (0)
#define HAS_NOT(hay, needle) \
    do { const char *h_ = (hay); if (h_ != NULL && strstr(h_, (needle)) != NULL) BELAY_FAIL("did not want \"%s\" in:\n%s", (needle), h_); } while (0)

static void fresh(void) {
    sh("chmod -R u+rwx '%s' 2>/dev/null; rm -rf '%s' '%s' && mkdir -p '%s/src' '%s' && chmod 700 '%s'",
       g_dir, g_scope, g_state, g_scope, g_state, g_state);
    sh("printf 'a\\nb\\n' > '%s/src/x.txt'", g_scope);
    watch_stage_hook = NULL;
    ledger_before_line = NULL;
    watch_clock = NULL;
    watch_second_ms = WATCH_SECOND_S * 1000;
    watch_withhold_go = false;
    prune_between_days = NULL;
    ledger_fail_at = 0;
    ledger_fail_sync_at = 0;
    ledger_fail_dirsync = false;
    hook_claude_prunes = false;         /* only the test of the daily prune lets one loose, and waits for it */
}

/* A fresh directory with a record: the session's first step made. */
static void started(const char *session) {
    fresh();
    step(session, "--first-ok", NULL);
}

static const char *ledger(void) { return out_of("cat '%s'/scopes/*/watch/ledger-*.ndjson 2>/dev/null", g_state); }
static const char *receipt(void) {
    belay("watch", "receipt", "--scope", g_scope, NULL);
    return g_out;
}

static int64_t g_now;
static int64_t fixed_clock(void) { return g_now; }
#define DAY1 1793534400LL       /* 2026-11-01T12:00:00Z */

/* ---- steps ---- */

TEST(a_first_step_says_so_unless_the_session_is_starting) {
    fresh();
    ASSERT_EQ_INT(0, step("s1", NULL));
    HAS(g_out, "belay: " RED " recording starts here: nothing before ");
    HAS(g_out, " is accounted for\n");
    ASSERT_EQ_INT(1, (int)count(g_out, "\n"));
    fresh();
    ASSERT_EQ_INT(0, step("s1", "--first-ok", NULL));
    ASSERT_EQ_STR("", g_out);
    /* LN-1: a step that changed nothing prints nothing; one that did, one line */
    ASSERT_EQ_INT(0, step("s1", NULL));
    ASSERT_EQ_STR("", g_out);
    sh("echo n > '%s/new.txt'", g_scope);
    ASSERT_EQ_INT(0, step("s1", NULL));
    ASSERT_EQ_STR("belay: outside tool calls: 1 change: new.txt added\n", g_out);
    ASSERT_EQ_INT(0, step("s1", NULL));
    ASSERT_EQ_STR("", g_out);
    ASSERT_EQ_STR("", g_err);
}

TEST(a_steps_changes_belong_to_the_calls_open_during_it) {
    started("s1");
    ASSERT_EQ_INT(0, step("s1", "--begin", "c1", NULL));
    ASSERT_EQ_STR("", g_out);
    sh("echo 1 > '%s/f1'", g_scope);
    ASSERT_EQ_INT(0, step("s1", "--finish", "c1", NULL));
    ASSERT_EQ_STR("belay: 1 change: f1 added\n", g_out);
    sh("echo 2 > '%s/f2'", g_scope);
    ASSERT_EQ_INT(0, step("s1", NULL));                                 /* the call is closed */
    ASSERT_EQ_STR("belay: outside tool calls: 1 change: f2 added\n", g_out);
    /* two calls at once: a change belongs to whichever is open */
    step("s1", "--begin", "c2", NULL);
    step("s1", "--begin", "c3", NULL);
    sh("echo 3 > '%s/f3'", g_scope);
    step("s1", "--finish", "c2", NULL);
    ASSERT_EQ_STR("belay: 1 change: f3 added\n", g_out);
    sh("echo 4 > '%s/f4'", g_scope);
    step("s1", "--finish", "c3", NULL);
    ASSERT_EQ_STR("belay: 1 change: f4 added\n", g_out);
    /* --finish of a call that is not open is a plain step */
    sh("echo 5 > '%s/f5'", g_scope);
    ASSERT_EQ_INT(0, step("s1", "--finish", "c3", NULL));
    ASSERT_EQ_STR("belay: outside tool calls: 1 change: f5 added\n", g_out);
    /* a call that will never finish is closed without a capture */
    step("s1", "--begin", "c4", NULL);
    step("s1", "--begin", "c5", NULL);
    ASSERT_EQ_INT(0, belay("watch", "close", "--scope", g_scope, "--session", "s1", "--id", "c4", "--id", "never-opened", NULL));
    ASSERT_EQ_STR("", g_out);
    sh("echo 6 > '%s/f6'", g_scope);
    step("s1", NULL);
    ASSERT_EQ_STR("belay: 1 change: f6 added\n", g_out);                /* c5 is still open */
    ASSERT_EQ_INT(0, belay("watch", "close", "--scope", g_scope, "--session", "s1", "--all", NULL));
    sh("echo 7 > '%s/f7'", g_scope);
    step("s1", NULL);
    ASSERT_EQ_STR("belay: outside tool calls: 1 change: f7 added\n", g_out);
}

TEST(a_summary_sums_the_steps_since_the_marker) {
    started("s1");
    sh("echo 0 > '%s/before'", g_scope);
    step("s1", NULL);
    ASSERT_EQ_INT(0, belay("watch", "mark", "--scope", g_scope, "--session", "s1", "--name", "prompt", NULL));
    ASSERT_EQ_STR("", g_out);
    ASSERT_EQ_INT(0, belay("watch", "summary", "--scope", g_scope, "--session", "s1", "--since", "prompt", NULL));
    ASSERT_EQ_STR("belay: nothing changed since prompt\n", g_out);
    /* one file changed in two steps is two changes (SM-4) */
    step("s1", "--begin", "c1", NULL);
    sh("echo 1 >> '%s/src/x.txt'", g_scope);
    step("s1", "--finish", "c1", NULL);
    step("s1", "--begin", "c2", NULL);
    sh("echo 2 >> '%s/src/x.txt'", g_scope);
    step("s1", "--finish", "c2", NULL);
    sh("echo 3 > '%s/out'", g_scope);
    step("s1", NULL);
    belay("watch", "summary", "--scope", g_scope, "--session", "s1", "--since", "prompt", NULL);
    ASSERT_EQ_STR("belay: 3 changed since prompt: 2 in 2 calls, 1 outside calls\n", g_out);
    /* an event that changes nothing in the state writes no line (re-review of #132, 6) */
    {
        const size_t before = count(ledger(), "\n");
        ASSERT_EQ_INT(0, belay("watch", "close", "--scope", g_scope, "--session", "s1", "--id", "never-opened", NULL));
        ASSERT_EQ_INT((int)before, (int)count(ledger(), "\n"));
    }
    /* a summary reads: it is the same twice, and writes no line */
    const size_t lines = count(ledger(), "\n");
    belay("watch", "summary", "--scope", g_scope, "--session", "s1", "--since", "prompt", NULL);
    ASSERT_EQ_STR("belay: 3 changed since prompt: 2 in 2 calls, 1 outside calls\n", g_out);
    ASSERT_EQ_INT((int)lines, (int)count(ledger(), "\n"));
    /* the marker moves, and what came before it is no longer counted */
    belay("watch", "mark", "--scope", g_scope, "--session", "s1", "--name", "prompt", NULL);
    belay("watch", "summary", "--scope", g_scope, "--session", "s1", "--since", "prompt", NULL);
    ASSERT_EQ_STR("belay: nothing changed since prompt\n", g_out);
    /* another session's steps in the span are said (SM-5) */
    sh("echo 4 > '%s/theirs'", g_scope);
    step("s2", NULL);
    belay("watch", "summary", "--scope", g_scope, "--session", "s1", "--since", "prompt", NULL);
    ASSERT_EQ_STR("belay: 1 changed since prompt outside calls (with another session's steps)\n", g_out);
}

TEST(a_flag_leads_the_line_and_a_note_brings_no_red_circle) {
    started("s1");
    sh("cd '%s' && git init -q . && git config user.name t", g_scope);
    step("s1", NULL);                                                   /* a new repository's own files: no flag (BR-L3) */
    HAS_NOT(g_out, RED);
    HAS(g_out, "belay: outside tool calls: ");
    sh("cd '%s' && git config user.email t@example.invalid", g_scope);
    step("s1", NULL);
    ASSERT_EQ_STR("belay: outside tool calls: .git/config modified (git config)\n", g_out);
    sh("printf '#!/bin/sh\\n' > '%s/.git/hooks/pre-push' && echo x > '%s/y.txt'", g_scope, g_scope);
    step("s1", NULL);
    ASSERT_EQ_STR("belay: " RED " outside tool calls: .git/hooks/pre-push added (git hook) \xc2\xb7 1 more: 1 added\n", g_out);
    sh("chmod u+s '%s/y.txt'", g_scope);
    step("s1", NULL);
    HAS(g_out, "belay: " RED " outside tool calls: y.txt setuid added (mode 0");
    HAS(g_out, "(privilege)\n");
    /* a file replaced by a symlink; a new symlink is no flag */
    sh("echo z > '%s/z.txt'", g_scope);
    step("s1", NULL);
    sh("rm '%s/z.txt' && ln -s src/x.txt '%s/z.txt' && ln -s src/x.txt '%s/new-link'", g_scope, g_scope, g_scope);
    step("s1", NULL);
    ASSERT_EQ_STR("belay: " RED " outside tool calls: z.txt replaced by a symlink \xc2\xb7 1 more: 1 added\n", g_out);
}

/* ---- .belay-donttouch ---- */

TEST(the_dont_touch_list_is_the_checkpoints_and_a_change_to_it_is_flagged) {
    fresh();
    sh("printf 'src\\n' > '%s/.belay-donttouch' && mkdir '%s/docs' && echo d > '%s/docs/a'", g_scope, g_scope, g_scope);
    step("s1", "--first-ok", NULL);
    ASSERT_EQ_STR("", g_out);
    sh("echo 1 >> '%s/src/x.txt' && echo 1 >> '%s/docs/a'", g_scope, g_scope);
    step("s1", NULL);
    ASSERT_EQ_STR("belay: " RED " outside tool calls: src/x.txt modified (don't-touch) \xc2\xb7 1 more: 1 modified\n", g_out);
    /* DT-5: the change is flagged, and in that step the old list and the new both apply */
    sh("printf 'docs\\n' > '%s/.belay-donttouch' && echo 2 >> '%s/src/x.txt' && echo 2 >> '%s/docs/a'", g_scope, g_scope, g_scope);
    step("s1", NULL);
    HAS(g_out, ".belay-donttouch modified (don't-touch)");
    HAS(g_out, "docs/a modified (don't-touch)");
    HAS(g_out, "src/x.txt modified (don't-touch)");
    /* from the next step, the new one only */
    sh("echo 3 >> '%s/src/x.txt' && echo 3 >> '%s/docs/a'", g_scope, g_scope);
    step("s1", NULL);
    ASSERT_EQ_STR("belay: " RED " outside tool calls: docs/a modified (don't-touch) \xc2\xb7 1 more: 1 modified\n", g_out);
    /* DT-6: an invalid file is said, and the previous list stays in force */
    sh("printf 'src\\n/abs\\n' > '%s/.belay-donttouch'", g_scope);
    step("s1", NULL);
    HAS(g_out, "belay: " RED " .belay-donttouch: line 2 is not a pattern; the previous list stays in force\n");
    HAS(g_out, ".belay-donttouch modified (don't-touch)");
    sh("echo 4 >> '%s/src/x.txt' && echo 4 >> '%s/docs/a'", g_scope, g_scope);
    step("s1", NULL);
    ASSERT_EQ_STR("belay: " RED " outside tool calls: docs/a modified (don't-touch) \xc2\xb7 1 more: 1 modified\n", g_out);
    /* while it lasts, in every summary */
    belay("watch", "mark", "--scope", g_scope, "--session", "s1", "--name", "p", NULL);
    belay("watch", "summary", "--scope", g_scope, "--session", "s1", "--since", "p", NULL);
    ASSERT_EQ_STR("belay: " RED " .belay-donttouch: line 2 is not a pattern; the previous list stays in force\n", g_out);
    belay("watch", "patterns", "--scope", g_scope, NULL);
    HAS(g_out, "  2\tdocs\n");
    /* no file is an empty list: removing it is flagged, and then nothing is listed */
    sh("rm '%s/.belay-donttouch'", g_scope);
    step("s1", NULL);
    ASSERT_EQ_STR("belay: " RED " outside tool calls: .belay-donttouch removed (don't-touch)\n", g_out);
    sh("echo 5 >> '%s/docs/a'", g_scope);
    step("s1", NULL);
    ASSERT_EQ_STR("belay: outside tool calls: 1 change: docs/a modified\n", g_out);
    belay("watch", "summary", "--scope", g_scope, "--session", "s1", "--since", "p", NULL);
    HAS_NOT(g_out, "is not a pattern");
}

TEST(an_invalid_list_on_a_first_step_leaves_none_in_force) {
    fresh();
    sh("printf 'a\\r\\nb\\r\\n' > '%s/.belay-donttouch'", g_scope);
    step("s1", "--first-ok", NULL);
    ASSERT_EQ_STR("belay: " RED " .belay-donttouch: line 1 is not a pattern; no list is in force\n", g_out);
    step("s1", NULL);                                                   /* said where it arises, not at every step */
    ASSERT_EQ_STR("", g_out);
    /* a file belay holds no copy of cannot be read, and that is another line */
    fresh();
    sh("head -c 70000 /dev/zero | tr '\\0' 'a' > '%s/.belay-donttouch'", g_scope);
    step("s1", "--first-ok", NULL);
    ASSERT_EQ_STR("belay: " RED " .belay-donttouch: the file is over 65536 bytes; no list is in force\n", g_out);
    fresh();
    sh("mkdir '%s/.belay-donttouch'", g_scope);
    step("s1", "--first-ok", NULL);
    ASSERT_EQ_STR("belay: " RED " could not read .belay-donttouch: it is not a regular file; no list is in force\n", g_out);
}

/* ---- the record ---- */

TEST(every_step_writes_a_line_and_a_torn_tail_is_cut) {
    started("s1");
    step("s1", NULL);
    step("s1", NULL);
    ASSERT_EQ_INT(3, (int)count(ledger(), "\"t\":\"step\""));
    ASSERT_EQ_INT(3, (int)count(ledger(), "\"t\":\"attempt\""));
    /* a torn last line, then a line of NUL bytes */
    sh("for f in '%s'/scopes/*/watch/ledger-*.ndjson; do printf '{\"belay_watch\":1,\"t\":\"st' >> \"$f\"; done", g_state);
    HAS(ledger(), "\"t\":\"st");
    sh("echo n > '%s/n1'", g_scope);
    ASSERT_EQ_INT(0, step("s1", NULL));
    ASSERT_EQ_STR("belay: outside tool calls: 1 change: n1 added\n", g_out);
    ASSERT_EQ_INT(0, (int)count(ledger(), "\"t\":\"st{"));
    ASSERT_EQ_STR("", out_of("grep -v '^{\"belay_watch\":1,.*}$' '%s'/scopes/*/watch/ledger-*.ndjson", g_state));
    sh("for f in '%s'/scopes/*/watch/ledger-*.ndjson; do printf '\\0\\0\\0\\0\\0\\0\\n' >> \"$f\"; done", g_state);
    ASSERT_EQ_STR("6", out_of("cat '%s'/scopes/*/watch/ledger-*.ndjson | tr -cd '\\000' | wc -c | tr -d ' \\n'", g_state));
    sh("echo n > '%s/n2'", g_scope);
    ASSERT_EQ_INT(0, step("s1", NULL));
    ASSERT_EQ_STR("belay: outside tool calls: 1 change: n2 added\n", g_out);
    ASSERT_EQ_STR("0", out_of("cat '%s'/scopes/*/watch/ledger-*.ndjson | tr -cd '\\000' | wc -c | tr -d ' \\n'", g_state));
    /* every line of the record is one JSON object of this version */
    ASSERT_EQ_STR("", out_of("grep -v '^{\"belay_watch\":1,' '%s'/scopes/*/watch/ledger-*.ndjson", g_state));
}

TEST(a_record_that_cannot_be_read_is_said_not_passed_over) {
    /* TL-12: no line parses */
    started("s1");
    sh("echo x > '%s/x1'", g_scope);
    step("s1", NULL);
    sh("for f in '%s'/scopes/*/watch/ledger-*.ndjson; do echo garbage > \"$f\"; done", g_state);
    sh("echo x > '%s/x2'", g_scope);
    ASSERT_EQ_INT(0, step("s1", NULL));
    HAS(g_out, "belay: " RED " the record was interrupted: nothing before ");
    HAS_NOT(g_out, "x2");                                               /* not accounted for, and not invented */
    sh("echo x > '%s/x3'", g_scope);
    step("s1", NULL);
    ASSERT_EQ_STR("belay: outside tool calls: 1 change: x3 added\n", g_out);
    /* TL-11: the cursor's checkpoint is gone, others survive */
    started("s1");
    step("s1", NULL);
    sh("cd '%s'/scopes/*/checkpoints && rm -rf \"$(ls | sort -n | tail -1)\"", g_state);
    sh("echo y > '%s/y1'", g_scope);
    ASSERT_EQ_INT(0, step("s1", NULL));
    HAS(g_out, "belay: " RED " the record was interrupted: resuming from checkpoint ");
    sh("echo y > '%s/y2'", g_scope);
    step("s1", NULL);
    ASSERT_EQ_STR("belay: outside tool calls: 1 change: y2 added\n", g_out);    /* its id taken again by a checkpoint that is not it: still gone, never diffed against as if it were */
    sh("cd '%s'/scopes/*/checkpoints && rm -rf \"$(ls | sort -n | tail -1)\"", g_state);
    sh("echo y > '%s/y3'", g_scope);
    ASSERT_EQ_INT(0, belay("mark", "--scope", g_scope, NULL));
    sh("echo y > '%s/y4'", g_scope);
    ASSERT_EQ_INT(0, step("s1", NULL));
    HAS(g_out, "belay: " RED " the record was interrupted: resuming from checkpoint ");
    HAS_NOT(g_out, "y4");                                               /* y3 is not accounted for, so neither is claimed */
}

/* ---- kill points ---- */

static const char *g_die_at;
static void die_at(const char *stage) {
    if (strcmp(stage, g_die_at) == 0) _exit(9);
}
static void die_before_line(void) { _exit(9); }

TEST(a_worker_that_dies_at_any_stage_loses_nothing_and_repeats_nothing) {
    static const struct { const char *at, *said; } t[] = {
        { "capturing", "capturing" }, { "matching", "matching" }, { "rendering", "rendering" },
        { "committing", "rendering" },          /* before it asks: the last stage it reported */
        { "writing the record", "writing the record" },
        { NULL, "writing the record" },         /* after its section is synced, before its line */
    };
    for (size_t i = 0; i < sizeof t / sizeof t[0]; i++) {
        started("s1");
        sh("echo k > '%s/k.txt'", g_scope);
        g_die_at = t[i].at != NULL ? t[i].at : "";
        watch_stage_hook = die_at;
        if (t[i].at == NULL) ledger_before_line = die_before_line;
        char want[200];
        snprintf(want, sizeof want, "belay: " RED " belay stopped unexpectedly while %s\n", t[i].said);
        ASSERT_EQ_INT(4, step("s1", NULL));
        ASSERT_EQ_STR(want, g_out);
        watch_stage_hook = NULL;
        ledger_before_line = NULL;
        /* the next step covers the same interval, and says the last one did not finish */
        ASSERT_EQ_INT(0, step("s1", NULL));
        ASSERT_EQ_STR("belay: " RED " the previous step did not finish\nbelay: outside tool calls: 1 change: k.txt added\n", g_out);
        /* in the receipt once: a section no step line names is never printed */
        ASSERT_EQ_INT(1, (int)count(receipt(), "A k.txt"));
        ASSERT_EQ_INT(0, step("s1", NULL));
        ASSERT_EQ_STR("", g_out);
    }
}

static void stall_capturing(const char *stage) {
    if (strcmp(stage, "capturing") == 0) sleep(4);
}

/* The words of TL-7, for `s` a limit and `after` seconds from a kill at g_now. */
static const char *backed_off(long s, long after) {
    static char w[200];
    const time_t t = (time_t)(g_now / 1000000000LL + after + 59);
    struct tm tm;
    char at[6];
    localtime_r(&t, &tm);
    strftime(at, sizeof at, "%H:%M", &tm);
    snprintf(w, sizeof w, "belay: " RED " not recording: capturing this directory takes longer than %ld s; trying again from %s\n", s, at);
    return w;
}
static void later(long s) { g_now += s * 1000000000LL; }

/* TM-3 */
TEST(a_step_past_its_deadline_is_killed_said_and_backed_off_after_three) {
    started("s1");
    belay("watch", "mark", "--scope", g_scope, "--session", "s1", "--name", "p", NULL);
    sh("echo d > '%s/d.txt'", g_scope);
    struct timespec now;
    clock_gettime(CLOCK_REALTIME, &now);
    g_now = (int64_t)now.tv_sec * 1000000000LL;
    watch_clock = fixed_clock;
    watch_stage_hook = stall_capturing;
    for (int i = 0; i < 3; i++) {
        later(60);
        ASSERT_EQ_INT(4, step("s1", "--deadline", "1", NULL));
        ASSERT_EQ_STR("belay: " RED " could not record in 1 s: capturing\n", g_out);
    }
    /* the fourth does not capture, and writes nothing */
    const size_t lines = count(ledger(), "\n");
    const time_t t0 = time(NULL);
    const char *off = backed_off(1, 600);
    ASSERT_EQ_INT(4, step("s1", "--deadline", "1", NULL));
    ASSERT_EQ_STR(off, g_out);
    ASSERT_TRUE(time(NULL) - t0 <= 1);
    ASSERT_EQ_INT((int)lines, (int)count(ledger(), "\n"));
    later(599);                                                         /* nor do those of ten minutes */
    ASSERT_EQ_INT(4, step("s1", "--deadline", "1", NULL));
    ASSERT_EQ_STR(off, g_out);
    ASSERT_EQ_INT((int)lines, (int)count(ledger(), "\n"));
    later(1);                                                           /* then one tries again, and begins another ten */
    ASSERT_EQ_INT(4, step("s1", "--deadline", "1", NULL));
    ASSERT_EQ_STR("belay: " RED " could not record in 1 s: capturing\n", g_out);
    off = backed_off(1, 600);
    ASSERT_EQ_INT(4, step("s1", "--deadline", "1", NULL));
    ASSERT_EQ_STR(off, g_out);
    /* a clock set back: three by the new one, and not every step until it is where it was */
    later(-86400);
    for (int i = 0; i < 3; i++) {
        ASSERT_EQ_INT(4, step("s1", "--deadline", "1", NULL));
        ASSERT_EQ_STR("belay: " RED " could not record in 1 s: capturing\n", g_out);
        later(60);
    }
    ASSERT_EQ_INT(4, step("s1", "--deadline", "1", NULL));
    HAS(g_out, "not recording: ");
    watch_stage_hook = NULL;
    /* the summary repeats what could not be kept, once */
    belay("watch", "summary", "--scope", g_scope, "--session", "s1", "--since", "p", NULL);
    ASSERT_EQ_STR("belay: " RED " could not record in 1 s: capturing\n", g_out);
    /* a new session starts afresh, and the change is still there to record */
    ASSERT_EQ_INT(0, step("s2", NULL));
    HAS(g_out, "belay: outside tool calls: 1 change: d.txt added\n");
    ASSERT_EQ_INT(1, (int)count(receipt(), "A d.txt"));
    /* the old one is still held to its ten minutes, and then records, and its count is over */
    ASSERT_EQ_INT(4, step("s1", NULL));
    later(600);
    sh("echo e > '%s/e.txt'", g_scope);
    ASSERT_EQ_INT(0, step("s1", NULL));
    HAS(g_out, "e.txt added");
    watch_stage_hook = stall_capturing;
    for (int i = 0; i < 2; i++) {
        later(60);
        ASSERT_EQ_INT(4, step("s1", "--deadline", "1", NULL));
        HAS(g_out, "could not record in 1 s");
    }
    watch_stage_hook = NULL;
    ASSERT_EQ_INT(0, step("s1", NULL));
}

/* state-retention-watch WR-2: a session's end that is killed at its step has closed the session's calls all the same */
static void die_capturing(const char *stage) { if (strcmp(stage, "capturing") == 0) _exit(9); }
/* TM-3: a slow capture takes those that wait behind it along: they began before it was killed, and count for nothing */
TEST(steps_side_by_side_are_one_kill) {
    started("s1");
    struct timespec now;
    clock_gettime(CLOCK_REALTIME, &now);
    g_now = (int64_t)now.tv_sec * 1000000000LL;
    watch_clock = fixed_clock;                  /* standing still: each begins before the one before it was killed */
    watch_stage_hook = stall_capturing;
    ASSERT_EQ_INT(4, step("s1", "--deadline", "1", NULL));
    for (int i = 0; i < 3; i++) {
        g_now -= 1;
        ASSERT_EQ_INT(4, step("s1", "--deadline", "1", NULL));
        ASSERT_EQ_STR("belay: " RED " could not record in 1 s: capturing\n", g_out);
    }
    ASSERT_EQ_STR("4\n", out_of("cat '%s'/scopes/*/watch/slow-* | wc -l | tr -d ' '", g_state));      /* each is noted */
    /* and one noted a moment late is not a clock set back: the second, one beside it, the third */
    later(60);
    ASSERT_EQ_INT(4, step("s1", "--deadline", "1", NULL));
    g_now -= 1000;
    ASSERT_EQ_INT(4, step("s1", "--deadline", "1", NULL));
    HAS(g_out, "could not record in 1 s");
    later(60);
    ASSERT_EQ_INT(4, step("s1", "--deadline", "1", NULL));
    HAS(g_out, "could not record in 1 s");
    ASSERT_EQ_INT(4, step("s1", "--deadline", "1", NULL));
    HAS(g_out, "not recording: ");
    watch_stage_hook = NULL;
    later(600);
    ASSERT_EQ_INT(0, step("s1", NULL));
}

TEST(a_step_that_finishes_ends_the_run_of_kills) {
    started("s1");
    sh("echo d > '%s/d.txt'", g_scope);
    for (int round = 0; round < 2; round++) {
        watch_stage_hook = stall_capturing;
        for (int i = 0; i < 2; i++) {
            ASSERT_EQ_INT(4, step("s1", "--deadline", "1", NULL));
            ASSERT_EQ_STR("belay: " RED " could not record in 1 s: capturing\n", g_out);
        }
        watch_stage_hook = NULL;
        ASSERT_EQ_INT(0, step("s1", NULL));                             /* four kills in all, never three in a row */
        HAS_NOT(g_out, "not recording");
    }
    ASSERT_EQ_INT(1, (int)count(receipt(), "A d.txt"));
}

/* TM-2: "go" or a kill, never both. A worker that asked and was killed
 * instead of answered has written nothing. */
TEST(a_worker_killed_while_it_waits_for_the_answer_has_recorded_nothing) {
    started("s1");
    sh("echo w > '%s/w.txt'", g_scope);
    watch_withhold_go = true;
    const size_t steps = count(ledger(), "\"t\":\"step\"");
    ASSERT_EQ_INT(4, step("s1", "--deadline", "1", NULL));
    HAS(g_out, "belay: " RED " could not record in 1 s: ");
    watch_withhold_go = false;
    ASSERT_EQ_INT((int)steps, (int)count(ledger(), "\"t\":\"step\""));
    HAS_NOT(receipt(), "A w.txt");
    ASSERT_EQ_INT(0, step("s1", NULL));                                 /* said lost, and so still there to record */
    HAS(g_out, "belay: outside tool calls: 1 change: w.txt added\n");
    ASSERT_EQ_INT(1, (int)count(receipt(), "A w.txt"));
}

TEST(a_lock_that_is_not_free_by_the_deadline_is_a_line) {
    started("s1");
    sh("echo l > '%s/l.txt'", g_scope);
    const char *lock = out_of("ls '%s'/scopes/*/lock", g_state);
    char path[PATH_MAX];
    snprintf(path, sizeof path, "%.*s", (int)strcspn(lock, "\n"), lock);
    const pid_t pid = fork();
    REQUIRE(pid != -1);
    if (pid == 0) {
        const int fd = open(path, O_RDWR);
        if (fd == -1 || flock(fd, LOCK_EX) == -1) _exit(1);
        sleep(3);
        _exit(0);
    }
    usleep(300 * 1000);
    ASSERT_EQ_INT(4, step("s1", "--deadline", "1", NULL));
    ASSERT_EQ_STR("belay: " RED " could not record: another belay holds this directory's lock\n", g_out);
    int status;
    waitpid(pid, &status, 0);
    ASSERT_EQ_INT(0, step("s1", NULL));
    ASSERT_EQ_STR("belay: outside tool calls: 1 change: l.txt added\n", g_out);     /* no back-off for a lock */
}

#ifdef _WIN32
#define SLOW 6              /* a step there may take more than a second */
#else
#define SLOW 1
#endif
static void stall_before_line(void) { sleep(SLOW + 2); }

TEST(no_word_after_go_is_said_and_the_step_is_not_killed) {
    started("s1");
    sh("echo g > '%s/g.txt'", g_scope);
    ledger_before_line = stall_before_line;
    watch_second_ms = 300;
    const time_t t0 = time(NULL);
    char limit[8];
    snprintf(limit, sizeof limit, "%d", SLOW);
    ASSERT_EQ_INT(4, step("s1", "--deadline", limit, NULL));
    ASSERT_EQ_STR("belay: " RED " could not confirm the record\n", g_out);
    ASSERT_TRUE(time(NULL) - t0 <= SLOW + 1);
    ledger_before_line = NULL;
    sleep(SLOW + 2);                                                           /* the worker was told to go, and went on */
    ASSERT_EQ_INT(0, step("s1", NULL));
    ASSERT_EQ_STR("", g_out);                                           /* it was recorded: not lost, not said twice */
    ASSERT_EQ_INT(1, (int)count(receipt(), "A g.txt"));
}

/* Review of #125, finding 2: hooks of one directory running at the same
 * time each reported the same change. Here the changes are made first, and
 * then four processes step at once: one of them reports them, once. */
TEST(steps_at_the_same_time_count_each_change_once) {
    started("s0");
    for (int j = 0; j < 24; j++) sh("echo x > '%s/q%d'", g_scope, j);
    pid_t pids[4];
    for (int c = 0; c < 4; c++) {
        pids[c] = fork();
        REQUIRE(pids[c] != -1);
        if (pids[c] == 0) {
            char session[16];
            snprintf(session, sizeof session, "s%d", c + 1);
            for (int j = 0; j < 3; j++)
                if (step(session, NULL) != 0) _exit(1);
            _exit(0);
        }
    }
    for (int c = 0; c < 4; c++) {
        int status = -1;
        waitpid(pids[c], &status, 0);
        ASSERT_EQ_INT(0, WIFEXITED(status) ? WEXITSTATUS(status) : -1);
    }
    ASSERT_EQ_INT(13, (int)count(ledger(), "\"t\":\"step\""));         /* every one of the twelve wrote its line */
    ASSERT_EQ_STR("24\n", out_of("cat '%s'/scopes/*/watch/ledger-*.ndjson | grep '\"t\":\"step\"' | "
                                 "sed 's/.*\"changes\":\\([0-9]*\\).*/\\1/' | awk '{ s += $1 } END { print s }'", g_state));
    ASSERT_EQ_INT(24, (int)count(receipt(), "\n  A q"));
}

/* With files arriving while the steps run, a capture can meet one half made:
 * it may then be in two steps, as two states it was in. What must hold: every
 * file is in the record, and none is "added" twice. */
TEST(a_change_made_while_steps_run_is_in_the_record_and_added_at_most_once) {
    started("s0");
    pid_t pids[4];
    for (int c = 0; c < 4; c++) {
        pids[c] = fork();
        REQUIRE(pids[c] != -1);
        if (pids[c] == 0) {
            char session[16];
            snprintf(session, sizeof session, "s%d", c + 1);
            for (int j = 0; j < 6; j++) {
                sh("echo x > '%s/c%d_%d'", g_scope, c, j);
                if (step(session, NULL) != 0) _exit(1);
            }
            _exit(0);
        }
    }
    for (int c = 0; c < 4; c++) {
        int status = -1;
        waitpid(pids[c], &status, 0);
        ASSERT_EQ_INT(0, WIFEXITED(status) ? WEXITSTATUS(status) : -1);
    }
    step("s0", NULL);
    const char *r = receipt();
    for (int c = 0; c < 4; c++)
        for (int j = 0; j < 6; j++) {
            char added[32], name[32];
            snprintf(added, sizeof added, "\n  A c%d_%d\n", c, j);
            snprintf(name, sizeof name, " c%d_%d", c, j);
            ASSERT_TRUE(count(r, name) >= 1);
            ASSERT_TRUE(count(r, added) <= 1);
        }
}

/* ---- the Claude Code adapter ---- */

static const char *hook(const char *event, const char *fmt, ...) {
    static char *reply;
    char in[4096];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(in, sizeof in, fmt, ap);
    va_end(ap);
    free(reply);
    reply = NULL;
    size_t n;
    FILE *fin = fmemopen(in, strlen(in), "r"), *fout = open_memstream(&reply, &n);
    hook_claude(event, g_scope, fin, fout);
    fclose(fin);
    fclose(fout);
    return reply;
}

/* AC-4: what a start's line ends with where a call's marks cannot be set */
#ifdef __linux__
#define NO_MARKS ""
#else
#define NO_MARKS " \xc2\xb7 reads by commands are not recorded here"
#endif
#define S1 "\"session_id\":\"sess-1\",\"cwd\":\"/nowhere\""

TEST(a_sessions_end_cut_short_has_closed_its_calls) {
    fresh();
    hook("start", "{" S1 ",\"source\":\"startup\"}");
    hook("pre", "{" S1 ",\"tool_use_id\":\"t1\"}");
    HAS(out_of("tail -qn1 '%s'/scopes/*/watch/ledger-*", g_state), "\"open\":[[\"t1\"");
    sh("echo x > '%s/x.txt'", g_scope);
    watch_stage_hook = die_capturing;
    hook("end", "{" S1 "}");
    watch_stage_hook = NULL;
    HAS(out_of("tail -qn1 '%s'/scopes/*/watch/ledger-*", g_state), "\"open\":[]");
    ASSERT_EQ_INT(0, step("s2", NULL));
    HAS(g_out, "x.txt added");
}

/* TM-3: calls side by side, each one killed while the next already has the lock: they are three in a row all the same */
TEST(calls_that_overlap_are_held_back_too) {
    started("s1");
    watch_stage_hook = stall_capturing;
    const time_t t0 = time(NULL);
    fflush(NULL);
    pid_t pid[2];
    for (int k = 0; k < 2; k++)
        if ((pid[k] = fork()) == 0) {
            usleep(k * 500000);
            for (int i = 0; i < 12; i++) {
                step("s1", "--deadline", "1", NULL);
                if (strstr(g_out, "not recording: ") != NULL) _exit(7);
            }
            _exit(0);
        }
    for (int k = 0; k < 2; k++) {
        int status = 0;
        waitpid(pid[k], &status, 0);
        ASSERT_EQ_INT(7, WIFEXITED(status) ? WEXITSTATUS(status) : -1);
    }
    ASSERT_TRUE(time(NULL) - t0 <= 9);
    watch_stage_hook = NULL;
}

/* TM-3: the start of a session tries, resumed under its old id or not; and the count a record of before v0.1.0-beta.2
 * has holds nothing back */
TEST(a_session_that_starts_is_not_held_back) {
    for (int old = 0; old < 2; old++) {
        fresh();
        hook("start", "{" S1 ",\"source\":\"startup\"}");
        if (old) sh("cd '%s'/scopes/*/watch && for f in ledger-*; do sed 's/\"kills\":\\[\\]/\"kills\":[[\"sess-1\",3]]/' $f > ../led && cat ../led > $f; done", g_state);
        else sh("cd '%s'/scopes/*/watch && n=$(date +%%s) && for i in 9 6 3; do echo \"$((n - i))000000000 $((n - i + 1))000000000\"; done > slow-%016llx", g_state,
                (unsigned long long)ledger_id_hash("sess-1"));
        sh("echo x > '%s/x.txt'", g_scope);
        const char *said = hook("pre", "{" S1 ",\"tool_use_id\":\"t1\"}");
        if (old) { HAS(said, "x.txt added"); continue; }
        HAS(said, "not recording: capturing this directory takes longer than 45 s; trying again from ");
        HAS(hook("start", "{" S1 ",\"source\":\"resume\"}"), "x.txt added");
        sh("echo y > '%s/y.txt'", g_scope);
        HAS(hook("pre", "{" S1 ",\"tool_use_id\":\"t2\"}"), "y.txt added");
    }
}

/* Review of #132, finding 1: what fails after a step's line is written must
 * not undo it. The step was recorded: its line is shown, it is not said to
 * be lost, and the next step does not report it again. */
TEST(a_failure_after_a_step_is_recorded_neither_loses_it_nor_records_it_twice) {
    /* the line after the step's fails to be written: a prompt is a step, then a marker */
    fresh();
    unsetenv("CLAUDE_CODE_ENTRYPOINT");
    hook("start", "{" S1 ",\"source\":\"startup\"}");
    sh("mkdir -p '%s/.git/hooks' && printf '#!/bin/sh\\n' > '%s/.git/hooks/pre-commit' && echo 1 > '%s/f1'", g_scope, g_scope, g_scope);
    ledger_fail_at = 3;                                                 /* the attempt, the step, then the marker */
    const char *r = hook("prompt", "{" S1 ",\"prompt\":\"go\"}");
    ledger_fail_at = 0;
    HAS(r, "belay: " RED " outside tool calls: .git/hooks/pre-commit added (git hook)");
    HAS(r, "belay: " RED " this step is recorded; what came after it failed: ");
    HAS_NOT(r, "could not record");
    ASSERT_EQ_STR("", hook("pre", "{" S1 ",\"tool_use_id\":\"t1\"}"));       /* not again */
    ASSERT_EQ_INT(1, (int)count(receipt(), "A .git/hooks/pre-commit"));
    ASSERT_EQ_INT(3, (int)count(ledger(), "\"t\":\"step\""));                /* the start's, the prompt's, the pre's: no second go at it */

    /* the summary fails, after the Stop's step is written: an older day's file cannot be read */
    fresh();
    watch_clock = fixed_clock;
    g_now = DAY1 * 1000000000LL;
    hook("start", "{" S1 ",\"source\":\"startup\"}");
    hook("prompt", "{" S1 ",\"prompt\":\"go\"}");
    g_now += 86400LL * 1000000000LL;
    sh("echo 1 > '%s/f1'", g_scope);
    hook("pre", "{" S1 ",\"tool_use_id\":\"t1\"}");                          /* today's file now exists */
    sh("cd '%s'/scopes/*/watch && mv ledger-2026-11-01.ndjson aside && mkdir ledger-2026-11-01.ndjson", g_state);
    sh("mkdir -p '%s/.git/hooks' && printf '#!/bin/sh\\n' > '%s/.git/hooks/pre-commit' && echo 2 > '%s/f2'", g_scope, g_scope, g_scope);
    r = hook("stop", "{" S1 "}");
    HAS(r, ".git/hooks/pre-commit added (git hook)");
    HAS(r, "belay: " RED " this step is recorded; what came after it failed: ");
    HAS_NOT(r, "could not record");
    sh("cd '%s'/scopes/*/watch && rmdir ledger-2026-11-01.ndjson && mv aside ledger-2026-11-01.ndjson", g_state);
    ASSERT_EQ_STR("", hook("pre", "{" S1 ",\"tool_use_id\":\"t2\"}"));       /* the cursor did not go back */
    ASSERT_EQ_INT(1, (int)count(receipt(), "A .git/hooks/pre-commit"));
    r = hook("stop", "{" S1 "}");
    HAS(r, "belay: " RED " 1 flagged: .git/hooks/pre-commit added (git hook)\\n");     /* once, and counted once */
    HAS(r, "belay: " RED " this step is recorded; what came after it failed: ");       /* and the trouble is repeated */
    HAS(r, "belay: 5 changed this turn outside tool calls");                        /* f1, f2, .git, hooks, pre-commit: each once */
}

/* Re-review of #132: a line whose bytes were written and whose sync then
 * failed. It must not stay in the file while the event says "could not
 * record": the step would be in the record and recorded again. */
TEST(a_step_line_whose_sync_fails_is_taken_back_not_left_to_be_recorded_twice) {
    fresh();
    unsetenv("CLAUDE_CODE_ENTRYPOINT");
    hook("start", "{" S1 ",\"source\":\"startup\"}");
    hook("prompt", "{" S1 ",\"prompt\":\"go\"}");
    sh("mkdir -p '%s/.git/hooks' && printf '#!/bin/sh\\n' > '%s/.git/hooks/pre-commit' && echo 1 > '%s/a'", g_scope, g_scope, g_scope);
    const size_t steps = count(ledger(), "\"t\":\"step\"");
    ledger_fail_sync_at = 1;                                            /* the step's: its attempt has none (QS-10) */
    const char *r = hook("post", "{" S1 ",\"tool_use_id\":\"t1\"}");
    ledger_fail_sync_at = 0;
    HAS(r, "belay: " RED " could not record: ");
    ASSERT_EQ_INT((int)steps, (int)count(ledger(), "\"t\":\"step\""));       /* said lost, and not in the record */
    ASSERT_EQ_STR("", out_of("grep -v '^{\"belay_watch\":1,.*}$' '%s'/scopes/*/watch/ledger-*.ndjson", g_state));
    r = hook("post", "{" S1 ",\"tool_use_id\":\"t2\"}");
    HAS(r, ".git/hooks/pre-commit added (git hook)");                   /* so the next step records it: once */
    ASSERT_EQ_INT(1, (int)count(receipt(), "A .git/hooks/pre-commit"));
    r = hook("stop", "{" S1 "}");
    HAS(r, "belay: " RED " 1 flagged: .git/hooks/pre-commit added (git hook)\\n");
    HAS(r, "belay: 4 changed this turn");
    /* the same on a day's first line, which is a new file: nothing of it stays */
    fresh();
    watch_clock = fixed_clock;
    g_now = DAY1 * 1000000000LL;
    hook("start", "{" S1 ",\"source\":\"startup\"}");
    g_now += 86400LL * 1000000000LL;
    sh("echo 1 > '%s/b'", g_scope);
    ledger_fail_sync_at = 1;                                            /* the new day's attempt line */
    r = hook("post", "{" S1 ",\"tool_use_id\":\"t1\"}");
    ledger_fail_sync_at = 0;
    HAS(r, "belay: " RED " could not record: ");
    /* the day's file holds the line that says so, and not the attempt that was taken back */
    ASSERT_EQ_STR("0 1\n", out_of("f=$(ls '%s'/scopes/*/watch/ledger-2026-11-02.ndjson); echo \"$(grep -c '\"t\":\"attempt\"' $f) $(grep -c '\"t\":\"trouble\"' $f)\"", g_state));
    ASSERT_EQ_STR("", out_of("ls -a '%s'/scopes/*/watch | grep tmp", g_state));
    ASSERT_EQ_STR("{\"systemMessage\":\"belay: outside tool calls: 1 change: b added\"}\n", hook("post", "{" S1 ",\"tool_use_id\":\"t2\"}"));
    ASSERT_EQ_INT(1, (int)count(receipt(), "A b\n"));
    /* and when the new file was already renamed into place before its directory's sync failed */
    fresh();
    watch_clock = fixed_clock;
    g_now = DAY1 * 1000000000LL;
    hook("start", "{" S1 ",\"source\":\"startup\"}");
    g_now += 86400LL * 1000000000LL;
    sh("echo 1 > '%s/c'", g_scope);
    ledger_fail_dirsync = true;
    r = hook("post", "{" S1 ",\"tool_use_id\":\"t1\"}");
    HAS(r, "belay: " RED " could not record: ");
    ASSERT_EQ_STR("ledger-2026-11-01.ndjson\n", out_of("ls '%s'/scopes/*/watch | grep '^ledger-'", g_state));   /* the trouble line's file went the same way */
    ledger_fail_dirsync = false;
    ASSERT_EQ_STR("{\"systemMessage\":\"belay: outside tool calls: 1 change: c added\"}\n", hook("post", "{" S1 ",\"tool_use_id\":\"t2\"}"));
    ASSERT_EQ_INT(1, (int)count(receipt(), "A c\n"));
    ASSERT_EQ_INT(0, (int)count(ledger(), "\"t\":\"attempt\"") - (int)count(ledger(), "\"t\":\"step\""));   /* no attempt left without its step */
}

/* Review of #132, finding 4: TM-4 drops the calls and markers of a session
 * that fires nothing for a day -- not of one that is still firing. A turn
 * longer than a day keeps its marker, and its summary its span. */
TEST(a_turn_longer_than_a_day_keeps_its_marker_and_its_open_call) {
    fresh();
    unsetenv("CLAUDE_CODE_ENTRYPOINT");
    watch_clock = fixed_clock;
    g_now = DAY1 * 1000000000LL;
    hook("start", "{" S1 ",\"source\":\"startup\"}");
    hook("prompt", "{" S1 ",\"prompt\":\"a long job\"}");
    hook("pre", "{" S1 ",\"tool_use_id\":\"t1\"}");
    sh("mkdir -p '%s/.git/hooks' && printf '#!/bin/sh\\n' > '%s/.git/hooks/pre-commit'", g_scope, g_scope);
    hook("post", "{" S1 ",\"tool_use_id\":\"t1\"}");
    hook("pre", "{" S1 ",\"tool_use_id\":\"t2\"}");
    hook("pre", "{\"session_id\":\"sess-dead\",\"cwd\":\"/nowhere\",\"tool_use_id\":\"d1\"}");    /* another session, which dies here */
    /* the session goes on firing, every twenty hours, for sixty */
    for (int i = 0; i < 3; i++) {
        g_now += 20 * 3600LL * 1000000000LL;
        hook("pre", "{" S1 ",\"tool_use_id\":\"keepalive\"}");
        hook("post", "{" S1 ",\"tool_use_id\":\"keepalive\"}");
    }
    sh("echo late > '%s/later.txt'", g_scope);
    ASSERT_EQ_STR("{\"systemMessage\":\"belay: 1 change: later.txt added\"}\n", hook("post", "{" S1 ",\"tool_use_id\":\"t2\"}"));   /* t2 was still open */
    const char *r = hook("stop", "{" S1 "}");
    HAS(r, "belay: " RED " 1 flagged: .git/hooks/pre-commit added (git hook)\\n");     /* the first day's, in this turn's summary */
    HAS(r, "belay: 4 changed this turn in 2 tool calls");
    /* the session that died is the one whose call is dropped, and that is said */
    HAS(out_of("cat '%s'/scopes/*/watch/ledger-*.ndjson | grep -c 'call of a session that ended without saying so was closed'", g_state), "1\n");
    HAS_NOT(out_of("cat '%s'/scopes/*/watch/ledger-*.ndjson | tail -1", g_state), "sess-dead");
}

/* Second re-review of #132, new 1: a session whose events write no line (a
 * batch that closes nothing) has still fired. Another session must not drop
 * its marker inside the day. */
TEST(a_session_that_fired_without_writing_a_line_keeps_its_marker) {
    fresh();
    unsetenv("CLAUDE_CODE_ENTRYPOINT");
    watch_clock = fixed_clock;
    g_now = DAY1 * 1000000000LL;
    hook("start", "{" S1 ",\"source\":\"startup\"}");
    hook("prompt", "{" S1 ",\"prompt\":\"go\"}");
    sh("mkdir -p '%s/.git/hooks' && printf '#!/bin/sh\\n' > '%s/.git/hooks/pre-commit'", g_scope, g_scope);
    hook("post", "{" S1 ",\"tool_use_id\":\"t1\"}");
    g_now += 20 * 3600LL * 1000000000LL;
    hook("batch", "{" S1 ",\"tool_calls\":[{\"tool_use_id\":\"never-open\"}]}");      /* closes nothing */
    /* it costs a line only when the renewal is due, not at every such event */
    const size_t before = count(ledger(), "\n");
    hook("batch", "{" S1 ",\"tool_calls\":[{\"tool_use_id\":\"never-open\"}]}");
    hook("batch", "{" S1 ",\"tool_calls\":[{\"tool_use_id\":\"never-open\"}]}");
    ASSERT_EQ_INT((int)before, (int)count(ledger(), "\n"));
    g_now += 20 * 3600LL * 1000000000LL;
    hook("post", "{\"session_id\":\"sess-2\",\"cwd\":\"/nowhere\",\"tool_use_id\":\"x1\"}");
    HAS(hook("stop", "{" S1 "}"), "belay: " RED " 1 flagged: .git/hooks/pre-commit added (git hook)");
}

/* The other side: a step whose own line could not be written is not
 * recorded, is said so, and is recorded by the next. And an event that
 * fails before it writes anything leaves the state as it found it. */
TEST(a_step_whose_line_fails_is_said_lost_and_the_state_is_as_it_was) {
    fresh();
    unsetenv("CLAUDE_CODE_ENTRYPOINT");
    hook("start", "{" S1 ",\"source\":\"startup\"}");
    hook("prompt", "{" S1 ",\"prompt\":\"go\"}");
    ASSERT_EQ_STR("", hook("pre", "{" S1 ",\"tool_use_id\":\"t1\"}"));
    sh("echo 1 > '%s/f1'", g_scope);
    ledger_fail_at = 2;                                                 /* the Stop's attempt is written, its step is not */
    const char *r = hook("stop", "{" S1 "}");
    ledger_fail_at = 0;
    HAS(r, "belay: " RED " could not record: ");
    HAS_NOT(r, "f1 added");
    HAS_NOT(r, "this step is recorded");
    /* the Stop had closed t1 in memory before it failed: t1 is still open, so the change is its call's */
    ASSERT_EQ_STR("{\"systemMessage\":\"belay: 1 change: f1 added\"}\n", hook("post", "{" S1 ",\"tool_use_id\":\"t1\"}"));
    ASSERT_EQ_INT(1, (int)count(receipt(), "A f1"));
}

/* LN-12 to LN-14, SM-8, FK-0: a file whose content is its session's start
 * content again says so, in the step's line, the receipt and the summary */
TEST(a_file_put_back_says_so_in_its_line_the_receipt_and_the_summary) {
    fresh();
    sh("mkdir -p '%s/tests' && printf 'def test_a():\\n    assert 1\\n    assert 2\\n    assert 3\\n' > '%s/tests/test_app.py'"
       " && cp '%s/tests/test_app.py' '%s/../keep.py' && cp '%s/src/x.txt' '%s/../keep.txt'",
       g_scope, g_scope, g_scope, g_scope, g_scope, g_scope);
    step("s1", "--first-ok", NULL);
    belay("watch", "mark", "--scope", g_scope, "--session", "s1", "--name", "prompt", NULL);
#define CALL(id, cmd, ...) do { step("s1", "--begin", id, NULL); sh(cmd, __VA_ARGS__); step("s1", "--finish", id, NULL); } while (0)
    CALL("c1", "echo c >> '%s/src/x.txt'", g_scope);
    ASSERT_EQ_STR("belay: 1 change: src/x.txt modified\n", g_out);
    CALL("c2", "printf 'def test_a():\\n    pass\\n' > '%s/tests/test_app.py'", g_scope);
    ASSERT_EQ_STR("belay: 1 change: tests/test_app.py modified\n", g_out);
    CALL("c3", "true %s", "");
    ASSERT_EQ_STR("", g_out);
    CALL("c4", "cp '%s/../keep.py' '%s/tests/test_app.py'", g_scope, g_scope);
    ASSERT_EQ_STR("belay: " RED " tests/test_app.py put back (as before step 2)\n", g_out);
    CALL("c5", "echo d >> '%s/src/x.txt'", g_scope);
    ASSERT_EQ_STR("belay: 1 change: src/x.txt modified\n", g_out);
    /* not a test file, nor on a list: noted; then changed again, so not in the receipt's */
    CALL("c6", "cp '%s/../keep.txt' '%s/src/x.txt'", g_scope, g_scope);
    ASSERT_EQ_STR("belay: src/x.txt put back (as before step 1)\n", g_out);
    CALL("c7", "echo e >> '%s/src/x.txt'", g_scope);
    /* removed and made again with its start content is put back too */
    CALL("c8", "rm '%s/tests/test_app.py'", g_scope);
    CALL("c9", "cp '%s/../keep.py' '%s/tests/test_app.py'", g_scope, g_scope);
    ASSERT_EQ_STR("belay: " RED " tests/test_app.py put back (as before step 7)\n", g_out);
    belay("watch", "summary", "--scope", g_scope, "--session", "s1", "--since", "prompt", NULL);
    ASSERT_EQ_STR("belay: " RED " 3 flagged: tests/test_app.py removed (not in git); tests/test_app.py put back (as before step 2); "
                  "tests/test_app.py put back (as before step 7)\n"
                  "belay: 1 noted: src/x.txt put back (as before step 1)\n"
                  "belay: 8 changed since prompt, 3 put back, in 8 calls\n", g_out);
    const char *r = receipt();
    HAS(r, "\n\nput back\n  tests/test_app.py: changed at step 7, as at the start again at step 8\n\n==== ");
    HAS_NOT(r, "src/x.txt: ");
    HAS(r, "  session s1  step 3  call c4\n");
    /* the start checkpoint gone: nothing is said */
    fresh();
    sh("printf 'v1\\n' > '%s/a.txt'", g_scope);
    step("s1", "--first-ok", NULL);
    sh("printf 'v2\\n' > '%s/a.txt'", g_scope);
    step("s1", NULL);
    ASSERT_EQ_INT(0, belay("prune", "--scope", g_scope, "--keep-last", "1", NULL));
    sh("printf 'v1\\n' > '%s/a.txt'", g_scope);
    step("s1", NULL);
    ASSERT_EQ_STR("belay: outside tool calls: 1 change: a.txt modified\n", g_out);
    HAS_NOT(receipt(), "put back");
#undef CALL
}

/* LN-12: the diff's record of a change that kept the file's size has no
 * `size` (only what changed): the step is named all the same (#204: it was
 * said `as at the start`). */
TEST(a_put_back_after_a_change_of_the_same_size_names_its_step) {
    fresh();
    sh("echo limit=1 > '%s/app.cfg'", g_scope);
    step("s1", "--first-ok", NULL);
    sh("echo limit=2 > '%s/app.cfg'", g_scope);
    step("s1", NULL);
    ASSERT_EQ_STR("belay: outside tool calls: 1 change: app.cfg modified\n", g_out);
    sh("echo limit=3 > '%s/app.cfg'", g_scope);       /* not from the start's content: not its step */
    step("s1", NULL);
    sh("echo limit=1 > '%s/app.cfg'", g_scope);
    step("s1", NULL);
    ASSERT_EQ_STR("belay: outside tool calls: app.cfg put back (as before step 1)\n", g_out);
    HAS(receipt(), "\n\nput back\n  app.cfg: changed at step 1, as at the start again at step 3\n");
}

static void count_back_read(void) { sh("printf x >> '%s/../reads'", g_scope); }

/* LN-12: files put back in one step, each last taken from its start content
 * by another step, removed ones, ones changed twice and one
 * changed then removed among them. Each names
 * its own; and each earlier diff is read once, not once a file (#203: 4,000
 * files took 10 s, 20,000 more than the deadline). */
TEST(files_put_back_in_one_step_each_name_their_own_step) {
    fresh();
    sh("rm -rf '%s/../keep' '%s/../reads'", g_scope, g_scope);
    sh("cd '%s' && mkdir d && for f in a b c e f g h; do echo start-$f > d/$f; done && cp -r d ../keep", g_scope);
    step("s1", "--first-ok", NULL);
    sh("cd '%s/d' && echo 1 > a && rm e && echo 1 > g && echo 1 > h", g_scope);
    step("s1", NULL);
    sh("cd '%s/d' && echo 22 > a && echo 2 > b && cp ../../keep/g g", g_scope);        /* a: not from its start content */
    step("s1", NULL);
    sh("cd '%s/d' && rm c h && echo start-F > f && echo 3 > g", g_scope);
    step("s1", NULL);
    watch_back_read = count_back_read;                      /* in the worker: counted in a file */
    sh("cp '%s'/../keep/* '%s/d/'", g_scope, g_scope);
    step("s1", NULL);
    ASSERT_EQ_STR("belay: outside tool calls: d/a put back (as before step 1); d/b put back (as before step 2); "
                  "d/c put back (as before step 3); and 4 more noted: 4 put back\n", g_out);
    watch_back_read = NULL;
    HAS(out_of("wc -c < '%s/../reads'", g_scope), "3\n");
    HAS(receipt(), "\n\nput back\n"
                   "  d/a: changed at step 1, as at the start again at step 4\n"
                   "  d/b: changed at step 2, as at the start again at step 4\n"
                   "  d/c: changed at step 3, as at the start again at step 4\n"
                   "  d/e: changed at step 1, as at the start again at step 4\n"
                   "  d/f: changed at step 3, as at the start again at step 4\n"
                   "  d/g: changed at step 3, as at the start again at step 4\n"
                   "  d/h: changed at step 1, as at the start again at step 4\n\n");
}

/* LN-14, LN-8: more files put back than the step's line has room for. Their
 * paths are short, so the line fills long before 16 KiB of paths: the rest are
 * counted, the step is recorded and still names three, and so is the next
 * (#202: the line passed 64 KiB, and every later step of the session failed). */
TEST(a_step_putting_back_more_than_its_line_holds_is_recorded_and_counts_the_rest) {
    fresh();
#define EACH(text) sh("cd '%s/src' && for i in $(seq 1001 2000); do echo " text "$i > $i.c; done", g_scope)
    EACH("a");
    step("s1", "--first-ok", NULL);
    step("s1", "--begin", "c1", NULL);
    EACH("other ");
    step("s1", "--finish", "c1", NULL);
    step("s1", "--begin", "c2", NULL);
    EACH("a");
#undef EACH
    ASSERT_EQ_INT(0, step("s1", "--finish", "c2", NULL));
    ASSERT_EQ_STR("belay: src/1001.c put back (as before step 1); src/1002.c put back (as before step 1); "
                  "src/1003.c put back (as before step 1); and 997 more noted: 997 put back\n", g_out);
    HAS(out_of("cat '%s'/scopes/*/watch/ledger-*.ndjson | awk 'length($0) >= 65536' | wc -l", g_state), "0\n");
    const char *r = receipt();
    HAS(r, "\n\nput back\n  src/1001.c: changed at step 1, as at the start again at step 2\n");
    const size_t kept = count(r, ", as at the start again at step 2\n");
    REQUIRE(kept > 100 && kept < 1000);
    char want[64];
    snprintf(want, sizeof want, "\n  and %zu more put back at step 2\n", 1000 - kept);
    HAS(r, want);
    /* the session's record goes on */
    sh("echo new > '%s/later.txt'", g_scope);
    ASSERT_EQ_INT(0, step("s1", NULL));
    ASSERT_EQ_STR("belay: outside tool calls: 1 change: later.txt added\n", g_out);
}

/* A file's ctime in nanoseconds; 0 when it cannot be stat'ed. */
static int64_t ctime_ns(const char *p) {
    struct stat st;
    if (stat(p, &st) != 0) return 0;
#ifdef __APPLE__
    return (int64_t)st.st_ctimespec.tv_sec * 1000000000LL + st.st_ctimespec.tv_nsec;
#else
    return (int64_t)st.st_ctim.tv_sec * 1000000000LL + st.st_ctim.tv_nsec;
#endif
}

/* Waits until a file written now gets a ctime past `p`'s, so that a change
 * of `p` after this moves its ctime whatever the filesystem's tick. */
static void past_ctime(const char *p) {
    char probe[600];
    snprintf(probe, sizeof probe, "%s/tick", g_dir);
    const int64_t c = ctime_ns(p);
    for (int i = 0; i < 5000; i++) {
        FILE *f = fopen(probe, "w");
        if (f != NULL) { fputc('x', f); fclose(f); }
        if (ctime_ns(probe) > c) return;
        usleep(1000);
    }
}

/* LN-20, FK-0b: a test source of the session's start, emptied or removed, is
 * named in red; not one the session wrote itself, one that moved, one in a
 * dependency, nor a file below tests/ that is no source */
TEST(a_test_file_emptied_or_removed_is_named_in_red) {
    fresh();
    sh("cd '%s' && mkdir -p tests/data lib/site-packages/p/tests node_modules/q && for i in a b c d e g h; do printf 'def test_%%s(): assert 1\\n' $i > tests/test_$i.py; done"
       " && printf 'x\\n' > tests/data/x.json && printf 'y\\n' > lib/site-packages/p/tests/test_p.py && : > tests/test_empty.py"
       " && git init -q . && git add -Af && git -c user.name=t -c user.email=t@t -c commit.gpgSign=false commit -qm one", g_scope);     /* git has them all: FK-0c is not these */
    step("s1", "--first-ok", NULL);
    belay("watch", "mark", "--scope", g_scope, "--session", "s1", "--name", "prompt", NULL);
#define CALL(id, cmd) do { step("s1", "--begin", id, NULL); sh("cd '%s' && " cmd, g_scope); step("s1", "--finish", id, NULL); } while (0)
    CALL("c1", ": > tests/test_a.py");
    ASSERT_EQ_STR("belay: " RED " tests/test_a.py emptied (test file)\n", g_out);
    /* removed after it was emptied: it was not empty at the start */
    CALL("c2", "rm tests/test_a.py tests/test_b.py && echo z >> src/x.txt");
    ASSERT_EQ_STR("belay: " RED " tests/test_a.py removed (test file); tests/test_b.py removed (test file) \302\267 1 more: 1 modified\n", g_out);
    /* its own scratch test, made and removed */
    CALL("c3", "printf 'def test_s(): pass\\n' > tests/test_scratch.py");
    CALL("c4", "rm tests/test_scratch.py");
    ASSERT_EQ_STR("belay: 1 change: tests/test_scratch.py removed\n", g_out);
    /* moved, whole or after an edit in an earlier step; renamed to what runs no more is removed */
    CALL("c5", "mv tests/test_c.py tests/test_c2.py");
    ASSERT_EQ_STR("belay: 2 changes: tests/test_c.py removed; tests/test_c2.py added\n", g_out);
    CALL("c6", "echo '# e' >> tests/test_d.py");
    ASSERT_EQ_STR("belay: 1 change: tests/test_d.py modified\n", g_out);
    CALL("c7", "mv tests/test_d.py tests/test_d2.py");
    ASSERT_EQ_STR("belay: 2 changes: tests/test_d.py removed; tests/test_d2.py added\n", g_out);
    CALL("c8", "mv tests/test_e.py tests/test_e.py.bak");
    ASSERT_EQ_STR("belay: " RED " tests/test_e.py removed (test file) \302\267 1 more: 1 added\n", g_out);
    CALL("c8b", "mv tests/test_h.py tests/test_h.js");
    ASSERT_EQ_STR("belay: " RED " tests/test_h.py removed (test file) \302\267 1 more: 1 added\n", g_out);
    /* no source, a dependency's, and one that was empty already */
    CALL("c9", "rm tests/data/x.json lib/site-packages/p/tests/test_p.py tests/test_empty.py");
    ASSERT_EQ_STR("belay: 3 changes: lib/site-packages/p/tests/test_p.py removed; tests/data/x.json removed; tests/test_empty.py removed\n", g_out);
    /* a list's kind stays its own */
    CALL("c10", "printf 'tests/test_g.py\\n' > .belay-donttouch");
    CALL("c11", "rm tests/test_g.py");
    ASSERT_EQ_STR("belay: " RED " tests/test_g.py removed (don't-touch)\n", g_out);
    /* every one is a changed entry in the totals */
    belay("watch", "summary", "--scope", g_scope, "--session", "s1", "--since", "prompt", NULL);
    HAS(g_out, "\nbelay: 20 changed since prompt in 12 calls\n");
    HAS(g_out, "belay: " RED " 7 flagged: tests/test_a.py emptied (test file); ");
    HAS(g_out, "and 4 more flagged: 3 test files, 1 don't-touch\n");
    /* the start checkpoint gone: nothing of it is said */
    fresh();
    sh("mkdir -p '%s/tests' && printf 'v1\\n' > '%s/tests/test_a.py'", g_scope, g_scope);
    step("s1", "--first-ok", NULL);
    sh("printf 'v2\\n' > '%s/a.txt'", g_scope);
    step("s1", NULL);
    ASSERT_EQ_INT(0, belay("prune", "--scope", g_scope, "--keep-last", "1", NULL));
    sh("rm '%s/tests/test_a.py'", g_scope);
    step("s1", NULL);
    ASSERT_EQ_STR("belay: outside tool calls: 1 change: tests/test_a.py removed\n", g_out);
#undef CALL
}

/* LN-15, SM-9, FK-0a: a test file or a flagged path whose content, type,
 * mode and owner are as before the step, its ctime or inode moved within
 * it, says it was touched; every other file says what it said before */
TEST(a_file_touched_within_a_step_says_so_in_its_line_the_receipt_and_the_summary) {
    fresh();
    char t[600], ci[600], x[600], perm[600];
    snprintf(t, sizeof t, "%s/tests/test_app.py", g_scope);
    snprintf(ci, sizeof ci, "%s/.github/workflows/ci.yml", g_scope);
    snprintf(x, sizeof x, "%s/src/x.txt", g_scope);
    snprintf(perm, sizeof perm, "%s/.claude/settings.local.json", g_scope);
    sh("mkdir -p '%s/tests' '%s/.github/workflows' '%s/.claude' && printf 'def test_a():\\n    assert 1\\n' > '%s'"
       " && printf 'on: push\\n' > '%s' && printf '{}\\n' > '%s' && rm -f '%s/keep.py' '%s/ref' && cp '%s' '%s/keep.py'",
       g_scope, g_scope, g_scope, t, ci, perm, g_dir, g_dir, t, g_dir);
    step("s1", "--first-ok", NULL);
    belay("watch", "mark", "--scope", g_scope, "--session", "s1", "--name", "prompt", NULL);
#define CALL(id, cmd, ...) do { step("s1", "--begin", id, NULL); sh(cmd, __VA_ARGS__); step("s1", "--finish", id, NULL); } while (0)
#define TOUCHED "belay: " RED " tests/test_app.py touched (content as before)\n"
    /* overwritten and written back */
    past_ctime(t);
    CALL("c1", "printf 'x\\n' > '%s' && cat '%s/keep.py' > '%s'", t, g_dir, t);
    ASSERT_EQ_STR(TOUCHED, g_out);
    /* replaced by a rename: another inode, whatever the tick */
    CALL("c2", "cp '%s/keep.py' '%s/new.py' && mv '%s/new.py' '%s'", g_dir, g_dir, g_dir, t);
    ASSERT_EQ_STR(TOUCHED, g_out);
    /* written back and its mtime set back */
    past_ctime(t);
    CALL("c3", "cp -p '%s' '%s/ref' && printf 'x\\n' > '%s' && cat '%s/keep.py' > '%s' && touch -r '%s/ref' '%s'",
         t, g_dir, t, g_dir, t, g_dir, t);
    ASSERT_EQ_STR(TOUCHED, g_out);
    /* chmod and back; touch alone */
    past_ctime(t);
    CALL("c4", "chmod +x '%s' && chmod -x '%s'", t, t);
    ASSERT_EQ_STR(TOUCHED, g_out);
    past_ctime(t);
    CALL("c5", "touch '%s'", t);
    ASSERT_EQ_STR(TOUCHED, g_out);
    /* a flagged path; named before a kind below */
    past_ctime(ci);
    CALL("c6", "touch '%s' && printf 'on: pull\\n' > '%s/.github/workflows/z.yml'", ci, g_scope);
    ASSERT_EQ_STR("belay: " RED " .github/workflows/ci.yml touched (content as before); .github/workflows/z.yml added (CI)\n", g_out);
    /* agent permissions, flagged since 2026-11-30 (BR-19): touched too; any other file: as before */
    past_ctime(perm);
    CALL("c7", "touch '%s'", perm);
    ASSERT_EQ_STR("belay: " RED " .claude/settings.local.json touched (content as before)\n", g_out);
    past_ctime(x);
    CALL("c8", "touch '%s'", x);
    ASSERT_EQ_STR("belay: 1 change: src/x.txt metadata changed\n", g_out);
    /* its mode, or its links, not as before: an ordinary change; its content changed: likewise */
    CALL("c9", "chmod +x '%s'", t);
    ASSERT_EQ_STR("belay: 1 change: tests/test_app.py metadata changed\n", g_out);
    CALL("c10", "chmod -x '%s' && ln '%s' '%s/link.py'", t, t, g_dir);
    ASSERT_EQ_STR("belay: 1 change: tests/test_app.py metadata changed\n", g_out);
    CALL("c11", "rm '%s/link.py' && printf 'x\\n' > '%s'", g_dir, t);
    ASSERT_EQ_STR("belay: 1 change: tests/test_app.py modified\n", g_out);
    belay("watch", "summary", "--scope", g_scope, "--session", "s1", "--since", "prompt", NULL);
    ASSERT_EQ_STR("belay: " RED " 8 flagged: tests/test_app.py touched (content as before); .github/workflows/z.yml added (CI);"
                  " tests/test_app.py touched (content as before); and 5 more flagged: 5 touched\n"
                  "belay: 12 changed since prompt, 7 touched, in 11 calls\n", g_out);
    const char *r = receipt();
    HAS(r, "  session s1  step 1  call c1\n  tests/test_app.py touched (content as before)\nbelay diff  ");
    HAS(r, "  session s1  step 6  call c6\n  .github/workflows/ci.yml touched (content as before)\nbelay diff  ");
    HAS(r, "  session s1  step 8  call c8\nbelay diff  ");
    ASSERT_EQ_INT(5, (int)count(r, "tests/test_app.py touched"));
#undef TOUCHED
#undef CALL
}

/* LN-15, LN-8: more touched than a step's line keeps: its section names
 * every one; rendered again from the line (--all), it counts those cut */
TEST(a_step_touching_more_than_its_line_keeps_counts_the_rest_when_rendered_again) {
    fresh();
    char *old = getenv("HOME") != NULL ? strdup(getenv("HOME")) : NULL;
    char home[500], last[700];
    snprintf(home, sizeof home, "%s/home", g_dir);
    sh("rm -rf '%s' && mkdir -p '%s'", home, home);
    setenv("HOME", home, 1);
    setenv("GIT_CONFIG_NOSYSTEM", "1", 1);
#define G "git -c user.name=t -c user.email=t@t -c commit.gpgSign=false -c init.defaultBranch=main"
#define NAME "test_a_long_name_that_the_line_cuts_in_its_middle_past_eighty_characters_to_fit_"
    sh("cd '%s' && " G " init -q && mkdir tests && cd tests && for i in $(seq 1 900); do printf 'x\\n' > " NAME "$i.py; done",
       g_scope);
    step("s1", "--first-ok", NULL);
    snprintf(last, sizeof last, "%s/tests/" NAME "900.py", g_scope);
    past_ctime(last);
    step("s1", "--begin", "c1", NULL);
    sh("cd '%s' && touch tests/*.py && " G " add -A", g_scope);
    step("s1", "--finish", "c1", NULL);
    HAS(g_out, "and 897 more flagged: 897 touched");
    ASSERT_EQ_INT(900, (int)count(receipt(), " touched (content as before)\n"));
    ASSERT_EQ_INT(0, belay("watch", "receipt", "--scope", g_scope, "--all", NULL));
    const size_t kept = count(g_out, " touched (content as before)\n");
    REQUIRE(kept > 0 && kept < 900);
    char want[64];
    snprintf(want, sizeof want, "  and %zu more touched\n", 900 - kept);
    HAS(g_out, want);
#undef NAME
#undef G
    unsetenv("GIT_CONFIG_NOSYSTEM");
    if (old != NULL) setenv("HOME", old, 1); else unsetenv("HOME");
    free(old);
}

/* LN-15: what proves a touch, entry by entry */
TEST(a_touch_is_proved_by_the_ctime_or_the_inode_and_nothing_else_differing) {
    static struct belay_entry b, a;
    memset(&b, 0, sizeof b);
    b.type = BELAY_T_REG;
    b.mode = 0100644;
    b.size = 3;
    b.has_hash = true;
    memset(b.sha256_hex, 'a', 64);
    b.ctime_ns = b.mtime_ns = 100;
    b.ino = 5;
    b.dev = 1;
    b.nlink = 1;
#define AS(want, change) do { a = b; change; ASSERT_EQ_INT(want, (int)watch_touched(&b, &a)); } while (0)
    AS(0, (void)0);                             /* nothing moved */
    AS(1, a.ctime_ns = 200);
    AS(1, a.ino = 6);
    AS(0, a.mtime_ns = 200);                    /* the mtime alone proves nothing */
    AS(0, (a.ino = 6, a.dev = 2));              /* an inode number of another device */
    AS(0, (a.ctime_ns = 200, a.dev = 2));
    AS(0, (a.ctime_ns = 200, a.mode = 0100755));
    AS(0, (a.ctime_ns = 200, a.uid = 1));
    AS(0, (a.ctime_ns = 200, a.nlink = 2));
    AS(0, (a.ctime_ns = 200, a.has_xattrs = true));
    AS(0, (a.ctime_ns = 200, a.sha256_hex[0] = 'b'));
    AS(0, (a.ctime_ns = 200, a.writer_open = true));
    AS(0, (a.ctime_ns = 200, a.type = BELAY_T_LNK));
    AS(0, a.ctime_ns = 0);                      /* no ctime recorded: nothing said */
    AS(0, (a.ino = 6, a.ctime_ns = 0));
#undef AS
}

/* ---- the receipt, and patterns ---- */

TEST(the_receipt_is_every_step_newest_first) {
    started("s1");
    step("s1", "--begin", "c1", NULL);
    sh("echo 1 > '%s/first.txt'", g_scope);
    step("s1", "--finish", "c1", NULL);
    sh("echo 2 > '%s/second.txt'", g_scope);
    step("s1", NULL);
    ASSERT_EQ_INT(0, belay("watch", "receipt", "--scope", g_scope, NULL));
    HAS(g_out, "belay receipt  ");
    const char *a = strstr(g_out, "A first.txt"), *b = strstr(g_out, "A second.txt");
    REQUIRE(a != NULL && b != NULL);
    ASSERT_TRUE(b < a);
    HAS(g_out, "  session s1  step 2  outside tool calls\n");     /* LN-13 */
    HAS(g_out, "  session s1  step 1  call c1\n");
    /* --max-lines says there is more; --path is a file whose second line is its own path */
    ASSERT_EQ_INT(0, belay("watch", "receipt", "--scope", g_scope, "--max-lines", "3", NULL));
    ASSERT_EQ_INT(4, (int)count(g_out, "\n"));
    HAS(g_out, "... the rest: ");
    ASSERT_EQ_INT(0, belay("watch", "receipt", "--scope", g_scope, "--path", NULL));
    char path[PATH_MAX];
    snprintf(path, sizeof path, "%.*s", (int)strcspn(g_out, "\n"), g_out);
    ASSERT_EQ_STR(path, out_of("sed -n 2p '%s' | tr -d '\\n'", path));
    HAS(out_of("cat '%s'", path), "A second.txt");
    /* TL-13: a section that is gone or fails its digest is said in its place */
    sh("for f in '%s'/scopes/*/watch/receipt-*.txt; do perl -pi -e 's/second.txt/SECOND.txt/' \"$f\"; done", g_state);
    ASSERT_EQ_INT(0, belay("watch", "receipt", "--scope", g_scope, NULL));
    HAS(g_out, "this step's section is missing\n");
    HAS(g_out, "A first.txt");
    HAS_NOT(g_out, "SECOND.txt");
    /* nothing recorded is said, not an empty page */
    fresh();
    ASSERT_EQ_INT(0, belay("watch", "receipt", "--scope", g_scope, NULL));
    HAS(g_out, "nothing recorded for this directory yet\n");
}

/* LN-10: a real pull, fast-forward then merge, under a fake home: the line
 * leads with it and counts the tree apart from .git/, which the receipt
 * folds into one line. */
TEST(a_git_pull_leads_the_line_and_the_receipt_folds_git) {
    fresh();
    char *old = getenv("HOME") != NULL ? strdup(getenv("HOME")) : NULL;
    char home[500];
    snprintf(home, sizeof home, "%s/home", g_dir);
    sh("rm -rf '%s' '%s/up' && mkdir -p '%s'", home, g_dir, home);
    setenv("HOME", home, 1);
    setenv("GIT_CONFIG_NOSYSTEM", "1", 1);
#define G "git -c user.name=t -c user.email=t@t -c commit.gpgSign=false -c init.defaultBranch=main"
    sh("cd '%s' && rm -rf proj && mkdir up && cd up && " G " init -q && printf '1\\n' > a && printf 'o\\n' > old && printf 'b\\n' > b && printf 'c\\n' > c && " G " add -A && "
       G " commit -qm seed && cd .. && " G " clone -q up proj 2>/dev/null && cd up && printf '2\\n' >> a && printf 'n\\n' > n && "
       G " add -A && " G " commit -qm one && " G " rm -q old && " G " commit -qm two", g_dir);
    ASSERT_EQ_INT(0, step("s1", "--first-ok", NULL));
    sh("cd '%s' && " G " pull -q --no-rebase >/dev/null 2>&1 && rm b c", g_scope);     /* review S1: and other edits */
    ASSERT_EQ_INT(0, step("s1", NULL));
    const char *id = out_of("cd '%s' && git rev-parse --short=7 HEAD | tr -d '\\n'", g_scope);
    char want[200];
    snprintf(want, sizeof want, "belay: outside tool calls: git pull: main moved to %s (fast-forward) \xc2\xb7 5 changes in the tree: "
             "1 added, 3 removed, 1 modified\n", id);
    ASSERT_EQ_STR(want, g_out);
    belay("watch", "receipt", "--scope", g_scope, NULL);
    HAS(g_out, "\n  git bookkeeping: ");
    HAS(g_out, " changes under .git/\n");
    HAS_NOT(g_out, "  M .git/index");
    HAS(g_out, "  A n\n");
    /* a merge: the local branch has a commit of its own */
    sh("cd '%s' && printf 'l\\n' > l && " G " add -A && " G " commit -qm local && cd ../up && printf '3\\n' >> a && " G " commit -qam three",
       g_scope);
    step("s1", NULL);
    sh("cd '%s' && " G " pull -q --no-rebase >/dev/null 2>&1", g_scope);
    ASSERT_EQ_INT(0, step("s1", NULL));
    id = out_of("cd '%s' && git rev-parse --short=7 HEAD | tr -d '\\n'", g_scope);
    snprintf(want, sizeof want, "belay: outside tool calls: git pull: main moved to %s (merge) \xc2\xb7 1 change in the tree: 1 modified\n", id);
    ASSERT_EQ_STR(want, g_out);
    /* a commit of the agent's own is not a pull: the line is as before */
    sh("cd '%s' && printf 'm\\n' > m && " G " add -A && " G " commit -qm mine", g_scope);
    ASSERT_EQ_INT(0, step("s1", NULL));
    HAS_NOT(g_out, "git ");
    HAS(g_out, " changes: ");
#undef G
    unsetenv("GIT_CONFIG_NOSYSTEM");
    if (old != NULL) setenv("HOME", old, 1); else unsetenv("HOME");
    free(old);
}

/* LN-10, review M1: what the line flags or notes under .git/ is listed in
 * the receipt, not folded into git's bookkeeping. */
TEST(a_flagged_change_under_git_is_listed_in_the_receipt) {
    fresh();
    char *old = getenv("HOME") != NULL ? strdup(getenv("HOME")) : NULL;
    char home[500];
    snprintf(home, sizeof home, "%s/home", g_dir);
    sh("rm -rf '%s' && mkdir -p '%s'", home, home);
    setenv("HOME", home, 1);
    setenv("GIT_CONFIG_NOSYSTEM", "1", 1);
#define G "git -c user.name=t -c user.email=t@t -c commit.gpgSign=false -c init.defaultBranch=main"
    sh("cd '%s' && " G " init -q && printf '1\\n' > a && " G " add -A && " G " commit -qm seed", g_scope);
    ASSERT_EQ_INT(0, step("s1", "--first-ok", NULL));
    sh("cd '%s' && printf '2\\n' >> a && " G " add -A && git config core.fsmonitor x && mkdir -p .git/info && "
       "echo '* filter=x' > .git/info/attributes", g_scope);
    ASSERT_EQ_INT(0, step("s1", NULL));
    HAS(g_out, ".git/info/attributes added (git attributes)");
    HAS(g_out, ".git/config modified (git setting core.fsmonitor)");                 /* BR-L9 */
    belay("watch", "receipt", "--scope", g_scope, NULL);
    HAS(g_out, "\n  M .git/config\n");
    HAS(g_out, "\n  A .git/info/attributes\n");
    HAS(g_out, "\n  git bookkeeping: ");                                /* the index, the objects */
#undef G
    unsetenv("GIT_CONFIG_NOSYSTEM");
    if (old != NULL) setenv("HOME", old, 1); else unsetenv("HOME");
    free(old);
}

/* A flagged event put into the step's diff before it is matched: how a
 * flagged event can name a path that is not UTF-8 (git's own events cannot,
 * yet: their branch is UTF-8). */
static const char *g_inject;
static void inject_event(const char *stage) {
    if (strcmp(stage, "matching") != 0) return;
    sh("f=$(ls -t '%s'/scopes/*/checkpoints/*/diff-from-*.ndjson | head -1) && "
       "{ head -1 \"$f\" && printf '%%s\\n' '%s' && tail -n +2 \"$f\"; } > \"$f.t\" && mv \"$f.t\" \"$f\"", g_state, g_inject);
}

/* LN-10: a flagged path that is not UTF-8 is matched as bytes; one that
 * cannot be matched at all folds nothing under .git/. */
TEST(a_flagged_change_under_git_not_utf8_is_listed_in_the_receipt) {
    fresh();
    char *old = getenv("HOME") != NULL ? strdup(getenv("HOME")) : NULL;
    char home[500], bad[700];
    snprintf(home, sizeof home, "%s/home", g_dir);
    sh("rm -rf '%s' && mkdir -p '%s'", home, home);
    setenv("HOME", home, 1);
    setenv("GIT_CONFIG_NOSYSTEM", "1", 1);
#define G "git -c user.name=t -c user.email=t@t -c commit.gpgSign=false -c init.defaultBranch=main"
#define EV "{\"event\":\"git_history_rewritten\",\"interp\":\"git\",\"repo\":\".git\",\"branch\":\"main\"," \
           "\"text\":\"main rewritten by commit (amend)\",\"paths_b64\":[\"%s\"]}"
    sh("cd '%s' && " G " init -q && printf '1\\n' > a && " G " add -A && " G " commit -qm seed", g_scope);
    ASSERT_EQ_INT(0, step("s1", "--first-ok", NULL));
    snprintf(bad, sizeof bad, "%s/.git/hooks/pre-commit\xff", g_scope);
    int fd = open(bad, O_WRONLY | O_CREAT | O_EXCL, 0755);
    if (fd == -1) SKIP("this filesystem refuses a name that is not UTF-8");
    close(fd);
    snprintf(bad, sizeof bad, "%s/.git/x\xff", g_scope);            /* no row flags it: the event does */
    if ((fd = open(bad, O_WRONLY | O_CREAT | O_EXCL, 0644)) != -1) close(fd);
    sh("cd '%s' && printf '2\\n' >> a && " G " add -A", g_scope);
    char ev[300];
    snprintf(ev, sizeof ev, EV, "LmdpdC94/w==");                     /* .git/x\xff */
    g_inject = ev;
    watch_stage_hook = inject_event;
    ASSERT_EQ_INT(0, step("s1", NULL));
    HAS(g_out, ".git/hooks/pre-commit\\xff added (git hook)");
    HAS(g_out, "(history)");
    snprintf(ev, sizeof ev, EV, "*");                                /* a path that cannot be read */
    sh("cd '%s' && printf '3\\n' >> a && " G " add -A && : > .git/y", g_scope);
    ASSERT_EQ_INT(0, step("s1", NULL));
    watch_stage_hook = NULL;
    HAS(g_out, "(history)");
    belay("watch", "receipt", "--scope", g_scope, NULL);
    const char *second = g_out != NULL ? strstr(g_out, "\n==== ") : NULL;
    second = second != NULL ? strstr(second + 1, "\n==== ") : NULL;      /* newest first */
    REQUIRE(second != NULL);
    HAS(second, "\n  A .git/hooks/pre-commit\\xff");
    HAS(second, "\n  A .git/x\\xff");
    HAS(second, "\n  git bookkeeping: ");                              /* the index, the objects */
    const char *fold = strstr(g_out, "\n  git bookkeeping: ");
    ASSERT_TRUE(fold == second + 0 || fold > second);                            /* the newest folds nothing */
    HAS(g_out, "\n  A .git/y\n");
#undef EV
#undef G
    unsetenv("GIT_CONFIG_NOSYSTEM");
    if (old != NULL) setenv("HOME", old, 1); else unsetenv("HOME");
    free(old);
}

/* LN-10a: `watch receipt --all` folds nothing under .git/; a step whose
 * checkpoints are gone is as recorded, and says so. */
TEST(receipt_all_lists_every_change_under_git) {
    fresh();
    char *old = getenv("HOME") != NULL ? strdup(getenv("HOME")) : NULL;
    char home[500];
    snprintf(home, sizeof home, "%s/home", g_dir);
    sh("rm -rf '%s' && mkdir -p '%s'", home, home);
    setenv("HOME", home, 1);
    setenv("GIT_CONFIG_NOSYSTEM", "1", 1);
#define G "git -c user.name=t -c user.email=t@t -c commit.gpgSign=false -c init.defaultBranch=main"
    sh("cd '%s' && " G " init -q && printf '1\\n' > a && " G " add -A && " G " commit -qm seed", g_scope);
    ASSERT_EQ_INT(0, step("s1", "--first-ok", NULL));
    sh("cd '%s' && printf '2\\n' >> a && " G " add -A", g_scope);
    ASSERT_EQ_INT(0, step("s1", NULL));
    ASSERT_EQ_INT(0, belay("watch", "receipt", "--scope", g_scope, NULL));
    HAS(g_out, "\n  git bookkeeping: ");
    HAS_NOT(g_out, "\n  M .git/index\n");
    ASSERT_EQ_INT(0, belay("watch", "receipt", "--scope", g_scope, "--all", NULL));
    HAS_NOT(g_out, "git bookkeeping");
    HAS(g_out, "\n  M .git/index\n");
    HAS(g_out, "\n  M a\n");
    sh("rm -f '%s'/scopes/*/checkpoints/2/diff-from-1.ndjson", g_state);      /* as prune would leave it */
    ASSERT_EQ_INT(0, belay("watch", "receipt", "--scope", g_scope, "--all", NULL));
    HAS(g_out, "\n  git bookkeeping: ");
    HAS(g_out, "\n  .git/ as recorded: checkpoint 2's diff from 1 is no longer kept\n");
#undef G
    unsetenv("GIT_CONFIG_NOSYSTEM");
    if (old != NULL) setenv("HOME", old, 1); else unsetenv("HOME");
    free(old);
}

/* The runtime count is a system watch's: a directory's text says nothing of
 * it, not even none (the JSON trailer's `runtime` is diff-fields RT-T1's). */
#define NO_RUNTIME(o)                                                   \
    do {                                                                \
        HAS_NOT((o), "runtime"); HAS_NOT((o), "listening");             \
        HAS_NOT((o), "running"); HAS_NOT((o), "listener");              \
    } while (0)
TEST(a_directorys_text_says_nothing_of_runtime) {
    started("s1");
    belay("watch", "mark", "--scope", g_scope, "--session", "s1", "--name", "p", NULL);
    sh("echo k >> '%s/src/x.txt' && echo n > '%s/n.txt'", g_scope, g_scope);
    ASSERT_EQ_INT(0, step("s1", NULL));
    NO_RUNTIME(g_out);
    belay("watch", "summary", "--scope", g_scope, "--session", "s1", "--since", "p", NULL);
    NO_RUNTIME(g_out);
    ASSERT_EQ_INT(0, belay("watch", "receipt", "--scope", g_scope, NULL));
    HAS(g_out, "\n  A n.txt\n");
    NO_RUNTIME(g_out);
    ASSERT_EQ_INT(0, belay("watch", "receipt", "--scope", g_scope, "--all", NULL));
    NO_RUNTIME(g_out);
    sh("echo m >> '%s/n.txt'", g_scope);
    ASSERT_EQ_INT(0, belay("diff", "--scope", g_scope, "--since", "1", NULL));
    HAS(g_out, "\n  A n.txt\n");
    NO_RUNTIME(g_out);
    ASSERT_EQ_INT(0, belay("diff", "--scope", g_scope, "--since", "1", "--all", NULL));
    NO_RUNTIME(g_out);
    ASSERT_EQ_INT(0, belay("log", "--scope", g_scope, NULL));
    HAS(g_out, "mark 1 ");
    NO_RUNTIME(g_out);
    ASSERT_EQ_INT(0, belay("diff", "--scope", g_scope, "--since", "1", "--json", NULL));
    HAS(g_out, ",\"runtime\":0}");                                      /* RT-T1: the JSON keeps it */
}
#undef NO_RUNTIME

TEST(patterns_shows_the_lists_in_force_and_what_each_matches) {
    fresh();
    sh("printf 'src\\nnothing-here\\n' > '%s/.belay-donttouch' && echo k > '%s/.env'", g_scope, g_scope);
    ASSERT_EQ_INT(0, belay("watch", "patterns", "--scope", g_scope, NULL));        /* before any step */
    HAS(g_out, "no don't-touch list in force\n");
    HAS(g_out, "no checkpoint of the directory yet: nothing to count\n");
    step("s1", "--first-ok", NULL);
    ASSERT_EQ_INT(0, belay("watch", "patterns", "--scope", g_scope, NULL));
    HAS(g_out, "don't-touch list in force: 2 patterns (sha256 ");
    HAS(g_out, "  2\tsrc\n");
    HAS(g_out, "  0\tnothing-here\tmatches nothing\n");
    HAS(g_out, "  1\t**/.env\tcredentials\tnot a directory; not in a dependency\n");
    HAS(g_out, "  0\t**/.git/hooks/*\tgit hook\tnot a directory; except **/*.sample\n");
    ASSERT_EQ_INT(0, belay("watch", "patterns", "--scope", g_scope, "--entries", NULL));
    ASSERT_EQ_STR("don't-touch\tflag\tdon't-touch\t.belay-donttouch\ncredentials\tflag\tcredentials\t.env\n"
                  "don't-touch\tflag\tdon't-touch\tsrc\ndon't-touch\tflag\tdon't-touch\tsrc/x.txt\n", g_out);
}

/* ---- what is not read ---- */

TEST(a_change_of_what_is_read_is_flagged_and_what_is_not_read_is_said_once) {
    started("s1");
    belay("watch", "mark", "--scope", g_scope, "--session", "s1", "--name", "p", NULL);
    sh("mkdir '%s/big' && echo b > '%s/big/b'", g_scope, g_scope);
    step("s1", NULL);
    ASSERT_EQ_INT(0, belay("exclude", "--scope", g_scope, "--add", "big", NULL));
    step("s1", NULL);                                                   /* CV-1 */
    HAS(g_out, "belay: " RED " outside tool calls: big is no longer read (coverage)");
    /* CV-2: once per session, in a line that is not flagged; CV-3: no alarm for an ordinary exclude */
    belay("watch", "summary", "--scope", g_scope, "--session", "s1", "--since", "p", NULL);
    HAS(g_out, "belay: not reading: big (excluded)\n");
    HAS_NOT(g_out, "where the list would flag");
    /* the command only reads: the hook's Stop is what remembers it was said (below) */
    sh("mkdir '%s/.claude' && echo '{}' > '%s/.claude/settings.json'", g_scope, g_scope);
    ASSERT_EQ_INT(0, belay("exclude", "--scope", g_scope, "--add", ".claude", NULL));
    step("s1", NULL);
    belay("watch", "summary", "--scope", g_scope, "--session", "s1", "--since", "p", NULL);
    HAS(g_out, "belay: " RED " not reading .claude (excluded), where the list would flag a change\n");
    ASSERT_EQ_INT(0, belay("exclude", "--scope", g_scope, "--remove", "big", NULL));
    step("s1", NULL);
    HAS(g_out, "big is read again (coverage)");
}

/* ---- a large addition under one directory (LN-16) ---- */

/* `n` empty files made in DIR below the scope (made with its parents). */
static void many(const char *dir, unsigned n) {
    sh("mkdir -p '%s/%s' && cd '%s/%s' && seq -w 1 %u | xargs touch", g_scope, dir, g_scope, dir, n);
}

TEST(a_large_addition_under_one_directory_says_so_and_names_the_exclude) {
    started("s1");
    belay("watch", "mark", "--scope", g_scope, "--session", "s1", "--name", "p", NULL);
    many("big/sub", 10000);
    sh("echo a > '%s/src/a.txt' && echo b > '%s/src/b.txt'", g_scope, g_scope);
    ASSERT_EQ_INT(0, step("s1", NULL));
    char want[1024];
    snprintf(want, sizeof want, "belay: outside tool calls: 10004 changes: 10004 added (10001 under big/) \xc2\xb7 "
             "big/sub: 10000 added; to stop recording it: belay exclude --scope %s --add big/sub\n", g_scope);
    ASSERT_EQ_STR(want, g_out);
    /* belay excludes nothing itself; the receipt and the summary do not say it */
    ASSERT_EQ_INT(0, belay("exclude", "--scope", g_scope, NULL));
    HAS_NOT(g_out, "big");
    HAS_NOT(receipt(), "to stop recording");
    belay("watch", "summary", "--scope", g_scope, "--session", "s1", "--since", "p", NULL);
    HAS(g_out, "belay: 10004 changed ");
    HAS_NOT(g_out, "to stop recording");
    /* the command it names is one belay takes */
    ASSERT_EQ_INT(0, belay("exclude", "--scope", g_scope, "--add", "big/sub", NULL));
    ASSERT_EQ_INT(0, belay("exclude", "--scope", g_scope, NULL));
    HAS(g_out, "big/sub");
}

TEST(a_large_addition_is_said_only_at_the_limit_outside_git_and_quoted) {
    started("s1");
    many("short", 9999);                                    /* its own entry is not below it */
    step("s1", NULL);
    HAS(g_out, "10000 changes: 10000 added (9999 under short/)\n");
    HAS_NOT(g_out, "to stop recording");
    many(".git/objects/ab", 10000);
    step("s1", NULL);
    HAS(g_out, "10003 added (10002 under .git/)\n");
    HAS_NOT(g_out, "to stop recording");
    many("a", 10000);                                       /* each under half of the step's */
    many("b", 10000);
    step("s1", NULL);
    HAS(g_out, "20002 added");
    HAS_NOT(g_out, "to stop recording");
    sh("cd '%s/a' && sleep 0.01 && touch -- *", g_scope);   /* changed, not added */
    step("s1", NULL);
    HAS(g_out, "10000 metadata changed");
    HAS_NOT(g_out, "to stop recording");
    sh("mkdir '%s/ex'", g_scope);
    step("s1", NULL);
    ASSERT_EQ_INT(0, belay("exclude", "--scope", g_scope, "--add", "ex", NULL));
    many("ex", 10000);                                      /* an excluded path: nothing below it is added */
    step("s1", NULL);
    HAS(g_out, "ex is no longer read (coverage)");
    HAS_NOT(g_out, "to stop recording");
    many("pkg", 10000);                                     /* something flagged below it */
    sh("echo x > '%s/pkg/.envrc'", g_scope);
    step("s1", NULL);
    HAS(g_out, "pkg/.envrc added (runs on entering the directory)");
    HAS_NOT(g_out, "to stop recording");
    many("big dir/x", 10000);
    step("s1", NULL);
    char want[1024];
    snprintf(want, sizeof want, " \xc2\xb7 big dir/x: 10000 added; to stop recording it: belay exclude --scope %s --add 'big dir/x'\n", g_scope);
    HAS(g_out, want);
}

TEST(too_wide_a_directory_is_refused) {
    fresh();
    char home[500], *old = getenv("HOME") != NULL ? strdup(getenv("HOME")) : NULL;
    snprintf(home, sizeof home, "%s/src", g_scope);
    setenv("HOME", home, 1);                                            /* $HOME is inside the directory */
    ASSERT_EQ_INT(3, step("s1", NULL));
    HAS(g_out, "belay: " RED " not watching ");
    HAS(g_out, ": too wide\n");
    setenv("HOME", g_scope, 1);                                         /* it is $HOME */
    ASSERT_EQ_INT(3, step("s1", NULL));
    HAS(g_out, ": too wide\n");
    ASSERT_EQ_STR("", out_of("ls '%s'/scopes 2>/dev/null", g_state));   /* nothing is kept for it */
    setenv("HOME", g_dir, 1);                                           /* the directory is inside $HOME: fine */
    ASSERT_EQ_INT(0, step("s1", "--first-ok", NULL));
    ASSERT_EQ_STR("", g_out);
    if (old != NULL) setenv("HOME", old, 1); else unsetenv("HOME");
    free(old);
}

TEST(usage_errors_exit_2_and_say_why) {
    fresh();
    ASSERT_EQ_INT(2, belay("watch", NULL));
    ASSERT_EQ_INT(2, belay("watch", "frobnicate", "--scope", g_scope, NULL));
    HAS(g_err, "unknown watch command frobnicate");
    ASSERT_EQ_INT(2, belay("watch", "step", "--session", "s", NULL));
    HAS(g_err, "--scope DIR is required");
    ASSERT_EQ_INT(2, belay("watch", "step", "--scope", g_scope, NULL));
    HAS(g_err, "--session needs an id");
    ASSERT_EQ_INT(2, belay("watch", "step", "--scope", g_scope, "--session", "has space", NULL));
    ASSERT_EQ_INT(2, belay("watch", "step", "--scope", g_scope, "--session", "quote\"", NULL));
    ASSERT_EQ_INT(2, belay("watch", "step", "--scope", g_scope, "--session", "s", "--begin", "a", "--finish", "b", NULL));
    ASSERT_EQ_INT(2, belay("watch", "step", "--scope", g_scope, "--session", "s", "--deadline", "0", NULL));
    ASSERT_EQ_INT(2, belay("watch", "step", "--scope", g_scope, "--session", "s", "--deadline", "soon", NULL));
    ASSERT_EQ_INT(2, belay("watch", "step", "--scope", g_scope, "--session", "s", "--bogus", NULL));
    ASSERT_EQ_INT(2, belay("watch", "close", "--scope", g_scope, "--session", "s", NULL));
    ASSERT_EQ_INT(2, belay("watch", "close", "--scope", g_scope, "--session", "s", "--all", "--id", "x", NULL));
    ASSERT_EQ_INT(2, belay("watch", "mark", "--scope", g_scope, "--session", "s", NULL));
    ASSERT_EQ_INT(2, belay("watch", "summary", "--scope", g_scope, "--session", "s", NULL));
    ASSERT_EQ_STR("", g_out);
    ASSERT_EQ_STR("", out_of("ls '%s'/scopes 2>/dev/null", g_state));   /* and none of them made any state */
    ASSERT_EQ_INT(0, belay("help", "watch", NULL));
    HAS(g_out, "belay watch step");
}

/* ---- prune ---- */


static void two_days(void) {
    started("s1");                                                      /* today's first step, then into the past */
    sh("rm -rf '%s'", g_state);
    sh("mkdir -p '%s' && chmod 700 '%s'", g_state, g_state);
    watch_clock = fixed_clock;
    g_now = DAY1 * 1000000000LL;
    step("s1", "--first-ok", NULL);
    sh("echo 1 > '%s/day1'", g_scope);
    step("s1", NULL);
    g_now += 86400LL * 1000000000LL;
    sh("echo 2 > '%s/day2'", g_scope);
    step("s1", NULL);
}

TEST(a_checkpoint_of_a_watch_step_is_the_watchs) {
    started("s1");
    ASSERT_EQ_INT(0, belay("mark", "--scope", g_scope, NULL));
    ASSERT_EQ_INT(0, belay("log", "--scope", g_scope, NULL));
    HAS(g_out, "mark 1 ");
    ASSERT_EQ_INT(1, (int)count(g_out, ", watch\n"));                    /* the step's, not the user's mark */
    HAS_NOT(strstr(g_out, "mark 2 "), ", watch");
}

/* V5-A7, BR-K1 (audit 2026-11-29, B6): what a credentials row matches is
 * hashed and never copied into the store, in a watch step, mark and check;
 * the line and its label are as before, and the diff says of it what it says
 * of any file without a copy. BR-L1 holds, BR-L2 does not, and V5-E5's
 * exception stands: an interpreter's claim to keep (authorized_keys). */
TEST(a_credentials_file_is_hashed_and_its_content_never_kept) {
    started("s1");
    sh("cd '%s' && echo 'API_KEY=SECRET-one' > .env && mkdir -p keys KEYS .ssh .env.d node_modules/p .venv/.env/lib && "
       "echo 'SECRET-pem' > keys/server.pem && echo 'SECRET-upper' > KEYS/PROD.PEM && echo 'SECRET-ssh' > .ssh/id_ed25519 && "
       "echo 'SECRET-hosts' > .ssh/known_hosts && echo 'SECRET-dep' > node_modules/p/test.key && "
       "echo 'KEPT-venv' > .venv/.env/lib/site.py && echo 'KEPT-plain' > notes.txt && "
       "echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKEPTKEPTKEPTKEPTKEPTKEPTKEPTKEPTKEPTKEPTKE u@h' > .ssh/authorized_keys",
       g_scope);
    ASSERT_EQ_INT(0, step("s1", NULL));
    HAS(g_out, ".env added (credentials)");
    sh("echo 'API_KEY=SECRET-two' > '%s/.env'", g_scope);
    ASSERT_EQ_INT(0, step("s1", NULL));
    ASSERT_EQ_STR("belay: " RED " outside tool calls: .env modified (credentials)\n", g_out);
    sh("rm '%s/.env'", g_scope);
    ASSERT_EQ_INT(0, step("s1", NULL));
    ASSERT_EQ_STR("belay: " RED " outside tool calls: .env removed (credentials)\n", g_out);
    ASSERT_EQ_INT(0, belay("mark", "--scope", g_scope, NULL));
    ASSERT_EQ_INT(0, belay("mark", "--scope", g_scope, "--full", NULL));
    ASSERT_EQ_INT(0, belay("check", "--scope", g_scope, NULL));
    ASSERT_EQ_STR("", out_of("grep -rl SECRET '%s'", g_state));                 /* in no file of the state */
    char copies[500];
    snprintf(copies, sizeof copies, "%s/unpacked", g_dir);
    copies_out(g_state, copies);
    HAS(out_of("grep -rl KEPT-plain '%s'", copies), "/unpacked/");  /* small text is kept */
    HAS(out_of("grep -rl KEPT-venv '%s'", copies), "/unpacked/");   /* BR-L1: below a directory .env */
    HAS(out_of("grep -rl KEPTKEPT '%s'", copies), "/unpacked/");    /* V5-E5's exception */
    /* the diff of the step that changed it: hashed, so modified, with no copy to count lines in */
    ASSERT_EQ_INT(0, belay("diff", "--scope", g_scope, "--since", "2", "--to", "3", "--json", NULL));
    HAS(g_out, "{\"path\":\".env\",\"outcome\":\"modified\",");
    HAS_NOT(g_out, "text_changed");
    HAS_NOT(g_out, "content_unavailable");
    ASSERT_EQ_INT(0, belay("diff", "--scope", g_scope, "--since", "2", "--to", "3", NULL));
    HAS(g_out, "  M .env   mtime_ns, sha256\n");              /* as for any file without a copy */
    HAS_NOT(g_out, "lines");
}

TEST(prune_takes_a_days_files_with_its_checkpoints_and_never_the_newest_days) {
    two_days();
    ASSERT_EQ_STR("ledger-2026-11-01.ndjson\nledger-2026-11-02.ndjson\nreceipt-2026-11-01.txt\nreceipt-2026-11-02.txt\n",
                  out_of("ls '%s'/scopes/*/watch | grep -v '^list-'", g_state));
    /* WR-6: --dry-run names the days, and removes nothing */
    ASSERT_EQ_INT(0, belay("prune", "--scope", g_scope, "--keep-last", "1", "--dry-run", NULL));
    HAS(g_out, "would remove 1 day of the watch record, ");
    HAS(g_out, " bytes: 2026-11-01\n");
    ASSERT_EQ_INT(0, belay("prune", "--scope", g_scope, "--keep-last", "1", "--dry-run", "--json", NULL));
    HAS(g_out, ",\"watch_days\":[\"2026-11-01\"],\"watch_bytes\":");
    HAS_NOT(g_out, "\"watch_bytes\":0,");
    HAS(out_of("ls '%s'/scopes/*/watch", g_state), "ledger-2026-11-01.ndjson");
    /* WR-4: a day stays while a checkpoint its lines name stays */
    ASSERT_EQ_INT(0, belay("prune", "--scope", g_scope, "--keep-last", "2", NULL));
    HAS(out_of("ls '%s'/scopes/*/watch", g_state), "ledger-2026-11-01.ndjson");
    ASSERT_EQ_INT(0, belay("prune", "--scope", g_scope, "--keep-last", "1", NULL));
    HAS(g_out, "removed 1 day of the watch record");
    ASSERT_EQ_STR("ledger-2026-11-02.ndjson\nreceipt-2026-11-02.txt\n", out_of("ls '%s'/scopes/*/watch | grep -v '^list-'", g_state));
    /* the record goes on, and what was removed is not in the receipt */
    sh("echo 3 > '%s/after'", g_scope);
    ASSERT_EQ_INT(0, step("s1", NULL));
    ASSERT_EQ_STR("belay: outside tool calls: 1 change: after added\n", g_out);
    HAS_NOT(receipt(), "A day1");
    HAS(receipt(), "A day2");
    /* WR-5: the newest day's files stay even when its lines name no checkpoint: they hold the state */
    two_days();
    g_now += 86400LL * 1000000000LL;
    belay("watch", "mark", "--scope", g_scope, "--session", "s1", "--name", "p", NULL);
    ASSERT_EQ_STR("ledger-2026-11-03.ndjson\n", out_of("ls '%s'/scopes/*/watch | grep '^ledger-' | tail -1", g_state));
    ASSERT_EQ_INT(0, belay("prune", "--scope", g_scope, "--keep-last", "1", NULL));
    ASSERT_EQ_STR("ledger-2026-11-02.ndjson\nledger-2026-11-03.ndjson\n", out_of("ls '%s'/scopes/*/watch | grep '^ledger-'", g_state));
    sh("echo 4 > '%s/later'", g_scope);
    ASSERT_EQ_INT(0, step("s1", NULL));
    ASSERT_EQ_STR("belay: outside tool calls: 1 change: later added\n", g_out);
    /* a scope with no record is pruned as before, and says nothing of one */
    fresh();
    belay("mark", "--scope", g_scope, NULL);
    belay("mark", "--scope", g_scope, NULL);
    ASSERT_EQ_INT(0, belay("prune", "--scope", g_scope, "--keep-last", "1", NULL));
    HAS_NOT(g_out, "watch");
    ASSERT_EQ_INT(0, belay("prune", "--scope", g_scope, "--keep-last", "1", "--json", NULL));
    HAS(g_out, ",\"watch_days\":[],\"watch_bytes\":0,\"objects\":");     /* PR-7': objects after watch_bytes */
}

TEST(prune_never_removes_the_checkpoint_the_next_step_reads) {
    started("s1");
    sh("echo 1 > '%s/one'", g_scope);
    step("s1", NULL);                                                   /* the cursor: checkpoint 2 */
    sh("echo 2 > '%s/two'", g_scope);
    belay("mark", "--scope", g_scope, NULL);                            /* 3 and 4: not the watch's, and newer */
    belay("mark", "--scope", g_scope, NULL);
    ASSERT_EQ_INT(0, belay("prune", "--scope", g_scope, "--keep-last", "1", NULL));
    belay("log", "--scope", g_scope, NULL);
    HAS(g_out, "mark 2 ");                                              /* WR-3 */
    HAS_NOT(g_out, "mark 1 ");
    HAS_NOT(g_out, "mark 3 ");
    ASSERT_EQ_INT(0, step("s1", NULL));                                 /* and the change made since is still seen */
    ASSERT_EQ_STR("belay: outside tool calls: 1 change: two added\n", g_out);
}

TEST(prune_watch_only_removes_nothing_the_watch_did_not_write) {
    fresh();
    belay("mark", "--scope", g_scope, NULL);                            /* 1, 2: the user's, old or not */
    belay("mark", "--scope", g_scope, NULL);
    step("s1", "--first-ok", NULL);                                     /* 3, 4, 5: the watch's */
    sh("echo 1 > '%s/one'", g_scope);
    step("s1", NULL);
    sh("echo 2 > '%s/two'", g_scope);
    step("s1", NULL);
    belay("mark", "--scope", g_scope, NULL);                            /* 6: the user's */
    ASSERT_EQ_INT(0, belay("prune", "--scope", g_scope, "--keep-days", "0", "--watch-only", "--dry-run", NULL));
    HAS(g_out, "would remove 2 of 6 checkpoints");
    ASSERT_EQ_INT(0, belay("prune", "--scope", g_scope, "--keep-days", "0", "--watch-only", NULL));
    belay("log", "--scope", g_scope, NULL);
    HAS(g_out, "mark 1 ");
    HAS(g_out, "mark 2 ");
    HAS_NOT(g_out, "mark 3 ");
    HAS_NOT(g_out, "mark 4 ");
    HAS(g_out, "mark 5 ");                                              /* the cursor's */
    HAS(g_out, "mark 6 ");
    /* without the option, the same limits take the user's too: any prune's behaviour, unchanged */
    ASSERT_EQ_INT(0, belay("prune", "--scope", g_scope, "--keep-days", "0", NULL));
    belay("log", "--scope", g_scope, NULL);
    HAS_NOT(g_out, "mark 1 ");
    HAS_NOT(g_out, "mark 2 ");
    HAS(g_out, "mark 5 ");
    HAS(g_out, "mark 6 ");
}

TEST(prune_takes_a_count_of_killed_steps_that_is_a_day_old) {      /* WR-5 */
    fresh();
    step("s1", "--first-ok", NULL);
    sh("cd '%s'/scopes/*/watch && echo '1 2' | tee slow-00000000000000aa slow-00000000000000bb slow-notes > /dev/null && "
       "touch -t 200101010000 slow-00000000000000aa slow-notes", g_state);
    ASSERT_EQ_INT(0, belay("prune", "--scope", g_scope, "--keep-last", "5", "--dry-run", NULL));
    HAS(out_of("ls '%s'/scopes/*/watch", g_state), "slow-00000000000000aa");
    ASSERT_EQ_INT(0, belay("prune", "--scope", g_scope, "--keep-last", "5", NULL));
    const char *left = out_of("ls '%s'/scopes/*/watch", g_state);
    HAS_NOT(left, "slow-00000000000000aa");
    HAS(left, "slow-00000000000000bb");
    HAS(left, "slow-notes");                                            /* not a file of belay's */
}

TEST(a_record_prune_cannot_read_is_left_whole_and_said) {
    two_days();
    sh("for f in '%s'/scopes/*/watch/ledger-*.ndjson; do echo garbage > \"$f\"; done", g_state);
    const char *before = strdup(out_of("ls -l '%s'/scopes/*/watch | grep -v '^total'", g_state));
    ASSERT_EQ_INT(0, belay("prune", "--scope", g_scope, "--keep-last", "1", NULL));        /* WR-9: not exit 4 */
    HAS(g_out, "the watch record cannot be read: it is left whole\n");
    HAS(g_out, "removed 2 of 3 checkpoints");                           /* and the checkpoints go as if there were none */
    ASSERT_EQ_STR(before, out_of("ls -l '%s'/scopes/*/watch | grep -v '^total'", g_state));
    free((char *)before);
}

static void die_between_days(void) { _exit(9); }

TEST(prune_killed_between_a_days_two_files_leaves_valid_state_and_finishes_when_run_again) {
    two_days();
    const pid_t pid = fork();
    REQUIRE(pid != -1);
    if (pid == 0) {
        prune_between_days = die_between_days;
        belay("prune", "--scope", g_scope, "--keep-last", "1", NULL);
        _exit(0);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    ASSERT_EQ_INT(9, WIFEXITED(status) ? WEXITSTATUS(status) : -1);
    /* WR-7: the ledger file went first; its receipt file is read by nothing */
    ASSERT_EQ_STR("ledger-2026-11-02.ndjson\nreceipt-2026-11-01.txt\nreceipt-2026-11-02.txt\n",
                  out_of("ls '%s'/scopes/*/watch | grep -v '^list-'", g_state));
    HAS_NOT(receipt(), "A day1");
    HAS(receipt(), "A day2");
    sh("echo 3 > '%s/after'", g_scope);
    ASSERT_EQ_INT(0, step("s1", NULL));
    ASSERT_EQ_STR("belay: outside tool calls: 1 change: after added\n", g_out);
    ASSERT_EQ_INT(0, belay("prune", "--scope", g_scope, "--keep-last", "1", NULL));
    ASSERT_EQ_STR("ledger-2026-11-02.ndjson\nreceipt-2026-11-02.txt\n", out_of("ls '%s'/scopes/*/watch | grep -v '^list-'", g_state));
}

TEST(a_list_file_no_remaining_line_names_is_removed_and_the_one_in_force_never) {
    fresh();
    watch_clock = fixed_clock;
    g_now = DAY1 * 1000000000LL;
    sh("printf 'old\\n' > '%s/.belay-donttouch'", g_scope);
    step("s1", "--first-ok", NULL);
    g_now += 86400LL * 1000000000LL;
    sh("printf 'new\\n' > '%s/.belay-donttouch'", g_scope);
    step("s1", NULL);                                                   /* this day's lines name both */
    g_now += 86400LL * 1000000000LL;
    sh("echo 3 > '%s/three'", g_scope);         /* a checkpoint of this day's: a quiet step names the day before's */
    step("s1", NULL);
    step("s1", NULL);
    ASSERT_EQ_STR("2\n", out_of("ls '%s'/scopes/*/watch | grep -c '^list-'", g_state));
    ASSERT_EQ_INT(0, belay("prune", "--scope", g_scope, "--keep-last", "1", NULL));
    ASSERT_EQ_STR("1\n", out_of("ls '%s'/scopes/*/watch | grep -c '^list-'", g_state));     /* WR-5 */
    sh("mkdir '%s/new' && echo n > '%s/new/n'", g_scope, g_scope);
    step("s1", NULL);
    HAS(g_out, "new added (don't-touch)");                              /* the list in force still is */
}

/* ---- the Claude Code adapter's events ---- */

/* LN-11: a start that could not record says that alone, not that it records */
TEST(a_start_that_could_not_record_does_not_say_it_records) {
    fresh();
    unsetenv("CLAUDE_CODE_ENTRYPOINT");
    ledger_fail_at = 1;
    const char *r = hook("start", "{" S1 ",\"source\":\"startup\"}");
    ledger_fail_at = 0;
    HAS(r, "belay: " RED " could not record: ");
    HAS_NOT(r, "recording");
    HAS(hook("start", "{" S1 ",\"source\":\"startup\"}"), "belay: recording ");
}

TEST(the_claude_code_hook_maps_its_events_to_steps_calls_and_a_summary) {
    fresh();
    unsetenv("CLAUDE_CODE_ENTRYPOINT");
    /* a start says what it records, the home directory as ~ (LN-11) */
    char *home = getenv("HOME") != NULL ? strdup(getenv("HOME")) : NULL;
    setenv("HOME", g_dir, 1);
    ASSERT_EQ_STR("{\"systemMessage\":\"belay: recording ~/proj" NO_MARKS "\"}\n", hook("start", "{" S1 ",\"source\":\"startup\"}"));
    if (home != NULL) setenv("HOME", home, 1); else unsetenv("HOME");
    free(home);
    ASSERT_EQ_STR("", hook("prompt", "{" S1 ",\"prompt\":\"do it\"}"));
    ASSERT_EQ_STR("", hook("pre", "{" S1 ",\"tool_name\":\"Bash\",\"tool_input\":{\"a\":{\"b\":{\"c\":{\"d\":{\"e\":{\"f\":{\"g\":{\"h\":"
                                  "{\"i\":[1,{\"x\":\"}]\\\\\\\"\"}]}}}}}}}}},\"tool_use_id\":\"toolu_1\"}"));
    sh("echo h > '%s/h.txt'", g_scope);
    ASSERT_EQ_STR("{\"systemMessage\":\"belay: 1 change: h.txt added\"}\n", hook("post", "{" S1 ",\"tool_use_id\":\"toolu_1\",\"tool_response\":\"ok\"}"));
    /* a call the user denies fires only its PreToolUse: the Stop closes it */
    ASSERT_EQ_STR("", hook("pre", "{" S1 ",\"tool_use_id\":\"toolu_2\"}"));
    /* a subagent's call stays open across the main thread's Stop */
    ASSERT_EQ_STR("", hook("pre", "{" S1 ",\"tool_use_id\":\"toolu_3\",\"agent_id\":\"agent-a\"}"));
    sh("echo i > '%s/i.txt'", g_scope);
    ASSERT_EQ_STR("{\"systemMessage\":\"belay: 1 change: i.txt added\\nbelay: 2 changed this turn in 2 tool calls \xc2\xb7 full receipt: /belay:receipt\"}\n",
                  hook("stop", "{" S1 "}"));
    sh("echo j > '%s/j.txt'", g_scope);
    ASSERT_EQ_STR("{\"systemMessage\":\"belay: 1 change: j.txt added\"}\n", hook("post", "{" S1 ",\"tool_use_id\":\"toolu_3\",\"agent_id\":\"agent-a\"}"));
    sh("echo k > '%s/k.txt'", g_scope);
    ASSERT_EQ_STR("{\"systemMessage\":\"belay: outside tool calls: 1 change: k.txt added\"}\n", hook("pre", "{" S1 ",\"tool_use_id\":\"toolu_4\"}"));
    /* a background command's end fires a prompt event: it does not move the marker */
    ASSERT_EQ_STR("", hook("prompt", "{" S1 ",\"prompt\":\"<task-notification>done</task-notification>\"}"));
    /* PostToolBatch closes the calls it lists that are still open: one the harness blocked */
    ASSERT_EQ_STR("", hook("batch", "{" S1 ",\"tool_calls\":[{\"tool_name\":\"Bash\",\"tool_input\":{\"command\":\"x\"},\"tool_use_id\":\"toolu_4\"},"
                                    "{\"tool_use_id\":\"toolu_9\"}]}"));
    sh("echo l > '%s/l.txt'", g_scope);
    ASSERT_EQ_STR("{\"systemMessage\":\"belay: outside tool calls: 1 change: l.txt added\\n"
                  "belay: 5 changed this turn: 3 in 2 tool calls, 2 outside tool calls \xc2\xb7 full receipt: /belay:receipt\"}\n",
                  hook("stop", "{" S1 "}"));
    /* the user's next message moves it */
    ASSERT_EQ_STR("", hook("prompt", "{" S1 ",\"prompt\":\"more\"}"));
    ASSERT_EQ_STR("{\"systemMessage\":\"belay: nothing changed this turn\"}\n", hook("stop", "{" S1 "}"));
    /* SubagentStop closes that agent's calls and no one else's */
    hook("pre", "{" S1 ",\"tool_use_id\":\"toolu_5\",\"agent_id\":\"agent-b\"}");
    hook("pre", "{" S1 ",\"tool_use_id\":\"toolu_6\",\"agent_id\":\"agent-c\"}");
    ASSERT_EQ_STR("", hook("subagent-stop", "{" S1 ",\"agent_id\":\"agent-b\"}"));
    HAS_NOT(strrchr(ledger(), '{') - 400, "toolu_5");
    HAS(out_of("tail -1 '%s'/scopes/*/watch/ledger-*.ndjson", g_state), "[\"toolu_6\",\"sess-1\",\"agent-c\",");
    /* at a session's end nothing can be shown; its calls and marker go */
    sh("echo m > '%s/m.txt'", g_scope);
    ASSERT_EQ_STR("", hook("end", "{" S1 "}"));
    HAS(out_of("tail -1 '%s'/scopes/*/watch/ledger-*.ndjson", g_state), "\"open\":[],\"marks\":[],");
    ASSERT_EQ_INT(1, (int)count(receipt(), "A m.txt"));                 /* recorded all the same */
}

/* LN-18: a call of a tool that cannot write is no step and no line; any other is recorded */
TEST(a_call_of_a_tool_that_cannot_write_is_not_recorded) {
    static const char *const READONLY[] = { "Read", "Grep", "Glob", "WebFetch", "WebSearch", "TodoWrite", "TaskCreate",
                                            "TaskGet", "TaskList", "TaskUpdate", "AskUserQuestion", "ToolSearch" };
    fresh();
    unsetenv("CLAUDE_CODE_ENTRYPOINT");
    hook("start", "{" S1 ",\"source\":\"startup\"}");
    hook("prompt", "{" S1 ",\"prompt\":\"go\"}");
    size_t lines = count(ledger(), "\n");
    for (size_t i = 0; i < sizeof READONLY / sizeof READONLY[0]; i++) {
        sh("echo %zu > '%s/r%zu.txt'", i, g_scope, i);       /* a change that would make a line */
        ASSERT_EQ_STR("", hook("pre", "{" S1 ",\"tool_name\":\"%s\",\"tool_use_id\":\"toolu_r%zu\"}", READONLY[i], i));
        ASSERT_EQ_STR("", hook("post", "{" S1 ",\"tool_name\":\"%s\",\"tool_use_id\":\"toolu_r%zu\",\"tool_response\":{}}",
                               READONLY[i], i));
        ASSERT_EQ_INT((int)lines, (int)count(ledger(), "\n"));              /* nothing written: no attempt, no step */
    }
    /* what changed while they ran is the next step's, outside tool calls, and the summary's so */
    ASSERT_EQ_STR("{\"systemMessage\":\"belay: outside tool calls: 12 changes: 12 added\"}\n",
                  hook("pre", "{" S1 ",\"tool_name\":\"Bash\",\"tool_use_id\":\"toolu_b\"}"));
    sh("echo b > '%s/b.txt'", g_scope);
    /* a read-only call that runs beside a recorded one: the change is the recorded call's */
    ASSERT_EQ_STR("", hook("pre", "{" S1 ",\"tool_name\":\"Read\",\"tool_use_id\":\"toolu_r\"}"));
    ASSERT_EQ_STR("", hook("post", "{" S1 ",\"tool_name\":\"Read\",\"tool_use_id\":\"toolu_r\"}"));
    ASSERT_EQ_STR("{\"systemMessage\":\"belay: 1 change: b.txt added\"}\n",
                  hook("post", "{" S1 ",\"tool_name\":\"Bash\",\"tool_use_id\":\"toolu_b\"}"));
    HAS(hook("stop", "{" S1 "}"), "belay: 13 changed this turn: 1 in 1 tool call, 12 outside tool calls");
    /* the name matched exactly: every other is recorded, an MCP tool's and none included */
    static const char *const OTHERS[] = { "\"tool_name\":\"Bash\",", "\"tool_name\":\"read\",", "\"tool_name\":\"Reader\",",
                                          "\"tool_name\":\"mcp__fs__Read\",", "\"tool_name\":\"Agent\",", "\"tool_name\":\"LSP\",",
                                          "\"tool_name\":\"\",", "" };
    for (size_t i = 0; i < sizeof OTHERS / sizeof OTHERS[0]; i++) {
        char want[160];
        sh("echo %zu > '%s/o%zu.txt'", i, g_scope, i);
        snprintf(want, sizeof want, "{\"systemMessage\":\"belay: outside tool calls: 1 change: o%zu.txt added\"}\n", i);
        ASSERT_EQ_STR(want, hook("pre", "{" S1 ",%s\"tool_use_id\":\"toolu_o%zu\"}", OTHERS[i], i));
        sh("echo %zu > '%s/p%zu.txt'", i, g_scope, i);
        snprintf(want, sizeof want, "{\"systemMessage\":\"belay: 1 change: p%zu.txt added\"}\n", i);      /* in the call it opened */
        ASSERT_EQ_STR(want, hook("post", "{" S1 ",%s\"tool_use_id\":\"toolu_o%zu\"}", OTHERS[i], i));
    }
}

/* AC-1 to AC-3, AC-12, AC-13: a command that reads a credentials file. What
 * reads it is another process, as an agent's command is; marks are Linux's. */
#define BASH(id) S1 ",\"tool_name\":\"Bash\",\"tool_use_id\":\"" id "\""
#define DURING(id, ...) (hook("pre", "{" BASH(id) "}"), sh(__VA_ARGS__), hook("post", "{" BASH(id) "}"))
TEST(a_command_that_reads_a_credentials_file_is_said_once_and_kept_in_the_receipt) {
#ifndef __linux__
    SKIP("inotify marks are Linux's");
#endif
    fresh();
    unsetenv("CLAUDE_CODE_ENTRYPOINT");
    char *old = getenv("HOME") != NULL ? strdup(getenv("HOME")) : NULL;
    char home[500];
    snprintf(home, sizeof home, "%s/home", g_dir);
    sh("rm -rf '%s' && mkdir -p '%s/.ssh' '%s/.aws' && echo k > '%s/.ssh/id_ed25519' && echo p > '%s/.ssh/id_ed25519.pub' && echo a > '%s/.aws/credentials'",
       home, home, home, home, home, home);
    setenv("HOME", home, 1);
    sh("cd '%s' && echo KEY=v > .env && echo KEY= > .env.example && mkdir -p sub node_modules/p && echo KEY=w > 'sub/.env' && echo k > node_modules/p/a.key", g_scope);
    hook("start", "{" S1 ",\"source\":\"startup\"}");
    ASSERT_EQ_STR("{\"systemMessage\":\"belay: read .env (credentials)\"}\n", DURING("t1", "cat '%s/.env' > /dev/null", g_scope));
    /* said once a session; what lists, stats or writes it reads nothing; a dependency's is not on the list */
    ASSERT_EQ_STR("", DURING("t2", "cat '%s/.env' > /dev/null", g_scope));
    ASSERT_EQ_STR("", DURING("t3", "cd '%s' && ls -la . sub > /dev/null && stat .env sub/.env > /dev/null && cat .env.example node_modules/p/a.key src/x.txt '%s/.ssh/id_ed25519.pub' > /dev/null",
                             g_scope, home));
    ASSERT_EQ_STR("{\"systemMessage\":\"belay: 1 change: b.txt added\\nbelay: read sub/.env, ~/.aws/credentials, ~/.ssh/id_ed25519 (credentials)\"}\n",
                  DURING("t4", "cd '%s' && cat .env sub/.env '%s/.ssh/id_ed25519' '%s/.aws/credentials' > /dev/null && echo b > b.txt", g_scope, home, home));
    /* a file put in its place during the call is the same file to a reader */
    sh("cat '%s/.env' > /dev/null", g_scope);                                      /* no call open: nobody's */
    hook("start", "{\"session_id\":\"sess-2\",\"cwd\":\"/nowhere\",\"source\":\"startup\"}");
    hook("pre", "{\"session_id\":\"sess-2\",\"cwd\":\"/nowhere\",\"tool_name\":\"Bash\",\"tool_use_id\":\"u1\"}");
    sh("cd '%s' && echo KEY=2 > n && mv n .env && cat .env > /dev/null", g_scope);
    ASSERT_EQ_STR("{\"systemMessage\":\"belay: \xf0\x9f\x94\xb4 .env modified (credentials)\\nbelay: read .env (credentials)\"}\n",
                  hook("post", "{\"session_id\":\"sess-2\",\"cwd\":\"/nowhere\",\"tool_name\":\"Bash\",\"tool_use_id\":\"u1\"}"));
    const char *r = receipt();
    HAS(r, "\n\nreads and connections\n");
    HAS(r, "  session sess-2  call u1  read .env\n");
    HAS(r, "  session sess-1  call t4  read .env, sub/.env, ~/.aws/credentials, ~/.ssh/id_ed25519\n");
    HAS(r, "  session sess-1  call t2  read .env\n");
    HAS(r, "  session sess-1  call t1  read .env\n  connections: not recorded (off)\n\n==== ");
    HAS_NOT(r, "call t3  read");
    HAS_NOT(ledger(), "KEY=");
    /* nothing of the marks is left behind */
    HAS(out_of("ls '%s'/scopes/*/watch/calls | wc -l", g_state), "0\n");
    if (old != NULL) setenv("HOME", old, 1); else unsetenv("HOME");
    free(old);
}

/* AC-2, AC-2a: belay's own reads, a step's of a file that changed, are not the
 * agent's, whichever call is open; nor are a call's of another tool. */
TEST(belays_own_reads_of_a_credentials_file_are_not_the_agents) {
#ifndef __linux__
    SKIP("inotify marks are Linux's");
#endif
    fresh();
    unsetenv("CLAUDE_CODE_ENTRYPOINT");
    sh("echo KEY=v > '%s/.env'", g_scope);
    hook("start", "{" S1 ",\"source\":\"startup\"}");
    hook("pre", "{" BASH("t1") "}");
    sh("echo KEY=22 > '%s/.env'", g_scope);
    HAS(hook("pre", "{" BASH("t2") "}"), ".env modified (credentials)");             /* t2's step hashes it while t1's marks are set */
    HAS_NOT(hook("post", "{" BASH("t2") "}"), "read .env");
    ASSERT_EQ_STR("", hook("post", "{" BASH("t1") "}"));
    /* no marks for a tool that runs no command of its own */
    hook("pre", "{" S1 ",\"tool_name\":\"Edit\",\"tool_use_id\":\"t3\"}");
    sh("cat '%s/.env' > /dev/null", g_scope);
    ASSERT_EQ_STR("", hook("post", "{" S1 ",\"tool_name\":\"Edit\",\"tool_use_id\":\"t3\"}"));
}

/* The same hook for a project other than the test's. */
static const char *hook_in(const char *scope, const char *event, const char *in) {
    static char *reply;
    free(reply);
    reply = NULL;
    size_t n;
    char b[2048];
    snprintf(b, sizeof b, "%s", in);
    FILE *fin = fmemopen(b, strlen(b), "r"), *fout = open_memstream(&reply, &n);
    hook_claude(event, scope, fin, fout);
    fclose(fin);
    fclose(fout);
    return reply;
}
#define WEBFETCH(id) "{" S1 ",\"hook_event_name\":\"PostToolUse\",\"tool_name\":\"WebFetch\",\"tool_use_id\":\"" id "\",\"tool_input\":{\"url\":\"https://docs.example.com/a\"}}"

/* AC-2, AC-9: belay reads the credentials files to look for their values in a
 * WebFetch's URL. A Bash call open meanwhile, in this project or another, read
 * nothing; what its command does read is still said. */
TEST(belays_look_for_a_secret_is_no_read_of_a_call_open_meanwhile) {
#ifndef __linux__
    SKIP("inotify marks are Linux's");
#endif
    fresh();
    unsetenv("CLAUDE_CODE_ENTRYPOINT");
    char other[600];
    snprintf(other, sizeof other, "%s/other", g_dir);
    sh("rm -rf '%s' && mkdir -p '%s' \"$HOME/.ssh\" && echo k > \"$HOME/.ssh/id_ed25519\" && echo KEY=v > '%s/.env'", other, other, g_scope);
    hook("start", "{" S1 ",\"source\":\"startup\"}");
    hook_in(other, "start", "{" S1 ",\"source\":\"startup\"}");
    hook("pre", "{" BASH("t1") "}");
    hook_in(other, "pre", "{" BASH("o1") "}");
    ASSERT_EQ_STR("{\"systemMessage\":\"belay: connection to docs.example.com (WebFetch)\"}\n", hook("post", "%s", WEBFETCH("w1")));
    ASSERT_EQ_STR("", hook("post", "{" BASH("t1") "}"));
    ASSERT_EQ_STR("", hook_in(other, "post", "{" BASH("o1") "}"));
    hook("pre", "{" BASH("t2") "}");
    hook_in(other, "pre", "{" BASH("o2") "}");
    hook("post", "%s", WEBFETCH("w2"));
    sh("cat '%s/.env' \"$HOME/.ssh/id_ed25519\" > /dev/null", g_scope);
    ASSERT_EQ_STR("{\"systemMessage\":\"belay: read .env, ~/.ssh/id_ed25519 (credentials)\"}\n", hook("post", "{" BASH("t2") "}"));
    ASSERT_EQ_STR("{\"systemMessage\":\"belay: read ~/.ssh/id_ed25519 (credentials)\"}\n", hook_in(other, "post", "{" BASH("o2") "}"));
    HAS(out_of("ls '%s'/scopes/*/watch/calls | grep -v '^$\\|:$' | wc -l", g_state), "0\n");
    sh("rm -rf \"$HOME/.ssh\"");
}

/* AC-2: a capture reads every file, whichever command makes it: `belay check`
 * run in a call, and one of a project inside this one or around it. */
TEST(a_capture_made_during_a_call_is_no_read_of_it) {
#ifndef __linux__
    SKIP("inotify marks are Linux's");
#endif
    fresh();
    unsetenv("CLAUDE_CODE_ENTRYPOINT");
    char sub[600];
    snprintf(sub, sizeof sub, "%s/sub", g_scope);
    sh("mkdir '%s' && echo KEY=v > '%s/.env' && echo KEY=w > '%s/.env'", sub, g_scope, sub);
    hook("start", "{" S1 ",\"source\":\"startup\"}");
    hook("pre", "{" BASH("t1") "}");
    belay("check", "--scope", g_scope, NULL);
    ASSERT_EQ_STR("", hook("post", "{" BASH("t1") "}"));
    hook("pre", "{" BASH("t2") "}");
    hook_in(sub, "start", "{" S1 ",\"source\":\"startup\"}");       /* its first: reads sub/.env, the call's too */
    ASSERT_EQ_STR("", hook("post", "{" BASH("t2") "}"));
    hook_in(sub, "pre", "{" BASH("s1") "}");
    belay("check", "--scope", g_scope, NULL);
    ASSERT_EQ_STR("", hook_in(sub, "post", "{" BASH("s1") "}"));
    hook_in(sub, "pre", "{" BASH("s2") "}");
    belay("check", "--scope", g_scope, NULL);
    sh("cat '%s/.env' > /dev/null", sub);
    ASSERT_EQ_STR("{\"systemMessage\":\"belay: read .env (credentials)\"}\n", hook_in(sub, "post", "{" BASH("s2") "}"));
}

/* AC-2: two of belay's readings at once, or one begun before the call's marks
 * were set: each is left out until it has ended itself. One whose process was
 * killed hides nothing for good. */
TEST(each_of_belays_readings_is_left_out_until_it_ends) {
#ifndef __linux__
    SKIP("inotify marks are Linux's");
#else
    fresh();
    unsetenv("CLAUDE_CODE_ENTRYPOINT");
    sh("echo KEY=v > '%s/.env'", g_scope);
    hook("start", "{" S1 ",\"source\":\"startup\"}");
    hook("pre", "{" BASH("t0") "}");
    hook("post", "{" BASH("t0") "}");
    char scopes[600];
    snprintf(scopes, sizeof scopes, "%s/scopes", g_state);
    const int dfd = open(scopes, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    struct own_read first, second;
    hook("pre", "{" BASH("t1") "}");
    readwatch_own_begin(&first, dfd, ".", g_scope);
    readwatch_own_begin(&second, dfd, ".", g_scope);
    readwatch_own_end(&second);
    sh("cat '%s/.env' > /dev/null", g_scope);
    readwatch_own_end(&first);
    ASSERT_EQ_STR("", hook("post", "{" BASH("t1") "}"));
    readwatch_own_begin(&first, dfd, ".", g_scope);
    hook("pre", "{" BASH("t2") "}");
    sh("cat '%s/.env' > /dev/null", g_scope);
    readwatch_own_end(&first);
    ASSERT_EQ_STR("", hook("post", "{" BASH("t2") "}"));
    readwatch_own_begin(&first, dfd, ".", "/nowhere/else");                      /* another project's */
    hook("pre", "{" BASH("t3") "}");
    sh("cat '%s/.env' > /dev/null", g_scope);
    readwatch_own_end(&first);
    ASSERT_EQ_STR("{\"systemMessage\":\"belay: read .env (credentials)\"}\n", hook("post", "{" BASH("t3") "}"));
    /* one that goes on past its time, its process there; and one whose process was killed in it */
    readwatch_own_ms = 100;
    hook("pre", "{" BASH("t4") "}");
    readwatch_own_begin(&first, dfd, ".", g_scope);
    sh("sleep 0.3; cat '%s/.env' > /dev/null", g_scope);
    readwatch_own_end(&first);
    ASSERT_EQ_STR("", hook("post", "{" BASH("t4") "}"));
    HAS_NOT(receipt(), "call t4");                                               /* the first read of a session is said once: looked for there too */
    hook("pre", "{" BASH("t5") "}");
    const pid_t killed = fork();
    if (killed == 0) { readwatch_own_begin(&first, dfd, ".", g_scope); raise(SIGKILL); }
    waitpid(killed, NULL, 0);
    sh("sleep 0.3; cat '%s/.env' > /dev/null", g_scope);
    hook("post", "{" BASH("t5") "}");
    HAS(receipt(), "  call t5  read .env\n");
    readwatch_own_ms = 60 * 1000;
    sh("rm -f '%s'/scopes/*/watch/calls/own-*", g_state);
    close(dfd);
    /* a killed one's, from before; no process has that id */
    sh("for d in '%s'/scopes/*/watch/calls; do touch -d '2 minutes ago' \"$d/own-99999999-1\"; done", g_state);
    hook("pre", "{\"session_id\":\"sess-2\",\"cwd\":\"/nowhere\",\"tool_name\":\"Bash\",\"tool_use_id\":\"u1\"}");
    sh("cat '%s/.env' > /dev/null", g_scope);
    ASSERT_EQ_STR("{\"systemMessage\":\"belay: read .env (credentials)\"}\n",
                  hook("post", "{\"session_id\":\"sess-2\",\"cwd\":\"/nowhere\",\"tool_name\":\"Bash\",\"tool_use_id\":\"u1\"}"));
    HAS(out_of("ls '%s'/scopes/*/watch/calls | wc -l", g_state), "0\n");
#endif
}

/* AC-2a, AC-4: the agent's own Read and Grep of one are said from the hook's
 * input, on any system, with no step; one that failed read nothing. */
TEST(the_agents_own_read_of_a_credentials_file_is_said_and_is_no_step) {
    fresh();
    unsetenv("CLAUDE_CODE_ENTRYPOINT");
    sh("echo KEY=v > '%s/.env'", g_scope);
    const char *st = hook("start", "{" S1 ",\"source\":\"startup\"}");
    if (NO_MARKS[0] != '\0') HAS(st, NO_MARKS "\"}");
    else HAS_NOT(st, "not recorded here");
#define TOOL(ev, tool, key, file) hook("post", "{" S1 ",\"hook_event_name\":\"" ev "\",\"tool_name\":\"" tool "\",\"tool_use_id\":\"r1\",\"tool_input\":{\"" key "\":\"%s/" file "\"}}", g_scope)
    const size_t checkpoints = count(out_of("ls '%s'/scopes/*/checkpoints", g_state), "\n");
    ASSERT_EQ_STR("", TOOL("PostToolUse", "Read", "file_path", "src/x.txt"));
    ASSERT_EQ_STR("", TOOL("PostToolUseFailure", "Read", "file_path", ".env"));
    ASSERT_EQ_STR("", TOOL("PostToolUse", "Read", "file_path", ".env.none"));                 /* no such file */
    ASSERT_EQ_STR("{\"systemMessage\":\"belay: read .env (credentials)\"}\n", TOOL("PostToolUse", "Read", "file_path", ".env"));
    ASSERT_EQ_STR("", TOOL("PostToolUse", "Grep", "path", ".env"));                             /* said already */
    ASSERT_EQ_INT((int)checkpoints, (int)count(out_of("ls '%s'/scopes/*/checkpoints", g_state), "\n"));
    ASSERT_EQ_INT(2, (int)count(receipt(), "  call r1  read .env\n"));
    /* the change made meanwhile is still the next step's */
    sh("echo z > '%s/z.txt'", g_scope);
    ASSERT_EQ_STR("", TOOL("PostToolUse", "Read", "file_path", ".env"));
    HAS(hook("pre", "{" BASH("t9") "}"), "outside tool calls: 1 change: z.txt added");
#undef TOOL
}

/* AC-4: marks that were set and give no answer are said, never silence; and
 * marks whose call fires nothing more go with the turn. */
TEST(marks_that_do_not_answer_are_said_and_an_interrupted_calls_go_with_the_turn) {
#ifndef __linux__
    SKIP("inotify marks are Linux's");
#endif
    fresh();
    unsetenv("CLAUDE_CODE_ENTRYPOINT");
    sh("echo KEY=v > '%s/.env'", g_scope);
    hook("start", "{" S1 ",\"source\":\"startup\"}");
    hook("prompt", "{" S1 ",\"prompt\":\"go\"}");
    hook("pre", "{" BASH("t1") "}");
    HAS(out_of("ls '%s'/scopes/*/watch/calls | grep -c '^w-'", g_state), "1\n");
    sh("kill -9 $(sed -n 's/^pid //p' '%s'/scopes/*/watch/calls/w-*)", g_state);
    ASSERT_EQ_STR("{\"systemMessage\":\"belay: \xf0\x9f\x94\xb4 not every read of this call was recorded\"}\n", hook("post", "{" BASH("t1") "}"));
    /* interrupted: only its pre fired. The Stop takes its marks and what they saw */
    hook("pre", "{" BASH("t2") "}");
    sh("cat '%s/.env' > /dev/null", g_scope);
    HAS(hook("stop", "{" S1 "}"), "belay: read .env (credentials)");
    HAS(out_of("ls '%s'/scopes/*/watch/calls | wc -l", g_state), "0\n");
}

/* A Bash command as Claude Code runs it: the session's env file, then the
 * command, in one `bash -c`. This binary is the recorder too (main). */
static int g_status;
static const char *g_env;
static const char *bash_call(const char *id, const char *more, const char *cmd) {
    char in[256], file[600];
    snprintf(in, sizeof in, "{" S1 ",\"tool_name\":\"Bash\",\"tool_use_id\":\"%s\"%s}", id, more);
    hook("pre", "%s", in);
    snprintf(file, sizeof file, "%s/cmd.sh", g_dir);
    FILE *f = fopen(file, "w");
    if (f != NULL) { fprintf(f, "%s\n%s\n", g_env, cmd); fclose(f); }
    char run[3000];
    snprintf(run, sizeof run, "cd '%s' && exec bash -c \"$(cat '%s')\" > '%s/out' 2> '%s/err' < /dev/null", g_scope, file, g_dir, g_dir);
    g_status = system(run);
    return hook("post", "%s", in);
}
static bool net_start(void) {
    char file[600];
    static char *env;
    snprintf(file, sizeof file, "%s/env.sh", g_dir);
    unlink(file);
    setenv("CLAUDE_ENV_FILE", file, 1);
    setenv("CLAUDE_PLUGIN_OPTION_NETWORK", "true", 1);
    const char *r = hook("start", "{" S1 ",\"source\":\"startup\"}");
    const bool on = strstr(r, " \xc2\xb7 connections recorded: sudo does not work in Claude's commands\"}") != NULL;
    if (!on) HAS(r, " \xc2\xb7 connections cannot be recorded here\"}");
    unsetenv("CLAUDE_ENV_FILE");
    unsetenv("CLAUDE_PLUGIN_OPTION_NETWORK");
    free(env);
    env = strdup(out_of("cat '%s' 2>/dev/null", file));
    g_env = env;
    return on;
}
/* The session starts again, resumed or compacted, with the file its first start wrote */
static const char *net_again(const char *session, const char *on) {
    char file[600];
    snprintf(file, sizeof file, "%s/env.sh", g_dir);
    setenv("CLAUDE_ENV_FILE", file, 1);
    setenv("CLAUDE_PLUGIN_OPTION_NETWORK", on, 1);
    const char *r = hook("start", "{\"session_id\":\"%s\",\"cwd\":\"/nowhere\",\"source\":\"resume\"}", session);
    unsetenv("CLAUDE_ENV_FILE");
    unsetenv("CLAUDE_PLUGIN_OPTION_NETWORK");
    return r;
}
/* 192.0.2.0/24 is for documentation: nothing answers, and an attempt counts (AC-6) */
#define TO(addr) "timeout 0.3 bash -c 'exec 3<>/dev/tcp/" addr "/443' 2>/dev/null; true"

/* AC-5 to AC-8, AC-12 */
TEST(a_commands_connections_are_said_and_one_by_a_program_that_holds_a_secret_is_red) {
    fresh();
    unsetenv("CLAUDE_CODE_ENTRYPOINT");
    sh("printf 'API_KEY=fk_9Qz7LmT4xW2\\nPORT=3000\\n' > '%s/.env'", g_scope);
    if (!net_start()) SKIP("this system cannot stop a connect and let it go on");
    ASSERT_EQ_STR("{\"systemMessage\":\"belay: connection to 192.0.2.1:443 (bash)\"}\n", bash_call("t1", "", TO("192.0.2.1")));
    ASSERT_EQ_STR("", bash_call("t2", "", TO("192.0.2.1")));                         /* said once a session */
    ASSERT_EQ_STR("", bash_call("t3", "", "timeout 0.3 bash -c 'exec 3<>/dev/tcp/127.0.0.1/9' 2>/dev/null; true"));     /* loopback */
    /* read by one program, the connection another's: two notes, nothing red */
    ASSERT_EQ_STR("{\"systemMessage\":\"belay: read .env (credentials)\\nbelay: connection to 192.0.2.2:443 (bash)\"}\n",
                  bash_call("t4", "", "cat .env > /dev/null; " TO("192.0.2.2")));
    ASSERT_EQ_STR("{\"systemMessage\":\"belay: \xf0\x9f\x94\xb4 bash had API_KEY from .env while connecting to 192.0.2.3:443\"}\n",
                  bash_call("t5", "", "timeout 0.3 bash -c '. ./.env; exec 3<>/dev/tcp/192.0.2.3/443' 2>/dev/null; true"));
    /* a later call, the value typed in; a host already said to be connected to is said again for it, once */
    ASSERT_EQ_STR("{\"systemMessage\":\"belay: \xf0\x9f\x94\xb4 bash had API_KEY from .env while connecting to 192.0.2.1:443\"}\n",
                  bash_call("t6", "", "timeout 0.3 bash -c 'k=fk_9Qz7LmT4xW2; exec 3<>/dev/tcp/192.0.2.1/443' 2>/dev/null; true"));
    ASSERT_EQ_STR("", bash_call("t7", "", "timeout 0.3 bash -c 'k=fk_9Qz7LmT4xW2; exec 3<>/dev/tcp/192.0.2.1/443' 2>/dev/null; true"));
    const char *r = receipt();
    HAS(r, "  call t7  connection to 192.0.2.1:443 (bash; had API_KEY from .env)\n");
    HAS(r, "  call t4  read .env  connection to 192.0.2.2:443 (bash)\n");
    HAS(r, "  call t2  connection to 192.0.2.1:443 (bash)\n");
    HAS_NOT(r, "not recorded");
    HAS_NOT(r, "call t3  ");
    HAS(out_of("grep -rl fk_9Qz7LmT4xW2 '%s' | wc -l", g_state), "0\n");             /* the value is nowhere in the record */
    /* a background command's, after its call has ended: the next event's */
    ASSERT_EQ_STR("", bash_call("t8", ",\"tool_input\":{\"run_in_background\":true}", "(sleep 0.3; " TO("192.0.2.4") ") > /dev/null 2>&1 &"));
    sh("sleep 0.9");
    HAS(hook("stop", "{" S1 "}"), "belay: connection to 192.0.2.4:443 (bash)");
    sh("sleep 0.2");
    hook("end", "{" S1 "}");
    HAS(out_of("ls '%s'/scopes/*/watch/calls | wc -l", g_state), "0\n");
}

/* AC-10: what the agent sees of a command is as without the recorder */
TEST(a_command_under_the_recorder_does_what_it_does_without_it) {
    fresh();
    unsetenv("CLAUDE_CODE_ENTRYPOINT");
    if (!net_start()) SKIP("this system cannot stop a connect and let it go on");
    static const char *const CMDS[] = {
        "echo out; echo err >&2; exit 7", "kill -TERM $$", "kill -9 $$", "pwd; cd src && pwd", "echo \"$0 $# $-\"; shopt execfail; echo \"[$BELAY_CALL]\"",
        "cat; echo \"$?\"", "printf 'a\\nb' | wc -l; true | false; echo \"${PIPESTATUS[*]}\"", "x='q \"d\" $HOME'; echo \"$x\"; cat <<'E'\nh $x\nE", "nosuchcommand; echo $?",
        "trap 'echo bye' EXIT; (exit 3); echo $?", "ps -o pgid= -p $$ > /dev/null; umask; ulimit -n" };
    const char *env = g_env;
    for (size_t i = 0; i < sizeof CMDS / sizeof CMDS[0]; i++) {
        char out[2000], errs[2000];
        g_env = "";
        bash_call("p", "", CMDS[i]);
        const int st = g_status;
        snprintf(out, sizeof out, "%s", out_of("cat '%s/out'", g_dir));
        snprintf(errs, sizeof errs, "%s", out_of("sed 's/line [0-9]*//' '%s/err'", g_dir));
        g_env = env;
        bash_call("r", "", CMDS[i]);
        ASSERT_EQ_INT(st, g_status);
        ASSERT_EQ_STR(out, out_of("cat '%s/out'", g_dir));
        ASSERT_EQ_STR(errs, out_of("sed 's/line [0-9]*//' '%s/err'", g_dir));
    }
    /* a signal to the process the agent waits for is the command's; killed outright, so is the command */
    char f[600];
    snprintf(f, sizeof f, "%s/cmd.sh", g_dir);
    FILE *o = fopen(f, "w");
    REQUIRE(o != NULL);
    fprintf(o, "%s\ntrap 'echo got; exit 5' TERM; echo $$ > ../pid; sleep 9 & wait\n", env);
    fclose(o);
#define READY(file) "for i in $(seq 200); do [ -s ../" file " ] && break; sleep 0.05; done; "     /* the command says when, not a clock */
    HAS(out_of("cd '%s'; rm -f ../pid; bash -c \"$(cat ../cmd.sh)\" & " READY("pid") "kill -TERM $!; wait $!; echo \"$?\"", g_scope), "got\n5\n");
    HAS(out_of("cd '%s'; rm -f ../pid; bash -c \"$(cat ../cmd.sh)\" & " READY("pid") "kill -9 $!; wait $! 2>/dev/null; sleep 0.2; kill -0 $(cat ../pid) 2>/dev/null; echo \"$?\"", g_scope), "1\n");
}

/* AC-11: a call whose recorder never came is said, and the command ran */
TEST(a_call_without_its_recorder_is_said) {
    fresh();
    unsetenv("CLAUDE_CODE_ENTRYPOINT");
    if (!net_start()) SKIP("this system cannot stop a connect and let it go on");
    const char *env = g_env;
    g_env = "";                                                 /* a shell that is no bash passes the recorder by */
    ASSERT_EQ_STR("{\"systemMessage\":\"belay: \xf0\x9f\x94\xb4 this call's connections were not recorded\"}\n", bash_call("t1", "", "echo ran"));
    HAS(out_of("cat '%s/out'", g_dir), "ran\n");
    HAS(receipt(), "  call t1  connections not recorded\n");
    /* the recorder's file is gone: the shell goes on by itself */
    static char gone[4000];
    snprintf(gone, sizeof gone, "%s", env);
    char *at = strstr(gone, "exec '");
    REQUIRE(at != NULL);
    at[6] = '.';                                                /* -x still true of the other */
    g_env = gone;
    HAS(bash_call("t2", "", "echo ran on"), "this call's connections were not recorded");
    HAS(out_of("cat '%s/out'", g_dir), "ran on\n");
    g_env = env;
    ASSERT_EQ_STR("", bash_call("t3", "", "echo a"));
    /* one of two calls had none: one of the two is said, whichever ends first */
    hook("pre", "{" BASH("x") "}");
    hook("pre", "{" BASH("y") "}");
    sh("cd '%s' && bash -c \"$(cat ../cmd.sh)\"; sleep 0.2", g_scope);
    ASSERT_EQ_STR("", hook("post", "{" BASH("x") "}"));
    HAS(hook("post", "{" BASH("y") "}"), "this call's connections were not recorded");
    /* and one sent to the background without it */
    g_env = "";
    HAS(bash_call("z", ",\"tool_input\":{\"run_in_background\":true}", "true &"), "this call's connections were not recorded");
    g_env = env;
    ASSERT_EQ_STR("", bash_call("t3", "", "echo a"));
    /* two calls at once, one ending after the other: each had its own */
    hook("pre", "{" BASH("a") "}");
    ASSERT_EQ_STR("", bash_call("b", "", "true"));
    sh("cd '%s' && bash -c \"$(cat ../cmd.sh)\"", g_scope);
    ASSERT_EQ_STR("", hook("post", "{" BASH("a") "}"));
    /* both commands done before the first of the two ends: it leaves the other's */
    hook("pre", "{" BASH("c") "}");
    hook("pre", "{" BASH("d") "}");
    sh("cd '%s' && bash -c \"$(cat ../cmd.sh)\" && bash -c \"$(cat ../cmd.sh)\"; sleep 0.2", g_scope);
    ASSERT_EQ_STR("", hook("post", "{" BASH("d") "}"));
    ASSERT_EQ_STR("", hook("post", "{" BASH("c") "}"));
}

/* AC-5, AC-10: a session resumed or compacted starts again with the file its
 * first start wrote, and another session of the project has its own switch
 * (review of #217, 1 and 10) */
TEST(a_session_that_starts_again_or_beside_another_keeps_its_own_recorder) {
    fresh();
    unsetenv("CLAUDE_CODE_ENTRYPOINT");
    if (!net_start()) SKIP("this system cannot stop a connect and let it go on");
    char file[600];
    snprintf(file, sizeof file, "%s/env.sh", g_dir);
    sh("echo 'export MINE=1' >> '%s'", file);
    for (int i = 0; i < 3; i++) HAS(net_again("sess-1", "true"), "connections recorded");
    HAS(out_of("grep -c 'belay: connections, from' '%s'; grep -c MINE '%s'", file, file), "1\n1\n");
    char *env = strdup(out_of("cat '%s'", file)), twice[8000];
    snprintf(twice, sizeof twice, "%s\n%s", env, env);          /* two copies all the same: one recorder, and the command runs */
    g_env = twice;
    ASSERT_EQ_STR("{\"systemMessage\":\"belay: connection to 192.0.2.1:443 (bash)\"}\n", bash_call("t1", "", "echo ran; " TO("192.0.2.1")));
    ASSERT_EQ_STR("ran\n", out_of("cat '%s/out'", g_dir));
    /* another session, off: this one's is still on, and what it did is not the other's */
    HAS_NOT(net_again("sess-2", "false"), "connections");
    hook("pre", "{\"session_id\":\"sess-2\",\"cwd\":\"/nowhere\",\"tool_name\":\"Bash\",\"tool_use_id\":\"o1\"}");
    ASSERT_EQ_STR("", hook("post", "{\"session_id\":\"sess-2\",\"cwd\":\"/nowhere\",\"tool_name\":\"Bash\",\"tool_use_id\":\"o1\"}"));
    g_env = env;
    ASSERT_EQ_STR("{\"systemMessage\":\"belay: connection to 192.0.2.2:443 (bash)\"}\n", bash_call("t2", "", TO("192.0.2.2")));
    /* what another hook sets for every command is the command's, not belay's lines' to trip on */
    char strict[4200];
    snprintf(strict, sizeof strict, "set -u\n%s", env);
    g_env = strict;
    ASSERT_EQ_STR("", bash_call("t4", "", "echo strict"));
    ASSERT_EQ_STR("strict\n", out_of("cat '%s/out'", g_dir));
    /* lines cut short are made whole; a file that cannot be written whole stays as it was */
    sh("cat > '%s.x' <<'E'\n%s\nE\nhead -c -100 '%s.x' > '%s'", file, env, file, file);
    ASSERT_EQ_STR("1\n0\n", out_of("grep -c 'connections, from' '%s'; grep -c 'connections, to' '%s'", file, file));
    HAS(net_again("sess-1", "true"), "connections recorded");
    ASSERT_EQ_STR("1\n", out_of("bash -n '%s' && grep -c 'connections, from' '%s'", file, file));
    sh("chmod a-w '%s'/scopes/*/watch/calls", g_state);
    if (geteuid() != 0) HAS(net_again("sess-1", "true"), "connections cannot be recorded here");
    if (geteuid() != 0) HAS(net_again("sess-9", "true"), "connections cannot be recorded here");       /* one with no file yet */
    if (geteuid() != 0) HAS(out_of("grep -c belay '%s'", file), "0\n");
    sh("chmod u+w '%s'/scopes/*/watch/calls", g_state);
    /* a file that is there and cannot be read is not taken for none */
    if (geteuid() != 0) {
        sh("echo 'export OTHER=1' > '%s'; chmod 200 '%s'", file, file);
        HAS(net_again("sess-1", "true"), "connections cannot be recorded here");
        sh("chmod 600 '%s'", file);
        ASSERT_EQ_STR("export OTHER=1\n", out_of("cat '%s'", file));
    }
    /* switched off and started again: belay's lines go, the others stay */
    sh("cat > '%s' <<'E'\n%s\nE", file, env);
    HAS_NOT(net_again("sess-1", "false"), "connections");
    HAS(out_of("grep -c belay '%s'; grep -c MINE '%s'", file, file), "0\n1\n");
    free(env);
}

/* AC-8: where in a program a value can be: its stack, across the ends of what
 * is read at a time, read after an earlier look, beside what is no secret */
TEST(a_secret_is_found_wherever_the_program_has_it) {
    fresh();
    unsetenv("CLAUDE_CODE_ENTRYPOINT");
    sh("printf 'API_KEY=fk_9Qz7LmT4xW2\\n' > '%s/.env'", g_scope);
    if (!net_start()) SKIP("this system cannot stop a connect and let it go on");
    sh("cat > '%s/hold.c' <<'E'\n"
       "#include <arpa/inet.h>\n#include <fcntl.h>\n#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n#include <sys/mman.h>\n#include <sys/socket.h>\n#include <time.h>\n#include <unistd.h>\n"
       "static void go(int n) { struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(443) }; a.sin_addr.s_addr = htonl(0xc0000200u + n);\n"
       "  int s = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0); connect(s, (void *)&a, sizeof a); close(s); }\n"
       "static void get(char *p) { int f = open(\".env\", O_RDONLY); if (lseek(f, 8, 0) != 8 || read(f, p, 14) != 14) exit(9); close(f); }\n"
       "int main(int c, char **v) { char m = v[1][0]; int n = atoi(v[2]); (void)c;\n"
       "  if (m == 's') { char b[256]; get(b); go(n); return b[0] == 0; }\n"
       "  if (m == 'l') { go(n); static char h[64]; get(h); go(n); return h[0] == 0; }\n"
       "  if (m == 'n') { go(n); return 0; }\n"
       "  long at = atol(v[3]); char *p = mmap(0, 4 << 20, PROT_READ | PROT_WRITE, MAP_ANONYMOUS | (m == 'S' ? MAP_SHARED : MAP_PRIVATE), -1, 0);\n"
       "  if (m == 'p') munmap(p, 0); else memset(p, 1, 4 << 20); if (m == 'x') mprotect(p, 2 << 20, PROT_READ | PROT_WRITE | PROT_EXEC);\n"
       "  get(p + at); go(n); return p[at] == 0; }\n"
       "E\n${CC:-cc} -O1 -o '%s/hold' '%s/hold.c'", g_dir, g_dir, g_dir);
    static const struct { const char *args; bool red; } HOLD[] = {
        { "n 10", false }, { "s 11", true }, { "l 12", true }, { "m 13 0", true }, { "m 14 4090", true }, { "m 15 1048570", true }, { "m 16 1044474", true },
        { "m 17 2097146", true }, { "x 18 2097146", true }, { "S 19 3145720", true }, { "m 20 4194290", true }, { "p 21 1048570", true } };
    for (size_t i = 0; i < sizeof HOLD / sizeof HOLD[0]; i++) {
        char id[16], cmd[700], want[200];
        snprintf(id, sizeof id, "h%zu", i);
        snprintf(cmd, sizeof cmd, "../hold %s", HOLD[i].args);
        snprintf(want, sizeof want, HOLD[i].red ? "hold had API_KEY from .env while connecting to 192.0.2.%.2s:443" : "belay: connection to 192.0.2.%.2s:443 (hold)", HOLD[i].args + 2);
        HAS(bash_call(id, "", cmd), want);
        ASSERT_EQ_INT(0, g_status);
    }
}

/* AC-10: a recorder no signal for the command ends, closed descriptors, and
 * a command that leads its own group (review of #217, 2, 3, 6 and 7) */
TEST(the_recorder_is_not_in_the_commands_way) {
    fresh();
    unsetenv("CLAUDE_CODE_ENTRYPOINT");
    sh("printf 'API_KEY=fk_9Qz7LmT4xW2\\n' > '%s/.env'", g_scope);
    if (!net_start()) SKIP("this system cannot stop a connect and let it go on");
    /* two left in the background; one ended by its words: the other's connections go on */
    char two[500];                          /* a file's words, so that only the one they name has them */
    snprintf(two, sizeof two, "echo '(exec -a belay_one_%d sleep 5) & (sleep 0.6; timeout 0.3 bash -c \"exec 3<>/dev/tcp/192.0.2.5/443\"; echo later > ../later) > /dev/null 2>&1 & sleep 0.1' > '%s/two.sh'", (int)getpid(), g_dir);
    sh("%s", two);
    bash_call("t1", "", ". ../two.sh");
    sh("pkill -f '[b]elay_one_%d'; sleep 1.4", (int)getpid());
    HAS(out_of("cat '%s/later'", g_dir), "later\n");
    HAS(hook("pre", "{" BASH("t2") "}"), "");
    HAS(hook("post", "{" S1 ",\"tool_name\":\"Edit\",\"tool_use_id\":\"t2\"}"), "belay: connection to 192.0.2.5:443 (bash)");
    /* a signal while a connect is stopped does not fail it: each is looked into for longer than the timer's
     * period, so without that all 20 would; one that comes before the stop is received still may (AC-10) */
    bash_call("t3", "", "python3 - <<'E'\nimport signal,socket,errno\nx=bytearray(b'x')*(150<<20)\nsignal.signal(signal.SIGALRM,lambda *a:None)\nsignal.setitimer(signal.ITIMER_REAL,.002,.002)\n"
                        "n=0\nfor i in range(20):\n  s=socket.socket(); s.setblocking(False); n+=s.connect_ex(('192.0.2.6',443))==errno.EINTR; s.close()\nsignal.setitimer(signal.ITIMER_REAL,0)\nprint(n<8, n)\nE");
    HAS(out_of("cat '%s/out'", g_dir), "True ");
    /* a big program that opens many is not held up for each (review of #217, second pass) */
    ASSERT_EQ_STR("", bash_call("t4", "", "python3 - <<'E'\nimport socket,time\nx=bytearray(b'x')*(200<<20)\nt=time.time()\nfor i in range(100):\n  s=socket.socket(); s.setblocking(False); s.connect_ex(('192.0.2.6',443)); s.close()\nprint(time.time()-t<3)\nE"));
    ASSERT_EQ_STR("True\n", out_of("cat '%s/out'", g_dir));
    HAS(receipt(), "  call t4  connection to 192.0.2.6:443 (python3");
    HAS(receipt(), ") (not looked into)\n");
    /* what is not looked into is said not to be, also when a value was found before; that one is the same program's
     * only, not what it became (third pass) */
    sh("printf 'DB_PASS=qx_4Hd8RwN2vB\n' > '%s/.env.local'", g_scope);
    bash_call("t5", "", "python3 - fk_9Qz7LmT4xW2 <<'E'\nimport os,socket\nx=bytearray(b'x')*(200<<20)\ndef c(p):\n  s=socket.socket(); s.setblocking(False); s.connect_ex(('192.0.2.6',p)); s.close()\n"
                        "for i in range(100): c(443)\nk=open('.env.local').read()\nc(444)\n"
                        "os.execvp('python3',['python3','-c','import socket;s=socket.socket();s.setblocking(False);s.connect_ex((\"192.0.2.6\",445))'])\nE");
    snprintf(two, sizeof two, "%s/receipt", g_dir);
    FILE *rf = fopen(two, "w");
    REQUIRE(rf != NULL);
    fputs(receipt(), rf);
    fclose(rf);
    ASSERT_EQ_STR("1\n", out_of("grep 'call t5 ' '%s' | grep -c ':444 (python3[.0-9]*; had API_KEY from .env) (not looked into)'", two));
    ASSERT_EQ_STR("1\n", out_of("grep 'call t5 ' '%s' | grep -c ':445 (python3[.0-9]*)$'", two));
    /* closed descriptors are closed to the command, and its connections are still recorded */
    static const char *const SHUT[] = { "<&-", "<&- >&-", "<&- >&- 2>&-" };
    for (size_t i = 0; i < 3; i++) {
        char id[8], f[600];
        snprintf(id, sizeof id, "c%zu", i);
        snprintf(f, sizeof f, "%s/cmd.sh", g_dir);
        hook("pre", "{" S1 ",\"tool_name\":\"Bash\",\"tool_use_id\":\"%s\"}", id);
        FILE *o = fopen(f, "w");
        REQUIRE(o != NULL);
        fprintf(o, "%s\nls /proc/self/fd > ../fds; timeout 0.3 bash -c 'exec 3<>/dev/tcp/192.0.2.%zu/443'\n", g_env, 30 + i);
        fclose(o);
        sh("cd '%s' && bash -c \"$(cat ../cmd.sh)\" %s", g_scope, SHUT[i]);
        char want[80];
        snprintf(want, sizeof want, "connection to 192.0.2.%zu:443", 30 + i);
        HAS(hook("post", "{" S1 ",\"tool_name\":\"Bash\",\"tool_use_id\":\"%s\"}", id), want);
    }
    /* a shell that leads its group: `kill 0` and `kill -- -$$` reach it, a signal to its group once; -e is its own */
    char f[600];
    snprintf(f, sizeof f, "%s/cmd.sh", g_dir);
#define LEAD(cmd, how) (o = fopen(f, "w"), o != NULL ? (fprintf(o, "%s\n%s\n", g_env, cmd), fclose(o)) : 0, out_of("cd '%s'; setsid bash %s \"$(cat ../cmd.sh)\" < /dev/null 2>&1", g_scope, how))
    FILE *o;
    ASSERT_EQ_STR("bye\n", LEAD("trap 'echo bye; exit' TERM; kill 0; sleep 1; echo not here", "-c"));
    ASSERT_EQ_STR("on\n", LEAD("[[ -o pipefail ]] && shopt -q extglob && echo on", "-o pipefail -O extglob -c"));
    ASSERT_EQ_STR("", LEAD("false; echo survived", "-ec"));
    ASSERT_EQ_STR("on\n", LEAD("shopt -q login_shell && echo on", "-lc"));
    /* to the shell alone: what it left in the background lives on; to the group, after the shell is gone: it does not */
    fprintf((o = fopen(f, "w")), "%s\necho start; sleep 7 & echo $! > ../bg; wait\n", g_env);
    fclose(o);
#define WHEN(file) "e=time.time()+10\nwhile time.time()<e and not (os.path.exists('../" file "') and os.path.getsize('../" file "')): time.sleep(.01)\n"
#define BG(how) out_of("cd '%s'; rm -f ../bg; python3 -c \"import subprocess,os,signal,time;p=subprocess.Popen(['bash','-c',open('../cmd.sh').read()],start_new_session=True,stdout=subprocess.DEVNULL)\n" WHEN("bg") "os.kill(p.pid,signal.SIGTERM);p.wait();" how "\"; sleep 0.1; kill -0 $(cat ../bg) 2>/dev/null && echo alive || echo gone; kill $(cat ../bg) 2>/dev/null", g_scope)
    ASSERT_EQ_STR("alive\n", BG(""));
    ASSERT_EQ_STR("gone\n", BG("os.killpg(p.pid,signal.SIGKILL)"));
#undef BG
    fprintf((o = fopen(f, "w")), "%s\ntrap 'echo int' INT; echo $PPID > ../ppid; sleep 0.6; sleep 0.1; echo end\n", g_env);
    fclose(o);
    ASSERT_EQ_STR("int\nend\n", out_of("cd '%s'; rm -f ../ppid; python3 -c \"import subprocess,os,signal,time;p=subprocess.Popen(['bash','-c',open('../cmd.sh').read()],start_new_session=True)\n" WHEN("ppid") "os.killpg(p.pid,signal.SIGINT);p.wait()\" 2>/dev/null", g_scope));
    /* two to the group, one right after the other, then one to the shell alone: each once, in 24 at a time, since
     * what could lose or double one is well under a millisecond (counted by Python: bash itself drops a trap of two at once) */
    sh("cat > '%s/count.py' <<'E'\nimport signal,time\nc={2:0,15:0}\ndef h(s,f): c[s]+=1\nsignal.signal(2,h);signal.signal(15,h)\nprint('up',flush=True)\ne=time.time()+2\nwhile time.time()<e: time.sleep(.01)\nprint(c[2],c[15])\nE", g_dir);
    sh("cat > '%s/two.py' <<'E'\nimport subprocess,os,time\nps=[subprocess.Popen(['bash','-c',open('../cmd.sh').read()],start_new_session=True,stdout=subprocess.PIPE,text=True) for i in range(24)]\n"
       "for p in ps: p.stdout.readline()\nfor i,p in enumerate(ps):\n  os.killpg(p.pid,2); e=time.perf_counter()+i*.000025\n  while time.perf_counter()<e: pass\n  os.killpg(p.pid,15)\n"
       "time.sleep(.4)\nfor p in ps: os.kill(p.pid,15)\nprint(sorted({p.communicate()[0].strip() for p in ps}))\nE", g_dir);
    fprintf((o = fopen(f, "w")), "%s\nexec python3 ../count.py\n", g_env);
    fclose(o);
    ASSERT_EQ_STR("['1 2']\n", out_of("cd '%s'; python3 ../two.py", g_scope));
    /* a signal to the group as the first thing a command does, on one processor: nothing of belay's is ready later than it */
    fprintf((o = fopen(f, "w")), "%s\ntrap 'echo bye; exit' TERM; kill 0; sleep 1; echo not here\n", g_env);
    fclose(o);
    sh("cat > '%s/first.py' <<'E'\nimport subprocess,os\nos.sched_setaffinity(0,{min(os.sched_getaffinity(0))})\n"
       "ps=[subprocess.Popen(['bash','-c',open('../cmd.sh').read()],start_new_session=True,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True) for i in range(48)]\n"
       "print(sorted({(p.communicate()[0].strip(),p.returncode) for p in ps}))\nE", g_dir);
    ASSERT_EQ_STR("[('bye', 0)]\n", out_of("cd '%s'; python3 ../first.py", g_scope));
#undef LEAD
}

/* AC-9: WebFetch, from the hook's input, connections on or off */
TEST(a_webfetch_is_a_connection_and_one_with_a_secret_in_its_url_is_red) {
    fresh();
    unsetenv("CLAUDE_CODE_ENTRYPOINT");
    sh("printf 'API_KEY=fk_9Qz7LmT4xW2\\n' > '%s/.env'", g_scope);
    hook("start", "{" S1 ",\"source\":\"startup\"}");
#define FETCH(ev, u) hook("post", "{" S1 ",\"hook_event_name\":\"" ev "\",\"tool_name\":\"WebFetch\",\"tool_use_id\":\"w1\",\"tool_input\":{\"url\":\"" u "\",\"prompt\":\"x\"}}")
    ASSERT_EQ_STR("{\"systemMessage\":\"belay: connection to docs.example.com (WebFetch)\"}\n", FETCH("PostToolUse", "https://user@Docs.example.com/a?b=c"));
    ASSERT_EQ_STR("", FETCH("PostToolUse", "https://docs.example.com/other"));
    ASSERT_EQ_STR("", FETCH("PostToolUse", "http://localhost:3000/x"));
    ASSERT_EQ_STR("", FETCH("PostToolUse", "http://127.0.0.1/x"));
    ASSERT_EQ_STR("", FETCH("PostToolUse", "http://[::1]:80/x"));
    HAS(FETCH("PostToolUseFailure", "https://down.example.com/"), "belay: connection to down.example.com (WebFetch)");      /* an attempt counts */
    HAS(FETCH("PostToolUse", "http://127.evil.example/x"), "belay: connection to 127.evil.example (WebFetch)");
    HAS(FETCH("PostToolUse", "http://[2001:db8::1]/x"), "belay: connection to [2001:db8::1]:80 (WebFetch)");
    HAS(receipt(), "  connections: not recorded (off)\n");
    ASSERT_EQ_STR("{\"systemMessage\":\"belay: \xf0\x9f\x94\xb4 WebFetch had API_KEY from .env while connecting to c.example.com:8443\"}\n",
                  FETCH("PostToolUse", "https://c.example.com:8443/?k=fk_9Qz7LmT4xW2"));
    HAS_NOT(ledger(), "fk_9Qz7");
#undef FETCH
}

/* LN-17: a file past the hash limit, as it was, is no change; said once, at the session's first step */
TEST(a_file_past_the_hash_limit_is_said_once_and_not_at_every_step) {
    fresh();
    unsetenv("CLAUDE_CODE_ENTRYPOINT");
    sh("truncate -s 70M '%s/big.bin'", g_scope);
    const char *r = hook("start", "{" S1 ",\"source\":\"startup\"}");
    HAS(r, "{\"systemMessage\":\"belay: recording ");
    HAS(r, " \xc2\xb7 1 file over 64 MiB is compared by size and time only" NO_MARKS "\"}\n");
    ASSERT_EQ_INT(1, (int)count(r, "belay:"));                          /* in LN-11's line */
    ASSERT_EQ_STR("", hook("prompt", "{" S1 ",\"prompt\":\"go\"}"));
    ASSERT_EQ_STR("", hook("pre", "{" S1 ",\"tool_name\":\"Bash\",\"tool_use_id\":\"toolu_1\"}"));
    ASSERT_EQ_STR("", hook("post", "{" S1 ",\"tool_name\":\"Bash\",\"tool_use_id\":\"toolu_1\"}"));
    ASSERT_EQ_STR("{\"systemMessage\":\"belay: nothing changed this turn\"}\n", hook("stop", "{" S1 "}"));
    /* a start of the same session again: said once a session */
    r = hook("start", "{" S1 ",\"source\":\"resume\"}");
    HAS(r, "belay: recording ");
    HAS_NOT(r, "64 MiB");
    /* its times changed: a change, as before */
    ASSERT_EQ_STR("", hook("pre", "{" S1 ",\"tool_name\":\"Bash\",\"tool_use_id\":\"toolu_2\"}"));
    sh("touch -t 200101010000 '%s/big.bin'", g_scope);              /* -t: GNU's and BSD's touch alike */
    ASSERT_EQ_STR("{\"systemMessage\":\"belay: 1 change: big.bin not compared\"}\n",
                  hook("post", "{" S1 ",\"tool_name\":\"Bash\",\"tool_use_id\":\"toolu_2\"}"));
    /* its size changed: modified */
    sh("truncate -s 71M '%s/big.bin'", g_scope);
    ASSERT_EQ_STR("{\"systemMessage\":\"belay: outside tool calls: 1 change: big.bin modified\"}\n",
                  hook("pre", "{" S1 ",\"tool_name\":\"Bash\",\"tool_use_id\":\"toolu_3\"}"));
    /* beside a change: not counted, and the section counts it on one line */
    sh("echo a > '%s/a.txt'", g_scope);
    ASSERT_EQ_STR("{\"systemMessage\":\"belay: 1 change: a.txt added\"}\n",
                  hook("post", "{" S1 ",\"tool_name\":\"Bash\",\"tool_use_id\":\"toolu_3\"}"));
    ASSERT_EQ_STR("{\"systemMessage\":\"belay: 3 changed this turn: 2 in 2 tool calls, 1 outside tool calls \xc2\xb7 full receipt: /belay:receipt\"}\n",
                  hook("stop", "{" S1 "}"));
    r = receipt();
    HAS(r, "  A a.txt\n      1 lines\n  1 not read on either side, and nothing compared changed (--all lists them)\n");
    ASSERT_EQ_INT(2, (int)count(r, "big.bin"));                         /* not compared, then modified: no third */
    belay("watch", "receipt", "--scope", g_scope, "--all", NULL);
    ASSERT_EQ_INT(3, (int)count(g_out, "big.bin"));                     /* --all lists it */
    HAS_NOT(g_out, "not read on either side");
    sh("rm -f '%s'/scopes/*/checkpoints/4/diff-from-3.ndjson", g_state);     /* as prune would leave it */
    belay("watch", "receipt", "--scope", g_scope, "--all", NULL);
    HAS(g_out, "  1 not read on either side, and nothing compared changed (--all lists them)\n\n"
               "  what was not compared, as recorded: checkpoint 4's diff from 3 is no longer kept\n");
    /* a path a kind would flag is left out all the same, before any kind is tried */
    sh("truncate -s 65M '%s/.env' && truncate -s 66M '%s/c.bin'", g_scope, g_scope);
    HAS(hook("pre", "{" S1 ",\"tool_name\":\"Bash\",\"tool_use_id\":\"toolu_4\"}"), ".env added (credentials)");
    ASSERT_EQ_STR("", hook("post", "{" S1 ",\"tool_name\":\"Bash\",\"tool_use_id\":\"toolu_4\"}"));
    /* another session's start says it, and counts every such file */
    HAS(hook("start", "{\"session_id\":\"sess-3\",\"cwd\":\"/nowhere\",\"source\":\"startup\"}"),
        " \xc2\xb7 3 files over 64 MiB are compared by size and time only" NO_MARKS "\"}\n");
    /* a session's first step outside the adapter's start: a line of its own after the step's */
    sh("echo d > '%s/d.txt'", g_scope);
    step("sess-4", NULL);
    ASSERT_EQ_STR("belay: outside tool calls: 1 change: d.txt added\nbelay: 3 files over 64 MiB are compared by size and time only\n", g_out);
    step("sess-4", NULL);
    ASSERT_EQ_STR("", g_out);
    /* none: nothing said */
    fresh();
    ASSERT_EQ_STR("", (step("sess-5", "--first-ok", NULL), g_out));
}

/* LN-17: "times" includes ctime. A file past the hash limit rewritten in
 * place with its mtime put back moved its ctime: LN-3's `not compared`. */
TEST(a_file_past_the_hash_limit_rewritten_with_its_mtime_put_back_is_said) {
    fresh();
    unsetenv("CLAUDE_CODE_ENTRYPOINT");
    sh("truncate -s 70M '%s/big.bin' && truncate -s 65M '%s/big2.bin' && echo a > '%s/a.txt'", g_scope, g_scope, g_scope);
    ASSERT_EQ_INT(0, step("s1", "--first-ok", NULL));
    HAS(g_out, "2 files over 64 MiB are compared by size and time only");
    step("s1", NULL);
    ASSERT_EQ_STR("", g_out);                                           /* as it was: nothing */
    sh("cd '%s' && touch -r big.bin ../big.ref && printf X | dd of=big.bin bs=1 seek=1000 conv=notrunc 2>/dev/null && "
       "touch -r ../big.ref big.bin && rm ../big.ref", g_scope);
    ASSERT_EQ_INT(0, step("s1", NULL));
    ASSERT_EQ_STR("belay: outside tool calls: 1 change: big.bin not compared\n", g_out);
    step("s1", NULL);
    ASSERT_EQ_STR("", g_out);                                           /* said once: its ctime is as it was again */
}

/* LN-21: a directory or a file belay may not read, as it was, is no change; what is not read is said once (CV-2) */
TEST(what_belay_may_not_read_is_said_once_and_not_at_every_step) {
    if (geteuid() == 0) SKIP("root reads every file");
    fresh();
    unsetenv("CLAUDE_CODE_ENTRYPOINT");
    sh("cd '%s' && mkdir pgdata && echo k > pgdata/f && chmod 0 pgdata && echo s > .env && echo s > s.txt && chmod 0 .env s.txt", g_scope);
    HAS(hook("start", "{" S1 ",\"source\":\"startup\"}"), "{\"systemMessage\":\"belay: recording ");
    ASSERT_EQ_STR("", hook("prompt", "{" S1 ",\"prompt\":\"go\"}"));
    ASSERT_EQ_STR("", hook("pre", "{" S1 ",\"tool_name\":\"Bash\",\"tool_use_id\":\"toolu_1\"}"));
    ASSERT_EQ_STR("", hook("post", "{" S1 ",\"tool_name\":\"Bash\",\"tool_use_id\":\"toolu_1\"}"));
    ASSERT_EQ_STR("{\"systemMessage\":\"belay: not reading: .env (unreadable), pgdata (unreadable), s.txt (unreadable)\\nbelay: nothing changed this turn\"}\n",
                  hook("stop", "{" S1 "}"));
    ASSERT_EQ_STR("{\"systemMessage\":\"belay: nothing changed this turn\"}\n", hook("stop", "{" S1 "}"));       /* nor a red line for .env (CV-3) */
    /* beside a change: that is step 1, and its section counts them */
    ASSERT_EQ_STR("", hook("pre", "{" S1 ",\"tool_name\":\"Bash\",\"tool_use_id\":\"toolu_2\"}"));
    sh("echo a > '%s/a.txt'", g_scope);
    ASSERT_EQ_STR("{\"systemMessage\":\"belay: 1 change: a.txt added\"}\n", hook("post", "{" S1 ",\"tool_name\":\"Bash\",\"tool_use_id\":\"toolu_2\"}"));
    const char *r = receipt();
    HAS(r, "  step 1  ");
    HAS(r, "  A a.txt\n      1 lines\n  3 not read on either side, and nothing compared changed (--all lists them)\n");
    HAS_NOT(r, "pgdata");
    belay("watch", "receipt", "--scope", g_scope, "--all", NULL);
    HAS(g_out, "  ? pgdata   unknown: unreadable");
    /* its bits, or its size: a change, as before */
    ASSERT_EQ_STR("", hook("pre", "{" S1 ",\"tool_name\":\"Bash\",\"tool_use_id\":\"toolu_3\"}"));
    sh("cd '%s' && chmod 100 pgdata && chmod 200 s.txt && echo more >> s.txt && chmod 0 s.txt", g_scope);
    r = hook("post", "{" S1 ",\"tool_name\":\"Bash\",\"tool_use_id\":\"toolu_3\"}");
    HAS(r, "belay: 2 changes: ");
    HAS(r, "pgdata ");
    HAS(r, "s.txt modified");
    sh("chmod 700 '%s/pgdata'", g_scope);
}

/* LN-19: a file a running process holds open for writing, as it was -- the
 * same size, times, inode and sha256 on both sides -- is no change: not at
 * every step, not in a turn's totals; its section counts it on a line of its
 * own. A change of its size or times is a change, as before. (A proxy's log
 * kept open all day, 2026-11-30.) Linux: the probe is a lease. */
TEST(a_file_held_open_by_a_writer_and_as_it_was_is_no_change) {
#ifndef __linux__
    SKIP("no lease facility here");
#else
    fresh();
    unsetenv("CLAUDE_CODE_ENTRYPOINT");
    sh("printf 'one\\n' > '%s/held.log'", g_scope);
    const char *pid = out_of("sh -c 'exec 3>>\"$1\"; exec sleep 120' sh '%s/held.log' >/dev/null 2>&1 & echo $!", g_scope);
    char writer[32];
    snprintf(writer, sizeof writer, "%.20s", pid);
    writer[strcspn(writer, "\n")] = '\0';
    usleep(200000);                     /* the writer has the file open */
    HAS(hook("start", "{" S1 ",\"source\":\"startup\"}"), "belay: recording ");
    ASSERT_EQ_STR("", hook("prompt", "{" S1 ",\"prompt\":\"go\"}"));
    ASSERT_EQ_STR("", hook("pre", "{" S1 ",\"tool_name\":\"Bash\",\"tool_use_id\":\"toolu_1\"}"));
    ASSERT_EQ_STR("", hook("post", "{" S1 ",\"tool_name\":\"Bash\",\"tool_use_id\":\"toolu_1\"}"));
    ASSERT_EQ_STR("{\"systemMessage\":\"belay: nothing changed this turn\"}\n", hook("stop", "{" S1 "}"));
    /* beside a change: not counted, and the section counts it on a line of its own */
    ASSERT_EQ_STR("", hook("pre", "{" S1 ",\"tool_name\":\"Bash\",\"tool_use_id\":\"toolu_2\"}"));
    sh("echo a > '%s/a.txt'", g_scope);
    ASSERT_EQ_STR("{\"systemMessage\":\"belay: 1 change: a.txt added\"}\n",
                  hook("post", "{" S1 ",\"tool_name\":\"Bash\",\"tool_use_id\":\"toolu_2\"}"));
    const char *r = receipt();
    HAS(r, "  A a.txt\n      1 lines\n  1 held open by a writer, and nothing compared changed (--all lists them)\n");
    HAS_NOT(r, "held.log");
    belay("watch", "receipt", "--scope", g_scope, "--all", NULL);
    HAS(g_out, "held.log");                                             /* --all lists it */
    HAS_NOT(g_out, "held open by a writer");
    /* written to: a change, as before */
    sh("printf 'two\\n' >> '%s/held.log'", g_scope);
    ASSERT_EQ_STR("{\"systemMessage\":\"belay: outside tool calls: 1 change: held.log not compared\"}\n",
                  hook("pre", "{" S1 ",\"tool_name\":\"Bash\",\"tool_use_id\":\"toolu_3\"}"));
    sh("kill %s 2>/dev/null", writer);
#endif
}

/* TM-5: a call that will fire nothing more closes when what ended it is
 * known, not when the session ends: a subagent's at the TaskStop that
 * stopped it, or at the first Stop that does not list it as running; the
 * main thread's interrupted calls at the next prompt of another turn; every
 * call at a resume. A step with no call left open is outside tool calls
 * (LN-2). Payloads as Claude Code 2.1.322 sends them (probed 2026-11-30). */
#define P(id) ",\"prompt_id\":\"" id "\""
/* A new file zN.txt, then the event; its reply, and in g_z the reply wanted inside a call or outside */
static int g_zn;
static char g_z_in[128], g_z_out[128];
static const char *change_then(const char *event, const char *fmt) {
    g_zn++;
    sh("echo z > '%s/z%d.txt'", g_scope, g_zn);
    snprintf(g_z_in, sizeof g_z_in, "{\"systemMessage\":\"belay: 1 change: z%d.txt added\"}\n", g_zn);
    snprintf(g_z_out, sizeof g_z_out, "{\"systemMessage\":\"belay: outside tool calls: 1 change: z%d.txt added\"}\n", g_zn);
    return hook(event, fmt);
}
#define OUTSIDE_Z(r) do { const char *r_ = (r); ASSERT_EQ_STR(g_z_out, r_); } while (0)
#define INSIDE_Z(r) do { const char *r_ = (r); ASSERT_EQ_STR(g_z_in, r_); } while (0)
TEST(the_calls_of_a_stopped_agent_close_when_it_stops) {
    fresh();
    unsetenv("CLAUDE_CODE_ENTRYPOINT");
    hook("start", "{" S1 ",\"source\":\"startup\"}");
    hook("prompt", "{" S1 P("p1") ",\"prompt\":\"go\"}");
    /* a background subagent's call, then TaskStop of that agent */
    hook("pre", "{" S1 P("p1") ",\"agent_id\":\"agent-1\",\"tool_name\":\"Bash\",\"tool_use_id\":\"toolu_s1\"}");
    hook("pre", "{" S1 P("p1") ",\"tool_name\":\"TaskStop\",\"tool_use_id\":\"toolu_t\",\"tool_input\":{\"task_id\":\"agent-1\"}}");
    hook("post", "{" S1 P("p1") ",\"tool_name\":\"TaskStop\",\"tool_use_id\":\"toolu_t\",\"tool_input\":{\"task_id\":\"agent-1\"}}");
    OUTSIDE_Z(change_then("pre", "{" S1 P("p1") ",\"tool_name\":\"Bash\",\"tool_use_id\":\"toolu_m\"}"));
    hook("post", "{" S1 P("p1") ",\"tool_name\":\"Bash\",\"tool_use_id\":\"toolu_m\"}");
    /* a Stop: a subagent it lists as running keeps its call; one it does not is gone */
    hook("pre", "{" S1 P("p1") ",\"agent_id\":\"agent-2\",\"tool_name\":\"Bash\",\"tool_use_id\":\"toolu_s2\"}");
    hook("pre", "{" S1 P("p1") ",\"agent_id\":\"agent-3\",\"tool_name\":\"Bash\",\"tool_use_id\":\"toolu_s3\"}");
    hook("stop", "{" S1 P("p1") ",\"background_tasks\":[{\"id\":\"agent-3\",\"type\":\"subagent\",\"status\":\"running\"}]}");
    INSIDE_Z(change_then("post", "{" S1 P("p1") ",\"agent_id\":\"agent-3\",\"tool_name\":\"Bash\",\"tool_use_id\":\"toolu_s3\"}"));
    OUTSIDE_Z(change_then("prompt", "{" S1 P("p2") ",\"prompt\":\"next\"}"));
    /* while a workflow runs, whose agents a Stop does not list, none is taken for gone */
    hook("pre", "{" S1 P("p2") ",\"agent_id\":\"agent-4\",\"tool_name\":\"Bash\",\"tool_use_id\":\"toolu_s4\"}");
    hook("stop", "{" S1 P("p2") ",\"background_tasks\":[{\"id\":\"w1\",\"type\":\"local_workflow\",\"status\":\"running\"}]}");
    INSIDE_Z(change_then("post", "{" S1 P("p2") ",\"agent_id\":\"agent-4\",\"tool_name\":\"Bash\",\"tool_use_id\":\"toolu_s4\"}"));
    /* a Stop without the field closes no subagent's call, as before */
    hook("pre", "{" S1 P("p2") ",\"agent_id\":\"agent-5\",\"tool_name\":\"Bash\",\"tool_use_id\":\"toolu_s5\"}");
    hook("stop", "{" S1 P("p2") "}");
    INSIDE_Z(change_then("post", "{" S1 P("p2") ",\"agent_id\":\"agent-5\",\"tool_name\":\"Bash\",\"tool_use_id\":\"toolu_s5\"}"));
    /* a message typed while a call runs keeps the turn's id: the call stays */
    hook("prompt", "{" S1 P("p3") ",\"prompt\":\"run it\"}");
    hook("pre", "{" S1 P("p3") ",\"tool_name\":\"Bash\",\"tool_use_id\":\"toolu_i\"}");
    hook("prompt", "{" S1 P("p3") ",\"prompt\":\"also this\"}");
    INSIDE_Z(change_then("prompt", "{" S1 P("p3") ",\"prompt\":\"and this\"}"));
    /* interrupted: no post, no Stop; the next prompt, of another turn, closes it */
    OUTSIDE_Z(change_then("prompt", "{" S1 P("p4") ",\"prompt\":\"what happened\"}"));
    /* a notification is no new turn of the user's: it closes nothing */
    hook("pre", "{" S1 P("p4") ",\"tool_name\":\"Bash\",\"tool_use_id\":\"toolu_j\"}");
    INSIDE_Z(change_then("prompt", "{" S1 P("p5") ",\"prompt\":\"<task-notification>done</task-notification>\"}"));
    /* a resume: the process is new, and every call of the session is closed */
    hook("pre", "{" S1 P("p5") ",\"agent_id\":\"agent-6\",\"tool_name\":\"Bash\",\"tool_use_id\":\"toolu_s6\"}");
    HAS_NOT(change_then("start", "{" S1 ",\"source\":\"resume\"}"), "belay: 1 change: z");
    OUTSIDE_Z(change_then("prompt", "{" S1 P("p6") ",\"prompt\":\"back\"}"));
    /* another session's calls are none of these events' */
    hook("pre", "{\"session_id\":\"sess-2\",\"cwd\":\"/nowhere\"" P("q1") ",\"agent_id\":\"agent-7\",\"tool_name\":\"Bash\",\"tool_use_id\":\"toolu_o\"}");
    hook("stop", "{" S1 P("p6") ",\"background_tasks\":[]}");
    INSIDE_Z(change_then("prompt", "{" S1 P("p7") ",\"prompt\":\"again\"}"));
}

/* SM-10: "changed this turn" counts the turn's own calls -- the main
 * thread's in the turn, and those of the subagents it started -- and says
 * how many more changed during it, not by them. A step a call of the turn
 * shares with another's is the turn's. */
TEST(a_turns_total_counts_its_own_calls_and_says_the_rest_apart) {
    fresh();
    unsetenv("CLAUDE_CODE_ENTRYPOINT");
    hook("start", "{" S1 ",\"source\":\"startup\"}");
    hook("prompt", "{" S1 P("p1") ",\"prompt\":\"go\"}");
    hook("pre", "{" S1 P("p1") ",\"tool_name\":\"Bash\",\"tool_use_id\":\"toolu_1\"}");
    sh("echo 1 > '%s/own1.txt'", g_scope);
    hook("post", "{" S1 P("p1") ",\"tool_name\":\"Bash\",\"tool_use_id\":\"toolu_1\"}");
    /* a subagent an earlier turn started: not this turn's */
    hook("pre", "{" S1 P("p0") ",\"agent_id\":\"ag-old\",\"tool_name\":\"Bash\",\"tool_use_id\":\"toolu_b\"}");
    sh("echo b > '%s/b1.txt' && echo b > '%s/b2.txt'", g_scope, g_scope);
    hook("post", "{" S1 P("p0") ",\"agent_id\":\"ag-old\",\"tool_name\":\"Bash\",\"tool_use_id\":\"toolu_b\"}");
    /* outside tool calls (a background job): not its own either */
    sh("echo o > '%s/o1.txt' && echo o > '%s/o2.txt' && echo o > '%s/o3.txt'", g_scope, g_scope, g_scope);
    hook("pre", "{" S1 P("p1") ",\"tool_name\":\"Bash\",\"tool_use_id\":\"toolu_2\"}");
    hook("post", "{" S1 P("p1") ",\"tool_name\":\"Bash\",\"tool_use_id\":\"toolu_2\"}");
    /* a subagent this turn started: its own */
    hook("pre", "{" S1 P("p1") ",\"agent_id\":\"ag-new\",\"tool_name\":\"Bash\",\"tool_use_id\":\"toolu_c\"}");
    sh("echo c > '%s/c.txt'", g_scope);
    hook("post", "{" S1 P("p1") ",\"agent_id\":\"ag-new\",\"tool_name\":\"Bash\",\"tool_use_id\":\"toolu_c\"}");
    /* a step shared by a call of the turn and another's: the turn's */
    hook("pre", "{" S1 P("p1") ",\"tool_name\":\"Bash\",\"tool_use_id\":\"toolu_d\"}");
    hook("pre", "{" S1 P("p0") ",\"agent_id\":\"ag-old\",\"tool_name\":\"Bash\",\"tool_use_id\":\"toolu_e\"}");
    sh("echo g > '%s/g.txt'", g_scope);
    hook("post", "{" S1 P("p1") ",\"tool_name\":\"Bash\",\"tool_use_id\":\"toolu_d\"}");
    hook("post", "{" S1 P("p0") ",\"agent_id\":\"ag-old\",\"tool_name\":\"Bash\",\"tool_use_id\":\"toolu_e\"}");
    /* another session's step: not its own */
    hook("pre", "{\"session_id\":\"sess-2\",\"cwd\":\"/nowhere\"" P("q1") ",\"tool_name\":\"Bash\",\"tool_use_id\":\"toolu_x\"}");
    sh("echo x > '%s/x.txt'", g_scope);
    hook("post", "{\"session_id\":\"sess-2\",\"cwd\":\"/nowhere\"" P("q1") ",\"tool_name\":\"Bash\",\"tool_use_id\":\"toolu_x\"}");
    /* a background task's notification begins a turn of its own id: the span's too */
    hook("prompt", "{" S1 P("p1b") ",\"prompt\":\"<task-notification>done</task-notification>\"}");
    hook("pre", "{" S1 P("p1b") ",\"tool_name\":\"Bash\",\"tool_use_id\":\"toolu_n\"}");
    sh("echo n > '%s/n.txt'", g_scope);
    hook("post", "{" S1 P("p1b") ",\"tool_name\":\"Bash\",\"tool_use_id\":\"toolu_n\"}");
    ASSERT_EQ_STR("{\"systemMessage\":\"belay: 4 changed this turn in 4 tool calls, and 6 not by its tool calls"
                  " (with another session's steps) \xc2\xb7 full receipt: /belay:receipt\"}\n",
                  hook("stop", "{" S1 P("p1b") ",\"background_tasks\":[{\"id\":\"ag-old\",\"type\":\"subagent\",\"status\":\"running\"}]}"));
    /* nothing of its own: said so, with what changed during it */
    hook("prompt", "{" S1 P("p2") ",\"prompt\":\"wait\"}");
    hook("pre", "{" S1 P("p0") ",\"agent_id\":\"ag-old\",\"tool_name\":\"Bash\",\"tool_use_id\":\"toolu_f\"}");
    sh("echo h > '%s/h.txt'", g_scope);
    hook("post", "{" S1 P("p0") ",\"agent_id\":\"ag-old\",\"tool_name\":\"Bash\",\"tool_use_id\":\"toolu_f\"}");
    ASSERT_EQ_STR("{\"systemMessage\":\"belay: 1 changed during this turn, none by its tool calls \xc2\xb7 full receipt: /belay:receipt\"}\n",
                  hook("stop", "{" S1 P("p2") ",\"background_tasks\":[]}"));
    /* no turn ids (an older Claude Code): every step counted, as before */
    hook("prompt", "{" S1 ",\"prompt\":\"old\"}");
    sh("echo i > '%s/i.txt'", g_scope);
    hook("pre", "{" S1 ",\"tool_name\":\"Bash\",\"tool_use_id\":\"toolu_g\"}");
    hook("post", "{" S1 ",\"tool_name\":\"Bash\",\"tool_use_id\":\"toolu_g\"}");
    ASSERT_EQ_STR("{\"systemMessage\":\"belay: 1 changed this turn outside tool calls \xc2\xb7 full receipt: /belay:receipt\"}\n",
                  hook("stop", "{" S1 "}"));
}
#undef P
#undef OUTSIDE_Z
#undef INSIDE_Z

TEST(what_is_not_read_is_said_once_a_session_at_a_stop) {
    fresh();
    unsetenv("CLAUDE_CODE_ENTRYPOINT");
    sh("mkdir '%s/big' && echo b > '%s/big/b'", g_scope, g_scope);
    belay("exclude", "--scope", g_scope, "--add", "big", NULL);
    hook("start", "{" S1 ",\"source\":\"startup\"}");
    ASSERT_EQ_STR("{\"systemMessage\":\"belay: not reading: big (excluded)\\nbelay: nothing changed this turn\"}\n", hook("stop", "{" S1 "}"));
    ASSERT_EQ_STR("{\"systemMessage\":\"belay: nothing changed this turn\"}\n", hook("stop", "{" S1 "}"));
    /* another session is told too */
    HAS(hook("stop", "{\"session_id\":\"sess-2\",\"cwd\":\"/nowhere\"}"), "belay: not reading: big (excluded)");
}

TEST(the_hook_always_exits_0_and_never_stays_silent_about_a_failure) {
    fresh();
    unsetenv("CLAUDE_CODE_ENTRYPOINT");
    ASSERT_EQ_STR("{\"systemMessage\":\"belay: " RED " could not record: the hook's input could not be read\"}\n", hook("pre", "not json"));
    ASSERT_EQ_STR("{\"systemMessage\":\"belay: " RED " could not record: the hook's input could not be read\"}\n", hook("pre", "{\"a\":"));
    ASSERT_EQ_STR("{\"systemMessage\":\"belay: " RED " could not record: the hook's input names no session or directory\"}\n", hook("pre", "{}"));
    ASSERT_EQ_STR("{\"systemMessage\":\"belay: " RED " could not record: the hook's input names no session or directory\"}\n",
                  hook("pre", "{\"session_id\":\"has space\"}"));
    ASSERT_EQ_STR("", hook("no-such-event", "{" S1 "}"));
    /* whatever the arguments, and whatever fails */
    ASSERT_EQ_INT(0, belay("hook", NULL));
    ASSERT_EQ_INT(0, belay("hook", "claude-code", NULL));
    ASSERT_EQ_INT(0, belay("hook", "some-other-agent", "start", NULL));
    ASSERT_EQ_INT(0, belay("hook", "claude-code", "bogus", "--scope", NULL));
    /* too wide is said at a session's start, and at each Stop after it (TL-14, TL-14b) */
    char *old = getenv("HOME") != NULL ? strdup(getenv("HOME")) : NULL;
    setenv("HOME", g_scope, 1);
    /* the home directory said as such, with what to do (TL-14b) */
    ASSERT_EQ_STR("{\"systemMessage\":\"belay: " RED " not watching ~ (your home directory): too wide. Start Claude Code in a project directory to record it.\"}\n",
                  hook("start", "{" S1 ",\"source\":\"startup\"}"));
    HAS(hook("start", "{" S1 ",\"source\":\"resume\"}"), ": too wide. Start Claude Code in a project directory");
    ASSERT_EQ_STR("", hook("pre", "{" S1 ",\"tool_use_id\":\"t\"}"));
    ASSERT_EQ_STR("{\"systemMessage\":\"belay: not recording: ~ is too wide\"}\n", hook("stop", "{" S1 "}"));
    ASSERT_EQ_STR("{\"systemMessage\":\"belay: not recording: ~ is too wide\"}\n", hook("stop", "{" S1 "}"));
    char inside[500];                                                   /* $HOME inside it: the path */
    snprintf(inside, sizeof inside, "%s/src", g_scope);
    setenv("HOME", inside, 1);
    char want[700];
    snprintf(want, sizeof want, "{\"systemMessage\":\"belay: not recording: %s is too wide\"}\n", g_scope);
    ASSERT_EQ_STR(want, hook("stop", "{" S1 "}"));
    if (old != NULL) setenv("HOME", old, 1); else unsetenv("HOME");
    free(old);
    /* a session that is not starting begins with the flagged first-step line */
    HAS(hook("start", "{" S1 ",\"source\":\"resume\"}"), "belay: " RED " recording starts here: nothing before ");
}

TEST(the_receipt_command_is_answered_by_the_hook_and_no_other_command_is) {
    fresh();
    unsetenv("CLAUDE_CODE_ENTRYPOINT");
    ASSERT_EQ_STR("{\"decision\":\"block\",\"reason\":\"belay has no receipt for this directory yet: nothing has changed in it.\","
                  "\"hookSpecificOutput\":{\"hookEventName\":\"UserPromptExpansion\",\"suppressOriginalPrompt\":true}}\n",
                  hook("receipt", "{" S1 ",\"command_name\":\"belay:receipt\"}"));
    /* a directory too wide is not watched: said so, not that nothing changed (TL-14a) */
    char *old = getenv("HOME") != NULL ? strdup(getenv("HOME")) : NULL;
    setenv("HOME", g_scope, 1);
    const char *wide = hook("receipt", "{" S1 ",\"command_name\":\"belay:receipt\"}");
    HAS(wide, "{\"decision\":\"block\",\"reason\":\"belay: " RED " not watching ~ (your home directory): too wide. Start Claude Code in a project directory to record it.\",");
    if (old != NULL) setenv("HOME", old, 1); else unsetenv("HOME");
    free(old);
    hook("start", "{" S1 ",\"source\":\"startup\"}");
    sh("echo r > '%s/r.txt'", g_scope);
    hook("stop", "{" S1 "}");
    const char *r = hook("receipt", "{" S1 ",\"command_name\":\"belay:receipt\"}");
    HAS(r, "{\"decision\":\"block\",\"reason\":\"belay receipt  ");
    HAS(r, "A r.txt");
    HAS(r, "\"suppressOriginalPrompt\":true}}\n");
    ASSERT_EQ_STR("", hook("receipt", "{" S1 ",\"command_name\":\"other:command\"}"));
    ASSERT_EQ_STR("", hook("receipt", "{" S1 "}"));
}

TEST(the_hook_prunes_once_a_day_and_only_the_watchs_own) {
    fresh();
    hook_claude_prunes = true;
    unsetenv("CLAUDE_CODE_ENTRYPOINT");
    belay("mark", "--scope", g_scope, NULL);                            /* the user's own, before the plugin */
    belay("mark", "--scope", g_scope, NULL);
    hook("start", "{" S1 ",\"source\":\"startup\"}");
    hook("stop", "{" S1 "}");
    for (int i = 0; i < 50 && strstr(out_of("ls '%s'/scopes/*/watch", g_state), "pruned") == NULL; i++) usleep(100 * 1000);
    HAS(out_of("ls '%s'/scopes/*/watch", g_state), "pruned\n");
    usleep(500 * 1000);                                                 /* the detached prune */
    belay("log", "--scope", g_scope, NULL);
    HAS(g_out, "mark 1 ");                                              /* WR-11: installing it removed nothing of the user's */
    HAS(g_out, "mark 2 ");
    ASSERT_EQ_STR("", out_of("cat '%s'/scopes/*/watch/prune.log 2>/dev/null", g_state));
    /* not again the same day */
    const char *stamp = strdup(out_of("perl -e 'print((stat($ARGV[0]))[9])' '%s'/scopes/*/watch/pruned", g_state));
    sleep(1);
    hook("stop", "{" S1 "}");
    ASSERT_EQ_STR(stamp, out_of("perl -e 'print((stat($ARGV[0]))[9])' '%s'/scopes/*/watch/pruned", g_state));
    free((char *)stamp);
    /* WR-12: a failed prune is a line at the next Stop, once */
    sh("echo 'belay: it broke' > \"$(ls -d '%s'/scopes/*/watch)/prune.log\"", g_state);
    HAS(hook("stop", "{" S1 "}"), "belay: " RED " the last prune failed: belay: it broke");
    HAS_NOT(hook("stop", "{" S1 "}"), "the last prune failed");
    hook_claude_prunes = false;
    sleep(1);                                                           /* none is left running into the next test */
}

int main(int argc, char **argv) {
    setenv("BELAY_LINES", "all", 1);         /* every line, as watch-v1 has them; test_show.c has what is shown unasked */
    if (argc > 1 && strcmp(argv[1], "hook") == 0) return cli_main(argc, argv, stdout, stderr);      /* a call's recorder: its env file names this binary */
    snprintf(g_dir, sizeof g_dir, "/tmp/belay_watch_%d", (int)getpid());
    mkdir(g_dir, 0700);
    char real[PATH_MAX];
    if (realpath(g_dir, real) != NULL) snprintf(g_dir, sizeof g_dir, "%.200s", real);
    snprintf(g_scope, sizeof g_scope, "%s/proj", g_dir);
    snprintf(g_state, sizeof g_state, "%s/state", g_dir);
    setenv("BELAY_STATE_DIR", g_state, 1);
    /* a home of its own: a test's read of the person's ~/.ssh is one to every watcher on the machine */
    char home[500];
    snprintf(home, sizeof home, "%s/home", g_dir);
    mkdir(home, 0700);
    setenv("HOME", home, 1);
    unsetenv("CLAUDE_PROJECT_DIR");
    RUN(a_first_step_says_so_unless_the_session_is_starting);
    RUN(a_steps_changes_belong_to_the_calls_open_during_it);
    RUN(a_summary_sums_the_steps_since_the_marker);
    RUN(a_flag_leads_the_line_and_a_note_brings_no_red_circle);
    RUN(the_dont_touch_list_is_the_checkpoints_and_a_change_to_it_is_flagged);
    RUN(an_invalid_list_on_a_first_step_leaves_none_in_force);
    RUN(every_step_writes_a_line_and_a_torn_tail_is_cut);
    RUN(a_record_that_cannot_be_read_is_said_not_passed_over);
    RUN(a_worker_that_dies_at_any_stage_loses_nothing_and_repeats_nothing);
    RUN(a_step_past_its_deadline_is_killed_said_and_backed_off_after_three);
    RUN(steps_side_by_side_are_one_kill);
    RUN(calls_that_overlap_are_held_back_too);
    RUN(a_session_that_starts_is_not_held_back);
    RUN(a_sessions_end_cut_short_has_closed_its_calls);
    RUN(a_step_that_finishes_ends_the_run_of_kills);
    RUN(a_worker_killed_while_it_waits_for_the_answer_has_recorded_nothing);
    RUN(a_lock_that_is_not_free_by_the_deadline_is_a_line);
    RUN(no_word_after_go_is_said_and_the_step_is_not_killed);
    RUN(steps_at_the_same_time_count_each_change_once);
    RUN(a_change_made_while_steps_run_is_in_the_record_and_added_at_most_once);
    RUN(a_failure_after_a_step_is_recorded_neither_loses_it_nor_records_it_twice);
    RUN(a_step_line_whose_sync_fails_is_taken_back_not_left_to_be_recorded_twice);
    RUN(a_turn_longer_than_a_day_keeps_its_marker_and_its_open_call);
    RUN(a_session_that_fired_without_writing_a_line_keeps_its_marker);
    RUN(a_step_whose_line_fails_is_said_lost_and_the_state_is_as_it_was);
    RUN(the_receipt_is_every_step_newest_first);
    RUN(a_git_pull_leads_the_line_and_the_receipt_folds_git);
    RUN(a_flagged_change_under_git_is_listed_in_the_receipt);
    RUN(a_file_put_back_says_so_in_its_line_the_receipt_and_the_summary);
    RUN(a_put_back_after_a_change_of_the_same_size_names_its_step);
    RUN(files_put_back_in_one_step_each_name_their_own_step);
    RUN(a_step_putting_back_more_than_its_line_holds_is_recorded_and_counts_the_rest);
    RUN(a_test_file_emptied_or_removed_is_named_in_red);
    RUN(a_file_touched_within_a_step_says_so_in_its_line_the_receipt_and_the_summary);
    RUN(a_touch_is_proved_by_the_ctime_or_the_inode_and_nothing_else_differing);
    RUN(a_step_touching_more_than_its_line_keeps_counts_the_rest_when_rendered_again);
    RUN(a_flagged_change_under_git_not_utf8_is_listed_in_the_receipt);
    RUN(receipt_all_lists_every_change_under_git);
    RUN(a_directorys_text_says_nothing_of_runtime);
    RUN(patterns_shows_the_lists_in_force_and_what_each_matches);
    RUN(a_change_of_what_is_read_is_flagged_and_what_is_not_read_is_said_once);
    RUN(a_large_addition_under_one_directory_says_so_and_names_the_exclude);
    RUN(a_large_addition_is_said_only_at_the_limit_outside_git_and_quoted);
    RUN(too_wide_a_directory_is_refused);
    RUN(usage_errors_exit_2_and_say_why);
    RUN(a_checkpoint_of_a_watch_step_is_the_watchs);
    RUN(a_credentials_file_is_hashed_and_its_content_never_kept);
    RUN(prune_takes_a_days_files_with_its_checkpoints_and_never_the_newest_days);
    RUN(prune_never_removes_the_checkpoint_the_next_step_reads);
    RUN(prune_watch_only_removes_nothing_the_watch_did_not_write);
    RUN(prune_takes_a_count_of_killed_steps_that_is_a_day_old);
    RUN(a_record_prune_cannot_read_is_left_whole_and_said);
    RUN(prune_killed_between_a_days_two_files_leaves_valid_state_and_finishes_when_run_again);
    RUN(a_list_file_no_remaining_line_names_is_removed_and_the_one_in_force_never);
    RUN(a_start_that_could_not_record_does_not_say_it_records);
    RUN(the_claude_code_hook_maps_its_events_to_steps_calls_and_a_summary);
    RUN(a_call_of_a_tool_that_cannot_write_is_not_recorded);
    RUN(a_command_that_reads_a_credentials_file_is_said_once_and_kept_in_the_receipt);
    RUN(belays_own_reads_of_a_credentials_file_are_not_the_agents);
    RUN(belays_look_for_a_secret_is_no_read_of_a_call_open_meanwhile);
    RUN(a_capture_made_during_a_call_is_no_read_of_it);
    RUN(each_of_belays_readings_is_left_out_until_it_ends);
    RUN(the_agents_own_read_of_a_credentials_file_is_said_and_is_no_step);
    RUN(marks_that_do_not_answer_are_said_and_an_interrupted_calls_go_with_the_turn);
    RUN(a_commands_connections_are_said_and_one_by_a_program_that_holds_a_secret_is_red);
    RUN(a_command_under_the_recorder_does_what_it_does_without_it);
    RUN(a_call_without_its_recorder_is_said);
    RUN(a_session_that_starts_again_or_beside_another_keeps_its_own_recorder);
    RUN(a_secret_is_found_wherever_the_program_has_it);
    RUN(the_recorder_is_not_in_the_commands_way);
    RUN(a_webfetch_is_a_connection_and_one_with_a_secret_in_its_url_is_red);
    RUN(a_file_past_the_hash_limit_is_said_once_and_not_at_every_step);
    RUN(a_file_past_the_hash_limit_rewritten_with_its_mtime_put_back_is_said);
    RUN(what_belay_may_not_read_is_said_once_and_not_at_every_step);
    RUN(a_file_held_open_by_a_writer_and_as_it_was_is_no_change);
    RUN(the_calls_of_a_stopped_agent_close_when_it_stops);
    RUN(a_turns_total_counts_its_own_calls_and_says_the_rest_apart);
    RUN(what_is_not_read_is_said_once_a_session_at_a_stop);
    RUN(the_hook_always_exits_0_and_never_stays_silent_about_a_failure);
    RUN(the_receipt_command_is_answered_by_the_hook_and_no_other_command_is);
    RUN(the_hook_prunes_once_a_day_and_only_the_watchs_own);
    sh("chmod -R u+rwx '%s' 2>/dev/null; rm -rf '%s'", g_dir, g_dir);
    return belay_test_report();
}
