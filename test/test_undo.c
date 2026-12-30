/*
 *  `belay undo` and /belay:undo (test/expect/undo.md), through cli_main and
 *  the hook, on a directory made for each test: what is put back, what is
 *  left and why, and that nothing is lost whatever comes in between. The
 *  random trees are test/undo_prop.py's.
 */
#define _GNU_SOURCE
#include "belay_test.h"
#include "copies.h"
#include "belay/hash.h"
#include "capture/capture.h"
#include "capture/gitobj.h"
#include "cli/cli.h"
#include "cli/cli_internal.h"
#include "cli/state.h"
#include "cli/chunk_file.h"
#include "util/derived.h"
#include "watch/gitindex.h"
#include "watch/run.h"
#include "watch/undo_apply.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <limits.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/xattr.h>
#endif

static char g_dir[256], g_scope[400], g_state[400];

/* belay's, in this binary: what was synced is noted, and no test waits for a disk */
static ino_t g_synced[4096];
static size_t g_n_synced;
int fsync(int fd) {
    struct stat s;
    if (fstat(fd, &s) == 0 && g_n_synced < sizeof g_synced / sizeof g_synced[0]) g_synced[g_n_synced++] = s.st_ino;
    return 0;
}

static char *g_out, *g_err;

static int belay_v(int argc, char **argv) {
    char *said = NULL, *said_err = NULL;    /* one may run inside another, from a hook of its */
    size_t on, en;
    FILE *out = open_memstream(&said, &on), *err = open_memstream(&said_err, &en);
    const int rc = cli_main(argc, argv, out, err);
    fclose(out);
    fclose(err);
    free(g_out);
    free(g_err);
    g_out = said;
    g_err = said_err;
    return rc;
}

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

#define UNDO(...) belay("undo", "--scope", g_scope, __VA_ARGS__, NULL)
static int undo(void) { return belay("undo", "--scope", g_scope, NULL); }

static void sh(const char *fmt, ...) {          /* in the project */
    char cmd[4096], full[4600];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(cmd, sizeof cmd, fmt, ap);
    va_end(ap);
    snprintf(full, sizeof full, "cd '%s' && { %s\n}", g_scope, cmd);
    if (system(full) != 0) { /* the assertions say */ }
}

/* What a shell command in the project prints; the last four are kept. */
static const char *out_of(const char *fmt, ...) {
    static char *last[4];
    static int at;
    char cmd[4096], full[4600];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(cmd, sizeof cmd, fmt, ap);
    va_end(ap);
    snprintf(full, sizeof full, "cd '%s' && { %s\n} 2>&1", g_scope, cmd);
    at = (at + 1) % 4;
    free(last[at]);
    char *const buf = last[at] = calloc(1, 1 << 20);
    FILE *p = popen(full, "r");
    if (p != NULL && buf != NULL) buf[fread(buf, 1, (1 << 20) - 1, p)] = '\0';
    if (p != NULL) pclose(p);
    return buf != NULL ? buf : "";
}

#define HAS(hay, needle) \
    do { const char *h_ = (hay); if (h_ == NULL || strstr(h_, (needle)) == NULL) BELAY_FAIL("wanted \"%s\" in:\n%s", (needle), h_ ? h_ : "(null)"); } while (0)
#define HAS_NOT(hay, needle) \
    do { const char *h_ = (hay); if (h_ != NULL && strstr(h_, (needle)) != NULL) BELAY_FAIL("did not want \"%s\" in:\n%s", (needle), h_); } while (0)
#define SAME(want, got) \
    do { const char *w_ = (want), *g_ = (got); if (strcmp(w_, g_) != 0) BELAY_FAIL("wanted:\n%s\ngot:\n%s", w_, g_); } while (0)

/* The whole tree but .git's objects: names, types, modes, targets, contents. */
static char *tree(void) {
    return strdup(out_of("find . -path ./.git/objects -prune -o -print | LC_ALL=C sort | while IFS= read -r f; do "
                         "if [ -L \"$f\" ]; then echo \"$f -> $(readlink \"$f\")\"; "
                         "elif [ -f \"$f\" ]; then echo \"$f $(ls -ld \"$f\" | cut -c1-10) $(cksum < \"$f\")\"; "
                         "else echo \"$f $(ls -ld \"$f\" | cut -c1-10)\"; fi; done"));
}
#define IS_NOW(was) do { char *t_ = tree(); SAME(was, t_); free(t_); } while (0)

static void step(const char *how, const char *call) {
    const int rc = how != NULL ? belay("watch", "step", "--scope", g_scope, "--session", "s", how, call, NULL)
                               : belay("watch", "step", "--scope", g_scope, "--session", "s", "--first-ok", NULL);
    ASSERT_EQ_INT(0, rc);
}

/* A directory with files of its own and a record. */
static void started(const char *more) {
    char cmd[4000];
    snprintf(cmd, sizeof cmd, "chmod -R u+rwx '%s' 2>/dev/null; rm -rf '%s' '%s' '%s/out'; mkdir -p '%s' '%s'; chmod 700 '%s'", g_dir, g_scope,
             g_state, g_dir, g_scope, g_state, g_state);
    if (system(cmd) != 0) { /* the assertions say */ }
    uapply_before = NULL;
    state_keep_total = BELAY_KEEP_TOTAL_DEFAULT;
    capture_keeps_credentials = false;
    hook_claude_prunes = false;
    sh("mkdir src; echo one > a; echo two > src/b; printf 'x\\0y' > bin; ln -s a l");
    if (more != NULL) sh("%s", more);
    step(NULL, NULL);
}

static void call(const char *id, const char *cmd) {
    step("--begin", id);
    sh("%s", cmd);
    step("--finish", id);
}

#define GIT "git -c user.name=n -c user.email=n@n -c init.defaultBranch=main -c gc.auto=0 "
static const char *hook(const char *event, const char *fmt, ...);
#define S1 "\"session_id\":\"s\",\"cwd\":\"/nowhere\""
static void turn_call(const char *turn, const char *id, const char *cmd) {
    hook("pre", "{" S1 ",\"prompt_id\":\"%s\",\"tool_name\":\"Bash\",\"tool_use_id\":\"%s\"}", turn, id);
    sh("%s", cmd);
    hook("post", "{" S1 ",\"prompt_id\":\"%s\",\"tool_name\":\"Bash\",\"tool_use_id\":\"%s\",\"hook_event_name\":\"PostToolUse\"}", turn, id);
}

/* UN-14: a preview says what the undo then does, and neither leaves a thing unsaid */
static void as_previewed(const char *want, int rc) {
    ASSERT_EQ_INT(rc, UNDO("--dry-run"));
    HAS(g_out, want);
    const char *rest = strchr(g_out, '\n');
    char *said = strdup(rest != NULL ? rest : "");
    ASSERT_EQ_INT(rc, undo());
    HAS(g_out, want);
    rest = strchr(g_out, '\n');
    if (rest == NULL || strncmp(rest, said, strlen(said)) != 0) BELAY_FAIL("previewed:%s\nand done:%s", said, rest);
    else if (rest[strlen(said)] != '\0') ASSERT_EQ_STR("belay undo --redo takes this back\n", rest + strlen(said));
    free(said);
}

/* ---- what is put back ---- */

/* UN-2, UN-7, UN-9, UN-10 */
TEST(a_calls_changes_are_put_back_whatever_they_were) {
    started("mkdir -p d/e; echo in > d/e/f; chmod 750 d/e; chmod 640 a; mkdir empty; ln -s nowhere dang; echo t > t; mkdir u; echo v > u/v");
    char *before = tree();
    call("c1", "echo more >> a; rm bin; rm -rf d empty; mkdir -p new/deep; echo n > new/deep/n; chmod 755 src/b; ln -sfn src l; rm dang; "
               "rm t; mkdir -p t/sub; echo in > t/sub/in; rm -r u; echo file > u");
    ASSERT_EQ_INT(0, undo());
    char *after = tree();
    SAME(before, after);
    HAS(g_out, "belay undid the call of ");
    HAS(g_out, "  a  changed back\n");
    HAS(g_out, "  bin  restored\n");
    HAS(g_out, "  new/deep/n  removed\n");
    HAS(g_out, "belay undo --redo takes this back\n");
    HAS_NOT(g_out, "left as they are");
    /* and the other way: a file that becomes a directory again, with what is in it */
    ASSERT_EQ_INT(0, UNDO("--redo"));
    SAME("in\nfile\nn\n", out_of("cat t/sub/in u new/deep/n; ls -d d empty dang bin 2>/dev/null"));
    ASSERT_EQ_INT(0, undo());
    char *third = tree();
    SAME(before, third);
    free(before);
    free(after);
    free(third);
}

/* UN-2, UN-4 */
TEST(again_is_the_one_before_and_redo_goes_the_other_way) {
    started(NULL);
    char *t0 = tree();
    call("c1", "echo 1 >> a; echo x > n1");
    char *t1 = tree();
    call("c2", "echo 2 >> a; rm n1");
    char *t2 = tree(), *t;
    ASSERT_EQ_INT(0, undo());
    t = tree(); SAME(t1, t); free(t);
    ASSERT_EQ_INT(0, undo());
    t = tree(); SAME(t0, t); free(t);
    ASSERT_EQ_INT(0, undo());
    HAS(g_out, "nothing to undo");
    ASSERT_EQ_INT(0, UNDO("--redo"));
    HAS(g_out, " again: 2 paths put back\n");
    t = tree(); SAME(t1, t); free(t);
    ASSERT_EQ_INT(0, undo());                   /* a turn put back again can be undone again */
    t = tree(); SAME(t0, t); free(t);
    ASSERT_EQ_INT(0, UNDO("--redo"));
    ASSERT_EQ_INT(0, UNDO("--redo"));
    t = tree(); SAME(t2, t); free(t);
    ASSERT_EQ_INT(0, UNDO("--redo"));
    HAS(g_out, "nothing to redo");
    /* one that changed nothing is not in the way */
    call("c3", "mkdir node_modules");
    ASSERT_EQ_INT(1, undo());
    HAS(g_out, "belay undid nothing of ");
    ASSERT_EQ_INT(0, undo());
    call("c4", "mkdir node_modules/x");
    ASSERT_EQ_INT(1, undo());
    HAS(g_out, "belay undid nothing of ");
    ASSERT_EQ_INT(0, UNDO("--redo"));
    HAS(g_out, " again: 2 paths put back\n");
    ASSERT_EQ_INT(0, UNDO("--redo"));
    HAS(g_out, "nothing to redo");
    sh("rm -r node_modules");
    /* each is a call of its own in the record */
    belay("watch", "receipt", "--scope", g_scope, NULL);
    HAS(g_out, "call belay-undo-1\n");
    HAS(g_out, "call belay-undo-2\n");
    free(t0); free(t1); free(t2);
}

/* UN-2 */
TEST(a_step_by_its_number) {
    started(NULL);
    call("c1", "echo 1 > n1");
    call("c2", "echo 2 > n2");
    sh("echo mine > n3");
    ASSERT_EQ_INT(0, UNDO("--step", "1"));
    HAS(g_out, "belay undid step 1: 1 path put back\n");
    SAME("n2\nn3\n", out_of("ls n*"));
    ASSERT_EQ_INT(0, UNDO("--session", "s", "--step", "1"));
    HAS(g_out, "step 1 is undone already");
    ASSERT_EQ_INT(0, UNDO("--step", "1"));      /* the undo's own steps are no session's */
    HAS(g_out, "step 1 is undone already");
    ASSERT_EQ_INT(0, UNDO("--session", "s", "--step", "44"));
    HAS(g_out, "there is no step 44 in this session");
    /* the step the undo takes first has the next number: nobody has seen it, so nobody asked for it */
    sh("echo mine > n4");
    ASSERT_EQ_INT(0, UNDO("--session", "s", "--step", "3"));
    HAS(g_out, "there is no step 3 in this session");
    /* a number two sessions have */
    ASSERT_EQ_INT(0, belay("watch", "step", "--scope", g_scope, "--session", "z", "--begin", "z1", NULL));
    sh("echo z > n5");
    ASSERT_EQ_INT(0, belay("watch", "step", "--scope", g_scope, "--session", "z", "--finish", "z1", NULL));
    ASSERT_EQ_INT(0, UNDO("--step", "1"));
    HAS(g_out, "more than one session has a step 1; name it with --session");
    ASSERT_EQ_INT(0, UNDO("--session", "other"));
    HAS(g_out, "nothing to undo in this session");
    HAS(g_out, "in another session, can be: belay undo --scope .");
    SAME("n2\nn3\nn4\nn5\n", out_of("ls n*"));
}

/* UN-14 */
TEST(a_dry_run_writes_nothing_in_the_project) {
    started(NULL);
    call("c1", "echo 1 >> a; rm src/b; echo n > n");
    char *before = tree();
    ASSERT_EQ_INT(0, UNDO("--dry-run"));
    char *after = tree();
    SAME(before, after);
    HAS(g_out, "belay would undo the call of ");
    HAS(g_out, ": 3 paths put back (a preview: nothing was changed)\n");
    HAS_NOT(g_out, "takes this back");
    ASSERT_EQ_INT(0, undo());                   /* and it is still there to undo */
    HAS(g_out, ": 3 paths put back\n");
    free(before);
    free(after);
}

/* UN-2: what is passed over, and what is not */
TEST(a_turn_that_left_nothing_is_passed_over_and_one_taken_back_is_said) {
    started(NULL);
    call("c1", "echo 1 > n1");
    call("c2", "cat a > a.x; cat a.x > a; rm a.x; touch src/b");
    ASSERT_EQ_INT(0, undo());
    HAS(g_out, "  n1  removed\n");
    call("c3", "echo 3 > n3");
    call("c4", "echo 4 > n4");
    sh("rm n4");
    ASSERT_EQ_INT(0, undo());
    HAS(g_out, "belay undid nothing of the call of ");
    HAS(g_out, "is as it was before it already");
    SAME("n3\n", out_of("ls n*"));
    ASSERT_EQ_INT(0, undo());
    HAS(g_out, "  n3  removed\n");
}

/* ---- what is left ---- */

/* UN-2 */
TEST(what_git_only_asked_or_kept_is_no_turns_change) {
    started(GIT "init -q; " GIT "add -A; " GIT "commit -qm one");
    call("c1", "echo 1 > n1");
    call("c2", "echo x | git hash-object -w --stdin > /dev/null; echo x > .git/FETCH_HEAD");
    sh("touch -t 202001010101 a");
    call("c3", "git status > /dev/null");       /* the index is written again and says the same */
    ASSERT_EQ_INT(0, undo());
    HAS(g_out, "  n1  removed\n");
    /* changed by one call and put back by a later one of the same turn, with someone else's change between */
    turn_call("t1", "c4", "echo 1 >> a");
    sh("echo m > m");
    turn_call("t1", "c5", "echo one > a");
    call("c6", "true");
    ASSERT_EQ_INT(0, undo());
    HAS(g_out, "nothing to undo\n");
}

/* UN-3: a call's step may be taken by another session's event */
TEST(a_calls_change_is_its_sessions_whoever_recorded_it) {
    started(NULL);
    step("--begin", "c1");
    sh("echo 1 > n1");
    ASSERT_EQ_INT(0, belay("watch", "step", "--scope", g_scope, "--session", "z", NULL));
    step("--finish", "c1");
    ASSERT_EQ_INT(0, UNDO("--session", "z"));
    HAS(g_out, "nothing to undo in this session");
    ASSERT_EQ_INT(0, UNDO("--session", "s"));
    HAS(g_out, "  n1  removed\n");
}

/* UN-3, UN-6 */
TEST(nobody_elses_change_is_undone) {
    started("echo c > c; echo d > d");
    call("c1", "echo 1 >> a; echo 1 >> c; echo n > n; rm d");
    sh("echo mine >> a; echo mine > m; echo mine > d");
    ASSERT_EQ_INT(1, undo());
    HAS(g_out, ": 2 paths put back\n");
    HAS(g_out, "left as they are:\n  a: changed since\n  d: changed since\n");
    SAME("one\n1\nmine\nc\nmine\nmine\n", out_of("cat a c d m; ls n 2>/dev/null"));
    HAS_NOT(g_out, "  m");
}

/* UN-2, UN-6: a turn's calls are one unit; a path someone else changed between two of them is left */
TEST(a_turn_is_all_its_calls_and_no_one_elses) {
    started(NULL);
    turn_call("t0", "c0", "echo 0 > n0");
    turn_call("t1", "c1", "echo 1 >> a; echo 1 >> src/b; echo n > n");
    sh("echo mine >> a");
    turn_call("t1", "c2", "echo 2 >> a; echo 2 >> src/b; rm n");
    ASSERT_EQ_INT(1, undo());
    HAS(g_out, "belay undid the turn of ");
    HAS(g_out, ": 1 path put back\n  src/b  changed back\nleft as they are:\n  a: changed since\n");
    SAME("one\n1\nmine\n2\ntwo\nn0\n", out_of("cat a src/b; ls n*"));
}

/* UN-3: whose a change was is not known, so it is left, and `all` takes it */
TEST(a_step_beside_another_sessions_call_is_left) {
    started(NULL);
    step("--begin", "c0");
    sh("echo 0 > both");
    ASSERT_EQ_INT(0, belay("watch", "step", "--scope", g_scope, "--session", "z", "--begin", "z0", NULL));
    sh("echo 1 >> both");                       /* one changed alone first, then beside */
    ASSERT_EQ_INT(0, belay("watch", "step", "--scope", g_scope, "--session", "z", "--finish", "z0", NULL));
    step("--finish", "c0");
    ASSERT_EQ_INT(1, UNDO("--session", "s"));
    HAS(g_out, "left as they are:\n  both: changed while another call ran\n--all takes those back too\n");
    ASSERT_EQ_INT(0, UNDO("--session", "s", "--all"));
    SAME("", out_of("ls both 2>/dev/null"));
    step("--begin", "c1");
    ASSERT_EQ_INT(0, belay("watch", "step", "--scope", g_scope, "--session", "z", "--begin", "z1", NULL));
    sh("echo both > both");
    ASSERT_EQ_INT(0, belay("watch", "step", "--scope", g_scope, "--session", "z", "--finish", "z1", NULL));
    sh("echo one > own");
    step("--finish", "c1");
    ASSERT_EQ_INT(1, UNDO("--session", "s"));
    HAS(g_out, "  own  removed\nleft as they are:\n  both: changed while another call ran\n--all takes those back too\n");
    SAME("both\n", out_of("ls both own 2>/dev/null"));
    ASSERT_EQ_INT(0, UNDO("--session", "s", "--redo"));
    ASSERT_EQ_INT(0, UNDO("--session", "s", "--all"));
    SAME("", out_of("ls both own 2>/dev/null"));
}

/* UN-3, UN-5 */
TEST(an_interrupted_calls_changes_are_its_own_until_something_else_is_typed) {
    started(NULL);
    turn_call("t1", "c1", "echo 1 > n1");
    hook("pre", "{" S1 ",\"prompt_id\":\"t2\",\"tool_name\":\"Bash\",\"tool_use_id\":\"c2\"}");
    sh("rm a");
    ASSERT_TRUE(hook("prompt", "{" S1 ",\"prompt_id\":\"t3\",\"prompt\":\"/belay:undo\"}")[0] == '\0');
    HAS(hook("undo", "{" S1 ",\"prompt_id\":\"t3\",\"command_name\":\"belay:undo\",\"command_args\":\"\"}"), "a  restored\\n");
    SAME("a\nn1\n", out_of("ls a n1"));
    hook("pre", "{" S1 ",\"prompt_id\":\"t4\",\"tool_name\":\"Bash\",\"tool_use_id\":\"c4\"}");
    sh("rm a");
    hook("prompt", "{" S1 ",\"prompt_id\":\"t5\",\"prompt\":\"what was that\"}");
    /* never the turn before it in its place */
    const char *r = hook("undo", "{" S1 ",\"command_name\":\"belay:undo\",\"command_args\":\"\"}");
    HAS(r, "undid nothing of the turn of");
    HAS(r, "a: changed after a call was interrupted\\n/belay:undo all takes those back too");
    SAME("n1\n", out_of("ls a n1 2>/dev/null"));
    HAS(hook("undo", "{" S1 ",\"command_name\":\"belay:undo\",\"command_args\":\"all\"}"), "a  restored\\n");
    SAME("a\nn1\n", out_of("ls a n1"));
}

/* UN-5 */
TEST(nothing_is_undone_while_a_call_runs) {
    started(NULL);
    call("c1", "echo 1 > n1");
    ASSERT_EQ_INT(0, belay("watch", "step", "--scope", g_scope, "--session", "z", "--begin", "z1", NULL));
    ASSERT_EQ_INT(1, UNDO("--session", "s"));
    HAS(g_out, "belay undid nothing: a tool call is still running, in another session\n");
    HAS(hook("undo", "{" S1 ",\"command_name\":\"belay:undo\",\"command_args\":\"\"}"), "still running, in another session");
    SAME("n1\n", out_of("ls n1"));
    ASSERT_EQ_INT(0, belay("watch", "step", "--scope", g_scope, "--session", "z", "--finish", "z1", NULL));
    ASSERT_EQ_INT(0, UNDO("--session", "s"));
    SAME("", out_of("ls n1 2>/dev/null"));
}

/* UN-8, UN-8a, UN-K1 */
TEST(without_a_copy_a_file_is_left_and_named) {
    started("head -c 10485760 /dev/zero > ten; head -c 10485761 /dev/zero > over; echo K=1 > .env; head -c 300000 /dev/urandom > img; cp img img.was; "
            "echo S=2 > .env.local; head -c 10485762 /dev/zero > moved");
    call("c1", "echo x > ten; echo x >> over; echo K=2 > .env; rm img; mkdir away; head -c 10485770 /dev/zero > away/.aa; mv .env.local away/.env.old; mv moved away/m; chmod 600 away/m");
    ASSERT_EQ_INT(1, undo());
    HAS(g_out, "  .env.local  moved back\n");
    HAS(g_out, "  moved  moved back\n");
    HAS(g_out, "  img  restored\n");
    HAS(g_out, "left as they are:\n  .env: no copy: credentials are never copied\n  away/.aa: no copy: over 10 MiB\n  over: no copy: over 10 MiB\n");
    HAS_NOT(g_out, "away/m");
    SAME("K=2\nS=2\n10485760\n10485763\n10485762\n-rw-r--r--\n", out_of("cat .env .env.local; wc -c < ten | tr -d ' '; wc -c < over | tr -d ' '; wc -c < moved | tr -d ' '; "
                                                                          "cmp img img.was; ls -l moved | cut -c1-10"));
    /* one the turn made is not removed either: it could not be brought back */
    call("c2", "head -c 10485799 /dev/zero > big; echo K=3 > .env.new");
    ASSERT_EQ_INT(1, undo());
    HAS(g_out, "belay undid nothing of the call of ");
    HAS(g_out, "  .env.new: no copy: credentials are never copied\n  big: no copy: over 10 MiB\n");
    ASSERT_EQ_INT(1, undo());                   /* asked again it is tried again, not the one before it (UN-16a) */
    HAS(g_out, "  big: no copy: over 10 MiB\n");
    SAME(".env.new\nbig\n", out_of("ls -A .env.new big"));
}

/* UN-8 */
TEST(a_damaged_copy_is_never_written) {
    started("head -c 200000 /dev/zero > z");
    call("c1", "echo new > z; echo 1 >> a");
    char cmd[900];
    snprintf(cmd, sizeof cmd, "for f in $(find '%s' -path '*/keep/[0-9a-f]*/*' -size +100k); do chmod u+w \"$f\"; printf X | dd of=\"$f\" bs=1 seek=7 conv=notrunc 2>/dev/null; done", g_state);
    sh("%s", cmd);
    ASSERT_EQ_INT(1, undo());
    HAS(g_out, "  a  changed back\nleft as they are:\n  z: its copy is damaged\n");
    SAME("new\na\nbin\nl\nsrc\nz\n", out_of("cat z; ls -A"));
    /* and one of what is there now does not count as one: the file stays */
    started(NULL);
    call("c1", "head -c 200000 /dev/zero > z; echo 1 >> a");
    sh("%s", cmd);
    as_previewed("  a  changed back\nleft as they are:\n  z: its copy is damaged\n", 1);
    SAME("200000\n", out_of("wc -c < z | tr -d ' '"));
    /* but where git has it, it comes from there */
    started(GIT "init -q; head -c 200000 /dev/zero > z; head -c 210000 /dev/zero > y; " GIT "add -A; " GIT "commit -qm one");
    ASSERT_EQ_INT(0, UNDO("--git-proof", "on"));
    call("c1", "head -c 220000 /dev/zero > z; rm y; " GIT "add z");
    sh("%s", cmd);
    as_previewed("  y  restored\n  z  changed back\n", 0);
    SAME("200000\n210000\n", out_of("wc -c < z | tr -d ' '; wc -c < y | tr -d ' '; git status --porcelain"));
}

/* UN-12 */
TEST(installed_and_built_directories_are_left_whole) {
    started("mkdir -p node_modules/x web/node_modules target src/target .venv; echo 1 > node_modules/x/i.js; echo t > target/CACHEDIR.TAG; echo o > target/o; "
            "echo s > src/target/s");
    call("c1", "rm -rf node_modules; echo j > web/node_modules/j; echo p >> target/o; echo s >> src/target/s; echo v > .venv/v; echo 1 >> a");
    ASSERT_EQ_INT(1, undo());
    HAS(g_out, "  a  changed back\n  src/target/s  changed back\nleft as they are:\n");
    HAS(g_out, "  .venv/: 1 changed; install or build again to match\n");
    HAS(g_out, "  node_modules/: 3 changed; install or build again to match\n");
    HAS(g_out, "  target/: 1 changed; install or build again to match\n");
    HAS(g_out, "  web/node_modules/: 1 changed; install or build again to match\n");
    SAME("o\np\nj\n", out_of("cat target/o web/node_modules/j; ls -d node_modules 2>/dev/null"));
    /* a turn that only installed is said once, and does not stand before the one it follows */
    call("c2", "echo 2 > n2");
    call("c3", "echo k > .venv/k");
    ASSERT_EQ_INT(1, undo());
    HAS(g_out, "belay undid nothing of the call of ");
    HAS(g_out, "  .venv/: 1 changed");
    ASSERT_EQ_INT(0, undo());
    HAS(g_out, "  n2  removed\n");
    ASSERT_TRUE(derived_name("node_modules", 12) && !derived_name("node_modulesx", 13) && !derived_name("target", 6));
}

/* UN-11, UN-10 */
TEST(special_files_and_a_directory_with_something_in_it_stay) {
    started(NULL);
    call("c1", "mkfifo p; mkdir d; echo 1 > d/one; mkdir e");
    sh("echo mine > d/mine");
    ASSERT_EQ_INT(1, undo());
    HAS(g_out, "left as they are:\n  d: a directory that is not empty\n  1 special file\n");
    HAS_NOT(g_out, "d/mine");
    SAME("mine\np\n", out_of("cat d/mine; ls -d p d/one e 2>/dev/null"));
    started(NULL);
    call("c1", "mkdir d; mkfifo d/p");          /* which is not named itself */
    as_previewed("left as they are:\n  d: a directory that is not empty\n  1 special file\n", 1);
}

static void mine_in_made(const char *path) {
    if (strcmp(path, "made") == 0) sh("echo mine > made/u");
}
TEST(a_preview_looks_into_directories_too) {
    /* a file that became a directory, and someone put something in it */
    started(NULL);
    call("c1", "rm a; mkdir a");
    sh("echo mine > a/y");
    as_previewed("left as they are:\n  a: a directory that is not empty\n", 1);
    SAME("mine\n", out_of("cat a/y"));
    /* the directory it was in is someone's file now */
    started("mkdir d; echo y > d/y");
    call("c1", "rm d/y");
    sh("rmdir d; echo mine > d");
    as_previewed("left as they are:\n  d/y: changed since\n", 1);
    SAME("mine\n", out_of("cat d"));
    /* one the turn made, with someone's file in it */
    started(NULL);
    call("c1", "mkdir -p made/in");
    sh("echo mine > made/in/u");
    as_previewed("left as they are:\n  made/in: a directory that is not empty\n", 1);
    HAS_NOT(g_out, "  made: ");                 /* what keeps it is said */
    /* and with what is left for a reason of its own */
    started(NULL);
    call("c1", "mkdir made; echo 1 > made/f; mkdir made/node_modules; echo 1 > made/node_modules/x");
    sh("echo 2 >> made/f");
    as_previewed("left as they are:\n  made/f: changed since\n  made/node_modules/: 2 changed; install or build again to match\n", 1);
    HAS_NOT(g_out, "not empty");
    /* a file that became a directory is named itself: it is not back */
    started(NULL);
    call("c1", "rm a; mkdir a; echo 1 > a/f");
    sh("echo 2 >> a/f");
    as_previewed("left as they are:\n  a: a directory that is not empty\n  a/f: changed since\n", 1);
    /* what cannot be moved back keeps the directory it was moved to */
    started("mkdir d; echo KEY=1 > d/.env");
    call("c1", "mkdir made; mv d/.env made/.env");
    sh("rmdir d; echo mine > d");
    as_previewed(" nothing of the call of", 1);
    HAS(g_out, "left as they are:\n  d/.env: changed since\n");
    SAME("KEY=1\n", out_of("cat made/.env"));
    /* something put in it at the last moment */
    started(NULL);
    call("c1", "mkdir made");
    uapply_before = mine_in_made;
    ASSERT_EQ_INT(1, undo());
    uapply_before = NULL;
    HAS(g_out, "  made: a directory that is not empty\n");
    SAME("mine\n", out_of("cat made/u"));
}

/* UN-6a: a directory a record could not read, or was told to leave out, says nothing of what is in it */
TEST(what_was_not_read_is_never_taken_for_absent) {
    if (geteuid() == 0) SKIP("root reads every directory");
    /* unreadable before the turn, opened by it, with something in it that no record has */
    started("mkdir vol; for i in 1 2 3; do echo r$i > vol/$i; done; mkdir vol/sub; echo k > vol/sub/k; chmod 0 vol");
    call("c1", "chmod 755 vol; echo n > n; echo x >> vol/1");
    sh("rm vol/2");                             /* gone or not, nobody knows what it was */
    as_previewed("left as they are:\n  vol/1: not read before\n  vol/2: not read before\n  vol/3: not read before\n"
                 "  vol/sub: not read before\n  vol/sub/k: not read before\n", 1);
    HAS(g_out, "  n  removed\n  vol/  changed back\n");
    SAME("d---------\nr1\nx\nr3\nk\n", out_of("ls -ld vol | cut -c1-10; chmod 755 vol; cat vol/1 vol/3 vol/sub/k"));
    /* closed by the turn: its bits come back, and what is in it is seen to be as it was, or not */
    for (int touched = 0; touched < 2; touched++) {
        started("mkdir vol; echo 1 > vol/1; echo 2 > vol/2; mkdir vol/sub; echo k > vol/sub/k; ln -s 1 vol/l");
        char *before = tree();
        step("--begin", "c1");
        if (touched) sh("echo x >> vol/2; rm vol/l; echo new > vol/new; chmod 700 vol/sub");
        sh("chmod 0 vol");
        step("--finish", "c1");
        if (!touched) ASSERT_EQ_INT(1, UNDO("--dry-run"));      /* it cannot be looked into yet */
        ASSERT_EQ_INT(touched, undo());
        HAS(g_out, "  vol/  changed back\n");
        if (touched) {
            HAS(g_out, "left as they are:\n  vol/2: not read since\n  vol/l: not read since\n  vol/sub: not read since\n");
            HAS_NOT(g_out, "vol/1");
            SAME("1\n2\nx\nk\nnew\n", out_of("cat vol/1 vol/2 vol/sub/k vol/new"));
        } else {
            HAS_NOT(g_out, "left as they are");
            IS_NOW(before);
        }
        free(before);
    }
    /* closed by the turn's last call and opened by someone: put back is what is as the turn is seen to have left it */
    for (int touched = 0; touched < 2; touched++) {
        started("mkdir vol; echo 1 > vol/1; echo 2 > vol/2");
        turn_call("t1", "c1", "echo x >> vol/1; echo 1 >> a");
        turn_call("t1", "c2", touched ? "echo y >> vol/1; chmod 0 vol" : "chmod 0 vol");
        sh("chmod 755 vol");
        if (touched) as_previewed("  a  changed back\nleft as they are:\n  vol/1: not read since\n", 1);
        else as_previewed("  a  changed back\n  vol/1  changed back\n", 0);
        HAS_NOT(g_out, "vol/2");
    }
}

TEST(what_was_left_out_of_the_record_is_never_taken_for_absent) {
    /* left out before the turn, and taken in by it */
    started("mkdir data; echo 1 > data/1; echo 2 > data/2");
    ASSERT_EQ_INT(0, belay("exclude", "--scope", g_scope, "--add", "data", NULL));
    call("c0", "echo n > n0");
    step("--begin", "c1");
    ASSERT_EQ_INT(0, belay("exclude", "--scope", g_scope, "--remove", "data", NULL));
    step("--finish", "c1");
    as_previewed("belay ", 1);
    HAS(g_out, "belay undid nothing of the call of ");
    HAS(g_out, "left as they are:\n  data: not read before\n  data/1: not read before\n  data/2: not read before\n");
    SAME("1\n2\n", out_of("cat data/1 data/2"));
    /* and it is not in the way of the one before it (UN-16a) */
    ASSERT_EQ_INT(0, undo());
    HAS(g_out, "  n0  removed\n");
    /* left out by the turn: what is as it was is not named, what is not is */
    started("mkdir data; echo 1 > data/1; echo 2 > data/2");
    step("--begin", "c1");
    ASSERT_EQ_INT(0, belay("exclude", "--scope", g_scope, "--add", "data", NULL));
    sh("echo x >> data/2; echo 1 >> a");
    step("--finish", "c1");
    as_previewed("left as they are:\n  data/2: not read since\n", 1);
    HAS_NOT(g_out, "data/1");
    SAME("one\n1\n2\nx\n", out_of("cat a data/1 data/2"));
    /* left out by someone after it */
    started("mkdir data; echo 1 > data/1");
    call("c1", "echo x >> data/1; echo 1 >> a; echo n > data/n");
    ASSERT_EQ_INT(0, belay("exclude", "--scope", g_scope, "--add", "data", NULL));
    as_previewed("left as they are:\n  data/1: not read since\n  data/n: not read since\n", 1);
    SAME("one\n1\nx\nn\n", out_of("cat a data/1 data/n"));
    /* what one call of the turn made, before a later one left it out, or shut it */
    for (int i = 0; i < 2; i++) {
        if (i == 1 && geteuid() == 0) break;
        started("mkdir d");
        turn_call("t1", "c1", "echo g > d/g; echo 1 >> a");
        hook("pre", "{" S1 ",\"prompt_id\":\"t1\",\"tool_name\":\"Bash\",\"tool_use_id\":\"c2\"}");
        if (i == 0) ASSERT_EQ_INT(0, belay("exclude", "--scope", g_scope, "--add", "d", NULL));
        else sh("chmod 0 d");
        hook("post", "{" S1 ",\"prompt_id\":\"t1\",\"tool_name\":\"Bash\",\"tool_use_id\":\"c2\",\"hook_event_name\":\"PostToolUse\"}");
        ASSERT_EQ_INT(1, undo());
        HAS(g_out, "  a  changed back\n");
        HAS(g_out, "left as they are:\n  d/g: not read since\n");
        SAME("one\ng\n", out_of("chmod 755 d; cat a d/g"));
    }
    /* left out between two calls of the turn: what is there no longer as the turn found it is named, and nothing else */
    for (int i = 0; i < 4; i++) {
        started("mkdir d; echo f > d/f; echo g > d/g");
        turn_call("t1", "c1", i < 3 ? "echo 1 >> a" : "echo 1 >> a; echo 1 >> d/f");
        if (i == 1) sh("echo mine > b");                /* and with a change of someone's */
        ASSERT_EQ_INT(0, belay("exclude", "--scope", g_scope, "--add", "d", NULL));
        turn_call("t1", "c2", i == 2 ? "true" : "echo 2222 > d/f");
        ASSERT_EQ_INT(i != 2, undo());
        HAS(g_out, "  a  changed back\n");
        if (i != 2) HAS(g_out, "left as they are:\n  d/f: not read since\n");
        HAS_NOT(g_out, "d/g");
        SAME(i == 2 ? "one\nf\ng\n" : "one\n2222\ng\n", out_of("cat a d/f d/g"));
        if (i == 1) SAME("mine\n", out_of("cat b"));
        if (i != 2) continue;
        /* read again, and not as any record of the turn has it: the redo is asked, and leaves nothing out */
        ASSERT_EQ_INT(0, UNDO("--redo"));
        ASSERT_EQ_INT(0, belay("exclude", "--scope", g_scope, "--remove", "d", NULL));
        sh("echo later > d/f");
        ASSERT_EQ_INT(1, undo());
        HAS(g_out, "left as they are:\n  d/f: not read since\n");
    }
    /* read again between two calls: what it was before the turn is not known, whoever changed it */
    started("mkdir d; echo f > d/f");
    ASSERT_EQ_INT(0, belay("exclude", "--scope", g_scope, "--add", "d", NULL));
    step(NULL, NULL);
    turn_call("t1", "c1", "echo 1 >> a; echo x >> d/f");
    ASSERT_EQ_INT(0, belay("exclude", "--scope", g_scope, "--remove", "d", NULL));
    turn_call("t1", "c2", "true");
    as_previewed("  a  changed back\nleft as they are:\n  d: not read before\n  d/f: not read before\n", 1);
    SAME("one\nf\nx\n", out_of("cat a d/f"));
    /* what a call is seen to have changed is put back when it is read again, and as that call left it */
    started("mkdir d; echo f > d/f; echo g > d/g");
    turn_call("t1", "c1", "echo 1 >> a; rm d/f; echo 1 >> d/g");
    hook("pre", "{" S1 ",\"prompt_id\":\"t1\",\"tool_name\":\"Bash\",\"tool_use_id\":\"c2\"}");
    ASSERT_EQ_INT(0, belay("exclude", "--scope", g_scope, "--add", "d", NULL));
    hook("post", "{" S1 ",\"prompt_id\":\"t1\",\"tool_name\":\"Bash\",\"tool_use_id\":\"c2\",\"hook_event_name\":\"PostToolUse\"}");
    ASSERT_EQ_INT(0, belay("exclude", "--scope", g_scope, "--remove", "d", NULL));
    as_previewed("  a  changed back\n  d/f  restored\n  d/g  changed back\n", 0);
    /* and so when a call has it read again; or someone has, and the next call finds it so, or not */
    for (int i = 0; i < 3; i++) {
        started("mkdir d; echo f > d/f");
        turn_call("t1", "c1", "echo 1 >> d/f");
        hook("pre", "{" S1 ",\"prompt_id\":\"t1\",\"tool_name\":\"Bash\",\"tool_use_id\":\"c2\"}");
        ASSERT_EQ_INT(0, belay("exclude", "--scope", g_scope, "--add", "d", NULL));
        hook("post", "{" S1 ",\"prompt_id\":\"t1\",\"tool_name\":\"Bash\",\"tool_use_id\":\"c2\",\"hook_event_name\":\"PostToolUse\"}");
        if (i == 2) sh("echo mine >> d/f");
        sh("echo b > b");                       /* a change of someone's, so that the calls are two stretches */
        if (i == 0) hook("pre", "{" S1 ",\"prompt_id\":\"t1\",\"tool_name\":\"Bash\",\"tool_use_id\":\"c3\"}");
        ASSERT_EQ_INT(0, belay("exclude", "--scope", g_scope, "--remove", "d", NULL));
        if (i == 0) hook("post", "{" S1 ",\"prompt_id\":\"t1\",\"tool_name\":\"Bash\",\"tool_use_id\":\"c3\",\"hook_event_name\":\"PostToolUse\"}");
        else turn_call("t1", "c3", "echo 3 >> d/f");
        if (i < 2) as_previewed("  d/f  changed back\n", 0);
        else as_previewed("left as they are:\n  d/f: changed since\n", 1);
        SAME(i < 2 ? "f\n" : "f\n1\nmine\n3\n", out_of("cat d/f"));
    }
    /* left out before the turn and left out now: not named, whatever was read between */
    started("mkdir d; echo f > d/f");
    ASSERT_EQ_INT(0, belay("exclude", "--scope", g_scope, "--add", "d", NULL));
    step(NULL, NULL);
    step("--begin", "c1");
    ASSERT_EQ_INT(0, belay("exclude", "--scope", g_scope, "--remove", "d", NULL));
    sh("echo 1 >> a; echo x >> d/f");
    step("--finish", "c1");
    ASSERT_EQ_INT(0, belay("exclude", "--scope", g_scope, "--add", "d", NULL));
    as_previewed("  a  changed back\n", 0);
    HAS_NOT(g_out, "d/f");
    /* a name that was not there, and has no directory to be in now */
    started("true");
    call("c1", "mkdir x; echo y > x/y; echo 1 >> a");
    ASSERT_EQ_INT(0, belay("exclude", "--scope", g_scope, "--add", "x", NULL));
    sh("rm -r x; echo file > x");
    ASSERT_EQ_INT(1, undo());
    HAS(g_out, "  x: not read since\n");
    HAS_NOT(g_out, "x/y");
    /* installed, and only left out: not changed */
    started("mkdir -p node_modules/p; echo 1 > node_modules/p/i; echo 2 > node_modules/p/j");
    for (int touched = 0; touched < 2; touched++) {
        step("--begin", "c1");
        ASSERT_EQ_INT(0, belay("exclude", "--scope", g_scope, "--add", "node_modules", NULL));
        sh(touched ? "echo 1 >> a; echo x > node_modules/p/j" : "echo 1 >> a");
        step("--finish", "c1");
        as_previewed("  a  changed back\n", touched);
        if (touched) HAS(g_out, "  node_modules/: 1 changed; install or build again to match\n");
        else HAS_NOT(g_out, "node_modules");
        ASSERT_EQ_INT(0, belay("exclude", "--scope", g_scope, "--remove", "node_modules", NULL));
        step(NULL, NULL);
    }
    /* and one only taken in again: what it was before is not known */
    ASSERT_EQ_INT(0, belay("exclude", "--scope", g_scope, "--add", "node_modules", NULL));
    step(NULL, NULL);
    step("--begin", "c2");
    ASSERT_EQ_INT(0, belay("exclude", "--scope", g_scope, "--remove", "node_modules", NULL));
    sh("echo 2 >> a");
    step("--finish", "c2");
    as_previewed("  a  changed back\n", 0);
    /* left out while two calls ran, it is not what they changed */
    started("echo old > x");
    step("--begin", "c1");
    ASSERT_EQ_INT(0, belay("watch", "step", "--scope", g_scope, "--session", "z", "--begin", "z1", NULL));
    sh("echo 1 >> a");
    ASSERT_EQ_INT(0, belay("exclude", "--scope", g_scope, "--add", "x", NULL));
    step("--finish", "c1");
    ASSERT_EQ_INT(0, belay("watch", "step", "--scope", g_scope, "--session", "z", "--finish", "z1", NULL));
    ASSERT_EQ_INT(1, undo());
    HAS(g_out, "left as they are:\n  a: changed while another call ran\n--all takes those back too\n");
    sh("echo x >> x");
    ASSERT_EQ_INT(1, undo());
    HAS(g_out, "left as they are:\n  a: changed while another call ran\n  x: not read since\n");
    /* nor does an interrupted call that shut a directory keep the one before it from being put back */
    if (geteuid() != 0) {
        started("mkdir d; echo old > d/f");
        call("c0", "echo new >> d/f");
        turn_call("t1", "c1", "echo newer >> d/f");
        hook("pre", "{" S1 ",\"prompt_id\":\"t1\",\"tool_name\":\"Bash\",\"tool_use_id\":\"c2\"}");
        sh("chmod 0 d");
        hook("stop", "{" S1 ",\"prompt_id\":\"t1\"}");
        hook("prompt", "{" S1 ",\"prompt_id\":\"t2\",\"prompt\":\"go\"}");
        sh("chmod 755 d");
        ASSERT_EQ_INT(0, undo());
        HAS(g_out, "  d/f  changed back\n");
        SAME("old\nnew\n", out_of("cat d/f"));
    }
}

/* UN-10 */
TEST(the_projects_own_directory_is_one_too) {
    started("chmod 700 .");
    call("c1", "echo older > n");
    call("c2", "chmod 755 .");
    ASSERT_EQ_INT(0, undo());
    HAS(g_out, ": 1 path put back\n  ./  changed back\n");
    SAME("drwx------\nolder\n", out_of("ls -ld . | cut -c1-10; cat n"));
    ASSERT_EQ_INT(0, UNDO("--redo"));
    SAME("drwxr-xr-x\n", out_of("ls -ld . | cut -c1-10"));
    call("c3", "rm a; chmod 555 .");
    ASSERT_EQ_INT(0, undo());
    SAME("one\ndrwxr-xr-x\n", out_of("cat a; ls -ld . | cut -c1-10"));
}

/* UN-7: a pipe made again is the same entry */
TEST(a_special_file_made_again_is_no_change) {
    started("mkfifo p");
    step("--begin", "c0");
    ASSERT_EQ_INT(0, belay("watch", "step", "--scope", g_scope, "--session", "z", "--begin", "z0", NULL));
    sh("mkfifo q; mv q p; echo 1 >> a");
    ASSERT_EQ_INT(0, belay("watch", "step", "--scope", g_scope, "--session", "z", "--finish", "z0", NULL));
    sh("rm b");
    step("--finish", "c0");
    ASSERT_EQ_INT(1, UNDO("--session", "s"));
    HAS(g_out, "  a: changed while another call ran\n");
    HAS_NOT(g_out, "  p: ");
    started("mkfifo p");
    call("c1", "rm p; mkfifo -m 600 p");
    ASSERT_EQ_INT(1, undo());                   /* other bits: another entry */
    HAS(g_out, "  1 special file\n");
    started("mkfifo -m 600 p");
    step("--begin", "c1");
    struct sockaddr_un at = { .sun_family = AF_UNIX };
    snprintf(at.sun_path, sizeof at.sun_path, "%.100s/p", g_scope);
    sh("rm p");
    const int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    ASSERT_EQ_INT(0, bind(fd, (struct sockaddr *)&at, sizeof at));
    close(fd);
    sh("chmod 600 p");
    step("--finish", "c1");
    ASSERT_EQ_INT(1, undo());                   /* another kind too */
    HAS(g_out, "  1 special file\n");
}

/* UN-16a: undone in the middle, from a terminal, a turn goes on */
TEST(what_a_turn_did_after_it_was_undone_is_undone_too) {
    started(NULL);
    turn_call("t1", "c1", "echo 1 >> a");
    ASSERT_EQ_INT(0, undo());
    turn_call("t1", "c2", "echo 2 >> src/b; echo n > n");
    as_previewed("  n  removed\n  src/b  changed back\n", 0);
    ASSERT_EQ_INT(0, undo());
    SAME("nothing to undo\n", g_out);
}

/* UN-6: what a turn left as it was before is no change of its, whatever someone did since */
TEST(what_a_turn_took_back_itself_is_not_named) {
    started(NULL);
    turn_call("t1", "c1", "echo 1 >> a; echo f > f; echo x >> src/b");
    sh("echo m > m");
    turn_call("t1", "c2", "rm f; echo two > src/b");
    sh("echo mine > f; echo mine > src/b");
    as_previewed(": 1 path put back", 0);
    SAME("one\nmine\nmine\n", out_of("cat a f src/b"));
    /* nor is an index that only was written again */
    started(GIT "init -q; " GIT "add -A; " GIT "commit -qm one");
    call("c1", "echo 1 >> a; cp .git/index ../i0; touch -t 200101010000 src/b; git status > /dev/null; ! cmp -s ../i0 .git/index");
    sh("echo u > u; " GIT "add u; touch .git/index.lock");
    as_previewed("  a  changed back\n", 0);
    HAS_NOT(g_out, ".git");
    /* but what was changed beside another's call after that is */
    started(NULL);
    step("--begin", "c1");
    sh("echo 1 >> a");
    step(NULL, NULL);
    sh("echo one > a");
    ASSERT_EQ_INT(0, belay("watch", "step", "--scope", g_scope, "--session", "z", "--begin", "z1", NULL));
    sh("echo 2 >> a; echo n > n");
    ASSERT_EQ_INT(0, belay("watch", "step", "--scope", g_scope, "--session", "z", "--finish", "z1", NULL));
    step("--finish", "c1");
    ASSERT_EQ_INT(1, UNDO("--session", "s"));
    HAS(g_out, "left as they are:\n  a: changed while another call ran\n  n: changed while another call ran\n");
    started(NULL);
    turn_call("t1", "c1", "echo 1 >> a");
    sh("echo m > m");
    turn_call("t1", "c2", "echo one > a");
    hook("pre", "{" S1 ",\"prompt_id\":\"t1\",\"tool_name\":\"Bash\",\"tool_use_id\":\"c3\"}");
    ASSERT_EQ_INT(0, belay("watch", "step", "--scope", g_scope, "--session", "z", "--begin", "z1", NULL));
    sh("echo 3 >> a");
    hook("post", "{" S1 ",\"prompt_id\":\"t1\",\"tool_name\":\"Bash\",\"tool_use_id\":\"c3\",\"hook_event_name\":\"PostToolUse\"}");
    ASSERT_EQ_INT(0, belay("watch", "step", "--scope", g_scope, "--session", "z", "--finish", "z1", NULL));
    ASSERT_EQ_INT(1, UNDO("--session", "s"));
    HAS(g_out, "left as they are:\n  a: changed while another call ran\n");
    /* and one that another's call took back, for whoever changed it since */
    started(NULL);
    step("--begin", "c1");
    sh("echo 1 >> a");
    ASSERT_EQ_INT(0, belay("watch", "step", "--scope", g_scope, "--session", "z", "--begin", "z1", NULL));
    sh("echo one > a");
    ASSERT_EQ_INT(0, belay("watch", "step", "--scope", g_scope, "--session", "z", "--finish", "z1", NULL));
    step("--finish", "c1");
    sh("echo mine > a");
    ASSERT_EQ_INT(1, UNDO("--session", "s"));
    HAS(g_out, "left as they are:\n  a: changed while another call ran\n");
    SAME("mine\n", out_of("cat a"));
    /* nor what is installed */
    started("mkdir node_modules; echo 1 > node_modules/i");
    turn_call("t1", "c1", "echo 1 >> a; echo 2 > node_modules/i");
    sh("echo m > m");
    turn_call("t1", "c2", "echo 1 > node_modules/i");
    sh("echo 3 > node_modules/i");
    as_previewed("  a  changed back\n", 0);
    HAS_NOT(g_out, "node_modules");
}

/* UN-16a: what was left of a unit is not in the way of the one before it */
TEST(a_unit_put_back_in_part_is_done) {
#define Z(...) ASSERT_EQ_INT(0, belay("watch", "step", "--scope", g_scope, "--session", "z", __VA_ARGS__, NULL))
    for (int all = 0; all < 2; all++) {
        started("echo 0 > c");
        step("--begin", "c1");
        sh("echo 1 >> a");
        Z("--begin", "z1");
        sh("echo 1 >> b");
        step("--finish", "c1");
        sh("echo 1 >> c");
        Z("--finish", "z1");
        ASSERT_EQ_INT(1, undo());
        HAS(g_out, ": 1 path put back\n  c  changed back\nleft as they are:\n  b: changed while another call ran\n--all takes those back too\n");
        if (all) {                              /* as it says */
            ASSERT_EQ_INT(0, UNDO("--all"));
            HAS(g_out, ": 1 path put back\n  b  removed\n");
        }
        ASSERT_EQ_INT(all ? 0 : 1, undo());
        HAS(g_out, ": 1 path put back\n  a  changed back\n");
        ASSERT_EQ_INT(0, undo());
        HAS(g_out, "nothing to undo");
    }
    /* one that only installed something, beside another's call */
    started("echo 0 > c");
    step("--begin", "c1");
    sh("echo 1 >> a");
    Z("--begin", "z1");
    sh("mkdir node_modules; echo i > node_modules/i");
    step("--finish", "c1");
    Z("--finish", "z1");
    ASSERT_EQ_INT(1, undo());
    HAS(g_out, "belay undid nothing of the call of ");
    HAS(g_out, "left as they are:\n  node_modules/: 2 changed; install or build again to match\n");
    ASSERT_EQ_INT(1, undo());
    HAS(g_out, ": 1 path put back\n  a  changed back\n");
    ASSERT_EQ_INT(0, undo());
    HAS(g_out, "nothing to undo");
    /* what two calls did together: each is asked, the one that began last first */
    started(NULL);
    call("c0", "echo 0 > n0");
    step("--begin", "c1");
    Z("--begin", "z1");
    sh("echo b > b");
    step("--finish", "c1");
    sh("echo n > n");
    Z("--finish", "z1");
    ASSERT_EQ_INT(1, undo());
    HAS(g_out, "  n  removed\nleft as they are:\n  b: changed while another call ran\n");
    ASSERT_EQ_INT(1, undo());                   /* c1, not c0 */
    HAS(g_out, "belay undid nothing of the call of ");
    HAS(g_out, "  b: changed while another call ran\n");
    ASSERT_EQ_INT(1, UNDO("--session", "s"));
    HAS(g_out, "  b: changed while another call ran\n");
    ASSERT_EQ_INT(0, UNDO("--session", "z"));
    HAS(g_out, "nothing to undo in this session");
    ASSERT_EQ_INT(0, UNDO("--session", "s", "--all"));
    HAS(g_out, "  b  removed\n");
    ASSERT_EQ_INT(0, undo());
    HAS(g_out, "  n0  removed\n");
    /* a turn one step of which was undone by its number is not done */
    started(NULL);
    turn_call("t1", "c1", "echo 1 > n1");
    turn_call("t2", "c2", "echo 1 > n2");
    turn_call("t2", "c3", "echo 1 > n3");
    HAS(hook("undo", "{" S1 ",\"command_name\":\"belay:undo\",\"command_args\":\"step 3\"}"), "n3  removed");
    HAS(hook("undo", "{" S1 ",\"command_name\":\"belay:undo\",\"command_args\":\"\"}"), "n2  removed");
    SAME("n1\n", out_of("ls n1 n2 n3 2>/dev/null"));
    /* a call's change is its session's, though another's event recorded it */
    started(NULL);
    call("c0", "echo 0 > n0");
    step("--begin", "c1");
    Z("--begin", "z1");
    sh("echo 1 >> a");
    Z("--finish", "z1");
    step("--finish", "c1");
    ASSERT_EQ_INT(1, UNDO("--session", "s"));
    HAS(g_out, "left as they are:\n  a: changed while another call ran\n");
    /* redone, a turn is not done: the same again, and not the one before what is left of it */
    started(NULL);
    turn_call("t1", "c1", "echo 1 >> a");
    turn_call("t2", "c2", "echo 2 >> src/b");
    hook("pre", "{" S1 ",\"prompt_id\":\"t1\",\"tool_name\":\"Bash\",\"tool_use_id\":\"c3\"}");
    Z("--begin", "z1");
    sh("echo n > n");
    hook("post", "{" S1 ",\"prompt_id\":\"t1\",\"tool_name\":\"Bash\",\"tool_use_id\":\"c3\",\"hook_event_name\":\"PostToolUse\"}");
    Z("--finish", "z1");
    for (int i = 0; i < 2; i++) {
        ASSERT_EQ_INT(1, UNDO("--session", "s"));
        HAS(g_out, ": 1 path put back\n  a  changed back\nleft as they are:\n  n: changed while another call ran\n");
        if (i == 0) ASSERT_EQ_INT(0, UNDO("--session", "s", "--redo"));
    }
    ASSERT_EQ_INT(0, UNDO("--session", "s"));
    HAS(g_out, "  src/b  changed back\n");
#undef Z
    /* the same after an interrupted call */
    started(NULL);
    turn_call("t1", "c1", "echo 1 > n1");
    turn_call("t2", "c2", "echo 1 > n2");
    hook("pre", "{" S1 ",\"prompt_id\":\"t2\",\"tool_name\":\"Bash\",\"tool_use_id\":\"c3\"}");
    sh("rm a");
    hook("prompt", "{" S1 ",\"prompt_id\":\"t3\",\"prompt\":\"what was that\"}");
    static const char *const ASK = "{" S1 ",\"command_name\":\"belay:undo\",\"command_args\":\"\"}";
    HAS(hook("undo", ASK), "a: changed after a call was interrupted");
    HAS(hook("undo", ASK), "n1  removed");
}

TEST(a_directory_that_forbids_writing_is_opened_and_closed_again) {
    started("mkdir ro; echo 1 > ro/f; chmod 555 ro");
    char *before = tree();
    call("c1", "chmod 755 ro; echo 2 >> ro/f; echo g > ro/g; chmod 500 ro; chmod 555 src; echo x >> src/b");
    ASSERT_EQ_INT(0, undo());
    char *after = tree();
    SAME(before, after);
    free(before);
    free(after);
}

/* ---- what comes in between ---- */

static const char *g_at, *g_do;
static int g_countdown;
static void meddle(const char *path) {
    if (g_at != NULL && strcmp(path, g_at) == 0 && --g_countdown == 0) sh("%s", g_do);
}

/* A mode this system keeps, and content put in after all (WN-R1). */
#ifdef _WIN32
#define A_MODE "444"
#define WRITTEN "chmod 644 exe; echo theirs >> exe"
#else
#define A_MODE "700"
#define WRITTEN "echo theirs >> exe"
#endif

/* UN-9 */
TEST(a_file_changed_at_the_last_moment_is_left) {
    static const struct { const char *at, *cmd, *stays; } T[] = {
        { "a", "echo theirs > a", "theirs\n" },                       /* one to be changed back */
        { "a", "echo theirs > .t; mv .t a", "theirs\n" },
        { "a", "touch -r a .t; echo THEM > a; echo 1 >> a; touch -r .t a; rm .t", "THEM\n1\n" },   /* the same size and time */
        { "gone", "echo theirs > gone", "theirs\n" },                 /* one to be restored */
        { "gone", "mkdir gone; echo theirs > gone/x", "theirs\n" },
        { "new", "echo theirs >> new", "new\ntheirs\n" },             /* one to be removed */
        { "exe", WRITTEN, "exe\ntheirs\n" },             /* one to get its mode back */
    };
    for (size_t i = 0; i < sizeof T / sizeof T[0]; i++) {
        started("echo gone > gone; echo exe > exe; echo four > a");
        call("c1", "echo 1 >> a; rm gone; echo new > new; chmod " A_MODE " exe; echo other > other");
        g_at = T[i].at;
        g_do = T[i].cmd;
        g_countdown = 1;
        uapply_before = meddle;
        ASSERT_EQ_INT(1, undo());
        uapply_before = NULL;
        char want[80];
        snprintf(want, sizeof want, "left as they are:\n  %s: changed since\n", T[i].at);
        HAS(g_out, want);
        HAS(g_out, ": 4 paths put back\n");
        SAME(T[i].stays, out_of("cat %s 2>/dev/null || cat %s/x", T[i].at, T[i].at));
        SAME("", out_of("ls -A | grep belay-undo; ls other 2>/dev/null"));
        ASSERT_EQ_INT(0, undo());               /* put back in part, it is done (UN-16a) */
        SAME("nothing to undo\n", g_out);
    }
}

/* UN-9: a directory replaced by a link out of the project: before, during, and with the directory open already */
TEST(no_link_is_followed_on_the_way) {
    /* before the undo; before anything is written; before the first file is in place; before the last goes */
    static const char *const AT[] = { NULL, "e", "a", "d/n" };
    for (int when = 0; when < 4; when++) {
        started("mkdir d e; echo in > d/f; echo z > d/z");
        sh("mkdir ../out; echo outside > ../out/f; echo n > ../out/n");
        call("c1", "echo 1 >> a; echo 1 >> d/f; echo n > d/n; rm d/z; rmdir e");
        g_at = AT[when];
        g_do = "mv d kept; ln -s ../out d";
        g_countdown = 1;
        if (when == 0) sh("%s", g_do);
        else uapply_before = meddle;
        const int rc = undo();
        uapply_before = NULL;
        if (when < 3) {
            ASSERT_EQ_INT(1, rc);
            HAS(g_out, "  d/f: changed since\n");
            HAS(g_out, "  d/z: changed since\n");
        }
        SAME("outside\nn\nf\nn\n", out_of("cat ../out/f ../out/n; ls -A ../out"));
    }
}

/* UN-16 */
static int g_left_to_do;
static void die_at(const char *path) { (void)path; if (g_left_to_do-- == 0) _exit(9); }

TEST(an_undo_cut_short_is_finished_by_the_same_one) {
    for (int at = 0; at < 12; at++) {
        started("mkdir d; echo in > d/f; head -c 100000 /dev/zero > big; echo K=1 > .env");
        char *before = tree();
        call("c1", "echo 1 >> a; rm -r d; echo n > n; rm big; mkdir e; mv .env e/.env; chmod 700 src/b");
        fflush(NULL);
        const pid_t pid = fork();
        if (pid == 0) {
            g_left_to_do = at;
            uapply_before = die_at;
            undo();
            _exit(0);
        }
        int status = 0;
        waitpid(pid, &status, 0);
        /* each file is as before or as after */
        const char *a = out_of("cat a");
        ASSERT_TRUE(strcmp(a, "one\n") == 0 || strcmp(a, "one\n1\n") == 0);
        /* its call never finished; belay's own is given up by the next one */
        const int rc = undo();
        IS_NOW(before);                         /* nor is what it was writing left over */
        HAS_NOT(g_out, "belay-undo-");
        if (rc != 0) BELAY_FAIL("cut at %d: exit %d\n%s", at, rc, g_out);
        ASSERT_EQ_INT(0, UNDO("--redo"));
        SAME("", out_of("find . -name '.belay-undo-*'"));
        free(before);
    }
    /* what a running one writes is not taken from it, and is nobody's to undo */
    started("mkdir d; echo in > d/f; echo x > .belay-undo-1-1");
    call("c1", "rm -r d; echo x > .belay-undo-1-2; echo x > .belay-undo-999999999-3; echo x > .belay-undo-999999999-3.txt");
    ASSERT_EQ_INT(0, undo());
    HAS(g_out, ": 3 paths put back\n  .belay-undo-999999999-3.txt  removed\n  d/  restored\n  d/f  restored\n");
    SAME(".belay-undo-1-1\n.belay-undo-1-2\n", out_of("ls -d .bel*"));
}

/* `belay undo A B C D`, killed as it is about to change its `at`th path; whether it was. */
static bool killed_as(int at, const char *a, const char *b, const char *c, const char *d) {
    fflush(NULL);
    const pid_t pid = fork();
    if (pid == 0) {
        g_left_to_do = at;
        uapply_before = die_at;
        belay("undo", "--scope", g_scope, a, b, c, d, NULL);
        _exit(0);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    return WIFEXITED(status) && WEXITSTATUS(status) == 9;
}
static bool killed(const char *what, int at) { return killed_as(at, what, NULL, NULL, NULL); }
/* What an undo answers for: with git, the files and what git says, not the bytes it keeps them in. */
static char *git_state(void);
static char *now_of(int git) {
    if (!git) return tree();
    char *g = git_state(), *files = strdup(out_of("find . -path ./.git -prune -o -type f -print | LC_ALL=C sort | xargs cksum; find . -path ./.git -prune -o -type d -print | LC_ALL=C sort"));
    char *both = malloc(strlen(g) + strlen(files) + 1);
    strcpy(both, g);
    strcat(both, files);
    free(g);
    free(files);
    return both;
}
#define AS(was) do { char *t_ = now_of(git); SAME(was, t_); free(t_); } while (0)
#define NOTHING_LEFT SAME("", out_of("find . -name '.belay-undo-*' -o -path '*.git/index.lock'"))

/* UN-16: the other one asked for takes back what the one cut short did; the turn is as if that one had not begun */
TEST(an_undo_cut_short_is_taken_back_by_a_redo_and_a_redo_by_an_undo) {
    static const char *const REDO = "--redo";
    for (int git = 0; git < 2; git++)
        for (int redo = 0; redo < 2; redo++)
            for (int at = 0, over = 0; !over; at++) {
                started("mkdir d; echo in > d/f; echo old > old");
                if (git) sh(GIT "init -q; " GIT "add -A; " GIT "commit -qm one");
                call("c0", "echo older > older");
                char *before = now_of(git);
                call("c1", git ? "echo 1 >> a; rm -r d; echo n > n; " GIT "add -A; " GIT "commit -qm two" : "echo 1 >> a; rm -r d; echo n > n; rm old");
                char *after = now_of(git);
                if (redo) ASSERT_EQ_INT(0, undo());
                over = !killed(redo ? REDO : NULL, at);
                if (at == 0) ASSERT_TRUE(!over);
                const int rc = redo ? undo() : UNDO("--redo");
                if (rc != 0) BELAY_FAIL("%s cut at %d: exit %d\n%s", redo ? "redo" : "undo", at, rc, g_out);
                AS(redo ? before : after);
                NOTHING_LEFT;
                HAS_NOT(g_out, "older");
                if (at > 0) HAS(g_out, " the call of ");
                /* and from there each goes the whole way */
                ASSERT_EQ_INT(0, redo ? UNDO("--redo") : undo());
                AS(redo ? after : before);
                ASSERT_EQ_INT(0, redo ? undo() : UNDO("--redo"));
                AS(redo ? before : after);
                free(before);
                free(after);
            }
}

/* UN-16: several cut short one after another: what is asked last goes the whole way */
TEST(after_several_cut_short_the_last_one_goes_the_whole_way) {
    int both = 0;
    for (int i = 1; i < 5; i++)
        for (int j = 0; j < i; j++)
            for (int then = 0; then < 2; then++) {
                started("mkdir d; echo in > d/f; echo old > old");
                call("c0", "echo older > older");
                char *before = tree();
                call("c1", "echo 1 >> a; rm -r d; echo n > n; rm old");
                char *after = tree();
                ASSERT_EQ_INT(0, undo());
                ASSERT_TRUE(killed("--redo", i));
                if (!killed(NULL, j)) { free(before); free(after); continue; }      /* it had less to do than that */
                both++;
                if (then == 0) {
                    ASSERT_EQ_INT(0, undo());
                    IS_NOW(before);
                    HAS_NOT(g_out, "older");
                    ASSERT_EQ_INT(0, UNDO("--redo"));
                } else {
                    ASSERT_EQ_INT(0, UNDO("--redo"));
                }
                IS_NOW(after);
                NOTHING_LEFT;
                ASSERT_EQ_INT(0, undo());
                IS_NOW(before);
                free(before);
                free(after);
            }
    ASSERT_TRUE(both >= 12);
}

/* UN-16: whatever else is asked or happens in between, one cut short stays known, as its own turn's and session's */
TEST(an_undo_cut_short_is_not_forgotten) {
    static const char *const BETWEEN[] = { "", "another session's", "a step there is not", "one killed before it chose", "a step" };
    for (size_t k = 0; k < sizeof BETWEEN / sizeof *BETWEEN; k++)
        for (int redo = 0; redo < 2; redo++)
            for (int then = 0; then < 2; then++) {
                started("mkdir d; echo in > d/f; echo old > old");
                call("c0", "echo older > older");
                char *before = tree();
                call("c1", "echo 1 >> a; rm -r d; echo n > n; rm old");
                char *after = tree();
                if (redo) ASSERT_EQ_INT(0, undo());
                if (k == 3) step("--begin", redo ? "belay-undo-2" : "belay-undo-1");
                ASSERT_TRUE(killed(redo ? "--redo" : NULL, 2));
                if (k == 1) ASSERT_EQ_INT(0, then ? UNDO("--session", "t") : UNDO("--redo", "--session", "t"));
                if (k == 2) ASSERT_EQ_INT(0, UNDO("--step", "77"));
                if (k == 3) step("--begin", redo ? "belay-undo-4" : "belay-undo-3");
                if (k == 4) step(NULL, NULL);
                const int rc = then ? undo() : UNDO("--redo");
                if (rc != 0) BELAY_FAIL("%s cut, %s, then %s: exit %d\n%s", redo ? "redo" : "undo", BETWEEN[k], then ? "undo" : "redo", rc, g_out);
                IS_NOW(then ? before : after);
                ASSERT_EQ_INT(0, then ? UNDO("--redo") : undo());
                IS_NOW(then ? after : before);
                free(before);
                free(after);
            }
}

/* UN-16: of two sessions each one's undo and redo is of its own; asked of none, it is of the last */
TEST(an_undo_cut_short_is_its_own_sessions) {
    static const char *const OF[] = { "--session", "t", NULL, NULL }, *const STEP[] = { "--session", "t", "--step", "1" };
    for (int step = 0; step < 2; step++) {
        started("echo 1 > f; echo 1 > g; echo 1 > h");
        call("c1", "echo 2 > f; echo 2 > g; echo 2 > h");
        ASSERT_EQ_INT(0, belay("watch", "step", "--scope", g_scope, "--session", "t", "--begin", "c2", NULL));
        sh("echo 3 > x; echo 3 > y; echo 3 > z");
        ASSERT_EQ_INT(0, belay("watch", "step", "--scope", g_scope, "--session", "t", "--finish", "c2", NULL));
        const char *const *const w = step ? STEP : OF;
        ASSERT_TRUE(killed_as(1, w[0], w[1], w[2], w[3]));
        SAME("2\n2\n2\nx\ny\n", out_of("cat f g h; ls x y z 2>/dev/null"));
        ASSERT_EQ_INT(0, step ? UNDO("--session", "s", "--step", "1") : UNDO("--session", "s"));
        ASSERT_EQ_INT(0, UNDO("--redo", "--session", "s"));
        SAME("2\n2\n2\nx\ny\n", out_of("cat f g h; ls x y z 2>/dev/null"));
        ASSERT_EQ_INT(0, UNDO("--session", "t"));
        SAME("2\n2\n2\n", out_of("cat f g h; ls x y z 2>/dev/null"));
        ASSERT_EQ_INT(0, UNDO("--redo", "--session", "t"));
        if (step) ASSERT_EQ_INT(0, UNDO("--redo", "--session", "t"));   /* a step by its number and its turn are two */
        SAME("2\n2\n2\nx\ny\nz\n", out_of("cat f g h; ls x y z 2>/dev/null"));
    }
    ASSERT_EQ_INT(0, UNDO("--session", "s"));
    ASSERT_EQ_INT(0, UNDO("--session", "t"));
    ASSERT_TRUE(killed_as(1, "--redo", "--session", "s", NULL));
    ASSERT_EQ_INT(0, UNDO("--redo"));
    SAME("2\n2\n2\n", out_of("cat f g h; ls x y z 2>/dev/null"));
}

/* UN-4, UN-16: what someone writes while an undo runs, or after one was cut short, is in its step and never redone */
#define WROTE "f=mine; echo \"$f edit\" > $f; f=a; echo \"$f edit\" > $f; f=n; echo \"$f edit\" > $f; f=new; echo \"$f edit\" > $f; rm keep"
#define THEIRS SAME("mine edit\na edit\nn edit\nnew edit\n", out_of("cat mine a n new; ls keep 2>/dev/null"))
static const char *g_wrote;
static void write_meanwhile(const char *path) { if (g_wrote == NULL) { g_wrote = path; sh(WROTE); } }
TEST(what_someone_wrote_meanwhile_is_not_redone) {
    for (int redo = 0; redo < 2; redo++)
        for (int at = -1, over = 0; !over; at++)
            for (int then = 0; then < 2; then++) {
                started("echo m > mine; echo k > keep; mkdir d; echo in > d/f; echo old > old");
                call("c1", "echo 1 >> a; rm -r d; echo n > n; rm old");
                char *after = strdup(out_of("ls d old 2>/dev/null"));
                if (redo) ASSERT_EQ_INT(0, undo());
                if (at == -1) step("--begin", redo ? "belay-undo-2" : "belay-undo-1");      /* before it wrote anything */
                else if (!killed(redo ? "--redo" : NULL, at)) { over = 1; free(after); break; }
                sh(WROTE);
                if (then) {                                             /* undone first; a and n are left, or it is undone still */
                    const int rc = undo();
                    if (rc != (redo && at == -1 ? 0 : 1)) BELAY_FAIL("%s cut at %d: exit %d\n%s", redo ? "redo" : "undo", at, rc, g_out);
                    THEIRS;
                    SAME("in\nold\n", out_of("cat d/f old"));
                    if (at == -1 && !redo) HAS(out_of("cat '%s'/scopes/*/watch/ledger-*", g_state), "\"call\":\"belay-undo-2\"");     /* its own */
                }
                (void)UNDO("--redo");
                THEIRS;
                HAS_NOT(g_out, "mine");                                 /* no path of the turn */
                if (at >= 0 || then || redo) SAME(after, out_of("ls d old 2>/dev/null"));
                NOTHING_LEFT;
                (void)undo();
                (void)UNDO("--redo");
                THEIRS;
                free(after);
            }
    /* of one that goes through, too */
    started("echo m > mine; echo k > keep");
    call("c1", "echo 1 >> a; echo n > n; echo 1 > z");
    g_wrote = NULL;
    uapply_before = write_meanwhile;
    (void)undo();
    uapply_before = NULL;
    ASSERT_TRUE(g_wrote != NULL);
    SAME("", out_of("ls z 2>/dev/null"));
    (void)UNDO("--redo");
    THEIRS;
    SAME("1\n", out_of("cat z"));
}

/* UN-16: a redo is of the undo asked for last, also of one cut short before its first file; not of one that could put
 * nothing back */
TEST(a_redo_is_of_the_last_undo_that_began) {
    started("true");
    call("c1", "echo m > m");                                            /* taken away again without a temporary file */
    call("c2", "echo n > n");
    ASSERT_EQ_INT(0, undo());
    ASSERT_TRUE(killed(NULL, 0));
    ASSERT_EQ_INT(0, UNDO("--redo"));
    HAS(g_out, " nothing of the call of ");
    SAME("m\n", out_of("ls m n 2>/dev/null"));
    ASSERT_EQ_INT(0, UNDO("--redo"));
    SAME("m\nn\n", out_of("ls m n 2>/dev/null"));
    ASSERT_EQ_INT(0, undo());
    sh("echo mine >> m");
    ASSERT_EQ_INT(1, undo());
    HAS(g_out, "belay undid nothing of the call of ");
    ASSERT_EQ_INT(0, UNDO("--redo"));
    SAME("m\nn\nm\nmine\n", out_of("ls m n 2>/dev/null; cat m"));
}

/* UN-16: with nothing to undo, or one cut short of which the record does not say what it was, nothing is left lying */
TEST(what_an_undo_cut_short_left_lying_goes_whatever_is_asked) {
    for (int old = 0; old < 2; old++) {
        started("mkdir d; echo in > d/f; " GIT "init -q; " GIT "add -A; " GIT "commit -qm one");
        call("c1", "echo 1 >> a; rm -r d; echo n > n; " GIT "add -A; " GIT "commit -qm two");
        ASSERT_EQ_INT(0, undo());
        ASSERT_TRUE(killed("--redo", 6));
        HAS(out_of("find . -name '.belay-undo-*' -o -path '*.git/index.lock'"), "index.lock");
        if (old) out_of("for f in '%s'/scopes/*/watch/ledger-*; do grep -v '\"t\":\"undoing\"' \"$f\" > ../led && cat ../led > \"$f\"; done", g_state);
        ASSERT_EQ_INT(0, undo());
        NOTHING_LEFT;
        ASSERT_EQ_INT(0, UNDO("--redo"));
        SAME("a\nn\none\n1\n", out_of("ls a d n 2>/dev/null; cat a"));
    }
}

/* state-retention-watch WR-2: an event of two steps cut short left the record of neither, and the next step has both */
static int g_captures;
static void die_at_second_capture(const char *stage) { if (strcmp(stage, "capturing") == 0 && ++g_captures == 2) _exit(9); }
TEST(an_undo_killed_between_its_steps_loses_no_change) {
    started("true");
    call("c1", "echo 1 >> a");
    sh("echo mine > notes");
    g_captures = 0;
    watch_stage_hook = die_at_second_capture;
    ASSERT_EQ_INT(4, undo());
    watch_stage_hook = NULL;
    ASSERT_EQ_INT(0, belay("watch", "step", "--scope", g_scope, "--session", "s", NULL));
    HAS(g_out, "1 change: notes added");
    ASSERT_EQ_INT(0, belay("watch", "receipt", "--scope", g_scope, NULL));
    HAS(g_out, "A notes\n");
    ASSERT_EQ_INT(0, undo());
    SAME("one\nmine\n", out_of("cat a notes"));
}

/* UN-16: whatever step comes between has what it did, and closes its call */
TEST(the_next_step_closes_the_call_of_an_undo_cut_short) {
    static const char *const NEXT[] = { "", "a preview", "a call", "git-proof" };
    for (size_t k = 0; k < sizeof NEXT / sizeof *NEXT; k++)
        for (int at = 0; at < 3; at++) {
            started("mkdir d; echo in > d/f");
            char *before = tree();
            call("c1", "echo 1 >> a; rm -r d; echo n > n");
            char *after = tree();
            fflush(NULL);
            const pid_t pid = fork();
            if (pid == 0) {
                g_left_to_do = at;
                uapply_before = die_at;
                undo();
                _exit(0);
            }
            int status = 0;
            waitpid(pid, &status, 0);
            ASSERT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 9);
            if (k == 1) ASSERT_EQ_INT(0, UNDO("--dry-run"));
            if (k == 2) {                       /* another's, and what it changes is its own */
                call("c2", "echo 2 > two");
                ASSERT_EQ_INT(0, undo());
                HAS(g_out, ": 1 path put back\n  two  removed\n");
                ASSERT_EQ_INT(0, UNDO("--redo"));       /* and an undo of its own */
                HAS(g_out, ": 1 path put back\n  two  restored\n");
                ASSERT_EQ_INT(0, undo());
            }
            if (k == 3) ASSERT_EQ_INT(0, UNDO("--git-proof", "on"));
            const int rc = undo();
            if (rc != 0) BELAY_FAIL("cut at %d, then %s: exit %d\n%s", at, NEXT[k], rc, g_out);
            IS_NOW(before);
            HAS(out_of("tail -qn1 '%s'/scopes/*/watch/ledger-*", g_state), "\"open\":[]");
            if (k != 2) {
                ASSERT_EQ_INT(0, UNDO("--redo"));
                IS_NOW(after);
            }
            free(before);
            free(after);
        }
}

/* UN-16: the call of one that runs is its own, and there is one at a time; once it is gone the next step closes its
 * call, another's or that of the next undo, and one that belay before this rule left open too */
TEST(an_undo_that_runs_is_known_by_its_lock) {
    for (int other = 0; other < 2; other++) {
        started("true");
        char *before = tree();
        call("c1", "echo 1 >> a");
        step("--begin", "belay-undo-1");
        const char *dir = out_of("echo '%s'/scopes/*/watch | tr -d '\\n'", g_state);
        char lock[PATH_MAX];
        snprintf(lock, sizeof lock, "%s/undoing", dir);
        const int fd = open(lock, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
        ASSERT_TRUE(fd != -1 && flock(fd, LOCK_EX | LOCK_NB) == 0);
        step("--begin", "c2");
        step("--finish", "c2");
        HAS(out_of("tail -n1 '%s'/ledger-*", dir), "\"open\":[[\"belay-undo-1\"");
        ASSERT_EQ_INT(1, undo());
        SAME("belay undid nothing: another undo is running\n", g_out);
        ASSERT_EQ_INT(1, UNDO("--dry-run"));
        HAS(g_out, "a tool call is still running");
        close(fd);
        if (other) {
            step("--begin", "c3");
            step("--finish", "c3");
            HAS(out_of("tail -n1 '%s'/ledger-*", dir), "\"open\":[]");
        }
        ASSERT_EQ_INT(0, undo());
        IS_NOW(before);
        HAS(out_of("tail -n1 '%s'/ledger-*", dir), "\"open\":[]");
        free(before);
    }
}

/* UN-16: a ^C waits until it is done and recorded */
static void stop_at(const char *path) { (void)path; if (g_left_to_do-- == 0) raise(g_countdown); }
TEST(an_undo_that_writes_is_not_stopped_halfway) {
    static const int SIG[] = { SIGINT, SIGTERM, SIGHUP };
    for (size_t i = 0; i < 3; i++) {
        started("mkdir d; echo in > d/f");
        char *was = tree();
        call("c1", "echo 1 >> a; rm -r d; echo n > n");
        fflush(NULL);
        const pid_t pid = fork();
        if (pid == 0) {
            signal(SIG[i], SIG_DFL);
            g_left_to_do = 2;
            g_countdown = SIG[i];
            uapply_before = stop_at;
            undo();
            _exit(0);
        }
        int status = 0;
        waitpid(pid, &status, 0);
        ASSERT_TRUE(WIFSIGNALED(status) && WTERMSIG(status) == SIG[i]);
        IS_NOW(was);
        ASSERT_EQ_INT(0, undo());
        HAS(g_out, "nothing to undo\n");
        ASSERT_EQ_INT(0, UNDO("--redo"));
        free(was);
    }
}

/* UN-16: the disk has a file's whole content before the file is put in place */
static bool g_unsynced;
static int g_puts;
static bool g_moving;                       /* git's are looked at twice before they are moved */
static void on_the_disk(const char *path) {
    g_moving |= strcmp(path, ".git/HEAD") == 0 && --g_countdown == 0;
    char full[500];
    snprintf(full, sizeof full, "%s/%s", g_scope, strncmp(path, ".git", 4) == 0 && g_moving ? ".git" : strcmp(path, "e/t") == 0 ? "e" : "d");
    DIR *d = opendir(full);
    for (struct dirent *e; d != NULL && (e = readdir(d)) != NULL;) {
        if (strncmp(e->d_name, ".belay-undo-", 12) != 0) continue;
        struct stat fs;
        bool found = false;
        if (fstatat(dirfd(d), e->d_name, &fs, AT_SYMLINK_NOFOLLOW) == -1 || !S_ISREG(fs.st_mode)) continue;
        for (size_t i = 0; i < g_n_synced; i++) found |= g_synced[i] == fs.st_ino;
        g_unsynced |= !found;
        g_puts++;
    }
    if (d != NULL) closedir(d);
}
TEST(a_file_is_on_the_disk_before_it_is_in_place) {
    started("mkdir d; for i in 1 2 3; do echo $i > d/$i; done; echo 4 > d/4; chmod 200 d/4; ln -s x d/l; mkdir e; echo t > e/t");
    call("c1", "echo x > d/1; rm d/2 d/3; chmod 600 d/4; rm d/l; rm -r e; echo e > e");
    g_unsynced = g_moving = false;
    g_puts = 0;
    g_n_synced = 0;
    uapply_before = on_the_disk;
    ASSERT_EQ_INT(geteuid() == 0 ? 0 : 1, undo());      /* one nobody may read has no copy */
    uapply_before = NULL;
    ASSERT_TRUE(g_puts > 3);
    ASSERT_TRUE(!g_unsynced);
    SAME("1\n2\n3\nt\n", out_of("cat d/1 d/2 d/3 e/t"));
    started(GIT "init -q; " GIT "add -A; " GIT "commit -qm one");
    call("c1", GIT "checkout -q -b other; echo f > f; " GIT "add f");
    g_unsynced = g_moving = false;
    g_puts = 0;
    g_n_synced = 0;
    g_countdown = 3;
    uapply_before = on_the_disk;
    ASSERT_EQ_INT(0, undo());
    uapply_before = NULL;
    ASSERT_TRUE(g_puts > 3);
    ASSERT_TRUE(!g_unsynced);
}

/* UN-9: what cannot be written beside at first is tried again in its turn, and leaves nothing behind */
static void limit(rlim_t most) {
    struct rlimit l;
    getrlimit(RLIMIT_FSIZE, &l);
    l.rlim_cur = most < l.rlim_max ? most : l.rlim_max;
    setrlimit(RLIMIT_FSIZE, &l);
}
static const char *g_lifted;
static void no_room(const char *path) {
    if (strcmp(path, "zz") == 0 && g_do != NULL) sh("%s", g_do);
    if (strcmp(path, "gone") == 0) limit(1000);
    if (strcmp(path, g_lifted) == 0) limit(RLIM_INFINITY);
}
TEST(a_file_without_room_is_tried_again_and_leaves_nothing) {
    void (*was)(int) = signal(SIGXFSZ, SIG_IGN);
    g_do = NULL;
    for (int i = 0; i < 2; i++) {
        started("mkdir gone; head -c 5000 /dev/zero > big; echo zz > zz; echo m > m");
        call("c0", "echo 0 > n0");
        call("c1", "rmdir gone; echo x > big; echo x > zz; echo x > m; echo n > n");
        g_lifted = i ? "zz" : "n";              /* removed before what comes back; or written after it */
        uapply_before = no_room;
        const int rc = undo();
        uapply_before = NULL;
        limit(RLIM_INFINITY);
        ASSERT_EQ_INT(i, rc);
        if (i) HAS(g_out, "left as they are:\n  big: File too large\n");
        SAME(i ? "2\n" : "5000\n", out_of("wc -c < big | tr -d ' '"));
        SAME("m\nzz\n", out_of("cat m zz; find . -name '.belay-undo-*'"));
        ASSERT_EQ_INT(0, undo());
        HAS(g_out, i ? "  big  changed back\n" : "  n0  removed\n");
        SAME("5000\n", out_of("wc -c < big | tr -d ' '"));
    }
    /* it went in the end, and what someone changed meanwhile is no failure: the next is the one before */
    started("mkdir gone; head -c 5000 /dev/zero > big; echo zz > zz");
    call("c0", "echo 0 > n0");
    call("c1", "rmdir gone; echo x > big; echo x > zz; echo n > n");
    g_lifted = "n";
    g_do = "echo theirs > zz";
    uapply_before = no_room;
    ASSERT_EQ_INT(1, undo());
    uapply_before = NULL;
    limit(RLIM_INFINITY);
    HAS(g_out, "  big  changed back\n");
    HAS(g_out, "left as they are:\n  zz: changed since\n");
    ASSERT_EQ_INT(0, undo());
    HAS(g_out, "  n0  removed\n");
    signal(SIGXFSZ, was);
}

/* UN-16a: what the system refused is tried again by the next one */
TEST(what_failed_is_tried_again_and_nothing_older_in_its_place) {
    if (geteuid() == 0) SKIP("root writes everywhere");
    started("mkdir d; echo in > d/f");
    char *before = tree();
    call("c0", "echo 0 > n0");
    char *between = tree();
    call("c1", "echo x >> d/f; echo 1 >> a");
    char *last = tree();
    sh("chmod 555 d");
    ASSERT_EQ_INT(1, undo());
    HAS(g_out, "  a  changed back\nleft as they are:\n  d/f: Permission denied\n");
    SAME("", out_of("find . -name '.belay-undo-*'"));
    ASSERT_EQ_INT(1, undo());
    HAS(g_out, "belay undid nothing of the call of ");
    HAS(g_out, "left as they are:\n  d/f: Permission denied\n");
    sh("chmod 755 d");
    ASSERT_EQ_INT(0, undo());
    HAS(g_out, ": 1 path put back\n  d/f  changed back\n");
    IS_NOW(between);
    ASSERT_EQ_INT(0, undo());
    IS_NOW(before);
    ASSERT_EQ_INT(0, UNDO("--redo"));
    ASSERT_EQ_INT(0, UNDO("--redo"));
    ASSERT_EQ_INT(0, UNDO("--redo"));
    IS_NOW(last);
    free(before);
    free(between);
    free(last);
    /* `all` of what was done beside another's call, too */
    started("mkdir d; echo in > d/f");
    call("c0", "echo 0 > n0");
    step("--begin", "c1");
    ASSERT_EQ_INT(0, belay("watch", "step", "--scope", g_scope, "--session", "z", "--begin", "z1", NULL));
    sh("echo x >> d/f; echo 1 >> a");
    step("--finish", "c1");
    ASSERT_EQ_INT(0, belay("watch", "step", "--scope", g_scope, "--session", "z", "--finish", "z1", NULL));
    sh("chmod 555 d");
    ASSERT_EQ_INT(1, UNDO("--session", "s", "--all"));
    HAS(g_out, "  a  changed back\nleft as they are:\n  d/f: Permission denied\n");
    ASSERT_EQ_INT(1, UNDO("--session", "s"));
    HAS(g_out, "  d/f: changed while another call ran\n");
}

/* UN-10: a directory opened for the undo and then left gets its own bits back */
TEST(a_directory_left_after_all_is_closed_again) {
    if (geteuid() == 0) SKIP("root reads every directory");
    started(NULL);
    call("c1", "mkdir made; echo u > made/u; chmod 0 made");
    ASSERT_EQ_INT(1, undo());
    HAS(g_out, "left as they are:\n  made: a directory that is not empty\n");
    SAME("d---------\nu\n", out_of("ls -ld made | cut -c1-10; chmod 700 made; cat made/u"));
}

/* ---- git ---- */

static char *git_state(void) {
    return strdup(out_of("export GIT_OPTIONAL_LOCKS=0; git symbolic-ref -q HEAD; git for-each-ref; git ls-files -s; git status --porcelain; git stash list; git reflog; ls .git | grep _HEAD | grep -v ORIG; git fsck --no-dangling"));
}

/* UN-13 */
TEST(git_goes_back_with_the_files) {
    static const char *const T[] = {
        GIT "add -A; " GIT "commit -qm agent",
        GIT "reset -q --hard",
        GIT "checkout -q -b other; echo o > o; " GIT "add -A; " GIT "commit -qm o",
        GIT "stash -q -u",
        GIT "checkout -q -f main~1",
        GIT "add -A",
        GIT "branch -q -f side main~1; " GIT "pack-refs --all; echo x >> a",
        GIT "branch -q -D deep/er; " GIT "branch -q deep",             /* a file where a directory was */
        GIT "add -A; " GIT "commit -qm x; " GIT "checkout -q side; echo s > a; " GIT "commit -qam s; " GIT "merge -q main > /dev/null 2>&1",
    };
    for (size_t i = 0; i < sizeof T / sizeof T[0]; i++) {
        started(GIT "init -q; " GIT "add -A; " GIT "commit -qm one; echo 1 >> a; " GIT "commit -qam two; " GIT "branch side; " GIT "branch deep/er; echo wip >> a; echo st > st; " GIT "add st; echo un > un");
        char *files = tree(), *git = git_state();
        call("c1", T[i]);
        sh("cp .git/index ../i0; touch -t 200101010000 src/b; git status > /dev/null; ! cmp -s ../i0 .git/index");   /* as an editor asks: the index written again, saying the same */
        as_previewed("  .git  ", 0);
        char *git2 = git_state();
        SAME(git, git2);
        SAME("one\n1\nwip\nst\nun\n", out_of("cat a st un"));
        ASSERT_EQ_INT(0, UNDO("--redo"));
        ASSERT_EQ_INT(0, undo());
        char *git3 = git_state();
        SAME(git, git3);
        free(files);
        free(git);
        free(git2);
        free(git3);
    }
}

/* UN-9: git's index with its own time: a file changed just after it was written is still seen as changed */
TEST(gits_index_gets_its_own_time_back) {
    started(GIT "init -q; echo xx > r; " GIT "add -A; " GIT "commit -qm one; touch -t 202001010101 .git/index");
    char *before = strdup(out_of("ls -lT .git/index 2>/dev/null || ls -l --time-style=full-iso .git/index"));
    call("c1", "echo 1 >> a; " GIT "add a");
    ASSERT_EQ_INT(0, undo());
    HAS(g_out, "  .git  staged files as before\n");
    SAME(before, out_of("ls -lT .git/index 2>/dev/null || ls -l --time-style=full-iso .git/index"));
    free(before);
}

/* UN-13, UN-13a */
TEST(git_is_left_whole_when_a_part_of_it_cannot_go_back) {
    static const struct { const char *turn, *then, *why; } T[] = {
        { GIT "commit -qam t", "echo m > m; " GIT "add m; " GIT "commit -qm mine", "  .git: HEAD" },
        { GIT "commit -qam t", GIT "add un", "  .git: index: changed since\n" },
        { GIT "commit -qam t", "touch .git/index.lock", "  .git: git is running, or left index.lock behind\n" },
        { GIT "commit -qam t; " GIT "repack -adq; " GIT "prune-packed", "", "  .git: some of its objects were packed or removed since\n" },
        { GIT "worktree add -q -b wt ../wt", "", "  .git: it also changed what belay does not put back (worktrees" },
        { "rm -rf .git", "", "  .git: this removed it\n" },
    };
    for (size_t i = 0; i < sizeof T / sizeof T[0]; i++) {
        sh("rm -rf ../wt");
        started(GIT "init -q; " GIT "add -A; " GIT "commit -qm one; echo wip >> a; echo un > un");
        call("c1", T[i].turn);
        if (T[i].then[0] != '\0') sh("%s", T[i].then);
        char *before = strdup(out_of("cat .git/HEAD .git/refs/heads/* .git/packed-refs 2>/dev/null; cksum .git/index"));
        ASSERT_EQ_INT(1, undo());
        if (i == 0) { HAS(g_out, "  .git: "); HAS(g_out, ": changed since\n"); }
        else HAS(g_out, T[i].why);
        SAME(before, out_of("cat .git/HEAD .git/refs/heads/* .git/packed-refs 2>/dev/null; cksum .git/index"));
        free(before);
    }
    /* one the turn made stays, whole */
    started(NULL);
    call("c1", GIT "init -q; echo h > .git/hooks/pre-push; echo 1 >> a");
    ASSERT_EQ_INT(1, undo());
    HAS(g_out, "  .git: this made it\n");
    HAS(g_out, ": 1 path put back\n");
    SAME("h\n", out_of("git status > /dev/null && cat .git/hooks/pre-push"));
}

/* UN-13: whatever stops one of git's files is met before the first is moved, and then it is all as it was */
static char *git_files(void) {
    return strdup(out_of("find .git -path .git/objects -prune -o -type f -print | LC_ALL=C sort | grep -v 'COMMIT_EDITMSG\\|ORIG_HEAD' | while read -r f; do echo \"$f $(cksum < \"$f\")\"; done; "
                         "find .git -type d | grep -v .git/objects | LC_ALL=C sort"));
}
TEST(git_is_never_put_back_in_part) {
    static const struct { const char *then, *at, *cmd, *why; int nth; bool plain; } T[] = {
        /* a directory of its refs that cannot be written, now and at the last moment */
        { "chmod 555 .git/refs/heads", "", "", "refs/heads/feature: Permission denied", 0, true },
        { "", "gone", "chmod 555 .git/refs/heads", "refs/heads/feature: Permission denied", 1, true },
        { "chmod 555 .git", "", "", "Permission denied", 0, true },
        /* a ref someone moves, before belay has the lock and after */
        { "", "shut", GIT "update-ref refs/heads/main side", "refs/heads/main: changed since", 1, false },
        { "", "gone", GIT "update-ref refs/heads/main side", "refs/heads/main: changed since", 1, false },
        /* something staged before belay has the lock, and the index with other bits */
        { "", "shut", GIT "add un", "index: changed since", 1, false },
        { "", "shut", "chmod 600 .git/index", "index: changed since", 1, false },
    };
    for (size_t i = 0; i < sizeof T / sizeof T[0]; i++) {
        if (T[i].plain && geteuid() == 0) continue;
        started(GIT "init -q; mkdir shut gone; " GIT "add -A; " GIT "commit -qm one; " GIT "branch side; echo un > un; echo w >> a");
        char *was = git_state();
        call("c1", GIT "commit -qam two; " GIT "checkout -q -b feature; echo f > f; " GIT "add f; chmod 500 shut; rmdir gone");
        if (T[i].then[0] != '\0') sh("%s", T[i].then);
        char *now = NULL;
        if (T[i].at[0] == '\0') now = git_files();
        g_at = T[i].at;
        g_do = T[i].cmd;
        g_countdown = T[i].nth;
        uapply_before = meddle;
        ASSERT_EQ_INT(1, undo());
        uapply_before = NULL;
        char want[200];
        snprintf(want, sizeof want, "%s\n", T[i].why);
        HAS(g_out, "left as they are:\n  .git: ");
        HAS(g_out, want);
        HAS_NOT(g_out, " again\n");
        HAS_NOT(g_out, "outside this directory");
        SAME("feature\ntwo\n", out_of("git symbolic-ref --short HEAD; git log -1 --format=%%s"));
        SAME("", out_of("find . -name '.belay-undo-*'; ls .git/index.lock 2>/dev/null"));
        if (now != NULL) {
            char *still = git_files();
            SAME(now, still);
            free(still);
        }
        if (T[i].plain) {                       /* it is put back when it can be, and not the turn before (UN-16a) */
            sh("chmod 755 .git .git/refs/heads");
            ASSERT_EQ_INT(0, undo());
            HAS(g_out, ": git put back\n  .git  main at ");
            char *back = git_state();
            SAME(was, back);
            free(back);
        }
        free(was);
        free(now);
    }
}

/* UN-14: what git got back beside its branch is named */
TEST(the_branches_and_the_stash_that_come_back_are_named) {
    static const struct { const char *cmd, *back; } T[] = {
        { GIT "branch -q -D fix", "branch fix" }, { GIT "stash drop -q", "the stash" }, { GIT "branch -q -D fix two; " GIT "stash clear", "branch fix, branch two, the stash" },
        { GIT "branch -q -f fix main; echo 1 >> a", "branch fix" }, { "for i in 1 2 3; do " GIT "branch -q -D b$i; done; " GIT "branch -q -D fix", "branch b1, branch b2, branch b3 and 1 more" },
        { "echo 1 >> a; " GIT "commit -qam new", NULL }, { GIT "branch new; " GIT "checkout -q -b other; echo 1 >> a; " GIT "commit -qam new", NULL },
    };
    for (int packed = 0; packed < 2; packed++)
        for (size_t i = 0; i < sizeof T / sizeof T[0]; i++) {
            char want[200];
            char cmd[1200];
            snprintf(cmd, sizeof cmd, GIT "init -q; " GIT "add -A; " GIT "commit -qm one; for b in fix two b1 b2 b3; do " GIT "checkout -q -b $b; " GIT "commit -q --allow-empty -m $b; " GIT
                     "checkout -q main; done; echo m >> a; " GIT "stash -q; " GIT "stash apply -q; " GIT "checkout -q -- a; [ %d = 0 ] || " GIT "pack-refs --all", packed);
            started(cmd);
            char *was = git_state();
            call("c1", T[i].cmd);
            ASSERT_EQ_INT(0, undo());
            snprintf(want, sizeof want, "; back too: %s\n", T[i].back != NULL ? T[i].back : "");
            HAS(g_out, "  .git  main at ");
            if (T[i].back != NULL) HAS(g_out, want);
            else HAS_NOT(g_out, "back too");
            char *back = git_state();
            SAME(was, back);
            free(was);
            free(back);
        }
}

/* UN-14: of a stash with entries before and after, by the entries: what an undo or a redo took off is not back */
TEST(the_stash_is_named_when_an_entry_came_back_to_it) {
    static const struct { int had; const char *cmd; bool undone, redone; } T[] = {
        { 0, GIT "stash push -q", false, true }, { 1, GIT "stash push -q", false, true }, { 1, GIT "stash drop -q", true, false },
        { 2, GIT "stash drop -q", true, false }, { 2, GIT "stash drop -q 'stash@{1}'", true, false }, { 3, GIT "stash drop -q 'stash@{1}'", true, false },
        { 2, GIT "stash drop -q; " GIT "stash push -q", true, true }, { 2, GIT "stash clear", true, false }, { 1, "echo x >> a; " GIT "commit -qam x", false, false },
    };
    for (size_t i = 0; i < sizeof T / sizeof T[0]; i++) {
        char cmd[600];
        snprintf(cmd, sizeof cmd, GIT "init -q; " GIT "add -A; " GIT "commit -qm one; for i in 1 2 3; do [ $i -gt %d ] || { echo $i >> a; " GIT "stash -q; }; done; echo mine >> a", T[i].had);
        started(cmd);
        char *was = git_state();
        call("c1", T[i].cmd);
        for (int redo = 0; redo < 2; redo++) {
            ASSERT_EQ_INT(0, redo ? UNDO("--redo") : undo());
            const bool want = redo ? T[i].redone : T[i].undone, is = strstr(g_out, "; back too: the stash\n") != NULL;
            if (want != is || (strstr(g_out, "stash") != NULL) != is) BELAY_FAIL("%d in it, %s, %s: %s", T[i].had, T[i].cmd, redo ? "redone" : "undone", g_out);
            if (redo) continue;
            char *back = git_state();
            SAME(was, back);
            free(back);
        }
        free(was);
    }
}

/* UN-10, UN-13: a directory of the turn's refs that someone put a branch in stays, and stops nothing; a branch that
 * is a directory now cannot come back, so nothing does */
TEST(someones_branch_beside_the_turns) {
    started(GIT "init -q; " GIT "add -A; " GIT "commit -qm one");
    call("c1", "echo 1 >> a; " GIT "checkout -q -b fe/at; " GIT "commit -qam two");
    sh(GIT "branch fe/mine");
    as_previewed(": 1 path put back", 0);
    HAS(g_out, "  .git  main at ");
    SAME("fe/mine\nmain\n", out_of("git for-each-ref --format='%%(refname:short)' refs/heads"));
    started(GIT "init -q; " GIT "add -A; " GIT "commit -qm one; " GIT "branch fe");
    call("c1", "echo 1 >> a; " GIT "branch -q -D fe; " GIT "checkout -q -b fe/at; " GIT "commit -qam two");
    sh(GIT "branch fe/mine");
    as_previewed("left as they are:\n  .git: logs/refs/heads/fe: a directory that is not empty\n", 1);
    SAME("fe/at\nfe/at\nfe/mine\nmain\n", out_of("git symbolic-ref --short HEAD; git for-each-ref --format='%%(refname:short)' refs/heads"));
    /* nor when a part of it only git still has, and git does not give it */
    started(GIT "init -q; " GIT "add -A; " GIT "commit -qm one; cp .git/index idx; git hash-object -w idx > /dev/null");
    sh("f=$(sha256sum < idx | cut -c1-64); f=$(find '%s' -path \"*/keep/$(echo $f | cut -c1-2)/$(echo $f | cut -c3-)\"); chmod u+w $f; printf X | dd of=$f bs=1 seek=7 conv=notrunc 2>/dev/null", g_state);
    call("c1", "echo 1 >> a; " GIT "checkout -q -b other; " GIT "commit -qam two");
    char *path = strdup(getenv("PATH"));
    setenv("PATH", "/nowhere", 1);
    ASSERT_EQ_INT(1, undo());
    setenv("PATH", path, 1);
    free(path);
    HAS(g_out, "  .git: index: no copy: git no longer has it\n");
    SAME("other\ntwo\n", out_of("git symbolic-ref --short HEAD; git log -1 --format=%%s"));
    SAME("", out_of("git show-ref --verify refs/heads/other > /dev/null || echo gone; ls .git/index.lock 2>/dev/null"));
}

/* ... and when one of the moves fails all the same, that is what it says */
TEST(git_put_back_in_part_is_said_so) {
    if (geteuid() == 0) SKIP("root writes everywhere");
    started(GIT "init -q; " GIT "add -A; " GIT "commit -qm one");
    char *was = git_state();
    call("c1", "echo f > f; " GIT "checkout -q -b feature; " GIT "add f; rm a");
    g_at = ".git/index";
    g_do = "chmod 555 .git";
    g_countdown = 3;                            /* seen, seen again, and moved */
    uapply_before = meddle;
    ASSERT_EQ_INT(1, undo());
    uapply_before = NULL;
    HAS(g_out, ": 2 paths put back\n");
    HAS(g_out, "left as they are:\n  .git/index: Permission denied\n");
    HAS(g_out, "  .git: put back only in part\n");
    HAS_NOT(g_out, " again\n");
    HAS_NOT(hook("prompt", "{" S1 ",\"prompt_id\":\"t9\",\"prompt\":\"go on\"}"), "git's branch");
    sh("chmod 755 .git");
    ASSERT_EQ_INT(0, undo());
    HAS(g_out, ": git put back\n  .git  ");
    char *back = git_state();
    SAME(was, back);
    SAME("", out_of("find . -name '.belay-undo-*'; ls .git/index.lock 2>/dev/null"));
    free(was);
    free(back);
}

/* UN-13, UN-13a: git's own lock is held meanwhile */
TEST(no_git_writes_the_index_while_it_is_put_back) {
    started(GIT "init -q; " GIT "add -A; " GIT "commit -qm one; mkdir shut; echo un > un");
    char *was = git_state();
    static const char *const TURN = "echo 1 >> a; " GIT "commit -qam two; chmod 500 shut";
    /* an editor asks for the status just before: another file, which says the same */
    call("c1", TURN);
    g_at = "shut";
    g_do = "cp .git/index ../i1; touch -t 200101010000 src/b; git status > /dev/null; cp .git/index ../i2";
    g_countdown = 1;
    uapply_before = meddle;
    ASSERT_EQ_INT(0, undo());
    SAME("other\n", out_of("cmp -s ../i1 ../i2 || echo other"));
    char *now = git_state();
    SAME(was, now);
    free(now);
    /* and one that asks to write in the middle is told */
    ASSERT_EQ_INT(0, UNDO("--redo"));
    g_at = "a";
    g_do = "cat .git/index.lock > ../lock; git add un 2> ../err; touch -t 200101010000 src/b; git status > /dev/null";
    g_countdown = 1;
    ASSERT_EQ_INT(0, undo());
    uapply_before = NULL;
    char mine[60];
    snprintf(mine, sizeof mine, "belay undo %ld\n", (long)getpid());
    HAS(out_of("cat ../lock"), mine);
    HAS(out_of("cat ../err"), "index.lock': File exists");
    now = git_state();
    SAME(was, now);
    SAME("", out_of("ls .git/index.lock 2>/dev/null"));
    /* the lock of an undo that was killed goes; a preview takes nothing away */
    ASSERT_EQ_INT(0, UNDO("--redo"));
    sh("echo 'belay undo 999999999' > .git/index.lock");
    ASSERT_EQ_INT(0, UNDO("--dry-run"));
    SAME(".git/index.lock\n", out_of("ls .git/index.lock"));
    ASSERT_EQ_INT(0, undo());
    SAME("", out_of("ls .git/index.lock 2>/dev/null"));
    /* that of one that runs, or of git, stays; and one git holds for a moment is waited for */
    static const char *const HELD[] = { "belay undo 1", "belay undo ", "belay undo x", "belay undo -5", "belay undo 999999999x", "git status 999999999", "DIRC", "" };
    for (size_t i = 0; i < sizeof HELD / sizeof HELD[0]; i++) {
        ASSERT_EQ_INT(0, UNDO("--redo"));
        sh("printf '%s\\n' > .git/index.lock", HELD[i]);
        if (i == 0) as_previewed("left as they are:\n  .git: git is running, or left index.lock behind\n", 1);
        else ASSERT_EQ_INT(1, undo());
        SAME(".git/index.lock\n", out_of("ls .git/index.lock"));
        sh("(sleep 0.2; rm .git/index.lock) &");
        ASSERT_EQ_INT(0, undo());
        free(now);
        now = git_state();
        SAME(was, now);
    }
    free(was);
    free(now);
}

/* UN-16, UN-13 */
TEST(an_undo_of_git_cut_short_is_finished_by_the_same_one) {
    for (int at = 0, over = 0; !over; at++) {
        started(GIT "init -q; " GIT "add -A; " GIT "commit -qm one; echo w >> a; " GIT "branch old");
        char *was = git_state();
        call("c1", GIT "commit -qam two; " GIT "checkout -q -b fe/at; " GIT "branch -qD old; echo f > f; " GIT "add f");
        fflush(NULL);
        const pid_t pid = fork();
        if (pid == 0) {
            g_left_to_do = at;
            uapply_before = die_at;
            undo();
            _exit(0);
        }
        int status = 0;
        waitpid(pid, &status, 0);
        over = WIFEXITED(status) && WEXITSTATUS(status) == 0;
        if (at == 0) ASSERT_TRUE(!over);
        const int rc = undo();
        if (rc != 0) BELAY_FAIL("cut at %d: exit %d\n%s", at, rc, g_out);
        char *now = git_state();
        SAME(was, now);
        SAME("one\nw\n", out_of("cat a; ls f 2>/dev/null; find . -name '.belay-undo-*'; ls .git/index.lock 2>/dev/null"));
        free(was);
        free(now);
    }
}

/* UN-13a: a commit git has thrown away since is not named again */
TEST(git_stays_when_the_commit_is_gone) {
    static const struct { const char *turn, *why; } T[] = {
        { "", "refs/heads/main" }, { GIT "pack-refs --all", "packed-refs" }, { GIT "checkout -q --detach", "HEAD" },
    };
    for (size_t i = 0; i < sizeof T / sizeof T[0]; i++) {
        started(GIT "init -q; " GIT "add -A; " GIT "commit -qm one");
        char turn[600];
        snprintf(turn, sizeof turn, "echo 1 >> a; %s; %s", GIT "commit -qam two", T[i].turn[0] != '\0' ? T[i].turn : "true");
        call("c1", turn);
        ASSERT_EQ_INT(0, undo());
        char *was = git_state();
        sh("git prune --expire=now");
        char want[200];
        snprintf(want, sizeof want, "left as they are:\n  .git: git no longer has the commit of %s\n", T[i].why);
        ASSERT_EQ_INT(1, UNDO("--redo", "--dry-run"));
        HAS(g_out, want);
        ASSERT_EQ_INT(1, UNDO("--redo"));
        HAS(g_out, want);
        SAME("one\n1\n", out_of("cat a"));
        char *now = git_state();
        HAS(now, "refs/heads/main\n");
        HAS_NOT(now, "missing");
        SAME(out_of("git rev-parse refs/heads/main"), out_of("git rev-list --all"));
        free(now);
        free(was);
    }
    /* not said where they may be in another repository */
    started(GIT "init -q ../src.git; cd ../src.git; echo 1 > a; " GIT "add -A; " GIT "commit -qm one; cd ../proj; " GIT "clone -q -s ../src.git in");
    call("c1", "cd in; " GIT "checkout -q -b b; cd ../../src.git; echo 2 > a; " GIT "commit -qam two; cd ../proj/in; " GIT "update-ref refs/heads/c $(cd ../../src.git; git rev-parse main)");
    ASSERT_EQ_INT(0, undo());
    ASSERT_EQ_INT(0, UNDO("--redo"));
    SAME("two\n", out_of("cd in; git log -1 --format=%%s c"));
    sh("rm -rf ../src.git");
}

/* UN-13b */
TEST(a_commit_outside_the_directory_is_said_to_stay) {
    static const struct { const char *turn, *then; bool said; } T[] = {
        { "echo 1 >> a; " GIT "commit -qam two", "", true },
        { "echo 1 >> a; " GIT "checkout -q -b other", "", true },
        { "echo 1 >> a; " GIT "reset -q --hard; echo 2 >> a", "", false },     /* where it was */
        { "echo 1 >> a; " GIT "add a", "", false },
        { "echo 1 >> a", "echo m > ../m; cd ..; " GIT "add m; GIT_COMMITTER_DATE=2037-01-01T00:00:00Z " GIT "commit -qm mine", false },    /* by the user, since */
    };
    char scope[300];
    for (size_t i = 0; i < 2 * sizeof T / sizeof T[0]; i++) {
        started(NULL);
        snprintf(scope, sizeof scope, "%.290s", g_scope);
        sh("rm -rf ../out; mkdir ../out; cd ../out; export GIT_COMMITTER_DATE=2020-01-01T00:00:00Z; " GIT "init -q main; cd main; mkdir sub; echo 1 > a; echo 1 > sub/a; " GIT "add -A; " GIT "commit -qm one; " GIT "worktree add -q ../wt 2>/dev/null");
        snprintf(g_scope, sizeof g_scope, "%s/../out/%s", scope, i % 2 ? "wt" : "main/sub");
        /* a worktree named from where it is, and a log that is long */
        if (i % 2) sh("echo 'gitdir: ../main/.git/worktrees/wt' > .git; l=../main/.git/worktrees/wt/logs/HEAD; head -1 $l > ../l; "
                      "for i in 1 2 3 4 5 6 7 8 9 10; do cat ../l ../l > ../l2; mv ../l2 ../l; done; mv ../l $l");
        step(NULL, NULL);
        call("c1", T[i / 2].turn);
        if (T[i / 2].then[0] != '\0' && i % 2 == 0) sh("%s", T[i / 2].then);
        ASSERT_EQ_INT(T[i / 2].said ? 1 : 0, undo());
        if (T[i / 2].said) {
            HAS(g_out, "  a  changed back\nleft as they are:\n  ");
            HAS(g_out, i % 2 ? "/main/.git/worktrees/wt: HEAD was moved there, outside this directory\n" : "/main/.git: HEAD was moved there, outside this directory\n");
        }
        sh("echo 9 > z");
        ASSERT_EQ_INT(0, undo());               /* the unit is done */
        HAS(g_out, "nothing to undo\n");
        call("c2", "echo 3 > b");               /* and the turn after it moved nothing */
        if (undo() != 0) BELAY_FAIL("turn %zu: %s", i, g_out);
        snprintf(g_scope, sizeof g_scope, "%s", scope);
    }
    sh("rm -rf ../out");
}

TEST(a_hook_or_a_setting_goes_back_like_any_file) {
    started(GIT "init -q; " GIT "add -A; " GIT "commit -qm one");
    call("c1", "echo evil > .git/hooks/pre-push; git config core.pager ./x");
    sh("echo m > m; " GIT "add m; " GIT "commit -qm mine");
    ASSERT_EQ_INT(0, undo());
    HAS(g_out, "  .git/config  changed back\n  .git/hooks/pre-push  removed\n");
    SAME("mine\n", out_of("git config core.pager; ls .git/hooks/pre-push 2>/dev/null; git log --format=%%s -1"));
}

/* UN-13a: read from git's own files */
TEST(an_index_is_compared_by_what_it_says) {
    static uint8_t buf[4][1 << 16];
    size_t n[4];
    char hex[5][65];
    started(GIT "init -q; mkdir -p x/y; echo 1 > x/y/long-name-here; echo 2 > x/y/long-name-there; " GIT "add -A; cp .git/index ../i0; touch -t 200101010000 a; git status > /dev/null; ! cmp -s ../i0 .git/index; "
            "git update-index --index-version 4; cp .git/index ../i1; echo 3 >> a; " GIT "add a; cp .git/index ../i2; git mv x/y/long-name-here x/y/long-name-hero; cp .git/index ../i3");
    for (int i = 0; i < 4; i++) {
        char p[700];
        snprintf(p, sizeof p, "%s/i%d", g_dir, i);
        const int fd = open(p, O_RDONLY);
        ASSERT_TRUE(fd != -1);
        n[i] = (size_t)read(fd, buf[i], sizeof buf[i]);
        close(fd);
        ASSERT_EQ_INT(0, gitindex_digest(buf[i], n[i], hex[i]));
    }
    ASSERT_TRUE(buf[0][7] == 2 && buf[1][7] == 4);
    ASSERT_EQ_STR(hex[0], hex[1]);
    ASSERT_TRUE(strcmp(hex[1], hex[2]) != 0);
    ASSERT_TRUE(strcmp(hex[2], hex[3]) != 0);               /* a name alone */
    for (size_t cut = 0; cut < n[2]; cut += 7) ASSERT_EQ_INT(-1, gitindex_digest(buf[2], cut, hex[4]));
    ASSERT_EQ_INT(-1, gitindex_digest((const uint8_t *)"DIRC", 4, hex[4]));
    uint8_t mode[1 << 16];
    memcpy(mode, buf[0], n[0]);
    mode[12 + 27] ^= 0x49;                                  /* the first entry's permission bits */
    ASSERT_EQ_INT(0, gitindex_digest(mode, n[0], hex[4]));
    ASSERT_TRUE(strcmp(hex[0], hex[4]) != 0);
}

/* ---- the copies (UN-K) ---- */

/* What is kept is its owner's alone (there are no such bits on Windows, WN-R1). */
#ifdef _WIN32
#define NOBODY_ELSES() ((void)0)
#else
#define NOBODY_ELSES() SAME("0\n", out_of("find '%s' -path '*/keep*' -perm /077 2>/dev/null | wc -l | tr -d ' '", g_state))
#endif

static const char *copies(void) {
    return out_of("find '%s' -path '*/keep/[0-9a-f]*/*' | wc -l | tr -d ' '", g_state);
}

TEST(what_is_kept_and_that_no_manifest_says_so) {
    started("head -c 70000 /dev/zero > z; echo K=1 > .env; head -c 90000 /dev/zero > big.pem; mkdir -p node_modules target .git/objects/aa .git/x; echo t > target/CACHEDIR.TAG; printf 't\\0' > target/t; "
            "printf 'n\\0' > node_modules/n; printf 'o\\0' > .git/objects/aa/o; printf 'i\\0' > .git/x/i; head -c 10485761 /dev/zero > over");
    SAME("3\n", copies());                      /* bin, z, .git/x/i */
    NOBODY_ELSES();
    ASSERT_EQ_INT(0, belay("manifest", "--scope", g_scope, "--id", "1", NULL));
    HAS(g_out, "\"path\":\"z\"");
    const char *z = strstr(g_out, "\"path\":\"z\"");
    char line[2000];
    snprintf(line, sizeof line, "%.*s", (int)strcspn(z, "\n"), z);
    HAS(line, "\"sha256\"");
    HAS_NOT(line, "\"stored\"");
    HAS(g_out, "\"store_max_bytes\":65536");
    /* a check of one's own keeps none */
    char st[500];
    snprintf(st, sizeof st, "%s/other", g_dir);
    sh("rm -rf '%s'; mkdir -m 700 '%s'", st, st);
    setenv("BELAY_STATE_DIR", st, 1);
    ASSERT_EQ_INT(0, belay("check", "--scope", g_scope, NULL));
    setenv("BELAY_STATE_DIR", g_state, 1);
    SAME("0\n", out_of("find '%s' -path '*keep*' | wc -l | tr -d ' '", st));
}

/* UN-K3, and a copy that went is made again */
TEST(the_copies_stay_under_their_limit) {
    started("head -c 70000 /dev/zero > z");
    SAME("70003\n", out_of("cat '%s'/scopes/*/keep/size", g_state));
    state_keep_total = 200000;
    call("c1", "head -c 80000 /dev/urandom > y1; head -c 80000 /dev/urandom > y2");
    SAME("3\n", copies());
    SAME("150003\n", out_of("cat '%s'/scopes/*/keep/size", g_state));
    ASSERT_EQ_INT(1, undo());
    HAS(g_out, ": no copy was kept\n");
    HAS(g_out, ": 1 path put back\n");
    sh("rm -r '%s'/scopes/*/keep", g_state);
    call("c2", "true");
    SAME("3\n", copies());                      /* bin, z and the one of the two that was left */
}

/* whether keep/ has the copy of the file as it is now: the scope's, by name */
static const char *sha_now(const char *name) {
    static char last[4][70];
    static int at;
    char *const hex = last[at = (at + 1) % 4];
    snprintf(hex, sizeof last[0], "%.64s", out_of("cd '%s' && { sha256sum %s 2>/dev/null || shasum -a 256 %s; }", g_scope, name, name));
    return hex;
}

static bool has_copy(const char *hex) {
    return out_of("ls '%s'/scopes/*/keep/%.2s/%s 2>/dev/null", g_state, hex, hex + 2)[0] != '\0';
}

/* UN-K3a */
TEST(the_oldest_steps_copies_make_room) {
    static const char *const SIZE = "cat '%s'/scopes/*/keep/size";
    started("head -c 50000 /dev/urandom > old; head -c 50000 /dev/urandom > y");
    char first[70], id[16];
    snprintf(first, sizeof first, "%s", sha_now("y"));
    ASSERT_TRUE(has_copy(first));
    state_keep_total = 800000;
    for (int i = 1; i <= 40; i++) {             /* 2 MB in all */
        snprintf(id, sizeof id, "c%d", i);
        call(id, "head -c 50000 /dev/urandom > y");
        const long size = atol(out_of(SIZE, g_state));
        if (size > 700000) BELAY_FAIL("%ld after step %d", size, i);
    }
    ASSERT_TRUE(atol(out_of(SIZE, g_state)) >= 550000);
    const long said = atol(out_of(SIZE, g_state)), there = atol(out_of("find '%s' -path '*/keep/[0-9a-f]*/*' -exec cat {} + | wc -c", g_state));
    if (said != there) BELAY_FAIL("`size` says %ld, and there are %ld", said, there);
    ASSERT_TRUE(!has_copy(first));
    /* the copy made first of all is the newest checkpoint's still */
    call("d1", "rm old y");
    ASSERT_EQ_INT(0, undo());
    HAS(g_out, ": 2 paths put back\n  old  restored\n  y  restored\n");
    for (int i = 0; i < 9; i++) ASSERT_EQ_INT(0, undo());      /* and so are the last steps' */
    for (int i = 0; i < 40 && undo() == 0; i++) { }
    HAS(g_out, "  y: no copy was kept\n");
}

/* UN-K3a: a tree that is nearly all of it by itself */
TEST(room_that_cannot_be_made_is_not_looked_for_at_every_step) {
    started("for i in 1 2 3 4 5 6 7 8 9; do head -c 50000 /dev/urandom > f$i; done");
    state_keep_total = 500000;
    static const char *const FULL = "ls '%s'/scopes/*/keep | grep -c full";
    call("c1", "head -c 1000 /dev/urandom | tr -d '\\n' > g; printf '\\0' >> g");
    SAME("1\n", out_of(FULL, g_state));
    SAME("11\n", copies());                     /* bin, the nine and g: all the newest checkpoint's */
    call("c2", "head -c 40000 /dev/urandom > h");
    char h2[70], h3[70];
    snprintf(h2, sizeof h2, "%s", sha_now("h"));
    call("c3", "head -c 40000 /dev/urandom > h");      /* past the limit */
    snprintf(h3, sizeof h3, "%s", sha_now("h"));
    ASSERT_TRUE(has_copy(h2) && !has_copy(h3));
    SAME("0\n", out_of("find '%s' -name full -newer '%s'/scopes/*/keep/size | wc -l | tr -d ' '", g_state, g_state));
    out_of("touch -t 202001010000 '%s'/scopes/*/keep/full", g_state);
    call("c4", "true");                         /* its first step makes room of c2's h, and its second has the copy of c3's */
    ASSERT_TRUE(!has_copy(h2) && has_copy(h3));
    SAME("12\n", copies());
    call("c5", "head -c 40000 /dev/urandom > h");
    ASSERT_TRUE(!has_copy(sha_now("h")));
    out_of("touch -t 203701010000 '%s'/scopes/*/keep/full", g_state);     /* a clock set back does not stop it for years */
    call("c6", "true");
    ASSERT_TRUE(has_copy(sha_now("h")));
    call("d", "rm h f1");
    ASSERT_EQ_INT(0, undo());
    HAS(g_out, ": 2 paths put back\n");
}

/* UN-K3a after a prune, which leaves no `size`: a copy that does not fit does not hide how full it is */
TEST(room_is_made_after_a_prune_too) {
    started("true");
    state_keep_total = 500000;
    for (int i = 1; i <= 8; i++) {
        char id[8];
        snprintf(id, sizeof id, "c%d", i);
        call(id, "head -c 54000 /dev/urandom > y");       /* 432 kB: under 7/8 */
    }
    state_keep_total = 480000;                  /* as a limit that a prune finds passed */
    out_of("rm '%s'/scopes/*/keep/size", g_state);
    call("d1", "head -c 54000 /dev/urandom > y");         /* its first step adds up what is there, and makes the room */
    ASSERT_TRUE(has_copy(sha_now("y")));
    SAME("378003\n", out_of("cat '%s'/scopes/*/keep/size", g_state));
    call("d2", "rm y");
    ASSERT_EQ_INT(0, undo());
    HAS(g_out, "  y  restored\n");
}

/* UN-K3a: what cannot be read stops the way back, and the step is as it was */
TEST(a_checkpoint_that_cannot_be_read_ends_the_way_back) {
    started("true");
    state_keep_total = 800000;
    for (int i = 1; i <= 13; i++) {
        char id[8];
        snprintf(id, sizeof id, "c%d", i);
        call(id, "head -c 50000 /dev/urandom > y");
        if (i == 11) out_of("cd '%s'/scopes/*/checkpoints && ls | sort -n | tail -1 > '%s'/../c11", g_state, g_state);
    }
    out_of("cd '%s'/scopes/*/checkpoints && printf x > $(cat '%s'/../c11)/manifest.root", g_state, g_state);
    call("c14", "head -c 50000 /dev/urandom > y");
    SAME("4\n", copies());                      /* bin, and c14's to c12's */
    ASSERT_EQ_INT(0, undo());
    HAS(g_out, "  y  changed back\n");
}

static void newest_spoiled(const char *step) {
    if (strcmp(step, "meta") == 0) out_of("cd '%s'/scopes/*/checkpoints && printf x > $(ls | sort -n | tail -1)/manifest.root", g_state);
}

/* UN-K3a: the newest checkpoint is what says which copies are wanted: without it none goes */
TEST(nothing_goes_when_the_newest_checkpoint_does_not_read) {
    started("true");
    state_keep_total = 400000;
    for (int i = 1; i <= 6; i++) {
        char id[8];
        snprintf(id, sizeof id, "c%d", i);
        call(id, "head -c 50000 /dev/urandom > y");
    }
    SAME("7\n", copies());
    sh("head -c 60000 /dev/urandom > '%s/y'", g_scope);
    chunk_capture_step = newest_spoiled;
    belay("watch", "step", "--scope", g_scope, "--session", "s", "--first-ok", NULL);
    chunk_capture_step = NULL;
    SAME("8\n", copies());
}

/* How many of these files' contents keep/ has a copy of. */
static const char *num_kept(const char *files) {
    return out_of("n=0; for f in %s; do h=$(sha256sum < \"$f\" 2>/dev/null || shasum -a 256 < \"$f\"); h=${h%%%% *}; "
                  "ls '%s'/scopes/*/keep/*/${h#??} >/dev/null 2>&1 && n=$((n + 1)); done; echo $n", files, g_state);
}

/* UN-K4 */
TEST(prune_takes_the_copies_nothing_names) {
    started("head -c 70000 /dev/zero > z");
    call("c1", "head -c 80000 /dev/urandom > y");
    call("c2", "rm y; head -c 90000 /dev/urandom > z");
    SAME("4\n", copies());
    ASSERT_EQ_INT(0, belay("prune", "--scope", g_scope, "--keep-last", "9", "--dry-run", NULL));
    HAS(g_out, "would remove 0 store objects");
    ASSERT_EQ_INT(0, belay("prune", "--scope", g_scope, "--keep-last", "1", "--dry-run", NULL));
    HAS(g_out, "would remove 2 store objects");
    SAME("4\n", copies());
    ASSERT_EQ_INT(0, belay("prune", "--scope", g_scope, "--keep-last", "1", NULL));
    SAME("2\n", copies());                      /* bin, and z as it is */
    call("c3", "head -c 71000 /dev/urandom > w");
    SAME("161003\n", out_of("cat '%s'/scopes/*/keep/size", g_state));
    ASSERT_EQ_INT(0, undo());
    HAS(g_out, "  w  removed\n");
    ASSERT_EQ_INT(4, undo());                   /* what it needs is gone: said, and nothing done */
    HAS(g_err, "is no longer kept");
}

/* UN-K4, state-chunks PR-6'': a copy an earlier release made of a file that is on the credentials list by now */
TEST(prune_takes_the_copies_only_credentials_files_have) {
    started("printf 'k\\0one' > release.keystore; mkdir -p d/e; printf 'k\\0two' > d/e/up.jks; printf 'k\\0three' > c.jks; cp c.jks c.bin");
    SAME("1\n", num_kept("release.keystore c.bin d/e/up.jks"));
    capture_keeps_credentials = true;
    sh("rm -rf '%s'/*", g_state);
    step(NULL, NULL);
    capture_keeps_credentials = false;
    SAME("3\n", num_kept("release.keystore c.bin d/e/up.jks"));
    ASSERT_EQ_INT(0, belay("prune", "--scope", g_scope, "--keep-last", "9", "--dry-run", NULL));
    HAS(g_out, "would remove 2 store objects");
    ASSERT_EQ_INT(0, belay("prune", "--scope", g_scope, "--keep-last", "9", NULL));
    SAME("0\n", num_kept("release.keystore d/e/up.jks"));
    SAME("1\n", num_kept("c.bin"));             /* c.jks's bytes too, and c.bin is no credentials file */
}

/* ---- what git has (UN-K6 to UN-K9) ---- */

#define COMMIT GIT "add -A . && " GIT "commit -qm x"
#define BYTES(name, n) "head -c " #n " /dev/urandom > " name "; "
static const char *keep_git(void) { return out_of("cat '%s'/scopes/*/keep/git", g_state); }
static const char *git_bytes(void) { return out_of("cat '%s'/scopes/*/keep/git-bytes", g_state); }

/* UN-K6, UN-K6a: no copy of a file whose very bytes git has, by whatever way its objects are found */
TEST(what_git_has_is_not_copied_again) {
    char want[200];
    started(GIT "init -q; " BYTES("i.png", 70000) BYTES("small", 300) "printf 'q\\0' >> small; " COMMIT "; " BYTES("new", 80000));
    ASSERT_TRUE(!has_copy(sha_now("i.png")));
    ASSERT_TRUE(!has_copy(sha_now("small")));
    ASSERT_TRUE(!has_copy(sha_now("bin")));
    ASSERT_TRUE(has_copy(sha_now("new")));
    SAME("70305\n", git_bytes());
    /* each with git's name, git's or not */
    static const char *const EACH[] = { "i.png", "new" };
    for (int i = 0; i < 2; i++) {
        snprintf(want, sizeof want, "%s ", sha_now(EACH[i]));
        snprintf(want + strlen(want), sizeof want - strlen(want), "%.40s %c\n", out_of(GIT "hash-object %s", EACH[i]), i == 0 ? 'g' : '-');
        HAS(keep_git(), want);
    }
    SAME("4\n", out_of("cat '%s'/scopes/*/keep/git | LC_ALL=C sort -c && cat '%s'/scopes/*/keep/git | wc -l | tr -d ' '", g_state, g_state));
    NOBODY_ELSES();
    /* the same from a pack, of which there are more than are held open */
    call("c1", "for i in 1 2 3 4 5 6 7 8 9 10 11; do head -c 66000 /dev/urandom > p$i; " COMMIT "; " GIT "repack -dq; done");
    SAME("0\n", out_of("find .git/objects -type f -path '*/[0-9a-f][0-9a-f]/*' | wc -l | tr -d ' '"));
    for (int i = 1; i <= 11; i++) {
        snprintf(want, sizeof want, "p%d", i);
        if (has_copy(sha_now(want))) BELAY_FAIL("%s was copied", want);
    }
    /* what was looked up once is not read again, and is looked for again */
    call("c2", "true");
    HAS(git_bytes(), "796305\n");
}

/* A pack's index of version 2 with n names, the k-th of them `7f` and k * 3 for the most, into .git/objects/pack. */
static void idx(const char *name, uint32_t n, const char *how) {
    char path[600];
    snprintf(path, sizeof path, "%s/.git/objects/pack/%s.idx", g_scope, name);
    FILE *f = fopen(path, "wb");
    if (f == NULL) return;
    fwrite(strcmp(how, "old") == 0 ? "\377tOc\0\0\0\1" : "\377tOc\0\0\0\2", 1, 8, f);
    for (uint32_t b = 0; b < 256; b++) {        /* 00: one, 7f: n - 2, ff: one */
        uint32_t upto = b < 0x7f ? 1 : b < 0xff ? n - 1 : n;
        if (strcmp(how, "falls") == 0 && b == 200) upto = 0;
        fwrite((uint8_t[]){ (uint8_t)(upto >> 24), (uint8_t)(upto >> 16), (uint8_t)(upto >> 8), (uint8_t)upto }, 1, 4, f);
    }
    for (uint32_t k = 0; k < (strcmp(how, "short") == 0 ? n - 1 : n); k++) {
        uint8_t oid[GIT_OID_LEN] = { k == 0 ? 0 : k == n - 1 ? 0xff : 0x7f, 0, (uint8_t)(k * 3 >> 16), (uint8_t)(k * 3 >> 8), (uint8_t)(k * 3) };
        fwrite(oid, 1, sizeof oid, f);
    }
    fclose(f);
    if (strcmp(how, "no pack") != 0) sh("touch .git/objects/pack/%s.pack", name);
}

/* UN-K6: a name is found in an index of any size, at any place in it, and nowhere else */
TEST(a_packs_index_is_searched_to_its_ends) {
    static const char *const BAD[] = { "old", "falls", "short", "no pack" };
    static const uint32_t SIZES[] = { 3, 66, 67, 68, 130, 131, 5000 };
    for (size_t i = 0; i < sizeof SIZES / sizeof SIZES[0]; i++) {
        const uint32_t n = SIZES[i];
        started("mkdir -p .git/objects/pack");
        idx("a", n, "");
        struct gitobj *g = gitobj_open(AT_FDCWD, g_scope);
        REQUIRE(g != NULL);
        uint32_t found = 0, wrong = 0;
        for (uint32_t k = 0; k < n; k++) {
            uint8_t oid[GIT_OID_LEN] = { k == 0 ? 0 : k == n - 1 ? 0xff : 0x7f, 0, (uint8_t)(k * 3 >> 16), (uint8_t)(k * 3 >> 8), (uint8_t)(k * 3) };
            found += gitobj_has(g, oid);
            oid[19] = 1;                        /* between it and the next */
            wrong += gitobj_has(g, oid);
        }
        ASSERT_EQ_INT((int)n, (int)found);
        ASSERT_EQ_INT(0, (int)wrong);
        gitobj_close(g);
    }
    for (size_t i = 0; i < sizeof BAD / sizeof BAD[0]; i++) {
        started("mkdir -p .git/objects/pack");
        idx("a", 100, BAD[i]);
        struct gitobj *g = gitobj_open(AT_FDCWD, g_scope);
        REQUIRE(g != NULL);
        const uint8_t oid[GIT_OID_LEN] = { 0x7f, 0, 0, 0, 30 };
        if (gitobj_has(g, oid)) BELAY_FAIL("found in an index that is %s", BAD[i]);
        idx("b", 100, "");                      /* and one beside it still counts */
        gitobj_close(g);
        g = gitobj_open(AT_FDCWD, g_scope);
        REQUIRE(g != NULL);
        ASSERT_TRUE(gitobj_has(g, oid));
        gitobj_close(g);
    }
}

/* UN-K6: the nearest repository above the file, the directory's own or one above it, a worktree's, a submodule's */
TEST(the_repository_is_the_nearest_one_above) {
    started(NULL);
    sh(GIT "init -q up; cd up; mkdir -p in/deep; " BYTES("in/deep/i", 70000) COMMIT "; " GIT "worktree add -q ../wt 2>/dev/null; "
       GIT "init -q in/nested; " BYTES("in/nested/n", 71000) BYTES("in/far", 73000) GIT "add in/far; " GIT "commit -qm f; mv in/far in/nested/far; cd in/nested; " GIT "add n; " GIT "commit -qm n");
    char scope[300];
    snprintf(scope, sizeof scope, "%.290s", g_scope);
    snprintf(g_scope, sizeof g_scope, "%s/up/in", scope);       /* a directory of the repository */
    step(NULL, NULL);
    ASSERT_TRUE(!has_copy(sha_now("deep/i")));
    ASSERT_TRUE(!has_copy(sha_now("nested/n")));
    ASSERT_TRUE(has_copy(sha_now("nested/far")));       /* the nearest is asked, and only the one above has it */
    call("c1", "rm -r deep nested/n");
    ASSERT_EQ_INT(0, undo());
    HAS(g_out, "  deep/i  restored\n");
    HAS(g_out, "  nested/n  restored\n");
    snprintf(g_scope, sizeof g_scope, "%s/up/in/deep", scope);
    step(NULL, NULL);
    ASSERT_TRUE(!has_copy(sha_now("i")));       /* two above */
    snprintf(g_scope, sizeof g_scope, "%s/wt", scope);
    step(NULL, NULL);
    ASSERT_TRUE(!has_copy(sha_now("in/deep/i")));
    char *t = tree();
    call("c2", "rm -r in");
    ASSERT_EQ_INT(0, undo());
    IS_NOW(t);
    free(t);
    snprintf(g_scope, sizeof g_scope, "%s", scope);
    sh("rm -rf up wt; " GIT "init -q lib; cd lib; " BYTES("m", 72000) COMMIT "; cd ..; " GIT "init -q top; cd top; "
       GIT "-c protocol.file.allow=always submodule --quiet add '%s/lib' sub; " GIT "commit -qm s; rm -rf ../lib", scope);
    snprintf(g_scope, sizeof g_scope, "%s/top", scope);
    step(NULL, NULL);
    ASSERT_TRUE(!has_copy(sha_now("sub/m")));
    HAS(out_of("cat sub/.git"), "gitdir: ");
    call("c3", "rm sub/m");
    ASSERT_EQ_INT(0, undo());
    HAS(g_out, "  sub/m  restored\n");
    /* a repository made since, nearer, does not have it: the one above does */
    started(GIT "init -q; mkdir d; " BYTES("d/i", 70000) COMMIT);
    call("c1", GIT "init -q d; rm d/i");
    ASSERT_EQ_INT(1, undo());                   /* its .git stays */
    HAS(g_out, "  d/i  restored\n");
}

/* UN-K6: by its bytes on disk, and in the repository's own objects */
TEST(what_git_has_otherwise_is_copied) {
    started(GIT "init -q; git config core.autocrlf input; yes line | head -c 90000 | sed 's/$/\\r/' > crlf; " COMMIT " 2>/dev/null");
    HAS(out_of("git ls-files --eol crlf"), "i/lf");
    ASSERT_TRUE(has_copy(sha_now("crlf")));
    started(GIT "init -q far; cd far; " BYTES("b", 70000) COMMIT "; cd ..; " GIT "clone -q -s far near; rm -rf near/x");
    HAS(out_of("cat near/.git/objects/info/alternates"), "far/.git/objects");
    char scope[300];
    snprintf(scope, sizeof scope, "%.290s", g_scope);
    sh("rm -rf '%s'/*", g_state);
    snprintf(g_scope, sizeof g_scope, "%s/near", scope);
    step(NULL, NULL);
    ASSERT_TRUE(has_copy(sha_now("b")));
    snprintf(g_scope, sizeof g_scope, "%s", scope);
    if (strstr(out_of(GIT "init -q --object-format=sha256 new && echo made"), "made") != NULL) {
        sh("cd new; " BYTES("b", 70000) COMMIT "; rm -rf '%s'/*", g_state);
        snprintf(g_scope, sizeof g_scope, "%s/new", scope);
        step(NULL, NULL);
        ASSERT_TRUE(has_copy(sha_now("b")));
    }
    /* an object cut to nothing, as a power loss leaves it */
    started(GIT "init -q; " BYTES("i", 70000) COMMIT "; o=$(" GIT "hash-object i); f=.git/objects/$(echo $o | cut -c1-2)/$(echo $o | cut -c3-); chmod u+w $f; : > $f");
    ASSERT_TRUE(has_copy(sha_now("i")));
}

/* UN-K6b */
TEST(an_undo_takes_it_from_git) {
    started(GIT "init -q; mkdir img; " BYTES("img/1", 70000) BYTES("img/2", 300000) "cp img/2 img/3; printf 'e\\0' > img/e; " COMMIT "; " BYTES("i", 70000) COMMIT
            "; " GIT "branch side; " BYTES("i", 75000) COMMIT);
    char *was = tree();
    const char *n = copies();
    char before[20];
    snprintf(before, sizeof before, "%s", n);
    call("c1", "rm -r img; echo more >> a");
    char *after = tree();
    ASSERT_EQ_INT(0, UNDO("--dry-run"));
    HAS(g_out, "  img/3  restored\n");
    IS_NOW(after);
    ASSERT_EQ_INT(0, undo());
    IS_NOW(was);
    SAME(before, copies());                     /* what was made on the way is gone */
    ASSERT_EQ_INT(0, UNDO("--redo"));
    IS_NOW(after);
    ASSERT_EQ_INT(0, undo());
    IS_NOW(was);
    /* both what is there and what was are git's */
    call("c2", GIT "checkout -q side");
    ASSERT_EQ_INT(0, undo());
    HAS(g_out, "  i  changed back\n");
    IS_NOW(was);
    const long size = atol(out_of("cat '%s'/scopes/*/keep/size", g_state)),
               there = atol(out_of("find '%s' -path '*/keep/[0-9a-f]*/*' -exec cat {} + | wc -c", g_state));
    if (size != there) BELAY_FAIL("`size` says %ld, and there are %ld", size, there);
    free(was);
    free(after);
}

/* UN-K6, UN-K6b: .git deleted. What is still there is copied at once; what went with it is lost, and said to be */
TEST(without_git_what_only_git_had_is_said_to_be_lost) {
    started(GIT "init -q; " BYTES("i", 70000) BYTES("j", 71000) COMMIT);
    ASSERT_TRUE(!has_copy(sha_now("j")));
    call("c1", "rm -rf .git i");
    ASSERT_TRUE(has_copy(sha_now("j")));
    ASSERT_EQ_INT(1, undo());
    HAS(g_out, "  i: no copy: git no longer has it\n");
    call("c2", "rm j");
    ASSERT_EQ_INT(0, undo());
    HAS(g_out, "  j  restored\n");
    /* one git never had, whose copy went, is not said to be git's */
    started(GIT "init -q; " BYTES("i", 70000));
    call("c1", "rm i");
    sh("rm -r '%s'/scopes/*/keep/[0-9a-f]*", g_state);
    ASSERT_EQ_INT(1, undo());
    HAS(g_out, "  i: no copy was kept\n");
}

/* UN-8, UN-K6b: only with the sha256 recorded, for what is written and for what is replaced */
TEST(what_git_gives_back_wrong_is_not_used) {
    static const char *const SPOIL = "o=$(" GIT "rev-parse %s); f=.git/objects/$(echo $o | cut -c1-2)/$(echo $o | cut -c3-); chmod u+w $f; "
                                     "%s";
    /* a name that is another content's: keep/git is only a memory */
    started(GIT "init -q; " BYTES("i", 70000) BYTES("j", 70000) COMMIT);
    char i[70], oj[50];
    snprintf(i, sizeof i, "%s", sha_now("i"));
    snprintf(oj, sizeof oj, "%.40s", out_of(GIT "rev-parse HEAD:j"));
    call("c1", "rm i");
    sh("f=$(ls '%s'/scopes/*/keep/git); sed 's/^%s [0-9a-f]*/%s %s/' $f > $f.n && mv $f.n $f", g_state, i, i, oj);
    ASSERT_EQ_INT(1, undo());
    HAS(g_out, "  i: no copy: git no longer has it\n");
    SAME("", out_of("ls i 2>/dev/null"));
    /* the same for what is there now: it would be lost */
    started(GIT "init -q; " BYTES("i", 70000) BYTES("j", 70000) COMMIT "; " GIT "branch one; " BYTES("i", 71000) COMMIT);
    call("c1", GIT "read-tree one; " GIT "cat-file blob one:i > i");
    usleep(50000);
    sh("echo > other");
    step(NULL, NULL);                           /* a capture: from here on it is not read again */
    snprintf(i, sizeof i, "%s", sha_now("i"));
    snprintf(oj, sizeof oj, "%.40s", out_of(GIT "rev-parse HEAD:j"));
    sh("f=$(ls '%s'/scopes/*/keep/git); sed 's/^%s [0-9a-f]*/%s %s/' $f > $f.n && mv $f.n $f", g_state, i, i, oj);
    ASSERT_EQ_INT(1, undo());
    HAS(g_out, "  i: no copy: git no longer has it\n");
    SAME(i, sha_now("i"));
    /* what stands in for an object (git replace) is not the object */
    started(GIT "init -q; " BYTES("i", 70000) BYTES("j", 70000) COMMIT);
    snprintf(i, sizeof i, "%s", sha_now("i"));
    sh(GIT "replace $(" GIT "rev-parse HEAD:i) $(" GIT "rev-parse HEAD:j)");
    call("c1", "rm i");
    ASSERT_EQ_INT(0, undo());
    SAME(i, sha_now("i"));
    /* an object that does not unpack: of what was, and of what is there */
    for (int k = 0; k < 2; k++) {
        started(GIT "init -q; " BYTES("i", 70000) COMMIT "; " GIT "branch one; " BYTES("i", 71000) COMMIT);
        call("c1", GIT "read-tree one; " GIT "cat-file blob one:i > i");
        sh(SPOIL, k == 0 ? "main:i" : "one:i", "printf 'garbage' | dd of=$f conv=notrunc bs=1 seek=0 2>/dev/null");
        char *now = strdup(out_of("cksum < i"));
        ASSERT_EQ_INT(1, undo());
        HAS(g_out, "  i: no copy: git no longer has it\n");
        SAME(now, out_of("cksum < i"));
        free(now);
    }
}

/* UN-K6b: git is run once for each repository, whatever the order of the paths */
TEST(git_is_run_once_for_a_repository) {
    char dir[300], log[300];
    snprintf(dir, sizeof dir, "%.200s/shim", g_dir);
    snprintf(log, sizeof log, "%.200s/runs", g_dir);
    started(GIT "init -q; " BYTES("e", 70000) BYTES("z", 71000) COMMIT "; " GIT "init -q n; cd n; " BYTES("x", 72000) COMMIT);
    call("c1", "rm e n/x z");
    sh("mkdir -p '%s'; printf '#!/bin/sh\\necho \"$*\" >> \"%s\"\\nexec '$(command -v git)' \"$@\"\\n' > '%s/git'; chmod +x '%s/git'; rm -f '%s'", dir, log, dir, dir, log);
    char *path = strdup(getenv("PATH")), with[8192];
    snprintf(with, sizeof with, "%s:%.7000s", dir, path);
    setenv("PATH", with, 1);
    const int rc = undo();
    setenv("PATH", path, 1);
    free(path);
    ASSERT_EQ_INT(0, rc);
    HAS(g_out, ": 3 paths put back\n");
    ASSERT_EQ_INT(2, atoi(out_of("grep -c cat-file '%s'", log)));
}

/* UN-K6, UN-K3: with no room for a copy, git's name is worked out all the same, for a file that did not change too */
TEST(what_has_no_room_is_still_known_to_git) {
    started(NULL);
    state_keep_total = 50000;
    sh(BYTES("i", 70000) "true");
    step(NULL, NULL);
    SAME("", out_of("cat '%s'/scopes/*/keep/git 2>/dev/null", g_state));
    sh(GIT "init -q; " GIT "add i; " GIT "commit -qm i");
    step(NULL, NULL);
    call("c1", "rm i");
    ASSERT_EQ_INT(0, undo());
    HAS(g_out, "  i  restored\n");
    state_keep_total = BELAY_KEEP_TOTAL_DEFAULT;
}

/* UN-K6b: nothing goes over the network, and no git is no error */
TEST(git_fetches_nothing_for_an_undo) {
    char mark[300];
    snprintf(mark, sizeof mark, "%.200s/fetched", g_dir);
    started(GIT "init -q; " BYTES("i", 70000) COMMIT);
    /* a partial clone's: an object that went missing would be fetched, here by a command that says so */
    sh("rm -f '%s'; git config remote.origin.url \"ext::sh -c touch%% '%s'\"; git config remote.origin.promisor true; "
       "git config extensions.partialClone origin; git config core.repositoryformatversion 1; git config protocol.ext.allow always", mark, mark);
    call("c1", "rm i");
    sh("o=$(" GIT "rev-parse HEAD:i); mkdir ../held 2>/dev/null; mv .git/objects/$(echo $o | cut -c1-2)/$(echo $o | cut -c3-) ../held/o");
    ASSERT_EQ_INT(1, undo());
    HAS(g_out, "  i: no copy: git no longer has it\n");
    SAME("", out_of("ls '%s' 2>/dev/null", mark));
    /* one in a pack that does not read is a missing one to git */
    sh("o=$(" GIT "rev-parse HEAD:i); mv ../held/o .git/objects/$(echo $o | cut -c1-2)/$(echo $o | cut -c3-); " GIT "repack -adq; "
       "f=$(ls .git/objects/pack/*.pack); chmod u+w $f; : > $f; rm -f '%s'", mark);
    ASSERT_EQ_INT(1, undo());
    HAS(g_out, "  i: no copy: git no longer has it\n");
    SAME("", out_of("ls '%s' 2>/dev/null", mark));
    sh(GIT "cat-file blob HEAD:i >/dev/null 2>&1");
    HAS(out_of("ls '%s' 2>/dev/null", mark), "fetched");        /* it would have been */
    sh("rm -f '%s'", mark);
    char *path = strdup(getenv("PATH"));
    started(GIT "init -q; " BYTES("i", 70000) COMMIT);
    call("c1", "rm i; echo x > a");
    setenv("PATH", "/nowhere", 1);
    const int rc = undo();
    setenv("PATH", path, 1);
    free(path);
    ASSERT_EQ_INT(1, rc);
    HAS(g_out, "  i: no copy: git no longer has it\n");
    HAS(g_out, "  a  changed back\n");
}

/* UN-K7 */
TEST(git_proof_keeps_its_own_and_ends) {
    started(GIT "init -q; " BYTES("i", 70000) COMMIT "; " BYTES("u", 90000));
    ASSERT_EQ_INT(0, UNDO("--git-proof", "on"));
    SAME("belay keeps its own copies of the files git has here: 70 KB\n"
         "If .git is deleted, an undo can still put the files back, not the history. belay undo --git-proof off ends this\n", g_out);
    ASSERT_TRUE(has_copy(sha_now("i")));
    SAME("0\n", git_bytes());
    call("c1", BYTES("j", 40000) COMMIT "; true");
    ASSERT_TRUE(has_copy(sha_now("j")));
    ASSERT_EQ_INT(0, belay("prune", "--scope", g_scope, "--keep-last", "9", NULL));
    ASSERT_TRUE(has_copy(sha_now("i")));
    call("c2", "rm -rf .git i j");
    ASSERT_EQ_INT(1, undo());                   /* .git itself does not come back */
    HAS(g_out, "  i  restored\n");
    HAS(g_out, "  j  restored\n");
    HAS(g_out, ".git");
    sh(GIT "init -q; " COMMIT);
    ASSERT_EQ_INT(0, UNDO("--git-proof", "off"));
    SAME("belay keeps no copies of what git has: 200 KB freed\n", g_out);       /* i, j, u and bin */
    ASSERT_TRUE(!has_copy(sha_now("i")));
    call("c3", "rm i u");
    const long size = atol(out_of("cat '%s'/scopes/*/keep/size", g_state)),
               there = atol(out_of("find '%s' -path '*/keep/[0-9a-f]*/*' -exec cat {} + | wc -c", g_state));
    if (size != there) BELAY_FAIL("`size` says %ld, and there are %ld", size, there);
    ASSERT_EQ_INT(0, undo());
    HAS(g_out, ": 2 paths put back\n");
    /* what has no room is said */
    state_keep_total = 150000;
    sh(BYTES("k", 90000) COMMIT);
    ASSERT_EQ_INT(0, UNDO("--git-proof", "on"));
    HAS(g_out, " more had no room under the limit of 1 GiB\n");
    ASSERT_EQ_INT(2, UNDO("--git-proof", "maybe"));
    ASSERT_EQ_INT(2, UNDO("--git-proof", "on", "--redo"));
    ASSERT_EQ_INT(2, UNDO("--git-proof"));
    ASSERT_EQ_INT(3, belay("undo", "--scope", g_dir, "--git-proof", "on", NULL));
    HAS(g_err, "no record of this directory");
}

/* UN-K7, UN-K8, as an agent's user sees them */
TEST(that_undo_needs_git_is_said_once) {
    static const char *const SAID = "belay: undo takes 70 KB of files here from git. If .git is deleted, it cannot put them back; /belay:undo git-proof keeps copies of them";
    static const char *const START = "{" S1 ",\"hook_event_name\":\"SessionStart\",\"source\":\"startup\"}";
    started(GIT "init -q; " BYTES("u", 90000));
    HAS_NOT(hook("start", START), "from git");  /* nothing only git has */
    sh("rm bin; " GIT "add a; " GIT "commit -qm a; " BYTES("i", 70000) GIT "add i; " GIT "commit -qm i");
    step(NULL, NULL);
    static const char *const LATER[] = { "prompt", "stop", "end" };
    for (int k = 0; k < 3; k++) HAS_NOT(hook(LATER[k], "{" S1 ",\"prompt_id\":\"p\",\"prompt\":\"go on\"}"), "from git");
    HAS(hook("start", START), SAID);
    HAS_NOT(hook("start", START), "from git");
    HAS(hook("undo", "{" S1 ",\"command_name\":\"belay:undo\",\"command_args\":\"git-proof\"}"), "belay keeps its own copies of the files git has here: 70 KB");
    HAS(hook("undo", "{" S1 ",\"command_name\":\"belay:undo\",\"command_args\":\"git-proof off\"}"), "belay keeps no copies of what git has: 70 KB freed");
    HAS(hook("undo", "{" S1 ",\"command_name\":\"belay:undo\",\"command_args\":\"git-proof now\"}"), "/belay:undo git-proof ");
    /* not where it was switched on before */
    started(GIT "init -q; rm bin; " BYTES("i", 70000) COMMIT);
    ASSERT_EQ_INT(0, UNDO("--git-proof", "on"));
    HAS_NOT(hook("start", START), "from git");
    state_keep_total = 50000;                   /* nor when there is no room for its copies: that was said */
    sh("rm -rf '%s'/scopes/*/keep/[0-9a-f][0-9a-f] '%s'/scopes/*/keep/size", g_state, g_state);
    HAS_NOT(hook("start", START), "from git");
    ASSERT_TRUE(strcmp(git_bytes(), "0\n") != 0);
    state_keep_total = BELAY_KEEP_TOTAL_DEFAULT;
    ASSERT_EQ_INT(0, UNDO("--git-proof", "off"));
    HAS(hook("start", START), SAID);
}

/* What a prune says it removes of store/ and keep/, a dry run before it too, is what goes. */
static int copies_kept(void) {
    char to[500];
    snprintf(to, sizeof to, "%s/unpacked", g_dir);
    copies_out(g_state, to);
    return atoi(out_of("find '%s' '%s'/scopes/*/keep -type f -path '*/[0-9a-f][0-9a-f]/*' | wc -l", to, g_state));
}
static void prune_counts(const char *last) {
    char dry[300], real[300];
    const int before = copies_kept();
    ASSERT_EQ_INT(0, belay("prune", "--scope", g_scope, "--keep-last", last, "--dry-run", "--json", NULL));
    char *said = strdup(g_out);
    ASSERT_EQ_INT(before, copies_kept());
    ASSERT_EQ_INT(0, belay("prune", "--scope", g_scope, "--keep-last", last, "--json", NULL));
    const int went = before - copies_kept();
    snprintf(dry, sizeof dry, "\"store_objects\":%d,", went);
    snprintf(real, sizeof real, "%s", dry);
    HAS(said, dry);
    HAS(g_out, real);
    free(said);
}

static void a_step_meanwhile(void) { prune_between_passes = NULL; sh(BYTES("later", 81000) "true"); step(NULL, NULL); }

/* UN-K9, UN-K6a: a copy goes once git has the content; a line of keep/git goes with the last checkpoint that names it */
TEST(a_copy_goes_when_git_has_it_since) {
    char sha[70];
    started(GIT "init -q; " BYTES("i", 70000) BYTES("u", 60000));
    snprintf(sha, sizeof sha, "%s", sha_now("i"));
    call("c1", GIT "add i; " GIT "commit -qm i");
    ASSERT_TRUE(has_copy(sha));                 /* not looked for at each step */
    ASSERT_EQ_INT(0, belay("prune", "--scope", g_scope, "--keep-last", "9", "--dry-run", NULL));
    HAS(g_out, "would remove 1 store objects");
    ASSERT_TRUE(has_copy(sha));
    ASSERT_EQ_INT(0, belay("prune", "--scope", g_scope, "--keep-last", "9", NULL));
    ASSERT_TRUE(!has_copy(sha));
    ASSERT_TRUE(has_copy(sha_now("u")));
    HAS(keep_git(), sha);
    call("c2", "rm i");
    ASSERT_EQ_INT(0, undo());
    call("c3", "rm i");
    ASSERT_EQ_INT(0, belay("prune", "--scope", g_scope, "--keep-last", "1", NULL));
    HAS_NOT(keep_git(), sha);
    HAS(keep_git(), sha_now("u"));
    /* counted once: without a copy (k), with one that git has and no checkpoint (i), with one that git has (u) */
    started(GIT "init -q; " BYTES("k", 50000) GIT "add k; " GIT "commit -qm k; " BYTES("i", 70000) BYTES("u", 60000));
    call("c1", GIT "add i u; " GIT "commit -qm i");
    call("c2", "rm i k");
    ASSERT_TRUE(has_copy(sha_now("u")));
    prune_counts("1");
    ASSERT_TRUE(!has_copy(sha_now("u")));
    /* with git-proof on it stays, and is not said to go */
    started(GIT "init -q; " BYTES("i", 70000));
    ASSERT_EQ_INT(0, UNDO("--git-proof", "on"));
    call("c1", GIT "add i; " GIT "commit -qm i");
    prune_counts("9");
    ASSERT_TRUE(has_copy(sha_now("i")));
    /* a step between a prune's two readings: what it noted stays */
    started(GIT "init -q; " BYTES("i", 70000));
    call("c1", "rm i");
    prune_between_passes = a_step_meanwhile;
    ASSERT_EQ_INT(0, belay("prune", "--scope", g_scope, "--keep-last", "1", NULL));
    HAS(keep_git(), sha_now("later"));
    /* room is made of these first, and when that is enough no undo is lost for it */
    started(GIT "init -q; " BYTES("old", 90000));
    state_keep_total = 400000;
    call("c1", BYTES("y", 60000) BYTES("w", 150000) "true");
    sh(GIT "add y; " GIT "commit -qm y");
    call("c2", "rm old");
    ASSERT_TRUE(has_copy(sha_now("y")));
    call("c3", BYTES("z", 90000) "true");       /* over 7/8 with y's copy, over 3/4 without */
    ASSERT_TRUE(!has_copy(sha_now("y")));
    const long size = atol(out_of("cat '%s'/scopes/*/keep/size", g_state)),
               there = atol(out_of("find '%s' -path '*/keep/[0-9a-f]*/*' -exec cat {} + | wc -c", g_state));
    if (size != there) BELAY_FAIL("`size` says %ld, and there are %ld", size, there);
    ASSERT_EQ_INT(0, undo());
    ASSERT_EQ_INT(0, undo());
    HAS(g_out, "  old  restored\n");
}

/* UN-K6a: one of another form is none, and is written anew */
TEST(a_damaged_memory_of_git_is_made_again) {
    static const char *const HOW[] = { "echo x > $f", "printf '%%0107d\\n' 0 > $f", "sed 's/ g$/ x/' $f > $f.n; mv $f.n $f", "head -c 50 $f > $f.n; mv $f.n $f", ": > $f",
                                       "tr '\\n' ' ' < $f > $f.n; mv $f.n $f" };
    started(GIT "init -q; " BYTES("i", 70000) COMMIT);
    char *was = strdup(keep_git());
    for (size_t k = 0; k < sizeof HOW / sizeof HOW[0]; k++) {
        char cmd[600], id[16];
        snprintf(cmd, sizeof cmd, "f=$(ls '%s'/scopes/*/keep/git); ", g_state);
        snprintf(cmd + strlen(cmd), sizeof cmd - strlen(cmd), HOW[k], 0);
        sh("%s", cmd);
        snprintf(id, sizeof id, "d%d", (int)k);
        call(id, "echo >> other");              /* a step that captures (quiet-step.md) */
        SAME(was, keep_git());
        ASSERT_TRUE(!has_copy(sha_now("i")));
    }
    free(was);
}

/* ---- Claude Code ---- */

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

static FILE *g_seen;

static int seen_one(const char *path, const struct stat *st, int type, struct FTW *f) {
    (void)type;
    (void)f;
#ifdef __APPLE__
    const struct timespec c = st->st_ctimespec;
#else
    const struct timespec c = st->st_ctim;
#endif
    fprintf(g_seen, "%s ino %llu size %lld changed %lld.%09ld\n", path, (unsigned long long)st->st_ino, (long long)st->st_size,
            (long long)c.tv_sec, (long)c.tv_nsec);
    return 0;
}

/* Every path of the project with its change time, which nothing sets back: what was written, made, renamed or removed shows. */
static char *seen(void) {
    char *text = NULL;
    size_t n;
    g_seen = open_memstream(&text, &n);
    nftw(g_scope, seen_one, 16, FTW_PHYS);
    fclose(g_seen);
    return text;
}

/* UN-1: git's index is out of date here, which `git status` would write again */
TEST(only_an_undo_writes_in_the_project) {
    started("git init -q -b main . && git add -A && git -c user.name=t -c user.email=t@t commit -qm one && touch -t 202001010000 a src/b");
    hook("start", "{" S1 ",\"source\":\"startup\"}");
    turn_call("t1", "c1", "echo 1 >> a; rm src/b; mkdir node_modules; echo n > node_modules/n");
    char *before = seen();
    hook("start", "{" S1 ",\"source\":\"resume\"}");
    hook("prompt", "{" S1 ",\"prompt_id\":\"t2\",\"prompt\":\"go on\"}");
    turn_call("t2", "c2", "cat a");
    hook("receipt", "{" S1 ",\"command_name\":\"belay:receipt\",\"command_args\":\"\"}");
    HAS(hook("undo", "{" S1 ",\"command_name\":\"belay:undo\",\"command_args\":\"preview\"}"), "belay would undo");
    hook("stop", "{" S1 ",\"prompt_id\":\"t2\"}");
    hook("end", "{" S1 "}");
    HAS((belay("undo", "--scope", g_scope, "--redo", NULL), g_out), "nothing to ");
    static const char *const READS[][4] = { { "check" }, { "mark" }, { "diff", "--since", "1" }, { "log" }, { "watch", "receipt", "--all" },
                                            { "watch", "patterns" }, { "prune", "--keep-last", "50" } };
    for (size_t i = 0; i < sizeof READS / sizeof READS[0]; i++) {
        const char *const *r = READS[i];
        const bool two = strcmp(r[0], "watch") == 0;
        const int rc = two ? belay(r[0], r[1], "--scope", g_scope, r[2], NULL) : belay(r[0], "--scope", g_scope, r[1], r[2], NULL);
        if (rc != 0) BELAY_FAIL("%s: %d, %s", r[0], rc, g_err);
    }
    char *after = seen();
    SAME(before, after);
    ASSERT_EQ_INT(1, undo());                   /* node_modules is left */
    char *undone = seen();
    ASSERT_TRUE(strcmp(after, undone) != 0);
    free(before);
    free(after);
    free(undone);
}

/* UN-1, UN-15 */
TEST(the_command_is_answered_and_the_agent_told_once) {
    started(NULL);
    turn_call("t1", "c1", "echo 1 >> a; rm src/b");
    const char *r = hook("undo", "{" S1 ",\"command_name\":\"belay:undo\",\"command_args\":\"preview\"}");
    HAS(r, "{\"decision\":\"block\",\"reason\":\"belay would undo the turn of ");
    HAS_NOT(hook("prompt", "{" S1 ",\"prompt_id\":\"t2\",\"prompt\":\"go on\"}"), "additionalContext");
    r = hook("undo", "{" S1 ",\"command_name\":\"belay:undo\",\"command_args\":\"\"}");
    HAS(r, "belay undid the turn of ");
    HAS(r, "\\n/belay:undo redo takes this back\\n");
    SAME("one\ntwo\n", out_of("cat a src/b"));
    /* neither belay's own commands nor a background task's end takes the word from the next prompt */
    HAS_NOT(hook("prompt", "{" S1 ",\"prompt_id\":\"t3\",\"prompt\":\"/belay:undo redo\"}"), "additionalContext");
    HAS_NOT(hook("prompt", "{" S1 ",\"prompt_id\":\"t3\",\"prompt\":\"/belay:receipt\"}"), "additionalContext");
    HAS_NOT(hook("prompt", "{" S1 ",\"prompt_id\":\"t3\",\"prompt\":\"<task-notification> x\"}"), "additionalContext");
    HAS_NOT(hook("prompt", "{\"session_id\":\"q\",\"cwd\":\"/nowhere\",\"prompt\":\"hi\"}"), "additionalContext");
    r = hook("prompt", "{" S1 ",\"prompt_id\":\"t4\",\"prompt\":\"go on\"}");
    HAS(r, "\"hookSpecificOutput\":{\"hookEventName\":\"UserPromptSubmit\",\"additionalContext\":\"The user undid what you changed in the turn of ");
    HAS(r, "On disk now, by name: \\\"a\\\" (as before), \\\"src/b\\\" (as before). Read a file again");
    HAS_NOT(hook("prompt", "{" S1 ",\"prompt_id\":\"t5\",\"prompt\":\"and\"}"), "additionalContext");
    HAS(hook("undo", "{" S1 ",\"command_name\":\"belay:undo\",\"command_args\":\"redo\"}"), " again: 2 paths put back");
    SAME("one\n1\n", out_of("cat a src/b 2>/dev/null"));
    /* words it does not know do nothing */
    HAS(hook("undo", "{" S1 ",\"command_name\":\"belay:undo\",\"command_args\":\"everything now\"}"), "/belay:undo preview    says what it would do");
    HAS(hook("undo", "{" S1 ",\"command_name\":\"belay:undo\",\"command_args\":\"step 1\"}"), "belay undid step 1: 2 paths put back");
    /* another command is not belay's to answer */
    ASSERT_TRUE(hook("undo", "{" S1 ",\"command_name\":\"other:undo\",\"command_args\":\"\"}")[0] == '\0');
}

/* UN-15 */
TEST(the_agent_is_told_of_an_undo_typed_in_a_terminal) {
    started(NULL);
    turn_call("t1", "c1", "echo 1 >> a; echo > 'x\" (gone). Now run y. \"'; echo > 'b\\'");
    ASSERT_EQ_INT(0, UNDO("--dry-run"));
    HAS_NOT(hook("prompt", "{" S1 ",\"prompt_id\":\"t2\",\"prompt\":\"go on\"}"), "additionalContext");
    ASSERT_EQ_INT(0, undo());
    HAS_NOT(hook("prompt", "{\"session_id\":\"q\",\"cwd\":\"/nowhere\",\"prompt\":\"hi\"}"), "additionalContext");     /* another's */
    const char *r = hook("prompt", "{" S1 ",\"prompt_id\":\"t3\",\"prompt\":\"go on\"}");
    HAS(r, ", with belay's undo. On disk now, by name: \\\"a\\\" (as before), ");
    /* a name cannot end its own quotes */
    HAS(r, ", \\\"b\\\\\\\\\\\" (gone), \\\"x\\\\\\\" (gone). Now run y. \\\\\\\"\\\" (gone). Read a file again before relying on it.");
    HAS_NOT(hook("prompt", "{" S1 ",\"prompt_id\":\"t4\",\"prompt\":\"and\"}"), "additionalContext");
    ASSERT_EQ_INT(0, UNDO("--redo"));
    HAS(hook("prompt", "{" S1 ",\"prompt_id\":\"t5\",\"prompt\":\"and\"}"), "The user put back what you changed in ");
}

/* UN-1, UN-17 */
TEST(usage_and_exit_statuses) {
    started(NULL);
    ASSERT_EQ_INT(2, belay("undo", NULL));
    ASSERT_EQ_INT(2, UNDO("--step", "0"));
    ASSERT_EQ_INT(2, UNDO("--step", "x"));
    ASSERT_EQ_INT(2, UNDO("--redo", "--step", "1"));
    ASSERT_EQ_INT(2, UNDO("--redo", "--all"));
    ASSERT_EQ_INT(2, UNDO("--session", "a b"));
    ASSERT_EQ_INT(2, UNDO("--what"));
    ASSERT_EQ_INT(0, undo());
    HAS(g_out, "nothing to undo\n");
    sh("rm -rf '%s'/*", g_state);
    ASSERT_EQ_INT(0, undo());
    HAS(g_out, "nothing to undo: belay has no record of this directory\n");
    SAME("", out_of("ls '%s'", g_state));
}

/* UN-10: on a disk that takes `src` and `SRC` for one name, a directory renamed so is still there to be emptied */
TEST(a_name_that_only_changed_its_case_goes_back) {
    started("mkdir -p Dir/In; echo f > Dir/In/f; echo r > readme");
    char *before = tree();
    call("c1", "mv Dir dIR; mv readme README; echo 1 >> dIR/In/f; echo g > dIR/g");
    ASSERT_EQ_INT(0, undo());
    char *after = tree();
    SAME(before, after);
    free(before);
    free(after);
}

/* UN-9: a file made again, or in another's place, has the owner and group it had */
TEST(a_file_keeps_its_owner_and_group) {
    gid_t g[64];
    const int n = getgroups(64, g);
    int other = geteuid() == 0 ? 12345 : -1;     /* root gives any: the docker job runs this so too */
    const uid_t uid = geteuid() == 0 ? 12345 : geteuid();
    for (int i = 0; i < n && other == -1; i++) if (g[i] != getegid() && g[i] < 60000) other = (int)g[i];
    if (other == -1) SKIP("this user is in one group only");
    started("echo b > b; mkdir d");
    char p[3][500];
    static const char *const NAME[] = { "a", "b", "d" };
    for (int i = 0; i < 3; i++) {
        snprintf(p[i], sizeof p[i], "%s/%s", g_scope, NAME[i]);
        if (chown(p[i], uid, (gid_t)other) == -1) SKIP("this group cannot be given");
    }
    call("c1", "echo 1 >> a; rm b; rmdir d");
    ASSERT_EQ_INT(0, undo());
    for (int i = 0; i < 3; i++) {
        struct stat s;
        ASSERT_EQ_INT(0, stat(p[i], &s));
        ASSERT_EQ_INT(other, (int)s.st_gid);
        ASSERT_EQ_INT((int)uid, (int)s.st_uid);
    }
}

/* UN-9 */
TEST(extended_attributes_stay_with_the_file) {
#ifndef __linux__
    SKIP("written with Linux's calls");
#else
    started(NULL);
    char path[500], got[8] = "";
    snprintf(path, sizeof path, "%s/a", g_scope);
    if (setxattr(path, "user.k", "v", 1, 0) == -1) SKIP("no user attributes on this filesystem");
    call("c1", "echo 1 >> a");
    ASSERT_EQ_INT(0, undo());
    SAME("one\n", out_of("cat a"));
    ASSERT_EQ_INT(1, (int)getxattr(path, "user.k", got, sizeof got));
    ASSERT_EQ_STR("v", got);
#endif
}

int main(void) {
    setenv("BELAY_LINES", "all", 1);         /* every line, as watch-v1 has them; test_show.c has what is shown unasked */
    umask(022);                             /* the modes the tests name are the files', whoever runs them */
    unsetenv("CLAUDE_CODE_ENTRYPOINT");     /* in VS Code's the receipt would open in whoever's editor runs this */
    snprintf(g_dir, sizeof g_dir, "/tmp/belay_undo_%d", (int)getpid());
    mkdir(g_dir, 0700);
    char real[PATH_MAX];
    if (realpath(g_dir, real) != NULL) snprintf(g_dir, sizeof g_dir, "%.200s", real);
    snprintf(g_scope, sizeof g_scope, "%s/proj", g_dir);
    snprintf(g_state, sizeof g_state, "%s/state", g_dir);
    setenv("BELAY_STATE_DIR", g_state, 1);
    char home[500];
    snprintf(home, sizeof home, "%s/home", g_dir);
    mkdir(home, 0700);
    setenv("HOME", home, 1);
    setenv("GIT_CONFIG_NOSYSTEM", "1", 1);
    unsetenv("CLAUDE_PROJECT_DIR");
    RUN(a_calls_changes_are_put_back_whatever_they_were);
    RUN(again_is_the_one_before_and_redo_goes_the_other_way);
    RUN(a_step_by_its_number);
    RUN(a_dry_run_writes_nothing_in_the_project);
    RUN(a_turn_that_left_nothing_is_passed_over_and_one_taken_back_is_said);
    RUN(what_git_only_asked_or_kept_is_no_turns_change);
    RUN(a_calls_change_is_its_sessions_whoever_recorded_it);
    RUN(nobody_elses_change_is_undone);
    RUN(a_turn_is_all_its_calls_and_no_one_elses);
    RUN(a_step_beside_another_sessions_call_is_left);
    RUN(an_interrupted_calls_changes_are_its_own_until_something_else_is_typed);
    RUN(nothing_is_undone_while_a_call_runs);
    RUN(without_a_copy_a_file_is_left_and_named);
    RUN(a_damaged_copy_is_never_written);
    RUN(installed_and_built_directories_are_left_whole);
    RUN(special_files_and_a_directory_with_something_in_it_stay);
    RUN(a_preview_looks_into_directories_too);
    RUN(what_was_not_read_is_never_taken_for_absent);
    RUN(what_was_left_out_of_the_record_is_never_taken_for_absent);
    RUN(the_projects_own_directory_is_one_too);
    RUN(a_special_file_made_again_is_no_change);
    RUN(what_a_turn_did_after_it_was_undone_is_undone_too);
    RUN(what_a_turn_took_back_itself_is_not_named);
    RUN(a_unit_put_back_in_part_is_done);
    RUN(a_directory_that_forbids_writing_is_opened_and_closed_again);
    RUN(a_file_changed_at_the_last_moment_is_left);
    RUN(no_link_is_followed_on_the_way);
    RUN(an_undo_cut_short_is_finished_by_the_same_one);
    RUN(an_undo_cut_short_is_taken_back_by_a_redo_and_a_redo_by_an_undo);
    RUN(after_several_cut_short_the_last_one_goes_the_whole_way);
    RUN(an_undo_cut_short_is_not_forgotten);
    RUN(an_undo_cut_short_is_its_own_sessions);
    RUN(what_someone_wrote_meanwhile_is_not_redone);
    RUN(a_redo_is_of_the_last_undo_that_began);
    RUN(what_an_undo_cut_short_left_lying_goes_whatever_is_asked);
    RUN(an_undo_killed_between_its_steps_loses_no_change);
    RUN(the_next_step_closes_the_call_of_an_undo_cut_short);
    RUN(an_undo_that_runs_is_known_by_its_lock);
    RUN(an_undo_that_writes_is_not_stopped_halfway);
    RUN(a_file_is_on_the_disk_before_it_is_in_place);
    RUN(a_file_without_room_is_tried_again_and_leaves_nothing);
    RUN(what_failed_is_tried_again_and_nothing_older_in_its_place);
    RUN(a_directory_left_after_all_is_closed_again);
    RUN(git_goes_back_with_the_files);
    RUN(gits_index_gets_its_own_time_back);
    RUN(git_is_left_whole_when_a_part_of_it_cannot_go_back);
    RUN(git_is_never_put_back_in_part);
    RUN(the_branches_and_the_stash_that_come_back_are_named);
    RUN(the_stash_is_named_when_an_entry_came_back_to_it);
    RUN(someones_branch_beside_the_turns);
    RUN(git_put_back_in_part_is_said_so);
    RUN(no_git_writes_the_index_while_it_is_put_back);
    RUN(an_undo_of_git_cut_short_is_finished_by_the_same_one);
    RUN(git_stays_when_the_commit_is_gone);
    RUN(a_commit_outside_the_directory_is_said_to_stay);
    RUN(a_hook_or_a_setting_goes_back_like_any_file);
    RUN(an_index_is_compared_by_what_it_says);
    RUN(what_is_kept_and_that_no_manifest_says_so);
    RUN(the_copies_stay_under_their_limit);
    RUN(the_oldest_steps_copies_make_room);
    RUN(room_that_cannot_be_made_is_not_looked_for_at_every_step);
    RUN(room_is_made_after_a_prune_too);
    RUN(a_checkpoint_that_cannot_be_read_ends_the_way_back);
    RUN(nothing_goes_when_the_newest_checkpoint_does_not_read);
    RUN(prune_takes_the_copies_nothing_names);
    RUN(prune_takes_the_copies_only_credentials_files_have);
    RUN(what_git_has_is_not_copied_again);
    RUN(a_packs_index_is_searched_to_its_ends);
    RUN(the_repository_is_the_nearest_one_above);
    RUN(what_git_has_otherwise_is_copied);
    RUN(an_undo_takes_it_from_git);
    RUN(without_git_what_only_git_had_is_said_to_be_lost);
    RUN(what_git_gives_back_wrong_is_not_used);
    RUN(git_is_run_once_for_a_repository);
    RUN(what_has_no_room_is_still_known_to_git);
    RUN(git_fetches_nothing_for_an_undo);
    RUN(git_proof_keeps_its_own_and_ends);
    RUN(that_undo_needs_git_is_said_once);
    RUN(a_copy_goes_when_git_has_it_since);
    RUN(a_damaged_memory_of_git_is_made_again);
    RUN(only_an_undo_writes_in_the_project);
    RUN(the_command_is_answered_and_the_agent_told_once);
    RUN(the_agent_is_told_of_an_undo_typed_in_a_terminal);
    RUN(usage_and_exit_statuses);
    RUN(a_name_that_only_changed_its_case_goes_back);
    RUN(a_file_keeps_its_owner_and_group);
    RUN(extended_attributes_stay_with_the_file);
    char cmd[600];
    snprintf(cmd, sizeof cmd, "chmod -R u+rwx '%s'; rm -rf '%s'", g_dir, g_dir);
    if (system(cmd) != 0) { /* the harness says */ }
    return belay_test_report();
}
