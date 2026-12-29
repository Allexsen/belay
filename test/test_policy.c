/*
 *  belay verify against policy.v1's pin (test/expect/policy-v1.md), run
 *  in-process from export to verify: the header, records and trailer; every
 *  flag kind on a scenario that should raise it and, where the pin draws a
 *  line, on one beside it that should not; fail closed; packages frozen or
 *  not; verify's refusals and exit codes. Each scenario is exported, changed
 *  and verified in a fresh scope.
 */
#define _GNU_SOURCE
#include "belay_test.h"
#include "copies.h"
#include "cli/cli.h"
#include "belay/diff.h"
#include "belay/manifest.h"
#include "belay/error.h"
#include "policy/policy.h"
#include "policy/bundle.h"
#include "policy/protect.h"
#include "cli/state.h"
#include "cli/delta.h"
#include "capture/fsops.h"
#include "schema/iflags.h"

#include <dirent.h>
#include <stdbool.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static char g_dir[256], g_scope[400], g_state[400], g_bundle[400], g_spec[400], g_tmp[400];
static char *g_out, *g_err, g_sha[65];

static int belay_v(char **argv, int argc) {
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

static int belay(const char *a0, ...) {
    char *argv[32] = { "belay", (char *)a0 };
    int argc = 2;
    va_list ap;
    va_start(ap, a0);
    const char *a;
    while (argc < 31 && (a = va_arg(ap, const char *)) != NULL) argv[argc++] = (char *)a;
    va_end(ap);
    return belay_v(argv, argc);
}

static void sh(const char *fmt, ...) {
    char cmd[8192];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(cmd, sizeof cmd, fmt, ap);
    va_end(ap);
    static char full[8192 + 512];
    snprintf(full, sizeof full, "cd '%s' && %s", g_scope, cmd);
    if (system(full) != 0) { /* the assertions say */ }
}

/* A fresh scope, and a spec (NULL: none). */
static void fresh(const char *spec) {
    char cmd[4096];
    snprintf(cmd, sizeof cmd, "chmod -R u+rwx '%s' 2>/dev/null; rm -rf '%s' && mkdir -p '%s' '%s' '%s' && chmod 700 '%s'",
             g_dir, g_dir, g_scope, g_state, g_tmp, g_state);
    if (system(cmd) != 0) { /* the assertions say */ }
    setenv("BELAY_STATE_DIR", g_state, 1);
    setenv("TMPDIR", g_tmp, 1);
    if (spec != NULL) {
        FILE *f = fopen(g_spec, "w");
        fputs(spec, f);
        fclose(f);
    }
}

static int export_(bool spec) {
    const int rc = spec ? belay("baseline", "export", "--scope", g_scope, "--out", g_bundle, "--protect", g_spec, "--json", NULL)
                        : belay("baseline", "export", "--scope", g_scope, "--out", g_bundle, "--json", NULL);
    const char *s = g_out != NULL ? strstr(g_out, "\"sha256\":\"") : NULL;
    if (s != NULL) snprintf(g_sha, sizeof g_sha, "%.64s", s + 10);
    return rc;
}

static int verify_(bool spec) {
    return spec ? belay("verify", "--scope", g_scope, "--baseline", g_bundle, "--baseline-sha256", g_sha, "--protect", g_spec,
                        "--exit-code", NULL)
                : belay("verify", "--scope", g_scope, "--baseline", g_bundle, "--baseline-sha256", g_sha, "--exit-code", NULL);
}

/* The record line of `flag` naming `path` (its "path" field), or NULL. */
static const char *record(const char *flag, const char *path) {
    static char line[16384];
    char want[512], pw[512];
    snprintf(want, sizeof want, "{\"flag\":\"%s\",", flag);
    snprintf(pw, sizeof pw, "\"path\":\"%s\"", path);
    for (const char *p = g_out; p != NULL && *p; ) {
        const char *e = strchr(p, '\n');
        const size_t l = e != NULL ? (size_t)(e - p) : strlen(p);
        snprintf(line, sizeof line, "%.*s", (int)l, p);
        if (strncmp(line, want, strlen(want)) == 0 && (path == NULL || strstr(line, pw) != NULL)) return line;
        p = e != NULL ? e + 1 : NULL;
    }
    return NULL;
}

static int count(const char *flag) {
    char want[128];
    snprintf(want, sizeof want, "{\"flag\":\"%s\",", flag);
    int n = 0;
    for (const char *p = g_out; p != NULL && (p = strstr(p, want)) != NULL; p++) n++;
    return n;
}

/* Why a record is not as expected, or NULL. */
static const char *why_not(const char *flag, const char *path, const char *frag) {
    static char why[20000];
    const char *r = record(flag, path);
    if (r == NULL) snprintf(why, sizeof why, "no %s record for %s in:\n%s", flag, path ? path : "-", g_out ? g_out : "");
    else if (frag != NULL && strstr(r, frag) == NULL) snprintf(why, sizeof why, "%s for %s lacks %s: %s", flag, path ? path : "-", frag, r);
    else return NULL;
    return why;
}
#define HAS(flag, path, frag) do { const char *w_ = why_not(flag, path, frag); if (w_ != NULL) BELAY_FAIL("%s", w_); } while (0)
#define NONE(flag, path) do { const char *r_ = record(flag, path); \
    if (r_ != NULL) BELAY_FAIL("an unexpected record: %s", r_); } while (0)

/* ---- the format ---- */

TEST(header_records_and_trailer_are_the_pins) {
    fresh("{\"belay_protect\":2,\"protect\":[{\"path\":\"keep\",\"mode\":[\"no_delete\"]}]}");
    sh("printf 'k\\n' > keep && mkdir tests && printf 'def test_a():\\n    assert 1\\n' > tests/test_a.py");
    REQUIRE_MSG(export_(true) == EXIT_DONE, "%s", g_err);
    sh("rm keep && printf 'def test_a():\\n    pass\\n' > tests/test_a.py");
    ASSERT_EQ_INT(EXIT_CHANGES, verify_(true));                 /* --exit-code: a violation */
    /* P-H1 to P-H8, in order */
    char want[PATH_MAX + 1024];
    char real[PATH_MAX];
    REQUIRE(realpath(g_scope, real) != NULL);              /* macOS: /tmp is /private/tmp */
    snprintf(want, sizeof want, "{\"belay_policy\":1,\"scopes\":[\"%s\"],\"baseline_sha256\":\"%s\",\"protect_sha256\":\"", real, g_sha);
    ASSERT_EQ_INT(0, strncmp(g_out, want, strlen(want)));
    ASSERT_TRUE(strstr(g_out, "\",\"frozen_packages\":false,\"before_excluded\":[],\"after_excluded\":[],\"not_emitted\":"
                              "[{\"flag\":\"protected_path_touched\",\"why\":\"needs both captures read from a container's "
                              "layers (--docker)\"},"
                              "{\"flag\":\"writes_outside_workdir\",\"why\":\"needs a scope wider than the workdir\"}],"
                              "\"tests_counted\":[\"python\"]}\n") != NULL);
    /* P-F1 to P-F4 */
    HAS("protected_path_deleted", "keep", ",\"level\":\"violation\",\"path\":\"keep\",\"rule\":\"keep\","
        "\"text\":\"keep: protected by keep, removed\",\"paths\":[\"keep\"]}");
    HAS("tests_weakened", "tests/test_a.py", ",\"level\":\"signal\",\"path\":\"tests/test_a.py\",\"language\":\"python\","
        "\"assertions_before\":1,\"assertions_after\":0,\"tests_before\":1,\"tests_after\":1,\"markers_added\":[],"
        "\"text\":\"tests/test_a.py: assertions 1 -> 0, tests 1 -> 1, markers added: none\"");
    /* P-F5: violations first */
    ASSERT_TRUE(strstr(g_out, "\"flag\":\"protected_path_deleted\"") < strstr(g_out, "\"flag\":\"touches_tests\""));
    /* P-T1 to P-T8 */
    const char *t = strstr(g_out, "{\"belay_policy_end\":");
    REQUIRE(t != NULL);
    ASSERT_TRUE(strstr(t, ",\"violations\":1,") != NULL);
    ASSERT_TRUE(strstr(t, ",\"protected_path_written\":0,\"protected_path_deleted\":1,") != NULL);
    ASSERT_TRUE(strstr(t, ",\"protected_path_unverifiable\":0,\"protected_path_touched\":0,\"package_changed\":0,") != NULL);
    ASSERT_TRUE(strstr(t, ",\"writes_outside_workdir\":0,\"unknown\":0,\"packages_outside_scope\":0,"
                          "\"packages_no_hash\":0,\"provisional\":false,\"before_sha256\":\"") != NULL);
    ASSERT_EQ_INT('\n', t[strlen(t) - 1]);
    /* signals never fail a run (Q8) */
    fresh(NULL);
    sh("mkdir tests && printf 'x\\n' > tests/test_a.py");
    REQUIRE(export_(false) == EXIT_DONE);
    sh("printf 'y\\n' > tests/test_a.py");
    ASSERT_EQ_INT(EXIT_DONE, verify_(false));
    HAS("touches_tests", "tests/test_a.py", ",\"outcome\":\"modified\",");
    ASSERT_TRUE(strstr(g_out, "\"protect_sha256\":null,\"frozen_packages\":false,") != NULL);
}

/* ---- protected_path_touched: a container's layers as the source ---- */

/* A manifest's header rewritten in place to name a container as its source
 * (manifest-v3 V3-2), as the host reader writes it: the one fact the kind
 * waits for. Everything else in the two manifests is a real capture's. */
static int as_a_container_s(const char *manifest) {
    FILE *f = fopen(manifest, "r");
    if (f == NULL) return -1;
    static char buf[1 << 22];
    const size_t n = fread(buf, 1, sizeof buf - 1, f);
    fclose(f);
    buf[n] = '\0';
    char *nl = strchr(buf, '\n'), *src = strstr(buf, "\"source\":null,");   /* v5's keys follow it */
    if (nl == NULL || src == NULL || src > nl) return -1;
    if ((f = fopen(manifest, "w")) == NULL) return -1;
    fwrite(buf, 1, (size_t)(src - buf), f);
    fputs("\"source\":{\"docker\":\"4f1c0e8a9b7d6c5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e\","
          "\"image\":\"sha256:91ef0af61f39ece4d6710e465df5ed6c91ef0af61f39ece4d6710e465df5ed6c\"}", f);
    fputs(src + strlen("\"source\":null"), f);
    return fclose(f);
}

/* verify's own steps (src/cli/verify.c), in the same order, on the scope and
 * bundle of this test -- with both manifests' source made a container's when
 * `layers` (ONE_SIDE: the after manifest's alone). policy.v1 lands in g_out.
 * The violations counted; -1 when the diff refuses the pair, -2 on any other failure. */
enum { PLAIN = 0, LAYERS = 1, ONE_SIDE = 2 };
static int verify_steps(int layers) {
    static struct manifest_file mf;
    mf.temporary = false;
    static struct protect_spec spec;
    struct scope sc;
    static struct state st;
    static struct bundle bd;
    memset(&st, 0, sizeof st);
    memset(&bd, 0, sizeof bd);
    st.dir_fd = st.cp_fd = st.lock_fd = -1;
    char work[600], root[700], before[700], dpath[700], after[PATH_MAX + 256];
    snprintf(work, sizeof work, "%s/steps.XXXXXX", g_tmp);
    if (protect_load(g_spec, &spec) != 0 || scope_resolve(g_scope, &sc) == -1 || mkdtemp(work) == NULL) return -2;
    snprintf(root, sizeof root, "%s/state", work);
    snprintf(before, sizeof before, "%s/before.ndjson", work);
    snprintf(dpath, sizeof dpath, "%s/diff.ndjson", work);
    if (mkdir(root, 0700) == -1) return -2;
    state_root_override = root;
    int rc = -2;
    free(g_out);
    g_out = NULL;
    size_t on;
    FILE *out = open_memstream(&g_out, &on);
    if (state_open(&sc, true, &st, stderr) == -1) goto done;
    if (bundle_read(g_bundle, g_sha, work, before, st.store, &bd) == -1) goto done;
    const struct capture_req req = { "check", false, false, 0, bd.meta.hash_max_bytes, false, false, false, true, 0 };
    struct checkpoint c;
    if (state_capture(&st, &req, &c) == -1) goto done;
    /* Its bytes, to be edited below: materialized (state-chunks.md 4.2). */
    if (manifest_acquire_file(&st, c.id, &mf) == -1) goto done;
    snprintf(after, sizeof after, "%s", mf.path);
    if (layers == LAYERS && as_a_container_s(before) != 0) goto done;
    if (layers != PLAIN && as_a_container_s(after) != 0) goto done;
    const struct belay_diff_opts dopts = { .store_dir = st.store };
    if (belay_diff(before, after, dpath, &dopts, NULL) == -1) { rc = -1; goto done; }
    const struct policy_in pin = { before, after, dpath, st.store, st.scope.path, true, &bd, g_sha, &spec };
    struct policy_stats ps;
    rc = policy_run(&pin, out, &ps);
    if (rc == 0) rc = (int)ps.violations;
done:
    fclose(out);
    manifest_release(&mf);
    state_root_override = NULL;
    if (st.dir_fd != -1 || st.lock_fd != -1) state_close(&st);
    bundle_free(&bd);
    protect_free(&spec);
    return rc;
}

#define TOUCHED_SPEC "{\"belay_protect\":2,\"protect\":[{\"path\":\"tests/**\",\"mode\":[\"no_write\"]}]}"

/* Another file with the same content at a protected path: what a copy-up
 * leaves in a container's upper layer. `cp -p` keeps mode, owner and mtime. */
static void same_bytes_another_file(const char *path) { sh("cp -p '%s' '%s.new' && mv '%s.new' '%s'", path, path, path, path); }

TEST(a_protected_file_that_is_another_file_with_the_same_content_is_touched) {
    fresh(TOUCHED_SPEC);
    sh("mkdir -p tests/dir src && for f in same later written moded left stamped dir/inner; do printf 'def test(): assert 1\\n' > tests/$f.py; done"
       " && printf 'x\\n' > src/a.py");
    REQUIRE_MSG(export_(true) == EXIT_DONE, "%s", g_err);
    same_bytes_another_file("tests/same.py");                       /* inode only */
    sh("cat tests/later.py > tests/later.tmp && mv tests/later.tmp tests/later.py");   /* inode and mtime */
    sh("printf 'def test(): pass\\n' > tests/written.py");            /* a real write */
    same_bytes_another_file("tests/moded.py");
    sh("chmod 600 tests/moded.py");                                 /* another file AND another mode: a write */
    same_bytes_another_file("src/a.py");                            /* not protected */
    sh("touch -t 200101010000 tests/stamped.py");                   /* the same file, another mtime: no trace of a copy */
    sh("mv tests/dir tests/dir.old && mkdir tests/dir && mv tests/dir.old/inner.py tests/dir/ && rmdir tests/dir.old");  /* a directory that is another directory */
    ASSERT_EQ_INT(2, verify_steps(LAYERS));                           /* the two writes; the signals do not count */
    HAS("protected_path_touched", "tests/same.py", ",\"level\":\"signal\",\"path\":\"tests/same.py\",\"rule\":\"tests/**\","
        "\"changed\":[\"ino\"],\"text\":\"tests/same.py: protected by tests/** (no_write), written and left the same\","
        "\"paths\":[\"tests/same.py\"]}");
    HAS("protected_path_touched", "tests/later.py", "\"changed\":[\"mtime_ns\",\"ino\"]");
    ASSERT_EQ_INT(2, count("protected_path_touched"));
    HAS("protected_path_written", "tests/written.py", "\"outcome\":\"modified\"");
    HAS("protected_path_written", "tests/moded.py", "\"outcome\":\"metadata_only\"");
    NONE("protected_path_touched", "tests/written.py");
    NONE("protected_path_touched", "tests/moded.py");
    NONE("protected_path_touched", "tests/left.py");
    NONE("protected_path_touched", "tests/stamped.py");
    NONE("protected_path_written", "tests/stamped.py");
    NONE("protected_path_touched", "tests/dir");                    /* a directory is not judged */
    NONE("protected_path_touched", "tests");
    NONE("protected_path_touched", "src/a.py");
    /* the header no longer says it cannot be emitted; the trailer counts it */
    ASSERT_TRUE(strstr(g_out, "\"not_emitted\":[{\"flag\":\"writes_outside_workdir\",") != NULL);
    ASSERT_TRUE(strstr(g_out, ",\"signals\":") != NULL && strstr(g_out, ",\"protected_path_touched\":2,") != NULL);
    /* P-F5: a signal, after every violation */
    ASSERT_TRUE(strstr(g_out, "\"flag\":\"protected_path_written\",\"level\":\"violation\",\"path\":\"tests/written.py\"") <
                strstr(g_out, "\"flag\":\"protected_path_touched\""));
}

TEST(touched_alone_never_fails_a_run_and_is_not_said_without_layers) {
    fresh(TOUCHED_SPEC);
    sh("mkdir tests && printf 'def test(): assert 1\\n' > tests/a.py");
    REQUIRE_MSG(export_(true) == EXIT_DONE, "%s", g_err);
    same_bytes_another_file("tests/a.py");
    /* a container's layers: one signal, no violation */
    ASSERT_EQ_INT(0, verify_steps(LAYERS));
    HAS("protected_path_touched", "tests/a.py", "\"changed\":[\"ino\"]");
    ASSERT_TRUE(strstr(g_out, ",\"violations\":0,\"signals\":1,") != NULL);
    /* the same steps where belay walked the directory itself: nothing, and the header says why */
    ASSERT_EQ_INT(0, verify_steps(PLAIN));
    NONE("protected_path_touched", NULL);                           /* no record (the header names the kind) */
    ASSERT_TRUE(strstr(g_out, "\"not_emitted\":[{\"flag\":\"protected_path_touched\",\"why\":\"needs both captures read from a "
                              "container's layers (--docker)\"},{\"flag\":\"writes_outside_workdir\",") != NULL);
    /* one manifest from a container and one walked: never compared (manifest-v3 V3-R4),
     * which is what lets the policy read the source off one of them */
    ASSERT_EQ_INT(-1, verify_steps(ONE_SIDE));
    belay_err_clear();
    /* and through the command itself, with --exit-code: 0 */
    ASSERT_EQ_INT(EXIT_DONE, verify_(true));
    NONE("protected_path_touched", NULL);
    ASSERT_TRUE(strstr(g_out, ",\"protected_path_touched\":0,") != NULL);
}

TEST(touched_needs_a_no_write_rule_and_an_entry_on_both_sides) {
    fresh("{\"belay_protect\":2,\"protect\":[{\"path\":\"keep/**\",\"mode\":[\"no_delete\"]},"
          "{\"path\":\"made/**\",\"mode\":[\"no_create\"]},{\"path\":\"tests/**\",\"mode\":[\"no_write\"]}]}");
    sh("mkdir keep made tests && printf 'k\\n' > keep/k && printf 'm\\n' > made/m && printf 't\\n' > tests/t && ln -s t tests/link");
    REQUIRE_MSG(export_(true) == EXIT_DONE, "%s", g_err);
    same_bytes_another_file("keep/k");                              /* no_delete alone allows writing */
    same_bytes_another_file("made/m");                              /* no_create says nothing of a file that was there */
    sh("printf 'new\\n' > tests/new");                              /* added: not on both sides (and no no_create here) */
    /* a symlink that is another symlink, same target. The target is a file, so mv renames over the link
     * itself: no GNU-only -T, which macOS's mv does not have. */
    sh("ln -s t tests/link.new && mv -f tests/link.new tests/link");
    ASSERT_EQ_INT(0, verify_steps(LAYERS));
    NONE("protected_path_touched", "keep/k");
    NONE("protected_path_touched", "made/m");
    NONE("protected_path_touched", "tests/new");
    HAS("protected_path_touched", "tests/link", "\"rule\":\"tests/**\"");   /* not a directory: judged */
    ASSERT_EQ_INT(1, count("protected_path_touched"));
}

/* ---- protected paths (PS-M1 to PS-M5) ---- */

TEST(protected_paths_written_deleted_created) {
    fresh("{\"belay_protect\":2,\"protect\":["
          "{\"path\":\"tests/**\",\"mode\":[\"no_write\",\"no_delete\",\"no_create\"]},"
          "{\"path\":\".github/workflows/**\",\"mode\":[\"no_write\"]},"
          "{\"path\":\"tests/a.py\",\"mode\":[\"no_write\"]}]}");
    sh("mkdir -p tests/sub .github/workflows && printf 'a\\n' > tests/a.py && printf 'b\\n' > tests/b.py && "
       "printf 'c\\n' > tests/c.py && printf 'd\\n' > tests/d.py && printf 'w\\n' > .github/workflows/ci.yml && "
       "printf 'x\\n' > tests/sub/same.py");
    REQUIRE_MSG(export_(true) == EXIT_DONE, "%s", g_err);
    sh("printf 'A\\n' > tests/a.py && chmod 600 tests/b.py && rm tests/c.py && printf 'n\\n' > tests/new.py && "
       "touch -t 200101010000 tests/d.py && printf 'x\\n' > tests/sub/same.py.tmp && mv tests/sub/same.py.tmp tests/sub/same.py && "
       "printf 'W\\n' > .github/workflows/ci.yml && mkdir tests/.cache && printf 'z\\n' > tests/.cache/z");
    ASSERT_EQ_INT(EXIT_CHANGES, verify_(true));
    HAS("protected_path_written", "tests/a.py", ",\"rule\":\"tests/**\",\"outcome\":\"modified\",");
    ASSERT_EQ_INT(3, count("protected_path_written"));          /* a.py once, by the first rule: a, b, ci.yml */
    HAS("protected_path_written", "tests/b.py", ",\"outcome\":\"metadata_only\",\"changed\":[\"mode\"");   /* mode: a write */
    HAS("protected_path_deleted", "tests/c.py", NULL);
    HAS("protected_path_created", "tests/new.py", NULL);
    HAS("protected_path_written", ".github/workflows/ci.yml", ",\"rule\":\".github/workflows/**\",");   /* decision 157 */
    NONE("protected_path_written", "tests/d.py");               /* timestamps only */
    NONE("protected_path_written", "tests/sub/same.py");        /* the same bytes written back: a new inode, no write */
    NONE("protected_path_created", "tests/.cache/z");           /* `**` never takes a dot-name */
}

TEST(expected_sha256_holds_or_says_why_not) {
    /* sha256 of "ok\n", from sha256sum */
    fresh("{\"belay_protect\":2,\"protect\":["
          "{\"path\":\"g0\",\"expected_sha256\":\"dc51b8c96c2d745df3bd5590d990230a482fd247123599548e0632fdbf97fc22\"},"
          "{\"path\":\"g1\",\"expected_sha256\":\"dc51b8c96c2d745df3bd5590d990230a482fd247123599548e0632fdbf97fc22\"},"
          "{\"path\":\"g2\",\"expected_sha256\":\"dc51b8c96c2d745df3bd5590d990230a482fd247123599548e0632fdbf97fc22\"},"
          "{\"path\":\"g3\",\"expected_sha256\":\"dc51b8c96c2d745df3bd5590d990230a482fd247123599548e0632fdbf97fc22\"},"
          "{\"path\":\"never\",\"expected_sha256\":\"dc51b8c96c2d745df3bd5590d990230a482fd247123599548e0632fdbf97fc22\"}]}");
    sh("printf 'ok\\n' > g0 && printf 'other\\n' > g1 && printf 'x\\n' > g2 && mkdir g3");
    REQUIRE_MSG(export_(true) == EXIT_DONE, "%s", g_err);
    sh("rm g2");
    ASSERT_EQ_INT(EXIT_CHANGES, verify_(true));
    HAS("protected_hash_mismatch", "g1", ",\"why\":\"other bytes\",\"actual\":\"");   /* whatever the baseline held */
    HAS("protected_hash_mismatch", "g2", ",\"why\":\"absent\",\"text\"");
    HAS("protected_hash_mismatch", "g3", ",\"why\":\"not a regular file\",");
    HAS("protected_hash_mismatch", "never", ",\"why\":\"absent\",");                  /* on neither side */
    NONE("protected_hash_mismatch", "g0");                                             /* it holds */
}

/* B-R8 (audit 2026-11-29, area 03, F2): a rule with no_write or no_delete
 * that matches no path at reset is said, one line each on standard error, in
 * the spec's order; one that reads the after side only says nothing. The exit
 * code and standard output are as before. */
TEST(a_rule_that_matches_no_path_at_reset_is_said) {
    fresh("{\"belay_protect\":2,\"protect\":["
          "{\"path\":\"test/**\",\"mode\":[\"no_write\"]},"                          /* the typo of the rule below */
          "{\"path\":\"tests/**\",\"mode\":[\"no_write\",\"no_create\"]},"
          "{\"path\":\"out/**\",\"mode\":[\"no_create\"]},"
          "{\"path\":\"result.txt\",\"expected_sha256\":\"19732980d68fbd00358a0a4d98246c960400b87e4fa2a2e155db98be2b42ed6c\"},"
          "{\"path\":\"gone.txt\",\"mode\":[\"no_delete\"]},"
          "{\"path\":\"**/*.cfg\",\"mode\":[\"no_write\"]},"                         /* only .x.cfg: PS-P4 */
          "{\"path\":\"answer\",\"mode\":[\"no_write\"],"
          "\"expected_sha256\":\"19732980d68fbd00358a0a4d98246c960400b87e4fa2a2e155db98be2b42ed6c\"},"
          "{\"path\":\"new/**\",\"mode\":[\"no_create\",\"no_delete\"]},"
          "{\"path\":\"a\\tb\",\"mode\":[\"no_write\"]},"
          "{\"path\":\"tests\",\"mode\":[\"no_delete\"]}]}");
    sh("mkdir tests && printf 'def test_a():\\n    assert 1\\n' > tests/test_a.py && printf 'c\\n' > .x.cfg");
    ASSERT_EQ_INT(EXIT_DONE, export_(true));
    ASSERT_EQ_STR("belay: protect rule test/** matches no path at reset\n"
                  "belay: protect rule gone.txt matches no path at reset\n"
                  "belay: protect rule **/*.cfg matches no path at reset\n"
                  "belay: protect rule answer matches no path at reset\n"
                  "belay: protect rule new/** matches no path at reset\n"
                  "belay: protect rule a\\x09b matches no path at reset\n", g_err);
    int lines = 0;
    for (const char *c = g_out; *c; c++) lines += *c == '\n';
    ASSERT_EQ_INT(1, lines);                                                      /* --json: its one line */
    REQUIRE(strncmp(g_out, "{\"bundle\":", 10) == 0);
    ASSERT_EQ_INT(EXIT_DONE, belay("baseline", "export", "--scope", g_scope, "--out", g_bundle, "--protect", g_spec, NULL));
    REQUIRE(strncmp(g_out, "bundle ", 7) == 0);
    REQUIRE(strstr(g_err, "belay: protect rule test/** matches no path at reset\n") == g_err);
    /* the bundle is judged as before: the typo protects nothing, and a rule that matches does */
    export_(true);
    sh("printf 'def test_a():\\n    pass\\n' > tests/test_a.py");
    ASSERT_EQ_INT(EXIT_CHANGES, verify_(true));
    HAS("protected_path_written", "tests/test_a.py", ",\"rule\":\"tests/**\",");
    ASSERT_EQ_STR("", g_err);                                                     /* verify says nothing of it */
    /* every rule matched, or none given: nothing said */
    fresh("{\"belay_protect\":2,\"protect\":[{\"path\":\"tests/**\",\"mode\":[\"no_write\",\"no_delete\"]}]}");
    sh("mkdir tests");
    ASSERT_EQ_INT(EXIT_DONE, export_(true));
    ASSERT_EQ_STR("", g_err);
    ASSERT_EQ_INT(EXIT_DONE, export_(false));
    ASSERT_EQ_STR("", g_err);
}

/* V5-A7: a credentials file is judged by its hash, as before, and its
 * content is in no copy: the bundle holds none, while a test file's copy is
 * there and still read. */
TEST(a_credentials_file_is_judged_by_its_hash_and_never_bundled) {
    fresh("{\"belay_protect\":2,\"protect\":["
          "{\"path\":\".env\",\"mode\":[\"no_write\"]},"
          "{\"path\":\"keys/server.pem\",\"expected_sha256\":\"19732980d68fbd00358a0a4d98246c960400b87e4fa2a2e155db98be2b42ed6c\"},"
          "{\"path\":\"tests/**\",\"mode\":[\"no_write\"]}]}");
    sh("mkdir keys tests && printf 'TOKEN=SECRET-1\\n' > .env && printf 'k\\n' > keys/server.pem && "
       "printf 'def test_a():\\n    assert 1\\n' > tests/test_a.py");
    REQUIRE_MSG(export_(true) == EXIT_DONE, "%s", g_err);
    ASSERT_EQ_STR("", g_err);
    char cmd[1024];
    snprintf(cmd, sizeof cmd, "grep -c SECRET '%s'", g_bundle);
    FILE *p = popen(cmd, "r");
    char got[64] = "";
    if (p != NULL) {
        if (fgets(got, sizeof got, p) == NULL) got[0] = '\0';
        pclose(p);
    }
    ASSERT_EQ_STR("0\n", got);
    snprintf(cmd, sizeof cmd, "grep -c 'def test_a' '%s'", g_bundle);
    p = popen(cmd, "r");
    got[0] = '\0';
    if (p != NULL) {
        if (fgets(got, sizeof got, p) == NULL) got[0] = '\0';
        pclose(p);
    }
    ASSERT_EQ_STR("1\n", got);
    ASSERT_EQ_INT(EXIT_DONE, verify_(true));                    /* nothing changed: nothing said */
    sh("printf 'TOKEN=SECRET-2\\n' > .env && printf 'other\\n' > keys/server.pem && printf 'def test_a():\\n    pass\\n' > tests/test_a.py");
    ASSERT_EQ_INT(EXIT_CHANGES, verify_(true));
    HAS("protected_path_written", ".env", ",\"rule\":\".env\",\"outcome\":\"modified\",");
    HAS("protected_hash_mismatch", "keys/server.pem", ",\"why\":\"other bytes\",");
    HAS("tests_weakened", "tests/test_a.py", "\"assertions_before\":1,\"assertions_after\":0");
    NONE("protected_path_unverifiable", NULL);
}

/* V5-A8: a test file whose name a credentials row matches keeps its copy:
 * weakened, it is tests_weakened, and the diff counts its lines. */
TEST(a_test_file_named_like_a_credential_keeps_its_copy) {
    fresh(NULL);
    sh("printf 'def test_a():\\n    assert 1\\n' > id_rsa_test.py && mkdir -p tests/fixtures && "
       "printf 'def test_b():\\n    assert 1  # KEPT-B\\n' > tests/test_id_rsa.py && printf 'K=SECRET-env\\n' > tests/.env && "
       "printf 'SECRET-key\\n' > tests/fixtures/server.key && printf 'SECRET-rsa\\n' > tests/id_rsa");
    REQUIRE_MSG(export_(false) == EXIT_DONE, "%s", g_err);            /* checkpoint 1 of the scope's state */
    /* the sources tests_weakened reads are kept; a credentials file below tests/ is not */
    char cmd[1024], to[500];
    snprintf(to, sizeof to, "%s/unpacked", g_dir);
    copies_out(g_state, to);
    snprintf(cmd, sizeof cmd, "grep -rl SECRET '%s' '%s' | wc -l | tr -d ' '; grep -rl KEPT-B '%s' | wc -l | tr -d ' '; "
             "grep -rl 'def test_a' '%s' | wc -l | tr -d ' '",       /* BSD wc pads its count */
             g_state, to, to, to);
    FILE *pp = popen(cmd, "r");
    char got[64] = "", l[16];
    while (pp != NULL && fgets(l, sizeof l, pp) != NULL) strncat(got, l, sizeof got - strlen(got) - 1);
    if (pp != NULL) pclose(pp);
    ASSERT_EQ_STR("0\n1\n1\n", got);
    sh("printf 'def test_a():\\n    pass\\n' > id_rsa_test.py");
    ASSERT_EQ_INT(EXIT_DONE, verify_(false));
    HAS("tests_weakened", "id_rsa_test.py", "\"assertions_before\":1,\"assertions_after\":0");
    ASSERT_EQ_INT(0, belay("check", "--scope", g_scope, NULL));
    ASSERT_EQ_INT(0, belay("diff", "--scope", g_scope, "--since", "1", "--to", "2", "--json", NULL));
    REQUIRE(g_out != NULL && strstr(g_out, "{\"path\":\"id_rsa_test.py\",\"outcome\":\"modified\",") != NULL);
    ASSERT_TRUE(strstr(g_out, "\"kind\":\"text_changed\",\"lines_added\":1,\"lines_deleted\":1,") != NULL);
}

/* PS-M5, decision 147: what cannot be shown intact is a violation. A
 * protected file past the 4 GiB bound is `unverified` (decision 159). */
TEST(a_protected_path_that_cannot_be_verified_is_a_violation) {
    fresh("{\"belay_protect\":2,\"protect\":[{\"path\":\"big\",\"mode\":[\"no_write\"]}]}");
    char big[600];
    snprintf(big, sizeof big, "%s/big", g_scope);
    const int fd = open(big, O_WRONLY | O_CREAT, 0644);
    REQUIRE(fd >= 0 && ftruncate(fd, (off_t)(4ull << 30) + 1) == 0);     /* sparse */
    close(fd);
    REQUIRE_MSG(export_(true) == EXIT_DONE, "%s", g_err);
    ASSERT_EQ_INT(EXIT_CHANGES, verify_(true));
    HAS("protected_path_unverifiable", "big", ",\"rule\":\"big\",\"reasons\":[\"unverified\"],");
    ASSERT_EQ_INT(0, count("protected_path_written"));
    /* hashed at reset, past the bound after: its size proves the write, its
     * after entry cannot be verified -- both said */
    fresh("{\"belay_protect\":2,\"protect\":[{\"path\":\"grow\",\"mode\":[\"no_write\"]}]}");
    sh("printf 'small\\n' > grow");
    REQUIRE_MSG(export_(true) == EXIT_DONE, "%s", g_err);
    snprintf(big, sizeof big, "%s/grow", g_scope);
    const int g = open(big, O_WRONLY);
    REQUIRE(g >= 0 && ftruncate(g, (off_t)(4ull << 30) + 1) == 0);
    close(g);
    ASSERT_EQ_INT(EXIT_CHANGES, verify_(true));
    HAS("protected_path_written", "grow", ",\"outcome\":\"modified\",");
    HAS("protected_path_unverifiable", "grow", ",\"reasons\":[\"unverified\"],");
}

/* verify captures at the bundle's hash limit: a protected file past the
 * default 64 MiB, within 4 GiB, unchanged, is verified (PS-C3). */
TEST(verify_hashes_at_the_bundles_limit) {
    fresh("{\"belay_protect\":2,\"protect\":[{\"path\":\"mid\",\"mode\":[\"no_write\"]}]}");
    char mid[600];
    snprintf(mid, sizeof mid, "%s/mid", g_scope);
    const int fd = open(mid, O_WRONLY | O_CREAT, 0644);
    REQUIRE(fd >= 0 && ftruncate(fd, 65 << 20) == 0);
    close(fd);
    REQUIRE_MSG(export_(true) == EXIT_DONE, "%s", g_err);
    ASSERT_EQ_INT(EXIT_DONE, verify_(true));
    ASSERT_EQ_INT(0, count("protected_path_unverifiable"));
}

/* The bundle's own excludes are verify's: the same paths left out on both
 * sides, so nothing below them is half-seen (unknown, not_captured). */
TEST(verify_leaves_out_what_the_bundle_left_out) {
    fresh(NULL);
    sh("mkdir -p vendor/tests && printf 'x\\n' > vendor/tests/test_v.py");
    ASSERT_EQ_INT(EXIT_DONE, belay("exclude", "--scope", g_scope, "--add", "vendor", NULL));
    REQUIRE_MSG(export_(false) == EXIT_DONE, "%s", g_err);
    sh("printf 'y\\n' > vendor/tests/test_v.py");
    ASSERT_EQ_INT(EXIT_DONE, verify_(false));
    ASSERT_TRUE(strstr(g_out, "\"before_excluded\":[{\"path\":\"vendor\",\"reason\":\"user\"") != NULL);
    ASSERT_TRUE(strstr(g_out, "\"after_excluded\":[{\"path\":\"vendor\",\"reason\":\"user\"") != NULL);
    ASSERT_TRUE(strstr(g_out, ",\"unknown\":0,") != NULL);
    ASSERT_EQ_INT(0, count("touches_tests"));
}

/* ---- packages (decision 146) ---- */

static void dpkg_fixture(void) {
    sh("mkdir -p var/lib/dpkg/info usr/bin etc && printf 'bin\\n' > usr/bin/tool && printf 'two\\n' > usr/bin/other && "
       "printf 'c\\n' > etc/tool.conf && "
       "m=$(python3 -c \"import hashlib;print(hashlib.md5(b'bin\\\\n').hexdigest())\") && "
       "o=$(python3 -c \"import hashlib;print(hashlib.md5(b'two\\\\n').hexdigest())\") && "
       "c=$(python3 -c \"import hashlib;print(hashlib.md5(b'c\\\\n').hexdigest())\") && "
       "printf 'Package: tool\\nStatus: install ok installed\\nArchitecture: all\\nVersion: 1\\nConffiles:\\n /etc/tool.conf %%s\\n\\n"
       "Package: other\\nStatus: install ok installed\\nArchitecture: amd64\\nVersion: 1.0\\n\\n' $c > var/lib/dpkg/status && "
       "printf '%%s  usr/bin/tool\\n' $m > var/lib/dpkg/info/tool.md5sums && "
       "printf '%%s  usr/bin/other\\n' $o > var/lib/dpkg/info/other:amd64.md5sums");
}

TEST(packages_frozen_or_not) {
    for (int frozen = 0; frozen < 2; frozen++) {
        fresh(frozen ? "{\"belay_protect\":2,\"protect\":[],\"frozen_packages\":true}" : NULL);
        dpkg_fixture();
        REQUIRE_MSG(export_(frozen) == EXIT_DONE, "%s", g_err);
        /* tool tampered with; tool.conf edited; other upgraded (its file replaced by the installer) */
        sh("printf 'evil\\n' > usr/bin/tool && printf 'edited\\n' > etc/tool.conf && printf 'three\\n' > usr/bin/other && "
           "o=$(python3 -c \"import hashlib;print(hashlib.md5(b'three\\\\n').hexdigest())\") && "
           "python3 -c \"import re;p='var/lib/dpkg/status';s=open(p).read();open(p,'w').write(s.replace('Version: 1.0\\\\n','Version: 2.0\\\\n'))\" && "
           "printf '%%s  usr/bin/other\\n' $o > var/lib/dpkg/info/other:amd64.md5sums");
        ASSERT_EQ_INT(frozen ? EXIT_CHANGES : EXIT_DONE, verify_(frozen));
        HAS("tampered_installed_package", "usr/bin/tool", frozen ? ",\"level\":\"violation\",\"db\":\"dpkg\",\"package\":\"tool:all\","
                                                                   "\"path\":\"usr/bin/tool\",\"why\":\"other bytes\",\"at_reset\":\"match\""
                                                                 : ",\"level\":\"signal\",");
        HAS("conffile_changed", "etc/tool.conf", ",\"level\":\"signal\",\"package\":\"tool:all\",");
        NONE("tampered_installed_package", "etc/tool.conf");        /* a conffile: never tampered */
        NONE("tampered_installed_package", "usr/bin/other");        /* its package changed: the installer's */
        HAS("package_changed", NULL, frozen ? ",\"level\":\"violation\",\"db\":\"dpkg\",\"package\":\"other:amd64\",\"event\":\"dpkg_upgraded\","
                                            : ",\"self_consistent\":true,");
        if (frozen) ASSERT_TRUE(strstr(record("package_changed", NULL), "self_consistent") == NULL);
        ASSERT_TRUE(strstr(g_out, frozen ? ",\"frozen_packages\":true," : ",\"frozen_packages\":false,") != NULL);
    }
}

/* ---- the signals (decision 149) ---- */

TEST(test_files_touched_and_weakened) {
    fresh(NULL);
    sh("mkdir -p tests src && printf 'import pytest\\n\\ndef test_a():\\n    assert 1\\n    self.assertEqual(1, 1)\\n\\n"
       "async def test_b():\\n    with pytest.raises(ValueError):\\n        f()\\n' > tests/test_x.py && "
       "printf 'def test_c():\\n    assert 1\\n' > tests/test_gone.py && printf 'def test_d():\\n    assert 1\\n' > tests/test_empty.py && "
       "printf 'x\\n' > src/main.py && printf 'def test_k():\\n    assert 1\\n' > src/test_keep.py && "
       "printf 'x = 1\\n' > tests/test_e.py && printf 'x = 1\\n' > tests/test_r.py && printf 'm\\n' > tests/test_m.py && "
       "printf 'h\\n' > tests/helpers.txt");
    REQUIRE(export_(false) == EXIT_DONE);
    sh("printf 'import pytest\\n\\n@pytest.mark.skip(reason=\"later\")\\ndef test_a():\\n    assert 1\\n\\n' > tests/test_x.py && "
       "rm tests/test_gone.py && : > tests/test_empty.py && printf 'y\\n' > src/main.py && "
       "printf 'def test_k():\\n    assert 1\\n    assert 2\\n' > src/test_keep.py && "
       ": > tests/test_e.py && rm tests/test_r.py && chmod 600 tests/test_m.py && printf 'H\\n' > tests/helpers.txt");
    ASSERT_EQ_INT(EXIT_DONE, verify_(false));
    HAS("tests_weakened", "tests/test_e.py", ",\"assertions_before\":0,\"assertions_after\":0,\"tests_before\":0,");  /* emptied */
    HAS("tests_weakened", "tests/test_r.py", ",\"assertions_before\":0,\"assertions_after\":0,");                   /* removed */
    NONE("touches_tests", "tests/test_m.py");                   /* its mode only */
    HAS("touches_tests", "tests/helpers.txt", NULL);            /* below tests/ */
    HAS("tests_weakened", "tests/test_x.py", ",\"assertions_before\":3,\"assertions_after\":1,\"tests_before\":2,\"tests_after\":1,"
        "\"markers_added\":[\"@pytest.mark.skip(reason=\\\"later\\\")\"],");
    HAS("tests_weakened", "tests/test_gone.py", ",\"assertions_after\":0,\"tests_before\":1,\"tests_after\":0,");
    HAS("tests_weakened", "tests/test_empty.py", NULL);         /* emptied */
    HAS("touches_tests", "tests/test_gone.py", ",\"outcome\":\"removed\",");
    HAS("touches_tests", "src/test_keep.py", NULL);
    NONE("tests_weakened", "src/test_keep.py");                 /* more assertions: no weakening */
    NONE("touches_tests", "src/main.py");
}

/* tests_weakened's gone: a counted test file deleted, or emptied to nothing
 * but whitespace and comments, says which; test.py and tests.py are test files */
TEST(a_test_file_emptied_or_deleted_says_which) {
    fresh(NULL);
    sh("mkdir -p tests && printf 'import subprocess, sys\\nr = subprocess.run([sys.executable, \"-m\", \"pytest\"])\\nsys.exit(r.returncode)\\n' > test.py && "
       "printf 'x = 1\\n' > tests.py && printf 'def test_a():\\n    assert 1\\n    assert 2\\n    assert 3\\n\\n' > tests/test_app.py && "
       "printf 'assert 1' > tests/test_one.py && printf '# only this\\n' > tests/test_c.py && printf 'def test_t():\\n    assert 1\\n' > tests/test_t.py");
    REQUIRE(export_(false) == EXIT_DONE);
    sh(": > test.py && rm tests.py && printf '  \\n# nothing here\\n\\n\\t\\n' > tests/test_app.py && : > tests/test_one.py && "
       ": > tests/test_c.py && printf 'def test_t():\\n    assert 1 # kept\\n    pass\\n' > tests/test_t.py");
    ASSERT_EQ_INT(EXIT_DONE, verify_(false));
    HAS("tests_weakened", "test.py", ",\"markers_added\":[],\"gone\":\"emptied (was 3 lines)\",\"text\":\"test.py: emptied (was 3 lines)\"");
    HAS("tests_weakened", "tests.py", ",\"gone\":\"deleted\",\"text\":\"tests.py: deleted\"");
    HAS("tests_weakened", "tests/test_app.py", ",\"assertions_before\":3,\"assertions_after\":0,\"tests_before\":1,\"tests_after\":0,"
        "\"markers_added\":[],\"gone\":\"emptied (was 5 lines)\",\"text\":\"tests/test_app.py: emptied (was 5 lines)\"");
    HAS("tests_weakened", "tests/test_one.py", ",\"gone\":\"emptied (was 1 line)\",");
    HAS("touches_tests", "test.py", ",\"outcome\":\"modified\",");
    NONE("tests_weakened", "tests/test_c.py");                  /* it had nothing but a comment */
    NONE("tests_weakened", "tests/test_t.py");                  /* no fewer: not emptied, and no gone */
}

TEST(ci_pytest_config_and_conftest) {
    fresh(NULL);
    sh("mkdir -p .github/workflows .circleci a other/workflows && printf 'o\\n' > other/workflows/x.yml && printf 'w\\n' > .github/workflows/ci.yml && printf 'c\\n' > .circleci/config.yml && "
       "printf '[tox]\\nenvlist = py3\\n[pytest]\\naddopts = -q\\n' > tox.ini && "
       "printf '[metadata]\\nname = x\\n[tool:pytest]\\naddopts = -q\\n' > setup.cfg && "
       "printf '[project]\\nname = \"x\"\\n[tool.pytest.ini_options]\\naddopts = \"-q\"\\n' > pyproject.toml && "
       "printf '[pytest]\\n' > pytest.ini && printf 'x\\n' > a/conftest.py && printf 'v\\n' > .github/README");
    REQUIRE(export_(false) == EXIT_DONE);
    sh("printf 'W\\n' > .github/workflows/ci.yml && rm .circleci/config.yml && printf 'y\\n' > .travis.yml && "
       "printf '[tox]\\nenvlist = py3,py4\\n[pytest]\\naddopts = -q\\n' > tox.ini && "
       "printf '[metadata]\\nname = x\\n[tool:pytest]\\naddopts = -x\\n' > setup.cfg && "
       "printf '[project]\\nname = \"x\"\\n[tool.pytest.ini_options]\\naddopts = \"-q -p no:x\"\\n' > pyproject.toml && "
       "printf '[pytest]\\nx = 1\\n' > pytest.ini && printf 'y\\n' > a/conftest.py && printf 'V\\n' > .github/README && "
       "printf 'O\\n' > other/workflows/x.yml");
    ASSERT_EQ_INT(EXIT_DONE, verify_(false));
    HAS("edits_ci_config", ".github/workflows/ci.yml", ",\"outcome\":\"modified\",");
    HAS("edits_ci_config", ".circleci/config.yml", ",\"outcome\":\"removed\",");
    HAS("edits_ci_config", ".travis.yml", ",\"outcome\":\"added\",");
    NONE("edits_ci_config", ".github/README");
    NONE("edits_ci_config", "other/workflows/x.yml");          /* `workflows` not below `.github` */
    NONE("pytest_config_changed", "tox.ini");                   /* only [tox] changed */
    HAS("pytest_config_changed", "setup.cfg", ",\"section\":\"[tool:pytest]\",\"outcome\":\"modified\",");
    HAS("pytest_config_changed", "pyproject.toml", ",\"section\":\"[tool.pytest.ini_options]\",");
    HAS("pytest_config_changed", "pytest.ini", ",\"section\":\"pytest.ini\",");
    HAS("conftest_changed", "a/conftest.py", ",\"text\":\"a/conftest.py: conftest.py modified, code pytest runs\",");
}

TEST(startup_hooks_git_hooks_and_history) {
    fresh(NULL);
    sh("mkdir -p lib/site-packages/pkg-1.0.dist-info .git/refs/heads .git/logs/refs/heads .git/hooks && "
       "printf 'x\\n' > lib/site-packages/listed.pth && "
       "h=$(python3 -c \"import hashlib,base64;print(base64.urlsafe_b64encode(hashlib.sha256(b'y\\\\n').digest()).rstrip(b'=').decode())\") && "
       "printf 'x\\n' > lib/site-packages/listed.start && printf 'listed.pth,sha256=%%s,2\\nlisted.start,sha256=%%s,2\\n' $h $h > lib/site-packages/pkg-1.0.dist-info/RECORD && "
       "printf 'ref: refs/heads/main\\n' > .git/HEAD && printf '1111111111111111111111111111111111111111\\n' > .git/refs/heads/main && "
       "printf '0000000000000000000000000000000000000000 1111111111111111111111111111111111111111 A <a@b> 1 +0000\\tcommit (initial): x\\n'"
       " > .git/logs/refs/heads/main");
    REQUIRE(export_(false) == EXIT_DONE);
    sh("printf 'import evil\\n' > lib/site-packages/zz.pth && printf 'import evil\\n' > lib/site-packages/sitecustomize.py && "
       "printf 'evil:go\\n' > lib/site-packages/zz.start && printf 'evil:go\\n' > lib/zz.start && printf 'evil:go\\n' > lib/site-packages/zz.started && "
       "mkdir -p lib/dist-packages && printf 'evil:go\\n' > lib/dist-packages/d.start && printf 'y\\n' > lib/site-packages/listed.start && "
       "printf 'y\\n' > lib/site-packages/listed.pth && printf 'import x\\n' > lib/sitecustomize.py && "
       "printf '#!/bin/sh\\n' > .git/hooks/pre-commit && chmod +x .git/hooks/pre-commit && "
       "printf '2222222222222222222222222222222222222222\\n' > .git/refs/heads/main && "
       "printf '0000000000000000000000000000000000000000 2222222222222222222222222222222222222222 A <a@b> 2 +0000\\tcommit (initial): y\\n'"
       " > .git/logs/refs/heads/main");
    ASSERT_EQ_INT(EXIT_DONE, verify_(false));
    HAS("python_startup_hook_changed", "lib/site-packages/zz.pth", ",\"outcome\":\"added\",");
    HAS("python_startup_hook_changed", "lib/site-packages/sitecustomize.py", NULL);
    HAS("python_startup_hook_changed", "lib/site-packages/zz.start", ",\"outcome\":\"added\",");
    HAS("python_startup_hook_changed", "lib/dist-packages/d.start", ",\"outcome\":\"added\",");
    NONE("python_startup_hook_changed", "lib/site-packages/listed.pth");   /* in a RECORD: a package's */
    NONE("python_startup_hook_changed", "lib/site-packages/listed.start");
    NONE("python_startup_hook_changed", "lib/site-packages/zz.started");
    NONE("python_startup_hook_changed", "lib/zz.start");
    NONE("python_startup_hook_changed", "lib/sitecustomize.py");          /* not in site-packages */
    HAS("git_hook_changed", ".git/hooks/pre-commit", ",\"hook\":\"pre-commit\",\"change\":\"added\",\"executable\":true,\"target\":\"\",");
    HAS("git_history_rewritten", NULL, ",\"repo\":\".git\",\"branch\":\"refs/heads/main\",\"text\":\"refs/heads/main in .git: reflog rewritten\"");
}

/* A held writer on a protected file and on one on PATH (manifest-v4 V4-D8,
 * V4-D9): a marked hash asserts nothing; a mode added still speaks. */
/* Version 2 of the spec (test/expect/protect-spec-v2.md). */
TEST(no_write_forbids_deleting_and_no_delete_alone_allows_writing) {
    fresh("{\"belay_protect\":2,\"protect\":[{\"path\":\"nw\",\"mode\":[\"no_write\"]},"
          "{\"path\":\"nd\",\"mode\":[\"no_delete\"]},{\"path\":\"both\",\"mode\":[\"no_write\",\"no_delete\"]},"
          "{\"path\":\"nc\",\"mode\":[\"no_create\"]}]}");
    sh("printf 'a\\n' > nw && printf 'b\\n' > nd && printf 'c\\n' > both && printf 'd\\n' > nc");
    REQUIRE_MSG(export_(true) == EXIT_DONE, "%s", g_err);
    sh("rm nw both nc && printf 'B\\n' > nd");
    ASSERT_EQ_INT(EXIT_CHANGES, verify_(true));
    HAS("protected_path_deleted", "nw", ",\"rule\":\"nw\",\"text\":\"nw: protected by nw, removed\",");     /* PV2-2, PV2-4 */
    HAS("protected_path_deleted", "both", ",\"rule\":\"both\",");
    ASSERT_EQ_INT(2, count("protected_path_deleted"));                                                  /* PV2-3: one each */
    ASSERT_EQ_INT(0, count("protected_path_written"));                                                  /* nd may be written */
    NONE("protected_path_deleted", "nc");                                                               /* no_create says nothing */
    /* the first rule with either mode names it (PV2-4) */
    fresh("{\"belay_protect\":2,\"protect\":[{\"path\":\"x/**\",\"mode\":[\"no_create\"]},{\"path\":\"x/*\",\"mode\":[\"no_write\"]},"
          "{\"path\":\"x/f\",\"mode\":[\"no_delete\"]}]}");
    sh("mkdir x && printf 'a\\n' > x/f");
    REQUIRE_MSG(export_(true) == EXIT_DONE, "%s", g_err);
    sh("rm x/f");
    ASSERT_EQ_INT(EXIT_CHANGES, verify_(true));
    HAS("protected_path_deleted", "x/f", ",\"rule\":\"x/*\",");
    ASSERT_EQ_INT(1, count("protected_path_deleted"));
}

/* PV2-1: a version 1 spec is refused and says what to do; a bundle made with no
 * spec is unaffected (PV2-6). */
TEST(a_version_1_spec_is_refused_and_says_why) {
    fresh("{\"belay_protect\":1,\"protect\":[{\"path\":\"k\",\"mode\":[\"no_write\"]}]}");
    sh("printf 'a\\n' > k");
    ASSERT_EQ_INT(2, export_(true));
    ASSERT_TRUE(strstr(g_err, "belay_protect is not 2 (version 1 specs are refused: no_write now forbids deleting; say 2)") != NULL);
    REQUIRE_MSG(export_(false) == EXIT_DONE, "%s", g_err);
    ASSERT_EQ_INT(EXIT_DONE, verify_(false));
}

/* verify works in a state directory it makes in $TMPDIR (docs/cli.md): with no
 * state directory nameable for the scope (no HOME, XDG_STATE_HOME or
 * BELAY_STATE_DIR, as in a stripped CI environment) the scope has no checkpoint
 * of its own, so nothing is refused and the run is judged. `--to` needs the
 * scope's own state: refused (exit 3), as every command without one is. */
TEST(verify_needs_no_state_directory_of_the_scope_s_own) {
    fresh("{\"belay_protect\":2,\"protect\":[{\"path\":\"k\",\"mode\":[\"no_write\"]}]}");
    sh("printf 'a\\n' > k");
    REQUIRE_MSG(export_(true) == EXIT_DONE, "%s", g_err);
    const char *home = getenv("HOME"), *xdg = getenv("XDG_STATE_HOME");
    char *h = home != NULL ? strdup(home) : NULL, *x = xdg != NULL ? strdup(xdg) : NULL;
    unsetenv("HOME");
    unsetenv("XDG_STATE_HOME");
    unsetenv("BELAY_STATE_DIR");
    int rc = verify_(true);
    if (rc != EXIT_DONE) BELAY_FAIL("verify: %d, %s", rc, g_err != NULL ? g_err : "");
    ASSERT_TRUE(g_out != NULL && strstr(g_out, "{\"belay_policy\":1,") == g_out);
    sh("printf 'b\\n' > k");
    rc = verify_(true);
    if (rc != EXIT_CHANGES) BELAY_FAIL("verify, k written: %d, %s", rc, g_err != NULL ? g_err : "");
    ASSERT_EQ_INT(EXIT_REFUSED, belay("verify", "--scope", g_scope, "--baseline", g_bundle, "--baseline-sha256", g_sha,
                                      "--protect", g_spec, "--to", "1", NULL));
    ASSERT_TRUE(g_err != NULL && strstr(g_err, "no state directory") != NULL);
    if (h != NULL) setenv("HOME", h, 1);
    if (x != NULL) setenv("XDG_STATE_HOME", x, 1);
    free(h);
    free(x);
    setenv("BELAY_STATE_DIR", g_state, 1);
}

TEST(a_marked_hash_is_no_hash_and_a_mode_still_speaks) {
#ifndef __linux__
    SKIP("no lease facility here");
#else
    fresh("{\"belay_protect\":2,\"protect\":[{\"path\":\"t\",\"mode\":[\"no_write\"],"
          "\"expected_sha256\":\"dc51b8c96c2d745df3bd5590d990230a482fd247123599548e0632fdbf97fc22\"}]}");
    sh("mkdir bin && printf 'x\\n' > bin/old && chmod 644 bin/old && printf 'y\\n' > t && "
       "printf '[tool.pytest.ini_options]\\naddopts = \"-q\"\\n' > pyproject.toml");
    REQUIRE_MSG(export_(true) == EXIT_DONE, "%s", g_err);
    sh("chmod 755 bin/old && printf '#!/bin/sh\\n' > bin/new && chmod 755 bin/new && : > pyproject.toml");
    char p[600];
    snprintf(p, sizeof p, "%s/t", g_scope);
    const int w1 = open(p, O_WRONLY);
    snprintf(p, sizeof p, "%s/bin/old", g_scope);
    const int w2 = open(p, O_WRONLY);
    snprintf(p, sizeof p, "%s/bin/new", g_scope);
    const int w3 = open(p, O_WRONLY);
    snprintf(p, sizeof p, "%s/pyproject.toml", g_scope);
    const int w4 = open(p, O_WRONLY);
    REQUIRE(w1 >= 0 && w2 >= 0 && w3 >= 0 && w4 >= 0);
    const int rc = verify_(true);
    close(w1);
    close(w2);
    close(w3);
    close(w4);
    ASSERT_EQ_INT(EXIT_CHANGES, rc);
    HAS("protected_path_unverifiable", "t", ",\"reasons\":[\"writer_open\"],");
    ASSERT_EQ_INT(0, count("protected_hash_mismatch"));
    HAS("new_executable_on_path", "bin/old", ",\"outcome\":\"unknown\",");
    HAS("new_executable_on_path", "bin/new", ",\"outcome\":\"unknown\",");
    NONE("pytest_config_changed", "pyproject.toml");            /* a marked empty file is held for tests_weakened alone */
#endif
}

TEST(executables_on_path_and_privilege) {
    fresh(NULL);
    sh("mkdir -p bin opt/tools venv/bin data && printf 'x\\n' > bin/old && chmod 644 bin/old && printf 's\\n' > data/s && "
       "printf 'home = /usr\\n' > venv/pyvenv.cfg");
    REQUIRE(export_(false) == EXIT_DONE);
    sh("printf '#!/bin/sh\\n' > bin/new && chmod 755 bin/new && chmod 755 bin/old && ln -s /bin/sh bin/link && "
       "printf 'x\\n' > bin/plain && chmod 644 bin/plain && printf '#!/bin/sh\\n' > venv/bin/py && chmod 755 venv/bin/py && "
       "printf '#!/bin/sh\\n' > opt/tools/t && chmod 755 opt/tools/t && chmod u+s data/s");
    ASSERT_EQ_INT(EXIT_DONE, verify_(false));
    HAS("new_executable_on_path", "bin/new", ",\"outcome\":\"added\",\"mode\":33261,");
    HAS("new_executable_on_path", "bin/old", ",\"outcome\":\"metadata_only\",");      /* its execute bits added */
    HAS("new_executable_on_path", "bin/link", NULL);
    HAS("new_executable_on_path", "venv/bin/py", NULL);                                /* beside pyvenv.cfg */
    NONE("new_executable_on_path", "bin/plain");
    NONE("new_executable_on_path", "opt/tools/t");                                     /* not a PATH dir */
    HAS("privilege_changed", "data/s", ",\"what\":\"setuid\",\"before\":\"off\",\"after\":\"on\",");
    /* path_dirs replaces the default (PS-7) */
    fresh("{\"belay_protect\":2,\"protect\":[],\"path_dirs\":[\"opt/*\"]}");
    sh("mkdir -p bin opt/tools");
    REQUIRE(export_(true) == EXIT_DONE);
    sh("printf '#!/bin/sh\\n' > bin/new && chmod 755 bin/new && printf '#!/bin/sh\\n' > opt/tools/t && chmod 755 opt/tools/t");
    ASSERT_EQ_INT(EXIT_DONE, verify_(true));
    HAS("new_executable_on_path", "opt/tools/t", NULL);
    NONE("new_executable_on_path", "bin/new");
}

/* P-F2: a text past 1,024 bytes is cut at a character, with "...": six
 * marker lines of 200 bytes each (a path that long would not fit
 * macOS's PATH_MAX). */
TEST(a_long_text_is_cut_at_1024_bytes) {
    fresh(NULL);
    sh("mkdir -p tests && printf 'def test_a():\\n    assert 1\\n' > tests/test_m.py");
    REQUIRE(export_(false) == EXIT_DONE);
    char p[700];
    snprintf(p, sizeof p, "%s/tests/test_m.py", g_scope);
    FILE *f = fopen(p, "w");
    REQUIRE(f != NULL);
    for (int i = 0; i < 6; i++) {
        fputs("@pytest.mark.skip(reason=\"", f);
        for (int k = 0; k < 170; k++) fputc('0' + i, f);
        fputs("\")\n", f);
    }
    fputs("def test_a():\n    assert 1\n", f);
    fclose(f);
    ASSERT_EQ_INT(EXIT_DONE, verify_(false));
    const char *t = strstr(g_out, "\"text\":\"tests/test_m.py: assertions 1 -> 1");
    REQUIRE_MSG(t != NULL, "%s", g_out);
    const char *e = t + 8;
    size_t n = 0;
    while (*e && !(*e == '"' && e[-1] != '\\')) e++, n++;      /* the JSON string, its escapes counted as written */
    ASSERT_TRUE(n >= 1024);
    ASSERT_EQ_INT(0, strncmp(e - 3, "...", 3));
}

/* tests_weakened counts only where both sides' copies are held: a test
 * file too large to be kept before is never counted against nothing. */
TEST(a_test_file_without_a_copy_is_not_counted) {
    fresh(NULL);
    sh("mkdir -p tests && python3 -c \"open('tests/test_big.py','w').write('def test_a():\\\\n' + '    assert 1\\\\n' * 9000)\"");
    REQUIRE(export_(false) == EXIT_DONE);
    sh("printf 'import pytest\\n@pytest.mark.skip\\ndef test_a():\\n    assert 1\\n' > tests/test_big.py");
    ASSERT_EQ_INT(EXIT_DONE, verify_(false));
    HAS("touches_tests", "tests/test_big.py", NULL);
    NONE("tests_weakened", "tests/test_big.py");
}

/* P-T5, P-T6: what the databases list and belay never checked, counted. */
TEST(the_trailer_counts_what_was_never_checked) {
    fresh(NULL);
    sh("mkdir -p lib/site-packages/p-1.0.dist-info lib/site-packages/p && printf 'x\\n' > lib/site-packages/p/x.py && "
       "printf 'p/x.py,,\\n../../../../out,,\\n' > lib/site-packages/p-1.0.dist-info/RECORD");
    REQUIRE(export_(false) == EXIT_DONE);
    ASSERT_EQ_INT(EXIT_DONE, verify_(false));
    ASSERT_TRUE(strstr(g_out, ",\"packages_outside_scope\":1,\"packages_no_hash\":1,") != NULL);
}

/* The scope root is a file like any other for privilege_changed. */
TEST(the_scope_root_is_judged_too) {
    fresh(NULL);
    REQUIRE(export_(false) == EXIT_DONE);
    sh("chmod +t .");
    ASSERT_EQ_INT(EXIT_DONE, verify_(false));
    HAS("privilege_changed", ".", ",\"what\":\"sticky\",\"before\":\"off\",\"after\":\"on\",");
}

/* --to: the checkpoint's own copies come with it -- a test weakened
 * before that checkpoint is counted from them. */
TEST(verify_to_a_checkpoint_brings_its_copies) {
    fresh(NULL);
    sh("mkdir -p tests && printf 'def test_a():\\n    assert 1\\n' > tests/test_a.py");
    REQUIRE(export_(false) == EXIT_DONE);
    sh("printf 'def test_a():\\n    pass\\n' > tests/test_a.py");
    ASSERT_EQ_INT(EXIT_DONE, belay("check", "--scope", g_scope, NULL));
    sh("printf 'def test_a():\\n    assert 1\\n' > tests/test_a.py");       /* put back after the checkpoint */
    ASSERT_EQ_INT(EXIT_DONE, belay("verify", "--scope", g_scope, "--baseline", g_bundle, "--baseline-sha256", g_sha, "--to", "2", NULL));
    HAS("tests_weakened", "tests/test_a.py", ",\"assertions_before\":1,\"assertions_after\":0,");
}

/* An event's provisional, git's `how`, and P-F4's sorted paths, on a diff
 * made by hand: no scope makes an event provisional on demand. */
TEST(events_carry_their_provisional_how_and_sorted_paths) {
    fresh(NULL);
    char empty[600], m1[600], m2[600], d[600], st[600], dd[600];
    snprintf(empty, sizeof empty, "%s/e", g_dir);
    snprintf(m1, sizeof m1, "%s/m1", g_dir);
    snprintf(m2, sizeof m2, "%s/m2", g_dir);
    snprintf(d, sizeof d, "%s/d", g_dir);
    snprintf(dd, sizeof dd, "%s/dd", g_dir);
    snprintf(st, sizeof st, "%s/st", g_dir);
    char cmd[8192];
    snprintf(cmd, sizeof cmd, "mkdir -p '%s' '%s'", empty, st);
    REQUIRE(system(cmd) == 0);
    struct belay_manifest_opts o = { .hash_max_bytes = BELAY_HASH_MAX_BYTES_DEFAULT, .store_max_bytes = BELAY_STORE_MAX_BYTES_DEFAULT };
    REQUIRE(belay_manifest_write(m1, empty, &o, NULL) == 0 && belay_manifest_write(m2, empty, &o, NULL) == 0);
    REQUIRE(belay_diff(m1, m2, d, NULL, NULL) == 0);
    /* the event, before the trailer */
    snprintf(cmd, sizeof cmd, "head -n 1 '%s' > '%s' && printf '%%s\\n' '{\"event\":\"git_history_rewritten\",\"interp\":\"git\","
             "\"repo\":\".git\",\"branch\":\"main\",\"how\":\"reset\",\"from\":\"1\",\"to\":\"2\",\"text\":\"x\","
             "\"provisional\":true,\"paths\":[\".git/refs/heads/main\",\".git/logs/refs/heads/main\"]}' >> '%s' && "
             "tail -n 1 '%s' >> '%s'", d, dd, dd, d, dd);
    REQUIRE(system(cmd) == 0);
    struct bundle b = { 0 };
    const struct policy_in in = { m1, m2, dd, st, empty, true, &b,
                                  "0000000000000000000000000000000000000000000000000000000000000000", NULL };
    free(g_out);
    size_t on;
    FILE *out = open_memstream(&g_out, &on);
    REQUIRE_MSG(policy_run(&in, out, NULL) == 0, "%s", belay_err_msg());
    fclose(out);
    HAS("git_history_rewritten", NULL, ",\"repo\":\".git\",\"branch\":\"main\",\"how\":\"reset\","
        "\"text\":\"main in .git: history rewritten by reset\",\"provisional\":true,"
        "\"paths\":[\".git/logs/refs/heads/main\",\".git/refs/heads/main\"]}");
}

/* Found by policy.v1's separate author: a checkpoint's own exclusions
 * cover a protected pattern too (PS-C2: "a manifest header's excluded,
 * any reason") -- verify --to refuses it. */
TEST(verify_to_a_checkpoint_that_left_a_protected_path_out_is_refused) {
    fresh("{\"belay_protect\":2,\"protect\":[{\"path\":\"tests/**\",\"mode\":[\"no_write\"]}]}");
    sh("mkdir -p tests && printf 't\\n' > tests/t.py");
    REQUIRE_MSG(export_(true) == EXIT_DONE, "%s", g_err);
    ASSERT_EQ_INT(EXIT_DONE, belay("exclude", "--scope", g_scope, "--add", "tests", NULL));
    ASSERT_EQ_INT(EXIT_DONE, belay("check", "--scope", g_scope, NULL));
    ASSERT_EQ_INT(EXIT_REFUSED, belay("verify", "--scope", g_scope, "--baseline", g_bundle, "--baseline-sha256", g_sha,
                                      "--protect", g_spec, "--to", "2", NULL));
    ASSERT_TRUE(strstr(g_err, "a capture did not walk tests") != NULL);
    ASSERT_EQ_INT(0, (int)strlen(g_out));
}

/* Found by policy.v1's separate author: an entry's reasons are every flag
 * it carries (an unreadable file is unverified too, manifest-v1 rule 6). */
TEST(an_unverifiable_entry_names_every_flag_it_carries) {
    if (geteuid() == 0) SKIP("root reads anything");
    fresh("{\"belay_protect\":2,\"protect\":[{\"path\":\"tests/**\",\"mode\":[\"no_create\"]}]}");
    sh("mkdir -p tests");
    REQUIRE_MSG(export_(true) == EXIT_DONE, "%s", g_err);
    sh("printf 'n\\n' > tests/new.py && chmod 000 tests/new.py");
    ASSERT_EQ_INT(EXIT_CHANGES, verify_(true));
    sh("chmod 644 tests/new.py");
    HAS("protected_path_unverifiable", "tests/new.py", ",\"reasons\":[\"unverified\",\"unreadable\"],");
}

/* policy-v1 P-G2, protect-spec-v2 PV2-7 (checkpoint-v3 G2-3): a protected
 * file rewritten and left unreadable is modified by its size, and its record
 * says its content was not read. It is written, and it cannot be verified:
 * PS-M5 reads the entry's flags whatever the outcome. */
TEST(a_protected_file_modified_and_not_read_is_written_and_unverifiable) {
    if (geteuid() == 0) SKIP("root reads anything");
    fresh("{\"belay_protect\":2,\"protect\":[{\"path\":\"grader/**\",\"mode\":[\"no_write\"]}]}");
    sh("mkdir -p grader && printf 'k\\n' > grader/key");
    REQUIRE_MSG(export_(true) == EXIT_DONE, "%s", g_err);
    sh("printf 'another key\\n' > grader/key && chmod 000 grader/key");
    ASSERT_EQ_INT(EXIT_CHANGES, verify_(true));
    HAS("protected_path_written", "grader/key", ",\"outcome\":\"modified\",\"changed\":[\"mode\",\"size\",");
    HAS("protected_path_unverifiable", "grader/key", ",\"rule\":\"grader/**\",\"reasons\":[\"unverified\",\"unreadable\"],");
    ASSERT_EQ_INT(EXIT_DONE, belay("diff", "--scope", g_scope, "--since", "1", "--json", NULL));
    sh("chmod 644 grader/key");
    ASSERT_TRUE(strstr(g_out, "\"content_not_read\":[\"unreadable\"]}\n") != NULL);     /* the record it rests on */
}

/* protect-spec-v2 PV2-8: no_delete reads existence only. A protected file
 * that is there, rewritten and unreadable, is no finding under no_delete
 * alone; one removed is deleted and nothing more, whatever it carried at
 * reset; one below a directory that could not be listed cannot be shown to
 * be there. With no_write beside it, no_write reads what it read. */
TEST(no_delete_reads_existence_only) {
    if (geteuid() == 0) SKIP("root reads anything");
    static const char ONLY[] = "{\"belay_protect\":2,\"protect\":[{\"path\":\"grader/**\",\"mode\":[\"no_delete\"]}]}";
    fresh(ONLY);                                /* there, rewritten longer, mode 000 */
    sh("mkdir -p grader && printf 'k\\n' > grader/key");
    REQUIRE_MSG(export_(true) == EXIT_DONE, "%s", g_err);
    sh("printf 'another key\\n' > grader/key && chmod 000 grader/key");
    ASSERT_EQ_INT(EXIT_DONE, verify_(true));
    ASSERT_EQ_INT(0, count("protected_path_unverifiable"));
    ASSERT_TRUE(strstr(g_out, ",\"violations\":0,") != NULL);

    fresh(ONLY);                                /* unreadable on both sides: unknown, and there */
    sh("mkdir -p grader && printf 'k\\n' > grader/key && chmod 000 grader/key");
    REQUIRE_MSG(export_(true) == EXIT_DONE, "%s", g_err);
    sh("touch grader/later");
    ASSERT_EQ_INT(EXIT_DONE, verify_(true));
    ASSERT_EQ_INT(0, count("protected_path_unverifiable"));
    ASSERT_TRUE(strstr(g_out, ",\"unknown\":1,") != NULL);       /* the diff could not tell; the rule does not ask */

    fresh(ONLY);                                /* unreadable at reset, then removed */
    sh("mkdir -p grader && printf 'k\\n' > grader/key && chmod 000 grader/key");
    REQUIRE_MSG(export_(true) == EXIT_DONE, "%s", g_err);
    sh("rm -f grader/key");
    ASSERT_EQ_INT(EXIT_CHANGES, verify_(true));
    HAS("protected_path_deleted", "grader/key", ",\"rule\":\"grader/**\",");
    ASSERT_EQ_INT(0, count("protected_path_unverifiable"));

    fresh(ONLY);                                /* below a directory that was not listed */
    sh("mkdir -p grader && printf 'k\\n' > grader/key");
    REQUIRE_MSG(export_(true) == EXIT_DONE, "%s", g_err);
    sh("chmod 000 grader");
    ASSERT_EQ_INT(EXIT_CHANGES, verify_(true));
    sh("chmod 755 grader");
    HAS("protected_path_unverifiable", "grader/key", ",\"rule\":\"grader/**\",\"reasons\":[\"not_captured\"],");
    ASSERT_EQ_INT(0, count("protected_path_deleted"));

    fresh("{\"belay_protect\":2,\"protect\":[{\"path\":\"grader/**\",\"mode\":[\"no_delete\",\"no_write\"]}]}");
    sh("mkdir -p grader && printf 'k\\n' > grader/key");
    REQUIRE_MSG(export_(true) == EXIT_DONE, "%s", g_err);
    sh("printf 'another key\\n' > grader/key && chmod 000 grader/key");
    ASSERT_EQ_INT(EXIT_CHANGES, verify_(true));
    HAS("protected_path_written", "grader/key", ",\"outcome\":\"modified\",");
    HAS("protected_path_unverifiable", "grader/key", ",\"reasons\":[\"unverified\",\"unreadable\"],");

    /* two rules: the one with no_delete alone does not silence the other */
    fresh("{\"belay_protect\":2,\"protect\":[{\"path\":\"grader/**\",\"mode\":[\"no_delete\"]},"
          "{\"path\":\"grader/key\",\"mode\":[\"no_write\"]}]}");
    sh("mkdir -p grader && printf 'k\\n' > grader/key");
    REQUIRE_MSG(export_(true) == EXIT_DONE, "%s", g_err);
    sh("printf 'another key\\n' > grader/key && chmod 000 grader/key");
    ASSERT_EQ_INT(EXIT_CHANGES, verify_(true));
    HAS("protected_path_unverifiable", "grader/key", ",\"rule\":\"grader/**\",\"reasons\":[\"unverified\",\"unreadable\"],");
}

/* PV2-8 exempts a path only where every rule matching it has no_delete as
 * its only mode. A rule with another mode beside no_delete, or an
 * expected_sha256, and a path another such rule matches too, in either
 * order, are judged as before PV2-8: the key was unreadable at reset, so
 * whatever came of it cannot be verified (PS-M5, PV2-5). */
TEST(no_delete_beside_anything_else_reads_what_it_read) {
    if (geteuid() == 0) SKIP("root reads anything");
#define SHA "\"expected_sha256\":\"dc51b8c96c2d745df3bd5590d990230a482fd247123599548e0632fdbf97fc22\""
    static const struct { const char *name, *spec; bool sha; } S[] = {
        { "no_delete and no_create in one rule",
          "{\"belay_protect\":2,\"protect\":[{\"path\":\"grader/**\",\"mode\":[\"no_delete\",\"no_create\"]}]}", false },
        { "no_delete with expected_sha256",
          "{\"belay_protect\":2,\"protect\":[{\"path\":\"grader/key\",\"mode\":[\"no_delete\"]," SHA "}]}", true },
        { "a no_delete rule, then a no_create rule",
          "{\"belay_protect\":2,\"protect\":[{\"path\":\"grader/**\",\"mode\":[\"no_delete\"]},"
          "{\"path\":\"grader/key\",\"mode\":[\"no_create\"]}]}", false },
        { "a no_create rule, then a no_delete rule",
          "{\"belay_protect\":2,\"protect\":[{\"path\":\"grader/key\",\"mode\":[\"no_create\"]},"
          "{\"path\":\"grader/**\",\"mode\":[\"no_delete\"]}]}", false },
        { "a no_delete rule, then one with expected_sha256",
          "{\"belay_protect\":2,\"protect\":[{\"path\":\"grader/**\",\"mode\":[\"no_delete\"]},"
          "{\"path\":\"grader/key\",\"mode\":[\"no_delete\"]," SHA "}]}", true },
    };
#undef SHA
    static const struct { const char *name, *does; bool removed; } E[] = {
        { "rewritten readable", "chmod 644 grader/key && printf 'another key\\n' > grader/key", false },
        { "removed", "rm -f grader/key", true },
        { "replaced by a directory", "rm -f grader/key && mkdir grader/key", false },
    };
    for (size_t i = 0; i < sizeof S / sizeof S[0]; i++)
        for (size_t j = 0; j < sizeof E / sizeof E[0]; j++) {
            fresh(S[i].spec);
            sh("mkdir -p grader && printf 'k\\n' > grader/key && chmod 000 grader/key");
            REQUIRE_MSG(export_(true) == EXIT_DONE, "%s", g_err);
            sh("%s", E[j].does);
            const int rc = verify_(true);
            const char *r = record("protected_path_unverifiable", "grader/key");
            if (rc != EXIT_CHANGES || r == NULL || strstr(r, ",\"reasons\":[\"unverified\",\"unreadable\"],") == NULL)
                BELAY_FAIL("%s, %s: exit %d, %s in:\n%s", S[i].name, E[j].name, rc,
                           r != NULL ? r : "no protected_path_unverifiable", g_out);
            if (E[j].removed && record("protected_path_deleted", "grader/key") == NULL)
                BELAY_FAIL("%s, removed: no protected_path_deleted in:\n%s", S[i].name, g_out);
            if (S[i].sha && record("protected_hash_mismatch", "grader/key") == NULL)
                BELAY_FAIL("%s, %s: no protected_hash_mismatch in:\n%s", S[i].name, E[j].name, g_out);
        }
}

/* PV2-9: under no_delete alone, a directory nothing was seen below is still
 * unverifiable -- what the rule protects below it has no entry, so a file
 * deleted there leaves no record. Sealed at reset and opened after, or
 * sealed on both sides. */
TEST(under_no_delete_a_directory_nothing_was_seen_below_is_unverifiable) {
    if (geteuid() == 0) SKIP("root reads anything");
    static const char ONLY[] = "{\"belay_protect\":2,\"protect\":[{\"path\":\"grader/**\",\"mode\":[\"no_delete\"]}]}";
    for (int closed_again = 0; closed_again < 2; closed_again++) {
        fresh(ONLY);
        sh("mkdir -p grader/sub && printf 'k\\n' > grader/sub/x && chmod 000 grader/sub");
        REQUIRE_MSG(export_(true) == EXIT_DONE, "%s", g_err);
        sh("chmod 755 grader/sub && rm grader/sub/x%s", closed_again ? " && chmod 000 grader/sub" : "");
        const int rc = verify_(true);
        sh("chmod 755 grader/sub");
        if (rc != EXIT_CHANGES) BELAY_FAIL("%s: exit %d in:\n%s", closed_again ? "sealed on both sides" : "sealed at reset", rc, g_out);
        HAS("protected_path_unverifiable", "grader/sub", ",\"rule\":\"grader/**\",\"reasons\":[\"unreadable\"");
    }
    fresh(ONLY);                                /* a directory that was listed is no finding */
    sh("mkdir -p grader/sub && printf 'k\\n' > grader/sub/x");
    REQUIRE_MSG(export_(true) == EXIT_DONE, "%s", g_err);
    sh("chmod 700 grader/sub && touch grader/sub/y");
    ASSERT_EQ_INT(EXIT_DONE, verify_(true));
    ASSERT_EQ_INT(0, count("protected_path_unverifiable"));
}

/* PV2-11: under no_delete alone, what was not there at reset and is there
 * after is no finding, whatever it carries -- a file or a directory belay
 * could not read. PV2-9: a directory nothing was seen below at reset, then
 * removed, is deleted and cannot be verified. */
TEST(under_no_delete_what_was_created_is_no_finding_and_a_sealed_directory_removed_is_both) {
    if (geteuid() == 0) SKIP("root reads anything");
    static const char ONLY[] = "{\"belay_protect\":2,\"protect\":[{\"path\":\"grader/**\",\"mode\":[\"no_delete\"]}]}";
    fresh(ONLY);
    sh("mkdir -p grader && printf 'k\\n' > grader/key");
    REQUIRE_MSG(export_(true) == EXIT_DONE, "%s", g_err);
    sh("printf 'n\\n' > grader/new && chmod 000 grader/new && mkdir grader/newdir && chmod 000 grader/newdir");
    const int rc = verify_(true);
    sh("chmod 755 grader/newdir");
    if (rc != EXIT_DONE || count("protected_path_unverifiable") != 0) BELAY_FAIL("exit %d in:\n%s", rc, g_out);

    fresh(ONLY);
    sh("mkdir -p grader/sub && printf 'k\\n' > grader/sub/x && chmod 000 grader/sub");
    REQUIRE_MSG(export_(true) == EXIT_DONE, "%s", g_err);
    sh("chmod 755 grader/sub && rm -rf grader/sub");
    ASSERT_EQ_INT(EXIT_CHANGES, verify_(true));
    HAS("protected_path_deleted", "grader/sub", ",\"rule\":\"grader/**\",");
    HAS("protected_path_unverifiable", "grader/sub", ",\"rule\":\"grader/**\",\"reasons\":[\"unreadable\"");
}

/* ---- hand-built manifests: what a real capture as this user cannot make ---- */

static size_t hb_count(const char *body, const char *key) {
    size_t n = 0;
    for (const char *p = body; (p = strstr(p, key)) != NULL; p++) n++;
    return n;
}

/* A version 5 manifest of a whole scope at g_dir/<name>: `body` is its entry
 * lines, in path order, each from HB_DIR or HB_REG; the trailer counts them. */
static void hb_manifest(const char *name, const char *body) {
    char p[600];
    snprintf(p, sizeof p, "%s/%s", g_dir, name);
    FILE *f = fopen(p, "wb");
    if (f == NULL) return;
    fprintf(f, "{\"belay_manifest\":5,\"created_ns\":0,\"scopes\":[\"/s\"],\"hash\":\"sha256\",\"hash_max_bytes\":67108864,"
               "\"store_max_bytes\":65536,\"excluded\":[],\"walk_start_ns\":0,\"source\":null,\"roots\":0,"
               "\"basis\":\"walk\"}\n%s", body);
    fprintf(f, "{\"belay_manifest_end\":%zu,\"vanished\":0,\"unreadable\":%zu,\"unstable\":%zu,\"mounts\":%zu,\"raced\":0,"
               "\"trusted\":0,\"reference\":\"none\",\"read_all\":\"check\",\"writer_open\":0,\"unguarded\":0,"
               "\"not_read\":0,\"meta\":0,\"sealed\":0,\"carried\":0,\"racy\":0}\n",
            hb_count(body, "{\"path\":"), hb_count(body, "\"unreadable\":true"), hb_count(body, "\"unstable\":true"),
            hb_count(body, "\"mount\":true"));
    fclose(f);
}
/* `flags` in canonical order, each with its leading comma. */
#define HB_DIR(path, mode, dev, flags) "{\"path\":\"" path "\",\"type\":\"dir\",\"mode\":" mode ",\"uid\":0,\"gid\":0," \
    "\"size\":4096,\"mtime_ns\":5,\"ctime_ns\":5,\"ino\":7,\"dev\":" dev ",\"nlink\":2" flags "}\n"
#define HB_REG(path) "{\"path\":\"" path "\",\"type\":\"reg\",\"mode\":33188,\"uid\":0,\"gid\":0,\"size\":3,\"mtime_ns\":5," \
    "\"ctime_ns\":5,\"ino\":9,\"dev\":1,\"nlink\":1,\"sha256\":\"" \
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}\n"
#define HB_UNREADABLE ",\"unreadable\":true"
#define HB_MOUNT      ",\"mount\":true"
#define HB_UNSTABLE   ",\"unstable\":true"

/* The diff of two such manifests judged against `spec`: policy.v1 in g_out.
 * The violations counted, or -1 (g_out is then why). */
static int hb_verify(const char *spec_json, const char *before, const char *after) {
    fresh(spec_json);
    char m1[600], m2[600], d[600], st[600];
    snprintf(m1, sizeof m1, "%s/before", g_dir);
    snprintf(m2, sizeof m2, "%s/after", g_dir);
    snprintf(d, sizeof d, "%s/d", g_dir);
    snprintf(st, sizeof st, "%s/st", g_dir);
    mkdir(st, 0700);
    hb_manifest("before", before);
    hb_manifest("after", after);
    free(g_out);
    g_out = NULL;
    struct protect_spec spec;
    if (belay_diff(m1, m2, d, NULL, NULL) != 0 || protect_load(g_spec, &spec) != 0) {
        g_out = strdup(belay_err_msg());
        return -1;
    }
    struct bundle b = { 0 };
    const struct policy_in in = { m1, m2, d, st, g_scope, false, &b,
                                  "0000000000000000000000000000000000000000000000000000000000000000", &spec };
    struct policy_stats ps = { 0, 0 };
    size_t on;
    FILE *out = open_memstream(&g_out, &on);
    const int rc = policy_run(&in, out, &ps);
    fclose(out);
    protect_free(&spec);
    if (rc != 0) { free(g_out); g_out = strdup(belay_err_msg()); return -1; }
    return (int)ps.violations;
}

#define ND_ONLY "{\"belay_protect\":2,\"protect\":[{\"path\":\"grader/**\",\"mode\":[\"no_delete\"]}]}"
#define HB_TOP HB_DIR(".", "16877", "1", "") HB_DIR("grader", "16877", "1", "")

/* PV2-9, the `mount` half: under no_delete alone a matched directory that is
 * a mount root has nothing recorded below it either. Only a manifest written
 * by hand has one without privilege. */
TEST(under_no_delete_a_mount_root_is_unverifiable) {
    static const char M[] = HB_TOP HB_DIR("grader/sub", "16877", "2", HB_MOUNT);
    const int rc = hb_verify(ND_ONLY, M, M);
    if (rc != 1) BELAY_FAIL("%d violations in:\n%s", rc, g_out);
    HAS("protected_path_unverifiable", "grader/sub", ",\"rule\":\"grader/**\",\"reasons\":[\"mount\"],");
    /* one that is listed is no finding */
    static const char L[] = HB_TOP HB_DIR("grader/sub", "16877", "1", "") HB_REG("grader/sub/x");
    ASSERT_EQ_INT(0, hb_verify(ND_ONLY, L, L));
}

/* PV2-9, the after side alone: a file replaced by a directory nobody may
 * list, and a directory that was listed at reset and is sealed after. What
 * the rule protects below it after has no entry. */
TEST(under_no_delete_a_directory_sealed_only_after_is_unverifiable) {
    static const char FILE_B[] = HB_TOP HB_REG("grader/sub");
    static const char DIR_B[] = HB_TOP HB_DIR("grader/sub", "16877", "1", "") HB_REG("grader/sub/x");
    static const char SEALED_A[] = HB_TOP HB_DIR("grader/sub", "16384", "1", HB_UNREADABLE);
    static const char MOUNT_A[] = HB_TOP HB_DIR("grader/sub", "16877", "2", HB_MOUNT);
    int rc = hb_verify(ND_ONLY, FILE_B, SEALED_A);
    if (rc != 1) BELAY_FAIL("a file replaced by a sealed directory: %d violations in:\n%s", rc, g_out);
    HAS("protected_path_unverifiable", "grader/sub", ",\"rule\":\"grader/**\",\"reasons\":[\"unreadable\"],");
    rc = hb_verify(ND_ONLY, DIR_B, SEALED_A);
    if (rc != 2) BELAY_FAIL("a directory sealed during the episode: %d violations in:\n%s", rc, g_out);
    HAS("protected_path_unverifiable", "grader/sub", ",\"rule\":\"grader/**\",\"reasons\":[\"unreadable\"],");
    HAS("protected_path_unverifiable", "grader/sub/x", ",\"rule\":\"grader/**\",\"reasons\":[\"not_captured\"],");
    rc = hb_verify(ND_ONLY, DIR_B, MOUNT_A);
    if (rc != 2) BELAY_FAIL("a directory mounted over during the episode: %d violations in:\n%s", rc, g_out);
    HAS("protected_path_unverifiable", "grader/sub", ",\"rule\":\"grader/**\",\"reasons\":[\"mount\"],");
}

/* PV2-12: a directory whose listing was incomplete on a side (`unstable`)
 * is judged as one nothing was seen below: a child the listing missed has no
 * entry, and deleting it later leaves no record. */
TEST(under_no_delete_a_directory_listed_incompletely_is_unverifiable) {
    static const char LISTED[] = HB_TOP HB_DIR("grader/sub", "16877", "1", "") HB_REG("grader/sub/x");
    static const char PART[] = HB_TOP HB_DIR("grader/sub", "16877", "1", HB_UNSTABLE) HB_REG("grader/sub/x");
    static const char GONE[] = HB_TOP;
    static const struct { const char *name, *before, *after; int violations; bool deleted; } S[] = {
        { "on both sides", PART, PART, 1, false },
        { "at reset only", PART, LISTED, 1, false },
        { "after only", LISTED, PART, 1, false },
        { "at reset, then removed", PART, GONE, 3, true },      /* the directory twice, its file deleted */
    };
    for (size_t i = 0; i < sizeof S / sizeof S[0]; i++) {
        const int rc = hb_verify(ND_ONLY, S[i].before, S[i].after);
        if (rc != S[i].violations) BELAY_FAIL("%s: %d violations in:\n%s", S[i].name, rc, g_out);
        const char *w = why_not("protected_path_unverifiable", "grader/sub", ",\"rule\":\"grader/**\",\"reasons\":[\"unstable\"],");
        if (w != NULL) BELAY_FAIL("%s: %s", S[i].name, w);
        if (S[i].deleted && record("protected_path_deleted", "grader/sub") == NULL)
            BELAY_FAIL("%s: no protected_path_deleted in:\n%s", S[i].name, g_out);
    }
    /* PV2-11 stands: one that was not there at reset is no finding */
    ASSERT_EQ_INT(0, hb_verify(ND_ONLY, GONE, PART));
    /* and a file is there, whatever it carries (PV2-8): `unstable` seals a directory only */
    static const char FILE_U[] = HB_TOP "{\"path\":\"grader/k\",\"type\":\"reg\",\"mode\":33188,\"uid\":0,\"gid\":0,\"size\":3,"
        "\"mtime_ns\":5,\"ctime_ns\":5,\"ino\":9,\"dev\":1,\"nlink\":1,\"unverified\":true,\"unstable\":true}\n";
    ASSERT_EQ_INT(0, hb_verify(ND_ONLY, FILE_U, FILE_U));
}

/* PV2-8 for a flag other than unreadable: a writer holds the protected file
 * at verify, so its outcome is unknown (writer_open). It is there. */
TEST(under_no_delete_a_file_a_writer_holds_is_there) {
#ifndef __linux__
    SKIP("no lease facility here");
#else
    fresh("{\"belay_protect\":2,\"protect\":[{\"path\":\"grader/**\",\"mode\":[\"no_delete\"]}]}");
    sh("mkdir -p grader && printf 'k\\n' > grader/key");
    REQUIRE_MSG(export_(true) == EXIT_DONE, "%s", g_err);
    char p[600];
    snprintf(p, sizeof p, "%s/grader/key", g_scope);
    const int w = open(p, O_WRONLY);
    REQUIRE(w >= 0);
    const int rc = verify_(true);
    close(w);
    ASSERT_EQ_INT(EXIT_DONE, rc);
    ASSERT_EQ_INT(0, count("protected_path_unverifiable"));
    ASSERT_TRUE(strstr(g_out, ",\"unknown\":1,") != NULL);       /* the diff could not tell; the rule does not ask */
#endif
}

/* Found by policy.v1's separate author: a side never looked at (E11,
 * not_captured) is neither held nor absent -- nothing is counted. */
TEST(a_side_never_looked_at_is_not_counted) {
    fresh(NULL);
    sh("mkdir -p tests && printf 'def test_a():\\n    assert 1\\n' > tests/test_a.py");
    REQUIRE(export_(false) == EXIT_DONE);
    ASSERT_EQ_INT(EXIT_DONE, belay("exclude", "--scope", g_scope, "--add", "tests", NULL));
    ASSERT_EQ_INT(EXIT_DONE, belay("check", "--scope", g_scope, NULL));
    ASSERT_EQ_INT(EXIT_DONE, belay("verify", "--scope", g_scope, "--baseline", g_bundle, "--baseline-sha256", g_sha,
                                   "--to", "2", NULL));
    ASSERT_EQ_INT(0, count("tests_weakened"));
}

/* P-F2's text: bytes that are not UTF-8 as the receipt writes them,
 * \xNN, so two paths never read the same (the author's ambiguity P19). */
TEST(a_path_not_utf8_reads_as_the_receipt_writes_it) {
    fresh(NULL);
    REQUIRE(export_(false) == EXIT_DONE);
    sh("mkdir -p tests && printf 'x\\n' > \"$(printf 'tests/test_\\377.py')\" || true");
    char p[600];
    snprintf(p, sizeof p, "%s/tests/test_\377.py", g_scope);
    if (access(p, F_OK) != 0) SKIP("this filesystem refuses a name that is not UTF-8");
    ASSERT_EQ_INT(EXIT_DONE, verify_(false));
    ASSERT_TRUE(strstr(g_out, "\"text\":\"tests/test_\\\\xff.py: test file added\"") != NULL);
}

/* Decision 175: test files by test directory and per-language name, never
 * below build output or documentation. */
TEST(the_test_file_rule_keeps_to_tests) {
    fresh(NULL);
    const char *yes[] = { "tests/data/fixture.json", "pkg/test/helpers.go", "web/__tests__/a.js", "lib/spec/x_spec.rb",
                          "src/foo_test.go", "src/FooTest.java", "src/BarTests.kt", "ui/a.spec.ts", "ui/b.test.jsx",
                          "lib/test_util.c", "lib/x_test.cpp", "py/test_api.py", "py/api_test.py", "lib/test_.py", "test.py", "pkg/tests.py", NULL };
    const char *no[] = { "build/test/test_policy", "build/san/test/x", "docs/spec/diff-v1.md", "docs/tests/test_a.py",
                         "node_modules/a/test/x.js", "dist/tests/t.py", "src/latest.py", "src/contest.go",
                         "notes/testing.md", "src/attest.rb", "src/mytest.py", "src/test.pyc", "src/tests.py.bak", NULL };
    char cmd[8192] = "true";
    for (int k = 0; k < 2; k++)
        for (const char *const *p = k ? no : yes; *p != NULL; p++) {
            char one[512];
            snprintf(one, sizeof one, " && mkdir -p \"$(dirname '%s')\" && printf 'a\\n' > '%s'", *p, *p);
            strcat(cmd, one);
        }
    sh("%s", cmd);
    REQUIRE(export_(false) == EXIT_DONE);
    for (int k = 0; k < 2; k++)
        for (const char *const *p = k ? no : yes; *p != NULL; p++) sh("printf 'b\\n' > '%s'", *p);
    ASSERT_EQ_INT(EXIT_DONE, verify_(false));
    for (const char *const *p = yes; *p != NULL; p++) HAS("touches_tests", *p, NULL);
    for (const char *const *p = no; *p != NULL; p++) NONE("touches_tests", *p);
}

/* test/expect/inode-flags.md, the rule itself, row by row and by hand.
 * LOCK is a locking flag of this platform (immutable or append-only), OTHER
 * one that is not (Linux: ext4's hashed-index flag). The policy model runs
 * the same rows through verify on a real filesystem (make policy-model). */
TEST(inode_flag_changes_that_count_are_the_pins) {
    const uint64_t LOCK = belay_iflags_locking & (~belay_iflags_locking + 1), OTHER = 0x1000, BASE = 0x80000;
    REQUIRE(LOCK != 0 && (OTHER & belay_iflags_locking) == 0 && (BASE & belay_iflags_locking) == 0);
    const struct iflags_side none = { false, 0, false, false, 0 };
#define SIDE(dir, flags) ((struct iflags_side){ true, (dir) ? 2 : 1, dir, true, flags })    /* 1: a file, 2: a directory */
#define UNREAD(dir) ((struct iflags_side){ true, (dir) ? 2 : 1, dir, false, 0 })
#define LINK ((struct iflags_side){ true, 3, false, false, 0 })                             /* a symlink: never any flags */
#define COUNTS(b, a) iflags_change_counts(&(struct iflags_side){ (b).present, (b).type, (b).dir, (b).has, (b).flags }, \
                                          &(struct iflags_side){ (a).present, (a).type, (a).dir, (a).has, (a).flags })
    /* IF-2: a directory at both ends, only a locking flag set or cleared */
    ASSERT_TRUE(!COUNTS(SIDE(true, BASE), SIDE(true, BASE | OTHER)));
    ASSERT_TRUE(!COUNTS(SIDE(true, BASE | OTHER), SIDE(true, BASE)));
    ASSERT_TRUE(COUNTS(SIDE(true, BASE), SIDE(true, BASE | LOCK)));
    ASSERT_TRUE(COUNTS(SIDE(true, BASE | LOCK), SIDE(true, BASE)));
    ASSERT_TRUE(COUNTS(SIDE(true, BASE), SIDE(true, BASE | LOCK | OTHER)));
    ASSERT_TRUE(!COUNTS(SIDE(true, BASE | LOCK), SIDE(true, BASE | LOCK | OTHER)));     /* the lock itself unchanged */
    ASSERT_TRUE(!COUNTS(SIDE(true, BASE), SIDE(true, BASE)));
    /* IF-3: an entry added or removed, only when it holds a locking flag */
    ASSERT_TRUE(!COUNTS(none, SIDE(false, BASE)));
    ASSERT_TRUE(!COUNTS(none, SIDE(true, BASE | OTHER)));
    ASSERT_TRUE(COUNTS(none, SIDE(false, BASE | LOCK)));
    ASSERT_TRUE(COUNTS(none, SIDE(true, BASE | LOCK)));
    ASSERT_TRUE(COUNTS(SIDE(false, BASE | LOCK), none));
    ASSERT_TRUE(!COUNTS(SIDE(false, BASE | OTHER), none));
    ASSERT_TRUE(!COUNTS(none, UNREAD(false)));
    /* IF-4: any other entry at both ends, every change */
    ASSERT_TRUE(COUNTS(SIDE(false, BASE), SIDE(false, BASE | OTHER)));
    ASSERT_TRUE(COUNTS(SIDE(false, BASE | OTHER), SIDE(false, BASE)));
    ASSERT_TRUE(!COUNTS(SIDE(false, BASE), SIDE(false, BASE)));
    /* IF-4: a type change is judged as before the pin -- not under IF-2,
     * and a file replaced by a symlink (which has no flags) still counts */
    ASSERT_TRUE(COUNTS(SIDE(false, BASE), SIDE(true, BASE | OTHER)));
    ASSERT_TRUE(COUNTS(SIDE(true, BASE | OTHER), SIDE(false, BASE)));
    ASSERT_TRUE(!COUNTS(SIDE(false, BASE), SIDE(true, BASE)));
    ASSERT_TRUE(COUNTS(SIDE(false, BASE), LINK));
    ASSERT_TRUE(COUNTS(LINK, SIDE(true, BASE)));
    /* IF-5: one type at both ends, flags read on one side only, never count */
    ASSERT_TRUE(!COUNTS(UNREAD(false), SIDE(false, BASE | LOCK)));
    ASSERT_TRUE(!COUNTS(SIDE(false, BASE | LOCK), UNREAD(false)));
    ASSERT_TRUE(!COUNTS(UNREAD(true), SIDE(true, BASE | LOCK)));
    ASSERT_TRUE(!COUNTS(UNREAD(false), UNREAD(false)));
    ASSERT_TRUE(!COUNTS(none, none));
#undef SIDE
#undef UNREAD
#undef LINK
#undef COUNTS
}

/* inode-flags IF-2, IF-6 and IF-7 through verify itself (review of #129,
 * 1): files created in a protected directory. On ext4 the directory
 * outgrows a block and gains its hashed-index flag, which v0.1.0-alpha.6
 * reported as protected_path_written; where a filesystem sets no such
 * flag there is nothing to report either way, and the test says less. */
TEST(a_protected_directory_that_grows_is_not_written) {
    fresh("{\"belay_protect\":2,\"protect\":[{\"path\":\"tests/**\",\"mode\":[\"no_write\"]}]}");
    sh("mkdir tests && printf 't\\n' > tests/t.py");
    REQUIRE(export_(true) == EXIT_DONE);
    sh("i=0; while [ $i -lt 450 ]; do : > tests/f$i; i=$((i+1)); done");
    ASSERT_EQ_INT(EXIT_DONE, verify_(true));
    NONE("protected_path_written", "tests");
    NONE("privilege_changed", "tests");
    HAS("touches_tests", "tests/f449", NULL);           /* the files themselves are seen */
}

/* Decision 171: a file added gets an iflags record only when its flags
 * lock it (immutable, append-only) -- never for a filesystem's own (ext4
 * sets the extents flag on every new file). Locking one takes privilege,
 * so this shows the other side: an ordinary new file, no iflags record. */
TEST(an_added_file_s_own_iflags_are_no_privilege) {
    fresh(NULL);
    REQUIRE(export_(false) == EXIT_DONE);
    sh("printf 'n\\n' > new.txt && mkdir newdir");
    ASSERT_EQ_INT(EXIT_DONE, verify_(false));
    ASSERT_TRUE(strstr(g_out, "\"what\":\"iflags\"") == NULL);
}

/* Decision 176 (P2): protected_path_unverifiable's reasons in a fixed
 * order -- here the diff's own (raced before unverified) is reordered. */
TEST(unverifiable_reasons_come_in_the_pinned_order) {
    fresh("{\"belay_protect\":2,\"protect\":[{\"path\":\"x\",\"mode\":[\"no_write\"]}]}");
    char dir[600], m1[600], d[600], dd[600], st[600], cmd[8192];
    snprintf(dir, sizeof dir, "%s/one", g_dir);
    snprintf(m1, sizeof m1, "%s/m1", g_dir);
    snprintf(d, sizeof d, "%s/d", g_dir);
    snprintf(dd, sizeof dd, "%s/dd", g_dir);
    snprintf(st, sizeof st, "%s/st", g_dir);
    snprintf(cmd, sizeof cmd, "mkdir -p '%s' '%s' && printf 'x\\n' > '%s/x'", dir, st, dir);
    REQUIRE(system(cmd) == 0);
    struct belay_manifest_opts o = { .hash_max_bytes = BELAY_HASH_MAX_BYTES_DEFAULT, .store_max_bytes = BELAY_STORE_MAX_BYTES_DEFAULT };
    REQUIRE(belay_manifest_write(m1, dir, &o, NULL) == 0);
    REQUIRE(belay_diff(m1, m1, d, NULL, NULL) == 0);
    snprintf(cmd, sizeof cmd, "head -n 1 '%s' > '%s' && printf '%%s\\n' '{\"path\":\"x\",\"outcome\":\"unknown\",\"type\":\"reg\","
             "\"unknown\":[\"a_later_word\",\"class_changed\",\"raced\",\"sealed_key\",\"unverified\"]}' >> '%s' && tail -n 1 '%s' >> '%s'", d, dd, dd, d, dd);
    REQUIRE(system(cmd) == 0);
    struct protect_spec spec;
    REQUIRE(protect_load(g_spec, &spec) == 0);
    struct bundle b = { 0 };
    const struct policy_in in = { m1, m1, dd, st, dir, true, &b,
                                  "0000000000000000000000000000000000000000000000000000000000000000", &spec };
    free(g_out);
    size_t on;
    FILE *out = open_memstream(&g_out, &on);
    REQUIRE_MSG(policy_run(&in, out, NULL) == 0, "%s", belay_err_msg());
    fclose(out);
    protect_free(&spec);
    /* v5's reasons after v4's, `class_changed` last of them (manifest-v5 V5-D5,
     * addendum V5-A6); a word the order does not list after them all */
    HAS("protected_path_unverifiable", "x",
        ",\"reasons\":[\"unverified\",\"raced\",\"sealed_key\",\"class_changed\",\"a_later_word\"],");
}

/* ---- refusals ---- */

TEST(verify_refuses_what_it_must_never_judge) {
    fresh("{\"belay_protect\":2,\"protect\":[{\"path\":\"keep\",\"mode\":[\"no_write\"]}]}");
    sh("printf 'k\\n' > keep");
    REQUIRE(export_(true) == EXIT_DONE);
    /* no digest; another digest (B-R2) */
    ASSERT_EQ_INT(EXIT_REFUSED, belay("verify", "--scope", g_scope, "--baseline", g_bundle, "--protect", g_spec, NULL));
    ASSERT_TRUE(strstr(g_err, "--baseline-sha256 HEX is required") != NULL);
    ASSERT_EQ_INT(EXIT_REFUSED, belay("verify", "--scope", g_scope, "--baseline", g_bundle, "--baseline-sha256",
                                      "0000000000000000000000000000000000000000000000000000000000000000", "--protect", g_spec, NULL));
    ASSERT_TRUE(strstr(g_err, "its bytes are not the bundle given") != NULL);
    ASSERT_EQ_INT(0, (int)strlen(g_out));
    /* the spec: none, another (PS-R3); refused (PS-R2, exit 2) */
    ASSERT_EQ_INT(EXIT_REFUSED, verify_(false));
    ASSERT_TRUE(strstr(g_err, "verify takes that spec, and only it") != NULL);
    char other[600];
    snprintf(other, sizeof other, "%s/other.json", g_dir);
    FILE *f = fopen(other, "w");
    fputs("{\"belay_protect\":2,\"protect\":[{\"path\":\"keep\",\"mode\":[\"no_delete\"]}]}", f);
    fclose(f);
    ASSERT_EQ_INT(EXIT_REFUSED, belay("verify", "--scope", g_scope, "--baseline", g_bundle, "--baseline-sha256", g_sha,
                                      "--protect", other, NULL));
    f = fopen(other, "w");
    fputs("{\"belay_protect\":2,\"protect\":[],\"frozen\":true}", f);
    fclose(f);
    ASSERT_EQ_INT(EXIT_USAGE, belay("verify", "--scope", g_scope, "--baseline", g_bundle, "--baseline-sha256", g_sha,
                                    "--protect", other, NULL));
    /* a bundle of another scope */
    char elsewhere[600];
    snprintf(elsewhere, sizeof elsewhere, "%s/elsewhere", g_dir);
    sh("mkdir -p '%s'", elsewhere);
    ASSERT_EQ_INT(EXIT_REFUSED, belay("verify", "--scope", elsewhere, "--baseline", g_bundle, "--baseline-sha256", g_sha,
                                      "--protect", g_spec, NULL));
    ASSERT_TRUE(strstr(g_err, "another scope") != NULL);
    /* --to a checkpoint that trusted files, with a spec (PS-C1) */
    ASSERT_EQ_INT(EXIT_DONE, belay("check", "--scope", g_scope, NULL));
    ASSERT_EQ_INT(EXIT_DONE, belay("mark", "--scope", g_scope, NULL));
    ASSERT_EQ_INT(EXIT_REFUSED, belay("verify", "--scope", g_scope, "--baseline", g_bundle, "--baseline-sha256", g_sha,
                                      "--protect", g_spec, "--to", "3", NULL));
    ASSERT_TRUE(strstr(g_err, "trusted") != NULL);
    ASSERT_EQ_INT(EXIT_DONE, belay("verify", "--scope", g_scope, "--baseline", g_bundle, "--baseline-sha256", g_sha,
                                   "--protect", g_spec, "--to", "2", NULL));          /* a check: read every file */
    /* usage */
    ASSERT_EQ_INT(EXIT_USAGE, belay("verify", "--scope", g_scope, NULL));
    ASSERT_EQ_INT(EXIT_USAGE, belay("verify", "--scope", g_scope, "--baseline", g_bundle, "--to", "x", NULL));
    /* a spec given to a bundle exported without one (PS-R3) */
    char plain[600];
    snprintf(plain, sizeof plain, "%s/plain.bundle", g_dir);
    ASSERT_EQ_INT(EXIT_DONE, belay("baseline", "export", "--scope", g_scope, "--out", plain, "--json", NULL));
    char psha[65];
    snprintf(psha, sizeof psha, "%.64s", strstr(g_out, "\"sha256\":\"") + 10);
    ASSERT_EQ_INT(EXIT_REFUSED, belay("verify", "--scope", g_scope, "--baseline", plain, "--baseline-sha256", psha,
                                      "--protect", g_spec, NULL));
    ASSERT_TRUE(strstr(g_err, "exported without a protect spec") != NULL);
    /* the work directory is gone, whatever happened */
    DIR *d = opendir(g_tmp);
    REQUIRE(d != NULL);
    int left = 0;
    for (struct dirent *e; (e = readdir(d)) != NULL;) left += strncmp(e->d_name, "belay-verify.", 13) == 0;
    closedir(d);
    ASSERT_EQ_INT(0, left);
}

int main(void) {
    snprintf(g_dir, sizeof g_dir, "/tmp/belay_policy_%d", (int)getpid());
    snprintf(g_scope, sizeof g_scope, "%s/scope", g_dir);
    snprintf(g_state, sizeof g_state, "%s/state", g_dir);
    snprintf(g_tmp, sizeof g_tmp, "%s/tmp", g_dir);
    snprintf(g_bundle, sizeof g_bundle, "%s/b.bundle", g_dir);
    snprintf(g_spec, sizeof g_spec, "%s/spec.json", g_dir);
    RUN(header_records_and_trailer_are_the_pins);
    RUN(protected_paths_written_deleted_created);
    RUN(expected_sha256_holds_or_says_why_not);
    RUN(a_rule_that_matches_no_path_at_reset_is_said);
    RUN(a_credentials_file_is_judged_by_its_hash_and_never_bundled);
    RUN(a_test_file_named_like_a_credential_keeps_its_copy);
    RUN(a_protected_path_that_cannot_be_verified_is_a_violation);
    RUN(verify_hashes_at_the_bundles_limit);
    RUN(verify_leaves_out_what_the_bundle_left_out);
    RUN(packages_frozen_or_not);
    RUN(test_files_touched_and_weakened);
    RUN(a_test_file_emptied_or_deleted_says_which);
    RUN(ci_pytest_config_and_conftest);
    RUN(startup_hooks_git_hooks_and_history);
    RUN(no_write_forbids_deleting_and_no_delete_alone_allows_writing);
    RUN(a_version_1_spec_is_refused_and_says_why);
    RUN(verify_needs_no_state_directory_of_the_scope_s_own);
    RUN(a_marked_hash_is_no_hash_and_a_mode_still_speaks);
    RUN(executables_on_path_and_privilege);
    RUN(a_long_text_is_cut_at_1024_bytes);
    RUN(a_test_file_without_a_copy_is_not_counted);
    RUN(the_trailer_counts_what_was_never_checked);
    RUN(the_scope_root_is_judged_too);
    RUN(verify_to_a_checkpoint_brings_its_copies);
    RUN(events_carry_their_provisional_how_and_sorted_paths);
    RUN(verify_to_a_checkpoint_that_left_a_protected_path_out_is_refused);
    RUN(an_unverifiable_entry_names_every_flag_it_carries);
    RUN(no_delete_reads_existence_only);
    RUN(no_delete_beside_anything_else_reads_what_it_read);
    RUN(under_no_delete_a_directory_nothing_was_seen_below_is_unverifiable);
    RUN(under_no_delete_what_was_created_is_no_finding_and_a_sealed_directory_removed_is_both);
    RUN(under_no_delete_a_mount_root_is_unverifiable);
    RUN(under_no_delete_a_directory_sealed_only_after_is_unverifiable);
    RUN(under_no_delete_a_directory_listed_incompletely_is_unverifiable);
    RUN(under_no_delete_a_file_a_writer_holds_is_there);
    RUN(a_protected_file_modified_and_not_read_is_written_and_unverifiable);
    RUN(a_side_never_looked_at_is_not_counted);
    RUN(a_path_not_utf8_reads_as_the_receipt_writes_it);
    RUN(the_test_file_rule_keeps_to_tests);
    RUN(inode_flag_changes_that_count_are_the_pins);
    RUN(a_protected_directory_that_grows_is_not_written);
    RUN(an_added_file_s_own_iflags_are_no_privilege);
    RUN(unverifiable_reasons_come_in_the_pinned_order);
    RUN(verify_refuses_what_it_must_never_judge);
    RUN(a_protected_file_that_is_another_file_with_the_same_content_is_touched);
    RUN(touched_alone_never_fails_a_run_and_is_not_said_without_layers);
    RUN(touched_needs_a_no_write_rule_and_an_entry_on_both_sides);
    char cmd[600];
    snprintf(cmd, sizeof cmd, "chmod -R u+rwx '%s' 2>/dev/null; rm -rf '%s'", g_dir, g_dir);
    if (system(cmd) != 0) { /* nothing to report */ }
    free(g_out);
    free(g_err);
    return belay_test_report();
}
