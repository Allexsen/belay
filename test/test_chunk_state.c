/*
 *  Chunk manifests in the state directory (test/expect/state-chunks.md), run
 *  in-process through the command line: what a capture writes (CH-1, CH-6,
 *  FM-1), in which order and how it fails (CH-7), how it reuses and heals
 *  objects (CH-8'), its durability step (DU-1), and how every reader reads a
 *  chunked checkpoint (CH-9 to CH-16, C2-2'). The scope and the state are
 *  throwaway directories under /tmp.
 */
#define _GNU_SOURCE
#include "belay_test.h"
#include "cli/cli.h"
#include "cli/chunk.h"
#include "cli/chunk_file.h"
#include "cli/state.h"
#include "belay/hash.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static char g_dir[256], g_scope[400], g_state[400];
static char *g_out, *g_err;
static size_t g_out_n;

/* `belay <args...>` (NULL-terminated): the exit code, output in g_out, g_err. */
static int belay(const char *a0, ...) {
    char *argv[32] = { "belay", (char *)a0 };
    int argc = a0 != NULL ? 2 : 1;
    va_list ap;
    va_start(ap, a0);
    const char *a;
    while (a0 != NULL && argc < 31 && (a = va_arg(ap, const char *)) != NULL) argv[argc++] = (char *)a;
    va_end(ap);
    free(g_out);
    free(g_err);
    g_out = g_err = NULL;
    size_t en;
    FILE *out = open_memstream(&g_out, &g_out_n), *err = open_memstream(&g_err, &en);
    const int rc = cli_main(argc, argv, out, err);
    fclose(out);
    fclose(err);
    return rc;
}

static void sh(const char *fmt, ...) {
    char cmd[4096];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(cmd, sizeof cmd, fmt, ap);
    va_end(ap);
    if (system(cmd) != 0) { /* the assertions say */ }
}

/* A shell condition, with $d the scope's state directory. */
static bool holds(const char *fmt, ...) {
    char body[3072], cmd[4096];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(body, sizeof body, fmt, ap);
    va_end(ap);
    snprintf(cmd, sizeof cmd, "d=$(ls -d '%s'/scopes/*) && %s", g_state, body);
    return system(cmd) == 0;
}

/* A shell command's first line of output, with $d as above. */
static char *out_of(const char *fmt, ...) {
    static char line[1024];
    char body[3072], cmd[4096];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(body, sizeof body, fmt, ap);
    va_end(ap);
    snprintf(cmd, sizeof cmd, "d=$(ls -d '%s'/scopes/*) && %s", g_state, body);
    line[0] = '\0';
    FILE *p = popen(cmd, "r");
    if (p == NULL) return line;
    if (fgets(line, sizeof line, p) == NULL) line[0] = '\0';
    pclose(p);
    line[strcspn(line, "\n")] = '\0';
    return line;
}

static void fresh(void) {
    sh("chmod -R u+rwx '%s' 2>/dev/null; rm -rf '%s' '%s' && mkdir -p '%s/src/sub' '%s' && chmod 700 '%s'", g_dir,
       g_scope, g_state, g_scope, g_state, g_state);
    sh("printf 'a\\nb\\n' > '%s/src/x.txt' && printf 'tool\\n' > '%s/tool' && printf 'deep\\n' > '%s/src/sub/y'",
       g_scope, g_scope, g_scope);
}

static void sha_hex(const void *p, size_t n, char hex[65]) {
    struct belay_sha256 c;
    uint8_t d[32];
    belay_sha256_init(&c);
    belay_sha256_update(&c, p, n);
    belay_sha256_final(&c, d);
    belay_hex_encode(hex, d, sizeof d);
}

/* `belay manifest --id <id>` into a copy (NULL when it failed), its length in *n. */
static char *manifest_of(int id, size_t *n) {
    char ids[16];
    snprintf(ids, sizeof ids, "%d", id);
    if (belay("manifest", "--scope", g_scope, "--id", ids, NULL) != 0) return NULL;
    char *copy = malloc(g_out_n + 1);
    memcpy(copy, g_out, g_out_n + 1);
    *n = g_out_n;
    return copy;
}

static int count_objects(void) { return atoi(out_of("find \"$d/objects\" -type f 2>/dev/null | wc -l")); }

/* ---- B1: the write path ---------------------------------------------------- */

/* CH-1, CH-6: a capture writes a root record and objects, no whole file and
 * no delta; meta.json records the manifest's sha256 and size, equal to what
 * `belay manifest` prints, and the root record's own sha256. */
TEST(capture_writes_a_root_objects_and_meta) {
    fresh();
    ASSERT_EQ_INT(0, belay("check", "--scope", g_scope, NULL));
    ASSERT_EQ_INT(0, belay("mark", "--scope", g_scope, NULL));
    for (int id = 1; id <= 2; id++) {
        ASSERT_TRUE(holds("[ -f \"$d/checkpoints/%d/manifest.root\" ] && [ ! -e \"$d/checkpoints/%d/manifest.ndjson\" ] && "
                          "[ ! -e \"$d/checkpoints/%d/manifest.delta\" ]", id, id, id));
        size_t n;
        char *m = manifest_of(id, &n);
        REQUIRE(m != NULL);
        char hex[65], want[200];
        sha_hex(m, n, hex);
        snprintf(want, sizeof want, "\"manifest_sha256\":\"%s\",\"manifest_size\":%zu,\"root_sha256\":\"", hex, n);
        ASSERT_TRUE(holds("grep -qF '%s' \"$d/checkpoints/%d/meta.json\"", want, id));
        char root_hex[65];
        snprintf(root_hex, sizeof root_hex, "%s", out_of("sha256sum \"$d/checkpoints/%d/manifest.root\" | cut -c1-64", id));
        ASSERT_TRUE(holds("grep -qF '\"root_sha256\":\"%s\"' \"$d/checkpoints/%d/meta.json\"", root_hex, id));
        ASSERT_TRUE(strncmp(m, "{\"belay_manifest\":", 18) == 0);
        free(m);
    }
    ASSERT_TRUE(count_objects() > 0);
    /* Every object under objects/<2 hex>/<62 hex> (CH-1). */
    ASSERT_TRUE(holds("[ -z \"$(find \"$d/objects\" -type f | grep -Ev '/objects/[0-9a-f]{2}/[0-9a-f]{62}$')\" ]"));
}

/* CH-6: one digit of each recorded value edited, or one byte of the root
 * record's trailer line: corrupt state, exit 4, nothing printed. */
TEST(meta_and_root_edits_are_corrupt) {
    static const char *const KEY[] = { "manifest_sha256\":\"", "manifest_size\":", "root_sha256\":\"" };
    for (int k = 0; k < 4; k++) {
        fresh();
        ASSERT_EQ_INT(0, belay("check", "--scope", g_scope, NULL));
        if (k < 3)      /* the first digit after the key, made another digit */
            ASSERT_TRUE(holds("f=\"$d/checkpoints/1/meta.json\" && perl -pi -e 's/(\\Q%s\\E)([0-9])/$1.(($2+1)%%10)/e' \"$f\" && "
                              "! cmp -s \"$f\" /dev/null", KEY[k]));
        else            /* the trailer's first count: 3 lines, the last ends `}` */
            ASSERT_TRUE(holds("f=\"$d/checkpoints/1/manifest.root\" && "
                              "perl -pi -e 's/^(\\{\"belay_manifest_end\":)([0-9])/$1.(($2+1)%%10)/e if $. == 3' \"$f\" && "
                              "sed -n 3p \"$f\" | grep -q '^{\"belay_manifest_end\":'"));
        ASSERT_EQ_INT(4, belay("manifest", "--scope", g_scope, "--id", "1", NULL));
        ASSERT_EQ_STR("", g_out);
    }
}

/* CH-7: a read-back that does not give the root's sha256 fails the capture
 * (exit 4) and leaves no checkpoint. The root is rewritten, after it is
 * published, to name another manifest's sha256. */
static void rewrite_root_sha(const char *step) {
    if (strcmp(step, "root") != 0) return;
    sh("f=$(ls -d '%s'/scopes/*/checkpoints/* | sort -t/ -k1 | tail -1)/manifest.root && "
       "perl -pi -e 's/\"sha256\":\"[0-9a-f]{64}\"/\"sha256\":\"%064d\"/ if $. == 1' \"$f\"", g_state, 0);
}

TEST(failed_read_back_leaves_no_checkpoint) {
    fresh();
    ASSERT_EQ_INT(0, belay("check", "--scope", g_scope, NULL));
    chunk_capture_step = rewrite_root_sha;
    const int rc = belay("check", "--scope", g_scope, NULL);
    chunk_capture_step = NULL;
    ASSERT_EQ_INT(4, rc);
    ASSERT_TRUE(strstr(g_err, "read-back") != NULL);
    ASSERT_TRUE(holds("[ ! -e \"$d/checkpoints/2/meta.json\" ]"));
    ASSERT_EQ_INT(0, belay("log", "--scope", g_scope, NULL));
    ASSERT_TRUE(strstr(g_out, "\n2 ") == NULL && strncmp(g_out, "2 ", 2) != 0);
}

/* CH-7: a capture killed after each step leaves state every command reads:
 * the checkpoints before it, and a next capture that succeeds. */
static const char *g_kill_at;
static void kill_at(const char *step) {
    if (strcmp(step, g_kill_at) == 0) _exit(9);
}

TEST(capture_killed_at_each_step_leaves_valid_state) {
    static const char *const STEPS[] = { "objects", "durable", "root", "readback", "meta" };
    for (size_t i = 0; i < sizeof STEPS / sizeof *STEPS; i++) {
        fresh();
        ASSERT_EQ_INT(0, belay("check", "--scope", g_scope, NULL));
        sh("printf 'new %zu\\n' > '%s/src/new.txt'", i, g_scope);
        fflush(NULL);
        const pid_t pid = fork();
        if (pid == 0) {
            g_kill_at = STEPS[i];
            chunk_capture_step = kill_at;
            belay("mark", "--scope", g_scope, NULL);
            _exit(0);
        }
        int status = 0;
        waitpid(pid, &status, 0);
        if (!WIFEXITED(status) || WEXITSTATUS(status) != 9) BELAY_FAIL("the capture was not killed at %s", STEPS[i]);
        ASSERT_EQ_INT(0, belay("log", "--scope", g_scope, NULL));
        size_t n;
        char *m = manifest_of(1, &n);
        if (m == NULL) BELAY_FAIL("after a kill at %s: %s", STEPS[i], g_err);
        free(m);
        if (belay("mark", "--scope", g_scope, NULL) != 0) BELAY_FAIL("after a kill at %s: %s", STEPS[i], g_err);
        ASSERT_TRUE(holds("[ -f \"$d/checkpoints/3/meta.json\" ]"));
        m = manifest_of(3, &n);
        ASSERT_TRUE(m != NULL && strstr(m, "\"path\":\"src/new.txt\"") != NULL);
        free(m);
    }
}

/* CH-8': a capture that changed nothing writes no object; one byte flipped
 * in a shared object is replaced by the next capture, which says so in one
 * line, and every checkpoint reads back. */
TEST(quiet_capture_writes_no_object_and_heals_a_flipped_one) {
    fresh();
    ASSERT_EQ_INT(0, belay("check", "--scope", g_scope, NULL));
    const int before = count_objects();
    ASSERT_TRUE(holds("find \"$d/objects\" -type f -newer \"$d/checkpoints/1/meta.json\" | grep -q . && exit 1 || true"));
    sh("sleep 0.02");
    ASSERT_EQ_INT(0, belay("mark", "--scope", g_scope, NULL));
    ASSERT_EQ_INT(before, count_objects());
    ASSERT_TRUE(holds("[ -z \"$(find \"$d/objects\" -type f -newer \"$d/checkpoints/1/meta.json\")\" ]"));
    /* Every object is shared by 1 and 2: flip a byte inside the deflate stream of each. */
    ASSERT_TRUE(holds("for f in $(find \"$d/objects\" -type f); do chmod u+w \"$f\"; "
                      "printf '\\377' | dd of=\"$f\" bs=1 seek=30 conv=notrunc 2>/dev/null; done"));
    ASSERT_EQ_INT(4, belay("manifest", "--scope", g_scope, "--id", "1", NULL));
    ASSERT_EQ_INT(0, belay("mark", "--scope", g_scope, NULL));
    size_t lines = 0;
    for (const char *c = g_err; *c; c++) lines += *c == '\n';
    ASSERT_TRUE(strstr(g_err, "replaced") != NULL);
    ASSERT_EQ_INT(1, (int)lines);
    for (int id = 1; id <= 3; id++) {
        size_t n;
        char *m = manifest_of(id, &n);
        if (m == NULL) BELAY_FAIL("checkpoint %d after healing: %s", id, g_err);
        free(m);
    }
}

/* DU-1: fsync of each object, each shard directory and objects/ up to 16
 * objects; one syncfs past that (Linux 5.8 or later); fsync of each off
 * Linux. */
static int g_fsyncs, g_syncfs;
static void count_sync(const char *call) {
    if (strcmp(call, "fsync") == 0) g_fsyncs++;
    else if (strcmp(call, "syncfs") == 0) g_syncfs++;
}

TEST(durability_fsyncs_up_to_16_objects_then_one_syncfs) {
    static const int N[] = { 1, 16, 17, 500 };
    for (size_t t = 0; t < 4; t++) {
        char dir[512];
        snprintf(dir, sizeof dir, "%s/du%d", g_dir, N[t]);
        sh("rm -rf '%s' && mkdir -p '%s'", dir, dir);
        const int fd = open(dir, O_RDONLY | O_DIRECTORY);
        struct chunk_store *s = NULL;
        ASSERT_EQ_INT(0, chunk_store_open(fd, dir, true, &s));
        for (int i = 0; i < N[t]; i++) {
            char line[64];
            const int k = snprintf(line, sizeof line, "%c%s object %d", 1, "a", i);
            uint8_t name[CHUNK_NAME_LEN];
            ASSERT_EQ_INT(0, chunk_store_put(s, CHUNK_KIND_P, line, (size_t)k, 1, name));
        }
        g_fsyncs = g_syncfs = 0;
        chunk_sync_hook = count_sync;
        const int rc = chunk_durable(s);
        chunk_sync_hook = NULL;
        ASSERT_EQ_INT(0, rc);
        const int shards = atoi(out_of("ls '%s/objects' | wc -l", dir));
#ifdef __linux__
        if (N[t] <= 16) {
            ASSERT_EQ_INT(0, g_syncfs);
            ASSERT_EQ_INT(N[t] + shards + 1, g_fsyncs);
        } else {
            ASSERT_EQ_INT(1, g_syncfs);
            ASSERT_EQ_INT(0, g_fsyncs);
        }
#else
        ASSERT_EQ_INT(0, g_syncfs);
        ASSERT_EQ_INT(N[t] + shards + 1, g_fsyncs);
#endif
        chunk_store_close(s);
        close(fd);
    }
}

/* FM-1: the first chunked capture marks the scope file; every command
 * accepts it, or the path alone; anything else is refused as before. */
TEST(first_chunked_capture_marks_the_scope_file) {
    fresh();
    ASSERT_EQ_INT(0, belay("check", "--scope", g_scope, NULL));
    char real[PATH_MAX], want[PATH_MAX + 200];
    ASSERT_TRUE(realpath(g_scope, real) != NULL);
    snprintf(want, sizeof want, "%s (belay state 2, chunk manifests: this needs belay %s or later)", real,
             STATE_CHUNKED_SINCE);
    ASSERT_EQ_STR(want, out_of("cat \"$d/scope\""));
    ASSERT_TRUE(holds("[ \"$(wc -l < \"$d/scope\")\" = 1 ]"));
    ASSERT_EQ_INT(0, belay("log", "--scope", g_scope, NULL));
    ASSERT_EQ_INT(0, belay("mark", "--scope", g_scope, NULL));
    ASSERT_EQ_STR(want, out_of("cat \"$d/scope\""));
    /* The legacy form is accepted, and marked again by the next capture. */
    ASSERT_TRUE(holds("printf '%%s\\n' '%s' > \"$d/scope\"", real));
    ASSERT_EQ_INT(0, belay("log", "--scope", g_scope, NULL));
    ASSERT_EQ_INT(0, belay("mark", "--scope", g_scope, NULL));
    ASSERT_EQ_STR(want, out_of("cat \"$d/scope\""));
    /* Another marker, or the path and more: refused. */
    ASSERT_TRUE(holds("printf '%%s (belay state 3)\\n' '%s' > \"$d/scope\"", real));
    ASSERT_EQ_INT(4, belay("log", "--scope", g_scope, NULL));
    ASSERT_TRUE(holds("printf '%%sx\\n' '%s' > \"$d/scope\"", real));
    ASSERT_EQ_INT(4, belay("check", "--scope", g_scope, NULL));
}

/* Mark's prefilter reads the previous checkpoint through its root: a mark
 * after a check trusts the files it did not read again. */
TEST(mark_prefilters_against_a_chunked_checkpoint) {
    fresh();
    ASSERT_EQ_INT(0, belay("check", "--scope", g_scope, NULL));
    sh("sleep 1.1");
    ASSERT_EQ_INT(0, belay("mark", "--scope", g_scope, "--json", NULL));
    ASSERT_TRUE(strstr(g_out, "\"used\":true") != NULL);
    ASSERT_TRUE(strstr(g_out, "\"trusted\":0,") == NULL);
}

int main(void) {
    snprintf(g_dir, sizeof g_dir, "/tmp/belay_chunk_state_%d", (int)getpid());
    mkdir(g_dir, 0700);
    char real[PATH_MAX];
    if (realpath(g_dir, real) != NULL) snprintf(g_dir, sizeof g_dir, "%.200s", real);
    snprintf(g_scope, sizeof g_scope, "%s/proj", g_dir);
    snprintf(g_state, sizeof g_state, "%s/state", g_dir);
    setenv("BELAY_STATE_DIR", g_state, 1);
    RUN(capture_writes_a_root_objects_and_meta);
    RUN(meta_and_root_edits_are_corrupt);
    RUN(failed_read_back_leaves_no_checkpoint);
    RUN(capture_killed_at_each_step_leaves_valid_state);
    RUN(quiet_capture_writes_no_object_and_heals_a_flipped_one);
    RUN(durability_fsyncs_up_to_16_objects_then_one_syncfs);
    RUN(first_chunked_capture_marks_the_scope_file);
    RUN(mark_prefilters_against_a_chunked_checkpoint);
    sh("chmod -R u+rwx '%s' 2>/dev/null; rm -rf '%s'", g_dir, g_dir);
    return belay_test_report();
}
