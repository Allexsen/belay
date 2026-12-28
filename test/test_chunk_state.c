/*
 *  Chunk manifests in the state directory (test/expect/state-chunks.md), run
 *  in-process through the command line: what a capture writes (CH-1, CH-6,
 *  FM-1), in which order and how it fails (CH-7), how it reuses and heals
 *  objects (CH-8'), its durability step (DU-1), and how every reader reads a
 *  chunked checkpoint (CH-9 to CH-16, C2-2'); what a capture takes by name
 *  (CH-17) and what two streams read once (CH-18). The scope and the state are
 *  throwaway directories under /tmp.
 */
#define _GNU_SOURCE
#include "belay_test.h"
#include "copies.h"
#include "cli/cli.h"
#include "cli/chunk.h"
#include "cli/chunk_file.h"
#include "cli/state.h"
#include "belay/error.h"
#include "belay/hash.h"
#include "capture/capture.h"
#include "capture/previous.h"
#include "capture/ident.h"
#include "capture/store_internal.h"
#include "belay/diff.h"
#include "belay/manifest.h"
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
    char c[500];                /* $c: the copies as files, packed ones too */
    snprintf(c, sizeof c, "%s/unpacked", g_dir);
    if (strstr(body, "$c\"") != NULL) copies_out(g_state, c);
    snprintf(cmd, sizeof cmd, "c='%s' && d=$(ls -d '%s'/scopes/*) && %s", c, g_state, body);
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
    char c[500];                /* $c: the copies as files, packed ones too */
    snprintf(c, sizeof c, "%s/unpacked", g_dir);
    if (strstr(body, "$c\"") != NULL) copies_out(g_state, c);
    snprintf(cmd, sizeof cmd, "c='%s' && d=$(ls -d '%s'/scopes/*) && %s", c, g_state, body);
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
        snprintf(root_hex, sizeof root_hex, "%s", out_of("f=\"$d/checkpoints/%d/manifest.root\"; (sha256sum \"$f\" 2>/dev/null || shasum -a 256 \"$f\") | cut -c1-64", id));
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
            ASSERT_TRUE(holds("f=\"$d/checkpoints/1/meta.json\" && perl -pi -e 's/(\\Q%s\\E)(.)/$1.($2 eq \"0\" ? \"1\" : \"0\")/e' \"$f\" && "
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

/* CH-7, CH-9: a decoder that changes an entry's line is caught by the
 * capture's read-back, the stream's sha256 against the root's: exit 4, no
 * checkpoint. */
static void change_tool_line(char *line, size_t n) {
    char *p = strstr(line, "\"path\":\"tool\"");
    if (p != NULL && (size_t)(p - line) + 9 < n) p[8] = 'T';
}

TEST(a_decoder_that_changes_a_line_fails_the_read_back) {
    fresh();
    ASSERT_EQ_INT(0, belay("check", "--scope", g_scope, NULL));
    chunk_decode_fault = change_tool_line;
    const int rc = belay("check", "--scope", g_scope, NULL);
    chunk_decode_fault = NULL;
    ASSERT_EQ_INT(4, rc);
    ASSERT_TRUE(strstr(g_err, "read-back") != NULL);
    ASSERT_TRUE(holds("[ ! -e \"$d/checkpoints/2/meta.json\" ]"));
    size_t n;
    char *m = manifest_of(1, &n);
    ASSERT_TRUE(m != NULL && strstr(m, "\"path\":\"tool\"") != NULL);
    free(m);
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

/* DU-1, amended: an object a capture finds already there, equal, and did not
 * write itself (a killed capture's) is published by it too; its durability
 * step ends with one syncfs(2) of the state's filesystem, which takes those
 * objects to disk with the rest. One it wrote itself and found again is
 * synced as it was. Off Linux, as DU-1 was: each object it wrote. */
static void put_n(struct chunk_store *s, int from, int to) {
    for (int i = from; i < to; i++) {
        char line[64];                              /* a P object of one line: its length, then it */
        const int k = snprintf(line + 1, sizeof line - 1, "found object %d", i);
        line[0] = (char)k;
        uint8_t name[CHUNK_NAME_LEN];
        ASSERT_EQ_INT(0, chunk_store_put(s, CHUNK_KIND_P, line, (size_t)k + 1, 1, name));
    }
}

TEST(durability_syncs_the_filesystem_once_for_objects_found_and_not_written) {
    char dir[512];
    snprintf(dir, sizeof dir, "%s/du-found", g_dir);
    sh("rm -rf '%s' && mkdir -p '%s'", dir, dir);
    const int fd = open(dir, O_RDONLY | O_DIRECTORY);
    struct chunk_store *killed = NULL, *s = NULL;
    /* A capture killed before its durability step: three objects left. */
    ASSERT_EQ_INT(0, chunk_store_open(fd, dir, true, &killed));
    put_n(killed, 0, 3);
    chunk_store_close(killed);
    /* The next one finds them, and writes one more. */
    ASSERT_EQ_INT(0, chunk_store_open(fd, dir, true, &s));
    put_n(s, 0, 4);
    ASSERT_EQ_INT(3, (int)chunk_store_stats(s)->reused);
    ASSERT_EQ_INT(1, (int)chunk_store_stats(s)->written);
    g_fsyncs = g_syncfs = 0;
    chunk_sync_hook = count_sync;
    int rc = chunk_durable(s);
    chunk_sync_hook = NULL;
    ASSERT_EQ_INT(0, rc);
#ifdef __linux__
    ASSERT_EQ_INT(1, g_syncfs);
    ASSERT_EQ_INT(0, g_fsyncs);
#else
    ASSERT_EQ_INT(0, g_syncfs);
    ASSERT_EQ_INT(1 + 1 + 1, g_fsyncs);
#endif
    chunk_store_close(s);
    /* One that finds only what it wrote itself syncs each, as before. */
    sh("rm -rf '%s/objects' '%s/tmp'", dir, dir);
    ASSERT_EQ_INT(0, chunk_store_open(fd, dir, true, &s));
    put_n(s, 0, 2);
    put_n(s, 0, 2);
    ASSERT_EQ_INT(2, (int)chunk_store_stats(s)->reused);
    const int shards = atoi(out_of("ls '%s/objects' | wc -l", dir));
    g_fsyncs = g_syncfs = 0;
    chunk_sync_hook = count_sync;
    rc = chunk_durable(s);
    chunk_sync_hook = NULL;
    ASSERT_EQ_INT(0, rc);
    ASSERT_EQ_INT(0, g_syncfs);
    ASSERT_EQ_INT(2 + shards + 1, g_fsyncs);
    chunk_store_close(s);
    close(fd);
    /* Through the command line: a mark killed after its objects, before its
     * durability step; the next mark finds them, and syncs the filesystem. */
    fresh();
    ASSERT_EQ_INT(0, belay("check", "--scope", g_scope, NULL));
    sh("mkdir -p '%s/newdir' && cd '%s/newdir' && for i in $(seq 1 100); do echo $i > f$i; done", g_scope, g_scope);
    fflush(NULL);
    const pid_t pid = fork();
    if (pid == 0) {
        g_kill_at = "objects";
        chunk_capture_step = kill_at;
        belay("mark", "--scope", g_scope, NULL);
        _exit(0);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    ASSERT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 9);
    g_fsyncs = g_syncfs = 0;
    chunk_sync_hook = count_sync;
    rc = belay("mark", "--scope", g_scope, NULL);
    chunk_sync_hook = NULL;
    ASSERT_EQ_INT(0, rc);
#ifdef __linux__
    ASSERT_EQ_INT(1, g_syncfs);
#endif
}

/* FM-1: the first chunked capture marks the scope file; every command
 * accepts it, or the path alone; anything else is refused as before. */
TEST(first_chunked_capture_marks_the_scope_file) {
    const unsigned loose = store_loose_first;
    store_loose_first = PACK_LOOSE;
    fresh();
    ASSERT_EQ_INT(0, belay("check", "--scope", g_scope, NULL));
    char real[PATH_MAX], want[PATH_MAX + 200];
    ASSERT_TRUE(realpath(g_scope, real) != NULL);
    snprintf(want, sizeof want, "%s (belay state 2, chunk manifests: this needs belay %s or later)", real,
             STATE_CHUNKED_SINCE);
    ASSERT_EQ_STR(want, out_of("cat \"$d/scope\""));
    ASSERT_TRUE(holds("[ $(wc -l < \"$d/scope\") = 1 ]"));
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
    store_loose_first = loose;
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


/* ---- B2: the read path ------------------------------------------------------ */

static char g_bundle[600], g_bsha[65];

static int export_bundle(void) {
    sh("rm -f '%s'", g_bundle);
    const int rc = belay("baseline", "export", "--scope", g_scope, "--out", g_bundle, "--json", NULL);
    const char *p = g_out != NULL ? strstr(g_out, "\"sha256\":\"") : NULL;
    if (p != NULL) snprintf(g_bsha, sizeof g_bsha, "%.64s", p + 10);
    return rc;
}

/* CH-16: a directory named manifest.ndjson planted in every chunked
 * checkpoint is never opened, named or removed: every command succeeds and
 * leaves it as it was. */
TEST(no_command_touches_a_planted_manifest_ndjson) {
    fresh();
    ASSERT_EQ_INT(0, belay("check", "--scope", g_scope, NULL));
    ASSERT_EQ_INT(0, belay("watch", "step", "--scope", g_scope, "--session", "s1", "--first-ok", NULL));
    sh("printf 'x\\n' > '%s/src/x.txt'", g_scope);
    ASSERT_EQ_INT(0, belay("mark", "--scope", g_scope, NULL));
    char plant[2048], intact[2048];
    snprintf(plant, sizeof plant, "for c in \"$d\"/checkpoints/*; do [ -f \"$c/manifest.root\" ] || continue; "
             "mkdir -p \"$c/manifest.ndjson/inside\" && touch -t 200109090146 \"$c/manifest.ndjson/inside\" \"$c/manifest.ndjson\" "
             "&& echo \"$c\"; done | sort -u >> '%s/planted' && sort -u -o '%s/planted' '%s/planted'", g_dir, g_dir, g_dir);
    snprintf(intact, sizeof intact, "touch -t 200109090147 '%s/ref' && for c in $(cat '%s/planted'); do "
             "[ -d \"$c/manifest.ndjson/inside\" ] && [ ! \"$c/manifest.ndjson\" -nt '%s/ref' ] || exit 1; done",
             g_dir, g_dir, g_dir);
    sh("rm -f '%s/planted'", g_dir);
    ASSERT_TRUE(holds("%s", plant));
    static const char *const CMDS[][8] = {
        { "check", "--scope", NULL },
        { "mark", "--scope", NULL },
        { "diff", "--scope", NULL, "--since", "1" },
        { "log", "--scope", NULL },
        { "manifest", "--scope", NULL, "--id", "2" },
        { "watch", "step", "--scope", NULL, "--session", "s1" },
    };
    for (size_t i = 0; i < sizeof CMDS / sizeof *CMDS; i++) {
        char *argv[8] = { 0 };
        int argc = 0;
        for (int k = 0; k < 8; k++) {
            if (k > 0 && CMDS[i][k] == NULL && CMDS[i][k - 1] != NULL && strcmp(CMDS[i][k - 1], "--scope") == 0)
                argv[argc++] = g_scope;
            else if (CMDS[i][k] != NULL) argv[argc++] = (char *)CMDS[i][k];
        }
        const int rc = belay(argv[0], argc > 1 ? argv[1] : NULL, argc > 2 ? argv[2] : NULL, argc > 3 ? argv[3] : NULL,
                             argc > 4 ? argv[4] : NULL, argc > 5 ? argv[5] : NULL, argc > 6 ? argv[6] : NULL, NULL);
        if (rc != 0 && !(rc == 1 && strcmp(argv[0], "diff") == 0)) BELAY_FAIL("%s exits %d: %s", argv[0], rc, g_err);
        if (!holds("%s", intact)) BELAY_FAIL("%s touched a planted manifest.ndjson", argv[0]);
        ASSERT_TRUE(holds("%s", plant));    /* the new checkpoint's too */
    }
    ASSERT_EQ_INT(0, export_bundle());
    ASSERT_TRUE(holds("%s", intact));
    ASSERT_TRUE(holds("%s", plant));    /* the export's checkpoint's too */
    ASSERT_EQ_INT(0, belay("verify", "--scope", g_scope, "--baseline", g_bundle, "--baseline-sha256", g_bsha, NULL));
    ASSERT_TRUE(holds("%s", intact));
    /* Prune refuses a checkpoint holding what belay did not write before it
     * removes anything (as designed): every planted directory stays. */
    ASSERT_EQ_INT(4, belay("prune", "--scope", g_scope, "--keep-last", "2", NULL));
    ASSERT_TRUE(strstr(g_err, "holds what belay did not write") != NULL);
    ASSERT_TRUE(holds("%s", intact));
    /* Without them, it prunes; the planted directories of what stays stay. */
    const int newest = atoi(out_of("ls \"$d/checkpoints\" | sort -n | tail -1"));
    for (int i = 1; i < newest - 1; i++) ASSERT_TRUE(holds("rm -rf \"$d/checkpoints/%d/manifest.ndjson\"", i));
    ASSERT_EQ_INT(0, belay("prune", "--scope", g_scope, "--keep-last", "2", NULL));
    for (int i = newest - 1; i <= newest; i++)
        ASSERT_TRUE(holds("[ -f \"$d/checkpoints/%d/meta.json\" ] && [ -d \"$d/checkpoints/%d/manifest.ndjson/inside\" ]", i, i));
}

/* CH-10: one byte flipped in any object of a checkpoint, the last one read
 * among them: `belay manifest` exits 4 and prints nothing. */
TEST(belay_manifest_prints_nothing_when_any_object_is_bad) {
    fresh();
    sh("mkdir -p '%s/big' && for i in $(seq 1 100); do echo $i > '%s/big/f'$i; done", g_scope, g_scope);
    ASSERT_EQ_INT(0, belay("check", "--scope", g_scope, NULL));
    const int n = count_objects();
    ASSERT_TRUE(n >= 2);
    for (int i = 1; i <= n; i++) {
        ASSERT_TRUE(holds("f=$(find \"$d/objects\" -type f | sort | sed -n %dp) && cp \"$f\" \"$f.keep\" && chmod u+w \"$f\" && "
                          "printf '\\377' | dd of=\"$f\" bs=1 seek=26 conv=notrunc 2>/dev/null", i));
        ASSERT_EQ_INT(4, belay("manifest", "--scope", g_scope, "--id", "1", NULL));
        ASSERT_EQ_INT(0, (int)g_out_n);
        ASSERT_TRUE(holds("f=$(find \"$d/objects\" -type f -name '*.keep') && mv \"$f\" \"${f%%.keep}\""));
    }
    size_t len;
    char *m = manifest_of(1, &len);
    ASSERT_TRUE(m != NULL);
    free(m);
}

/* CH-11': a reader of a checkpoint whose meta.json and objects go while it
 * reads says the checkpoint was removed while it was read (exit 4); a reader
 * of a staying checkpoint while others go reads it byte for byte. No file
 * appears in the state directory during log or a stored diff. */
static int g_calls;
static const char *g_on_call;
static void on_second_line(void) {
    if (++g_calls == 2) sh("d=$(ls -d '%s'/scopes/*) && %s", g_state, g_on_call);
}

TEST(a_reader_of_a_removed_checkpoint_says_so) {
    fresh();
    sh("mkdir -p '%s/big' && for i in $(seq 1 100); do echo $i > '%s/big/f'$i; done", g_scope, g_scope);
    ASSERT_EQ_INT(0, belay("check", "--scope", g_scope, NULL));
    sh("echo more > '%s/big/f1'", g_scope);
    ASSERT_EQ_INT(0, belay("check", "--scope", g_scope, NULL));
    size_t want_n;
    char *want = manifest_of(2, &want_n);
    REQUIRE(want != NULL);
    /* Staying: checkpoint 1 removed while 2 is read. */
    g_calls = 0;
    g_on_call = "rm -rf \"$d/checkpoints/1\"";
    chunk_stream_hook = on_second_line;
    const int got = belay("manifest", "--scope", g_scope, "--id", "2", NULL);
    chunk_stream_hook = NULL;
    ASSERT_EQ_INT(0, got);
    ASSERT_TRUE(g_calls >= 2);
    ASSERT_TRUE(g_out_n == want_n && memcmp(g_out, want, want_n) == 0);
    size_t n;
    char *m = manifest_of(2, &n);
    ASSERT_TRUE(m != NULL && n == want_n && memcmp(m, want, n) == 0);
    free(m);
    free(want);
    /* Removed: 2's meta.json and every object go after its first line. */
    sh("touch '%s/marker'", g_dir);
    ASSERT_EQ_INT(0, belay("log", "--scope", g_scope, NULL));
    ASSERT_TRUE(holds("[ -z \"$(find \"$d\" -newer '%s/marker' -type f)\" ]", g_dir));
    g_calls = 0;
    g_on_call = "rm \"$d/checkpoints/2/meta.json\" && rm -rf \"$d/objects\"/*";
    chunk_stream_hook = on_second_line;
    const int rc = belay("manifest", "--scope", g_scope, "--id", "2", NULL);
    chunk_stream_hook = NULL;
    ASSERT_EQ_INT(4, rc);
    ASSERT_EQ_INT(0, (int)g_out_n);
    ASSERT_TRUE(strstr(g_err, "was removed while it was read") != NULL);
}

/* CH-12: checkpoints written as whole files and deltas (the previous
 * releases' writer) read as they did, byte for byte, beside chunked ones;
 * no delta is written for a chunked one and the newest legacy one keeps its
 * whole file. */
TEST(legacy_checkpoints_read_as_before) {
    fresh();
    state_legacy_write = true;
    char *legacy[4] = { 0 };
    size_t ln[4];
    for (int i = 1; i <= 3; i++) {
        sh("echo %d > '%s/src/x.txt'", i, g_scope);
        ASSERT_EQ_INT(0, belay("check", "--scope", g_scope, NULL));
    }
    for (int i = 1; i <= 3; i++) legacy[i] = manifest_of(i, &ln[i]);
    state_legacy_write = false;
    ASSERT_TRUE(holds("[ -f \"$d/checkpoints/2/manifest.delta\" ] && [ ! -e \"$d/checkpoints/2/manifest.ndjson\" ] && "
                      "[ -f \"$d/checkpoints/3/manifest.ndjson\" ]"));
    sh("echo 4 > '%s/src/x.txt'", g_scope);
    ASSERT_EQ_INT(0, belay("mark", "--scope", g_scope, NULL));
    ASSERT_TRUE(holds("[ -f \"$d/checkpoints/4/manifest.root\" ] && [ ! -e \"$d/checkpoints/4/manifest.delta\" ] && "
                      "[ ! -e \"$d/checkpoints/4/manifest.ndjson\" ] && [ -f \"$d/checkpoints/3/manifest.ndjson\" ] && "
                      "[ ! -e \"$d/checkpoints/3/manifest.delta\" ] || [ -f \"$d/checkpoints/3/manifest.ndjson\" ]"));
    for (int i = 1; i <= 3; i++) {
        size_t n;
        char *m = manifest_of(i, &n);
        if (m == NULL || legacy[i] == NULL || n != ln[i] || memcmp(m, legacy[i], n) != 0)
            BELAY_FAIL("legacy checkpoint %d reads otherwise", i);
        free(m);
        free(legacy[i]);
    }
    ASSERT_EQ_INT(1, belay("diff", "--scope", g_scope, "--since", "1", "--exit-code", NULL));
    ASSERT_TRUE(strstr(g_out, "src/x.txt") != NULL);
}

/* CH-14: a watch step's cursor is streamed, never rebuilt into tmp/. The
 * step may read in a worker process: what the hook sees is left in files. */
static void count_tmp(void) {
    sh("d=$(ls -d '%s'/scopes/*) && touch '%s/hook_called' && "
       "if [ -n \"$(find \"$d/tmp\" -type f 2>/dev/null)\" ]; then touch '%s/tmp_seen'; fi", g_state, g_dir, g_dir);
}

TEST(a_watch_steps_cursor_is_streamed_not_rebuilt) {
    fresh();
    ASSERT_EQ_INT(0, belay("watch", "step", "--scope", g_scope, "--session", "s1", "--first-ok", NULL));
    sh("echo changed > '%s/src/x.txt' && rm -f '%s/hook_called' '%s/tmp_seen'", g_scope, g_dir, g_dir);
    chunk_stream_hook = count_tmp;
    const int rc = belay("watch", "step", "--scope", g_scope, "--session", "s1", NULL);
    chunk_stream_hook = NULL;
    ASSERT_EQ_INT(0, rc);
    char p[600];
    snprintf(p, sizeof p, "%s/hook_called", g_dir);
    ASSERT_EQ_INT(0, access(p, F_OK));             /* the cursor was read through its stream */
    snprintf(p, sizeof p, "%s/tmp_seen", g_dir);
    ASSERT_TRUE(access(p, F_OK) == -1);
}

/* C2-2': `manifest` is null for a chunked checkpoint; it is whole by
 * reference, stored `whole` (C2-3 unamended). */
TEST(checkpoint_json_gives_a_chunked_manifest_null) {
    fresh();
    ASSERT_EQ_INT(0, belay("check", "--scope", g_scope, "--json", NULL));
    ASSERT_TRUE(strstr(g_out, "\"manifest\":null") != NULL);
    ASSERT_TRUE(strstr(g_out, "\"stored\":\"whole\"") != NULL);
    ASSERT_TRUE(strstr(g_out, "manifest.root") == NULL);
    ASSERT_EQ_INT(0, belay("log", "--scope", g_scope, "--json", NULL));
    ASSERT_TRUE(strstr(g_out, "\"manifest\":null") != NULL);
}


/* ---- B3: the index overlay (IX-1) -------------------------------------------- */

/* The newest checkpoint's manifest sha256, from its meta.json. */
static const char *newest_sha(void) {
    static char sha[65];
    snprintf(sha, sizeof sha, "%s", out_of("n=$(ls \"$d/checkpoints\" | sort -n | tail -1) && "
                                           "sed 's/.*\"manifest_sha256\":\"\\([0-9a-f]*\\)\".*/\\1/' \"$d/checkpoints/$n/meta.json\""));
    return sha;
}

static const char *index_dir(void) {
    static char dir[700];
    snprintf(dir, sizeof dir, "%s/index", out_of("echo \"$d\""));
    return dir;
}

#ifdef __linux__
/* This process's bytes written, less those cancelled (/proc/self/io). */
static long long io_written(void) {
    FILE *f = fopen("/proc/self/io", "r");
    long long w = 0, c = 0, v;
    char k[64];
    while (f != NULL && fscanf(f, "%63[^:]: %lld\n", k, &v) == 2) {
        if (strcmp(k, "write_bytes") == 0) w = v;
        if (strcmp(k, "cancelled_write_bytes") == 0) c = v;
    }
    if (f != NULL) fclose(f);
    return w - c;
}
#endif

/* IX-1: a mark that changed no entry hard-links its predecessor's overlay
 * (no index bytes written); one that edits one file writes one overlay
 * record more; the index directory holds the newest overlay and its base
 * alone. */
TEST(a_quiet_mark_links_the_overlay_and_one_edit_is_one_record_more) {
    fresh();
    sh("for i in $(seq 1 400); do echo $i > '%s/src/f'$i; done", g_scope);     /* a whole index of ~70 KB */
    ASSERT_EQ_INT(0, belay("check", "--scope", g_scope, NULL));
    char base[65];
    snprintf(base, sizeof base, "%s", newest_sha());
    ASSERT_TRUE(holds("[ -f \"$d/index/%s.recs\" ] && [ -f \"$d/index/%s.paths\" ]", base, base));
    sh("sleep 1.1");
    ASSERT_EQ_INT(0, belay("mark", "--scope", g_scope, NULL));            /* quiet: an overlay of nothing */
    uint64_t recs = 99, tombs = 99;
    char named[65];
    ASSERT_EQ_INT(0, prev_overlay_info(index_dir(), newest_sha(), &recs, &tombs, named));
    ASSERT_EQ_INT(0, (int)recs);
    ASSERT_EQ_INT(0, (int)tombs);
    ASSERT_EQ_STR(base, named);
    const long long ino = atoll(out_of("ls -i \"$d/index/%s.over\" | awk '{print $1}'", newest_sha()));    /* BSD ls may pad it */
    ASSERT_TRUE(ino > 0);
#ifdef __linux__
    sync();
    const long long w0 = io_written();
#endif
    ASSERT_EQ_INT(0, belay("mark", "--scope", g_scope, NULL));            /* quiet again: linked */
#ifdef __linux__
    sync();
    const long long w = io_written() - w0;
    const long long whole = atoll(out_of("cat \"$d/index/%s.recs\" \"$d/index/%s.paths\" | wc -c", base, base));
    if (w >= whole) BELAY_FAIL("a quiet mark wrote %lld bytes, the whole index is %lld", w, whole);
#endif
    ASSERT_TRUE(ino == atoll(out_of("ls -i \"$d/index/%s.over\" | awk '{print $1}'", newest_sha())));
    ASSERT_TRUE(holds("[ $(ls \"$d/index\" | wc -l) = 3 ]"));
    sh("echo edited >> '%s/src/f7'", g_scope);
    ASSERT_EQ_INT(0, belay("mark", "--scope", g_scope, NULL));
    ASSERT_EQ_INT(0, prev_overlay_info(index_dir(), newest_sha(), &recs, &tombs, named));
    ASSERT_EQ_INT(1, (int)recs);
    ASSERT_EQ_STR(base, named);
    sh("rm '%s/src/f8'", g_scope);
    ASSERT_EQ_INT(0, belay("mark", "--scope", g_scope, NULL));
    ASSERT_EQ_INT(0, prev_overlay_info(index_dir(), newest_sha(), &recs, &tombs, named));
    ASSERT_TRUE(recs >= 1 && tombs == 1);
    ASSERT_TRUE(holds("[ $(ls \"$d/index\" | wc -l) = 3 ] && [ -f \"$d/index/%s.recs\" ]", base));
}

/* Two looks at one record, field by field and by path. */
static bool same_rec(const struct prev_index *a, const struct prev_rec *x, const struct prev_index *b,
                     const struct prev_rec *y) {
    if (x == NULL || y == NULL) return x == y;
    return x->dev == y->dev && x->ino == y->ino && x->size == y->size && x->mtime_ns == y->mtime_ns &&
           x->ctime_ns == y->ctime_ns && x->nlink == y->nlink && x->mode == y->mode && x->flags == y->flags &&
           x->type == y->type && memcmp(x->sha256, y->sha256, 32) == 0 && x->path_len == y->path_len &&
           memcmp(prev_path(a, x), prev_path(b, y), x->path_len) == 0;
}

/* IX-1: what the prefilter finds by inode and by path through the base and
 * its overlay is what it finds in a whole index of the same manifest, for
 * every record of either and every record of the base (a removed file's, a
 * moved one's, an inode used again). */
TEST(overlay_and_base_are_the_whole_index) {
    fresh();
    sh("for i in $(seq 1 30); do echo $i > '%s/src/f'$i; done", g_scope);
    ASSERT_EQ_INT(0, belay("check", "--scope", g_scope, NULL));
    char base_sha[65];
    snprintf(base_sha, sizeof base_sha, "%s", newest_sha());
    static const char *const CHANGE[] = {
        "echo more >> f1",
        "rm f2",
        "mv f3 moved3",
        "rm f4 && echo new > g4",                    /* the inode may be used again */
        "echo x > f5 && rm f6 && mkdir dd && echo y > dd/z",
        "",
    };
    for (size_t k = 0; k < sizeof CHANGE / sizeof *CHANGE; k++) {
        sh("cd '%s/src' && %s", g_scope, CHANGE[k][0] ? CHANGE[k] : "true");
        sh("sleep 0.05");
        ASSERT_EQ_INT(0, belay("mark", "--scope", g_scope, NULL));
        const char *sha = newest_sha();
        struct prev_index *ov = prev_open(index_dir(), sha);
        REQUIRE_MSG(ov != NULL, "no index for %s", sha);
        uint64_t recs, tombs;
        char named[65];
        REQUIRE(prev_overlay_info(index_dir(), sha, &recs, &tombs, named) == 0);
        struct prev_index *base = prev_open(index_dir(), named);
        REQUIRE(base != NULL);
        char mpath[700];
        snprintf(mpath, sizeof mpath, "%s/m.ndjson", g_dir);
        size_t n;
        char *m = manifest_of(atoi(out_of("ls \"$d/checkpoints\" | sort -n | tail -1")), &n);
        REQUIRE(m != NULL);
        FILE *f = fopen(mpath, "w");
        fwrite(m, 1, n, f);
        fclose(f);
        free(m);
        struct prev_index *whole = NULL;
        REQUIRE(prev_build_manifest(mpath, &whole) == 0);
        const struct prev_index *const sides[2] = { whole, base };
        for (int sd = 0; sd < 2; sd++)
            for (size_t i = 0; i < prev_count(sides[sd]); i++) {
                const struct prev_rec *r = prev_at(sides[sd], i);
                if (!same_rec(whole, prev_find(whole, r->dev, r->ino), ov, prev_find(ov, r->dev, r->ino)))
                    BELAY_FAIL("change %zu: inode %llu found otherwise", k, (unsigned long long)r->ino);
                const char *p = prev_path(sides[sd], r);
                if (!same_rec(whole, prev_find_path(whole, p, r->path_len), ov, prev_find_path(ov, p, r->path_len)))
                    BELAY_FAIL("change %zu: %.*s found otherwise", k, (int)r->path_len, p);
                /* by both (quiet-step.md): a path the overlay removed is not the base's, whatever inode is there now */
                if (!same_rec(whole, prev_find_at(whole, r->dev, r->ino, p, r->path_len), ov, prev_find_at(ov, r->dev, r->ino, p, r->path_len)))
                    BELAY_FAIL("change %zu: inode %llu at %.*s found otherwise", k, (unsigned long long)r->ino, (int)r->path_len, p);
            }
        prev_free(whole);
        prev_free(base);
        prev_free(ov);
    }
}

/* IX-1, rent or buy: once the overlay bytes written since the base would
 * pass the whole index's size, a whole index is written, and is the base. */
TEST(overlays_past_the_whole_size_write_a_whole_index) {
    fresh();
    sh("for i in $(seq 1 30); do echo $i > '%s/src/f'$i; done", g_scope);
    ASSERT_EQ_INT(0, belay("check", "--scope", g_scope, NULL));
    bool whole = false;
    for (int k = 0; k < 6 && !whole; k++) {
        sh("cd '%s/src' && for i in $(seq 1 30); do echo %d >> f$i; done", g_scope, k);
        ASSERT_EQ_INT(0, belay("mark", "--scope", g_scope, NULL));
        whole = holds("[ -f \"$d/index/%s.recs\" ] && [ ! -e \"$d/index/%s.over\" ]", newest_sha(), newest_sha());
        if (k == 0) ASSERT_FALSE(whole);        /* the first overlay is smaller than the whole */
    }
    ASSERT_TRUE(whole);
    ASSERT_TRUE(holds("[ $(ls \"$d/index\" | wc -l) = 2 ]"));
}

/* ---- C1: prune's object sweep (PR-6', PR-7', PR-8', WR-15', CH-15) --------------- */

/* The objects every remaining checkpoint's root reaches, walked here from
 * the pin's byte layout with chunk.h's one-object read (not prune's mark). */
struct hexset { char (*h)[65]; size_t n, cap; };
static int g_kinds[4];
static bool hs_add(struct hexset *s, const char *hex) {
    for (size_t i = 0; i < s->n; i++)
        if (strcmp(s->h[i], hex) == 0) return false;
    if (s->n == s->cap) {
        s->cap = s->cap ? s->cap * 2 : 256;
        s->h = realloc(s->h, s->cap * sizeof *s->h);
    }
    memcpy(s->h[s->n++], hex, 65);
    return true;
}
static int by_hex65(const void *a, const void *b) { return strcmp(a, b); }

static bool reach_frame(struct chunk_store *s, const uint8_t *p, size_t n, struct hexset *seen);
static bool reach(struct chunk_store *s, const uint8_t name[CHUNK_NAME_LEN], struct hexset *seen) {
    char hex[65];
    chunk_hex(name, hex);
    if (!hs_add(seen, hex)) return true;
    struct chunk_obj o;
    if (chunk_store_get(s, name, &o) != 0) {
        printf("      unreadable: %s\n", belay_err_msg());
        return false;
    }
    g_kinds[o.kind & 3]++;
    bool ok = true;
    if (o.kind == CHUNK_KIND_L) {
        size_t i = 0;
        uint64_t count = 0;
        for (int sh = 0; i < o.len; sh += 7) {
            count |= (uint64_t)(o.payload[i] & 0x7f) << sh;
            if (!(o.payload[i++] & 0x80)) break;
        }
        for (uint64_t k = 0; ok && k < count; k++) ok = reach(s, o.payload + i + k * CHUNK_NAME_LEN, seen);
    } else if (o.kind == CHUNK_KIND_D) {
        ok = reach_frame(s, o.payload, o.len, seen);
    }
    chunk_obj_free(&o);
    return ok;
}
static bool reach_frame(struct chunk_store *s, const uint8_t *p, size_t n, struct hexset *seen) {
    static struct belay_entry e;
    struct chunk_items it;
    struct chunk_item item;
    if (chunk_items_begin(&it, p, n) == -1) return false;
    int k;
    while ((k = chunk_items_next(&it, &item, &e)) == 1) {
        if (item.tag == CHUNK_S && !reach(s, item.body, seen)) return false;
        if (item.tag == CHUNK_I && !reach_frame(s, item.body, item.body_len, seen)) return false;
    }
    return k == 0;
}

/* What remains against what the remaining checkpoints reach: every object a
 * remaining root reaches is there and reads, and every store copy a remaining
 * manifest names; with `exact`, nothing else is there either. */
static bool check_reach(bool exact) {
    char dir[600];
    snprintf(dir, sizeof dir, "%s", out_of("echo \"$d\""));
    const int dfd = open(dir, O_RDONLY | O_DIRECTORY);
    char cps[700];
    snprintf(cps, sizeof cps, "%s/checkpoints", dir);
    const int cfd = open(cps, O_RDONLY | O_DIRECTORY);
    struct chunk_store *s = NULL;
    struct hexset seen = { 0 };
    bool ok = dfd != -1 && cfd != -1 && chunk_store_open(dfd, dir, false, &s) == 0;
    memset(g_kinds, 0, sizeof g_kinds);
    sh("rm -f '%s/stored.txt'", g_dir);
    for (int id = 1; ok && id < 200; id++) {
        char meta[64], rootp[64];
        snprintf(meta, sizeof meta, "%d/meta.json", id);
        snprintf(rootp, sizeof rootp, "%d/manifest.root", id);
        if (faccessat(cfd, meta, F_OK, 0) != 0) continue;
        char ids[16];
        snprintf(ids, sizeof ids, "%d", id);
        if (belay("manifest", "--scope", g_scope, "--id", ids, NULL) != 0) {
            printf("      checkpoint %d does not read: %s\n", id, g_err);
            ok = false;
            break;
        }
        char path[700];
        snprintf(path, sizeof path, "%s/m.txt", g_dir);
        FILE *f = fopen(path, "w");
        fwrite(g_out, 1, g_out_n, f);
        fclose(f);
        sh("grep -o '\"stored\":\"[0-9a-f]*\"' '%s/m.txt' | cut -c11-74 >> '%s/stored.txt'", g_dir, g_dir);
        if (faccessat(cfd, rootp, F_OK, 0) != 0) continue;
        char cpd[16];
        snprintf(cpd, sizeof cpd, "%d", id);
        const int one = openat(cfd, cpd, O_RDONLY | O_DIRECTORY);
        struct chunk_root r;
        if (chunk_root_load(one, "manifest.root", cps, NULL, &r) != 0) ok = false;
        else {
            ok = reach(s, r.object, &seen) && (!r.has_pre || reach(s, r.pre, &seen)) && (!r.has_post || reach(s, r.post, &seen));
            chunk_root_free(&r);
        }
        close(one);
    }
    chunk_store_close(s);
    if (cfd != -1) close(cfd);
    if (dfd != -1) close(dfd);
    if (!ok) {
        free(seen.h);
        return false;
    }
    qsort(seen.h, seen.n, sizeof *seen.h, by_hex65);
    char path[700];
    snprintf(path, sizeof path, "%s/reach.txt", g_dir);
    FILE *f = fopen(path, "w");
    for (size_t i = 0; i < seen.n; i++) fprintf(f, "%s\n", seen.h[i]);
    fclose(f);
    free(seen.h);
    sh("touch '%s/stored.txt' && sort -u -o '%s/stored.txt' '%s/stored.txt'", g_dir, g_dir, g_dir);
    const char *cmp = exact ? "cmp -s" : "x() { [ -z \"$(comm -23 \"$1\" \"$2\")\" ]; }; x";
    if (!holds("{ find \"$d/objects\" -type f 2>/dev/null | sed 's|.*/objects/||; s|/||' | sort > '%s/have.txt'; } && %s '%s/reach.txt' '%s/have.txt'",
               g_dir, cmp, g_dir, g_dir)) {
        char a[64];
        snprintf(a, sizeof a, "%s", out_of("wc -l < '%s/reach.txt'", g_dir));
        printf("      objects: %s reached, %s there\n", a, out_of("wc -l < '%s/have.txt'", g_dir));
        return false;
    }
    if (!holds("{ find \"$c\" -type f 2>/dev/null | sed 's|.*/unpacked/||; s|/||' | grep -E '^[0-9a-f]{64}$' | sort > '%s/shave.txt'; } && %s '%s/stored.txt' '%s/shave.txt'",
               g_dir, cmp, g_dir, g_dir)) {
        char a[64];
        snprintf(a, sizeof a, "%s", out_of("wc -l < '%s/stored.txt'", g_dir));
        printf("      store: %s named, %s there\n", a, out_of("wc -l < '%s/shave.txt'", g_dir));
        return false;
    }
    return true;
}

/* A directory big enough to be cut into segments and listed (CH-4a). */
static void big_dir(void) {
    sh("mkdir -p '%s/big' && cd '%s/big' && for i in $(seq 1 1500); do echo $i > f$i; done", g_scope, g_scope);
}

/* The state directory below $d walked in C: BSD find has no -printf. */
static long long g_walk_bytes;
static FILE *g_walk_out;
static size_t g_walk_root;
static int walk_one(const char *p, const struct stat *st, int flag, struct FTW *f) {
    (void)f;
    if (flag == FTW_F && S_ISREG(st->st_mode)) g_walk_bytes += (long long)st->st_size;
    if (g_walk_out != NULL)
        fprintf(g_walk_out, ".%s %o %lld %lld\n", p + g_walk_root, (unsigned)st->st_mode, (long long)st->st_size,
                (long long)ident_of_stat(st).mtime_ns);
    return 0;
}
static void walk_state(const char *below, FILE *out) {
    char dir[PATH_MAX];
    snprintf(dir, sizeof dir, "%s%s", out_of("printf %%s \"$d\""), below);
    g_walk_bytes = 0;
    g_walk_out = out;
    g_walk_root = strlen(dir);
    if (nftw(dir, walk_one, 32, FTW_PHYS) == -1) g_walk_bytes = 0;      /* none there: 0 */
    g_walk_out = NULL;
}

/* What the regular files below objects/ hold, in bytes. */
static long long objects_bytes(void) {
    walk_state("/objects", NULL);
    return g_walk_bytes;
}

/* Every path below $d, with its mode, size and mtime, sorted into `file`. */
static bool list_state(const char *file) {
    FILE *f = fopen(file, "w");
    if (f == NULL) return false;
    walk_state("", f);
    const bool ok = fclose(f) == 0;
    char cmd[1200];
    snprintf(cmd, sizeof cmd, "LC_ALL=C sort -o '%s' '%s'", file, file);
    return ok && system(cmd) == 0 && g_walk_bytes > 0;
}

static long long json_num(const char *json, const char *key) {
    char k[64];
    snprintf(k, sizeof k, "\"%s\":", key);
    const char *p = json != NULL ? strstr(json, k) : NULL;
    return p == NULL ? -1 : atoll(p + strlen(k));
}

/* PR-6', CH-15: prune removes the objects and copies no remaining root or
 * manifest reaches, and only those: a killed capture's objects with no root,
 * a root with no meta.json, a removed checkpoint's own objects, list items
 * included; a leftover root temporary goes with its checkpoint and stops
 * nothing. What stays reads as before. */
TEST(prune_sweeps_what_no_remaining_root_reaches) {
    fresh();
    big_dir();
    ASSERT_EQ_INT(0, belay("check", "--scope", g_scope, NULL));
    for (int i = 2; i <= 5; i++) {
        sh("echo v%d > '%s/big/f%d' && echo v%d > '%s/src/x.txt'", i, g_scope, i * 300, i, g_scope);
        ASSERT_EQ_INT(0, belay("mark", "--scope", g_scope, NULL));
    }
    static const char *const KILL[] = { "objects", "root" };
    for (int k = 0; k < 2; k++) {
        sh("echo killed%d > '%s/big/new%d'", k, g_scope, k);
        fflush(NULL);
        const pid_t pid = fork();
        if (pid == 0) {
            g_kill_at = KILL[k];
            chunk_capture_step = kill_at;
            belay("mark", "--scope", g_scope, NULL);
            _exit(0);
        }
        int status = 0;
        waitpid(pid, &status, 0);
        ASSERT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 9);
    }
    sh("echo last > '%s/big/f1'", g_scope);
    ASSERT_EQ_INT(0, belay("mark", "--scope", g_scope, NULL));
    ASSERT_TRUE(holds("printf half > \"$d/checkpoints/2/manifest.root.tmp.999.0\""));
    const int newest = atoi(out_of("ls \"$d/checkpoints\" | sort -n | tail -1"));
    const int second = atoi(out_of("cd \"$d/checkpoints\" && ls */meta.json | cut -d/ -f1 | sort -n | tail -2 | head -1"));
    size_t n1, n2;
    char *m1 = manifest_of(second, &n1), *m2 = manifest_of(newest, &n2);
    REQUIRE(m1 != NULL && m2 != NULL);
    ASSERT_TRUE(check_reach(false));
    ASSERT_TRUE(g_kinds[CHUNK_KIND_L] > 0);
    const int before = count_objects();
    const long long bytes_before = objects_bytes();
    ASSERT_EQ_INT(0, belay("prune", "--scope", g_scope, "--keep-last", "2", "--json", NULL));
    ASSERT_EQ_STR("", g_err);
    const long long said = json_num(g_out, "objects"), said_bytes = json_num(g_out, "objects_bytes");
    ASSERT_TRUE(said > 0);
    ASSERT_EQ_INT(before - count_objects(), said);
    ASSERT_EQ_INT(bytes_before - objects_bytes(), said_bytes);
    ASSERT_TRUE(holds("[ ! -e \"$d/checkpoints/2\" ]"));
    ASSERT_TRUE(check_reach(true));
    size_t a, b;
    char *r1 = manifest_of(second, &a), *r2 = manifest_of(newest, &b);
    ASSERT_TRUE(r1 != NULL && a == n1 && memcmp(r1, m1, a) == 0);
    ASSERT_TRUE(r2 != NULL && b == n2 && memcmp(r2, m2, b) == 0);
    free(m1), free(m2), free(r1), free(r2);
    /* A second run finds nothing more. */
    ASSERT_EQ_INT(0, belay("prune", "--scope", g_scope, "--keep-last", "2", "--json", NULL));
    ASSERT_EQ_INT(0, json_num(g_out, "objects"));
}

/* PR-6': a store copy named only by a line kept verbatim (CH-3) is reached
 * through that line, and kept. */
static void flip_type(uint8_t *bytes, size_t n) {
    if (n > 1) bytes[1] ^= 1;
}
TEST(prune_keeps_the_copies_verbatim_lines_name) {
    fresh();
    chunk_entry_fault = flip_type;
    ASSERT_EQ_INT(0, belay("check", "--scope", g_scope, NULL));
    for (int i = 2; i <= 3; i++) {
        sh("echo v%d > '%s/src/x.txt'", i, g_scope);
        ASSERT_EQ_INT(0, belay("mark", "--scope", g_scope, NULL));
    }
    chunk_entry_fault = NULL;
    ASSERT_EQ_INT(0, belay("prune", "--scope", g_scope, "--keep-last", "1", NULL));
    ASSERT_TRUE(holds("grep -rqx 'v3' \"$c\" && ! grep -rqx 'v2' \"$c\""));
    ASSERT_TRUE(check_reach(true));
}

/* PR-6'', V5-A8: a state an earlier release wrote keeps copies of a
 * credentials file (here made with the capture's test switch), in legacy
 * checkpoints 1-2 and chunked 3-4. Prune, removing no checkpoint, removes
 * exactly those copies, counted by --dry-run, and keeps one another file
 * names (the same bytes); every diff over the old checkpoints then reads
 * the file as one without a copy, and nothing fails. */
TEST(prune_removes_old_credentials_copies_and_keeps_another_files) {
    fresh();
    sh("printf 'K=SECRET-1\\n' > '%s/.env' && printf 'K=SECRET-1\\n' > '%s/same.txt' && "
       "printf 'def test_a():\\n    assert 1\\n' > '%s/id_rsa_test.py'", g_scope, g_scope, g_scope);
    capture_keeps_credentials = true;
    state_legacy_write = true;
    ASSERT_EQ_INT(0, belay("check", "--scope", g_scope, NULL));
    sh("printf 'K=SECRET-2\\n' > '%s/.env'", g_scope);
    ASSERT_EQ_INT(0, belay("mark", "--scope", g_scope, NULL));
    state_legacy_write = false;
    sh("printf 'K=SECRET-3\\n' > '%s/.env'", g_scope);
    ASSERT_EQ_INT(0, belay("mark", "--scope", g_scope, NULL));
    sh("printf 'K=SECRET-4\\n' > '%s/.env'", g_scope);
    ASSERT_EQ_INT(0, belay("mark", "--scope", g_scope, NULL));
    capture_keeps_credentials = false;
    ASSERT_TRUE(holds("[ $(grep -rl SECRET \"$c\" | wc -l) = 4 ]"));
    ASSERT_EQ_INT(0, belay("prune", "--scope", g_scope, "--keep-last", "999999999", "--dry-run", "--json", NULL));
    ASSERT_TRUE(strstr(g_out, "\"removed\":0,") != NULL);
    ASSERT_EQ_INT(3, json_num(g_out, "store_objects"));
    ASSERT_EQ_INT(0, belay("prune", "--scope", g_scope, "--keep-last", "999999999", "--json", NULL));
    ASSERT_EQ_STR("", g_err);
    ASSERT_EQ_INT(3, json_num(g_out, "store_objects"));
    ASSERT_TRUE(holds("[ $(grep -rl SECRET \"$c\" | wc -l) = 1 ] && grep -rqx 'K=SECRET-1' \"$c\""));
    ASSERT_TRUE(holds("grep -rq 'def test_a' \"$c\""));          /* a test file keeps its copy */
    ASSERT_EQ_INT(4, atoi(out_of("ls \"$d/checkpoints\" | wc -l")));
    static const char *const PAIRS[][2] = { { "1", "2" }, { "2", "3" }, { "3", "4" }, { "1", "4" } };
    for (size_t i = 0; i < 4; i++) {
        if (belay("diff", "--scope", g_scope, "--since", PAIRS[i][0], "--to", PAIRS[i][1], "--json", NULL) != 0)
            BELAY_FAIL("diff %s -> %s: %s", PAIRS[i][0], PAIRS[i][1], g_err);
        if (strstr(g_out, "{\"path\":\".env\",\"outcome\":\"modified\",") == NULL || strstr(g_out, "text_changed") != NULL ||
            strstr(g_out, "content_unavailable") != NULL)
            BELAY_FAIL("diff %s -> %s: %s", PAIRS[i][0], PAIRS[i][1], g_out);
    }
    ASSERT_EQ_INT(0, belay("diff", "--scope", g_scope, "--since", "1", NULL));    /* to now */
    /* verify --to an old checkpoint brings no copy of it (V5-A8) */
    char bundle[512], tmp[512];
    snprintf(bundle, sizeof bundle, "%s/bundle", g_dir);
    snprintf(tmp, sizeof tmp, "%s/tmp", g_dir);
    sh("mkdir -p '%s'", tmp);
    setenv("TMPDIR", tmp, 1);
    ASSERT_EQ_INT(0, belay("baseline", "export", "--scope", g_scope, "--out", bundle, "--json", NULL));
    char sha[65] = "";
    const char *q = g_out != NULL ? strstr(g_out, "\"sha256\":\"") : NULL;
    if (q != NULL) snprintf(sha, sizeof sha, "%.64s", q + 10);
    if (belay("verify", "--scope", g_scope, "--baseline", bundle, "--baseline-sha256", sha, "--to", "4", NULL) != 0)
        BELAY_FAIL("verify --to 4: %s", g_err);
    unsetenv("TMPDIR");
    /* a second run finds nothing more */
    ASSERT_EQ_INT(0, belay("prune", "--scope", g_scope, "--keep-last", "999999999", "--json", NULL));
    ASSERT_EQ_INT(0, json_num(g_out, "store_objects"));
}

/* UN-K4 with PR-6'': undo's copies in keep/, named by a legacy checkpoint, a chunked one, or a verbatim line. */
TEST(prune_removes_old_credentials_copies_from_undos_too) {
    for (int how = 0; how < 3; how++) {
        fresh();
        sh("printf 'KEY-A\\0' > '%s/r.keystore'; printf 'KEY-B\\0' > '%s/b.jks'; cp '%s/b.jks' '%s/b.bin'", g_scope, g_scope, g_scope, g_scope);
        state_legacy_write = how == 0;
        chunk_entry_fault = how == 2 ? flip_type : NULL;
        ASSERT_EQ_INT(0, belay("check", "--scope", g_scope, NULL));
        state_legacy_write = false;
        chunk_entry_fault = NULL;
        ASSERT_TRUE(holds("s='%s'; for f in r.keystore b.jks; do h=$( (sha256sum \"$s/$f\" 2>/dev/null || shasum -a 256 \"$s/$f\") | cut -c1-64); "
                          "r=${h#??}; mkdir -p -m 700 \"$d/keep/${h%%$r}\" && cp \"$s/$f\" \"$d/keep/${h%%$r}/$r\" && "
                          "chmod 600 \"$d/keep/${h%%$r}/$r\"; done; chmod 700 \"$d/keep\"; [ $(grep -rl KEY- \"$d/keep\" | wc -l) = 2 ]", g_scope));
        ASSERT_EQ_INT(0, belay("prune", "--scope", g_scope, "--keep-last", "999999999", NULL));
        if (!holds("[ $(grep -rl KEY- \"$d/keep\" | wc -l) = 1 ] && grep -rq KEY-B \"$d/keep\""))
            BELAY_FAIL("%s: %s", how == 0 ? "legacy" : how == 1 ? "chunked" : "verbatim", out_of("grep -rl KEY- \"$d/keep\"; ls \"$d/checkpoints/1\""));
    }
}

/* PR-6'': a directory moved between checkpoints is one object at two paths;
 * reached at the second, every copy below it is kept -- the moved file's
 * copy is another file's, whatever the first path's file was. */
TEST(prune_keeps_every_copy_below_an_object_reached_at_another_path) {
    fresh();
    /* past IN-1's 64 items, so that .ssh is an object of its own, not inlined in the top's */
    sh("mkdir -p '%s/.ssh' && printf 'host-key\\n' > '%s/.ssh/known_hosts' && cd '%s/.ssh' && "
       "for i in $(seq 1 80); do echo $i > k$i; done", g_scope, g_scope, g_scope);
    capture_keeps_credentials = true;
    ASSERT_EQ_INT(0, belay("check", "--scope", g_scope, NULL));
    capture_keeps_credentials = false;
    sh("mv '%s/.ssh' '%s/ssh-backup'", g_scope, g_scope);
    ASSERT_EQ_INT(0, belay("mark", "--scope", g_scope, NULL));
    ASSERT_EQ_INT(0, belay("prune", "--scope", g_scope, "--keep-last", "999999999", NULL));
    ASSERT_TRUE(holds("grep -rqx host-key \"$c\""));
    ASSERT_EQ_INT(0, belay("diff", "--scope", g_scope, "--since", "1", "--to", "2", NULL));
    /* A third path: an object skipped there was read with every copy kept,
     * a directory inlined in it included. .ssh/sub, inlined in .ssh's object,
     * is hash-only at its first two paths and another file's at the third. */
    fresh();
    sh("mkdir -p '%s/.ssh/sub' && printf 'sub-key\\n' > '%s/.ssh/sub/known_hosts' && cd '%s/.ssh' && "
       "for i in $(seq 1 80); do echo $i > k$i; done", g_scope, g_scope, g_scope);
    capture_keeps_credentials = true;
    ASSERT_EQ_INT(0, belay("check", "--scope", g_scope, NULL));
    sh("mkdir '%s/x' && mv '%s/.ssh' '%s/x/.ssh'", g_scope, g_scope, g_scope);
    ASSERT_EQ_INT(0, belay("mark", "--scope", g_scope, NULL));
    capture_keeps_credentials = false;
    sh("mv '%s/x/.ssh' '%s/backup'", g_scope, g_scope);
    ASSERT_EQ_INT(0, belay("mark", "--scope", g_scope, NULL));
    ASSERT_EQ_INT(0, belay("prune", "--scope", g_scope, "--keep-last", "999999999", NULL));
    ASSERT_TRUE(holds("grep -rqx sub-key \"$c\""));
    ASSERT_EQ_INT(0, belay("diff", "--scope", g_scope, "--since", "2", "--to", "3", "--json", NULL));
    ASSERT_TRUE(g_out != NULL && strstr(g_out, "content_unavailable") == NULL);
}

/* CH-15a: a killed capture's directory above the newest checkpoint stays
 * (its id is never taken again) until a capture completes past it, and then
 * goes; a root temporary beside a root that stays is no capture's leftover,
 * and stays. */
TEST(prune_removes_an_unfinished_directory_once_a_capture_is_past_it) {
    fresh();
    ASSERT_EQ_INT(0, belay("check", "--scope", g_scope, NULL));
    sh("echo v2 > '%s/src/x.txt'", g_scope);
    ASSERT_EQ_INT(0, belay("mark", "--scope", g_scope, NULL));
    ASSERT_TRUE(holds("mkdir \"$d/checkpoints/3\" \"$d/checkpoints/4\" && printf half > \"$d/checkpoints/3/manifest.root.tmp.1\" && "
                      "cp \"$d/checkpoints/2/manifest.root\" \"$d/checkpoints/4/\" && printf x > \"$d/checkpoints/2/manifest.root.tmp.77\""));
    ASSERT_EQ_INT(0, belay("prune", "--scope", g_scope, "--keep-last", "1", "--json", NULL));
    ASSERT_EQ_STR("", g_err);
    ASSERT_EQ_INT(0, json_num(g_out, "unfinished"));
    ASSERT_TRUE(holds("[ -e \"$d/checkpoints/3\" ] && [ -e \"$d/checkpoints/4\" ] && [ -f \"$d/checkpoints/2/manifest.root.tmp.77\" ]"));
    sh("echo v3 > '%s/src/x.txt'", g_scope);
    ASSERT_EQ_INT(0, belay("mark", "--scope", g_scope, NULL));
    ASSERT_TRUE(holds("[ -f \"$d/checkpoints/5/meta.json\" ]"));              /* past them: never 3 again */
    ASSERT_EQ_INT(0, belay("prune", "--scope", g_scope, "--keep-last", "1", "--dry-run", "--json", NULL));
    ASSERT_EQ_INT(2, json_num(g_out, "unfinished"));
    ASSERT_EQ_INT(0, belay("prune", "--scope", g_scope, "--keep-last", "1", "--json", NULL));
    ASSERT_EQ_INT(2, json_num(g_out, "unfinished"));
    ASSERT_TRUE(holds("[ ! -e \"$d/checkpoints/3\" ] && [ ! -e \"$d/checkpoints/4\" ]"));
}

/* PR-7': a dry run writes nothing and says the objects and bytes a run then
 * removes, after watch_bytes in --json and in a line of its own. */
TEST(prune_dry_run_says_the_objects_a_run_removes) {
    fresh();
    big_dir();
    ASSERT_EQ_INT(0, belay("check", "--scope", g_scope, NULL));
    for (int i = 2; i <= 4; i++) {
        sh("echo v%d > '%s/big/f%d'", i, g_scope, i * 400);
        ASSERT_EQ_INT(0, belay("mark", "--scope", g_scope, NULL));
    }
    ASSERT_TRUE(holds("cd '%s' && find . | sort > '%s/lb' && find . -type f | sort | xargs cat | cksum >> '%s/lb'", g_state, g_dir, g_dir));
    ASSERT_EQ_INT(0, belay("prune", "--scope", g_scope, "--keep-last", "1", "--dry-run", NULL));
    ASSERT_TRUE(strstr(g_out, "\nwould remove ") != NULL && strstr(g_out, " manifest objects, ") != NULL);
    ASSERT_EQ_INT(0, belay("prune", "--scope", g_scope, "--keep-last", "1", "--dry-run", "--json", NULL));
    ASSERT_TRUE(holds("cd '%s' && find . | sort > '%s/la' && find . -type f | sort | xargs cat | cksum >> '%s/la' && cmp -s '%s/lb' '%s/la'",
                      g_state, g_dir, g_dir, g_dir, g_dir));
    char dry[2048];
    snprintf(dry, sizeof dry, "%s", g_out);
    ASSERT_TRUE(strstr(dry, ",\"watch_bytes\":0,\"objects\":") != NULL);
    const char *ob = strstr(dry, "\"objects_bytes\":");
    ASSERT_TRUE(ob != NULL && strchr(ob, '}') != NULL && strchr(ob, '}')[1] == '\n');
    const long long n = json_num(dry, "objects"), bytes = json_num(dry, "objects_bytes");
    ASSERT_TRUE(n > 0 && bytes > 0);
    const int before = count_objects();
    ASSERT_EQ_INT(0, belay("prune", "--scope", g_scope, "--keep-last", "1", "--json", NULL));
    ASSERT_EQ_INT(n, json_num(g_out, "objects"));
    ASSERT_EQ_INT(bytes, json_num(g_out, "objects_bytes"));
    ASSERT_EQ_INT(before - n, count_objects());
}

/* PR-8': a prune killed after each step of its removals leaves state every
 * command reads, with no object a remaining checkpoint reaches gone; run
 * again, it finishes, and no unreachable object or copy remains. Legacy
 * checkpoints 1-3 (2 a delta kept, whose base goes: a rewrite), chunked 4-7. */
static const char *g_prune_kill;
static int g_prune_calls;
static void kill_prune(const char *step) {
    if (strcmp(step, g_prune_kill) == 0) _exit(9);
    if (strcmp(step, "object") == 0) g_prune_calls++;
}
static void sweep_history(void) {
    fresh();
    big_dir();
    state_legacy_write = true;
    for (int i = 1; i <= 3; i++) {
        sh("echo %d > '%s/src/x.txt'", i, g_scope);
        ASSERT_EQ_INT(0, i == 1 ? belay("check", "--scope", g_scope, NULL) : belay("mark", "--scope", g_scope, NULL));
    }
    state_legacy_write = false;
    for (int i = 4; i <= 7; i++) {
        sh("echo v%d > '%s/big/f%d' && echo %d > '%s/src/x.txt'", i, g_scope, i * 100, i, g_scope);
        ASSERT_EQ_INT(0, belay("mark", "--scope", g_scope, NULL));
    }
}
TEST(prune_killed_at_each_step_leaves_valid_state_and_finishes) {
    static const char *const STEPS[] = { "rewrites", "checkpoints", "fsync", "store", "object", "objects", "watch" };
    for (size_t i = 0; i < sizeof STEPS / sizeof *STEPS; i++) {
        sweep_history();
        size_t n[8] = { 0 };
        char *before[8] = { 0 };
        static const int STAY[] = { 2, 6, 7 };
        for (int k = 0; k < 3; k++) before[STAY[k]] = manifest_of(STAY[k], &n[STAY[k]]);
        ASSERT_TRUE(holds("[ -f \"$d/checkpoints/2/manifest.delta\" ]"));
        fflush(NULL);
        const pid_t pid = fork();
        if (pid == 0) {
            g_prune_kill = STEPS[i];
            prune_step = kill_prune;
            belay("prune", "--scope", g_scope, "--keep-last", "2", "--keep-id", "2", NULL);
            _exit(0);
        }
        int status = 0;
        waitpid(pid, &status, 0);
        if (!WIFEXITED(status) || WEXITSTATUS(status) != 9) BELAY_FAIL("the prune was not killed at %s", STEPS[i]);
        ASSERT_EQ_INT(0, belay("log", "--scope", g_scope, NULL));
        if (!check_reach(false)) BELAY_FAIL("after a kill at %s, a reachable object or copy is gone", STEPS[i]);
        if (belay("prune", "--scope", g_scope, "--keep-last", "2", "--keep-id", "2", NULL) != 0)
            BELAY_FAIL("after a kill at %s, prune again: %s", STEPS[i], g_err);
        if (!check_reach(true)) BELAY_FAIL("after a kill at %s and a second prune, what remains is not what is reached", STEPS[i]);
        for (int id = 1; id <= 7; id++) {
            const bool stays = id == 2 || id == 6 || id == 7;
            if (holds("[ -e \"$d/checkpoints/%d\" ]", id) != stays) BELAY_FAIL("after a kill at %s: checkpoint %d", STEPS[i], id);
        }
        for (int k = 0; k < 3; k++) {
            size_t m;
            char *got = manifest_of(STAY[k], &m);
            if (got == NULL || before[STAY[k]] == NULL || m != n[STAY[k]] || memcmp(got, before[STAY[k]], m) != 0)
                BELAY_FAIL("after a kill at %s, checkpoint %d reads otherwise", STEPS[i], STAY[k]);
            free(got);
            free(before[STAY[k]]);
        }
    }
}

/* PR-8': the object sweep comes after the store sweep, which comes after
 * the checkpoints are gone and synced. */
static char g_order[256];
static void note_step(const char *step) {
    if (strcmp(step, "object") == 0) return;
    if (g_order[0]) strcat(g_order, " ");
    strcat(g_order, step);
}
TEST(prune_removes_in_its_order) {
    sweep_history();
    g_order[0] = '\0';
    prune_step = note_step;
    const int rc = belay("prune", "--scope", g_scope, "--keep-last", "2", "--keep-id", "2", NULL);
    prune_step = NULL;
    ASSERT_EQ_INT(0, rc);
    ASSERT_EQ_STR("rewrites checkpoints fsync store objects watch packs", g_order);
}

/* CH-11', CH-9: a reader of a staying checkpoint, paused mid-stream while a
 * real prune removes others and sweeps, reads it byte for byte; a reader of
 * one the prune removes says it was removed while it was read (exit 4). */
static const char *g_prune_args;
static void prune_now(void) {
    if (++g_calls != 2) return;
    char *argv[] = { "belay", "prune", "--scope", g_scope, "--keep-last", (char *)g_prune_args, NULL };
    char *o = NULL, *e = NULL;
    size_t on, en;
    FILE *out = open_memstream(&o, &on), *err = open_memstream(&e, &en);
    g_on_call = cli_main(6, argv, out, err) == 0 ? "ok" : "failed";
    fclose(out);
    fclose(err);
    free(o);
    free(e);
}
TEST(a_reader_racing_a_prune_reads_what_stays) {
    fresh();
    big_dir();
    ASSERT_EQ_INT(0, belay("check", "--scope", g_scope, NULL));
    for (int i = 2; i <= 3; i++) {
        sh("echo v%d > '%s/big/f%d' && echo v%d > '%s/tool'", i, g_scope, i * 500, i, g_scope);
        ASSERT_EQ_INT(0, belay("mark", "--scope", g_scope, NULL));
    }
    size_t want_n;
    char *want = manifest_of(3, &want_n);
    REQUIRE(want != NULL);
    const int before = count_objects();
    g_calls = 0;
    g_on_call = "not run";
    g_prune_args = "1";
    chunk_stream_hook = prune_now;
    const int rc = belay("manifest", "--scope", g_scope, "--id", "3", NULL);
    chunk_stream_hook = NULL;
    ASSERT_EQ_STR("ok", g_on_call);
    ASSERT_EQ_INT(0, rc);
    ASSERT_TRUE(count_objects() < before);
    ASSERT_TRUE(g_out_n == want_n && memcmp(g_out, want, want_n) == 0);
    free(want);
    /* Removed while read: 4 and 5 written, 4 read while a prune keeps 5 alone. */
    for (int i = 4; i <= 5; i++) {
        sh("echo w%d > '%s/big/f%d' && echo w%d > '%s/tool'", i, g_scope, i * 100, i, g_scope);
        ASSERT_EQ_INT(0, belay("mark", "--scope", g_scope, NULL));
    }
    g_calls = 0;
    g_on_call = "not run";
    chunk_stream_hook = prune_now;
    const int rc2 = belay("manifest", "--scope", g_scope, "--id", "4", NULL);
    chunk_stream_hook = NULL;
    ASSERT_EQ_STR("ok", g_on_call);
    ASSERT_EQ_INT(4, rc2);
    ASSERT_EQ_INT(0, (int)g_out_n);
    ASSERT_TRUE(strstr(g_err, "was removed while it was read") != NULL);
}

/* CH-9 for prune: an object a staying root reaches that does not hash to
 * its name (another object's bytes in its place: its crc is good) stops the
 * prune before anything goes, exit 4, naming the object and the checkpoint. */
TEST(prune_stops_on_a_bad_object_that_stays_and_removes_nothing) {
    fresh();
    big_dir();
    ASSERT_EQ_INT(0, belay("check", "--scope", g_scope, NULL));
    for (int i = 2; i <= 3; i++) {
        sh("echo v%d > '%s/big/f%d'", i, g_scope, i * 400);
        ASSERT_EQ_INT(0, belay("mark", "--scope", g_scope, NULL));
    }
    /* The newest root's object replaced by another's file. */
    char obj[65];
    snprintf(obj, sizeof obj, "%s", out_of("sed -n 1p \"$d/checkpoints/3/manifest.root\" | sed 's/.*\"object\":\"\\([0-9a-f]*\\)\".*/\\1/'"));
    ASSERT_TRUE(strlen(obj) == 64);
    ASSERT_TRUE(holds("f=\"$d/objects/%.2s/%s\" && o=$(find \"$d/objects\" -type f ! -path \"$f\" | head -1) && chmod u+w \"$f\" && cp \"$o\" \"$f\"",
                      obj, obj + 2));
    ASSERT_TRUE(holds("find \"$d\" | sort > '%s/lb'", g_dir));
    ASSERT_EQ_INT(4, belay("prune", "--scope", g_scope, "--keep-last", "1", NULL));
    ASSERT_EQ_STR("", g_out);
    ASSERT_TRUE(strstr(g_err, obj + 2) != NULL && strstr(g_err, "checkpoint 3") != NULL);
    ASSERT_TRUE(holds("find \"$d\" | sort > '%s/la' && cmp -s '%s/lb' '%s/la'", g_dir, g_dir, g_dir));
}

/* WR-15': --watch-only sweeps what no remaining root or manifest reaches. */
TEST(prune_watch_only_sweeps_objects_too) {
    fresh();
    big_dir();
    ASSERT_EQ_INT(0, belay("watch", "step", "--scope", g_scope, "--session", "s1", "--first-ok", NULL));
    for (int i = 2; i <= 4; i++) {
        sh("echo v%d > '%s/big/f%d' && echo v%d > '%s/src/x.txt'", i, g_scope, i * 300, i, g_scope);
        ASSERT_EQ_INT(0, belay("watch", "step", "--scope", g_scope, "--session", "s1", NULL));
    }
    const int before = count_objects();
    ASSERT_EQ_INT(0, belay("prune", "--scope", g_scope, "--watch-only", "--keep-last", "1", "--json", NULL));
    ASSERT_TRUE(json_num(g_out, "removed") > 0);
    ASSERT_TRUE(json_num(g_out, "objects") > 0);
    ASSERT_TRUE(count_objects() < before);
    ASSERT_TRUE(check_reach(true));
}

/* PR-6''': a checkpoint that goes by the unlocked pass's plan and stays by
 * the locked pass's is marked by the locked pass: nothing it reaches is
 * swept. Three ways it happens: another prune between the passes keeps it
 * (--keep-id), or removes newer ones so --keep-last reaches back to it
 * (--watch-only), or the clock steps back between the passes (--keep-days).
 * Every checkpoint gets a file of its own, so its copy and its root's object
 * are reached by it alone. */
static void own_files(int n, bool watch_from_4) {
    fresh();
    for (int i = 1; i <= n; i++) {
        sh("echo v%d > '%s/src/x.txt' && echo 'only in %d' > '%s/only%d'", i, g_scope, i, g_scope, i);
        int rc;
        if (watch_from_4 && i >= 4)
            rc = belay("watch", "step", "--scope", g_scope, "--session", "s1", i == 4 ? "--first-ok" : NULL, NULL);
        else rc = i == 1 ? belay("check", "--scope", g_scope, NULL) : belay("mark", "--scope", g_scope, NULL);
        if (rc != 0) BELAY_FAIL("capture %d: %s", i, g_err);
        sh("rm '%s/only%d'", g_scope, i);
    }
}
static const char *g_between[8];
static const char *g_between_rc;
static void another_prune(void) {
    prune_between_passes = NULL;                    /* its own passes run straight through */
    char *argv[16] = { "belay", "prune", "--scope", g_scope };
    int argc = 4;
    for (int i = 0; g_between[i] != NULL; i++) argv[argc++] = (char *)g_between[i];
    char *o = NULL, *e = NULL;
    size_t on, en;
    FILE *out = open_memstream(&o, &on), *err = open_memstream(&e, &en);
    g_between_rc = cli_main(argc, argv, out, err) == 0 ? "ok" : "failed";
    fclose(out);
    fclose(err);
    free(o);
    free(e);
}
static int g_clock_calls;
static int64_t g_clock_at;
static int64_t clock_steps_back(void) {
    /* the unlocked pass three days ahead, the locked one at the real time */
    return g_clock_calls++ == 0 ? g_clock_at + 3 * 86400000000000LL : g_clock_at;
}
static bool reads_and_diffs(const int *ids, int n) {
    for (int k = 0; k < n; k++) {
        size_t len;
        char *m = manifest_of(ids[k], &len);
        if (m == NULL) {
            printf("      checkpoint %d does not read: %s\n", ids[k], g_err);
            return false;
        }
        free(m);
    }
    char a[16], b[16];
    snprintf(a, sizeof a, "%d", ids[0]);
    snprintf(b, sizeof b, "%d", ids[n - 1]);
    if (belay("diff", "--scope", g_scope, "--since", a, "--to", b, NULL) != 0) {
        printf("      diff --since %s --to %s: %s\n", a, b, g_err);
        return false;
    }
    return check_reach(true);
}
TEST(prune_marks_what_its_first_pass_let_go_and_its_second_keeps) {
    /* 1: another prune keeps 2 between the passes */
    own_files(5, false);
    static const char *const keep2[] = { "--keep-last", "1", "--keep-id", "2", NULL };
    memcpy(g_between, keep2, sizeof keep2);
    g_between_rc = "not run";
    prune_between_passes = another_prune;
    int rc = belay("prune", "--scope", g_scope, "--keep-last", "1", NULL);
    prune_between_passes = NULL;
    ASSERT_EQ_STR("ok", g_between_rc);
    ASSERT_EQ_INT(0, rc);
    ASSERT_TRUE(strstr(g_out, "kept 1: 2") != NULL);
    static const int stay1[] = { 2, 5 };
    ASSERT_TRUE(reads_and_diffs(stay1, 2));
    /* 2: another prune removes the watch's 4 and 5, so --keep-last 3 reaches 2 and 3 */
    own_files(6, true);
    static const char *const watch[] = { "--keep-last", "1", "--watch-only", NULL };
    memcpy(g_between, watch, sizeof watch);
    g_between_rc = "not run";
    prune_between_passes = another_prune;
    rc = belay("prune", "--scope", g_scope, "--keep-last", "3", NULL);
    prune_between_passes = NULL;
    ASSERT_EQ_STR("ok", g_between_rc);
    ASSERT_EQ_INT(0, rc);
    ASSERT_TRUE(!holds("[ -e \"$d/checkpoints/4\" ] || [ -e \"$d/checkpoints/5\" ]"));
    static const int stay2[] = { 2, 3, 6 };
    ASSERT_TRUE(reads_and_diffs(stay2, 3));
    /* 3: the clock steps back three days between the passes of --keep-days 1 */
    own_files(5, false);
    struct timespec t;
    clock_gettime(CLOCK_REALTIME, &t);
    g_clock_at = (int64_t)t.tv_sec * 1000000000LL + t.tv_nsec;
    g_clock_calls = 0;
    prune_clock = clock_steps_back;
    rc = belay("prune", "--scope", g_scope, "--keep-days", "1", NULL);
    prune_clock = NULL;
    ASSERT_EQ_INT(0, rc);
    ASSERT_EQ_INT(2, g_clock_calls);
    static const int stay3[] = { 1, 2, 3, 4, 5 };
    ASSERT_TRUE(reads_and_diffs(stay3, 5));
}

/* PR-7'': a dry run writes nothing under the state directory, tmp/ included
 * (its listings are unnamed files under $TMPDIR, else /tmp), and on a state
 * that cannot be written it runs as on one that can: exit 0, the same words. */
TEST(prune_dry_run_writes_nothing_and_reads_a_read_only_state) {
    fresh();
    big_dir();
    ASSERT_EQ_INT(0, belay("check", "--scope", g_scope, NULL));
    for (int i = 2; i <= 4; i++) {
        sh("echo v%d > '%s/big/f%d' && echo v%d > '%s/src/x.txt'", i, g_scope, i * 400, i, g_scope);
        ASSERT_EQ_INT(0, belay("mark", "--scope", g_scope, NULL));
    }
    char tmpdir[600];
    snprintf(tmpdir, sizeof tmpdir, "%s/tmpdir", g_dir);
    sh("rm -rf '%s' && mkdir -p '%s'", tmpdir, tmpdir);
    const char *was = getenv("TMPDIR");
    char saved[PATH_MAX] = "";
    if (was != NULL) snprintf(saved, sizeof saved, "%s", was);
    setenv("TMPDIR", tmpdir, 1);
    char lb[700], la[700];
    snprintf(lb, sizeof lb, "%s/lb", g_dir);
    snprintf(la, sizeof la, "%s/la", g_dir);
    ASSERT_TRUE(holds("rm -rf \"$d/tmp\""));
    ASSERT_TRUE(list_state(lb));
    char text[2048], json[2048];
    ASSERT_EQ_INT(0, belay("prune", "--scope", g_scope, "--keep-last", "1", "--dry-run", NULL));
    snprintf(text, sizeof text, "%s", g_out);
    ASSERT_TRUE(strstr(text, "would remove 3 of 4 checkpoints") != NULL);
    ASSERT_EQ_INT(0, belay("prune", "--scope", g_scope, "--keep-last", "1", "--dry-run", "--json", NULL));
    snprintf(json, sizeof json, "%s", g_out);
    ASSERT_TRUE(json_num(json, "objects") > 0);
    ASSERT_TRUE(list_state(la));
    ASSERT_TRUE(holds("cmp -s '%s' '%s'", lb, la));
    ASSERT_TRUE(holds("[ ! -e \"$d/tmp\" ] && [ -z \"$(ls -A '%s')\" ]", tmpdir));
    if (geteuid() != 0) {
        ASSERT_TRUE(holds("chmod -R a-w \"$d\""));
        int rc = belay("prune", "--scope", g_scope, "--keep-last", "1", "--dry-run", NULL);
        if (rc != 0) printf("      on a read-only state: %s", g_err);
        ASSERT_EQ_INT(0, rc);
        ASSERT_EQ_STR(text, g_out);
        unsetenv("TMPDIR");                         /* /tmp */
        rc = belay("prune", "--scope", g_scope, "--keep-last", "1", "--dry-run", "--json", NULL);
        ASSERT_EQ_INT(0, rc);
        ASSERT_EQ_STR(json, g_out);
        ASSERT_TRUE(holds("chmod -R u+w \"$d\""));
    }
    if (saved[0]) setenv("TMPDIR", saved, 1);
    else unsetenv("TMPDIR");
}

/* DC-2: docs/cli.md's state listing names every file a fresh capture, a
 * mark and a watch step write, and marks the legacy ones. */
TEST(docs_state_listing_names_what_a_capture_writes) {
    FILE *f = fopen("docs/cli.md", "r");
    REQUIRE(f != NULL);
    char line[1024];
    bool in = false, done = false;
    char pats[64][128];
    int np = 0;
    bool legacy_nd = false, legacy_delta = false;
    while (!done && fgets(line, sizeof line, f) != NULL) {
        if (!in) {
            in = strncmp(line, "<state>/scopes/", 15) == 0;
            continue;
        }
        if (strncmp(line, "```", 3) == 0) { done = true; break; }
        char name[128];
        if (line[0] != ' ' || line[4] == ' ' || sscanf(line, " %127s", name) != 1) continue;
        if (strstr(name, "manifest.ndjson") && strstr(line, "legacy")) legacy_nd = true;
        if (strstr(name, "manifest.delta") && strstr(line, "legacy")) legacy_delta = true;
        if (np < 64) snprintf(pats[np++], sizeof pats[0], "%s", name);
    }
    fclose(f);
    REQUIRE(np > 5);
    ASSERT_TRUE(legacy_nd && legacy_delta);
    fresh();
    ASSERT_EQ_INT(0, belay("check", "--scope", g_scope, NULL));
    sh("echo z > '%s/src/x.txt'", g_scope);
    ASSERT_EQ_INT(0, belay("mark", "--scope", g_scope, NULL));
    ASSERT_EQ_INT(0, belay("watch", "step", "--scope", g_scope, "--session", "s1", "--first-ok", NULL));
    ASSERT_EQ_INT(0, belay("diff", "--scope", g_scope, "--since", "1", NULL) <= 1 ? 0 : 1);
    char files[600];
    snprintf(files, sizeof files, "%s/files.txt", g_dir);
    ASSERT_TRUE(holds("cd \"$d\" && find . -mindepth 1 ! -type d | sed 's|^\\./||' > '%s'", files));
    FILE *l = fopen(files, "r");
    REQUIRE(l != NULL);
    int n = 0;
    while (fgets(line, sizeof line, l) != NULL) {
        line[strcspn(line, "\n")] = '\0';
        n++;
        bool named = false;
        for (int i = 0; i < np && !named; i++) {
            /* A pattern: `<x>` stands for one name or more (no slash), a trailing / for anything below. */
            const char *p = pats[i], *s = line;
            for (;;) {
                if (*p == '\0') { named = *s == '\0'; break; }
                if (*p == '/' && p[1] == '\0') { named = *s == '/'; break; }
                if (*p == '<') {
                    const char *e = strchr(p, '>');
                    if (e == NULL) break;
                    p = e + 1;
                    const char *stop = s;
                    while (*stop && *stop != '/' && *stop != *p) stop++;
                    if (stop == s) break;
                    s = stop;
                    continue;
                }
                if (*p != *s) break;
                p++, s++;
            }
        }
        if (!named) BELAY_FAIL("docs/cli.md's state listing does not name %s", line);
    }
    fclose(l);
    ASSERT_TRUE(n > 5);
}

/* ---- C2: taken by name (CH-17), encoded again (CH-7), read once (CH-18) ------- */

static uint64_t g_rng = 0x9e3779b97f4a7c15ULL;
static uint32_t rnd(uint32_t n) {
    g_rng ^= g_rng << 13;
    g_rng ^= g_rng >> 7;
    g_rng ^= g_rng << 17;
    return n == 0 ? 0 : (uint32_t)((g_rng >> 11) % n);
}

/* The scope's paths below its root, files and directories apart (a walk). */
struct plist { char (*p)[512]; size_t n, cap; };
static void plist_add(struct plist *l, const char *s) {
    if (l->n == l->cap) {
        l->cap = l->cap ? 2 * l->cap : 256;
        l->p = realloc(l->p, l->cap * sizeof *l->p);
    }
    snprintf(l->p[l->n++], sizeof *l->p, "%s", s);
}
static void walk_scope(const char *rel, struct plist *files, struct plist *dirs) {
    char abs[1024];
    snprintf(abs, sizeof abs, "%s%s%s", g_scope, rel[0] ? "/" : "", rel);
    DIR *d = opendir(abs);
    if (d == NULL) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        char r[512], a[1024];
        snprintf(r, sizeof r, "%s%s%s", rel, rel[0] ? "/" : "", de->d_name);
        snprintf(a, sizeof a, "%s/%s", g_scope, r);
        struct stat s;
        if (lstat(a, &s) != 0) continue;
        if (S_ISDIR(s.st_mode)) {
            plist_add(dirs, r);
            walk_scope(r, files, dirs);
        } else {
            plist_add(files, r);
        }
    }
    closedir(d);
}

static void put_file(const char *rel, size_t bytes) {
    char a[1024];
    snprintf(a, sizeof a, "%s/%s", g_scope, rel);
    FILE *f = fopen(a, "w");
    if (f == NULL) return;
    for (size_t i = 0; i < bytes; i++) fputc('a' + (int)rnd(26), f);
    fclose(f);
}

/* A generated tree: directories up to 4 deep, some small enough to be inlined
 * (IN-1), some over 64 entries (an object of their own). */
static void gen_dir(const char *rel, int depth) {
    const uint32_t files = rnd(10) < 3 ? 65 + rnd(60) : rnd(20);
    for (uint32_t i = 0; i < files; i++) {
        char r[512];
        snprintf(r, sizeof r, "%s%sf%u.%s", rel, rel[0] ? "/" : "", i, rnd(2) ? "c" : "txt");
        put_file(r, 1 + rnd(300));
    }
    const uint32_t dirs = depth < 4 ? rnd(depth == 0 ? 6 : 4) : 0;
    for (uint32_t i = 0; i < dirs; i++) {
        char r[512], a[1024];
        snprintf(r, sizeof r, "%s%sd%u", rel, rel[0] ? "/" : "", i);
        snprintf(a, sizeof a, "%s/%s", g_scope, r);
        mkdir(a, 0755);
        gen_dir(r, depth + 1);
    }
}

static const char *const EDITS[] = { "append", "rename a file", "move a file", "file to directory", "directory to file",
                                     "empty a directory", "chmod a directory", "add a file", "remove a file",
                                     "rename a directory", "copy a directory", "nothing", "file to link" };
enum { N_EDITS = sizeof EDITS / sizeof *EDITS };

/* One edit of the scope: which one, into *what. */
static void edit_scope(int k, const char **what) {
    struct plist files = { 0 }, dirs = { 0 };
    walk_scope("", &files, &dirs);
    *what = EDITS[k];
    const char *f = files.n ? files.p[rnd((uint32_t)files.n)] : NULL;
    const char *dr = dirs.n ? dirs.p[rnd((uint32_t)dirs.n)] : NULL;
    const char *d2 = dirs.n ? dirs.p[rnd((uint32_t)dirs.n)] : NULL;
    char a[1200], b[1200];
    switch (k) {
    case 0: if (f) sh("echo appended >> '%s/%s'", g_scope, f); break;
    case 1: if (f) sh("mv '%s/%s' '%s/%s.r%u'", g_scope, f, g_scope, f, rnd(1000)); break;
    case 2: if (f && d2) sh("mv '%s/%s' '%s/%s/moved%u'", g_scope, f, g_scope, d2, rnd(1000)); break;
    case 3: if (f) sh("rm -f '%s/%s' && mkdir '%s/%s' && echo in > '%s/%s/inner'", g_scope, f, g_scope, f, g_scope, f); break;
    case 4: if (dr) sh("rm -rf '%s/%s' && echo was-a-dir > '%s/%s'", g_scope, dr, g_scope, dr); break;
    case 5: if (dr) sh("find '%s/%s' -mindepth 1 -delete", g_scope, dr); break;
    case 6:
        if (dr) {
            snprintf(a, sizeof a, "%s/%s", g_scope, dr);
            struct stat s;
            if (stat(a, &s) == 0) chmod(a, (s.st_mode & 07777) == 0755 ? 0700 : 0755);
        }
        break;
    case 7:
        if (dr) {
            snprintf(b, sizeof b, "%s/new%u", dr, rnd(100000));
            put_file(b, 1 + rnd(100));
        }
        break;
    case 8: if (f) sh("rm -f '%s/%s'", g_scope, f); break;
    case 9: if (dr) sh("mv '%s/%s' '%s/%s.moved%u'", g_scope, dr, g_scope, dr, rnd(1000)); break;
    case 10: if (dr) sh("cp -a '%s/%s' '%s/%s.copy%u'", g_scope, dr, g_scope, dr, rnd(1000)); break;
    case 11: break;
    case 12: if (f) sh("rm -f '%s/%s' && ln -s elsewhere '%s/%s'", g_scope, f, g_scope, f); break;
    default: break;
    }
    free(files.p);
    free(dirs.p);
}

static int newest_id(void) { return atoi(out_of("ls \"$d/checkpoints\" | sort -n | tail -1")); }

static char *root_path(int id) {
    static char p[2][800];
    static int k;
    k ^= 1;
    snprintf(p[k], sizeof p[k], "%s/checkpoints/%d/manifest.root", out_of("echo \"$d\""), id);
    return p[k];
}

static char *slurp(const char *path, size_t *n) {
    FILE *f = fopen(path, "rb");
    if (f == NULL) return NULL;
    char *buf = NULL;
    size_t cap = 0, len = 0, k;
    char tmp[65536];
    while ((k = fread(tmp, 1, sizeof tmp, f)) > 0) {
        if (len + k + 1 > cap) buf = realloc(buf, cap = 2 * (len + k + 1));
        memcpy(buf + len, tmp, k);
        len += k;
    }
    fclose(f);
    if (buf == NULL) buf = calloc(1, 1);
    buf[len] = '\0';
    *n = len;
    return buf;
}

/* Checkpoint id's lines coded by a store that takes nothing by name: its root
 * record's bytes must be the checkpoint's own (CH-17). */
static bool codes_as_its_root(int id) {
    size_t n, rn;
    char *m = manifest_of(id, &n);
    char *rec = slurp(root_path(id), &rn);
    if (m == NULL || rec == NULL) return false;
    char xs[600];
    snprintf(xs, sizeof xs, "%s/xstore", g_dir);
    sh("rm -rf '%s' && mkdir -p '%s'", xs, xs);
    const int fd = open(xs, O_RDONLY | O_DIRECTORY);
    struct chunk_store *s = NULL;
    struct chunk_root r;
    bool ok = false;
    FILE *in = fmemopen(m, n, "r");
    if (fd != -1 && in != NULL && chunk_store_open(fd, xs, true, &s) == 0 && chunk_encode_file(s, in, &r) == 0) {
        ok = r.rec_len == rn && memcmp(r.rec, rec, rn) == 0;
        chunk_root_free(&r);
    }
    if (in != NULL) fclose(in);
    chunk_store_close(s);
    if (fd != -1) close(fd);
    free(m);
    free(rec);
    return ok;
}

/* CH-18: two streams read in turns, a random number of bytes at a time, each
 * must give `belay manifest`'s bytes. */
static bool streams_give_their_bytes(int a, int b) {
    size_t na, nb;
    char *ma = manifest_of(a, &na), *mb = manifest_of(b, &nb);
    FILE *fa = NULL, *fb = NULL;
    bool ok = ma != NULL && mb != NULL && belay_manifest_root_open(root_path(a), &fa) == 0 &&
              belay_manifest_root_open(root_path(b), &fb) == 0;
    char *ga = malloc(na + 1), *gb = malloc(nb + 1);
    size_t at_a = 0, at_b = 0;
    while (ok && (at_a < na || at_b < nb)) {
        const size_t ka = 1 + rnd(20000), kb = 1 + rnd(20000);
        if (at_a < na) at_a += fread(ga + at_a, 1, ka < na - at_a ? ka : na - at_a, fa);
        if (at_b < nb) at_b += fread(gb + at_b, 1, kb < nb - at_b ? kb : nb - at_b, fb);
        if (ferror(fa) || ferror(fb)) ok = false;
        if (feof(fa) && at_a < na) ok = false;
        if (feof(fb) && at_b < nb) ok = false;
    }
    ok = ok && fgetc(fa) == EOF && fgetc(fb) == EOF && memcmp(ga, ma, na) == 0 && memcmp(gb, mb, nb) == 0;
    if (fa != NULL) fclose(fa);
    if (fb != NULL) fclose(fb);
    free(ma);
    free(mb);
    free(ga);
    free(gb);
    return ok;
}

/* belay_diff of two checkpoints with and without CH-18's sharing: the same bytes, the same exit. */
static bool diffs_agree(int a, int b) {
    char o1[600], o2[600];
    snprintf(o1, sizeof o1, "%s/d-shared.ndjson", g_dir);
    snprintf(o2, sizeof o2, "%s/d-alone.ndjson", g_dir);
    char ra[800], rb[800];
    snprintf(ra, sizeof ra, "%s", root_path(a));
    snprintf(rb, sizeof rb, "%s", root_path(b));
    struct belay_diff_stats s1, s2;
    chunk_share_streams = true;
    const int r1 = belay_diff(ra, rb, o1, NULL, &s1);
    chunk_share_streams = false;
    const int r2 = belay_diff(ra, rb, o2, NULL, &s2);
    chunk_share_streams = true;
    size_t n1, n2;
    char *x1 = slurp(o1, &n1), *x2 = slurp(o2, &n2);
    const bool ok = r1 == r2 && r1 == 0 && x1 != NULL && x2 != NULL && n1 == n2 && memcmp(x1, x2, n1) == 0 &&
                    s1.records == s2.records && s1.events == s2.events && s1.unchanged == s2.unchanged &&
                    s1.added == s2.added && s1.removed == s2.removed && s1.modified == s2.modified &&
                    s1.type_changed == s2.type_changed && s1.metadata_only == s2.metadata_only &&
                    s1.unknown == s2.unknown && s1.dir_timestamps_only == s2.dir_timestamps_only &&
                    s1.provisional == s2.provisional && s1.runtime == s2.runtime;
    free(x1);
    free(x2);
    return ok;
}

/* CH-17, CH-7, CH-18 over generated trees and edits: every mark's root record
 * is what coding every line gives, none encodes twice, and some directory is
 * taken by name; diffs and two streams read together give the bytes they give
 * read alone, and some object is read once for two. */
TEST(taken_by_name_and_read_once_give_the_bytes_of_reading_everything) {
    size_t taken = 0, coded_less = 0, shared0 = chunk_shared;
    for (int tree = 0; tree < 3; tree++) {
        fresh();
        g_rng = 0x5eed0000ULL + (uint64_t)tree * 7919;
        gen_dir("", 0);
        sh("cp -a '%s/src' '%s/twin'", g_scope, g_scope);       /* a directory at two paths */
        ASSERT_EQ_INT(0, belay("mark", "--scope", g_scope, NULL));
        for (int round = 0; round < 26; round++) {
            const char *what;
            const int k = round < N_EDITS ? round : (int)rnd(N_EDITS);
            edit_scope(k, &what);
            if (rnd(3) == 0) edit_scope((int)rnd(N_EDITS), &what);
            const int rc = belay("mark", "--scope", g_scope, NULL);
            if (rc != 0) BELAY_FAIL("tree %d round %d (%s): mark exits %d: %s", tree, round, what, rc, g_err);
            const int id = newest_id();
            if (chunk_capture_last.again) BELAY_FAIL("tree %d round %d (%s): the capture encoded again", tree, round, what);
            if (!codes_as_its_root(id)) BELAY_FAIL("tree %d round %d (%s): the root is not what coding every line gives", tree, round, what);
            taken += chunk_capture_last.taken;
            size_t n;
            char *m = manifest_of(id, &n);
            size_t lines = 0;
            for (size_t i = 0; m != NULL && i < n; i++) lines += m[i] == '\n';
            free(m);
            if (chunk_capture_last.coded < lines / 2) coded_less++;
            if (!diffs_agree(id - 1, id)) BELAY_FAIL("tree %d round %d (%s): the diff with sharing differs", tree, round, what);
            const int other = 1 + (int)rnd((uint32_t)id);
            if (!diffs_agree(other, id)) BELAY_FAIL("tree %d round %d: diff %d %d with sharing differs", tree, round, other, id);
            if (!streams_give_their_bytes(id - 1, id) || !streams_give_their_bytes(other, id))
                BELAY_FAIL("tree %d round %d (%s): two streams read together give other bytes", tree, round, what);
        }
    }
    ASSERT_TRUE(taken > 0);
    ASSERT_TRUE(coded_less > 0);
    ASSERT_TRUE(chunk_shared > shared0);
}

/* CH-17: a tree of 1,000 directories, one file appended to: the capture codes
 * only the items of its ancestors' frames. */
TEST(one_appended_file_codes_only_its_ancestors) {
    fresh();
    sh("cd '%s' && for a in 0 1 2 3 4 5 6 7 8 9; do for b in 0 1 2 3 4 5 6 7 8 9; do for c in 0 1 2 3 4 5 6 7 8 9; do "
       "mkdir -p t$a/u$b/v$c && echo 1 > t$a/u$b/v$c/x && echo 2 > t$a/u$b/v$c/y && echo 3 > t$a/u$b/v$c/z; done; done; done",
       g_scope);
    ASSERT_EQ_INT(0, belay("mark", "--scope", g_scope, NULL));
    sh("echo more >> '%s/t4/u5/v6/y'", g_scope);
    ASSERT_EQ_INT(0, belay("mark", "--scope", g_scope, NULL));
    ASSERT_FALSE(chunk_capture_last.again);
    /* the items of the root's frame (the lines src, tool, t0..t9 and the root's own; the subtrees src/, t0/..t9/),
     * of t4's (u0..u9 and their subtrees), of t4/u5's (v0..v9 and theirs), of t4/u5/v6's (x, y, z) */
    const size_t ancestors = (13 + 11) + (10 + 10) + (10 + 10) + 3;
    if (chunk_capture_last.coded == 0 || chunk_capture_last.coded > ancestors)
        BELAY_FAIL("coded %zu items, the ancestors' frames hold %zu", chunk_capture_last.coded, ancestors);
    ASSERT_TRUE(chunk_capture_last.taken > 0);
    ASSERT_TRUE(codes_as_its_root(newest_id()));
}


/* The object checkpoint id's root frame names for its directory `name` (an S
 * item), as hex: true when there is one. */
static bool dir_object(int id, const char *name, char hex[65]) {
    char sd[700];
    snprintf(sd, sizeof sd, "%s", out_of("echo \"$d\""));
    char cp[800];
    snprintf(cp, sizeof cp, "%s/checkpoints/%d", sd, id);
    const int dfd = open(cp, O_RDONLY | O_DIRECTORY), sfd = open(sd, O_RDONLY | O_DIRECTORY);
    struct chunk_root r;
    struct chunk_store *s = NULL;
    struct chunk_obj o = { 0 };
    bool found = false;
    if (dfd != -1 && sfd != -1 && chunk_root_load(dfd, "manifest.root", cp, NULL, &r) == 0) {
        if (chunk_store_open(sfd, sd, false, &s) == 0 && chunk_store_get(s, r.object, &o) == 0 && o.kind == CHUNK_KIND_D) {
            struct chunk_items it;
            struct chunk_item item;
            static struct belay_entry e;
            if (chunk_items_begin(&it, o.payload, o.len) == 0)
                while (!found && chunk_items_next(&it, &item, &e) == 1)
                    if (item.tag == CHUNK_S && item.name_len == strlen(name) && memcmp(item.name, name, item.name_len) == 0) {
                        chunk_hex(item.body, hex);
                        found = true;
                    }
        }
        chunk_obj_free(&o);
        chunk_store_close(s);
        chunk_root_free(&r);
    }
    if (dfd != -1) close(dfd);
    if (sfd != -1) close(sfd);
    return found;
}

/* One byte of an object's deflate stream, every bit of it flipped. */
static bool flip_object(const char *hex) {
    return holds("f=\"$d/objects/%.2s/%s\" && chmod u+w \"$f\" && b=$(od -An -tu1 -j30 -N1 \"$f\" | tr -d ' ') && "
                 "printf \"\\\\$(printf '%%03o' $((b ^ 255)))\" | dd of=\"$f\" bs=1 seek=30 conv=notrunc 2>/dev/null",
                 hex, hex + 2);
}

/* CH-7, CH-8': an object an unchanged directory names, one byte flipped: the
 * next capture takes it by name, its read-back fails, it encodes again,
 * replaces the object saying so in one line, and every checkpoint reads back. */
TEST(an_unchanged_directory_naming_a_bad_object_encodes_again_and_heals) {
    fresh();
    sh("mkdir -p '%s/big' && for i in $(seq 1 120); do echo $i > '%s/big/f'$i; done", g_scope, g_scope);
    ASSERT_EQ_INT(0, belay("mark", "--scope", g_scope, NULL));
    char hex[65];
    REQUIRE(dir_object(1, "big", hex));
    ASSERT_TRUE(flip_object(hex));
    sh("echo edited > '%s/tool'", g_scope);
    ASSERT_EQ_INT(0, belay("mark", "--scope", g_scope, NULL));
    ASSERT_TRUE(chunk_capture_last.again);
    size_t lines = 0;
    for (const char *c = g_err; *c; c++) lines += *c == '\n';
    ASSERT_TRUE(strstr(g_err, "replaced") != NULL);
    ASSERT_EQ_INT(1, (int)lines);
    for (int id = 1; id <= 2; id++) {
        size_t n;
        char *m = manifest_of(id, &n);
        if (m == NULL) BELAY_FAIL("checkpoint %d after healing: %s", id, g_err);
        free(m);
    }
}

/* Objects one stream of checkpoint id reads, read alone to its end. */
static size_t gets_of_stream(int id) {
    FILE *f = NULL;
    const size_t g0 = chunk_store_gets;
    if (belay_manifest_root_open(root_path(id), &f) != 0) return 0;
    char buf[65536];
    while (fread(buf, 1, sizeof buf, f) > 0) {}
    fclose(f);
    return chunk_store_gets - g0;
}

/* CH-18: why a diff's streams did not share (chunk_share_diag): the counts, the traces. */
static void share_diag_say(const char *alone_trace) {
    const struct chunk_share_diag *d = &chunk_share_diag;
    char st[600] = "";
    size_t n = 0;
    for (int i = 0; i < d->nstreams && i < 4 && n < sizeof st; i++)
        n += (size_t)snprintf(st + n, sizeof st - n, " [%d %llu:%llu %c ask %d readers %d reads %zu max %zu seeks %zu]", i,
                              d->s[i].dev, d->s[i].ino, d->s[i].group ? d->s[i].group : '?', d->s[i].first_ask,
                              d->s[i].readers, d->s[i].reads, d->s[i].rmax, d->s[i].seeks);
    BELAY_FAIL("why: G%zu F%zu X%zu P%zu 1:%zu O%zu(late %zu+%zu) N%zu M%zu J%zu L%zu stopped %zu; join NULL %zu (%s); "
               "streams %d:%s",
               d->no_group, d->following, d->off, d->replaced, d->one_stream, d->other, d->late_first, d->late_taken,
               d->no_lead, d->no_mem, d->joined, d->led, d->stopped, d->join_null, d->join_null ? d->join_why : "-",
               d->nstreams, st);
    BELAY_FAIL("trace shared: %s | alone: %s", d->trace, alone_trace);
}

/* CH-18: a diff of two checkpoints that differ in one file reads the objects
 * they share once. */
TEST(a_diff_reads_each_shared_object_once) {
    fresh();
    sh("cd '%s' && for a in 1 2 3 4; do mkdir -p big$a && for i in $(seq 1 100); do echo $i > big$a/f$i; done; done", g_scope);
    ASSERT_EQ_INT(0, belay("mark", "--scope", g_scope, NULL));
    sh("echo edited >> '%s/big3/f7'", g_scope);
    ASSERT_EQ_INT(0, belay("mark", "--scope", g_scope, NULL));
    char mark_err[600];
    snprintf(mark_err, sizeof mark_err, "%s", g_err != NULL ? g_err : "");
    const bool replaced = chunk_share_replaced;
    /* what there is to share: big1, big2 and big4 are one object at each checkpoint */
    static const char *const SAME[] = { "big1", "big2", "big4" };
    for (size_t i = 0; i < 3; i++) {
        char h1[65], h2[65];
        REQUIRE(dir_object(1, SAME[i], h1) && dir_object(2, SAME[i], h2));
        if (strcmp(h1, h2) != 0) BELAY_FAIL("%s: object %.12s at checkpoint 1, %.12s at 2", SAME[i], h1, h2);
    }
    const size_t before = gets_of_stream(1), after = gets_of_stream(2);
    size_t g0;
    REQUIRE(before >= 5 && after >= 5);
    char ra[800], rb[800], o[600];
    snprintf(ra, sizeof ra, "%s", root_path(1));
    snprintf(rb, sizeof rb, "%s", root_path(2));
    snprintf(o, sizeof o, "%s/d.ndjson", g_dir);
    struct belay_diff_stats s;
    chunk_share_streams = false;
    memset(&chunk_share_diag, 0, sizeof chunk_share_diag);
    g0 = chunk_share_diag.gets0 = chunk_store_gets;
    ASSERT_EQ_INT(0, belay_diff(ra, rb, o, NULL, &s));
    const size_t alone = chunk_store_gets - g0;
    char alone_trace[sizeof chunk_share_diag.trace];
    snprintf(alone_trace, sizeof alone_trace, "%s", chunk_share_diag.trace);
    chunk_share_streams = true;
    memset(&chunk_share_diag, 0, sizeof chunk_share_diag);
    g0 = chunk_share_diag.gets0 = chunk_store_gets;
    const size_t j0 = chunk_shared;
    ASSERT_EQ_INT(0, belay_diff(ra, rb, o, NULL, &s));
    const size_t shared = chunk_store_gets - g0, joined = chunk_shared - j0;
    ASSERT_TRUE(alone >= before + after);
    /* big1, big2 and big4 are the same objects on both sides: each read once, not twice */
    if (shared + 3 > alone)
        BELAY_FAIL("a diff with sharing read %zu objects, without %zu (a stream alone: %zu and %zu; joined %zu; "
                   "replaced %d; the last mark said: %s)", shared, alone, before, after, joined, (int)replaced,
                   mark_err[0] ? mark_err : "nothing");
    if (shared + 3 > alone) share_diag_say(alone_trace);
}

/* CH-18: two streams of checkpoints 1 and 2 driven by `ops`, each op
 * <what><stream>: o open (a 1024-byte buffer, macOS's), r read four lines,
 * b stdio's give-back of what it buffered (fseek(f, 0, SEEK_CUR): on glibc and
 * macOS alike the stream is sought back to where its reader is), s a rewind to
 * 0; then both read to their end in turns, a line each. The objects read,
 * those read from the last rewind on into `last`, and each stream's bytes
 * since its last rewind (sha256) into `sha`. */
static size_t streams_in_order(const char *ops, size_t *last, char sha[2][65]) {
    FILE *f[2] = { NULL, NULL };
    struct belay_sha256 h[2];
    const size_t g0 = chunk_store_gets;
    size_t gl = g0;
    char *line = NULL;
    size_t cap = 0;
    for (const char *o = ops; o[0] != '\0' && o[1] != '\0'; o += 2) {
        const int i = o[1] - '0';
        if (o[0] == 'o') {
            if (belay_manifest_root_open(root_path(i + 1), &f[i]) != 0) break;
            setvbuf(f[i], NULL, _IOFBF, 1024);
        }
        if (f[i] == NULL) break;
        if (o[0] == 'o' || o[0] == 's') belay_sha256_init(&h[i]);
        if (o[0] == 'b') (void)fseek(f[i], 0, SEEK_CUR);
        if (o[0] == 's') {
            gl = chunk_store_gets;
            (void)fseek(f[i], 0, SEEK_SET);
        }
        for (int k = 0; o[0] == 'r' && k < 4; k++) {
            const ssize_t n = getline(&line, &cap, f[i]);
            if (n > 0) belay_sha256_update(&h[i], line, (size_t)n);
        }
    }
    for (bool more = f[0] != NULL && f[1] != NULL; more;) {
        more = false;
        for (int i = 0; i < 2; i++) {
            const ssize_t n = getline(&line, &cap, f[i]);
            if (n > 0) belay_sha256_update(&h[i], line, (size_t)n);
            more |= n > 0;
        }
    }
    for (int i = 0; i < 2; i++) {
        uint8_t d[32];
        sha[i][0] = '\0';
        if (f[i] == NULL) continue;
        belay_sha256_final(&h[i], d);
        belay_hex_encode(sha[i], d, sizeof d);
        fclose(f[i]);
    }
    free(line);
    *last = chunk_store_gets - gl;
    return chunk_store_gets - g0;
}

/* CH-18: the streams share whatever order their rewinds come in. macOS's
 * stdio rewinds a funopen stream in two seeks (its fseek gives back what it
 * buffered first, then goes to 0): each stream reads its root twice more,
 * and the passes it leaves meet the other's. Each order: every equal object
 * (big1, big2, big4) read once from the last rewind on, and each stream's
 * bytes its own read's. */
TEST(two_streams_share_whatever_order_they_rewind_in) {
    fresh();
    sh("cd '%s' && for a in 1 2 3 4; do mkdir -p big$a && for i in $(seq 1 100); do echo $i > big$a/f$i; done; done", g_scope);
    ASSERT_EQ_INT(0, belay("mark", "--scope", g_scope, NULL));
    sh("echo edited >> '%s/big3/f7'", g_scope);
    ASSERT_EQ_INT(0, belay("mark", "--scope", g_scope, NULL));
    static const char *const ORDERS[] = {
        "o0r0o1r1s0r0s1r1",             /* a diff's on glibc: find_root, a rewind each */
        "o0r0o1r1b0s0r0b1s1r1",         /* the same on macOS */
        "o0r0o1r1b1s1r1b0s0r0",         /* the other stream first */
        "o0r0o1r1b0s0r0b0s0r0b1s1r1",   /* one rewinds twice */
        "o0o1r1r0",                     /* both open before either reads */
    };
    for (size_t k = 0; k < sizeof ORDERS / sizeof *ORDERS; k++) {
        char alone_sha[2][65], shared_sha[2][65];
        size_t alone_last, shared_last;
        chunk_share_streams = false;
        memset(&chunk_share_diag, 0, sizeof chunk_share_diag);
        const size_t alone = streams_in_order(ORDERS[k], &alone_last, alone_sha);
        chunk_share_streams = true;
        memset(&chunk_share_diag, 0, sizeof chunk_share_diag);
        chunk_share_diag.gets0 = chunk_store_gets;
        const size_t shared = streams_in_order(ORDERS[k], &shared_last, shared_sha);
        for (int i = 0; i < 2; i++)
            if (alone_sha[i][0] == '\0' || strcmp(alone_sha[i], shared_sha[i]) != 0)
                BELAY_FAIL("%s: stream %d's bytes differ with sharing", ORDERS[k], i);
        if (k == 1)     /* the macOS order is what ran: two seeks back, three readers, each */
            for (int i = 0; i < 2; i++)
                if (chunk_share_diag.s[i].readers != 3 || chunk_share_diag.s[i].seeks != 2)
                    BELAY_FAIL("%s: stream %d: %d readers, %zu seeks", ORDERS[k], i, chunk_share_diag.s[i].readers,
                               chunk_share_diag.s[i].seeks);
        if (shared_last + 3 > alone_last)
            BELAY_FAIL("%s: %zu objects read with sharing, %zu without (from the last rewind on: %zu, %zu); trace: %s",
                       ORDERS[k], shared, alone, shared_last, alone_last, chunk_share_diag.trace);
    }
}

/* CH-18: a watch step's diff shares equal objects, unless its capture replaced
 * an object (CH-8'). The step runs in a worker: what it shared is told by a file. */
static void share_seen(void) { sh("touch '%s/shared_seen'", g_dir); }

TEST(a_watch_step_shares_unless_its_capture_replaced) {
    fresh();
    sh("cd '%s' && for a in 1 2 3; do mkdir -p big$a && for i in $(seq 1 100); do echo $i > big$a/f$i; done; done", g_scope);
    ASSERT_EQ_INT(0, belay("watch", "step", "--scope", g_scope, "--session", "s1", "--first-ok", NULL));
    chunk_share_hook = share_seen;
    char seen[600];
    snprintf(seen, sizeof seen, "%s/shared_seen", g_dir);
    unlink(seen);
    sh("echo edited >> '%s/big2/f3'", g_scope);
    ASSERT_TRUE(belay("watch", "step", "--scope", g_scope, "--session", "s1", NULL) <= 1);
    ASSERT_EQ_INT(0, access(seen, F_OK));
    unlink(seen);
    /* big1's object, one byte flipped: the capture replaces it */
    char hex[65];
    REQUIRE(dir_object(newest_id(), "big1", hex));
    ASSERT_TRUE(flip_object(hex));
    sh("echo edited >> '%s/big3/f4'", g_scope);
    ASSERT_TRUE(belay("watch", "step", "--scope", g_scope, "--session", "s1", NULL) <= 1);
    chunk_share_hook = NULL;
    ASSERT_TRUE(access(seen, F_OK) == -1);
    for (int id = 1; id <= newest_id(); id++) {         /* replaced: every checkpoint reads */
        size_t n;
        char *m = manifest_of(id, &n);
        if (m == NULL) BELAY_FAIL("checkpoint %d: %s", id, g_err);
        free(m);
    }
}

int main(void) {
    snprintf(g_dir, sizeof g_dir, "/tmp/belay_chunk_state_%d", (int)getpid());
    mkdir(g_dir, 0700);
    char real[PATH_MAX];
    if (realpath(g_dir, real) != NULL) snprintf(g_dir, sizeof g_dir, "%.200s", real);
    snprintf(g_scope, sizeof g_scope, "%s/proj", g_dir);
    snprintf(g_state, sizeof g_state, "%s/state", g_dir);
    setenv("BELAY_STATE_DIR", g_state, 1);
    snprintf(g_bundle, sizeof g_bundle, "%s/bundle.tar", g_dir);
    RUN(capture_writes_a_root_objects_and_meta);
    RUN(meta_and_root_edits_are_corrupt);
    RUN(failed_read_back_leaves_no_checkpoint);
    RUN(a_decoder_that_changes_a_line_fails_the_read_back);
    RUN(capture_killed_at_each_step_leaves_valid_state);
    RUN(quiet_capture_writes_no_object_and_heals_a_flipped_one);
    RUN(durability_fsyncs_up_to_16_objects_then_one_syncfs);
    RUN(durability_syncs_the_filesystem_once_for_objects_found_and_not_written);
    RUN(first_chunked_capture_marks_the_scope_file);
    RUN(mark_prefilters_against_a_chunked_checkpoint);
    RUN(no_command_touches_a_planted_manifest_ndjson);
    RUN(belay_manifest_prints_nothing_when_any_object_is_bad);
    RUN(a_reader_of_a_removed_checkpoint_says_so);
    RUN(legacy_checkpoints_read_as_before);
    RUN(a_watch_steps_cursor_is_streamed_not_rebuilt);
    RUN(checkpoint_json_gives_a_chunked_manifest_null);
    RUN(a_quiet_mark_links_the_overlay_and_one_edit_is_one_record_more);
    RUN(overlay_and_base_are_the_whole_index);
    RUN(overlays_past_the_whole_size_write_a_whole_index);
    RUN(prune_sweeps_what_no_remaining_root_reaches);
    RUN(prune_keeps_the_copies_verbatim_lines_name);
    RUN(prune_removes_old_credentials_copies_and_keeps_another_files);
    RUN(prune_removes_old_credentials_copies_from_undos_too);
    RUN(prune_keeps_every_copy_below_an_object_reached_at_another_path);
    RUN(prune_removes_an_unfinished_directory_once_a_capture_is_past_it);
    RUN(prune_dry_run_says_the_objects_a_run_removes);
    RUN(prune_killed_at_each_step_leaves_valid_state_and_finishes);
    RUN(prune_removes_in_its_order);
    RUN(a_reader_racing_a_prune_reads_what_stays);
    RUN(prune_stops_on_a_bad_object_that_stays_and_removes_nothing);
    RUN(prune_watch_only_sweeps_objects_too);
    RUN(prune_marks_what_its_first_pass_let_go_and_its_second_keeps);
    RUN(prune_dry_run_writes_nothing_and_reads_a_read_only_state);
    RUN(docs_state_listing_names_what_a_capture_writes);
    RUN(taken_by_name_and_read_once_give_the_bytes_of_reading_everything);
    RUN(one_appended_file_codes_only_its_ancestors);
    RUN(an_unchanged_directory_naming_a_bad_object_encodes_again_and_heals);
    RUN(a_diff_reads_each_shared_object_once);
    RUN(two_streams_share_whatever_order_they_rewind_in);
    RUN(a_watch_step_shares_unless_its_capture_replaced);
    sh("chmod -R u+rwx '%s' 2>/dev/null; rm -rf '%s'", g_dir, g_dir);
    return belay_test_report();
}
