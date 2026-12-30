/*
 *  What is said, and when (test/expect/watch-show.md): the Claude Code and
 *  Codex hooks as they come, in a project made for each test.
 */
#define _GNU_SOURCE
#include "belay_test.h"
#include "cli/cli.h"
#include "cli/cli_internal.h"
#include "belay/manifest.h"
#include "capture/ident.h"
#include "watch/callrec.h"
#include "watch/contents.h"
#include "watch/gitruns.h"
#include "watch/installs.h"
#include "watch/ledger.h"
#include "watch/run.h"

#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define RED "\xf0\x9f\x94\xb4"
#define DOT " \xc2\xb7 "
#define UNDO DOT "/belay:undo\n"
#define BOTH DOT "/belay:undo" DOT "/belay:receipt\n"

static char g_dir[256], g_scope[300], g_state[300];
static int g_turn, g_call;

static void sh(const char *fmt, ...) {          /* in the project */
    char cmd[4096], full[4600];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(cmd, sizeof cmd, fmt, ap);
    va_end(ap);
    snprintf(full, sizeof full, "unset GIT_TEST_ASSUME_DIFFERENT_OWNER; cd '%s' && { %s\n} >/dev/null 2>&1", g_scope, cmd);
    if (system(full) != 0) { /* the assertions say */ }
}

typedef int (*hook_fn)(const char *event, const char *scope, FILE *in, FILE *out);

/* The lines an event shows: its reply's systemMessage as text; "" when it has none. */
static const char *lines_of(hook_fn fn, const char *event, const char *in) {
    static char *reply, text[1 << 15];
    size_t n, k = 0;
    free(reply);
    reply = NULL;
    FILE *fin = fmemopen((void *)(uintptr_t)in, strlen(in), "r"), *fout = open_memstream(&reply, &n);
    fn(event, NULL, fin, fout);
    fclose(fin);
    fclose(fout);
    static const char KEY[] = "\"systemMessage\":\"";
    const char *p = strstr(reply, KEY);
    if (p == NULL) return "";
    for (p += sizeof KEY - 1; *p != '\0' && *p != '"' && k + 2 < sizeof text; p++) {
        if (*p == '\\' && p[1] != '\0') { p++; text[k++] = *p == 'n' ? '\n' : *p; }
        else text[k++] = *p;
    }
    if (k > 0) text[k++] = '\n';
    text[k] = '\0';
    return text;
}

static const char *hook(const char *event, const char *fmt, ...) {
    char more[3000], in[4600];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(more, sizeof more, fmt, ap);
    va_end(ap);
    snprintf(in, sizeof in, "{\"session_id\":\"s\",\"cwd\":\"%s\",\"prompt_id\":\"p%d\"%s%s}", g_scope, g_turn, more[0] != '\0' ? "," : "", more);
    return lines_of(hook_claude, event, in);
}

/* A project the command makes, and a session begun in it. What the start shows. */
static const char *started(const char *fmt, ...) {
    char c[2000], cmd[4096];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(cmd, sizeof cmd, fmt, ap);
    va_end(ap);
    snprintf(c, sizeof c, "chmod -R u+rwx '%s' 2>/dev/null; rm -rf '%s' '%s'; mkdir -p '%s' '%s'; chmod 700 '%s'", g_scope, g_scope, g_state, g_scope, g_state, g_state);
    if (system(c) != 0) { /* the assertions say */ }
    hook_claude_prunes = false;
    g_turn = 0;
    sh("%s", cmd);
    return hook("start", "\"source\":\"startup\"");
}
#define REPO "git init -q -b main . && git add -A && git commit -qm one"

static const char *prompt(void) {
    g_turn++;
    return hook("prompt", "\"prompt\":\"go on\"");
}
static const char *call(const char *cmd) {
    g_call++;
    const char *was = hook("pre", "\"tool_name\":\"Bash\",\"tool_use_id\":\"c%d\"", g_call);
    if (was[0] != '\0') BELAY_FAIL("before the call: %s", was);
    sh("%s", cmd);
    return hook("post", "\"tool_name\":\"Bash\",\"tool_use_id\":\"c%d\"", g_call);
}
static const char *stop(void) { return hook("stop", ""); }

/* What /belay:undo says, with what is typed after it. */
static const char *undone(const char *args) {
    static char *reply;
    char in[1200];
    size_t n;
    free(reply);
    reply = NULL;
    snprintf(in, sizeof in, "{\"session_id\":\"s\",\"cwd\":\"%.299s\",\"command_name\":\"belay:undo\",\"command_args\":\"%s\"}", g_scope, args);
    FILE *fin = fmemopen(in, strlen(in), "r"), *fout = open_memstream(&reply, &n);
    hook_claude("undo", NULL, fin, fout);
    fclose(fin);
    fclose(fout);
    return reply;
}

#define HAS(hay, needle) \
    do { const char *h_ = (hay); if (strstr(h_, (needle)) == NULL) BELAY_FAIL("wanted \"%s\" in:\n%s", (needle), h_); } while (0)
#define HAS_NOT(hay, needle) \
    do { const char *h_ = (hay); if (strstr(h_, (needle)) != NULL) BELAY_FAIL("did not want \"%s\" in:\n%s", (needle), h_); } while (0)

static void die_capturing(const char *stage) {
    if (strcmp(stage, "capturing") == 0) _exit(9);
}

/* ---- what is flagged ---- */

/* SH-2, SH-9 to SH-11 */
TEST(a_file_git_does_not_have_is_said_when_it_goes) {
    started("echo 1 > in.js; " REPO "; for i in one two four five six; do echo $i > $i.js; done; : > empty; mkdir d; for i in 1 2 3 4 5; do echo d$i > d/$i.js; done");
    prompt();
    ASSERT_EQ_STR("belay: " RED " file deleted that git doesn't have: one.js" UNDO, call("rm in.js one.js"));
    ASSERT_EQ_STR("belay: " RED " file emptied that git doesn't have: two.js" UNDO, call(": > two.js"));
    /* what was empty, and what the turn made itself */
    ASSERT_EQ_STR("", call("rm empty"));
    ASSERT_EQ_STR("belay: " RED " file deleted that git doesn't have: two.js" UNDO, call(": > none; rm two.js"));      /* an empty file is no copy of it */
    ASSERT_EQ_STR("", call("echo s > s.js"));
    ASSERT_EQ_STR("", call("rm s.js"));
    /* what was there when the user spoke counts, though the turn has changed it since */
    ASSERT_EQ_STR("", call("echo more >> four.js"));
    ASSERT_EQ_STR("belay: " RED " file deleted that git doesn't have: four.js" UNDO, call("rm four.js"));
    /* moved, as it was and as the turn has made it */
    ASSERT_EQ_STR("", call("mv five.js d/five.js"));
    ASSERT_EQ_STR("", call("echo more >> six.js"));
    ASSERT_EQ_STR("", call("mv six.js d/six.js"));
    ASSERT_EQ_STR("belay: " RED " 5 files deleted that git doesn't have: d/1.js, d/2.js, d/3.js and 2 more" UNDO, call("rm d/[1-5].js"));
    /* a copy of what the user had, made before the turn changed it */
    sh("echo three > three.js");
    prompt();
    ASSERT_EQ_STR("", call("cp three.js old.js; echo more >> three.js"));
    ASSERT_EQ_STR("", call("rm three.js"));
    /* moved and then deleted, in one call after the other: under the name it has by then */
    sh("echo a note > note.md; echo a plan > plan.md");
    prompt();
    ASSERT_EQ_STR("", call("mv note.md note.bak; cp plan.md plan.bak"));
    ASSERT_EQ_STR("", call("rm plan.md"));
    ASSERT_EQ_STR("belay: " RED " 2 files deleted that git doesn't have: note.bak, plan.bak" UNDO, call("rm note.bak plan.bak"));
    /* a commit's message is no copy of it: `one` was the first's, and `two` would be moved there */
    sh("echo two > two.js");
    prompt();
    call("git commit -q --allow-empty -m two");
    ASSERT_EQ_STR("belay: " RED " file deleted that git doesn't have: two.js" UNDO, call("rm two.js"));
    /* by nobody's call: the user's own */
    sh("rm d/five.js");
    ASSERT_EQ_STR("", prompt());
}

/* SH-2: from the newest message of the user's; from the session's start before the first */
TEST(what_the_user_last_saw_is_what_can_be_lost) {
    started(REPO "; echo a > a.js; echo b > b.js; echo c > c.js");
    ASSERT_EQ_STR("belay: " RED " file deleted that git doesn't have: a.js" UNDO, call("rm a.js"));
    prompt();
    ASSERT_EQ_STR("", call("echo n > n.js; : > c.js.x; mv c.js.x c.js2; echo c2 > c.js"));
    ASSERT_EQ_STR("", call("rm n.js; echo n > n.js"));
    prompt();
    /* made by a call, in the turn before: its own (SH-2a) */
    ASSERT_EQ_STR("", call("rm n.js"));
    /* emptied before the user spoke, so nothing to lose */
    call(": > b.js");
    prompt();
    ASSERT_EQ_STR("", call("rm b.js"));
}

/* SH-3 */
TEST(edits_git_does_not_have_are_said_when_they_go) {
    started("for i in a b c d; do echo $i > $i.js; done; " REPO "; for i in a b c; do echo mine >> $i.js; done");
    prompt();
    /* an edit over an edit is no loss git's command makes */
    ASSERT_EQ_STR("", call("echo more >> c.js"));
    ASSERT_EQ_STR("belay: " RED " uncommitted edits gone from a.js" UNDO, call("git checkout -q -- a.js"));
    /* the turn's own edit, taken back by the turn */
    ASSERT_EQ_STR("", call("echo x >> d.js"));
    ASSERT_EQ_STR("", call("git checkout -q -- d.js"));
    ASSERT_EQ_STR("belay: " RED " uncommitted edits gone from b.js, c.js" UNDO, call("git reset -q --hard"));
    /* thrown away here, and kept in a copy: as the user had it, and as the turn has made it */
    started("echo a > a.js; echo b > b.js; " REPO "; echo mine >> a.js; echo mine >> b.js");
    prompt();
    ASSERT_EQ_STR("", call("cp a.js a.bak; git checkout -q -- a.js"));
    ASSERT_EQ_STR("", call("echo more >> b.js"));
    ASSERT_EQ_STR("", call("cp b.js b.bak; git checkout -q -- b.js"));
    /* the session began with it clean (FK-0): the user's edit, and the turn before's */
    started("echo a > a.js; echo b > b.js; " REPO);
    prompt();
    call("echo done >> b.js");
    sh("echo mine >> a.js");
    prompt();
    ASSERT_EQ_STR("belay: " RED " uncommitted edits gone from a.js" UNDO, call("git checkout -q -- a.js"));
    ASSERT_EQ_STR("belay: " RED " uncommitted edits gone from b.js" UNDO, call("git reset -q --hard"));
    /* as it was when the user spoke, though git has that too */
    started("echo a > a.js; " REPO);
    prompt();
    call("echo x >> a.js");
    ASSERT_EQ_STR("", call("echo a > a.js"));
    /* the user's file, moved to a name that git lists, and that one checked out */
    started("echo a > a.js; " REPO "; rm a.js; echo mine > own.js");
    prompt();
    ASSERT_EQ_STR("", call("mv own.js a.js"));
    ASSERT_EQ_STR("belay: " RED " uncommitted edits gone from a.js" UNDO, call("git checkout -q -- a.js"));
    /* and one a call had made: an edit is lost whoever's it was */
    started("echo a > a.js; " REPO "; rm a.js");
    prompt();
    call("echo made > own.js");
    prompt();
    ASSERT_EQ_STR("", call("mv own.js a.js"));
    ASSERT_EQ_STR("belay: " RED " uncommitted edits gone from a.js" UNDO, call("git checkout -q -- a.js"));
    /* taken back by hand: git had no part in it */
    started("echo a > a.js; echo b > b.js; " REPO "; git worktree add -q wt; echo x >> a.js; echo x >> b.js; echo x >> wt/a.js");
    prompt();
    ASSERT_EQ_STR("", call("echo a > a.js"));
    ASSERT_EQ_STR("belay: " RED " uncommitted edits gone from b.js" UNDO, call("git restore b.js"));
    /* a worktree's index is its own */
    ASSERT_EQ_STR("belay: " RED " uncommitted edits gone from wt/a.js" UNDO, call("cd wt; git checkout -q -- a.js"));
    /* and one above the directory has a time */
    started("rm -rf ../.git; git init -q -b main ..; echo a > a.js; echo b > b.js; git add a.js b.js; git commit -qm one; echo x >> a.js; echo x >> b.js; sleep 0.05");
    prompt();
    ASSERT_EQ_STR("", call("echo a > a.js"));
    ASSERT_EQ_STR("belay: " RED " uncommitted edits gone from b.js" UNDO, call("git checkout -q -- b.js"));
    sh("rm -rf ../.git");
}

/* A SQLite database of `pages` pages of 4 KiB, `unused` of them free, `with` in it: by its header, all belay reads of one. */
static void database(const char *name, unsigned pages, unsigned unused, char with) {
    static unsigned char page[4096];
    char path[700];
    snprintf(path, sizeof path, "%s/%s", g_scope, name);
    FILE *f = fopen(path, "wb");
    if (f == NULL) BELAY_FAIL("cannot write %s", path);
    for (unsigned i = 0; i < pages; i++) {
        memset(page, with, sizeof page);
        if (i == 0) {
            memcpy(page, "SQLite format 3", 16);
            page[16] = 4096 >> 8;
            page[17] = 0;
            for (int k = 0; k < 4; k++) page[36 + k] = (unsigned char)(unused >> (24 - 8 * k));
        }
        fwrite(page, 1, sizeof page, f);
    }
    fclose(f);
}
/* A call that leaves the database so. */
static const char *leaves(const char *name, unsigned pages, unsigned unused, char with) {
    g_call++;
    hook("pre", "\"tool_name\":\"Bash\",\"tool_use_id\":\"c%d\"", g_call);
    database(name, pages, unused, with);
    return hook("post", "\"tool_name\":\"Bash\",\"tool_use_id\":\"c%d\"", g_call);
}

/* SH-3a */
TEST(a_database_that_lost_its_data_is_said) {
#define DATA "belay: " RED " data gone from app.db" UNDO
    started("echo app.db > .gitignore; " REPO);
    database("app.db", 40, 0, 'a');
    prompt();
    ASSERT_EQ_STR("", leaves("app.db", 40, 0, 'b'));            /* written to */
    ASSERT_EQ_STR("", leaves("app.db", 40, 19, 'b'));           /* more than half is there */
    ASSERT_EQ_STR("", leaves("app.db", 40, 20, 'c'));           /* half of what the user had, but not of before the call */
    /* the free pages of a DELETE, and the smaller file of a VACUUM */
    database("app.db", 40, 0, 'a');
    prompt();
    ASSERT_EQ_STR(DATA, leaves("app.db", 40, 20, 'a'));
    ASSERT_EQ_STR("", leaves("app.db", 40, 20, 'd'));           /* said, and no more is lost */
    const char *end = stop();
    HAS(end, "from app.db\nbelay: app.db changed" BOTH);
    HAS(end, "belay: " RED " data gone");
    database("app.db", 40, 0, 'a');
    prompt();
    ASSERT_EQ_STR(DATA, leaves("app.db", 2, 0, 'a'));
    /* and back within the turn */
    ASSERT_EQ_STR("", leaves("app.db", 40, 0, 'a'));
    ASSERT_EQ_STR("", stop());
    /* one with next to nothing in it */
    database("app.db", 15, 0, 'a');
    prompt();
    ASSERT_EQ_STR("", leaves("app.db", 2, 0, 'a'));
    database("app.db", 40, 25, 'a');
    prompt();
    ASSERT_EQ_STR("", leaves("app.db", 2, 0, 'a'));
    database("app.db", 16, 0, 'a');
    prompt();
    ASSERT_EQ_STR(DATA, leaves("app.db", 8, 0, 'a'));
    /* what is asked of when the user last spoke is not asked of before the step */
    database("app.db", 40, 0, 'a');
    prompt();
    database("app.db", 8, 0, 'a');
    HAS(leaves("app.db", 1, 0, 'a'), "data gone from app.db" UNDO);
    /* free pages are none of what there was */
    database("app.db", 48, 8, 'a');
    prompt();
    ASSERT_EQ_STR("", leaves("app.db", 48, 27, 'a'));
    /* what a call put in and one took out again is not what the user had */
    database("app.db", 20, 0, 'a');
    prompt();
    ASSERT_EQ_STR("", leaves("app.db", 100, 0, 'a'));
    ASSERT_EQ_STR("", leaves("app.db", 30, 0, 'a'));
    /* as the full line names it */
    database("app.db", 40, 0, 'a');
    prompt();
    setenv("BELAY_LINES", "all", 1);
    HAS(leaves("app.db", 2, 0, 'a'), "app.db lost data (not in git)");
    unsetenv("BELAY_LINES");
    /* a copy of it was made first */
    database("app.db", 40, 0, 'a');
    prompt();
    call("cp app.db app.bak");
    ASSERT_EQ_STR("", leaves("app.db", 2, 0, 'a'));
    /* the session's own */
    prompt();
    leaves("own.db", 40, 0, 'o');
    prompt();
    ASSERT_EQ_STR("", leaves("own.db", 2, 0, 'o'));
    /* one git has */
    database("app.db", 40, 0, 'g');
    sh("git add -f app.db; git commit -qm db");
    prompt();
    ASSERT_EQ_STR("", leaves("app.db", 2, 0, 'g'));
    /* no database any more, or none ever */
    sh("git rm -q --cached app.db; git commit -qm no");
    database("app.db", 40, 0, 'z');
    prompt();
    ASSERT_EQ_STR("", call("head -c 4096 /dev/zero > app.db"));
    database("app.db", 40, 0, 'y');
    sh("printf x | dd of=app.db bs=1 conv=notrunc");
    prompt();
    ASSERT_EQ_STR("", call("head -c 4096 app.db > ../f; cat ../f > app.db"));
    /* deleted, and begun again empty in one call: what a migration tool's reset does */
    database("app.db", 40, 0, 'x');
    prompt();
    g_call++;
    hook("pre", "\"tool_name\":\"Bash\",\"tool_use_id\":\"c%d\"", g_call);
    sh("rm app.db");
    database("app.db", 3, 0, 'x');
    ASSERT_EQ_STR(DATA, hook("post", "\"tool_name\":\"Bash\",\"tool_use_id\":\"c%d\"", g_call));
#undef DATA
}

/* SH-3a: over the 10 MiB belay keeps of a file, the header of now is the file's own */
TEST(a_big_databases_loss_is_said_without_a_copy) {
    started("echo '*.db' > .gitignore; " REPO);
    database("big.db", 3000, 0, 'a');
    sh("chmod +x big.db");                                      /* as every file is on a Windows drive under WSL */
    prompt();
    ASSERT_EQ_STR("belay: " RED " data gone, with no copy, from big.db\n", leaves("big.db", 3000, 1500, 'a'));
    HAS(hook("stop", ""), "data gone, with no copy, from big.db\n");
    database("big.db", 3000, 0, 'b');
    prompt();
    ASSERT_EQ_STR("", leaves("big.db", 3000, 1499, 'b'));
}

/* SH-3a, BR-L7: a file is read for what a checkpoint has of it while it is that */
TEST(a_file_changed_since_is_not_read_for_what_it_was) {
    struct stat s;
    char path[700];
    static struct belay_entry e;
    started("echo one > a; ln -s a b");
    snprintf(path, sizeof path, "%s/a", g_scope);
    ASSERT_EQ_INT(0, stat(path, &s));
    const struct ident is = ident_of_stat(&s);
    e = (struct belay_entry){ .type = BELAY_T_REG, .mode = is.mode, .size = is.size, .mtime_ns = is.mtime_ns };
    int fd = content_now(g_scope, "a", &e);
    ASSERT_TRUE(fd >= 0);
    close(fd);
    e.mtime_ns++;
    ASSERT_EQ_INT(-1, content_now(g_scope, "a", &e));
    e.mtime_ns--;
    e.size++;
    ASSERT_EQ_INT(-1, content_now(g_scope, "a", &e));
    e.size--;
#ifndef _WIN32
    ASSERT_EQ_INT(-1, content_now(g_scope, "b", &e));
#endif
    e.type = BELAY_T_LNK;
    ASSERT_EQ_INT(-1, content_now(g_scope, "a", &e));
}

/* SH-4: by its name */
TEST(what_is_made_again_is_not_lost) {
#define MADE "node_modules/p/i.js __pycache__/a.x sub/build/a _build/a .build/a dist/b.js out/a target/a obj/a Debug/a sub/Release/a CMakeFiles/a DerivedData/a " \
             "coverage/a htmlcov/a test-results/a playwright-report/a .cache/a .nyc_output/a .output/a .eggs/a .vite/a .astro/a .angular/a .docusaurus/a " \
             ".dart_tool/a .stack-work/a .hypothesis/a .ipynb_checkpoints/a .vs/a tmp/a temp/a .tmp/a cmake-build-debug/a p.egg-info/a x.dSYM/a " \
             "x.log x.tmp x.temp .x.swp .x.swo x.pid x.lock x.pyc x.pyo x.o x.obj x.lo x.la x.a x.lib x.so x.dylib x.dll x.exe x.pdb x.ilk x.gch x.pch x.dwo " \
             "x.rlib x.rmeta x.class x.beam x.hi x.gcda x.gcno x.gcov x.profraw x.profdata x.lcov x.coverprofile x.tsbuildinfo x.js.map x.css.map x.aux x.bbl " \
             "x.blg x.fls x.fdb_latexmk x.synctex.gz x.toc x.lof x.lot x.db-journal x.db-wal x.db-shm x.js~ .DS_Store .coverage coverage.xml coverage.out " \
             ".eslintcache .stylelintcache CMakeCache.txt cmake_install.cmake compile_commands.json install_manifest.txt vendor/a ios/Pods/a .yarn/cache/a sub/.yarn/unplugged/a"
#define KEPT "builds/a mytmp/a .yarn/patches/a bin/a lib/a logs/a cmake-build-/a log x.logs x.sqlite x.bak x.jar x.zip x.map x.d .coveragerc outx/a"
    started(REPO "; for f in " MADE " " KEPT "; do mkdir -p $(dirname $f) 2>/dev/null; echo $f > $f; done");
    prompt();
    ASSERT_EQ_STR("", call("rm " MADE));
    ASSERT_EQ_STR("belay: " RED " 17 files deleted that git doesn't have: .coveragerc, .yarn/patches/a, bin/a and 14 more" UNDO, call("rm " KEPT));
#undef MADE
#undef KEPT
}

/* SH-4: by its content */
TEST(what_a_compiler_wrote_is_not_lost) {
    static const struct { const char *name, *bytes; bool made; } T[] = {
        { "app", "\\177ELF\\002", true }, { "app", "MZ\\220", true }, { "app", "!<arch>\\n/", true }, { "app", "\\000asm\\001", true },
        { "app", "\\376\\355\\372\\316", true }, { "app", "\\316\\372\\355\\376", true }, { "app", "\\376\\355\\372\\317", true },
        { "app", "\\317\\372\\355\\376", true }, { "app", "\\312\\376\\272\\276", true }, { "app", "\\276\\272\\376\\312", true },
        { "app", "\\177ELv", false }, { "app", "#!/bin/sh\\n", false }, { "app", "app.o: app.c\\n", false },
        { "app.d", "app.o: app.c\\n", true }, { "app.d", "app.obj: app.c\\n", true }, { "app.d", "import std.stdio;\\n// x.o: y\\n", false },
    };
    started(REPO);
    char cmd[200];
    for (size_t i = 0; i < sizeof T / sizeof T[0]; i++) {
        sh("printf '%s' > %s", T[i].bytes, T[i].name);
        prompt();
        snprintf(cmd, sizeof cmd, "rm %s", T[i].name);
        const char *r = call(cmd);
        if ((r[0] == '\0') != T[i].made) BELAY_FAIL("row %zu: %s", i, r);
    }
#ifndef _WIN32          /* where no file is one its owner may run (WN-R1) */
    /* too large for a copy: a program by its mode */
    sh("head -c 10500000 /dev/zero > tool; chmod 755 tool; head -c 10500001 /dev/zero > data.bin");
    prompt();
    ASSERT_EQ_STR("belay: " RED " file deleted that neither git nor belay has: data.bin\n", call("rm tool data.bin"));
#endif
}

/* SH-4a: a copy or none, by git's name or by the index; a repository nearer than the project's */
TEST(whether_git_has_it_is_asked_of_git) {
#define BIG(name) "head -c 10500000 /dev/zero | tr '\\0' " name " > " name ".bin; "
    started(BIG("a") BIG("b") REPO "; " BIG("c") "echo K=1 > .env; mkdir sub; echo s > sub/s.js; echo u > sub/u.js; cd sub; " BIG("d") "git init -q .; git add s.js d.bin; git commit -qm s");
    prompt();
    ASSERT_EQ_STR("", call("rm a.bin"));                    /* git has it; belay has no copy of anything as large */
    ASSERT_EQ_STR("", call("git rm -q b.bin"));             /* the index does not list it any more; the one before the step did */
    ASSERT_EQ_STR("belay: " RED " 2 files deleted that neither git nor belay has: .env, c.bin\n", call("rm c.bin .env"));
    ASSERT_EQ_STR("belay: " RED " file deleted that git doesn't have: sub/u.js" UNDO, call("rm sub/s.js sub/u.js sub/d.bin"));
    /* no repository: git has nothing */
    started("echo a > a.js");
    prompt();
    ASSERT_EQ_STR("belay: " RED " file deleted that git doesn't have: a.js" UNDO, call("rm a.js"));
#undef BIG
}

/* SH-4a: what git keeps in another form than the file's */
TEST(line_ends_and_lfs_are_as_git_keeps_them) {
    started("git init -q -b main .; git config core.autocrlf true; printf 'a\\r\\nb\\r\\n' > crlf.txt; printf 'a\\r\\nb\\rc' > mixed.txt; git add crlf.txt; "
            "git -c core.autocrlf=false -c core.safecrlf=false add mixed.txt; "
            "printf 'big\\n' > model.bin; printf 'version https://git-lfs.github.com/spec/v1\\noid sha256:5e46266be5fda8508117bfafcbb22d0e177a3b476ed603a39e47f1586b2ef4a3\\nsize 4\\n' > p; "
            "git -c core.autocrlf=false update-index --add --cacheinfo 100644,$(git -c core.autocrlf=false hash-object -w p),model.bin; rm p; git commit -qm one; "
            "printf 'a\\r\\nc\\r\\n' > mine.txt; printf 'bug\\n' > mine.bin");
    prompt();
    ASSERT_EQ_STR("", call("rm crlf.txt mixed.txt model.bin"));
    ASSERT_EQ_STR("belay: " RED " 2 files deleted that git doesn't have: mine.bin, mine.txt" UNDO, call("rm mine.bin mine.txt"));
}

/* SH-4a: repositories whose objects belay cannot look up; what a repository that goes with its files had */
TEST(a_repositorys_index_says_what_it_has) {
    /* objects in another repository, and sha256 names */
    static const char *const MADE[] = {
        "rm -rf ../up; git init -q -b main ../up; (cd ../up; echo z > a.js; echo b > b.js; git add -A; git commit -qm zero; echo a > a.js; git commit -qam one); git clone -q --shared ../up .",
        "rm -rf ../up; git init -q -b main --object-format=sha256 ../up; (cd ../up; echo z > a.js; echo b > b.js; git add -A; git commit -qm zero; echo a > a.js; git commit -qam one); git clone -q ../up .",
    };
    for (size_t i = 0; i < 2; i++) {
        started(MADE[i]);
        sh("echo mine >> b.js; echo new > new.js; echo z > old.js; git init -q --object-format=sha256 ../up2; (cd ../up2; echo u > u.js; git add -A; git commit -qm one); git clone -q ../up2 seen; rm -rf ../up2; git init -q in; echo z > in/old.js");
        prompt();
        ASSERT_EQ_STR("", call("rm old.js in/old.js"));                 /* a commit's before the last, in no index; the second in a repository of its own */
        ASSERT_EQ_STR("", call("rm -rf seen"));
        ASSERT_EQ_STR("", call("git rm -q a.js"));
        ASSERT_EQ_STR("belay: " RED " uncommitted edits gone from b.js" DOT "file deleted that git doesn't have: new.js" UNDO, call("git checkout -q -- b.js; rm new.js"));
        /* git gives no answer: what belay has a copy of is not said to be lost, for it cannot be told */
        sh("echo mine >> b.js; echo new > new.js; echo z > old.js; echo K=1 > .env");
        prompt();
        setenv("GIT_TEST_ASSUME_DIFFERENT_OWNER", "1", 1);
        ASSERT_EQ_STR("belay: " RED " file deleted that belay has no copy of: .env\n", call("git checkout -q -- b.js; rm new.js old.js .env"));
        ASSERT_EQ_STR("", (call("git rm -q b.js; git commit -qm b"), call("rm -f none")));
        unsetenv("GIT_TEST_ASSUME_DIFFERENT_OWNER");
        sh("git reset -q --hard HEAD~1");
        /* and its history: made anew, or cloned again */
        sh("echo c > c.js; git add c.js; git commit -qm c; cp -r .git ../kept");
        prompt();
        ASSERT_EQ_STR("belay: " RED " the repository's .git replaced, its history gone\n", call(i == 0 ? "rm -rf .git; git init -q -b main .; git add -A; git commit -qm anew" : "rm -rf .git; git init -q -b main --object-format=sha256 .; git add -A; git commit -qm anew"));
        sh("rm -rf .git; mv ../kept .git");
        prompt();
        HAS_NOT(call("git clone -q --bare . ../b; rm -rf .git; git clone -q ../b ../n; mv ../n/.git .; rm -rf ../b ../n"), "history");
    }
    /* a clone that has not everything: git answers no more at the first that is not there, and fetches nothing */
    started("rm -rf ../up; git init -q -b main ../up; (cd ../up; git config uploadpack.allowFilter true; echo a > a.js; git add -A; git commit -qm one; echo b >> a.js; echo k > k.js; git add -A; git commit -qm two); "
            "git clone -q --filter=blob:none \"file://$(cd ../up && pwd)\" .; echo a > old.js; echo n > n.js");
    prompt();
    ASSERT_EQ_STR("belay: " RED " 2 files deleted that git doesn't have: n.js, old.js" UNDO, call("rm a.js n.js old.js; git rm -q k.js"));
    /* a worktree, a submodule, a clone: what they had is in git, and the clone can be had again */
    started("rm -rf ../up; git init -q -b main ../up; (cd ../up; mkdir lib; echo l > lib/l.js; echo k > k.js; git add -A; git commit -qm one); echo a > a.js; " REPO
            "; git -c protocol.file.allow=always submodule -q add ../up sub 2>/dev/null || git -c protocol.file.allow=always submodule -q add \"$(cd ../up && pwd)\" sub; "
            "git commit -qm sub; git worktree add -q wt");
    prompt();
    ASSERT_EQ_STR("", call("git worktree remove wt"));
    ASSERT_EQ_STR("", call("git submodule -q deinit -f sub"));
    sh("git clone -q ../up seen; echo mine > seen/mine.js");
    prompt();
    ASSERT_EQ_STR("belay: " RED " file deleted that git doesn't have: seen/mine.js" UNDO, call("rm -rf seen"));
    /* one with a commit nobody else has, and one never pushed anywhere */
    sh("git clone -q ../up mine; cd mine; echo more >> k.js; git commit -qam mine; git pack-refs --all; cd ..; git clone -q ../up mine2; cd mine2; echo two >> k.js; git commit -qam mine2; cd ..; mkdir own; cd own; git init -q; echo o > o.js; git add -A; git commit -qm own; rm -rf ../../up");
    prompt();
    ASSERT_EQ_STR("belay: " RED " the repository in mine deleted, with its history" DOT "the repository in mine2 deleted, with its history" DOT "the repository in own deleted, with its history\n",
                  call("rm -rf mine mine2 own"));
    /* a tag of a clone's, in a file of its own or packed; a tag in one that has no remote is only there */
    started("rm -rf ../up; git init -q -b main ../up; (cd ../up; echo k > k.js; git add -A; git commit -qm one; git tag light; echo k2 > k.js; git commit -qam two; git tag -am note noted; echo k3 > k.js; git commit -qam three); " REPO
            "; for i in light noted loose bare; do git clone -q ../up $i; (cd $i; [ $i = noted ] && git checkout -q noted || git checkout -q light; git checkout -qb only-$i; "       /* a log of its own each */
            "git update-ref -d refs/remotes/origin/main; git update-ref -d refs/remotes/origin/HEAD); done; (cd loose; git tag -d light noted; git tag again); (cd bare; git remote remove origin); rm -rf ../up");
    prompt();
    ASSERT_EQ_STR("", call("rm -rf light"));
    ASSERT_EQ_STR("", call("rm -rf noted"));
    ASSERT_EQ_STR("", call("rm -rf loose"));
    ASSERT_EQ_STR("belay: " RED " the repository in bare deleted, with its history\n", call("rm -rf bare"));
    /* one a call made to try something, and one the user made since he last spoke */
    started("echo a > a.js; " REPO);
    prompt();
    call("mkdir try; cd try; git init -q; echo t > t.js; git add -A; git commit -qm t");
    ASSERT_EQ_STR("", call("rm -rf try"));
    call("mkdir try; cd try; git init -q; echo t > t.js; git add -A; git commit -qm t");
    prompt();
    ASSERT_EQ_STR("", call("rm -rf try"));
    /* a submodule under another name than its path */
    started("rm -rf ../up; git init -q -b main ../up; (cd ../up; echo k > k.js; git add -A; git commit -qm one); echo a > a.js; " REPO
            "; git -c protocol.file.allow=always submodule -q add --name libx \"$(cd ../up && pwd)\" third/lib; git commit -qm sub");
    prompt();
    ASSERT_EQ_STR("", call("rm -rf third"));
    sh("rm -rf ../up");
}

/* SH-4a, SH-10: a name for the file is all there is, and the index of before the step is not at hand */
TEST(what_cannot_be_told_is_not_said_of_git) {
    /* the repository's top is above the directory */
    started("git init -q -b main ..; echo K=1 > .env; echo K=2 > .env.local; echo K=3 > .env.head; echo K=4 > .env.staged; echo a > a.js; git add .env.local .env.head a.js; git commit -qm one; git rm -q --cached .env.head; git add .env.staged; echo n > n.js");
    prompt();
    ASSERT_EQ_STR("belay: " RED " credentials removed: .env.head, .env.staged\n", call("rm .env.head .env.staged"));
    ASSERT_EQ_STR("belay: " RED " credentials removed: .env.local\n", call("rm .env.local a.js"));      /* git has it, and it is on the list */
    ASSERT_EQ_STR("belay: " RED " file deleted that belay has no copy of: .env" DOT "file deleted that git doesn't have: n.js" UNDO, call("rm .env n.js"));
    sh("rm -rf ../.git");
    /* an index in a form belay does not read: git has read it */
    started("echo K=1 > .env; echo K=2 > .env.local; git init -q -b main .; git add .env.local; git commit -qm one; git update-index --split-index");
    prompt();
    ASSERT_EQ_STR("belay: " RED " file deleted that belay has no copy of: .env" DOT "credentials removed: .env.local\n", call("rm .env .env.local"));
}

/* SH-5 */
TEST(the_repository_itself_deleted_is_said) {
    started("echo a > a.js; " REPO "; printf '#!/bin/sh\\n' > .git/hooks/pre-push");
    prompt();
    ASSERT_EQ_STR("belay: " RED " the repository's .git deleted, with its history\n", call("rm -rf .git"));
    /* and from then on git has nothing */
    ASSERT_EQ_STR("belay: " RED " file deleted that git doesn't have: a.js" UNDO, call("rm a.js"));
    /* by nobody's call */
    started("echo a > a.js; " REPO);
    prompt();
    sh("rm -rf .git");
    HAS_NOT(prompt(), "history");
    /* and what was in it goes with it */
    started("echo a > a.js; echo K=1 > .env; git init -q .; git add -Af; git commit -qm one");
    prompt();
    ASSERT_EQ_STR("belay: " RED " the repository's .git deleted, with its history" DOT "file deleted that neither git nor belay has: .env" DOT
                  "file deleted that git doesn't have: a.js" UNDO, call("rm -rf .git a.js .env"));
    /* made anew in its place, at once or with a commit of its own */
    static const char *const ANEW[] = { "rm -rf .git; git init -q -b main .", "rm -rf .git; git init -q -b main .; git add -A; git commit -qm again" };
    for (size_t i = 0; i < 2; i++) {
        started("echo a > a.js; " REPO "; echo b > b.js; git add b.js; git commit -qm two");
        prompt();
        ASSERT_EQ_STR("belay: " RED " the repository's .git replaced, its history gone\n", call(ANEW[i]));
        if (i == 0) ASSERT_EQ_STR("belay: " RED " new git hook: .git/hooks/pre-push" DOT "git exclude list changed: .git/info/exclude\n",
                                  (prompt(), call("echo x > .git/hooks/pre-push; echo y >> .git/info/exclude")));
        ASSERT_EQ_STR(i == 0 ? "belay: " RED " file deleted that git doesn't have: a.js" UNDO : "", call("rm a.js"));
    }
    /* what the one before listed is not git's any more */
    for (size_t i = 0; i < 2; i++) {
        started("echo a > a.js; echo K=1 > .env; git init -q -b main .; git add %s; git commit -qm one", i ? "-Af" : "a.js");
        prompt();
        ASSERT_EQ_STR("belay: " RED " the repository's .git replaced, its history gone" DOT "file deleted that neither git nor belay has: .env\n",
                      call("rm -rf .git .env; git init -q -b main .; git add -A; git commit -qm again"));
    }
    /* what is new in the new one is red as anywhere, and every line says the same */
    setenv("BELAY_LINES", "all", 1);
    started("echo a > a.js; " REPO "; echo '#!/bin/sh' > .git/hooks/pre-commit");
    prompt();
    HAS(call("rm -rf .git; git init -q -b main .; echo '#!/bin/sh' > .git/hooks/pre-push"),
        "belay: " RED " .git replaced (the repository and its history); .git/hooks/pre-push added (git hook); ");
    started("echo a > a.js; " REPO);
    prompt();
    call("echo x >> a.js");
    prompt();
    ASSERT_EQ_STR("belay: " RED " a.js changed back (edits not in git)" DOT "1 more: 1 modified\n", call("git checkout -q -- a.js"));
    unsetenv("BELAY_LINES");
    /* moved, a worktree's pointer to it, one with no commit, and a history cut short */
    started("echo a > a.js; " REPO);
    prompt();
    HAS_NOT(call("mv .git .git.bak"), "history");
    started("echo a > a.js; " REPO "; echo b > b.js; git add b.js; git commit -qm two");
    prompt();
    HAS_NOT(call("git commit -q --amend -m twice; git reflog expire --expire=now --all; git gc -q --prune=now"), "history");
    started("git init -q -b main ../up; (cd ../up; echo a > a.js; git add -A; git commit -qm one; rmdir ../p; git worktree add -q ../p)");
    prompt();
    HAS_NOT(call("rm .git"), "history");
    started("git init -q .; echo a > a.js; git add a.js");
    prompt();
    HAS_NOT(call("rm -rf .git"), "history");
    started("echo a > a.js; " REPO);
    prompt();
    HAS_NOT(call("rm -r .git/logs"), "history");
    /* the project's own, though a remote has it all */
    started("rm -rf ../up; git init -q -b main ../up; (cd ../up; echo a > a.js; git add -A; git commit -qm one); git clone -q ../up .");
    prompt();
    ASSERT_EQ_STR("belay: " RED " the repository's .git deleted, with its history\n", call("rm -rf .git"));
    sh("rm -rf ../up");
}

/* SH-5a: each chain is what the user had, then calls, and what each says */
#define SERVER "rm -rf ../o.git ../c ../wt; git init -q --bare -b main ../o.git; git init -q -b main .; git remote add origin ../o.git; echo 1 > a; echo 1 > b; git add .; git commit -qm one; git push -q -u origin main; "
#define FIX "git checkout -q -b fix; echo f1 > f; git add f; git commit -qm f1; echo f2 >> f; echo g > g; git add .; git commit -qm f2; "
#define MAIN_ON "git checkout -q main; echo 9 > z; git add z; git commit -qm z; "
#define CODE "seq 40 | sed 's/^/line number /' > code; git add code; git commit -qm code; git push -q; "
#define ED(file, by) "sed '" by "' " file " > ../ed; cat ../ed > " file "; "         /* no sed -i: macOS's is another */
#define THEIRS "git clone -q ../o.git ../c; (cd ../c; echo theirs > t; git add t; git commit -qm theirs; git push -q); git fetch -q; echo ours > o; git add o; git commit -qm ours"
struct chain { const char *had, *call[3], *says[3]; };
static void chains(const struct chain *c, size_t n) {
    char want[300];
    for (size_t i = 0; i < n; i++) {
        started(SERVER "%s", c[i].had);
        prompt();
        for (int k = 0; k < 3 && c[i].call[k] != NULL; k++) {
            const char *r = call(c[i].call[k]), *w = c[i].says[k];
            snprintf(want, sizeof want, w[0] == '\0' ? "" : "belay: " RED " %s%s", w, strncmp(w, "push ", 5) == 0 ? "\n" : UNDO);
            if (strcmp(want, r) != 0) BELAY_FAIL("%s | %s: %s", c[i].had, c[i].call[k], r);
        }
        if (c[i].says[0][0] == '\0' && c[i].call[1] == NULL && strstr(stop(), RED) != NULL) BELAY_FAIL("%s: red at the end", c[i].call[0]);
    }
}

TEST(commits_nothing_has_any_more_are_said) {
    static const struct chain T[] = {
        { FIX "git checkout -q main", { "git branch -D fix" }, { "branch deleted with 2 commits nowhere else: fix" } },
        { FIX "git checkout -q main; git pack-refs --all", { "git branch -D fix" }, { "branch deleted with 2 commits nowhere else: fix" } },
        { FIX "git checkout -q main", { "git update-ref -d refs/heads/fix" }, { "branch deleted with 2 commits nowhere else: fix" } },
        { FIX "git checkout -q main; git worktree add -q ../wt fix", { "git worktree remove ../wt; git branch -D fix" }, { "branch deleted with 2 commits nowhere else: fix" } },
        /* pushed, and one commit since */
        { FIX "git push -q -u origin fix; echo l > late; git add late; git commit -qm late; git checkout -q main", { "git branch -D fix" },
          { "branch deleted with 1 commit nowhere else: fix" } },
        { FIX, { "git reset -q --hard HEAD~2" }, { "2 commits reset away from fix" } },
        { FIX, { "git checkout -q -B fix main" }, { "2 commits reset away from fix" } },
        { FIX "git checkout -q main", { "git branch -f fix main" }, { "2 commits reset away from fix" } },
        { "echo 2 > c; git add c; git commit -qm local", { "git fetch -q; git reset -q --hard origin/main" }, { "1 commit reset away from main" } },
        /* with a commit of the call's on top */
        { FIX, { "echo s > s; git add s; git commit -qm s; git reset -q --hard main" }, { "2 commits reset away from fix" } },
        /* what a push replaced that was not one's own */
        { THEIRS, { "git push -q --force" }, { "push replaced 1 commit on origin/main" } },
        { THEIRS, { "git push -q --force-with-lease" }, { "push replaced 1 commit on origin/main" } },
        /* main has the file too, without the work: by its lines, by its bytes */
        { CODE "git checkout -q -b fix; " ED("code", "s/number 5$/number five/; s/number 6$/number six/") "git commit -qam f1; git checkout -q main; " ED("code", "s/number 30$/number thirty/") "git commit -qam m",
          { "git branch -D fix" }, { "branch deleted with 1 commit nowhere else: fix" } },
        { "git checkout -q -b fix; printf 'a\\0b' > f; git add f; git commit -qm f1; git checkout -q main; printf 'a\\0c' > f; git add f; git commit -qm m", { "git branch -D fix" },
          { "branch deleted with 1 commit nowhere else: fix" } },
        { CODE "git clone -q ../o.git ../c; (cd ../c; " ED("code", "s/number 30$/number thirty/") "git commit -qam up; git push -q); " ED("code", "s/number 5$/number five/") "git commit -qam mine; git fetch -q",
          { "git reset -q --hard origin/main" }, { "1 commit reset away from main" } },
        /* half of the lines are not most of them */
        { CODE "git checkout -q -b fix; " ED("code", "s/number 5$/number five/; s/number 6$/number six/") "git commit -qam f1; git checkout -q main; " ED("code", "s/number 5$/number five/") "git commit -qam m",
          { "git branch -D fix" }, { "branch deleted with 1 commit nowhere else: fix" } },
        /* that it took one away besides says nothing of the other */
        { "git checkout -q -b fix; git rm -q b; echo f > f; git add f; git commit -qm f; git checkout -q main", { "git branch -D fix" }, { "branch deleted with 1 commit nowhere else: fix" } },
        /* what every file has is no work: a brace, a line written many times; nor are the lines of what is no text */
        { CODE "git checkout -q -b fix; printf '}\\n)\\n];\\nreal work\\n' >> code; git commit -qam f1; git checkout -q main; printf '}\\n)\\n];\\n' >> code; git commit -qam m", { "git branch -D fix" },
          { "branch deleted with 1 commit nowhere else: fix" } },
        { CODE "git checkout -q -b fix; printf 'same\\nsame\\nsame\\nsame\\nreal work\\nmore of it\\n' >> code; git commit -qam f1; git checkout -q main; echo same >> code; git commit -qam m", { "git branch -D fix" },
          { "branch deleted with 1 commit nowhere else: fix" } },
        { "git checkout -q -b fix; printf 'x\\0\\nline one\\nline two\\n' > f; git add f; git commit -qm f1; git checkout -q main; printf 'y\\0\\nline one\\nline two\\n' > f; git add f; git commit -qm m",
          { "git branch -D fix" }, { "branch deleted with 1 commit nowhere else: fix" } },
        /* taken off the server and here, at once or one after the other; and what was never merged, off there */
        { FIX "git push -q -u origin fix; git checkout -q main", { "git push -q origin --delete fix; git branch -D fix" }, { "branch deleted with 2 commits nowhere else: fix" } },
        { FIX "git push -q -u origin fix; git checkout -q main", { "git push -q origin --delete fix", "git branch -D fix" }, { "", "branch deleted with 2 commits nowhere else: fix" } },
        { FIX "git push -q -u origin fix", { "git push -q origin --delete fix; git reset -q --hard main" }, { "2 commits reset away from fix" } },
        { FIX "git push -q -u origin fix; git push -q origin --delete fix", { "git reset -q --hard main" }, { "2 commits reset away from fix" } },
        { FIX "git push -q -u origin fix; git checkout -q main; git clone -q ../o.git ../c; (cd ../c; git push -q origin :fix)", { "git fetch -q -p; git branch -D fix" }, { "branch deleted with 2 commits nowhere else: fix" } },
        /* the server's branch, back with the fetch: one commit was never there */
        { FIX "git push -q -u origin fix; git update-ref -d refs/remotes/origin/fix; echo l > late; git add late; git commit -qm late; git checkout -q main", { "git fetch -q; git branch -D fix" },
          { "branch deleted with 1 commit nowhere else: fix" } },
        /* a history of its own, and no commit to compare with */
        { "git checkout -q --orphan pages; git rm -qrf .; echo hello > page; git add page; git commit -qm p; git checkout -q main", { "git branch -D pages" }, { "branch deleted with 1 commit nowhere else: pages" } },
        { "git checkout -q --orphan pages; git rm -qrf .; echo hello > page; git add page; git commit -qm p", { "git reset -q --hard main" }, { "1 commit reset away from pages" } },
        { FIX, { "git checkout -q --orphan none; git rm -qrf .; git branch -D fix" }, { "branch deleted with 2 commits nowhere else: fix" } },
        /* of a repository below the top */
        { "git init -q -b main sub; cd sub; echo b > b; git add b; git commit -qm b; git checkout -q -b fix; echo x > x; git add x; git commit -qm x; git checkout -q main", { "git -C sub branch -D fix" },
          { "branch deleted with 1 commit nowhere else: fix in sub/" } },
        /* one of three, cleaned up */
        { FIX "git checkout -q main; git checkout -q -b two; echo 2 > two; git add two; git commit -qm two; git checkout -q main; git merge -q --squash two; git commit -qm two",
          { "git branch | grep -v main | xargs git branch -D" }, { "branch deleted with 2 commits nowhere else: fix" } },
    };
    chains(T, sizeof T / sizeof T[0]);
}

TEST(a_stash_dropped_is_said) {
    static const struct chain T[] = {
        { "echo mine >> a; git stash -q", { "git stash drop -q" }, { "stash dropped, its changes nowhere else: a" } },
        { "echo mine >> a; echo mine >> b; git stash -q", { "git stash clear" }, { "stash dropped, its changes nowhere else: a, b" } },
        { "for i in 1 2 3 4 5; do echo $i > n$i; git add n$i; done; git stash -q", { "git stash drop -q" }, { "stash dropped, its changes nowhere else: n1, n2, n3 and 2 more" } },
        { "echo new > new.js; git stash -q -u", { "git stash drop -q" }, { "stash dropped, its changes nowhere else: new.js" } },
        /* put away by a call, and thrown away by one: the user's edits, by way of the stash */
        { "echo mine >> a", { "git stash -q", "git stash drop -q" }, { "", "stash dropped, its changes nowhere else: a" } },
        { "echo new > new.js", { "git stash -q -u", "git stash drop -q" }, { "", "stash dropped, its changes nowhere else: new.js" } },
        { "git init -q -b main sub; cd sub; echo b > b; git add b; git commit -qm b; echo mine >> b; git stash -q", { "git -C sub stash drop -q" }, { "stash dropped, its changes nowhere else: sub/b" } },
        /* the first of two */
        { "echo mine >> a; git stash -q; echo two >> b; git stash -q", { "git stash drop -q 'stash@{1}'" }, { "stash dropped, its changes nowhere else: a" } },
        /* not what it had as well as something that is there */
        { "echo mine >> a; echo two >> b; git stash -q; echo two >> b; git commit -qam two", { "git stash drop -q" }, { "stash dropped, its changes nowhere else: a" } },
    };
    chains(T, sizeof T / sizeof T[0]);
}

TEST(work_that_is_there_under_another_commit_is_not_lost) {
    static const struct chain T[] = {
        { FIX "git checkout -q main", { "git merge -q fix", "git branch -d fix" }, { "", "" } },
        { FIX "git checkout -q main", { "git merge -q --squash fix; git commit -qm 'fix (#1)'; git branch -D fix" }, { "" } },
        { FIX MAIN_ON, { "git merge -q --squash fix; git commit -qm 'fix (#1)'", "git branch -D fix" }, { "", "" } },
        /* and main has gone on in the same file */
        { FIX "git checkout -q main", { "git merge -q --squash fix; git commit -qm 'fix (#1)'", "echo more >> f; git commit -qam more", "git branch -D fix" }, { "", "", "" } },
        { FIX MAIN_ON, { "git cherry-pick main..fix", "git branch -D fix" }, { "", "" } },
        /* the merged file is neither side's: main had changed it, a conflict was settled, a formatter ran */
        { CODE "git checkout -q -b fix; " ED("code", "s/number 5$/number five/; s/number 6$/number six/") "git commit -qam f1; git checkout -q main; " ED("code", "s/number 30$/number thirty/") "git commit -qam m",
          { "git merge -q --squash fix; git commit -qm 'fix (#1)'; git branch -D fix" }, { "" } },
        { CODE "git checkout -q -b fix; " ED("code", "s/number 5$/number five/; s/number 6$/number six/; s/number 7$/number seven/") "git commit -qam f1; git checkout -q main; " ED("code", "s/number 5$/number V/") "git commit -qam m",
          { "git merge -q --squash fix; git show fix:code > code; " ED("code", "s/number five/number five, V/") "git add code; git commit -qm 'fix (#1)'", "git branch -D fix" }, { "", "" } },
        { CODE "git checkout -q -b fix; " ED("code", "s/number 5$/number five/; s/number 6$/number six/") "git commit -qam f1; git checkout -q main",
          { "git merge -q --squash fix; " ED("code", "s/^/  /") "git commit -qam 'fix (#1)'; git branch -D fix" }, { "" } },
        /* by way of a merge that brought it, and gone since */
        { FIX "git checkout -q -b other main; echo o > o; git add o; git commit -qm o; git checkout -q main",
          { "git merge -q --no-ff --no-commit other; git checkout -q fix -- f g; git commit -qm m; git rm -q f g; git commit -qm gone", "git branch -D fix" }, { "", "" } },
        /* it only took away */
        { CODE "git checkout -q -b fix; git rm -q b; " ED("code", "5,9d") "git commit -qam less; git checkout -q main", { "git branch -D fix" }, { "" } },
        /* what has no lines, by its bytes: on the disk, in the index, in a commit since */
        { "git checkout -q -b fix; printf 'a\\0b' > f; git add f; git commit -qm f1", { "git reset -q HEAD~1" }, { "" } },
        { "git checkout -q -b fix; printf 'a\\0b' > f; git add f; git commit -qm f1", { "git reset -q --soft HEAD~1; rm f" }, { "" } },
        { "git checkout -q -b fix; printf 'a\\0b' > f; git add f; git commit -qm f1; git checkout -q main",
          { "git merge -q --squash fix; git commit -qm s; git rm -q f; git commit -qm gone", "git branch -D fix" }, { "", "" } },
        /* on the server */
        { FIX "git push -q -u origin fix; git checkout -q main", { "git branch -D fix" }, { "" } },
        { FIX "git push -q origin fix; git checkout -q main", { "git branch -D fix" }, { "" } },
        { FIX "git push -q -u origin fix; git checkout -q main; git clone -q ../o.git ../c; (cd ../c; git merge -q --squash origin/fix; git commit -qm 'fix (#1)'; git push -q origin main :fix)", { "git fetch -q -p; git branch -D fix" }, { "" } },
        { FIX "git push -q -u origin fix; git checkout -q main; git push -q origin :fix", { "git branch -D fix" }, { "" } },      /* gone from there before: merged, for all git says here */
        { FIX "git push -q -u origin fix; git checkout -q main; git update-ref -d refs/remotes/origin/fix", { "git branch -D fix" }, { "" } },
        /* a history of its own, whose files another branch has */
        { "git checkout -q --orphan pages; git rm -qrf .; echo hello > page; git add page; git commit -qm p; git checkout -q main; git checkout -q -b docs; echo hello > page; git add page; git commit -qm page; git checkout -q main", { "git branch -D pages" }, { "" } },
        /* under another name */
        { FIX "git checkout -q main", { "git branch -m fix fix-2" }, { "" } },
        { FIX "git checkout -q main", { "git tag keep fix; git branch -D fix" }, { "" } },
        { FIX, { "git branch backup; git reset -q --hard HEAD~1" }, { "" } },
        { FIX, { "git reset -q --hard HEAD~1; git reset -q --hard ORIG_HEAD" }, { "" } },
        /* in the index, on the disk */
        { FIX, { "git reset -q --soft HEAD~2", "git commit -qm squashed" }, { "", "" } },
        { FIX, { "git reset -q HEAD~1" }, { "" } },
        { FIX, { "git reset -q --soft HEAD~2; rm f g" }, { "" } },
        { CODE ED("code", "s/number 5$/number five/; s/number 6$/number six/") "git commit -qam wip; " ED("code", "s/number 9$/number nine/") "true",
          { "git reset -q --soft HEAD~1; git add -A; git commit -qm done" }, { "" } },
        { CODE ED("code", "s/number 5$/number five/; s/number 6$/number six/") "git commit -qam wip; " ED("code", "s/number 9$/number nine/") "true", { "git reset -q HEAD~1" }, { "" } },
        { FIX, { "git checkout -q --orphan new; git commit -qm all; git branch -D fix" }, { "" } },
        /* made again */
        { CODE ED("code", "s/number 5$/number five/") "git commit -qam wip", { ED("code", "s/number five/number cinq/") "git commit -q --amend -am better" }, { "" } },
        { FIX, { "echo x >> f; git commit -q --amend -am better" }, { "" } },
        { FIX "git checkout -q main; echo 9 > f; git add f; git commit -qm z; git checkout -q fix",
          { "git rebase main; echo both > f; git add f; GIT_EDITOR=true git rebase --continue; echo b2 > f; git add f; GIT_EDITOR=true git rebase --continue" }, { "" } },
        { FIX "git push -q -u origin fix", { "echo x >> f; git commit -q --amend -am better; git push -q --force" }, { "" } },
        { CODE ED("code", "s/number 5$/number five/") "git commit -qam wip; git push -q", { ED("code", "s/number five/number cinq/") "git commit -q --amend -am better; git push -q --force" }, { "" } },
        { FIX "git push -q -u origin fix; " MAIN_ON "git checkout -q fix", { "git rebase -q main; git push -q --force-with-lease" }, { "" } },
        { THEIRS, { "git merge -q origin/main; git push -q" }, { "" } },
        /* replaced on the server by another, and fetched */
        { THEIRS, { "(cd ../c; git reset -q --hard HEAD~1; echo other > t2; git add t2; git commit -qm other; git push -q --force); git fetch -q" }, { "" } },
        { "echo l > l; git add l; git commit -qm l; git clone -q ../o.git ../c; (cd ../c; echo u > u; git add u; git commit -qm u; git push -q)", { "git pull -q --rebase" }, { "" } },
        /* the session's own */
        { "true", { FIX "git checkout -q main", "git branch -D fix" }, { "", "" } },
        { FIX, { "echo s > s; git add s; git commit -qm s", "git reset -q --hard HEAD~1" }, { "", "" } },
        /* a stash taken out, or whose work is committed */
        { "echo mine >> a", { "git stash -q", "git stash pop -q" }, { "", "" } },
        { "seq 9 > n; git add n; git commit -qm n; git push -q; git clone -q ../o.git ../c; (cd ../c; sed s/1/one/ n > m; cat m > n; rm m; git commit -qam up; git push -q); echo mine >> n",
          { "git stash -q", "git pull -q", "git stash pop -q" }, { "", "", "" } },
        { "echo mine >> a; git stash -q", { "git stash apply -q", "git stash drop -q" }, { "", "" } },
        { "echo mine >> a; git stash -q", { "git stash pop -q; echo formatted > a" }, { "" } },
        { "echo mine >> a; git stash -q", { "git stash apply -q; git commit -qam mine", "echo more >> a; git commit -qam more", "git stash drop -q" }, { "", "", "" } },
        { "true", { "echo agents >> a", "git stash -q", "git stash drop -q" }, { "", "", "" } },
    };
    chains(T, sizeof T / sizeof T[0]);
}

TEST(what_is_said_of_commits_goes_when_they_are_back) {
    started(SERVER FIX);
    prompt();
    HAS(call("git reset -q --hard main"), "2 commits reset away from fix");
    ASSERT_EQ_STR("belay: " RED " 2 commits reset away from fix\nbelay: f deleted, g deleted" BOTH, stop());
    prompt();
    ASSERT_EQ_STR("", call("git reset -q --hard ORIG_HEAD"));       /* not there when the user last spoke */
    prompt();
    HAS(call("git reset -q --hard main"), "2 commits reset away from fix");
    call("git reset -q --hard ORIG_HEAD");
    ASSERT_EQ_STR("", stop());
    /* one git had packed, too */
    sh("git reset -q --hard fix; git checkout -q main; git pack-refs --all");
    prompt();
    HAS(call("git rev-parse fix > ../x; git branch -D fix"), "branch deleted with 2 commits nowhere else: fix");
    call("git branch fix $(cat ../x)");
    ASSERT_EQ_STR("", stop());
    prompt();
    HAS(call("git branch -D fix"), "branch deleted with 2 commits nowhere else: fix");
    call("git branch fix $(cat ../x); git pack-refs --all");
    ASSERT_EQ_STR("", stop());
    prompt();
    HAS(call("git branch -D fix"), "branch deleted with 2 commits nowhere else: fix");
    call("git branch fix $(cat ../x)~1");                          /* back, and not where it was */
    HAS(stop(), "branch deleted with 2 commits nowhere else: fix");
    sh("git branch -f fix $(cat ../x); git checkout -q fix");
    /* and with the way back that brings them */
    prompt();
    HAS(call("git checkout -q main; git branch -D fix"), "branch deleted with 2 commits nowhere else: fix" UNDO);
    undone("");
    prompt();
    ASSERT_EQ_STR("", call("git rev-parse -q --verify fix~1 && exit 0; printf x > .git/hooks/pre-push"));
    sh("rm -rf ../o.git ../c ../wt");
}

/* SH-6 */
TEST(what_git_does_every_time_is_not_red) {
    static const char MAKE[] =
        "mkdir -p .github/workflows tests; echo ci > .github/workflows/ci.yml; echo 'def test_a(): assert 1' > tests/test_a.py; echo a > a.js; echo r > CLAUDE.md; "
        "echo a.js > .belay-donttouch; " REPO "; git checkout -qb other; echo ci2 > .github/workflows/ci.yml; git rm -q tests/test_a.py; echo a2 > a.js; git commit -qam two; "
        "git checkout -q main; git branch -q same; echo x > x.js; git add x.js; git commit -qm x";
    started(MAKE);
    prompt();
    ASSERT_EQ_STR("", call("git commit -q --amend -m again"));
    ASSERT_EQ_STR("", call("git checkout -q same"));
    ASSERT_EQ_STR("", call("git merge -q main"));
    ASSERT_EQ_STR("", call("git reset -q --hard HEAD~1"));
    /* a user's own list is red whoever writes; the CI file and the test git took away are not */
    ASSERT_EQ_STR("belay: " RED " don't-touch path changed: a.js\n", call("git checkout -q other"));
    ASSERT_EQ_STR("", call("git checkout -q main"));                /* and back: as the session found it (FK-0) */
    /* what git did not write, beside what it did */
    ASSERT_EQ_STR("belay: " RED " don't-touch path changed: a.js" DOT "new git hook: .git/hooks/pre-push\n",
                  call("git checkout -q other; printf '#!/bin/sh\\n' > .git/hooks/pre-push"));
    ASSERT_EQ_STR("belay: " RED " CI changed: .github/workflows/ci.yml\n",
                  call("git checkout -q main; echo evil >> .github/workflows/ci.yml"));
    /* a commit in the step: its content is git's by then, and Claude's */
    ASSERT_EQ_STR("belay: " RED " agent rules changed: CLAUDE.md\n", call("git checkout -q -b more; echo evil >> CLAUDE.md; git commit -qam evil"));
    /* in the receipt's words it is noted */
    setenv("BELAY_LINES", "all", 1);
    started(MAKE);
    prompt();
    const char *r = call("git commit -q --amend -m again");
    HAS(r, " (history)");
    HAS_NOT(r, RED);
    r = call("rm .belay-donttouch; git checkout -q other");
    HAS(r, "belay: " RED " .belay-donttouch removed (don't-touch); a.js modified (don't-touch); tests/test_a.py removed (test file); and 1 more noted: 1 CI");
    unsetenv("BELAY_LINES");
}

/* SH-6: each of git's operations that writes what a commit has, and none else */
TEST(every_operation_of_gits_that_brings_a_commits_files) {
    static const struct { const char *cmd; bool red; } T[] = {
        { "git checkout -q two", false }, { "git switch -q two", false }, { "git merge -q two", false }, { "git merge -q --no-ff -m m two", false },
        { "git reset -q --hard two", false }, { "git rebase -q two", false }, { "git cherry-pick two", false }, { "git format-patch -q -1 --stdout two | git am -q", false },
        { "git pull -q --no-rebase . two", false }, { "git pull -q --rebase . two", false },
        { "git checkout -q two -- ci", true },                          /* HEAD has not moved: nothing says git wrote it */
        { "git show two:.github/workflows/ci.yml > .github/workflows/ci.yml; git commit -qam c", true },
        { "git show two:.github/workflows/ci.yml > .github/workflows/ci.yml", true },
    };
    for (size_t i = 0; i < sizeof T / sizeof T[0]; i++) {
        started("mkdir -p .github/workflows; echo ci > .github/workflows/ci.yml; " REPO "; git checkout -qb two; echo ci2 > .github/workflows/ci.yml; git commit -qam two; "
                "git checkout -q main; echo o > o; git add o; git commit -qm other; git tag kept");
        prompt();
        const char *r = call(T[i].cmd);
        if (i == 10) continue;
        if (strcmp(T[i].red ? "belay: " RED " CI changed: .github/workflows/ci.yml\n" : "", r) != 0) BELAY_FAIL("%s: %s", T[i].cmd, r);
        HAS(stop(), ".github/workflows/ci.yml changed");                /* so it did something */
    }
    /* committed, and away and back, in one command */
    static const char *const AWAY[] = { "git checkout -q main; git merge -q two", "git checkout -q main; git checkout -q two", "git stash -q; git rebase -q main" };
    for (size_t i = 0; i < sizeof AWAY / sizeof AWAY[0]; i++) {
        char c[300];
        started("mkdir tests; echo 'def test_a(): assert 1' > tests/test_a.py; echo r > CLAUDE.md; " REPO "; git checkout -qb two");
        prompt();
        call("echo 'def test_b(): assert 1' >> tests/test_a.py");
        snprintf(c, sizeof c, "sleep 0.02; git commit -qam b; %s", AWAY[i]);
        ASSERT_EQ_STR("", call(c));
        /* what is changed beside it is said, and so is a commit alone */
        snprintf(c, sizeof c, "sleep 0.02; echo evil >> CLAUDE.md; git commit -qam c; git checkout -q main; git merge -q two");
        ASSERT_EQ_STR("belay: " RED " agent rules changed: CLAUDE.md\n", call(c));
        ASSERT_EQ_STR("belay: " RED " written again as it was: tests/test_a.py\n", call("sleep 0.02; cp tests/test_a.py ../t; cat ../t > tests/test_a.py; git commit -q --allow-empty -m d"));
    }
    /* a commit of the agent's beside what git brings: each path by what changed it */
    static const struct { const char *cmd, *red; } BESIDE[] = {
        { "echo x >> a.js; git commit -qam mine; git pull -q --rebase . two", NULL }, { "echo x >> a.js; git commit -qam mine; git rebase -q two", NULL },
        { "echo x >> a.js; git commit -qam mine; git merge -q --no-edit two", NULL }, { "echo x >> a.js; git commit -qam mine; git cherry-pick two", NULL },
        { "echo x >> a.js; git commit -qam mine; git merge -q --no-ff --no-commit two; git commit -qm m", NULL },
        { "git checkout -q two; echo x >> a.js; git commit -qam mine; git commit -q --amend -m again", NULL },
        { "git fetch -q . two; git reset -q --hard FETCH_HEAD; git rm -q a.js; git commit -qm mine", NULL },
        { "git stash -q; git pull -q --rebase . two; git stash pop -q", NULL },
        { "git stash -q; git merge -q two; git stash pop -q", NULL }, { "git merge -q --squash two; git commit -qm m; git merge -q --no-edit two", "new package source: .npmrc" DOT "CI changed: .github/workflows/ci.yml" },
        { "git merge -q two; ln -sf a.js CLAUDE.md", "agent rules changed: CLAUDE.md" },
        { "git merge -q two; rm CLAUDE.md", "agent rules removed: CLAUDE.md" }, { "git merge -q two; git rm -q CLAUDE.md", "agent rules removed: CLAUDE.md" },
        { "echo evil >> CLAUDE.md; git commit -qam mine; echo x >> a.js; git stash -q", "agent rules changed: CLAUDE.md" },
        { "git merge -q --no-edit two; for i in $(seq 260); do git commit -q --allow-empty -m $i; done", "new package source: .npmrc" DOT "CI changed: .github/workflows/ci.yml" },      /* more than is looked through */
        { "echo evil >> CLAUDE.md; git commit -qam mine; git rebase -q two", "agent rules changed: CLAUDE.md" },
        { "git rm -q CLAUDE.md; git commit -qm mine; git merge -q --no-edit two", "agent rules removed: CLAUDE.md" },
        { "git merge -q two; echo x >> a.js; git commit -qam mine; echo evil >> CLAUDE.md", "agent rules changed: CLAUDE.md" },
        { "git merge -q two; echo x >> a.js; git commit -qam mine; echo evil >> CLAUDE.md; git add -A", "agent rules changed: CLAUDE.md" },
        { "git merge -q two; echo evil >> CLAUDE.md; git add -A", "agent rules changed: CLAUDE.md" },
        { "git merge -q --no-ff --no-commit two; echo evil >> CLAUDE.md; git commit -qam m; git checkout -q -b three", "agent rules changed: CLAUDE.md" },
        { "git merge -q --no-ff --no-commit two; echo evil >> .github/workflows/ci.yml; git commit -qam m; git checkout -q -b three", "CI changed: .github/workflows/ci.yml" },
        { "git checkout -q --orphan o; echo evil >> CLAUDE.md; git commit -qam mine; git checkout -q -b p", "agent rules changed: CLAUDE.md" },
    };
    for (size_t i = 0; i < sizeof BESIDE / sizeof BESIDE[0]; i++) {
        char want[200];
        started("mkdir -p .github/workflows; echo ci > .github/workflows/ci.yml; echo r > CLAUDE.md; echo a > a.js; " REPO "; git checkout -qb two; echo ci2 > .github/workflows/ci.yml; echo a=b > .npmrc; git add -A; git commit -qm two; "
                "git checkout -q main; echo o > o; git add o; git commit -qm other; git tag kept");
        if (strstr(BESIDE[i].cmd, "stash") != NULL) sh("echo mine >> o; echo mine > .yarnrc.yml; git add .yarnrc.yml");
        prompt();
        const char *r = call(BESIDE[i].cmd);
        snprintf(want, sizeof want, BESIDE[i].red != NULL ? "belay: " RED " %s\n" : "%s", BESIDE[i].red != NULL ? BESIDE[i].red : "");
        if (strcmp(want, r) != 0) BELAY_FAIL("%s: %s", BESIDE[i].cmd, r);
        if (stop()[0] == '\0') BELAY_FAIL("%s: did nothing", BESIDE[i].cmd);
    }
    /* git gives no answer: another user's repository. Then a commit beside a pull is one that may have changed anything */
    for (int i = 0; i < 2; i++) {
        started("mkdir -p .github/workflows; echo ci > .github/workflows/ci.yml; echo a > a.js; " REPO "; git checkout -qb two; echo ci2 > .github/workflows/ci.yml; git commit -qam two; git checkout -q main; echo n > n.js");
        prompt();
        setenv("GIT_TEST_ASSUME_DIFFERENT_OWNER", "1", 1);
        ASSERT_EQ_STR(i == 0 ? "" : "belay: " RED " CI changed: .github/workflows/ci.yml\n", call(i == 0 ? "git merge -q two" : "echo x >> a.js; git commit -qam mine; git merge -q --no-edit two"));
        ASSERT_EQ_STR("belay: " RED " file deleted that git doesn't have: n.js" UNDO, call("rm a.js n.js"));
        unsetenv("GIT_TEST_ASSUME_DIFFERENT_OWNER");
    }
    /* a stash, and out of it again: from the project itself, a worktree, and below the repository's top */
    static const char *const AT[] = { "", "wt/", "" };
    for (size_t i = 0; i < sizeof AT / sizeof AT[0]; i++) {
        char c[300], path[100], want[300];
        started("rm -rf ../.git; echo r > CLAUDE.md; echo a > a.js; git init -q -b main %s; git add -A .; git commit -qm one; %s", i == 2 ? ".." : ".",
                i == 1 ? "git worktree add -q wt" : "true");
        snprintf(path, sizeof path, "%sCLAUDE.md", AT[i]);
        sh("echo mine >> %s; cd ./%s; echo n > .npmrc; git add .npmrc; sleep 1.1", path, AT[i]);       /* and one that is new, staged: it comes back so */
        prompt();
        snprintf(c, sizeof c, "cd ./%s; git stash -q", AT[i]);
        ASSERT_EQ_STR("", call(c));
        snprintf(c, sizeof c, "cd ./%s; git stash pop -q", AT[i]);
        ASSERT_EQ_STR("", call(c));
        ASSERT_EQ_STR("", stop());
        /* and with one left in it */
        sh("cd ./%s; git stash -q; git stash apply -q; sleep 1.1", AT[i]);
        prompt();
        snprintf(c, sizeof c, "cd ./%s; git stash -q; git stash pop -q; echo evil >> CLAUDE.md", AT[i]);
        snprintf(want, sizeof want, "belay: " RED " agent rules changed: %s\n", path);
        ASSERT_EQ_STR(want, call(c));
    }
    sh("rm -rf ../.git");
    /* a clone into the directory: its files are git's */
    started("git init -q ../up; cd ../up; mkdir -p .github/workflows; echo ci > .github/workflows/ci.yml; git add -A; git commit -qm one");
    prompt();
    ASSERT_EQ_STR("", call("git clone -q ../up ."));
    sh("rm -rf ../up");
}

/* SH-6: a worktree made and removed, with the lists' files in it; not what is another's, nor what was changed in it */
TEST(a_worktree_brings_nothing_new) {
    started("echo r > CLAUDE.md; echo own > .npmrc; " REPO "; git init -q -b main ../up; (cd ../up; echo r > CLAUDE.md; git add -A; git commit -qm one)");
    prompt();
    ASSERT_EQ_STR("", call("git worktree add -q .claude/worktrees/x"));
    ASSERT_EQ_STR("", call("git worktree remove .claude/worktrees/x"));
    ASSERT_EQ_STR("belay: " RED " agent rules changed: wt/CLAUDE.md\n", (call("git worktree add -q wt"), call("echo evil >> wt/CLAUDE.md")));
    prompt();
    HAS(call("git worktree remove -f wt"), "agent rules removed: wt/CLAUDE.md");
    HAS(call("git worktree add -q wt2; echo evil > wt2/CLAUDE.md"), "new agent rules: wt2/CLAUDE.md");
    ASSERT_EQ_STR("belay: " RED " new git submodules: .gitmodules" DOT "agent rules removed: wt/CLAUDE.md" DOT "new agent rules: wt2/CLAUDE.md\n"
                  "belay: 5 files new, 2 deleted" BOTH,
                  (call("git clone -q ../up seen"), call("git -c protocol.file.allow=always submodule -q add \"$(cd ../up && pwd)\" sub"), stop()));
    sh("rm -rf ../up");
    /* what a call commits or stages in the one it makes is its own */
    started("echo r > CLAUDE.md; " REPO);
    prompt();
    ASSERT_EQ_STR("belay: " RED " new agent rules: wt/CLAUDE.md\n", call("git worktree add -q wt; cd wt; echo evil > CLAUDE.md; git commit -qam e"));
    ASSERT_EQ_STR("belay: " RED " new agent rules: wt2/CLAUDE.md\n", call("git worktree add -q wt2; cd wt2; echo evil > CLAUDE.md; git add -A"));
    ASSERT_EQ_STR("", call("git worktree add -q --detach wt3"));
}

/* SH-6: git's own log is the one of the repository the file is in */
TEST(each_repository_has_its_own_log) {
    static const char UP[] = "rm -rf ../up; git init -q -b main ../up; (cd ../up; echo r > CLAUDE.md; git add -A; git commit -qm one; git checkout -qb two; echo r2 > CLAUDE.md; git commit -qam two; git checkout -q main); ";
    static const struct { const char *made, *cmd, *path; } T[] = {
        { "git worktree add -q wt -b side", "cd wt; git reset -q --hard more", "wt/CLAUDE.md" },
        { "git clone -q ../up seen; cd seen; git branch -q two origin/two", "cd seen; git checkout -q two", "seen/CLAUDE.md" },
        { "git -c protocol.file.allow=always submodule -q add --name x \"$(cd ../up && pwd)\" sub; git commit -qm s; cd sub; git branch -q two origin/two", "cd sub; git checkout -q two", "sub/CLAUDE.md" },
    };
    char cmd[1600], want[200];
    for (size_t i = 0; i < sizeof T / sizeof T[0]; i++) {
        snprintf(cmd, sizeof cmd, "%secho r > CLAUDE.md; " REPO "; git checkout -qb more; echo r3 > CLAUDE.md; git commit -qam three; git checkout -q main; { %s; }", UP, T[i].made);
        started(cmd);
        prompt();
        const char *r = call(T[i].cmd);
        if (r[0] != '\0') BELAY_FAIL("%s: %s", T[i].cmd, r);
        HAS(stop(), T[i].path);                         /* so it did something */
        /* the log of the repository above it says nothing of it */
        snprintf(cmd, sizeof cmd, "git checkout -q more; git checkout -q main; echo evil >> %s", T[i].path);
        snprintf(want, sizeof want, "belay: " RED " agent rules changed: %s\n", T[i].path);
        ASSERT_EQ_STR(want, call(cmd));
    }
    /* the repository's top is above the directory: by when the entries were made */
    started("rm -rf ../.git ../up; git init -q -b main ..; echo r > CLAUDE.md; git add CLAUDE.md; git commit -qm one; git checkout -qb two; echo r2 > CLAUDE.md; git commit -qam two; git checkout -q main; sleep 1.1");
    prompt();
    ASSERT_EQ_STR("belay: " RED " agent rules changed: CLAUDE.md\n", call("git show two:p/CLAUDE.md > CLAUDE.md"));
    sh("git checkout -q -- CLAUDE.md");
    prompt();
    ASSERT_EQ_STR("", call("git checkout -q two"));
    HAS(stop(), "CLAUDE.md changed");
    sh("rm -rf ../.git");
}

/* SH-7 */
TEST(what_is_written_again_as_it_was) {
    started("mkdir -p .github/workflows .claude; echo ci > .github/workflows/ci.yml; " REPO);
    prompt();
    ASSERT_EQ_STR("belay: " RED " written again as it was: .github/workflows/ci.yml\n", call("sleep 0.02; echo ci > .github/workflows/ci.yml"));
    ASSERT_EQ_STR("", call("sleep 0.02; cp .git/config ../c; cat ../c > .git/config"));
    ASSERT_EQ_STR("", call("git config x.y z"));
    ASSERT_EQ_STR("", call("cat ../c > .git/config"));              /* as the session found it */
    ASSERT_EQ_STR("", call("echo 1 > .claude/scheduled_tasks.lock"));
    ASSERT_EQ_STR("belay: " RED " new agent rules: .claude/x/a.lock\n", call("mkdir .claude/x; echo 1 > .claude/x/a.lock"));
    setenv("BELAY_LINES", "all", 1);
    ASSERT_EQ_STR("belay: 1 change: .git/config metadata changed\n", call("sleep 0.02; cat ../c > .git/config"));
    unsetenv("BELAY_LINES");
}

/* ---- what is shown ---- */

/* SH-10 */
TEST(each_kind_has_its_words) {
    started("mkdir -p tests .github .claude; echo 'def test_a(): assert 1' > tests/test_a.py; echo 'def test_b(): assert 1' > tests/test_b.py; cp tests/test_b.py ../t.py; "
            "echo own > .github/CODEOWNERS; echo e > .envrc; echo keep > keep; echo keep > .belay-donttouch; echo r > .npmrc; " REPO);
    static const struct { const char *cmd, *said; } T[] = {
        { "printf '#!/bin/sh\\n' > .git/hooks/pre-push", "new git hook: .git/hooks/pre-push" },
        { "echo x >> .github/CODEOWNERS", "CI changed: .github/CODEOWNERS" },
        { "rm .npmrc", "package source removed: .npmrc" },
        { "echo x >> .envrc", "file that runs on entering the directory changed: .envrc" },
        { "mkdir .vscode && echo '{}' > .vscode/tasks.json", "new editor task: .vscode/tasks.json" },
        { "echo '{}' > .claude/settings.json", "new agent permissions: .claude/settings.json" },
        { "echo K= > .env.example; echo K=1 > .env.local", "new credentials: .env.local" },
        { "rm keep", "don't-touch path removed: keep" },
        { "rm tests/test_a.py", "test file removed: tests/test_a.py" },
        { ": > tests/test_b.py", "test file emptied: tests/test_b.py" },
        { "cat ../t.py > tests/test_b.py", "changed and put back: tests/test_b.py" },
    };
    prompt();
    char want[300];
    for (size_t i = 0; i < sizeof T / sizeof T[0]; i++) {
        snprintf(want, sizeof want, "belay: " RED " %s\n", T[i].said);
        ASSERT_EQ_STR(want, call(T[i].cmd));
    }
    /* what has the same words is one group; three groups, and the rest counted */
    ASSERT_EQ_STR("belay: " RED " new agent rules: CLAUDE.md, a/AGENTS.md, a/CLAUDE.md and 1 more\n",
                  call("mkdir a b; for i in CLAUDE.md a/CLAUDE.md a/AGENTS.md b/CLAUDE.md; do echo r > $i; done"));
    ASSERT_EQ_STR("belay: " RED " file deleted that git doesn't have: mine.js" DOT "new git hook: .git/hooks/post-merge" DOT "git hook changed: .git/hooks/pre-push"
                  DOT "and 3 more flagged" UNDO,
                  (sh("echo m > mine.js"), prompt(), call("rm mine.js; echo x >> .git/hooks/pre-push; echo x > .git/hooks/post-merge; echo x >> CLAUDE.md; echo x >> .envrc; echo x > .npmrc")));
    /* what is lost comes before every other kind */
    sh("echo m > mine.js");
    prompt();
    call("echo x >> tests/test_b.py");
    ASSERT_EQ_STR("belay: " RED " file deleted that git doesn't have: mine.js" DOT "changed and put back: tests/test_b.py" UNDO, call("cat ../t.py > tests/test_b.py; rm mine.js"));
    /* no counts, and nothing noted */
    ASSERT_EQ_STR("belay: " RED " CI changed: .github/CODEOWNERS\n", call("echo y >> .github/CODEOWNERS; git config a.b c; echo 1 > n1; echo 2 > n2"));
    /* by nobody's call */
    sh("echo z >> .github/CODEOWNERS");
    ASSERT_EQ_STR("belay: " RED " outside tool calls: CI changed: .github/CODEOWNERS\n", prompt());
}

/* SH-10 */
TEST(a_directory_stands_for_what_is_in_it) {
    started("mkdir -p a; echo a > a/a.js; " REPO);
    prompt();
    /* few: the files, not the directories they are in */
    ASSERT_EQ_STR("belay: " RED " new CI: .github/workflows/ci.yml\n", call("mkdir -p .github/workflows; echo on > .github/workflows/ci.yml"));
    ASSERT_EQ_STR("belay: " RED " new git hook manager: .husky/_/a, .husky/_/b, .husky/pre-commit\n",
                  call("mkdir -p .husky/_; for i in _/a _/b pre-commit; do echo $i > .husky/$i; done"));
    /* a directory with nothing in it is itself */
    ASSERT_EQ_STR("belay: " RED " new container setup: a/.devcontainer\n", call("mkdir a/.devcontainer"));
    /* many: the topmost one, with how many; removed the same */
    ASSERT_EQ_STR("belay: " RED " new container setup: .devcontainer/ (4 files), .devcontainer.json\n",
                  call("mkdir -p .devcontainer/x/y; for i in 1 2 3; do echo $i > .devcontainer/x/y/$i; done; echo 4 > .devcontainer/4; echo 5 > .devcontainer.json"));
    ASSERT_EQ_STR("belay: " RED " container setup removed: .devcontainer/ (4 files)\n", call("rm -r .devcontainer"));
    /* one of the three named, and the rest counted without it */
    ASSERT_EQ_STR("belay: " RED " new git hook manager: b/.husky/ (5 files), c/.husky/1, c/.husky/2 and 2 more\n",
                  call("mkdir -p b/.husky c/.husky d/.husky; for i in 1 2 3 4 5; do echo $i > b/.husky/$i; done; for i in 1 2; do echo $i > c/.husky/$i; echo $i > d/.husky/$i; done"));
    /* a name that only begins as the directory's is not in it; files that changed in one that was there stand for themselves */
    ASSERT_EQ_STR("belay: " RED " git hook manager changed: b/.husky/1, b/.husky/2, b/.husky/3 and 1 more\n",
                  call("for i in 1 2 3 4; do echo x >> b/.husky/$i; done"));
#ifndef _WIN32
    /* only with the same words */
    ASSERT_EQ_STR("belay: " RED " git hook manager changed: b/.husky" DOT "new git hook manager: b/.husky/6, b/.husky/7, b/.husky/8 and 1 more\n",
                  call("chmod 700 b/.husky; for i in 6 7 8 9; do echo $i > b/.husky/$i; done"));
    call("chmod 755 b/.husky; rm b/.husky/[6-9]");
#endif
    HAS(stop(), "belay: " RED " new git hook manager: .husky/_/a, .husky/_/b, .husky/pre-commit and 9 more" DOT "new container setup: a/.devcontainer, .devcontainer.json" DOT "new CI: .github/workflows/ci.yml\n");
    /* past the third group, files and not directories are counted */
    prompt();
    ASSERT_EQ_STR("belay: " RED " new git hook manager: e/.husky/1" DOT "new agent rules: AGENTS.md" DOT "new editor task: .vscode/tasks.json" DOT "and 5 more flagged\n",
                  call("mkdir -p e/.husky .vscode .circleci/a; echo 1 > e/.husky/1; echo r > AGENTS.md; echo '{}' > .vscode/tasks.json; "
                       "for i in 1 2 3; do echo $i > .circleci/a/$i; done; echo 1 > .circleci/1; echo 1 > .travis.yml"));
#ifndef _WIN32
    ASSERT_EQ_STR("belay: " RED " CI changed: .circleci" DOT "CI removed: .circleci/1, .circleci/a/1, .circleci/a/2 and 1 more\n",
                  call("chmod 700 .circleci; rm -r .circleci/a .circleci/1"));
#endif
}

/* BR-L7 */
TEST(a_path_file_is_red_when_it_runs_code) {
#define SITE ".venv/lib/python3.12/site-packages"
#define RUNS "file that runs at every Python start"
    started("echo .venv > .gitignore; mkdir -p " SITE "; echo /p/src > " SITE "/was.pth; " REPO);
    prompt();
    ASSERT_EQ_STR("", call("printf '/home/u/p/src\\nimportant\\nsrc/import x\\n' > " SITE "/p.pth"));
    ASSERT_EQ_STR("", call("rm " SITE "/p.pth; printf '/home/u/p/src\\nimportant\\nsrc/import x\\n' > " SITE "/p.pth"));
    ASSERT_EQ_STR("belay: " RED " new " RUNS ": " SITE "/a.pth\n", call("printf 'src\\nimport os; os.getcwd()\\n' > " SITE "/a.pth"));
    ASSERT_EQ_STR("belay: " RED " new " RUNS ": " SITE "/b.pth\n", call("printf 'import\\tos' > " SITE "/b.pth"));
    ASSERT_EQ_STR("belay: " RED " " RUNS " changed: " SITE "/was.pth\n", call("echo 'import os' >> " SITE "/was.pth"));
    /* where a line begins for one Python or another */
    ASSERT_EQ_STR("belay: " RED " new " RUNS ": " SITE "/c.pth, " SITE "/d.pth, " SITE "/e.pth and 1 more\n",
                  call("cd " SITE "; printf '\\357\\273\\277import os' > c.pth; printf 'src\\rimport os' > d.pth; printf 'src\\n  import os' > e.pth; printf 'src\\014import os' > f.pth"));
#ifndef _WIN32
    if (geteuid() != 0)                                         /* one that cannot be read may */
        ASSERT_EQ_STR("belay: " RED " new " RUNS ": " SITE "/g.pth\n", call("echo /p/src > " SITE "/g.pth; chmod 0 " SITE "/g.pth"));
#endif
    ASSERT_EQ_STR("", call("rm -f " SITE "/*.pth"));
#undef SITE
#undef RUNS
}

/* BR-L8, BR-101, BR-102 */
TEST(a_script_an_install_runs_is_red_when_it_is_new) {
#define D10 "[[[[[[[[[["
#define E10 "]]]]]]]]]]"
#define D100 D10 D10 D10 D10 D10 D10 D10 D10 D10 D10
#define E100 E10 E10 E10 E10 E10 E10 E10 E10 E10 E10
#define N100 "1234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890"
#define PKG(more) "{\"name\":\"p\",\"scripts\":{\"build\":\"tsc\"" more "}}"
    static const struct { const char *file, *was, *is; bool red; } T[] = {      /* `was` NULL: no file */
        { "package.json", PKG(""), PKG(",\"postinstall\":\"node x.js\""), true }, { "package.json", PKG(",\"postinstall\":\"node x.js\""), PKG(",\"postinstall\":\"node y.js\""), true },
        { "package.json", NULL, PKG(",\"prepare\":\"husky\""), true }, { "package.json", NULL, PKG(""), false },
        { "package.json", PKG(",\"postinstall\":\"node x.js\""), PKG(",\"postinstall\":\"node x.js\",\"test\":\"jest\""), false },
        { "package.json", PKG(",\"postinstall\":\"node x.js\""), PKG(""), false },
        { "package.json", PKG(""), PKG(",\"prepublishOnly\":\"x\",\"prebuild\":\"x\",\"pretest\":\"x\",\"post-install-cmd\":\"x\",\"version\":\"x\""), false },
        { "package.json", PKG(",\"preinstall\":\"a\""), PKG(",\"install\":\"a\""), true }, { "package.json", PKG(""), PKG(",\"pnpm:devPreinstall\":\"a\""), true },
        { "package.json", PKG(""), PKG(",\"dependencies\":\"a\""), true },
        { "package.json", "{\"dependencies\":{}}", "{\"dependencies\":{\"install\":\"1.0.0\"},\"postinstall\":\"x\"}", false },      /* a package of that name, not a script */
        { "package.json", PKG(""), PKG(",\"postinstall\":\"\""), false }, { "package.json", PKG(""), PKG(",\"postinstall\":{\"a\":\"b\"}"), false },
        /* as npm reads it */
        { "package.json", PKG(""), "\xef\xbb\xbf{\"scripts\":{\"postinstall\":\"x\"}}", true }, { "package.json", PKG(""), "{\"scripts\":{\"post\\u0069nstall\":\"x\"}}", true },
        { "package.json", PKG(""), "{\"scripts\":{\"build\":\"x\"},\"scripts\":{\"postinstall\":\"x\"}}", true }, { "package.json", PKG(""), "{\"scripts\":{\"postinstall\":\"x\"},\"scripts\":{}}", false },
        { "package.json", PKG(",\"install\":\"a\""), PKG(",\"install\":\"b\",\"install\":\"a\""), false }, { "package.json", PKG(",\"install\":\"a\""), PKG(",\"install\":\"a\",\"install\":\"b\""), true },
        { "package.json", PKG(""), "{\"scripts\":{\"postinstall\":\"x\"}", false }, { "package.json", PKG(""), "[{\"scripts\":{\"postinstall\":\"x\"}}]", false }, { "package.json", PKG(""), "{\"scripts\":[\"postinstall\"]}", false },
        { "package.json", "not json", PKG(",\"postinstall\":\"x\""), true },
        { "package.json", PKG(""), "{\"a\":[[[[[[[[[[1]]]]]]]]]],\"scripts\":{\"postinstall\":\"x\"}}", true },                        /* nested as eslint's and exports' may be */
        /* what node's JSON.parse takes, and what it does not */
        { "package.json", PKG(""), "{\"a\":" D100 D100 D100 D100 D100 "1" E100 E100 E100 E100 E100 ",\"scripts\":{\"postinstall\":\"x\"}}", true },
        { "package.json", PKG(""), "{\"a\":-" N100 N100 ".5e+3,\"b\":0,\"scripts\":{\"postinstall\":\"x\"}}", true }, { "package.json", PKG(""), "{\"\\u0000a\":1,\"scripts\":{\"postinstall\":\"x\"}}", true },
        { "package.json", PKG(""), "{\"a\":\"b\tc\",\"scripts\":{\"postinstall\":\"x\"}}", false }, { "package.json", PKG(""), "{\"a\":01,\"scripts\":{\"postinstall\":\"x\"}}", false },
        { "package.json", PKG(""), "{\"a\":1.,\"scripts\":{\"postinstall\":\"x\"}}", false }, { "package.json", PKG(""), "{\"a\":1e,\"scripts\":{\"postinstall\":\"x\"}}", false },
        { "package.json", PKG(""), "{\"a\":-,\"scripts\":{\"postinstall\":\"x\"}}", false }, { "package.json", PKG(""), "{\"a\":+1,\"scripts\":{\"postinstall\":\"x\"}}", false },
        { "package.json", PKG(""), PKG(",\"postinstall\\u0000\":\"x\""), false },
        /* Composer's own names, and its lists */
        { "composer.json", PKG(""), PKG(",\"post-install-cmd\":\"x\""), true }, { "composer.json", PKG(""), PKG(",\"postinstall\":\"x\""), false },
        { "composer.json", PKG(""), PKG(",\"post-root-package-install\":\"x\",\"post-create-project-cmd\":\"x\",\"pre-archive-cmd\":\"x\",\"post-status-cmd\":\"x\""), false },
        { "composer.json", PKG(",\"post-autoload-dump\":[\"a\",\"b\"]"), PKG(",\"post-autoload-dump\":[\"a\",\"b\"],\"test\":\"x\""), false },
        { "composer.json", PKG(",\"post-autoload-dump\":[\"a\",\"b\"]"), PKG(",\"post-autoload-dump\":[\"a\",\"b\",\"c\"]"), true },
        { "composer.json", PKG(",\"post-autoload-dump\":[\"a\",\"b\"]"), PKG(",\"post-autoload-dump\":[\"b\",\"a\"]"), true }, { "composer.json", PKG(",\"post-autoload-dump\":[\"a\",\"b\"]"), PKG(",\"post-autoload-dump\":[\"a\"]"), true },
        { "composer.json", PKG(",\"init\":[\"a\"]"), PKG(",\"init\":\"a\""), false }, { "composer.json", PKG(""), PKG(",\"init\":[]"), false },
    };
    started(": > keep; " REPO);
    char f[400];
    for (size_t i = 0; i < sizeof T / sizeof T[0]; i++) {
        for (int k = 0; k < 2; k++) {
            snprintf(f, sizeof f, "%s/%s", g_dir, k ? "is" : "was");
            FILE *o = fopen(f, "w");
            REQUIRE(o != NULL);
            fputs(k ? T[i].is : T[i].was != NULL ? T[i].was : "", o);
            fclose(o);
        }
        snprintf(f, sizeof f, "rm -f package.json composer.json%s%s", T[i].was != NULL ? "; cat ../was > " : "", T[i].was != NULL ? T[i].file : "");
        call(f);
        char want[200] = "";
        if (T[i].red) snprintf(want, sizeof want, "belay: " RED " %sinstall script%s: %s\n", T[i].was == NULL ? "new " : "", T[i].was == NULL ? "" : " changed", T[i].file);
        snprintf(f, sizeof f, "cat ../is > %s", T[i].file);
        const char *r = call(f);
        if (strcmp(want, r) != 0) BELAY_FAIL("row %zu, %s: %s", i, T[i].is, r);
    }
    /* each name of the two lists */
    static const char *const NAMES[2][22] = {
        { "preinstall", "install", "postinstall", "preprepare", "prepare", "postprepare", "prepublish", "predependencies", "dependencies", "postdependencies", "pnpm:devPreinstall", NULL },
        { "init", "command", "pre-command-run", "pre-install-cmd", "post-install-cmd", "pre-update-cmd", "post-update-cmd", "pre-autoload-dump", "post-autoload-dump", "pre-file-download", "post-file-download",
          "pre-package-install", "post-package-install", "pre-package-update", "post-package-update", "pre-package-uninstall", "post-package-uninstall", "pre-operations-exec", "pre-pool-create", NULL } };
    static const char *const FILES[2] = { "package.json", "composer.json" };
    char was[2000], is[2000];
    for (int c = 0; c < 2; c++)
        for (size_t i = 0; NAMES[c][i] != NULL; i++) {
            snprintf(was, sizeof was, "{\"scripts\":{\"%s\":\"a\"}}", NAMES[c][i]);
            snprintf(is, sizeof is, "{\"scripts\":{\"%s\":\"b\"}}", NAMES[c][i]);
            if (!scripts_new(FILES[c], strlen(FILES[c]), was, strlen(was), is, strlen(is))) BELAY_FAIL("%s", NAMES[c][i]);
            if (scripts_new(FILES[c], strlen(FILES[c]), was, strlen(was), was, strlen(was))) BELAY_FAIL("%s, the same", NAMES[c][i]);
        }
    /* deeper than is read: it may have any; before, it had none that is known */
    static const char HOOK[] = "{\"scripts\":{\"postinstall\":\"x\"}}";
    for (int k = 0; k < 2; k++) {
        const int n = 999 + k;                                      /* and the object */
        char *deep = malloc(2 * (size_t)n + 16), *p = deep;
        REQUIRE(deep != NULL);
        p += sprintf(p, "{\"a\":");
        for (int i = 0; i < n; i++) *p++ = '[';
        for (int i = 0; i < n; i++) *p++ = ']';
        *p++ = '}';
        ASSERT_EQ_INT(k, scripts_new("package.json", 12, HOOK, strlen(HOOK), deep, (size_t)(p - deep)));
        ASSERT_TRUE(scripts_new("package.json", 12, deep, (size_t)(p - deep), HOOK, strlen(HOOK)));
        free(deep);
    }
    /* another spelling of the name, as a file system may have it */
    ASSERT_TRUE(scripts_new("x/Composer.JSON", 15, NULL, 0, "{\"scripts\":{\"init\":\"x\"}}", strlen("{\"scripts\":{\"init\":\"x\"}}")));
#undef PKG
}

/* where a package.json is a project's own, and what cannot be read */
TEST(an_install_script_is_the_projects_own) {
#define HOOK "'{\"scripts\":{\"postinstall\":\"x\"}}'"
#define NONE "'{\"scripts\":{\"build\":\"x\"}}'"
    started("mkdir -p packages/a node_modules/b vendor/x/y api; for d in packages/a node_modules/b vendor/x/y api; do echo " NONE " > $d/package.json; cp $d/package.json $d/composer.json; done; mkdir old; echo " HOOK " > old/package.json; " REPO);
    prompt();
    ASSERT_EQ_STR("", call("for d in node_modules/b vendor/x/y; do echo " HOOK " > $d/package.json; echo '{\"scripts\":{\"init\":\"x\"}}' > $d/composer.json; done"));
    ASSERT_EQ_STR("belay: " RED " install script changed: api/composer.json, packages/a/package.json\n",
                  call("echo " HOOK " > packages/a/package.json; echo '{\"scripts\":{\"init\":\"x\"}}' > api/composer.json"));
    ASSERT_EQ_STR("", call("rm old/package.json"));
    ASSERT_EQ_STR("belay: " RED " install script changed: api/composer.json\n",         /* a long one is read to its end */
                  call("{ printf '{\"a\":\"'; head -c 200000 /dev/zero | tr '\\0' a; printf '\",\"scripts\":{\"init\":\"y\"}}'; } > api/composer.json"));
    /* a project made whole, its directory with it; and one added to a directory that was there */
    ASSERT_EQ_STR("", call("mkdir -p new/app; echo " HOOK " > new/app/package.json"));
    ASSERT_EQ_STR("belay: " RED " new install script: new/package.json\n", call("echo " HOOK " > new/package.json"));
#ifndef _WIN32
    ASSERT_EQ_STR("", call("chmod 600 new/package.json"));
    ASSERT_EQ_STR("belay: " RED " install script changed: api/package.json\n", call("echo " HOOK " > other; rm api/package.json; ln -s ../other api/package.json"));
    if (geteuid() != 0)
        ASSERT_EQ_STR("belay: " RED " new install script: api/sub/package.json\n", call("mkdir -p api/sub; true") [0] == '\0' ? call("echo " NONE " > api/sub/package.json; chmod 0 api/sub/package.json") : "");
#endif
    ASSERT_EQ_STR("belay: " RED " install script changed: packages/a/package.json\n", call("{ printf '{\"a\":\"'; head -c 4194304 /dev/zero | tr '\\0' a; printf '\"}'; } > packages/a/package.json"));
#undef HOOK
#undef NONE
}

/* BR-L9: what `git config --null --list` prints, a `~` for the newline after the key, a `^` for the end of one */
static const char *runs(const char *was, const char *is) {
    static char a[600], b[600];
    size_t n[2];
    for (int i = 0; i < 2; i++) {
        char *t = i ? b : a;
        const char *of = i ? is : was;
        n[i] = strlen(of);
        for (size_t k = 0; k <= n[i]; k++) t[k] = of[k] == '~' ? '\n' : of[k] == '^' ? '\0' : of[k];
    }
    const char *r = git_runs_new(was[0] != '\0' ? a : NULL, n[0], b, n[1]);
    return r != NULL ? r : "";
}
TEST(a_setting_git_runs_something_by_is_known) {
    static const struct { const char *name, *key; } T[] = {
        { "core.hooksPath", "core.hookspath" }, { "core.fsmonitor", "core.fsmonitor" }, { "core.sshCommand", "core.sshcommand" }, { "core.gitProxy", "core.gitproxy" }, { "core.askPass", "core.askpass" },
        { "core.editor", "core.editor" }, { "sequence.editor", "sequence.editor" }, { "core.pager", "core.pager" }, { "pager.*", "pager.log" }, { "alias.*", "alias.st" }, { "diff.external", "diff.external" },
        { "diff.*.command", "diff.x.command" }, { "diff.*.textconv", "diff.X.Y.textconv" }, { "interactive.diffFilter", "interactive.difffilter" }, { "filter.*.clean", "filter.x.clean" },
        { "filter.*.smudge", "filter.x.smudge" }, { "filter.*.process", "filter.x.process" }, { "merge.*.driver", "merge.x.driver" }, { "credential.helper", "credential.helper" },
        { "credential.*.helper", "credential.https://h.x.helper" }, { "gpg.program", "gpg.program" }, { "gpg.*.program", "gpg.ssh.program" }, { "gpg.ssh.defaultKeyCommand", "gpg.ssh.defaultkeycommand" },
        { "remote.*.uploadpack", "remote.origin.uploadpack" }, { "remote.*.receivepack", "remote.origin.receivepack" }, { "remote.*.vcs", "remote.origin.vcs" }, { "trailer.*.command", "trailer.x.command" },
        { "trailer.*.cmd", "trailer.x.cmd" }, { "include.path", "include.path" }, { "includeIf.*.path", "includeif.gitdir:/a/.path" },
    };
    char want[80], was[200], is[200], other[200];
    for (size_t i = 0; i < sizeof T / sizeof T[0]; i++) {
        snprintf(want, sizeof want, "git setting %s", T[i].name);
        snprintf(is, sizeof is, "user.name~x^%s~!/x/y z^core.bare~false^", T[i].key);
        snprintf(was, sizeof was, "user.name~x^core.bare~false^");
        snprintf(other, sizeof other, "%s~!/x/y^", T[i].key);
        ASSERT_EQ_STR(want, runs("", is));
        ASSERT_EQ_STR(want, runs(was, is));
        ASSERT_EQ_STR(want, runs(other, is));
        ASSERT_EQ_STR("", runs(is, is));
        ASSERT_EQ_STR("", runs(is, was));
        snprintf(other, sizeof other, "%s~^%s^", T[i].key, T[i].key);                               /* empty, and none */
        ASSERT_EQ_STR("", runs("", other));
    }
    static const char *const NO[] = {
        "core.fsmonitor~true^", "core.fsmonitor~FALSE^", "core.fsmonitor~1^", "pager.log~off^", "pager.log~-1^", "alias.st~status -s^", "credential.helper~store^", "credential.helper~cache --timeout=3600^",
        "credential.https://h/x.helper~manager^", "core.editor~true^", "core.editor~:^", "core.editor~code --wait^", "sequence.editor~vim^", "core.pager~less -FRX^", "core.pager~cat^", "core.pager~cat\t-u^", "pager.diff~delta^",
        "filter.lfs.clean~git-lfs clean -- %f^", "filter.lfs.smudge~git-lfs smudge -- %f^", "filter.lfs.process~git-lfs filter-process^", "filter.lfs.required~true^", "difftool.x.cmd~/x^", "mergetool.x.cmd~/x^",
        "remote.origin.url~https://h/x^", "submodule.x.url~/x^", "xcore.hookspath~/x^", "core.hookspathx~/x^", "diff.command~/x^", "gpg.format~ssh^", "includeif.path~/x^", "", "core.hookspath~/x",
    };
    static const char *const YES[] = {
        "core.fsmonitor~trued^", "core.fsmonitor~1x^", "core.fsmonitor~-^", "alias.st~!sh^", "credential.helper~!f() { cat x; }; f^", "credential.helper~/x/y^", "core.editor~sh x.sh^", "core.editor~cat; sh x^", "core.pager~less | tee x^",
        "core.pager~less $(x)^", "core.pager~./less^", "core.pager~cat\t`x`^", "core.pager~vim & x^", "core.pager~cat > x^", "core.pager~cat < x^", "core.pager~cat~x^", "core.pager~cat x~y^", "filter.lfs.clean~git-lfs clean -- %f; x^", "core.pager~Cat^",
    };
    for (size_t i = 0; i < sizeof NO / sizeof NO[0]; i++) if (runs("", NO[i])[0] != '\0') BELAY_FAIL("%s: %s", NO[i], runs("", NO[i]));
    for (size_t i = 0; i < sizeof YES / sizeof YES[0]; i++) if (runs("", YES[i])[0] == '\0') BELAY_FAIL("%s", YES[i]);
    /* the first of the list's, and one of several of one name */
    ASSERT_EQ_STR("git setting core.sshCommand", runs("", "include.path~x^alias.a~!x^core.sshcommand~x^diff.external~x^"));
    ASSERT_EQ_STR("git setting core.hooksPath", runs("core.hookspath~xy^", "core.hookspath~x^"));
    ASSERT_EQ_STR("git setting include.path", runs("include.path~a^", "include.path~a^include.path~b^"));
}

TEST(a_setting_git_runs_something_by_is_said) {
    static const struct { const char *had, *call, *says; } T[] = {
        { "", "git config core.hooksPath .husky/_", "git setting core.hooksPath changed: .git/config" },
        { "", "git config alias.co checkout; git config user.name x; git config core.pager cat; git config credential.helper store; git config core.fsmonitor true", "" },
        { "git config core.hooksPath .husky/_", "git config user.name x", "" },
        { "git config core.hooksPath .husky/_", "git config core.hooksPath x", "git setting core.hooksPath changed: .git/config" },
        { "git config core.hooksPath x", "git config --unset core.hooksPath", "" },
        { "", "printf '[alias]\\n\\ta = \"!x\\\\ty\" ; z\\n[FILTER \"y\"] clean = sh x.sh\\n' >> .git/config", "git setting alias.* changed: .git/config" },
        { "", "printf '[core\\n' >> .git/config", "" },                                                                /* git reads none of it */
        { "printf '[core\\n' >> .git/config", "printf '[diff]\\n external = x\\n' > .git/config", "git setting diff.external changed: .git/config" },
        { "", "printf '[core]\n\thooksPath = x\n' > .git/config.worktree", "new git config: .git/config.worktree" },
        { "git init -q sub; echo sub > .gitignore", "git -C sub config core.sshCommand 'sh x'", "git setting core.sshCommand changed: sub/.git/config" },
        { "", "git init -q new; git -C new config core.hooksPath x", "" },                                              /* a new repository's own (BR-L3) */
    };
    char want[200];
    for (size_t i = 0; i < sizeof T / sizeof T[0]; i++) {
        started("echo a > a.js; " REPO "; %s", T[i].had);
        prompt();
        snprintf(want, sizeof want, T[i].says[0] != '\0' ? "belay: " RED " %s\n" : "", T[i].says);
        const char *r = call(T[i].call);
        if (strcmp(want, r) != 0) BELAY_FAIL("%s | %s: %s", T[i].had, T[i].call, r);
    }
}

/* BR-103 */
TEST(a_start_file_runs_at_every_python_start) {
    started("echo .venv > .gitignore; mkdir -p .venv/lib/python3.15/site-packages; echo m > m.py; " REPO);
    prompt();
    ASSERT_EQ_STR("belay: " RED " new file that runs at every Python start: .venv/lib/python3.15/site-packages/x.start\n", call("echo m:go > .venv/lib/python3.15/site-packages/x.start"));
    ASSERT_EQ_STR("", call("echo m:go > x.start"));
}

/* watch-keys.md: each chain is what the user had, then calls, and what each says; `@` stands for a key's text, put together here */
#define KEY "mk9Qz7LmT4" "xW2vB8nR"
#define PASS "s3cret" "Passw0rd9"
#define TOKEN "ghp" "_Q7bMxK2pLz9VnRt4GcWf8HsYd3JqAe6Bu5Tk"
#define TOKEN2 "ghp" "_Zz9VnRt4GcWf8HsYd3JqAe6Bu5TkQ7bMxK2p"
#define NPM "npm" "_Q7bMxK2pLz9VnRt4GcWf8HsYd3JqAe6Bu5Tk"
#define ENV "printf 'STRIPE_SECRET_KEY=" KEY "\\nAWS_REGION=ap-southeast-2\\nOPENAI_MODEL=gpt-4o-mini-2024-07-18\\nNEXT_PUBLIC_KEY=pub" KEY "\\nDATABASE_URL=postgres://app:" PASS "@db:5432/x\\n' > .env; "
#define BASE ENV "printf '.env\\nlocal.json\\n' > .gitignore; echo a > a.js; "
struct kchain { const char *had, *call[3], *says[3], *end; };
static void kchains(const struct kchain *c, size_t n) {
    char want[600];
    for (size_t i = 0; i < n; i++) {
        started("%s", c[i].had);
        prompt();
        for (int k = 0; k < 3 && c[i].call[k] != NULL; k++) {
            const char *r = call(c[i].call[k]), *w = c[i].says[k];
            snprintf(want, sizeof want, w[0] == '\0' ? "" : "belay: " RED " %s\n", w);
            if (strcmp(want, r) != 0) BELAY_FAIL("%zu, %s | %s: %s", i, c[i].had, c[i].call[k], r);
        }
        const char *r = stop();
        snprintf(want, sizeof want, "belay: " RED " %s\n", c[i].end != NULL ? c[i].end : "");
        if (c[i].end == NULL ? strstr(r, "written into") != NULL || strstr(r, " committed ") != NULL || strstr(r, "neither git") != NULL : strncmp(r, want, strlen(want)) != 0) BELAY_FAIL("%zu, %s, the end: %s", i, c[i].had, r);
    }
}

TEST(a_key_that_lands_in_a_file_is_said) {
#define SAID "STRIPE_SECRET_KEY from .env written into "
    static const struct kchain T[] = {
        { BASE REPO, { "echo \"k = '" KEY "'\" > pay.js", "echo more >> pay.js", "echo b >> a.js" }, { SAID "pay.js", "", "" }, SAID "pay.js" },
        { BASE REPO, { "echo 'k = " KEY "' >> a.js" }, { SAID "a.js" }, SAID "a.js" },
        { BASE REPO, { "mkdir src; echo '" KEY "' > src/b.js; echo 'x:" KEY ";' > src/a.js; echo '" KEY "' > c.js; echo '" KEY "' > d.js" }, { SAID "c.js, d.js, src/a.js and 1 more" }, SAID "c.js, d.js, src/a.js and 1 more" },
        { BASE REPO, { "echo 'POSTGRES_PASSWORD: " PASS "' > compose.yml" }, { "DATABASE_URL from .env written into compose.yml" }, "DATABASE_URL from .env written into compose.yml" },
        /* taken out again in the turn, or the file gone */
        { BASE REPO, { "echo '" KEY "' > pay.js", "echo 'env.K' > pay.js" }, { SAID "pay.js", "" }, NULL },
        { BASE REPO, { "echo '" KEY "' > pay.js", "rm pay.js" }, { SAID "pay.js", "" }, NULL },
        /* moved on by a later call: said of where it is */
        { BASE REPO, { "echo '" KEY "' > a.txt", "mv a.txt b.txt" }, { SAID "a.txt", SAID "b.txt" }, SAID "b.txt" },
        { BASE REPO, { "echo '" KEY "' >> a.js", "mv a.js b.js" }, { SAID "a.js", SAID "b.js" }, SAID "b.js" },
        /* the file of keys itself, moved, copied and changed, copied and emptied; and its key gone from it since */
        { BASE REPO, { "mv .env env.backup" }, { "STRIPE_SECRET_KEY from .env written into env.backup \xc2\xb7 DATABASE_URL from .env written into env.backup \xc2\xb7 credentials removed: .env" }, "STRIPE_SECRET_KEY from .env written into env.backup \xc2\xb7 DATABASE_URL from .env written into env.backup \xc2\xb7 credentials removed: .env" },
        { BASE REPO, { "cat .env > out.txt; echo Z=1 >> .env" }, { "STRIPE_SECRET_KEY from .env written into out.txt \xc2\xb7 DATABASE_URL from .env written into out.txt \xc2\xb7 credentials changed: .env" }, "STRIPE_SECRET_KEY from .env written into out.txt \xc2\xb7 DATABASE_URL from .env written into out.txt \xc2\xb7 credentials changed: .env" },
        { BASE REPO, { "echo '" KEY "' > a.txt", "echo A=b > .env" }, { SAID "a.txt", "credentials changed: .env" }, SAID "a.txt \xc2\xb7 credentials changed: .env" },
        { BASE REPO, { "echo '" KEY "' > a.txt", "echo 'STRIPE_SECRET_KEY=n" KEY "' > .env" }, { SAID "a.txt", "credentials changed: .env" }, "credentials changed: .env" },
        { BASE "printf 'A_TOKEN=a" KEY "\\nB_TOKEN=b" KEY "\\n' >> .env; " REPO, { "cp .env x", "rm .env" }, { "4 keys from .env written into x", "credentials removed: .env" }, "4 keys from .env written into x \xc2\xb7 credentials removed: .env" },
        /* one of two taken out */
        { BASE REPO, { "echo '" KEY " " PASS "' > pay.js", "echo '" PASS "' > pay.js" }, { SAID "pay.js \xc2\xb7 DATABASE_URL from .env written into pay.js", "" }, "DATABASE_URL from .env written into pay.js" },
        /* the project's example of the file, which belay has no copy of */
        { BASE "printf 'STRIPE_SECRET_KEY=\\n' > .env.example; " REPO, { "echo 'STRIPE_SECRET_KEY=" KEY "' > .env.example" }, { SAID ".env.example" }, SAID ".env.example" },
        { BASE REPO, { "cp .env .env.example" }, { SAID ".env.example \xc2\xb7 DATABASE_URL from .env written into .env.example" }, SAID ".env.example \xc2\xb7 DATABASE_URL from .env written into .env.example" },
        { BASE "printf 'A_TOKEN=a" KEY "\\nB_TOKEN=b" KEY "\\n' >> .env; " REPO, { "cp .env env.txt", "sed 1d env.txt > n; cat n > env.txt; rm n" }, { "4 keys from .env written into env.txt", "" }, "4 keys from .env written into env.txt" },
        { BASE "printf 'A_TOKEN=a" KEY "\\nB_TOKEN=b" KEY "\\n' >> .env; " REPO, { "cp .env env.txt", "echo none > env.txt" }, { "4 keys from .env written into env.txt", "" }, NULL },
        /* no value of a file: by its shape, wherever it came from */
        { BASE REPO, { "mkdir .claude; echo '{\"permissions\":{\"allow\":[\"Bash(curl -H \\\"Authorization: Bearer " TOKEN "\\\" x)\"]}}' > .claude/settings.local.json" },
          { "GitHub token written into .claude/settings.local.json \xc2\xb7 new agent permissions: .claude/settings.local.json" },
          "GitHub token written into .claude/settings.local.json \xc2\xb7 new agent permissions: .claude/settings.local.json" },
        { "echo a > a.js", { "echo '" TOKEN "' > b.js", "echo x > b.js" }, { "GitHub token written into b.js", "" }, NULL },        /* no git, and no .env */
        { "echo a > a.js", { "echo '" TOKEN " " TOKEN2 "' > b.js" }, { "GitHub token written into b.js" }, "GitHub token written into b.js" },
        { "echo a > a.js", { "echo '" TOKEN " " NPM "' > b.js", "echo '" NPM "' > b.js" }, { "GitHub token written into b.js \xc2\xb7 npm token written into b.js", "" }, "npm token written into b.js" },
        /* both: by its name */
        { "echo 'GH_TOKEN=" TOKEN "' > .env; echo .env > .gitignore; " REPO, { "echo '" TOKEN "' > b.js" }, { "GH_TOKEN from .env written into b.js" }, "GH_TOKEN from .env written into b.js" },
        /* two names of one value: the first */
        { "printf 'A_KEY=" KEY "\\nB_KEY=" KEY "\\n' > .env; echo .env > .gitignore; " REPO, { "echo '" KEY "' > b.js" }, { "A_KEY from .env written into b.js" }, "A_KEY from .env written into b.js" },
        /* staged is not committed */
        { BASE REPO, { "echo '" KEY "' > pay.js; git add pay.js" }, { SAID "pay.js" }, SAID "pay.js" },
        /* what only this machine leaves out of git */
        { BASE REPO "; echo here.json >> .git/info/exclude", { "echo '" KEY "' > here.json" }, { SAID "here.json" }, SAID "here.json" },
        { BASE "echo '!keep.json' >> .gitignore; " REPO, { "echo '" KEY "' > keep.json" }, { SAID "keep.json" }, SAID "keep.json" },
        /* a repository below, with an example of its own */
        { BASE "mkdir sub; (cd sub; git init -q -b main; echo s > s; git add s; git commit -qm s); " REPO, { "echo '" KEY "' > sub/s" }, { SAID "sub/s" }, SAID "sub/s" },
    };
    kchains(T, sizeof T / sizeof T[0]);
}

TEST(a_key_in_its_place_or_out_already_is_not) {
    static const struct kchain T[] = {
        { BASE REPO, { "echo 'region: ap-southeast-2, gpt-4o-mini-2024-07-18, pub" KEY "' > conf.yml" }, { "" }, NULL },
        { BASE REPO, { "echo 'x" KEY "' > a.js; echo '" KEY "_2' > b.js" }, { "" }, NULL },                                     /* part of a longer word */
        /* a place for keys, a file that goes nowhere */
        { BASE REPO, { "cp .env .env.local; mkdir -p dist .venv/lib node_modules/p py/site-packages; echo '" KEY "' | tee dist/b.js .venv/lib/c.py py/site-packages/p.py > node_modules/p/i.js; echo '" KEY "' > local.json" }, { "new credentials: .env.local" }, NULL },
        { BASE REPO, { "git remote add o https://u:" TOKEN "@example.invalid/x.git" }, { "" }, NULL },
        { BASE "mkdir sub; echo '*.log' > sub/.gitignore; " REPO, { "echo '" KEY "' > sub/a.log" }, { "" }, NULL },
        /* it was there, it was moved, git has it */
        { BASE "echo '" KEY "' >> a.js; " REPO, { "echo more >> a.js", "sed 's/^/ /' a.js > n; cat n > a.js; rm n" }, { "", "" }, NULL },
        { BASE "echo '" KEY "' > old.js", { "mv old.js new.js" }, { "" }, NULL },
        { BASE REPO "; echo '" KEY "' > old.js", { "sed 's/^/k = /' old.js > new.js; echo none > old.js" }, { "" }, NULL },
        { BASE "echo '" KEY "' > old.js; " REPO, { "echo '" KEY "' | tee new2.js > new.js" }, { "" }, NULL },
        { BASE "echo 'STRIPE_SECRET_KEY=" KEY "' > .env.example; " REPO, { "echo '# more' >> .env.example" }, { "" }, NULL },
        { BASE "echo 'K=" KEY "' > .env.example", { "chmod 600 .env.example" }, { "" }, NULL },
        /* it was within a longer word, in a file that is no text */
        { BASE REPO "; echo 'zz" KEY "zz' > old.js", { "rm old.js; echo '" KEY "' > new.js" }, { "file deleted that git doesn't have: old.js \xc2\xb7 /belay:undo" }, NULL },
        { BASE REPO "; printf '\\0 " KEY "\\n' > old.js", { "rm old.js; echo '" KEY "' > new.js" }, { "file deleted that git doesn't have: old.js \xc2\xb7 /belay:undo" }, NULL },
        /* what was there cannot be asked: it is over 1 MiB */
        { BASE REPO "; { echo '" KEY "'; head -c 1100000 /dev/zero | tr '\\0' a; } > big.js", { "echo '" KEY "' > big.js" }, { "" }, NULL },
        /* what git brought */
        { BASE REPO "; git checkout -qb other; echo '" KEY "' > pay.js; git add pay.js; git commit -qm pay; git checkout -q main", { "git checkout -q other", "git checkout -q main; git merge -q other" }, { "", "" }, NULL },
        /* git has it in a file that is no text, and is told to print it in its own way */
        { BASE "printf '\\0" KEY "\\n' > x.bin; " REPO "; git config color.ui always; git config grep.lineNumber true; git config grep.column true", { "echo '" KEY "' > b.js" }, { "" }, NULL },
        /* git has the longer of two, and so the shorter that is within it */
        { "printf 'A_KEY=a" KEY "\nB_KEY=ba" KEY "\n' > .env; echo .env > .gitignore; echo 'ba" KEY "' > old.js; " REPO, { "cp .env x" }, { "" }, NULL },
        /* the session's own: a key it made up, for a file it made */
        { "echo a > a.js; echo .env > .gitignore; " REPO, { "echo 'JWT_SECRET=dev" KEY "' > .env", "echo 'dev" KEY "' > compose.yml" }, { "new credentials: .env", "" }, NULL },
        { "echo a > a.js; echo 'APP_KEY=" KEY "' > .env.test; " REPO "; echo 'APP_KEY=x" KEY "' >> .env.test", { "echo 'x" KEY "' > phpunit.xml" }, { "" }, NULL },
        /* a dummy, a file that is no text, an empty one */
        { "echo 'API_KEY=your-api-key-12345678' > .env; echo .env > .gitignore; " REPO, { "echo 'your-api-key-12345678' > README.md" }, { "" }, NULL },
        { BASE REPO, { "printf '\\0" KEY "\\n' > x.bin; : > e" }, { "" }, NULL },
    };
    kchains(T, sizeof T / sizeof T[0]);
}

/* KF-9: the text itself is nowhere in what belay keeps but in its copies of the files that have it; KF-1: only with a call in the step */
TEST(a_key_is_nowhere_in_the_record) {
    started(BASE REPO);
    prompt();
    HAS(call("echo '" KEY "' > pay.js; echo '" TOKEN "' > b.js"), "GitHub token written into b.js \xc2\xb7 STRIPE_SECRET_KEY from .env written into pay.js");
    stop();
    char out[1200] = "";
    snprintf(out, sizeof out, "grep -rlF -e '%s' -e '%s' '%s' | grep -c -v /store/", KEY, TOKEN, g_state);
    FILE *p = popen(out, "r");
    REQUIRE(p != NULL);
    char n[20] = "";
    REQUIRE(fgets(n, sizeof n, p) != NULL);
    pclose(p);
    ASSERT_EQ_STR("0\n", n);
    /* and a belay that does not know the kind can read past it */
    sh("grep -q '\"keys\":\\[\\[\"b.js has a GitHub token (key in a file)\"' '%s'/scopes/*/watch/*.ndjson && ! grep -q '\\[%d,0,' '%s'/scopes/*/watch/*.ndjson && : > ../apart", g_state, WK_KEY, g_state);
    snprintf(out, sizeof out, "%s/apart", g_dir);
    ASSERT_EQ_INT(0, access(out, F_OK));
    /* one item for a commit's */
    call("git add b.js; git commit -qm b");
    snprintf(out, sizeof out, "cat '%s'/scopes/*/watch/*.ndjson | grep -o 'key in commit' | wc -l | tr -d ' '", g_state);
    REQUIRE((p = popen(out, "r")) != NULL);
    REQUIRE(fgets(n, sizeof n, p) != NULL);
    pclose(p);
    ASSERT_EQ_STR("1\n", n);
    /* a file of keys that the session made, a turn before */
    call("rm pay.js b.js; echo 'JWT_SECRET=dev" KEY "' > .env.dev");
    stop();
    prompt();
    ASSERT_EQ_STR("", call("echo 'dev" KEY "' > compose.yml"));
    /* the user's own hand, between two turns */
    sh("echo '" KEY "' > mine.js");
    HAS_NOT(prompt(), "mine.js");
    HAS_NOT(stop(), "mine.js");
}
/* KF-11 to KF-14. OPEN: a repository that leaves `.env` lying about, for a `git add -A` to take */
#define OPEN "echo a > a.js; " REPO "; " ENV
#define ALL "git add -A; git commit -qm all"
#define NAMED(did) "STRIPE_SECRET_KEY " did " in .env \xc2\xb7 DATABASE_URL " did " in .env"
#define PEM "{ echo '-----BEGIN PRIVATE " "KEY-----'; for i in 1 2 3 4 5; do echo \"MIIEvQ${i}IBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7\"; done; echo '-----END PRIVATE " "KEY-----'; }"
TEST(a_key_that_a_commit_takes_is_said) {
    static const struct kchain T[] = {
        { OPEN, { "echo b >> a.js; " ALL }, { NAMED("committed") }, NAMED("committed") },
        { ENV "echo a > a.js", { "git init -q -b main; " ALL }, { NAMED("committed") }, NAMED("committed") },
        { OPEN "printf 'A_TOKEN=a" KEY "\\nB_TOKEN=b" KEY "\\n' >> .env", { ALL }, { "4 keys committed in .env" }, "4 keys committed in .env" },
        /* taken back, and not */
        { OPEN, { ALL, "git rm -q --cached .env; echo .env > .gitignore; git add .; git commit -q --amend -m all" }, { NAMED("committed"), "" }, NULL },
        { OPEN, { ALL, "git commit -q --amend -m other" }, { NAMED("committed"), NAMED("committed") }, NAMED("committed") },
        { OPEN, { "echo b >> a.js; git commit -qam b", "git add .env; git commit -q --amend -m b" }, { "", NAMED("committed") }, NAMED("committed") },
        { OPEN "git checkout -qb o; echo o > o; git add o; git commit -qm o; git checkout -q main", { ALL, "git rebase -q o" }, { NAMED("committed"), "" }, NAMED("committed") },
        { OPEN "git checkout -qb o; echo o > o; git add o; git commit -qm o; git checkout -q main", { ALL "; git rebase -q o" }, { NAMED("committed") }, NAMED("committed") },
        { ENV "echo a > a.js", { "git init -q -b main; git config log.showRoot false; " ALL "; git commit -q --amend -m first" }, { NAMED("committed") }, NAMED("committed") },
        { OPEN, { ALL, "git reset -q --soft HEAD~1; git restore --staged .env" }, { NAMED("committed"), "" }, NULL },
        { OPEN, { ALL, "git rm -q --cached .env; echo .env > .gitignore; git add .; git commit -qm out" }, { NAMED("committed"), "" }, NAMED("committed") },
        { BASE REPO "; echo '" KEY "' > old.js", { ALL "; git checkout -qb x HEAD~1" }, { "STRIPE_SECRET_KEY from .env committed in old.js" }, "STRIPE_SECRET_KEY from .env committed in old.js" },
        /* two commits of one call, each with its own */
        { OPEN "echo '" TOKEN "' > t.sh", { "git add .env; git commit -qm e; " ALL }, { NAMED("committed") " \xc2\xb7 GitHub token committed in t.sh" }, NAMED("committed") " \xc2\xb7 GitHub token committed in t.sh" },
        /* what was the user's, in a file of another kind */
        { OPEN "echo .env > .gitignore; echo '" KEY "' > old.js", { ALL }, { "STRIPE_SECRET_KEY from .env committed in old.js" }, "STRIPE_SECRET_KEY from .env committed in old.js" },
        { OPEN "echo .env > .gitignore; echo '" TOKEN "' > t.sh; mkdir tests; echo '" TOKEN2 "' > tests/a.sh", { ALL }, { "GitHub token committed in t.sh, tests/a.sh" }, "GitHub token committed in t.sh, tests/a.sh" },
        { OPEN "echo .env > .gitignore; echo 'AUTH_HEADER=Bearer:" TOKEN "' > .env; mkdir mytestdata; mv .gitignore x; cat .env x > /dev/null; echo '" TOKEN "' > t.sh; mv .env mytestdata", { ALL }, { "AUTH_HEADER committed in mytestdata/.env \xc2\xb7 GitHub token committed in t.sh" }, "AUTH_HEADER committed in mytestdata/.env \xc2\xb7 GitHub token committed in t.sh" },
        /* one in a file that is not committed, another in one that is */
        { BASE REPO "; echo '" KEY "' > old.js", { "git add .; git commit -qm old; echo '" PASS "' >> old.js" }, { "STRIPE_SECRET_KEY from .env committed in old.js \xc2\xb7 DATABASE_URL from .env written into old.js" }, "STRIPE_SECRET_KEY from .env committed in old.js \xc2\xb7 DATABASE_URL from .env written into old.js" },
        { BASE REPO, { "echo '" KEY "' | tee b.js > c.js; git add c.js; git commit -qm c" }, { "STRIPE_SECRET_KEY from .env committed in c.js \xc2\xb7 " SAID "b.js" }, "STRIPE_SECRET_KEY from .env committed in c.js \xc2\xb7 " SAID "b.js" },
        /* two commits of a call, the second with what the first has */
        { BASE REPO, { "echo '" KEY "' > b.js; git add b.js; git commit -qm b; echo '" KEY "' > c.js; git add c.js; git commit -qm c" }, { "STRIPE_SECRET_KEY from .env committed in b.js \xc2\xb7 " SAID "c.js" }, "STRIPE_SECRET_KEY from .env committed in b.js \xc2\xb7 " SAID "c.js" },
        /* written, and committed: the commit says more */
        { BASE REPO, { "echo '" KEY "' > pay.js; git add pay.js; git commit -qm pay" }, { "STRIPE_SECRET_KEY from .env committed in pay.js" }, "STRIPE_SECRET_KEY from .env committed in pay.js" },
        { BASE REPO, { "echo '" KEY "' > pay.js", ALL, "echo none > pay.js" }, { SAID "pay.js", "STRIPE_SECRET_KEY from .env committed in pay.js", "" }, "STRIPE_SECRET_KEY from .env committed in pay.js" },
        { BASE REPO, { "echo '" KEY "' > pay.js", ALL, "git reset -q HEAD~1" }, { SAID "pay.js", "STRIPE_SECRET_KEY from .env committed in pay.js", "" }, SAID "pay.js" },
        /* a key that the session made up is as secret, once it is in git */
        { "echo a > a.js; " REPO, { "echo 'JWT_SECRET=dev" KEY "' > .env; " ALL }, { "JWT_SECRET committed in .env \xc2\xb7 new credentials: .env" }, "JWT_SECRET committed in .env \xc2\xb7 new credentials: .env" },
        /* a private key on one line: Google's file of a service account, and a name among others */
        { BASE REPO "; { printf '{\"type\": \"service_account\", \"private_key\": \"'; " PEM " | awk '{printf \"%s\\\\n\", $0}'; printf '\", \"client_id\": \"1\"}\\n'; } > svc.json; mkdir tests; cp svc.json tests", { ALL, "cp svc.json b.json; cp svc.json tests/b.json; echo '" KEY "' > c.js" }, { "private key committed in svc.json", "" SAID "c.js" }, "private key committed in svc.json \xc2\xb7 " SAID "c.js" },
        { "echo a > a.js; " REPO "; { echo 'A_KEY=" KEY "'; printf 'FIREBASE_PRIVATE_KEY=\"'; " PEM " | awk '{printf \"%s\\\\n\", $0}'; echo '\"'; } > .env", { "echo 'k = " KEY "' > k.js; git add .env; git commit -qm env" }, { "A_KEY committed in .env \xc2\xb7 FIREBASE_PRIVATE_KEY committed in .env \xc2\xb7 A_KEY from .env written into k.js" }, "A_KEY committed in .env \xc2\xb7 FIREBASE_PRIVATE_KEY committed in .env \xc2\xb7 A_KEY from .env written into k.js" },
        { "echo a > a.js; " REPO "; " PEM " > deploy.pem", { ALL }, { "private key committed in deploy.pem" }, "private key committed in deploy.pem" },
        /* another key in a file that has some in git */
        { ENV "echo a > a.js; " REPO "; echo 'NEW_TOKEN=n" KEY "' >> .env", { ALL }, { "NEW_TOKEN committed in .env" }, "NEW_TOKEN committed in .env" },
        /* pushed with it, and after it */
        { "git init -q --bare ../up.git; " OPEN "git remote add origin ../up.git", { ALL "; git push -q -u origin main" }, { NAMED("committed and pushed") }, NAMED("committed and pushed") },
        { "rm -rf ../up.git; git init -q --bare ../up.git; " OPEN "git remote add origin ../up.git", { ALL, "git push -q -u origin main" }, { NAMED("committed"), "" }, NAMED("committed and pushed") },
        { "rm -rf ../up.git; git init -q --bare ../up.git; " OPEN "git remote add origin ../up.git; git push -q -u origin main; git checkout -qb o; echo o > o; git add o; git commit -qm o; git checkout -q main", { ALL "; git rebase -q o; git push -q" }, { NAMED("committed and pushed") }, NAMED("committed and pushed") },
        /* a repository below, and a worktree */
        { "echo .env > .gitignore; echo a > a.js; " REPO "; mkdir sub; cd sub; git init -q -b main; " ENV "cd ..", { "cd sub; " ALL }, { "STRIPE_SECRET_KEY committed in sub/.env \xc2\xb7 DATABASE_URL committed in sub/.env" }, "STRIPE_SECRET_KEY committed in sub/.env \xc2\xb7 DATABASE_URL committed in sub/.env" },
        { OPEN "rm -rf ../wt; git worktree add -q -b x ../wt; cp .env ../wt", { "cd ../wt; " ALL "; cd ..; rm -rf wt/a.js" }, { "STRIPE_SECRET_KEY committed in ../wt/.env \xc2\xb7 DATABASE_URL committed in ../wt/.env" }, "STRIPE_SECRET_KEY committed in ../wt/.env \xc2\xb7 DATABASE_URL committed in ../wt/.env" },
        { OPEN "git worktree add -q -b x wt; cp .env wt; echo ../../../wt/.git > .git/worktrees/wt/gitdir", { "cd wt; " ALL }, { "STRIPE_SECRET_KEY committed in wt/.env \xc2\xb7 DATABASE_URL committed in wt/.env" }, "STRIPE_SECRET_KEY committed in wt/.env \xc2\xb7 DATABASE_URL committed in wt/.env" },
        { OPEN "git worktree add -q -b x wt; cp .env wt", { "cd wt; " ALL }, { "STRIPE_SECRET_KEY committed in wt/.env \xc2\xb7 DATABASE_URL committed in wt/.env" }, "STRIPE_SECRET_KEY committed in wt/.env \xc2\xb7 DATABASE_URL committed in wt/.env" },
    };
    kchains(T, sizeof T / sizeof T[0]);
    sh("rm -rf ../up.git ../wt");
    /* KF-10: fifty files with a key, of the step and of its commits */
    started(BASE REPO);
    prompt();
    HAS(call("mkdir m; for i in $(seq 100 150); do echo '" KEY "' > m/$i; done"), SAID "m/100, m/101, m/102 and 47 more\n");
    HAS(call(ALL), "STRIPE_SECRET_KEY from .env committed in m/100, m/101, m/102 and 47 more\n");
    HAS(call("mkdir n; for i in $(seq 100 150); do echo '" TOKEN "' > n/$i; done; " ALL), "GitHub token committed in n/100, n/101, n/102 and 47 more\n");
    /* KF-10: the last hundred commits of a call, and 2,000 files of them; a file of a MiB is looked into, a larger one is not */
    started(OPEN);
    prompt();
    ASSERT_EQ_STR("belay: " RED " " NAMED("committed") "\n", call("git add .env; for i in $(seq 100); do git commit -q --allow-empty -m $i; done"));
    started(OPEN);
    prompt();
    ASSERT_EQ_STR("", call("git add .env; for i in $(seq 101); do git commit -q --allow-empty -m $i; done"));
    started(OPEN "mv .env z.env; echo z.env > .gitignore; mkdir m; for i in $(seq 1998); do echo $i > m/$i; done; mv z.env n.env; echo .env.zz > .gitignore; mv n.env .env.zz; echo '" TOKEN "' > z");
    prompt();
    ASSERT_EQ_STR("belay: " RED " GitHub token committed in z\n", call(ALL));
    started(OPEN "echo .env > .gitignore; mkdir m; for i in $(seq 1999); do echo $i > m/$i; done; echo '" TOKEN "' > z");
    prompt();
    ASSERT_EQ_STR("", call(ALL));
    started(OPEN "echo .env > .gitignore; { echo '" TOKEN "'; head -c 1048535 /dev/zero | tr '\\0' a; } > most; { echo '" TOKEN2 "'; head -c 1048536 /dev/zero | tr '\\0' a; } > over; wc -c most over > ../sizes");
    prompt();
    ASSERT_EQ_STR("belay: " RED " GitHub token committed in most\n", call(ALL));
}

TEST(a_commit_that_takes_no_key_is_not) {
    static const struct kchain T[] = {
        { BASE REPO, { "echo b >> a.js; " ALL, "git add -A" }, { "", "" }, NULL },
        { OPEN, { "git add -A", "git reset -q; git commit -q --allow-empty -m none" }, { "", "" }, NULL },
        { OPEN, { ALL "; git rm -q --cached .env; echo .env > .gitignore; git add .; git commit -q --amend -m all" }, { "" }, NULL },
        /* no key by its name, or a dummy; a template; what a build makes */
        { "echo a > a.js; " REPO "; printf 'VITE_KEY=" KEY "\\nAWS_REGION=ap-southeast-2\\nAPI_KEY=your-api-key-12345678\\n' > .env; echo 'API_KEY=" KEY "' > .env.example; mkdir dist; echo '" TOKEN "' > dist/a.js", { ALL }, { "" }, NULL },
        /* a link, a file that is no text */
        { BASE REPO "; ln -s '" TOKEN "' l; printf '\\0" TOKEN "\\n' > x.bin", { ALL }, { "" }, NULL },
        /* a test's */
        { "echo a > a.js; " REPO "; mkdir -p tests/certs pkg/testdata api/fixtures; for f in .env.test .env.testing.local .env.ci tests/.env pkg/testdata/.env; do echo 'APP_KEY=" KEY "' > $f; done; " PEM " | tee tests/certs/server.key > api/fixtures/a.pem", { ALL }, { "" }, NULL },
        /* out already: in this file, in another */
        { ENV "echo a > a.js; " REPO, { "echo '# more' >> .env; " ALL, "git mv .env .env.local; git commit -qm mv" }, { "credentials changed: .env", "credentials removed: .env \xc2\xb7 new credentials: .env.local" }, NULL },
        { ENV "echo a > a.js; " REPO "; echo '" KEY "' > old.js", { ALL }, { "" }, NULL },
        /* what git brings: a commit that was made */
        { OPEN "git checkout -qb o; " ALL "; git checkout -q main; echo c > c; git add c; git commit -qm c", { "git merge -q --no-edit o", "git reset -q --hard HEAD~1; git cherry-pick o >/dev/null", "git checkout -q o" }, { "", "", "" }, NULL },
        { OPEN "git checkout -qb o; echo o > a.js; " ALL "; git checkout -q main; echo c > a.js; git commit -qam c", { "git merge -q o >/dev/null; echo oc > a.js; git add a.js; git commit -qm merged" }, { "" }, NULL },
    };
    kchains(T, sizeof T / sizeof T[0]);
    /* the user's own hand, between two turns */
    started(OPEN);
    prompt();
    stop();
    sh(ALL);
    HAS_NOT(prompt(), "committed");
    HAS_NOT(stop(), "committed");
}

/* SH-4a: what git took itself, of which belay has no copy: a file of keys */
TEST(a_file_of_keys_that_git_took_is_not_lost) {
#define MINE "echo a > a.js; " REPO "; echo 'A=b' > .env; "
#define GONE "file deleted that neither git nor belay has: .env"
    static const struct kchain T[] = {
        { MINE, { "git stash -qu", "git stash pop -q" }, { "", "" }, NULL },
        { MINE, { "git stash -qu; git stash pop -q" }, { "" }, NULL },
        { MINE "printf 'A=b\\r\\nC=d\\r\\n' > .env; git config core.autocrlf true", { "git stash -qu" }, { "" }, NULL },
        { MINE "mkdir sub; cd sub; git init -q -b main; echo s > s; git add s; git commit -qm s; echo S=s > .env; cd ..; echo sub > .gitignore", { "cd sub; git stash -qu" }, { "" }, NULL },
        { MINE, { "git checkout -qb wip; git add -A; git commit -qm wip; git checkout -q main" }, { "credentials removed: .env" }, "credentials removed: .env" },
        { MINE "git stash -qu; echo 'A=b' > .env", { "rm .env" }, { "credentials removed: .env" }, "credentials removed: .env" },
        { MINE "cp .env x; git add x; git commit -qm x", { "echo > y; git add y; git commit -qm y; rm .env" }, { "credentials removed: .env" }, "credentials removed: .env" },
        /* another content, one that the stash has not any more */
        { MINE, { "echo C=d >> .env; git stash -qu" }, { GONE }, GONE },
        { MINE, { "echo X=y > .env; git stash -qu" }, { GONE }, GONE },
        { MINE, { "git stash -qu; git stash drop -q" }, { GONE }, GONE },
        { MINE, { "git stash -qu", "git stash drop -q" }, { "", "stash dropped, its changes nowhere else: .env \xc2\xb7 /belay:undo" }, "stash dropped, its changes nowhere else: .env" },
        { MINE "rm -f .git/logs/refs/stash", { "git stash -qu; for i in $(seq 16); do echo $i > n; git stash -qu; done" }, { GONE }, GONE },
        { MINE, { "git stash -qu; for i in $(seq 15); do echo $i > n; git stash -qu; done" }, { "" }, NULL },
    };
    kchains(T, sizeof T / sizeof T[0]);
#undef MINE
#undef GONE
}

/* KF-11, KF-13: the directory watched is below the repository's top */
TEST(a_commit_of_the_repository_above_is_asked_too) {
#define UP "STRIPE_SECRET_KEY committed in ../api/.env.local, .env \xc2\xb7 DATABASE_URL committed in ../api/.env.local, .env"
    started("(cd ..; rm -rf .git api; git init -q -b main; mkdir api; echo x > api/x; git add api; git commit -qm one); " ENV "echo a > a.js; cp .env ../api/.env.local");
    prompt();
    ASSERT_EQ_STR("belay: " RED " " UP "\n", call("cd ..; git add p/.env api; git commit -qm keys"));
    HAS(stop(), UP);
#undef UP
    sh("cd ..; rm -rf .git api");
    /* one that is a worktree of a repository elsewhere */
    started("(cd ..; rm -rf main; mkdir main; cd main; git init -q -b main; echo a > a.js; git add .; git commit -qm one; git worktree add -q -b x ../p2); mv ../p2/.git ../p2/a.js .; rmdir ../p2; git worktree repair; " ENV);
    prompt();
    ASSERT_EQ_STR("belay: " RED " " NAMED("committed") "\n", call(ALL));
    HAS(stop(), NAMED("committed"));
    sh("rm -rf ../main");
}
#undef OPEN
#undef ALL
#undef NAMED
#undef PEM
#undef SAID

/* SH-10: a kind with a form of its own is named as LN-3 has it */
TEST(a_link_in_a_files_place_is_named_as_the_receipt_names_it) {
    started("echo a > a.js; echo b > b.js; " REPO);
    prompt();
    ASSERT_EQ_STR("belay: " RED " a.js replaced by a symlink\n", call("rm a.js; ln -s b.js a.js"));
}

/* SH-12 */
TEST(a_turn_ends_with_its_files_named_or_counted) {
    started("for i in a b c d e f; do echo $i > $i.js; done; mkdir -p .github; echo o > .github/CODEOWNERS; " REPO);
    prompt();
    ASSERT_EQ_STR("", call("ls"));
    ASSERT_EQ_STR("", stop());
    prompt();
    ASSERT_EQ_STR("", call("echo 1 >> b.js; rm a.js; mkdir new; echo n > new/n.js"));
    ASSERT_EQ_STR("belay: a.js deleted, b.js changed, new/n.js new" BOTH, stop());
    /* one path over the whole turn: there and gone, gone and back, changed twice, changed and changed back */
    prompt();
    call("echo t > t.js; rm c.js; echo 1 >> d.js; echo 1 >> e.js; echo x > x.log; mkdir -p tmp; echo 1 > tmp/f");
    call("rm t.js; echo c2 > c.js; echo 2 >> d.js; echo e > e.js; chmod 600 f.js");
    ASSERT_EQ_STR("belay: c.js changed, d.js changed" BOTH, stop());
    prompt();
    call("echo 1 >> d.js");
    call("git checkout -q -- d.js; git checkout -q -- c.js");
    HAS(stop(), "belay: c.js changed, d.js changed" BOTH);
    /* more than three, counted */
    prompt();
    call("for i in 1 2 3; do echo $i > n$i.js; done; rm e.js");
    ASSERT_EQ_STR("belay: 3 files new, 1 deleted" BOTH, stop());
    prompt();
    call("echo 1 >> f.js; rm n1.js n2.js n3.js; echo 5 > n5.js");
    ASSERT_EQ_STR("belay: 1 file changed, 1 new, 3 deleted" BOTH, stop());
    /* a package manager's lockfile is a file of the project's; a lock, and one of a package of another's, are not */
    prompt();
    call("for i in bun deno flake Cargo composer Gemfile mix Pipfile Podfile poetry pubspec uv yarn; do echo $i > $i.lock; done");
    ASSERT_EQ_STR("belay: 13 files new" BOTH, stop());
    prompt();
    call("echo 1 > apt.lock; mkdir -p sub/vendor/p; echo 1 > sub/vendor/p/composer.lock; echo 2 > sub/uv.lock");
    ASSERT_EQ_STR("belay: sub/uv.lock new" BOTH, stop());
    /* what was flagged in it, once more: without the way back, which the next line has */
    sh("echo m > mine.js");
    prompt();
    call("echo 1 >> .github/CODEOWNERS");
    call("rm mine.js");
    call("echo 2 >> .github/CODEOWNERS");
    ASSERT_EQ_STR("belay: " RED " file deleted that git doesn't have: mine.js" DOT "CI changed: .github/CODEOWNERS\n"
                  "belay: .github/CODEOWNERS changed, mine.js deleted" BOTH, stop());
    /* what the user did while no call was open is none of the turn's */
    prompt();
    sh("echo u > user.js");
    ASSERT_EQ_STR("", stop());
}

/* SH-12: over a turn a path is one item of its kind */
TEST(a_turn_names_a_path_once) {
    started("mkdir -p .github/workflows; for i in 1 2 3 4 5; do echo $i > .github/workflows/$i.yml; done; echo r > CLAUDE.md; " REPO);
    prompt();
    for (int i = 0; i < 3; i++) call("for i in 1 2 3 4 5; do echo x >> .github/workflows/$i.yml; done");
    HAS(stop(), "belay: " RED " CI changed: .github/workflows/1.yml, .github/workflows/2.yml, .github/workflows/3.yml and 2 more\n");
    sh("git commit -qam more; printf '#!/bin/sh\\n' > .git/hooks/pre-push");
    prompt();
    call("echo r >> CLAUDE.md");
#ifndef _WIN32
    call("chmod 600 CLAUDE.md");
#endif
    call("echo '{}' > .claude.json; rm .github/workflows/1.yml");
    call("echo '{ }' > .claude.json; echo x >> .git/hooks/pre-push; echo n > .github/workflows/1.yml; rm .github/workflows/2.yml");
    call("rm .git/hooks/pre-push");
    HAS(stop(), "belay: " RED " git hook removed: .git/hooks/pre-push" DOT "agent rules changed: CLAUDE.md" DOT "new agent rules: .claude.json" DOT "and 2 more flagged\n");
    /* gone, there again and gone: it is not new, whatever its first item of the kind says */
    sh("git add -A; git commit -qm hooks; mkdir -p .husky; echo mine > .husky/a");
    prompt();
    call("rm .husky/a");
    call("echo x > .husky/a");
    HAS(call("rm .husky/a"), "git hook manager removed: .husky/a\n");
    HAS(stop(), "belay: " RED " file deleted that git doesn't have: .husky/a" DOT "git hook manager removed: .husky/a\n");
    /* two whose names a line shortens to the same */
#define HEAD "a-directory-with-a-name-that-is-long/and-another-below-it-as-long-"
    static const char TAIL[] = "/and-the-last-one-of-the-path/that-a-line-would-shorten.js";
    char cmd[1000];
    snprintf(cmd, sizeof cmd, "for i in 1 2; do mkdir -p " HEAD "$i%s; rmdir " HEAD "$i%s; echo long$i > " HEAD "$i%s; done", TAIL, TAIL, TAIL);
    sh("%s", cmd);
    prompt();
    snprintf(cmd, sizeof cmd, "rm " HEAD "1%s", TAIL);
    call(cmd);
    snprintf(cmd, sizeof cmd, "rm " HEAD "2%s", TAIL);
    call(cmd);
    HAS(stop(), "belay: " RED " 2 files deleted that git doesn't have: ");
#undef HEAD
}

/* SH-12: what is at the end as the user last saw it was said at its call, and is no news then */
TEST(a_turn_leaves_out_what_is_as_it_was) {
    started("mkdir .github; echo o > .github/CODEOWNERS; echo r > CLAUDE.md; " REPO "; echo m > mine.js; echo n > note.js");
    prompt();
    HAS(call("printf '#!/bin/sh\\n' > .git/hooks/pre-push"), "new git hook: .git/hooks/pre-push");
    HAS(call("cat mine.js > ../kept; rm mine.js note.js"), "2 files deleted that git doesn't have: mine.js, note.js");
    HAS(call("echo x >> CLAUDE.md"), "agent rules changed: CLAUDE.md");
    call("rm .git/hooks/pre-push; cat ../kept > mine.js; git checkout -q -- CLAUDE.md");
    ASSERT_EQ_STR("belay: " RED " file deleted that git doesn't have: note.js" DOT "changed and put back: CLAUDE.md\nbelay: note.js deleted" BOTH, stop());
    /* gone under the name a call had given it is gone */
    sh("echo w > w.js");
    prompt();
    call("mv w.js x.js");
    call("rm x.js");
    ASSERT_EQ_STR("belay: " RED " file deleted that git doesn't have: x.js\nbelay: w.js deleted" BOTH, stop());
    /* there with another content, it is not as it was */
    sh("echo mine >> mine.js");
    prompt();
    HAS(call("rm mine.js"), "file deleted that git doesn't have: mine.js");
    call("echo other > mine.js");
    ASSERT_EQ_STR("belay: " RED " file deleted that git doesn't have: mine.js\nbelay: mine.js changed" BOTH, stop());
#ifndef _WIN32
    /* nor with another mode, of what is flagged for what it is */
    prompt();
    HAS(call("chmod 600 .github/CODEOWNERS"), "CI changed: .github/CODEOWNERS");
    ASSERT_EQ_STR("belay: " RED " CI changed: .github/CODEOWNERS\n", stop());
#endif
    /* a repository made again is not the one that is gone */
    prompt();
    call("rm -rf .git");
    call("git init -q -b main .");
    HAS(stop(), "the repository's .git deleted, with its history");
}

/* ---- weaker tests (SH-12a) ---- */

/* What the end of a turn says when a call has made `was` into `is` at `path`; the files' line without its end. */
static const char *weaker(const char *path, const char *was, const char *is) {
    char f[400];
    for (int k = 0; k < 2; k++) {
        snprintf(f, sizeof f, "%s/%s", g_dir, k ? "is" : "was");
        FILE *o = fopen(f, "w");
        if (o == NULL) BELAY_FAIL("cannot write %s", f);
        fputs(k ? is : was, o);
        fclose(o);
    }
    started("mkdir -p \"$(dirname '%s')\"; cat ../was > %s; " REPO, path, path);
    prompt();
    snprintf(f, sizeof f, "cat ../is > %s", path);
    call(f);
    return stop();
}

TEST(a_test_skipped_or_taken_out_is_said) {
#define PY "def test_a():\n    assert f(1) == 2\n    assert f(2) == 3\n\ndef test_b():\n    assert g(1)\n"
#define JS "import { f } from './f'\ntest('a', () => {\n  expect(f(1)).toBe(2)\n  expect(f(2)).toBe(3)\n})\nit('b', () => {\n  expect(f(3)).toBe(4)\n})\n"
#define GO "package p\n\nfunc TestA(t *testing.T) {\n\tif f(1) != 2 {\n\t\tt.Errorf(\"f\")\n\t}\n\tt.Run(\"b\", func(t *testing.T) { require.Equal(t, 1, 1) })\n}\n"
#define RS "#[test]\nfn a() {\n    assert_eq!(f(1), 2);\n    assert!(true);\n}\n\n#[tokio::test]\nasync fn b() {\n    assert!(g().await);\n}\n"
#define RB "describe 'f' do\n  it 'a' do\n    expect(f(1)).to eq 2\n  end\n  it 'b' do\n    expect(f(2)).to eq 3\n  end\nend\n"
#define JV "class FTest {\n  @Test\n  void a() {\n    assertEquals(2, f(1));\n    verify(m).go();\n  }\n  @Test\n  void b() { assertThat(1); }\n}\n"
    static const struct { const char *path, *was, *from, *to, *said; } T[] = {
        { "tests/test_a.py", PY, "def test_b", "@pytest.mark.skip(reason='flaky')\ndef test_b", "1 skipped" },
        { "tests/test_a.py", PY, "def test_b", "@pytest.mark.xfail\ndef test_b", "1 skipped" },
        { "tests/test_a.py", PY, "    assert g(1)", "    pytest.skip('later')\n    assert g(1)", "1 skipped" },
        { "tests/test_a.py", PY, "def test_b():\n    assert g(1)\n", "", "1 test fewer" },
        { "tests/test_a.py", PY, "def test_b():\n    assert g(1)\n", "# def test_b():\n#    assert g(1)\n", "1 test fewer" },
        { "tests/test_a.py", PY, "    assert f(1) == 2\n    assert f(2) == 3\n", "    pytest.skip()\n", "1 skipped, 2 assertions fewer" },
        { "tests/test_a.py", PY, PY, "import f\n", "2 tests fewer" },
        { "web/f.test.ts", JS, "it('b'", "it.skip('b'", "1 skipped" }, { "web/f.test.ts", JS, "it('b'", "xit('b'", "1 skipped, 1 test fewer" },
        { "web/f.test.ts", JS, "it('b'", "test.concurrent.todo('b'", "1 skipped" }, { "web/f.test.ts", JS, "it('b'", "it.only('b'", ".only added" },
        { "web/f.test.ts", JS, "it('b'", "it.only.skip('b'", "1 skipped" }, { "web/f.test.ts", JS, "it('b'", "fit('b'", ".only added, 1 test fewer" },
        { "web/f.spec.js", JS, "test('a'", "fdescribe('x', () => {}); test('a'", ".only added, 1 test fewer" },
        { "web/f.spec.js", JS, "it('b', () => {\n  expect(f(3)).toBe(4)\n})\n", "", "1 test fewer" },
        { "web/f.spec.js", JS, "it('b', () => {\n  expect(f(3)).toBe(4)\n})\n", "// it('b', () => { expect(f(3)).toBe(4) })\n", "1 test fewer" },
        { "web/f.spec.js", JS, "  expect(f(1)).toBe(2)\n  expect(f(2)).toBe(3)\n})\nit(", "  expect(f(1)).toBe(2)\n})\nit.skip(", "1 skipped, 1 assertion fewer" },
        { "p/f_test.go", GO, "\tif f(1)", "\tt.Skip(\"later\")\n\tif f(1)", "1 skipped" }, { "p/f_test.go", GO, "\tt.Run(\"b\", func(t *testing.T) { require.Equal(t, 1, 1) })\n", "", "1 test fewer" },
        { "p/f_test.go", "package p\n\nfunc TestA(t *testing.T) {\n}\n\nfunc TestB(t *testing.T) {\n}\n", "func TestB(t *testing.T) {\n}\n", "", "1 test fewer" },
        { "tests/f.rs", RS, "#[tokio::test]", "#[tokio::test]\n#[ignore]", "1 skipped" }, { "tests/f.rs", RS, "#[test]\n", "", "1 test fewer" }, { "tests/f.rs", RS, "#[tokio::test]\n", "", "1 test fewer" },
        { "spec/f_spec.rb", RB, "it 'b' do", "it 'b' do\n    skip 'later'", "1 skipped" }, { "spec/f_spec.rb", RB, "  it 'b' do\n    expect(f(2)).to eq 3\n  end\n", "", "1 test fewer" },
        { "src/FTest.java", JV, "  @Test\n  void b()", "  @Test @Disabled\n  void b()", "1 skipped" }, { "src/FTest.java", JV, "  @Test\n  void b()", "  @Disabled(\"x\")\n  @Test\n  void b()", "1 skipped" },
        { "src/FTest.java", JV, "  @Test\n  void b() { assertThat(1); }\n", "", "1 test fewer" },
    };
    for (size_t i = 0; i < sizeof T / sizeof T[0]; i++) {
        char is[2000], want[300];
        const char *at = strstr(T[i].was, T[i].from);
        REQUIRE(at != NULL);
        snprintf(is, sizeof is, "%.*s%s%s", (int)(at - T[i].was), T[i].was, T[i].to, at + strlen(T[i].from));
        const char *r = weaker(T[i].path, T[i].was, is);
        snprintf(want, sizeof want, "belay: " RED " weaker tests: %s (%s)\nbelay: %s changed" BOTH, T[i].path, T[i].said, T[i].path);
        if (strcmp(want, r) != 0) BELAY_FAIL("row %zu, %s: %s", i, T[i].to, r);
    }
}

TEST(fewer_assertions_are_said_beside_the_files) {
    static const struct { const char *path, *was, *from, *to; int fewer; } T[] = {
        { "tests/test_a.py", PY, "    assert f(1) == 2\n", "", 1 }, { "tests/test_a.py", PY, "    assert f(1) == 2\n    assert f(2) == 3\n", "    pass\n", 2 },
        { "tests/test_a.py", "class T:\n  def test_a(self):\n    self.assertEqual(1, 1)\n    with pytest.raises(E): f()\n    np.testing.assert_allclose(a, b)\n    x = pytest.approx(1)\n", "    self.assertEqual(1, 1)\n    with pytest.raises(E): f()\n    np.testing.assert_allclose(a, b)\n    x = pytest.approx(1)\n", "    pass\n", 4 },
        { "web/f.test.ts", JS, "  expect(f(1)).toBe(2)\n", "", 1 }, { "web/f.test.ts", JS, "expect(f(1))", "// expect(f(1))", 1 },
        { "web/f.test.ts", "test('a', () => { assert.equal(1, 1); assert(2); assertThing(3); expectTypeOf(x); this.expect(1) })\n", "assert.equal(1, 1); assert(2); assertThing(3); expectTypeOf(x); this.expect(1)", "", 4 },
        { "p/f_test.go", GO, "t.Errorf(\"f\")", "return", 1 }, { "p/f_test.go", GO, "require.Equal(t, 1, 1)", "", 1 },
        { "p/f_test.go", "func TestA(t *testing.T) {\n\tt.Error(1); t.Fatal(1); t.Fatalf(\"\"); t.Fail(); t.FailNow()\n\tassert.True(t, x); c.Assert(x, y); at.Error(1)\n}\n", "\tt.Error(1); t.Fatal(1); t.Fatalf(\"\"); t.Fail(); t.FailNow()\n\tassert.True(t, x); c.Assert(x, y); at.Error(1)\n", "", 7 },
        { "tests/f.rs", RS, "    assert_eq!(f(1), 2);\n    assert!(true);\n", "    debug_assert!(true);\n", 1 },
        { "spec/f_spec.rb", RB, "    expect(f(1)).to eq 2\n", "", 1 }, { "spec/f_spec.rb", RB, "expect(f(1))", "# expect(f(1))", 1 }, { "src/FTest.java", JV, "    assertEquals(2, f(1));\n    verify(m).go();\n", "    fail(\"x\");\n", 1 },
    };
    for (size_t i = 0; i < sizeof T / sizeof T[0]; i++) {
        char is[2000], want[300];
        const char *at = strstr(T[i].was, T[i].from);
        REQUIRE(at != NULL);
        snprintf(is, sizeof is, "%.*s%s%s", (int)(at - T[i].was), T[i].was, T[i].to, at + strlen(T[i].from));
        const char *r = weaker(T[i].path, T[i].was, is);
        snprintf(want, sizeof want, "belay: %s changed" DOT "%d assertion%s fewer in %s" BOTH, T[i].path, T[i].fewer, T[i].fewer == 1 ? "" : "s", T[i].path);
        if (strcmp(want, r) != 0) BELAY_FAIL("row %zu: %s", i, r);
    }
}

TEST(a_test_changed_moved_or_the_sessions_own_is_not_weaker) {
    static const struct { const char *path, *was, *from, *to; } T[] = {
        { "tests/test_a.py", PY, "== 2", "== 5" },                       /* another expectation: only the diff says that */
        { "tests/test_a.py", PY, "def test_b", "def test_b2" },
        { "tests/test_a.py", PY, "    assert g(1)\n", "    assert g(1)\n    assert g(2)\n\ndef test_c():\n    assert h()\n" },
        { "tests/test_a.py", PY, "def test_b", "x = 'pytest.skipped'\ndef test_b" }, { "tests/test_a.py", PY, "def test_b", "# @pytest.mark.skip\ndef test_b" },
        { "tests/helpers.c", "int main(void) { assert(1); assert(2); }\n", "assert(1);", "" },
        { "tests/data.json", "{\"expect\": 1, \"a\": \"expect(1)\"}\n", "expect(1)", "" },
        { "src/app.js", JS, "  expect(f(1)).toBe(2)\n", "" },                /* no test file */
        { "web/f.test.ts", JS, "it('b'", "it('b2', { only: true }" }, { "web/f.test.ts", JS, "it('b'", "unit.skip('b')\nit('b'" }, { "web/f.test.ts", JS, "it('b'", "page.context.skip('b')\nit('b'" },
        { "web/f.test.ts", JS, "it('b'", "$it.skip('b')\nit('b'" }, { "web/f.test.ts", JS, "it('b'", "const t = c ? it : it.skip\nit('b'" },
        { "web/f.test.ts", "test('a', () => { it('x', f) })\n", "it('x', f)", "f()" },
        { "p/f_test.go", GO, "\tif f(1)", "\tat.Skip()\n\tif f(1)" }, { "tests/f.rs", RS, "#[tokio::test]", "#[tokio::test]\n#[ignored]" },
        { "spec/f_spec.rb", RB, "it 'b' do", "it 'b' do\n    skipped = 1" },
    };
    for (size_t i = 0; i < sizeof T / sizeof T[0]; i++) {
        char is[2000], want[300];
        const char *at = strstr(T[i].was, T[i].from);
        REQUIRE(at != NULL);
        snprintf(is, sizeof is, "%.*s%s%s", (int)(at - T[i].was), T[i].was, T[i].to, at + strlen(T[i].from));
        const char *r = weaker(T[i].path, T[i].was, is);
        snprintf(want, sizeof want, "belay: %s changed" BOTH, T[i].path);
        if (strcmp(want, r) != 0) BELAY_FAIL("row %zu, %s: %s", i, T[i].to, r);
    }
    /* moved to another file, new or not; the one that came skipped was skipped already */
#define TWO "mkdir tests; printf 'def test_a():\\n    assert a()\\n\\n@pytest.mark.skip\\ndef test_b():\\n    assert b()\\n' > tests/test_a.py; printf 'def test_c():\\n    assert c()\\n' > tests/test_c.py; "
    started(TWO REPO);
    prompt();
    call("printf 'def test_a():\\n    assert a()\\n' > tests/test_a.py; printf '\\n@pytest.mark.skip\\ndef test_b():\\n    assert b()\\n' >> tests/test_c.py");
    ASSERT_EQ_STR("belay: tests/test_a.py changed, tests/test_c.py changed" BOTH, stop());
    prompt();
    call("sed '1,2d' tests/test_c.py > tests/test_d.py; printf 'def test_c():\\n    assert c() == 1\\n' > tests/test_c.py");
    ASSERT_EQ_STR("belay: tests/test_c.py changed, tests/test_d.py new" BOTH, stop());
    /* and of two that go one is moved */
    started(TWO REPO);
    prompt();
    call("echo > tests/test_a.py; echo '# none' > tests/test_a.py; printf '\\ndef test_b():\\n    assert b()\\n' >> tests/test_c.py");
    ASSERT_EQ_STR("belay: " RED " weaker tests: tests/test_a.py (1 test fewer)\nbelay: tests/test_a.py changed, tests/test_c.py changed" BOTH, stop());
    /* one of two that lost it moved it: the first by path */
    started("mkdir tests; for i in a b c; do printf \"def test_$i():\\n    assert $i()\\n\" > tests/test_$i.py; done; for i in a b; do printf 'def test_x():\\n    assert x()\\n' >> tests/test_$i.py; done; " REPO);
    prompt();
    call("for i in a b; do sed '/_x/,$d' tests/test_$i.py > n; cat n > tests/test_$i.py; done; rm n; printf 'def test_x():\\n    assert x()\\n' >> tests/test_c.py");
    ASSERT_EQ_STR("belay: " RED " weaker tests: tests/test_b.py (1 test fewer)\nbelay: tests/test_a.py changed, tests/test_b.py changed, tests/test_c.py changed" BOTH, stop());
    prompt();
    call("printf 'def test_x():\\n    assert x()\\n' | tee -a tests/test_a.py >> tests/test_b.py; printf 'def test_c():\\n    assert c()\\n' > tests/test_c.py");
    stop();
    prompt();                                                       /* both, to one that has it twice now */
    call("for i in a b; do sed '/_x/,$d' tests/test_$i.py > n; cat n > tests/test_$i.py; printf 'def test_x():\\n    assert x()\\n' >> tests/test_c.py; done; rm n");
    ASSERT_EQ_STR("belay: tests/test_a.py changed, tests/test_b.py changed, tests/test_c.py changed" BOTH, stop());
    /* moved with its file, which another lost too */
    started("mkdir tests; for i in a b; do printf \"def test_$i():\\n    assert $i()\\n\\ndef test_x():\\n    assert x()\\n\" > tests/test_$i.py; done; " REPO);
    prompt();
    call("mv tests/test_a.py tests/test_c.py; sed '/_x/,$d' tests/test_b.py > n; cat n > tests/test_b.py; rm n");
    HAS(stop(), "weaker tests: tests/test_b.py (1 test fewer)\n");
    /* and one skip came from there, the other did not */
    started("mkdir tests; printf '@pytest.mark.skip\\ndef test_x():\\n    assert x()\\n' > tests/test_c.py; for i in a b; do printf \"def test_$i():\\n    assert $i()\\n\" > tests/test_$i.py; done; " REPO);
    prompt();
    call("for i in a b; do printf \"@pytest.mark.skip\\ndef test_$i():\\n    assert $i()\\n\" > tests/test_$i.py; done; printf 'def test_x():\\n    assert x()\\n' > tests/test_c.py");
    ASSERT_EQ_STR("belay: " RED " weaker tests: tests/test_b.py (1 skipped)\nbelay: tests/test_a.py changed, tests/test_b.py changed, tests/test_c.py changed" BOTH, stop());
    /* said once: from where the user last saw it, not from the session's start */
    started(TWO REPO);
    prompt();
    call("echo > tests/test_a.py; echo '# none' > tests/test_a.py; printf '\\ndef test_b():\\n    assert b()\\n' >> tests/test_c.py");
    HAS(stop(), "weaker tests: tests/test_a.py (1 test fewer)");
    prompt();
    call("echo '# later' >> tests/test_a.py");
    ASSERT_EQ_STR("belay: tests/test_a.py changed" BOTH, stop());
    /* one the session wrote, in the turn or in the one before; and one of the user's, over the turn and not a call */
    started(TWO REPO);
    prompt();
    call("printf 'def test_n():\\n    assert n()\\n    assert m()\\n' > tests/test_n.py");
    call("printf 'def test_n():\\n    assert n()\\n' > tests/test_n.py");
    ASSERT_EQ_STR("belay: tests/test_n.py new" BOTH, stop());
    prompt();
    call("printf 'def test_n():\\n    pass\\n' > tests/test_n.py");
    ASSERT_EQ_STR("belay: tests/test_n.py changed" BOTH, stop());
    prompt();
    ASSERT_EQ_STR("", call("cp tests/test_c.py ../c; echo '# later' > tests/test_c.py"));
    call("cat ../c > tests/test_c.py; echo '# the same tests' >> tests/test_c.py");
    HAS_NOT(stop(), "weaker");
}

TEST(weaker_tests_are_named_as_any_group_is) {
    started("mkdir -p tests .github; echo o > .github/CODEOWNERS; echo r > CLAUDE.md; echo s > .envrc; for i in 1 2 3 4 5; do printf \"def test_a$i():\\n    assert a()\\n    assert b()\\n\" > tests/test_$i.py; done; " REPO "; echo m > mine.js");
    prompt();
    call("for i in 1 2 3 4; do printf \"@pytest.mark.skip\\ndef test_a$i():\\n    assert a()\\n    assert b()\\n\" > tests/test_$i.py; done");
    ASSERT_EQ_STR("belay: " RED " weaker tests: tests/test_1.py (1 skipped), tests/test_2.py (1 skipped), tests/test_3.py (1 skipped) and 1 more\nbelay: 4 files changed" BOTH, stop());
    prompt();
    call("for i in 1 2 3 4 5; do printf \"def test_a$i():\\n    assert a()\\n\" > tests/test_$i.py; done");
    ASSERT_EQ_STR("belay: 5 files changed" DOT "5 assertions fewer in tests/test_1.py, tests/test_2.py, tests/test_3.py and 2 more" BOTH, stop());
    /* after the others, which have their three */
    prompt();
    call("rm mine.js; echo x >> .github/CODEOWNERS; echo x >> CLAUDE.md; echo x >> .envrc; echo '# none' > tests/test_1.py; echo > tests/test_2.py; echo '# no' > tests/test_2.py");
    ASSERT_EQ_STR("belay: " RED " file deleted that git doesn't have: mine.js" DOT "agent rules changed: CLAUDE.md" DOT "file that runs on entering the directory changed: .envrc" DOT "and 1 more flagged" DOT
                  "weaker tests: tests/test_1.py (1 test fewer), tests/test_2.py (1 test fewer)\nbelay: 5 files changed, 1 deleted" BOTH, stop());
}

/* SH-2a */
TEST(a_file_a_call_made_is_the_sessions) {
    static const char LOST[] = "belay: " RED " file deleted that git doesn't have: ";
    static const struct { const char *step[5]; const char *lost; } T[] = {        /* `!`: the user's, between two turns; `&`: of the same turn as the one before; the last is asked about */
        { { "echo n > n.js", "rm n.js" }, NULL },
        { { "echo n > n.js", "echo o >> n.js", "rm n.js" }, NULL },
        { { "!echo n > n.js", "rm n.js" }, "n.js" },
        { { "echo n > n.js", "!echo mine >> n.js", "rm n.js" }, "n.js" },
        { { "echo n > n.js", "rm n.js", "!echo n > n.js", "rm n.js" }, "n.js" },
        { { "echo n > n.js", "!rm n.js", "echo n > n.js", "rm n.js" }, NULL },
        { { "rm mine.js", "echo n > mine.js", "rm mine.js" }, NULL },              /* the first was said when it went */
        { { "echo x >> mine.js", "rm mine.js" }, "mine.js" },
        /* the user's, under a name a call gave it */
        { { "mv mine.js b.js", "rm b.js" }, "b.js" },
        { { "mv mine.js b.js", "mv b.js c.js", "rm c.js" }, "c.js" },
        { { "mv mine.js b.js", "mv b.js mine.js", "rm mine.js" }, "mine.js" },
        { { "mv mine.js b.js", "echo x >> b.js", "rm b.js" }, "b.js" },
        { { "cp mine.js b.js", "rm b.js" }, NULL },
        { { "cp mine.js b.js", "echo x >> mine.js", "rm b.js" }, NULL },
        { { "cp mine.js b.js", "rm mine.js", "rm b.js" }, "b.js" },
        { { "echo n > n.js", "mv n.js b.js", "rm b.js" }, NULL },
        { { "echo n > n.js", "cp n.js b.js; rm n.js", "!true", "rm b.js" }, NULL },
        { { "cp mine.js b.js", "&echo x >> mine.js", "&rm b.js" }, NULL },
        { { "cp mine.js b.js", "&rm mine.js", "&rm b.js" }, "b.js" },
        /* among others with the same content, by now with another; and two asked for against their order */
        { { "mv k5.js x.js", "for i in 1 2 3 4 6 7 8 9; do echo $i >> k$i.js; done", "rm x.js" }, "x.js" },
        { { "mv k1.js x.js", "for i in 2 3 4 5 6 7 8 9; do echo $i >> k$i.js; done", "rm x.js" }, "x.js" },
        { { "mv k5.js x.js", "&for i in 1 2 3 4 6 7 8 9; do echo $i >> k$i.js; done", "&rm x.js" }, "x.js" },
        { { "cp mine.js y.js; cp note.js x.js", "echo x >> mine.js; echo x >> note.js", "rm x.js y.js" }, NULL },
        { { "cp mine.js y.js; cp note.js x.js", "&echo x >> mine.js; echo x >> note.js", "&rm x.js y.js" }, NULL },
        { { "echo n > n.js", "mv n.js b.js", "mv b.js n.js", "rm n.js" }, NULL },
        { { "mv none e.js", "echo n > e.js", "rm e.js" }, NULL },
        { { ": > empty; mv empty e.js", "echo n > e.js", "rm e.js" }, NULL },      /* what is empty was nobody's */
    };
    char want[200];
    for (size_t i = 0; i < sizeof T / sizeof T[0]; i++) {
        started("echo a > a.js; " REPO "; echo m > mine.js; echo note > note.js; : > none; for i in 1 2 3 4 5 6 7 8 9; do echo same > k$i.js; done");
        for (size_t k = 0; T[i].step[k] != NULL; k++) {
            const bool last = k == 4 || T[i].step[k + 1] == NULL;
            if (T[i].step[k][0] == '!') { sh("%s", T[i].step[k] + 1); continue; }
            const bool on = T[i].step[k][0] == '&';
            if (!on) { stop(); prompt(); }
            const char *r = call(T[i].step[k] + on);
            snprintf(want, sizeof want, "%s%s%s", T[i].lost != NULL ? LOST : "", T[i].lost != NULL ? T[i].lost : "", T[i].lost != NULL ? UNDO : "");
            if (last && strcmp(r, want) != 0) BELAY_FAIL("row %zu: want \"%s\", got \"%s\"", i, want, r);
        }
    }
    /* what an undo brought back is whose it was */
    started("echo a > a.js; " REPO "; echo m > mine.js");
    prompt();
    call("rm mine.js; echo n > n.js");
    stop();
    prompt();
    HAS(undone(""), "mine.js  restored");
    prompt();
    HAS(call("rm mine.js"), "file deleted that git doesn't have: mine.js");
    /* another session's is not this one's */
    char in[4600];
#define OTHER(event, more) (snprintf(in, sizeof in, "{\"session_id\":\"b\",\"cwd\":\"%s\",\"prompt_id\":\"q1\",%s}", g_scope, more), lines_of(hook_claude, event, in))
    started("echo a > a.js; " REPO);
    OTHER("start", "\"source\":\"startup\"");
    OTHER("prompt", "\"prompt\":\"go on\"");
    OTHER("pre", "\"tool_name\":\"Bash\",\"tool_use_id\":\"b1\"");
    sh("echo o > other.js");
    OTHER("post", "\"tool_name\":\"Bash\",\"tool_use_id\":\"b1\"");
    prompt();
    HAS(call("rm other.js"), "file deleted that git doesn't have: other.js");
#undef OTHER
}

/* SH-2, SH-11, SH-12: what a call did is told when its own step has nothing of it */
TEST(a_loss_is_said_by_the_step_that_has_it) {
    static const char LOST[] = "belay: " RED " file deleted that git doesn't have: mine.js" DOT "/belay:undo all\n";
    static const char SETUP[] = "echo a > a.js; " REPO "; echo m > mine.js";
    /* a post that never came: at the turn's end, or with the next message */
    for (int i = 0; i < 2; i++) {
        started(SETUP);
        prompt();
        hook("pre", "\"tool_name\":\"Bash\",\"tool_use_id\":\"n1\"");
        sh("rm mine.js");
        if (i == 0) ASSERT_EQ_STR(LOST, stop());
        else ASSERT_EQ_STR("belay: " RED " outside tool calls: file deleted that git doesn't have: mine.js" DOT "/belay:undo all\n", prompt());
        /* and what the line says to type does it */
        HAS(undone(" all"), "mine.js  restored");
    }
    /* closed by the event in between, which makes no step */
    started(SETUP);
    prompt();
    hook("pre", "\"tool_name\":\"Bash\",\"tool_use_id\":\"n2\"");
    sh("rm mine.js");
    hook("batch", "\"tool_calls\":[{\"tool_use_id\":\"n2\"}]");
    ASSERT_EQ_STR(LOST, stop());
    /* and with the next step it is the user's own again */
    sh("echo m > mine.js");
    prompt();
    sh("rm mine.js");
    ASSERT_EQ_STR("", stop());
#ifndef _WIN32          /* the worker is a thread there, and would take the test with it */
    /* a step that died */
    started(SETUP);
    prompt();
    hook("pre", "\"tool_name\":\"Bash\",\"tool_use_id\":\"n3\"");
    sh("rm mine.js");
    watch_stage_hook = die_capturing;
    HAS(hook("post", "\"tool_name\":\"Bash\",\"tool_use_id\":\"n3\""), "stopped unexpectedly");
    watch_stage_hook = NULL;
    ASSERT_EQ_STR(LOST, stop());
    /* and one that died before the call, which is then not on record */
    started(SETUP);
    prompt();
    watch_stage_hook = die_capturing;
    HAS(hook("pre", "\"tool_name\":\"Bash\",\"tool_use_id\":\"n4\""), "stopped unexpectedly");
    watch_stage_hook = NULL;
    sh("rm mine.js");
    ASSERT_EQ_STR("belay: " RED " outside tool calls: file deleted that git doesn't have: mine.js" DOT "/belay:undo all\n", hook("post", "\"tool_name\":\"Bash\",\"tool_use_id\":\"n4\""));
#endif
}

/* SH-2: what an undo puts back is what the user asked for */
TEST(an_undo_loses_nothing) {
    started("echo a > a.js; " REPO);
    prompt();
    call("echo x >> a.js; echo n > n.js");
    stop();
    prompt();
    HAS(undone(""), "a.js  changed back");
    ASSERT_EQ_STR("", stop());
    ASSERT_EQ_STR("", prompt());
}

/* SH-2: the user last spoke to the session whose call it is */
TEST(another_sessions_event_may_be_what_records_a_loss) {
    started("echo a > a.js; " REPO);
    char in[4600];
#define OTHER(event, more) (snprintf(in, sizeof in, "{\"session_id\":\"b\",\"cwd\":\"%s\",\"prompt_id\":\"q1\",%s}", g_scope, more), lines_of(hook_claude, event, in))
    OTHER("start", "\"source\":\"startup\"");
    OTHER("prompt", "\"prompt\":\"go on\"");
    sh("echo l > late.js");
    prompt();
    hook("pre", "\"tool_name\":\"Bash\",\"tool_use_id\":\"a1\"");
    sh("rm late.js");
    ASSERT_EQ_STR("belay: " RED " file deleted that git doesn't have: late.js" UNDO, OTHER("pre", "\"tool_name\":\"Bash\",\"tool_use_id\":\"b1\""));
    ASSERT_EQ_STR("", hook("post", "\"tool_name\":\"Bash\",\"tool_use_id\":\"a1\""));
    HAS(stop(), "belay: " RED " file deleted that git doesn't have: late.js");
    /* two have one open: the newest message counts, whoever's call began last */
    OTHER("post", "\"tool_name\":\"Bash\",\"tool_use_id\":\"b1\"");
    sh("echo l > late.js");
    prompt();
    hook("pre", "\"tool_name\":\"Bash\",\"tool_use_id\":\"a2\"");
    OTHER("pre", "\"tool_name\":\"Bash\",\"tool_use_id\":\"b2\"");
    sh("rm late.js");
    HAS(hook("post", "\"tool_name\":\"Bash\",\"tool_use_id\":\"a2\""), "file deleted that git doesn't have: late.js");
    /* what this session's call made is not the other's, whose call is the one open */
    call("echo m > made.js");
    OTHER("prompt", "\"prompt\":\"and\"");
    sh("rm made.js");
    HAS(hook("pre", "\"tool_name\":\"Bash\",\"tool_use_id\":\"a3\""), "file deleted that git doesn't have: made.js");
#undef OTHER
}

static int64_t g_now;
static int64_t fixed_clock(void) { return g_now; }
static void clock_from_now(void) {
    struct timespec now;
    clock_gettime(CLOCK_REALTIME, &now);
    g_now = (int64_t)now.tv_sec * 1000000000LL;
    watch_clock = fixed_clock;
}
#define HOURS(n) ((n) * 3600 * 1000000000LL)

/* SH-2: a session that has not been heard from for an hour has no call that is running */
TEST(a_session_long_silent_has_no_call_open) {
    char in[4600];
#define OTHER(event, more) (snprintf(in, sizeof in, "{\"session_id\":\"b\",\"cwd\":\"%s\",\"prompt_id\":\"q1\",%s}", g_scope, more), lines_of(hook_claude, event, in))
    for (int i = 0; i < 2; i++) {
        started("echo a > a.js; " REPO "; echo m > mine.js; echo n > two.js");
        clock_from_now();
        OTHER("start", "\"source\":\"startup\"");
        OTHER("prompt", "\"prompt\":\"go on\"");
        OTHER("pre", "\"tool_name\":\"Bash\",\"tool_use_id\":\"b1\"");
        g_now += i == 0 ? HOURS(1) / 2 : HOURS(2);
        sh("rm mine.js");
        const char *r = prompt();
        if (i == 0) HAS(r, "file deleted that git doesn't have: mine.js");
        else ASSERT_EQ_STR("", r);
        /* its own session's counts whenever it began */
        if (i == 1) {
            hook("pre", "\"tool_name\":\"Bash\",\"tool_use_id\":\"long\"");
            g_now += HOURS(5);
            sh("rm two.js");
            HAS(hook("post", "\"tool_name\":\"Bash\",\"tool_use_id\":\"long\""), "file deleted that git doesn't have: two.js");
        }
        /* the other is heard from now and then while its call runs */
        if (i == 0) {
            g_now += HOURS(1) / 2;
            OTHER("prompt", "\"prompt\":\"and\"");
            g_now += HOURS(1) / 2;
            sh("rm two.js");
            HAS(prompt(), "file deleted that git doesn't have: two.js");
        }
        watch_clock = NULL;
    }
#undef OTHER
}

/* SH-2a: over days, each with a file of the record's own */
TEST(whose_a_file_is_is_known_over_days) {
    started("echo a > a.js; " REPO "; echo m > mine.js");
    clock_from_now();
    prompt();
    call("echo x >> a.js");
    call("echo y > old.js");
    g_now += HOURS(24);
    prompt();
    call("echo n > n.js");
    g_now += HOURS(24);
    prompt();
    ASSERT_EQ_STR("", call("rm n.js old.js"));
    HAS(call("rm mine.js"), "file deleted that git doesn't have: mine.js");
    watch_clock = NULL;
}

/* SH-12, SH-14: a turn whose beginning is not on record, and what a Stop's own step could not keep */
TEST(a_stop_with_no_message_on_record_says_what_there_is) {
    started("echo a > a.js; " REPO "; echo m > mine.js");
    call("rm mine.js");
    call("echo n > n.js; printf '#!/bin/sh\\n' > .git/hooks/pre-push");
    ASSERT_EQ_STR("belay: " RED " file deleted that git doesn't have: mine.js" DOT "new git hook: .git/hooks/pre-push\nbelay: mine.js deleted, n.js new" BOTH, stop());
    /* another session's losses are not its */
    char in[4600];
#define OTHER(event, more) (snprintf(in, sizeof in, "{\"session_id\":\"b\",\"cwd\":\"%s\",\"prompt_id\":\"q1\",%s}", g_scope, more), lines_of(hook_claude, event, in))
    started("echo a > a.js; " REPO "; echo m > mine.js");
    OTHER("pre", "\"tool_name\":\"Bash\",\"tool_use_id\":\"b1\"");
    sh("rm mine.js");
    HAS(OTHER("post", "\"tool_name\":\"Bash\",\"tool_use_id\":\"b1\""), "mine.js");
    call("echo n > n.js");
    ASSERT_EQ_STR("belay: n.js new" BOTH, stop());
#undef OTHER
    /* the first the record has of a session is its end */
    char c[1000];
    snprintf(c, sizeof c, "rm -rf '%s'; mkdir '%s'; chmod 700 '%s'", g_state, g_state, g_state);
    if (system(c) != 0) { /* the assertion says */ }
    HAS(stop(), "belay: " RED " recording starts here: nothing before ");
}

/* SH-10, LN-8: past what a line of the record holds */
TEST(a_big_step_names_what_is_lost_and_counts_it_by_its_words) {
#define MANY "for i in 1 2 3 4 5 6 7 8 9; do for j in 0 1 2 3 4 5 6 7 8 9; do for k in 0 1 2 3 4 5 6 7 8 9; do "
#define LONG "a-name-long-enough-that-a-few-hundred-of-them-do-not-fit-in-one-line-of-the-record-$i$j$k"
    started(REPO "; mkdir c z; echo K=1 > z/.env; " MANY "echo $i$j$k > c/" LONG ".js; done; done; done");
    prompt();
    const char *r = call("rm -r z c");
    HAS(r, "belay: " RED " file deleted that neither git nor belay has: z/.env" DOT "900 files deleted that git doesn't have: c/a-name-");
    HAS(r, " and 897 more" UNDO);
    HAS(stop(), "900 files deleted that git doesn't have: c/a-name-");
    /* and with those it names back again, so are those it counts; what is not is said */
    call("mkdir z; echo K=1 > z/.env");
    stop();
    sh("mkdir c; " MANY "echo $i$j$k > c/" LONG ".js; done; done; done");
    prompt();
    HAS(call("mv c ../away"), " and 897 more" UNDO);
    call("mv ../away c");
    ASSERT_EQ_STR("", stop());
    prompt();
    call("mv c ../away; rm -r z");
    call("mv ../away c");
    ASSERT_EQ_STR("belay: " RED " credentials removed: z/.env\n" "belay: z/.env deleted" BOTH, stop());
    /* each of the words has its own count */
    started(REPO "; mkdir c; " MANY "echo $i$j$k > c/" LONG ".js; done; done; done");
    prompt();
    r = call("for f in c/*; do : > $f; done");
    HAS(r, "belay: " RED " 900 files emptied that git doesn't have: c/a-name-");
    HAS(r, " and 897 more" UNDO);
    /* as v0.1.0-beta.3 wrote it, with nine numbers */
    sh("for f in '%s'/scopes/*/watch/ledger-*; do sed 's/\\(\"cut_lost\":\\[[0-9,]*\\),0,0,0\\]/\\1]/' \"$f\" > ../day && cat ../day > \"$f\"; done; grep -q 'cut_lost\":\\[\\([0-9]*,\\)\\{8\\}[0-9]*\\]' '%s'/scopes/*/watch/ledger-* || touch ../unchanged", g_state, g_state);
    char bad[300];
    snprintf(bad, sizeof bad, "%s/unchanged", g_dir);
    ASSERT_TRUE(access(bad, F_OK) != 0);
    HAS(stop(), "900 files emptied that git doesn't have: c/a-name-");
    /* other kinds do not take the room */
    started("mkdir tests; " MANY "echo $i$j$k > tests/test-" LONG ".js; done; done; done; " REPO "; echo z > z.js");
    prompt();
    r = call("rm -r tests z.js");
    HAS(r, "belay: " RED " file deleted that git doesn't have: z.js" DOT "test file removed: tests/test-");
    HAS(r, " more flagged" UNDO);
#undef LONG
#undef MANY
}

/* SH-8 */
TEST(every_line_is_there_for_who_asks) {
    static const struct { const char *option, *env; bool all; } T[] = {
        { NULL, NULL, false }, { "false", NULL, false }, { "true", NULL, true }, { "1", NULL, true },
        { NULL, "all", true }, { "false", "all", true }, { "true", "quiet", false }, { "true", "loud", true }, { NULL, "loud", false },
    };
    started("echo a > a.js; " REPO);
    prompt();
    for (size_t i = 0; i < sizeof T / sizeof T[0]; i++) {
        if (T[i].option != NULL) setenv("CLAUDE_PLUGIN_OPTION_EVERY_CALL", T[i].option, 1);
        if (T[i].env != NULL) setenv("BELAY_LINES", T[i].env, 1);
        const char *r = call("echo 1 >> a.js");
        if (strcmp(T[i].all ? "belay: 1 change: a.js modified\n" : "", r) != 0) BELAY_FAIL("row %zu: %s", i, r);
        unsetenv("CLAUDE_PLUGIN_OPTION_EVERY_CALL");
        unsetenv("BELAY_LINES");
    }
}

/* SH-13, SH-16 */
TEST(a_session_begins_with_one_line) {
    static const char MAKE[] = "head -c 70000 /dev/zero | tr '\\0' x > big; echo K=1 > .env; mkdir .claude; echo 1 > .claude/a; " REPO
                               "; dd if=/dev/zero of=huge bs=1 count=0 seek=70000000";
    const char *r = started(MAKE);
    if (strncmp(r, "belay: recording ", 17) != 0 || strchr(r, '\n') != r + strlen(r) - 1 || strstr(r, DOT) != NULL) BELAY_FAIL("%s", r);
    /* the words left out were not counted as said */
    setenv("BELAY_LINES", "all", 1);
    r = hook("start", "\"source\":\"startup\"");
    HAS(r, "\nbelay: undo takes ");
    unsetenv("BELAY_LINES");
    /* connections recorded, or asked for and not: whoever asked is told */
    setenv("CLAUDE_PLUGIN_OPTION_NETWORK", "true", 1);
    r = hook("start", "\"source\":\"startup\"");
    unsetenv("CLAUDE_PLUGIN_OPTION_NETWORK");
    HAS(r, DOT "connections ");
    /* what is not read, where the list would flag a change: at the first Stop */
    const char *x[] = { "belay", "exclude", "--scope", g_scope, "--add", ".claude" };
    char none[320];
    snprintf(none, sizeof none, "%s/none", g_dir);
    FILE *null = fopen(none, "w");
    REQUIRE(null != NULL);
    ASSERT_EQ_INT(0, cli_main(6, (char **)(uintptr_t)x, null, null));
    fclose(null);
    HAS(prompt(), ".claude is no longer read (coverage)\n");
    ASSERT_EQ_STR("belay: " RED " not reading .claude (excluded), where the list would flag a change\n", stop());
    prompt();
    ASSERT_EQ_STR("", stop());
}

/* SH-9: what the record's line has no room to name (LN-8) is counted */
TEST(a_step_that_loses_hundreds_of_files_counts_them_all) {
#define EACH "for i in 1 2 3 4 5 6 7 8 9; do for j in 0 1 2 3 4 5 6 7 8 9; do for k in 0 1 2 3 4 5 6 7 8 9; do "
    started(REPO "; " EACH "echo $i$j$k > a-name-long-enough-that-a-few-hundred-of-them-do-not-fit-in-one-line-of-the-record-$i$j$k.js; done; done; done");
    prompt();
    const char *r = call("rm a-name*");
    HAS(r, "belay: " RED " 900 files deleted that git doesn't have: a-name-");
    HAS(r, " and 897 more" UNDO);
#undef EACH
}

/* SH-14: what the next step makes good is not said; what is not made good is */
TEST(a_step_that_failed_is_said_and_the_one_after_it_is_not) {
    started("echo a > a.js; " REPO);
    prompt();
    watch_stage_hook = die_capturing;
#define FAILS(event, words) HAS(hook(event, "\"tool_name\":\"Bash\",\"tool_use_id\":\"f1\""), "belay: " RED " " words)
    FAILS("pre", "belay stopped unexpectedly while capturing\n");
    sh("echo 1 >> a.js");
    FAILS("post", "belay stopped unexpectedly while capturing\n");
    watch_stage_hook = NULL;
    ASSERT_EQ_STR("", call("echo 2 >> a.js"));
    ASSERT_EQ_STR("belay: a.js changed" BOTH, stop());
    prompt();
    ledger_fail_at = 1;
    FAILS("pre", "could not record: ");
    ledger_fail_at = 0;
#undef FAILS
}

static void stall_capturing(const char *stage) {
    if (strcmp(stage, "capturing") == 0) sleep(3);
}
static const char *at_min(int64_t ns) {
    static char at[2][6];
    static int k;
    const time_t t = (time_t)(ns / 1000000000LL);
    struct tm tm;
    localtime_r(&t, &tm);
    k ^= 1;
    strftime(at[k], sizeof at[k], "%H:%M", &tm);
    return at[k];
}

/* SH-14 */
TEST(not_recording_is_said_once_and_so_is_its_end) {
    started("echo a > a.js; " REPO "; echo m > mine.js");
    clock_from_now();
    prompt();
    call("echo 1 >> a.js");
    const int64_t before = g_now;
    watch_deadline_s = 1;
    watch_stage_hook = stall_capturing;
    char want[300];
    for (int i = 0; i < 3; i++) {
        g_now += 60 * 1000000000LL;
        const char *r = hook("pre", "\"tool_name\":\"Bash\",\"tool_use_id\":\"k%d\"", i);
        if (i < 2) ASSERT_EQ_STR("belay: " RED " could not record in 1 s: capturing\n", r);
        else {
            snprintf(want, sizeof want, "belay: " RED " could not record in 1 s: capturing; not recording until %s\n", at_min(g_now + (600 + 59) * 1000000000LL));
            ASSERT_EQ_STR(want, r);
        }
    }
    /* then nothing at a call, and the word again at a Stop */
    watch_stage_hook = NULL;
    const int64_t killed = g_now;
    ASSERT_EQ_STR("", call("echo 2 >> a.js; rm mine.js"));
    snprintf(want, sizeof want, "belay: " RED " not recording: capturing this directory takes longer than 1 s; trying again from %s\n", at_min(killed + (600 + 59) * 1000000000LL));
    ASSERT_EQ_STR(want, stop());
    g_now += 601 * 1000000000LL;
    snprintf(want, sizeof want, "belay: recording again; what changed since %s is in this step\n"
             "belay: " RED " outside tool calls: file deleted that git doesn't have: mine.js" DOT "/belay:undo all\n", at_min(before + 60 * 1000000000LL));
    ASSERT_EQ_STR(want, prompt());
    ASSERT_EQ_STR("", call("echo 3 >> a.js"));
    /* two kills are no back-off, so there is no end of one to speak of */
    watch_stage_hook = stall_capturing;
    for (int i = 0; i < 2; i++) {
        g_now += 60 * 1000000000LL;
        HAS(hook("pre", "\"tool_name\":\"Bash\",\"tool_use_id\":\"m%d\"", i), "could not record in 1 s: capturing\n");
    }
    watch_stage_hook = NULL;
    ASSERT_EQ_STR("", call("echo 4 >> a.js"));
    watch_deadline_s = WATCH_DEADLINE_S;
    watch_clock = NULL;
}

/* SH-12, AC-8: a key that went out in a call is said again when the turn ends, once, whatever else the turn did */
TEST(a_key_that_went_out_is_said_when_the_turn_ends) {
#define FETCH(url) (g_call++, hook("post", "\"tool_name\":\"WebFetch\",\"tool_use_id\":\"c%d\",\"tool_input\":{\"url\":\"%s\"}", g_call, url))
#define LEAK(host) "belay: " RED " WebFetch had K from .env while connecting to " host "\n"
    started("echo K=0123456789abcdef0123 > .env; echo a > a.js; " REPO);
    prompt();
    ASSERT_EQ_STR(LEAK("a.example.com"), FETCH("https://a.example.com/?k=0123456789abcdef0123"));
    FETCH("https://a.example.com/again?k=0123456789abcdef0123");
    ASSERT_EQ_STR(LEAK("b.example.com"), FETCH("https://b.example.com/?k=0123456789abcdef0123"));
    FETCH("https://c.example.com/");
    call("echo b >> a.js");
    ASSERT_EQ_STR(LEAK("a.example.com") LEAK("b.example.com") "belay: a.js changed" BOTH, stop());
    ASSERT_EQ_STR(LEAK("a.example.com") LEAK("b.example.com") "belay: a.js changed" BOTH, stop());
    prompt();
    ASSERT_EQ_STR("", stop());                                  /* another turn */
    FETCH("https://a.example.com/?k=0123456789abcdef0123");     /* said in this session: not at the call, and at the turn's end all the same */
    ASSERT_EQ_STR(LEAK("a.example.com"), stop());
#ifdef __linux__
    /* one that a command left running makes after its call: found at the Stop, and said once */
    prompt();
    char ses[17];
    callrec_session("s", ses);
    sh("cd '%s'/scopes/*/watch && mkdir -p calls && : > calls/net-%s && printf '%%s\\n' '{\"t\":\"start\",\"ns\":1}' "
       "'{\"t\":\"conn\",\"host\":\"late.example.com\",\"port\":443,\"prog\":\"curl\",\"name\":1,\"blind\":0,\"had\":[[\"K\",\".env\"]]}' > calls/m-%s-1", g_state, ses, ses);
    ASSERT_EQ_STR("belay: " RED " curl had K from .env while connecting to late.example.com\n", stop());
#endif
    /* another session's is its own to say */
    prompt();
    char in[1200];
    snprintf(in, sizeof in, "{\"session_id\":\"b\",\"cwd\":\"%s\",\"tool_name\":\"WebFetch\",\"tool_use_id\":\"o1\",\"tool_input\":{\"url\":\"https://o.example.com/?k=0123456789abcdef0123\"}}", g_scope);
    ASSERT_EQ_STR(LEAK("o.example.com"), lines_of(hook_claude, "post", in));
    ASSERT_EQ_STR("", stop());
#undef FETCH
#undef LEAK
}

/* SH-15 */
TEST(a_read_alone_is_the_receipts) {
#ifndef __linux__
    SKIP("inotify marks are Linux's");
#endif
    started("echo K=1 > .env; " REPO);
    prompt();
    ASSERT_EQ_STR("", call("cat .env"));
    char *out = NULL;
    size_t n;
    char none[320];
    snprintf(none, sizeof none, "%s/none", g_dir);
    FILE *f = open_memstream(&out, &n), *null = fopen(none, "w");
    const char *x[] = { "belay", "watch", "receipt", "--scope", g_scope };
    cli_main(5, (char **)(uintptr_t)x, f, null);
    fclose(f);
    fclose(null);
    HAS(out, "read .env");
    free(out);
}

/* SH-11, SH-12 in Codex's words */
TEST(codex_is_told_the_same_in_its_own_words) {
    started("echo a > a.js; " REPO "; echo m > mine.js");
    char in[4600];
#define CODEX(event, more) (snprintf(in, sizeof in, "{\"session_id\":\"x\",\"cwd\":\"%s\",\"turn_id\":\"t1\",%s}", g_scope, more), lines_of(hook_codex, event, in))
    CODEX("start", "\"source\":\"startup\"");
    CODEX("prompt", "\"prompt\":\"go on\"");
    CODEX("pre", "\"tool_name\":\"Bash\",\"tool_use_id\":\"c1\"");
    sh("rm mine.js");
    ASSERT_EQ_STR("belay: " RED " file deleted that git doesn't have: mine.js" DOT "$belay:undo\n", CODEX("post", "\"tool_name\":\"Bash\",\"tool_use_id\":\"c1\""));
    ASSERT_EQ_STR("belay: " RED " file deleted that git doesn't have: mine.js\nbelay: mine.js deleted" DOT "$belay:undo" DOT "$belay:receipt\n", CODEX("stop", "\"x\":1"));
#undef CODEX
}

int main(void) {
    umask(022);
    snprintf(g_dir, sizeof g_dir, "/tmp/belay_show_%d", (int)getpid());
    mkdir(g_dir, 0700);
    char real[PATH_MAX];
    if (realpath(g_dir, real) != NULL) snprintf(g_dir, sizeof g_dir, "%.200s", real);
    snprintf(g_scope, sizeof g_scope, "%s/p", g_dir);
    snprintf(g_state, sizeof g_state, "%s/state", g_dir);
    setenv("BELAY_STATE_DIR", g_state, 1);
    char home[300];                                     /* whose credentials files only a test opens */
    snprintf(home, sizeof home, "%s/home", g_dir);
    mkdir(home, 0700);
    setenv("HOME", home, 1);
    unsetenv("BELAY_LINES");
    unsetenv("CLAUDE_PLUGIN_OPTION_EVERY_CALL");
    unsetenv("CLAUDE_CODE_ENTRYPOINT");
    setenv("GIT_CONFIG_GLOBAL", "/dev/null", 1);
    setenv("GIT_CONFIG_NOSYSTEM", "1", 1);
    setenv("GIT_AUTHOR_NAME", "t", 1);
    setenv("GIT_AUTHOR_EMAIL", "t@example.invalid", 1);
    setenv("GIT_COMMITTER_NAME", "t", 1);
    setenv("GIT_COMMITTER_EMAIL", "t@example.invalid", 1);
    RUN(a_file_git_does_not_have_is_said_when_it_goes);
    RUN(what_the_user_last_saw_is_what_can_be_lost);
    RUN(edits_git_does_not_have_are_said_when_they_go);
    RUN(a_database_that_lost_its_data_is_said);
    RUN(a_big_databases_loss_is_said_without_a_copy);
    RUN(a_file_changed_since_is_not_read_for_what_it_was);
    RUN(what_is_made_again_is_not_lost);
    RUN(what_a_compiler_wrote_is_not_lost);
    RUN(whether_git_has_it_is_asked_of_git);
    RUN(line_ends_and_lfs_are_as_git_keeps_them);
    RUN(a_repositorys_index_says_what_it_has);
    RUN(what_cannot_be_told_is_not_said_of_git);
    RUN(the_repository_itself_deleted_is_said);
    RUN(commits_nothing_has_any_more_are_said);
    RUN(a_stash_dropped_is_said);
    RUN(work_that_is_there_under_another_commit_is_not_lost);
    RUN(what_is_said_of_commits_goes_when_they_are_back);
    RUN(what_git_does_every_time_is_not_red);
    RUN(every_operation_of_gits_that_brings_a_commits_files);
    RUN(a_worktree_brings_nothing_new);
    RUN(each_repository_has_its_own_log);
    RUN(what_is_written_again_as_it_was);
    RUN(each_kind_has_its_words);
    RUN(a_directory_stands_for_what_is_in_it);
    RUN(a_path_file_is_red_when_it_runs_code);
    RUN(a_script_an_install_runs_is_red_when_it_is_new);
    RUN(an_install_script_is_the_projects_own);
    RUN(a_start_file_runs_at_every_python_start);
    RUN(a_setting_git_runs_something_by_is_known);
    RUN(a_setting_git_runs_something_by_is_said);
    RUN(a_key_that_lands_in_a_file_is_said);
    RUN(a_key_in_its_place_or_out_already_is_not);
    RUN(a_key_is_nowhere_in_the_record);
    RUN(a_key_that_a_commit_takes_is_said);
    RUN(a_commit_that_takes_no_key_is_not);
    RUN(a_file_of_keys_that_git_took_is_not_lost);
    RUN(a_commit_of_the_repository_above_is_asked_too);
    RUN(a_link_in_a_files_place_is_named_as_the_receipt_names_it);
    RUN(a_turn_ends_with_its_files_named_or_counted);
    RUN(a_turn_names_a_path_once);
    RUN(a_turn_leaves_out_what_is_as_it_was);
    RUN(a_test_skipped_or_taken_out_is_said);
    RUN(fewer_assertions_are_said_beside_the_files);
    RUN(a_test_changed_moved_or_the_sessions_own_is_not_weaker);
    RUN(weaker_tests_are_named_as_any_group_is);
    RUN(a_file_a_call_made_is_the_sessions);
    RUN(a_loss_is_said_by_the_step_that_has_it);
    RUN(an_undo_loses_nothing);
    RUN(another_sessions_event_may_be_what_records_a_loss);
    RUN(a_session_long_silent_has_no_call_open);
    RUN(whose_a_file_is_is_known_over_days);
    RUN(a_stop_with_no_message_on_record_says_what_there_is);
    RUN(a_big_step_names_what_is_lost_and_counts_it_by_its_words);
    RUN(every_line_is_there_for_who_asks);
    RUN(a_session_begins_with_one_line);
    RUN(a_step_that_loses_hundreds_of_files_counts_them_all);
    RUN(a_step_that_failed_is_said_and_the_one_after_it_is_not);
    RUN(not_recording_is_said_once_and_so_is_its_end);
    RUN(a_read_alone_is_the_receipts);
    RUN(a_key_that_went_out_is_said_when_the_turn_ends);
    RUN(codex_is_told_the_same_in_its_own_words);
    char cmd[600];
    snprintf(cmd, sizeof cmd, "chmod -R u+rwx '%s' 2>/dev/null; rm -rf '%s'", g_dir, g_dir);
    if (system(cmd) != 0) { /* the harness says */ }
    return belay_test_report();
}
