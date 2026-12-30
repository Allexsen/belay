/*
 *  What is flagged of a step (test/expect/watch-show.md SH-2 to SH-5): files,
 *  edits and data that nothing has any more.
 */
#define _GNU_SOURCE
#include "show_test.h"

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

int main(void) {
    show_begin("show_lost");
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
    return show_end();
}
