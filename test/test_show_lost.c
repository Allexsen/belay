/*
 *  What is flagged of a step (test/expect/watch-show.md SH-2 to SH-7): files,
 *  edits, data and commits that nothing has any more, and what git did by
 *  itself.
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
            snprintf(want, sizeof want, w[0] == '\0' ? "" : "belay: " RED " %s%s", w, strncmp(w, "push ", 5) == 0 || strncmp(w, "agent ", 6) == 0 ? "\n" : UNDO);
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
        /* what git has, and another than its own; stashed by the call, and taken out again */
        { "git merge -q two; echo old >> CLAUDE.md; git hash-object -w CLAUDE.md", "agent rules changed: CLAUDE.md" },
        { "echo evil >> CLAUDE.md; git stash -q; git stash pop -q", "agent rules changed: CLAUDE.md" },
        { "git stash -q; echo evil >> CLAUDE.md; git stash push -q -- CLAUDE.md; git stash pop -q", "agent rules changed: CLAUDE.md" },
        { "rm CLAUDE.md; git stash push -q -- o", "agent rules removed: CLAUDE.md" },
        { "git merge -q two; rm CLAUDE.md", "agent rules removed: CLAUDE.md" }, { "git merge -q two; git rm -q CLAUDE.md", "agent rules removed: CLAUDE.md" },
        { "echo evil >> CLAUDE.md; git commit -qam mine; echo x >> a.js; git stash -q", "agent rules changed: CLAUDE.md" },
        { "echo evil >> CLAUDE.md; git commit -qam mine; echo x >> a.js; git stash push -q -- a.js", "agent rules changed: CLAUDE.md" },
        { "echo x >> a.js; git commit -qam mine; echo evil >> CLAUDE.md; git stash push -q -- CLAUDE.md; git stash pop -q", "agent rules changed: CLAUDE.md" },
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
    /* the user's own edit of a file that changed above too: git's merge of the two, in one call and in three */
#define TWICE "seq 20 > CLAUDE.md; " REPO "; git checkout -qb two; sed s/^20$/up/ CLAUDE.md > ../t; cat ../t > CLAUDE.md; git commit -qam two; git checkout -q main; sed s/^1$/mine/ CLAUDE.md > ../t; cat ../t > CLAUDE.md"
    static const struct chain MERGED[] = {
        /* no edit of the user's in it: what the call wrote over the newer version is its own, whoever has the content */
        { TWICE "; git checkout -q CLAUDE.md; git checkout -qb old; echo evil > CLAUDE.md; git commit -qam old; git checkout -q main", { "git merge -q two; git show old:CLAUDE.md > ../t; cat ../t > CLAUDE.md" }, { "agent rules changed: CLAUDE.md" } },
        { TWICE "; git checkout -q CLAUDE.md; git checkout -qb old; echo evil > CLAUDE.md; git commit -qam old; git checkout -q main; echo x > a.js; git stash -qu", { "git merge -q two; git show old:CLAUDE.md > ../t; cat ../t > CLAUDE.md; git stash pop -q" }, { "agent rules changed: CLAUDE.md" } },
        { TWICE, { "git stash -q; git merge -q two; git stash pop -q" }, { "" } },
        /* the user's edit, and no newer version: another content over it is no merge */
        { TWICE "; git stash -q; git checkout -qb old; echo evil > CLAUDE.md; git commit -qam old; git checkout -q main; git stash pop -q", { "git checkout -qb three; git show old:CLAUDE.md > ../t; cat ../t > CLAUDE.md" }, { "agent rules changed: CLAUDE.md" } },
        { TWICE "; git stash -q", { "echo evil >> CLAUDE.md; git stash push -q -- CLAUDE.md; git stash apply -q" }, { "agent rules changed: CLAUDE.md" } },
        { TWICE "; git stash -q; git merge -q two", { "rm CLAUDE.md; echo y > y; git stash push -qu -- y" }, { "agent rules removed: CLAUDE.md" } },
        { TWICE, { "git stash -q", "git merge -q two", "git stash pop -q" }, { "", "", "" } },
        { TWICE, { "git stash -q", "git merge -q two", "git stash pop -q; echo evil >> CLAUDE.md" }, { "", "", "agent rules changed: CLAUDE.md" } },
        { TWICE, { "git checkout -q CLAUDE.md", "git merge -q two; echo evil >> CLAUDE.md; git add CLAUDE.md" }, { "uncommitted edits gone from CLAUDE.md", "agent rules changed: CLAUDE.md" } },
    };
    chains(MERGED, sizeof MERGED / sizeof MERGED[0]);
#undef TWICE
    /* what the stash had before the step: the user's edit, and a file of the user's that is in no commit. Not when it is only read out */
#define PUT "echo r > CLAUDE.md; " REPO "; git checkout -qb two; echo b > b; git add b; git commit -qm two; git checkout -q main; "
    static const struct chain OUT[] = {
        { PUT "echo mine >> CLAUDE.md; git stash -q", { "git merge -q two; git stash pop -q" }, { "" } },
        { PUT "echo mine >> CLAUDE.md; git stash -q", { "git merge -q two; git show 'stash@{0}:CLAUDE.md' > ../t; cat ../t > CLAUDE.md" }, { "agent rules changed: CLAUDE.md" } },
        /* an entry that has nothing to say of the path */
        { PUT "echo x > x; git stash -qu; echo r2 > AGENTS.md; git add AGENTS.md; git commit -qm agents", { "rm AGENTS.md; echo y > y; git stash push -qu -- y" }, { "agent rules removed: AGENTS.md" } },
        { PUT "echo a=b > .npmrc; echo mine > AGENTS.md; git stash -qu", { "git stash pop -q" }, { "" } },
        { PUT "git config core.autocrlf true; rm CLAUDE.md; git checkout -q CLAUDE.md; echo mine >> CLAUDE.md", { "git stash -q", "git stash pop -q" }, { "", "" } },
    };
    chains(OUT, sizeof OUT / sizeof OUT[0]);
#undef PUT
    /* git gives no answer: another user's repository. Then a commit beside a pull is one that may have changed anything */
    static const char *const ANOTHERS[] = { "git merge -q two", "echo x >> a.js; git commit -qam mine; git merge -q --no-edit two", "git stash -q" };
    for (int i = 0; i < 3; i++) {
        started("mkdir -p .github/workflows; echo ci > .github/workflows/ci.yml; echo a > a.js; " REPO "; git checkout -qb two; echo ci2 > .github/workflows/ci.yml; git commit -qam two; git checkout -q main; echo n > n.js; %s",
                i == 2 ? "echo mine >> .github/workflows/ci.yml; sleep 1.1" : "true");
        prompt();
        setenv("GIT_TEST_ASSUME_DIFFERENT_OWNER", "1", 1);
        ASSERT_EQ_STR(i != 1 ? "" : "belay: " RED " CI changed: .github/workflows/ci.yml\n", call(ANOTHERS[i]));
        ASSERT_EQ_STR("belay: " RED " file deleted that git doesn't have: n.js" UNDO, call("rm a.js n.js"));
        unsetenv("GIT_TEST_ASSUME_DIFFERENT_OWNER");
    }
    /* TM-1a: one that hangs costs its answer, not the step */
    started("echo a > a.js; " REPO "; echo n > n.js; mkdir ../slow; printf '#!/bin/sh\nexec /bin/sleep 30\n' > ../slow/git; chmod +x ../slow/git");
    prompt();
    char *path = strdup(getenv("PATH")), slow[PATH_MAX * 2];
    snprintf(slow, sizeof slow, "%s/../slow:%s", g_scope, path);
    watch_git_ms = 300;
    setenv("PATH", slow, 1);
    ASSERT_EQ_STR("belay: " RED " file deleted that git doesn't have: n.js" UNDO, call("rm a.js n.js"));
    setenv("PATH", path, 1);
    watch_git_ms = 10000;
    free(path);
    sh("rm -rf ../slow");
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
    /* what git has, and another than the new worktree's own */
    started("echo r > CLAUDE.md; " REPO "; echo old > ../t; git hash-object -w ../t");
    prompt();
    ASSERT_EQ_STR("belay: " RED " new agent rules: wt/CLAUDE.md\n", call("git worktree add -q wt; echo old > wt/CLAUDE.md"));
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
    RUN(commits_nothing_has_any_more_are_said);
    RUN(a_stash_dropped_is_said);
    RUN(work_that_is_there_under_another_commit_is_not_lost);
    RUN(what_is_said_of_commits_goes_when_they_are_back);
    RUN(what_git_does_every_time_is_not_red);
    RUN(every_operation_of_gits_that_brings_a_commits_files);
    RUN(a_worktree_brings_nothing_new);
    RUN(each_repository_has_its_own_log);
    RUN(what_is_written_again_as_it_was);
    return show_end();
}
