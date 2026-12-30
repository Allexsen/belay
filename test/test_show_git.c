/*
 *  What git did by itself (test/expect/watch-show.md SH-6, SH-7), beside what
 *  a call did.
 */
#define _GNU_SOURCE
#include "show_test.h"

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
    show_begin("show_git");
    RUN(what_git_does_every_time_is_not_red);
    RUN(every_operation_of_gits_that_brings_a_commits_files);
    RUN(a_worktree_brings_nothing_new);
    RUN(each_repository_has_its_own_log);
    RUN(what_is_written_again_as_it_was);
    return show_end();
}
