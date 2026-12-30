/*
 *  What is said, and when (test/expect/watch-show.md): the Claude Code and
 *  Codex hooks as they come, in a project made for each test.
 */
#define _GNU_SOURCE
#include "show_test.h"
#include "watch/gitruns.h"

static void die_capturing(const char *stage) {
    if (strcmp(stage, "capturing") == 0) _exit(9);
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
    show_begin("show");
    RUN(each_kind_has_its_words);
    RUN(a_directory_stands_for_what_is_in_it);
    RUN(a_path_file_is_red_when_it_runs_code);
    RUN(a_script_an_install_runs_is_red_when_it_is_new);
    RUN(an_install_script_is_the_projects_own);
    RUN(a_start_file_runs_at_every_python_start);
    RUN(a_setting_git_runs_something_by_is_known);
    RUN(a_setting_git_runs_something_by_is_said);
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
    return show_end();
}
