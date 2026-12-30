/*
 *  What git says of a receipt's paths (cli/gitclass.h): the index read by
 *  belay, and git asked for the rest, against git asked for everything. In
 *  repositories of every kind belay reads itself, and of those it leaves to
 *  git, over random work in them.
 */
#define _GNU_SOURCE
#include "belay_test.h"
#include "cli/gitclass.h"

#include <limits.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static char g_dir[PATH_MAX];

#define GIT "git -c user.name=n -c user.email=n@n -c init.defaultBranch=main -c gc.auto=0 -c advice.detachedHead=false -c protocol.file.allow=always "

static int sh(const char *fmt, ...) {           /* in the test's directory */
    char cmd[4096], full[8600];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(cmd, sizeof cmd, fmt, ap);
    va_end(ap);
    snprintf(full, sizeof full, "cd '%s' && { %s\n} > /dev/null 2>&1", g_dir, cmd);
    return system(full);
}

static void fresh(void) {
    if (sh("chmod -R u+rwx . 2> /dev/null; rm -rf ./* ./.[a-z]*") != 0) { /* the first time there is nothing */ }
}

/* Every name below the scope, with what git has and what nobody has, in order: "NAME\0" and whether it is a directory. */
struct names { char *buf; const char **p; size_t *len, n; bool *dir; unsigned char *mine, *gits; };

static void names_free(struct names *k) {
    free(k->buf); free(k->p); free(k->len); free(k->dir); free(k->mine); free(k->gits);
}

static int by_name(const void *a, const void *b) { return strcmp(*(const char *const *)a, *(const char *const *)b); }

static void names_of(const char *scope, struct names *k) {
    char cmd[PATH_MAX * 2 + 600];
    memset(k, 0, sizeof *k);
    snprintf(cmd, sizeof cmd,
             "cd '%s' && { find . -mindepth 1 -name .git -prune -o -print0; git ls-files -z; git ls-tree -r -z --name-only HEAD; "
             "printf '%%s\\0' none none/x src src/none out/none 'x y' a a/b a/none ':(top)a' '*' '-a' '[a]' sub sub/x; } 2> /dev/null", scope);
    FILE *f = popen(cmd, "r");
    if (f == NULL) return;
    size_t cap = 1 << 20, used;
    k->buf = malloc(cap);
    used = fread(k->buf, 1, cap - 1, f);
    pclose(f);
    size_t most = 0, all = 0;
    for (size_t i = 0; i < used; i++) most += k->buf[i] == '\0';
    const char **const name = calloc(most + 1, sizeof *name);
    for (size_t at = 0; at < used; at += strlen(k->buf + at) + 1) name[all++] = k->buf + at + (strncmp(k->buf + at, "./", 2) == 0 ? 2 : 0);
    qsort(name, all, sizeof *name, by_name);
    k->p = calloc(2 * most + 1, sizeof *k->p);
    k->len = calloc(2 * most + 1, sizeof *k->len);
    k->dir = calloc(2 * most + 1, sizeof *k->dir);
    k->mine = calloc(2 * most + 1, 1);
    k->gits = calloc(2 * most + 1, 1);
    for (size_t i = 0; i < all; i++) {
        if (i > 0 && strcmp(name[i], name[i - 1]) == 0) continue;
        char p[PATH_MAX * 2];
        struct stat st;
        snprintf(p, sizeof p, "%s/%s", scope, name[i]);
        const bool there = lstat(p, &st) == 0, d = there && S_ISDIR(st.st_mode);
        for (int as = 0; as < (there ? 1 : 2); as++) {          /* gone: it may have been a file or a directory */
            k->p[k->n] = name[i];
            k->len[k->n] = strlen(name[i]);
            k->dir[k->n++] = d || as == 1;
        }
    }
    free(name);
}

/* Whether belay reads the index of this repository, or leaves it to git. One with a submodule: git refuses its paths
 * one at a time (gitclass.c). */
enum { MINE, MINE_WITH_A_SUBMODULE, GITS };
static size_t g_seen[3];                        /* how many answers of each kind were compared */
static size_t g_singles = 6;                    /* how many names are then asked about alone */
static void same(const char *what, const char *rel, int whose) {
    char scope[PATH_MAX * 2], real[PATH_MAX];
    struct names k;
    snprintf(scope, sizeof scope, "%s/%s", g_dir, rel);
    if (realpath(scope, real) == NULL) { BELAY_FAIL("%s: no %s", what, rel); return; }
    names_of(real, &k);
    gitclass_all_asked = true;
    const int gits = gitclass(real, k.p, k.len, k.dir, k.n, k.gits);
    gitclass_all_asked = false;
    gitclass_runs = 0;
    const int mine = gitclass(real, k.p, k.len, k.dir, k.n, k.mine);
    if (mine != gits) BELAY_FAIL("%s: belay's answer is %d, git's %d", what, mine, gits);
    for (size_t i = 0; mine == 0 && gits == 0 && i < k.n; i++)
        if (g_seen[k.gits[i]]++, k.mine[i] != k.gits[i]) BELAY_FAIL("%s: \"%s\"%s is %d, of git %d", what, k.p[i], k.dir[i] ? " (a directory)" : "", k.mine[i], k.gits[i]);
    if (whose == MINE && gitclass_runs > 2) BELAY_FAIL("%s: git was started %u times", what, gitclass_runs);
    if (whose == GITS && gitclass_runs < 1) BELAY_FAIL("%s: git was not asked", what);
    /* each alone; and one in the index is answered without git */
    const size_t every = k.n > g_singles ? k.n / g_singles : 1;
    for (size_t i = 0; i < k.n; i += every) {
        unsigned char m = 9, g = 9;
        gitclass_all_asked = true;
        const int g_rc = gitclass(real, &k.p[i], &k.len[i], &k.dir[i], 1, &g);
        gitclass_all_asked = false;
        gitclass_runs = 0;
        const int m_rc = gitclass(real, &k.p[i], &k.len[i], &k.dir[i], 1, &m);
        if (m_rc != g_rc || m != g) BELAY_FAIL("%s: \"%s\"%s alone is %d (%d), of git %d (%d)", what, k.p[i], k.dir[i] ? " (a directory)" : "", m, m_rc, g, g_rc);
        char cmd[PATH_MAX * 3];
        snprintf(cmd, sizeof cmd, "cd '%s' && git --literal-pathspecs ls-files --error-unmatch -- '%s' > /dev/null 2>&1", real, k.p[i]);
        if (whose != GITS && g_rc == 0 && g == GC_TRACKED && gitclass_runs != 0 && system(cmd) == 0)
            BELAY_FAIL("%s: \"%s\" is in the index, and git was started %u times", what, k.p[i], gitclass_runs);
    }
    names_free(&k);
}

/* Names no Windows file has. */
#ifdef _WIN32
#define ODD
#define ODD_GONE
#else
#define ODD "echo 1 > ':(top)a' && echo 1 > '*' && echo 1 > 'new\nline' && "
#define ODD_GONE "git --literal-pathspecs rm -q --cached ':(top)a' '*' && "
#endif

/* A repository `r` with files tracked, changed, ignored, staged, taken from the index, gone. */
static void repo(const char *init) {
    fresh();
    sh("mkdir r && cd r && " GIT "init -q %s && printf 'out/\\n*.log\\n!keep.log\\n' > .gitignore && mkdir -p src/deep a-b a out && echo 1 > src/x && "
       "echo 1 > src/deep/y && echo 1 > a-b/z && echo 1 > a/b && echo 1 > a.b && echo 1 > 'x y' && " ODD "echo 1 > ./-a && "
       "echo 1 > gr\303\274n && ln -s src ld && " GIT "add -A && " GIT "commit -qm one", init);
    sh("cd r && echo 2 >> src/x && echo 1 > out/o && echo 1 > new && echo 1 > n.log && echo 1 > keep.log && mkdir -p src/fresh && echo 1 > src/fresh/f && "
       "echo 1 > staged && git add staged && git rm -q --cached a.b && " ODD_GONE "git rm -qr a-b && git add -N new && echo 1 > '[a]'");
}

TEST(a_plain_repository_is_read_without_git) {
    g_singles = 1000;
    repo("");
    same("a repository", "r", MINE);
    same("a directory in it", "r/src", MINE);
    same("an ignored one", "r/out", MINE);
    sh("cd r && rm -rf src && echo now a file > src && rm ld && mkdir ld && echo 1 > ld/in");
    same("a directory now a file, a link now a directory", "r", MINE);
    ASSERT_TRUE(g_seen[GC_TRACKED] > 20 && g_seen[GC_UNTRACKED] > 20 && g_seen[GC_IGNORED] > 3);
    g_singles = 6;
}

TEST(every_form_of_an_index_is_read_or_left_to_git) {
    repo("");
    sh("cd r && git update-index --index-version 4");
    same("an index of version 4", "r", MINE);
    sh("cd r && git update-index --split-index && echo 1 > late && git add late");
    same("one split over two files", "r", GITS);
    repo("--object-format=sha256");
    same("names in sha256", "r", MINE);
    repo("");
    sh("cd r && " GIT "commit -qam two && git clean -fdq && echo 1 > a/none && git add a && " GIT "commit -qm three && git sparse-checkout set --cone --sparse-index src/deep && "
       "git reset -q --soft HEAD~1");                           /* a/none is in the index as `a/`, and not in HEAD */
    same("a sparse index", "r", GITS);
    sh("cd r && cat .git/config.worktree >> .git/config && rm .git/config.worktree && git config --unset extensions.worktreeConfig");      /* as git before 2.37 */
    same("a sparse index, with nothing of it in the configuration's words", "r", GITS);
    repo("");
    sh("cd r && printf garbage > .git/index");
    same("a damaged index", "r", GITS);
    repo("");
    sh("cd r && rm .git/index");
    same("no index", "r", MINE);
}

TEST(a_repository_git_sees_another_way_is_gits_to_answer) {
    repo("");
    sh("mkdir elsewhere && echo 1 > elsewhere/e && cd r && git config core.worktree ../../elsewhere");
    same("a work tree elsewhere", "r", GITS);
    repo("");
    sh("cd r && printf '[core]\\n\\tworktree = ../../elsewhere\\n' > .git/more && mkdir ../elsewhere && git config include.path more");
    same("a configuration in another file", "r", MINE);
    repo("");
    sh("cd r && git config core.bare true");
    same("a repository without a work tree", "r", GITS);
    repo("");
    sh("cd r && mkdir -p src/inner/.git");
    same("an empty .git below", "r/src/inner", GITS);
    same("inside .git", "r/.git/refs", GITS);
    sh("cd r/src && git init -q --bare b.git && mkdir b.git/d");
    same("inside a repository that is only one", "r/src/b.git/d", GITS);
    sh("cd r && rm -rf .git && mkdir .git");
    same("a .git with nothing in it", "r", GITS);
    static const char *const LACKS[] = { "HEAD", "objects", "refs" };
    for (int i = 0; i < 3; i++) {
        repo("");
        sh("cd r && rm -rf .git/%s", LACKS[i]);
        same(LACKS[i], "r", GITS);
    }
}

TEST(worktrees_and_submodules_are_repositories_of_their_own) {
    repo("");
    sh("cd r && " GIT "commit -qm two && git worktree add -q ../w -b w && cd ../w && echo 1 > only && git add only && echo 1 > untracked && echo 1 > n.log && git rm -q --cached src/x");
    same("a worktree", "w", MINE);
    same("a directory in it", "w/src", MINE);
    same("the one it is of", "r", MINE);
    sh("cd r && " GIT "submodule add -q ../w sub && " GIT "commit -qm sub && echo 1 > sub/x && echo 2 >> sub/src/deep/y");
    same("a repository with a submodule", "r", MINE_WITH_A_SUBMODULE);
    same("the submodule", "r/sub", GITS);
}

TEST(no_repository_starts_no_git) {
    fresh();
    sh("mkdir -p p/q && echo 1 > p/q/f");
    const char *const p[] = { "f" };
    const size_t len[] = { 1 };
    const bool dir[] = { false };
    unsigned char c = 9;
    char scope[PATH_MAX + 8];
    snprintf(scope, sizeof scope, "%s/p/q", g_dir);
    gitclass_runs = 0;
    ASSERT_EQ_INT(-1, gitclass(scope, p, len, dir, 1, &c));
    ASSERT_EQ_INT(9, c);
    ASSERT_EQ_INT(0, (int)gitclass_runs);
    gitclass_all_asked = true;
    ASSERT_EQ_INT(-1, gitclass(scope, p, len, dir, 1, &c));
    gitclass_all_asked = false;
}

/* More names than one command's arguments hold. */
TEST(many_new_files_are_asked_about_at_once) {
    repo("");
    sh("cd r && mkdir many && i=0 && while [ $i -lt 900 ]; do echo 1 > many/$i; i=$((i + 1)); done && git add many && " GIT "commit -qm many && git rm -rq --cached many && rm many/7*");
    same("900 names HEAD has and the index has not", "r", MINE);
}

TEST(random_work_in_a_repository_is_read_as_git_reads_it) {
    static const char *const DO[] = {
        "echo $R >> src/x", "echo $R > f$R", "mkdir -p d$R/e && echo 1 > d$R/e/f", "git add -A", "git add -u", GIT "commit -qm c", GIT "commit -qam c", "rm -f f$R",
        "git rm -q --cached src/x", "git rm -rqf src", "git mv a a$R", "git reset -q --hard", "git reset -q HEAD~1", "git checkout -q -b b$R", "git checkout -qf main",
        GIT "merge -q b1", "git stash -qu", "git stash pop -q", "echo \"f$R\" >> .gitignore", "rm -rf d$R", "ln -s src l$R", "rm -rf src && echo 1 > src", "echo 1 > d$R.log",
        "git update-index --index-version $((2 + R % 3))", "git clean -fdq", "mkdir -p out && echo $R > out/$R", "git add -f out", "mv src s$R", "git rm -rq --cached d$R",
    };
    unsigned seed = 7;
    for (int round = 0; round < 12; round++) {
        repo("");
        for (int k = 0; k < 14; k++) {
            seed = seed * 1103515245u + 12345u;
            sh("cd r && R=%u && { %s; }", (seed >> 8) % 4, DO[(seed >> 16) % (sizeof DO / sizeof *DO)]);
        }
        char what[40];
        snprintf(what, sizeof what, "round %d", round);
        same(what, "r", MINE);
    }
    ASSERT_TRUE(g_seen[GC_TRACKED] > 800 && g_seen[GC_UNTRACKED] > 300 && g_seen[GC_IGNORED] > 40);
}

static int said(struct git_ask *g, const char *name) {
    char oid[65] = "";
    const int r = git_ask(g, name, oid);
    if ((r == 1) != (strspn(oid, "0123456789abcdef") == strlen(oid) && strlen(oid) >= 40)) BELAY_FAIL("%s: %d with \"%s\"", name, r, oid);
    return r;
}

TEST(git_is_asked_one_name_at_a_time) {
    signal(SIGPIPE, SIG_IGN);
    static const char OID[] = "b6fc4c620b67d95f953a5c1c1230aaab5db5a1b0", NONE[] = "0123456789012345678901234567890123456789";      /* "hello" */
    char path[PATH_MAX + 8], oid[65];
    fresh();
    sh("git init -q r; cd r; mkdir 'd 1'; printf hello > 'd 1/b 2 blob 3'; printf i > i; " GIT "add d*; " GIT "commit -qm one; git add i; "
       "(cd ..; git -C r config uploadpack.allowFilter true; git clone -q --no-checkout --filter=blob:none \"file://$PWD/r\" part; git -C part config core.sshCommand 'touch ../fetched;'; git -C part remote set-url origin ssh://none.invalid/x)");
    snprintf(path, sizeof path, "%s/r", g_dir);
    struct git_ask *g = git_ask_open(path);
    const unsigned before = gitclass_runs;
    setenv("GIT_DIR", "/none", 1);
    ASSERT_EQ_INT(1, git_ask(g, OID, oid));
    unsetenv("GIT_DIR");
    ASSERT_EQ_STR(OID, oid);
    ASSERT_EQ_INT(1, git_ask(g, "HEAD:d 1/b 2 blob 3", oid));
    ASSERT_EQ_STR(OID, oid);
    ASSERT_EQ_INT(1, said(g, ":i"));
    ASSERT_EQ_INT(0, said(g, "HEAD:i"));
    ASSERT_EQ_INT(0, said(g, "HEAD^:i"));
    ASSERT_EQ_INT(0, said(g, NONE));
    ASSERT_EQ_INT(0, said(g, "0123456789012345678901234567890123456789 blob 5"));          /* what git says again is no answer */
    ASSERT_EQ_INT(-1, said(g, ""));
    ASSERT_EQ_INT(-1, said(g, "HEAD:a\nHEAD:d 1"));
    ASSERT_EQ_INT(1, said(g, OID));                                                         /* and still in step */
    ASSERT_EQ_INT(1, (int)(gitclass_runs - before));
    git_ask_close(g);
    /* no repository; one that git ends at, asking nobody for what it lacks */
    snprintf(path, sizeof path, "%s", g_dir);
    g = git_ask_open(path);
    ASSERT_EQ_INT(-1, said(g, OID));
    ASSERT_EQ_INT(-1, said(g, OID));
    git_ask_close(g);
    snprintf(path, sizeof path, "%s/part", g_dir);
    g = git_ask_open(path);
    ASSERT_EQ_INT(1, said(g, "HEAD:d 1"));
    ASSERT_EQ_INT(-1, said(g, OID));
    ASSERT_EQ_INT(-1, said(g, "HEAD:d 1"));
    git_ask_close(g);
    ASSERT_TRUE(sh("test ! -e fetched -a ! -e part/fetched") == 0);
    git_ask_close(git_ask_open(path));                                                      /* never asked */
    git_ask_close(NULL);
}

/* TM-1a: a git that prints nothing, that stops halfway, that has printed all and does not end; and one that is only slow */
TEST(a_git_that_says_nothing_is_not_waited_for) {
#ifdef _WIN32
    static const struct { const char *name, *is; bool says; } T[] = {
        { "git.cmd", "@%SystemRoot%\\System32\\ping.exe -n 20 127.0.0.1 > nul 2> nul\r\n", false },
        { "git.cmd", "@echo x\r\n@%SystemRoot%\\System32\\ping.exe -n 20 127.0.0.1 > nul 2> nul\r\n", false },
    };
#else
    static const struct { const char *name, *is; bool says; } T[] = {
        { "git", "#!/bin/sh\necho $$ > \"${0%/*}/pid\"\nexec /bin/sleep 20\n", false }, { "git", "#!/bin/sh\necho x\nexec /bin/sleep 20\n", false },
        { "git", "#!/bin/sh\necho x\nexec /bin/sleep 20 > /dev/null 2>&1\n", false },
        { "git", "#!/bin/sh\nfor i in 1 2 3 4 5 6; do echo x; /bin/sleep 0.2; done\n", true },
    };
#endif
    static const char *const ARGS[] = { "rev-parse", "HEAD", NULL };
    char path[PATH_MAX + 20], oid[65], *had = strdup(getenv("PATH")), *is;
    size_t n;
    fresh();
    for (size_t i = 0; i < sizeof T / sizeof T[0]; i++) {
        snprintf(path, sizeof path, "%s/%s", g_dir, T[i].name);
        FILE *f = fopen(path, "wb");
        fputs(T[i].is, f);
        fclose(f);
        chmod(path, 0755);
        setenv("PATH", g_dir, 1);
        for (int k = 0; k < 2; k++) {
            const time_t t0 = time(NULL);
            gitclass_limit(800);
            struct git_ask *g = git_ask_open(g_dir);
            if (k == 0) is = git_says(g_dir, ARGS, NULL, 0, &n);
            else is = git_ask(g, "HEAD", oid) == -1 ? NULL : strdup("x");
            const unsigned runs = gitclass_runs;
            ASSERT_EQ_INT(T[i].says, is != NULL);
            free(is);
            if (!T[i].says) {                                           /* and none is started any more, until the next step */
                ASSERT_TRUE(git_says(g_dir, ARGS, NULL, 0, &n) == NULL);
                ASSERT_EQ_INT(-1, git_ask(g, "HEAD", oid));
                ASSERT_EQ_INT((int)runs, (int)gitclass_runs);
            }
            git_ask_close(g);
            if (!T[i].says) ASSERT_TRUE(time(NULL) - t0 < 10);
#ifndef _WIN32
            long pid = 0;                                               /* and it is gone */
            snprintf(path, sizeof path, "%s/pid", g_dir);
            if (i == 0 && (f = fopen(path, "r")) != NULL) {
                if (fscanf(f, "%ld", &pid) != 1) pid = 0;
                fclose(f);
            }
            int rc = 0;
            for (int w = 0; pid > 0 && w < 300 && (rc = kill((pid_t)pid, 0)) == 0; w++) { waitpid((pid_t)pid, NULL, WNOHANG); usleep(10000); }
            ASSERT_EQ_INT(i == 0 ? -1 : 0, rc);
#endif
            if (i > 0) break;                                           /* of one name at a time: a line is an answer */
        }
        setenv("PATH", had, 1);
    }
    gitclass_limit(0);
    free(had);
}

int main(void) {
    const char *t = getenv("TMPDIR");
    char at[PATH_MAX];
    snprintf(at, sizeof at, "%s/belay_gitclass_%ld", t != NULL && t[0] == '/' ? t : "/tmp", (long)getpid());
    if (mkdir(at, 0700) == -1 || realpath(at, g_dir) == NULL) return 1;
    setenv("GIT_CONFIG_GLOBAL", "/dev/null", 1);
    setenv("GIT_CONFIG_NOSYSTEM", "1", 1);
    RUN(a_plain_repository_is_read_without_git);
    RUN(every_form_of_an_index_is_read_or_left_to_git);
    RUN(a_repository_git_sees_another_way_is_gits_to_answer);
    RUN(worktrees_and_submodules_are_repositories_of_their_own);
    RUN(no_repository_starts_no_git);
    RUN(many_new_files_are_asked_about_at_once);
    RUN(random_work_in_a_repository_is_read_as_git_reads_it);
    RUN(git_is_asked_one_name_at_a_time);
    RUN(a_git_that_says_nothing_is_not_waited_for);
    fresh();
    rmdir(g_dir);
    return belay_test_report();
}
