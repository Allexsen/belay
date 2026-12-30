/*
 *  What the tests of the lines (test/expect/watch-show.md) begin with: a
 *  project made for each, and the hooks as they come. For test_show.c and the
 *  test_show_*.c, which run at once: together they take too long.
 */
#ifndef SHOW_TEST_H
#define SHOW_TEST_H

#include "belay_test.h"
#include "cli/cli.h"
#include "cli/cli_internal.h"
#include "belay/manifest.h"
#include "capture/ident.h"
#include "watch/callrec.h"
#include "watch/contents.h"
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

#define USED __attribute__((unused))
#define RED "\xf0\x9f\x94\xb4"
#define DOT " \xc2\xb7 "
#define UNDO DOT "/belay:undo\n"
#define BOTH DOT "/belay:undo" DOT "/belay:receipt\n"

static char g_dir[256], g_scope[300], g_state[300];
static int g_turn, g_call;

USED static void sh(const char *fmt, ...) {          /* in the project */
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
USED static const char *lines_of(hook_fn fn, const char *event, const char *in) {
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

USED static const char *hook(const char *event, const char *fmt, ...) {
    char more[3000], in[4600];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(more, sizeof more, fmt, ap);
    va_end(ap);
    snprintf(in, sizeof in, "{\"session_id\":\"s\",\"cwd\":\"%s\",\"prompt_id\":\"p%d\"%s%s}", g_scope, g_turn, more[0] != '\0' ? "," : "", more);
    return lines_of(hook_claude, event, in);
}

/* A project the command makes, and a session begun in it. What the start shows. */
USED static const char *started(const char *fmt, ...) {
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

USED static const char *prompt(void) {
    g_turn++;
    return hook("prompt", "\"prompt\":\"go on\"");
}
USED static const char *call(const char *cmd) {
    g_call++;
    const char *was = hook("pre", "\"tool_name\":\"Bash\",\"tool_use_id\":\"c%d\"", g_call);
    if (was[0] != '\0') BELAY_FAIL("before the call: %s", was);
    sh("%s", cmd);
    return hook("post", "\"tool_name\":\"Bash\",\"tool_use_id\":\"c%d\"", g_call);
}
USED static const char *stop(void) { return hook("stop", ""); }

/* What /belay:undo says, with what is typed after it. */
USED static const char *undone(const char *args) {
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

/* Where the projects of this run are: `/tmp/belay_NAME_PID`. */
USED static void show_begin(const char *name) {
    umask(022);
    snprintf(g_dir, sizeof g_dir, "/tmp/belay_%s_%d", name, (int)getpid());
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
}
USED static int show_end(void) {
    char cmd[600];
    snprintf(cmd, sizeof cmd, "chmod -R u+rwx '%s' 2>/dev/null; rm -rf '%s'", g_dir, g_dir);
    if (system(cmd) != 0) { /* the harness says */ }
    return belay_test_report();
}

/* A repository with a server, what the user had, then calls, and what each says. */
#define SERVER "rm -rf ../o.git ../c ../wt; git init -q --bare -b main ../o.git; git init -q -b main .; git remote add origin ../o.git; echo 1 > a; echo 1 > b; git add .; git commit -qm one; git push -q -u origin main; "
struct chain { const char *had, *call[3], *says[3]; };
static USED void chains(const struct chain *c, size_t n) {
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

#endif
