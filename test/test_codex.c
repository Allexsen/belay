/*
 *  belay in Codex (test/expect/codex-hook.md): `belay hook codex`, on a
 *  directory made for each test, with inputs of the form codex-cli 0.180.0
 *  sends. What it shares with Claude Code is test_watch_cli.c's and
 *  test_undo.c's.
 */
#define _GNU_SOURCE
#include "belay_test.h"
#include "cli/cli.h"
#include "cli/cli_internal.h"

#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static char g_dir[256], g_scope[300], g_state[300];

static void sh(const char *fmt, ...) {          /* in the project */
    char cmd[4096], full[4600];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(cmd, sizeof cmd, fmt, ap);
    va_end(ap);
    snprintf(full, sizeof full, "cd '%s' && { %s\n}", g_scope, cmd);
    if (system(full) != 0) { /* the assertions say */ }
}

/* What a shell command in the project prints; the last four are kept. */
static const char *out_of(const char *fmt, ...) {
    static char *last[4];
    static int at;
    char cmd[4096], full[4600];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(cmd, sizeof cmd, fmt, ap);
    va_end(ap);
    snprintf(full, sizeof full, "cd '%s' && { %s\n} 2>&1", g_scope, cmd);
    at = (at + 1) % 4;
    free(last[at]);
    char *const buf = last[at] = calloc(1, 1 << 16);
    FILE *p = popen(full, "r");
    if (p != NULL && buf != NULL) buf[fread(buf, 1, (1 << 16) - 1, p)] = '\0';
    if (p != NULL) pclose(p);
    return buf != NULL ? buf : "";
}

typedef int (*hook_fn)(const char *event, const char *scope, FILE *in, FILE *out);
static const char *reply_of(hook_fn fn, const char *event, const char *in) {
    static char *reply;
    free(reply);
    reply = NULL;
    size_t n;
    FILE *fin = fmemopen((void *)(uintptr_t)in, strlen(in), "r"), *fout = open_memstream(&reply, &n);
    fn(event, NULL, fin, fout);
    fclose(fin);
    fclose(fout);
    return reply;
}

/* An event of session `s` in the project; `fmt` the members after those. */
static const char *codex(const char *event, const char *fmt, ...) {
    char more[3000], in[4600];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(more, sizeof more, fmt, ap);
    va_end(ap);
    snprintf(in, sizeof in, "{\"session_id\":\"s\",\"cwd\":\"%s\"%s%s}", g_scope, more[0] != '\0' ? "," : "", more);
    return reply_of(hook_codex, event, in);
}

#define RED "\xf0\x9f\x94\xb4"
#define HAS(hay, needle) \
    do { const char *h_ = (hay); if (h_ == NULL || strstr(h_, (needle)) == NULL) BELAY_FAIL("wanted \"%s\" in:\n%s", (needle), h_ ? h_ : "(null)"); } while (0)
#define HAS_NOT(hay, needle) \
    do { const char *h_ = (hay); if (h_ != NULL && strstr(h_, (needle)) != NULL) BELAY_FAIL("did not want \"%s\" in:\n%s", (needle), h_); } while (0)
#define SAME(want, got) \
    do { const char *w_ = (want), *g_ = (got); if (strcmp(w_, g_) != 0) BELAY_FAIL("wanted:\n%s\ngot:\n%s", w_, g_); } while (0)

static void says(const char *turn, const char *text) { codex("prompt", "\"turn_id\":\"%s\",\"prompt\":\"%s\"", turn, text); }

/* One call of `turn`, by `agent` when it is not NULL. */
static const char *begin(const char *turn, const char *agent, const char *id) {
    return codex("pre", "\"turn_id\":\"%s\"%s%s%s,\"tool_name\":\"Bash\",\"tool_use_id\":\"%s\"", turn, agent != NULL ? ",\"agent_id\":\"" : "",
                 agent != NULL ? agent : "", agent != NULL ? "\"" : "", id);
}
static const char *finish(const char *turn, const char *agent, const char *id) {
    return codex("post", "\"turn_id\":\"%s\"%s%s%s,\"tool_name\":\"Bash\",\"tool_use_id\":\"%s\"", turn, agent != NULL ? ",\"agent_id\":\"" : "",
                 agent != NULL ? agent : "", agent != NULL ? "\"" : "", id);
}
static const char *call(const char *turn, const char *agent, const char *id, const char *cmd) {
    begin(turn, agent, id);
    sh("%s", cmd);
    return finish(turn, agent, id);
}
static const char *undo(const char *turn) { return codex("prompt", "\"turn_id\":\"%s\",\"prompt\":\"$belay:undo\"", turn); }

static void started(void) {
    char cmd[2000];
    snprintf(cmd, sizeof cmd, "rm -rf '%s' '%s'; mkdir -p '%s' '%s'; chmod 700 '%s'", g_scope, g_state, g_scope, g_state, g_state);
    if (system(cmd) != 0) { /* the assertions say */ }
    hook_claude_prunes = false;
    sh("echo one > a; echo two > b");
    HAS(codex("start", "\"source\":\"startup\""), "{\"systemMessage\":\"belay: recording ");
}

/* How many files of the turns' are in the record's directory. */
static const char *turn_files(void) { return out_of("ls '%s'/scopes/*/watch | grep -c '^turns-'", g_state); }

/* CX-1, CX-2, CX-8 */
TEST(a_turn_is_told_as_in_claude_code) {
    started();
    says("t1", "go on");
    HAS(call("t1", NULL, "c1", "echo 1 >> a; rm b"), "{\"systemMessage\":\"belay: " RED " b removed (not in git) \xc2\xb7 1 more: 1 modified\"}");
    HAS(call("t1", NULL, "c2", "echo n > n"), "1 change: n added");
    SAME("{\"systemMessage\":\"belay: " RED " 1 flagged: b removed (not in git)\\nbelay: 3 changed this turn in 2 tool calls \xc2\xb7 full receipt: $belay:receipt\"}\n", codex("stop", "\"turn_id\":\"t1\""));
    /* a message given to a running turn ends none of its calls */
    begin("t2", NULL, "c3");
    says("t2", "and this");
    sh("echo 3 > n3");
    HAS(finish("t2", NULL, "c3"), "belay: 1 change: n3 added");
    SAME("", codex("end", "\"reason\":\"other\""));
}

/* CX-1: the events of one are not the other's */
TEST(each_agent_has_its_own_events) {
    started();
    static const char *const NONE[] = { "batch", "receipt", "undo", "what" };
    for (size_t i = 0; i < sizeof NONE / sizeof NONE[0]; i++)
        SAME("", codex(NONE[i], "\"turn_id\":\"t1\",\"command_name\":\"belay:%s\",\"command_args\":\"\",\"tool_calls\":[{\"tool_use_id\":\"c\"}]", NONE[i]));
    char in[600];
    snprintf(in, sizeof in, "{\"session_id\":\"s\",\"cwd\":\"%s\",\"agent_id\":\"g\"}", g_scope);
    SAME("", reply_of(hook_claude, "subagent-start", in));
    /* and what Codex's user types is a message like any other in Claude Code */
    call("t1", NULL, "c1", "rm b");
    snprintf(in, sizeof in, "{\"session_id\":\"s\",\"cwd\":\"%s\",\"prompt_id\":\"p\",\"prompt\":\"$belay:undo\"}", g_scope);
    HAS_NOT(reply_of(hook_claude, "prompt", in), "block");
    SAME("a\n", out_of("ls"));
}

/* CX-1 */
TEST(the_project_is_the_workspace_and_a_review_runs_nothing) {
    started();
    says("t1", "go on");
    sh("mkdir sub");
    char in[2000];
    snprintf(in, sizeof in, "{\"session_id\":\"s\",\"turn_id\":\"t1\",\"cwd\":\"%s/sub\",\"workspace_cwd\":\"%s\",\"tool_name\":\"apply_patch\",\"tool_use_id\":\"c1\"}",
             g_scope, g_scope);
    HAS(reply_of(hook_codex, "pre", in), "1 change: sub added");
    sh("echo p > sub/p");
    HAS(reply_of(hook_codex, "post", in), "belay: 1 change: sub/p added");
    SAME("1\n", out_of("ls '%s/scopes' | wc -l | tr -d ' '", g_state));
    /* a review's call never ends: opened, it would hold up an undo */
    SAME("", codex("pre", "\"turn_id\":\"t1\",\"agent_id\":\"g\",\"tool_name\":\"apply_patch\",\"tool_use_id\":\"r1\",\"review_only\":true"));
    HAS(undo("t2"), "belay undid the turn of ");
    SAME("a\nb\nsub\n", out_of("ls; ls sub"));
}

/* CX-4 */
TEST(undo_and_receipt_are_answered_as_messages) {
    started();
    says("t1", "go on");
    call("t1", NULL, "c1", "echo 1 >> a; rm b");
    codex("stop", "\"turn_id\":\"t1\"");
    const char *r = codex("prompt", "\"turn_id\":\"t2\",\"prompt\":\"$belay:undo  preview\"");
    HAS(r, "{\"decision\":\"block\",\"reason\":\"belay would undo the turn of ");
    HAS_NOT(r, "hookSpecificOutput");
    SAME("a\n", out_of("ls"));
    r = undo("t3");
    HAS(r, "{\"decision\":\"block\",\"reason\":\"belay undid the turn of ");
    HAS(r, ": 2 paths put back\\n  a  changed back\\n  b  restored\\n$belay:undo redo takes this back\\n\"}\n");
    SAME("one\ntwo\n", out_of("cat a b"));
    /* the link Codex may write for a skill, and space before it */
    r = codex("prompt", "\"turn_id\":\"t4\",\"prompt\":\"\\n [$belay:undo](/x/codex/undo/SKILL.md) redo \"");
    HAS(r, " again: 2 paths put back");
    HAS(r, "\\n$belay:undo undoes it again\\n");
    SAME("a\n", out_of("ls"));
    HAS(codex("prompt", "\"turn_id\":\"t5\",\"prompt\":\"$belay:undo everything\""), "$belay:undo step 3     only step 3, as $belay:receipt numbers it");
    r = codex("prompt", "\"turn_id\":\"t6\",\"prompt\":\"$belay:receipt\"");
    HAS(r, "{\"decision\":\"block\",\"reason\":\"");
    HAS(r, "\\n  D b\\n");
    HAS_NOT(r, "hookSpecificOutput");
    /* the agent is told with the next message that reaches it, and once */
    r = codex("prompt", "\"turn_id\":\"t7\",\"prompt\":\"go on\"");
    HAS(r, "\"hookSpecificOutput\":{\"hookEventName\":\"UserPromptSubmit\",\"additionalContext\":\"The user undid what you changed in the turn of ");
    HAS(r, "with belay's $belay:undo. ");
    HAS(r, "with belay's $belay:undo redo. ");
    HAS_NOT(codex("prompt", "\"turn_id\":\"t8\",\"prompt\":\"and\""), "additionalContext");
}

/* CX-4 */
TEST(any_other_message_is_the_agents) {
    started();
    says("t1", "go on");
    call("t1", NULL, "c1", "rm b");
    codex("stop", "\"turn_id\":\"t1\"");
    static const char *const TEXTS[] = { "use $belay:undo", "$belay:undoing", "$belay:undo.", "[$belay:undo] now", "[$belay:undo] or (not)", "[$belay:undo](x)now", "belay undo",
                                         "$belay", "$belay:receipts", "/belay:undo", "\\\"$belay:undo\\\"", "" };
    for (size_t i = 0; i < sizeof TEXTS / sizeof TEXTS[0]; i++) {
        HAS_NOT(codex("prompt", "\"turn_id\":\"m%zu\",\"prompt\":\"%s\"", i, TEXTS[i]), "block");
        SAME("a\n", out_of("ls"));
    }
    /* nor is a task an agent is given, whatever it begins with */
    HAS_NOT(codex("prompt", "\"turn_id\":\"x1\",\"agent_id\":\"g\",\"prompt\":\"$belay:undo\""), "block");
    SAME("a\n", out_of("ls"));
}

/* CX-5 */
TEST(nothing_is_undone_in_the_middle_of_a_turn) {
    started();
    says("t1", "go on");
    call("t1", NULL, "c1", "rm b");
    SAME("{\"decision\":\"block\",\"reason\":\"belay undid nothing: this turn is still running. Press Esc to stop it, or ask again when it is over.\"}\n", undo("t1"));
    HAS(codex("prompt", "\"turn_id\":\"t1\",\"prompt\":\"$belay:receipt\""), "\\n  D b\\n");
    SAME("a\n", out_of("ls"));
    call("t1", NULL, "c2", "rm a");
    codex("stop", "\"turn_id\":\"t1\"");
    HAS(undo("t2"), ": 2 paths put back");
    /* asked twice, it is asked twice: a command is no turn */
    HAS(undo("t2"), "nothing to undo");
}

/* CX-3 */
TEST(what_a_subagent_does_is_the_turns_that_sent_it) {
    started();
    says("t1", "send someone");
    begin("t1", NULL, "w1");
    SAME("", codex("subagent-start", "\"turn_id\":\"x1\",\"agent_id\":\"g\",\"agent_type\":\"default\""));
    SAME("", codex("prompt", "\"turn_id\":\"x1\",\"agent_id\":\"g\",\"prompt\":\"your task\""));
    call("x1", "g", "g1", "echo g1 > g1");
    finish("t1", NULL, "w1");
    HAS(codex("stop", "\"turn_id\":\"t1\""), "belay: 1 changed this turn in 2 tool calls");
    /* it goes on after the turn, and after the user's next message */
    call("x1", "g", "g2", "rm b");
    says("t2", "something else");
    call("x1", "g", "g3", "echo g3 > g3");
    call("t2", NULL, "c2", "echo c2 > c2");
    codex("subagent-stop", "\"turn_id\":\"x1\",\"agent_id\":\"g\"");
    HAS(codex("stop", "\"turn_id\":\"t2\""), "belay: 1 changed this turn in 1 tool call, and 1 not by its tool calls");
    HAS(undo("t3"), ": 1 path put back\\n  c2  removed\\n");
    HAS(undo("t4"), ": 3 paths put back\\n  b  restored\\n  g1  removed\\n  g3  removed\\n");
    SAME("a\nb\n", out_of("ls"));
    /* sent on another task, it works for the turn that gave it */
    says("t5", "send them again");
    codex("prompt", "\"turn_id\":\"x2\",\"agent_id\":\"g\",\"prompt\":\"another\"");
    call("x2", "g", "g4", "echo g4 > g4");
    call("t5", NULL, "c5", "echo c5 > c5");
    codex("stop", "\"turn_id\":\"t5\"");
    HAS(undo("t6"), ": 2 paths put back\\n  c5  removed\\n  g4  removed\\n");
}

/* CX-3: heard of first at a call of its own, and with no message known at all */
TEST(a_subagent_no_event_announced) {
    started();
    says("t1", "send someone");
    call("x1", "g", "g1", "echo g1 > g1");
    says("t2", "go on");
    call("x1", "g", "g2", "echo g2 > g2");
    call("t2", NULL, "c2", "echo c2 > c2");
    HAS(undo("t3"), ": 1 path put back\\n  c2  removed\\n");
    HAS(undo("t4"), ": 2 paths put back\\n  g1  removed\\n  g2  removed\\n");
    started();
    call("x1", "g", "g1", "echo g1 > g1");
    HAS(undo("t1"), ": 1 path put back\\n  g1  removed\\n");
}

/* CX-6 */
TEST(a_closed_agents_calls_are_over) {
    static const struct { const char *tool, *target; bool over; } ENDS[] = {
        { "multi_agent_v1close_agent", "g", true }, { "close_agent", "g", true }, { "collaborationinterrupt_agent", "g", true },
        { "multi_agent_v1close_agent", "other", false }, { "collaborationinterrupt_agent", "job_one", false },
        { "mcp__x__close_agent", "g", false }, { "multi_agent_v1wait_agent", "g", false },
    };
    for (size_t i = 0; i < sizeof ENDS / sizeof ENDS[0]; i++) {
        started();
        says("t1", "send someone");
        codex("subagent-start", "\"turn_id\":\"x1\",\"agent_id\":\"g\"");
        begin("x1", "g", "g1");
        sh("rm b");
        codex("stop", "\"turn_id\":\"t1\"");
        HAS(undo("t2"), "belay undid nothing: a tool call is still running");
        says("t3", "stop them");
        codex("pre", "\"turn_id\":\"t3\",\"tool_name\":\"%s\",\"tool_use_id\":\"e1\",\"tool_input\":{\"target\":\"%s\"}", ENDS[i].tool, ENDS[i].target);
        codex("post", "\"turn_id\":\"t3\",\"tool_name\":\"%s\",\"tool_use_id\":\"e1\",\"tool_input\":{\"target\":\"%s\"}", ENDS[i].tool, ENDS[i].target);
        codex("stop", "\"turn_id\":\"t3\"");
        HAS(undo("t4"), ENDS[i].over ? ": 1 path put back\\n  b  restored\\n" : "still running");
    }
}

/* CX-7 */
TEST(what_a_command_writes_after_its_turn_is_nobodys) {
    started();
    says("t1", "go on");
    begin("t1", NULL, "c1");
    sh("rm b");                                 /* Esc: no PostToolUse, no Stop, and it runs on */
    says("t2", "something else");
    sh("echo late > late");
    call("t2", NULL, "c2", "echo c2 > c2");
    codex("stop", "\"turn_id\":\"t2\"");
    HAS(undo("t3"), ": 1 path put back\\n  c2  removed\\n");
    SAME("a\nlate\n", out_of("ls"));
}

/* CX-3: what is kept for it goes with the session, or a day later */
TEST(the_file_of_the_turns_goes_with_its_session) {
    started();
    says("t1", "go on");
    call("t1", NULL, "c1", "rm b");
    SAME("1\n", turn_files());
    codex("end", "\"reason\":\"other\"");
    SAME("0\n", turn_files());
    codex("start", "\"source\":\"resume\"");
    says("t2", "go on");
    SAME("1\n", turn_files());
    char in[600];
    snprintf(in, sizeof in, "{\"session_id\":\"other\",\"cwd\":\"%s\",\"source\":\"startup\"}", g_scope);
    reply_of(hook_codex, "start", in);
    SAME("1\n", turn_files());
    out_of("touch -t 202001010000 '%s'/scopes/*/watch/turns-*", g_state);
    reply_of(hook_codex, "start", in);
    SAME("0\n", turn_files());
}

/* CX-8 */
TEST(its_words_are_codexs) {
    char home[600], in[1400];
    snprintf(home, sizeof home, "%.500s/home", g_dir);
    snprintf(in, sizeof in, "{\"session_id\":\"s\",\"cwd\":\"%s\",\"turn_id\":\"t1\",\"source\":\"startup\",\"prompt\":\"$belay:receipt\"}", home);
    HAS(reply_of(hook_codex, "start", in), "too wide. Start Codex in a project directory to record it.");
    HAS(reply_of(hook_codex, "prompt", in), "too wide. Start Codex in a project directory to record it.");
    started();
    HAS(codex("prompt", "\"turn_id\":\"t1\",\"prompt\":\"$belay:receipt\""), "belay has no receipt for this directory yet");
    setenv("CLAUDE_PLUGIN_OPTION_NETWORK", "true", 1);
    snprintf(in, sizeof in, "%s/env", g_dir);
    setenv("CLAUDE_ENV_FILE", in, 1);
    HAS_NOT(codex("start", "\"source\":\"startup\""), "connections");
    ASSERT_EQ_INT(-1, access(in, F_OK));
    unsetenv("CLAUDE_PLUGIN_OPTION_NETWORK");
    unsetenv("CLAUDE_ENV_FILE");
}

/* CX-1 */
TEST(input_that_is_not_an_events_is_said) {
    started();
    HAS(reply_of(hook_codex, "pre", "{"), "could not record: the hook's input could not be read");
    HAS(reply_of(hook_codex, "pre", "{\"cwd\":\"/x\"}"), "could not record: the hook's input names no session or directory");
    /* no turn: recorded, each call a turn of its own */
    codex("prompt", "\"prompt\":\"go on\"");
    codex("pre", "\"tool_name\":\"Bash\",\"tool_use_id\":\"c1\"");
    sh("rm b");
    HAS(codex("post", "\"tool_name\":\"Bash\",\"tool_use_id\":\"c1\""), "belay: " RED " b removed (not in git)");
    HAS(codex("prompt", "\"prompt\":\"$belay:undo\""), ": 1 path put back\\n  b  restored\\n");
}

/* UN-K7, UN-K8 in Codex's words */
TEST(undo_can_keep_what_git_has) {
    static const char GIT[] = "git -c user.name=n -c user.email=n@n";
    started();
    sh("head -c 70000 /dev/zero | tr '\\0' x > big; git init -q; git add big; %s commit -qm one", GIT);
    call("t1", NULL, "c1", "echo 1 > n");
    HAS(codex("start", "\"source\":\"startup\""),
        "\\nbelay: undo takes 70 KB of files here from git. If .git is deleted, it cannot put them back; $belay:undo git-proof keeps copies of them\"}");
    HAS_NOT(codex("start", "\"source\":\"startup\""), "from git");
    const char *r = codex("prompt", "\"turn_id\":\"t2\",\"prompt\":\"$belay:undo git-proof\"");
    HAS(r, "{\"decision\":\"block\",\"reason\":\"belay keeps its own copies of the files git has here: 70 KB\\nIf .git is deleted, ");
    HAS(r, " $belay:undo git-proof off ends this\\n\"}\n");
    call("t3", NULL, "c2", "rm -rf .git big");
    HAS(undo("t4"), "\\n  big  restored\\n");
    HAS(codex("prompt", "\"turn_id\":\"t5\",\"prompt\":\"$belay:undo git-proof off\""), "\"reason\":\"belay keeps no copies of what git has: 0 bytes freed\\n\"}");
}

int main(void) {
    setenv("BELAY_LINES", "all", 1);         /* every line, as watch-v1 has them; test_show.c has what is shown unasked */
    umask(022);
    snprintf(g_dir, sizeof g_dir, "/tmp/belay_codex_%d", (int)getpid());
    mkdir(g_dir, 0700);
    char real[PATH_MAX];
    if (realpath(g_dir, real) != NULL) snprintf(g_dir, sizeof g_dir, "%.200s", real);
    snprintf(g_scope, sizeof g_scope, "%s/proj", g_dir);
    snprintf(g_state, sizeof g_state, "%s/state", g_dir);
    setenv("BELAY_STATE_DIR", g_state, 1);
    char home[500];
    snprintf(home, sizeof home, "%s/home", g_dir);
    mkdir(home, 0700);
    setenv("HOME", home, 1);
    setenv("CLAUDE_PROJECT_DIR", "/nowhere", 1);        /* Codex started from Claude Code's shell: not its project */
    setenv("CLAUDE_CODE_ENTRYPOINT", "claude-vscode", 1);
    RUN(a_turn_is_told_as_in_claude_code);
    RUN(each_agent_has_its_own_events);
    RUN(the_project_is_the_workspace_and_a_review_runs_nothing);
    RUN(undo_and_receipt_are_answered_as_messages);
    RUN(any_other_message_is_the_agents);
    RUN(nothing_is_undone_in_the_middle_of_a_turn);
    RUN(what_a_subagent_does_is_the_turns_that_sent_it);
    RUN(a_subagent_no_event_announced);
    RUN(a_closed_agents_calls_are_over);
    RUN(what_a_command_writes_after_its_turn_is_nobodys);
    RUN(the_file_of_the_turns_goes_with_its_session);
    RUN(its_words_are_codexs);
    RUN(input_that_is_not_an_events_is_said);
    RUN(undo_can_keep_what_git_has);
    char cmd[600];
    snprintf(cmd, sizeof cmd, "rm -rf '%s'", g_dir);
    if (system(cmd) != 0) { /* the harness says */ }
    return belay_test_report();
}
