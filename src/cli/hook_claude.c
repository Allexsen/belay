/*
 *  belay hook claude-code EVENT: the Claude Code adapter, and the only
 *  place that knows Claude Code (NOTES/watch-structure.md section 3). It
 *  reads the hook's JSON from standard input, maps the event to the
 *  operations of `belay watch`, and writes the hook's JSON reply.
 *
 *  Its exit status is 0 whatever happens: a hook that fails must not stop a
 *  tool call or a session. What went wrong is a line, never silence.
 *
 *  Facts about Claude Code used here were probed on 2.1.322 (2026-11-10):
 *    - SessionStart has `source`; "startup" is a fresh session.
 *    - PreToolUse and PostToolUse carry the same `tool_use_id`; a subagent's
 *      carry the parent's `session_id` and an `agent_id`.
 *    - PostToolBatch lists every call of its batch in `tool_calls`; a call
 *      the harness blocked gets nothing else.
 *    - a call the user denies or interrupts fires only its PreToolUse.
 *    - UserPromptSubmit also fires when a background command ends, with a
 *      prompt that begins "<task-notification>", and while a call is open.
 *  Probed on 2.1.322 again (2026-11-30, `claude -p` and a pty, dump hooks):
 *    - every event of a turn carries its `prompt_id`; a subagent's calls
 *      carry the `prompt_id` of the turn that started it, after that turn's
 *      Stop too; a message typed while a call runs keeps the turn's id, the
 *      next prompt after an interrupt has a new one.
 *    - a call interrupted with Esc fires no PostToolUse, PostToolUseFailure
 *      or Stop; the next prompt does fire, and the Stop after it.
 *    - a background subagent stopped by TaskStop fires nothing more: no
 *      PostToolUse of its open call, no SubagentStop. TaskStop's own
 *      `tool_input.task_id` is the agent's id.
 *    - Stop carries `background_tasks`: the tasks still running, each with
 *      `id` (a subagent's: its agent id), `type` ("subagent") and `status`.
 */
#define _GNU_SOURCE
#include "cli.h"
#include "cli_internal.h"
#include "watch/undo.h"
#include "keepgit.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "belay/error.h"
#include "belay/json.h"
#include "watch/access.h"
#include "watch/callrec.h"
#include "watch/ledger.h"
#include "watch/readwatch.h"
#include "watch/secrets.h"
#include "watch/run.h"
#include "watch/watch_cmd.h"

#define RED "\xf0\x9f\x94\xb4"
#define INPUT_MAX ((size_t)256 << 20)

/* The agent whose hook this is: what the user types to it, and its name. */
struct host {
    bool codex;
    const char *name, *undo, *receipt, *tail;
};
static const struct host CLAUDE = { false, "Claude Code", "/belay:undo", "/belay:receipt", " \xc2\xb7 full receipt: /belay:receipt" };
static const struct host CODEX = { true, "Codex", "$belay:undo", "$belay:receipt", " \xc2\xb7 full receipt: $belay:receipt" };

/* ---- the hook's input: the top level of one JSON object ---- */

struct hin {
    char session[WATCH_ID_MAX + 1], call[WATCH_ID_MAX + 1], agent[WATCH_ID_MAX + 1], source[32], command[64], args[128], tool[64];
    char cwd[PATH_MAX], prompt[WATCH_ID_MAX + 1], task[WATCH_ID_MAX + 1], file[PATH_MAX], event[32], url[2050];
    bool background;
    bool notification;          /* the prompt begins "<task-notification>" */
    bool undo, receipt;         /* the prompt is /belay:undo, /belay:receipt */
    struct wsb calls;           /* tool_calls[].tool_use_id, separated by a space */
    bool have_tasks, workflow;
    struct wsb tasks;           /* background_tasks[].id, separated by a space */
    char t_id[WATCH_ID_MAX + 1], t_type[64];   /* one task's, while it is read */
    char turn[WATCH_ID_MAX + 1], target[WATCH_ID_MAX + 1], project[PATH_MAX], text[PATH_MAX + 200];     /* Codex's */
    bool review;
};

static const char *ws(const char *p, const char *e) {
    while (p < e && (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')) p++;
    return p;
}

/* A JSON string at p (its opening quote) decoded into buf, at most cap - 1
 * bytes kept; the byte after its closing quote, or NULL when it is not one.
 * \uXXXX is kept as '?': no id or path belay reads here has one. */
static const char *string(const char *p, const char *e, char *buf, size_t cap) {
    if (p >= e || *p != '"') return NULL;
    size_t w = 0;
    for (p++; p < e && *p != '"'; p++) {
        char c = *p;
        if ((unsigned char)c < 0x20) return NULL;
        if (c == '\\') {
            if (++p >= e) return NULL;
            switch (*p) {
            case 'n': c = '\n'; break;
            case 't': c = '\t'; break;
            case 'r': c = '\r'; break;
            case 'b': c = '\b'; break;
            case 'f': c = '\f'; break;
            case 'u':
                if (e - p < 5) return NULL;
                p += 4;
                c = '?';
                break;
            case '"': case '\\': case '/': c = *p; break;
            default: return NULL;
            }
        }
        if (buf != NULL && w + 1 < cap) buf[w++] = c;
    }
    if (p >= e) return NULL;
    if (buf != NULL && cap > 0) buf[w] = '\0';
    return p + 1;
}

/* The byte after the JSON value at p, whatever it is and however deep; NULL
 * when it is not one. No recursion: brackets are counted. */
static const char *skip(const char *p, const char *e) {
    p = ws(p, e);
    if (p >= e) return NULL;
    if (*p == '"') return string(p, e, NULL, 0);
    if (*p != '{' && *p != '[') {
        const char *q = p;
        while (q < e && *q != ',' && *q != '}' && *q != ']' && *q != ' ' && *q != '\n' && *q != '\t' && *q != '\r') q++;
        return q > p ? q : NULL;
    }
    size_t depth = 0;
    while (p < e) {
        if (*p == '"') {
            if ((p = string(p, e, NULL, 0)) == NULL) return NULL;
            continue;
        }
        if (*p == '{' || *p == '[') depth++;
        else if ((*p == '}' || *p == ']') && --depth == 0) return p + 1;
        p++;
    }
    return NULL;
}

/* The members of the object at p: fn(ctx, key, value start) for each. The
 * byte after the object, or NULL. */
typedef void (*member_fn)(void *ctx, const char *key, const char *val, const char *e);
static const char *object(const char *p, const char *e, member_fn fn, void *ctx) {
    p = ws(p, e);
    if (p >= e || *p != '{') return NULL;
    p = ws(p + 1, e);
    if (p < e && *p == '}') return p + 1;
    for (;;) {
        char key[64];
        if ((p = string(ws(p, e), e, key, sizeof key)) == NULL) return NULL;
        p = ws(p, e);
        if (p >= e || *p != ':') return NULL;
        const char *val = ws(p + 1, e);
        fn(ctx, key, val, e);
        if ((p = skip(val, e)) == NULL) return NULL;
        p = ws(p, e);
        if (p < e && *p == ',') { p++; continue; }
        return p < e && *p == '}' ? p + 1 : NULL;
    }
}

static void call_member(void *ctx, const char *key, const char *val, const char *e) {
    struct hin *h = ctx;
    char id[WATCH_ID_MAX + 2];
    if (strcmp(key, "tool_use_id") == 0 && string(val, e, id, sizeof id) != NULL && ledger_id_valid(id))
        wsb_f(&h->calls, "%s%s", h->calls.n ? " " : "", id);
}

static void input_member(void *ctx, const char *key, const char *val, const char *e) {
    struct hin *h = ctx;
    if (strcmp(key, "task_id") == 0) string(val, e, h->task, sizeof h->task);
    else if (strcmp(key, "file_path") == 0 || strcmp(key, "path") == 0) string(val, e, h->file, sizeof h->file);
    else if (strcmp(key, "url") == 0) string(val, e, h->url, sizeof h->url);
    else if (strcmp(key, "target") == 0) string(val, e, h->target, sizeof h->target);
    else if (strcmp(key, "run_in_background") == 0) h->background = e - val >= 4 && memcmp(val, "true", 4) == 0;
}

static void task_member(void *ctx, const char *key, const char *val, const char *e) {
    struct hin *h = ctx;
    if (strcmp(key, "id") == 0) string(val, e, h->t_id, sizeof h->t_id);
    else if (strcmp(key, "type") == 0) string(val, e, h->t_type, sizeof h->t_type);
}

static void top_member(void *ctx, const char *key, const char *val, const char *e) {
    struct hin *h = ctx;
    const char *prompt = h->text;
    if (strcmp(key, "session_id") == 0) string(val, e, h->session, sizeof h->session);
    else if (strcmp(key, "tool_use_id") == 0) string(val, e, h->call, sizeof h->call);
    else if (strcmp(key, "agent_id") == 0) string(val, e, h->agent, sizeof h->agent);
    else if (strcmp(key, "source") == 0) string(val, e, h->source, sizeof h->source);
    else if (strcmp(key, "hook_event_name") == 0) string(val, e, h->event, sizeof h->event);
    else if (strcmp(key, "command_name") == 0) string(val, e, h->command, sizeof h->command);
    else if (strcmp(key, "command_args") == 0) string(val, e, h->args, sizeof h->args);
    else if (strcmp(key, "tool_name") == 0) string(val, e, h->tool, sizeof h->tool);
    else if (strcmp(key, "cwd") == 0) string(val, e, h->cwd, sizeof h->cwd);
    else if (strcmp(key, "prompt_id") == 0) string(val, e, h->prompt, sizeof h->prompt);
    else if (strcmp(key, "turn_id") == 0) string(val, e, h->turn, sizeof h->turn);
    else if (strcmp(key, "workspace_cwd") == 0) string(val, e, h->project, sizeof h->project);
    else if (strcmp(key, "review_only") == 0) h->review = e - val >= 4 && memcmp(val, "true", 4) == 0;
    else if (strcmp(key, "tool_input") == 0 && val < e && *val == '{') object(val, e, input_member, h);
    else if (strcmp(key, "background_tasks") == 0 && val < e && *val == '[') {
        h->have_tasks = true;
        const char *p = ws(val + 1, e);
        while (p != NULL && p < e && *p != ']') {
            h->t_id[0] = h->t_type[0] = '\0';
            const char *q = *p == '{' ? object(p, e, task_member, h) : skip(p, e);
            if (q != NULL && h->t_id[0] != '\0' && ledger_id_valid(h->t_id))
                wsb_f(&h->tasks, "%s%s", h->tasks.n ? " " : "", h->t_id);
            if (q != NULL && strstr(h->t_type, "workflow") != NULL) h->workflow = true;
            p = q != NULL ? ws(q, e) : NULL;
            if (p != NULL && p < e && *p == ',') p = ws(p + 1, e);
        }
        if (p == NULL) h->workflow = true;      /* not read to its end: none is known gone */
    }
    else if (strcmp(key, "prompt") == 0 && string(val, e, h->text, sizeof h->text) != NULL) {
        h->notification = strncmp(prompt, "<task-notification>", 19) == 0;
        h->undo = strcmp(prompt, "/belay:undo") == 0 || strncmp(prompt, "/belay:undo ", 12) == 0;
        h->receipt = strcmp(prompt, "/belay:receipt") == 0 || strncmp(prompt, "/belay:receipt ", 15) == 0;
    }
    else if (strcmp(key, "tool_calls") == 0 && val < e && *val == '[') {
        const char *p = ws(val + 1, e);
        while (p != NULL && p < e && *p != ']') {
            const char *q = *p == '{' ? object(p, e, call_member, h) : skip(p, e);
            p = q != NULL ? ws(q, e) : NULL;
            if (p != NULL && p < e && *p == ',') p = ws(p + 1, e);
        }
    }
}

int hook_claude_parse(const char *buf, size_t len, struct hook_claude_in *out) {
    static struct hin h;
    memset(&h, 0, sizeof h);
    memset(out, 0, sizeof *out);
    const char *end = object(buf, buf + len, top_member, &h);
    if (end == NULL || h.calls.bad || h.tasks.bad) {
        free(h.calls.p);
        free(h.tasks.p);
        return -1;
    }
    snprintf(out->session, sizeof out->session, "%s", h.session);
    snprintf(out->call, sizeof out->call, "%s", h.call);
    snprintf(out->agent, sizeof out->agent, "%s", h.agent);
    snprintf(out->source, sizeof out->source, "%s", h.source);
    snprintf(out->command, sizeof out->command, "%s", h.command);
    snprintf(out->args, sizeof out->args, "%s", h.args);
    snprintf(out->tool, sizeof out->tool, "%s", h.tool);
    snprintf(out->cwd, sizeof out->cwd, "%s", h.cwd);
    snprintf(out->prompt, sizeof out->prompt, "%s", ledger_id_valid(h.prompt) ? h.prompt : "");
    snprintf(out->task, sizeof out->task, "%s", ledger_id_valid(h.task) ? h.task : "");
    snprintf(out->file, sizeof out->file, "%s", h.file);
    out->failed = strcmp(h.event, "PostToolUseFailure") == 0;
    if (strlen(h.url) < sizeof out->url) memcpy(out->url, h.url, strlen(h.url) + 1);
    out->background = h.background;
    out->notification = h.notification;
    out->undo = h.undo;
    out->receipt = h.receipt;
    snprintf(out->turn, sizeof out->turn, "%s", ledger_id_valid(h.turn) ? h.turn : "");
    snprintf(out->target, sizeof out->target, "%s", ledger_id_valid(h.target) ? h.target : "");
    snprintf(out->project, sizeof out->project, "%s", h.project);
    snprintf(out->text, sizeof out->text, "%s", h.text);
    out->review = h.review;
    out->calls = h.calls.p;         /* the caller frees it */
    out->have_tasks = h.have_tasks;
    out->workflow = h.workflow;
    out->tasks = h.tasks.p;
    return 0;
}

/* LN-18: Claude Code's tools that cannot write a file (its tools reference,
 * fetched 2026-11-29): they read, search, fetch a page or keep the session's
 * task list. None runs a command, starts an agent, or reaches an MCP server
 * or a language server. Matched exactly; any other name is recorded. */
static bool cannot_write(const char *tool) {
    static const char *const TOOLS[] = { "Read", "Grep", "Glob", "WebFetch", "WebSearch", "TodoWrite", "TaskCreate",
                                         "TaskGet", "TaskList", "TaskUpdate", "AskUserQuestion", "ToolSearch" };
    for (size_t i = 0; i < sizeof TOOLS / sizeof TOOLS[0]; i++)
        if (strcmp(tool, TOOLS[i]) == 0) return true;
    return false;
}

/* AC-2a: the calls whose commands' reads are recorded: they run programs of
 * their own. Edit and Write read the file they change themselves. */
static bool runs_commands(const char *tool) { return strcmp(tool, "Bash") == 0 || strncmp(tool, "mcp__", 5) == 0; }

/* AC-9: WebFetch's URL as a connection, and AC-8a's values in it. */
static void fetched(int wdfd, const char *scope, const char *url, struct waccess *a) {
    const char *p = strstr(url, "://"), *host = p != NULL ? p + 3 : NULL;
    if (host == NULL) return;
    const size_t auth = strcspn(host, "/?#");
    for (size_t i = auth; i-- > 0;) if (host[i] == '@') { host += i + 1; break; }
    char name[256];
    const bool six = host[0] == '[';
    const size_t n = six ? strcspn(++host, "]") : strcspn(host, ":/?#");
    size_t w = 0;
    for (size_t i = 0; i < n && w + 1 < sizeof name; i++) name[w++] = (char)(host[i] >= 'A' && host[i] <= 'Z' ? host[i] + 32 : host[i] > 0x20 && host[i] < 0x7f ? host[i] : '?');
    name[w] = '\0';
    struct in_addr four;
    struct in6_addr addr6;
    const bool v4 = inet_pton(AF_INET, name, &four) == 1, v6 = six && inet_pton(AF_INET6, name, &addr6) == 1;
    if (w == 0 || strcmp(name, "localhost") == 0 || (v4 && (strncmp(name, "127.", 4) == 0 || strncmp(name, "0.", 2) == 0)) ||
        (v6 && (IN6_IS_ADDR_LOOPBACK(&addr6) || IN6_IS_ADDR_UNSPECIFIED(&addr6) || (IN6_IS_ADDR_V4MAPPED(&addr6) && ((const uint8_t *)&addr6)[12] == 127)))) return;
    int port = strncmp(url, "http://", 7) == 0 ? 80 : 443;
    const char *after = host + n + (six && host[n] == ']');
    if (*after == ':') port = atoi(after + 1);
    struct wconn *c = waccess_conn(a, name, port, "WebFetch", !v4 && !v6, false);
    struct secrets s = { 0 };
    static bool found[SECRETS_MAX];
    if (c != NULL && wdfd != -1 && secrets_load(&s, wdfd, scope) == 0) {
        secrets_look(&s, url, strlen(url), found);
        for (size_t i = 0; i < s.n; i++)
            if (found[i] && waccess_had(c, s.v[i].name, s.v[i].file) == -1) a->conn_lost = true;
    } else {
        a->conn_lost |= c == NULL;
    }
    secrets_free(&s);
}

static char *read_all(FILE *in, size_t *len) {
    size_t cap = 65536, n = 0;
    char *buf = malloc(cap);
    while (buf != NULL) {
        const size_t k = fread(buf + n, 1, cap - n, in);
        n += k;
        if (k == 0) break;
        if (n == cap) {
            if (cap >= INPUT_MAX) { free(buf); return NULL; }
            char *q = realloc(buf, cap * 2);
            if (q == NULL) { free(buf); return NULL; }
            buf = q;
            cap *= 2;
        }
    }
    *len = n;
    return buf;
}

/* AC-5: the plugin's option, as Claude Code hands it to a hook */
static bool network_on(void) {
    const char *v = getenv("CLAUDE_PLUGIN_OPTION_NETWORK");
    return v != NULL && (strcmp(v, "true") == 0 || strcmp(v, "1") == 0);
}

static void quoted(struct wsb *b, const char *s) {
    wsb_f(b, "'");
    for (; *s != '\0'; s++) wsb_f(b, *s == '\'' ? "'\\''" : "%c", *s);
    wsb_f(b, "'");
}

/* Puts the recorder before every Bash command of the session, or takes it
 * away: Claude Code runs what a SessionStart hook writes to CLAUDE_ENV_FILE
 * before each, in the same shell, once the command was allowed, and a session
 * resumed or compacted finds there what its start wrote. That shell runs
 * itself again under `belay hook call`, with its own name, arguments and
 * options; when it cannot, it goes on (AC-11). BELAY_CALL says to the second
 * that it is one; _belay_call, kept from its children, to any copy after. */
#define ENV_FROM "# belay: connections, from\n"
#define ENV_TO   "# belay: connections, to\n"
static bool network_start(const char *scope, const char *session, bool on) {
    const char *file = getenv("CLAUDE_ENV_FILE");
    char self[PATH_MAX];
    if (file == NULL || file[0] == '\0') return false;
    struct wsb b = { 0 };
    FILE *f = fopen(file, "re");
    if (f == NULL && errno != ENOENT) return false;         /* others' lines may be in it */
    size_t len = 0;
    char *old = f != NULL ? read_all(f, &len) : NULL;
    if (f != NULL) fclose(f);
    if (old == NULL && f != NULL) return false;
    bool had = false;
    for (size_t at = 0; old != NULL && at < len;) {         /* everyone else's lines stay, belay's go */
        const char *from = memmem(old + at, len - at, ENV_FROM, strlen(ENV_FROM));
        const char *to = from != NULL ? memmem(from, len - (size_t)(from - old), ENV_TO, strlen(ENV_TO)) : NULL;
        const size_t end = from != NULL ? (size_t)(from - old) : len;
        wsb_f(&b, "%.*s", (int)(end - at), old + at);
        at = to != NULL ? (size_t)(to - old) + strlen(ENV_TO) : len;
        had |= from != NULL;                                /* one without its end was cut short: nothing after it can run */
    }
    free(old);
    const ssize_t n = readlink("/proc/self/exe", self, sizeof self - 1);
    on = on && n > 0 && callrec_here();
    if (on) {
        self[n] = '\0';
        if (b.n > 0 && b.p[b.n - 1] != '\n') wsb_f(&b, "\n");
        wsb_f(&b, ENV_FROM "if [ -n \"${BELAY_CALL:-}\" ]; then unset BELAY_CALL; _belay_call=1\n"
                  "elif [ -z \"${_belay_call:-}\" ] && [ -n \"${BASH_EXECUTION_STRING:-}\" ] && [ -x ");
        quoted(&b, self);
        wsb_f(&b, " ]; then\n_belay_call=(\"$BASH\"); shopt -q login_shell && _belay_call+=(-l)\n"
                  "shopt -q extglob && _belay_call+=(-O extglob); [[ -o pipefail ]] && _belay_call+=(-o pipefail)\nshopt -s execfail; BELAY_CALL=1 exec ");
        quoted(&b, self);
        wsb_f(&b, " hook call --scope ");
        quoted(&b, scope);
        wsb_f(&b, " --session ");
        quoted(&b, session);
        wsb_f(&b, " -- \"${_belay_call[@]}\" \"-${-//[!aefnuvxCET]/}c\" \"$BASH_EXECUTION_STRING\" \"$0\" \"$@\"; shopt -u execfail; unset _belay_call; _belay_call=1\n"
                  "elif [ -z \"${_belay_call:-}\" ] && [ -n \"${ZSH_EXECUTION_STRING:-}\" ] && [ -x ");
        quoted(&b, self);
        wsb_f(&b, " ]; then BELAY_CALL=1 exec ");
        quoted(&b, self);
        wsb_f(&b, " hook call --scope ");
        quoted(&b, scope);
        wsb_f(&b, " --session ");
        quoted(&b, session);
        wsb_f(&b, " -- \"$(readlink /proc/$$/exe)\" -c \"$ZSH_EXECUTION_STRING\" \"$0\" \"$@\"\nfi\n" ENV_TO);
    }
    bool ok = !b.bad;
    if (ok && (on || had)) {                    /* whole or not at all: half of it would break every command */
        char tmp[PATH_MAX];
        ok = (size_t)snprintf(tmp, sizeof tmp, "%s.belay-%ld", file, (long)getpid()) < sizeof tmp;
        const int fd = ok ? open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600) : -1;
        ok = fd != -1 && write(fd, b.p != NULL ? b.p : "", b.n) == (ssize_t)b.n;
        if (fd != -1) ok = close(fd) == 0 && ok;
        ok = ok && rename(tmp, file) == 0;
        if (!ok && fd != -1) unlink(tmp);
    }
    free(b.p);
    return ok && on;
}

/* ---- the reply ---- */

static void reply_message(FILE *out, const char *lines) {
    size_t n = strlen(lines);
    while (n > 0 && lines[n - 1] == '\n') n--;
    if (n == 0) return;
    char *esc = malloc(6 * n + 1);
    if (esc == NULL || belay_json_escape(esc, 6 * n + 1, lines, n) == -1) {
        belay_err_clear();
        fputs("{\"systemMessage\":\"belay: " RED " could not record: out of memory\"}\n", out);
    } else {
        fprintf(out, "{\"systemMessage\":\"%s\"}\n", esc);
    }
    free(esc);
}

static void reply_block(FILE *out, const char *text, const struct host *host) {
    const size_t n = strlen(text);
    char *esc = malloc(6 * n + 1);
    if (esc != NULL && belay_json_escape(esc, 6 * n + 1, text, n) == 0)
        fprintf(out, "{\"decision\":\"block\",\"reason\":\"%s\"%s}\n", esc, host->codex ? "" :      /* CX-4 */
                ",\"hookSpecificOutput\":{\"hookEventName\":\"UserPromptExpansion\",\"suppressOriginalPrompt\":true}");
    belay_err_clear();
    free(esc);
}

/* A prompt's: the lines for the person, and what the agent is told (undo.md UN-15). */
static void reply_prompt(FILE *out, const char *lines, const char *context) {
    size_t n = strlen(lines);
    while (n > 0 && lines[n - 1] == '\n') n--;
    const size_t c = strlen(context);
    char *a = malloc(6 * n + 1), *b = malloc(6 * c + 1);
    if (a != NULL && b != NULL && belay_json_escape(a, 6 * n + 1, lines, n) == 0 && belay_json_escape(b, 6 * c + 1, context, c) == 0) {
        fputc('{', out);
        if (n > 0) fprintf(out, "\"systemMessage\":\"%s\",", a);
        fprintf(out, "\"hookSpecificOutput\":{\"hookEventName\":\"UserPromptSubmit\",\"additionalContext\":\"%s\"}}\n", b);
    } else {
        belay_err_clear();
        reply_message(out, lines);
    }
    free(a);
    free(b);
}

/* ---- the daily prune (state-retention-watch WR-10, WR-12) ---- */

/* Test hook: false, and no Stop starts the detached prune (it outlives the
 * test that started it, and works on the next one's directories). */
bool hook_claude_prunes = true;

/* The record's directory for housekeeping files, opened without a lock; -1
 * when there is no record. */
static int watch_dir(const char *scope) {
    struct scope sc;
    struct state st;
    st.dir_fd = st.cp_fd = st.lock_fd = -1;
    int fd = -1;
    if (scope_resolve(scope, &sc) == 0 && state_open(&sc, false, &st, NULL) == 0 && st.dir_fd != -1)
        fd = openat(st.dir_fd, "watch", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    state_close(&st);
    belay_err_clear();
    return fd;
}

/* What the last prune said when it failed, as a line; then forgotten. */
static void prune_said(int dfd, struct wsb *lines) {
    const int fd = openat(dfd, "prune.log", O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd == -1) return;
    char buf[400];
    const ssize_t n = read(fd, buf, sizeof buf - 1);
    close(fd);
    unlinkat(dfd, "prune.log", 0);
    if (n <= 0) return;
    buf[n] = '\0';
    buf[strcspn(buf, "\n")] = '\0';
    char *esc = receipt_escaped(buf, strlen(buf));
    wsb_f(lines, "belay: " RED " the last prune failed: %s\n", esc != NULL ? esc : "");
    free(esc);
}

/* Once a day at most: `belay prune --keep-days 7 --watch-only`, detached. */
static void prune_daily(const char *scope, int dfd) {
    struct stat fs;
    const time_t now = time(NULL);
    if (fstatat(dfd, "pruned", &fs, AT_SYMLINK_NOFOLLOW) == 0 && now - fs.st_mtime < 86400) return;
    const int stamp = openat(dfd, "pruned", O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (stamp == -1) return;
    futimens(stamp, NULL);
    close(stamp);
    fflush(NULL);
    const pid_t pid = fork();
    if (pid != 0) {
        if (pid > 0) waitpid(pid, NULL, 0);     /* the child below, which leaves at once */
        return;
    }
    if (fork() != 0) _exit(0);                  /* the grandchild is no one's to wait for */
    setsid();
    const int null = open("/dev/null", O_RDWR | O_CLOEXEC);
    if (null == -1) _exit(0);
    dup2(null, 0);
    dup2(null, 1);
    dup2(null, 2);
    char *said = NULL;
    size_t n = 0;
    FILE *sink = fdopen(null, "w"), *errs = open_memstream(&said, &n);
    if (sink == NULL || errs == NULL) _exit(0);
    char *argv[] = { "belay", "prune", "--scope", (char *)scope, "--keep-days", "7", "--watch-only", NULL };
    const int rc = cli_main(7, argv, sink, errs);
    fclose(errs);
    if (rc != 0) {
        /* only a prune that failed leaves a log, and only once it has ended: its last line */
        const char *line = said;
        for (const char *p = said; p != NULL && *p != '\0'; p++)
            if (*p == '\n' && p[1] != '\0') line = p + 1;
        char text[400];
        if (line == NULL || line[0] == '\0') snprintf(text, sizeof text, "belay: prune exited %d\n", rc);
        else snprintf(text, sizeof text, "%.380s", line);
        state_write_whole(dfd, "prune.log", text, strlen(text), "prune.log");
    }
    _exit(0);
}

/* ---- /belay:receipt ---- */

/* `code --reuse-window FILE`, waited for a few seconds. true when it ran and exited 0. */
static bool open_in_editor(const char *file) {
    fflush(NULL);
    const pid_t pid = fork();
    if (pid == -1) return false;
    if (pid == 0) {
        const int null = open("/dev/null", O_RDWR);
        if (null != -1) { dup2(null, 0); dup2(null, 1); dup2(null, 2); }
        execlp("code", "code", "--reuse-window", file, (char *)NULL);
        _exit(127);
    }
    for (int i = 0; i < 100; i++) {
        int status;
        const pid_t r = waitpid(pid, &status, WNOHANG);
        if (r == pid) return WIFEXITED(status) && WEXITSTATUS(status) == 0;
        if (r == -1) return false;
        nanosleep(&(struct timespec){ 0, 100 * 1000000L }, NULL);
    }
    kill(pid, SIGKILL);
    waitpid(pid, NULL, 0);
    return false;
}

/* TL-14b's line, without its newline: a directory too wide to watch, the
 * home directory said as such (no path under it is too wide: TL-14) */
static void too_wide(struct wsb *w, const char *path, const struct host *host) {
    const char *home = getenv("HOME");
    char real[PATH_MAX];
    char *shown = NULL;
    if (home != NULL && home[0] == '/' && realpath(home, real) != NULL && strcmp(real, path) == 0)
        wsb_f(w, "belay: " RED " not watching ~ (your home directory): too wide");
    else if ((shown = flag_shown(path, strlen(path))) != NULL)
        wsb_f(w, "belay: " RED " not watching %s: too wide", shown);
    else
        wsb_f(w, "belay: " RED " not watching this directory: too wide");
    free(shown);
    wsb_f(w, ". Start %s in a project directory to record it.", host->name);
}

/* LN-11's line: the directory a start records, $HOME at its start as ~;
 * then LN-17's words, when the session's first step has them */
static void recording(struct wsb *w, const char *path, const char *over, bool marks, const char *net) {
    const char *home = getenv("HOME");
    char real[PATH_MAX];
    size_t hl = 0;
    if (home != NULL && home[0] == '/' && realpath(home, real) != NULL) hl = strlen(real);
    const bool under = hl > 1 && strncmp(path, real, hl) == 0 && path[hl] == '/';
    const char *p = under ? path + hl + 1 : path;
    char *shown = flag_shown(p, strlen(p));
    wsb_f(w, "belay: recording %s%s%s%s%s%s\n", under ? "~/" : "", shown != NULL ? shown : "this directory",
          over[0] != '\0' ? " \xc2\xb7 " : "", over,
          marks ? "" : " \xc2\xb7 reads by commands are not recorded here", net);      /* AC-4, AC-5 */
    free(shown);
}

/* undo.md UN-K8: once for each directory, that undo needs its git. */
static void needs_git(struct wsb *w, const struct scope *sc, const struct host *host) {
    struct state st;
    char much[24];
    st.dir_fd = st.cp_fd = st.lock_fd = -1;
    if (state_open(sc, false, &st, NULL) == 0 && st.dir_fd != -1 && !keepgit_proof(&st) && keepgit_bytes(&st) > 0 && keepgit_say_once(&st)) {
        undo_size(keepgit_bytes(&st), much);
        wsb_f(w, "belay: undo takes %s of files here from git. If .git is deleted, it cannot put them back; %s git-proof keeps copies of them\n",
              much, host->undo);
    }
    state_close(&st);
    belay_err_clear();
}

static void receipt_event(const char *scope, FILE *out, const struct host *host) {
    struct wsb text = { 0 }, r = { 0 };
    size_t n_steps = 0;
    char file[PATH_MAX + 120];
    const char *entry = getenv("CLAUDE_CODE_ENTRYPOINT");
    struct scope sc;
    if (scope_resolve(scope, &sc) == 0 && watch_too_wide(sc.path)) {
        too_wide(&r, sc.path, host);                  /* not watched, so no receipt: said so (TL-14a) */
    } else if (watch_receipt(scope, false, &text, &n_steps) == -1 || text.bad) {
        belay_err_clear();
        wsb_f(&r, "belay could not read its record of this directory.");
    } else if (n_steps == 0) {
        wsb_f(&r, "belay has no receipt for this directory yet: nothing has changed in it.");
    } else if (!host->codex && entry != NULL && strcmp(entry, "claude-vscode") == 0 &&
               watch_receipt_file(scope, NULL, &text, file, sizeof file) == 0 && open_in_editor(file)) {
        wsb_f(&r, "belay's full receipt is open in an editor tab: %s", file);
    } else {
        belay_err_clear();
        size_t lines = 0;
        const char *p = text.p;
        while (*p != '\0' && lines < 400) {
            const char *nl = strchr(p, '\n');
            const size_t n = nl != NULL ? (size_t)(nl - p) + 1 : strlen(p);
            wsb_f(&r, "%.*s", (int)n, p);
            p += n;
            lines++;
        }
        if (*p != '\0') wsb_f(&r, "... the rest: belay watch receipt --scope .\n");
    }
    if (!r.bad && r.p != NULL) reply_block(out, r.p, host);
    free(text.p);
    free(r.p);
}

/* ---- /belay:undo (undo.md) ---- */

/* What the agent is to be told of undos with its session's next prompt: a
 * file of the record's directory, taken away when it is read. */
#define TOLD_MAX 8192
static uint64_t id_hash(const char *session) {
    uint64_t f = 14695981039346656037ull;               /* FNV-1a: a session's id may hold what a name may not */
    for (const char *c = session; *c != '\0'; c++) f = (f ^ (unsigned char)*c) * 1099511628211ull;
    return f;
}

static void told_name(const char *session, char name[40]) {
    snprintf(name, 40, "undo-told-%016llx", (unsigned long long)id_hash(session));
}

static char *told_take(int dfd, const char *session) {
    char name[40];
    told_name(session, name);
    const int fd = openat(dfd, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd == -1) return NULL;
    char *buf = malloc(TOLD_MAX + 1);
    size_t n = 0;
    ssize_t r;
    while (buf != NULL && n < TOLD_MAX && (r = read(fd, buf + n, TOLD_MAX - n)) > 0) n += (size_t)r;
    close(fd);
    unlinkat(dfd, name, 0);
    if (buf != NULL) buf[n] = '\0';
    return buf;
}

static void told_leave(int dfd, const char *session, const char *text) {
    char name[40], *before = told_take(dfd, session);
    struct wsb b = { 0 };
    told_name(session, name);
    wsb_f(&b, "%s%s", before != NULL ? before : "", text);
    if (!b.bad && b.n > 0) state_write_whole(dfd, name, b.p, b.n < TOLD_MAX ? b.n : TOLD_MAX, name);
    belay_err_clear();
    free(before);
    free(b.p);
}

static void undo_event(const char *scope, const char *session, const char *args, FILE *out, const struct host *host) {
    struct undo_req q = { .scope = scope, .session = session, .cmd = host->undo };
    struct wsb text = { 0 }, told = { 0 };
    struct scope sc;
    bool good = true;
    char word[4][32] = { "", "", "", "" };
    const int n = sscanf(args, " %31s %31s %31s %31s", word[0], word[1], word[2], word[3]);
    const bool git = n > 0 && !strcmp(word[0], "git-proof"), git_off = git && n == 2 && !strcmp(word[1], "off");
    if (git) good = n == 1 || git_off || (n == 2 && !strcmp(word[1], "on"));
    for (int i = 0; i < n && !git; i++) {
        const char *w = word[i];
        const size_t digits = strspn(w, "0123456789");
        if (!strcmp(w, "preview")) q.preview = true;
        else if (!strcmp(w, "redo")) q.redo = true;
        else if (!strcmp(w, "all")) q.all = true;
        else if (!strcmp(w, "step") && i + 1 < n) continue;
        else if (w[0] != '0' && digits == strlen(w) && digits < 10 && q.step == 0) q.step = strtol(w, NULL, 10);
        else good = false;
    }
    if (!good || (q.redo && (q.all || q.step != 0))) {
        wsb_f(&text, "%s            puts back what the last turn changed\n"
                     "%s preview    says what it would do\n"
                     "%s redo       takes the last undo back\n"
                     "%s step 3     only step 3, as %s numbers it\n"
                     "%s all        also what changed after a call was interrupted, or beside another session's\n"
                     "%s git-proof  keeps copies of what git has too, for when .git is deleted (git-proof off: no more)",
              host->undo, host->undo, host->undo, host->undo, host->receipt, host->undo, host->undo);
    } else if (scope_resolve(scope, &sc) == 0 && watch_too_wide(sc.path)) {
        too_wide(&text, sc.path, host);
    } else if (git) {
        undo_git_proof(&q, !git_off, &text);
    } else {
        undo_run(&q, &text, &told);
        const int dfd = told.n > 0 && !told.bad ? watch_dir(scope) : -1;
        if (dfd != -1) {
            told_leave(dfd, session, told.p);
            close(dfd);
        }
    }
    belay_err_clear();
    if (text.p != NULL && !text.bad) reply_block(out, text.p, host);
    free(text.p);
    free(told.p);
}

/* ---- Codex (codex-hook.md) ---- */

/* CX-3: the turn of the session's user, and those its subagents work for: a
 * file of the record's directory, one `WHO TURN` a line, WHO an agent's id or
 * `-` for the user, the last of a WHO its turn. */
#define TURNS_READ ((off_t)256 << 10)
static void turns_name(const char *session, char name[40]) {
    snprintf(name, 40, "turns-%016llx", (unsigned long long)id_hash(session));
}

static void turn_add(int dfd, const char *session, const char *who, const char *turn) {
    char name[40], line[2 * WATCH_ID_MAX + 8];
    turns_name(session, name);
    const int n = snprintf(line, sizeof line, "%s %s\n", who, turn);
    const int fd = openat(dfd, name, O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0600);
    if (fd == -1) return;
    if (write(fd, line, (size_t)n) != n) { /* the agent's turn is its own then */ }
    close(fd);
}

static bool turn_of(int dfd, const char *session, const char *who, char turn[WATCH_ID_MAX + 1]) {
    char name[40];
    struct stat sb;
    turns_name(session, name);
    turn[0] = '\0';
    const int fd = openat(dfd, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd == -1) return false;
    if (fstat(fd, &sb) == 0 && S_ISREG(sb.st_mode) && sb.st_size > 0) {
        const off_t from = sb.st_size > TURNS_READ ? sb.st_size - TURNS_READ : 0;
        const size_t len = (size_t)(sb.st_size - from);
        char *buf = malloc(len + 1);
        const ssize_t got = buf != NULL ? pread(fd, buf, len, from) : -1;
        if (got > 0) {
            buf[got] = '\0';
            for (char *l = buf, *nl; (nl = strchr(l, '\n')) != NULL; l = nl + 1) {
                *nl = '\0';
                char *sp = strchr(l, ' ');
                if (sp == NULL) continue;
                *sp = '\0';
                if (strcmp(l, who) == 0 && ledger_id_valid(sp + 1)) snprintf(turn, WATCH_ID_MAX + 1, "%s", sp + 1);
            }
        }
        free(buf);
    }
    close(fd);
    return turn[0] != '\0';
}

/* A session's at its end; at a start, those no session has written to for a day (TM-4). */
static void turns_drop(int dfd, const char *session) {
    char name[40];
    if (session != NULL) {
        turns_name(session, name);
        unlinkat(dfd, name, 0);
        return;
    }
    const int fd = openat(dfd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    DIR *d = fd != -1 ? fdopendir(fd) : NULL;
    if (d == NULL) {
        if (fd != -1) close(fd);
        return;
    }
    struct stat sb;
    for (struct dirent *e; (e = readdir(d)) != NULL;)
        if (strncmp(e->d_name, "turns-", 6) == 0 && fstatat(dfd, e->d_name, &sb, AT_SYMLINK_NOFOLLOW) == 0 && S_ISREG(sb.st_mode) &&
            sb.st_mtime < time(NULL) - 24 * 3600)
            unlinkat(dfd, e->d_name, 0);
    closedir(d);
}

/* CX-4: what follows `$belay:NAME` at the start of a message, plain or as a link; NULL when it is not that. */
static const char *skill_args(const char *text, const char *skill) {
    text += strspn(text, " \t\r\n");
    const bool link = text[0] == '[';
    text += link;
    const size_t n = strlen(skill);
    if (strncmp(text, skill, n) != 0) return NULL;
    text += n;
    if (link) {
        if (strncmp(text, "](", 2) != 0 || (text = strchr(text, ')')) == NULL) return NULL;
        text++;
    }
    return text[0] == '\0' || strchr(" \t\r\n", text[0]) != NULL ? text : NULL;
}

/* CX-6: the tools that end an agent; Codex puts the name of their group before theirs. */
static bool ends_agent(const char *tool) {
    static const char *const TOOLS[] = { "close_agent", "interrupt_agent" };
    const size_t n = strlen(tool);
    for (size_t i = 0; i < sizeof TOOLS / sizeof TOOLS[0]; i++) {
        const size_t k = strlen(TOOLS[i]);
        if (n >= k && strcmp(tool + n - k, TOOLS[i]) == 0 && strncmp(tool, "mcp__", 5) != 0) return true;
    }
    return false;
}

/* What Codex's input is in this adapter's terms: the project, the turn. true when the event is answered here. */
static bool codex_event(const char *event, const char *scope, struct hook_claude_in *h, FILE *out) {
    const bool agent = ledger_id_valid(h->agent), prompt = !strcmp(event, "prompt");
    char of[WATCH_ID_MAX + 1] = "";
    h->notification = h->undo = h->receipt = false;
    snprintf(h->prompt, sizeof h->prompt, "%s", h->turn);
    if (!strcmp(event, "pre") && h->review) return true;                            /* CX-1 */
    if (!ledger_id_valid(h->session) || scope[0] == '\0') return !strcmp(event, "subagent-start");
    const int dfd = watch_dir(scope);
    if (agent) {                                                                    /* CX-3 */
        const bool task = prompt || !strcmp(event, "subagent-start");
        if (dfd != -1 && (task || !turn_of(dfd, h->session, h->agent, of)) && turn_of(dfd, h->session, "-", of))
            turn_add(dfd, h->session, h->agent, of);
        if (of[0] != '\0') snprintf(h->prompt, sizeof h->prompt, "%s", of);
        if (dfd != -1) close(dfd);
        return task;
    }
    bool done = !strcmp(event, "subagent-start");
    if (prompt) {
        const char *undo = skill_args(h->text, CODEX.undo), *receipt = undo == NULL ? skill_args(h->text, CODEX.receipt) : NULL;
        if (receipt != NULL) receipt_event(scope, out, &CODEX);
        else if (undo != NULL && dfd != -1 && h->turn[0] != '\0' && turn_of(dfd, h->session, "-", of) && strcmp(of, h->turn) == 0)
            reply_block(out, "belay undid nothing: this turn is still running. Press Esc to stop it, or ask again when it is over.", &CODEX);
        else if (undo != NULL) undo_event(scope, h->session, undo, out, &CODEX);     /* CX-5 */
        done = undo != NULL || receipt != NULL;
    }
    if (dfd != -1) close(dfd);
    return done;
}

/* ---- the events ---- */

static int hook_event(const struct host *host, const char *event, const char *scope_arg, FILE *in, FILE *out) {
    static const char *const EVENTS[] = { "start", "pre", "post", "prompt", "stop", "subagent-stop", "end",
                                          "subagent-start",                         /* Codex's alone */
                                          "batch", "receipt", "undo" };             /* Claude Code's alone */
    bool known = false;
    for (size_t i = 0; i < sizeof EVENTS / sizeof EVENTS[0]; i++)
        known |= strcmp(event, EVENTS[i]) == 0 && (i < 7 || (i == 7) == host->codex);
    if (!known) return 0;
    size_t len = 0;
    char *buf = read_all(in, &len);
    static struct hook_claude_in h;
    if (buf == NULL || hook_claude_parse(buf, len, &h) == -1) {
        free(buf);
        reply_message(out, "belay: " RED " could not record: the hook's input could not be read");
        return 0;
    }
    free(buf);
    struct wsb lines = { 0 };
    struct waccess access = { 0 };
    int wdfd = -1;
    /* AC-2a: the agent's own read of one file; what else cannot write is nothing to record (LN-18) */
    const bool own_read = !strcmp(event, "post") && !h.failed && h.file[0] != '\0' && (!strcmp(h.tool, "Read") || !strcmp(h.tool, "Grep"));
    const bool fetch = !strcmp(event, "post") && h.url[0] != '\0' && !strcmp(h.tool, "WebFetch");     /* AC-9 */
    if ((!strcmp(event, "pre") || !strcmp(event, "post")) && cannot_write(h.tool) && !own_read && !fetch) goto done;
    const char *net = "";
    const char *env = getenv("CLAUDE_PROJECT_DIR");
    const char *scope = scope_arg != NULL ? scope_arg : host->codex ? h.project[0] == '/' ? h.project : h.cwd :
                        env != NULL && env[0] == '/' ? env : h.cwd;
    if (host->codex && codex_event(event, scope, &h, out)) goto done;
    if (!strcmp(event, "receipt")) {
        if (strcmp(h.command, "belay:receipt") == 0) receipt_event(scope, out, host);    /* this command and no other */
        goto done;
    }
    if (!strcmp(event, "undo")) {
        if (strcmp(h.command, "belay:undo") == 0 && ledger_id_valid(h.session) && scope[0] != '\0') undo_event(scope, h.session, h.args, out, host);
        goto done;
    }
    /* UN-5: Claude Code 2.1.358 fires UserPromptSubmit for a command too, before UserPromptExpansion. /belay:undo takes
     * its own step, while a call that was interrupted is still open and what it did is still its own. */
    if (!strcmp(event, "prompt") && h.undo) goto done;
    if (!ledger_id_valid(h.session) || scope[0] == '\0') {
        reply_message(out, "belay: " RED " could not record: the hook's input names no session or directory");
        goto done;
    }
    /* too wide a directory is said at a session's start, at each Stop and by /belay:receipt (TL-14, TL-14a, TL-14b) */
    struct scope sc;
    const bool resolved = scope_resolve(scope, &sc) == 0;
    if (resolved && watch_too_wide(sc.path)) {
        if (!strcmp(event, "start")) {
            too_wide(&lines, sc.path, host);
            wsb_f(&lines, "\n");
            reply_message(out, lines.bad || lines.p == NULL ? "" : lines.p);
        } else if (!strcmp(event, "stop")) {             /* TL-14b: not silent for the rest of the session */
            const char *home = getenv("HOME");
            char real[PATH_MAX], *shown = NULL;
            if (home != NULL && home[0] == '/' && realpath(home, real) != NULL && strcmp(real, sc.path) == 0)
                wsb_f(&lines, "belay: not recording: ~ is too wide\n");
            else if ((shown = flag_shown(sc.path, strlen(sc.path))) != NULL)
                wsb_f(&lines, "belay: not recording: %s is too wide\n", shown);
            free(shown);
            reply_message(out, lines.bad || lines.p == NULL ? "" : lines.p);
        }
        goto done;
    }
    belay_err_clear();
    struct wreq q = { .scope = scope, .session = h.session, .agent = "", .prompt = h.prompt, .deadline_s = WATCH_DEADLINE_S,
                      .words = { "tool call", "this turn", host->tail } };
    const bool call = ledger_id_valid(h.call), agent = ledger_id_valid(h.agent);
    if (agent) q.agent = h.agent;
    char over[128] = "";
    q.creds = readwatch_here();
    if (own_read) {
        char name[PATH_MAX + 8];
        if (!resolved || !access_name(sc.path, h.file, name, sizeof name)) goto done;
        if (waccess_add(&access, name, strlen(name)) == -1) access.lost = true;
        q.creds = false;
    } else if (fetch) {
        wdfd = watch_dir(scope);
        fetched(wdfd, resolved ? sc.path : scope, h.url, &access);
        q.creds = false;
    } else if (resolved && (wdfd = watch_dir(scope)) != -1) {
        /* a call's marks end before belay's own step reads the files; those of calls that fire nothing more, with
         * the turn, and all of them with the session */
        if (!strcmp(event, "post") && call) readwatch_stop(wdfd, h.call, &access);
        else if (!strcmp(event, "stop")) readwatch_stop_all(wdfd, h.session, "", &access);
        else if (!strcmp(event, "subagent-stop") && agent) readwatch_stop_all(wdfd, h.session, h.agent, &access);
        else if (!strcmp(event, "end") || !strcmp(event, "start")) readwatch_stop_all(wdfd, h.session, NULL, &access);
        /* the connections since the last event, a background command's among them; a Bash call must have had its recorder */
        if (access_net(wdfd, h.session) && strcmp(event, "pre") != 0) {
            const bool bash = !strcmp(event, "post") && call && !strcmp(h.tool, "Bash");
            access_take(wdfd, h.session, bash ? h.call : NULL, bash ? access_end(wdfd, h.session, h.call) : 0, &access);
        }
        if (!strcmp(event, "end")) access_net_set(wdfd, h.session, false);
    }
    {
        const int n = wdfd != -1 ? wdfd : watch_dir(scope);
        access.net = n != -1 && (access_net(n, h.session) || (!strcmp(event, "end") && access.n_conn > 0));
        if (n != -1 && n != wdfd) close(n);
    }
    q.access = &access;
    if (own_read || fetch) {
        if (access.n == 0 && access.n_conn == 0) goto done;
        q.ops[q.n_ops++] = (struct wop){ WOP_ACCESS, call ? h.call : NULL, 0 };
    } else if (!strcmp(event, "start")) {
        q.over = over;                          /* LN-17: in LN-11's line */
        q.over_cap = sizeof over;
        q.first_ok = strcmp(h.source, "startup") == 0;
        /* TM-5: a resumed session's process is new; what its calls were waiting for ended with the old one */
        if (strcmp(h.source, "resume") == 0) q.ops[q.n_ops++] = (struct wop){ WOP_CLOSE_SESSION, NULL, 0 };
        q.ops[q.n_ops++] = (struct wop){ WOP_STEP, NULL, WSTEP_PLAIN };
    } else if (!strcmp(event, "pre")) {
        q.ops[q.n_ops++] = (struct wop){ WOP_STEP, call ? h.call : NULL, call ? WSTEP_BEGIN : WSTEP_PLAIN };
    } else if (!strcmp(event, "post")) {
        q.ops[q.n_ops++] = (struct wop){ WOP_STEP, call ? h.call : NULL, call ? WSTEP_FINISH : WSTEP_PLAIN };
        q.ops[q.n_ops++] = (struct wop){ WOP_ACCESS, call ? h.call : NULL, 0 };
        /* TM-5: a subagent stopped fires nothing more; its calls close with the call that stopped it */
        if (strcmp(h.tool, "TaskStop") == 0 && h.task[0] != '\0') q.ops[q.n_ops++] = (struct wop){ WOP_CLOSE_AGENT, h.task, 0 };
        if (host->codex && ends_agent(h.tool) && h.target[0] != '\0') q.ops[q.n_ops++] = (struct wop){ WOP_CLOSE_AGENT, h.target, 0 };
    } else if (!strcmp(event, "batch")) {
        if (h.calls == NULL || h.calls[0] == '\0') goto done;
        q.ops[q.n_ops++] = (struct wop){ WOP_CLOSE, h.calls, 0 };
    } else if (!strcmp(event, "prompt")) {
        /* A message typed while a call runs fires this with the call open, and the turn's own id: that call
         * stays. The main thread's calls of an earlier turn were interrupted, and fire nothing (TM-5). */
        if (!h.notification && h.prompt[0] != '\0') q.ops[q.n_ops++] = (struct wop){ WOP_CLOSE_TURN, NULL, 0 };
        q.ops[q.n_ops++] = (struct wop){ WOP_STEP, NULL, WSTEP_PLAIN };
        if (!h.notification) q.ops[q.n_ops++] = (struct wop){ WOP_MARK, "prompt", 0 };
        else q.ops[q.n_ops++] = (struct wop){ WOP_TURN_ADD, "prompt", 0 };     /* SM-10 */
    } else if (!strcmp(event, "stop")) {
        /* a denied or interrupted call fires nothing of its own: the main thread's are closed here */
        q.ops[q.n_ops++] = (struct wop){ WOP_CLOSE_AGENT, "", 0 };
        /* TM-5: a subagent the Stop does not list as running is gone, unless a workflow runs, whose agents it
         * does not list */
        if (h.have_tasks && !h.workflow) q.ops[q.n_ops++] = (struct wop){ WOP_CLOSE_GONE, h.tasks != NULL ? h.tasks : "", 0 };
        q.ops[q.n_ops++] = (struct wop){ WOP_STEP, NULL, WSTEP_PLAIN };
        q.ops[q.n_ops++] = (struct wop){ WOP_ACCESS, NULL, 0 };
        q.ops[q.n_ops++] = (struct wop){ WOP_SUMMARY, "prompt", 0 };
    } else if (!strcmp(event, "subagent-stop")) {
        if (agent) q.ops[q.n_ops++] = (struct wop){ WOP_CLOSE_AGENT, h.agent, 0 };
        q.ops[q.n_ops++] = (struct wop){ WOP_STEP, NULL, WSTEP_PLAIN };
        q.ops[q.n_ops++] = (struct wop){ WOP_ACCESS, NULL, 0 };
    } else {    /* end */
        q.ops[q.n_ops++] = (struct wop){ WOP_CLOSE_SESSION, NULL, 0 };
        q.ops[q.n_ops++] = (struct wop){ WOP_STEP, NULL, WSTEP_PLAIN };
        q.ops[q.n_ops++] = (struct wop){ WOP_ACCESS, NULL, 0 };
        q.ops[q.n_ops++] = (struct wop){ WOP_FORGET, NULL, 0 };
    }
    struct wsb ran = { 0 };
    const int kept = watch_run(&q, &ran);
    if (host->codex && resolved && (!strcmp(event, "prompt") || !strcmp(event, "start") || !strcmp(event, "end"))) {
        const int dfd = watch_dir(scope);
        if (dfd != -1) {
            if (!strcmp(event, "prompt") && h.turn[0] != '\0') turn_add(dfd, h.session, "-", h.turn);
            else if (strcmp(event, "prompt") != 0) turns_drop(dfd, !strcmp(event, "end") ? h.session : NULL);
            close(dfd);
        }
    }
    if (!host->codex && kept == 0 && !strcmp(event, "start") && resolved && (wdfd != -1 || (wdfd = watch_dir(scope)) != -1)) {
        const bool on = network_on(), kept_net = on && access_net_set(wdfd, h.session, true),
                   can = network_start(sc.path, h.session, kept_net);
        if (!can) access_net_set(wdfd, h.session, false);
        net = can     ? " \xc2\xb7 connections recorded: sudo does not work in Claude's commands"
              : on    ? " \xc2\xb7 connections cannot be recorded here" : "";
    }
    if (kept == 0 && !strcmp(event, "start")) recording(&lines, resolved ? sc.path : scope, over, q.creds, net);     /* LN-11 */
    if (kept == 0 && !strcmp(event, "start") && resolved) needs_git(&lines, &sc, host);
    wsb_f(&lines, "%s", ran.p != NULL ? ran.p : "");
    lines.bad |= ran.bad;
    free(ran.p);
    if (!strcmp(event, "pre") && call && runs_commands(h.tool) && kept == 0 && q.creds && resolved &&
        (wdfd != -1 || (wdfd = watch_dir(scope)) != -1) &&
        readwatch_start(wdfd, sc.path, h.session, agent ? h.agent : "", h.call) == -1)
        wsb_f(&lines, "belay: " RED " the reads of this call are not recorded\n");
    if (!strcmp(event, "pre") && call && !strcmp(h.tool, "Bash") && kept == 0 && wdfd != -1 && access_net(wdfd, h.session)) {
        struct timespec t;
        clock_gettime(CLOCK_REALTIME, &t);
        if (access_begin(wdfd, h.session, h.call, (int64_t)t.tv_sec * 1000000000 + t.tv_nsec) == -1)
            wsb_f(&lines, "belay: " RED " this call's connections are not recorded\n");
    }
    if (!strcmp(event, "stop")) {
        const int dfd = watch_dir(scope);
        if (dfd != -1) {
            prune_said(dfd, &lines);
            if (hook_claude_prunes) prune_daily(scope, dfd);
            close(dfd);
        }
    }
    char *told = NULL;
    if (!strcmp(event, "prompt") || !strcmp(event, "end")) {        /* undo.md UN-15 */
        const int dfd = watch_dir(scope);
        if (dfd != -1) {
            if ((!h.notification && !h.receipt) || !strcmp(event, "end")) told = told_take(dfd, h.session);
            close(dfd);
        }
    }
    if (told != NULL && told[0] != '\0' && strcmp(event, "end") != 0 && !lines.bad) reply_prompt(out, lines.p != NULL ? lines.p : "", told);
    else if (strcmp(event, "end") != 0)         /* at a session's end nothing can be shown */
        reply_message(out, lines.bad ? "belay: " RED " could not record: out of memory" : lines.p != NULL ? lines.p : "");
    free(told);
done:
    if (wdfd != -1) close(wdfd);
    waccess_free(&access);
    free(lines.p);
    free(h.calls);
    free(h.tasks);
    return 0;
}

int hook_claude(const char *event, const char *scope, FILE *in, FILE *out) { return hook_event(&CLAUDE, event, scope, in, out); }
int hook_codex(const char *event, const char *scope, FILE *in, FILE *out) { return hook_event(&CODEX, event, scope, in, out); }

int cmd_hook(int argc, char **argv, FILE *out, FILE *err) {
    (void)err;
    /* exit status 0 for any arguments, before anything else is looked at */
    if (argc > 8 && !strcmp(argv[2], "call") && !strcmp(argv[3], "--scope") && !strcmp(argv[5], "--session") && !strcmp(argv[7], "--"))
        callrec_run(argv[4], argv[6], argv, argc, 8);
    if (argc < 4 || (strcmp(argv[2], "claude-code") != 0 && strcmp(argv[2], "codex") != 0)) return 0;
    const char *scope = NULL;
    for (int i = 4; i + 1 < argc; i++)
        if (!strcmp(argv[i], "--scope")) scope = argv[i + 1];
    (strcmp(argv[2], "codex") == 0 ? hook_codex : hook_claude)(argv[3], scope, stdin, out);
    return 0;
}
