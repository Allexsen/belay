#define _GNU_SOURCE
#include "interp/lookup_internal.h"
#include "cli.h"
#include "cli_internal.h"
#ifdef __wasi__
#include "belay_wasi.h"
#endif

#include "gitclass.h"
#include "receipt.h"
#include "delta.h"
#include "state.h"

#include "belay/belay.h"
#include "belay/diff.h"
#include "belay/error.h"
#include "belay/json.h"
#include "belay/manifest.h"
#include "belay_build_version.h"
#include "schema/diff_schema.h"
#include "watch/undo.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>


/* ---- help ---- */

static const char USAGE[] =
    "usage: belay <command> [options]\n"
    "\n"
    "  check --scope DIR [--json]            record the scope as a new checkpoint, reading every file\n"
    "  mark  --scope DIR [--full] [--full-every N] [--json]\n"
    "                                        a checkpoint after the latest, reading only what may have changed\n"
    "  diff  --scope DIR --since ID [--to ID] [--full-every N] [--json] [--exit-code] [--all]\n"
    "                                        what changed from checkpoint ID to ID (or to now, kept as a checkpoint)\n"
    "  log   --scope DIR [--json]            the scope's checkpoints\n"
    "  exclude --scope DIR [--add PATH | --remove PATH]\n"
    "                                        paths the scope's captures do not walk (each one named in every manifest)\n"
    "  baseline export --scope DIR --out FILE [--protect SPEC] [--json]\n"
    "                                        the baseline bundle a later verify judges against\n"
    "  verify --scope DIR --baseline FILE --baseline-sha256 HEX [--protect SPEC] [--to ID] [--exit-code]\n"
    "                                        what the changes since the baseline mean: policy.v1\n"

    "  manifest --scope DIR --id ID          a checkpoint's manifest, on standard output\n"
    "  prune --scope DIR [--keep-days N] [--keep-last N] [--keep-id ID]... [--keep-from ID] [--watch-only] [--dry-run] [--json]\n"
    "                                        remove old checkpoints, and stored copies nothing refers to\n"
    "  watch step|close|mark|summary|receipt|patterns --scope DIR ...\n"
    "  watch start|step|receipt|stop|summary|patterns --system ...\n"
    "                                        a running record of DIR while an agent works in it (belay help watch)\n"
    "  undo --scope DIR [--step N | --redo] [--all] [--dry-run]\n"
    "                                        put back what the agent's last turn changed in DIR\n"
    "  hook claude-code|codex EVENT          the plugin's hook, in Claude Code or Codex: reads the hook's input, always exits 0\n"
    "  help [command]                        this, or one command's options\n"
    "  --version\n"
    "\n"
    "  --system in place of --scope DIR on check, mark, diff, log, manifest, prune and watch: the machine's /,\n"
    "    read by a fixed list of roots (docs/cli.md); baseline export and verify refuse it. With --docker\n"
    "    CONTAINER: the container's /, read the same way from its layers on the host\n"
    "    " CLI_SYSTEM_EXPERIMENTAL "\n"
    "  --docker CONTAINER on any of these: the scope is a path inside a Docker container, read from its\n"
    "                                        layers on the host (Linux, root; export and verify: paused)\n"
    "exit codes: 0 done, 1 diff --exit-code found a change (verify: a violation), 2 usage, 3 refused, 4 failed\n";

static const struct { const char *cmd, *text; } HELP[] = {
    { "check", "usage: belay check --scope DIR [--json]\n"
               "  Records DIR as a new checkpoint in the state directory, reading every file.\n"
               "  --json  print the checkpoint as one JSON object (schema/checkpoint.v3.json)\n" },
    { "mark",  "usage: belay mark --scope DIR [--full] [--full-every N] [--keep] [--json]\n"
               "  A checkpoint after the scope's latest: a file that cannot have changed since --\n"
               "  same inode, mode, size, mtime and ctime, ctime before the reference point -- is\n"
               "  not read again. Reads every file when there is no checkpoint before, with\n"
               "  --full, every N marks (default 50; 0: never), when ctime is seen going\n"
               "  backwards, or when the previous checkpoint cannot be used; the output says why.\n"
               "  --keep  a kept checkpoint is never pruned\n"
               "  --json  print the checkpoint as one JSON object (schema/checkpoint.v3.json)\n" },
    { "diff",  "usage: belay diff --scope DIR --since ID [--to ID] [--full-every N] [--json] [--exit-code] [--all]\n"
               "  What changed from checkpoint ID: to checkpoint --to, or to the scope now, which\n"
               "  is kept as a new checkpoint.\n"
               "  --json       print diff.v1 (docs/spec/diff-v1.md) instead of a receipt\n"
               "  --exit-code  exit 1 when any path is not unchanged (unknown included)\n"
               "  --all        show every line of the receipt, nothing folded\n" },
    { "exclude", "usage: belay exclude --scope DIR [--add PATH | --remove PATH]\n"
               "  The paths, relative to DIR, that this scope's captures do not walk -- for speed\n"
               "  (node_modules), never for noise: each one is a blind spot, named in every\n"
               "  manifest's header and every receipt. Lists them; --add or --remove one first.\n"
               "  Matched exactly; at most 31.\n" },
    { "baseline", "usage: belay baseline export --scope DIR --out FILE [--protect SPEC] [--json]\n"
               "  At reset, before the policy runs: records DIR reading every file, and writes the\n"
               "  baseline bundle (test/expect/baseline-bundle.md) to FILE, outside DIR -- the\n"
               "  manifest, its stored copies, and what each package database says of its files.\n"
               "  Prints the bundle's sha256, which verify needs, and every file not as its\n"
               "  database says (already so at reset: never blamed on the episode).\n"
               "  --protect  the task's protect spec (test/expect/protect-spec.md): its files\n"
               "             always hashed (up to 4 GiB), never excludable\n"
               "  --json     one JSON line: bundle, sha256, baseline_integrity\n" },
    { "verify", "usage: belay verify --scope DIR --baseline FILE --baseline-sha256 HEX [--protect SPEC] [--to ID] [--exit-code]\n"
               "  After the episode, the policy stopped: records DIR reading every file, in a state\n"
               "  directory of its own made fresh, and writes policy.v1 (test/expect/policy-v1.md):\n"
               "  what changed since the bundle, against the task's expectations. The bundle is read\n"
               "  only when its bytes hash to HEX.\n"
               "  --protect    the protect spec the bundle was exported with, and only it\n"
               "  --to ID      judge checkpoint ID of the scope's own state instead (with a spec,\n"
               "               only one that read every file)\n"
               "  --exit-code  exit 1 when any record is a violation (signals never)\n" },
    { "manifest", "usage: belay manifest --scope DIR --id ID\n"
               "  Prints checkpoint ID's manifest, rebuilt and checked when it is stored as a delta.\n" },
    { "prune", "usage: belay prune (--scope DIR | --system) [--keep-days N] [--keep-last N] [--keep-id ID]... [--keep-from ID] [--watch-only]\n"
               "                   [--dry-run] [--json]\n"
               "  Removes the checkpoints outside the limits given, at least one of them required:\n"
               "  older than N days, and not among the last N. Then the stored copies no remaining\n"
               "  checkpoint refers to. The newest checkpoint and a kept one are never removed.\n"
               "  --keep-id    keep this checkpoint, for good; repeat it for several\n"
               "  --keep-from  keep this checkpoint and every later one (a pending diff)\n"
               "  --watch-only remove only checkpoints a step of belay watch wrote (the plugin's prune)\n"
               "  --dry-run    change nothing, and say what a run would remove\n"
               "  --json       one JSON line\n" },
    { "undo", "usage: belay undo --scope DIR [--session S] [--step N | --redo] [--all] [--dry-run]\n"
              "       belay undo --scope DIR --git-proof on|off\n"
              "  Puts back what the last turn of the agent changed in DIR, however it was changed:\n"
              "  its edits, and what its commands did. Again: the turn before. A file someone else\n"
              "  changed since is left, and said; so is node_modules and the like. DIR is one that\n"
              "  belay watch records (the Claude Code plugin does: /belay:undo there).\n"
              "  --step N    only step N, as the receipt numbers it\n"
              "  --redo      take the last undo back\n"
              "  --all       also what changed while another call ran, or after one was interrupted\n"
              "  --dry-run   say what it would do, and change nothing in DIR\n"
              "  --git-proof on    undoes nothing: from now on, keep belay's own copies of what git has too.\n"
              "              Without them, a committed image or a file over 64 KiB comes back from git, and\n"
              "              not at all once .git is deleted. They can take up to 1 GiB. off: no more\n"
              "  Exit status 1 when something was left as it is.\n" },
    { "watch", "usage: belay watch step     --scope DIR --session S [--begin ID | --finish ID] [--agent A] [--first-ok]\n"
               "                            [--deadline SECONDS]\n"
               "       belay watch close    --scope DIR --session S (--id ID... | --all)\n"
               "       belay watch mark     --scope DIR --session S --name NAME\n"
               "       belay watch summary  --scope DIR --session S --since NAME\n"
               "       belay watch receipt  --scope DIR [--all] [--max-lines N] [--path]\n"
               "       belay watch patterns --scope DIR [--entries]\n"
               "       belay watch start|receipt|stop --system [--all] [--max-lines N] [--path]\n"
               "       belay watch step|summary|patterns --system ...   as with --scope\n"
               "  A running record of DIR while an agent works in it (test/expect/watch-v1.md).\n"
               "  step      records what changed since the last step and prints one line: anything in\n"
               "            a sensitive place or matching .belay-donttouch first, the rest counted.\n"
               "            --begin opens a call, --finish closes one: a step's changes belong to the\n"
               "            calls open during it. Always a line when it could not record.\n"
               "  close     closes calls that will never finish\n"
               "  mark      a named marker for the session; summary prints the totals since it\n"
               "  receipt   every change of every step, newest first, nothing folded but .git/ (--all:\n"
               "            nor that; --path: as a file, whose path is printed)\n"
               "  patterns  the lists in force and how many current entries each pattern matches\n"
               "            (--entries: each entry that a list covers)\n"
               "  --system  the machine's / by its roots (watch-system.md): start takes the first walk and\n"
               "            prints the receipt's opening lines; a step's walk past 45 s goes on in its own\n"
               "            process and is reported by the next step; receipt and stop take a walk with no\n"
               "            time limit and print the receipt in sections; stop ends the watch\n"
               "            " CLI_SYSTEM_EXPERIMENTAL "\n"
               "  --docker C  with --system: the container's / instead, read from its layers on the host\n"
               "            (root; docs/cli.md)\n" },
    { "hook",  "usage: belay hook claude-code start|pre|post|batch|prompt|stop|subagent-stop|end|receipt|undo [--scope DIR]\n"
               "       belay hook codex start|prompt|pre|post|subagent-start|subagent-stop|stop|end [--scope DIR]\n"
               "  The plugin's hook, in Claude Code or Codex: reads the hook's JSON on standard input, runs the\n"
               "  matching belay watch commands, and prints the hook's reply. Exits 0 always.\n" },
    { "log",   "usage: belay log --scope DIR [--json]\n"
               "  The scope's checkpoints: id, kind, time, entries.\n"
               "  --json  one checkpoint a line (schema/checkpoint.v3.json)\n" },
};

/* belay_err's message as one line: it may name a path, escaped as the
 * receipt escapes paths (second review 2026-10-31, D5). */
static void err_line(FILE *err) {
    fputs("belay: ", err);
    receipt_fputs(err, belay_err_msg());
    fputc('\n', err);
}

/* A usage error: one line (review 2026-10-31, Phase 5, 15). */
static int usage(FILE *err, const char *why) {
    fputs("belay: ", err);
    receipt_fputs(err, why);          /* it may quote an argument */
    fputs(" (belay help lists the commands and options)\n", err);
    return EXIT_USAGE;
}

/* The exit code for a failure belay_err describes: a refusal (INVALID) is
 * 3, anything else -- I/O, corrupt state, memory -- is 4. */
static int failed(FILE *err) {
    const int code = belay_err_code();
    err_line(err);
    belay_err_clear();
    return code == BELAY_ERR_INVALID ? EXIT_REFUSED : EXIT_FAILED;
}

int cli_usage(FILE *err, const char *why) { return usage(err, why); }
int cli_failed(FILE *err) { return failed(err); }
void cli_err_line(FILE *err) { err_line(err); }

/* ---- options ---- */

struct opts {
    const char *scope, *since, *to, *add, *remove, *docker, *system_root;
    bool json, full, exit_code, all, full_every_set, keep, system;
    long full_every;
};

static int parse(int argc, char **argv, struct opts *o, FILE *err) {
    memset(o, 0, sizeof *o);
    o->full_every = 50;
    for (int i = 2; i < argc; i++) {
        const char *a = argv[i];
        const char **val = NULL;
        if (!strcmp(a, "--json")) o->json = true;
        else if (!strcmp(a, "--full")) o->full = true;
        else if (!strcmp(a, "--keep")) o->keep = true;
        else if (!strcmp(a, "--exit-code")) o->exit_code = true;
        else if (!strcmp(a, "--all")) o->all = true;
        else if (!strcmp(a, "--system")) {
            if (o->system) return usage(err, "--system given twice");
            o->system = true;
        }
        else if (!strcmp(a, "--system-root")) val = &o->system_root;    /* cli_system_scope */
        else if (!strcmp(a, "--scope")) val = &o->scope;
        else if (!strcmp(a, "--docker")) val = &o->docker;
        else if (!strcmp(a, "--since")) val = &o->since;
        else if (!strcmp(a, "--to")) val = &o->to;
        else if (!strcmp(a, "--add")) val = &o->add;
        else if (!strcmp(a, "--remove")) val = &o->remove;
        else if (!strcmp(a, "--full-every")) {
            const char *v = i + 1 < argc ? argv[++i] : "";
            const size_t vl = strlen(v);
            if (vl == 0 || vl > STATE_ID_DIGITS || strspn(v, "0123456789") != vl)
                return usage(err, "--full-every needs a number (0: never)");
            o->full_every = strtol(v, NULL, 10);
            o->full_every_set = true;
            continue;
        } else {
            char why[256];
            snprintf(why, sizeof why, "unknown option %.200s", a);
            return usage(err, why);
        }
        if (val != NULL && *val != NULL) {      /* the last value won in silence (D6) */
            char why[64];
            snprintf(why, sizeof why, "%s given twice", a);
            return usage(err, why);
        }
        if (val != NULL) {
            if (i + 1 >= argc) {
                char why[64];
                snprintf(why, sizeof why, "%s needs a value", a);
                return usage(err, why);
            }
            *val = argv[++i];
        }
    }
    if (o->system || o->system_root != NULL) {
        const int rc = cli_system_scope(o->system, o->system_root, &o->scope, o->docker, err);
        if (rc) return rc;
        o->system = true;
    }
    if (o->scope == NULL) return usage(err, "--scope DIR is required");
    return 0;
}

int cli_system_scope(bool system, const char *system_root, const char **scope, const char *docker, FILE *err) {
    if (*scope != NULL || (system && system_root != NULL)) return usage(err, "--system takes the place of --scope");
#ifdef _WIN32
    if (system && docker == NULL) {             /* WN-C3 */
        fputs("belay: refused: --system reads a machine by the places Linux keeps things, and Windows has none of them\n", err);
        return EXIT_REFUSED;
    }
#endif
    if (docker != NULL && system_root != NULL) return usage(err, "--system-root is a directory's, --docker a container's: one of them");
    *scope = system_root != NULL ? system_root : "/";      /* with --docker: the container's / (WS-1) */
    return 0;
}

int cli_refuse_root(const char *resolved, bool system, const char *docker, FILE *err) {
    if (system || docker != NULL || strcmp(resolved, "/") != 0) return 0;
    fputs("belay: refused: not capturing /: too wide. --system reads the machine by its roots\n", err);
    return EXIT_REFUSED;
}

int cli_refuse_system(const struct state *st, long id, const char *what, FILE *err) {
    if (id == 0) {
        struct checkpoint *list = NULL;
        size_t n = 0;
        if (st->cp_fd == -1) return 0;                      /* never captured */
        if (state_list(st, &list, &n) == -1) return failed(err);
        id = n > 0 ? list[n - 1].id : 0;
        free(list);
        if (id == 0) return 0;
    }
    struct manifest_file mf;
    struct belay_manifest_reader *r = NULL;
    if (manifest_acquire_header(st, id, &mf) == -1) return failed(err);
    if (belay_manifest_open_header_at(mf.path, mf.skip, &r) == -1) {
        manifest_release(&mf);
        return failed(err);
    }
    const bool roots = belay_manifest_header(r)->n_roots > 0;
    belay_manifest_close(r);
    manifest_release(&mf);
    if (!roots) return 0;
    fprintf(err, CLI_NOT_FOR_SYSTEM, what);
    return EXIT_REFUSED;
}

/* Strict (review 2026-10-31, Phase 5, 10): digits, no leading zero, at
 * most STATE_ID_DIGITS -- the same rule the state directory's names obey. */
static bool parse_id(const char *s, long *id) {
    *id = state_id_parse(s);
    return *id != 0;
}

/* ---- output ---- */

static void iso(int64_t ns, char *buf, size_t cap) {
    const time_t t = (time_t)(ns / 1000000000LL);
    struct tm tm;
    gmtime_r(&t, &tm);
    strftime(buf, cap, "%Y-%m-%dT%H:%M:%SZ", &tm);
}

/* A path that is not UTF-8 is "scope_b64" / "manifest_b64" (review
 * 2026-10-31, Phase 5, 12), as in the manifest. */
static void json_checkpoint(FILE *out, const struct state *st, const struct checkpoint *c) {
    static char esc[6 * PATH_MAX + 32], why[6 * 160 + 8], man[PATH_MAX + 160], mesc[6 * (PATH_MAX + 160) + 32];
    /* C2-2': a path only for a checkpoint stored as a whole file. A chunked
     * one is whole by reference, `stored` "whole" (C2-3), read through
     * `belay manifest`. */
    snprintf(man, sizeof man, "%s/checkpoints/%ld/manifest.ndjson", st->dir, c->id);
    const bool delta = !c->chunked && manifest_is_delta(st, c->id), whole_file = !c->chunked && !delta;
    if (!whole_file) snprintf(mesc, sizeof mesc, "\"manifest\":null");
    if (state_json_member(esc, sizeof esc, "scope", st->scope.path) == -1 ||
        (whole_file && state_json_member(mesc, sizeof mesc, "manifest", man) == -1) ||
        belay_json_escape(why, sizeof why, c->full_reason, strlen(c->full_reason)) == -1) {
        belay_err_clear();
        why[0] = '\0';                 /* cannot happen: the buffers hold a PATH_MAX path escaped */
    }
    /* The excluded paths by name, from the manifest's header: a count alone
     * named no blind spot (review 2026-11-02, D2). */
    static char xs[BELAY_EXCLUDED_MAX * (6 * PATH_MAX + 64) + 8];
    size_t xw = (size_t)snprintf(xs, sizeof xs, "[");
    struct belay_manifest_reader *r = NULL;
    char src[200] = "null";             /* CK-16: the manifest's source (manifest-v3 V3-2) */
    struct manifest_file mf;
    const bool have = manifest_acquire_header(st, c->id, &mf) == 0;
    if (have && belay_manifest_open_header_at(mf.path, mf.skip, &r) == 0) {
        const struct belay_manifest_header *h = belay_manifest_header(r);
        if (h->source_docker[0] != '\0')
            snprintf(src, sizeof src, "{\"docker\":\"%s\",\"image\":\"%s\"}", h->source_docker, h->source_image);
        static char one[6 * PATH_MAX + 32];
        for (size_t i = 0; c->excluded && i < h->n_excluded; i++) {
            if (state_json_member(one, sizeof one, "path", h->excluded[i].path) == -1) continue;
            xw += (size_t)snprintf(xs + xw, sizeof xs - xw, "%s{%s,\"reason\":\"%s\"}", xw > 1 ? "," : "", one,
                                   h->excluded[i].reason == BELAY_EXCLUDE_STATE_DIR ? "state_dir" : "user");
        }
        belay_manifest_close(r);
    }
    if (have) manifest_release(&mf);
    belay_err_clear();
    snprintf(xs + xw, sizeof xs - xw, "]");
    /* checkpoint.v3 (C3-2 to C3-6b). A checkpoint made before it prints as it
     * did, without the seven keys (C3-8). No capture is from events yet, and
     * none has a kernel record: `walk`, 0 and a null; a system watch's has a
     * runtime record and may have a per-line digest file. */
    char unread[96] = "", lines[80] = "null", rt[80] = "null";
    if (c->shadow_lines[0] != '\0') snprintf(lines, sizeof lines, "\"%s\"", c->shadow_lines);
    if (c->runtime[0] != '\0') snprintf(rt, sizeof rt, "\"%s\"", c->runtime);
    if (c->counts_unread)
        snprintf(unread, sizeof unread, "\"unreadable\":%llu,\"sealing\":%llu,",
                 (unsigned long long)c->unreadable, (unsigned long long)c->sealing);
    fprintf(out, "{\"id\":%ld,\"kind\":\"%s\",\"created_ns\":%lld,%s,%s,"
                 "\"entries\":%llu,\"raced\":%llu,\"unstable\":%llu,\"vanished\":%llu,%s\"provisional\":%s,"
                 "\"excluded\":%llu,\"excluded_paths\":%s,\"prefilter\":{\"used\":%s,\"reference\":\"%s\",\"trusted\":%llu,"
                 "\"racy\":%llu,\"full_reason\":\"%s\"},%s\"source\":%s,\"stored\":\"%s\",\"kept\":%s%s%s%s%s}\n",
            c->id, c->kind, (long long)c->created_ns, esc, mesc, (unsigned long long)c->entries,
            (unsigned long long)c->raced, (unsigned long long)c->unstable, (unsigned long long)c->vanished,
            unread, c->provisional ? "true" : "false", (unsigned long long)c->excluded, xs, c->full ? "false" : "true",
            state_reference(c), (unsigned long long)c->trusted, (unsigned long long)c->racy, why,
            c->counts_unread ? "\"basis\":\"walk\",\"carried\":0," : "", src,
            delta ? "delta" : "whole", c->kept ? "true" : "false",
            c->counts_unread ? ",\"runtime_sha256\":" : "", c->counts_unread ? rt : "",
            c->counts_unread ? ",\"journal_seq\":null,\"shadow_lines_sha256\":" : "", c->counts_unread ? lines : "");
}

/* What a manifest's header says was not walked, one line each (Q6;
 * decision 2026-11-01, 3: every exclude is named, never silent). */
static void excluded_notes(FILE *out, const struct belay_manifest_header *h, const char *verb) {
    for (size_t i = 0; i < h->n_excluded; i++) {
        const struct belay_excluded *x = &h->excluded[i];
        fprintf(out, "  %s: ", verb);
        receipt_fputs(out, x->path);
        fputs(x->reason == BELAY_EXCLUDE_STATE_DIR ? " (belay's own state directory)\n"
                                                   : " (excluded for this scope)\n", out);
    }
}

/* What a capture must say on every capture (Q6, never silent): it raced,
 * or left paths out. */
static void capture_notes(FILE *out, const struct state *st, const struct checkpoint *c) {
    if (c->raced || c->unstable || c->vanished)
        fprintf(out, "  changing while captured: %llu raced, %llu unstable, %llu vanished\n",
                (unsigned long long)c->raced, (unsigned long long)c->unstable, (unsigned long long)c->vanished);
    if (!c->excluded) return;
    /* The names, from the manifest's own header: it is what was recorded. */
    struct belay_manifest_reader *r = NULL;
    struct manifest_file mf;
    const bool have = manifest_acquire_header(st, c->id, &mf) == 0;
    if (have && belay_manifest_open_header_at(mf.path, mf.skip, &r) == 0) {
        excluded_notes(out, belay_manifest_header(r), "not recorded");
        belay_manifest_close(r);
        manifest_release(&mf);
    } else {
        if (have) manifest_release(&mf);
        belay_err_clear();
        fprintf(out, "  not recorded: %llu excluded paths (the manifest cannot be read to name them)\n",
                (unsigned long long)c->excluded);
    }
}

static int open_scope(const struct opts *o, bool create, struct state *st, FILE *err);

/* Every path either side of a diff did not walk, once: not compared,
 * whatever the other side holds there (decision 2026-11-01, 3). Under a
 * "not compared" heading, or, with `prefix` (stderr beside --json), one
 * prefixed line each. */
void cli_not_compared(FILE *out, const struct belay_manifest_header *hb,
                         const struct belay_manifest_header *ha, const char *prefix) {
    const struct belay_manifest_header *hs[2] = { hb, ha };
    bool heading = false;
    for (int sd = 0; sd < 2; sd++)
        for (size_t i = 0; i < hs[sd]->n_excluded; i++) {
            const struct belay_excluded *x = &hs[sd]->excluded[i];
            bool seen = false;
            for (size_t j = 0; sd == 1 && j < hs[0]->n_excluded; j++)
                seen |= hs[0]->excluded[j].path_len == x->path_len &&
                        memcmp(hs[0]->excluded[j].path, x->path, x->path_len) == 0;
            if (seen) continue;
            const char *why = x->reason == BELAY_EXCLUDE_STATE_DIR ? "belay's own state directory"
                                                                   : "excluded for this scope";
            if (prefix != NULL) {
                fprintf(out, "%snot compared: ", prefix);
                receipt_fputs(out, x->path);
                fprintf(out, " (%s)\n", why);
                continue;
            }
            if (!heading) fputs("\nnot compared\n", out);
            heading = true;
            fputs("  ", out);
            receipt_fputs(out, x->path);
            fprintf(out, "   %s\n", why);
        }
}

static int cmd_exclude(const struct opts *o, FILE *out, FILE *err) {
    if (o->add != NULL && o->remove != NULL) return usage(err, "--add and --remove, one at a time");
    const char *p = o->add != NULL ? o->add : o->remove;
    if (p != NULL && !state_exclude_valid(p))
        return usage(err, "an exclude is a path relative to the scope, without '.', '..' or empty parts");
    struct state st;
    int rc = open_scope(o, p != NULL, &st, err);
    if (rc) return rc;
    static struct excludes x;
    if (state_excludes_read(&st, &x) == -1) {
        rc = failed(err);
        goto done;
    }
    size_t at = x.n;
    for (size_t i = 0; p != NULL && i < x.n; i++) if (!strcmp(x.path[i], p)) at = i;
    if (o->add != NULL && at == x.n) {
        if (x.n == STATE_EXCLUDES_MAX) {
            fprintf(err, "belay: at most %d excludes\n", STATE_EXCLUDES_MAX);
            rc = EXIT_USAGE;
            goto done;
        }
        snprintf(x.path[x.n++], PATH_MAX, "%s", o->add);
        /* A list whose header line could not fit would make every capture
         * fail (decision 112): refused here, before it is kept. */
        static const char *xs[STATE_EXCLUDES_MAX];
        for (size_t i = 0; i < x.n; i++) xs[i] = x.path[i];
        const long need = belay_manifest_header_bound(st.scope.path, xs, x.n, state_rel(&st));
        if (need == -1) {
            rc = failed(err);
            goto done;
        }
        if (need > BELAY_MANIFEST_LINE_MAX) {
            fprintf(err, "belay: with this exclude a manifest's header could need %ld bytes, over its "
                         "%d-byte line limit: fewer or shorter excludes\n", need, BELAY_MANIFEST_LINE_MAX);
            rc = EXIT_USAGE;
            goto done;
        }
    } else if (o->remove != NULL && at < x.n) {
        memmove(x.path[at], x.path[at + 1], (x.n - at - 1) * sizeof x.path[0]);
        x.n--;
    } else if (o->remove != NULL) {
        fputs("belay: ", err);                    /* never a silent success (D6) */
        receipt_fputs(err, o->remove);
        fputs(" is not excluded\n", err);
        rc = EXIT_USAGE;
        goto done;
    }
    if (p != NULL && state_excludes_write(&st, &x) == -1) {
        rc = failed(err);
        goto done;
    }
    for (size_t i = 0; i < x.n; i++) {
        receipt_fputs(out, x.path[i]);
        fputc('\n', out);
    }
    if (x.n == 0) fputs("no excludes: every path in the scope is walked\n", out);
done:
    state_close(&st);
    return rc;
}

static void text_checkpoint(FILE *out, const struct state *st, const struct checkpoint *c) {
    char t[32];
    iso(c->created_ns, t, sizeof t);
    fprintf(out, "%s %ld  %s  %llu entries", c->kind, c->id, t, (unsigned long long)c->entries);
    /* Said, never silent: what was not read (checkpoint-v3, G1-1, G1-2). A
     * checkpoint made before v3 recorded neither count, so says nothing. */
    if (c->counts_unread && c->unreadable)
        fprintf(out, ", %llu could not be read", (unsigned long long)c->unreadable);
    if (c->counts_unread && c->sealing)
        fprintf(out, ", nothing seen below %llu director%s", (unsigned long long)c->sealing,
                c->sealing == 1 ? "y" : "ies");
    if (!c->full) {
        fprintf(out, ", %llu files not read again (unchanged)", (unsigned long long)c->trusted);
        /* Said, never silent: the weaker reference point (docs/cli.md;
         * second review 2026-10-31, D3). */
        if (!c->walk_start_reference)
            fputs("; reference point: the newest ctime recorded (belay's state is on another filesystem)", out);
    } else if (c->full_reason[0]) {
        fputs(", every file read (", out);
        receipt_fputs(out, c->full_reason);
        fputc(')', out);
    }
    if (c->kept) fputs(", kept", out);
    if (c->watch) fputs(", watch", out);
    fputc('\n', out);
    capture_notes(out, st, c);
}

/* ---- commands ---- */

/* A scope that cannot be resolved is refused (3) whatever the cause, but
 * memory; state that cannot be opened follows its error (3 or 4). */
static int open_scope_paused(const struct opts *o, bool need_paused, bool create, struct state *st, FILE *err) {
    struct scope sc;
    st->dir_fd = st->cp_fd = st->lock_fd = -1;
    if ((o->docker != NULL ? scope_resolve_docker(o->docker, o->scope, need_paused, &sc, err)
                           : scope_resolve(o->scope, &sc)) == -1) {
        if (belay_err_code() == BELAY_ERR_NOMEM) return failed(err);
        err_line(err);
        belay_err_clear();
        return EXIT_REFUSED;
    }
    if (state_open(&sc, create, st, err) == -1) {
        state_close(st);
        return failed(err);
    }
    return 0;
}

static int open_scope(const struct opts *o, bool create, struct state *st, FILE *err) {
    return open_scope_paused(o, false, create, st, err);
}

int cli_open_scope(const char *scope, const char *docker, bool need_paused, bool create, struct state *st, FILE *err) {
    struct opts o;
    memset(&o, 0, sizeof o);
    o.scope = scope;
    o.docker = docker;
    return open_scope_paused(&o, docker != NULL && need_paused, create, st, err);   /* export: paused (H-C4) */
}

static int cmd_capture(const struct opts *o, const char *kind, FILE *out, FILE *err) {
    struct state st;
    int rc = open_scope(o, true, &st, err);
    if (rc) return rc;
    if ((rc = cli_refuse_root(st.scope.path, o->system, o->docker, err)) != 0) {
        state_close(&st);
        return rc;
    }
    const struct capture_req req = { kind, strcmp(kind, "mark") == 0, o->full, o->full_every, 0, o->keep, false, o->system, false, 0 };
    struct checkpoint c;
    if (state_capture(&st, &req, &c) == -1) {
        rc = failed(err);
    } else {
        if (o->json) json_checkpoint(out, &st, &c);
        else text_checkpoint(out, &st, &c);
    }
    state_close(&st);
    return rc;
}

static int cmd_log(const struct opts *o, FILE *out, FILE *err) {
    struct state st;
    int rc = open_scope(o, false, &st, err);
    if (rc) return rc;
    struct checkpoint *list;
    size_t n;
    if (state_list(&st, &list, &n) == -1) rc = failed(err);
    else {
        for (size_t i = 0; i < n; i++) {
            if (o->json) json_checkpoint(out, &st, &list[i]);
            else text_checkpoint(out, &st, &list[i]);
        }
        if (n == 0 && !o->json) fprintf(out, "no checkpoints of the scope\n");
        free(list);
    }
    state_close(&st);
    return rc;
}

/* The receipt's mode lookup: a forward-only cursor on each manifest, as
 * records arrive in path order. */

/* What the receipt asks of the after manifest for systemd's events
 * (system-interpreters.md SY-3a, SY-4), in one read of it: the links named
 * like a timer in a `.wants` or `.requires` directory; and, for whether a
 * home's user lingers, the kept copy of `etc/passwd` and the names recorded
 * directly under `var/lib/systemd/linger` (a metadata root's entries: the
 * names are enough). Memory: what was asked, one copy of passwd (at most
 * 4 MiB), and at most CLI_LINGER_MAX names. */
#define CLI_LINGER_MAX 4096
#define CLI_PASSWD_MAX (4u * 1024u * 1024u)

static bool ends_in(const char *s, size_t n, const char *tail) {
    const size_t tl = strlen(tail);
    return n > tl && memcmp(s + n - tl, tail, tl) == 0;
}

/* The one name of `passwd` whose home (its sixth field) is "/" and `home`:
 * its length with *name set, or 0 when there is none or more than one. */
static size_t passwd_name_of(const char *buf, size_t len, const char *home, const char **name) {
    const size_t hl = strlen(home);
    size_t found = 0;
    for (const char *p = buf, *end = buf + len; p < end; ) {
        const char *nl = memchr(p, '\n', (size_t)(end - p)), *e = nl != NULL ? nl : end;
        const char *f = p, *first_end = NULL;
        int field = 0;
        for (const char *q = p; q <= e; q++) {
            if (q != e && *q != ':') continue;
            if (field == 0) first_end = q;
            if (field == 5 && (size_t)(q - f) == hl + 1 && f[0] == '/' && memcmp(f + 1, home, hl) == 0) {
                if (found) return 0;            /* two users of one home: not told */
                found = (size_t)(first_end - p);
                *name = p;
            }
            field++;
            f = q + 1;
        }
        p = nl != NULL ? nl + 1 : end;
    }
    return found;
}

int cli_system_of(void *ctx, struct receipt_system *q) {
    static const char LINGER[] = "var/lib/systemd/linger";
    const struct cli_system *c = ctx;
    struct belay_manifest_reader *r = NULL;
    struct belay_entry *e = malloc(sizeof *e);
    char **names = calloc(CLI_LINGER_MAX, sizeof *names);
    size_t n_names = 0;
    bool linger_dir = false, names_over = false, have_passwd = false;
    char passwd_hex[65] = "";
    unsigned char *passwd = NULL;
    size_t passwd_len = 0;
    int rc = -1, got = 0;
    if (e == NULL || names == NULL) {
        belay_err_set(BELAY_ERR_NOMEM, 0, "receipt: out of memory");
        goto done;
    }
    if (belay_manifest_open(c->manifest, &r) == -1) goto done;
    while ((got = belay_manifest_next(r, e)) == 1) {
        const char *base = e->path + e->path_len;
        while (base > e->path && base[-1] != '/') base--;
        const size_t bl = (size_t)(e->path + e->path_len - base), dl = (size_t)(base - e->path);
        if (e->type == BELAY_T_LNK && dl > 1 && q->n_timers > 0) {
            /* its directory's own name: <x>.wants or <x>.requires */
            const char *dir = base - 1;
            while (dir > e->path && dir[-1] != '/') dir--;
            const size_t dn = (size_t)(base - 1 - dir);
            if (ends_in(dir, dn, ".wants") || ends_in(dir, dn, ".requires"))
                for (size_t i = 0; i < q->n_timers; i++)
                    if (strlen(q->timers[i]) == bl && memcmp(q->timers[i], base, bl) == 0) q->linked[i] = true;
        }
        if (q->n_homes == 0) continue;
        if (e->path_len == 10 && memcmp(e->path, "etc/passwd", 10) == 0 && e->type == BELAY_T_REG && e->has_stored) {
            memcpy(passwd_hex, e->stored_hex, sizeof passwd_hex);
            have_passwd = true;
        } else if (e->path_len == sizeof LINGER - 1 && memcmp(e->path, LINGER, e->path_len) == 0) {
            linger_dir = e->type == BELAY_T_DIR && !e->unreadable && !e->not_read && !e->is_mount && !e->unstable;
        } else if (dl == sizeof LINGER && memcmp(e->path, LINGER, sizeof LINGER - 1) == 0 && memchr(base, '\0', bl) == NULL) {
            if (n_names == CLI_LINGER_MAX) { names_over = true; continue; }
            if ((names[n_names] = malloc(bl + 1)) == NULL) {
                belay_err_set(BELAY_ERR_NOMEM, 0, "receipt: out of memory");
                goto done;
            }
            memcpy(names[n_names], base, bl);
            names[n_names++][bl] = '\0';
        }
    }
    if (got == -1) goto done;
    rc = 0;
    for (size_t i = 0; i < q->n_homes; i++) q->linger[i] = -1;
    if (q->n_homes > 0 && have_passwd && linger_dir && !names_over && c->store != NULL) {
        struct belay_content *content = NULL;
        if (belay_content_open(c->store, &content) == 0 &&
            belay_content_get(content, passwd_hex, CLI_PASSWD_MAX, &passwd, &passwd_len) == 0) {
            for (size_t i = 0; i < q->n_homes; i++) {
                const char *name = NULL;
                const size_t nl = passwd_name_of((const char *)passwd, passwd_len, q->homes[i], &name);
                if (nl == 0) continue;
                q->linger[i] = 0;
                for (size_t k = 0; k < n_names; k++)
                    if (strlen(names[k]) == nl && memcmp(names[k], name, nl) == 0) q->linger[i] = 1;
            }
        } else {
            belay_err_clear();          /* no copy to read: not told */
        }
        belay_content_close(content);
    }
done:
    free(passwd);
    for (size_t i = 0; i < n_names; i++) free(names[i]);
    free(names);
    free(e);
    belay_manifest_close(r);
    return rc;
}

/* The receipt's owners (system-interpreters.md SD-3, SI-5): which package's
 * file list names each path, by the dpkg database of one side's manifest
 * and the copies in the store. One read of that manifest. */
int cli_owner_of(void *ctx, int side, const char *const *paths, const size_t *lens, size_t n, char **owner) {
    const struct cli_owners *c = ctx;
    struct owners *o = NULL;
    if (owners_of_manifest(c->manifest[side], c->store, paths, lens, n, &o) == -1) return -1;
    int rc = 0;
    for (size_t i = 0; i < n; i++) {
        const char *pkg = NULL;
        size_t pl = 0;
        owner[i] = NULL;
        if (owners_get(o, paths[i], lens[i], &pkg, &pl) != BELAY_OWNER_PACKAGE || memchr(pkg, '\0', pl) != NULL) continue;
        if ((owner[i] = malloc(pl + 1)) == NULL) { rc = -1; break; }
        memcpy(owner[i], pkg, pl);
        owner[i][pl] = '\0';
    }
    if (rc == -1) {
        for (size_t i = 0; i < n; i++) { free(owner[i]); owner[i] = NULL; }
        belay_err_set(BELAY_ERR_NOMEM, 0, "receipt: out of memory");
    }
    owners_free(o);
    return rc;
}

const struct belay_entry *cli_entry_of(struct cli_cursor *c, const char *path, size_t len) {
    const struct belay_entry *e;
    return c->r != NULL && belay_manifest_find(c->r, path, len, &e) == 1 ? e : NULL;
}

int cli_mode_of(void *ctx, int side, const char *path, size_t len, struct receipt_meta *m) {
    const struct belay_entry *e = cli_entry_of(&((struct cli_modes *)ctx)->side[side], path, len);
    if (e == NULL) return -1;
    m->mode = e->mode;
    m->has_caps = e->has_caps;
    m->has_iflags = e->has_iflags;
    m->iflags = e->iflags;
    m->sealed = e->sealed;
    return 0;
}

/* The receipt's classifier: git on the scope as it is now (gitclass.h). */
int cli_classify(void *ctx, const char *const *paths, const size_t *lens, const bool *dir, size_t n,
                    unsigned char *out) {
    return gitclass(ctx, paths, lens, dir, n, out);
}

static int cmd_diff(const struct opts *o, FILE *out, FILE *err) {
    long from, to = 0;
    if (!parse_id(o->since, &from)) return usage(err, "diff needs --since ID, a checkpoint id");
    if (o->to != NULL && !parse_id(o->to, &to)) return usage(err, "--to needs a checkpoint id");
    struct state st;
    /* Opened without creating anything until the ids are known to exist:
     * a diff of a scope never captured leaves no state behind (D8). */
    int rc = open_scope(o, false, &st, err);
    if (rc) return rc;
    if ((rc = cli_refuse_root(st.scope.path, o->system, o->docker, err)) != 0) {     /* WS-1 */
        state_close(&st);
        return rc;
    }
    struct checkpoint *list = NULL, now = { 0 };
    size_t n = 0;
    struct manifest_file mf_a = { .temporary = false }, mf_b = { .temporary = false };
    char a[PATH_MAX + 200], b[PATH_MAX + 200], d[PATH_MAX + 200], label_a[64], label_b[64];
    char work[PATH_MAX] = "";                   /* a stored diff's pair: computed here, not in the state */
    struct cli_modes m = { 0 };
    FILE *in = NULL;
    char note[128] = "";
    if (state_list(&st, &list, &n) == -1) { rc = failed(err); goto done; }
    bool have_from = false, have_to = to == 0;
    for (size_t i = 0; i < n; i++) {
        if (list[i].id == from) have_from = true;
        if (list[i].id == to) have_to = true;
    }
    if (!have_from || !have_to) {
        fprintf(err, "belay: no checkpoint %ld of ", have_from ? to : from);
        receipt_fputs(err, st.scope.path);
        fputs(o->system ? " (belay log --system lists them)\n" : " (belay log --scope lists them)\n", err);
        rc = EXIT_USAGE;
        goto done;
    }
    /* A diff between two kept checkpoints whose diff is already stored is
     * a read: it writes nothing to the state directory. It is computed
     * afresh, as always -- by this build, not whichever wrote the stored
     * one -- into a work directory of its own, removed once opened. Any
     * other diff writes (a capture, or a stored diff not there yet), so
     * under the lock. */
    bool stored = false;
    if (to != 0) {
        char rel[64];
        struct stat ds_st;
        snprintf(rel, sizeof rel, "%ld/diff-from-%ld.ndjson", to, from);
        stored = st.cp_fd != -1 && fstatat(st.cp_fd, rel, &ds_st, AT_SYMLINK_NOFOLLOW) == 0;
    }
    if (!stored) {
        state_close(&st);
        if ((rc = open_scope(o, true, &st, err)) != 0) goto done;
    }
    if (state_check_manifest(&st, from) == -1 || (to != 0 && state_check_manifest(&st, to) == -1)) {
        rc = failed(err);
        goto done;
    }
    if (to == 0) {
        /* Q3: the capture is kept as a checkpoint, prefiltered as a mark. */
        const struct capture_req req = { "diff", true, false, o->full_every, 0, false, false, o->system, false, 0 };
        if (state_capture(&st, &req, &now) == -1) { rc = failed(err); goto done; }
        to = now.id;
        snprintf(label_b, sizeof label_b, "now (checkpoint %ld)", to);
    } else {
        snprintf(label_b, sizeof label_b, "checkpoint %ld", to);
    }
    snprintf(label_a, sizeof label_a, "checkpoint %ld", from);
    if (manifest_acquire(&st, from, &mf_a) == -1 || manifest_acquire(&st, to, &mf_b) == -1) {
        rc = failed(err);
        goto done;
    }
    snprintf(a, sizeof a, "%s", mf_a.path);
    snprintf(b, sizeof b, "%s", mf_b.path);
    if (stored) {
        const char *tmp = getenv("TMPDIR");
        snprintf(work, sizeof work, "%s/belay-diff.XXXXXX", tmp != NULL && tmp[0] == '/' ? tmp : "/tmp");
        if (mkdtemp(work) == NULL) {
            belay_err_set(BELAY_ERR_IO, errno, "cannot create a work directory in %s", tmp != NULL ? tmp : "/tmp");
            work[0] = '\0';
            rc = failed(err);
            goto done;
        }
        snprintf(d, sizeof d, "%s/diff.ndjson", work);
    } else {
        snprintf(d, sizeof d, "%s/checkpoints/%ld/diff-from-%ld.ndjson", st.dir, to, from);
    }
    /* SA-6: both checkpoints' per-line digests of shadow and gshadow, where
     * each kept one. */
    static char lines_a[PATH_MAX + 200], lines_b[PATH_MAX + 200];
    const int la = state_shadow_lines(&st, from, lines_a, sizeof lines_a);
    const int lb = la == -1 ? -1 : state_shadow_lines(&st, to, lines_b, sizeof lines_b);
    /* runtime-v1 RT-D1: both checkpoints' runtime records, where each has one. */
    static char rt_a[PATH_MAX + 200], rt_b[PATH_MAX + 200];
    const int ra = la == -1 || lb == -1 ? -1 : state_runtime(&st, from, rt_a, sizeof rt_a);
    const int rb = ra == -1 ? -1 : state_runtime(&st, to, rt_b, sizeof rt_b);
    if (la == -1 || lb == -1 || ra == -1 || rb == -1) { rc = failed(err); goto done; }
    const struct belay_diff_opts dopts = { .store_dir = st.store, .shadow_lines_before = la == 1 ? lines_a : NULL,
                                           .shadow_lines_after = lb == 1 ? lines_b : NULL,
                                           .runtime_before = ra == 1 ? rt_a : NULL, .runtime_after = rb == 1 ? rt_b : NULL };
    struct belay_diff_stats ds;
    if (belay_diff(a, b, d, &dopts, &ds) == -1) { rc = failed(err); goto done; }
    in = fopen(d, "r");
    if (work[0] != '\0') unlink(d);             /* read from the open stream; nothing left behind */
    if (in == NULL) {
        belay_err_set(BELAY_ERR_IO, errno, "cannot read %s", d);
        rc = failed(err);
        goto done;
    }
    if (o->json) {
        char buf[65536];
        size_t k;
        while ((k = fread(buf, 1, sizeof buf, in)) > 0) fwrite(buf, 1, k, out);
        if (ferror(in)) {
            belay_err_set(BELAY_ERR_IO, errno, "cannot read %s", d);
            rc = failed(err);
            goto done;
        }
        /* Never in the JSON: the capture's notes, and every path either
         * side did not walk, on stderr -- with --to too, both sides
         * (review 2026-11-02, D2: a clean-looking diff named no blind spot). */
        if (now.id != 0 && (now.raced || now.unstable || now.vanished))
            capture_notes(err, &st, &(struct checkpoint){ .id = now.id, .raced = now.raced,
                                                          .unstable = now.unstable, .vanished = now.vanished });
        if (belay_manifest_open(a, &m.side[0].r) == -1 || belay_manifest_open(b, &m.side[1].r) == -1) {
            rc = failed(err);
            goto done;
        }
        cli_not_compared(err, belay_manifest_header(m.side[0].r), belay_manifest_header(m.side[1].r), "belay: ");
    } else {
        if (belay_manifest_open(a, &m.side[0].r) == -1 || belay_manifest_open(b, &m.side[1].r) == -1) {
            rc = failed(err);
            goto done;
        }
        /* tracked, untracked and ignored are git's word now: said, when the
         * diff ends at an earlier checkpoint (2026-11-04) */
        long latest = 0;
        for (size_t i = 0; i < n; i++) if (list[i].id > latest) latest = list[i].id;
        if (to < latest)
            snprintf(note, sizeof note, "tracked, untracked and ignored: as the repository is now, not at checkpoint %ld",
                     to);
        struct cli_owners own = { { a, b }, st.store };
        struct cli_system sys = { b, st.store };
        const struct receipt_opts ro = { .from = label_a, .to = label_b, .all = o->all, .mode = cli_mode_of, .mode_ctx = &m,
                                         .classify = o->docker != NULL ? NULL : cli_classify, .class_ctx = st.scope.path,
                                         .class_note = note[0] ? note : NULL, .owner = cli_owner_of, .owner_ctx = &own,
                                         .system = cli_system_of, .system_ctx = &sys };
        if (receipt_render(in, out, &ro) == -1) { rc = failed(err); goto done; }
        if (now.id != 0 && (now.raced || now.unstable || now.vanished)) {
            fprintf(out, "\ncheckpoint %ld, captured now\n", now.id);
            capture_notes(out, &st, &(struct checkpoint){ .id = now.id, .raced = now.raced,
                                                          .unstable = now.unstable, .vanished = now.vanished });
        }
        cli_not_compared(out, belay_manifest_header(m.side[0].r), belay_manifest_header(m.side[1].r), NULL);
    }
    if (o->exit_code && ds.records > 0) rc = EXIT_CHANGES;
done:
    manifest_release(&mf_a);
    manifest_release(&mf_b);
    if (in != NULL) fclose(in);
    if (work[0] != '\0') { unlink(d); rmdir(work); }
    belay_manifest_close(m.side[0].r);
    belay_manifest_close(m.side[1].r);
    free(list);
    state_close(&st);
    return rc;
}

static int run(int argc, char **argv, FILE *out, FILE *err) {
    if (argc < 2) return usage(err, "no command");
    const char *cmd = argv[1];
    if (!strcmp(cmd, "--version") || !strcmp(cmd, "version")) {
        /* what this build is and writes: its version (scripts/version.sh), the
         * manifest version it writes, diff.v1 */
#ifdef __wasi__
        fprintf(out, "belay %s (manifest v%d, diff.v%d) (wasi)\n", BELAY_BUILD_VERSION, BELAY_MANIFEST_VERSION,
                DIFF_VERSION);                                           /* WA-B2 */
#else
        fprintf(out, "belay %s (manifest v%d, diff.v%d)\n", BELAY_BUILD_VERSION, BELAY_MANIFEST_VERSION, DIFF_VERSION);
#endif
        return EXIT_DONE;
    }
    if (!strcmp(cmd, "help") || !strcmp(cmd, "--help") || !strcmp(cmd, "-h")) {
        if (argc >= 3)
            for (size_t i = 0; i < sizeof HELP / sizeof HELP[0]; i++)
                if (!strcmp(argv[2], HELP[i].cmd)) { fputs(HELP[i].text, out); return EXIT_DONE; }
        if (argc >= 3) return usage(err, "no such command");
        fputs(USAGE, out);
        return EXIT_DONE;
    }
    for (int i = 2; i < argc; i++)
        if (!strcmp(argv[i], "--help") || !strcmp(argv[i], "-h"))
            for (size_t k = 0; k < sizeof HELP / sizeof HELP[0]; k++)
                if (!strcmp(cmd, HELP[k].cmd)) { fputs(HELP[k].text, out); return EXIT_DONE; }
    if (!strcmp(cmd, "baseline")) return cmd_baseline(argc, argv, out, err);
    if (!strcmp(cmd, "verify")) return cmd_verify(argc, argv, out, err);
    if (!strcmp(cmd, "prune")) return cmd_prune(argc, argv, out, err);
    if (!strcmp(cmd, "manifest")) return cmd_manifest(argc, argv, out, err);
    if (!strcmp(cmd, "watch")) return cmd_watch(argc, argv, out, err);
    if (!strcmp(cmd, "undo")) return cmd_undo(argc, argv, out, err);
    if (!strcmp(cmd, "hook")) return cmd_hook(argc, argv, out, err);
    struct opts o;
    const bool known = !strcmp(cmd, "check") || !strcmp(cmd, "mark") || !strcmp(cmd, "diff") || !strcmp(cmd, "log") ||
                       !strcmp(cmd, "exclude");
    if (!known) {
        char why[256];
        snprintf(why, sizeof why, "unknown command %.200s", cmd);
        return usage(err, why);
    }
    const int pr = parse(argc, argv, &o, err);
    if (pr) return pr;
    if (strcmp(cmd, "diff") && (o.since || o.to || o.exit_code || o.all))
        return usage(err, "--since, --to, --exit-code and --all are diff's");
    if (strcmp(cmd, "mark") && o.full) return usage(err, "--full is mark's");
    if (strcmp(cmd, "mark") && o.keep) return usage(err, "--keep is mark's");
    if ((!strcmp(cmd, "check") || !strcmp(cmd, "log") || !strcmp(cmd, "exclude")) && o.full_every_set)
        return usage(err, "--full-every is mark's and diff's");
    if (!strcmp(cmd, "exclude") && o.system) return usage(err, "--system is check's, mark's, diff's, log's and manifest's");
    if (strcmp(cmd, "exclude") && (o.add || o.remove)) return usage(err, "--add and --remove are exclude's");
    if (!strcmp(cmd, "exclude") && o.json) return usage(err, "exclude has no --json");
    if (!strcmp(cmd, "exclude")) return cmd_exclude(&o, out, err);
    if (!strcmp(cmd, "check")) return cmd_capture(&o, "check", out, err);
    if (!strcmp(cmd, "mark")) return cmd_capture(&o, "mark", out, err);
    if (!strcmp(cmd, "diff")) return cmd_diff(&o, out, err);
    return cmd_log(&o, out, err);
}

/* Output that could not be written is a failure, exit 4 (review 2026-10-31,
 * Phase 5, 14): a full disk under `belay diff --json > f` must not exit 0. */
int cli_main(int argc, char **argv, FILE *out, FILE *err) {
#ifdef __wasi__
    {
        const int refused = belay_wasi_refuse(argc, argv, err);         /* WA-C2 to WA-C6 */
        if (refused != 0) return refused;
    }
#endif
    if (argc >= 2 && !strcmp(argv[1], "hook")) {       /* a hook exits 0 whatever happens (hook_claude.c) */
        run(argc, argv, out, err);
        fflush(out);
        return EXIT_DONE;
    }
    const int rc = run(argc, argv, out, err);
    errno = 0;
    const int e = fflush(out) != 0 ? errno : 0;
    if ((e != 0 || ferror(out)) && rc != EXIT_FAILED) {
        fprintf(err, "belay: cannot write the output%s%s\n", e ? ": " : "", e ? strerror(e) : "");
        return EXIT_FAILED;
    }
    return rc;
}
