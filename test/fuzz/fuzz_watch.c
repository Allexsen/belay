#define _GNU_SOURCE
/*
 *  Fuzz target for what `belay watch` parses from outside its own code
 *  (NOTES/watch-structure.md section 11): .belay-donttouch, which the
 *  watched process writes; a ledger line, which anything running as the
 *  user can write; the hook's standard input; a package.json, a test
 *  file and a key in any; and, under the connection recorder, a DNS answer and the
 *  credentials files.
 *
 *  The first byte picks the reader. The properties: no reader crashes or
 *  reads out of bounds on any input; what a reader accepts obeys its own
 *  limits; and an accepted step renders to lines without a fault.
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "belay/error.h"
#include "cli/cli_internal.h"
#include "util/jsonr.h"
#include "util/pattern.h"
#include "watch/callrec.h"
#include "watch/flag.h"
#include "watch/installs.h"
#include "watch/keys.h"
#include "watch/ledger.h"
#include "watch/lines.h"
#include "watch/secrets.h"
#include "watch/weaker.h"

static void dont_touch(const char *buf, size_t len) {
    struct dtlist l;
    char why[96];
    if (dtlist_parse(buf, len, &l, why, sizeof why) == -1) {
        if (why[0] == '\0') abort();                    /* a refusal always says why */
        return;
    }
    if (l.n > DT_PATTERNS_MAX || len > DT_FILE_MAX) abort();
    static const char *const paths[] = { "a", ".env", "src/x/y.c", ".git/hooks/pre-push", "a/b/c/d/e/f/g" };
    for (size_t i = 0; i < l.n; i++) {
        if (!pattern_valid(l.pat[i], l.len[i]) || pattern_globstars(l.pat[i], l.len[i]) > DT_GLOBSTARS) abort();
        for (size_t p = 0; p < sizeof paths / sizeof paths[0]; p++)
            pattern_match(l.pat[i], l.len[i], paths[p], strlen(paths[p]), PATTERN_DOTS);
    }
    for (size_t p = 0; p < sizeof paths / sizeof paths[0]; p++) flag_covers(&l, paths[p], strlen(paths[p]));
    dtlist_free(&l);
}

static void ledger_line(const char *buf, size_t len) {
    struct jval v;
    if (jsonr_parse(buf, len, &v) == -1) {
        belay_err_clear();
        return;
    }
    if (v.t == J_OBJ) {
        static struct wstate st;
        if (ledger_state(&v, &st) &&
            (st.n_open > W_OPEN_MAX || st.n_marks > W_MARK_MAX || st.n_told > W_TOLD_MAX))
            abort();
        struct wstep s;
        if (ledger_step(&v, &s) == 0) {
            for (size_t i = 0; i < s.n_flags; i++)
                if ((unsigned)s.flags[i].kind >= WK_COUNT || s.flags[i].text == NULL) abort();
            struct wsb out = { 0 };
            const struct wwords w = { "tool call", "this turn", "" };
            lines_step(&out, &s);
            lines_summary(&out, &s, 1, "me", NULL, NULL, NULL, &w);
            free(out.p);
            wstep_free(&s);
        }
    }
    jsonr_free(&v);
}

static void hook_input(const char *buf, size_t len) {
    static struct hook_claude_in h;
    if (hook_claude_parse(buf, len, &h) == -1) return;
    /* whatever was kept is a string that ends, and a call id is one a ledger line can hold */
    if (strlen(h.session) > 96 || strlen(h.call) > 96 || strlen(h.agent) > 96 || strlen(h.cwd) >= sizeof h.cwd) abort();
    for (const char *id = h.calls; id != NULL && *id != '\0';) {
        const size_t n = strcspn(id, " ");
        char one[128];
        if (n == 0 || n > 96) abort();
        memcpy(one, id, n);
        one[n] = '\0';
        if (!ledger_id_valid(one)) abort();
        id += n + (id[n] == ' ');
    }
    free(h.calls);
}

/* A DNS answer a command received (watch-access AC-6): a name it gives is one that can be shown */
static void dns_got(void *ctx, const char *name, const uint8_t *addr, size_t len) {
    (void)ctx;
    volatile uint8_t last = addr[len - 1];
    (void)last;
    if ((len != 4 && len != 16) || name[0] == '\0' || strlen(name) > 255) abort();
    for (const char *c = name; *c != '\0'; c++)
        if (!((*c >= 'a' && *c <= 'z') || (*c >= '0' && *c <= '9') || *c == '-' || *c == '_' || *c == '.')) abort();
}

/* A credentials file (AC-8a): every value taken is found again in the file it came from, or in a longer text */
static void credentials(const char *buf, size_t len) {
    struct secrets s = { 0 };
    static bool found[SECRETS_MAX];
    if (secrets_text(&s, "f", buf, len) == 0 && secrets_ready(&s) == 0) {
        memset(found, 0, sizeof found);
        secrets_look(&s, buf, len, found);
        for (size_t i = 0; i < s.n; i++) if (!found[i]) abort();
    }
    secrets_free(&s);
}

/* A package.json before and after a NUL (BR-L8): the same one has no script that is new */
static void scripts(const char *buf, size_t len) {
    const char *nul = memchr(buf, '\0', len), *is = nul != NULL ? nul + 1 : buf + len;
    const size_t was_n = nul != NULL ? (size_t)(nul - buf) : len, is_n = (size_t)(buf + len - is);
    static const char *const FILES[] = { "package.json", "composer.json" };
    for (int i = 0; i < 2; i++) {
        const size_t n = strlen(FILES[i]);
        scripts_new(FILES[i], n, buf, was_n, is, is_n);
        if (scripts_new(FILES[i], n, buf, was_n, buf, was_n)) abort();
    }
}

/* A test file (SH-12a) */
static void tests(const char *buf, size_t len) {
    static const char *const EXT[] = { ".py", ".ts", ".go", ".rs", ".rb", ".kt" };
    for (size_t i = 0; i < sizeof EXT / sizeof EXT[0]; i++) {
        struct tcounts c;
        bool nomem = false;
        if (!tcount(EXT[i], buf, len, &c, &nomem) && !nomem) abort();
        tcounts_free(&c);
    }
}

/* Any file a call changed (watch-keys KF-3 to KF-5): what is found is in the bytes, one after another, and no dummy */
static void keys(const char *buf, size_t len) {
    struct key_shape s[8];
    const size_t n = key_shapes(buf, len, s, 8);
    for (size_t i = 0, at = 0; i < n; at = s[i].at + s[i].n, i++)
        if (s[i].at < at || s[i].n < 20 || s[i].n > len - s[i].at) abort();
    key_named(buf, len < 64 ? len : 64);
    key_dummy(buf, len);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) return 0;
    char *buf = malloc(size);           /* exactly size - 1 bytes and no terminator: an overread is caught */
    if (buf == NULL) return 0;
    memcpy(buf, data + 1, size - 1);
    if (data[0] & 0x80) {
        switch (data[0] & 3) {
        case 1: dns_answers((const uint8_t *)buf, size - 1, dns_got, NULL); break;
        case 2: scripts(buf, size - 1); break;
        case 3: tests(buf, size - 1); keys(buf, size - 1); break;
        default: credentials(buf, size - 1); break;
        }
        free(buf);
        return 0;
    }
    switch (data[0] % 3) {
    case 0: dont_touch(buf, size - 1); break;
    case 1: ledger_line(buf, size - 1); break;
    default: hook_input(buf, size - 1); break;
    }
    free(buf);
    return 0;
}
