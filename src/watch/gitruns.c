#define _GNU_SOURCE
#include "watch/gitruns.h"

#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <strings.h>

/* What a value has to be to count: anything; no boolean; one that begins with `!`; one with a `!` or a `/`; no program that everybody has. */
enum { ANY, NO_BOOL = 1, SHELL = 2, HELPER = 4, NO_TOOL = 8, NO_LFS = 16 };
#define G "git setting "
static const struct setting { const char *says; unsigned but; } LIST[] = {
    { G "core.hooksPath", ANY }, { G "core.fsmonitor", NO_BOOL }, { G "core.sshCommand", ANY }, { G "core.gitProxy", ANY }, { G "core.askPass", ANY },
    { G "core.editor", NO_TOOL }, { G "sequence.editor", NO_TOOL }, { G "core.pager", NO_TOOL }, { G "pager.*", NO_BOOL | NO_TOOL }, { G "alias.*", SHELL },
    { G "diff.external", ANY }, { G "diff.*.command", ANY }, { G "diff.*.textconv", ANY }, { G "interactive.diffFilter", ANY },
    { G "filter.*.clean", NO_LFS }, { G "filter.*.smudge", NO_LFS }, { G "filter.*.process", NO_LFS }, { G "merge.*.driver", ANY },
    { G "credential.helper", HELPER }, { G "credential.*.helper", HELPER }, { G "gpg.program", ANY }, { G "gpg.*.program", ANY }, { G "gpg.ssh.defaultKeyCommand", ANY },
    { G "remote.*.uploadpack", ANY }, { G "remote.*.receivepack", ANY }, { G "remote.*.vcs", ANY }, { G "trailer.*.command", ANY }, { G "trailer.*.cmd", ANY },
    { G "include.path", ANY }, { G "includeIf.*.path", ANY },
};

/* A name with at most one `*`, whatever is there, in any case. */
static bool is_name(const char *pat, const char *key, size_t n) {
    const char *star = strchr(pat, '*');
    if (star == NULL) return strlen(pat) == n && strncasecmp(pat, key, n) == 0;
    const size_t before = (size_t)(star - pat), after = strlen(star + 1);
    return n > before + after && strncasecmp(pat, key, before) == 0 && strncasecmp(star + 1, key + n - after, after) == 0;
}

static bool one_of(const char *v, size_t n, const char *const *list, bool any_case) {
    for (; *list != NULL; list++)
        if (strlen(*list) == n && (any_case ? strncasecmp(*list, v, n) : strncmp(*list, v, n)) == 0) return true;
    return false;
}

/* As git reads one: a word, or a number. */
static bool boolean(const char *v, size_t n) {
    static const char *const WORDS[] = { "true", "false", "yes", "no", "on", "off", NULL };
    size_t i = n > 0 && (v[0] == '-' || v[0] == '+') ? 1 : 0;
    const size_t from = i;
    while (i < n && v[i] >= '0' && v[i] <= '9') i++;
    return one_of(v, n, WORDS, true) || (i == n && i > from);
}

/* A program to read or to write a text with, started plainly. */
static bool tool(const char *v, size_t n) {
    static const char *const NAMES[] = { "cat", "less", "more", "delta", "bat", "true", ":", "vi", "vim", "nvim", "nano", "emacs", "code", "subl", "zed", NULL };
    for (size_t i = 0; i < n; i++) if (strchr(";|&$`()<>\n", v[i]) != NULL) return false;
    size_t w = 0;
    while (w < n && v[w] != ' ' && v[w] != '\t') w++;
    return one_of(v, w, NAMES, false);
}

static bool counts(const struct setting *s, const char *v, size_t n) {
    static const char *const LFS[] = { "git-lfs clean -- %f", "git-lfs smudge -- %f", "git-lfs filter-process", NULL };
    if (n == 0 || ((s->but & NO_BOOL) && boolean(v, n)) || ((s->but & SHELL) && v[0] != '!') || ((s->but & NO_TOOL) && tool(v, n)) ||
        ((s->but & NO_LFS) && one_of(v, n, LFS, false))) return false;
    return !(s->but & HELPER) || memchr(v, '!', n) != NULL || memchr(v, '/', n) != NULL;
}

/* `KEY`, a newline and the value, or no newline and none, then a NUL: the next. */
struct item { const char *key, *value; size_t n, vn; };
static bool next(const char **at, const char *end, struct item *it) {
    const char *nul = *at < end ? memchr(*at, '\0', (size_t)(end - *at)) : NULL, *nl;
    if (nul == NULL) return false;
    nl = memchr(*at, '\n', (size_t)(nul - *at));
    *it = (struct item){ *at, nl != NULL ? nl + 1 : nul, (size_t)((nl != NULL ? nl : nul) - *at), nl != NULL ? (size_t)(nul - nl) - 1 : 0 };
    *at = nul + 1;
    return true;
}

const char *git_runs_new(const char *was, size_t was_n, const char *is, size_t is_n) {
    size_t first = SIZE_MAX;
    struct item a, b;
    for (const char *p = is; next(&p, is + is_n, &a);)
        for (size_t i = 0; i < sizeof LIST / sizeof LIST[0] && i < first; i++) {
            if (!is_name(LIST[i].says + strlen(G), a.key, a.n) || !counts(&LIST[i], a.value, a.vn)) continue;
            bool had = false;
            for (const char *q = was; was != NULL && !had && next(&q, was + was_n, &b);)
                had = a.n == b.n && a.vn == b.vn && memcmp(a.key, b.key, a.n) == 0 && memcmp(a.value, b.value, a.vn) == 0;
            if (!had) first = i;
        }
    return first != SIZE_MAX ? LIST[first].says : NULL;
}
