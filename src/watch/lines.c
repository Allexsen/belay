#define _GNU_SOURCE
#include "watch/lines.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define RED "\xf0\x9f\x94\xb4"          /* U+1F534 */
#define DOT " \xc2\xb7 "                /* " · " */

const char *const watch_outcome_word[WATCH_OUTCOMES] = {
    "added", "removed", "modified", "type changed", "metadata changed", "not compared",
};

int watch_outcome_index(const char *word) {
    for (int i = 0; i < WATCH_OUTCOMES; i++)
        if (strcmp(watch_outcome_word[i], word) == 0) return i;
    return WATCH_OUTCOMES - 1;
}

void wsb_f(struct wsb *b, const char *fmt, ...) {
    if (b->bad) return;
    va_list a;
    for (;;) {
        va_start(a, fmt);
        const int k = vsnprintf(b->p ? b->p + b->n : NULL, b->p ? b->cap - b->n : 0, fmt, a);
        va_end(a);
        if (k < 0) { b->bad = true; return; }
        if (b->p && (size_t)k < b->cap - b->n) { b->n += (size_t)k; return; }
        const size_t c = (b->cap + (size_t)k + 64) * 2;
        char *q = realloc(b->p, c);
        if (q == NULL) { b->bad = true; return; }
        b->p = q;
        b->cap = c;
    }
}

void wstep_free(struct wstep *s) {
    for (size_t i = 0; i < s->n_calls; i++) {
        free(s->calls[i]);
        if (s->call_prompts != NULL) free(s->call_prompts[i]);
    }
    free(s->calls);
    free(s->call_prompts);
    for (size_t i = 0; i < s->n_flags; i++) free(s->flags[i].text);
    free(s->flags);
    for (size_t i = 0; i < s->n_names; i++) free(s->names[i]);
    free(s->under);
    free(s->git);
    free(s->big);
    for (size_t i = 0; i < s->n_trouble; i++) free(s->trouble[i]);
    free(s->trouble);
    free(s->roots);
    for (size_t i = 0; i < s->n_puts; i++) free(s->puts[i].path);
    free(s->puts);
    memset(s, 0, sizeof *s);
}

int wstep_add_trouble(struct wstep *s, const char *fmt, ...) {
    char buf[1024];
    va_list a;
    va_start(a, fmt);
    vsnprintf(buf, sizeof buf, fmt, a);
    va_end(a);
    char **q = realloc(s->trouble, (s->n_trouble + 1) * sizeof *q);
    if (q == NULL) return -1;
    s->trouble = q;
    if ((s->trouble[s->n_trouble] = strdup(buf)) == NULL) return -1;
    s->n_trouble++;
    return 0;
}

/* ---- naming at most three (LN-4) ---- */

/* Flags of one level from `n` steps: at most `room` named into `out`, one
 * of each kind before a second of any, kinds in FK's order; the rest are
 * counted into rest[]. The number named. */
static size_t choose(const struct wstep *steps, size_t n, bool note, bool own, size_t room, const struct wflag **out,
                     uint64_t rest[WK_COUNT], uint64_t *total) {
#define TAKES(f) ((f)->note == note && (own || !(f)->own))
    size_t have[WK_COUNT] = { 0 }, taken[WK_COUNT] = { 0 }, named = 0;
    memset(rest, 0, WK_COUNT * sizeof rest[0]);
    *total = 0;
    for (size_t s = 0; s < n; s++) {
        for (size_t i = 0; i < steps[s].n_flags; i++)
            if (TAKES(&steps[s].flags[i])) have[steps[s].flags[i].kind]++;
        for (int k = 0; k < WK_COUNT; k++) rest[k] += note ? steps[s].cut_note[k] : steps[s].cut_flag[k];
    }
    for (int k = 0; k < WK_COUNT; k++) *total += have[k] + rest[k];
    for (size_t round = 0; named < room; round++) {
        bool any = false;
        for (int o = 0; o < WK_COUNT && named < room; o++) {
            const int k = (int)wkind_order(o);
            if (have[k] <= round) continue;
            any = true;
            size_t seen = 0;            /* the round-th flag of this kind, in the steps' order */
            for (size_t s = 0; s < n && taken[k] == round; s++)
                for (size_t i = 0; i < steps[s].n_flags; i++) {
                    const struct wflag *f = &steps[s].flags[i];
                    if (!TAKES(f) || (int)f->kind != k) continue;
                    if (seen++ == round) { out[named++] = f; taken[k]++; break; }
                }
        }
        if (!any) break;
    }
    for (int k = 0; k < WK_COUNT; k++) rest[k] += have[k] - taken[k];
    return named;
#undef TAKES
}

static void more(struct wsb *out, const char *what, const uint64_t rest[WK_COUNT]) {
    uint64_t n = 0;
    for (int k = 0; k < WK_COUNT; k++) n += rest[k];
    if (n == 0) return;
    wsb_f(out, "; and %llu more %s: ", (unsigned long long)n, what);
    bool first = true;
    for (int o = 0; o < WK_COUNT; o++) {
        const int k = (int)wkind_order(o);
        if (rest[k] == 0) continue;
        wsb_f(out, "%s%llu %s", first ? "" : ", ", (unsigned long long)rest[k], wkind_name((enum wkind)k));
        first = false;
    }
}

/* The flagged, then the noted, of `n` steps as LN-4 names them. What was
 * written: flagged and noted totals in *nf and *nn. */
static void named(struct wsb *out, const struct wstep *steps, size_t n, bool flags, bool notes, bool own, uint64_t *nf,
                  uint64_t *nn) {
    const struct wflag *pick[3];
    uint64_t rest_f[WK_COUNT], rest_n[WK_COUNT];
    size_t k = 0;
    *nf = *nn = 0;
    if (flags) k = choose(steps, n, false, own, 3, pick, rest_f, nf);
    else memset(rest_f, 0, sizeof rest_f);
    if (notes) k += choose(steps, n, true, own, 3 - k, pick + k, rest_n, nn);
    else memset(rest_n, 0, sizeof rest_n);
    for (size_t i = 0; i < k; i++) wsb_f(out, "%s%s", i ? "; " : "", pick[i]->text);
    more(out, "flagged", rest_f);
    more(out, "noted", rest_n);
}

/* LN-6's counts, without the directory */
static void by_outcome(struct wsb *out, const uint64_t c[WATCH_OUTCOMES]) {
    bool first = true;
    for (int i = 0; i < WATCH_OUTCOMES; i++) {
        if (c[i] == 0) continue;
        wsb_f(out, "%s%llu %s", first ? "" : ", ", (unsigned long long)c[i], watch_outcome_word[i]);
        first = false;
    }
}

static void counts(struct wsb *out, const struct wstep *s, uint64_t u) {
    by_outcome(out, s->counts);
    if (u > 3 && s->under != NULL && s->n_under * 2 > u)
        wsb_f(out, " (%llu under %s/)", (unsigned long long)s->n_under, s->under);
}

void lines_step(struct wsb *out, const struct wstep *s) {
    for (size_t i = 0; i < s->n_trouble; i++) wsb_f(out, "belay: " RED " %s\n", s->trouble[i]);
    uint64_t nf = 0, nn = 0, u = 0;
    for (int i = 0; i < WATCH_OUTCOMES; i++) u += s->counts[i];
    bool red = false, any = s->by_installed > 0;
    for (size_t i = 0; i < s->n_flags; i++) {
        red |= !s->flags[i].note;
        any |= !s->flags[i].own;
    }
    for (int k = 0; k < WK_COUNT; k++) red |= s->cut_flag[k] > 0;
    for (int k = 0; k < WK_COUNT; k++) any |= s->cut_flag[k] > 0 || s->cut_note[k] > 0;
    if (any || u > 0 || s->roots != NULL || s->git != NULL) {               /* LN-1 */
        wsb_f(out, "belay: %s", red ? RED " " : "");
        if (s->since_ns != 0) {                     /* reported late (watch-system WS-3a) */
            char at[8];
            const time_t t = (time_t)(s->since_ns / 1000000000LL);
            struct tm tm;
            localtime_r(&t, &tm);
            strftime(at, sizeof at, "%H:%M", &tm);
            wsb_f(out, "since %s: ", at);
        }
        wsb_f(out, "%s", s->n_calls == 0 ? "outside tool calls: " : "");
        if (s->git != NULL) {                       /* LN-10: the pull, what it flags, the tree */
            wsb_f(out, "%s", s->git);
            if (any) {
                wsb_f(out, "; ");
                named(out, s, 1, true, true, false, &nf, &nn);
            }
            uint64_t t = 0;
            for (int i = 0; i < WATCH_OUTCOMES; i++) t += s->tree[i];
            wsb_f(out, DOT "%llu change%s in the tree%s", (unsigned long long)t, t == 1 ? "" : "s", t ? ": " : "");
            by_outcome(out, s->tree);
        } else if (any) {
            named(out, s, 1, true, true, false, &nf, &nn);
            if (s->by_installed > 0)                /* WS-N5 */
                wsb_f(out, "%sand %llu other%s by packages installed here", nf + nn > 0 ? "; " : "",
                      (unsigned long long)s->by_installed, s->by_installed == 1 ? "" : "s");
            if (u > 0) {
                wsb_f(out, DOT "%llu more: ", (unsigned long long)u);
                counts(out, s, u);
            }
        } else if (u > 0 && s->quiet == u) {        /* WS-L1 */
            wsb_f(out, "%llu entr%s changed under %s", (unsigned long long)u, u == 1 ? "y" : "ies", s->quiet_under);
        } else if (u > 0) {
            wsb_f(out, "%llu change%s: ", (unsigned long long)u, u == 1 ? "" : "s");
            if (u <= 3 && s->n_names == u)
                for (size_t i = 0; i < s->n_names; i++) wsb_f(out, "%s%s", i ? "; " : "", s->names[i]);
            else counts(out, s, u);
        }
        if (s->roots != NULL) wsb_f(out, "%sroots changed: %s", any || u > 0 ? DOT : "", s->roots);     /* WS-10 */
        if (s->big != NULL) wsb_f(out, DOT "%s", s->big);                   /* LN-16 */
        wsb_f(out, "\n");
    }
    for (size_t i = 0; i < s->n_flags; i++)         /* WS-N5: a line of its own */
        if (s->flags[i].own) wsb_f(out, "belay: %s\n", s->flags[i].text);
}

/* SM-10: whether `id` is one of `turns` (ids separated by a space) */
static bool in_turns(const char *turns, const char *id) {
    const size_t len = strlen(id);
    for (const char *p = turns; len > 0 && *p != '\0';) {
        const size_t k = strcspn(p, " ");
        if (k == len && memcmp(p, id, k) == 0) return true;
        p += k + (p[k] == ' ');
    }
    return false;
}

/* SM-10: a call of the span's own turns */
static bool own_call(const struct wstep *s, size_t i, const char *turns) {
    return s->call_prompts != NULL && in_turns(turns, s->call_prompts[i]);
}

/* SM-10: a step of the session's with a call of the span's own turns open: its changes are the turn's, all of
 * them, when a call of another unit was open beside it too */
static bool own_step(const struct wstep *s, const char *session, const char *turns) {
    if (strcmp(s->session, session) != 0) return false;
    for (size_t i = 0; i < s->n_calls; i++)
        if (own_call(s, i, turns)) return true;
    return false;
}

bool lines_own_step(const struct wstep *s, const char *session, const char *turns) {
    if (turns != NULL && turns[0] != '\0') return own_step(s, session, turns);
    return s->n_calls > 0 && strcmp(s->session, session) == 0;
}

void lines_summary(struct wsb *out, const struct wstep *steps, size_t n, const char *session, const char *turns,
                   const char *const *standing, const char *gone, const struct wwords *w) {
    const bool by_turn = turns != NULL && turns[0] != '\0';
    /* troubles: each text once, in order */
    size_t n_trouble = 0;
    for (size_t s = 0; s < n; s++)
        for (size_t i = 0; i < steps[s].n_trouble; i++) {
            bool seen = false;
            for (size_t p = 0; p <= s && !seen; p++)
                for (size_t j = 0; j < (p == s ? i : steps[p].n_trouble) && !seen; j++)
                    seen = strcmp(steps[p].trouble[j], steps[s].trouble[i]) == 0;
            for (size_t j = 0; standing != NULL && standing[j] != NULL && !seen; j++)
                seen = strcmp(standing[j], steps[s].trouble[i]) == 0;
            if (seen) continue;
            wsb_f(out, "belay: " RED " %s\n", steps[s].trouble[i]);
            n_trouble++;
        }
    for (size_t j = 0; standing != NULL && standing[j] != NULL; j++) {
        wsb_f(out, "belay: " RED " %s\n", standing[j]);
        n_trouble++;
    }
    uint64_t nf = 0, nn = 0, total = 0, in_calls = 0, outside = 0;
    struct wsb line = { 0 };
    named(&line, steps, n, true, false, true, &nf, &nn);
    if (nf > 0) wsb_f(out, "belay: " RED " %llu flagged: %s\n", (unsigned long long)nf, line.p ? line.p : "");
    line.n = 0;
    if (line.p) line.p[0] = '\0';
    named(&line, steps, n, false, true, true, &nf, &nn);
    if (nn > 0) wsb_f(out, "belay: %llu noted: %s\n", (unsigned long long)nn, line.p ? line.p : "");
    out->bad |= line.bad;
    free(line.p);
    /* totals (SM-3, SM-4): the sum of the steps' counts; with the span's turns known, of its own steps, and
     * the rest counted apart (SM-10) */
    size_t n_calls = 0;
    bool others = false;
    uint64_t not_own = 0;
    for (size_t s = 0; s < n; s++) {
        if (steps[s].changes > 0 && strcmp(steps[s].session, session) != 0) others = true;
        if (by_turn && !own_step(&steps[s], session, turns)) { not_own += steps[s].changes; continue; }
        total += steps[s].changes;
        if (steps[s].n_calls == 0) { outside += steps[s].changes; continue; }
        in_calls += steps[s].changes;
        if (steps[s].changes == 0) continue;
        for (size_t i = 0; i < steps[s].n_calls; i++) {         /* each call once; with turns, each own call */
            if (by_turn && !own_call(&steps[s], i, turns)) continue;
            bool seen = false;
            for (size_t p = 0; p <= s && !seen; p++) {
                if (steps[p].changes == 0 || (by_turn && !own_step(&steps[p], session, turns))) continue;
                for (size_t j = 0; j < (p == s ? i : steps[p].n_calls) && !seen; j++)
                    seen = strcmp(steps[p].calls[j], steps[s].calls[i]) == 0;
            }
            if (!seen) n_calls++;
        }
    }
    if (total == 0 && not_own > 0) {        /* SM-10 */
        wsb_f(out, "belay: %llu changed during %s, none by its %ss", (unsigned long long)not_own, w->span, w->call);
    } else if (total == 0) {
        if (n_trouble == 0) wsb_f(out, "belay: nothing changed %s", w->span);
        else return;                    /* "could not record" is said; "nothing changed" would not be known */
    } else {
        wsb_f(out, "belay: %llu changed %s", (unsigned long long)total, w->span);
        uint64_t put = 0, touch = 0;        /* SM-8, SM-9: the span's LN-12 and LN-15 items, among the total */
        for (size_t s = 0; s < n; s++) {
            if (by_turn && !own_step(&steps[s], session, turns)) continue;
            for (size_t i = 0; i < steps[s].n_flags; i++) {
                put += steps[s].flags[i].kind == WK_PUTBACK;
                touch += steps[s].flags[i].kind == WK_TOUCHED;
            }
            put += steps[s].cut_flag[WK_PUTBACK] + steps[s].cut_note[WK_PUTBACK];
            touch += steps[s].cut_flag[WK_TOUCHED];
        }
        if (put > 0) wsb_f(out, ", %llu put back", (unsigned long long)put);
        if (touch > 0) wsb_f(out, ", %llu touched", (unsigned long long)touch);
        if ((put > 0 || touch > 0) && (outside == 0 || in_calls == 0)) wsb_f(out, ",");
        if (outside == 0)
            wsb_f(out, " in %zu %s%s", n_calls, w->call, n_calls == 1 ? "" : "s");
        else if (in_calls == 0)
            wsb_f(out, " outside %ss", w->call);
        else
            wsb_f(out, ": %llu in %zu %s%s, %llu outside %ss", (unsigned long long)in_calls, n_calls, w->call,
                  n_calls == 1 ? "" : "s", (unsigned long long)outside, w->call);
        if (not_own > 0) wsb_f(out, ", and %llu not by its %ss", (unsigned long long)not_own, w->call);      /* SM-10 */
    }
    if (others) wsb_f(out, " (with another session's steps)");
    if (gone != NULL) wsb_f(out, " (the record before %s is gone)", gone);
    wsb_f(out, "%s\n", total == 0 && not_own == 0 ? "" : w->tail);
}
