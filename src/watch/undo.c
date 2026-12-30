/*
 *  belay undo (test/expect/undo.md). Three parts, in this order:
 *
 *    a step     what changed since the last one is recorded, and the undo's
 *               own call begins (UN-4, UN-5);
 *    the undo   under the scope's lock: which steps (the ledger), what each
 *               path was before them, after them and now (the manifests), what
 *               is done with it, and then the writes (undo_apply.c);
 *    a step     which records what they did as that call's.
 *
 *  It decides from manifests only, never from a diff or from words.
 */
#define _GNU_SOURCE
#include "watch/undo.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "belay/error.h"
#include "belay/hash.h"
#include "belay/interp.h"
#include "belay/manifest.h"
#include "belay/store.h"
#include "capture/gitobj.h"
#include "cli/cli.h"
#include "cli/cli_internal.h"
#include "cli/delta.h"
#include "cli/gitclass.h"
#include "cli/keepgit.h"
#include "diff/ancestry.h"
#include "interp/gitfmt.h"
#include "util/derived.h"
#include "watch/gitindex.h"
#include "watch/ledger.h"
#include "watch/run.h"
#include "watch/gitsrc.h"
#include "watch/undo_apply.h"

#define SHOWN_MAX 20                    /* UN-14, UN-15 */
#define OF_MAX 4000                     /* step ids an undo's line names */

static int nomem(void) {
    belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
    return -1;
}

/* v grown to hold one more. */
#define GROW(v, n, cap) \
    ((n) < (cap) ? 0 : ((cap) = (cap) ? (cap) * 2 : 64, grow((void **)&(v), (cap) * sizeof *(v))))
static int grow(void **p, size_t bytes) {
    void *q = realloc(*p, bytes);
    if (q == NULL) return nomem();
    *p = q;
    return 0;
}

/* ---- the ledger: steps, whose they are, and what was undone ---- */

struct ustep {
    long from, to, num;
    uint64_t changes;
    int64_t ns;
    char session[WATCH_ID_MAX + 1];
    char unit[WATCH_ID_MAX + 3];        /* "t:TURN", "c:CALL" or "" (nobody's, or more than one's) */
    char owner[WATCH_ID_MAX + 1];       /* that unit's session */
    struct ubeside { char unit[WATCH_ID_MAX + 3], owner[WATCH_ID_MAX + 1]; } *beside;      /* those of a shared step (UN-3), as they began */
    size_t n_beside;
    char cut[WATCH_ID_MAX + 3];         /* taken after a call of this unit was interrupted (UN-3) */
    char cut_owner[WATCH_ID_MAX + 1];
    char by[WATCH_ID_MAX + 1];          /* the undo that undid it, by its round's first call; "" none */
};

/* An undo or a redo as the record has it: one line before its first write and one when it is over, or only the second
 * (an earlier belay's). */
struct uop {
    char call[WATCH_ID_MAX + 1], owner[WATCH_ID_MAX + 1], name[80];
    char root[WATCH_ID_MAX + 1];        /* its round's first call */
    char unit[WATCH_ID_MAX + 3];        /* what is undone: "t:TURN", "c:CALL", "n:N" a step by its number; "" not known */
    bool redo, over;                    /* `over`: it went through */
    bool whole;                         /* an undo: the unit is done with it (UN-16a) */
    size_t *of, n_of;                   /* the steps it is of, in h->s */
    bool known;                         /* all of them are there */
};

/* A round (UN-16): an undo and every undo and redo of the same thing after it, up to a redo that went through. All its
 * steps are one call's, so a redo takes back what is left of all of them, whoever of them did it. */
struct uround {
    char root[WATCH_ID_MAX + 1], owner[WATCH_ID_MAX + 1], name[80], unit[WATCH_ID_MAX + 3];
    bool ended, whole;                  /* a redo went through; what is there now is the undone side */
    bool cut;                           /* its last one never came to an end: some of each */
    size_t last;                        /* of h->o */
};

struct ucall { char id[WATCH_ID_MAX + 1], session[WATCH_ID_MAX + 1], unit[WATCH_ID_MAX + 3]; };

struct uhist {
    struct ustep *s;
    size_t n, cap;
    struct uop *o;
    size_t no, capo;
    struct uround *r;
    size_t nr, capr;
    struct ucall open[W_OPEN_MAX], was[W_OPEN_MAX];     /* the calls open at the last line, and at the one before */
    size_t n_open, n_was;
    long max;                           /* the highest belay-undo number seen */
    bool bad;
};

static bool undo_call(const char *id) { return strncmp(id, UNDO_CALL, strlen(UNDO_CALL)) == 0; }

static void unit_of(const char *call, const char *prompt, char out[WATCH_ID_MAX + 3]) {
    if (!undo_call(call) && prompt[0] != '\0') snprintf(out, WATCH_ID_MAX + 3, "t:%.*s", WATCH_ID_MAX, prompt);
    else snprintf(out, WATCH_ID_MAX + 3, "c:%.*s", WATCH_ID_MAX, call);
}

static void hist_free(struct uhist *h) {
    for (size_t i = 0; i < h->n; i++) free(h->s[i].beside);
    free(h->s);
    for (size_t i = 0; i < h->no; i++) free(h->o[i].of);
    free(h->o);
    free(h->r);
}

static void seen_undo(struct uhist *h, const char *call) {
    const long n = undo_call(call) ? strtol(call + strlen(UNDO_CALL), NULL, 10) : 0;
    if (n > h->max) h->max = n;
}

static struct uop *op_of(const struct uhist *h, const char *call) {
    for (size_t k = h->no; k-- > 0;) if (strcmp(h->o[k].call, call) == 0) return &h->o[k];
    return NULL;
}

/* The session a call of a step is of: as the line before has it. */
static const char *owner_of(const struct uhist *h, const char *call, const char *session) {
    for (size_t k = 0; k < h->n_was; k++) if (strcmp(h->was[k].id, call) == 0) return h->was[k].session;
    return session;
}

static int hist_step(struct uhist *h, const struct jval *line) {
    struct wstep w;
    if (ledger_step(line, &w) == -1) return 0;
    if (GROW(h->s, h->n, h->cap) == -1) { wstep_free(&w); return -1; }
    struct ustep *s = &h->s[h->n++];
    memset(s, 0, sizeof *s);
    s->from = w.from;
    s->to = w.to;
    s->num = w.num;
    s->changes = w.changes;
    s->ns = w.ns;
    snprintf(s->session, sizeof s->session, "%s", w.session);
    int rc = 0;
    for (size_t i = 0; i < w.n_calls && rc == 0; i++) {
        char u[WATCH_ID_MAX + 3];
        const struct uop *op = undo_call(w.calls[i]) ? op_of(h, w.calls[i]) : NULL;
        unit_of(op != NULL ? op->root : w.calls[i], w.call_prompts != NULL ? w.call_prompts[i] : "", u);
        seen_undo(h, w.calls[i]);
        const char *owner = owner_of(h, w.calls[i], w.session);
        if (i == 0) {
            memcpy(s->unit, u, sizeof u);
            snprintf(s->owner, sizeof s->owner, "%s", owner);
        } else if (s->n_beside > 0 || strcmp(s->unit, u) != 0) {
            if (s->n_beside == 0) {
                if ((s->beside = calloc(w.n_calls, sizeof *s->beside)) == NULL) { rc = nomem(); break; }
                memcpy(s->beside[0].unit, s->unit, sizeof s->unit);
                memcpy(s->beside[0].owner, s->owner, sizeof s->owner);
                s->n_beside = 1;
            }
            struct ubeside *b = &s->beside[s->n_beside++];
            memcpy(b->unit, u, sizeof u);
            snprintf(b->owner, sizeof b->owner, "%s", owner);
        }
    }
    if (s->n_beside > 0) s->unit[0] = '\0';
    /* UN-3: no call was open, and one that was at the line before is gone without having finished */
    for (size_t k = 0; w.n_calls == 0 && k < h->n_was; k++) {
        memcpy(s->cut, h->was[k].unit, sizeof s->cut);
        memcpy(s->cut_owner, h->was[k].session, sizeof s->cut_owner);
    }
    wstep_free(&w);
    return rc;
}

/* The steps an undo is of, by the checkpoints they end at. */
static int of_steps(const struct uhist *h, const struct jval *of, struct uop *o) {
    if (o->n_of > 0 || of == NULL || of->t != J_ARR || of->n == 0) return 0;
    if ((o->of = calloc(of->n, sizeof *o->of)) == NULL) return nomem();
    for (size_t k = 0; k < of->n; k++)
        for (size_t i = h->n; i-- > 0;)
            /* a quiet step ends at the checkpoint of the change before it, and is never what was undone (quiet-step.md) */
            if (h->s[i].to == of->kids[k].i && h->s[i].from != h->s[i].to) { o->of[o->n_of++] = i; break; }
    o->known = o->n_of == of->n && of->n < OF_MAX;
    return 0;
}

static int hist_line(void *ctx, const struct jval *line, const char *type) {
    struct uhist *h = ctx;
    memcpy(h->was, h->open, sizeof h->was);
    h->n_was = h->n_open;
    const struct jval *open = jget(jget(line, "state"), "open");
    h->n_open = 0;
    for (size_t i = 0; open != NULL && open->t == J_ARR && i < open->n && h->n_open < W_OPEN_MAX; i++) {
        const struct jval *c = &open->kids[i];
        if (c->t != J_ARR || c->n < 5 || c->kids[0].t != J_STR || c->kids[1].t != J_STR || c->kids[4].t != J_STR) continue;
        struct ucall *o = &h->open[h->n_open++];
        snprintf(o->id, sizeof o->id, "%s", c->kids[0].s);
        snprintf(o->session, sizeof o->session, "%s", c->kids[1].s);
        unit_of(o->id, c->kids[4].s, o->unit);
        seen_undo(h, o->id);            /* also of one killed before it wrote: what changed since is in its step */
    }
    if (strcmp(type, "step") == 0) {
        if (hist_step(h, line) == -1) { h->bad = true; return 1; }
    } else if (strcmp(type, "undoing") == 0 || strcmp(type, "undo") == 0) {
        const bool over = type[4] == '\0';
        const char *const call = jstr(line, "call"), *const redo_of = jstr(line, "redo_of");
        const struct jval *of = jget(line, "of");
        seen_undo(h, call);
        if (!over && jint(line, "over", 0) != 0) {      /* nothing could be put back: as if it had not been asked for */
            struct uop *o = op_of(h, call);
            if (o != NULL) {
                free(o->of);
                memmove(o, o + 1, (size_t)(h->o + --h->no - o) * sizeof *o);
            }
            return 0;
        }
        struct uop *o = over ? op_of(h, call) : NULL;
        if (o == NULL) {
            if (GROW(h->o, h->no, h->capo) == -1) { h->bad = true; return 1; }
            o = &h->o[h->no++];
            memset(o, 0, sizeof *o);
            snprintf(o->call, sizeof o->call, "%s", call);
            snprintf(o->owner, sizeof o->owner, "%s", jstr(line, "owner"));
            snprintf(o->name, sizeof o->name, "%s", jstr(line, "name"));
            snprintf(o->unit, sizeof o->unit, "%s", jstr(line, "unit"));
            snprintf(o->root, sizeof o->root, "%s", !over ? jstr(line, "round") : redo_of[0] != '\0' ? redo_of : call);
            o->redo = over ? redo_of[0] != '\0' : jint(line, "redo", 0) != 0;
        }
        if (!o->redo && of_steps(h, of, o) == -1) { h->bad = true; return 1; }
        if (!over) return 0;
        o->over = true;
        o->whole = jstr(line, "unit")[0] != '\0' || (of != NULL && of->t == J_ARR && of->n > 0);
    } else {
        /* a line that is no step does not end what was open: a call that goes with it was closed there, and the
         * step after it is nobody's */
        if (strcmp(type, "attempt") == 0) {
            memcpy(h->open, h->was, sizeof h->open);
            h->n_open = h->n_was;
        }
    }
    return 0;
}

static struct uround *round_of(const struct uhist *h, const char *root) {
    for (size_t k = h->nr; k-- > 0;) if (!h->r[k].ended && strcmp(h->r[k].root, root) == 0) return &h->r[k];
    return NULL;
}

/* The rounds, from the undos and redos in their order; and of each step whether it is undone now. */
static int hist_rounds(struct uhist *h) {
    for (size_t i = 0; i < h->no; i++) {
        const struct uop *o = &h->o[i];
        struct uround *r = round_of(h, o->root);
        if (r == NULL) {
            if (GROW(h->r, h->nr, h->capr) == -1) return -1;
            r = &h->r[h->nr++];
            memset(r, 0, sizeof *r);
            memcpy(r->root, o->root, sizeof r->root);
        }
        if (!o->redo || r->name[0] == '\0') {
            memcpy(r->owner, o->owner, sizeof r->owner);
            memcpy(r->name, o->name, sizeof r->name);
            if (o->unit[0] != '\0') memcpy(r->unit, o->unit, sizeof r->unit);
        }
        r->last = i;
        r->cut = !o->over;
        r->whole = o->over && !o->redo && o->whole;
        r->ended = o->over && o->redo;
    }
    for (size_t i = 0; i < h->nr; i++) {
        const struct uop *o = &h->o[h->r[i].last];
        for (size_t k = 0; h->r[i].whole && k < o->n_of; k++) memcpy(h->s[o->of[k]].by, o->root, sizeof o->root);
    }
    return 0;
}

static int hist_read(const struct ledger *l, struct uhist *h) {
    char (*days)[11] = NULL;
    size_t n = 0;
    memset(h, 0, sizeof *h);
    if (ledger_days(l, &days, &n) == -1) return -1;
    int rc = 0;
    for (size_t d = 0; d < n && rc == 0; d++) rc = ledger_read(l, days[d], 0, hist_line, h);
    free(days);
    if (h->bad) return -1;
    return rc == 0 ? hist_rounds(h) : -1;
}

/* What is to be undone: the steps, chosen; the ones beside them; its name. */
struct uunit {
    bool *mine, *beside, *cut;          /* per step */
    size_t n_mine;
    int64_t begun, ended;               /* the time of the step before its first, and of its last */
    char owner[WATCH_ID_MAX + 1];
    char name[80];                      /* "the turn of 14:02", "step 3" */
    char unit[WATCH_ID_MAX + 3];        /* "" for a step by its number, and for an undo */
    char what[WATCH_ID_MAX + 3];        /* as uop's unit */
    char round[WATCH_ID_MAX + 1];       /* the one it goes on with, by its first call; "" it begins one */
};

static void unit_free(struct uunit *u) {
    free(u->mine);
    free(u->beside);
    free(u->cut);
}

static void hhmm(int64_t ns, char out[6]) {
    const time_t t = (time_t)(ns / 1000000000LL);
    struct tm tm;
    localtime_r(&t, &tm);
    strftime(out, 6, "%H:%M", &tm);
}

/* UN-16a: an undo is done with it, in whole or in part. */
static bool unit_done(const struct uhist *h, const char *unit) {
    for (size_t i = 0; i < h->nr; i++)
        if (!h->r[i].ended && h->r[i].whole && strcmp(h->r[i].unit, unit) == 0) return true;
    return false;
}

/* UN-4: whether a round changed anything, so that there is something to redo; what a cut one did may not be known. */
static bool to_redo(const struct uhist *h, const struct uround *r) {
    for (size_t i = 0; i < h->n; i++)
        if (h->s[i].changes > 0 && h->s[i].unit[0] != '\0' && strcmp(h->s[i].unit + 2, r->root) == 0) return true;
    return r->cut;
}

/* UN-16: the round an undo of `what` goes on with: one that was cut short. */
static void goes_on(const struct uhist *h, struct uunit *u, const char *what) {
    memcpy(u->what, what, sizeof u->what);
    for (size_t i = h->nr; i-- > 0;)
        if (!h->r[i].ended && h->r[i].cut && strcmp(h->r[i].unit, what) == 0 && strcmp(h->r[i].owner, u->owner) == 0) {
            memcpy(u->round, h->r[i].root, sizeof u->round);
            return;
        }
}

/* `rest`: of what is left of a unit that is done, which only `all` takes. */
static bool meant(const struct undo_req *q, const struct uhist *h, const char *unit, const char *owner, bool rest) {
    return unit[0] != '\0' && !undo_call(unit + 2) && (q->session == NULL || strcmp(owner, q->session) == 0) &&
           (!rest || q->all || !unit_done(h, unit));
}

/* UN-2, UN-3, UN-4. `seen`: the newest checkpoint before the undo's own steps. 1 and *u; 0 nothing to undo, said in `why`; -1. */
static int choose(const struct undo_req *q, const struct uhist *h, long seen, struct uunit *u, char why[200]) {
    memset(u, 0, sizeof *u);
    u->mine = calloc(h->n + 1, sizeof *u->mine);
    u->beside = calloc(h->n + 1, sizeof *u->beside);
    u->cut = calloc(h->n + 1, sizeof *u->cut);
    if (u->mine == NULL || u->beside == NULL || u->cut == NULL) return nomem();
    char unit[WATCH_ID_MAX + 3] = "";
    if (q->redo) {
        const struct uround *last = NULL;
        for (size_t i = 0; i < h->nr; i++) {
            const struct uround *r = &h->r[i];
            if (!r->ended && (q->session == NULL || strcmp(r->owner, q->session) == 0) && (last == NULL || r->last > last->last) &&
                to_redo(h, r))
                last = r;
        }
        if (last == NULL) { snprintf(why, 200, "nothing to redo"); return 0; }
        snprintf(unit, sizeof unit, "c:%.*s", WATCH_ID_MAX, last->root);
        memcpy(u->owner, last->owner, sizeof u->owner);
        memcpy(u->name, last->name, sizeof u->name);
        memcpy(u->what, last->unit, sizeof u->what);
        memcpy(u->round, last->root, sizeof u->round);
    } else if (q->step > 0) {
        /* a number is one session's (LN-13): with none named it is taken only when one session has it. Not a step the
         * undo itself has just taken, whose number nobody has seen. */
        const struct ustep *found = NULL;
        for (size_t i = h->n; i-- > 0;) {
            const struct ustep *s = &h->s[i];
            if (s->num != q->step || s->to > seen || (q->session == NULL ? strcmp(s->session, UNDO_SESSION) == 0
                                                                         : strcmp(s->session, q->session) != 0)) continue;
            if (found != NULL && strcmp(found->session, s->session) != 0) {
                snprintf(why, 200, "nothing undone: more than one session has a step %ld; name it with --session, as the receipt has it", q->step);
                return 0;
            }
            if (found != NULL) continue;
            found = s;
            u->mine[i] = true;
            u->n_mine = 1;
            memcpy(u->owner, s->session, sizeof u->owner);
        }
        if (found != NULL && found->by[0] != '\0') { snprintf(why, 200, "step %ld is undone already", q->step); return 0; }
        snprintf(u->name, sizeof u->name, "step %ld", q->step);
        if (u->n_mine == 0) { snprintf(why, 200, "there is no step %ld%s", q->step, q->session != NULL ? " in this session" : ""); return 0; }
        char what[WATCH_ID_MAX + 3];
        snprintf(what, sizeof what, "n:%ld", q->step);
        goes_on(h, u, what);
        return 1;
    } else {
        /* the newest that changed something, for sure or perhaps: never an older one in its place without a word */
        const char *found = NULL, *owner = NULL;
        for (size_t i = h->n; i-- > 0 && found == NULL;) {
            const struct ustep *t = &h->s[i];
            if (t->changes == 0 || t->by[0] != '\0') continue;
            if (meant(q, h, t->unit, t->owner, false)) { found = t->unit; owner = t->owner; }
            for (size_t k = t->n_beside; k-- > 0 && found == NULL;)
                if (meant(q, h, t->beside[k].unit, t->beside[k].owner, true)) { found = t->beside[k].unit; owner = t->beside[k].owner; }
            if (found == NULL && meant(q, h, t->cut, t->cut_owner, true)) { found = t->cut; owner = t->cut_owner; }
        }
        if (found == NULL) {
            snprintf(why, 200, "nothing to undo%s", q->session != NULL ? " in this session" : "");
            return 0;
        }
        memcpy(unit, found, sizeof unit);
        memcpy(u->unit, found, sizeof u->unit);
        memcpy(u->owner, owner, sizeof u->owner);
        goes_on(h, u, unit);
    }
    int64_t first = 0;
    for (size_t i = 0; i < h->n; i++) {
        const struct ustep *s = &h->s[i];
        if (s->by[0] != '\0') continue;
        if (strcmp(s->unit, unit) == 0) u->mine[i] = true;
        for (size_t k = 0; k < s->n_beside; k++) u->beside[i] |= strcmp(s->beside[k].unit, unit) == 0;
        if (s->cut[0] != '\0' && strcmp(s->cut, unit) == 0) {
            if (q->all) u->mine[i] = true;
            else u->cut[i] = true;
        }
        if (q->all && u->beside[i]) { u->beside[i] = false; u->mine[i] = true; }
        if (u->mine[i]) {
            u->n_mine++;
        }
        if (first == 0 && (u->mine[i] || u->beside[i] || u->cut[i])) first = s->ns;
    }
    if (u->name[0] == '\0') {
        char at[6];
        hhmm(first, at);
        snprintf(u->name, sizeof u->name, "%s of %s", unit[0] == 't' ? "the turn" : "the call", at);
    }
    return 1;
}

/* When the unit's own calls ran. */
static void unit_span(const struct uhist *h, struct uunit *u) {
    for (size_t i = 0; i < h->n; i++) {
        if (!u->mine[i]) continue;
        if (u->begun == 0) u->begun = i > 0 ? h->s[i - 1].ns : h->s[i].ns;
        u->ended = h->s[i].ns;
    }
}

/* ---- the manifests: what each path was, was left as, and is ---- */

enum ucls { C_FILE, C_DERIVED, C_QUIET, C_GIT, C_GIT_STOP, C_GIT_SELF };
enum udid { D_NOTHING, D_CHANGED, D_RESTORED, D_MOVED, D_REMOVED, D_LEFT, D_QUIET };

struct upath {
    char *p;
    size_t n;
    struct urec to, left, now;          /* before the unit, as it left it, now */
    bool broken;                        /* changed by someone else in between (UN-6) */
    bool hid;                           /* a later record of the unit does not know it: `left` is the last that did (UN-6a) */
    const char *foreign;                /* UN-3: why it is left whatever it is */
    enum ucls cls;
    size_t group;                       /* C_DERIVED, C_GIT*: the length of the directory's path */
    enum udid did;
    bool later;                         /* made only once something else in its way is gone */
    bool nocopy;                        /* D_LEFT for want of a copy (UN-8) */
    bool unread;                        /* D_LEFT because a record does not know it (UN-6a) */
    bool failed;                        /* D_LEFT by the system, so it may go another time (UN-16a) */
    bool opened;                        /* a directory given its owner's rwx for the undo; `was`, its bits */
    uint32_t was;
    char *staged;                       /* what it is to be, written already under this name */
    size_t from;                        /* its content is at that path now, by index + 1: moved back (UN-8a) */
    bool moved;                         /* it is such a path */
    char why[160];
};

struct uset {
    struct upath *v;
    size_t n, cap;
    struct uleft { char *p; struct urec now; } *over;       /* what an undo that was killed left behind (UN-16) */
    size_t n_over, cap_over;
    char **tagged;                      /* the `target` directories with a CACHEDIR.TAG (UN-12) */
    size_t n_tagged, cap_tagged;
    bool shut;
};

static void rec_free(struct urec *r) { free(r->link); r->link = NULL; }

static int rec_of(const struct belay_entry *e, struct urec *r) {
    memset(r, 0, sizeof *r);
    if (e == NULL) return 0;
    r->kind = U_OTHER;
    if (e->type == BELAY_T_REG) r->kind = U_REG;
    else if (e->type == BELAY_T_DIR) r->kind = U_DIR;
    else if (e->type == BELAY_T_LNK) r->kind = U_LNK;
    r->mount = e->is_mount;
    r->type = (int)e->type;
    r->mode = e->mode & 07777;
    r->uid = e->uid;
    r->gid = e->gid;
    r->size = e->size;
    r->dev = e->dev;
    r->ino = e->ino;
    r->nlink = e->nlink;
    r->mtime_ns = e->mtime_ns;
    r->ctime_ns = e->ctime_ns;
    if (r->kind == U_REG && e->has_hash && !e->unverified && !e->unstable && !e->writer_open && !e->sealed) {
        r->whole = true;
        memcpy(r->sha, e->sha256_hex, sizeof r->sha);
    } else if (r->kind == U_LNK && e->has_link_target && !e->unreadable && e->link_target_len > 0) {
        r->whole = true;
        if ((r->link = malloc(e->link_target_len + 1)) == NULL) return nomem();
        memcpy(r->link, e->link_target, e->link_target_len);
        r->link[e->link_target_len] = '\0';
    }
    return 0;
}

/* UN-7. A file not read whole (over the hash limit, a writer) is the same
 * when nothing about it moved. */
static bool rec_same(const struct urec *a, const struct urec *b) {
    if (a->kind != b->kind || a->unread != b->unread) return false;
    switch (a->kind) {
    case U_ABSENT: return true;
    case U_DIR:    return a->mode == b->mode;
    case U_LNK:    if (a->whole && b->whole) return strcmp(a->link, b->link) == 0; break;
    case U_REG:
        if (a->mode != b->mode) return false;
        if (a->whole && b->whole) return a->size == b->size && strcmp(a->sha, b->sha) == 0;
        break;
    case U_OTHER:  return a->type == b->type && a->mode == b->mode && (a->type == BELAY_T_FIFO || a->type == BELAY_T_SOCK || a->ino == b->ino);
    }
    return a->mode == b->mode && a->dev == b->dev && a->ino == b->ino && a->size == b->size && a->mtime_ns == b->mtime_ns &&
           a->ctime_ns == b->ctime_ns;
}

static int pcmp(const char *a, size_t al, const char *b, size_t bl) {
    const int c = memcmp(a, b, al < bl ? al : bl);
    return c ? c : (al > bl) - (al < bl);
}

static int note_tag(struct uset *s, const struct belay_entry *e) {
    static const char TAG[] = "target/CACHEDIR.TAG";
    const size_t t = sizeof TAG - 1;
    if (e->path_len < t || memcmp(e->path + e->path_len - t, TAG, t) != 0 ||
        (e->path_len > t && e->path[e->path_len - t - 1] != '/')) return 0;
    const size_t n = e->path_len - (t - 6);
    for (size_t i = 0; i < s->n_tagged; i++)
        if (strlen(s->tagged[i]) == n && memcmp(s->tagged[i], e->path, n) == 0) return 0;
    if (GROW(s->tagged, s->n_tagged, s->cap_tagged) == -1 || (s->tagged[s->n_tagged] = strndup(e->path, n)) == NULL) return nomem();
    s->n_tagged++;
    return 0;
}

struct mside { struct manifest_file mf; struct belay_manifest_reader *r; struct belay_entry e; int got; struct ancestry above; };

static int side_open(const struct state *st, long id, struct mside *m) {
    memset(m, 0, sizeof *m);
    if (state_checkpoint_exists(st, id) != 1) {
        belay_err_set(BELAY_ERR_IO, 0, "checkpoint %ld is no longer kept", id);
        return -1;
    }
    if (state_check_manifest(st, id) == -1 || manifest_acquire(st, id, &m->mf) == -1) return -1;
    if (belay_manifest_open(m->mf.path, &m->r) == -1 || ancestry_find_root(m->r, &m->e) == -1) return -1;
    ancestry_init(&m->above, ancestry_kind(&m->e));
    m->got = belay_manifest_next(m->r, &m->e);
    return m->got == -1 ? -1 : 0;
}

static void side_close(struct mside *m) {
    if (m == NULL) return;
    belay_manifest_close(m->r);
    manifest_release(&m->mf);
    free(m);
}

static int side_next(struct mside *m) {
    ancestry_feed(&m->above, &m->e);
    return m->got = belay_manifest_next(m->r, &m->e);
}

/* UN-6a: a path the side does not have, all before it read: not there, or not known. */
static struct urec side_lacks(struct mside *m, const char *path, size_t n, enum belay_entry_type type) {
    return (struct urec){ .kind = U_ABSENT, .unread = ancestry_absent(&m->above, belay_manifest_header(m->r), path, n, type) != ANC_NONE };
}

static bool leaves_out(const struct belay_manifest_header *h, const struct belay_excluded *x) {
    for (size_t i = 0; i < h->n_excluded; i++)
        if (h->excluded[i].path_len == x->path_len && memcmp(h->excluded[i].path, x->path, x->path_len) == 0) return true;
    return false;
}

static bool leaves_more_out(const struct belay_manifest_header *had, const struct belay_manifest_header *has) {
    for (size_t i = 0; i < has->n_excluded; i++) if (!leaves_out(had, &has->excluded[i])) return true;
    return false;
}

/* The paths that differ between two checkpoints, in order, into `out`: `to`
 * as the first has it, `left` as the second. `out->shut`: the second did not
 * read something the first did. */
static int differ(const struct state *st, long a, long b, struct uset *set, struct uset *out) {
    struct mside *x = calloc(1, sizeof *x), *y = calloc(1, sizeof *y);
    int rc = -1;
    if (x == NULL || y == NULL) { nomem(); goto done; }
    if (side_open(st, a, x) == -1 || side_open(st, b, y) == -1) goto done;
    const struct belay_manifest_header *had = belay_manifest_header(x->r), *has = belay_manifest_header(y->r);
    out->shut |= leaves_more_out(had, has);
    while (x->got == 1 || y->got == 1) {
        const int c = x->got != 1 ? 1 : y->got != 1 ? -1 : pcmp(x->e.path, x->e.path_len, y->e.path, y->e.path_len);
        const struct belay_entry *ea = c <= 0 ? &x->e : NULL, *eb = c >= 0 ? &y->e : NULL, *e = ea != NULL ? ea : eb;
        if (note_tag(set, e) == -1) goto done;
        out->shut |= eb != NULL && ancestry_kind(eb) == ANC_SEALED && (ea == NULL || ancestry_kind(ea) != ANC_SEALED);
        /* most entries are the same: told apart without a copy of either */
        const bool same = ea != NULL && eb != NULL && ea->type == eb->type && ea->mode == eb->mode && ea->type != BELAY_T_LNK &&
                          (ea->type == BELAY_T_DIR || (ea->ino == eb->ino && ea->size == eb->size &&
                                                       ea->mtime_ns == eb->mtime_ns && ea->ctime_ns == eb->ctime_ns));
        if (!same) {
            struct urec ra, rb;
            if (rec_of(ea, &ra) == -1 || rec_of(eb, &rb) == -1) goto done;
            if (ea == NULL) ra = side_lacks(x, e->path, e->path_len, e->type);
            if (eb == NULL) rb = side_lacks(y, e->path, e->path_len, e->type);
            if (rec_same(&ra, &rb)) {
                rec_free(&ra);
                rec_free(&rb);
            } else {
                if (GROW(out->v, out->n, out->cap) == -1) goto done;
                struct upath *p = &out->v[out->n];
                memset(p, 0, sizeof *p);
                if ((p->p = strndup(e->path, e->path_len)) == NULL) { nomem(); goto done; }
                p->n = e->path_len;
                p->to = ra;
                p->left = rb;
                out->n++;
            }
        }
        if ((c <= 0 && side_next(x) == -1) || (c >= 0 && side_next(y) == -1)) goto done;
    }
    rc = 0;
done:
    side_close(x);
    side_close(y);
    return rc;
}

static void set_free(struct uset *s) {
    for (size_t i = 0; i < s->n; i++) {
        free(s->v[i].p);
        rec_free(&s->v[i].to);
        rec_free(&s->v[i].left);
        rec_free(&s->v[i].now);
        free(s->v[i].staged);
    }
    free(s->v);
    for (size_t i = 0; i < s->n_over; i++) {
        free(s->over[i].p);
        rec_free(&s->over[i].now);
    }
    free(s->over);
    for (size_t i = 0; i < s->n_tagged; i++) free(s->tagged[i]);
    free(s->tagged);
}

/* UN-6a: something a record does not know of it. */
static bool unsure(const struct upath *p) { return p->to.unread || p->left.unread || p->now.unread; }

static const struct upath *path_at(const struct uset *s, const char *path, size_t n) {
    size_t lo = 0, hi = s->n;
    while (lo < hi) {
        const size_t mid = lo + (hi - lo) / 2;
        const int c = pcmp(s->v[mid].p, s->v[mid].n, path, n);
        if (c == 0) return &s->v[mid];
        if (c < 0) lo = mid + 1;
        else hi = mid;
    }
    return NULL;
}

/* `more`, the paths of a later stretch of the unit (or, with `foreign`, of
 * steps that are not only its own), taken into `s` (UN-6, UN-3). One that was
 * only shut or left out meanwhile is not known to have changed. */
static int join(struct uset *s, struct uset *more, const char *foreign) {
    struct uset r = { 0 };
    size_t i = 0, j = 0;
    r.cap = s->n + more->n + 1;
    if ((r.v = calloc(r.cap, sizeof *r.v)) == NULL) return nomem();
    while (i < s->n || j < more->n) {
        const int c = i == s->n ? 1 : j == more->n ? -1 : pcmp(s->v[i].p, s->v[i].n, more->v[j].p, more->v[j].n);
        if (c < 0) {
            r.v[r.n++] = s->v[i++];
        } else if (c > 0) {
            r.v[r.n] = more->v[j++];
            r.v[r.n].foreign = unsure(&r.v[r.n]) ? NULL : foreign;
            r.n++;
        } else {
            struct upath *a = &s->v[i++], *b = &more->v[j++];
            if (foreign != NULL) {
                if (!unsure(b)) a->foreign = foreign;
            } else {
                if (!(a->hid && b->to.unread) && !rec_same(&a->left, &b->to)) a->broken = true;
                a->hid = b->left.unread && !a->left.unread;
                if (!a->hid) {
                    rec_free(&a->left);
                    a->left = b->left;
                    b->left.link = NULL;
                }
            }
            free(b->p);
            rec_free(&b->to);
            rec_free(&b->left);
            r.v[r.n++] = *a;
        }
    }
    free(s->v);
    free(more->v);
    s->v = r.v;
    s->n = r.n;
    s->cap = r.cap;
    more->v = NULL;
    more->n = more->cap = 0;
    return 0;
}

/* A name an undo writes under before it puts a file in place: "PROCESS-N", or NULL. */
static const char *temp_name(const char *path, size_t n) {
    const char *base = path + n;
    while (base > path && base[-1] != '/') base--;
    const size_t t = sizeof UNDO_TEMP - 1, len = (size_t)(path + n - base);
    if (len <= t || memcmp(base, UNDO_TEMP, t) != 0) return NULL;
    for (size_t i = t; i < len; i++) if (base[i] != '-' && (base[i] < '0' || base[i] > '9')) return NULL;
    return base + t;
}

static bool git_lock(const char *path, size_t n) {
    static const char LOCK[] = ".git/index.lock";
    const size_t k = sizeof LOCK - 1;
    return n >= k && memcmp(path + n - k, LOCK, k) == 0 && (n == k || path[n - k - 1] == '/');
}

static int left_over(struct uset *s, const struct belay_entry *e) {
    if ((e->type != BELAY_T_REG && e->type != BELAY_T_LNK) ||
        (temp_name(e->path, e->path_len) == NULL && !git_lock(e->path, e->path_len))) return 0;
    if (GROW(s->over, s->n_over, s->cap_over) == -1) return -1;
    struct uleft *o = &s->over[s->n_over];
    if (rec_of(e, &o->now) == -1) return -1;
    if ((o->p = strndup(e->path, e->path_len)) == NULL) { rec_free(&o->now); return nomem(); }
    s->n_over++;
    return 0;
}

/* Every path the unit changed, with what it was, was left as, and is. */
/* UN-6a: what was left out, or read again, between two calls of the unit: one of its first record and its last knows it,
 * and none of its steps has it. */
static int unseen(const struct state *st, const struct uhist *h, const struct uunit *u, struct uset *s) {
    size_t a = 0, b = h->n;
    while (a < h->n && !(u->mine[a] && h->s[a].from != 0)) a++;
    while (b > a && !(u->mine[b - 1] && h->s[b - 1].from != 0)) b--;
    if (b < a + 2) return 0;
    struct mside *x = calloc(1, sizeof *x), *y = calloc(1, sizeof *y);
    int rc = x == NULL || y == NULL ? nomem() : side_open(st, h->s[a].from, x) == -1 || side_open(st, h->s[b - 1].to, y) == -1 ? -1 : 0;
    const struct belay_manifest_header *had = rc == 0 ? belay_manifest_header(x->r) : NULL, *has = rc == 0 ? belay_manifest_header(y->r) : NULL;
    const bool other = rc == 0 && (leaves_more_out(had, has) || leaves_more_out(has, had));
    side_close(x);
    side_close(y);
    if (!other) return rc;
    struct uset all = { 0 }, more = { 0 };
    rc = differ(st, h->s[a].from, h->s[b - 1].to, s, &all);
    for (size_t i = 0; rc == 0 && i < all.n; i++) {
        struct upath *p = &all.v[i];
        if (!(p->to.unread || p->left.unread) || path_at(s, p->p, p->n) != NULL) continue;
        if (GROW(more.v, more.n, more.cap) == -1) { rc = -1; break; }
        more.v[more.n++] = *p;
        memset(p, 0, sizeof *p);
    }
    if (rc == 0) rc = join(s, &more, NULL);
    set_free(&all);
    set_free(&more);
    return rc;
}

/* The paths the steps of `pick` changed, taken into `s`. */
static int changed_by(const struct state *st, const struct uhist *h, const bool *pick, const char *foreign, struct uset *s) {
    for (size_t i = 0; i < h->n;) {
        if (!pick[i] || h->s[i].from == 0 || h->s[i].changes == 0) { i++; continue; }
        /* one stretch: steps that follow each other, with nothing changed in those between that are not its own */
        size_t last = i;
        for (size_t k = i + 1; k < h->n && h->s[k].from == h->s[k - 1].to && (pick[k] || h->s[k].changes == 0); k++)
            if (pick[k] && h->s[k].changes > 0) last = k;
        struct uset more = { 0 };
        int rc = differ(st, h->s[i].from, h->s[last].to, s, &more);
        if (rc == 0 && more.shut && last > i) {         /* what one of the steps made in there, only its own records know */
            set_free(&more);
            memset(&more, 0, sizeof more);
            last = i;
            rc = differ(st, h->s[i].from, h->s[last].to, s, &more);
        }
        if (rc == 0) rc = join(s, &more, foreign);
        set_free(&more);
        if (rc == -1) return -1;
        i = last + 1;
    }
    return 0;
}

static int gather(const struct state *st, const struct uhist *h, const struct uunit *u, long cursor, struct uset *s) {
    if (changed_by(st, h, u->mine, NULL, s) == -1 || changed_by(st, h, u->beside, "changed while another call ran", s) == -1 ||
        changed_by(st, h, u->cut, "changed after a call was interrupted", s) == -1) return -1;
    if (unseen(st, h, u, s) == -1) return -1;
    struct mside *m = calloc(1, sizeof *m);
    if (m == NULL) return nomem();
    int rc = side_open(st, cursor, m);
    for (size_t i = 0; rc == 0;) {
        for (int c; rc == 0 && i < s->n && (c = m->got == 1 ? pcmp(s->v[i].p, s->v[i].n, m->e.path, m->e.path_len) : -1) <= 0; i++) {
            struct upath *p = &s->v[i];
            const enum ukind k = p->to.kind != U_ABSENT ? p->to.kind : p->left.kind;
            if (c == 0) rc = rec_of(&m->e, &p->now);
            else p->now = side_lacks(m, p->p, p->n, k == U_DIR ? BELAY_T_DIR : k == U_LNK ? BELAY_T_LNK : BELAY_T_REG);
            if (rc == 0 && p->hid && !rec_same(&p->left, &p->now)) {     /* not as a call of the unit left it */
                rec_free(&p->left);
                p->left = (struct urec){ .kind = U_ABSENT, .unread = true };
            }
        }
        if (rc == -1 || m->got != 1) break;
        if (note_tag(s, &m->e) == -1 || left_over(s, &m->e) == -1 || side_next(m) == -1) rc = -1;
    }
    side_close(m);
    return rc;
}

/* ---- what a path is ---- */

static bool below(const char *r, const char *dir) {
    const size_t n = strlen(dir);
    return strncmp(r, dir, n) == 0 && (r[n] == '\0' || r[n] == '/');
}

/* UN-13, UN-13a: a path under a .git directory, by what follows it. */
static enum ucls git_class(const struct upath *p, const char *r) {
    static const char *const QUIET[] = { "refs/remotes", "logs/refs/remotes", "lfs", "rr-cache", "branches", "fsmonitor--daemon" };
    static const char *const QUIET_FILES[] = { "index.lock", "FETCH_HEAD", "ORIG_HEAD", "COMMIT_EDITMSG", "TAG_EDITMSG", "description", "gc.log",
                                               "gc.pid", "maintenance.lock", "fsmonitor--daemon.ipc" };
    static const char *const STATE[] = { "refs", "logs", "rebase-merge", "rebase-apply", "sequencer" };
    static const char *const STATE_FILES[] = { "HEAD", "index", "packed-refs", "shallow", "AUTO_MERGE", "CHERRY_PICK_HEAD", "REVERT_HEAD",
                                               "REBASE_HEAD", "SQUASH_MSG" };
    if (below(r, "hooks") || below(r, "info") || strcmp(r, "config") == 0) return C_FILE;
    if (below(r, "objects")) {
        /* objects are only ever added: one that went, loose or in a pack, may be one the old state names */
        const char *f = strrchr(r, '/');
        const size_t n = strlen(r);
        const bool loose = f != NULL && f - r == 10 && n == 10 + 1 + (n > 60 ? 62 : 38);
        const bool pack = below(r, "objects/pack") && n > 5 && strcmp(r + n - 5, ".pack") == 0;
        return (loose || pack) && p->to.kind == U_REG && !rec_same(&p->to, &p->left) ? C_GIT_STOP : C_QUIET;
    }
    for (size_t i = 0; i < sizeof QUIET / sizeof QUIET[0]; i++) if (below(r, QUIET[i])) return C_QUIET;
    for (size_t i = 0; i < sizeof QUIET_FILES / sizeof QUIET_FILES[0]; i++) if (strcmp(r, QUIET_FILES[i]) == 0) return C_QUIET;
    for (size_t i = 0; i < sizeof STATE / sizeof STATE[0]; i++) if (below(r, STATE[i])) return C_GIT;
    for (size_t i = 0; i < sizeof STATE_FILES / sizeof STATE_FILES[0]; i++) if (strcmp(r, STATE_FILES[i]) == 0) return C_GIT;
    if (strncmp(r, "MERGE_", 6) == 0 || strncmp(r, "BISECT_", 7) == 0) return C_GIT;
    return C_GIT_STOP;
}

static void classify(const struct uset *s, struct upath *p) {
    const bool dir = p->to.kind == U_DIR || p->left.kind == U_DIR || p->now.kind == U_DIR;
    p->cls = temp_name(p->p, p->n) != NULL ? C_QUIET : C_FILE;      /* belay's own */
    for (size_t at = 0; at <= p->n && p->cls == C_FILE;) {
        const char *slash = memchr(p->p + at, '/', p->n - at);
        const size_t end = slash != NULL ? (size_t)(slash - p->p) : p->n;
        const bool is_dir = slash != NULL || dir;
        if (is_dir && end - at == 4 && memcmp(p->p + at, ".git", 4) == 0) {
            p->group = end;
            if (slash != NULL) p->cls = git_class(p, slash + 1);
            else if (p->to.kind != U_DIR || p->left.kind != U_DIR) p->cls = C_GIT_SELF;
            return;
        }
        bool derived = is_dir && derived_name(p->p + at, end - at);
        for (size_t i = 0; is_dir && !derived && i < s->n_tagged; i++)
            derived = strlen(s->tagged[i]) == end && memcmp(s->tagged[i], p->p, end) == 0;
        if (derived) {
            p->cls = C_DERIVED;
            p->group = end;
            return;
        }
        if (slash == NULL) return;
        at = end + 1;
    }
}

/* ---- what is done with it ---- */

/* UN-K6b: what git calls the content, when a repository above `p` has it now: that one's directory into `dir`. */
static const struct gitrec *in_git(const struct state *st, struct gitsrc *g, const struct upath *p, const char *hex, char dir[PATH_MAX * 2]) {
    const struct gitrec *r = gitsrc_find(g, hex);
    return r != NULL && gitsrc_above(st, g, p->p, r->oid, dir) ? r : NULL;
}

/* belay's own copy, whole and right: read once for a record. */
static bool own_copy(const struct state *st, struct urec *r) {
    if (!r->whole) return false;
    if (r->copy == 0) {
        const int fd = ucopy_open(st, r->sha, r->size);
        r->copy = fd >= 0 ? UCOPY_GOOD : fd;
        if (fd >= 0) close(fd);
    }
    return r->copy == UCOPY_GOOD;
}

static bool has_copy(const struct state *st, struct gitsrc *g, const struct upath *p, struct urec *r) {
    char dir[PATH_MAX * 2];
    return own_copy(st, r) || (r->whole && in_git(st, g, p, r->sha, dir) != NULL);
}

#define GIT_LOST "no copy: git no longer has it"

static void no_copy(const struct state *st, const struct gitsrc *g, struct upath *p, const struct urec *r) {
    const struct gitrec *known = r->whole ? gitsrc_find(g, r->sha) : NULL;
    p->did = D_LEFT;
    p->nocopy = true;
    snprintf(p->why, sizeof p->why, "%s", belay_hash_only_path(st->scope.path, p->p, p->n) ? "no copy: credentials are never copied"
                                          : r->copy == UCOPY_DAMAGED                        ? COPY_DAMAGED
                                          : r->size > BELAY_KEEP_MAX_BYTES_DEFAULT          ? "no copy: over 10 MiB"
                                          : known != NULL && known->had                     ? GIT_LOST
                                                                                            : "no copy was kept");
}

/* What a git index of `size` bytes says, in one word; the fd, or -1 or -2 for none, is closed. */
static bool index_says(int fd, uint64_t size, char hex[65]) {
    if (fd < 0) return false;
    uint8_t *buf = size < SIZE_MAX ? malloc(size + 1) : NULL;
    size_t got = 0;
    ssize_t n = 0;
    while (buf != NULL && got < size && (n = read(fd, buf + got, size - got)) > 0) got += (size_t)n;
    close(fd);
    const bool ok = buf != NULL && got == size && gitindex_digest(buf, got, hex) == 0;
    free(buf);
    return ok;
}

/* Whether two versions of a git index say the same. */
static bool index_same(const struct state *st, const struct urec *a, const struct urec *b) {
    char x[65], y[65];
    return a->kind == U_REG && b->kind == U_REG && a->whole && b->whole && a->mode == b->mode &&
           index_says(ucopy_open(st, a->sha, a->size), a->size, x) && index_says(ucopy_open(st, b->sha, b->size), b->size, y) &&
           strcmp(x, y) == 0;
}

static bool is_index(const struct upath *p) { return p->cls == C_GIT && strcmp(p->p + p->group, "/index") == 0; }

/* UN-4: of what changed while the round's undos were open, or after one was cut short, only what one of them was to write:
 * a path of its steps, as it was before them. Another path is not the turn's; another state, someone else's. */
static int only_meant(const struct state *st, const struct uhist *h, const char *round, struct uset *s) {
    bool *its = calloc(s->n + 1, sizeof *its), *as = calloc(s->n + 1, sizeof *as), *pick = calloc(h->n + 1, sizeof *pick);
    int rc = its == NULL || as == NULL || pick == NULL ? nomem() : 0;
    bool known = true;
    for (size_t k = 0; k < h->no && rc == 0 && known; k++) {
        const struct uop *o = &h->o[k];
        if (o->redo || strcmp(o->root, round) != 0) continue;
        struct uset meant = { 0 };
        memset(pick, 0, h->n * sizeof *pick);
        for (size_t i = 0; i < o->n_of; i++) pick[o->of[i]] = true;
        known = o->known;
        if (known) rc = changed_by(st, h, pick, NULL, &meant);
        if (rc == -1 && o->over) {                      /* pruned since; it went through, so little else is in its step */
            belay_err_clear();
            rc = 0;
            known = false;
        }
        for (size_t i = 0; i < s->n && rc == 0 && known; i++) {
            struct upath *p = &s->v[i];
            const struct upath *m = path_at(&meant, p->p, p->n);
            if (m == NULL) continue;
            its[i] = true;
            classify(s, p);
            as[i] |= unsure(p) || unsure(m) || rec_same(&p->left, &m->to) || (is_index(p) && index_same(st, &p->left, &m->to));
        }
        set_free(&meant);
    }
    size_t n = 0;
    for (size_t i = 0; i < s->n && rc == 0 && known; i++) {
        struct upath p = s->v[i];
        p.broken |= !as[i];
        if (its[i]) { s->v[n++] = p; continue; }
        free(p.p);
        rec_free(&p.to);
        rec_free(&p.left);
        rec_free(&p.now);
    }
    if (rc == 0 && known) s->n = n;
    free(its);
    free(as);
    free(pick);
    return rc;
}

static bool other_content(const struct upath *p) {
    return !(p->now.kind == U_REG && p->to.kind == U_REG && p->now.whole && p->to.whole && p->now.size == p->to.size &&
             strcmp(p->now.sha, p->to.sha) == 0);
}

#define SPECIAL "a special file"         /* counted, not named (UN-11) */
#define NOT_BEFORE "not read before"
#define NOT_SINCE "not read since"

/* UN-6 to UN-8, UN-10, UN-11 for one path: what will be done, or why not. */
static void decide(const struct state *st, struct gitsrc *src, struct upath *p) {
    const bool idx = is_index(p);
    /* left as it was before: no change of the unit's, whatever someone did since */
    if (p->foreign == NULL && (rec_same(&p->to, &p->left) || (idx && index_same(st, &p->to, &p->left)))) { p->did = D_NOTHING; return; }
    if (rec_same(&p->to, &p->now) || (idx && index_same(st, &p->to, &p->now))) { p->did = D_NOTHING; return; }
    if (p->foreign != NULL) {
        p->did = D_LEFT;
        snprintf(p->why, sizeof p->why, "%s", p->foreign);
        return;
    }
    if (unsure(p)) {
        p->did = D_LEFT;
        p->unread = true;
        snprintf(p->why, sizeof p->why, "%s", p->to.unread ? NOT_BEFORE : NOT_SINCE);
        return;
    }
    if (p->broken || !(rec_same(&p->left, &p->now) || (idx && index_same(st, &p->left, &p->now)))) {
        p->did = D_LEFT;
        snprintf(p->why, sizeof p->why, "changed since");
        return;
    }
    if (p->now.kind == U_OTHER || p->to.kind == U_OTHER) {
        p->did = D_LEFT;
        snprintf(p->why, sizeof p->why, "%s", SPECIAL);
        return;
    }
    if (p->now.mount || p->to.mount) {
        p->did = D_LEFT;
        snprintf(p->why, sizeof p->why, "a mount point");
        return;
    }
    const uint32_t me = (uint32_t)geteuid();
    if (me != 0 && ((p->now.kind != U_ABSENT && p->now.uid != me) || (p->to.kind != U_ABSENT && p->to.uid != me))) {
        p->did = D_LEFT;
        snprintf(p->why, sizeof p->why, "another user's");
        return;
    }
    const bool content = other_content(p);
    if (content && p->now.kind == U_REG && !has_copy(st, src, p, &p->now)) { no_copy(st, src, p, &p->now); return; }
    if (content && p->to.kind == U_REG && !has_copy(st, src, p, &p->to)) { no_copy(st, src, p, &p->to); return; }
    if ((p->to.kind == U_LNK && !p->to.whole) || (p->now.kind == U_LNK && !p->now.whole)) {
        p->did = D_LEFT;
        snprintf(p->why, sizeof p->why, "its target could not be read");
        return;
    }
    p->did = p->to.kind == U_ABSENT ? D_REMOVED : p->now.kind == U_ABSENT ? D_RESTORED : D_CHANGED;
}

/* UN-13: per .git directory, all of its state or none; `why` of each that is left. */
struct ugit {
    size_t n;
    const char *p;
    char why[200];
    bool any, head, index;
    bool failed;                        /* as of a path */
    bool locked, partly;                /* its index.lock is belay's; one of its renames failed after another was done */
};

static struct ugit *git_of(struct ugit **v, size_t *n, size_t *cap, const struct upath *p) {
    for (size_t i = 0; i < *n; i++)
        if ((*v)[i].n == p->group && memcmp((*v)[i].p, p->p, p->group) == 0) return &(*v)[i];
    if (GROW(*v, *n, *cap) == -1) return NULL;
    struct ugit *g = &(*v)[(*n)++];
    memset(g, 0, sizeof *g);
    g->n = p->group;
    g->p = p->p;
    return g;
}

static void did_not(struct upath *p, const char *why) {
    p->did = why[0] == '\0' ? D_QUIET : D_LEFT;         /* "": it is said of another path */
    snprintf(p->why, sizeof p->why, "%s", why);
}

static bool acts(const struct upath *p) { return p->did == D_CHANGED || p->did == D_RESTORED || p->did == D_MOVED || p->did == D_REMOVED; }

#define NOT_EMPTY "a directory that is not empty"

/* UN-10, known before anything is written, so that a preview says it too: what has no directory to be put back in, and
 * the directories something stays in. */
static void settle(const struct state *st, struct uset *s) {
    char full[PATH_MAX * 2];
    struct stat fs;
    for (size_t i = 0; i < s->n; i++) {             /* a directory before what is in it */
        struct upath *p = &s->v[i];
        const char *slash = strrchr(p->p, '/');
        if (!acts(p) || p->to.kind == U_ABSENT || slash == NULL) continue;
        const size_t n = (size_t)(slash - p->p);
        const struct upath *up = path_at(s, p->p, n);
        snprintf(full, sizeof full, "%s/%.*s", st->scope.path, (int)n, p->p);
        if (up != NULL && acts(up) ? up->to.kind == U_DIR : lstat(full, &fs) == 0 && S_ISDIR(fs.st_mode)) continue;
        if (p->did == D_MOVED) s->v[p->from - 1].moved = false;
        did_not(p, "changed since");
    }
    for (size_t i = s->n; i-- > 0;) {               /* and after it */
        struct upath *p = &s->v[i];
        if (!acts(p) || p->now.kind != U_DIR || p->to.kind == U_DIR) continue;
        snprintf(full, sizeof full, "%s/%s", st->scope.path, p->p);
        const int fd = open(full, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        DIR *d = fd == -1 ? NULL : fdopendir(fd);
        if (d == NULL) {                            /* its removal says why */
            if (fd != -1) close(fd);
            continue;
        }
        bool stays = false, said = p->to.kind == U_ABSENT;
        for (struct dirent *e; (e = readdir(d)) != NULL;) {
            if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0) continue;
            const int n = snprintf(full, sizeof full, "%s/%s", p->p, e->d_name);
            const struct upath *q = path_at(s, full, (size_t)n);
            const char *made_by = temp_name(full, (size_t)n);
            if (made_by != NULL && uapply_dead(made_by)) continue;      /* cleared first (UN-16) */
            if (q != NULL && (q->moved || (acts(q) && q->to.kind == U_ABSENT))) continue;
            stays = true;
            said &= q != NULL && (q->did == D_QUIET || (q->did == D_LEFT && strcmp(q->why, SPECIAL) != 0));
        }
        closedir(d);
        if (stays) did_not(p, said || (p->cls == C_GIT && p->to.kind == U_ABSENT) ? "" : NOT_EMPTY);   /* git makes and leaves empty ones itself */
    }
}

static bool of_group(const struct upath *p, const struct ugit *g) { return p->group == g->n && memcmp(p->p, g->p, g->n) == 0; }

/* UN-13: when one of a repository's cannot be, none is. */
static void git_whole(struct uset *s, struct ugit *gits, size_t n_gits) {
    for (size_t k = 0; k < n_gits; k++) {
        struct ugit *g = &gits[k];
        for (size_t i = 0; i < s->n && g->why[0] == '\0'; i++) {
            const struct upath *p = &s->v[i];
            if (p->cls == C_GIT && p->did == D_LEFT && of_group(p, g)) snprintf(g->why, sizeof g->why, "%.60s: %.120s", p->p + g->n + 1, p->why);
        }
        for (size_t i = 0; i < s->n && g->why[0] != '\0'; i++) {
            struct upath *p = &s->v[i];
            if (p->cls == C_GIT && p->did != D_NOTHING && of_group(p, g)) p->did = D_QUIET;
        }
    }
}

/* UN-13a: whether git still has the commits a ref file, HEAD or packed-refs is to name: after a `git gc` it may not. */
static bool commits_there(const struct state *st, struct gitsrc *src, const struct ugit *g, const struct upath *p) {
    const char *r = p->p + g->n + 1;
    char dir[PATH_MAX * 2];
    if (p->to.kind != U_REG || !(below(r, "refs") || strcmp(r, "HEAD") == 0 || strcmp(r, "packed-refs") == 0)) return true;
    snprintf(dir, sizeof dir, "%s/%.*s", st->scope.path, (int)(g->n - 4), g->p);
    struct gitobj *o = gitsrc_repo(src, dir);
    if (!gitobj_alone(o)) return true;              /* they may be in another repository */
    const int fd = ucopy_open(st, p->to.sha, p->to.size);
    FILE *f = fd < 0 ? NULL : fdopen(fd, "r");
    if (f == NULL) {
        if (fd >= 0) close(fd);
        return true;
    }
    char line[PATH_MAX + 64];
    bool there = true;
    while (there && fgets(line, sizeof line, f) != NULL) {
        uint8_t oid[GIT_OID_LEN];
        if (strspn(line, "0123456789abcdef") == 2 * GIT_OID_LEN && git_unhex(line, 2 * GIT_OID_LEN, oid) == 0) there = gitobj_has(o, oid);
    }
    fclose(f);
    return there;
}

static int plan(const struct state *st, const struct undo_req *q, struct gitsrc *src, struct uset *s, struct ugit **gits, size_t *n_gits) {
    size_t cap = 0;
    for (size_t i = 0; i < s->n; i++) {
        struct upath *p = &s->v[i];
        classify(s, p);
        /* git takes a file for unchanged by its times unless it is as new as the index: with a time of now, one changed
         * right after the old index was written would be missed */
        p->to.own_time = is_index(p);
        if (p->cls == C_DERIVED || p->cls == C_QUIET) p->did = D_QUIET;
        else decide(st, src, p);
        if (p->cls == C_FILE || p->cls == C_DERIVED || p->cls == C_QUIET) continue;
        struct ugit *g = git_of(gits, n_gits, &cap, p);
        if (g == NULL) return -1;
        const char *r = p->p + p->group;
        if (p->cls == C_GIT_SELF) {
            if (p->did != D_NOTHING) snprintf(g->why, sizeof g->why, "this %s it", p->to.kind == U_DIR ? "removed" : "made");
            p->did = D_QUIET;
        } else if (p->cls == C_GIT_STOP) {
            if (p->did != D_NOTHING && g->why[0] == '\0')
                snprintf(g->why, sizeof g->why, "%s", below(r, "/objects") ? "some of its objects were packed or removed since"
                                                                          : "it also changed what belay does not put back");
            if (p->did != D_NOTHING && !below(r, "/objects") && strlen(g->why) + 3 + strlen(r + 1) < sizeof g->why)
                snprintf(g->why + strlen(g->why), sizeof g->why - strlen(g->why), " (%.100s)", r + 1);
            p->did = D_QUIET;
        } else if (p->did != D_LEFT && p->did != D_NOTHING) {
            if (g->why[0] == '\0' && !commits_there(st, src, g, p)) snprintf(g->why, sizeof g->why, "git no longer has the commit of %.100s", r + 1);
            g->any = true;
            g->head |= strcmp(r, "/HEAD") == 0 || strncmp(r, "/refs/", 6) == 0 || strcmp(r, "/packed-refs") == 0;
            g->index |= strcmp(r, "/index") == 0;
        }
    }
    /* UN-8a: what has no copy and was only moved is at another path the unit made */
    for (size_t i = 0; i < s->n; i++) {
        struct upath *p = &s->v[i];
        if (!p->nocopy || p->cls != C_FILE || p->to.kind != U_REG || p->now.kind != U_ABSENT || !p->to.whole) continue;
        for (size_t k = 0; k < s->n && p->from == 0; k++) {
            struct upath *f = &s->v[k];
            if (!f->nocopy || f->did != D_LEFT || f->cls != C_FILE || f->to.kind != U_ABSENT || f->now.kind != U_REG || !f->now.whole ||
                f->now.size != p->to.size || strcmp(f->now.sha, p->to.sha) != 0) continue;
            p->from = k + 1;
            p->did = D_MOVED;
            f->did = D_QUIET;
            f->moved = true;
        }
    }
    for (size_t i = 0; i < *n_gits && q->preview; i++) {        /* the undo takes it, or says the same */
        char lock[PATH_MAX * 2];
        struct ugit *g = &(*gits)[i];
        snprintf(lock, sizeof lock, "%s/%.*s/index.lock", st->scope.path, (int)g->n, g->p);
        if (g->any && g->why[0] == '\0' && !uapply_lockable(AT_FDCWD, lock)) snprintf(g->why, sizeof g->why, "%s", GIT_BUSY);
    }
    /* a repository made or removed: what lies in it stays with it */
    for (size_t i = 0; i < s->n; i++) {
        struct upath *p = &s->v[i];
        for (size_t k = 0; k < *n_gits && p->cls == C_FILE && p->group > 0; k++)
            if (of_group(p, &(*gits)[k]) && strncmp((*gits)[k].why, "this ", 5) == 0) p->did = D_QUIET;
    }
    settle(st, s);
    git_whole(s, *gits, *n_gits);
    return 0;
}

/* ---- the writes ---- */

/* UN-K6b: a content wanted from git: `to` be written, so copied into keep/, or
 * about to be replaced, so only looked at. */
struct uwant {
    char *dir;                          /* the repository's */
    char oid[41];
    struct upath *p;
    const struct urec *r;
    bool to, ok, made;                  /* its sha256 is the one recorded; the copy is this undo's */
};
struct ufetch {
    struct uwant *v;
    char (*oids)[41];                   /* a repository's, the first of them v[at] */
    size_t n, cap, at;
    struct belay_store *keep;
    struct belay_store_tx tx;
    bool writing;
    struct belay_sha256 c;
    uint64_t left;
};

static void blob_begin(void *ctx, size_t i, uint64_t size) {
    struct ufetch *f = ctx;
    const struct uwant *w = &f->v[f->at + i];
    f->left = size;
    belay_sha256_init(&f->c);
    f->writing = w->to && size == w->r->size && belay_store_begin(f->keep, &f->tx) == 0;
}

static void blob_data(void *ctx, size_t i, const void *p, size_t n) {
    struct ufetch *f = ctx;
    (void)i;
    belay_sha256_update(&f->c, p, n);
    if (f->writing && belay_store_write(&f->tx, p, n) == -1) {
        belay_store_abort(&f->tx);
        f->writing = false;
    }
}

static void blob_end(void *ctx, size_t i) {
    struct ufetch *f = ctx;
    struct uwant *w = &f->v[f->at + i];
    uint8_t d[BELAY_SHA256_DIGEST_LEN];
    char hex[65];
    belay_sha256_final(&f->c, d);
    belay_hex_encode(hex, d, sizeof d);
    const bool right = strcmp(hex, w->r->sha) == 0;
    if (!w->to) {
        w->ok = right;
    } else if (f->writing) {
        if (!right) belay_store_abort(&f->tx);
        else w->ok = w->made = belay_store_commit(&f->tx, hex) == 0;
    }
    f->writing = false;
}

static int by_dir(const void *a, const void *b) { return strcmp(((const struct uwant *)a)->dir, ((const struct uwant *)b)->dir); }

static int want(struct ufetch *f, const struct state *st, struct gitsrc *g, struct upath *p, struct urec *r, bool to) {
    char dir[PATH_MAX * 2];
    if (r->kind != U_REG || own_copy(st, r)) return 0;
    const struct gitrec *known = in_git(st, g, p, r->sha, dir);
    if (known == NULL) { did_not(p, GIT_LOST); return 0; }              /* gone since it was looked for */
    if (f->n == f->cap && grow((void **)&f->v, (f->cap = f->cap ? f->cap * 2 : 64) * sizeof *f->v) == -1) return -1;
    struct uwant *w = &f->v[f->n];
    *w = (struct uwant){ .dir = strdup(dir), .p = p, .r = r, .to = to };
    if (w->dir == NULL) return nomem();
    belay_hex_encode(w->oid, known->oid, GIT_OID_LEN);
    f->n++;
    if (to && r->copy == UCOPY_DAMAGED) {       /* a right one takes its place */
        char rel[80];
        snprintf(rel, sizeof rel, "keep/%.2s/%s", r->sha, r->sha + 2);
        unlinkat(st->dir_fd, rel, 0);
    }
    return 0;
}

/* What is to be written or replaced and only git has: read from it, and
 * checked. A path whose content does not come is left. 0, or -1. */
static int fetch(const struct state *st, struct gitsrc *g, struct uset *s, struct ufetch *f) {
    for (size_t i = 0; i < s->n; i++) {
        struct upath *p = &s->v[i];
        if (!acts(p) || p->did == D_MOVED || !other_content(p)) continue;
        if (want(f, st, g, p, &p->now, false) == -1 || (acts(p) && want(f, st, g, p, &p->to, true) == -1)) return -1;
    }
    if (f->n == 0) return 0;
    char dir[PATH_MAX * 2];
    snprintf(dir, sizeof dir, "%s/keep", st->dir);
    if (belay_store_open(dir, &f->keep) == -1 || (f->oids = malloc(f->n * sizeof *f->oids)) == NULL) return f->keep == NULL ? -1 : nomem();
    qsort(f->v, f->n, sizeof *f->v, by_dir);
    const struct git_blobs to = { f, blob_begin, blob_data, blob_end };
    for (size_t end; f->at < f->n; f->at = end) {
        for (end = f->at; end < f->n && strcmp(f->v[end].dir, f->v[f->at].dir) == 0; end++) memcpy(f->oids[end - f->at], f->v[end].oid, 41);
        git_blobs(f->v[f->at].dir, (const char (*)[41])f->oids, end - f->at, &to);
        if (f->writing) belay_store_abort(&f->tx);      /* git ended in the middle of one */
        f->writing = false;
    }
    belay_err_clear();
    for (size_t i = 0; i < f->n; i++)
        if (!f->v[i].ok) did_not(f->v[i].p, GIT_LOST);
    return 0;
}

/* The copies made on the way go: git has them. */
static void fetched(const struct state *st, struct ufetch *f) {
    for (size_t i = 0; i < f->n; i++) {
        char rel[80];
        snprintf(rel, sizeof rel, "keep/%.2s/%s", f->v[i].r->sha, f->v[i].r->sha + 2);
        if (f->v[i].made) unlinkat(st->dir_fd, rel, 0);
        free(f->v[i].dir);
    }
    belay_store_close(f->keep);
    free(f->oids);
    free(f->v);
    memset(f, 0, sizeof *f);
}

/* It could not be done; `r` says whether that may go another time. */
static void not_done(struct uroot *r, struct upath *p, const char *why) {
    did_not(p, why);
    p->failed = r->failed;
    r->failed = false;
}

static bool same_content(const struct upath *p) { return p->to.kind == U_REG && !other_content(p); }
static bool written(const struct upath *p) { return acts(p) && p->did != D_MOVED && (p->to.kind == U_LNK || (p->to.kind == U_REG && !same_content(p))); }

/* UN-13a: git writes its index anew whenever something asks for the status. One that says what the step's said is as
 * good, and with the lock held it stays that one. */
static void index_now(const struct state *st, struct upath *p) {
    char full[PATH_MAX * 2], was[65], is[65];
    struct stat fs;
    snprintf(full, sizeof full, "%s/%s", st->scope.path, p->p);
    const int fd = open(full, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd == -1) return;
    if (fstat(fd, &fs) == -1 || !S_ISREG(fs.st_mode) || (fs.st_mode & 07777) != p->now.mode || fs.st_size < 0) {
        close(fd);
        return;
    }
    if (!index_says(fd, (uint64_t)fs.st_size, is) || !index_says(ucopy_open(st, p->now.sha, p->now.size), p->now.size, was) || strcmp(is, was) != 0) return;
    uapply_stat(&fs, &p->now);
}

/* UN-13: everything that could stop one of a repository's files is met before the first is moved. */
static void git_ready(const struct state *st, struct uroot *r, struct uset *s, struct ugit *g) {
    char dir[PATH_MAX], lock[PATH_MAX], why[160] = "";
    snprintf(dir, sizeof dir, "%.*s", (int)g->n, g->p);
    if (snprintf(lock, sizeof lock, "%s/index.lock", dir) >= (int)sizeof lock) return;
    if (uapply_lock(r, lock, why) != 0) {
        snprintf(g->why, sizeof g->why, "%s", why);
    } else {
        g->locked = true;
        for (size_t i = 0; i < s->n && g->why[0] == '\0'; i++) {
            struct upath *p = &s->v[i];
            if (p->cls != C_GIT || !acts(p) || !of_group(p, g)) continue;
            const struct upath *up = path_at(s, p->p, (size_t)(strrchr(p->p, '/') - p->p));
            if (is_index(p) && p->now.kind == U_REG) index_now(st, p);
            if ((up != NULL && acts(up) && up->now.kind != U_DIR) || uapply_look(r, p->p, &p->now, why) == 0) {
                if (!written(p) || uapply_stage(r, dir, p->p, &p->now, &p->to, &p->staged, why) == 0) continue;
            }
            snprintf(g->why, sizeof g->why, "%.60s: %.120s", p->p + g->n + 1, why);
        }
    }
    g->failed = r->failed;
    r->failed = false;
}

/* Once more, with all of it on the disk, and just before. */
static void git_still(struct uroot *r, struct uset *s, struct ugit *g) {
    char why[160];
    for (size_t i = 0; i < s->n && g->why[0] == '\0'; i++) {
        struct upath *p = &s->v[i];
        if (p->cls != C_GIT || !acts(p) || !of_group(p, g)) continue;
        const struct upath *up = path_at(s, p->p, (size_t)(strrchr(p->p, '/') - p->p));
        if (uapply_sync(r, &p->to, &p->staged, why) == 0 &&
            ((up != NULL && acts(up) && up->now.kind != U_DIR) || uapply_look(r, p->p, &p->now, why) == 0)) continue;
        snprintf(g->why, sizeof g->why, "%.60s: %.120s", p->p + g->n + 1, why);
        g->failed = r->failed;
        r->failed = false;
    }
}

/* The directories that were removed, and into them what was moved out: before the directories it is in now go. */
static void made(struct uroot *r, struct uset *s, bool git) {
    char why[160];
    const struct upath *file = NULL;                    /* a file that is to be a directory: what goes in it waits */
    for (size_t i = 0; i < s->n; i++) {
        struct upath *p = &s->v[i];
        if ((p->cls == C_GIT) != git) continue;
        if (acts(p) && p->to.kind == U_DIR && p->now.kind != U_DIR && p->now.kind != U_ABSENT) file = p;
        if (file != NULL && p->n > file->n && p->p[file->n] == '/' && memcmp(p->p, file->p, file->n) == 0) { p->later = true; continue; }
        /* nor is anything written yet into a directory that is not made yet: it would be in the one that goes */
        const char *slash = strrchr(p->p, '/');
        const struct upath *up = slash == NULL ? NULL : path_at(s, p->p, (size_t)(slash - p->p));
        if (up != NULL && up->later) { p->later = true; continue; }
        if (!acts(p) || p->now.kind != U_ABSENT) continue;
        if (p->to.kind == U_DIR) {
            /* something is there: it may be what is removed next, on a disk that takes the two names for one */
            if (uapply_mkdir(r, p->p, &p->now, &p->to, why) != 0) p->later = true;
            r->failed = false;
        } else if (p->did == D_MOVED && uapply_move(r, s->v[p->from - 1].p, &s->v[p->from - 1].now, p->p, &p->to, why) != 0) {
            not_done(r, p, why);
        }
    }
}

/* What goes, the deepest first; a path that changes its type goes too. */
static void gone(struct uroot *r, struct uset *s, bool git) {
    char why[160];
    for (size_t i = s->n; i-- > 0;) {
        struct upath *p = &s->v[i];
        if ((p->cls == C_GIT) != git || !acts(p) || p->now.kind == U_ABSENT ||
            (p->to.kind != U_ABSENT && !(p->now.kind != p->to.kind && (p->now.kind == U_DIR || p->to.kind == U_DIR)))) continue;
        if (uapply_remove(r, p->p, &p->now, why) != 0) {
            not_done(r, p, why[0] == '\0' ? NOT_EMPTY : why);
            continue;
        }
        if (p->to.kind != U_ABSENT) { rec_free(&p->now); p->now = (struct urec){ .kind = U_ABSENT }; p->later = true; }
    }
}

/* What comes back, the directories before what is in them. */
static void back(struct uroot *r, struct uset *s, bool git) {
    char why[160];
    for (size_t i = 0; i < s->n; i++) {
        struct upath *p = &s->v[i];
        if ((p->cls == C_GIT) != git || !acts(p) || p->to.kind == U_ABSENT || (p->to.kind == U_DIR && p->now.kind == U_DIR)) continue;
        int rc;
        if ((p->did == D_MOVED || p->to.kind == U_DIR) && !p->later) continue;      /* above */
        if (p->did == D_MOVED) rc = uapply_move(r, s->v[p->from - 1].p, &s->v[p->from - 1].now, p->p, &p->to, why);
        else if (p->to.kind == U_DIR) rc = uapply_mkdir(r, p->p, &p->now, &p->to, why);
        else if (same_content(p)) rc = uapply_mode(r, p->p, &p->now, p->to.mode, why);
        else {
            /* not staged yet: its directory was not there, or the disk had no room while what goes was still on it */
            rc = p->staged != NULL ? 0 : uapply_stage(r, NULL, p->p, &p->now, &p->to, &p->staged, why);
            if (rc == 0) rc = uapply_sync(r, &p->to, &p->staged, why);
            if (rc == 0) rc = uapply_put(r, p->p, &p->now, &p->staged, why);
        }
        if (rc != 0) not_done(r, p, why);
    }
}

/* UN-16: what an undo that was killed left lying. */
static void clear_left(struct uroot *r, const struct uset *s) {
    char why[160];
    for (size_t i = 0; i < s->n_over; i++) {
        const char *p = s->over[i].p, *made_by = temp_name(p, strlen(p));
        if (made_by != NULL ? uapply_dead(made_by) : uapply_left_lock(r->fd, p)) (void)uapply_remove(r, p, &s->over[i].now, why);
    }
}

/* The same when there is nothing to undo. */
static int clear_only(const struct state *st, long cursor) {
    struct uset s = { 0 };
    struct uroot r;
    struct mside *m = calloc(1, sizeof *m);
    int rc = m == NULL ? nomem() : side_open(st, cursor, m);
    while (rc == 0 && m->got == 1) if (left_over(&s, &m->e) == -1 || side_next(m) == -1) rc = -1;
    if (m != NULL) side_close(m);
    if (rc == 0 && s.n_over > 0 && (rc = uroot_open(&r, st)) == 0) {
        clear_left(&r, &s);
        uroot_close(&r);
    }
    set_free(&s);
    return rc;
}

static int put_back(const struct state *st, struct uset *s, struct ugit *gits, size_t n_gits) {
    struct uroot r;
    char why[160];
    if (uroot_open(&r, st) == -1) return -1;
    clear_left(&r, s);
    /* a directory the unit made unwritable, opened up first */
    for (size_t i = 0; i < s->n; i++) {
        struct upath *p = &s->v[i];
        if (!acts(p) || p->now.kind != U_DIR || (p->now.mode & 0700) == 0700 ||
            uapply_mode(&r, p->p, &p->now, p->now.mode | 0700, why) != 0) continue;
        p->opened = true;
        p->was = p->now.mode;
        p->now.mode |= 0700;
    }
    r.failed = false;
    for (size_t i = 0; i < n_gits; i++) if (gits[i].any && gits[i].why[0] == '\0') git_ready(st, &r, s, &gits[i]);
    made(&r, s, false);
    for (size_t i = 0; i < s->n; i++) {
        struct upath *p = &s->v[i];
        if (p->cls != C_GIT && !p->later && written(p)) (void)uapply_stage(&r, NULL, p->p, &p->now, &p->to, &p->staged, why);
    }
    for (size_t i = 0; i < s->n; i++) if (s->v[i].cls != C_GIT) (void)uapply_sync(&r, &s->v[i].to, &s->v[i].staged, why);
    r.failed = false;                               /* what could not be is tried again in its turn */
    for (size_t i = 0; i < n_gits; i++) if (gits[i].locked && gits[i].why[0] == '\0') git_still(&r, s, &gits[i]);
    git_whole(s, gits, n_gits);
    for (int git = 1; git >= 0; git--) {
        if (git) made(&r, s, true);
        gone(&r, s, git);
        back(&r, s, git);
    }
    for (size_t k = 0; k < n_gits; k++) {
        char lock[PATH_MAX];
        for (size_t i = 0; i < s->n && gits[k].why[0] == '\0'; i++)
            gits[k].partly |= s->v[i].cls == C_GIT && s->v[i].did == D_LEFT && of_group(&s->v[i], &gits[k]);
        snprintf(lock, sizeof lock, "%.*s/index.lock", (int)gits[k].n, gits[k].p);
        if (gits[k].locked) uapply_unlock(&r, lock);
    }
    for (size_t i = 0; i < s->n; i++) uapply_unstage(&r, &s->v[i].staged);      /* of what was left after all */
    /* the directories' own bits last: one of them may forbid what was done in it */
    for (size_t i = s->n; i-- > 0;) {
        struct upath *p = &s->v[i];
        if (!acts(p) && p->opened) (void)uapply_mode(&r, p->p, &p->now, p->was, why);
        if (!acts(p) || p->to.kind != U_DIR) continue;
        struct urec now = p->now;
        struct stat fs;
        char full[PATH_MAX * 2];
        if (p->now.kind != U_DIR) {             /* made above */
            snprintf(full, sizeof full, "%s/%s", st->scope.path, p->p);
            if (lstat(full, &fs) == -1) { did_not(p, "changed since"); continue; }
            now = (struct urec){ .kind = U_DIR, .mode = (uint32_t)(fs.st_mode & 07777), .dev = (uint64_t)fs.st_dev, .ino = (uint64_t)fs.st_ino };
        }
        if (now.mode != p->to.mode && uapply_mode(&r, p->p, &now, p->to.mode, why) != 0) not_done(&r, p, why);
    }
    uroot_close(&r);
    return 0;
}

/* UN-6a: what no record since knows is looked at itself. As it was before, there is nothing to say of it. */
static bool as_it_was(const struct state *st, const struct upath *p) {
    char full[PATH_MAX * 2];
    struct stat fs;
    int e;
    snprintf(full, sizeof full, "%s/%s", st->scope.path, p->p);
    return !p->to.unread && uapply_still(AT_FDCWD, full, &p->to, &e) &&
           (p->to.kind != U_DIR || (lstat(full, &fs) == 0 && (fs.st_mode & 07777) == p->to.mode));
}

static void look_itself(const struct state *st, struct uset *s) {
    for (size_t i = 0; i < s->n; i++)
        if (s->v[i].unread && as_it_was(st, &s->v[i])) s->v[i].did = D_NOTHING;
}

/* UN-12: a path of what is installed or built that is not as before the unit, for all belay knows. */
static bool built_since(const struct state *st, const struct upath *p) {
    if (unsure(p)) return !p->to.unread && !as_it_was(st, p);
    return !rec_same(&p->to, &p->left) && !rec_same(&p->to, &p->now);
}

/* ---- the words (UN-14, UN-15) ---- */

static void shown(struct wsb *b, const char *p, size_t n) {
    char *t = flag_shown(p, n);
    wsb_f(b, "%s", t != NULL ? t : "?");
    free(t);
}

/* The first line of a file under a repository's .git: as it is, or in a preview as it would be. */
static bool git_line(const struct state *st, const struct uset *s, const struct ugit *g, bool preview, const char *name, char *line, size_t cap) {
    char path[PATH_MAX * 2];
    const int k = snprintf(path, sizeof path, "%s/%.*s/%s", st->scope.path, (int)g->n, g->p, name);
    if (k >= (int)sizeof path) return false;
    const char *rel = path + strlen(st->scope.path) + 1;
    const struct upath *p = preview ? path_at(s, rel, strlen(rel)) : NULL;
    if (p != NULL && acts(p) && p->to.kind != U_REG) return false;
    const int fd = p != NULL && acts(p) ? ucopy_open(st, p->to.sha, p->to.size) : open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    const ssize_t n = fd < 0 ? -1 : read(fd, line, cap - 1);
    if (fd >= 0) close(fd);
    if (n <= 0) return false;
    line[n] = '\0';
    line[strcspn(line, "\n")] = '\0';
    return true;
}


/* A file of the group's, as it was before the undo or is made by it: malloc'd, *n bytes and a NUL; NULL when it is not there. */
#define REFS_MAX (16u << 20)
static char *git_side(const struct state *st, const struct uset *s, const struct ugit *g, const char *name, bool made, size_t *n) {
    char rel[PATH_MAX];
    *n = 0;
    if (snprintf(rel, sizeof rel, "%.*s/%s", (int)g->n, g->p, name) >= (int)sizeof rel) return NULL;
    const struct upath *p = path_at(s, rel, strlen(rel));
    char abs[PATH_MAX * 2];
    struct stat f;
    int fd = -1;
    if (p != NULL && acts(p)) {
        const struct urec *r = made ? &p->to : &p->now;
        if (r->kind == U_REG) fd = ucopy_open(st, r->sha, r->size);
    } else if (snprintf(abs, sizeof abs, "%s/%s", st->scope.path, rel) < (int)sizeof abs) fd = open(abs, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return NULL;
    char *t = fstat(fd, &f) == 0 && S_ISREG(f.st_mode) && f.st_size > 0 && f.st_size < (off_t)REFS_MAX ? malloc((size_t)f.st_size + 1) : NULL;
    ssize_t k = 0;
    if (lseek(fd, 0, SEEK_SET) == -1) k = -1;
    while (t != NULL && k >= 0 && *n < (size_t)f.st_size && (k = read(fd, t + *n, (size_t)f.st_size - *n)) > 0) *n += (size_t)k;
    close(fd);
    if (t != NULL) t[*n] = '\0';
    return t;
}

/* The branches undo made again or moved, by what each is at on both sides: its loose ref, or else its line in packed-refs. */
struct packed_ref { char *name, *oid; };
struct refs { struct packed_ref *v; size_t n; };
static int ref_line(const char *ref, size_t n, const char *oid, size_t oid_len, void *ctx) {
    struct refs *r = ctx;
    if (n <= 11 || memcmp(ref, "refs/heads/", 11) != 0) return 0;
    struct packed_ref *q = realloc(r->v, (r->n + 1) * sizeof *q);
    if (q == NULL) return 1;
    r->v = q;
    q += r->n;
    q->name = strndup(ref, n);
    q->oid = strndup(oid, oid_len);
    if (q->name == NULL || q->oid == NULL) { free(q->name); free(q->oid); return 1; }
    r->n++;
    return 0;
}
static const char *packed_at(const struct refs *r, const char *name) {
    for (size_t i = 0; i < r->n; i++) if (strcmp(r->v[i].name, name) == 0) return r->v[i].oid;
    return NULL;
}
static void refs_free(struct refs *r) {
    for (size_t i = 0; i < r->n; i++) { free(r->v[i].name); free(r->v[i].oid); }
    free(r->v);
}

/* The branch a repository is on and its commit, "main at 4f5826c"; "" unknown. */
static void git_at(const struct state *st, const struct uset *s, const struct ugit *g, bool preview, char out[160]) {
    char line[300], ref[300];
    out[0] = '\0';
    if (!git_line(st, s, g, preview, "HEAD", line, sizeof line)) return;
    if (strncmp(line, "ref: ", 5) == 0) {
        snprintf(ref, sizeof ref, "%s", line + 5);
        if (strncmp(ref, "refs/", 5) != 0 || strstr(ref, "..") != NULL) return;
        if (strncmp(ref, "refs/heads/", 11) == 0) snprintf(out, 160, "%.100s", ref + 11);
        if (!git_line(st, s, g, preview, ref, line, sizeof line)) {
            size_t n;
            struct refs r = { NULL, 0 };
            char *t = git_side(st, s, g, "packed-refs", true, &n);
            if (t != NULL) git_packed_each(t, n, ref_line, &r);
            belay_err_clear();
            free(t);
            const char *oid = packed_at(&r, ref);
            snprintf(line, sizeof line, "%s", oid != NULL ? oid : "");
            refs_free(&r);
        }
    }
    for (const char *c = out; *c != '\0'; c++) if ((unsigned char)*c < 0x20 || (unsigned char)*c >= 0x7f) { out[0] = '\0'; return; }
    if (strlen(line) >= 40 && strspn(line, "0123456789abcdef") == strlen(line))
        snprintf(out + strlen(out), 160 - strlen(out), "%s%.7s", out[0] != '\0' ? " at " : "at ", line);
}

static bool came_back(const struct state *st, const struct uset *s, const struct ugit *g, const struct refs side[2], const char *ref) {
    char *loose[2];
    const char *at[2];
    size_t n;
    for (int i = 0; i < 2; i++) {
        loose[i] = git_side(st, s, g, ref, i == 1, &n);
        if (loose[i] != NULL) loose[i][strcspn(loose[i], "\r\n")] = '\0';
        at[i] = loose[i] != NULL ? loose[i] : packed_at(&side[i], ref);
    }
    const bool back = at[1] != NULL && (at[0] == NULL || strcmp(at[0], at[1]) != 0);
    free(loose[0]);
    free(loose[1]);
    return back;
}

/* Whether the stash has an entry again that it had not: by its commit, since git rewrites the lines beside one that goes. */
struct entries { char (*v)[65]; size_t n; };
static int entry_line(const struct git_reflog_entry *e, void *ctx) {
    struct entries *s = ctx;
    char (*q)[65] = e->oid_len <= 64 ? realloc(s->v, (s->n + 1) * sizeof *q) : NULL;
    if (q == NULL) return 1;
    s->v = q;
    snprintf(q[s->n++], sizeof *q, "%.*s", (int)e->oid_len, e->new_oid);
    return 0;
}
static bool stash_back(const struct state *st, const struct uset *s, const struct ugit *g) {
    struct entries side[2] = { { NULL, 0 }, { NULL, 0 } };
    bool back = false;
    for (int i = 0; i < 2; i++) {
        size_t n;
        char *t = git_side(st, s, g, "logs/refs/stash", i == 1, &n);
        if (t != NULL) git_reflog_each(t, n, entry_line, &side[i], NULL);
        free(t);
    }
    for (size_t i = 0; i < side[1].n && !back; i++) {
        size_t j = 0;
        while (j < side[0].n && strcmp(side[0].v[j], side[1].v[i]) != 0) j++;
        back = j == side[0].n;
    }
    free(side[0].v);
    free(side[1].v);
    belay_err_clear();
    return back;
}

/* UN-14: what else of git's came back: the branches but the one of `head`, "main at 4f5826c", and the stash. */
static void also_back(struct wsb *out, const struct state *st, const struct uset *s, const struct ugit *g, const char *head) {
    enum { NAMED = 3 };
    struct refs side[2] = { { NULL, 0 }, { NULL, 0 } };
    size_t n, k = 0;
    bool stash = false;
    for (int i = 0; i < 2; i++) {
        char *t = git_side(st, s, g, "packed-refs", i == 1, &n);
        if (t != NULL) git_packed_each(t, n, ref_line, &side[i]);
        belay_err_clear();
        free(t);
    }
    /* the loose ones the undo touched, then those it finds packed */
    for (size_t i = 0; i < s->n + side[1].n; i++) {
        const char *ref;
        if (i < s->n) {
            const struct upath *p = &s->v[i];
            if (p->cls != C_GIT || !acts(p) || !of_group(p, g)) continue;
            ref = p->p + g->n + 1;
            stash |= strcmp(ref, "logs/refs/stash") == 0;
            if (strncmp(ref, "refs/heads/", 11) != 0) continue;
        } else {
            char loose[PATH_MAX];
            ref = side[1].v[i - s->n].name;
            snprintf(loose, sizeof loose, "%.*s/%s", (int)g->n, g->p, ref);
            const struct upath *p = path_at(s, loose, strlen(loose));
            if (p != NULL && acts(p)) continue;         /* asked above */
        }
        const char *name = ref + 11;
        const size_t hn = strlen(name);
        if ((strncmp(head, name, hn) == 0 && (head[hn] == '\0' || strncmp(head + hn, " at ", 4) == 0)) || !came_back(st, s, g, side, ref)) continue;
        if (k++ >= NAMED) continue;
        wsb_f(out, "%sbranch ", k == 1 ? "; back too: " : ", ");
        shown(out, name, hn);
    }
    if (k > NAMED) wsb_f(out, " and %zu more", k - NAMED);
    if (stash && stash_back(st, s, g)) wsb_f(out, "%sthe stash", k == 0 ? "; back too: " : ", ");
    for (int i = 0; i < 2; i++) refs_free(&side[i]);
}

/* A name inside the quotes of the agent's text (UN-15). */
static void quoted(struct wsb *b, const char *p, size_t n) {
    char *t = flag_shown(p, n);
    for (const char *c = t != NULL ? t : "?"; *c != '\0'; c++) wsb_f(b, "%s%c", *c == '"' ? "\\" : "", *c);
    free(t);
}

/* UN-13b: git's own data lies outside the directory, in a worktree or below a repository's top, and the unit moved
 * HEAD, by the times of its own log. Where it lies into `at`. */
static bool head_moved_outside(const struct state *st, const struct uunit *u, char at[PATH_MAX]) {
    static char buf[1 << 16];
    char log[PATH_MAX * 2 + 16];
    struct stat fs;
    if (!gitobj_dir_above(st->scope.path, at)) return false;
    const size_t n = strlen(st->scope.path);
    if (strncmp(at, st->scope.path, n) == 0 && at[n] == '/') return false;
    snprintf(log, sizeof log, "%s/logs/HEAD", at);
    const int fd = open(log, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    ssize_t got = -1;
    /* the log's times are whole seconds; its file's says whether anything was written since the unit began */
    if (fd != -1 && fstat(fd, &fs) == 0 && uapply_mtime(&fs) >= u->begun) got = pread(fd, buf, sizeof buf - 1, fs.st_size > (off_t)sizeof buf - 1 ? fs.st_size - (off_t)(sizeof buf - 1) : 0);
    if (fd != -1) close(fd);
    if (got <= 0) return false;
    buf[got] = '\0';
    /* OLD NEW NAME <MAIL> SECONDS ZONE\tWHY */
    for (char *line = buf, *end; (end = strchr(line, '\n')) != NULL; line = end + 1) {
        *end = '\0';
        char *why = strchr(line, '\t');
        if (why != NULL) *why++ = '\0';
        const char *mail = strrchr(line, '>');
        const long long t = mail != NULL ? strtoll(mail + 1, NULL, 10) : 0;
        /* a branch changed for one at the same commit moves it too; a `reset --hard HEAD` does not */
        const bool moved = strlen(line) > 82 && (strncmp(line, line + 41, 40) != 0 || (why != NULL && strncmp(why, "checkout:", 9) == 0));
        if (moved && t >= u->begun / 1000000000LL && t <= u->ended / 1000000000LL) return true;
    }
    return false;
}

static bool p_differs(const struct upath *p) { return p->did != D_NOTHING && p->cls != C_QUIET; }

struct utally { size_t done, left, files; bool failed; };   /* files: of what is left, what an undo could ever put back;
                                                             * failed: and some of it may go another time (UN-16a) */

static struct utally words(const struct state *st, const struct undo_req *q, const struct uunit *u, const struct uset *s,
                           const struct ugit *gits, size_t n_gits, const char *outside, struct wsb *out, struct wsb *told) {
    static const char *const WORD[] = { [D_CHANGED] = "changed back", [D_RESTORED] = "restored", [D_MOVED] = "moved back", [D_REMOVED] = "removed" };
    struct utally t = { 0 };
    size_t special = 0;
    bool git_done = false, partly = false;
    for (size_t i = 0; i < s->n; i++) {
        const struct upath *p = &s->v[i];
        t.done += acts(p) && p->cls == C_FILE;
        git_done |= acts(p) && p->cls == C_GIT;
        t.failed |= p->did == D_LEFT && p->failed;
    }
    for (size_t i = 0; i < n_gits; i++) { partly |= gits[i].partly; t.failed |= gits[i].failed; }
    const bool redo = q->redo;
    if (t.done == 0 && !git_done) wsb_f(out, "belay %s nothing of %s", redo ? "put back" : q->preview ? "would undo" : "undid", u->name);
    else if (redo) wsb_f(out, "belay %s %s again", q->preview ? "would do" : "did", u->name);
    else wsb_f(out, "belay %s %s", q->preview ? "would undo" : "undid", u->name);
    bool still = false;
    for (size_t i = 0; i < s->n; i++) still |= p_differs(&s->v[i]);
    if (t.done == 0 && !git_done && !still) wsb_f(out, ": what it changed is as it was before it already");
    if (t.done > 0) wsb_f(out, ": %zu %s put back", t.done, t.done == 1 ? "path" : "paths");
    else if (git_done) wsb_f(out, ": git put back%s", partly ? " in part" : "");
    wsb_f(out, "%s\n", q->preview ? " (a preview: nothing was changed)" : "");
    size_t n = 0;
    if (told != NULL && (t.done > 0 || git_done))
        wsb_f(told, "The user %s what you changed in %s, with belay's %s%s. ", redo ? "put back" : "undid", u->name,
              q->cmd != NULL ? q->cmd : "undo", redo ? " redo" : "");
    for (size_t i = 0; i < s->n; i++) {
        const struct upath *p = &s->v[i];
        if (!acts(p) || p->cls != C_FILE) continue;
        if (n++ >= SHOWN_MAX) continue;
        wsb_f(out, "  ");
        shown(out, p->p, p->n);
        wsb_f(out, "%s  %s\n", p->to.kind == U_DIR || (p->to.kind == U_ABSENT && p->now.kind == U_DIR) ? "/" : "", WORD[p->did]);
        if (told != NULL) {
            wsb_f(told, "%s\"", n == 1 ? "On disk now, by name: " : ", ");
            quoted(told, p->p, p->n);
            wsb_f(told, "\" (%s)", p->did == D_REMOVED ? "gone" : redo ? "as you left it" : "as before");
        }
    }
    if (n > SHOWN_MAX) {
        wsb_f(out, "  and %zu more\n", n - SHOWN_MAX);
        if (told != NULL) wsb_f(told, " and %zu more", n - SHOWN_MAX);
    }
    for (size_t i = 0; i < n_gits; i++) {
        const struct ugit *g = &gits[i];
        if (!g->any || g->why[0] != '\0' || g->partly) continue;
        char at[160] = "";
        git_at(st, s, g, q->preview, at);
        wsb_f(out, "  ");
        shown(out, g->p, g->n);
        if (g->head && at[0] != '\0') wsb_f(out, "  %s again", at);
        else wsb_f(out, "  %s", g->head ? "branch, commit and staged files as before" : g->index ? "staged files as before" : "as before");
        also_back(out, st, s, g, at);
        wsb_f(out, "\n");
        if (told != NULL) wsb_f(told, "%sgit's branch, commit and index are as %s too", n > 0 ? "; " : "", redo ? "you left them" : "before");
    }
    if (told != NULL && told->n > 0) wsb_f(told, ". Read a file again before relying on it.\n");
    /* what is left, each with why */
    const size_t head = out->n;
    for (size_t i = 0; i < s->n; i++) {
        const struct upath *p = &s->v[i];
        if (p->did != D_LEFT || (p->cls != C_FILE && p->cls != C_GIT)) continue;
        if (strcmp(p->why, SPECIAL) == 0) { special++; continue; }
        if (t.left++ == 0) wsb_f(out, "left as they are:\n");
        t.files += !p->unread;
        if (t.left > SHOWN_MAX) continue;
        wsb_f(out, "  ");
        shown(out, p->p, p->n);
        wsb_f(out, ": %s\n", p->why);
    }
    if (t.left > SHOWN_MAX) wsb_f(out, "  and %zu more\n", t.left - SHOWN_MAX);
    if (special > 0) {
        if (out->n == head) wsb_f(out, "left as they are:\n");
        wsb_f(out, "  %zu special file%s\n", special, special == 1 ? "" : "s");
        t.left += special;
        t.files += special;
    }
    for (size_t i = 0; i < s->n;) {                     /* UN-12: a directory once, with its count */
        const struct upath *p = &s->v[i];
        if (p->cls != C_DERIVED) { i++; continue; }
        size_t k = 0;
        for (size_t j = i; j < s->n; j++)
            k += s->v[j].cls == C_DERIVED && s->v[j].group == p->group && memcmp(s->v[j].p, p->p, p->group) == 0 && built_since(st, &s->v[j]);
        bool first = true;
        for (size_t j = 0; j < i; j++)
            first &= !(s->v[j].cls == C_DERIVED && s->v[j].group == p->group && memcmp(s->v[j].p, p->p, p->group) == 0);
        if (first && k > 0) {
            if (out->n == head) wsb_f(out, "left as they are:\n");
            wsb_f(out, "  ");
            shown(out, p->p, p->group);
            wsb_f(out, "/: %zu changed; install or build again to match\n", k);
            t.left++;
        }
        size_t j = i + 1;
        while (j < s->n && s->v[j].cls == C_DERIVED && s->v[j].group == p->group && memcmp(s->v[j].p, p->p, p->group) == 0) j++;
        i = j;
    }
    for (size_t i = 0; i < n_gits; i++) {
        const struct ugit *g = &gits[i];
        if (g->why[0] == '\0' && !g->partly) continue;
        if (out->n == head) wsb_f(out, "left as they are:\n");
        wsb_f(out, "  ");
        shown(out, g->p, g->n);
        wsb_f(out, ": %s\n", g->partly ? "put back only in part" : g->why);
        t.left++;
        t.files++;
    }
    if (outside[0] != '\0') {
        if (out->n == head) wsb_f(out, "left as they are:\n");
        wsb_f(out, "  ");
        shown(out, outside, strlen(outside));
        wsb_f(out, ": HEAD was moved there, outside this directory\n");
        t.left++;
    }
    bool foreign = false;
    for (size_t i = 0; i < s->n; i++) foreign |= s->v[i].did == D_LEFT && s->v[i].foreign != NULL;
    if (foreign && !redo && q->step == 0) wsb_f(out, "%s%s takes those back too\n", q->cmd != NULL ? q->cmd : "", q->cmd != NULL ? " all" : "--all");
    if (!q->preview && (t.done > 0 || git_done))
        wsb_f(out, "%s%s\n", q->cmd != NULL ? q->cmd : "belay undo",
              redo ? " undoes it again" : q->cmd != NULL ? " redo takes this back" : " --redo takes this back");
    t.done += git_done;
    return t;
}

/* ---- the whole ---- */

/* One event of the watch for the undo, `locked` when it holds the lock of UN-16. 0, or an exit status with its line in `out`. */
static int event(const struct undo_req *q, const char *session, const struct wop *ops, size_t n, bool locked, struct wsb *out) {
    struct wreq w = { .scope = q->scope, .session = session, .agent = "", .prompt = "", .deadline_s = watch_deadline_s,
                      .words = { "tool call", "", "" }, .undoing = locked };
    struct wsb said = { 0 };
    for (size_t i = 0; i < n; i++) w.ops[w.n_ops++] = ops[i];
    const int rc = watch_run(&w, &said);
    if (rc != 0) wsb_f(out, "belay undid nothing: what is there now could not be recorded\n%s", said.p != NULL ? said.p : "");
    free(said.p);
    return rc == 0 ? 0 : rc == 3 ? EXIT_REFUSED : EXIT_FAILED;
}

static void of_json(struct wsb *b, const struct uunit *u, const struct uhist *h, bool any) {
    size_t k = 0;
    wsb_f(b, ",\"of\":[");
    for (size_t i = h->n; any && i-- > 0 && k < OF_MAX;)
        if (u->mine[i] && h->s[i].changes > 0) wsb_f(b, "%s%ld", k++ ? "," : "", h->s[i].to);
    wsb_f(b, "],");
}

/* `done`: the unit is; else it is only to be redone, and the next undo is of it again (UN-16a). */
static int undo_line(struct ledger *l, const char *session, const char *call, const struct uunit *u, bool redo, const struct uhist *h, bool done, int64_t ns) {
    struct wsb b = { 0 };
    wsb_f(&b, "\"call\":\"%s\",\"owner\":\"%s\",\"name\":", call, u->owner);
    wsb_json(&b, u->name);
    if (redo) wsb_f(&b, ",\"redo_of\":\"%s\"", u->round);
    if (done && u->unit[0] != '\0') wsb_f(&b, ",\"unit\":\"%s\"", u->unit);
    of_json(&b, u, h, done);
    const int rc = b.bad ? nomem() : ledger_append(l, "undo", session, ns, b.p, NULL);
    free(b.p);
    return rc;
}

/* UN-16: what begins to write, before it does; `over`, afterwards: nothing of it could be put back. */
static int begun_line(struct ledger *l, const char *session, const char *call, const struct uunit *u, bool redo, bool over, const struct uhist *h, int64_t ns) {
    struct wsb b = { 0 };
    wsb_f(&b, "\"call\":\"%s\",\"redo\":%d,", call, redo);
    if (over) wsb_f(&b, "\"over\":1,");
    wsb_f(&b, "\"round\":\"%s\",\"unit\":\"%s\",\"owner\":\"%s\",\"name\":", u->round[0] != '\0' ? u->round : call, u->what, u->owner);
    wsb_json(&b, u->name);
    of_json(&b, u, h, !redo && !over);
    const int rc = b.bad ? nomem() : ledger_append(l, "undoing", session, ns, b.p, NULL);
    free(b.p);
    return rc;
}

static int64_t wall_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
}

/* ---- one at a time (UN-16) ---- */

#define UNDOING "undoing"       /* in the record's directory: locked by an undo while its call is open, freed with its process */

/* The lock, or -1; `busy`: another undo has it. */
static int undoing(int dfd, bool *busy) {
    *busy = false;
    const int fd = openat(dfd, UNDOING, O_RDWR | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0600);
    for (int tries = 0; fd != -1; tries++) {            /* a step holds it for an instant, to see whether it is free */
        if (flock(fd, LOCK_EX | LOCK_NB) == 0) return fd;
        if (errno == EINTR) continue;
        *busy = errno == EWOULDBLOCK;
        if (!*busy || tries >= 20) break;
        nanosleep(&(struct timespec){ 0, 10 * 1000000L }, NULL);
    }
    if (!*busy) belay_err_set(BELAY_ERR_IO, errno, "cannot lock " UNDOING);
    if (fd != -1) close(fd);
    return -1;
}

bool undo_running(int dfd) {
    const int fd = openat(dfd, UNDOING, O_RDWR | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd == -1) return errno != ENOENT;
    const bool is_free = flock(fd, LOCK_EX | LOCK_NB) == 0;
    close(fd);
    return !is_free;
}

/* ---- what the agent is told (UN-15) ---- */

#define TOLD_MAX 8192
static void told_name(const char *session, char name[40]) {
    snprintf(name, 40, "undo-told-%016llx", (unsigned long long)ledger_id_hash(session));
}

char *undo_told(int dfd, const char *session) {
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

static void tell(int dfd, const char *session, const struct wsb *text) {
    if (session[0] == '\0' || text->n == 0 || text->bad) return;
    char name[40], *before = undo_told(dfd, session);
    struct wsb b = { 0 };
    told_name(session, name);
    wsb_f(&b, "%s%s", before != NULL ? before : "", text->p);
    if (!b.bad) state_write_whole(dfd, name, b.p, b.n < TOLD_MAX ? b.n : TOLD_MAX, name);
    belay_err_clear();
    free(before);
    free(b.p);
}

/* An undo that writes is not stopped halfway by a ^C: it ends when what it did is recorded (UN-16). */
static void hold_signals(bool hold) {
#ifdef SIG_BLOCK                        /* a system without signals has none to hold */
    static sigset_t before;
    sigset_t stop;
    sigemptyset(&stop);
    sigaddset(&stop, SIGINT);
    sigaddset(&stop, SIGTERM);
    sigaddset(&stop, SIGHUP);
    sigprocmask(hold ? SIG_BLOCK : SIG_SETMASK, hold ? &stop : &before, hold ? &before : NULL);
#else
    (void)hold;
#endif
}

static int run_undo(const struct undo_req *q, struct wsb *out) {
    struct scope sc;
    struct state st;
    struct ledger l;
    struct uhist h = { 0 };
    struct uunit u = { 0 };
    struct uset s = { 0 };
    struct ugit *gits = NULL;
    struct gitsrc src = { 0 };
    struct ufetch got = { 0 };
    struct wsb told = { 0 };
    size_t n_gits = 0;
    char why[200] = "", outside[PATH_MAX] = "", call[WATCH_ID_MAX + 1] = "";
    int rc = EXIT_FAILED, c;
    bool open = false, held = false, busy = false;
    int lock = -1;
    long seen = 0;
    st.dir_fd = st.cp_fd = st.lock_fd = -1;
    l.dfd = -1;
    const char *const session = q->session != NULL ? q->session : UNDO_SESSION;

    /* whether there is anything, before anything is written */
    if (scope_resolve(q->scope, &sc) == -1 || state_open(&sc, false, &st, NULL) == -1 || ledger_open(&st, false, &l) == -1) goto failed;
    if (l.dfd == -1) {
        wsb_f(out, "nothing to undo: belay has no record of this directory\n");
        rc = 0;
        goto out;
    }
    if (l.unreadable) { belay_err_set(BELAY_ERR_CORRUPT, 0, "the watch record cannot be read"); goto failed; }
    if (!q->preview && (lock = undoing(l.dfd, &busy)) == -1) {
        if (!busy) goto failed;
        wsb_f(out, "belay undid nothing: another undo is running\n");
        rc = 1;
        goto out;
    }
    if (hist_read(&l, &h) == -1) goto failed;
    const long number = h.max + 1;
    for (size_t i = 0; i < h.n; i++) if (h.s[i].to > seen) seen = h.s[i].to;
    ledger_close(&l);
    state_close(&st);
    l.dfd = st.dir_fd = st.cp_fd = st.lock_fd = -1;
    hist_free(&h);
    memset(&h, 0, sizeof h);

    /* UN-5 */
    snprintf(call, sizeof call, UNDO_CALL "%ld", number);
    struct wop ops[3];
    size_t n = 0;
    ops[n++] = (struct wop){ WOP_STEP, NULL, WSTEP_PLAIN };
    if (q->cmd != NULL) ops[n++] = (struct wop){ WOP_CLOSE_AGENT, "", 0 };
    if (!q->preview) ops[n++] = (struct wop){ WOP_STEP, call, WSTEP_BEGIN };
    if ((rc = event(q, session, ops, n, lock != -1, out)) != 0) goto out;
    open = !q->preview;
    rc = EXIT_FAILED;

    if (state_open(&sc, !q->preview, &st, NULL) == -1 || ledger_open(&st, !q->preview, &l) == -1 || hist_read(&l, &h) == -1 ||
        gitsrc_open(&st, &src) == -1) goto failed;
    for (size_t i = 0; i < l.st.n_open; i++)
        if (strcmp(l.st.open[i].id, call) != 0) {
            wsb_f(out, "belay undid nothing: a tool call is still running%s\n",
                  strcmp(l.st.open[i].session, session) != 0 ? ", in another session" : "");
            rc = 1;
            goto out;
        }
    for (;;) {
        if ((c = choose(q, &h, seen, &u, why)) == -1) goto failed;
        if (c == 0) break;
        if (gather(&st, &h, &u, l.st.cursor, &s) == -1 || (q->redo && only_meant(&st, &h, u.round, &s) == -1) || plan(&st, q, &src, &s, &gits, &n_gits) == -1) goto failed;
        /* UN-2: a turn that left everything as it was (a file's times, one written again with the same content) is
         * none. One whose changes someone has taken back since is one: said, and never an older one in its place. */
        bool some = q->redo || q->step != 0;
        for (size_t i = 0; i < s.n && !some; i++) {
            const struct upath *x = &s.v[i];
            some = x->cls != C_QUIET && (x->foreign != NULL || !(rec_same(&x->to, &x->left) || (is_index(x) && index_same(&st, &x->to, &x->left))));
        }
        if (some) break;
        for (size_t i = 0; i < h.n; i++) if (u.mine[i] || u.beside[i] || u.cut[i]) memcpy(h.s[i].by, "-", 2);
        unit_free(&u);
        set_free(&s);
        free(gits);
        memset(&s, 0, sizeof s);
        gits = NULL;
        n_gits = 0;
    }
    if (c == 0) {
        wsb_f(out, "%s\n", why);
        if (q->session != NULL && !q->redo && q->step == 0) {
            struct undo_req any = *q;
            struct uunit v = { 0 };
            any.session = NULL;
            if (choose(&any, &h, seen, &v, why) == 1) wsb_f(out, "%s, in another session, can be: belay undo --scope .\n", v.name);
            unit_free(&v);
        }
        if (!q->preview && clear_only(&st, l.st.cursor) == -1) goto failed;
        rc = 0;
        goto out;
    }
    if (!q->preview && fetch(&st, &src, &s, &got) == -1) goto failed;
    if (!q->preview) {
        hold_signals(true);
        held = true;
        if (begun_line(&l, session, call, &u, q->redo, false, &h, wall_ns()) == -1 || put_back(&st, &s, gits, n_gits) == -1) goto failed;
    }
    fetched(&st, &got);
    look_itself(&st, &s);
    unit_span(&h, &u);
    if (!head_moved_outside(&st, &u, outside)) outside[0] = '\0';
    const struct utally t = words(&st, q, &u, &s, gits, n_gits, outside, out, q->preview ? NULL : &told);
    tell(l.dfd, u.owner, &told);
    /* one of which nothing could be put back is not done: asked again, it is tried again. One that only installed
     * or built, or whose rest is not known, is: the next undo is of the turn before */
    if (!q->preview && (t.done > 0 || t.files == 0 ? undo_line(&l, session, call, &u, q->redo, &h, !t.failed, wall_ns())
                                                   : begun_line(&l, session, call, &u, q->redo, true, &h, wall_ns())) == -1)
        goto failed;
    rc = t.left > 0 ? 1 : 0;
    goto out;
failed:
    wsb_f(out, "belay: %s\n", belay_err_msg());
    rc = belay_err_code() == BELAY_ERR_INVALID ? EXIT_REFUSED : EXIT_FAILED;
    belay_err_clear();
out:
    if (st.dir_fd != -1) fetched(&st, &got);
    free(told.p);
    gitsrc_close(&src);
    set_free(&s);
    free(gits);
    unit_free(&u);
    hist_free(&h);
    ledger_close(&l);
    state_close(&st);
    if (open) {                         /* UN-4: what was done, as the undo's own call */
        const struct wop end = { WOP_STEP, call, WSTEP_FINISH };
        struct wsb said = { 0 };
        if (event(q, session, &end, 1, true, &said) != 0) wsb_f(out, "belay: the undo itself is not in the record yet; the next step has it\n");
        free(said.p);
    }
    if (lock != -1) close(lock);
    if (held) hold_signals(false);
    return out->bad ? EXIT_FAILED : rc;
}

int undo_run(const struct undo_req *q, struct wsb *out) {
    const int rc = run_undo(q, out);
    ucopy_done();
    return rc;
}

int undo_git_proof(const struct undo_req *q, bool on, struct wsb *out) {
    struct scope sc;
    struct state st;
    const struct wop step = { WOP_STEP, NULL, WSTEP_PLAIN };
    char much[24];
    size_t n = 0;
    uint64_t bytes = 0;
    int rc = EXIT_FAILED;
    st.dir_fd = st.cp_fd = st.lock_fd = -1;
    if (scope_resolve(q->scope, &sc) == -1 || state_open(&sc, false, &st, NULL) == -1) goto failed;
    if (st.dir_fd == -1) {
        wsb_f(out, "belay has no record of this directory\n");
        rc = EXIT_REFUSED;
        goto out;
    }
    state_close(&st);
    st.dir_fd = st.cp_fd = st.lock_fd = -1;
    const char *const session = q->session != NULL ? q->session : UNDO_SESSION, *const cmd = q->cmd != NULL ? q->cmd : "belay undo";
    if (state_open(&sc, true, &st, NULL) == -1 || keepgit_proof_set(&st, on) == -1) goto failed;
    if (!on) {
        keepgit_needless(&st, NULL, true, &n, &bytes);
        unlinkat(st.dir_fd, "keep/size", 0);
        undo_size(bytes, much);
        wsb_f(out, "belay keeps no copies of what git has: %s freed\n", much);
        rc = 0;
        goto out;
    }
    state_close(&st);
    st.dir_fd = st.cp_fd = st.lock_fd = -1;
    if ((rc = event(q, session, &step, 1, false, out)) != 0) return rc;
    rc = EXIT_FAILED;
    if (state_open(&sc, false, &st, NULL) == -1) goto failed;
    keepgit_needless(&st, NULL, false, &n, &bytes);
    undo_size(bytes, much);
    wsb_f(out, "belay keeps its own copies of the files git has here: %s\n", much);
    if (keepgit_bytes(&st) > 0) {
        undo_size(keepgit_bytes(&st), much);
        wsb_f(out, "%s more had no room under the limit of 1 GiB\n", much);
    }
    wsb_f(out, "If .git is deleted, an undo can still put the files back, not the history. %s%s ends this\n", cmd,
          q->cmd != NULL ? " git-proof off" : " --git-proof off");
    rc = 0;
    goto out;
failed:
    wsb_f(out, "belay: %s\n", belay_err_msg());
    rc = belay_err_code() == BELAY_ERR_INVALID ? EXIT_REFUSED : EXIT_FAILED;
    belay_err_clear();
out:
    state_close(&st);
    return out->bad ? EXIT_FAILED : rc;
}

void undo_size(uint64_t bytes, char out[24]) {
    static const char *const UNIT[] = { "bytes", "KB", "MB", "GB" };
    uint64_t whole = bytes;
    int u = 0;
    for (; whole >= 1000 && u < 3; u++) whole = (whole + 500) / 1000;
    snprintf(out, 24, "%llu %s", (unsigned long long)whole, UNIT[u]);
}

int cmd_undo(int argc, char **argv, FILE *out, FILE *err) {
    struct undo_req q = { .cmd = NULL };
    const char *proof = NULL;
    char why[256];
    for (int i = 2; i < argc; i++) {
        const char *a = argv[i];
        if (!strcmp(a, "--redo")) { q.redo = true; continue; }
        if (!strcmp(a, "--all")) { q.all = true; continue; }
        if (!strcmp(a, "--dry-run")) { q.preview = true; continue; }
        const bool scope = !strcmp(a, "--scope"), session = !strcmp(a, "--session"), step = !strcmp(a, "--step"),
                   git = !strcmp(a, "--git-proof");
        if (!scope && !session && !step && !git) {
            snprintf(why, sizeof why, "unknown option %.200s", a);
            return cli_usage(err, why);
        }
        if (i + 1 >= argc) {
            snprintf(why, sizeof why, "%s needs a value", a);
            return cli_usage(err, why);
        }
        const char *v = argv[++i];
        if ((scope && q.scope != NULL) || (session && q.session != NULL) || (step && q.step != 0) || (git && proof != NULL)) {
            snprintf(why, sizeof why, "%s given twice", a);
            return cli_usage(err, why);
        }
        if (scope) q.scope = v;
        else if (session) q.session = v;
        else if (git) {
            if (strcmp(v, "on") != 0 && strcmp(v, "off") != 0) return cli_usage(err, "--git-proof takes on or off");
            proof = v;
        }
        else if (strlen(v) > 9 || v[0] == '\0' || strspn(v, "0123456789") != strlen(v) || (q.step = strtol(v, NULL, 10)) == 0)
            return cli_usage(err, "--step needs a step's number, as the receipt gives it");
    }
    if (q.scope == NULL) return cli_usage(err, "--scope DIR is required");
    if (q.session != NULL && !ledger_id_valid(q.session)) return cli_usage(err, "--session needs an id: printable, no spaces, at most 96 bytes");
    if (q.redo && (q.step != 0 || q.all)) return cli_usage(err, "--redo takes back the last undo, whole: not with --step or --all");
    if (proof != NULL && (q.redo || q.all || q.preview || q.step != 0 || q.session != NULL))
        return cli_usage(err, "--git-proof undoes nothing: with --scope alone");
    struct wsb text = { 0 };
    const int rc = proof != NULL ? undo_git_proof(&q, strcmp(proof, "on") == 0, &text) : undo_run(&q, &text);
    fputs(text.p != NULL && !text.bad ? text.p : "", rc <= 1 ? out : err);
    free(text.p);
    return rc;
}
