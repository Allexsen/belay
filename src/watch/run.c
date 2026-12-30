#define _GNU_SOURCE
#include "watch/lost.h"
#include "watch/show.h"
#include "watch/whose.h"
#include "watch/run.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "belay/diff.h"
#include "belay/error.h"
#include "belay/hash.h"
#include "belay/interp.h"
#include "belay/json.h"
#include "belay/manifest.h"
#include "cli/cli.h"
#include "cli/cli_internal.h"
#include "cli/delta.h"
#include "cli/gitclass.h"
#include "cli/receipt.h"
#include "cli/state.h"
#include "interp/gitfmt.h"
#include "policy/pytests.h"
#include "watch/bigadd.h"
#include "watch/commits.h"
#include "watch/contents.h"
#include "watch/gitruns.h"
#include "watch/installs.h"
#include "watch/keys.h"
#include "watch/ledger.h"
#include "watch/sysflag.h"
#include "watch/sysreceipt.h"
#include "watch/undo.h"
#include "watch/undo_apply.h"

#define RED "\xf0\x9f\x94\xb4"
#define NS_PER_DAY (86400LL * 1000000000LL)

void (*watch_stage_hook)(const char *stage) = NULL;
int64_t (*watch_clock)(void) = NULL;
long watch_second_ms = WATCH_SECOND_S * 1000;
long watch_deadline_s = WATCH_DEADLINE_S;
bool watch_withhold_go = false;
long watch_progress_ms = 10000;
long watch_git_ms = 10000;

static int64_t now_ns(void) {
    if (watch_clock != NULL) return watch_clock();
    struct timespec t;
    clock_gettime(CLOCK_REALTIME, &t);
    return (int64_t)t.tv_sec * 1000000000LL + t.tv_nsec;
}

static void hhmm(int64_t ns, char out[6]) {
    const time_t t = (time_t)(ns / 1000000000LL);
    struct tm tm;
    localtime_r(&t, &tm);
    strftime(out, 6, "%H:%M", &tm);
}

bool watch_too_wide(const char *resolved) {
    if (strcmp(resolved, "/") == 0) return true;
    const char *home = getenv("HOME");
    char real[PATH_MAX];
    if (home == NULL || home[0] != '/' || realpath(home, real) == NULL) return false;
    const size_t n = strlen(resolved);
    return strncmp(real, resolved, n) == 0 && (real[n] == '\0' || real[n] == '/');
}

/* ---- the pipe between the worker and the supervisor ---- */

#ifdef __wasi__
/* WA-C7 (test/expect/platform-wasi.md): WASI preview 1 has no child process
 * and no pipe. The worker runs in the command's own process, to its end, with
 * no deadline; what it says is kept here, and the supervisor's reading of it
 * (drain) reads it from here once the worker is done. */
static struct { char *p; size_t n, cap, at; bool bad; } wasi_msgs;

static int wasi_put(const char *p, size_t n) {
    if (wasi_msgs.bad) return -1;
    if (wasi_msgs.n + n > wasi_msgs.cap) {
        const size_t c = (wasi_msgs.n + n) * 2;
        char *q = realloc(wasi_msgs.p, c);
        if (q == NULL) { wasi_msgs.bad = true; return -1; }
        wasi_msgs.p = q;
        wasi_msgs.cap = c;
    }
    if (n > 0) memcpy(wasi_msgs.p + wasi_msgs.n, p, n);
    wasi_msgs.n += n;
    return 0;
}
#endif

/* worker -> supervisor: a tag, a length, the bytes.
 *   S  a stage reached           C  may I commit? (then the worker waits for one byte)
 *   O  the lines                 X  done: the exit status as one byte */
static int msg(int fd, char tag, const char *p, size_t n) {
    char head[5] = { tag, (char)(n >> 24), (char)(n >> 16), (char)(n >> 8), (char)n };
#ifdef __wasi__
    (void)fd;
    return wasi_put(head, sizeof head) == -1 || wasi_put(p, n) == -1 ? -1 : 0;
#endif
    size_t w = 0;
    while (w < sizeof head) {
        const ssize_t k = write(fd, head + w, sizeof head - w);
        if (k == -1 && errno == EINTR) continue;
        if (k <= 0) return -1;
        w += (size_t)k;
    }
    w = 0;
    while (w < n) {
        const ssize_t k = write(fd, p + w, n - w);
        if (k == -1 && errno == EINTR) continue;
        if (k <= 0) return -1;
        w += (size_t)k;
    }
    return 0;
}

/* ---- the worker ---- */

struct pending {
    char type[8];               /* "step", "mark", "close" */
    struct wstep *step;         /* for a step */
    char *section;              /* its section of the receipt, or NULL */
    size_t section_len;
    char mark[WATCH_ID_MAX + 1];        /* for a mark: its name */
    char *body;                 /* for an access: its line's own members */
    struct wstate snap;         /* the state after it */
};

struct wctx {
    const struct wreq *q;
    int to_sup, from_sup;
    struct state st;
    struct ledger l;
    int64_t now;
    bool readonly;              /* `belay watch summary`: no lock is held, nothing is written */
    struct pending *pend;       /* WATCH_OPS_MAX of them */
    size_t n_pend;
    size_t written;             /* how many of them are on disk: past the first, the event cannot be undone */
    bool dirty;                 /* the state changed since the last pending line */
    struct wsb out;
    size_t dropped;             /* calls and markers of sessions that ended without saying so (TL-15) */
    const char *stage;
    /* a system watch's (watch-system.md WS-2, WS-3a to WS-3c) */
    struct wstate found;        /* the state as the last commit left it */
    struct wstate before;       /* the state before the first step since then, what was closed before it closed (WR-2) */
    bool stepping;              /* there is one */
    int status;                 /* the worker's exit status when not 0 by failure (a refusal) */
    bool starting;              /* `watch start`: its step's checkpoint is the watch's first */
    bool walk_died;             /* a walk was under way and no worker held the lock */
    bool walked;                /* this run began a walk */
    int64_t walk_began;
    int64_t walk_from_ns;       /* the time of the checkpoint its step diffs against */
    bool parked;                /* the supervisor left: this run's step is written, its line waits for the next step */
    bool troubles_only;         /* receipt, stop: their step says only its troubles */
    struct wsb tail;            /* lines after the steps': start's opening lines, the receipt */
    struct wsb read;            /* AC-3's, after the step's */
};

static void stage(struct wctx *x, const char *name) {
    x->stage = name;
    msg(x->to_sup, 'S', name, strlen(name));
    if (watch_stage_hook != NULL) watch_stage_hook(name);
}

/* belay_err as text for a line, escaped as the receipt escapes; cleared. */
static void err_text(char *buf, size_t cap) {
    char *e = receipt_escaped(belay_err_msg(), strlen(belay_err_msg()));
    snprintf(buf, cap, "%s", e != NULL ? e : "out of memory");
    free(e);
    belay_err_clear();
}

static struct wcall *open_find(struct wstate *s, const char *id) {
    for (size_t i = 0; i < s->n_open; i++)
        if (strcmp(s->open[i].id, id) == 0) return &s->open[i];
    return NULL;
}

static void open_remove(struct wstate *s, size_t i) {
    memmove(&s->open[i], &s->open[i + 1], (s->n_open - i - 1) * sizeof s->open[0]);
    s->n_open--;
}

/* TM-4: the calls and markers of a session that has fired nothing for a
 * day are dropped: it died. The session firing now is alive, whatever its
 * calls' age: its own are kept, and their day starts again from this event
 * (review of #132, 4: a turn longer than a day lost its marker). */
static void drop_stale(struct wctx *x) {
    struct wstate *s = &x->l.st;
    const char *me = x->q->session;
    for (size_t i = s->n_open; i-- > 0;) {
        if (strcmp(s->open[i].session, me) == 0) {
            /* Kept with whatever line this event writes. An event that writes
             * none (a batch that closes nothing) gets one for it only once the
             * renewal is an hour due: the session has fired, and that must be
             * on record before another session could take it for dead. */
            if (x->now - s->open[i].ns > NS_PER_DAY / 24) x->dirty = true;
            s->open[i].ns = x->now;
        } else if (x->now - s->open[i].ns > NS_PER_DAY) {
            open_remove(s, i);
            x->dropped++;
            x->dirty = true;
        }
    }
    for (size_t i = s->n_sess; i-- > 0;) {        /* LN-12's starts likewise */
        if (strcmp(s->sess[i].session, me) == 0) {
            if (x->now - s->sess[i].seen_ns > NS_PER_DAY / 24) x->dirty = true;
            s->sess[i].seen_ns = x->now;
        } else if (x->now - s->sess[i].seen_ns > NS_PER_DAY) {
            memmove(&s->sess[i], &s->sess[i + 1], (s->n_sess - i - 1) * sizeof s->sess[0]);
            s->n_sess--;
            x->dirty = true;
        }
    }
    for (size_t i = s->n_marks; i-- > 0;) {
        if (strcmp(s->marks[i].session, me) == 0) {
            if (x->now - s->marks[i].seen_ns > NS_PER_DAY / 24) x->dirty = true;
            s->marks[i].seen_ns = x->now;
        } else if (x->now - s->marks[i].seen_ns > NS_PER_DAY) {
            memmove(&s->marks[i], &s->marks[i + 1], (s->n_marks - i - 1) * sizeof s->marks[0]);
            s->n_marks--;
            x->dirty = true;
        }
    }
}

/* ---- the steps killed at the deadline (TM-3) ----
 *
 * One file a session in the record's directory, a line for each: when its event began and when it was killed. It is
 * written by the one who killed it and without the lock, which the next step has by then; and it goes when a step of the
 * session is on record. */

static void slow_name(const char *session, char name[40]) {
    snprintf(name, 40, "slow-%016llx", (unsigned long long)ledger_id_hash(session));
}

/* `dir`: the record's directory, as the worker named it. */
static void slow_note(const char *dir, const char *session, int64_t began, int64_t killed) {
    char name[40], path[PATH_MAX + 140], line[64];
    slow_name(session, name);
    snprintf(path, sizeof path, "%s/%s", dir, name);
    const int fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0600);
    if (fd == -1) return;
    const int n = snprintf(line, sizeof line, "%lld %lld\n", (long long)began, (long long)killed);
    if (write(fd, line, (size_t)n) != n) { /* not counted: the step says all the same that it was killed */ }
    close(fd);
}

/* Until when the session's steps capture nothing; 0: they do. `dir` is the record's directory in the directory dfd, or its
 * own path. *over, when not NULL: when the first of those killed in a row began, when they were enough for a back-off,
 * over by now or not; else 0. */
static int64_t slow_until(int dfd, const char *dir, const char *session, int64_t now, int64_t *over) {
    char name[40], path[PATH_MAX + 140], buf[8192];
    if (over != NULL) *over = 0;
    slow_name(session, name);
    snprintf(path, sizeof path, "%s/%s", dir, name);
    const int fd = dfd == -1 ? -1 : openat(dfd, path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd == -1) return 0;
    const off_t size = lseek(fd, 0, SEEK_END);
    if (size < 0 || lseek(fd, size < (off_t)sizeof buf ? 0 : size - (off_t)sizeof buf + 1, SEEK_SET) == -1) { close(fd); return 0; }
    const ssize_t n = read(fd, buf, sizeof buf - 1);
    close(fd);
    buf[n > 0 ? n : 0] = '\0';
    long in_a_row = 0;
    int64_t last = 0, first = 0;
    for (char *p = buf, *nl; (nl = strchr(p, '\n')) != NULL; p = nl + 1) {
        long long began, killed;
        if (sscanf(p, "%lld %lld", &began, &killed) != 2) continue;
        if (killed < last - 60 * 1000000000LL) in_a_row = 0;            /* the clock was set back: from here on by the new one */
        else if (began < last) continue;                                /* it waited behind the one before */
        if (in_a_row++ == 0) first = began;
        last = killed;
    }
    if (over != NULL && in_a_row >= WATCH_BACKOFF) *over = first;
    const int64_t until = last + WATCH_BACKOFF_S * 1000000000LL;
    return in_a_row >= WATCH_BACKOFF && now >= last && now < until ? until : 0;
}

/* ---- .belay-donttouch as the checkpoint holds it (DT-1) ---- */

enum { DT_NONE, DT_OK, DT_UNREADABLE, DT_TOO_LARGE };

/* The stored copy of the file `name` (nl bytes) at checkpoint `id`, at
 * most `max` bytes: DT_OK with its bytes (malloc'd), DT_NONE when the
 * checkpoint has no such file, DT_UNREADABLE or DT_TOO_LARGE with `why`.
 * -1 with belay_err when the manifest cannot be read. */
static int stored_copy(const struct state *st, long id, const char *name, size_t nl, size_t max, char **bytes,
                       size_t *len, char *why, size_t cap) {
    struct manifest_file mf;
    struct belay_manifest_reader *r = NULL;
    if (manifest_acquire(st, id, &mf) == -1) return -1;
    if (belay_manifest_open(mf.path, &r) == -1) {
        manifest_release(&mf);
        return -1;
    }
    int rc = DT_NONE;
    const struct belay_manifest_header *h = belay_manifest_header(r);
    for (size_t i = 0; i < h->n_excluded; i++)
        if (h->excluded[i].path_len == nl && memcmp(h->excluded[i].path, name, nl) == 0) {
            snprintf(why, cap, "it is excluded");
            rc = DT_UNREADABLE;
        }
    static struct belay_entry e;
    int got;
    while (rc == DT_NONE && (got = belay_manifest_next(r, &e)) == 1) {
        const int c = memcmp(e.path, name, e.path_len < nl ? e.path_len : nl);
        if (c > 0 || (c == 0 && e.path_len > nl)) {
            /* past it in path order -- unless it is one of its own children, which a file has none of */
            if (!(c == 0 && e.path[nl] == '/')) break;
            continue;
        }
        if (c < 0 || e.path_len != nl) continue;
        if (e.type != BELAY_T_REG) {
            snprintf(why, cap, "it is not a regular file");
            rc = DT_UNREADABLE;
        } else if (e.size > max) {      /* DT-4: a limit passed is an invalid file, not an unreadable one */
            snprintf(why, cap, "the file is over %zu bytes", max);
            rc = DT_TOO_LARGE;
        } else if (!e.has_stored) {
            snprintf(why, cap, e.writer_open ? "a writer has it open" : "no stored copy");
            rc = DT_UNREADABLE;
        } else {
            struct belay_content *c = NULL;         /* checked against its sha256 as it is read */
            unsigned char *p = NULL;
            size_t n = 0;
            if (belay_content_open(st->store, &c) == -1 || belay_content_get(c, e.stored_hex, max, &p, &n) == -1) p = NULL;
            belay_content_close(c);
            if (p == NULL) {
                snprintf(why, cap, "its stored copy cannot be read");
                rc = DT_UNREADABLE;
            } else if (memchr(p, '\0', n) != NULL) {
                free(p);
                snprintf(why, cap, "it holds a NUL byte");
                rc = DT_UNREADABLE;
            } else {
                *bytes = (char *)p;                 /* a NUL after them */
                *len = n;
                rc = DT_OK;
            }
        }
        break;
    }
    belay_manifest_close(r);
    manifest_release(&mf);
    belay_err_clear();
    return rc;
}

static int donttouch_read(const struct state *st, long id, char **bytes, size_t *len, char *why, size_t cap) {
    return stored_copy(st, id, ".belay-donttouch", 16, DT_FILE_MAX, bytes, len, why, cap);
}

/* The list in force by the ledger's state into *list; false when there is
 * none (or its file is gone, which is said by the caller). */
static bool list_in_force(const struct ledger *l, struct dtlist *list) {
    memset(list, 0, sizeof *list);
    if (l->st.list[0] == '\0') return false;
    size_t n;
    char *b = ledger_list_read(l, l->st.list, &n), why[96];
    if (b == NULL) return false;
    const bool ok = dtlist_parse(b, n, list, why, sizeof why) == 0;
    free(b);
    return ok;
}

/* DT-5 and DT-6 for the checkpoint a step has just written: *fresh is the
 * new list where a valid file differs from the list in force (both apply
 * in this step), or the list in force could not be read back; the state takes the new list, or keeps the old one and
 * the trouble. 0, or -1 with belay_err. */
static int donttouch_step(struct wctx *x, long id, struct wstep *s, bool have_old, struct dtlist *fresh, bool *have_fresh) {
    char *bytes = NULL, why[96] = "", trouble[200] = "";
    size_t len = 0;
    struct wstate *st = &x->l.st;
    *have_fresh = false;
    const int r = donttouch_read(&x->st, id, &bytes, &len, why, sizeof why);
    if (r == -1) return -1;
    const char *tail = st->list[0] != '\0' ? "the previous list stays in force" : "no list is in force";
    if (r == DT_NONE) {
        st->list[0] = '\0';
    } else if (r == DT_TOO_LARGE) {
        snprintf(trouble, sizeof trouble, ".belay-donttouch: %s; %s", why, tail);
    } else if (r == DT_UNREADABLE) {
        snprintf(trouble, sizeof trouble, "could not read .belay-donttouch: %s; %s", why, tail);
    } else {
        char hex[65], bad[96];
        if (dtlist_parse(bytes, len, fresh, bad, sizeof bad) == -1) {
            snprintf(trouble, sizeof trouble, ".belay-donttouch: %s; %s", bad, tail);
        } else if (ledger_list_write(&x->l, bytes, len, hex) == -1) {
            dtlist_free(fresh);
            free(bytes);
            return -1;
        } else if (strcmp(hex, st->list) != 0 || !have_old) {       /* new, or its kept copy was gone */
            *have_fresh = true;
            snprintf(st->list, sizeof st->list, "%s", hex);
        } else {
            dtlist_free(fresh);
        }
    }
    free(bytes);
    /* said in the step where it arises or changes; while it lasts, in every summary */
    if (trouble[0] != '\0' && strcmp(trouble, st->list_trouble) != 0 && wstep_add_trouble(s, "%s", trouble) == -1) {
        belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
        return -1;
    }
    snprintf(st->list_trouble, sizeof st->list_trouble, "%s", trouble);
    return 0;
}

/* ---- a step ---- */

static int add_flag(struct wstep *s, const struct wflag *f) {
    struct wflag *q = realloc(s->flags, (s->n_flags + 1) * sizeof *q);
    if (q == NULL) return -1;
    s->flags = q;
    s->flags[s->n_flags++] = *f;
    return 0;
}

static int add_commits(void *s, struct wflag *f) { return add_flag(s, f); }

static int nomem(void) {
    belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
    return -1;
}

/* LN-10: a git_commits_added event without a count for the repository at
 * the top, kept until its branch's reflog is read. */
struct gitlead { char branch[GIT_NAME_MAX + 1], to[65]; bool have; };

/* The paths a flag row or a flagged event names: listed in the receipt
 * even under .git/ (LN-10), as bytes. Sorted before the receipt is made.
 * unmatched: a flagged event named a path that could not be read back (or
 * cut its list), so nothing under .git/ folds. */
struct named { char **p; size_t n, cap; bool unmatched; };

static int named_add(struct named *v, const char *s, size_t len) {
    if (v->n == v->cap) {
        const size_t c = v->cap ? v->cap * 2 : 16;
        char **q = realloc(v->p, c * sizeof *q);
        if (q == NULL) return -1;
        v->p = q;
        v->cap = c;
    }
    char *d = malloc(len + 1);
    if (d == NULL) return -1;
    memcpy(d, s, len);
    d[len] = '\0';
    v->p[v->n++] = d;
    return 0;
}

static int named_cmp(const void *a, const void *b) { return strcmp(*(char *const *)a, *(char *const *)b); }

/* ---- put back (LN-12 to LN-14) ---- */

struct span { struct wstep *steps; size_t n, cap; bool bad; };
static int span_line(void *ctx, const struct jval *line, const char *type);

/* A step's look at its session's start: that checkpoint's entries and the
 * step's after entries, both read forward as the diff's records arrive */
struct putctx {
    bool on;
    const struct wsess *e;
    struct cli_cursor start, after;
    size_t kept;                        /* bytes of paths the line keeps (WATCH_PUT_MAX) */
    struct wback *back;                 /* the files put back, in the diff's path order, until left_steps */
    size_t n_back, cap_back;
    const char *after_path;             /* the step's after manifest, for LN-20 */
    struct wsrc { uint64_t size; const char *ext; char sha[65]; } *src;     /* its test sources, once asked for */
    size_t n_src;
    bool have_src;
};

/* A file put back whose step (LN-12's K) is still to be found: its start
 * content, and where its flag and its place on the line are */
struct wback {
    char *path;
    size_t len;
    uint64_t size;
    char sha[65];
    bool sealed, done;
    long k;
    size_t flag, put;                   /* in the step's flags; in its puts, SIZE_MAX when counted only */
};

void (*watch_back_read)(void);

static int pcmp(const char *a, size_t al, const char *b, size_t bl) {
    const int c = memcmp(a, b, al < bl ? al : bl);
    return c ? c : (al > bl) - (al < bl);
}

/* The same content: regular files, each read whole and stable, the same size and sha256 */
static bool same_content(const struct belay_entry *a, const struct belay_entry *b) {
    return a->type == BELAY_T_REG && b->type == BELAY_T_REG && a->has_hash && b->has_hash && !a->unverified &&
           !b->unverified && !a->unstable && !b->unstable && !a->writer_open && !b->writer_open &&
           a->sealed == b->sealed && a->size == b->size && strcmp(a->sha256_hex, b->sha256_hex) == 0;
}

static bool start_content(const struct belay_entry *e, const struct wback *u) {
    return e->type == BELAY_T_REG && e->has_hash && !e->unverified && !e->unstable && !e->writer_open &&
           e->sealed == u->sealed && e->size == u->size && strcmp(e->sha256_hex, u->sha) == 0;
}

/* One earlier step's diff, read once for every file still without its K:
 * both are in path order. A record that took the file from its start content
 * gives it; one with no before (removed) is looked up in the checkpoint the
 * step began from, also read forward, and when that is gone the file's K is
 * not known. The number of files settled; -1 when the diff is gone. */
static long left_step(struct wctx *x, struct putctx *pc, const struct wstep *w) {
    char d[PATH_MAX + 200];
    snprintf(d, sizeof d, "%s/checkpoints/%ld/diff-from-%ld.ndjson", x->st.dir, w->to, w->from);
    FILE *in = fopen(d, "r");
    if (in == NULL) return -1;
    if (watch_back_read != NULL) watch_back_read();
    struct manifest_file mf = { .temporary = false };
    struct cli_cursor from = { 0 };
    int have_from = 0;                          /* 1 open, -1 gone */
    static char path[4096];
    char *line = NULL;
    size_t cap = 0, len, i = 0;
    ssize_t got;
    long settled = 0;
    while (i < pc->n_back && (got = getline(&line, &cap, in)) > 0) {
        struct jval v;
        if (jsonr_parse(line, (size_t)got, &v) == -1) { belay_err_clear(); continue; }
        if (v.t == J_OBJ && jget(&v, "outcome") != NULL && receipt_record_path(&v, path, sizeof path, &len) == 0) {
            while (i < pc->n_back && pcmp(pc->back[i].path, pc->back[i].len, path, len) < 0) i++;
            struct wback *u = i < pc->n_back ? &pc->back[i] : NULL;
            if (u != NULL && !u->done && pcmp(u->path, u->len, path, len) == 0) {
                const struct jval *b = jget(&v, "before");
                if (b != NULL && b->t == J_OBJ && jget(b, "sha256") != NULL) {
                    /* no size when it did not change: the hash alone says */
                    if (strcmp(jstr(b, "sha256"), u->sha) == 0 &&
                        (jget(b, "size") == NULL || jint(b, "size", -1) == (int64_t)u->size)) {
                        u->k = w->num;
                        u->done = true;
                    }
                } else {
                    if (have_from == 0) {
                        have_from = state_check_manifest(&x->st, w->from) == 0 && manifest_acquire(&x->st, w->from, &mf) == 0 &&
                                    belay_manifest_open(mf.path, &from.r) == 0 ? 1 : -1;
                    }
                    if (have_from == -1) {
                        u->done = true;
                    } else {
                        const struct belay_entry *e = cli_entry_of(&from, path, len);
                        if (e != NULL && start_content(e, u)) { u->k = w->num; u->done = true; }
                    }
                }
                settled += u->done;
            }
        }
        jsonr_free(&v);
    }
    free(line);
    fclose(in);
    belay_manifest_close(from.r);
    manifest_release(&mf);
    belay_err_clear();
    return settled;
}

/* LN-12's K for every file the step put back: the number of the session's
 * newest step whose diff took the path from its start content; 0 when that
 * diff is gone or no step did. Then the flags' words. */
static int left_steps(struct wctx *x, struct putctx *pc, struct wstep *s) {
    if (pc->n_back == 0) return 0;
    char (*days)[11];
    size_t n_days;
    struct span sp = { 0 };
    int rc = ledger_days(&x->l, &days, &n_days);
    if (rc == 0) {
        for (size_t i = 0; i < n_days && rc == 0; i++) {
            const int c = strcmp(days[i], pc->e->day);
            if (c >= 0) rc = ledger_read(&x->l, days[i], c == 0 ? pc->e->off : 0, span_line, &sp);
        }
        free(days);
    }
    size_t left = pc->n_back;
    for (size_t i = sp.n; rc == 0 && !sp.bad && i-- > 0 && left > 0;) {
        const struct wstep *w = &sp.steps[i];
        if (strcmp(w->session, x->q->session) != 0 || w->num <= 0 || w->from <= 0) continue;
        const long n = left_step(x, pc, w);
        if (n == -1) break;                     /* gone: not known */
        left -= (size_t)n;
    }
    belay_err_clear();
    for (size_t i = 0; i < sp.n; i++) wstep_free(&sp.steps[i]);
    free(sp.steps);
    for (size_t i = 0; i < pc->n_back; i++) {
        const struct wback *u = &pc->back[i];
        struct wflag *f = &s->flags[u->flag];
        if (f->kind != WK_PUTBACK) {                    /* FK-0c's: the receipt says it was put back */
            if (u->put != SIZE_MAX) s->puts[u->put].k = u->k;
            continue;
        }
        const size_t tc = strlen(f->text) + 64;
        char *text = malloc(tc);
        if (text == NULL) return nomem();
        if (u->k > 0) snprintf(text, tc, "%s put back (as before step %ld)", f->text, u->k);
        else snprintf(text, tc, "%s put back (as at the start)", f->text);
        free(f->text);
        f->text = text;
        if (u->put != SIZE_MAX) s->puts[u->put].k = u->k;
    }
    return 0;
}

static void back_free(struct putctx *pc) {
    for (size_t i = 0; i < pc->n_back; i++) free(pc->back[i].path);
    free(pc->back);
    pc->back = NULL;
    free(pc->src);
    pc->src = NULL;
    pc->n_src = 0;
    pc->n_back = pc->cap_back = 0;
}

bool watch_touched(const struct belay_entry *b, const struct belay_entry *a) {
    if (!same_content(b, a) || b->raced || a->raced || b->mode != a->mode || b->uid != a->uid || b->gid != a->gid ||
        b->nlink != a->nlink || b->dev != a->dev || b->has_iflags != a->has_iflags ||
        (b->has_iflags && b->iflags != a->iflags) || b->xattrs_unknown || a->xattrs_unknown ||
        b->has_caps != a->has_caps || (b->has_caps && strcmp(b->caps_hex, a->caps_hex) != 0) ||
        b->has_xattrs != a->has_xattrs || (b->has_xattrs && strcmp(b->xattrs_sha256_hex, a->xattrs_sha256_hex) != 0) ||
        b->ctime_ns == 0 || a->ctime_ns == 0)           /* no ctime recorded: nothing is said */
        return false;
    return b->ctime_ns != a->ctime_ns || b->ino != a->ino;
}

/* LN-15: a metadata change of a test file, or of a path a kind flags (not
 * only notes), that the step's two entries prove a touch: the flag `*f`
 * becomes FK-0a's (1). `r` is flag_record's answer. FK-4 flags no entry
 * watch_touched passes: its mode, flags and capabilities are as before. */
static int touched(struct cli_modes *m, const char *p, size_t n, const char *word, int r, struct wflag *f) {
    if (strcmp(word, "metadata changed") != 0 || (r == 1 && f->note) ||
        (r == 0 && !test_file(p, n)))
        return r;
    const struct belay_entry *b = cli_entry_of(&m->side[0], p, n), *a = cli_entry_of(&m->side[1], p, n);
    if (b == NULL || a == NULL || !watch_touched(b, a)) return r;
    if (r == 1 && f->soft) {                    /* SH-7: a modification of it would only be noted */
        free(f->text);
        *f = (struct wflag){ 0 };
        return 0;
    }
    char *shown = flag_shown(p, n);
    const size_t tc = (shown != NULL ? strlen(shown) : 0) + 32;
    char *text = shown != NULL ? malloc(tc) : NULL;
    if (text == NULL) { free(shown); return -1; }
    snprintf(text, tc, "%s touched (content as before)", shown);
    free(shown);
    if (r == 1) free(f->text);
    *f = (struct wflag){ .kind = WK_TOUCHED, .note = false, .text = text, .path_len = strlen(text) - (sizeof " touched (content as before)" - 1), .path = path_id(p, n) };
    return 1;
}

static bool whole(const struct belay_entry *e) {
    return e->type == BELAY_T_REG && e->has_hash && !e->unverified && !e->unstable && !e->writer_open;
}

/* LN-20: whether the step's after checkpoint has a test source with this
 * extension (test_source's own string) and content: 1, 0, or -1. Its test
 * sources are read once a step, and only when one was removed. */
static int moved_to(struct putctx *pc, const char *ext, uint64_t size, const char *sha) {
    if (!pc->have_src) {
        struct belay_manifest_reader *r;
        const struct belay_entry *e;
        int got;
        if (belay_manifest_open(pc->after_path, &r) == -1) return -1;
        size_t cap = 0;
        while ((got = belay_manifest_next_ref(r, &e)) == 1) {
            const char *x;
            if (!whole(e) || !test_source(e->path, e->path_len, &x)) continue;
            if (pc->n_src == cap) {
                cap = cap ? cap * 2 : 64;
                struct wsrc *q = realloc(pc->src, cap * sizeof *q);
                if (q == NULL) { belay_manifest_close(r); return nomem(); }
                pc->src = q;
            }
            struct wsrc *w = &pc->src[pc->n_src++];
            w->size = e->size;
            w->ext = x;
            memcpy(w->sha, e->sha256_hex, sizeof w->sha);
        }
        belay_manifest_close(r);
        if (got == -1) return -1;
        pc->have_src = true;
    }
    for (size_t i = 0; i < pc->n_src; i++)
        if (pc->src[i].size == size && pc->src[i].ext == ext && strcmp(pc->src[i].sha, sha) == 0) return 1;
    return 0;
}

/* LN-20: a change no kind took (`r` 0) of a test source the session's start
 * has and that was not empty there: removed and not moved, or emptied, the
 * flag `*f` is FK-0b's (1). -1 with belay_err set. */
static int test_gone(struct putctx *pc, struct cli_modes *m, const char *p, size_t n, const char *word, int r, struct wflag *f) {
    const char *ext;
    const bool removed = strcmp(word, "removed") == 0;
    if (r != 0 || !pc->on || (!removed && strcmp(word, "modified") != 0) || !test_source(p, n, &ext)) return r;
    const struct belay_entry *st = cli_entry_of(&pc->start, p, n), *b = cli_entry_of(&m->side[0], p, n);
    if (st == NULL || st->type != BELAY_T_REG || st->size == 0 || b == NULL || b->type != BELAY_T_REG) return 0;
    if (removed) {
        const int moved = whole(b) && b->size > 0 ? moved_to(pc, ext, b->size, b->sha256_hex) : 0;
        if (moved != 0) return moved == 1 ? 0 : -1;
    } else {
        const struct belay_entry *a = cli_entry_of(&pc->after, p, n);
        if (b->size == 0 || a == NULL || a->type != BELAY_T_REG || a->size != 0) return 0;
    }
    char *shown = flag_shown(p, n);
    const size_t tc = (shown != NULL ? strlen(shown) : 0) + 32;
    char *text = shown != NULL ? malloc(tc) : NULL;
    if (text == NULL) { free(shown); return nomem(); }
    snprintf(text, tc, "%s %s (test file)", shown, removed ? "removed" : "emptied");
    free(shown);
    *f = (struct wflag){ .kind = WK_TEST, .note = false, .text = text, .path_len = strlen(text) - (sizeof " removed (test file)" - 1), .path = path_id(p, n) };
    return 1;
}

/* A record of a step whose after content is its session's start content
 * again: the flag `*f` becomes LN-12's (1), the caller's next to add, its
 * text the path alone until left_steps; and the file is kept for the
 * receipt. `r` is flag_record's answer; FK-4's flag stays (0 or 1 as it was). */
static int put_back(struct putctx *pc, struct wstep *s, const char *p, size_t n, const char *word,
                    int r, struct wflag *f) {
    if (!pc->on || (r == 1 && f->kind == WK_PRIVILEGE) ||
        (strcmp(word, "added") != 0 && strcmp(word, "modified") != 0 && strcmp(word, "type changed") != 0))
        return r;
    const struct belay_entry *st = cli_entry_of(&pc->start, p, n), *af = cli_entry_of(&pc->after, p, n);
    if (st == NULL || af == NULL || !same_content(st, af)) return r;
    if (pc->n_back == pc->cap_back) {
        const size_t c = pc->cap_back ? pc->cap_back * 2 : 16;
        struct wback *q = realloc(pc->back, c * sizeof *q);
        if (q == NULL) return -1;
        pc->back = q;
        pc->cap_back = c;
    }
    struct wback *w = &pc->back[pc->n_back];
    *w = (struct wback){ .path = malloc(n), .len = n, .size = st->size, .sealed = st->sealed, .flag = s->n_flags, .put = SIZE_MAX };
    if (w->path == NULL) return -1;
    memcpy(w->path, p, n);
    memcpy(w->sha, st->sha256_hex, 65);
    pc->n_back++;
    char *shown = flag_shown(p, n);
    if (shown == NULL) return -1;
    const bool red = (r == 1 && !(f->soft && f->note)) || test_file(p, n);
    if (r == 1) free(f->text);
    *f = (struct wflag){ .kind = WK_PUTBACK, .note = !red, .text = shown, .path_len = strlen(shown), .path = path_id(p, n) };
    if (pc->kept + n > WATCH_PUT_MAX) {
        s->puts_cut++;
        return 1;
    }
    struct wput *q = realloc(s->puts, (s->n_puts + 1) * sizeof *q);
    if (q == NULL) return -1;
    s->puts = q;
    struct wput *u = &s->puts[s->n_puts];
    if ((u->path = malloc(n)) == NULL) return -1;
    memcpy(u->path, p, n);
    u->len = n;
    u->k = 0;
    u->size = st->size;
    memcpy(u->sha, st->sha256_hex, 65);
    w->put = s->n_puts++;
    pc->kept += n;
    return 1;
}

/* BR-L7: whether the file, as it is after the step, has a line that `site` runs; one that cannot be read is taken to. */
struct runsctx { const struct state *st; struct cli_modes *m; };
#define PTH_MAX (1u << 20)
static bool runs_code(void *ctx, const char *path, size_t len) {
    const struct runsctx *c = ctx;
    const struct belay_entry *e = cli_entry_of(&c->m->side[1], path, len);
    size_t n;
    char *p = content_text(e != NULL ? content_now(c->st->scope.path, path, e) : -1, PTH_MAX, &n);
    bool runs = p == NULL;
    bool begins = true;                                 /* nothing but spaces since the line did */
    for (size_t i = 0; !runs && i < n; i++) {
        runs = begins && n - i > 6 && memcmp(p + i, "import", 6) == 0 && (p[i + 6] == ' ' || p[i + 6] == '\t');
        const unsigned char c = (unsigned char)p[i];
        begins = c < 0x20 || c > 0x7e || (begins && c == ' ');
    }
    free(p);
    return runs;
}

/* BR-L8: whether the step gave the file a script its package manager runs by itself on an install. */
static bool installs(void *ctx, const char *path, size_t len) {
    const struct runsctx *c = ctx;
    const struct belay_entry *a = cli_entry_of(&c->m->side[0], path, len), *b = cli_entry_of(&c->m->side[1], path, len);
    if (b == NULL || b->type != BELAY_T_REG || b->size > SCRIPTS_MAX) return true;
    if (a != NULL && content_whole(a) && content_whole(b) && strcmp(a->sha256_hex, b->sha256_hex) == 0) return false;
    size_t na = 0, nb;
    char *is = content_whole(b) ? content_text(ucopy_open(c->st, b->sha256_hex, b->size), SCRIPTS_MAX, &nb) : NULL;
    if (is == NULL) return true;
    char *was = a != NULL && content_whole(a) && a->size <= SCRIPTS_MAX ? content_text(ucopy_open(c->st, a->sha256_hex, a->size), SCRIPTS_MAX, &na) : NULL;
    const bool news = scripts_new(path, len, was, na, is, nb);
    free(was);
    free(is);
    return news;
}

/* BR-L9: git's settings in belay's copy of a config, as git lists them; NULL: there is none, or git reads none in it. */
#define CONFIG_MAX (1u << 20)
static char *settings_of(const struct state *st, const struct belay_entry *e, size_t *n) {
    static const char *const args[] = { "config", "--file", "-", "--no-includes", "--null", "--list", NULL };
    size_t len;
    char *t = e != NULL && content_whole(e) && e->size > 0 && e->size <= CONFIG_MAX ? content_text(ucopy_open(st, e->sha256_hex, e->size), CONFIG_MAX, &len) : NULL;
    char *out = t != NULL ? git_says(st->scope.path, args, t, len, n) : NULL;
    free(t);
    return out;
}
static const char *gitruns(void *ctx, const char *path, size_t len) {
    const struct runsctx *c = ctx;
    size_t na = 0, nb = 0;
    char *is = settings_of(c->st, cli_entry_of(&c->m->side[1], path, len), &nb);
    const char *says = is != NULL ? git_runs_new(NULL, 0, is, nb) : NULL;
    if (says != NULL) {                                 /* it has some: what of them is new */
        char *was = settings_of(c->st, cli_entry_of(&c->m->side[0], path, len), &na);
        says = git_runs_new(was, na, is, nb);
        free(was);
    }
    free(is);
    return says;
}

/* LN-19: a regular file a writer held open, as it was: the record's one
 * reason `writer_open`, no field in `changed`, and the two entries' size,
 * times, inode and sha256 the same (the diff does not compare the hash of
 * such a file: V4-D2). Read from the step's two manifests, forward, as the
 * records arrive in path order. */
static bool held_as_was(struct cli_modes *m, const struct jval *v, const char *p, size_t n) {
    const struct jval *ch = jget(v, "changed"), *u = jget(v, "unknown");
    if (strcmp(jstr(v, "outcome"), "unknown") != 0 || strcmp(jstr(v, "type"), "reg") != 0 ||
        (ch != NULL && (ch->t != J_ARR || ch->n > 0)) || u == NULL || u->t != J_ARR || u->n != 1 ||
        u->kids[0].t != J_STR || strcmp(u->kids[0].s, "writer_open") != 0)
        return false;
    const struct belay_entry *b = cli_entry_of(&m->side[0], p, n);
    if (b == NULL || b->type != BELAY_T_REG || !b->has_hash) return false;
    const uint64_t size = b->size;
    const int64_t mt = b->mtime_ns, ct = b->ctime_ns;
    const uint64_t ino = b->ino, dev = b->dev;
    const bool clean = !b->unverified && !b->unstable && !b->raced && !b->sealed;
    char sha[65];
    memcpy(sha, b->sha256_hex, sizeof sha);
    const struct belay_entry *a = cli_entry_of(&m->side[1], p, n);
    return clean && a != NULL && a->type == BELAY_T_REG && a->has_hash && !a->unverified && !a->unstable && !a->raced &&
           !a->sealed && a->size == size && a->mtime_ns == mt && a->ctime_ns == ct && a->ino == ino && a->dev == dev &&
           strcmp(a->sha256_hex, sha) == 0;
}

/* watch-show SH-2 to SH-6, once the other kinds are tried: what git does not have, gone (FK-0c, before every kind but
 * FK-1 and FK-4), and what git wrote itself, noted. `a_call`: one may have had a part in the step. 0 or 1 with *f; -1
 * with belay_err. */
static int gits(struct wlost *lost, struct cli_modes *m, bool a_call, const char *p, size_t n, const char *word, int r, struct wflag *f) {
    const bool flagged = r == 1 && !f->note;
    const bool may = a_call && (strcmp(word, "removed") == 0 || strcmp(word, "modified") == 0) &&
                     (r == 0 || (f->kind != WK_DONTTOUCH && f->kind != WK_PRIVILEGE));
    const bool gitly = flagged && (f->kind == WK_PUTBACK || f->kind == WK_TOUCHED || f->kind == WK_TEST || f->kind == WK_GIT ||
                                   f->kind == WK_AGENT || f->kind == WK_LOAD || f->kind == WK_PKG || f->kind == WK_CI || f->kind == WK_CRED);
    if (!may && !gitly) return r;
    const struct belay_entry *b = cli_entry_of(&m->side[0], p, n), *a = cli_entry_of(&m->side[1], p, n);
    if (may) {
        struct wflag g;
        const int l = lost_record(lost, p, n, word, b, a, &g);
        if (l == -1) return -1;
        if (l == 1) {
            if (r == 1) free(f->text);
            *f = g;
            return 1;
        }
    }
    if (gitly && (((a == NULL || f->kind == WK_TOUCHED) && lost_with_repo(lost, p)) || lost_git_wrote(lost, p, f->kind == WK_PUTBACK || f->kind == WK_TOUCHED, b, a))) f->note = true;
    return r;
}

/* The checkpoint of when the user last spoke, and when it was made (SH-2): the cursor as the line of the session's newest
 * `prompt` marker keeps it; with no such marker, the session's start. 0: neither. */
struct spoke { long id; int64_t ns; };
static int spoke_line(void *ctx, const struct jval *line, const char *type) {
    static struct wstate w;
    struct spoke *at = ctx;
    if (strcmp(type, "mark") == 0 && ledger_state(line, &w)) *at = (struct spoke){ w.cursor, w.cursor_ns };
    return 1;
}
static struct spoke spoke_of(const struct wctx *x, const char *session) {
    const struct wstate *st = &x->l.st;
    struct spoke at = { 0, 0 };
    for (size_t i = 0; i < st->n_marks; i++)
        if (strcmp(st->marks[i].session, session) == 0 && strcmp(st->marks[i].name, "prompt") == 0) {
            if (ledger_read(&x->l, st->marks[i].day, st->marks[i].off, spoke_line, &at) == -1) belay_err_clear();
            return at;
        }
    for (size_t i = 0; i < st->n_sess; i++)
        if (strcmp(st->sess[i].session, session) == 0) at = (struct spoke){ st->sess[i].start, st->sess[i].start_ns };
    return at;
}
/* Whether an open call may be running still: its session was heard from within the hour, as the event's own is now (SH-2).
 * Each of a session's events renews its open calls' times. */
#define SILENT_NS (3600 * 1000000000LL)
static bool runs(const struct wctx *x, const struct wcall *c) { return x->now - c->ns < SILENT_NS; }
/* Whether the session is one of those the step is asked about: with such a call open; the event's own when none has one. */
static bool asks(const struct wctx *x, const char *session) {
    const struct wstate *st = &x->l.st;
    bool any = false;
    for (size_t i = 0; i < st->n_open; i++) {
        if (!runs(x, &st->open[i])) continue;
        if (strcmp(st->open[i].session, session) == 0) return true;
        any = true;
    }
    return !any && strcmp(x->q->session, session) == 0;
}
/* The newest of theirs. */
static struct spoke last_spoke(const struct wctx *x) {
    const struct wstate *st = &x->l.st;
    struct spoke at = asks(x, x->q->session) ? spoke_of(x, x->q->session) : (struct spoke){ 0, 0 };
    for (size_t i = 0; i < st->n_open; i++) {
        const struct spoke s = asks(x, st->open[i].session) ? spoke_of(x, st->open[i].session) : (struct spoke){ 0, 0 };
        if (s.ns > at.ns) at = s;
    }
    return at;
}

/* SH-2a: the steps since the first of them began, for whose_user. */
struct since { const struct wctx *x; struct whose_step *v; size_t n, cap; bool bad; };
static void since_step(struct since *q, const struct wstep *s) {
    if (s->changes == 0 || s->from <= 0 || s->from == s->to) return;
    for (size_t i = 0; i < s->n_calls; i++)             /* an undo's: it brings back what was somebody's before */
        if (strncmp(s->calls[i], UNDO_CALL, sizeof UNDO_CALL - 1) == 0) return;
    if (q->n == q->cap) {
        const size_t c = q->cap ? q->cap * 2 : 64;
        struct whose_step *v = realloc(q->v, c * sizeof *v);
        if (v == NULL) { q->bad = true; return; }
        q->v = v;
        q->cap = c;
    }
    q->v[q->n++] = (struct whose_step){ s->from, s->to, s->n_calls > 0 && asks(q->x, s->session) };
}
static int since_line(void *ctx, const struct jval *line, const char *type) {
    struct since *q = ctx;
    struct wstep s;
    if (strcmp(type, "step") != 0 || ledger_step(line, &s) == -1) return 0;
    since_step(q, &s);
    wstep_free(&s);
    return q->bad;
}
static int steps_since(void *ctx, struct whose_step **steps, size_t *n) {
    const struct wctx *x = ctx;
    const struct wstate *st = &x->l.st;
    const struct wsess *from = NULL;
    for (size_t i = 0; i < st->n_sess; i++) {
        const struct wsess *s = &st->sess[i];
        const int day = from != NULL ? strcmp(s->day, from->day) : -1;
        if (asks(x, s->session) && (day < 0 || (day == 0 && s->off < from->off))) from = s;
    }
    struct since q = { .x = x };
    char (*days)[11] = NULL;
    size_t n_days = 0;
    *steps = NULL;
    *n = 0;
    if (from == NULL) return 0;                         /* their first step: nothing is theirs yet */
    if (ledger_days(&x->l, &days, &n_days) == -1) return -1;
    int rc = 0;
    for (size_t i = 0; i < n_days && rc == 0; i++) {
        const int c = strcmp(days[i], from->day);
        if (c >= 0) rc = ledger_read(&x->l, days[i], c == 0 ? from->off : 0, since_line, &q);
    }
    free(days);
    for (size_t i = 0; i + 1 < x->n_pend && rc == 0; i++)       /* this event's, not on record yet; the last is the one asked about */
        if (x->pend[i].step != NULL) since_step(&q, x->pend[i].step);
    if (q.bad) rc = nomem();
    if (rc == -1) { free(q.v); return -1; }
    *steps = q.v;
    *n = q.n;
    return 0;
}

/* Whether a step of the session's was killed since its last one that finished (TM-3's count, a back-off's too). */
static bool was_killed(const struct wctx *x) {
    char name[40];
    slow_name(x->q->session, name);
    return faccessat(x->l.dfd, name, F_OK, 0) == 0;
}

/* The diff at `d` read once: every record flagged, noted or counted into
 * the step; a change of what is read flagged too (CV-1). */
static int match_diff(struct wctx *x, const char *d, struct flagctx *fx, struct wstep *s, struct gitlead *gl,
                      struct named *nm, struct putctx *pc, struct named *held, struct wlost *lost, struct keys *keys, bool a_call) {
    FILE *in = fopen(d, "r");
    if (in == NULL) {
        belay_err_set(BELAY_ERR_IO, errno, "cannot read %s", d);
        return -1;
    }
    char *line = NULL, top[256] = "", best[256] = "";
    size_t cap = 0, run = 0, best_n = 0, unflagged = 0;
    ssize_t n;
    int rc = 0;
    struct wbig big = { 0 };                    /* LN-16 */
    static char path[4096];
    while (rc == 0 && (n = getline(&line, &cap, in)) > 0) {
        struct jval v;
        if (jsonr_parse(line, (size_t)n, &v) == -1 || v.t != J_OBJ) {
            if (belay_err_code() == BELAY_OK) belay_err_set(BELAY_ERR_CORRUPT, 0, "%s is not a diff belay wrote", d);
            rc = -1;
            break;
        }
        struct wflag f = { 0 };
        if (jget(&v, "belay_diff") != NULL) {
            /* CV-1: the two manifests' excluded sets differ */
            const struct jval *b = jget(&v, "before_excluded"), *a = jget(&v, "after_excluded");
            for (int side = 0; side < 2 && rc == 0; side++) {
                const struct jval *mine = side ? a : b, *other = side ? b : a;
                for (size_t i = 0; mine != NULL && mine->t == J_ARR && i < mine->n && rc == 0; i++) {
                    const char *p = jstr(&mine->kids[i], "path");
                    bool both = false;
                    for (size_t j = 0; other != NULL && other->t == J_ARR && j < other->n; j++)
                        both |= strcmp(jstr(&other->kids[j], "path"), p) == 0;
                    if (both || other == NULL || other->t != J_ARR) continue;
                    char *shown = flag_shown(p, strlen(p));
                    const size_t tc = (shown != NULL ? strlen(shown) : 0) + 48;
                    f.text = shown != NULL ? malloc(tc) : NULL;
                    if (f.text == NULL) { free(shown); rc = nomem(); break; }
                    snprintf(f.text, tc, "%s %s (coverage)", shown, side ? "is no longer read" : "is read again");
                    free(shown);
                    f.kind = WK_COVERAGE;
                    f.note = false;
                    if (add_flag(s, &f) == -1) { free(f.text); rc = nomem(); }
                }
            }
        } else if (jget(&v, "event") != NULL) {
            const char *br = jstr(&v, "branch"), *to = jstr(&v, "to");
            if (!gl->have && strcmp(jstr(&v, "event"), "git_commits_added") == 0 && jget(&v, "count") == NULL &&
                strcmp(jstr(&v, "repo"), ".git") == 0 && strlen(br) < sizeof gl->branch && strlen(to) < sizeof gl->to) {
                memcpy(gl->branch, br, strlen(br) + 1);
                memcpy(gl->to, to, strlen(to) + 1);
                gl->have = true;
            }
            const int r = flag_event(&v, &f);
            if (r == -1 || (r == 1 && add_flag(s, &f) == -1)) { free(r == 1 ? f.text : NULL); rc = nomem(); }
            const struct jval *ps = jget(&v, "paths"), *pb = ps == NULL ? jget(&v, "paths_b64") : NULL;
            if (r == 1 && (jget(&v, "paths_truncated") != NULL || (pb != NULL && pb->t != J_ARR))) nm->unmatched = true;
            for (size_t i = 0; r == 1 && rc == 0 && ps != NULL && ps->t == J_ARR && i < ps->n; i++)
                if (ps->kids[i].t == J_STR && named_add(nm, ps->kids[i].s, ps->kids[i].s_len) == -1) rc = nomem();
            for (size_t i = 0, len; r == 1 && rc == 0 && pb != NULL && pb->t == J_ARR && i < pb->n; i++) {
                if (pb->kids[i].t != J_STR || belay_base64_decode(path, sizeof path - 1, &len, pb->kids[i].s) == -1 ||
                    memchr(path, '\0', len) != NULL) {
                    belay_err_clear();
                    nm->unmatched = true;                               /* LN-10: then nothing folds */
                } else if (named_add(nm, path, len) == -1) rc = nomem();
            }
        } else if (jget(&v, "outcome") != NULL && receipt_standing(&v)) {
            /* LN-17, LN-21: past the hash limit, or not to be read, as it was: no change, before any kind is tried */
        } else if (jget(&v, "outcome") != NULL) {
            size_t len;
            const char *word;
            if (receipt_record_path(&v, path, sizeof path, &len) == -1) {
                belay_err_set(BELAY_ERR_CORRUPT, 0, "%s holds a record with no path", d);
                rc = -1;
            } else if (held_as_was(fx->mode_ctx, &v, path, len)) {
                /* LN-19: no change, before any kind is tried; the receipt counts it on a line of its own */
                if (memchr(path, '\0', len) == NULL && named_add(held, path, len) == -1) rc = nomem();
            } else {
                s->changes++;
                if (a_call && lost != NULL && (commits_saw(lost, path) == -1 ||
                                               (keys != NULL && keys_saw(keys, path, len, cli_entry_of(&((struct cli_modes *)fx->mode_ctx)->side[0], path, len),
                                                                         cli_entry_of(&((struct cli_modes *)fx->mode_ctx)->side[1], path, len)) == -1))) { rc = -1; jsonr_free(&v); break; }
                int r = flag_record(fx, &v, path, len, &f, &word);
                if (r != -1) r = put_back(pc, s, path, len, word, r, &f);
                if (r != -1) r = touched(fx->mode_ctx, path, len, word, r, &f);
                const bool ok = r != -1;
                if (ok) r = test_gone(pc, fx->mode_ctx, path, len, word, r, &f);
                if (ok && r != -1) r = gits(lost, fx->mode_ctx, a_call, path, len, word, r, &f);
                if (ok && r == -1) rc = -1;                     /* its own error */
                else if (r == -1 || (r == 1 && (add_flag(s, &f) == -1 || named_add(nm, path, len) == -1))) {
                    free(r == 1 ? f.text : NULL);
                    rc = nomem();
                } else if (r == 0) {
                    s->counts[watch_outcome_index(word)]++;
                    if (!(len >= 4 && memcmp(path, ".git", 4) == 0 && (len == 4 || path[4] == '/'))) s->tree[watch_outcome_index(word)]++;
                    if (unflagged < 3) {                    /* named when three or fewer (LN-5) */
                        char *shown = flag_shown(path, len);
                        const size_t nc = (shown != NULL ? strlen(shown) : 0) + 24;
                        char *name = shown != NULL ? malloc(nc) : NULL;
                        if (name == NULL) { free(shown); rc = nomem(); }
                        else {
                            snprintf(name, nc, "%s %s", shown, word);
                            free(shown);
                            s->names[s->n_names++] = name;
                        }
                    }
                    unflagged++;
                    /* entries under one top-level directory arrive together (LN-6) */
                    const char *sl = memchr(path, '/', len);
                    const size_t tl = sl != NULL ? (size_t)(sl - path) : 0;
                    if (tl > 0 && tl < sizeof top && strlen(top) == tl && memcmp(top, path, tl) == 0) {
                        run++;
                    } else {
                        run = tl > 0 && tl < sizeof top ? 1 : 0;
                        memcpy(top, path, tl < sizeof top ? tl : 0);
                        top[tl < sizeof top ? tl : 0] = '\0';
                    }
                    if (run > best_n) { best_n = run; memcpy(best, top, sizeof best); }
                }
                if (rc == 0 && wbig_record(&big, path, len, strcmp(word, "added") == 0, r == 1) == -1) rc = nomem();
            }
        }
        jsonr_free(&v);
    }
    if (rc == 0 && ferror(in)) {
        belay_err_set(BELAY_ERR_IO, errno, "cannot read %s", d);
        rc = -1;
    }
    free(line);
    fclose(in);
    if (rc == 0) rc = left_steps(x, pc, s);
    back_free(pc);
    if (rc == 0 && a_call && lost != NULL) rc = commits_lost(lost, add_commits, s);
    if (rc == 0 && a_call && keys != NULL) rc = keys_find(keys, add_commits, s);
    if (rc == 0 && unflagged > 3) {
        for (size_t i = 0; i < s->n_names; i++) free(s->names[i]);
        s->n_names = 0;
    }
    if (rc == 0 && best_n > 0) {
        s->under = flag_shown(best, strlen(best));
        s->n_under = best_n;
        if (s->under == NULL) rc = nomem();
    }
    if (rc == 0 && wbig_end(&big, x->q->scope, fx->lists, &s->big) == -1) rc = nomem();     /* LN-16 */
    wbig_free(&big);
    return rc;
}

/* LN-10: the line leads with a pull or a merge when the branch's reflog,
 * as checkpoint `id` keeps it, ends in one that led to the event's commit.
 * Whatever cannot be read leaves the line as it was: 0, or -1 (memory). */
#define W_REFLOG_MAX (4u << 20)
static int last_entry(const struct git_reflog_entry *e, void *ctx) {
    *(struct git_reflog_entry *)ctx = *e;
    return 0;
}
static int git_lead(const struct state *st, long id, const struct gitlead *gl, struct wstep *s) {
    static char name[GIT_NAME_MAX + 32];
    char why[96], *bytes = NULL;
    size_t len = 0;
    const int nl = snprintf(name, sizeof name, ".git/logs/refs/heads/%s", gl->branch);
    if (stored_copy(st, id, name, (size_t)nl, W_REFLOG_MAX, &bytes, &len, why, sizeof why) != DT_OK) {
        belay_err_clear();
        return 0;
    }
    struct git_reflog_entry e = { 0 };
    git_reflog_each(bytes, len, last_entry, &e, NULL);
    size_t w = 0;
    while (w < e.operation_len && e.operation[w] != ' ') w++;
    const bool pull = w == 4 && memcmp(e.operation, "pull", 4) == 0, merge = w == 5 && memcmp(e.operation, "merge", 5) == 0;
    static const char FF[] = ": Fast-forward";
    const size_t fl = sizeof FF - 1;
    int rc = 0;
    if ((pull || merge) && e.new_oid != NULL && e.oid_len == strlen(gl->to) && memcmp(e.new_oid, gl->to, e.oid_len) == 0) {
        const bool ff = e.message_len >= fl && memcmp(e.message + e.message_len - fl, FF, fl) == 0;
        char *shown = flag_shown(gl->branch, strlen(gl->branch));
        const size_t cap = (shown != NULL ? strlen(shown) : 0) + 64;
        if (shown == NULL || (s->git = malloc(cap)) == NULL) rc = nomem();
        else snprintf(s->git, cap, "git %s: %s moved to %.7s (%s)", pull ? "pull" : "merge", shown, gl->to, ff ? "fast-forward" : "merge");
        free(shown);
    }
    free(bytes);
    return rc;
}

/* The step's section of the receipt: a heading, then `belay diff --all`. */
static int render_section(struct state *st, bool system, bool fold_git, bool fold_limit, const struct wstep *s,
                          const char *a, const char *b, const char *d, const struct named *nm, const struct named *held,
                          char **text, size_t *len) {
    struct cli_modes m = { 0 };
    FILE *in = fopen(d, "r"), *mem = open_memstream(text, len);
    int rc = -1;
    if (in == NULL || mem == NULL) {
        belay_err_set(BELAY_ERR_IO, errno, "cannot read %s", d);
        goto out;
    }
    if (belay_manifest_open(a, &m.side[0].r) == -1 || belay_manifest_open(b, &m.side[1].r) == -1) goto out;
    char when[32], la[48], lb[48];
    const time_t t = (time_t)(s->ns / 1000000000LL);
    struct tm tm;
    gmtime_r(&t, &tm);
    strftime(when, sizeof when, "%Y-%m-%dT%H:%M:%SZ", &tm);
    fprintf(mem, "==== %s  session %s  ", when, s->session);
    if (s->num > 0) fprintf(mem, "step %ld  ", s->num);           /* LN-13 */
    if (s->n_calls == 0) fputs("outside tool calls", mem);
    for (size_t i = 0; i < s->n_calls; i++) fprintf(mem, "%s%s", i ? ", " : "call ", s->calls[i]);
    fputs("\n", mem);
    for (size_t i = 0; !system && i < s->n_flags; i++)           /* LN-15 */
        if (s->flags[i].kind == WK_TOUCHED) fprintf(mem, "  %s\n", s->flags[i].text);
    if (!system && s->cut_flag[WK_TOUCHED] > 0) fprintf(mem, "  and %llu more touched\n", (unsigned long long)s->cut_flag[WK_TOUCHED]);
    snprintf(la, sizeof la, "checkpoint %ld", s->from);
    snprintf(lb, sizeof lb, "checkpoint %ld", s->to);
    const struct receipt_opts ro = { la, lb, true, cli_mode_of, &m, st->scope.docker[0] || system ? NULL : cli_classify,
                                     st->scope.path, NULL, NULL, NULL,     /* --all: nothing folds, no owner asked */
                                     NULL, NULL,    /* nor the after manifest about timers and lingering */
                                     NULL, fold_git,                /* .git/ in one line (LN-10) */
                                     nm->p, nm->n,              /* but what the line names */
                                     fold_limit,                /* LN-17: what the line does not count, on one line */
                                     held != NULL ? held->p : NULL, held != NULL ? held->n : 0 };      /* LN-19 */
    if (receipt_render(in, mem, &ro) == -1) goto out;
    cli_not_compared(mem, belay_manifest_header(m.side[0].r), belay_manifest_header(m.side[1].r), NULL);
    fputs("\n", mem);
    rc = 0;
out:
    if (in != NULL) fclose(in);
    if (mem != NULL && fclose(mem) != 0 && rc == 0) rc = nomem();
    belay_manifest_close(m.side[0].r);
    belay_manifest_close(m.side[1].r);
    if (rc == -1) { free(*text); *text = NULL; }
    return rc;
}

int watch_section_all(struct state *st, const struct wstep *s, char **text, size_t *len) {
    char d[PATH_MAX + 200];
    snprintf(d, sizeof d, "%s/checkpoints/%ld/diff-from-%ld.ndjson", st->dir, s->to, s->from);
    if (s->from <= 0 || access(d, R_OK) != 0 || state_check_manifest(st, s->from) == -1 ||
        state_check_manifest(st, s->to) == -1) {
        belay_err_clear();
        return 1;                       /* pruned: the section as recorded */
    }
    struct manifest_file a = { .temporary = false }, b = { .temporary = false };
    const struct named nm = { 0 };
    int rc = -1;
    if (manifest_acquire(st, s->from, &a) == 0) {
        if (manifest_acquire(st, s->to, &b) == 0) {
            rc = render_section(st, false, false, false, s, a.path, b.path, d, &nm, NULL, text, len);  /* LN-10a, LN-17, LN-19: all listed */
            manifest_release(&b);
        }
        manifest_release(&a);
    }
    return rc;
}

static struct pending *pend(struct wctx *x, const char *type) {
    struct pending *p = &x->pend[x->n_pend++];
    memset(p, 0, sizeof *p);
    snprintf(p->type, sizeof p->type, "%s", type);
    return p;
}

/* WR-2: a line written while the event's steps are not has the state from before the first of them, so that an event cut
 * short loses none; of what is under way it says the walk (WS-3b). */
static int append_before(struct wctx *x, const char *type, long *off) {
    static struct wstate now;
    now = x->l.st;
    x->l.st = x->before;
    x->l.st.walk_ns = now.walk_ns;
    memcpy(x->l.st.walk_reason, now.walk_reason, sizeof now.walk_reason);
    const int rc = ledger_append(&x->l, type, x->q->session, x->now, "", off);
    x->l.st = now;
    return rc;
}

/* LN-17: the regular files of checkpoint `id` larger than its hash limit,
 * into s->over, and the limit in MiB. 0, or -1 with belay_err. */
static int past_limit(struct wctx *x, long id, struct wstep *s) {
    struct manifest_file mf = { .temporary = false };
    struct belay_manifest_reader *r = NULL;
    static struct belay_entry e;
    int rc = -1;
    if (manifest_acquire(&x->st, id, &mf) == 0 && belay_manifest_open(mf.path, &r) == 0) {
        const uint64_t max = belay_manifest_header(r)->hash_max_bytes;
        int got;
        while ((got = belay_manifest_next(r, &e)) == 1) s->over += e.type == BELAY_T_REG && e.size > max;
        s->over_mib = max >> 20;
        if (got == 0) rc = 0;
    }
    belay_manifest_close(r);
    manifest_release(&mf);
    return rc;
}

/* LN-17's words for a step that has them: to the caller, or a line of their own. */
static void past_limit_words(struct wctx *x, const struct wstep *s) {
    if (s->over == 0) return;
    char words[128];
    snprintf(words, sizeof words, "%llu file%s over %llu MiB %s compared by size and time only", (unsigned long long)s->over,
             s->over == 1 ? "" : "s", (unsigned long long)s->over_mib, s->over == 1 ? "is" : "are");
    if (x->q->over != NULL) msg(x->to_sup, 'N', words, strlen(words));
    else wsb_f(&x->out, "belay: %s\n", words);
}

/* Whether the event is a Stop: its summary has what is flagged (SH-12). */
static bool at_stop(const struct wreq *q) {
    bool stop = false;
    for (size_t i = 0; i < q->n_ops; i++) stop |= q->ops[i].op == WOP_SUMMARY;
    return stop;
}

/* A step's lines: every one, or what is shown of them (SH-9). */
static void say_step(struct wctx *x, const struct wstep *s) {
    if (x->q->undo == NULL) {
        lines_step(&x->out, s);
        past_limit_words(x, s);
        return;
    }
    show_step(&x->out, s, x->q->undo, at_stop(x->q));
}

static int do_step(struct wctx *x, const struct wop *op, bool late) {
    const struct wreq *q = x->q;
    struct wstate *st = &x->l.st;
    struct wstep *s = calloc(1, sizeof *s);
    if (s == NULL) return nomem();
    struct pending *p = pend(x, "step");
    p->step = s;
    snprintf(s->session, sizeof s->session, "%s", q->session);
    s->ns = x->now;
    /* the calls open at any time in the interval: those open now */
    if (st->n_open > 0 && ((s->calls = calloc(st->n_open, sizeof *s->calls)) == NULL ||
                           (s->call_prompts = calloc(st->n_open, sizeof *s->call_prompts)) == NULL))
        return nomem();
    for (size_t i = 0; i < st->n_open; i++) {
        if ((s->calls[i] = strdup(st->open[i].id)) == NULL || (s->call_prompts[i] = strdup(st->open[i].prompt)) == NULL)
            return nomem();
        s->n_calls++;
    }
    const bool after_unfinished = x->l.unfinished;
    /* watch-show SH-2: what one changed may be in this step */
    bool a_call = st->closed || after_unfinished || was_killed(x);
    for (size_t i = 0; i < st->n_open; i++) a_call |= runs(x, &st->open[i]);
    for (size_t i = 0; i < st->n_open; i++) a_call &= strncmp(st->open[i].id, UNDO_CALL, sizeof UNDO_CALL - 1) != 0;      /* an undo's */
    if (x->l.unfinished && wstep_add_trouble(s, WATCH_UNFINISHED) == -1) return nomem();
    x->l.unfinished = false;
    if (x->walk_died && wstep_add_trouble(s, "the last walk did not finish") == -1) return nomem();       /* WS-3b */
    x->walk_died = false;
    if (x->dropped > 0 &&
        wstep_add_trouble(s, "%zu call%s " WATCH_UNENDED " %s closed", x->dropped,
                          x->dropped == 1 ? "" : "s", x->dropped == 1 ? "was" : "were") == -1)
        return nomem();
    x->dropped = 0;
    /* an attempt, so a step that does not finish is known to have begun */
    long att_off = 0;
    if (!x->stepping) x->before = *st;
    x->stepping = true;
    if (append_before(x, "attempt", &att_off) == -1) return -1;
    char att_day[11];
    ledger_day(&x->l, x->now, att_day);
    struct wsess *se = NULL;            /* LN-12, LN-13: the session's start, for a directory's watch */
    for (size_t i = 0; !q->system && i < st->n_sess; i++)
        if (strcmp(st->sess[i].session, q->session) == 0) se = &st->sess[i];

    /* the cursor's checkpoint, looked for before the capture: once it is
     * gone its id is free, and the capture below could take it */
    const long cursor = st->cursor;
    bool have = false;
    if (cursor != 0) {
        struct checkpoint at_cursor;
        const int got = state_checkpoint(&x->st, cursor, &at_cursor);
        if (got == -1) return -1;
        have = got == 1 && at_cursor.created_ns == st->cursor_ns && state_check_manifest(&x->st, cursor) == 0;
        belay_err_clear();
    }
    const struct capture_req req = { .kind = "mark", .prefilter = true, .full_every = 50, .watch = true, .system = q->system,
                                     .looked = st->looked };
    struct checkpoint c = { 0 };
    /* quiet-step.md: nothing changed since the cursor's checkpoint, which is
     * then this step's too. A session's first step is its start (LN-12). */
    if (have && se != NULL) stage(x, "capturing");
    const bool quiet = have && se != NULL && !after_unfinished && state_look(&x->st, &req, cursor, st->cursor_ns) == 1;
    if (quiet) {
        c.id = cursor;
        c.created_ns = st->cursor_ns;
    } else if (late) {                         /* WS-3a: the walk an earlier step left, reported now */
        c.id = st->pending;
        c.created_ns = st->pending_ns;
        s->since_ns = st->cursor_ns;
    } else if (q->system) {
        /* WS-3a: a walk, under the lock, said in the record before it begins */
        char words[96];
        snprintf(words, sizeof words, "walking (%s)", watch_walk_reason());
        x->walked = true;
        x->walk_began = now_ns();
        x->walk_from_ns = st->cursor_ns;
        st->walk_ns = x->walk_began;
        snprintf(st->walk_reason, sizeof st->walk_reason, "%s", watch_walk_reason());
        if (append_before(x, "walk", NULL) == -1) return -1;
        x->stage = "walking";
        msg(x->to_sup, 'S', words, strlen(words));
        if (watch_stage_hook != NULL) watch_stage_hook("walking");
        if (state_capture(&x->st, &req, &c) == -1) return -1;
        st->walk_ns = 0;
        st->walk_reason[0] = '\0';
    } else {
        stage(x, "capturing");
        if (state_capture(&x->st, &req, &c) == -1) return -1;
    }
    s->to = c.id;
    char at[6];
    hhmm(x->now, at);
    struct dtlist old = { 0 }, fresh = { 0 };
    bool have_old = list_in_force(&x->l, &old), have_fresh = false;
    int rc = -1;
    struct manifest_file mf_a = { .temporary = false }, mf_b = { .temporary = false };
    struct named nm = { 0 }, held = { 0 };        /* LN-10's names; LN-19's files */
    struct manifest_file mf_s = { .temporary = false };
    struct putctx pc = { .e = se };
    if (!q->system && !quiet && donttouch_step(x, c.id, s, have_old, &fresh, &have_fresh) == -1) goto out;
    if (!q->system && se == NULL && past_limit(x, c.id, s) == -1) goto out;      /* LN-17: the session's first step */
    if (quiet) {
        s->from = cursor;
    } else if (!have) {
        /* nothing to diff against: a first step, or the record was interrupted */
        const int tr = cursor != 0 ? wstep_add_trouble(s, "the record was interrupted: resuming from checkpoint %ld (%s)", c.id, at)
                     : x->l.unreadable ? wstep_add_trouble(s, "the record was interrupted: nothing before %s is accounted for", at)
                     : q->first_ok ? 0
                     : wstep_add_trouble(s, "recording starts here: nothing before %s is accounted for", at);
        if (tr == -1) { nomem(); goto out; }
    } else {
        s->from = cursor;
        char d[PATH_MAX + 200];
        snprintf(d, sizeof d, "%s/checkpoints/%ld/diff-from-%ld.ndjson", x->st.dir, c.id, cursor);
        if (manifest_acquire(&x->st, cursor, &mf_a) == -1 || manifest_acquire(&x->st, c.id, &mf_b) == -1) goto out;
        static char lines_a[PATH_MAX + 200], lines_b[PATH_MAX + 200];      /* SA-6 */
        const int la = state_shadow_lines(&x->st, cursor, lines_a, sizeof lines_a);
        const int lb = la == -1 ? -1 : state_shadow_lines(&x->st, c.id, lines_b, sizeof lines_b);
        static char rt_a[PATH_MAX + 200], rt_b[PATH_MAX + 200];         /* runtime-v1 RT-D1 */
        const int ra = la == -1 || lb == -1 ? -1 : state_runtime(&x->st, cursor, rt_a, sizeof rt_a);
        const int rb = ra == -1 ? -1 : state_runtime(&x->st, c.id, rt_b, sizeof rt_b);
        if (la == -1 || lb == -1 || ra == -1 || rb == -1) goto out;
        const struct belay_diff_opts dopts = { .store_dir = x->st.store, .shadow_lines_before = la == 1 ? lines_a : NULL,
                                               .shadow_lines_after = lb == 1 ? lines_b : NULL,
                                               .runtime_before = ra == 1 ? rt_a : NULL,
                                               .runtime_after = rb == 1 ? rt_b : NULL };
        struct belay_diff_stats ds;
        if (belay_diff(mf_a.path, mf_b.path, d, &dopts, &ds) == -1) goto out;
        stage(x, "matching");
        struct cli_modes m = { 0 };
        static struct gitlead gl;
        gl.have = false;
        struct flagctx fx = { .lists = { have_old ? &old : NULL, have_fresh ? &fresh : NULL }, .mode = cli_mode_of, .mode_ctx = &m,
                              .runs = runs_code, .installs = installs, .gitruns = gitruns, .runs_ctx = &(struct runsctx){ &x->st, &m } };
        /* LN-12: the session's start checkpoint, when it is still the one it was; else nothing is said */
        struct checkpoint start;
        if (se != NULL && state_checkpoint(&x->st, se->start, &start) == 1 && start.created_ns == se->start_ns &&
            state_check_manifest(&x->st, se->start) == 0) {
            pc.on = manifest_acquire(&x->st, se->start, &mf_s) == 0 &&
                    belay_manifest_open(mf_s.path, &pc.start.r) == 0 && belay_manifest_open(mf_b.path, &pc.after.r) == 0;
            if (pc.on) pc.after_path = mf_b.path;
        }
        belay_err_clear();
        int mr = -1;
        const struct spoke then = last_spoke(x);
        struct whose *whose = whose_open(&x->st, mf_b.path, steps_since, x);
        struct wlost *lost = whose != NULL ? lost_open(&x->st, then.id, then.ns, mf_a.path, st->cursor_ns, mf_b.path, whose_user, whose) : NULL;
        struct keys *keys = lost != NULL ? keys_open(lost, x->l.dfd) : NULL;
        if (keys == NULL) { lost_close(lost); whose_close(whose); goto out; }
        if (belay_manifest_open(mf_a.path, &m.side[0].r) == 0 && belay_manifest_open(mf_b.path, &m.side[1].r) == 0) {
            mr = q->system ? sysflag_step(d, mf_a.path, mf_b.path, x->st.store, cli_mode_of, &m, s)     /* WS-F, WS-N */
                           : match_diff(x, d, &fx, s, &gl, &nm, &pc, &held, lost, keys, a_call);
        }
        keys_close(keys);
        lost_close(lost);
        whose_close(whose);
        belay_manifest_close(pc.start.r);
        belay_manifest_close(pc.after.r);
        pc.start.r = pc.after.r = NULL;
        if (mr == 0 && gl.have) mr = git_lead(&x->st, c.id, &gl, s);
        belay_manifest_close(m.side[0].r);
        belay_manifest_close(m.side[1].r);
        flagctx_free(&fx);
        if (mr == -1) goto out;
        if (s->changes > 0 || s->n_flags > 0 || s->roots != NULL) {
            if (!q->system) s->num = (se != NULL ? se->n : 0) + 1;                 /* LN-13 */
            stage(x, "rendering");
            if (nm.n > 1) qsort(nm.p, nm.n, sizeof *nm.p, named_cmp);
            if (held.n > 1) qsort(held.p, held.n, sizeof *held.p, named_cmp);
            if (render_section(&x->st, q->system, !q->system && !nm.unmatched, !q->system, s, mf_a.path, mf_b.path, d,
                               &nm, &held, &p->section, &p->section_len) == -1)
                goto out;
        }
    }
    /* the step is made: what it leaves in the state */
    st->cursor = c.id;
    st->cursor_ns = c.created_ns;
    st->looked = quiet ? st->looked + 1 : 0;
    st->closed = false;
    for (size_t i = st->n_open; i-- > 0;)       /* UN-16: an undo cut short; this step has what it did */
        if (strncmp(st->open[i].id, UNDO_CALL, sizeof UNDO_CALL - 1) == 0 &&
            (op->arg == NULL || strcmp(st->open[i].id, op->arg) != 0) && (q->undoing || !undo_running(x->l.dfd)))
            open_remove(st, i);
    if (late) {                         /* WS-3c: counted, with how long its walk took */
        if (st->n_late < W_LATE_MAX) st->late[st->n_late] = (long)((st->pending_ns - st->pending_walk_ns + 500000000LL) / 1000000000LL);
        st->n_late++;
        st->pending = 0;
        st->pending_ns = st->pending_walk_ns = 0;
    }
    if (!q->system) {                   /* LN-12, LN-13: the session's start, its steps' numbers */
        if (se == NULL) {
            if (st->n_sess == W_SESS_MAX) {     /* the least recently seen gives way */
                size_t old = 0;
                for (size_t i = 1; i < st->n_sess; i++)
                    if (st->sess[i].seen_ns < st->sess[old].seen_ns) old = i;
                memmove(&st->sess[old], &st->sess[old + 1], (st->n_sess - old - 1) * sizeof st->sess[0]);
                st->n_sess--;
            }
            se = &st->sess[st->n_sess++];
            memset(se, 0, sizeof *se);
            snprintf(se->session, sizeof se->session, "%s", q->session);
            se->start = c.id;
            se->start_ns = c.created_ns;
            memcpy(se->day, att_day, sizeof se->day);
            se->off = att_off;
        }
        if (s->num > 0) se->n = s->num;
        se->seen_ns = x->now;
    }
    if (x->starting) {                  /* WS-2: the watch's first checkpoint */
        st->sys_started_ns = x->now;
        st->sys_start = c.id;
        x->starting = false;
    }
    if (op->how == WSTEP_FINISH) {
        for (size_t i = 0; i < st->n_open; i++)
            if (strcmp(st->open[i].id, op->arg) == 0) { open_remove(st, i); break; }
    } else if (op->how == WSTEP_BEGIN && open_find(st, op->arg) == NULL) {
        if (st->n_open == W_OPEN_MAX) {         /* the oldest is closed, and said at the next step */
            open_remove(st, 0);
            x->dropped++;
        }
        struct wcall *call = &st->open[st->n_open++];
        memset(call, 0, sizeof *call);
        snprintf(call->id, sizeof call->id, "%s", op->arg);
        snprintf(call->session, sizeof call->session, "%s", q->session);
        snprintf(call->agent, sizeof call->agent, "%s", q->agent != NULL ? q->agent : "");
        snprintf(call->prompt, sizeof call->prompt, "%s", q->prompt != NULL ? q->prompt : "");
        call->ns = x->now;
    }
    p->snap = *st;
    x->dirty = false;
    rc = 0;
out:
    for (size_t i = 0; i < nm.n; i++) free(nm.p[i]);
    free(nm.p);
    for (size_t i = 0; i < held.n; i++) free(held.p[i]);
    free(held.p);
    manifest_release(&mf_a);
    manifest_release(&mf_b);
    manifest_release(&mf_s);
    if (have_old) dtlist_free(&old);
    if (have_fresh) dtlist_free(&fresh);
    return rc;
}

/* ---- a summary ---- */

static int span_line(void *ctx, const struct jval *line, const char *type) {
    struct span *sp = ctx;
    const bool step = strcmp(type, "step") == 0, trouble = strcmp(type, "trouble") == 0;
    if (!step && !trouble) return 0;
    if (sp->n == sp->cap) {
        const size_t c = sp->cap ? sp->cap * 2 : 32;
        struct wstep *q = realloc(sp->steps, c * sizeof *q);
        if (q == NULL) { sp->bad = true; return 1; }
        sp->steps = q;
        sp->cap = c;
    }
    struct wstep *s = &sp->steps[sp->n];
    if (step) {
        if (ledger_step(line, s) == 0) sp->n++;
        return 0;
    }
    memset(s, 0, sizeof *s);
    snprintf(s->session, sizeof s->session, "%.*s", WATCH_ID_MAX, jstr(line, "session"));
    if (wstep_add_trouble(s, "%s", jstr(line, "trouble")) == -1) { sp->bad = true; return 1; }
    sp->n++;
    return 0;
}

/* What the newest checkpoint did not read, for CV-2 and CV-3: excludes from
 * the manifest's header; mounts, unreadable directories and files from its entries. */
static int coverage(struct wctx *x, struct wsb *told, char **standing, size_t max, size_t *n_standing) {
    const long id = x->l.st.cursor;
    if (id == 0 || state_checkpoint_exists(&x->st, id) != 1) { belay_err_clear(); return 0; }
    struct manifest_file mf;
    struct belay_manifest_reader *r = NULL;
    if (manifest_acquire(&x->st, id, &mf) == -1) return -1;
    if (belay_manifest_open(mf.path, &r) == -1) { manifest_release(&mf); return -1; }
    struct dtlist list;
    const bool have = list_in_force(&x->l, &list);
    const struct belay_manifest_header *h = belay_manifest_header(r);
    size_t named = 0;
    #define NOT_READ(p, pl, why, may) do { \
        char *shown_ = flag_shown((p), (pl)); \
        if (shown_ != NULL) { \
            if (named < 8) wsb_f(told, "%s%s (%s)", named ? ", " : "", shown_, (why)); \
            named++; \
            if ((may) && flag_covers(have ? &list : NULL, (p), (pl)) && *n_standing < max) { \
                const size_t c_ = strlen(shown_) + 96; \
                if ((standing[*n_standing] = malloc(c_)) != NULL) \
                    snprintf(standing[(*n_standing)++], c_, "not reading %s (%s), where the list would flag a change", shown_, (why)); \
            } \
            free(shown_); \
        } \
    } while (0)
    for (size_t i = 0; i < h->n_excluded; i++)
        if (h->excluded[i].reason == BELAY_EXCLUDE_USER) NOT_READ(h->excluded[i].path, h->excluded[i].path_len, "excluded", true);
    static struct belay_entry e;
    while (belay_manifest_next(r, &e) == 1) {
        if (e.is_mount && e.path_len > 0) NOT_READ(e.path, e.path_len, "a mount", true);
        else if (e.unreadable && e.type == BELAY_T_DIR) NOT_READ(e.path, e.path_len, "unreadable", true);
        else if (e.unreadable && e.type == BELAY_T_REG) NOT_READ(e.path, e.path_len, "unreadable", false);   /* a change of it is seen */
    }
    #undef NOT_READ
    if (named > 8) wsb_f(told, ", and %zu more", named - 8);
    if (have) dtlist_free(&list);
    belay_manifest_close(r);
    manifest_release(&mf);
    belay_err_clear();
    return 0;
}

static int do_summary(struct wctx *x, const char *name) {
    const struct wstate *st = &x->l.st;
    const struct wmark *mk = NULL;
    for (size_t i = 0; i < st->n_marks; i++)
        if (strcmp(st->marks[i].session, x->q->session) == 0 && strcmp(st->marks[i].name, name) == 0) mk = &st->marks[i];
    char (*days)[11];
    size_t n_days;
    if (ledger_days(&x->l, &days, &n_days) == -1) return -1;
    struct span sp = { 0 };
    const char *gone = NULL;
    char gone_day[11];
    int rc = 0;
    bool from_found = false;
    for (size_t i = 0; i < n_days && rc == 0; i++) {
        /* with no marker of that name: the newest day, whole */
        const int c = mk != NULL ? strcmp(days[i], mk->day) : (i + 1 == n_days ? 0 : -1);
        if (c < 0) continue;
        if (c == 0) from_found = true;
        rc = ledger_read(&x->l, days[i], c == 0 && mk != NULL ? mk->off : 0, span_line, &sp);
    }
    if (mk != NULL && !from_found) {            /* SM-5: its day was pruned */
        memcpy(gone_day, mk->day, 11);
        gone = gone_day;
    }
    free(days);
    if (rc == 1 || sp.bad) rc = nomem();
    char *standing[8] = { 0 };
    size_t n_standing = 0;
    struct wsb told = { 0 };
    if (rc == 0 && st->list_trouble[0] != '\0' && (standing[n_standing++] = strdup(st->list_trouble)) == NULL) rc = nomem();
    if (rc == 0) rc = coverage(x, &told, standing, 7, &n_standing);
    const bool quiet = x->q->undo != NULL;              /* watch-show.md */
    if (rc == 0) {
        /* CV-2: once per session, what is not read, in a line that is not flagged */
        bool was_told = false;
        for (size_t i = 0; i < st->n_told; i++) was_told |= strcmp(st->told[i], x->q->session) == 0;
        for (size_t i = st->list_trouble[0] != '\0'; quiet && was_told && i < n_standing; i++) {      /* SH-16: CV-3's, once */
            free(standing[i]);
            standing[i] = NULL;
        }
        if (!was_told && told.n > 0 && !told.bad) {
            if (!quiet) wsb_f(&x->out, "belay: not reading: %s\n", told.p);
            struct wstate *w = &x->l.st;
            if (w->n_told == W_TOLD_MAX) {
                memmove(w->told[0], w->told[1], (W_TOLD_MAX - 1) * sizeof w->told[0]);
                w->n_told--;
            }
            snprintf(w->told[w->n_told++], WATCH_ID_MAX + 1, "%s", x->q->session);
            if (!x->readonly && ledger_append(&x->l, "close", x->q->session, x->now, "", NULL) == -1) rc = -1;
        }
    }
    if (rc == 0 && quiet) {                             /* SH-12 */
        struct wturn t = { 0 };
        const char *turns = mk != NULL ? mk->prompts : "";
        const long then = spoke_of(x, x->q->session).id;
        rc = turn_drop(&x->st, sp.steps, sp.n, then);
        long start = 0;                                 /* SH-12a: the session's first checkpoint, when it is still the one it was */
        struct checkpoint first;
        for (size_t i = 0; i < st->n_sess; i++)
            if (strcmp(st->sess[i].session, x->q->session) == 0 && state_checkpoint(&x->st, st->sess[i].start, &first) == 1 && first.created_ns == st->sess[i].start_ns)
                start = st->sess[i].start;
        belay_err_clear();
        if (rc == 0) rc = turn_files(&x->st, sp.steps, sp.n, x->q->session, turns, start, then, &t);
        if (rc == 0) rc = access_red(&x->l, x->q->session, mk != NULL ? mk->day : NULL, mk != NULL ? mk->off : 0, &x->out);
        if (rc == 0) show_turn(&x->out, sp.steps, sp.n, mk == NULL ? x->q->session : NULL, (const char *const *)standing, &t, x->q->undo, x->q->receipt);
        turn_free(&t);
    } else if (rc == 0)
        lines_summary(&x->out, sp.steps, sp.n, x->q->session, mk != NULL ? mk->prompts : "", (const char *const *)standing,
                      gone, &x->q->words);
    for (size_t i = 0; i < sp.n; i++) wstep_free(&sp.steps[i]);
    free(sp.steps);
    for (size_t i = 0; i < n_standing; i++) free(standing[i]);
    free(told.p);
    return rc;
}

int watch_summary(const struct wreq *q, const char *name, struct wsb *out) {
    static struct wctx x;
    memset(&x, 0, sizeof x);
    x.q = q;
    x.readonly = true;
    x.now = now_ns();
    x.st.dir_fd = x.st.cp_fd = x.st.lock_fd = -1;
    x.l.dfd = -1;
    struct scope sc;
    int rc = -1;
    if (scope_resolve_in(q->docker, q->scope, &sc) == 0 && state_open(&sc, false, &x.st, NULL) == 0 && ledger_open(&x.st, false, &x.l) == 0)
        rc = do_summary(&x, name);
    if (rc == 0) wsb_f(out, "%s", x.out.p != NULL ? x.out.p : "");
    out->bad |= x.out.bad;
    free(x.out.p);
    ledger_close(&x.l);
    state_close(&x.st);
    return rc;
}

/* ---- the worker's run ---- */

static int commit(struct wctx *x) {
    struct ledger *l = &x->l;
    for (size_t i = 0; i < x->n_pend; i++) {
        struct pending *p = &x->pend[i];
        if (p->step != NULL) {
            if (p->section != NULL && ledger_section_write(l, p->step, p->section, p->section_len) == -1) return -1;
            l->st = p->snap;
            if (ledger_append_step(l, p->step) == -1) return -1;
            x->written = i + 1;
            continue;
        }
        if (p->mark[0] != '\0') {
            /* the marker points at its own line: where the next line of its day starts now */
            char day[11], name[32];
            struct stat fs;
            ledger_day(l, x->now, day);
            snprintf(name, sizeof name, "ledger-%s.ndjson", day);
            const long off = fstatat(l->dfd, name, &fs, AT_SYMLINK_NOFOLLOW) == 0 ? (long)fs.st_size : 0;
            for (size_t j = i; j < x->n_pend; j++) {    /* in its own snapshot and every later one */
                struct wstate *s = &x->pend[j].snap;
                for (size_t m = 0; m < s->n_marks; m++)
                    if (strcmp(s->marks[m].session, x->q->session) == 0 && strcmp(s->marks[m].name, p->mark) == 0 &&
                        s->marks[m].ns == x->now) {
                        memcpy(s->marks[m].day, day, 11);
                        s->marks[m].off = off;
                    }
            }
        }
        l->st = p->snap;
        char body[160] = "";
        if (p->mark[0] != '\0') snprintf(body, sizeof body, "\"name\":\"%s\",", p->mark);
        if (ledger_append(l, p->type, x->q->session, x->now, p->body != NULL ? p->body : body, NULL) == -1) return -1;
        x->written = i + 1;
    }
    return 0;
}

/* WS-3a: the supervisor of a system walk left at its limit, and kills
 * nothing after that. The step is written all the same, said late: its
 * line waits in the record, with the state saying so, for the next step or
 * receipt to print (shown_late). Counted for WS-3c with how long it took
 * from its walk's start. */
static void go_alone(struct wctx *x, const struct checkpoint *walk) {
    const long secs = (long)((now_ns() - x->walk_began + 500000000LL) / 1000000000LL);
    for (size_t i = 0; i < x->n_pend; i++) {
        struct pending *p = &x->pend[i];
        if (p->step != NULL && p->step->to == walk->id && p->step->from != 0) p->step->since_ns = x->walk_from_ns;
        struct wstate *w = &p->snap;
        if (w->cursor != walk->id) continue;                /* before the walk's step */
        w->pending = walk->id;
        w->pending_ns = walk->created_ns;
        w->pending_walk_ns = x->walk_began;
        if (w->n_late < W_LATE_MAX) w->late[w->n_late] = secs;
        w->n_late++;
    }
    x->parked = true;
}

/* What is pending, asked for and written: "go" or a kill, never both
 * (TM-2); then the steps' lines. A system walk whose supervisor left
 * before the answer is written without one (WS-3a): 1. 0, or -1. */
static int flush(struct wctx *x, const struct checkpoint *walk) {
    if (x->n_pend == 0) return 0;
    if (watch_stage_hook != NULL) watch_stage_hook("committing");
    char go = 0;
#ifdef __wasi__
    /* WA-C7: no supervisor waits to answer and none kills: the answer is "go" */
    ssize_t k = msg(x->to_sup, 'C', "", 0) == -1 ? 0 : 1;
    go = 'g';
#else
    ssize_t k = msg(x->to_sup, 'C', "", 0) == -1 ? 0 : 1;
    while (k == 1 && (k = read(x->from_sup, &go, 1)) == -1 && errno == EINTR) {}
#endif
    if (k != 1 || go != 'g') {          /* the supervisor is gone or said no */
        if (walk == NULL) {             /* not a walk: nothing is written */
#ifdef _WIN32
            w_end_beside();             /* the supervisor, in this process, has its line to say (WN-C1) */
#endif
            _exit(4);
        }
        go_alone(x, walk);
    }
    stage(x, "writing the record");
    if (commit(x) == -1) return -1;
    for (size_t i = 0; i < x->n_pend && !x->q->system; i++)
        if (x->pend[i].step != NULL) {          /* TM-3: one that finished ends the count */
            char name[40], at[6];
            int64_t since;
            slow_until(x->l.dfd, ".", x->q->session, x->now, &since);
            if (since != 0 && x->q->undo != NULL && !x->parked) {   /* SH-14 */
                hhmm(since, at);
                wsb_f(&x->out, "belay: recording again; what changed since %s is in this step\n", at);
            }
            slow_name(x->q->session, name);
            unlinkat(x->l.dfd, name, 0);
            break;
        }
    if (x->parked) return 1;
    for (size_t i = 0; i < x->n_pend; i++) {
        struct wstep *s = x->pend[i].step;
        if (s == NULL) continue;
        if (!x->troubles_only) say_step(x, s);
        else
            for (size_t t = 0; t < s->n_trouble; t++) wsb_f(&x->out, "belay: " RED " %s\n", s->trouble[t]);
    }
    return 0;
}

/* The pending entries, once written, are forgotten: what came after them
 * starts from the state they left. */
static void forget_pending(struct wctx *x) {
    for (size_t i = 0; i < x->n_pend; i++) {
        if (x->pend[i].step != NULL) { wstep_free(x->pend[i].step); free(x->pend[i].step); }
        free(x->pend[i].section);
        free(x->pend[i].body);
    }
    x->n_pend = 0;
    x->written = 0;
    x->found = x->l.st;
    x->stepping = false;
}

/* The newest step line whose checkpoint is `id` and that was written as
 * waiting to be shown (its own state says so). */
struct late_find { long id; struct wstep s; bool got, bad; };

static int late_line(void *ctx, const struct jval *line, const char *type) {
    struct late_find *f = ctx;
    if (strcmp(type, "step") != 0 || jint(line, "to", 0) != f->id) return 0;
    static struct wstate w;
    if (!ledger_state(line, &w) || w.pending != f->id) return 0;
    struct wstep s;
    if (ledger_step(line, &s) == -1) return 0;
    if (f->got) wstep_free(&f->s);
    f->s = s;
    f->got = true;
    return 0;
}

/* WS-3a: the step a worker wrote after its supervisor left, printed now
 * (its troubles only, for a receipt), and the state no longer waiting for
 * it, on record. 1: shown; 0: no such line; -1. */
static int shown_late(struct wctx *x) {
    char (*days)[11] = NULL;
    size_t n = 0;
    struct late_find f = { .id = x->l.st.pending };
    if (ledger_days(&x->l, &days, &n) == -1) return -1;
    for (size_t i = n; i-- > 0 && !f.got;)
        if (ledger_read(&x->l, days[i], 0, late_line, &f) == -1) { free(days); return -1; }
    free(days);
    if (!f.got) return 0;
    if (!x->troubles_only) lines_step(&x->out, &f.s);
    else
        for (size_t t = 0; t < f.s.n_trouble; t++) wsb_f(&x->out, "belay: " RED " %s\n", f.s.trouble[t]);
    wstep_free(&f.s);
    struct wstate *st = &x->l.st;
    st->pending = 0;
    st->pending_ns = st->pending_walk_ns = 0;
    return ledger_append(&x->l, "shown", x->q->session, x->now, "", NULL) == -1 ? -1 : 1;
}

/* AC-2's list, kept as the newest checkpoint has it: written again when a
 * step changed something, or there is none. Its failure is the marks', not
 * the step's: the old list goes, and the next step makes it. */
static void keep_creds(struct wctx *x) {
    bool stale = faccessat(x->l.dfd, "creds", F_OK, AT_SYMLINK_NOFOLLOW) == -1;
    for (size_t i = 0; i < x->n_pend; i++) stale |= x->pend[i].step != NULL && (x->pend[i].step->changes > 0 || x->pend[i].step->from == 0);
    if (stale && x->l.st.cursor > 0 && access_list_write(&x->st, &x->l, x->l.st.cursor) == -1) unlinkat(x->l.dfd, "creds", 0);
    belay_err_clear();
}

static int work(struct wctx *x) {
    const struct wreq *q = x->q;
    bool summary = false, steps = false;
    for (size_t i = 0; i < q->n_ops; i++) {
        summary |= q->ops[i].op == WOP_SUMMARY;
        steps |= q->ops[i].op == WOP_STEP;
        x->troubles_only |= q->ops[i].op == WOP_RECEIPT;
    }
    drop_stale(x);
    if (q->system && x->l.st.walk_ns != 0) {    /* WS-3b: its worker held the lock, and no one does */
        x->walk_died = true;
        x->l.st.walk_ns = 0;
        x->l.st.walk_reason[0] = '\0';
    }
    if (q->system && steps && x->l.st.pending != 0) {
        /* WS-3b: the step an earlier one left is reported first, before this
         * run's own walk begins, its line sent at once: from the record when
         * its worker wrote it (WS-3a); diffed now when it did not (a walk
         * parked by an earlier version) */
        const int shown = shown_late(x);
        if (shown == -1) return -1;
        if (shown == 0) {
            const struct wop late = { WOP_STEP, NULL, WSTEP_PLAIN };
            if (do_step(x, &late, true) == -1) return -1;
            if (flush(x, NULL) == -1) return -1;
        }
        forget_pending(x);
        if (x->out.n > 0 && !x->out.bad) {
            msg(x->to_sup, 'O', x->out.p, x->out.n);
            x->out.n = 0;
            x->out.p[0] = '\0';
        }
    }
    struct checkpoint walk = { 0 };
    for (size_t i = 0; i < q->n_ops; i++) {
        const struct wop *op = &q->ops[i];
        struct wstate *st = &x->l.st;
        switch (op->op) {
        case WOP_STEP:
            if (do_step(x, op, false) == -1) return -1;
            if (x->parked) return 0;            /* the supervisor left during the walk */
            if (q->system && x->n_pend > 0 && x->pend[x->n_pend - 1].step != NULL) {
                walk.id = x->pend[x->n_pend - 1].step->to;
                walk.created_ns = x->pend[x->n_pend - 1].snap.cursor_ns;
            }
            break;
        case WOP_START:                         /* WS-2 */
            if (st->sys_started_ns != 0) {
                char at[6];
                hhmm(st->sys_started_ns, at);
                wsb_f(&x->out, "belay: refused: a system watch of this scope is running since %s (watch stop ends it)\n", at);
                x->status = 3;
                return 0;
            }
            x->starting = true;     /* step 7: the recorder starts here, when it can (kernel-record K1) */
            break;
        case WOP_RECEIPT: {                     /* WS-R, after the step that is its end state (K12) */
            struct wstate *snap = x->n_pend > 0 ? &x->pend[x->n_pend - 1].snap : st;
            long from = snap->sys_start != 0 && state_checkpoint_exists(&x->st, snap->sys_start) == 1 ? snap->sys_start : 0;
            belay_err_clear();
            if (from == 0) {                    /* not started, or its checkpoint is gone: the oldest there is */
                struct checkpoint *list = NULL;
                size_t n = 0;
                if (state_list(&x->st, &list, &n) == -1) return -1;
                from = n > 0 ? list[0].id : snap->cursor;
                free(list);
            }
            if (snap->cursor == 0 || sysreceipt(&x->st, snap, from, snap->cursor, snap->cursor_ns, q->all, &x->tail) == -1) {
                if (snap->cursor == 0) belay_err_set(BELAY_ERR_IO, 0, "no checkpoint to end the receipt with");
                return -1;
            }
            if (op->how == 1) {                 /* stop: the watch ends; step 7: and its recorder (K1) */
                snap->sys_started_ns = 0;
                snap->sys_start = 0;
                if (snap != st) { st->sys_started_ns = 0; st->sys_start = 0; }
            }
            break;
        }
        case WOP_CLOSE:                         /* ids, separated by a space: one that is not open is nothing */
            for (const char *id = op->arg; *id != '\0';) {
                const size_t n = strcspn(id, " ");
                for (size_t k = 0; k < st->n_open; k++)
                    if (strlen(st->open[k].id) == n && memcmp(st->open[k].id, id, n) == 0) {
                        open_remove(st, k);
                        st->closed = true;
                        x->dirty = true;
                        break;
                    }
                id += n + (id[n] == ' ');
            }
            break;
        case WOP_CLOSE_SESSION:
        case WOP_CLOSE_AGENT:
        case WOP_CLOSE_GONE:
        case WOP_CLOSE_TURN:
            for (size_t k = st->n_open; k-- > 0;) {
                const struct wcall *c = &st->open[k];
                if (strcmp(c->session, q->session) != 0) continue;
                bool go = op->op == WOP_CLOSE_SESSION || (op->op == WOP_CLOSE_AGENT && strcmp(c->agent, op->arg) == 0);
                if (op->op == WOP_CLOSE_GONE && c->agent[0] != '\0') {         /* TM-5: a subagent not running */
                    go = true;
                    for (const char *id = op->arg; *id != '\0' && go;) {
                        const size_t n = strcspn(id, " ");
                        go = !(strlen(c->agent) == n && memcmp(c->agent, id, n) == 0);
                        id += n + (id[n] == ' ');
                    }
                }
                if (op->op == WOP_CLOSE_TURN)       /* TM-5: the main thread's, of an earlier turn: interrupted */
                    go = c->agent[0] == '\0' && c->prompt[0] != '\0' && q->prompt != NULL && q->prompt[0] != '\0' &&
                         strcmp(c->prompt, q->prompt) != 0;
                if (go) {
                    open_remove(st, k);
                    st->closed = true;
                    x->dirty = true;
                }
            }
            break;
        case WOP_TURN_ADD:                  /* SM-10: a turn the span's marker did not begin, its own all the same */
            for (size_t k = 0; q->prompt != NULL && q->prompt[0] != '\0' && k < st->n_marks; k++) {
                struct wmark *m = &st->marks[k];
                if (strcmp(m->session, q->session) != 0 || strcmp(m->name, op->arg) != 0 || m->prompts[0] == '\0') continue;
                bool have = false;
                for (const char *id = m->prompts; *id != '\0' && !have;) {
                    const size_t n = strcspn(id, " ");
                    have = strlen(q->prompt) == n && memcmp(q->prompt, id, n) == 0;
                    id += n + (id[n] == ' ');
                }
                if (have) continue;
                const size_t used = strlen(m->prompts);
                if (used + 1 + strlen(q->prompt) < sizeof m->prompts)
                    snprintf(m->prompts + used, sizeof m->prompts - used, " %s", q->prompt);
                else
                    m->prompts[0] = '\0';      /* too many to keep: the span's turns are not known (SM-10) */
                x->dirty = true;
            }
            break;
        case WOP_MARK: {
            size_t at = st->n_marks;
            for (size_t k = 0; k < st->n_marks; k++)
                if (strcmp(st->marks[k].session, q->session) == 0 && strcmp(st->marks[k].name, op->arg) == 0) at = k;
            if (at == st->n_marks) {
                if (st->n_marks == W_MARK_MAX) {
                    memmove(&st->marks[0], &st->marks[1], (W_MARK_MAX - 1) * sizeof st->marks[0]);
                    st->n_marks--;
                    at--;
                }
                st->n_marks++;
            }
            struct wmark *m = &st->marks[at];
            memset(m, 0, sizeof *m);
            snprintf(m->session, sizeof m->session, "%s", q->session);
            snprintf(m->name, sizeof m->name, "%s", op->arg);
            memcpy(m->day, "1970-01-01", 11);           /* set when its line is written */
            m->ns = x->now;
            m->seen_ns = x->now;
            snprintf(m->prompts, sizeof m->prompts, "%s", q->prompt != NULL ? q->prompt : "");     /* SM-10 */
            struct pending *p = pend(x, "mark");
            snprintf(p->mark, sizeof p->mark, "%s", op->arg);
            p->snap = *st;
            x->dirty = false;
            break;
        }
        case WOP_ACCESS: {
            /* the words before the line is written: they say what no earlier line does (AC-3) */
            if (q->access == NULL || (q->access->n == 0 && !q->access->lost && q->access->n_conn == 0 && !q->access->conn_lost)) break;
            struct wsb b = { 0 };
            access_body(&b, op->arg != NULL ? op->arg : "", q->access);
            if (access_lines(&x->l, q->session, q->access, q->undo != NULL, at_stop(q), &x->read) == -1 || b.bad || x->read.bad) { free(b.p); return nomem(); }
            struct pending *p = pend(x, "access");
            p->body = b.p;
            p->snap = *st;
            x->dirty = false;
            break;
        }
        case WOP_FORGET:
            for (size_t k = st->n_marks; k-- > 0;)
                if (strcmp(st->marks[k].session, q->session) == 0) {
                    memmove(&st->marks[k], &st->marks[k + 1], (st->n_marks - k - 1) * sizeof st->marks[0]);
                    st->n_marks--;
                    x->dirty = true;
                }
            for (size_t k = st->n_told; k-- > 0;)
                if (strcmp(st->told[k], q->session) == 0) {
                    memmove(st->told[k], st->told[k + 1], (st->n_told - k - 1) * sizeof st->told[0]);
                    st->n_told--;
                    x->dirty = true;
                }
            break;
        case WOP_SUMMARY:
            break;
        }
    }
    if (x->dirty) {                             /* closes and the like after the last line: a line of their own */
        struct pending *p = pend(x, "close");
        p->snap = x->l.st;
    }
    const int f = flush(x, q->system && walk.id != 0 ? &walk : NULL);
    if (f == -1) return -1;
    if (f == 1) return 0;                       /* parked */
    wsb_f(&x->out, "%s", x->read.p != NULL ? x->read.p : "");
    if (q->creds) keep_creds(x);
    for (size_t i = 0; q->system && i < q->n_ops; i++)     /* WS-2: start prints the receipt's opening lines */
        if (q->ops[i].op == WOP_START && x->l.st.cursor != 0 &&
            sysreceipt_head(&x->st, x->l.st.cursor, &x->l.st, &x->out) == -1)
            return -1;
    if (q->system) wsb_f(&x->out, "%s", x->tail.p != NULL ? x->tail.p : "");
    if (x->tail.bad) x->out.bad = true;
    for (size_t i = 0; summary && i < q->n_ops; i++)
        if (q->ops[i].op == WOP_SUMMARY && do_summary(x, q->ops[i].arg) == -1) return -1;
    return 0;
}

/* The worker: everything that touches belay's state. Never returns. */
static void worker(const struct wreq *q, int to_sup, int from_sup) {
    static struct wctx x;
    memset(&x, 0, sizeof x);
    x.q = q;
    x.to_sup = to_sup;
    x.from_sup = from_sup;
    x.now = now_ns();
    x.st.dir_fd = x.st.cp_fd = x.st.lock_fd = -1;
    x.l.dfd = -1;
    gitclass_limit(q->deadline_s != 0 ? watch_git_ms : 0);
    int status = 0;
    if (q->system) {
        /* WS-3a: a session of its own, so it outlives the step and its hook;
         * nothing of theirs held open, so neither waits for it */
        setsid();
        const int nul = open("/dev/null", O_RDWR | O_CLOEXEC);
        if (nul != -1) {
            dup2(nul, 0);
            dup2(nul, 1);
            dup2(nul, 2);
            if (nul > 2) close(nul);
        }
    }
    char why[1024];
    stage(&x, "waiting for the lock");
    struct scope sc;
    if (scope_resolve_in(q->docker, q->scope, &sc) == -1) {
        err_text(why, sizeof why);
        wsb_f(&x.out, "belay: " RED " could not record: %s\n", why);
        status = 3;
        goto done;
    }
    if (!q->system && watch_too_wide(sc.path)) {
        char *shown = flag_shown(sc.path, strlen(sc.path));
        wsb_f(&x.out, "belay: " RED " not watching %s: too wide\n", shown != NULL ? shown : "it");
        free(shown);
        status = 3;
        goto done;
    }
    /* back-off (TM-3): read without the lock, and nothing is written */
    bool captures = false;
    for (size_t i = 0; i < q->n_ops; i++) captures |= q->ops[i].op == WOP_STEP;
    if (captures && !q->fresh && !q->system) {          /* WS-3a: none for a system watch */
        struct state ro;
        ro.dir_fd = ro.cp_fd = ro.lock_fd = -1;
        if (state_open(&sc, false, &ro, NULL) == 0) {
            const int64_t until = slow_until(ro.dir_fd, "watch", q->session, x.now, NULL);
            if (until != 0) {
                bool said = q->undo != NULL;            /* SH-14: by the third kill's line; at a Stop, again */
                for (size_t i = 0; i < q->n_ops; i++) said &= q->ops[i].op != WOP_SUMMARY;
                char at[6];
                hhmm(until + 59 * 1000000000LL, at);
                if (!said) wsb_f(&x.out, "belay: " RED " not recording: capturing this directory takes longer than %ld s; trying again from %s\n", q->deadline_s, at);
                status = 4;
            }
        }
        state_close(&ro);
        belay_err_clear();
        if (status != 0) goto done;
    }
    /* WS-3b: a step that finds a walk under way says so and starts none */
    bool plain_step = q->system;
    for (size_t i = 0; i < q->n_ops; i++) plain_step &= q->ops[i].op == WOP_STEP;
    if (plain_step) {
        struct state ro;
        ro.dir_fd = ro.cp_fd = ro.lock_fd = -1;
        struct wstate w = { 0 };
        if (state_open(&sc, false, &ro, NULL) == 0) {
            struct ledger rl;
            if (ledger_open(&ro, false, &rl) == 0) {
                w = rl.st;
                ledger_close(&rl);
            }
        }
        state_close(&ro);
        belay_err_clear();
        if (w.walk_ns != 0) {
            state_lock_wait_ms = 0;
            state_lock_timed_out = false;
            const int got = state_open(&sc, true, &x.st, NULL);
            state_lock_wait_ms = -1;
            if (got == -1 && state_lock_timed_out) {
                char at[6];
                hhmm(w.walk_ns, at);
                wsb_f(&x.out, "belay: walk in progress since %s (%s)\n", at, w.walk_reason);
                belay_err_clear();
                goto done;
            }
            if (got == 0) state_close(&x.st);       /* no one holds it: taken again below, as always */
            x.st.dir_fd = x.st.cp_fd = x.st.lock_fd = -1;
            belay_err_clear();
        }
    }
    if (state_open(&sc, true, &x.st, NULL) == -1 || ledger_open(&x.st, true, &x.l) == -1) {
        const bool refused = belay_err_code() == BELAY_ERR_INVALID;
        err_text(why, sizeof why);
        wsb_f(&x.out, "belay: " RED " could not record: %s\n", why);
        status = refused ? 3 : 4;
        goto done;
    }
    msg(to_sup, 'W', x.l.dir, strlen(x.l.dir));
    x.pend = calloc(WATCH_OPS_MAX + 1, sizeof *x.pend);
    x.found = x.l.st;
    if (x.pend == NULL || work(&x) == -1) {
        if (x.pend == NULL) nomem();
        err_text(why, sizeof why);
        struct wsb body = { 0 };
        char text[1100];
        x.out.n = 0;
        if (x.out.p != NULL) x.out.p[0] = '\0';
        if (x.written == 0) {
            /* nothing of it is on disk: the event leaves the state as it found it */
            x.l.st = x.found;
            snprintf(text, sizeof text, "could not record: %s", why);
        } else {
            /* A line of it is on disk, and the cursor with it. What is written
             * stands: the state is that line's, the step is shown, and it is
             * not said to be lost -- or the next step would record it again
             * (review of #132, 1). */
            x.l.st = x.pend[x.written - 1].snap;
            for (size_t i = 0; i < x.written; i++)
                if (x.pend[i].step != NULL) say_step(&x, x.pend[i].step);
            snprintf(text, sizeof text, "this step is recorded; what came after it failed: %s", why);
        }
        /* kept in the record too, so the summary repeats it */
        wsb_f(&body, "\"trouble\":");
        wsb_json(&body, text);
        wsb_f(&body, ",");
        if (!body.bad && x.l.dfd != -1) ledger_append(&x.l, "trouble", q->session, x.now, body.p, NULL);
        free(body.p);
        belay_err_clear();
        wsb_f(&x.out, "belay: " RED " %s\n", text);
        status = 4;
    }
    if (x.status != 0) status = x.status;
    if (x.parked) {                         /* WS-3a: no one is listening */
        x.out.n = 0;
        if (x.out.p != NULL) x.out.p[0] = '\0';
    }
    if (x.l.unconfirmed) {                  /* written, and not known to have reached the disk */
        wsb_f(&x.out, "belay: " RED " could not confirm the record\n");
        status = 4;
    }
done:
    if (x.out.bad) {
        static const char oom[] = "belay: " RED " could not record: out of memory\n";
        msg(to_sup, 'O', oom, sizeof oom - 1);
        status = 4;
    } else {
        msg(to_sup, 'O', x.out.p != NULL ? x.out.p : "", x.out.n);
    }
    const char st = (char)status;
    msg(to_sup, 'X', &st, 1);
    ledger_close(&x.l);
    state_close(&x.st);
#ifdef __wasi__
    return;                                 /* WA-C7: in the command's own process */
#endif
#ifndef _WIN32
    _exit(0);                               /* there it is a thread (WN-C1) */
#endif
}

/* ---- the supervisor ---- */

/* What the worker has sent so far. */
struct sup {
    char stage[96];
    size_t asked;               /* requests to commit; each gets one answer */
    bool committing;            /* told to go, and no other stage since */
    char walking[96];           /* the walk's words, once it began (WS-3a); "" */
    bool done;
    int status;
    struct wsb lines;
    char over[128];             /* LN-17's words, when the worker sent them */
    char record[PATH_MAX + 80]; /* the record's directory, once the worker has it open and the lock with it; "" */
    char *in;
    size_t have, cap;
    bool bad;
};

/* Reads what there is. 1: more may come; 0: the pipe is closed (or memory ran out). */
static int drain(int fd, struct sup *s) {
    char tmp[4096];
#ifdef __wasi__
    /* WA-C7: what the worker said, from memory; all of it read is a closed pipe */
    (void)fd;
    const size_t left = wasi_msgs.n - wasi_msgs.at, take = left < sizeof tmp ? left : sizeof tmp;
    if (take > 0) memcpy(tmp, wasi_msgs.p + wasi_msgs.at, take);
    wasi_msgs.at += take;
    const ssize_t k = (ssize_t)take;
#else
    const ssize_t k = read(fd, tmp, sizeof tmp);
#endif
    if (k == -1 && (errno == EINTR || errno == EAGAIN)) return 1;
    if (k <= 0) return 0;
    if (s->have + (size_t)k > s->cap) {
        const size_t c = (s->have + (size_t)k) * 2;
        char *q = realloc(s->in, c);
        if (q == NULL) { s->bad = true; return 0; }
        s->in = q;
        s->cap = c;
    }
    memcpy(s->in + s->have, tmp, (size_t)k);
    s->have += (size_t)k;
    size_t at = 0;
    while (s->have - at >= 5) {
        const unsigned char *h = (const unsigned char *)s->in + at;
        const size_t n = ((size_t)h[1] << 24) | ((size_t)h[2] << 16) | ((size_t)h[3] << 8) | (size_t)h[4];
        if (s->have - at - 5 < n) break;
        const char *body = s->in + at + 5;
        if (h[0] == 'S') {
            snprintf(s->stage, sizeof s->stage, "%.*s", (int)n, body);
            if (strcmp(s->stage, "writing the record") != 0) s->committing = false;
            if (strncmp(s->stage, "walking", 7) == 0) snprintf(s->walking, sizeof s->walking, "%s", s->stage);
        } else if (h[0] == 'C') s->asked++;
        else if (h[0] == 'O') wsb_f(&s->lines, "%.*s", (int)n, body);
        else if (h[0] == 'W') snprintf(s->record, sizeof s->record, "%.*s", (int)n, body);
        else if (h[0] == 'N') snprintf(s->over, sizeof s->over, "%.*s", (int)n, body);
        else if (h[0] == 'X' && n == 1) { s->done = true; s->status = body[0]; }
        at += 5 + n;
    }
    memmove(s->in, s->in + at, s->have - at);
    s->have -= at;
    return 1;
}

#ifdef __wasi__
/* WA-C7: the worker in this process, to its end: no deadline, no kill, no
 * second limit, no back-off. What it said is read as the supervisor reads it,
 * and its lines are the event's, whatever they say. */
int watch_run(const struct wreq *q, struct wsb *out) {
    wasi_msgs.n = wasi_msgs.at = 0;
    wasi_msgs.bad = false;
    worker(q, -1, -1);
    struct sup s;
    memset(&s, 0, sizeof s);
    snprintf(s.stage, sizeof s.stage, "starting");
    while (drain(-1, &s) == 1) {}
    int rc = 4;
    if (s.done && !wasi_msgs.bad) {
        wsb_f(out, "%s", s.lines.p != NULL ? s.lines.p : "");
        if (q->over != NULL) snprintf(q->over, q->over_cap, "%s", s.over);
        rc = s.status;
    } else {
        wsb_f(out, "belay: " RED " could not record: out of memory\n");
    }
    out->bad |= s.lines.bad;
    free(s.lines.p);
    free(s.in);
    return rc;
}
#else
static long ms_since(const struct timespec *t0) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (long)((t.tv_sec - t0->tv_sec) * 1000 + (t.tv_nsec - t0->tv_nsec) / 1000000);
}

#ifndef _WIN32
/* After a kill the lock is free: the kill is put in the record, so the
 * summary repeats it. Never waits long for the lock, and says nothing when
 * it cannot: the next step may have it. */
static void record_kill(const struct wreq *q, const char *text) {
    struct scope sc;
    struct state st;
    struct ledger l;
    st.dir_fd = st.cp_fd = st.lock_fd = -1;
    state_lock_wait_ms = 500;
    if (scope_resolve_in(q->docker, q->scope, &sc) == 0 && state_open(&sc, true, &st, NULL) == 0) {
        if (ledger_open(&st, true, &l) == 0) {
            struct wsb body = { 0 };
            wsb_f(&body, "\"trouble\":");
            wsb_json(&body, text);
            wsb_f(&body, ",");
            if (!body.bad) ledger_append(&l, "trouble", q->session, now_ns(), body.p, NULL);
            free(body.p);
            ledger_close(&l);
        }
    }
    state_close(&st);
    state_lock_wait_ms = -1;
    belay_err_clear();
}
#else
/* WN-C1: there is no fork; the worker is a thread, and ends with the process. */
struct beside { const struct wreq *q; int to_sup, from_sup; };
static void worker_beside(void *p) {
    const struct beside b = *(const struct beside *)p;
    free(p);
    worker(b.q, b.to_sup, b.from_sup);
    close(b.to_sup);
    close(b.from_sup);
}
#endif

int watch_run(const struct wreq *q, struct wsb *out) {
    int up[2], down[2];
    if (pipe(up) == -1) {
        wsb_f(out, "belay: " RED " could not record: %s\n", strerror(errno));
        return 4;
    }
    if (pipe(down) == -1) {
        close(up[0]);
        close(up[1]);
        wsb_f(out, "belay: " RED " could not record: %s\n", strerror(errno));
        return 4;
    }
    fflush(NULL);
#ifdef _WIN32
    struct beside *b = malloc(sizeof *b);
    if (b != NULL) *b = (struct beside){ q, up[1], down[0] };
    const pid_t pid = b != NULL ? w_beside(worker_beside, b) : -1;
#else
    const pid_t pid = fork();
#endif
    if (pid == -1) {
        wsb_f(out, "belay: " RED " could not record: %s\n", strerror(errno));
        close(up[0]); close(up[1]); close(down[0]); close(down[1]);
        return 4;
    }
    if (pid == 0) {
        close(up[0]);
        close(down[1]);
        signal(SIGPIPE, SIG_IGN);
        worker(q, up[1], down[0]);
        _exit(4);
    }
#ifndef _WIN32
    close(up[1]);
    close(down[0]);
#endif
    void (*old)(int) = signal(SIGPIPE, SIG_IGN);
    struct sup s;
    memset(&s, 0, sizeof s);
    snprintf(s.stage, sizeof s.stage, "starting");
    struct timespec t0;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    const int64_t began = now_ns();
    const long deadline = q->deadline_s * 1000, second = deadline + watch_second_ms;
    const bool unlimited = q->deadline_s == 0;      /* watch-system WS-3: start, receipt, stop */
    long next_progress = watch_progress_ms;
    bool open = true, late = false;
    size_t answered = 0;
    int rc = 4;
    for (;;) {
        if (s.asked > answered && !watch_withhold_go) {
            answered++;
            s.committing = true;
            if (write(down[1], "g", 1) != 1) open = false;
        }
        if (s.done || !open) break;
        const long el = ms_since(&t0);
        long left = 1000;
        if (!unlimited) {
            /* WS-3a: a walk past the limit is not killed; it ends in its own time */
            if (q->system && s.walking[0] != '\0' && !s.committing && el >= deadline) { late = true; break; }
            left = (s.committing ? second : deadline) - el;
            if (left <= 0) break;
        } else if (q->progress != NULL) {
            if (el >= next_progress) {
                fprintf(q->progress, "belay: still %s (%ld s)\n", s.stage, el / 1000);
                fflush(q->progress);
                next_progress += watch_progress_ms;
            }
            left = next_progress - el;
        }
        struct pollfd pf = { up[0], POLLIN, 0 };
        const int pr = poll(&pf, 1, left > 1000 ? 1000 : left < 1 ? 1 : (int)left);
        if (pr > 0) open = drain(up[0], &s) == 1;
    }
    if (late) {
        /* the lines so far (a late step's), then what this one is doing: its walk goes on, and its
         * checkpoint is the next step's to report */
        wsb_f(out, "%s", s.lines.p != NULL ? s.lines.p : "");
        wsb_f(out, "belay: %s: not finished in %ld s; what changed will be in the next line\n", s.walking, q->deadline_s);
        rc = 0;
    } else if (s.done) {
        /* the worker's own lines, whatever they say */
        wsb_f(out, "%s", s.lines.p != NULL ? s.lines.p : "");
        if (q->over != NULL) snprintf(q->over, q->over_cap, "%s", s.over);
        rc = s.status;
        waitpid(pid, NULL, 0);
    } else if (!open) {
        waitpid(pid, NULL, 0);
        wsb_f(out, "belay: " RED " belay stopped unexpectedly while %s\n", s.stage);
    } else if (s.committing) {
        /* told to go, and no word by the second limit: not killed, a write may be half done */
        wsb_f(out, "belay: " RED " could not confirm the record\n");
    } else {
        kill(pid, SIGKILL);
        waitpid(pid, NULL, 0);
        char text[160];
        if (strcmp(s.stage, "waiting for the lock") == 0 || strcmp(s.stage, "starting") == 0) {
            snprintf(text, sizeof text, "could not record: another belay holds this directory's lock");
        } else {
            snprintf(text, sizeof text, "could not record in %ld s: %s", q->deadline_s, s.stage);
            if (s.record[0] != '\0' && !q->system) slow_note(s.record, q->session, began, now_ns());
#ifndef _WIN32
            record_kill(q, text);
#endif
            const int64_t until = q->undo != NULL && s.record[0] != '\0' ? slow_until(AT_FDCWD, s.record, q->session, now_ns(), NULL) : 0;
            if (until != 0) {                           /* SH-14: said here, and not at each step until then */
                char at[6];
                hhmm(until + 59 * 1000000000LL, at);
                const size_t k = strlen(text);
                snprintf(text + k, sizeof text - k, "; not recording until %s", at);
            }
        }
        wsb_f(out, "belay: " RED " %s\n", text);
    }
    out->bad |= s.lines.bad;
    free(s.lines.p);
    free(s.in);
    close(up[0]);
    close(down[1]);
    signal(SIGPIPE, old);
    return rc;
}
#endif
