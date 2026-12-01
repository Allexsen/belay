/*
 *  See chunk_file.h. Two streams, each a FILE * over the chunk layer:
 *  stdio's cookie streams (fopencookie on glibc, funopen on the BSDs and
 *  macOS), so the library's writer and reader stay as they are, a file's.
 */
#define _GNU_SOURCE

#include "chunk_file.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "belay/error.h"
#include "delta.h"

void (*chunk_capture_step)(const char *step);
struct chunk_capture_stats chunk_capture_last;
bool chunk_take_by_name = true, chunk_share_streams = true;
size_t chunk_shared;
void (*chunk_share_hook)(void);
bool chunk_share_replaced;
struct chunk_share_diag chunk_share_diag;
void (*chunk_stream_hook)(void);

static void step(const char *name) {
    if (chunk_capture_step != NULL) chunk_capture_step(name);
}

/* ---- the stream of a FILE *, either way ---------------------------------------- */

#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
#define FUNOPEN 1
typedef int64_t soff;
#else
typedef off64_t soff;
#endif
typedef ssize_t (*rd_fn)(void *c, char *buf, size_t n);
typedef ssize_t (*wr_fn)(void *c, const char *buf, size_t n);
typedef int (*sk_fn)(void *c, soff *off, int whence);
typedef int (*cl_fn)(void *c);

#ifdef FUNOPEN
/* funopen: one context, the four functions in it. */
struct fun { void *c; rd_fn rd; wr_fn wr; sk_fn sk; cl_fn cl; };
static int fun_read(void *p, char *buf, int n) {
    const struct fun *f = p;
    return (int)f->rd(f->c, buf, (size_t)n);
}
static int fun_write(void *p, const char *buf, int n) {
    const struct fun *f = p;
    return (int)f->wr(f->c, buf, (size_t)n);
}
static fpos_t fun_seek(void *p, fpos_t off, int whence) {
    const struct fun *f = p;
    soff o = (soff)off;
    if (f->sk(f->c, &o, whence) == -1) return -1;
    return (fpos_t)o;
}
static int fun_close(void *p) {
    struct fun *f = p;
    const int rc = f->cl(f->c);
    free(f);
    return rc;
}
static FILE *stream_open(void *c, rd_fn rd, wr_fn wr, sk_fn sk, cl_fn cl) {
    struct fun *f = malloc(sizeof *f);
    if (f == NULL) return NULL;
    *f = (struct fun){ c, rd, wr, sk, cl };
    FILE *s = funopen(f, rd != NULL ? fun_read : NULL, wr != NULL ? fun_write : NULL,
                      sk != NULL ? fun_seek : NULL, fun_close);
    if (s == NULL) free(f);
    return s;
}
#else
static FILE *stream_open(void *c, rd_fn rd, wr_fn wr, sk_fn sk, cl_fn cl) {
    const cookie_io_functions_t io = { .read = rd, .write = wr, .seek = sk, .close = cl };
    return fopencookie(c, rd != NULL ? "rb" : "wb", io);
}
#endif

/* ---- the capture's sink ---------------------------------------------------------- */

struct chunk_sink {
    struct belay_manifest_sink iface;
    struct chunk_store *s;
    struct chunk_enc *enc;
    int cp_dfd;
    char shown[PATH_MAX + 160];
    char *pend;                 /* a line not yet ended, its newline to come */
    size_t pend_n;
    bool failed, discard;
    enum belay_err_code code;
    int err_no;
    char msg[1024];
    struct chunk_root root;
    char root_sha[65];
    /* CH-17 */
    struct chunk_root prev;     /* the previous checkpoint's root, when it can be taken from */
    bool have_prev, no_take, again_wanted, again;
    bool have_hint;             /* for the next line: what the index says of it */
    struct chunk_hint hint;
    char hint_path[4096 + 1];
};

static void sink_fail(struct chunk_sink *k) {
    if (k->failed) return;
    k->failed = true;
    k->code = belay_err_code();
    k->err_no = belay_err_errno();
    snprintf(k->msg, sizeof k->msg, "%s", belay_err_msg());
}

static ssize_t sink_write(void *c, const char *buf, size_t n) {
    struct chunk_sink *k = c;
    if (k->discard) return (ssize_t)n;
    if (k->failed) {
        errno = EBADMSG;
        return -1;
    }
    size_t at = 0;
    while (at < n) {
        const char *nl = memchr(buf + at, '\n', n - at);
        const size_t take = nl != NULL ? (size_t)(nl - (buf + at)) : n - at;
        if (k->pend_n + take > BELAY_MANIFEST_LINE_MAX) {
            belay_err_set(BELAY_ERR_INVALID, 0, "a manifest line longer than %u bytes", BELAY_MANIFEST_LINE_MAX);
            sink_fail(k);
            errno = EBADMSG;
            return -1;
        }
        memcpy(k->pend + k->pend_n, buf + at, take);
        k->pend_n += take;
        at += take;
        if (nl == NULL) break;
        at++;
        const int r = chunk_enc_line_hint(k->enc, k->pend, k->pend_n, k->have_hint ? &k->hint : NULL);
        k->have_hint = false;
        if (r == -1) {
            /* CH-7: a failure of taking by name is one a second encode taking nothing mends */
            if (chunk_enc_stats(k->enc)->take_failed) k->again_wanted = true;
            sink_fail(k);
            errno = EBADMSG;
            return -1;
        }
        k->pend_n = 0;
    }
    return (ssize_t)n;
}

static int sink_close(void *c) {
    (void)c;
    return 0;
}

/* CH-17: the line the stream is given next is this entry's. */
static void sink_entry(void *c, const struct belay_entry *e, unsigned flags) {
    struct chunk_sink *k = c;
    k->have_hint = e->path_len <= sizeof k->hint_path - 1;
    if (!k->have_hint) return;
    memcpy(k->hint_path, e->path, e->path_len);
    k->hint = (struct chunk_hint){ flags, k->hint_path, e->path_len };
}

static FILE *sink_open(void *c) {
    struct chunk_sink *k = c;
    chunk_enc_free(k->enc);
    chunk_root_free(&k->root);
    k->enc = chunk_enc_new(k->s);
    k->pend_n = 0;
    k->failed = k->discard = k->have_hint = k->again_wanted = false;
    if (k->enc == NULL) return NULL;
    if (chunk_take_by_name && k->have_prev && !k->no_take) chunk_enc_take(k->enc, &k->prev);
    FILE *f = stream_open(k, NULL, sink_write, NULL, sink_close);
    if (f == NULL) belay_err_set(BELAY_ERR_NOMEM, errno, "cannot open a chunk manifest's stream");
    return f;
}

static void sink_abandon(void *c, FILE *f) {
    struct chunk_sink *k = c;
    k->discard = true;
    fclose(f);
}

static int sink_publish(void *c, FILE *f, char sha256[65]) {
    struct chunk_sink *k = c;
    if (fclose(f) != 0 || k->failed) {
        if (!k->failed) {
            belay_err_set(BELAY_ERR_IO, errno, "cannot write %s's manifest", k->shown);
            sink_fail(k);
        }
        chunk_sink_error(k);
        return -1;
    }
    if (k->pend_n != 0) {
        belay_err_set(BELAY_ERR_INTERNAL, 0, "internal error: a manifest's last line has no newline");
        return -1;
    }
    /* CH-7: the objects, the durability step, the root, the read-back. */
    if (chunk_enc_finish(k->enc, &k->root) == -1) {
        if (chunk_enc_stats(k->enc)->take_failed) k->again_wanted = true;
        return -1;
    }
    step("objects");
    if (chunk_durable(k->s) == -1) return -1;
    step("durable");
    if (chunk_root_publish(k->cp_dfd, CHUNK_ROOT_NAME, k->shown, &k->root) == -1) return -1;
    step("root");
    /* What a reader will read: the record as it is on disk, its sha256 and
     * size those the encoder hashed, and the stream its objects give back
     * hashing to them. */
    struct chunk_root back;
    if (chunk_root_load(k->cp_dfd, CHUNK_ROOT_NAME, k->shown, NULL, &back) != 0) return -1;
    int rc = 0;
    if (back.rec_len != k->root.rec_len || memcmp(back.rec, k->root.rec, back.rec_len) != 0) {
        belay_err_set(BELAY_ERR_CORRUPT, 0, "%s/%s does not read back as it was written", k->shown, CHUNK_ROOT_NAME);
        rc = -1;
    }
    if (rc == 0) rc = chunk_root_check(k->s, &back);
    chunk_root_free(&back);
    /* CH-7: a name taken that does not read back is mended by encoding again, taking none */
    if (rc == -1 && chunk_enc_stats(k->enc)->taken > 0) k->again_wanted = true;
    if (rc == -1) {
        if (belay_err_code() != BELAY_ERR_NOMEM) belay_err_set(BELAY_ERR_CORRUPT, 0, "%s: the capture's read-back: %s",
                                                               k->shown, belay_err_msg());
        return -1;
    }
    step("readback");
    chunk_root_sha256(&k->root, k->root_sha);
    memcpy(sha256, k->root.sha256, 65);
    const struct chunk_enc_stats *es = chunk_enc_stats(k->enc);
    chunk_capture_last = (struct chunk_capture_stats){ es->taken, es->coded, k->again };
    return 0;
}

struct chunk_sink *chunk_sink_new(const struct state *st, int cp_dfd, const char *shown) {
    struct chunk_sink *k = calloc(1, sizeof *k);
    if (k == NULL || (k->pend = malloc(BELAY_MANIFEST_LINE_MAX + 1)) == NULL) {
        free(k);
        belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
        return NULL;
    }
    k->cp_dfd = cp_dfd;
    snprintf(k->shown, sizeof k->shown, "%s", shown);
    /* What a killed run left in tmp/ goes first (delta.c's protocol): the
     * store writes its objects there. */
    manifest_tmp_sweep(st);
    if (chunk_store_open(st->dir_fd, st->dir, true, &k->s) == -1) {
        chunk_sink_free(k);
        return NULL;
    }
    k->iface = (struct belay_manifest_sink){ sink_open, sink_publish, sink_abandon, k, sink_entry };
    chunk_capture_last = (struct chunk_capture_stats){ 0, 0, false };
    return k;
}

static int root_in(int dfd, const char *shown, long id, struct chunk_root *r);

void chunk_sink_previous(struct chunk_sink *k, const struct state *st, long id, const char *manifest_sha256) {
    char name[16], shown[PATH_MAX + 160];
    snprintf(name, sizeof name, "%ld", id);
    snprintf(shown, sizeof shown, "%s/checkpoints/%ld", st->dir, id);
    const int dfd = st->cp_fd == -1 ? -1 : openat(st->cp_fd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    k->have_prev = dfd != -1 && root_in(dfd, shown, id, &k->prev) == 0;
    if (dfd != -1) close(dfd);
    /* the root the index is of, and none other */
    if (k->have_prev && (manifest_sha256 == NULL || strcmp(k->prev.sha256, manifest_sha256) != 0)) {
        chunk_root_free(&k->prev);
        k->have_prev = false;
    }
    belay_err_clear();
}

bool chunk_sink_again(struct chunk_sink *k) {
    if (!k->again_wanted || k->no_take) return false;
    k->no_take = k->again = true;
    k->again_wanted = false;
    belay_err_clear();
    step("again");
    return true;
}

const struct belay_manifest_sink *chunk_sink_iface(struct chunk_sink *k) { return &k->iface; }

void chunk_sink_error(const struct chunk_sink *k) {
    if (k->failed) belay_err_set(k->code, k->err_no, "%s", k->msg);
}

const struct chunk_root *chunk_sink_root(const struct chunk_sink *k, char root_sha256[65]) {
    memcpy(root_sha256, k->root_sha, 65);
    return &k->root;
}

const struct chunk_store_stats *chunk_sink_stats(const struct chunk_sink *k) { return chunk_store_stats(k->s); }

void chunk_sink_free(struct chunk_sink *k) {
    if (k == NULL) return;
    chunk_enc_free(k->enc);
    chunk_root_free(&k->root);
    chunk_root_free(&k->prev);
    chunk_store_close(k->s);
    free(k->pend);
    free(k);
}

/* ---- a checkpoint's root, checked ------------------------------------------------- */

/* The root of the checkpoint directory `dfd` (`shown`), against its meta.json. */
static int root_in(int dfd, const char *shown, long id, struct chunk_root *r) {
    struct checkpoint c;
    const int got = state_meta_at(dfd, shown, id, &c);
    if (got != 1) {
        if (got == 0) belay_err_set(BELAY_ERR_CORRUPT, 0, "%s has no meta.json: it is no checkpoint", shown);
        return -1;
    }
    if (!c.chunked) {
        belay_err_set(BELAY_ERR_CORRUPT, 0, "%s/meta.json records no root for its %s", shown, CHUNK_ROOT_NAME);
        return -1;
    }
    const int lr = chunk_root_load(dfd, CHUNK_ROOT_NAME, shown, c.root_sha256, r);
    if (lr != 0) return lr;
    if (strcmp(r->sha256, c.manifest_sha256) != 0 || r->size != c.manifest_size) {
        chunk_root_free(r);
        belay_err_set(BELAY_ERR_CORRUPT, 0, "%s: its root and its meta.json disagree on the manifest", shown);
        return -1;
    }
    return 0;
}

int chunk_checkpoint_open(const struct state *st, long id, struct chunk_root *r, struct chunk_store **s) {
    char name[16], shown[PATH_MAX + 160];
    memset(r, 0, sizeof *r);
    *s = NULL;
    snprintf(name, sizeof name, "%ld", id);
    snprintf(shown, sizeof shown, "%s/checkpoints/%ld", st->dir, id);
    if (st->cp_fd == -1) {
        belay_err_set(BELAY_ERR_CORRUPT, 0, "%s is missing", shown);
        return -1;
    }
    const int dfd = openat(st->cp_fd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd == -1) {
        belay_err_set(BELAY_ERR_CORRUPT, errno, "%s is missing", shown);
        return -1;
    }
    struct stat fs;
    if (fstatat(dfd, CHUNK_ROOT_NAME, &fs, AT_SYMLINK_NOFOLLOW) == -1 && errno == ENOENT) {
        close(dfd);
        return CHUNK_GONE;
    }
    int rc = root_in(dfd, shown, id, r);
    close(dfd);
    if (rc == 0 && chunk_store_open(st->dir_fd, st->dir, false, s) == -1) {
        chunk_root_free(r);
        rc = -1;
    }
    return rc;
}

/* CH-11': an object found gone while the checkpoint's meta.json is gone
 * too is a checkpoint removed while it was read. */
static void say_if_removed(int dfd, const char *shown) {
    struct stat ms;
    if (dfd != -1 && fstatat(dfd, "meta.json", &ms, AT_SYMLINK_NOFOLLOW) == -1 && errno == ENOENT)
        belay_err_set(BELAY_ERR_CORRUPT, 0, "%s was removed while it was read", shown);
}

int chunk_checkpoint_write(const struct state *st, long id, FILE *out) {
    struct chunk_root r;
    struct chunk_store *s;
    const int got = chunk_checkpoint_open(st, id, &r, &s);
    if (got != 0) {
        if (got == CHUNK_GONE) belay_err_set(BELAY_ERR_CORRUPT, 0, "%s/checkpoints/%ld has no root", st->dir, id);
        return -1;
    }
    char name[16], shown[PATH_MAX + 160];
    snprintf(name, sizeof name, "%ld", id);
    snprintf(shown, sizeof shown, "%s/checkpoints/%ld", st->dir, id);
    const int dfd = openat(st->cp_fd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    struct chunk_reader *rd = chunk_reader_open(s, &r);
    int k = rd == NULL ? -1 : 1;
    const char *line;
    size_t n;
    while (k == 1) {
        if (chunk_stream_hook != NULL) chunk_stream_hook();
        k = chunk_reader_next(rd, &line, &n);
        if (k == 1 && out != NULL && (fwrite(line, 1, n, out) != n || fputc('\n', out) == EOF)) {
            belay_err_set(BELAY_ERR_IO, errno, "cannot write a manifest");
            k = -1;
        }
    }
    if (k == CHUNK_GONE) say_if_removed(dfd, shown);
    chunk_reader_free(rd);
    if (dfd != -1) close(dfd);
    chunk_root_free(&r);
    chunk_store_close(s);
    return k == 0 ? 0 : -1;
}

/* ---- the reader's stream ----------------------------------------------------------- */

struct group;
struct share;

/*
 *  CH-18: where a stream's lines come from, and a share's: the reader of
 *  what it reads and readers of objects within it (each with lines still to
 *  pass over), or the share it follows now.
 */
struct src {
    struct group *g;            /* the open streams of its state; NULL: it shares nothing */
    bool may_lead;              /* a stream's: it may lead a share */
    struct share *of;           /* a share's: that share; it leads one while that has no partner */
    int dslot;                  /* diagnostics: the stream's number; -1 a share's */
    struct chunk_reader *stk[CHUNK_DEPTH_MAX + 2];
    uint64_t skip[CHUNK_DEPTH_MAX + 2];
    int nstk;
    struct share *sh;           /* followed now, as sh->c[slot] */
    int slot;
    char *own;                  /* a line taken from a share */
};

struct rs {
    struct chunk_store *s;
    struct chunk_root r;
    struct chunk_reader *rd;
    int dfd;                    /* the checkpoint's directory: is it still there */
    int sfd;                    /* the scope's state directory, the store's */
    char shown[PATH_MAX + 200];
    const char *line;
    size_t len, at;             /* the line handed on up to `at`; len + 1 with its newline */
    bool have, eof;
    int64_t pos;
    struct src in;              /* CH-18; in.stk[0] is rd */
};

/*
 *  CH-18: equal objects read once. The open streams of one state directory
 *  form a group. A stream about to enter a tree object (the root's, or an
 *  `S` item's) follows a share another stream leads of the same object at
 *  the same path, when it still holds its first line; else, unless another
 *  object is there in another stream's share, it leads one: a reader of that
 *  object alone, whose lines are held for one to come. Both take their
 *  lines from the share, the bytes each would have read; a share's reader
 *  follows, in turn, what other streams lead below it, and leads below it
 *  while its share has one reader. A share holds its lines from the first
 *  up to SHARE_HOLD bytes, so one that a stream leaves when it rewinds is
 *  joined again from the start by the stream's next pass: whichever order
 *  the streams rewind in, their last passes share. A share is let go at
 *  SHARE_HOLD bytes, or when the only other stream comes to its path with
 *  another object. One that falls SHARE_HOLD behind the other reads the
 *  object itself, passing over what it took.
 */
#define SHARE_HOLD (2u << 20)
#define SHARE_KEPT_MAX 8        /* shares read to their end, kept for one yet to come */

struct share {
    struct share *next;
    struct group *g;
    uint8_t name[CHUNK_NAME_LEN];
    char *prefix;
    size_t plen;
    int depth;
    struct src in;              /* makes the lines; in.nstk 0 once done */
    struct src *c[2];           /* its readers, two at most: the leader, then who joins a free slot */
    uint64_t pos[2];            /* the line each takes next */
    bool joinable, done, failed;    /* joinable: it holds its lines from the first */
    int failed_rc;
    enum belay_err_code code;
    int err_no;
    char msg[600];
    /* the lines held, from `first` up to `made`: line k at index k - first + l_lo */
    char *b;
    size_t b_lo, b_hi, b_cap;
    size_t *off, *len;
    size_t l_lo, l_cap;
    uint64_t first, made;
};

struct group {
    struct group *next;
    dev_t dev;
    ino_t ino;
    int streams;
    int fd;                     /* the state directory, for the shares' store */
    struct chunk_store *s;
    struct share *shares;
};
static struct group *groups;

static int src_share(void *ctx, struct chunk_reader *rd, const uint8_t name[CHUNK_NAME_LEN], const char *prefix,
                     size_t plen, int depth, int level);
static void share_leave(struct src *k);

/* Leaves what it follows and the readers within its first. */
static void src_detach(struct src *k) {
    share_leave(k);
    while (k->nstk > 1) chunk_reader_free(k->stk[--k->nstk]);
}

/* ---- CH-18 diagnostics (chunk_share_diag): counted, never acted on ---- */

static void diag_ev(int who, const char *what) {
    struct chunk_share_diag *d = &chunk_share_diag;
    const size_t n = strlen(d->trace);
    const char w = who < 0 ? 's' : (char)('0' + who % 10);
    if (n + strlen(what) + 6 < sizeof d->trace) snprintf(d->trace + n, sizeof d->trace - n, "%s%c%s", n ? " " : "", w, what);
    else if (n + 4 < sizeof d->trace && strcmp(d->trace + n - 3, "...") != 0) snprintf(d->trace + n, 5, " ...");
}

static int diag_slot(int who) { return who >= 0 && who < 4 ? who : -1; }

/* An event of a stream's, with the objects read so far (since gets0). */
static void diag_at(int who, const char *what) {
    char t[32];
    snprintf(t, sizeof t, "%s@%zu", what, chunk_store_gets - chunk_share_diag.gets0);
    diag_ev(who, t);
}

/* The hook's answer: what for, counted, and in the trace with the depth. */
static int diag_said(const struct src *k, int depth, size_t *count, char why, int rc) {
    (*count)++;
    const char t[3] = { (char)('0' + (depth < 0 ? 0 : depth % 10)), why, '\0' };
    diag_ev(k->dslot, t);
    return rc;
}

static void share_free(struct share *sh) {
    struct group *g = sh->g;
    for (struct share **p = &g->shares; *p != NULL; p = &(*p)->next)
        if (*p == sh) {
            *p = sh->next;
            break;
        }
    for (int i = 0; i < 2; i++)
        if (sh->c[i] != NULL) sh->c[i]->sh = NULL;
    src_detach(&sh->in);
    if (sh->in.nstk > 0) chunk_reader_free(sh->in.stk[0]);
    free(sh->in.own);
    free(sh->prefix);
    free(sh->b);
    free(sh->off);
    free(sh->len);
    free(sh);
}

static struct share *share_new(struct group *g, const uint8_t name[CHUNK_NAME_LEN], const char *prefix, size_t plen,
                               int depth) {
    struct share *sh = calloc(1, sizeof *sh);
    if (sh == NULL || (sh->prefix = malloc(plen + 1)) == NULL) {
        free(sh);
        return NULL;
    }
    sh->g = g;
    memcpy(sh->name, name, CHUNK_NAME_LEN);
    memcpy(sh->prefix, prefix, plen);
    sh->prefix[plen] = '\0';
    sh->plen = plen;
    sh->depth = depth;
    sh->joinable = true;
    struct chunk_reader *rd = chunk_reader_open_sub(g->s, name, prefix, plen, depth);
    if (rd == NULL) {
        free(sh->prefix);
        free(sh);
        return NULL;
    }
    sh->in = (struct src){ .g = g, .may_lead = false, .of = sh, .dslot = -1 };
    sh->in.stk[0] = rd;
    sh->in.nstk = 1;
    chunk_reader_set_share(rd, src_share, &sh->in);
    sh->next = g->shares;
    g->shares = sh;
    return sh;
}

/* Lines no one will take again let go; all held while one may yet join. */
static void share_drop(struct share *sh) {
    if (sh->joinable && sh->b_hi - sh->b_lo > SHARE_HOLD) sh->joinable = false;
    if (sh->joinable) return;
    uint64_t lo = sh->made;
    for (int i = 0; i < 2; i++)
        if (sh->c[i] != NULL && sh->pos[i] < lo) lo = sh->pos[i];
    while (sh->first < lo) {
        sh->b_lo = sh->off[sh->l_lo] + sh->len[sh->l_lo];
        sh->l_lo++;
        sh->first++;
    }
    if (sh->first == sh->made) sh->b_lo = sh->b_hi = sh->l_lo = 0;
}

static int share_append(struct share *sh, const char *line, size_t n) {
    if (sh->l_lo > 0 && (sh->made - sh->first + sh->l_lo + 1 > sh->l_cap || sh->b_hi + n > sh->b_cap)) {
        const size_t held = (size_t)(sh->made - sh->first);       /* to the front */
        memmove(sh->b, sh->b + sh->b_lo, sh->b_hi - sh->b_lo);
        for (size_t i = 0; i < held; i++) {
            sh->off[i] = sh->off[sh->l_lo + i] - sh->b_lo;
            sh->len[i] = sh->len[sh->l_lo + i];
        }
        sh->b_hi -= sh->b_lo;
        sh->b_lo = 0;
        sh->l_lo = 0;
    }
    const size_t idx = sh->l_lo + (size_t)(sh->made - sh->first);
    if (idx + 1 > sh->l_cap) {
        const size_t c = sh->l_cap ? 2 * sh->l_cap : 256;
        size_t *o = realloc(sh->off, c * sizeof *o);
        if (o == NULL) return -1;
        sh->off = o;
        size_t *l = realloc(sh->len, c * sizeof *l);
        if (l == NULL) return -1;
        sh->len = l;
        sh->l_cap = c;
    }
    if (sh->b_hi + n > sh->b_cap) {
        const size_t c = 2 * (sh->b_hi + n) + 4096;
        char *b = realloc(sh->b, c);
        if (b == NULL) return -1;
        sh->b = b;
        sh->b_cap = c;
    }
    memcpy(sh->b + sh->b_hi, line, n);
    sh->off[idx] = sh->b_hi;
    sh->len[idx] = n;
    sh->b_hi += n;
    sh->made++;
    return 0;
}

/* k takes no more lines from its share. A share no one reads is let go,
 * unless it was read to its end and one may yet come for it. */
static void share_leave(struct src *k) {
    struct share *sh = k->sh;
    if (sh == NULL) return;
    sh->c[k->slot] = NULL;
    k->sh = NULL;
    if (sh->c[0] != NULL || sh->c[1] != NULL) {
        share_drop(sh);
        return;
    }
    if (!(sh->joinable && sh->done)) {
        share_free(sh);
        return;
    }
    int kept = 0;
    for (struct share *x = sh->g->shares; x != NULL; x = x->next)
        if (x->c[0] == NULL && x->c[1] == NULL && ++kept > SHARE_KEPT_MAX) {
            share_free(x);              /* the oldest kept: the list is newest first */
            break;
        }
}

/* k reads on from `rd`, within what it reads, first passing `skip` lines. */
static int src_push(struct src *k, struct chunk_reader *rd, uint64_t skip) {
    if (k->nstk >= (int)(sizeof k->stk / sizeof *k->stk)) {
        chunk_reader_free(rd);
        belay_err_set(BELAY_ERR_CORRUPT, 0, "a chunk manifest: directories nested past the limit");
        return -1;
    }
    k->stk[k->nstk] = rd;
    k->skip[k->nstk++] = skip;
    return 0;
}

/* The one behind reads the object itself from where it is. */
static void share_detach(struct share *sh, int i) {
    struct src *k = sh->c[i];
    struct chunk_reader *rd = chunk_reader_open_sub(sh->g->s, sh->name, sh->prefix, sh->plen, sh->depth);
    const uint64_t took = sh->pos[i];
    diag_ev(k->dslot, "D");
    sh->c[i] = NULL;
    k->sh = NULL;
    if (rd != NULL && src_push(k, rd, took) == 0) chunk_reader_set_share(rd, NULL, NULL);
    share_drop(sh);
}

static int src_next(struct src *k, const char **line, size_t *len);

/* The next line of k's share: 1; 0 when k has taken them all (it has left
 * it); else the share's failure. */
static int share_take(struct src *k, const char **line, size_t *len) {
    struct share *sh = k->sh;
    const int i = k->slot;
    if (sh->pos[i] == sh->made) {
        if (sh->failed) {
            belay_err_set(sh->code, sh->err_no, "%s", sh->msg);
            return sh->failed_rc;
        }
        if (sh->done) {
            share_leave(k);
            return 0;
        }
        if (sh->b_hi - sh->b_lo > SHARE_HOLD && sh->c[1 - i] != NULL && sh->pos[1 - i] < sh->made) share_detach(sh, 1 - i);
        const char *l;
        size_t n;
        const int r = src_next(&sh->in, &l, &n);
        if (r == 0) {
            sh->done = true;
            src_detach(&sh->in);
            chunk_reader_free(sh->in.stk[0]);
            sh->in.nstk = 0;
            share_leave(k);
            return 0;
        }
        if (r != 1 || share_append(sh, l, n) == -1) {
            if (r == 1) belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
            sh->failed = true;
            sh->failed_rc = r == CHUNK_GONE ? CHUNK_GONE : -1;
            sh->code = belay_err_code();
            sh->err_no = belay_err_errno();
            snprintf(sh->msg, sizeof sh->msg, "%s", belay_err_msg());
            return sh->failed_rc;
        }
    }
    if (k->own == NULL && (k->own = malloc(BELAY_MANIFEST_LINE_MAX + 1)) == NULL) {
        belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
        return -1;
    }
    const size_t idx = sh->l_lo + (size_t)(sh->pos[i] - sh->first);
    *len = sh->len[idx];
    memcpy(k->own, sh->b + sh->off[idx], *len);
    *line = k->own;
    sh->pos[i]++;
    share_drop(sh);
    return 1;
}

/* The hook of every reader a stream or a share reads (chunk_share_fn). */
static int src_share(void *ctx, struct chunk_reader *rd, const uint8_t name[CHUNK_NAME_LEN], const char *prefix,
                     size_t plen, int depth, int level) {
    (void)rd;
    (void)level;
    struct src *k = ctx;
    struct group *g = k->g;
    struct chunk_share_diag *d = &chunk_share_diag;
    const int ds = diag_slot(k->dslot);
    if (ds >= 0 && d->s[ds].first_ask == 0) d->s[ds].first_ask = g != NULL ? g->streams : -1;
    if (g == NULL) return diag_said(k, depth, &d->no_group, 'G', 0);
    if (k->sh != NULL) return diag_said(k, depth, &d->following, 'F', 0);
    if (!chunk_share_streams) return diag_said(k, depth, &d->off, 'X', 0);
    if (chunk_share_replaced) return diag_said(k, depth, &d->replaced, 'P', 0);
    if (g->streams < 2) return diag_said(k, depth, &d->one_stream, '1', 0);
    bool other = false, other_obj = false;
    for (struct share *sh = g->shares, *next; sh != NULL; sh = next) {
        next = sh->next;
        if (!sh->joinable || sh->c[0] == k || sh->c[1] == k || &sh->in == k || sh->depth != depth ||
            sh->plen != plen || memcmp(sh->prefix, prefix, plen) != 0)
            continue;
        const int free_slot = sh->c[0] == NULL ? 0 : sh->c[1] == NULL ? 1 : -1;      /* two read a share at most */
        if (memcmp(sh->name, name, CHUNK_NAME_LEN) == 0 && sh->first == 0 && free_slot >= 0) {
            sh->c[free_slot] = k;
            sh->pos[free_slot] = 0;
            k->sh = sh;
            k->slot = free_slot;
            chunk_shared++;
            if (chunk_share_hook != NULL) chunk_share_hook();
            return diag_said(k, depth, &d->joined, 'J', 1);
        }
        if (memcmp(sh->name, name, CHUNK_NAME_LEN) != 0) other_obj = true;
        else if (sh->first != 0) d->late_first++;
        else d->late_taken++;
        other = true;                   /* another object there: nothing to share */
        if (g->streams == 2) {
            d->stopped++;
            sh->joinable = false;
            if (sh->c[0] == NULL && sh->c[1] == NULL) share_free(sh);
            else share_drop(sh);
        }
    }
    if (other) return diag_said(k, depth, &d->other, other_obj ? 'O' : 'T', 0);
    if (!k->may_lead && (k->of == NULL || (k->of->c[0] != NULL && k->of->c[1] != NULL)))
        return diag_said(k, depth, &d->no_lead, 'N', 0);
    struct share *sh = share_new(g, name, prefix, plen, depth);
    if (sh == NULL) {
        belay_err_clear();      /* no share: the reader enters it itself */
        return diag_said(k, depth, &d->no_mem, 'M', 0);
    }
    sh->c[0] = k;
    k->sh = sh;
    k->slot = 0;
    return diag_said(k, depth, &d->led, 'L', 1);
}

/* group_join's failure, for the diagnostics: the call, errno, belay's message. */
static struct group *join_failed(const char *call, int err, bool msg) {
    struct chunk_share_diag *d = &chunk_share_diag;
    d->join_null++;
    snprintf(d->join_why, sizeof d->join_why, "%s errno %d: %s", call, err,
             msg && belay_err_code() != BELAY_OK ? belay_err_msg() : "-");
    return NULL;
}

/* The group of the state directory `fd` (`dir`), joined. NULL: none; the
 * stream reads alone. `ds`: the stream's diagnostics slot, or -1. */
static struct group *group_join(int fd, const char *dir, int ds) {
    struct chunk_share_diag *d = &chunk_share_diag;
    struct stat st;
    if (fstat(fd, &st) == -1) return join_failed("fstat", errno, false);
    if (ds >= 0) {
        d->s[ds].dev = (unsigned long long)st.st_dev;
        d->s[ds].ino = (unsigned long long)st.st_ino;
        d->s[ds].group = '-';
    }
    for (struct group *g = groups; g != NULL; g = g->next)
        if (g->dev == st.st_dev && g->ino == st.st_ino) {
            g->streams++;
            if (ds >= 0) d->s[ds].group = 'j';
            return g;
        }
    struct group *g = calloc(1, sizeof *g);
    if (g == NULL) return join_failed("calloc", errno, false);
    g->dev = st.st_dev;
    g->ino = st.st_ino;
    g->fd = fcntl(fd, F_DUPFD_CLOEXEC, 0);
    if (g->fd == -1 || chunk_store_open(g->fd, dir, false, &g->s) == -1) {
        if (g->fd == -1) join_failed("fcntl", errno, false);
        else join_failed("chunk_store_open", belay_err_errno(), true);
        if (g->fd != -1) close(g->fd);
        free(g);
        belay_err_clear();
        return NULL;
    }
    if (ds >= 0) d->s[ds].group = 'n';
    g->streams = 1;
    g->next = groups;
    groups = g;
    return g;
}

static void group_leave(struct rs *c) {
    struct group *g = c->in.g;
    src_detach(&c->in);
    if (g == NULL) return;
    c->in.g = NULL;
    if (--g->streams > 0) {
        if (g->streams < 2)
            for (struct share *sh = g->shares; sh != NULL; sh = sh->next) {
                sh->joinable = false;
                share_drop(sh);
            }
        return;
    }
    while (g->shares != NULL) share_free(g->shares);
    chunk_store_close(g->s);
    close(g->fd);
    for (struct group **p = &groups; *p != NULL; p = &(*p)->next)
        if (*p == g) {
            *p = g->next;
            break;
        }
    free(g);
}

/* The next line: from the share it follows, or the innermost reader. */
static int src_next(struct src *k, const char **line, size_t *len) {
    for (;;) {
        if (k->nstk == 0) return 0;
        if (k->sh != NULL) {
            const int r = share_take(k, line, len);
            if (r == 1 && k->skip[k->nstk - 1] > 0) {   /* the share's lines are the innermost reader's */
                k->skip[k->nstk - 1]--;
                continue;
            }
            if (r != 0) return r;
            continue;
        }
        struct chunk_reader *top = k->stk[k->nstk - 1];
        const int r = chunk_reader_next(top, line, len);
        if (r == CHUNK_FOLLOW) continue;
        if (r == 1 && k->skip[k->nstk - 1] > 0) {
            k->skip[k->nstk - 1]--;
            continue;
        }
        if (r == 0 && k->nstk > 1) {
            chunk_reader_free(top);
            k->nstk--;
            continue;
        }
        return r;
    }
}

/* Stream c's own reader, from the start. */
static int rs_reader(struct rs *c) {
    const int ds = diag_slot(c->in.dslot);
    if (ds >= 0) chunk_share_diag.s[ds].readers++;
    diag_at(c->in.dslot, "R");
    src_detach(&c->in);
    chunk_reader_free(c->rd);
    c->rd = chunk_reader_open(c->s, &c->r);
    c->in.stk[0] = c->rd;
    c->in.skip[0] = 0;
    c->in.nstk = 1;
    c->in.may_lead = true;
    if (c->rd == NULL) return -1;
    if (c->in.g != NULL) chunk_reader_set_share(c->rd, src_share, &c->in);
    return 0;
}

static int rs_next(struct rs *c) {
    if (chunk_stream_hook != NULL) chunk_stream_hook();
    const int k = src_next(&c->in, &c->line, &c->len);
    if (k == 1) {
        c->have = true;
        c->at = 0;
        return 1;
    }
    if (k == 0) {
        c->eof = true;
        return 0;
    }
    if (k == CHUNK_GONE) say_if_removed(c->dfd, c->shown);
    errno = EBADMSG;
    return -1;
}

static ssize_t rs_read(void *p, char *buf, size_t n) {
    struct rs *c = p;
    const int ds = diag_slot(c->in.dslot);
    if (ds >= 0) {
        chunk_share_diag.s[ds].reads++;
        if (n > chunk_share_diag.s[ds].rmax) chunk_share_diag.s[ds].rmax = n;
    }
    size_t out = 0;
    while (out < n) {
        if (!c->have) {
            if (c->eof) break;
            const int k = rs_next(c);
            if (k == 0) break;
            if (k == -1) {
                if (out > 0) break;     /* handed on first; the failure is sticky */
                return -1;
            }
        }
        const size_t whole = c->len + 1;
        while (c->at < whole && out < n) {
            const size_t take = c->at < c->len ? (c->len - c->at < n - out ? c->len - c->at : n - out) : 0;
            if (take > 0) {
                memcpy(buf + out, c->line + c->at, take);
                c->at += take;
                out += take;
            } else {
                buf[out++] = '\n';
                c->at++;
            }
        }
        if (c->at == whole) c->have = false;
    }
    c->pos += (int64_t)out;
    return (ssize_t)out;
}

/* To an offset: one already passed is reached by reading from the start
 * again (a reader goes back only to re-read: racy lines, a rewind). */
static int rs_seek(void *p, soff *off, int whence) {
    struct rs *c = p;
    if (whence == SEEK_CUR && *off == 0) {
        *off = c->pos;
        return 0;
    }
    const int64_t want = whence == SEEK_SET ? (int64_t)*off : whence == SEEK_CUR ? c->pos + (int64_t)*off : -1;
    if (want < 0) {
        errno = EINVAL;
        return -1;
    }
    const int ds = diag_slot(c->in.dslot);
    if (ds >= 0 && want != c->pos) chunk_share_diag.s[ds].seeks++;
    if (want != c->pos) diag_at(c->in.dslot, want < c->pos ? "S<" : "S>");
    if (want < c->pos) {
        if (rs_reader(c) == -1) {
            errno = ENOMEM;
            return -1;
        }
        c->pos = 0;
        c->have = c->eof = false;
    }
    static char skip[65536];
    while (c->pos < want) {
        const size_t n = (size_t)(want - c->pos) < sizeof skip ? (size_t)(want - c->pos) : sizeof skip;
        const ssize_t k = rs_read(c, skip, n);
        if (k <= 0) {
            errno = k == 0 ? EINVAL : EBADMSG;
            return -1;
        }
    }
    *off = c->pos;
    return 0;
}

static int rs_close(void *p) {
    struct rs *c = p;
    diag_at(c->in.dslot, "C");
    group_leave(c);
    free(c->in.own);
    chunk_reader_free(c->rd);
    chunk_root_free(&c->r);
    chunk_store_close(c->s);
    if (c->dfd != -1) close(c->dfd);
    if (c->sfd != -1) close(c->sfd);
    free(c);
    return 0;
}

/* The stream's open, for the diagnostics: its group, in the trace. */
static void diag_open(const struct rs *c) {
    const int ds = diag_slot(c->in.dslot);
    if (ds >= 0 && !chunk_share_streams) chunk_share_diag.s[ds].group = 'o';
    const char gr = ds >= 0 && chunk_share_diag.s[ds].group != '\0' ? chunk_share_diag.s[ds].group : '?';
    const char t[3] = { '+', gr, '\0' };
    diag_at(c->in.dslot, t);
}

/* The library's opener: `path` is <state>/scopes/<x>/checkpoints/<id>/manifest.root. */
static int root_open(const char *path, FILE **out) {
    *out = NULL;
    char dir[PATH_MAX + 200], scope_dir[PATH_MAX + 200];
    const size_t pl = strlen(path), nl = strlen(CHUNK_ROOT_NAME);
    if (pl >= sizeof dir || pl < nl + 2 || strcmp(path + pl - nl, CHUNK_ROOT_NAME) != 0 || path[pl - nl - 1] != '/') {
        belay_err_set(BELAY_ERR_CORRUPT, 0, "manifest: %s is a root record outside belay's state", path);
        return -1;
    }
    snprintf(dir, sizeof dir, "%.*s", (int)(pl - nl - 1), path);
    const char *idp = strrchr(dir, '/');
    const long id = idp != NULL ? state_id_parse(idp + 1) : 0;
    const size_t cl = idp != NULL ? (size_t)(idp - dir) : 0;
    if (id == 0 || cl < 12 || memcmp(dir + cl - 12, "/checkpoints", 12) != 0) {
        belay_err_set(BELAY_ERR_CORRUPT, 0, "manifest: %s is a root record outside belay's state", path);
        return -1;
    }
    snprintf(scope_dir, sizeof scope_dir, "%.*s", (int)(cl - 12), dir);
    struct rs *c = calloc(1, sizeof *c);
    if (c == NULL) {
        belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
        return -1;
    }
    c->dfd = c->sfd = -1;
    c->in.dslot = chunk_share_diag.nstreams < 9 ? chunk_share_diag.nstreams++ : 9;     /* 9: the ninth or later */
    snprintf(c->shown, sizeof c->shown, "%s", dir);
    c->dfd = open(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    c->sfd = open(scope_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    int rc = -1;
    if (c->dfd == -1 || c->sfd == -1) belay_err_set(BELAY_ERR_CORRUPT, errno, "manifest: %s is missing", dir);
    else if (root_in(c->dfd, dir, id, &c->r) == 0 && chunk_store_open(c->sfd, scope_dir, false, &c->s) == 0 &&
             ((c->in.g = chunk_share_streams ? group_join(c->sfd, scope_dir, diag_slot(c->in.dslot)) : NULL),
              diag_open(c), rs_reader(c) == 0) &&
             (*out = stream_open(c, rs_read, NULL, rs_seek, rs_close)) != NULL)
        rc = 0;
    if (rc == -1) {
        if (belay_err_code() == BELAY_OK) belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
        rs_close(c);
    }
    return rc;
}

void chunk_file_init(void) { belay_manifest_root_open = root_open; }
