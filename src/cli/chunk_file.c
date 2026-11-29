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
};

static int rs_next(struct rs *c) {
    if (chunk_stream_hook != NULL) chunk_stream_hook();
    const int k = chunk_reader_next(c->rd, &c->line, &c->len);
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
    if (want < c->pos) {
        chunk_reader_free(c->rd);
        c->rd = chunk_reader_open(c->s, &c->r);
        if (c->rd == NULL) {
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
    chunk_reader_free(c->rd);
    chunk_root_free(&c->r);
    chunk_store_close(c->s);
    if (c->dfd != -1) close(c->dfd);
    if (c->sfd != -1) close(c->sfd);
    free(c);
    return 0;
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
    snprintf(c->shown, sizeof c->shown, "%s", dir);
    c->dfd = open(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    c->sfd = open(scope_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    int rc = -1;
    if (c->dfd == -1 || c->sfd == -1) belay_err_set(BELAY_ERR_CORRUPT, errno, "manifest: %s is missing", dir);
    else if (root_in(c->dfd, dir, id, &c->r) == 0 && chunk_store_open(c->sfd, scope_dir, false, &c->s) == 0 &&
             (c->rd = chunk_reader_open(c->s, &c->r)) != NULL &&
             (*out = stream_open(c, rs_read, NULL, rs_seek, rs_close)) != NULL)
        rc = 0;
    if (rc == -1) {
        if (belay_err_code() == BELAY_OK) belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
        rs_close(c);
    }
    return rc;
}

void chunk_file_init(void) { belay_manifest_root_open = root_open; }
