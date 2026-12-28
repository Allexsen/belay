/*
 *  The root record (CH-5) and the streaming reader (CH-9, CH-13). The
 *  reader is a stack: one level per object it is inside (a list, a frame, a
 *  run of lines) and per inlined frame, each holding its object's payload
 *  until its last item, so memory is one decompressed object a level.
 *  Nothing is handed on from an object before the store has checked all of
 *  it (chunk_store_get).
 */
#define _GNU_SOURCE

#include "chunk_internal.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "belay/error.h"
#include "belay/hash.h"
#include "capture/manifest_decode.h"
#include "capture/serialize.h"
#include "schema/entry.h"

/* ---- the root record ----------------------------------------------------------- */

void chunk_root_free(struct chunk_root *r) {
    free(r->rec);
    memset(r, 0, sizeof *r);
}

void chunk_root_sha256(const struct chunk_root *r, char hex[65]) { chunk_sha_hex(r->rec, r->rec_len, hex); }

int chunk_root_format(struct chunk_root *r, const char *header, size_t header_len, const char *trailer,
                      size_t trailer_len) {
    char obj[65], pre[67] = "null", post[67] = "null", hx[65];
    chunk_hex(r->object, obj);
    if (r->has_pre) {
        chunk_hex(r->pre, hx);
        snprintf(pre, sizeof pre, "\"%s\"", hx);
    }
    if (r->has_post) {
        chunk_hex(r->post, hx);
        snprintf(post, sizeof post, "\"%s\"", hx);
    }
    char first[512];
    const int k = snprintf(first, sizeof first,
                           "{\"belay_root\":1,\"object\":\"%s\",\"pre\":%s,\"post\":%s,\"sha256\":\"%s\",\"size\":%" PRIu64
                           ",\"lines\":%" PRIu64 ",\"codec\":\"deflate\"}\n",
                           obj, pre, post, r->sha256, r->size, r->lines);
    const size_t n = (size_t)k + header_len + 1 + trailer_len + 1;
    if (n > CHUNK_ROOT_MAX) {
        belay_err_set(BELAY_ERR_RANGE, 0, "a root record of %zu bytes is over %u", n, CHUNK_ROOT_MAX);
        return -1;
    }
    char *rec = malloc(n);
    if (rec == NULL) {
        belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
        return -1;
    }
    memcpy(rec, first, (size_t)k);
    memcpy(rec + k, header, header_len);
    rec[(size_t)k + header_len] = '\n';
    memcpy(rec + k + header_len + 1, trailer, trailer_len);
    rec[n - 1] = '\n';
    free(r->rec);
    r->rec = rec;
    r->rec_len = n;
    r->header = rec + k;
    r->header_len = header_len;
    r->trailer = rec + k + header_len + 1;
    r->trailer_len = trailer_len;
    return 0;
}

/* The record's first line, strictly: its keys in order, no spaces. */
struct rp { const char *p, *end; };
static bool lit(struct rp *q, const char *s) {
    const size_t n = strlen(s);
    if ((size_t)(q->end - q->p) < n || memcmp(q->p, s, n) != 0) return false;
    q->p += n;
    return true;
}
static bool hexname(struct rp *q, uint8_t name[CHUNK_NAME_LEN], char *hex) {
    if (q->end - q->p < 64) return false;
    char h[65];
    memcpy(h, q->p, 64);
    h[64] = '\0';
    if (chunk_unhex(h, name) == -1) return false;
    if (hex != NULL) memcpy(hex, h, 65);
    q->p += 64;
    return true;
}
static bool name_or_null(struct rp *q, bool *has, uint8_t name[CHUNK_NAME_LEN]) {
    if (lit(q, "null")) {
        *has = false;
        return true;
    }
    *has = true;
    return lit(q, "\"") && hexname(q, name, NULL) && lit(q, "\"");
}
static bool uint_of(struct rp *q, uint64_t *v) {
    const char *s = q->p;
    uint64_t r = 0;
    while (q->p < q->end && *q->p >= '0' && *q->p <= '9') {
        const unsigned d = (unsigned)(*q->p - '0');
        if (r > (UINT64_MAX - d) / 10) return false;
        r = r * 10 + d;
        q->p++;
    }
    if (q->p == s || (*s == '0' && q->p - s > 1)) return false;
    *v = r;
    return true;
}

int chunk_root_parse(const char *rec, size_t len, const char *what, struct chunk_root *r) {
    memset(r, 0, sizeof *r);
    const char *nl1 = len <= CHUNK_ROOT_MAX ? memchr(rec, '\n', len) : NULL;
    const char *nl2 = nl1 ? memchr(nl1 + 1, '\n', len - (size_t)(nl1 + 1 - rec)) : NULL;
    const char *nl3 = nl2 ? memchr(nl2 + 1, '\n', len - (size_t)(nl2 + 1 - rec)) : NULL;
    struct rp q = { rec, nl1 };
    bool ok = nl3 != NULL && nl3 == rec + len - 1 && lit(&q, "{\"belay_root\":1,\"object\":\"") &&
              hexname(&q, r->object, NULL) && lit(&q, "\",\"pre\":") && name_or_null(&q, &r->has_pre, r->pre) &&
              lit(&q, ",\"post\":") && name_or_null(&q, &r->has_post, r->post) && lit(&q, ",\"sha256\":\"") &&
              hexname(&q, (uint8_t[CHUNK_NAME_LEN]){ 0 }, r->sha256) && lit(&q, "\",\"size\":") &&
              uint_of(&q, &r->size) && lit(&q, ",\"lines\":") && uint_of(&q, &r->lines) &&
              lit(&q, ",\"codec\":\"deflate\"}") && q.p == nl1;
    if (ok) {
        const size_t hl = (size_t)(nl2 - nl1 - 1), tl = (size_t)(nl3 - nl2 - 1);
        /* The second line is a manifest's header, the third its trailer
         * (manifest-v1: the header's first key `belay_manifest`, the
         * trailer's `belay_manifest_end`): two lines swapped are no record belay wrote. */
        static const char HDR[] = "{\"belay_manifest\":", TRL[] = "{\"belay_manifest_end\":";
        ok = hl > 0 && tl > 0 && hl <= BELAY_MANIFEST_LINE_MAX && tl <= BELAY_MANIFEST_LINE_MAX && r->lines >= 2 &&
             hl > sizeof HDR - 1 && memcmp(nl1 + 1, HDR, sizeof HDR - 1) == 0 && tl > sizeof TRL - 1 &&
             memcmp(nl2 + 1, TRL, sizeof TRL - 1) == 0;
    }
    if (!ok) {
        memset(r, 0, sizeof *r);
        belay_err_set(BELAY_ERR_CORRUPT, 0, "%s: not a root record belay writes", what);
        return -1;
    }
    r->rec = malloc(len);
    if (r->rec == NULL) {
        belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
        return -1;
    }
    memcpy(r->rec, rec, len);
    r->rec_len = len;
    r->header = r->rec + (nl1 + 1 - rec);
    r->header_len = (size_t)(nl2 - nl1 - 1);
    r->trailer = r->rec + (nl2 + 1 - rec);
    r->trailer_len = (size_t)(nl3 - nl2 - 1);
    return 0;
}

int chunk_root_load(int dir_fd, const char *name, const char *what, const char *want_sha256, struct chunk_root *r) {
    memset(r, 0, sizeof *r);
    const int fd = openat(dir_fd, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd == -1) {
        if (errno == ENOENT) {
            belay_err_set(BELAY_ERR_CORRUPT, 0, "%s/%s: missing", what, name);
            return CHUNK_GONE;
        }
        belay_err_set(BELAY_ERR_CORRUPT, errno, "%s/%s is not a file belay wrote", what, name);
        return -1;
    }
    struct stat st;
    char *buf = NULL;
    int rc = -1;
    if (fstat(fd, &st) == -1 || !S_ISREG(st.st_mode) || st.st_size > CHUNK_ROOT_MAX) {
        belay_err_set(BELAY_ERR_CORRUPT, 0, "%s/%s is not a file belay wrote", what, name);
        goto out;
    }
    const size_t n = (size_t)st.st_size;
    buf = malloc(n > 0 ? n : 1);
    if (buf == NULL) {
        belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
        goto out;
    }
    size_t got = 0;
    while (got < n) {
        const ssize_t k = read(fd, buf + got, n - got);
        if (k == -1 && errno == EINTR) continue;
        if (k <= 0) {
            belay_err_set(BELAY_ERR_IO, errno, "cannot read %s/%s", what, name);
            goto out;
        }
        got += (size_t)k;
    }
    char path[PATH_MAX + 256];
    snprintf(path, sizeof path, "%s/%s", what, name);
    /* Checked against what was recorded for it before anything in it is read. */
    if (want_sha256 != NULL) {
        char hex[65];
        chunk_sha_hex(buf, n, hex);
        if (strcmp(hex, want_sha256) != 0) {
            belay_err_set(BELAY_ERR_CORRUPT, 0, "%s: its sha256 is not the one recorded for it", path);
            goto out;
        }
    }
    rc = chunk_root_parse(buf, n, path, r);
out:
    free(buf);
    close(fd);
    return rc;
}

int chunk_root_publish(int dir_fd, const char *name, const char *what, const struct chunk_root *r) {
    static unsigned long counter;
    char t[256];
    int fd = -1;
    for (int tries = 0; tries < 16 && fd == -1; tries++) {
        snprintf(t, sizeof t, "%s.tmp.%ld.%lu", name, (long)getpid(), counter++);
        fd = openat(dir_fd, t, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd == -1 && errno != EEXIST) break;
    }
    if (fd == -1) {
        belay_err_set(BELAY_ERR_IO, errno, "cannot create %s/%s", what, t);
        return -1;
    }
    size_t w = 0;
    while (w < r->rec_len) {
        const ssize_t k = write(fd, r->rec + w, r->rec_len - w);
        if (k == -1 && errno == EINTR) continue;
        if (k <= 0) break;
        w += (size_t)k;
    }
    if (w != r->rec_len || fsync(fd) == -1 || close(fd) == -1) {
        belay_err_set(BELAY_ERR_IO, errno, "cannot write %s/%s", what, t);
        if (w != r->rec_len) close(fd);
        unlinkat(dir_fd, t, 0);
        return -1;
    }
    if (renameat(dir_fd, t, dir_fd, name) == -1) {
        belay_err_set(BELAY_ERR_IO, errno, "cannot write %s/%s", what, name);
        unlinkat(dir_fd, t, 0);
        return -1;
    }
    fsync(dir_fd);      /* the record is in place; a directory that cannot sync is no error (publish.c) */
    return 0;
}

/* ---- the reader --------------------------------------------------------------- */

void (*chunk_decode_fault)(char *line, size_t n);

enum lv_kind { LV_LIST, LV_LINES, LV_FRAME };
struct level {
    enum lv_kind kind;
    bool lines;                 /* in the root or racy lines, not the tree */
    struct chunk_obj obj;       /* owned, unless an inlined frame's (payload NULL) */
    struct cur c;               /* a list's names, a P's lines */
    uint64_t left;
    int list_level, depth;
    size_t prefix_len;
    struct chunk_items it;      /* a frame's */
};

enum phase { PH_HEADER, PH_PRE, PH_TREE, PH_POST, PH_TRAILER, PH_DONE, PH_FAILED };
#define AT_DIR 4                /* step's: stopped before a directory */

struct chunk_reader {
    struct chunk_store *s;
    const struct chunk_root *r;
    enum phase ph;
    int failed_rc;
    bool pend;                  /* before a directory not entered: `dir`, its depth */
    struct chunk_dir dir;
    int dir_depth;
    int leave;                  /* the levels under one entered with chunk_reader_enter; -1 */
    int ahead;                  /* an item chunk_reader_at had to read: what kind, a line's bytes */
    const char *ahead_line;
    size_t ahead_len;
    struct level *lv;
    int n, cap;
    size_t held, peak;
    char prefix[4096 + 2];
    struct belay_entry e;
    char line[BELAY_MANIFEST_LINE_MAX + 2];
};

struct chunk_reader *chunk_reader_open(struct chunk_store *s, const struct chunk_root *r) {
    struct chunk_reader *rd = calloc(1, sizeof *rd);
    if (rd == NULL) {
        belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
        return NULL;
    }
    rd->s = s;
    rd->r = r;
    rd->leave = -1;
    return rd;
}

size_t chunk_reader_peak(const struct chunk_reader *rd) { return rd->peak; }

static void pop(struct chunk_reader *rd) {
    struct level *l = &rd->lv[--rd->n];
    if (l->obj.payload != NULL) {
        rd->held -= l->obj.len;
        chunk_obj_free(&l->obj);
    }
}

void chunk_reader_free(struct chunk_reader *rd) {
    if (rd == NULL) return;
    while (rd->n > 0) pop(rd);
    free(rd->lv);
    free(rd);
}

static struct level *push(struct chunk_reader *rd) {
    if (rd->n == rd->cap) {
        const int cap = rd->cap ? rd->cap * 2 : 16;
        struct level *lv = realloc(rd->lv, (size_t)cap * sizeof *lv);
        if (lv == NULL) {
            belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
            return NULL;
        }
        rd->lv = lv;
        rd->cap = cap;
    }
    struct level *l = &rd->lv[rd->n++];
    memset(l, 0, sizeof *l);
    return l;
}

static int bad(const char *why) {
    belay_err_set(BELAY_ERR_CORRUPT, 0, "a chunk manifest: %s", why);
    return -1;
}

/* The object `name` as a new level: in the lines (a P or a list of them) or
 * in the tree (a D or a list of them), `list_level` lists deep. */
static int enter(struct chunk_reader *rd, const uint8_t name[CHUNK_NAME_LEN], bool lines, int list_level, int depth,
                 size_t prefix_len) {
    if (depth > CHUNK_DEPTH_MAX) return bad("directories nested past the limit");
    struct chunk_obj o;
    const int got = chunk_store_get(rd->s, name, &o);
    if (got != 0) return got;
    const bool ok = o.kind == CHUNK_KIND_L ? list_level < CHUNK_LIST_LEVELS
                                           : o.kind == (lines ? CHUNK_KIND_P : CHUNK_KIND_D);
    if (!ok) {
        chunk_obj_free(&o);
        return bad(o.kind == CHUNK_KIND_L ? "lists nested past the limit" : "an object of the wrong kind");
    }
    struct level *l = push(rd);
    if (l == NULL) {
        chunk_obj_free(&o);
        return -1;
    }
    l->obj = o;
    l->lines = lines;
    l->list_level = list_level;
    l->depth = depth;
    l->prefix_len = prefix_len;
    rd->held += o.len;
    if (rd->held > rd->peak) rd->peak = rd->held;
    l->c.p = o.payload;
    l->c.end = o.payload + o.len;
    if (o.kind == CHUNK_KIND_D) {
        l->kind = LV_FRAME;
        return chunk_items_begin(&l->it, o.payload, o.len);
    }
    l->left = o.nitems;
    if (o.kind == CHUNK_KIND_L) {
        uint64_t n;
        l->kind = LV_LIST;
        return cur_varint(&l->c, &n);   /* the count, checked by the store */
    }
    l->kind = LV_LINES;
    return 0;
}

/* The directory rd stopped before: its object, or the inlined frame, which
 * lies in the payload held below it. */
static int enter_dir(struct chunk_reader *rd) {
    rd->pend = false;
    if (rd->dir.tag == CHUNK_S) return enter(rd, rd->dir.body, false, 0, rd->dir_depth, rd->dir.prefix_len);
    struct level *in = push(rd);
    if (in == NULL) return -1;
    in->kind = LV_FRAME;
    in->depth = rd->dir_depth;
    in->prefix_len = rd->dir.prefix_len;
    return chunk_items_begin(&in->it, rd->dir.body, rd->dir.body_len);
}

static int before_dir(struct chunk_reader *rd, enum chunk_tag tag, const uint8_t *body, size_t body_len, int depth,
                      size_t prefix_len) {
    if (depth > CHUNK_DEPTH_MAX) return bad("directories nested past the limit");
    rd->pend = true;
    rd->dir = (struct chunk_dir){ tag, body, body_len, rd->prefix, prefix_len };
    rd->dir_depth = depth;
    return AT_DIR;
}

/* The next of the tree's or the lines' items: CHUNK_LINE, CHUNK_ENTRY,
 * CHUNK_LEFT, AT_DIR; 0 when all levels are done; -1, CHUNK_GONE. */
static int step(struct chunk_reader *rd, const char **line, size_t *len) {
    for (;;) {
        if (rd->leave >= 0 && rd->n <= rd->leave) {
            rd->leave = -1;
            return CHUNK_LEFT;
        }
        if (rd->n == 0) return 0;
        struct level *l = &rd->lv[rd->n - 1];
        if (l->kind == LV_LIST) {
            if (l->left == 0) {
                pop(rd);
                continue;
            }
            const uint8_t *h;
            if (cur_take(&l->c, CHUNK_NAME_LEN, &h) == -1) return -1;
            l->left--;
            const int rc = enter(rd, h, l->lines, l->list_level + 1, l->depth, l->prefix_len);
            if (rc != 0) return rc;
            continue;
        }
        if (l->kind == LV_LINES) {
            if (l->left == 0) {
                pop(rd);
                continue;
            }
            uint64_t n;
            const uint8_t *p;
            if (cur_varint(&l->c, &n) == -1 || cur_take(&l->c, (size_t)n, &p) == -1) return -1;
            l->left--;
            *line = (const char *)p;
            *len = (size_t)n;
            return CHUNK_LINE;
        }
        struct chunk_item item;
        const int k = chunk_items_next(&l->it, &item, &rd->e);
        if (k == -1) return -1;
        if (k == 0) {
            pop(rd);
            continue;
        }
        if (item.tag == CHUNK_V) {
            *line = (const char *)item.body;
            *len = item.body_len;
            return CHUNK_LINE;
        }
        const size_t pl = l->prefix_len + item.name_len;
        if (pl > ENTRY_PATH_MAX || (item.tag != CHUNK_E && pl + 1 > ENTRY_PATH_MAX))
            return bad("a path longer than an entry holds");
        memcpy(rd->prefix + l->prefix_len, item.name, item.name_len);
        if (item.tag == CHUNK_E) {
            memcpy(rd->e.path, rd->prefix, pl);
            rd->e.path_len = pl;
            return CHUNK_ENTRY;
        }
        rd->prefix[pl] = '/';
        return before_dir(rd, item.tag, item.body, item.body_len, l->depth + 1, pl + 1);
    }
}

/* The next item of the manifest, `stop`ping before a directory (AT_DIR) or
 * going into it. A failure is the reader's last answer. */
static int item(struct chunk_reader *rd, bool stop, const char **line, size_t *len) {
    const struct chunk_root *r = rd->r;
    for (;;) {
        int rc = 0;
        if (rd->pend) {
            if (stop) return AT_DIR;
            rc = enter_dir(rd);
        } else {
            switch (rd->ph) {
            case PH_HEADER:
                rd->ph = PH_PRE;
                if (r->has_pre) rc = enter(rd, r->pre, true, 0, 0, 0);
                if (rc != 0) break;
                *line = r->header;
                *len = r->header_len;
                return CHUNK_LINE;
            case PH_PRE:
            case PH_TREE:
            case PH_POST:
                rc = step(rd, line, len);
                if (rc > 0 && rc != AT_DIR) return rc;
                if (rc != 0) break;
                if (rd->ph == PH_PRE) {
                    rd->ph = PH_TREE;
                    rc = before_dir(rd, CHUNK_S, r->object, CHUNK_NAME_LEN, 0, 0);
                } else if (rd->ph == PH_TREE) {
                    rd->ph = PH_POST;
                    if (r->has_post) rc = enter(rd, r->post, true, 0, 0, 0);
                } else {
                    rd->ph = PH_TRAILER;
                }
                break;
            case PH_TRAILER:
                rd->ph = PH_DONE;
                *line = r->trailer;
                *len = r->trailer_len;
                return CHUNK_LINE;
            case PH_DONE:
                return 0;
            case PH_FAILED:
                belay_err_set(BELAY_ERR_CORRUPT, 0, "a chunk manifest read past a failure");
                return rd->failed_rc;
            }
        }
        if (rc == 0 || rc == AT_DIR) continue;
        rd->ph = PH_FAILED;
        rd->pend = false;
        rd->failed_rc = rc == CHUNK_GONE ? CHUNK_GONE : -1;
        return rd->failed_rc;
    }
}

int chunk_reader_next(struct chunk_reader *rd, const char **line, size_t *len) {
    const int got = item(rd, false, line, len);
    if (got != CHUNK_ENTRY) return got;
    size_t n;
    if (entry_serialize(&rd->e, rd->line, sizeof rd->line, &n) == -1) {
        rd->ph = PH_FAILED;
        return rd->failed_rc = bad("an entry that does not serialize");
    }
    if (chunk_decode_fault != NULL) chunk_decode_fault(rd->line, n - 1);
    *line = rd->line;
    *len = n - 1;
    return 1;
}

int chunk_reader_item(struct chunk_reader *rd, const struct belay_entry **e, const char **line, size_t *len) {
    int got = rd->ahead;
    if (got != 0) {
        rd->ahead = 0;
        *line = rd->ahead_line;
        *len = rd->ahead_len;
    } else {
        got = item(rd, false, line, len);
    }
    if (got == CHUNK_ENTRY) {
        if (entry_xattrs(&rd->e) == -1) {       /* the layout keeps their text alone */
            rd->ph = PH_FAILED;
            return rd->failed_rc = -1;
        }
        *e = &rd->e;
    }
    return got;
}

int chunk_reader_at(struct chunk_reader *rd, struct chunk_dir *d) {
    if (rd->ahead != 0) return 0;
    const int got = item(rd, true, &rd->ahead_line, &rd->ahead_len);
    if (got == AT_DIR) {
        *d = rd->dir;
        return 1;
    }
    if (got > 0) rd->ahead = got;
    return got > 0 ? 0 : got;
}

void chunk_reader_pass(struct chunk_reader *rd) { rd->pend = false; }

void chunk_reader_enter(struct chunk_reader *rd) { rd->leave = rd->n; }

/* ---- one frame's items (CH-17) ------------------------------------------------------- */

struct chunk_fiter {
    struct chunk_store *s;
    struct chunk_obj obj[CHUNK_LIST_LEVELS + 1];   /* the lists above, then the segment */
    struct cur c[CHUNK_LIST_LEVELS + 1];
    uint64_t left[CHUNK_LIST_LEVELS + 1];
    bool seg[CHUNK_LIST_LEVELS + 1];
    int n;
    uint8_t *inl;               /* an inlined frame's bytes, copied */
    size_t inl_cap;
    bool in_items;
    struct chunk_items it;
};

struct chunk_fiter *chunk_fiter_new(struct chunk_store *s) {
    struct chunk_fiter *f = calloc(1, sizeof *f);
    if (f == NULL) belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
    else f->s = s;
    return f;
}

static void fiter_reset(struct chunk_fiter *f) {
    while (f->n > 0) chunk_obj_free(&f->obj[--f->n]);
    f->in_items = false;
}

void chunk_fiter_free(struct chunk_fiter *f) {
    if (f == NULL) return;
    fiter_reset(f);
    free(f->inl);
    free(f);
}

/* The object `name` as the next level: a segment's items, or a list. */
static int fiter_push(struct chunk_fiter *f, const uint8_t name[CHUNK_NAME_LEN]) {
    if (f->n > CHUNK_LIST_LEVELS) return bad("lists nested past the limit");
    struct chunk_obj o;
    const int got = chunk_store_get(f->s, name, &o);
    if (got != 0) return got;
    if (o.kind != CHUNK_KIND_D && !(o.kind == CHUNK_KIND_L && f->n < CHUNK_LIST_LEVELS)) {
        chunk_obj_free(&o);
        return bad(o.kind == CHUNK_KIND_L ? "lists nested past the limit" : "an object of the wrong kind");
    }
    const int i = f->n++;
    f->obj[i] = o;
    f->c[i] = (struct cur){ o.payload, o.payload + o.len };
    f->seg[i] = o.kind == CHUNK_KIND_D;
    if (f->seg[i]) {
        f->in_items = true;
        return chunk_items_begin(&f->it, o.payload, o.len);
    }
    f->left[i] = o.nitems;
    uint64_t count;
    return cur_varint(&f->c[i], &count);
}

int chunk_fiter_open(struct chunk_fiter *f, const uint8_t name[CHUNK_NAME_LEN]) {
    fiter_reset(f);
    return fiter_push(f, name);
}

int chunk_fiter_open_inline(struct chunk_fiter *f, const uint8_t *frame, size_t len) {
    fiter_reset(f);
    if (len > f->inl_cap) {
        uint8_t *p = realloc(f->inl, len);
        if (p == NULL) {
            belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
            return -1;
        }
        f->inl = p;
        f->inl_cap = len;
    }
    memcpy(f->inl, frame, len);
    f->in_items = true;
    return chunk_items_begin(&f->it, f->inl, len);
}

void chunk_fiter_open_empty(struct chunk_fiter *f) { fiter_reset(f); }

int chunk_fiter_next(struct chunk_fiter *f, struct chunk_item *item, struct belay_entry *e) {
    for (;;) {
        if (f->in_items) {
            const int k = chunk_items_next(&f->it, item, e);
            if (k != 0) return k;
            f->in_items = false;
            if (f->n > 0 && f->seg[f->n - 1]) chunk_obj_free(&f->obj[--f->n]);
            continue;
        }
        if (f->n == 0) return 0;
        const int i = f->n - 1;
        if (f->left[i] == 0) {
            chunk_obj_free(&f->obj[--f->n]);
            continue;
        }
        const uint8_t *h;
        if (cur_take(&f->c[i], CHUNK_NAME_LEN, &h) == -1) return -1;
        f->left[i]--;
        uint8_t name[CHUNK_NAME_LEN];
        memcpy(name, h, CHUNK_NAME_LEN);
        const int rc = fiter_push(f, name);
        if (rc != 0) return rc;
    }
}

/* ---- reading a root whole ---------------------------------------------------------- */

static int drain(struct chunk_store *s, const struct chunk_root *r, FILE *out, bool check) {
    struct chunk_reader *rd = chunk_reader_open(s, r);
    if (rd == NULL) return -1;
    struct belay_sha256 c;
    belay_sha256_init(&c);
    uint64_t size = 0, lines = 0;
    const char *l;
    size_t n;
    int k;
    while ((k = chunk_reader_next(rd, &l, &n)) == 1) {
        if (check) {
            belay_sha256_update(&c, l, n);
            belay_sha256_update(&c, "\n", 1);
        }
        size += n + 1;
        lines++;
        if (out != NULL && (fwrite(l, 1, n, out) != n || fputc('\n', out) == EOF)) {
            belay_err_set(BELAY_ERR_IO, errno, "cannot write a manifest");
            k = -1;
            break;
        }
    }
    chunk_reader_free(rd);
    if (k != 0) return -1;
    if (check) {
        uint8_t d[32];
        char hex[65];
        belay_sha256_final(&c, d);
        belay_hex_encode(hex, d, sizeof d);
        if (strcmp(hex, r->sha256) != 0 || size != r->size || lines != r->lines) {
            belay_err_set(BELAY_ERR_CORRUPT, 0,
                          "a chunk manifest reads back as %" PRIu64 " bytes in %" PRIu64 " lines, sha256 %s; "
                          "its root says %" PRIu64 ", %" PRIu64 ", %s",
                          size, lines, hex, r->size, r->lines, r->sha256);
            return -1;
        }
    }
    return 0;
}

int chunk_root_check(struct chunk_store *s, const struct chunk_root *r) { return drain(s, r, NULL, true); }
int chunk_root_write(struct chunk_store *s, const struct chunk_root *r, FILE *out) { return drain(s, r, out, false); }
