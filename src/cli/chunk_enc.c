/*
 *  The encoder (chunk.h): a manifest's lines in, in order; objects and a
 *  root out. A stack of open frames, one per directory on the way to the
 *  current line, at most CHUNK_DEPTH_MAX. When a directory closes (the first
 *  line not under it), IN-1 decides from its subtree alone: inlined in its
 *  parent, one object, or segments and a list (SP-1).
 *
 *  A frame is coded two ways at once while it can still be either: whole
 *  (one state from fresh: what an inlined frame or a single object holds)
 *  and in segments (a fresh state at each cut). The two are the same bytes
 *  up to the first cut, so until then they share one buffer. Once the whole
 *  passes SPLIT it is dropped and the segments are handed to the store as
 *  they close; before that, closed segments are held, at most about SPLIT
 *  bytes. So a frame holds about one segment and never its whole directory
 *  (CH-13), and the objects are those the pin's rules make, whatever the
 *  order they are found in.
 *
 *  Taken by name (CH-17): with the previous checkpoint's root and the lines'
 *  hints, a frame starts *lazy* when its directory's listing has not changed
 *  (the root's, always): its items are passed, not coded, while each is
 *  unchanged, and it closes as its previous object, named or inlined, which
 *  is not read. The first item that is not unchanged makes it coded, and its
 *  lazy ancestors before it: each reads its previous frame's items before
 *  that point and codes them as their lines would be (a count and a hash of
 *  their keys must match what was passed), then goes on with its own lines.
 *  A coded frame reads its previous items only to find a lazy child's.
 */
#define _GNU_SOURCE

#include "chunk_internal.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "belay/error.h"
#include "belay/hash.h"
#include "belay/json.h"
#include "capture/manifest_decode.h"
#include "capture/manifest_lex.h"
#include "capture/serialize.h"
#include "schema/entry.h"

struct side {                   /* one coding of a frame's items */
    struct cbuf b;              /* the items' bytes, the count aside */
    uint32_t n;
    struct chunk_estate st;
    uint8_t pn[4096];           /* the previous item's name */
    size_t pn_len;
};

struct held { uint8_t *p; size_t n; uint32_t items; };

/* A frame's previous object (CH-17), as its parent's previous frame names it. */
enum pv_kind { PV_UNKNOWN, PV_NONE, PV_S, PV_I };

struct frame {
    size_t prefix_len;          /* "a/b/": into enc->prefix */
    size_t entries;             /* IN-1's count */
    /* CH-17 */
    bool lazy;                  /* no item coded: every one so far is its previous object's */
    uint64_t passed, pkey;      /* lazy: the items passed, and an FNV-1a of their keys */
    enum pv_kind pv;
    uint8_t pv_name[CHUNK_NAME_LEN];
    struct cbuf pv_inl;         /* PV_I: the inlined frame */
    struct chunk_fiter *cur;    /* its previous frame's items, once asked for */
    bool cur_open, cur_have;    /* cur_have: the cursor is at an item, cur_item */
    struct chunk_item cur_item;
    struct cbuf cur_key;        /* that item's key: its name, '/' after a subtree's */
    struct belay_entry *cur_e;  /* and its entry, an E's */
    struct cbuf still;          /* directories of it whose listing has not changed: names, each NUL-ended */
    bool whole_ok;              /* `whole` holds every item and at most SPLIT bytes */
    bool shared;                /* no cut yet: the current segment is `whole` */
    struct side whole, seg;
    struct held *held;          /* closed segments, while whole_ok */
    size_t n_held, cap_held;
    uint8_t (*hs)[CHUNK_NAME_LEN];   /* segments handed to the store */
    size_t n_hs, cap_hs;
};

struct lines {                  /* root or racy lines: P objects */
    struct cbuf cur;
    uint32_t n;
    uint8_t (*hs)[CHUNK_NAME_LEN];
    size_t n_hs, cap_hs;
};

/* An item waiting to be coded into a frame. */
struct pend {
    enum chunk_tag tag;         /* E: structurally when it round-trips, else V */
    const uint8_t *name;
    size_t name_len;
    const char *line;           /* E, V */
    size_t line_len;
    bool parsed;                /* E: enc->e holds the line's entry */
    const uint8_t *body;        /* S: the child's name; I: its frame */
    size_t body_len;
    uint64_t weight, entries;
    uint32_t cut_crc;           /* of the name, and of `name/` for a subtree */
    const struct belay_entry *ent;      /* E, parsed: the line's entry, and its whole path */
    const char *path;
    size_t path_len;
};

struct chunk_enc {
    struct chunk_store *s;
    struct chunk_acct acct;
    struct chunk_enc_stats st;
    bool failed;
    struct frame *fr[CHUNK_DEPTH_MAX + 1];
    int depth;
    char prefix[4096 + 2];
    uint64_t version;
    struct belay_sha256 sha;
    uint64_t size, lines;
    char *header, *last;
    size_t header_len, last_len;
    bool have_header, have_last, entries_seen, post_seen;
    char prev[4096];
    size_t prev_len;
    bool have_prev;
    struct lines pre, post;
    struct cbuf it, frame_bytes, list;     /* scratch */
    struct belay_entry e, chk;
    char path[4096 + 1];
    size_t path_len;
    char ser[BELAY_MANIFEST_LINE_MAX + 2];
    char b64[2 * BELAY_MANIFEST_LINE_MAX];
    struct obj o;
    /* CH-17 */
    const struct chunk_root *prev_root; /* the previous checkpoint's root: taking by name */
    bool hinting;               /* the lines come with hints: frames may be lazy */
    unsigned last_flags;        /* the held line's hint */
    bool last_hinted;
    char last_path[4096 + 1];
    size_t last_path_len;
    struct obj ro;              /* a previous item coded again */
    struct belay_entry re;
    char rpath[4096 + 1];
    char rline[BELAY_MANIFEST_LINE_MAX + 2];
};

const struct chunk_enc_stats *chunk_enc_stats(const struct chunk_enc *e) { return &e->st; }

static int fail(struct chunk_enc *en, enum belay_err_code code, const char *why) {
    if (code != BELAY_OK) belay_err_set(code, 0, "a manifest to store: %s", why);
    en->failed = true;
    return -1;
}

static void count(struct chunk_enc *en, long d) {
    en->acct.held += (size_t)d;
    if (en->acct.held > en->acct.peak) en->acct.peak = en->acct.held;
}

static int push_hash(struct chunk_enc *en, uint8_t (**hs)[CHUNK_NAME_LEN], size_t *n, size_t *cap,
                     const uint8_t h[CHUNK_NAME_LEN]) {
    if (*n == *cap) {
        const size_t c = *cap ? *cap * 2 : 16;
        void *p = realloc(*hs, c * CHUNK_NAME_LEN);
        if (p == NULL) {
            belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
            return -1;
        }
        count(en, (long)((c - *cap) * CHUNK_NAME_LEN));
        *hs = p;
        *cap = c;
    }
    memcpy((*hs)[(*n)++], h, CHUNK_NAME_LEN);
    return 0;
}

static int put(struct chunk_enc *en, enum chunk_kind kind, const uint8_t *p, size_t n, uint32_t items,
               uint8_t out[CHUNK_NAME_LEN]) {
    en->st.objects++;
    return chunk_store_put(en->s, kind, p, n, items, out);
}

/* ---- lists --------------------------------------------------------------- */

/* A list of names as one L, or cut into lists under a higher one (SP-1). */
static int list_put(struct chunk_enc *en, const uint8_t (*hs)[CHUNK_NAME_LEN], size_t n, int level,
                    uint8_t out[CHUNK_NAME_LEN]) {
    if (level > CHUNK_LIST_LEVELS) {
        belay_err_set(BELAY_ERR_RANGE, 0, "a manifest to store: lists nested past %d", CHUNK_LIST_LEVELS);
        return -1;
    }
    if (8 + 32 * n <= CHUNK_SPLIT) {
        en->list.n = 0;
        if (cb_varint(&en->list, n) == -1 || cb_put(&en->list, hs, n * CHUNK_NAME_LEN) == -1) return -1;
        return put(en, CHUNK_KIND_L, en->list.p, en->list.n, (uint32_t)n, out);
    }
    uint8_t (*tops)[CHUNK_NAME_LEN] = NULL;
    size_t nt = 0, ct = 0, start = 0;
    int rc = 0;
    for (size_t i = 0; i < n && rc == 0; i++) {
        const size_t len = i - start + 1;
        if (8 + 32 * (len + 1) > CHUNK_M || chunk_crc32(hs[i], CHUNK_NAME_LEN) % CHUNK_K == 0) {
            uint8_t h[CHUNK_NAME_LEN];
            rc = list_put(en, hs + start, len, level + 1, h);
            if (rc == 0) rc = push_hash(en, &tops, &nt, &ct, h);
            start = i + 1;
        }
    }
    if (rc == 0 && start < n) {
        uint8_t h[CHUNK_NAME_LEN];
        rc = list_put(en, hs + start, n - start, level + 1, h);
        if (rc == 0) rc = push_hash(en, &tops, &nt, &ct, h);
    }
    if (rc == 0) rc = list_put(en, (const uint8_t (*)[CHUNK_NAME_LEN])tops, nt, level + 1, out);
    count(en, -(long)(ct * CHUNK_NAME_LEN));
    free(tops);
    return rc;
}

/* ---- root and racy lines ----------------------------------------------------- */

static int lines_emit(struct chunk_enc *en, struct lines *l) {
    uint8_t h[CHUNK_NAME_LEN];
    if (put(en, CHUNK_KIND_P, l->cur.p, l->cur.n, l->n, h) == -1) return -1;
    l->cur.n = 0;
    l->n = 0;
    return push_hash(en, &l->hs, &l->n_hs, &l->cap_hs, h);
}

static int lines_add(struct chunk_enc *en, struct lines *l, const char *line, size_t len) {
    uint8_t v[10];
    struct cbuf t = { v, 0, sizeof v, NULL };
    cb_varint(&t, len);
    if (l->n > 0 && l->cur.n + t.n + len + 10 > CHUNK_M && lines_emit(en, l) == -1) return -1;
    if (cb_put(&l->cur, v, t.n) == -1 || cb_put(&l->cur, line, len) == -1) return -1;
    l->n++;
    if (chunk_crc32(line, len) % CHUNK_K == 0) return lines_emit(en, l);
    return 0;
}

static int lines_finish(struct chunk_enc *en, struct lines *l, bool *has, uint8_t out[CHUNK_NAME_LEN]) {
    if (l->n > 0 && lines_emit(en, l) == -1) return -1;
    *has = l->n_hs > 0;
    if (l->n_hs == 1) memcpy(out, l->hs[0], CHUNK_NAME_LEN);
    else if (l->n_hs > 1) return list_put(en, (const uint8_t (*)[CHUNK_NAME_LEN])l->hs, l->n_hs, 1, out);
    return 0;
}

/* ---- items ------------------------------------------------------------------ */

static void side_reset(struct side *sd) {
    sd->b.n = 0;
    sd->n = 0;
    chunk_estate_init(&sd->st);
    sd->pn_len = 0;
}

/* `p` coded against `sd` into en->it, the state it leaves in *after. *is_e:
 * an entry coded structurally (CH-3: only when it gives its line back). */
static int code(struct chunk_enc *en, const struct side *sd, const struct pend *p, struct chunk_estate *after,
                bool *is_e) {
    struct cbuf *it = &en->it;
    *after = sd->st;
    *is_e = false;
    it->n = 0;
    if (p->tag == CHUNK_E && p->parsed) {
        if (cb_byte(it, CHUNK_E) == -1 || chunk_put_name(it, sd->pn, sd->pn_len, p->name, p->name_len) == -1)
            return -1;
        const size_t start = it->n;
        const int r = chunk_entry_put(it, after, p->ent);
        if (r == -1) return -1;
        if (r == 0) {
            struct chunk_estate chk = sd->st;
            struct cur c = { it->p + start, it->p + it->n };
            memset(&en->chk, 0, sizeof en->chk);
            size_t n;
            if (chunk_entry_get(&c, &chk, &en->chk) == 0 && c.p == c.end) {
                memcpy(en->chk.path, p->path, p->path_len);
                en->chk.path_len = p->path_len;
                if (entry_serialize(&en->chk, en->ser, sizeof en->ser, &n) == 0 && n == p->line_len + 1 &&
                    memcmp(en->ser, p->line, p->line_len) == 0) {
                    *is_e = true;
                    return 0;
                }
            }
            belay_err_clear();
        }
        *after = sd->st;
        it->n = 0;
    }
    const enum chunk_tag tag = p->tag == CHUNK_E ? CHUNK_V : p->tag;
    if (cb_byte(it, (uint8_t)tag) == -1 || chunk_put_name(it, sd->pn, sd->pn_len, p->name, p->name_len) == -1)
        return -1;
    switch (tag) {
    case CHUNK_V:
        return cb_varint(it, p->line_len) == -1 ? -1 : cb_put(it, p->line, p->line_len);
    case CHUNK_S:
        return cb_put(it, p->body, CHUNK_NAME_LEN);
    case CHUNK_I:
        return cb_varint(it, p->body_len) == -1 ? -1 : cb_put(it, p->body, p->body_len);
    case CHUNK_E:
        break;
    }
    return -1;
}

static int commit(struct chunk_enc *en, struct side *sd, const struct pend *p, const struct chunk_estate *after) {
    if (cb_put(&sd->b, en->it.p, en->it.n) == -1) return -1;
    sd->n++;
    sd->st = *after;
    memcpy(sd->pn, p->name, p->name_len);
    sd->pn_len = p->name_len;
    return 0;
}

/* A frame's bytes as an object's payload or an inlined frame: count, items. */
static int frame_payload(struct chunk_enc *en, const struct side *sd) {
    en->frame_bytes.n = 0;
    if (cb_varint(&en->frame_bytes, sd->n) == -1) return -1;
    return cb_put(&en->frame_bytes, sd->b.p, sd->b.n);
}

static int hold(struct chunk_enc *en, struct frame *f, const struct side *sd) {
    if (frame_payload(en, sd) == -1) return -1;
    if (f->n_held == f->cap_held) {
        const size_t c = f->cap_held ? f->cap_held * 2 : 4;
        void *p = realloc(f->held, c * sizeof *f->held);
        if (p == NULL) {
            belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
            return -1;
        }
        f->held = p;
        f->cap_held = c;
    }
    struct held *h = &f->held[f->n_held];
    h->p = malloc(en->frame_bytes.n);
    if (h->p == NULL) {
        belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
        return -1;
    }
    memcpy(h->p, en->frame_bytes.p, en->frame_bytes.n);
    h->n = en->frame_bytes.n;
    h->items = sd->n;
    count(en, (long)h->n);
    f->n_held++;
    return 0;
}

static void drop_held(struct chunk_enc *en, struct frame *f) {
    for (size_t i = 0; i < f->n_held; i++) {
        count(en, -(long)f->held[i].n);
        free(f->held[i].p);
    }
    f->n_held = 0;
}

/* The current segment closed: held while the frame may still be whole,
 * else to the store. */
static int complete(struct chunk_enc *en, struct frame *f) {
    int rc;
    if (f->whole_ok) {
        rc = hold(en, f, &f->seg);
    } else {
        uint8_t h[CHUNK_NAME_LEN];
        rc = frame_payload(en, &f->seg);
        if (rc == 0) rc = put(en, CHUNK_KIND_D, en->frame_bytes.p, en->frame_bytes.n, f->seg.n, h);
        if (rc == 0) rc = push_hash(en, &f->hs, &f->n_hs, &f->cap_hs, h);
    }
    side_reset(&f->seg);
    return rc;
}

/* The first cut: what `whole` holds so far is the first segment. */
static int unshare(struct chunk_enc *en, struct frame *f) {
    f->shared = false;
    side_reset(&f->seg);
    return hold(en, f, &f->whole);
}

/* The frame passed SPLIT: it is segments, and those held go to the store. */
static int drop_whole(struct chunk_enc *en, struct frame *f) {
    f->whole_ok = false;
    if (f->shared) {
        const struct side t = f->seg;
        f->seg = f->whole;
        f->whole = t;
        f->shared = false;
    }
    cb_free(&f->whole.b);
    side_reset(&f->whole);
    for (size_t i = 0; i < f->n_held; i++) {
        uint8_t h[CHUNK_NAME_LEN];
        if (put(en, CHUNK_KIND_D, f->held[i].p, f->held[i].n, f->held[i].items, h) == -1 ||
            push_hash(en, &f->hs, &f->n_hs, &f->cap_hs, h) == -1)
            return -1;
    }
    drop_held(en, f);
    return 0;
}

/* Into the current segment, cut before it when it would pass M. */
static int seg_add(struct chunk_enc *en, struct frame *f, const struct pend *p, bool *is_e) {
    struct chunk_estate after;
    if (code(en, &f->seg, p, &after, is_e) == -1) return -1;
    if (f->seg.n > 0 && f->seg.b.n + en->it.n + 10 > CHUNK_M) {
        if (complete(en, f) == -1 || code(en, &f->seg, p, &after, is_e) == -1) return -1;
    }
    return commit(en, &f->seg, p, &after);
}

static int frame_add(struct chunk_enc *en, struct frame *f, const struct pend *p) {
    bool is_e = false;
    if (f->lazy) {
        belay_err_set(BELAY_ERR_INTERNAL, 0, "internal error: an item coded into a directory taken by name");
        return -1;
    }
    en->st.coded++;
    f->entries += p->entries;
    if (f->whole_ok) {
        struct chunk_estate after;
        if (code(en, &f->whole, p, &after, &is_e) == -1) return -1;
        if (f->shared && f->whole.n > 0 && f->whole.b.n + en->it.n + 10 > CHUNK_M && unshare(en, f) == -1) return -1;
        if (commit(en, &f->whole, p, &after) == -1) return -1;
        bool unused;
        if (!f->shared && seg_add(en, f, p, &unused) == -1) return -1;
        if (f->whole.b.n > CHUNK_SPLIT && drop_whole(en, f) == -1) return -1;
    } else if (seg_add(en, f, p, &is_e) == -1) {
        return -1;
    }
    if (p->tag == CHUNK_E) {
        if (is_e) en->st.e_items++;
        else en->st.v_items++;
    }
    /* SP-1's natural cut: after an item whose name's crc32 mod K is below its weight. */
    if (p->cut_crc % CHUNK_K < p->weight) return f->shared ? unshare(en, f) : complete(en, f);
    return 0;
}

/* ---- frames ------------------------------------------------------------------- */

static struct frame *frame_new(struct chunk_enc *en, int depth, size_t prefix_len) {
    struct frame *f = en->fr[depth];
    if (f == NULL) {
        f = calloc(1, sizeof *f);
        if (f == NULL) {
            belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
            return NULL;
        }
        f->whole.b.acct = f->seg.b.acct = &en->acct;
        en->fr[depth] = f;
    }
    f->prefix_len = prefix_len;
    f->entries = 0;
    f->lazy = false;
    f->passed = 0;
    f->pkey = 0xcbf29ce484222325ULL;
    f->pv = PV_UNKNOWN;
    f->pv_inl.n = 0;
    f->cur_open = f->cur_have = false;
    f->still.n = 0;
    f->whole_ok = f->shared = true;
    side_reset(&f->whole);
    side_reset(&f->seg);
    f->n_hs = 0;
    return f;
}

/* A frame's buffers back to nothing (it is reused for the next directory at
 * its depth). */
static void frame_release(struct chunk_enc *en, struct frame *f) {
    if (f->cur != NULL) chunk_fiter_open_empty(f->cur);    /* its objects go */
    f->cur_open = f->cur_have = false;
    drop_held(en, f);
    cb_free(&f->whole.b);
    cb_free(&f->seg.b);
    count(en, -(long)(f->cap_hs * CHUNK_NAME_LEN));
    free(f->hs);
    f->hs = NULL;
    f->n_hs = f->cap_hs = 0;
}

/* IN-1 and SP-1 at the close: *inl with the frame's bytes in
 * en->frame_bytes, or the object's name into `out`. */
static int frame_finish(struct chunk_enc *en, struct frame *f, bool inline_ok, bool *inl, uint8_t out[CHUNK_NAME_LEN]) {
    int rc;
    *inl = false;
    if (inline_ok && f->entries <= CHUNK_T && f->whole_ok && f->whole.b.n <= CHUNK_B) {
        *inl = true;
        en->st.inlined++;
        rc = frame_payload(en, &f->whole);
    } else if (f->whole_ok) {
        rc = frame_payload(en, &f->whole);
        if (rc == 0) rc = put(en, CHUNK_KIND_D, en->frame_bytes.p, en->frame_bytes.n, f->whole.n, out);
    } else {
        rc = f->seg.n > 0 ? complete(en, f) : 0;
        if (rc == 0) rc = list_put(en, (const uint8_t (*)[CHUNK_NAME_LEN])f->hs, f->n_hs, 1, out);
    }
    frame_release(en, f);
    return rc;
}

/* ---- taken by name (CH-17) ------------------------------------------------------ */

static int key_cmp(const uint8_t *a, size_t al, const uint8_t *b, size_t bl) {
    const int c = memcmp(a, b, al < bl ? al : bl);
    return c != 0 ? c : (al > bl) - (al < bl);
}

/* FNV-1a of a key, then of its length: the keys of a frame's items in turn. */
static uint64_t fnv(uint64_t h, const uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; i++) {
        h ^= p[i];
        h *= 0x100000001b3ULL;
    }
    for (int i = 0; i < 8; i++) {
        h ^= (uint8_t)(n >> (8 * i));
        h *= 0x100000001b3ULL;
    }
    return h;
}
#define FNV_START 0xcbf29ce484222325ULL

static void lazy_pass(struct frame *f, const uint8_t *key, size_t n) {
    f->passed++;
    f->pkey = fnv(f->pkey, key, n);
}

static int take_fail(struct chunk_enc *en, const char *why) {
    en->st.take_failed = true;
    belay_err_set(BELAY_ERR_CORRUPT, 0, "a manifest to store: a directory taken by name: %s", why);
    return -1;
}

/* Frame d's key in its parent's frame: its name and '/', in enc->prefix. */
static void frame_key(const struct chunk_enc *en, int d, const uint8_t **k, size_t *n) {
    const size_t from = en->fr[d - 1]->prefix_len;
    *k = (const uint8_t *)en->prefix + from;
    *n = en->fr[d]->prefix_len - from;
}

/* The directories of a frame whose listing has not changed (BELAY_SINK_LISTING_SAME),
 * until their subtree opens or the lines pass where it would: each a 4-byte
 * length and the name. Those whose `name/` sorts before `key` are dropped. */
static void still_prune(struct frame *f, const uint8_t *key, size_t kn) {
    size_t w = 0;
    for (size_t r = 0; r + 4 <= f->still.n;) {
        uint32_t len;
        memcpy(&len, f->still.p + r, 4);
        const uint8_t *nm = f->still.p + r + 4;
        /* `nm/` against key */
        const size_t m = len < kn ? len : kn;
        int c = memcmp(nm, key, m);
        if (c == 0) c = len < kn ? ('/' > key[len] ? 1 : '/' < key[len] ? -1 : (len + 1 < kn ? -1 : len + 1 > kn)) : 1;
        if (c >= 0) {
            memmove(f->still.p + w, f->still.p + r, 4 + len);
            w += 4 + len;
        }
        r += 4 + len;
    }
    f->still.n = w;
}

static int still_add(struct frame *f, const uint8_t *name, size_t n) {
    still_prune(f, name, n);
    const uint32_t len = (uint32_t)n;
    return cb_put(&f->still, &len, 4) == -1 ? -1 : cb_put(&f->still, name, n);
}

/* Was `name` (its key `name/`, kn bytes) one of them? Taken off the list. */
static bool still_take(struct frame *f, const uint8_t *key, size_t kn) {
    still_prune(f, key, kn);
    for (size_t r = 0; r + 4 <= f->still.n;) {
        uint32_t len;
        memcpy(&len, f->still.p + r, 4);
        if (len + 1 == kn && memcmp(f->still.p + r + 4, key, len) == 0) {
            memmove(f->still.p + r, f->still.p + r + 4 + len, f->still.n - r - 4 - len);
            f->still.n -= 4 + len;
            return true;
        }
        r += 4 + len;
    }
    return false;
}

/* The cursor's next item into cur_item, cur_key and cur_e. */
static int cur_load(struct chunk_enc *en, struct frame *f) {
    const int k = chunk_fiter_next(f->cur, &f->cur_item, f->cur_e);
    f->cur_have = k == 1;
    if (k == 0) return 0;
    if (k != 1) {
        en->st.take_failed = true;
        return -1;
    }
    f->cur_key.n = 0;
    if (cb_put(&f->cur_key, f->cur_item.name, f->cur_item.name_len) == -1) return -1;
    if ((f->cur_item.tag == CHUNK_S || f->cur_item.tag == CHUNK_I) && cb_byte(&f->cur_key, '/') == -1) return -1;
    return 0;
}

static int resolve_prev(struct chunk_enc *en, int d);

/* Frame d's previous items, the cursor at the first. */
static int ensure_cursor(struct chunk_enc *en, int d) {
    struct frame *f = en->fr[d];
    if (f->cur_open) return 0;
    if (resolve_prev(en, d) == -1) return -1;
    if (f->cur == NULL && (f->cur = chunk_fiter_new(en->s)) == NULL) return -1;
    if (f->cur_e == NULL && (f->cur_e = malloc(sizeof *f->cur_e)) == NULL) {
        belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
        return -1;
    }
    int rc = 0;
    if (f->pv == PV_S) rc = chunk_fiter_open(f->cur, f->pv_name);
    else if (f->pv == PV_I) rc = chunk_fiter_open_inline(f->cur, f->pv_inl.p, f->pv_inl.n);
    else chunk_fiter_open_empty(f->cur);
    if (rc != 0) {
        en->st.take_failed = true;
        return -1;
    }
    f->cur_open = true;
    return cur_load(en, f);
}

/* Frame f's cursor past every item whose key sorts before `key`. */
static int cur_seek(struct chunk_enc *en, struct frame *f, const uint8_t *key, size_t n) {
    while (f->cur_have && key_cmp(f->cur_key.p, f->cur_key.n, key, n) < 0)
        if (cur_load(en, f) == -1) return -1;
    return 0;
}

/* Frame d's previous object: the previous root's for the root, else what its
 * (coded) parent's previous frame holds at its key, if anything. */
static int resolve_prev(struct chunk_enc *en, int d) {
    struct frame *f = en->fr[d];
    if (f->pv != PV_UNKNOWN) return 0;
    f->pv = PV_NONE;
    if (d == 0) {
        if (en->prev_root != NULL) {
            f->pv = PV_S;
            memcpy(f->pv_name, en->prev_root->object, CHUNK_NAME_LEN);
        }
        return 0;
    }
    struct frame *p = en->fr[d - 1];
    if (p->lazy) {
        belay_err_set(BELAY_ERR_INTERNAL, 0, "internal error: a previous object looked up under a lazy directory");
        return -1;
    }
    const uint8_t *k;
    size_t n;
    frame_key(en, d, &k, &n);
    if (ensure_cursor(en, d - 1) == -1 || cur_seek(en, p, k, n) == -1) return -1;
    if (p->cur_have && key_cmp(p->cur_key.p, p->cur_key.n, k, n) == 0) {
        if (p->cur_item.tag == CHUNK_S) {
            f->pv = PV_S;
            memcpy(f->pv_name, p->cur_item.body, CHUNK_NAME_LEN);
        } else if (p->cur_item.tag == CHUNK_I) {
            f->pv = PV_I;
            f->pv_inl.n = 0;
            if (cb_put(&f->pv_inl, p->cur_item.body, p->cur_item.body_len) == -1) return -1;
        }
    }
    return 0;
}

/* IN-1's count of an inlined frame: an entry 1, a subtree object 1, an
 * inlined subtree what its own frame counts. */
static int inl_count(struct chunk_enc *en, const uint8_t *p, size_t n, int depth, uint64_t *out) {
    if (depth > CHUNK_DEPTH_MAX) return take_fail(en, "directories nested past the limit");
    struct chunk_items *it = malloc(sizeof *it);
    if (it == NULL) {
        belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
        return -1;
    }
    struct chunk_item item;
    uint64_t c = 0;
    int k = chunk_items_begin(it, p, n) == -1 ? -1 : 1;
    while (k == 1 && (k = chunk_items_next(it, &item, &en->chk)) == 1) {
        uint64_t sub = 1;
        if (item.tag == CHUNK_I && inl_count(en, item.body, item.body_len, depth + 1, &sub) == -1) k = -1;
        else c += sub;
    }
    free(it);
    if (k == -1) {
        if (!en->st.take_failed) return take_fail(en, "an inlined frame that does not read");
        return -1;
    }
    *out = c;
    return 0;
}

/* A line into frame d as entry_line codes one: decoded when it can be. */
static int code_line(struct chunk_enc *en, int d, const char *line, size_t len, const uint8_t *name, size_t nlen) {
    const struct frame *f = en->fr[d];
    if (f->prefix_len + nlen > ENTRY_PATH_MAX) return take_fail(en, "a path longer than an entry holds");
    memcpy(en->rpath, en->prefix, f->prefix_len);
    memcpy(en->rpath + f->prefix_len, name, nlen);
    struct pend p = { 0 };
    p.tag = CHUNK_E;
    p.name = name;
    p.name_len = nlen;
    p.line = line;
    p.line_len = len;
    p.path = en->rpath;
    p.path_len = f->prefix_len + nlen;
    p.ent = &en->re;
    p.parsed = lex_object(line, len, &en->ro) == 0 && decode_entry(&en->ro, en->version, &en->re) == 0;
    if (!p.parsed) belay_err_clear();
    p.weight = p.entries = 1;
    p.cut_crc = chunk_crc32(name, nlen);
    return frame_add(en, en->fr[d], &p);
}

/* The item at frame d's cursor, coded into it as a capture coding its line,
 * or closing its subtree, would. */
static int replay_item(struct chunk_enc *en, int d) {
    struct frame *f = en->fr[d];
    const struct chunk_item *it = &f->cur_item;
    if (it->tag == CHUNK_E) {
        const size_t pl = f->prefix_len + it->name_len;
        if (pl > ENTRY_PATH_MAX) return take_fail(en, "a path longer than an entry holds");
        memcpy(f->cur_e->path, en->prefix, f->prefix_len);
        memcpy(f->cur_e->path + f->prefix_len, it->name, it->name_len);
        f->cur_e->path_len = pl;
        size_t n;
        if (entry_serialize(f->cur_e, en->rline, sizeof en->rline, &n) == -1 || n == 0)
            return take_fail(en, "an entry that does not serialize");
        return code_line(en, d, en->rline, n - 1, it->name, it->name_len);
    }
    if (it->tag == CHUNK_V) return code_line(en, d, (const char *)it->body, it->body_len, it->name, it->name_len);
    struct pend p = { 0 };
    p.tag = it->tag;
    p.name = it->name;
    p.name_len = it->name_len;
    p.body = it->body;
    p.body_len = it->body_len;
    p.entries = 1;
    if (it->tag == CHUNK_I && inl_count(en, it->body, it->body_len, 0, &p.entries) == -1) return -1;
    p.weight = p.entries;
    p.cut_crc = chunk_crc32(f->cur_key.p, f->cur_key.n);     /* `name/` */
    return frame_add(en, f, &p);
}

/* Frame d coded from here: its lazy ancestors first, then its previous
 * items before `key`, each coded, which must be the items it passed. */
static int materialize(struct chunk_enc *en, int d, const uint8_t *key, size_t n) {
    struct frame *f = en->fr[d];
    if (!f->lazy) return 0;
    if (d > 0 && en->fr[d - 1]->lazy) {
        const uint8_t *k;
        size_t kn;
        frame_key(en, d, &k, &kn);
        if (materialize(en, d - 1, k, kn) == -1) return -1;
    }
    f->lazy = false;
    if (ensure_cursor(en, d) == -1) return -1;
    uint64_t count = 0, h = FNV_START;
    while (f->cur_have && key_cmp(f->cur_key.p, f->cur_key.n, key, n) < 0) {
        count++;
        h = fnv(h, f->cur_key.p, f->cur_key.n);
        if (replay_item(en, d) == -1 || cur_load(en, f) == -1) return -1;
    }
    if (count != f->passed || h != f->pkey) return take_fail(en, "its previous object does not hold what the index said");
    return 0;
}

/* A directory's frame just opened at enc->depth: lazy when its listing has
 * not changed and its previous object is known (or its parent is lazy too). */
static int child_opened(struct chunk_enc *en) {
    if (!en->hinting) return 0;
    const int d = en->depth;
    struct frame *p = en->fr[d - 1], *f = en->fr[d];
    const uint8_t *k;
    size_t kn;
    frame_key(en, d, &k, &kn);
    const bool still = still_take(p, k, kn);
    if (p->lazy) {
        if (still) {
            f->lazy = true;
            return 0;
        }
        if (materialize(en, d - 1, k, kn) == -1) return -1;
    }
    if (still) {
        if (resolve_prev(en, d) == -1) return -1;
        f->lazy = f->pv == PV_S || f->pv == PV_I;
    }
    return 0;
}

void chunk_enc_take(struct chunk_enc *en, const struct chunk_root *prev) { en->prev_root = prev; }

/* The deepest open directory closes into its parent. */
static int close_top(struct chunk_enc *en) {
    struct frame *f = en->fr[en->depth], *parent = en->fr[en->depth - 1];
    if (f->lazy) {
        /* its previous object, unread: passed in a lazy parent, else its item there */
        const int d = en->depth;
        const uint8_t *k;
        size_t kn;
        frame_key(en, d, &k, &kn);
        en->st.taken++;
        if (parent->lazy) {
            lazy_pass(parent, k, kn);
            frame_release(en, f);
            en->depth--;
            return 0;
        }
        if (resolve_prev(en, d) == -1) return -1;
        if (f->pv != PV_S && f->pv != PV_I) return take_fail(en, "its previous object is not there");
        struct pend p = { 0 };
        p.tag = f->pv == PV_S ? CHUNK_S : CHUNK_I;
        p.name = k;
        p.name_len = kn - 1;
        p.body = f->pv == PV_S ? f->pv_name : f->pv_inl.p;
        p.body_len = f->pv == PV_S ? CHUNK_NAME_LEN : f->pv_inl.n;
        p.entries = 1;
        if (p.tag == CHUNK_I && inl_count(en, p.body, p.body_len, 0, &p.entries) == -1) return -1;
        p.weight = p.entries;
        p.cut_crc = chunk_crc32(k, kn);
        en->depth--;
        const int rc = frame_add(en, parent, &p);
        frame_release(en, f);
        return rc;
    }
    if (parent->lazy) {         /* not reached: a coded frame's ancestors are coded */
        const uint8_t *k;
        size_t kn;
        frame_key(en, en->depth, &k, &kn);
        if (materialize(en, en->depth - 1, k, kn) == -1) return -1;
    }
    bool inl;
    uint8_t h[CHUNK_NAME_LEN];
    const size_t entries = f->entries;
    if (frame_finish(en, f, true, &inl, h) == -1) return -1;
    en->depth--;
    struct pend p = { 0 };
    p.tag = inl ? CHUNK_I : CHUNK_S;
    p.name = (const uint8_t *)en->prefix + parent->prefix_len;
    p.name_len = f->prefix_len - parent->prefix_len - 1;
    p.body = inl ? en->frame_bytes.p : h;
    p.body_len = inl ? en->frame_bytes.n : CHUNK_NAME_LEN;
    p.weight = p.entries = inl ? entries : 1;
    p.cut_crc = chunk_crc32(p.name, p.name_len + 1);     /* `name/`: the prefix holds the slash */
    /* frame_payload's buffer is the item's body: code() copies it out first. */
    if (inl) {
        struct cbuf keep = en->frame_bytes;
        en->frame_bytes = (struct cbuf){ .acct = &en->acct };
        p.body = keep.p;
        const int rc = frame_add(en, parent, &p);
        cb_free(&en->frame_bytes);
        en->frame_bytes = keep;
        return rc;
    }
    return frame_add(en, parent, &p);
}

/* ---- lines -------------------------------------------------------------------- */

static bool is_entry(const char *l, size_t n) {
    return (n >= 9 && memcmp(l, "{\"path\":\"", 9) == 0) || (n >= 13 && memcmp(l, "{\"path_b64\":\"", 13) == 0);
}

/* The entry's path from its first key, into en->path. */
static int line_path(struct chunk_enc *en) {
    const struct pair *p = &en->o.p[0];
    size_t n = 0;
    if (en->o.n == 0 || p->kind != V_STR) return -1;
    if (p->klen == 4 && memcmp(p->key, "path", 4) == 0) {
        if (lex_decode_string(p->val, p->vlen, en->path, ENTRY_PATH_MAX, &n) == -1) return -1;
    } else {
        if (p->vlen >= sizeof en->b64) return -1;
        memcpy(en->b64, p->val, p->vlen);
        en->b64[p->vlen] = '\0';
        if (belay_base64_decode(en->path, ENTRY_PATH_MAX, &n, en->b64) == -1) return -1;
    }
    if (n == 0 || n > ENTRY_PATH_MAX || memchr(en->path, '\0', n) != NULL) return -1;
    en->path_len = n;
    return 0;
}

/* Does the line spell `path` as its first key, plainly? */
static bool hint_names(const char *line, size_t len, const char *path, size_t n) {
    return len > 10 + n && memcmp(line, "{\"path\":\"", 9) == 0 && memcmp(line + 9, path, n) == 0 && line[9 + n] == '"';
}

static int entry_line(struct chunk_enc *en, const char *line, size_t len, const struct chunk_hint *h) {
    if (en->post_seen) return fail(en, BELAY_ERR_INVALID, "an entry after a racy line");
    /* CH-17: with the first entry line it is known whether lines come with hints */
    if (!en->entries_seen) {
        en->hinting = en->prev_root != NULL && h != NULL;
        en->fr[0]->lazy = en->hinting;
    }
    bool same = en->hinting && h != NULL && (h->flags & BELAY_SINK_SAME) && h->path_len > 0 && h->path_len <= ENTRY_PATH_MAX;
    bool lexed = false;
    if (same && hint_names(line, len, h->path, h->path_len)) {
        memcpy(en->path, h->path, h->path_len);
        en->path_len = h->path_len;
    } else {
        if (lex_object(line, len, &en->o) == -1 || line_path(en) == -1) {
            belay_err_clear();
            return fail(en, BELAY_ERR_INVALID, "an entry line whose path cannot be read");
        }
        lexed = true;
        if (same && (en->path_len != h->path_len || memcmp(en->path, h->path, h->path_len) != 0)) same = false;
    }
    const char *path = en->path;
    const size_t pl = en->path_len;
    if (en->have_prev) {
        const size_t m = en->prev_len < pl ? en->prev_len : pl;
        const int c = memcmp(en->prev, path, m);
        if (c > 0 || (c == 0 && en->prev_len >= pl)) return fail(en, BELAY_ERR_INVALID, "lines out of order");
    }
    memcpy(en->prev, path, pl);
    en->prev_len = pl;
    en->have_prev = en->entries_seen = true;
    /* Close what this path is not under, open what it is. */
    while (en->depth > 0) {
        const size_t fl = en->fr[en->depth]->prefix_len;
        if (pl > fl && memcmp(path, en->prefix, fl) == 0) break;
        if (close_top(en) == -1) return fail(en, BELAY_OK, NULL);
    }
    const char *slash = NULL;
    for (size_t i = pl; i > 0; i--)
        if (path[i - 1] == '/') {
            slash = path + i - 1;
            break;
        }
    const size_t want = slash != NULL ? (size_t)(slash - path) + 1 : 0;
    while (en->fr[en->depth]->prefix_len != want) {
        const size_t from = en->fr[en->depth]->prefix_len;
        const char *next = memchr(path + from, '/', pl - from);
        const size_t nl = (size_t)(next - path) + 1;
        if (en->depth + 1 > CHUNK_DEPTH_MAX) return fail(en, BELAY_ERR_INVALID, "directories nested past the limit");
        memcpy(en->prefix + from, path + from, nl - from);
        if (frame_new(en, en->depth + 1, nl) == NULL) return fail(en, BELAY_OK, NULL);
        en->depth++;
        if (child_opened(en) == -1) return fail(en, BELAY_OK, NULL);
    }
    struct pend p = { 0 };
    p.tag = CHUNK_E;
    p.name = (const uint8_t *)path + want;
    p.name_len = pl - want;
    if (p.name_len == 0) return fail(en, BELAY_ERR_INVALID, "an entry path ending in a slash");
    struct frame *f = en->fr[en->depth];
    const bool listing = same && (h->flags & BELAY_SINK_LISTING_SAME);
    if (f->lazy) {
        /* the root's own line passes only with its listing unchanged: nothing removed before it */
        const bool root_line = en->depth == 0 && p.name_len == 1 && p.name[0] == '.';
        if (same && (!root_line || listing)) {
            lazy_pass(f, p.name, p.name_len);
            if (listing && still_add(f, p.name, p.name_len) == -1) return fail(en, BELAY_OK, NULL);
            return 0;
        }
        if (materialize(en, en->depth, p.name, p.name_len) == -1) return fail(en, BELAY_OK, NULL);
    }
    if (listing && still_add(f, p.name, p.name_len) == -1) return fail(en, BELAY_OK, NULL);
    if (!lexed && lex_object(line, len, &en->o) == -1) {
        belay_err_clear();
        return fail(en, BELAY_ERR_INVALID, "an entry line whose path cannot be read");
    }
    p.line = line;
    p.line_len = len;
    p.ent = &en->e;
    p.path = en->path;
    p.path_len = en->path_len;
    p.parsed = decode_entry(&en->o, en->version, &en->e) == 0;
    if (!p.parsed) belay_err_clear();
    p.weight = p.entries = 1;
    p.cut_crc = chunk_crc32(p.name, p.name_len);
    if (frame_add(en, f, &p) == -1) return fail(en, BELAY_OK, NULL);
    return 0;
}

/* A line between the header and the trailer. */
static int middle_line(struct chunk_enc *en, const char *line, size_t len, const struct chunk_hint *h) {
    if (is_entry(line, len)) return entry_line(en, line, len, h);
    if (en->entries_seen) en->post_seen = true;
    if (lines_add(en, en->entries_seen ? &en->post : &en->pre, line, len) == -1) return fail(en, BELAY_OK, NULL);
    return 0;
}

static uint64_t header_version(struct chunk_enc *en, const char *line, size_t len) {
    uint64_t v = 0;
    const struct pair *p;
    if (lex_object(line, len, &en->o) == 0 && (p = lex_get(&en->o, HEADER_FIELDS[H_VERSION].name)) != NULL && p->kind == V_INT &&
        p->vlen < 6) {
        for (size_t i = 0; i < p->vlen; i++) v = v * 10 + (uint64_t)(p->val[i] - '0');
    }
    belay_err_clear();
    return v > 0 ? v : BELAY_MANIFEST_VERSION;
}

struct chunk_enc *chunk_enc_new(struct chunk_store *s) {
    struct chunk_enc *en = calloc(1, sizeof *en);
    if (en == NULL) {
        belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
        return NULL;
    }
    en->s = s;
    en->header = malloc(BELAY_MANIFEST_LINE_MAX);
    en->last = malloc(BELAY_MANIFEST_LINE_MAX);
    en->pre.cur.acct = en->post.cur.acct = en->it.acct = en->frame_bytes.acct = en->list.acct = &en->acct;
    if (en->header == NULL || en->last == NULL || frame_new(en, 0, 0) == NULL) {
        belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
        chunk_enc_free(en);
        return NULL;
    }
    belay_sha256_init(&en->sha);
    return en;
}

void chunk_enc_free(struct chunk_enc *en) {
    if (en == NULL) return;
    for (int i = 0; i <= CHUNK_DEPTH_MAX; i++) {
        if (en->fr[i] == NULL) continue;
        frame_release(en, en->fr[i]);
        free(en->fr[i]->held);
        chunk_fiter_free(en->fr[i]->cur);
        free(en->fr[i]->cur_e);
        cb_free(&en->fr[i]->pv_inl);
        cb_free(&en->fr[i]->cur_key);
        cb_free(&en->fr[i]->still);
        free(en->fr[i]);
    }
    cb_free(&en->pre.cur);
    cb_free(&en->post.cur);
    free(en->pre.hs);
    free(en->post.hs);
    cb_free(&en->it);
    cb_free(&en->frame_bytes);
    cb_free(&en->list);
    free(en->header);
    free(en->last);
    free(en);
}

int chunk_enc_line(struct chunk_enc *en, const char *line, size_t len) { return chunk_enc_line_hint(en, line, len, NULL); }

int chunk_enc_line_hint(struct chunk_enc *en, const char *line, size_t len, const struct chunk_hint *h) {
    if (en->failed) return fail(en, BELAY_ERR_INTERNAL, "internal error: a line after a failure");
    if (len > BELAY_MANIFEST_LINE_MAX) return fail(en, BELAY_ERR_INVALID, "a line over the limit");
    belay_sha256_update(&en->sha, line, len);
    belay_sha256_update(&en->sha, "\n", 1);
    en->size += len + 1;
    en->lines++;
    if (!en->have_header) {
        memcpy(en->header, line, len);
        en->header_len = len;
        en->have_header = true;
        en->version = header_version(en, line, len);
        return 0;
    }
    const struct chunk_hint lh = { en->last_flags, en->last_path, en->last_path_len };
    if (en->have_last && middle_line(en, en->last, en->last_len, en->last_hinted ? &lh : NULL) == -1) return -1;
    memcpy(en->last, line, len);
    en->last_len = len;
    en->have_last = true;
    en->last_hinted = h != NULL && h->path_len <= ENTRY_PATH_MAX;
    if (en->last_hinted) {
        en->last_flags = h->flags;
        memcpy(en->last_path, h->path, h->path_len);
        en->last_path_len = h->path_len;
    }
    en->st.held = en->acct.held;
    en->st.peak = en->acct.peak;
    return 0;
}

int chunk_enc_finish(struct chunk_enc *en, struct chunk_root *out) {
    memset(out, 0, sizeof *out);
    if (en->failed) return fail(en, BELAY_ERR_INTERNAL, "internal error: finished after a failure");
    if (!en->have_last) return fail(en, BELAY_ERR_INVALID, "no header and trailer");
    while (en->depth > 0)
        if (close_top(en) == -1) return fail(en, BELAY_OK, NULL);
    bool inl;
    struct frame *top = en->fr[0];
    int fr_rc = 0;
    if (top->lazy) {            /* CH-17: no entry changed: the previous root object */
        en->st.taken++;
        if ((fr_rc = resolve_prev(en, 0)) == 0) memcpy(out->object, top->pv_name, CHUNK_NAME_LEN);
        frame_release(en, top);
    } else {
        fr_rc = frame_finish(en, top, false, &inl, out->object);
    }
    if (fr_rc == -1 || lines_finish(en, &en->pre, &out->has_pre, out->pre) == -1 ||
        lines_finish(en, &en->post, &out->has_post, out->post) == -1)
        return fail(en, BELAY_OK, NULL);
    uint8_t d[32];
    belay_sha256_final(&en->sha, d);
    belay_hex_encode(out->sha256, d, sizeof d);
    out->size = en->size;
    out->lines = en->lines;
    en->st.held = en->acct.held;
    en->st.peak = en->acct.peak;
    if (chunk_root_format(out, en->header, en->header_len, en->last, en->last_len) == -1)
        return fail(en, BELAY_OK, NULL);
    en->failed = true;      /* finished: no more lines */
    return 0;
}

int chunk_encode_file(struct chunk_store *s, FILE *in, struct chunk_root *out) {
    struct chunk_enc *en = chunk_enc_new(s);
    if (en == NULL) return -1;
    char *buf = NULL;
    size_t cap = 0;
    ssize_t n;
    int rc = 0;
    errno = 0;
    while (rc == 0 && (n = getline(&buf, &cap, in)) != -1) {
        if (n == 0 || buf[n - 1] != '\n') {
            belay_err_set(BELAY_ERR_INVALID, 0, "a manifest to store: its last line has no newline");
            rc = -1;
            break;
        }
        rc = chunk_enc_line(en, buf, (size_t)n - 1);
    }
    if (rc == 0 && ferror(in)) {
        belay_err_set(BELAY_ERR_IO, errno, "cannot read a manifest to store");
        rc = -1;
    }
    if (rc == 0) rc = chunk_enc_finish(en, out);
    free(buf);
    chunk_enc_free(en);
    return rc;
}
