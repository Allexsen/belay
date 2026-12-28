/*
 *  Chunk manifests (test/expect/state-chunks.md): a checkpoint's manifest
 *  stored as a root record naming immutable, content-addressed objects in
 *  the scope's state directory, so that a capture writes only the
 *  directories that changed and every checkpoint is whole by reference. The
 *  format belongs to the state directory: no one outside belay reads it
 *  (CH-1). The byte layout is the pin's ("The byte layout").
 *
 *    objects/<2 hex>/<62 hex>     one object: a 24-byte header and a raw
 *                                 deflate stream, named by the sha256 of its
 *                                 kind byte and uncompressed payload
 *    checkpoints/<id>/manifest.root   the root record (CH-5)
 *
 *  Three parts, each usable alone:
 *
 *  - the store (chunk_store_*): objects written if missing, compared before
 *    reuse and replaced when different or unreadable (CH-8'), and read with
 *    every check of CH-9a before any byte of one is used;
 *  - the encoder (chunk_enc_*): the logical manifest's lines in, in order,
 *    objects and a root out (IN-1, SP-1, CH-3), holding at most the open
 *    frames' items (CH-13);
 *  - the reader (chunk_reader_*): the logical manifest's lines out of a
 *    root, depth first (CH-9), one decompressed object a level held. It
 *    computes no hash of the stream (CH-9); chunk_root_check, the capture's
 *    read-back (CH-7), does.
 *
 *  Nothing here takes the scope's lock: the caller holds it for every write
 *  (CH-8', CH-11'). Nothing here prints: what a caller says (an object
 *  replaced) it reads from the stats.
 */
#ifndef BELAY_CLI_CHUNK_H
#define BELAY_CLI_CHUNK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include "belay/manifest.h"

/* The pin's numbers (state-chunks.md). */
#define CHUNK_M            (128u * 1024u)   /* the largest payload of any object */
#define CHUNK_SPLIT        (32u * 1024u)    /* a frame or list over this is cut */
#define CHUNK_K            256u             /* natural cuts: about one in K entries */
#define CHUNK_T            64u              /* a subtree of at most T entries ... */
#define CHUNK_B            (16u * 1024u)    /* ... and B bytes is inlined (IN-1) */
#define CHUNK_ROOT_MAX     (256u * 1024u)   /* the root record */
#define CHUNK_LIST_LEVELS  4                /* lists of lists, at most this deep */
#define CHUNK_DEPTH_MAX    130              /* directory levels a root may hold */
#define CHUNK_HDR_LEN      24
#define CHUNK_NAME_LEN     32

enum chunk_kind { CHUNK_KIND_D = 1, CHUNK_KIND_L = 2, CHUNK_KIND_P = 3 };
enum chunk_tag { CHUNK_E = 0, CHUNK_V = 1, CHUNK_S = 2, CHUNK_I = 3 };

/* ---- the codec ------------------------------------------------------- */

/* The largest compressed length a reader accepts for `n` payload bytes. */
size_t chunk_zbound(size_t n);

struct chunk_hdr {
    uint8_t  kind;
    uint32_t len, nitems, crc, zlen;
};
/* The header's 24 bytes. chunk_hdr_get checks magic, version, kind, the zero
 * field, len against M and zlen against chunk_zbound(M) (CH-9a): 0, or -1
 * with belay_err CORRUPT ("<what>: ..."). */
void chunk_hdr_put(uint8_t out[CHUNK_HDR_LEN], const struct chunk_hdr *h);
int  chunk_hdr_get(const uint8_t in[CHUNK_HDR_LEN], const char *what, struct chunk_hdr *h);

uint32_t chunk_crc32(const void *p, size_t n);
/* sha256(kind byte || payload). */
void chunk_name(enum chunk_kind kind, const void *payload, size_t len, uint8_t out[CHUNK_NAME_LEN]);
void chunk_hex(const uint8_t name[CHUNK_NAME_LEN], char out[65]);
/* 64 lowercase hex digits into a name: 0, or -1. */
int  chunk_unhex(const char *hex, uint8_t name[CHUNK_NAME_LEN]);

/* A whole object file (header and deflate stream) for a payload, malloc'd
 * into *out: 0, or -1 with belay_err (NOMEM, RANGE for a payload over M). */
int  chunk_object_build(enum chunk_kind kind, const void *payload, size_t len, uint32_t nitems,
                        uint8_t **out, size_t *out_len);

/* `len` bytes as a raw deflate stream, malloc'd into *out (any length: a
 * test makes hostile objects with it). 0, or -1 with belay_err. */
int  chunk_deflate(const void *in, size_t len, uint8_t **out, size_t *out_len);

/*
 *  The entry codec's state: a frame's, from fresh (chunk_estate_init) at
 *  each frame, segment and inlined frame. An entry is coded against the
 *  previous one of its frame and the frame's first `dev`.
 */
struct chunk_estate {
    bool     have;              /* an entry was coded: the fields below are its */
    uint32_t mode, uid, gid;
    uint64_t nlink, ino;
    int64_t  mtime;
    bool     have_iflags;
    uint64_t iflags;            /* the last `iflags` coded in the frame */
    bool     have_dev0;
    uint64_t dev0;              /* the frame's first entry's */
};
void chunk_estate_init(struct chunk_estate *st);

/*
 *  The items of one frame (a D payload, or an inlined frame), in order. For
 *  an E item `e` receives the entry (its path left to the caller: the
 *  frame's prefix and the item's name). name is the item's whole name,
 *  valid until the next call; body: the line (V), the child's 32-byte name
 *  (S), the inlined frame's bytes (I), the entry's bytes (E).
 */
struct chunk_items {
    const uint8_t *p, *end;
    uint64_t left;
    struct chunk_estate st;
    uint8_t name[4096];         /* a path's bytes at most (ENTRY_PATH_MAX) */
    size_t  name_len;
};
struct chunk_item {
    enum chunk_tag tag;
    const uint8_t *name;
    size_t name_len;
    const uint8_t *body;
    size_t body_len;
};
/* 0, or -1 with belay_err CORRUPT. */
int chunk_items_begin(struct chunk_items *it, const uint8_t *frame, size_t len);
/* 1 an item, 0 after the last (the frame must end exactly there), -1. */
int chunk_items_next(struct chunk_items *it, struct chunk_item *item, struct belay_entry *e);

/* Test hook: called with each entry's coded bytes before the encoder checks
 * them (CH-3), so a test can stand for a codec that drifts. NULL in the
 * binary. */
extern void (*chunk_entry_fault)(uint8_t *bytes, size_t n);

/* ---- the store --------------------------------------------------------- */

struct chunk_store_stats {
    size_t   written;           /* objects written: missing, or replaced */
    size_t   reused;            /* objects found equal, not written */
    size_t   healed;            /* of the written, those that replaced a different or unreadable one */
    char     healed_first[65];  /* the first of them, "" when none */
    uint64_t written_bytes;     /* their files' bytes */
    size_t   opened;            /* objects read (chunk_store_get) */
    uint64_t hashed_bytes;      /* bytes hashed to check objects read: kind byte and payload */
};

struct chunk_store;
/* The store of the scope's state directory `dir_fd` (`dir` names it in
 * messages). `write`: objects/ and tmp/ are made when missing. 0, or -1
 * with belay_err. */
int  chunk_store_open(int dir_fd, const char *dir, bool write, struct chunk_store **out);
void chunk_store_close(struct chunk_store *s);
const struct chunk_store_stats *chunk_store_stats(const struct chunk_store *s);

/*
 *  CH-8': an object for this payload. Missing: written to tmp/, then linked
 *  in with no replace (an identical one that won is success). Present: read,
 *  checked and compared with `payload`; equal, nothing is written; different
 *  or unreadable, the writer's bytes are renamed over it (stats.healed).
 *  The name into `name`. 0, or -1 with belay_err.
 */
int chunk_store_put(struct chunk_store *s, enum chunk_kind kind, const void *payload, size_t len,
                    uint32_t nitems, uint8_t name[CHUNK_NAME_LEN]);

/* One object read and checked (CH-9a): a regular file, opened without
 * following links, exactly the header and its declared compressed length;
 * its declared lengths refused past M before anything is allocated; inflated
 * to exactly the declared length, the stream ending there; its crc32, then
 * its sha256 against `name`. The payload is malloc'd: chunk_obj_free.
 * 0; CHUNK_GONE when there is no such file (belay_err CORRUPT set, naming
 * it); -1 with belay_err (CORRUPT, IO, NOMEM). */
#define CHUNK_GONE (-2)
struct chunk_obj {
    enum chunk_kind kind;
    uint32_t nitems;
    uint8_t *payload;
    size_t len;
};
int  chunk_store_get(struct chunk_store *s, const uint8_t name[CHUNK_NAME_LEN], struct chunk_obj *o);
/* Objects read by chunk_store_get in this process, for tests (ES-2, ES-3). */
extern size_t chunk_store_gets;
void chunk_obj_free(struct chunk_obj *o);

/* The durability step, as revision 1 has it: each object written since the
 * store was opened, each shard directory written and objects/ fsynced.
 * (DU-1's choice between this and one syncfs is the capture's.) 0, or -1. */
int chunk_store_sync(struct chunk_store *s);

/* DU-1, the durability step of a capture: chunk_store_sync when at most
 * CHUNK_FSYNC_MAX objects were written since the last, or off Linux 5.8 or
 * later; else one syncfs(2) of the state's filesystem. DU-1': on Linux, one
 * syncfs too when the store found equal an object it did not write (after
 * chunk_store_sync before 5.8). 0, or -1. */
#define CHUNK_FSYNC_MAX 16
int chunk_durable(struct chunk_store *s);
/* Test hook: called with "fsync" or "syncfs" before each such call of the
 * two above. NULL in the binary. */
extern void (*chunk_sync_hook)(const char *call);

/* ---- the root record (CH-5) ---------------------------------------------- */

struct chunk_root {
    uint8_t  object[CHUNK_NAME_LEN];
    bool     has_pre, has_post;
    uint8_t  pre[CHUNK_NAME_LEN], post[CHUNK_NAME_LEN];
    char     sha256[65];        /* the logical manifest's */
    uint64_t size, lines;
    char    *rec;               /* the record's bytes, malloc'd */
    size_t   rec_len;
    const char *header, *trailer;   /* into rec, without their newlines */
    size_t   header_len, trailer_len;
};

/* A record's bytes parsed, strictly (copied into r->rec): 0, or -1 with
 * belay_err CORRUPT. */
int  chunk_root_parse(const char *rec, size_t len, const char *what, struct chunk_root *r);
/* r->rec made from r's fields and the two lines: 0, or -1 (RANGE: over
 * CHUNK_ROOT_MAX). */
int  chunk_root_format(struct chunk_root *r, const char *header, size_t header_len,
                       const char *trailer, size_t trailer_len);
/* The sha256 of the record's bytes (meta.json's root_sha256, CH-6). */
void chunk_root_sha256(const struct chunk_root *r, char hex[65]);
/* `name` under `dir_fd` read (no link followed, a regular file, at most
 * CHUNK_ROOT_MAX), checked against `want_sha256` when not NULL before it is
 * parsed (CH-9), and parsed. Opens no object. 0; CHUNK_GONE when missing;
 * -1 with belay_err. */
int  chunk_root_load(int dir_fd, const char *name, const char *what, const char *want_sha256,
                     struct chunk_root *r);
/* The record written to `<name>.tmp.<pid>.<n>` under `dir_fd`, fsynced,
 * renamed to `name`, and the directory fsynced. 0, or -1 with belay_err. */
int  chunk_root_publish(int dir_fd, const char *name, const char *what, const struct chunk_root *r);
void chunk_root_free(struct chunk_root *r);

/* ---- the encoder ----------------------------------------------------------- */

struct chunk_enc_stats {
    size_t e_items, v_items;    /* entries coded structurally, verbatim (CH-3) */
    size_t inlined;             /* subtrees inlined (IN-1) */
    size_t objects;             /* objects handed to the store */
    size_t held, peak;          /* bytes of the open frames' buffers, now and at most */
    size_t taken;               /* directories taken by name (CH-17) */
    size_t coded;               /* items coded: entries, verbatim lines, subtrees */
    bool   take_failed;         /* the failure was taking by name's: a previous object unreadable, or not what the index said */
};
struct chunk_enc;
struct chunk_enc *chunk_enc_new(struct chunk_store *s);
/* CH-17: take directories by name from `prev` (the previous checkpoint's
 * root, outliving the encoder), as the lines' hints say. Before the first
 * line. */
void chunk_enc_take(struct chunk_enc *e, const struct chunk_root *prev);
/* What the index says of an entry line (belay_manifest_sink's entry hook):
 * BELAY_SINK_SAME, BELAY_SINK_LISTING_SAME, and the entry's path. */
struct chunk_hint {
    unsigned flags;
    const char *path;
    size_t path_len;
};
/* One line of the logical manifest, without its newline, in order; an entry
 * line with its hint or NULL. 0, or -1 with belay_err (INVALID: lines out of
 * order, an entry after a racy line, a line over BELAY_MANIFEST_LINE_MAX,
 * too deep). */
int  chunk_enc_line(struct chunk_enc *e, const char *line, size_t len);
int  chunk_enc_line_hint(struct chunk_enc *e, const char *line, size_t len, const struct chunk_hint *h);
/* The root, after the last line: 0, or -1 with belay_err. */
int  chunk_enc_finish(struct chunk_enc *e, struct chunk_root *out);
const struct chunk_enc_stats *chunk_enc_stats(const struct chunk_enc *e);
void chunk_enc_free(struct chunk_enc *e);
/* Every line of `in` encoded: 0, or -1 with belay_err. */
int  chunk_encode_file(struct chunk_store *s, FILE *in, struct chunk_root *out);

/* ---- the reader ------------------------------------------------------------ */

struct chunk_reader;
/* NULL with belay_err (NOMEM). The root must outlive the reader. */
struct chunk_reader *chunk_reader_open(struct chunk_store *s, const struct chunk_root *r);
/* The next line, without its newline, valid until the next call: 1; 0 after
 * the trailer; -1 with belay_err (CORRUPT; an object gone: CHUNK_GONE). */
int  chunk_reader_next(struct chunk_reader *rd, const char **line, size_t *len);
/* Test hook: called with each entry's line the reader made, before it is
 * handed on, so a test can stand for a decoder that drifts (CH-7's
 * read-back). NULL in the binary. */
extern void (*chunk_decode_fault)(char *line, size_t n);
/*
 *  The same reader's items, an entry decoded and not made a line
 *  (test/expect/edit-step.md ES-1): CHUNK_LINE with the line, CHUNK_ENTRY
 *  with the entry, whole and with every byte past its fields zero, each valid
 *  until the next call; 0 after the trailer; CHUNK_LEFT once, after the last
 *  entry of a directory entered with chunk_reader_enter; -1, CHUNK_GONE.
 */
#define CHUNK_LINE  1
#define CHUNK_ENTRY 2
#define CHUNK_LEFT  3
int  chunk_reader_item(struct chunk_reader *rd, const struct belay_entry **e, const char **line, size_t *len);
/* Whether the next item is the first of a directory's whole record, the
 * scope's own among them: 1 with it, its bytes valid until the next call; 0;
 * -1, CHUNK_GONE. Two of one prefix, tag and body hold the same entries. */
struct chunk_dir {
    enum chunk_tag tag;         /* CHUNK_S: body is the object's name; CHUNK_I: the inlined frame */
    const uint8_t *body;
    size_t body_len;
    const char *prefix;         /* what its entries are below, ending in '/'; empty for the scope's */
    size_t prefix_len;
};
int  chunk_reader_at(struct chunk_reader *rd, struct chunk_dir *d);
/* After chunk_reader_at gave 1: over the directory, its object not opened;
 * or into it, the reader telling when it has left it (CHUNK_LEFT). */
void chunk_reader_pass(struct chunk_reader *rd);
void chunk_reader_enter(struct chunk_reader *rd);

/*
 *  CH-17: one frame's items in order, across its segments, not entering its
 *  subdirectories: of an object (a D, or an L of them), of an inlined
 *  frame's bytes (copied), or none. Holds one object a list level.
 */
struct chunk_fiter;
struct chunk_fiter *chunk_fiter_new(struct chunk_store *s);
int  chunk_fiter_open(struct chunk_fiter *f, const uint8_t name[CHUNK_NAME_LEN]);
int  chunk_fiter_open_inline(struct chunk_fiter *f, const uint8_t *frame, size_t len);
void chunk_fiter_open_empty(struct chunk_fiter *f);
/* As chunk_items_next: 1 an item, 0 after the last, -1 or CHUNK_GONE. */
int  chunk_fiter_next(struct chunk_fiter *f, struct chunk_item *item, struct belay_entry *e);
void chunk_fiter_free(struct chunk_fiter *f);

/* Bytes of decompressed objects held at most so far (CH-13). */
size_t chunk_reader_peak(const struct chunk_reader *rd);
void chunk_reader_free(struct chunk_reader *rd);

/* CH-7's read-back: the root streamed, every object checked, and the
 * stream's sha256, size and line count against the root's. 0, or -1 with
 * belay_err CORRUPT. */
int  chunk_root_check(struct chunk_store *s, const struct chunk_root *r);
/* The logical manifest into `out` (a materialized manifest, CH-14). 0, or -1. */
int  chunk_root_write(struct chunk_store *s, const struct chunk_root *r, FILE *out);

/* ---- the sweep (state-retention.md PR-6') ------------------------------------ */

/*
 *  What prune marks and sweeps: the names under one directory of the state
 *  (`objects/` or `store/`, each <2 hex>/<62 hex>), as sorted 32-byte names
 *  in a file under the state's tmp/ that is mapped, never named (O_TMPFILE,
 *  else unlinked as soon as it is made), and a mark bit for each: no heap
 *  per name. A name that is not an object's is not listed (left alone).
 */
/* The unnamed file itself: `outside`, under $TMPDIR, else /tmp; otherwise under
 * `dir`'s tmp/. `where` gets the directory, for messages. An fd, or -1 with belay_err. */
int chunk_unnamed(int dir_fd, const char *dir, bool outside, char *where, size_t where_n);
struct chunk_listing;
/* `outside`: the file under $TMPDIR, else /tmp, and nothing is written under
 * `dir` (a dry run's, PR-7''). 0, or -1 with belay_err (CORRUPT: a shard
 * that is not a directory). */
int    chunk_listing_make(int dir_fd, const char *dir, const char *sub, bool outside, struct chunk_listing **out);
/* With the names `more` of what may have no file there (undo.md UN-K6a), n of them. */
int    chunk_listing_make_with(int dir_fd, const char *dir, const char *sub, bool outside, const uint8_t (*more)[CHUNK_NAME_LEN],
                               size_t n, struct chunk_listing **out);
/* store/'s, the copies in its packs too (store-packs.md PK-7), each name once.
 * -1 also when a pack cannot be read: what it holds is not known. */
int    chunk_listing_make_store(int dir_fd, const char *dir, bool outside, struct chunk_listing **out);
void   chunk_listing_free(struct chunk_listing *l);
size_t chunk_listing_count(const struct chunk_listing *l);
/* The i-th name, in order. */
const uint8_t *chunk_listing_name(const struct chunk_listing *l, size_t i);
/* Marks `name`: 1 when it was listed and not yet marked, 0 when it was
 * marked already, -1 when it is not listed. */
int    chunk_listing_mark(struct chunk_listing *l, const uint8_t name[CHUNK_NAME_LEN]);
bool   chunk_listing_marked(const struct chunk_listing *l, size_t i);
/* 1 marked, 0 not, -1 not listed. */
int    chunk_listing_marked_name(const struct chunk_listing *l, const uint8_t name[CHUNK_NAME_LEN]);
/* The marks themselves, *len bytes, the i-th name's at bit i % 8 of byte i / 8:
 * for a caller that takes back what one root marked (undo.md UN-K3a). */
uint8_t *chunk_listing_marks(struct chunk_listing *l, size_t *len);

/*
 *  The mark from one root (PR-6'): every object it reaches, depth first, each
 *  read through the store's checks (CH-9a: its hash before any item of it is
 *  used) and decoded once -- one already marked is not entered again -- its
 *  `S` and list children followed, and each `stored` named by an entry or a
 *  verbatim line marked in `store`. With `scope` (PR-6''), an entry's copy is
 *  not marked when its path is hash-only (V5-A8), and an object reached at
 *  another path than it was first read at is read once more with every copy
 *  below it marked. 0; CHUNK_GONE when an object is missing;
 *  -1 with belay_err (CORRUPT, naming the object).
 */
int chunk_mark_root(struct chunk_store *s, const struct chunk_root *r, struct chunk_listing *objects,
                    struct chunk_listing *store, struct chunk_listing *keep, const char *scope);

#endif
