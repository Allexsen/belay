/*
 *  What the chunk store's parts share (chunk.h is the interface): growable
 *  buffers that count the bytes they hold, the varints, the entry codec, and
 *  deflate.
 */
#ifndef BELAY_CLI_CHUNK_INTERNAL_H
#define BELAY_CLI_CHUNK_INTERNAL_H

#include "chunk.h"

/* Bytes held by a set of buffers, now and at most (CH-13's accounting). */
struct chunk_acct { size_t held, peak; };

struct cbuf {
    uint8_t *p;
    size_t n, cap;
    struct chunk_acct *acct;    /* NULL: not counted */
};
int  cb_reserve(struct cbuf *b, size_t extra);
int  cb_put(struct cbuf *b, const void *p, size_t n);
int  cb_byte(struct cbuf *b, uint8_t c);
int  cb_varint(struct cbuf *b, uint64_t v);
void cb_free(struct cbuf *b);

/* A cursor over bytes; every read checks the end. */
struct cur { const uint8_t *p, *end; };
int cur_varint(struct cur *c, uint64_t *v);
int cur_take(struct cur *c, size_t n, const uint8_t **out);

/* An item's name against the previous one's in its frame. */
int chunk_put_name(struct cbuf *b, const uint8_t *prev, size_t prev_len, const uint8_t *name, size_t len);

/*
 *  One entry's bytes (the pin's layout) against `st`, which is advanced. 1
 *  when the entry cannot be coded structurally (a field the layout has no
 *  room for: then it is kept verbatim), 0, or -1 with belay_err (NOMEM).
 */
int chunk_entry_put(struct cbuf *b, struct chunk_estate *st, const struct belay_entry *e);
/* The reverse: the entry's fields into `e` (its path untouched), `st`
 * advanced. 0, or -1 with belay_err CORRUPT. */
int chunk_entry_get(struct cur *c, struct chunk_estate *st, struct belay_entry *e);

/* Deflate into `out` (cap at least chunk_zbound(len)): 0 with *zlen, or -1. */
struct chunk_deflater;
struct chunk_deflater *chunk_deflater_new(void);
void chunk_deflater_free(struct chunk_deflater *d);
int  chunk_deflate_into(struct chunk_deflater *d, const void *in, size_t len, uint8_t *out, size_t cap,
                        size_t *zlen);
/* Exactly `len` bytes out of exactly `zlen` (CH-9a): 0, or -1 with belay_err
 * CORRUPT ("<what>: ..."). */
int  chunk_inflate(const uint8_t *z, size_t zlen, uint8_t *out, size_t len, const char *what);

/* sha256 hex of bytes. */
void chunk_sha_hex(const void *p, size_t n, char out[65]);

#endif
