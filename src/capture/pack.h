/*
 *  Packs: many small copies of a store in one compressed file
 *  (test/expect/store-packs.md). A pack is <store>/pack/<64 hex>, written once
 *  and never changed; PK-4 is its layout.
 *
 *  BLAST RADIUS: the writer creates files in the store directory it is given
 *  the fd of, and nowhere else; the reader only reads.
 */
#ifndef BELAY_CAPTURE_PACK_H
#define BELAY_CAPTURE_PACK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define PACK_COPY_MAX   65536u          /* a larger copy is a file of its own (PK-2) */
#define PACK_BLOCK      65536u          /* a block is closed once it holds this much */
#define PACK_BLOCK_MAX  (PACK_BLOCK + PACK_COPY_MAX)
#define PACK_COPIES_MAX 65536u          /* a pack is closed at this many copies, */
#define PACK_BYTES_MAX  (64u << 20)     /* or once its blocks take this much */
#define PACK_LOOSE      64u             /* this many copies as files of their own, then a pack */

/* 64 lowercase hex characters to 32 bytes; false for anything else. */
bool pack_unhex(const char *hex, uint8_t sha[32]);

/* ---- writing ---------------------------------------------------------------- */

struct pack_writer;

/* A pack begun under a temporary name in the store. NULL with belay_err. */
struct pack_writer *pack_begin(int store_dfd);
/* One copy of 1 to PACK_COPY_MAX bytes, whose sha256 the caller computed.
 * One it holds already is not added again. 0, or -1 with belay_err. */
int  pack_add(struct pack_writer *w, const uint8_t sha[32], const void *buf, size_t len);
bool pack_holds(const struct pack_writer *w, const uint8_t sha[32]);
/* No room for `n` more copies (PK-4): finish it and begin another. */
bool pack_full(const struct pack_writer *w, size_t n);
/* Synced, named, its name synced (PK-6). 0, or -1 with belay_err and nothing
 * left. The writer is gone either way. One without a copy leaves no pack, and
 * the name "". Its name into `out` (NULL: not asked):
 * the same copies laid out the same have the same one. */
int  pack_finish(struct pack_writer *w, char out[65]);
void pack_abort(struct pack_writer *w);

/* Test hook: called before each step of a pack's making ("write", "sync",
 * "name", "syncdir"); false makes that step fail. */
extern bool (*pack_step_hook)(const char *step);
/* Test hooks: how a pack and the directories that name it are synced (fsync), and PACK_COPIES_MAX. */
extern int (*pack_fsync)(int fd);
extern unsigned pack_copies_max;

/* pack/ and the store directory that names it, on the disk (PK-6). 0, or -1 with belay_err. */
int  pack_sync_names(int store_dfd);

/* ---- reading ---------------------------------------------------------------- */

#define PACK_KEEP 32u                   /* blocks a reader keeps inflated: 4 MiB at most */
/* For a test: how many this process inflated. */
extern unsigned long pack_inflated;

struct packs;

struct pack_copy {
    const uint8_t *sha;
    uint32_t block, off, len;
};

/* The packs of a store that can be used (PK-5), mapped. No pack directory: none.
 * NULL when out of memory, with belay_err. */
struct packs *packs_open(int store_dfd);
void packs_close(struct packs *p);
/* Listed once more, as they are now (PK-10): whether there is one that was not there. */
bool packs_again(struct packs *p);
/* An errno that kept a pack from being opened (EIO, EACCES, EMFILE and such), or 0. */
int  packs_unread(const struct packs *p);
/* What the first pack that lists it says of its length, which may be wrong. */
bool packs_find(const struct packs *p, const uint8_t sha[32], uint64_t *len);
/* Whether a pack lists it with this length. */
bool packs_have(const struct packs *p, const uint8_t sha[32], uint64_t len);
/* The copy, checked against its sha256, from the first pack that gives it whole:
 * *bytes stays as it is until the next read. 1, 0 when no pack lists it, -1 when
 * it is damaged in each that does. */
int  packs_read(struct packs *p, const uint8_t sha[32], const unsigned char **bytes, size_t *len);

/* Pack by pack, for prune: how many, the i-th's name and size, its copies in
 * sha256 order, and its k-th's bytes into `buf` (PACK_COPY_MAX): 1, or -1 damaged. */
size_t      packs_count(const struct packs *p);
const char *packs_name(const struct packs *p, size_t i);
uint64_t    packs_size(const struct packs *p, size_t i);
size_t      packs_copies(const struct packs *p, size_t i);
void        packs_copy(const struct packs *p, size_t i, size_t k, struct pack_copy *out);
int         packs_read_at(struct packs *p, size_t i, size_t k, unsigned char *buf);
/* The first of pack i's copies whose sha256 begins with a byte >= b. */
size_t      packs_from(const struct packs *p, size_t i, unsigned b);
/* Block `b` of pack i, taken over as it is with the n copies `at` (indexes in
 * sha256 order) it holds. 0, or -1 with belay_err; 1 when the copies are not all
 * the block holds, its place is not in the file or w has no room for them: then nothing is taken. */
int  pack_take(struct pack_writer *w, const struct packs *p, size_t i, uint32_t b, const uint32_t *at, size_t n);

#endif
