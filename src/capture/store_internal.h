/*
 *  The store's internal entry point: belay_store_open with an explicit
 *  platform adapter (fsops.h), which a commit syncs the store's directories
 *  through. Capture passes its own, so a test that decorates it sees them.
 */
#ifndef BELAY_CAPTURE_STORE_INTERNAL_H
#define BELAY_CAPTURE_STORE_INTERNAL_H

#include "belay/store.h"
#include "fsops.h"

int store_open(const struct fsops *ops, const char *dir, struct belay_store **out);
/* The scope's own store (store-packs PK-2): once PACK_LOOSE copies were made
 * through it, small ones go into a pack, and what its packs hold counts as
 * there. 0, or -1 with belay_err. */
int store_pack(struct belay_store *s);
/* Test hook: how many copies are files before that (PACK_LOOSE). */
extern unsigned store_loose_first;
/* Is object `hex` there: in a pack, or a regular file (no link followed, no FIFO opened)
 * of `size` bytes? Its bytes are verified whenever it is read (content.c);
 * this is for mark, which records a copy it does not make again. */
bool store_has(struct belay_store *s, const char *hex, uint64_t size);
/* Test hook, NULL in the binary: counts the copies begun, each a file's bytes written once. */
extern unsigned long *store_begun;
/* The same of a content just read, in place of committing it again: a copy that is there counts as one of this capture's,
 * so its name is synced with theirs. */
bool store_keeps(struct belay_store *s, const char *hex, uint64_t size);

/* An open transaction, staged in one store, moved to another on the same
 * filesystem: its commit then goes there. 0, or -1 and it is aborted. */
int store_move(struct belay_store_tx *tx, struct belay_store *to);
/* The bytes a store holds: from its file `size`, which store_size_write
 * leaves, or, with *listed set, by listing it when there is none. */
uint64_t store_size(struct belay_store *s, bool *listed);
void store_size_write(struct belay_store *s, uint64_t bytes);
/* Its directory, the store's still. */
int store_dfd(const struct belay_store *s);

#endif
