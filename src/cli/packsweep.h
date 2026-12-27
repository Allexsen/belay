/*
 *  Prune's part in the store's packs (test/expect/store-packs.md PK-7 to
 *  PK-9): packs that hold a copy which goes written again without it, and
 *  small copies in files, or small packs, gathered.
 */
#ifndef BELAY_CLI_PACKSWEEP_H
#define BELAY_CLI_PACKSWEEP_H

#include "chunk.h"
#include "state.h"

/* After the store's own sweep, under the scope's lock: `l` is the store's
 * listing (chunk_listing_make_store), marked. A copy it does not list came
 * since and stays. 0, or -1 with belay_err: whatever was done, every marked
 * copy is there. */
int packsweep(const struct state *st, const struct chunk_listing *l);

/* Test hook: called after each step ("packed": a pack has its name, "gone": an
 * old pack or a file it holds was removed). */
extern void (*packsweep_step)(const char *step);

#endif
