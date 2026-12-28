/*
 *  The streaming merge: from two strictly ordered manifest iterators, every
 *  path exactly once, in path order, as (before, after) with one side NULL
 *  when the path is on the other side only. Holds one current entry per
 *  side, whatever the manifests' size. Knows nothing of fields or outcomes.
 *  A directory both sides hold as the same record is read once, each entry
 *  of it both sides' (test/expect/edit-step.md ES-2).
 */
#ifndef BELAY_DIFF_PAIR_H
#define BELAY_DIFF_PAIR_H

#include "belay/manifest.h"

#include <stdbool.h>

struct pair_state;

/* Takes the two open readers (not owned). NULL on out of memory. */
struct pair_state *pair_new(struct belay_manifest_reader *before,
                            struct belay_manifest_reader *after);
void pair_free(struct pair_state *p);

/* Test switch, true in the binary: a directory both have read once (ES-2). */
extern bool pair_share;

/* 1 a pair (*before or *after may be NULL, never both), 0 both manifests
 * ended cleanly (trailers validated), -1 error. The entries stay valid until
 * the next call. */
int pair_next(struct pair_state *p, const struct belay_entry **before,
              const struct belay_entry **after);

#endif
