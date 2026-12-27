/*
 *  What undo leaves to git (test/expect/undo.md UN-K6 to UN-K9), as the state
 *  sees it: whether belay keeps copies of that too, how much it is, and the
 *  copies git makes needless. Under the scope's lock, all but the questions.
 */
#ifndef BELAY_CLI_KEEPGIT_H
#define BELAY_CLI_KEEPGIT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "cli/chunk.h"
#include "cli/state.h"

/* UN-K7: keep/git-proof. Set: 0, or -1 with belay_err. */
bool keepgit_proof(const struct state *st);
int  keepgit_proof_set(const struct state *st, bool on);
/* UN-K8: the bytes only git had at the last capture; 0 when that is not known. */
uint64_t keepgit_bytes(const struct state *st);
/* Whether this is the first time it is asked, for this directory. */
bool keepgit_say_once(const struct state *st);

/* UN-K9: belay's copies of what the directory's own repository has: how many
 * and their bytes, added to *n and *bytes; with `go`, removed. Of a listing,
 * only the marked ones (the rest go as any other copy). */
void keepgit_needless(const struct state *st, const struct chunk_listing *l, bool go, size_t *n, uint64_t *bytes);

/* UN-K6a, for a prune: a listing of keep/ with the contents keep/git names,
 * and keep/git without those the marks did not reach. 0, or -1 with belay_err. */
int  keepgit_listing(const struct state *st, bool outside, struct chunk_listing **out);
int  keepgit_prune(const struct state *st, const struct chunk_listing *l);

#endif
