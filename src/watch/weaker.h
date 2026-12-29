/*
 *  What a test file counts, to say of a turn that it left the tests weaker
 *  (test/expect/watch-show.md SH-12a and the table at its end): assertions,
 *  tests, tests skipped, tests run alone, each by the line it is in. Counts,
 *  never a verdict. Pure.
 */
#ifndef BELAY_WATCH_WEAKER_H
#define BELAY_WATCH_WEAKER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum { T_ASSERT, T_TEST, T_SKIP, T_ONLY, T_KINDS };

/* Of each kind the lines it is counted in, as numbers, sorted; a line as often as it counts. */
struct tcounts { struct tlines { uint64_t *v; size_t n; } of[T_KINDS]; };

/* Whether a table has the extension (test_source's, ".py"). */
bool tcount_knows(const char *ext);
/* `ext`: test_source's, ".py". false when no table has it, or on memory (*nomem). */
bool tcount(const char *ext, const char *text, size_t len, struct tcounts *out, bool *nomem);
void tcounts_free(struct tcounts *c);

/* One test source over a turn: before and after, either of them absent. `ours`: the turn is asked about it. */
struct tfile_counts { struct tcounts was, is; bool had, has, ours; };
/* SH-12a, for each file: how many tests and assertions fewer, how many more skipped and run alone, what moved between the
 * files left out. false on memory. */
struct tweaker { size_t fewer[2], skipped, alone; };
bool tweaker_of(const struct tfile_counts *v, size_t n, struct tweaker *out);

#endif
