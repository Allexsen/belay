/*
 *  The settings of a git config that git runs something by (watch-v1.md
 *  BR-L9): `core.hooksPath`, an alias with `!`, a filter's command.
 */
#ifndef BELAY_WATCH_GITRUNS_H
#define BELAY_WATCH_GITRUNS_H

#include <stddef.h>

/* The first of the list's that `is` has and `was` has not, or has with another value: `git setting NAME`; NULL: none. Both as
 * `git config --null --list` prints them; `was` NULL: it has none. */
const char *git_runs_new(const char *was, size_t was_n, const char *is, size_t is_n);

#endif
