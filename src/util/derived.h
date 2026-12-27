/*
 *  Directories whose contents a tool puts there and can put there again:
 *  installed packages, build output, tool caches (test/expect/undo.md UN-12).
 *  No copies are kept for undo below them, and undo leaves them whole.
 */
#ifndef BELAY_UTIL_DERIVED_H
#define BELAY_UTIL_DERIVED_H

#include <stdbool.h>
#include <stddef.h>

/* A directory name that says so by itself. `target` does not: it needs a
 * CACHEDIR.TAG in it, which the caller looks for. */
bool derived_name(const char *name, size_t len);

#endif
