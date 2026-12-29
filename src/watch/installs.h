/*
 *  The scripts of a project that its package manager runs by itself on an
 *  install (watch-v1.md BR-L8): of a `package.json` and a `composer.json`.
 */
#ifndef BELAY_WATCH_INSTALLS_H
#define BELAY_WATCH_INSTALLS_H

#include <stdbool.h>
#include <stddef.h>

#define SCRIPTS_MAX (4u << 20)      /* a longer file is not read */

/* Whether the file of this name (path or not) has such a script that `was` has not, or has otherwise. A text of NULL has none. */
bool scripts_new(const char *path, size_t n, const char *was, size_t was_n, const char *is, size_t is_n);

#endif
