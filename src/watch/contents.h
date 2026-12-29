/*
 *  A checkpoint's files by their content, and by their path in any order:
 *  what is still there under another name, and what a file was before it had
 *  this one (watch-show.md SH-2).
 */
#ifndef BELAY_WATCH_CONTENTS_H
#define BELAY_WATCH_CONTENTS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct belay_entry;
struct belay_manifest_reader;

/* A regular file read whole, by a plain hash of it: one whose content can be asked for. */
bool content_whole(const struct belay_entry *e);

/* What the fd gives from where it is, closed, `max` bytes at most: malloc'd, its length in *len; NULL: it cannot be read. */
char *content_text(int fd, size_t max, size_t *len);

/* The file itself, below the watched directory `scope`, while its size and time are what the checkpoint has: open, or -1. */
int content_now(const char *scope, const char *path, const struct belay_entry *e);

struct content { uint8_t sha[32]; char *path; };
struct contents { struct content *v; size_t n; bool have, paths; };     /* sorted; `paths`, set before the first use: with them */

/* The checkpoint's files with the content, none under a `.git/` and none empty: the first in *at, how many in *n. The
 * manifest is read at the first call. 0, or -1 with belay_err. */
int  contents_find(struct contents *c, const char *manifest, const char *hex, const struct content **at, size_t *n);
void contents_free(struct contents *c);

/* The entry a checkpoint has at a path: 1 with *e, until the next question; 0, or -1 with belay_err. One reader serves for
 * paths in order; it begins again for one before the last. */
struct finder { struct belay_manifest_reader *r; char *last; };
int  finder_at(struct finder *f, const char *manifest, const char *path, const struct belay_entry **e);
void finder_free(struct finder *f);

#endif
