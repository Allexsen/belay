/*
 *  What a git index says, read without git. Git writes the file again whenever
 *  something asks for the status, with new times and the same meaning, so two
 *  of them are compared by their entries (test/expect/undo.md UN-13a); and
 *  what it lists is what git tracks (cli/gitclass.h).
 */
#ifndef BELAY_WATCH_GITINDEX_H
#define BELAY_WATCH_GITINDEX_H

#include <stddef.h>
#include <stdint.h>

struct gitindex_entry { const uint8_t *path; size_t len; const uint8_t *mode /* 4 bytes */, *oid; size_t oid_len; uint8_t flags[4]; };

/* Each entry in the file's order: by path, byte for byte, then stage. 0; -1
 * when the bytes are not an index of version 2 to 4 read to its end with
 * object names of `oid` bytes (20 or 32), or are one that is split over two
 * files: what was handed on is then to be forgotten. */
int gitindex_each(const uint8_t *p, size_t n, size_t oid, void (*entry)(void *ctx, const struct gitindex_entry *e), void *ctx);

/* The sha256 of every entry's path, mode, object, stage and flags. 0; -1 as above. */
int gitindex_digest(const uint8_t *p, size_t n, char hex[65]);

#endif
