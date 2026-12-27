/*
 *  What a git index says (test/expect/undo.md UN-13a): git writes the file
 *  again whenever something asks for the status, with new times and the same
 *  meaning, so two of them are compared by their entries.
 */
#ifndef BELAY_WATCH_GITINDEX_H
#define BELAY_WATCH_GITINDEX_H

#include <stddef.h>
#include <stdint.h>

/* The sha256 of every entry's path, mode, object, stage and flags. 0; -1
 * when the bytes are not an index of version 2 to 4 read to its end, or are
 * one that is split over two files. */
int gitindex_digest(const uint8_t *p, size_t n, char hex[65]);

#endif
