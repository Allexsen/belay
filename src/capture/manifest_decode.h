/*
 *  The manifest's decoding layer: objects to fields. Each schema field is
 *  read by one case of decode_field -- the mirror of serialize.c's
 *  put_field -- with the key names from ENTRY_FIELDS; the header and trailer
 *  have their own decoders. What the decoded values must satisfy together is
 *  entry.c's business (entry_check), not this file's.
 */
#ifndef BELAY_CAPTURE_MANIFEST_DECODE_H
#define BELAY_CAPTURE_MANIFEST_DECODE_H

#include "belay/manifest.h"
#include "schema/entry.h"
#include "capture/manifest_lex.h"

#include <stdint.h>

/* The order fields are decoded in, which decides which error a line with
 * several bad fields reports. Kept from the reader before this structure,
 * so no message changed; every schema field appears exactly once (tested). */
extern const enum entry_field DECODE_ORDER[F_COUNT];

/* An entry line: canonical key order, every field, then the schema's rules.
 * 0, or -1 with the error set. */
int decode_entry(const struct obj *o, uint64_t version, struct belay_entry *e);

/* An entry read already decoded (edit-step.md ES-1), held to what decode_entry
 * holds a line to: its path, its version's fields, the schema's rules. */
int check_entry(uint64_t version, const struct belay_entry *e);
/* An entry decoded with its attributes' text and not their digest: the text
 * held to what a line's is, and the digest set. 0, or -1. */
int entry_xattrs(struct belay_entry *e);

/* How many root lines a reader keeps (manifest-v5-addendum V5-A1 states no
 * limit; a system has 14 for each home directory): past it a manifest is
 * refused, so a header cannot make a reader allocate without bound. */
#define ROOTS_MAX (1u << 20)
/* A root line into `path` (cap bytes, NUL-terminated) and *r, whose own
 * path is left for the caller to set. A racy line's path likewise. */
int decode_root_line(const struct obj *o, char *path, size_t cap, size_t *len, struct belay_root *r);
int decode_racy_line(const struct obj *o, char *path, size_t cap, size_t *len);

/* The header line, version 1 or 2, each by its own key set; a v2 header's
 * `excluded` decoded into `excluded` (BELAY_EXCLUDED_MAX), which
 * h->excluded then points at. */
int decode_header(const struct obj *o, struct belay_manifest_header *h, struct belay_excluded *excluded);

/* The trailer line's values, indexed by enum trailer_field; for version 2
 * also `trusted`, `reference` and `read_all` into *t. */
int decode_trailer(const struct obj *o, const struct belay_manifest_header *h, uint64_t v[TR_COUNT],
                   struct belay_manifest_stats *t);

#endif
