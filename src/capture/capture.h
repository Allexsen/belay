/*
 *  Capture's internal entry point: belay_manifest_write with an explicit
 *  platform adapter. Tests pass a decorated adapter to fire a race, or a
 *  failure, at an exact point (see fsops.h).
 */
#ifndef BELAY_CAPTURE_CAPTURE_H
#define BELAY_CAPTURE_CAPTURE_H

#include "belay/manifest.h"
#include "fsops.h"

int capture_write(const struct fsops *ops, const char *out_path, const char *scope,
                  const struct belay_manifest_opts *opts, struct belay_manifest_stats *stats);

/* The same, over a scope already resolved and opened: `root_fd` (taken over,
 * closed) and `scope`, the path the header names and the walk re-checks by
 * ops->fstatat(AT_FDCWD, scope) -- the host reader's, inside the container. */
int capture_write_root(const struct fsops *ops, const char *out_path, const char *scope, int root_fd,
                       const struct belay_manifest_opts *opts, struct belay_manifest_stats *stats);

/*
 *  Does the scope hold what the manifest opts->previous recorded (quiet-
 *  step.md)? `opts` as for the capture it stands in for, with index_dir and
 *  previous_sha256; `entries`: that manifest's. 1: every entry is as
 *  recorded, none is missing or new. 0: a capture must tell -- something
 *  differs, or could not be looked at; belay_err is not set. Writes nothing.
 *  `root_fd` is taken over, closed.
 */
int capture_look(const struct fsops *ops, const char *scope, int root_fd, const struct belay_manifest_opts *opts,
                 uint64_t entries);

/* Test hook: true, and a capture keeps copies of credentials paths as a
 * release before V5-A7 did -- the old state prune must clean (PR-6''). */
extern bool capture_keeps_credentials;

#endif
