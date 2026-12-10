/*
 *  What a WASI build does that a native one does not
 *  (test/expect/platform-wasi.md). Called from src/ only under __wasi__.
 */
#ifndef BELAY_WASI_H
#define BELAY_WASI_H

#include <stdio.h>

struct state;

/* WA-S6: a WASI build holds the index whole in memory, so a capture walks
 * at most this many entries, the scope's root included. */
#define BELAY_WASI_MAX_ENTRIES 20000

/* WA-C2 to WA-C6: the commands and options a WASI build refuses. 0, or the
 * exit code (3) with the refusal written to `err`. */
int belay_wasi_refuse(int argc, char **argv, FILE *err);

/* WA-H3: -1 with belay_err INVALID when the scope's root reports ctime 0
 * (the host has no file clock); else 0. */
int belay_wasi_host_times(const char *scope);

/* WA-S8: -1 with belay_err INVALID when the checkpoints directory `cp_fd`
 * holds a legacy checkpoint, whole or delta (state-chunks CH-12); else 0. */
int belay_wasi_chunk_state_only(int cp_fd);

/* WA-S6: -1 with belay_err INVALID when the capture of st's scope would
 * record more than BELAY_WASI_MAX_ENTRIES entries; else 0. Counted as the
 * walk records them: the state directory and the scope's excludes are not
 * entries, and a directory on another device is one, not entered. */
int belay_wasi_entry_cap(const struct state *st);

/* WA-S1: openat(dfd, name, flags) of a directory, never through a link.
 * O_NOFOLLOW is not enough: node:wasi (v24.22.3) follows a link at the last
 * component whatever the lookup flags. So the component is lstat'ed first,
 * and the descriptor opened must be of the directory lstat'ed. The fd, or
 * -1 with errno (ELOOP: a link, or something swapped in). */
int belay_wasi_open_dir_nofollow(int dfd, const char *name, int flags);

#endif
