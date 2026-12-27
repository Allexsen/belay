/*
 *  Chunk manifests in the state directory (test/expect/state-chunks.md): the
 *  capture's line sink, which encodes the manifest's lines into objects and
 *  publishes the root (CH-7), and the stream every reader of a root record
 *  reads the logical manifest through (4.2: the library's
 *  belay_manifest_root_open, a FILE * over chunk_reader_next).
 */
#ifndef BELAY_CLI_CHUNK_FILE_H
#define BELAY_CLI_CHUNK_FILE_H

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

#include "belay/manifest.h"
#include "chunk.h"
#include "state.h"

#define CHUNK_ROOT_NAME "manifest.root"

/* Registers the stream as the library's root opener (once a process). */
void chunk_file_init(void);

/*
 *  The sink of one capture into the checkpoint directory `cp_dfd` (`shown`
 *  names it), the scope's state `st` holding the lock. Its `publish` does
 *  CH-7's steps up to the read-back: the encoder's last objects, the
 *  durability step (DU-1), the root fsynced and renamed, the root read back
 *  from its file. NULL with belay_err.
 */
struct chunk_sink;
struct chunk_sink *chunk_sink_new(const struct state *st, int cp_dfd, const char *shown);
const struct belay_manifest_sink *chunk_sink_iface(struct chunk_sink *k);
/* After a capture failed: the sink's own error put back as belay_err (a
 * write through the stream says only "write failed"). */
void chunk_sink_error(const struct chunk_sink *k);
/* After it published: the root's and the manifest's sha256 and size, and
 * what the store did. */
const struct chunk_root *chunk_sink_root(const struct chunk_sink *k, char root_sha256[65]);
const struct chunk_store_stats *chunk_sink_stats(const struct chunk_sink *k);
void chunk_sink_free(struct chunk_sink *k);
/* CH-17: the previous checkpoint `id`, whose index the capture is
 * prefiltered against (`manifest_sha256` its manifest's): its root is what
 * directories are taken from. Nothing is taken when it cannot be read. */
void chunk_sink_previous(struct chunk_sink *k, const struct state *st, long id, const char *manifest_sha256);
/* CH-7: after a capture through the sink failed: true when it took names
 * and that failed it (its read-back, or a previous object); the sink then
 * takes none, and the capture is to be made again, once. */
bool chunk_sink_again(struct chunk_sink *k);

/* CH-17, CH-7: what this process's last chunked capture did. */
struct chunk_capture_stats {
    size_t taken;               /* directories whose object was taken by name */
    size_t coded;               /* items coded: entries, verbatim lines, subtrees */
    bool   again;               /* it encoded every directory again (CH-7) */
};
extern struct chunk_capture_stats chunk_capture_last;
/* Test switches, true in the binary: taking by name (CH-17), and two streams
 * reading an equal object once (CH-18). */
extern bool chunk_take_by_name, chunk_share_streams;
/* CH-18: objects whose lines a second stream was handed, and a test hook
 * called at each (NULL in the binary). */
extern size_t chunk_shared;
extern void (*chunk_share_hook)(void);
/* Set when this command's capture replaced an object (CH-8'): its streams
 * share nothing (CH-18). Cleared by state_open. */
extern bool chunk_share_replaced;
/* CH-18 diagnostics: why the streams shared what they did, for a test to
 * print. Counted, never acted on; a test zeroes it. */
struct chunk_share_diag {
    /* the share hook's answers: nothing, for each reason; joined; led */
    size_t no_group, following, off, replaced, one_stream, other, no_lead, no_mem, joined, led;
    size_t late_first, late_taken;      /* the same object met in a share too late: lines let go; taken */
    size_t stopped;                     /* shares made unjoinable: another object at their path */
    size_t join_null;                   /* group_join gave none; the last's call, errno, message */
    char join_why[240];
    int nstreams;                       /* streams opened, up to 9; the first four described */
    struct {
        unsigned long long dev, ino;    /* the state directory's fd */
        char group;                     /* n new, j joined, - none, o sharing off */
        int first_ask;                  /* the group's streams at its first ask; 0 never asked */
        int readers;                    /* readers from the start (a rewind makes one) */
        size_t reads, rmax, seeks;      /* stdio's reads, the largest asked, seeks that move */
    } s[4];
    size_t gets0;                       /* chunk_store_gets when zeroed: the trace's @n counts from it */
    char trace[480];                    /* in order: who (stream, s a share) and what */
};
/* The trace's tokens, each <who><what>: +<group> opened, R a reader from the
 * start, S< S> a seek, C closed, D a follower detached; @n: objects read by
 * then. A hook's answer is <depth><letter>: G no group, F following, X off,
 * P replaced, 1 one stream, O another object there, T the same too late,
 * N may not lead, M no memory, J joined, L led. */
extern struct chunk_share_diag chunk_share_diag;

/* Test hook: called at each step of a chunked capture ("objects", "durable",
 * "root", "readback", "meta", "marked"; "again" before it encodes again, CH-7),
 * after the step named. NULL in the binary. */
extern void (*chunk_capture_step)(const char *step);
/* Test hook: called before every line the stream hands a reader. NULL in
 * the binary. */
extern void (*chunk_stream_hook)(void);

/*
 *  Checkpoint `id`'s root record, checked against its meta.json (CH-6: the
 *  root's sha256, and the manifest's sha256 and size), and the scope's store
 *  to read its objects: 0; CHUNK_GONE when it has no root; -1 with belay_err.
 *  chunk_root_free and chunk_store_close after.
 */
int chunk_checkpoint_open(const struct state *st, long id, struct chunk_root *r, struct chunk_store **s);

/* The logical manifest of a loaded root, every object checked as it is
 * read (CH-9), into `out` (CH-10's check pass with out NULL). 0, or -1. */
int chunk_checkpoint_write(const struct state *st, long id, FILE *out);

#endif
