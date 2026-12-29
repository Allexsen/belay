/*
 *  What the capture stages share: limits, the walk context, and the stage
 *  functions. Private to src/capture/.
 *
 *    walk.c         traversal: order, depth, descent, retries
 *    capture.c      one entry: stat and mount boundary, file, link, directory,
 *                   extended metadata
 *    consistency.c  the end-of-walk re-check
 *    publish.c      temporaries, header, the output file
 *    manifest_write.c  the pipeline: walk -> capture -> sort -> consistency
 *                   -> serialize -> publish
 */
#ifndef BELAY_CAPTURE_INTERNAL_H
#define BELAY_CAPTURE_INTERNAL_H

#include "belay/manifest.h"
#include "gitobj.h"
#include "previous.h"
#include "settled.h"
#include "belay/store.h"

#include "schema/entry.h"
#include "fsops.h"
#include "ident.h"
#include "outcome.h"
#include "runs.h"

#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/stat.h>
#include <sys/types.h>

#define MAX_DEPTH  128
#define READ_CHUNK (64u * 1024u)
#define PATH_CAP   4096u               /* == sizeof(struct belay_entry).path */
#define LINE_CAP   (64u * 1024u)       /* one serialized entry; worst case < 50 KB */
#define RUN_BYTES  (4u * 1024u * 1024u)
#define SNIFF_BYTES 8000u              /* git's binary heuristic: a NUL in the
                                          first 8000 bytes means not text */
#define XLIST_CAP  (64u * 1024u)       /* XATTR_LIST_MAX: longest xattr name list */
#define NAME_BYTES 255                 /* longest entry name: a directory whose
                                          path exceeds PATH_CAP - 2 - NAME_BYTES
                                          may hold children that do not fit */
#define MAX_RACE_RETRIES 3

struct walk_ctx {
    const struct fsops *ops;
    const struct belay_manifest_opts *opts;
    uint64_t root_dev;
    const char *scope;
    struct runs *runs;          /* every entry, packed, sorted by path */
    unsigned char *pack;        /* ENTRY_PACK_MAX: one entry being packed */
    struct belay_entry e;       /* scratch; finished before any recursion */
    char *line;                 /* LINE_CAP */
    unsigned char *readbuf;     /* READ_CHUNK; also holds one xattr value */
    char  *xlist;               /* XLIST_CAP + 1: an entry's xattr name list */
    const char **xnames;        /* pointers into xlist, sorted */
    bool   extras_done;         /* this attempt already read the entry's extras */
    struct walk_tally tally;    /* what no emitted entry carries: vanished */

    /* Decided once per walk, never by one entry's error: whether statx works
     * here (a seccomp profile may answer EPERM for it), and whether the scope
     * root is on overlayfs, where non-directories carry their layer's
     * st_dev. Process-global state set by one entry's EPERM used to switch
     * mount detection off for every later walk. */
    bool statx_ok;
    bool scope_overlay;

    /* mark's prefilter (previous.h): NULL without one */
    struct prev_index *prev;
    struct prev_index *last;    /* a full read's: the index of the checkpoint before, to guess by which copies are held */
    int64_t reference_ns;
    size_t trusted, racy, excluded, unguarded;
    int64_t newest_ctime_ns;
    struct belay_excluded *xs;  /* what was not walked, for the v2 header: `excluded` of them */
    size_t *xlen;               /* strlen of each opts->exclude_paths, once per walk */
    size_t state_dirs;          /* xs entries for belay's own state directory */

    /* Version 5 (test/expect/manifest-v5.md). The class and the two sealing
     * conditions of the entry being captured are set by visit() from its
     * directory's zone before the entry is read. */
    bool  *root_found;          /* per opts->roots: the walk met it */
    struct entered *entered;    /* the mounts entered (V5-A5), and the mount table once read */
    int    cls;                 /* CLS_* */
    bool   closed;              /* a directory from the scope root down to it has no search bit for others */
    bool   plain;               /* its root is never sealed (a shell startup file) */
    size_t sealed_entries;      /* entries emitted carrying `sealed` */
    bool   have_key;            /* the sealing key is loaded */
    uint8_t key[BELAY_SEALING_KEY_BYTES];
    char   sealed_key_id[BELAY_SEALED_KEY_HEX + 1];
    bool   prev_key_same;       /* the previous manifest's sealed_key is this state's (V5-E7) */

    struct cap_lines *lines;    /* SA-6: the per-line digests of shadow and gshadow; NULL: not kept */

    struct belay_store *store;  /* NULL when content storage is off */
    size_t store_failed;        /* copies the store failed to keep (R11) */
    struct belay_store *keep;   /* undo's copies (UN-K); NULL: none */
    uint64_t keep_total;        /* the bytes in it */
    bool   keep_unwritten;      /* its file `size` does not say that */
    bool   nokeep;              /* the entry lies in a directory no such copies are kept of (UN-K1) */
    struct gitmap gitmap;       /* UN-K6a: git's names for what is kept, or need not be */
    struct gitobj *repo;        /* the repository the entry lies in; NULL: none, or one that is not asked */
    uint64_t git_bytes;         /* contents only git has a copy of, each once (UN-K8) */
    struct settled settled;     /* what undo's copies rest on after this capture (QS-9) */
    bool   stands;              /* an entry the previous manifest stands for is not opened (edit-step.md ES-4) */
    const struct prev_rec *as_recorded;     /* the record that stands for wc->e, or NULL */
    char  *abs;                 /* scope + "/" + rel, for interpreter claims */
    size_t scope_len;

    struct look *look;          /* a look, not a capture (look.c): nothing is recorded; NULL otherwise */
};

/* What a file is by its root (V5-E4, V5-E5): no roots (a whole scope, as
 * before version 5), a content root, a metadata root. */
enum { CLS_WHOLE, CLS_CONTENT, CLS_METADATA };

/* The filesystems a capture with roots has entered at a mount point
 * (manifest-v5-addendum V5-A5): each device once, with the id of the mount
 * it was entered at -- two mounts of one filesystem show one device and one
 * inode number at both mount points, and differ in that id alone. A machine
 * has a handful; past ENTERED_MAX no more are. */
#define ENTERED_MAX 64
struct entered {
    uint64_t dev[ENTERED_MAX], mnt[ENTERED_MAX];
    size_t n;
    bool asked;                 /* the mount table was asked for */
    char *table;                /* the platform's, malloc'd, or NULL */
};

/* The directory a listing is of, for what is recorded of its children. */
struct zone {
    bool partial;       /* on the way to a root, not under one (V5-E3) */
    bool top;           /* the scope root */
    bool below;         /* some root lies below it: its children are looked up */
    int  cls;           /* CLS_*: the class its children inherit */
    bool closed;        /* it, or a directory above it, has no search bit for others */
    bool git;           /* a `.git` directory, or below one */
    bool nokeep;        /* no copies for undo are kept of what is in it (UN-K1) */
    struct gitobj *repo;        /* the repository it lies in (UN-K6) */
};

/* Results of capturing one entry (0 is success; -1 is fatal). */
enum { V_OK = 0, V_VANISHED = 2, V_RACED = 3, V_UNREADABLE = 4,
       W_INCOMPLETE = 5 /* walk(): the listing could not be fully captured */ };

/* Verdicts of the end-of-walk re-check, one per record (cons_verdict_put). */
enum { VERDICT_NONE, VERDICT_LISTING, VERDICT_ENTRY };

struct tmpdir {
    const struct fsops *ops;
    char dir[PATH_MAX + 32];
    char tmpl[PATH_MAX + 32];
};

/* What a directory's listing held, in any order: the number of names and two
 * independent 64-bit sums of a per-name hash. It detects a listing that
 * differs; it is not an integrity check against someone crafting names. */
struct listing { uint64_t n, a, b; };

/* A record in the sorter: the packed entry, then the listing its directory
 * had during the walk (zero for anything else). */
#define RECORD_MAX (ENTRY_PACK_MAX + sizeof(struct listing))

/* capture.c */
bool cap_fatal_errno(int err);
int  cap_stat_entry(const struct walk_ctx *wc, int dfd, const char *name, struct stat *st,
                    bool *mount_root, bool *mount_known);
bool cap_crossed(const struct walk_ctx *wc, const struct stat *st, bool mount_root,
                 bool mount_known);
bool cap_boundary(const struct walk_ctx *wc, int dfd, const char *name, const struct stat *st,
                  bool mount_root, bool mount_known);
int  cap_seal_key(struct walk_ctx *wc, bool create);

/*
 *  The per-line digests of `etc/shadow` and `etc/gshadow` (system-
 *  interpreters.md SA-6; belay_manifest_opts.shadow_lines_path): fed the
 *  bytes of the file as the capture hashes it, one read. For each line
 *  that is not empty: its first field (to the first `:`) and HMAC-SHA256
 *  of the whole line, without its newline, under the sealing key. Nothing
 *  else of a line is kept, in memory or anywhere. A file whose first field
 *  passes CAP_LINES_NAME_MAX on some line, or whose lines pass
 *  CAP_LINES_MAX bytes of output, has no lines kept at all.
 */
#define CAP_LINES_NAME_MAX 1024u
#define CAP_LINES_MAX (64u * 1024u * 1024u)
struct cap_lines;
struct cap_lines *cap_lines_new(void);
void cap_lines_free(struct cap_lines *l);
/* Which of the two `rel` is: 0 `etc/gshadow`, 1 `etc/shadow`, -1 neither. */
int  cap_lines_which(const char *rel, size_t len);
void cap_lines_begin(struct cap_lines *l, int which, const uint8_t key[BELAY_SEALING_KEY_BYTES]);
void cap_lines_feed(struct cap_lines *l, const unsigned char *buf, size_t n);
/* The read ended; `keep` false: it was not one state of the file. */
void cap_lines_end(struct cap_lines *l, bool keep);
/* Writes the file at `path`, mode 600, through a temporary beside it, when
 * a file's lines were kept, with its sha256 in `hex`; else removes what is
 * at `path` and sets hex to "". 0, or -1 (errno). */
int  cap_lines_write(struct cap_lines *l, const char *path, const char *key_id, char hex[65]);
void cap_wipe(void *p, size_t n);
void cap_fill_from_stat(struct belay_entry *e, const struct stat *st);
int  cap_read_extras(struct walk_ctx *wc, int fd, int pfd, const char *name,
                     const struct stat *st);
int  cap_read_link(int pfd, const char *name, const struct stat *st, const char *rel,
                   struct walk_ctx *wc);
int  cap_read_file(int pfd, const char *name, const struct stat *st, const char *rel,
                   size_t rel_len, struct walk_ctx *wc);
/* UN-K1: whether what is in the directory `name`, of the listing `parent_fd`,
 * is kept for undo, into `cz` from its parent's zone. */
void cap_keep_zone(struct walk_ctx *wc, int parent_fd, const char *name, const struct zone *z, struct zone *cz);
/* The entry wc->as_recorded stands for (edit-step.md ES-4), its fields into
 * wc->e and nothing opened: false when a copy the record names, or undo's, is
 * not there, and the file is captured as any other. */
bool cap_as_recorded(struct walk_ctx *wc);
int  cap_open_dir(int pfd, const char *name, const struct stat *st, const char *rel,
                  size_t rel_len, int depth, struct walk_ctx *wc, int *out_fd);
int  cap_emit(struct walk_ctx *wc, const struct belay_entry *e, const struct listing *l);
int  cap_record_unpack(const unsigned char *val, uint32_t vlen, const unsigned char *key,
                       uint32_t klen, struct belay_entry *e, struct listing *l);

/* walk.c */
/* QS-9: the repository `g`, opened from the directory `base`, will be asked. */
static inline void cap_asked(struct walk_ctx *wc, const struct gitobj *g, const char *base) {
    if (!wc->opts->keep_gits) settled_repo(&wc->settled, g, base, wc->opts->n_exclude_paths == 0 ? wc->scope : NULL);
}
int  cap_walk(int dfd, char *rel, size_t relsz, size_t rel_len, int depth, struct walk_ctx *wc,
              struct listing *seen, const struct zone *z);
/* Whether a partial directory's child `name` is recorded (V5-E3): a root, a
 * directory, or a link directly under the scope root. `dir` is the
 * directory's path ("" for the scope root). */
bool cap_partial_records(const struct walk_ctx *wc, int dfd, const char *dir, size_t dir_len, const char *name);

/*
 *  look.c: a walk that holds each entry to its record in the previous
 *  manifest's index instead of recording it (test/expect/quiet-step.md).
 *  The first entry that is not as recorded ends it: `differs` is set and
 *  the walk is left by its error path, with no error set.
 */
struct look { uint64_t seen; bool differs; };
enum { LOOK_ASK, LOOK_SAME, LOOK_ENTER, LOOK_NO };
/* The entry `rel` by its stat alone (QS-3). LOOK_SAME: as recorded, and
 * counted. LOOK_ENTER: a directory as recorded, its names to be looked at.
 * LOOK_NO: not as recorded, whatever a capture would add (`differs`).
 * LOOK_ASK: it must be captured to tell. */
int  look_stat(struct walk_ctx *wc, const struct stat *st, bool mount_root, const char *rel, size_t rel_len);
/* The entry a capture made, against its record: 0, or -1 (`differs`). */
int  look_entry(struct walk_ctx *wc, const struct belay_entry *e);
static inline int look_differs(struct walk_ctx *wc) { wc->look->differs = true; return -1; }

/* roots.c: the roots of opts, sorted. */
enum { RM_NONE, RM_ABOVE, RM_EXACT };
/* `rel` against the roots: RM_EXACT with *idx when it is one, RM_ABOVE when
 * it is not and some root lies below it. *below: some root lies below it. */
int  roots_match(const struct belay_manifest_opts *o, const char *rel, size_t len, size_t *idx, bool *below);
bool roots_not_read(const struct belay_manifest_opts *o, const char *rel, size_t len);
int  roots_check(const struct belay_manifest_opts *o);     /* 0, or -1 (INVALID): not sorted, not canonical */

/* consistency.c: every judgment of "did it change while belay looked". */
void cons_listing_add(struct listing *l, const char *name);
bool cons_file_opened(const struct stat *recorded, const struct stat *opened);
bool cons_file_read(const struct stat *opened, const struct stat *after, uint64_t nread);
bool cons_link_read(const struct stat *recorded, const struct stat *again, size_t target_len);
enum outcome cons_dir_opened(const struct stat *recorded, const struct stat *opened);
int  cap_recheck(struct walk_ctx *wc, int root_fd, struct belay_entry *e, FILE *verdicts);
/* A re-check verdict travels to the output pass with a hash of its record's
 * key, checked against the record it is applied to: a stream misaligned but of
 * the right length is an internal error, never a flag on the wrong entry
 * (audit 2026-10, M9). get returns the verdict, or -1 with the error set. */
int  cons_verdict_put(FILE *f, int v, const unsigned char *key, uint32_t klen);
int  cons_verdict_get(FILE *f, const unsigned char *key, uint32_t klen);

/* publish.c */
FILE *cap_tmpfile(void *ctx);
/* Version 5's part of the header: the roots as given, whether the walk
 * found each, and the sealing key's id (NULL: no entry is sealed). */
struct header5 { const struct belay_root *roots; const bool *found; size_t n; const char *sealed_key; };
int  cap_write_header(const struct fsops *ops, FILE *f, const char *scope_real,
                      const struct belay_excluded *xs, size_t nx, int64_t walk_start_ns,
                      const struct belay_manifest_opts *opts, const struct header5 *v5, char *buf);
int  cap_write_roots(FILE *f, const struct header5 *v5, char *buf);

#endif
