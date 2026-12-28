/*
 *  Manifest writing and reading. See docs/spec/manifest-v1.md.
 *
 *  BLAST RADIUS: the writer walks the user's real filesystem. Containment is
 *  by construction per BELAY_DESIGN.md §5.1.1 -- realpath() once on each
 *  scope, then openat/fstatat relative to a held dirfd, with
 *  AT_SYMLINK_NOFOLLOW and O_NOFOLLOW. Paths are never re-resolved from
 *  strings during a walk, so a swapped directory or a symlink cannot redirect
 *  it. The writer writes only the manifest (a temporary beside it, renamed
 *  into place), its unlinked temporary runs, and objects in the store. If
 *  those lie inside the scope, the next check records them as changes, unless
 *  opts->exclude names that directory (the CLI does).
 */
#ifndef BELAY_MANIFEST_H
#define BELAY_MANIFEST_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

/* The version belay writes; its reader reads 1 to 5, each by its own key
 * set (test/expect/manifest-v2.md, V2-R1..R3; manifest-v5.md, V5-R1). */
#define BELAY_MANIFEST_VERSION 5
#define BELAY_MANIFEST_VERSION_MIN 1

/* What a capture did not walk (v2's `excluded`). */
enum belay_exclude_reason { BELAY_EXCLUDE_STATE_DIR, BELAY_EXCLUDE_USER };
#define BELAY_EXCLUDED_MAX 32       /* the state directory and 31 configured excludes */
#define BELAY_MANIFEST_LINE_MAX 65536  /* bytes a line may hold, its newline aside (addendum A2) */
struct belay_excluded {
    char     path[4096];            /* relative to the scope; path_len bytes */
    size_t   path_len;
    enum belay_exclude_reason reason;
    uint64_t dev, ino;
};

/*
 *  Version 5: a capture that reads a listed set of roots of one scope
 *  (test/expect/manifest-v5.md). A root is a path relative to the scope with
 *  a class: under a `content` root files are read and hashed, under a
 *  `metadata` root they are statted and opened, never read (`meta`), unless
 *  setuid, setgid or carrying a file capability. No roots: the whole scope,
 *  as before version 5.
 */
enum belay_root_class { BELAY_ROOT_CONTENT, BELAY_ROOT_METADATA };
struct belay_root {
    const char *path;           /* relative to the scope, canonical, UTF-8, NUL-terminated */
    enum belay_root_class cls;
    bool found;                 /* a header's: it was there. Ignored in opts: the walk says */
    bool plain;                 /* opts only: a file never sealed, whatever its mode or the
                                   directories above it (V5-E5: the shell startup files) */
};
#define BELAY_SEALING_KEY_BYTES 32
#define BELAY_SEALED_KEY_HEX 16         /* the header's `sealed_key`: hex digits of sha256(key) */
#define BELAY_RACY_MAX 65536            /* V5-12 */

/* Defaults; overridable per run. */
#define BELAY_XATTRS_INLINE_MAX 8192u   /* larger sets: digest only */
#define BELAY_HASH_MAX_BYTES_DEFAULT   (64u * 1024u * 1024u)  /* hash up to 64MB */
#define BELAY_STORE_MAX_BYTES_DEFAULT  (64u * 1024u)          /* copy up to 64KB */
#define BELAY_KEEP_MAX_BYTES_DEFAULT   (10u * 1024u * 1024u)  /* undo's copies: a file up to 10 MiB (UN-K1) */
#ifndef BELAY_KEEP_TOTAL_DEFAULT                                 /* a build without undo sets 0: none kept */
#define BELAY_KEEP_TOTAL_DEFAULT       (1024u * 1024u * 1024u)    /* and 1 GiB in all (UN-K3) */
#endif

enum belay_entry_type {
    BELAY_T_REG,
    BELAY_T_DIR,
    BELAY_T_LNK,
    BELAY_T_FIFO,
    BELAY_T_SOCK,
    BELAY_T_BLK,
    BELAY_T_CHR
};

/*
 *  One manifest entry.
 *
 *  `path` holds raw bytes with `path_len` as the authority -- not NUL
 *  termination -- because a path is a byte string. The writer encodes it as
 *  JSON `path` when valid UTF-8 and `path_b64` otherwise.
 */
struct belay_entry {
    char     path[4096];
    size_t   path_len;

    enum belay_entry_type type;
    uint32_t mode;
    uint32_t uid;
    uint32_t gid;
    uint64_t size;
    int64_t  mtime_ns;
    int64_t  ctime_ns;
    uint64_t ino;
    uint64_t dev;
    uint64_t nlink;

    /*
     *  Extended metadata (decided 2026-10-26: `setcap` on a binary and
     *  `chattr +i` on a grader file are tampering routes, and both used to
     *  change nothing but ctime). Absent on mount points, which are never
     *  read.
     *
     *  iflags: inode flags -- FS_IOC_GETFLAGS on Linux (regular files and
     *  directories), st_flags on macOS (every type). Absent where the
     *  filesystem has none.
     *  caps: the raw security.capability value, lowercase hex.
     *  xattrs: every other extended attribute (POSIX ACLs included, as
     *  system.posix_acl_*): xattrs_sha256_hex is the digest of the canonical
     *  set, and when xattrs_inline the set itself is in xattrs[] -- the body
     *  of the manifest's "xattrs" array, one "name=<sha256 of value>" per
     *  attribute, sorted by name. Large sets are recorded by digest only.
     *  xattrs_unknown: the attributes could not be read; none of the above is
     *  recorded, and "none" must not be assumed.
     */
    bool     has_iflags;
    uint64_t iflags;
    bool     has_caps;
    char     caps_hex[129];
    bool     has_xattrs;
    char     xattrs_sha256_hex[65];
    bool     xattrs_inline;
    char     xattrs[8193];
    size_t   xattrs_len;
    bool     xattrs_unknown;

    bool     has_hash;                  /* sha256 computed */
    char     sha256_hex[65];
    bool     unverified;                /* no hash: too large (> hash_max_bytes),
                                           unstable, unreadable, or a mount */

    bool     has_link_target;
    char     link_target[4096];
    size_t   link_target_len;
    bool     target_outside_scope;      /* advisory only, §5.1.1 */

    bool     has_stored;                /* content copied into store/ */
    char     stored_hex[65];

    bool     is_mount;                  /* a mount root (statx; for directories also a
                                           dev differing from the scope root's);
                                           recorded, never read or descended */

    /* Device number, for blk and chr entries only. Without it a device node
     * replaced by another with the same mode and owner differs only in
     * ino/ctime, and an overlayfs whiteout (char 0,0) is indistinguishable
     * from a real device. */
    bool     has_rdev;
    uint64_t rdev;

    /*
     *  Regular file: it changed while being hashed (size, mtime or ctime
     *  moved, or the inode opened was not the one stat'ed). No hash is
     *  recorded -- the bytes read describe no state the file was ever in --
     *  so it is also unverified.
     *
     *  Directory: its listing is not one complete, single-instant listing. It
     *  changed during the walk (including after it was listed: the
     *  end-of-walk re-check), or listing it failed part way. Entries may be
     *  missing below it or recorded under another directory.
     */
    bool     unstable;

    /*
     *  Set when belay could not enumerate or read this entry: an unreadable
     *  directory (EACCES on opendir) or an unreadable file, or a symlink
     *  whose target could not be read reliably: its link_target is empty
     *  ("unknown") when none could be read, otherwise the last one read,
     *  which may be stale. The subtree below
     *  an unreadable directory is ABSENT from the manifest, so `diff` must
     *  report it as "contents unknown" and never as "unchanged".
     *
     *  Without this flag an unreadable directory is byte-identical to an empty
     *  one, which would make diff claim nothing changed about files it never
     *  saw -- the false-negative class §5.3 rules worst.
     */
    bool     unreadable;

    /*
     *  The entry changed after it was recorded, before the walk ended: the
     *  end-of-walk re-check found its inode, type, mode, size, mtime or ctime
     *  different, or it was gone. What is recorded held at the moment belay
     *  read it, but not at the end, so the manifest as a whole is not one
     *  instant. (A directory whose listing changed is flagged unstable
     *  instead; this appears on directories only when they are unreadable or
     *  mount points.)
     */
    bool     raced;
    bool     writer_open;   /* a writer at the start or end of the read: the hash may be torn */

    /* Version 5 (test/expect/manifest-v5.md). */
    bool     not_read;      /* a directory not entered, by rule: no listing taken; its size,
                               mtime_ns, ctime_ns and nlink are not recorded (0 here) */
    bool     partial;       /* a directory on the way to a root: only the children the roots
                               name, its directories and (under the scope root) links recorded */
    bool     meta;          /* a regular file statted and opened, never read: no hash */
    bool     sealed;        /* sha256 is HMAC-SHA256 under the state's sealing key */
};

struct belay_manifest_opts {
    uint64_t hash_max_bytes;
    uint64_t store_max_bytes;
    /*
     *  NULL disables content storage. On Linux a copy is kept only if no
     *  process has the file open for writing at the start and end of its
     *  read (a lease probe; nothing is held). A writer opening the file
     *  during the probe makes the kernel send SIGIO to belay's process, so
     *  while the write runs, SIGIO at its default action is ignored; it is
     *  put back when the write returns. A handler the host installed is
     *  never touched.
     */
    const char *store_dir;
    bool pack_copies;           /* past the first 64, small copies go into packs (store-packs.md PK-2) */
    /*
     *  Copies for `belay undo` (test/expect/undo.md UN-K): a second store, for
     *  regular files up to keep_max_bytes that store_dir does not take, text
     *  or not, until it holds keep_total_max bytes. The manifest does not say
     *  so. NULL: none. A copy that cannot be made is no error.
     */
    const char *keep_dir;
    uint64_t    keep_max_bytes, keep_total_max;
    bool        keep_gits;      /* also of what the file's git repository has (UN-K7); else not (UN-K6) */

    /*
     *  Memory budget for the writer's sort buffer. 0 selects the default
     *  (4 MiB). Values below the minimum (one maximal entry, ~70 KB) are
     *  raised to it. Peak writer memory is roughly this plus ~1 MiB of merge
     *  cursors, independent of how many entries the scope holds: the index
     *  of `previous` is sorted within the same budget and mapped from a
     *  file, never held (test/expect/capture-scale.md).
     */
    size_t   run_bytes;

    /*
     *  mark's prefilter (decision Q2): the previous manifest of this scope.
     *  A regular file it shows unchanged -- same (dev, ino, mode, size,
     *  mtime_ns, ctime_ns), ctime_ns before the reference point -- is not
     *  read: its hash and stored copy are the previous entry's. NULL: every
     *  file is read. Unusable (another scope, other limits): a full walk,
     *  said in stats->prefilter_skipped. Its size is no reason
     *  (capture-scale SC-M1).
     */
    const char *previous;
    /*
     *  Where a manifest's index is kept (capture-scale SC-M3, SC-M3a): a
     *  directory of belay's state, made when missing, that this capture and
     *  no other writes while it runs. The index of `previous` is taken from
     *  it when the one there names that manifest's sha256, and built there
     *  otherwise; and a walk leaves the index of the manifest it wrote
     *  there, in place of whatever was, so the next capture builds none.
     *  NULL: the index of `previous` is a temporary beside the output, gone
     *  with the capture, and none is written.
     *  previous_sha256: the sha256 of `previous`' bytes, 64 hex digits, when
     *  the caller has it recorded; NULL: the file is read for it. With
     *  `previous` NULL, the newest manifest's: the index written is an
     *  overlay on its index's base when that is in index_dir
     *  (test/expect/state-chunks.md IX-1).
     */
    const char *index_dir;
    const char *previous_sha256;
    /*
     *  With `previous` and `keep_dir`: an entry whose stat is all as
     *  `previous` recorded it is taken from there and not opened, its copies
     *  only looked for (test/expect/edit-step.md ES-4). The caller knows that
     *  a capture by this release made `previous`, and lost no copy it wanted.
     */
    bool previous_stands;
    /* Why every file is read, when `previous` is NULL, for the trailer's
     * `read_all` ("asked for (--full)", "every 50 marks", ...); NULL: a full
     * check, "check". The previous walk's start is read from the previous
     * manifest's header (v2's `walk_start_ns`, its one source); a v1
     * previous manifest has none, and the newest validated ctime is used,
     * which a write during that walk within its file's own ctime tick can
     * pass on coarse timestamps. */
    const char *full_reason;

    /*
     *  A directory not walked: belay's own state directory inside the scope
     *  (decision Q6), by identity. Its name stays in its parent's listing;
     *  it and its subtree are not recorded. Counted in stats->excluded.
     */
    bool     exclude;
    uint64_t exclude_dev, exclude_ino;
    /* That directory's own path relative to the scope, when its resolved
     * path is inside the scope's; NULL otherwise. It is counted once (review
     * of #33, S1): reached again through a mount -- a bind mount of it inside
     * the scope -- it is a capture boundary like any mount root, recorded and
     * never entered, and takes no excluded slot. */
    const char *exclude_rel;
    /* Paths relative to the scope not walked, configured for it (v2's
     * `excluded`, reason `user`): each matched exactly, named in the header
     * when something was there. At most BELAY_EXCLUDED_MAX - 1. */
    const char *const *exclude_paths;
    size_t   n_exclude_paths;

    /*
     *  The scope root the caller resolved (§5.1.1): the walk refuses
     *  (BELAY_ERR_INVALID, "changed during resolution") a root that is
     *  another directory by the time it is opened.
     */
    bool     expect_root;
    uint64_t root_dev, root_ino;

    /* Version 3's `source` (manifest-v3 V3-2): both NULL for `null`, both
     * set for a container capture -- its id and its image's id. */
    const char *source_docker, *source_image;

    /*
     *  Version 5: the roots this capture looks for, sorted bytewise by path,
     *  each once (belay_system_roots gives the system's). n_roots 0: the
     *  whole scope. `not_read`: directories under the roots that are not
     *  entered, exact relative paths. With roots, a mount point is entered
     *  when the platform says its filesystem is a local disk's (V5-E6).
     */
    const struct belay_root *roots;
    size_t   n_roots;
    const char *const *not_read;
    size_t   n_not_read;
    /* The state's sealing key file (V5-R3): read, or made (32 random bytes,
     * mode 600) by the first capture that seals a file; never rewritten.
     * NULL: a file that must be sealed fails the capture. */
    const char *sealing_key_path;
    /*
     *  Where this capture's per-line digests of `etc/shadow` and
     *  `etc/gshadow` are written (system-interpreters.md SA-6): when one of
     *  them is read sealed, each of its lines is digested with HMAC-SHA256
     *  under the sealing key as the file is hashed -- one read, the same
     *  bytes -- and the file gets, mode 600, a header line
     *  `{"belay_shadow_lines":1,"sealed_key":"<id>","files":[...]}` and one
     *  line `{"file":"etc/shadow","name":"<the line's first field>","hmac":
     *  "<64 hex>"}` per line that is not empty (`name_b64` when the name is
     *  not UTF-8). No other part of a line is written anywhere. The two
     *  files are read at every capture, never trusted to a previous
     *  manifest. NULL, or neither file read sealed: no file is written. A
     *  file of this name that is there is replaced or removed. Used with
     *  roots and a sealing key only.
     */
    const char *shadow_lines_path;
    /*
     *  Where the lines go instead of a file at the output path
     *  (test/expect/state-chunks.md, 3.1): NULL, a file. The output path then
     *  only places the walk's temporaries beside it; nothing is written at it.
     */
    const struct belay_manifest_sink *sink;
};

/*
 *  A line sink: `open` gives the stream every byte of the manifest is
 *  written to, header to trailer; `publish` takes it back after the last
 *  byte, where a file would be renamed into place (the stream closed by it,
 *  the manifest's sha256 into `sha256`: 0, or -1 with belay_err); `abandon`
 *  takes it back from a capture that failed. Each is called once a capture.
 */
struct belay_manifest_sink {
    FILE *(*open)(void *ctx);
    int  (*publish)(void *ctx, FILE *f, char sha256[65]);
    void (*abandon)(void *ctx, FILE *f);
    void *ctx;
    /*
     *  Optional (NULL: not called). A capture prefiltered against a previous
     *  manifest's index calls it for every entry, after the stream has been
     *  given every byte before the entry's line and before it is given that
     *  line, with what the index says of the entry
     *  (test/expect/state-chunks.md CH-17): BELAY_SINK_SAME when it equals
     *  the record of its path in every field a record holds (an entry with
     *  no record, or whose `stored` is not its `sha256`, never does), and
     *  for a directory BELAY_SINK_LISTING_SAME as well when that record's
     *  ctime_ns is before the prefilter's reference point: no name was added
     *  to it or removed from it since. `e` is valid during the call only.
     */
    void (*entry)(void *ctx, const struct belay_entry *e, unsigned flags);
};
#define BELAY_SINK_SAME         1u
#define BELAY_SINK_LISTING_SAME 2u

/*
 *  Where a reader gets a manifest that is not a file of lines
 *  (test/expect/edit-step.md ES-1): its lines and entries in order, header to
 *  trailer. `next` gives a line (its bytes, no newline) or an entry, decoded
 *  and with every byte past its fields zero, each valid until the next call:
 *  BELAY_SRC_LINE, BELAY_SRC_ENTRY, 0 after the trailer, -1 with belay_err.
 *  `rewind` goes back to the header.
 *
 *  Its entries come by directory. `at`: 1 when the next entry is the first of
 *  a directory's whole record, everything below `prefix` (it ends in '/'; ""
 *  is the scope's own), with `kind` and `same` telling that record from any
 *  other: two records under one prefix equal in both hold the same entries. 0 when
 *  it is not, -1. `pass` goes over that record unread. `enter` goes into it,
 *  and `next` then gives BELAY_SRC_LEFT once, after its last entry.
 */
struct belay_manifest_dir {
    const char *prefix;
    size_t prefix_len;
    int kind;
    const void *same;
    size_t same_len;
};
#define BELAY_SRC_LINE  1
#define BELAY_SRC_ENTRY 2
#define BELAY_SRC_LEFT  3
struct belay_manifest_source {
    int  (*next)(void *ctx, const struct belay_entry **e, const char **line, size_t *len);
    int  (*at)(void *ctx, struct belay_manifest_dir *d);
    void (*pass)(void *ctx);
    void (*enter)(void *ctx);
    int  (*rewind)(void *ctx);
    void (*close)(void *ctx);
    void *ctx;
    char sha256[65];            /* the manifest's, proved when it was written */
};

/*
 *  A file that starts as a chunk manifest's root record (state-chunks.md
 *  CH-5) is read through this when it is set: the source of the logical
 *  manifest it stands for into *out (0, or -1 with belay_err). Unset, such a
 *  file is refused as corrupt.
 */
extern int (*belay_manifest_root_open)(const char *path, struct belay_manifest_source *out);

/* What one write observed. Also recorded in the manifest's trailer line. */
struct belay_manifest_stats {
    size_t entries;     /* entries written, including the scope root "." */
    size_t vanished;    /* disappeared between readdir and stat/open: the walk
                           saw a tree that was changing under it */
    size_t unreadable;  /* entries flagged unreadable */
    size_t unstable;    /* entries flagged unstable: files that changed while
                           hashed, directories whose listing changed */
    size_t mounts;      /* mount points: recorded, contents not captured */
    size_t raced;     /* entries that changed after being recorded, before
                           the walk ended (the end-of-walk re-check) */
    size_t writer_open;  /* entries flagged writer_open (v4; 0 before) */
    size_t unguarded;    /* files read and hashed with no answer from the writer
                            probe (v4; 0 before): test/expect/manifest-v4.md */
    size_t sealing;      /* directories flagged unreadable, mount or not_read: nothing
                            below them was looked at. Counted from the entries, by a
                            capture and by a reader; no trailer key holds it
                            (test/expect/checkpoint-v3.md, C3-3) */
    size_t not_read, meta, sealed;   /* entries carrying each flag (v5; 0 before) */
    size_t carried;      /* v5: entries taken from the previous manifest without a stat;
                            0 for a walk */
    size_t racy_listed;  /* v5, from a reader: paths the trailer's `racy` names (a walk
                            writes none) */
    char   shadow_lines_sha256[65];  /* capture only: the sha256 of the per-line digest file it
                                        wrote (opts->shadow_lines_path); "" when it wrote none */
    size_t store_failed;  /* capture only, 0 from a trailer: copies the content
                             store failed to keep; those entries are recorded
                             without `stored` */

    /* Version 2's trailer (from a reader: as read; 0 / "" for v1): */
    char   reference[16]; /* "walk_start", "newest_ctime", "none" */
    char   read_all[256]; /* why every file was read; "" when the prefilter was used */

    /* Capture only, not in the trailer: */
    size_t excluded;      /* entries not walked (opts->exclude, opts->exclude_paths) */
    bool   prefilter;     /* the previous manifest was used (opts->previous) */
    const char *prefilter_skipped;  /* why it was not, when one was given */
    size_t trusted;       /* files not read: unchanged by the prefilter rule */
    size_t racy;          /* files unchanged but at or past the reference point: read */
    int64_t newest_ctime_ns;        /* the newest ctime_ns this walk saw */
    int64_t previous_newest_ns;     /* the previous manifest's newest validated ctime */
    int64_t reference_ns;           /* R */
    int64_t walk_start_ns;          /* the time this walk began, on the scope filesystem's
                                       clock (a probe file's ctime beside the output); 0 when
                                       the output is not on the scope's device */
};

/*
 *  Walks `scope` and writes a manifest to `out_path`.
 *
 *  Entries are emitted sorted by raw path bytes. Returns 0 on success, -1 with
 *  belay_err_* set. The output is written to a temporary name, synced, and
 *  renamed into place, so on failure nothing is left at `out_path`; then its
 *  directory is synced where it can be opened (a sync that fails is not an
 *  error: the manifest is already in place).
 *
 *  `*stats`, if non-NULL, receives what the walk observed.
 */
int belay_manifest_write(const char *out_path, const char *scope,
                         const struct belay_manifest_opts *opts,
                         struct belay_manifest_stats *stats);

/* The longest header line, its newline aside, a capture of `scope_real`
 * could write with these `n` configured excludes and the state directory at
 * `state_rel` (NULL: not inside the scope), every one of them found: every
 * number at its widest. Over BELAY_MANIFEST_LINE_MAX the capture would fail
 * (the reader refuses a longer line, addendum A2), so `belay exclude --add`
 * refuses such a list. -1 with belay_err (NOMEM, RANGE). */
long belay_manifest_header_bound(const char *scope_real, const char *const *paths, size_t n,
                                 const char *state_rel);

/*
 *  Streaming reader. `fn` is called once per entry, in file order; a non-zero
 *  return from `fn` stops the walk and is returned by this function.
 *
 *  Rejects: an unknown format version, a malformed line, a truncated final
 *  line, and -- per §5.1.1 -- any decoded path containing a NUL byte, which
 *  is BELAY_ERR_CORRUPT rather than a silent truncation.
 */
typedef int (*belay_entry_fn)(const struct belay_entry *e, void *ctx);

int belay_manifest_read(const char *path, belay_entry_fn fn, void *ctx);

/*
 *  Pull interface. A diff advances two manifests side by side; with callbacks
 *  alone one of them would have to be held in memory.
 *
 *    belay_manifest_open   reads and validates the header. 0 / -1.
 *    belay_manifest_next   1 = an entry was stored in *e, 0 = clean end of
 *                          manifest, -1 = error. Errors are sticky.
 *    belay_manifest_close  always safe, including on NULL.
 *
 *  The same validation applies as for belay_manifest_read.
 */
struct belay_manifest_reader;

/* The manifest's header line. Available as soon as open succeeds. */
struct belay_manifest_header {
    uint64_t version;           /* 1 to 5 */
    int64_t  created_ns;
    char     scope[4096];       /* the resolved scope root, NUL-terminated */
    uint64_t hash_max_bytes;
    uint64_t store_max_bytes;
    /* Version 2 (0 and empty for a v1 manifest): */
    int64_t  walk_start_ns;
    const struct belay_excluded *excluded;   /* the reader's; n_excluded of them */
    size_t   n_excluded;
    /* Version 3's `source` (both empty for null, and for v1 and v2: the
     * walker was all they had -- manifest-v3 V3-R3): */
    char     source_docker[65];  /* the container's id */
    char     source_image[72];   /* "sha256:" and its image's id */
    /* Version 5 (0, "" and false before it: V5-R2). n_roots is the header's
     * count (manifest-v5-addendum V5-A1); `roots` the root lines read after
     * it, the reader's, sorted, each path NUL-terminated -- NULL from
     * belay_manifest_open_header, which reads no line but the header. */
    const struct belay_root *roots;
    size_t   n_roots;
    char     sealed_key[BELAY_SEALED_KEY_HEX + 1];   /* "" when absent */
    bool     basis_events;       /* `basis` is "events"; false: "walk" */
};

/* Whether two headers list the same roots (V5-D6). */
bool belay_manifest_same_roots(const struct belay_manifest_header *a, const struct belay_manifest_header *b);
/* Whether a header's roots list `path` (found or not). */
bool belay_manifest_lists_root(const struct belay_manifest_header *h, const char *path, size_t len);
/* Whether some root of the header lies below `path` (it is on the way to one). */
bool belay_manifest_root_below(const struct belay_manifest_header *h, const char *path, size_t len);

/* The roots of a capture of a whole machine whose `/` is the directory
 * `scope` (test/expect/watch-system.md, WS-6 to WS-9), resolved as the
 * machine is now: malloc'd, sorted, for belay_manifest_opts. `not_read`
 * points at static strings. 0, or -1 with belay_err. */
struct belay_system_roots {
    struct belay_root *roots;
    size_t n_roots;
    const char *const *not_read;
    size_t n_not_read;
    char *names;                /* what the roots' paths point into */
    char **left_out;            /* WS-8a: each home of etc/passwd that is none, "/run/sshd: under run, not read", sorted */
    size_t n_left_out;
};
int  belay_system_roots(const char *scope, struct belay_system_roots *out);
void belay_system_roots_free(struct belay_system_roots *r);


/* Whether two manifests' sources are equal (manifest-v3 V3-R4): only then
 * do they compare. */
bool belay_manifest_same_source(const struct belay_manifest_header *a, const struct belay_manifest_header *b);

/*
 *  A comparator MUST check that two manifests describe the same scope before
 *  pairing their entries: relative paths from different roots line up by
 *  name and would otherwise compare as "unchanged".
 */
const struct belay_manifest_header *
belay_manifest_header(const struct belay_manifest_reader *r);

/* The trailer's counts. Valid only after belay_manifest_next has returned 0;
 * NULL before that. */
const struct belay_manifest_stats *
belay_manifest_trailer(const struct belay_manifest_reader *r);

/* The sha256 of the bytes read, header to trailer -- the manifest's identity,
 * which a consumer can record (the diff's trailer does). 0 with `hex` set
 * once belay_manifest_next has returned 0; -1 before. Of a manifest read
 * from a source, the source's (ES-1). */
int belay_manifest_digest(const struct belay_manifest_reader *r, char hex[65]);

/* Back to the first entry, through the same open file: the header is read
 * again and must be the one read at open, and the digest restarts. A
 * consumer that reads a manifest twice (the diff finds the scope root first)
 * reads one file, never a path opened twice. 0, or -1. */
int belay_manifest_rewind(struct belay_manifest_reader *r);

int  belay_manifest_open(const char *path, struct belay_manifest_reader **out);
/* The header line alone, of a file that may hold no more (a delta keeps a
 * manifest's header as it is): header->n_roots is its count and
 * header->roots NULL; belay_manifest_next fails. 0, or -1. */
int  belay_manifest_open_header(const char *path, struct belay_manifest_reader **out);
/* The same, of a header line that starts `skip` bytes into the file: belay's
 * state keeps a manifest's header inside another file of its own. */
int  belay_manifest_open_header_at(const char *path, long skip, struct belay_manifest_reader **out);
int  belay_manifest_next(struct belay_manifest_reader *r, struct belay_entry *e);
/* The same without a copy: *e is the reader's, valid until its next call. */
int  belay_manifest_next_ref(struct belay_manifest_reader *r, const struct belay_entry **e);
/*
 *  Two manifests read side by side (edit-step.md ES-2). belay_manifest_shared
 *  is 1 when both come next to the same record of one directory: it is then
 *  read once, through belay_manifest_next_shared, each entry checked and
 *  counted in both manifests: 1 an entry of both, valid until the next call;
 *  0 after the directory's last, each reader then after it; -1.
 */
int  belay_manifest_shared(struct belay_manifest_reader *a, struct belay_manifest_reader *b);
int  belay_manifest_next_shared(struct belay_manifest_reader *a, struct belay_manifest_reader *b,
                                const struct belay_entry **e);
/* The prefix of the directory whose record comes next (1), when the reader
 * can tell: everything read next is below it. 0, -1. */
int  belay_manifest_at(struct belay_manifest_reader *r, const char **prefix, size_t *len);
/*
 *  The entry of one path (ES-3), of paths asked for in byte order: 1 with *e,
 *  valid until the next call on `r`; 0 when the manifest has none; -1. It
 *  passes over what is not on the way, so a reader used for this is used for
 *  nothing else: it gives no trailer.
 */
int  belay_manifest_find(struct belay_manifest_reader *r, const char *path, size_t len, const struct belay_entry **e);
/* The `i`th racy path (V5-A2), in byte order, once belay_manifest_next has
 * returned 0: its length with *path set (NUL-terminated, the reader's), or
 * 0 past the last. The trailer's racy_listed is how many there are. */
size_t belay_manifest_racy(const struct belay_manifest_reader *r, size_t i, const char **path);
void belay_manifest_close(struct belay_manifest_reader *r);

#endif /* BELAY_MANIFEST_H */
