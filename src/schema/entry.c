#include "entry.h"

#include "belay/error.h"
#include "belay/path.h"

#include <string.h>

/* ------------------------------------------------------------------------ */
/* Schema                                                                    */
/* ------------------------------------------------------------------------ */

const struct entry_type_def ENTRY_TYPES[ENTRY_TYPE_COUNT] = {
    [BELAY_T_REG]  = { "reg",  0100000u }, [BELAY_T_DIR]  = { "dir",  0040000u },
    [BELAY_T_LNK]  = { "lnk",  0120000u }, [BELAY_T_FIFO] = { "fifo", 0010000u },
    [BELAY_T_SOCK] = { "sock", 0140000u }, [BELAY_T_BLK]  = { "blk",  0060000u },
    [BELAY_T_CHR]  = { "chr",  0020000u },
};

/* Each description is the field's row in the spec's Entries table. Which
 * types carry it is derived from the rules; don't restate them here. */
const struct entry_field_def ENTRY_FIELDS[F_COUNT] = {
    [F_PATH] = { "path", "path_b64", "string", true,
        "Path relative to its scope root, `/`-separated; `.` is the root itself. Written as "
        "`path_b64`, base64 of the raw bytes, when they are not valid UTF-8." },
    [F_TYPE] = { "type", NULL, "string", true,
        "The entry's type. The spellings, and the `mode` bits that go with each, are listed "
        "under the field rules." },
    [F_MODE] = { "mode", NULL, "int", true, "`st_mode`, full value including type bits." },
    [F_UID] = { "uid", NULL, "int", true, "Owner." },
    [F_GID] = { "gid", NULL, "int", true, "Group." },
    [F_SIZE] = { "size", NULL, "int", true,
        "`st_size`. For `lnk`, the target length -- except on an `unreadable` link, whose "
        "target is unknown or stale." },
    [F_MTIME] = { "mtime_ns", NULL, "int", true,
        "Modification time, nanoseconds. Times outside the int64 range (before 1678, after "
        "2262) saturate at its bounds." },
    [F_CTIME] = { "ctime_ns", NULL, "int", true,
        "Change time, nanoseconds, saturating like `mtime_ns`. **`ctime_ns` is the change "
        "prefilter**: an unprivileged process can set mtime but not ctime (§6.3). Never the "
        "sole evidence for a protected path — hash those." },
    [F_INO] = { "ino", NULL, "int", true, "Inode number; with `dev`, the entry's identity." },
    [F_DEV] = { "dev", NULL, "int", true,
        "Device. On a directory, `dev` differing from the scope root's means a mount boundary; "
        "on other types it need not (see `mount`)." },
    [F_NLINK] = { "nlink", NULL, "int", true,
        "Link count. `> 1` on a regular file means hard links exist." },
    [F_IFLAGS] = { "iflags", NULL, "int", false,
        "Inode flags, where the filesystem has them. Linux: `FS_IOC_GETFLAGS` (`chattr`: "
        "immutable, append-only, nodump...), on regular files and directories. macOS: "
        "`st_flags` (`chflags`), on every type." },
    [F_CAPS] = { "caps", NULL, "string", false,
        "The file capability: the raw `security.capability` value, lowercase hex. `setcap` on "
        "an interpreter is a privilege change; this is where it shows." },
    [F_XATTRS] = { "xattrs", NULL, "array", false,
        "One string per extended attribute other than `security.capability`, "
        "`\"<name>=<sha256 of value>\"`, sorted strictly by name bytes; absent when there are "
        "none. POSIX ACLs appear here as `system.posix_acl_access` / "
        "`system.posix_acl_default`. A name is written as itself when it is printable ASCII "
        "without `\"`, `\\` or `=` and does not start `x:`; otherwise as `x:` followed by its "
        "bytes in hex. At most 8192 bytes of array body; a larger set is recorded as "
        "`xattrs_sha256` instead." },
    [F_XATTRS_SHA256] = { "xattrs_sha256", NULL, "string", false,
        "For a set too large for `xattrs`: the sha256 of the array body `xattrs` would have "
        "held, so a set recorded inline in one manifest and by digest in another still "
        "compares." },
    [F_XATTRS_UNKNOWN] = { "xattrs_unknown", NULL, "bool", false,
        "`true`: the attributes could not be read, or include a file capability `caps` cannot "
        "hold (on anything but a regular file; empty, or longer than 64 bytes). An absent "
        "`xattrs` means \"none\", so failing to read must say so. `diff` reports the entry's "
        "metadata as `unknown`, never unchanged." },
    [F_SHA256] = { "sha256", NULL, "string", false,
        "Lowercase hex content digest, of a file within `hash_max_bytes` read in one stable "
        "pass (see \"What a hash, and a stored copy, prove\")." },
    [F_UNVERIFIED] = { "unverified", NULL, "bool", false,
        "`true`: no hash is recorded. The file is larger than `hash_max_bytes`, or it is also "
        "flagged `unstable`, `unreadable` or `mount`, which say why. `diff` must report any "
        "change to it as **modified (unverified)**, never as unchanged." },
    [F_UNSTABLE] = { "unstable", NULL, "bool", false,
        "`true`. On a regular file: it changed while being read (size, mtime or ctime moved, "
        "or the inode opened was not the one stat'ed); no hash is recorded, because the bytes "
        "read describe no state the file ever had. On a directory: **its listing is not its "
        "listing at the end of the walk** -- the end-of-walk validator found it changed since "
        "it was recorded (its inode, device, mode, mtime or ctime differ, it is now a mount, or "
        "it can no longer be reached), or the listing failed part way (it could not be "
        "read as a directory stream, a `readdir` error, a child that could not be stat'ed at "
        "all, or a child name too long to fit the path limit). Entries may be missing from it "
        "or recorded under another directory; the comparator MUST NOT read its children as a "
        "complete listing." },
    [F_RDEV] = { "rdev", NULL, "int", false,
        "The device number. Without it a replaced device node, or an overlayfs whiteout (char "
        "0,0), is indistinguishable from the original." },
    [F_LINK_TARGET] = { "link_target", "link_target_b64", "string", false,
        "The link's bytes, verbatim and unresolved; `link_target_b64`, base64, when they are "
        "not valid UTF-8. Empty only on an `unreadable` link, meaning the target is unknown." },
    [F_TARGET_OUTSIDE] = { "target_outside_scope", NULL, "bool", false,
        "`true` when the target resolves lexically outside the scope. **Advisory only** — "
        "never drives a decision (§5.1.1)." },
    [F_STORED] = { "stored", NULL, "string", false,
        "Present when content was copied: the `store/` key, which is the content's sha256. "
        "On Linux no copy is kept of a file another process had open for writing while belay "
        "read it (see \"What a hash, and a stored copy, prove\")." },
    [F_MOUNT] = { "mount", NULL, "bool", false,
        "`true`. The entry is the root of another mount. Where statx can say so "
        "(`STATX_ATTR_MOUNT_ROOT`, Linux 5.8+), its answer is used alone: it catches bind "
        "mounts from the same filesystem, and it does not mistake a btrfs subvolume (a "
        "directory with its own `dev`, not a mount) for one. Without it, an entry whose `dev` "
        "differs from the scope root's is a mount -- except a non-directory in an overlayfs "
        "scope, where every file carries its layer's device. A mount is recorded and **never "
        "read or descended** (§5.1.1): a mounted regular file carries `unverified` and no "
        "hash, and **for a directory the subtree below it is ABSENT**: `diff` MUST report it "
        "as *not captured*, never as *unchanged*." },
    [F_UNREADABLE] = { "unreadable", NULL, "bool", false,
        "`true`. belay could not capture this entry's contents: a directory it could not open "
        "or search (permission, or readable-but-not-searchable), a directory swapped for "
        "another between its stat and its open, a directory beyond the depth limit (128) or "
        "whose path leaves no room for a child name, a file it could not open or read, or a "
        "symlink whose target could not be read or kept changing while being read. **For a "
        "directory, the entire subtree below it is ABSENT.** `diff` MUST report such a subtree "
        "as *contents unknown* and never as *unchanged*. Without this field an unreadable "
        "directory is byte-identical to an empty one." },
    [F_WRITER_OPEN] = { "writer_open", NULL, "bool", false,
        "Version 4. A writer had the file open, or mapped shared-writable, at the start or end of "
        "its read: `sha256` may be of bytes the file never held. Never compared by a diff." },
    [F_NOT_READ] = { "not_read", NULL, "bool", false,
        "Version 5. A directory the capture did not enter, by rule: no listing was taken, and its "
        "`size`, `mtime_ns`, `ctime_ns` and `nlink` are not recorded." },
    [F_PARTIAL] = { "partial", NULL, "bool", false,
        "Version 5. A directory on the way to a root: only the children the roots name were looked "
        "at; its other directories are recorded with `not_read`, its other files not at all." },
    [F_META] = { "meta", NULL, "bool", false,
        "Version 5. A regular file whose content was not read, by its root's class: no hash." },
    [F_SEALED] = { "sealed", NULL, "bool", false,
        "Version 5. `sha256` is HMAC-SHA256 of the content under the state's sealing key; the "
        "content was not kept." },
    [F_RACED] = { "raced", NULL, "bool", false,
        "`true`. The entry changed after it was recorded, before the walk ended: re-stat'ed "
        "at the end of the walk, its inode, device, mode, size, mtime or ctime differed, or it "
        "could not be reached without entering a mount. What is recorded held when belay read "
        "it, but not at the end. (A "
        "listed directory that changed is flagged `unstable` instead, since its listing is "
        "what no longer holds.)" },
};

const struct line_field_def HEADER_FIELDS[H_COUNT] = {
    [H_VERSION] = { "belay_manifest", NULL, "int",
        "Format version. A reader MUST reject a version it does not know." },
    [H_CREATED] = { "created_ns", NULL, "int",
        "Wall clock at creation, nanoseconds since the epoch. Informational only -- never used "
        "for comparison, per §6.3." },
    [H_SCOPES] = { "scopes", "scopes_b64", "array",
        "The resolved scope root, exactly one in this version. A scope that is not valid UTF-8 "
        "is written as `scopes_b64` (base64 elements) instead, never both." },
    [H_HASH] = { "hash", NULL, "string", "Digest algorithm for the `sha256` field." },
    [H_HASH_MAX] = { "hash_max_bytes", NULL, "int",
        "Regular files larger than this are recorded without a hash (see `unverified`)." },
    [H_STORE_MAX] = { "store_max_bytes", NULL, "int",
        "Size threshold for copying content into `store/`." },
};

const struct line_field_def TRAILER_FIELDS[TR_COUNT] = {
    [TR_ENTRIES] = { "belay_manifest_end", NULL, "int", "Number of entries, including `.`." },
    [TR_VANISHED] = { "vanished", NULL, "int",
        "Entries that disappeared between being listed and being read. Non-zero means the tree "
        "was changing during the walk, so the manifest is not a single instant." },
    [TR_UNREADABLE] = { "unreadable", NULL, "int", "Entries carrying `unreadable`." },
    [TR_UNSTABLE] = { "unstable", NULL, "int",
        "Entries carrying `unstable` (files and directories). Non-zero means the manifest is "
        "not a consistent single-instant snapshot." },
    [TR_MOUNTS] = { "mounts", NULL, "int",
        "Entries carrying `mount`: boundaries whose contents were not captured." },
    [TR_RACED] = { "raced", NULL, "int",
        "Entries carrying `raced`. Non-zero means the tree was changing during the walk, so the "
        "manifest is not a single instant." },
};

const struct line_field_def TRAILER4_FIELDS[TR4_COUNT] = {
    [TR4_WRITER_OPEN] = { "writer_open", NULL, "int", "Entries carrying `writer_open`." },
    [TR4_UNGUARDED] = { "unguarded", NULL, "int",
        "Regular files read and hashed in this walk with no answer from the writer probe: it could "
        "not tell, or the scope is on overlayfs, where a shared mapping whose descriptor was "
        "closed is not seen. An entry carrying `writer_open` is not counted, nor a file not read." },
};

const struct line_field_def HEADER5_FIELDS[H5_COUNT] = {
    [H5_ROOTS] = { "roots", NULL, "int",
        "The number of root lines: every root this capture looked for "
        "is a line of its own directly after the header, sorted by path bytes, each once; `0` and "
        "no such line for a capture of a whole scope." },
    [H5_SEALED_KEY] = { "sealed_key", NULL, "string",
        "The first 16 hex digits of the sha256 of the state's sealing key; absent when no entry is "
        "`sealed`. Two manifests' `sealed` hashes are compared only when it is equal." },
    [H5_BASIS] = { "basis", NULL, "string", "`walk`: every entry was looked at. `events`, some taken from the previous manifest, is "
        "defined, and no release writes it." },
};

const struct line_field_def ROOT_FIELDS[RT_COUNT] = {
    [RT_PATH] = { "root", "root_b64", "string",
        "Relative to the scope, as entry paths are; `root_b64` when it is not valid UTF-8." },
    [RT_CLASS] = { "class", NULL, "string", "`content` or `metadata`." },
    [RT_FOUND] = { "found", NULL, "bool", "`false`: looked for and not there." },
};
const char *const ROOT_CLASSES[2] = { [BELAY_ROOT_CONTENT] = "content", [BELAY_ROOT_METADATA] = "metadata" };

const struct line_field_def TRAILER5_FIELDS[TR5_COUNT] = {
    [TR5_NOT_READ] = { "not_read", NULL, "int", "Entries carrying `not_read`." },
    [TR5_META] = { "meta", NULL, "int", "Entries carrying `meta`." },
    [TR5_SEALED] = { "sealed", NULL, "int", "Entries carrying `sealed`." },
    [TR5_CARRIED] = { "carried", NULL, "int",
        "Entries taken from the previous manifest without a stat; `0` for a walk." },
    [TR5_RACY] = { "racy", NULL, "int",
        "The number of racy lines: each path of an entry whose `ctime_ns` was too recent for the "
        "next capture to rely on is a line of its own after the last entry, sorted, each once. "
        "`0` for a walk." },
};
/* A racy line's one key. */
const struct line_field_def RACY_FIELD = { "racy", "racy_b64", "string",
    "An entry's path; `racy_b64` when it is not valid UTF-8." };

const struct line_field_def HEADER2_FIELDS[H2_COUNT] = {
    [H2_EXCLUDED] = { "excluded", NULL, "array",
        "What inside the scope was not walked, one object each (below), sorted by path bytes; `[]` "
        "when nothing was. It has no entry, nor anything below it; its name still counts in its "
        "parent's listing. Nothing is ever excluded silently." },
    [H2_WALK_START] = { "walk_start_ns", NULL, "int",
        "When the walk began, on the scope filesystem's clock (the ctime of a file the writer "
        "creates on the scope's device as the walk starts); `0` when that clock could not be read. "
        "A later capture's prefilter compares with it." },
};

const struct line_field_def HEADER3_FIELDS[H3_COUNT] = {
    [H3_SOURCE] = { "source", NULL, "object",
        "Where the capture came from: `null` when the scope was walked where belay ran (the walker; "
        "in-sandbox mode included), or, for a container read by the host reader, the object below. "
        "Two manifests compare only when their sources are equal." },
};

const struct line_field_def SOURCE_FIELDS[SRC_COUNT] = {
    [SRC_DOCKER] = { "docker", NULL, "string",
        "The container's full id, as `docker inspect` gives it: 64 lowercase hex digits." },
    [SRC_IMAGE] = { "image", NULL, "string",
        "Its image's id, as `docker inspect` gives it: `sha256:` and 64 lowercase hex digits." },
};

const struct line_field_def TRAILER2_FIELDS[TR2_COUNT] = {
    [TR2_TRUSTED] = { "trusted", NULL, "int",
        "Regular files whose hash and copy decision came from a previous manifest instead of a "
        "read (mark's prefilter); `0` for a full walk." },
    [TR2_REFERENCE] = { "reference", NULL, "string",
        "What a trusted file's ctime was compared with: `walk_start` (the previous manifest's "
        "`walk_start_ns`), `newest_ctime` (its newest validated ctime, the start unknown), `none` "
        "(no previous manifest used)." },
    [TR2_READ_ALL] = { "read_all", NULL, "string",
        "Why every file was read: `check` for a full check, or the reason a capture with a "
        "previous manifest read everything; `\"\"` when the prefilter was used." },
};

const struct line_field_def EXCLUDED_FIELDS[EX_COUNT] = {
    [EX_PATH] = { "path", "path_b64", "string", "Relative to the scope, as entry paths are." },
    [EX_REASON] = { "reason", NULL, "string",
        "`state_dir`: belay's own state directory; `user`: an exclude configured for the scope." },
    [EX_DEV] = { "dev", NULL, "int", "The device of what was there." },
    [EX_INO] = { "ino", NULL, "int", "Its inode." },
};

#define T_REG  TBIT(BELAY_T_REG)
#define T_DIR  TBIT(BELAY_T_DIR)
#define T_LNK  TBIT(BELAY_T_LNK)
#define T_DEV  (TBIT(BELAY_T_BLK) | TBIT(BELAY_T_CHR))
#define T_NODE (TBIT(BELAY_T_FIFO) | TBIT(BELAY_T_SOCK) | T_DEV)
#define HASHES (FBIT(F_SHA256) | FBIT(F_UNVERIFIED) | FBIT(F_STORED))
#define EXTRAS (FBIT(F_IFLAGS) | FBIT(F_CAPS) | FBIT(F_XATTRS) | FBIT(F_XATTRS_SHA256) | \
                FBIT(F_XATTRS_UNKNOWN))

static bool mode_disagrees(const struct belay_entry *e) {
    return (e->mode & ENTRY_IFMT) != ENTRY_TYPES[e->type].ifmt;
}
static bool stored_differs(const struct belay_entry *e) {
    return e->has_stored && (!e->has_hash || strcmp(e->stored_hex, e->sha256_hex) != 0);
}
static bool link_empty(const struct belay_entry *e) {
    return !e->unreadable && e->link_target_len == 0;
}
static bool link_size_differs(const struct belay_entry *e) {
    return !e->unreadable && e->size != e->link_target_len;
}
static bool outside_without_target(const struct belay_entry *e) {
    return e->target_outside_scope && e->link_target_len == 0;
}

/* In the order the reader has always applied them, so its first error
 * message for a malformed entry is unchanged. */
const struct entry_rule ENTRY_RULES[] = {
    { R_CHECK, T_ALL, 0, 0, mode_disagrees, "mode's type bits disagree with type", NULL,
      "`mode`'s type bits match `type` (`S_IFMT`; the same values on Linux and macOS)." },
    { R_EXCLUDES, T_ALL, FBIT(F_XATTRS), FBIT(F_XATTRS_SHA256), NULL,
      "both xattrs and xattrs_sha256", NULL,
      "`xattrs` and `xattrs_sha256` are never both present." },
    { R_EXCLUDES, T_ALL, FBIT(F_XATTRS_UNKNOWN), FBIT(F_XATTRS) | FBIT(F_XATTRS_SHA256) | FBIT(F_CAPS),
      NULL, "xattrs_unknown with recorded attributes", NULL,
      "`xattrs_unknown` excludes `xattrs`, `xattrs_sha256` and `caps`." },
    { R_FORBID, T_ALL & ~T_REG, FBIT(F_CAPS), 0, NULL, "caps on a non-regular file", NULL,
      "`caps` appears only on `reg`." },
    /* Rule 5 is, from version 5, exactly one of sha256, unverified, meta (V5-E1); rules 10 and
     * 11 read `not_read` beside `unreadable` and `mount` (V5-E2). No manifest before version 5
     * can carry either key, so the frozen documentation of versions 1 to 4 stays true. */
    { R_EXACTLY_ONE, T_REG, FBIT(F_SHA256) | FBIT(F_UNVERIFIED) | FBIT(F_META), 0, NULL,
      "both sha256 and unverified", "regular file with neither sha256 nor unverified",
      "A `reg` carries exactly one of `sha256` and `unverified`." },
    { R_IMPLIES, T_REG, FBIT(F_UNSTABLE) | FBIT(F_UNREADABLE), FBIT(F_UNVERIFIED), NULL,
      "unstable or unreadable file without unverified", NULL,
      "On a `reg`, `unstable` and `unreadable` each require `unverified`." },
    { R_EXCLUSIVE, T_REG, FBIT(F_UNSTABLE) | FBIT(F_UNREADABLE), 0, NULL,
      "file both unstable and unreadable", NULL,
      "On a `reg`, `unstable` and `unreadable` are never both present." },
    { R_EXCLUDES, T_REG, FBIT(F_MOUNT), FBIT(F_UNSTABLE) | FBIT(F_UNREADABLE), NULL,
      "mounted file with read flags", NULL,
      "A mounted `reg` carries neither `unstable` nor `unreadable`." },
    { R_FORBID, T_DIR, HASHES, 0, NULL, "hash fields on a directory", NULL,
      "A `dir` carries no `sha256`, `unverified` or `stored`." },
    { R_IMPLIES, T_DIR, FBIT(F_RACED), FBIT(F_UNREADABLE) | FBIT(F_MOUNT) | FBIT(F_NOT_READ), NULL,
      "raced on a listed directory", NULL,
      "A `dir` carries `raced` only with `unreadable` or `mount` (a listed one that changed is `unstable`)." },
    { R_EXCLUSIVE, T_DIR, FBIT(F_UNREADABLE) | FBIT(F_UNSTABLE) | FBIT(F_MOUNT) | FBIT(F_NOT_READ), 0, NULL,
      "directory flags unreadable, unstable and mount are exclusive", NULL,
      "A `dir` carries at most one of `unreadable`, `unstable` and `mount`." },
    { R_FORBID, T_LNK, HASHES | FBIT(F_UNSTABLE), 0, NULL, "file-only fields on a symlink", NULL,
      "A `lnk` carries no `sha256`, `unverified`, `stored` or `unstable`." },
    { R_FORBID, T_NODE, HASHES | FBIT(F_UNSTABLE) | FBIT(F_UNREADABLE), 0, NULL,
      "read flags on a node that is never read", NULL,
      "A `fifo`, `sock`, `blk` or `chr` carries no hash fields, `unstable` or `unreadable`." },
    { R_CHECK, T_ALL, 0, 0, stored_differs, "stored key does not match sha256", NULL,
      "`stored` appears only with `sha256`, and equals it." },
    { R_PRESENT_IFF, T_DEV, FBIT(F_RDEV), 0, NULL, "device without rdev", "rdev on a non-device",
      "`rdev` appears exactly on `blk` and `chr`." },
    { R_PRESENT_IFF, T_LNK, FBIT(F_LINK_TARGET), 0, NULL,
      "symlink without a target", "non-symlink with a link target",
      "`link_target` (or `link_target_b64`) appears exactly on `lnk`." },
    { R_FORBID, T_ALL & ~T_LNK, FBIT(F_TARGET_OUTSIDE), 0, NULL,
      "target_outside_scope on a non-symlink", NULL,
      "`target_outside_scope` appears only on `lnk`." },
    { R_CHECK, T_LNK, 0, 0, link_empty, "symlink with an empty target", NULL,
      "A `lnk`'s target is empty only when the link is `unreadable` (empty means unknown)." },
    { R_CHECK, T_LNK, 0, 0, link_size_differs, "symlink size disagrees with its target's length", NULL,
      "A `lnk`'s `size` equals its target's length, unless the link is `unreadable`." },
    { R_CHECK, T_ALL, 0, 0, outside_without_target, "target_outside_scope on an unknown target", NULL,
      "`target_outside_scope` never accompanies an empty (unknown) target." },
    { R_EXCLUDES, T_ALL, FBIT(F_MOUNT), FBIT(F_SHA256), NULL, "hash on a mount point", NULL,
      "A `mount` carries no `sha256`." },
    { R_EXCLUDES, T_ALL, FBIT(F_MOUNT), EXTRAS, NULL, "extended metadata on a mount point", NULL,
      "A `mount` carries no extended metadata (`iflags`, `caps`, `xattrs`, `xattrs_sha256`, `xattrs_unknown`)." },
    /* Version 4 (manifest-v4.md, V4-2): past ENTRY_RULE_COUNT_V1, so not in the frozen v1 spec. */
    { R_FORBID, T_ALL & ~T_REG, FBIT(F_WRITER_OPEN), 0, NULL, "writer_open on a non-regular file", NULL,
      "`writer_open` appears only on `reg`." },
    { R_IMPLIES, T_REG, FBIT(F_WRITER_OPEN), FBIT(F_SHA256), NULL, "writer_open without sha256", NULL,
      "`writer_open` requires `sha256`." },
    { R_EXCLUDES, T_REG, FBIT(F_WRITER_OPEN), FBIT(F_STORED), NULL, "writer_open with stored", NULL,
      "`writer_open` excludes `stored`." },
    /* Version 5 (manifest-v5.md: V5-4, V5-4b, V5-5, V5-6, V5-E8). */
    { R_FORBID, T_ALL & ~T_DIR, FBIT(F_NOT_READ) | FBIT(F_PARTIAL), 0, NULL,
      "not_read or partial on a non-directory", NULL, "`not_read` and `partial` appear only on `dir`." },
    { R_EXCLUDES, T_DIR, FBIT(F_PARTIAL), FBIT(F_NOT_READ) | FBIT(F_UNREADABLE) | FBIT(F_MOUNT), NULL,
      "partial with not_read, unreadable or mount", NULL,
      "`partial` excludes `not_read`, `unreadable` and `mount`." },
    { R_EXCLUDES, T_DIR, FBIT(F_NOT_READ), FBIT(F_SIZE) | FBIT(F_MTIME) | FBIT(F_CTIME) | FBIT(F_NLINK), NULL,
      "size, mtime_ns, ctime_ns or nlink on a not_read directory", NULL,
      "A `not_read` directory carries no `size`, `mtime_ns`, `ctime_ns` or `nlink`; every other "
      "entry carries all four." },
    { R_FORBID, T_ALL & ~T_REG, FBIT(F_META) | FBIT(F_SEALED), 0, NULL,
      "meta or sealed on a non-regular file", NULL, "`meta` and `sealed` appear only on `reg`." },
    { R_EXCLUDES, T_REG, FBIT(F_META), FBIT(F_STORED), NULL, "meta with stored", NULL,
      "`meta` excludes `stored`." },
    { R_IMPLIES, T_REG, FBIT(F_SEALED), FBIT(F_SHA256), NULL, "sealed without sha256", NULL,
      "`sealed` requires `sha256`." },
    { R_EXCLUDES, T_REG, FBIT(F_SEALED), FBIT(F_STORED), NULL, "sealed with stored", NULL,
      "`sealed` excludes `stored`." },
};
const size_t ENTRY_RULE_COUNT = sizeof ENTRY_RULES / sizeof ENTRY_RULES[0];
const size_t ENTRY_RULE_COUNT_V1 = sizeof ENTRY_RULES / sizeof ENTRY_RULES[0] - 3 - 7;
const size_t ENTRY_RULE_COUNT_V4 = sizeof ENTRY_RULES / sizeof ENTRY_RULES[0] - 7;

uint32_t entry_present(const struct belay_entry *e) {
    uint32_t p = 0;
    for (int f = F_PATH; f <= F_NLINK; f++) p |= FBIT(f);
    /* V5-4: what moves with every file made inside is not recorded. */
    if (e->not_read) p &= ~(FBIT(F_SIZE) | FBIT(F_MTIME) | FBIT(F_CTIME) | FBIT(F_NLINK));
    if (e->has_iflags) p |= FBIT(F_IFLAGS);
    if (e->has_caps) p |= FBIT(F_CAPS);
    if (e->has_xattrs) p |= e->xattrs_inline ? FBIT(F_XATTRS) : FBIT(F_XATTRS_SHA256);
    if (e->xattrs_unknown) p |= FBIT(F_XATTRS_UNKNOWN);
    if (e->has_hash) p |= FBIT(F_SHA256);
    if (e->unverified) p |= FBIT(F_UNVERIFIED);
    if (e->unstable) p |= FBIT(F_UNSTABLE);
    if (e->has_rdev) p |= FBIT(F_RDEV);
    if (e->has_link_target) p |= FBIT(F_LINK_TARGET);
    if (e->target_outside_scope) p |= FBIT(F_TARGET_OUTSIDE);
    if (e->has_stored) p |= FBIT(F_STORED);
    if (e->is_mount) p |= FBIT(F_MOUNT);
    if (e->unreadable) p |= FBIT(F_UNREADABLE);
    if (e->raced) p |= FBIT(F_RACED);
    if (e->writer_open) p |= FBIT(F_WRITER_OPEN);
    if (e->not_read) p |= FBIT(F_NOT_READ);
    if (e->partial) p |= FBIT(F_PARTIAL);
    if (e->meta) p |= FBIT(F_META);
    if (e->sealed) p |= FBIT(F_SEALED);
    return p;
}

static bool violated(const struct entry_rule *r, const struct belay_entry *e, uint32_t present,
                     const char **msg) {
    const bool applies = (r->types & TBIT(e->type)) != 0;
    *msg = r->msg;
    switch (r->kind) {
    case R_UNSET:
        *msg = "internal error: a schema rule without a kind";
        return true;
    case R_FORBID:      return applies && (present & r->a);
    case R_IMPLIES:     return applies && (present & r->a) && !(present & r->b);
    case R_EXCLUSIVE:   return applies && __builtin_popcount(present & r->a) > 1;
    case R_EXCLUDES:    return applies && (present & r->a) && (present & r->b);
    case R_CHECK:       return applies && r->check(e);
    case R_EXACTLY_ONE: {
        const int n = __builtin_popcount(present & r->a);
        if (n == 0) *msg = r->msg2;
        return applies && n != 1;
    }
    case R_PRESENT_IFF:
        if (!applies) *msg = r->msg2;
        return applies != ((present & r->a) != 0);
    }
    *msg = "internal error: a schema rule of an unknown kind";
    return true;                         /* fails closed: never "not violated" */
}

int entry_check(const struct belay_entry *e, uint32_t present) {
    /* V5-E1 said for what it is: rule 5's own message names two of the three. */
    if (e->type == BELAY_T_REG && (present & FBIT(F_META)) && (present & (FBIT(F_SHA256) | FBIT(F_UNVERIFIED)))) {
        belay_err_set(BELAY_ERR_CORRUPT, 0, "manifest: meta with sha256 or unverified");
        return -1;
    }
    for (size_t i = 0; i < ENTRY_RULE_COUNT; i++) {
        const char *msg;
        if (violated(&ENTRY_RULES[i], e, present, &msg)) {
            belay_err_set(BELAY_ERR_CORRUPT, 0, "manifest: %s", msg);
            return -1;
        }
    }
    return 0;
}

/*
 *  Rules that need the header. The writer hashes a regular file exactly when
 *  its size is within hash_max_bytes and nothing else prevents it, and it
 *  computes target_outside_scope from the scope with one shared function, so
 *  both are checked rather than taken on trust: otherwise one state would have
 *  two encodings (review round 3, F7). Each returns its message, or NULL.
 */
static const char *hash_limit(const struct belay_manifest_header *h, const struct belay_entry *e) {
    if (e->type != BELAY_T_REG) return NULL;
    if (e->has_hash && e->size > h->hash_max_bytes)
        return "hash on a file larger than hash_max_bytes";
    if (e->unverified && !e->unstable && !e->unreadable && !e->is_mount &&
        e->size <= h->hash_max_bytes)
        return "unverified file within hash_max_bytes, with no reason";
    return NULL;
}
static const char *outside_annotation(const struct belay_manifest_header *h,
                                      const struct belay_entry *e) {
    if (e->type != BELAY_T_LNK) return NULL;
    /* An unreadable link's target is unknown or stale: never annotated. */
    const bool want = !e->unreadable &&
        belay_link_target_outside(h->scope, e->path, e->path_len,
                                  e->link_target, e->link_target_len);
    if (e->target_outside_scope == want) return NULL;
    return want ? "target_outside_scope missing on a link leaving the scope"
                : "target_outside_scope on a link that stays in the scope";
}

const struct entry_header_rule ENTRY_HEADER_RULES[] = {
    { hash_limit,
      "A `reg` carries `sha256` only if its `size` is within `hash_max_bytes`, and a bare "
      "`unverified` (no `unstable`, `unreadable` or `mount` giving another reason) only if it "
      "is larger." },
    { outside_annotation,
      "A `lnk` carries `target_outside_scope` exactly when the lexical rule says its target "
      "leaves the scope (an absolute target outside it; a relative one whose `..` climbs above "
      "the scope root, resolved from the link's own directory; a target the rule cannot "
      "judge), and never when it is `unreadable`. Writer and reader share one implementation "
      "of that rule, so the annotation has one value per state." },
};
const size_t ENTRY_HEADER_RULE_COUNT = sizeof ENTRY_HEADER_RULES / sizeof ENTRY_HEADER_RULES[0];

int entry_check_header(const struct belay_manifest_header *h, const struct belay_entry *e) {
    for (size_t i = 0; i < ENTRY_HEADER_RULE_COUNT; i++) {
        const char *msg = ENTRY_HEADER_RULES[i].check(h, e);
        if (msg != NULL) {
            belay_err_set(BELAY_ERR_CORRUPT, 0, "manifest: %s", msg);
            return -1;
        }
    }
    return 0;
}

/* Fixed part of a packed entry; variable parts follow in this order: link
 * target, xattrs text, caps hex, then the 64-hex digests that are present
 * (sha256, stored, xattrs digest). */
struct head {
    uint64_t size, ino, dev, nlink, iflags, rdev;
    int64_t  mtime_ns, ctime_ns;
    uint32_t mode, uid, gid, type;
    uint32_t link_len, xattrs_len, caps_len, bits;
};

enum {
    B_IFLAGS = 1u << 0, B_CAPS = 1u << 1, B_XATTRS = 1u << 2, B_XINLINE = 1u << 3,
    B_XUNKNOWN = 1u << 4, B_HASH = 1u << 5, B_UNVERIFIED = 1u << 6, B_LINK = 1u << 7,
    B_OUTSIDE = 1u << 8, B_STORED = 1u << 9, B_MOUNT = 1u << 10, B_RDEV = 1u << 11,
    B_UNSTABLE = 1u << 12, B_UNREADABLE = 1u << 13, B_RACED = 1u << 14, B_WRITER_OPEN = 1u << 15,
    B_NOT_READ = 1u << 16, B_PARTIAL = 1u << 17, B_META = 1u << 18, B_SEALED = 1u << 19,
};

struct w { unsigned char *p; size_t n, cap; int ok; };
static void put(struct w *w, const void *src, size_t len) {
    if (!w->ok || w->n + len > w->cap) { w->ok = 0; return; }
    memcpy(w->p + w->n, src, len);
    w->n += len;
}

size_t entry_pack(const struct belay_entry *e, unsigned char *buf, size_t cap) {
    const size_t caps_len = e->has_caps ? strlen(e->caps_hex) : 0;
    const struct head h = {
        .size = e->size, .ino = e->ino, .dev = e->dev, .nlink = e->nlink,
        .iflags = e->iflags, .rdev = e->rdev, .mtime_ns = e->mtime_ns, .ctime_ns = e->ctime_ns,
        .mode = e->mode, .uid = e->uid, .gid = e->gid, .type = (uint32_t)e->type,
        .link_len = e->has_link_target ? (uint32_t)e->link_target_len : 0,
        .xattrs_len = e->xattrs_inline ? (uint32_t)e->xattrs_len : 0,
        .caps_len = (uint32_t)caps_len,
        .bits = (e->has_iflags ? B_IFLAGS : 0) | (e->has_caps ? B_CAPS : 0) |
                (e->has_xattrs ? B_XATTRS : 0) | (e->xattrs_inline ? B_XINLINE : 0) |
                (e->xattrs_unknown ? B_XUNKNOWN : 0) | (e->has_hash ? B_HASH : 0) |
                (e->unverified ? B_UNVERIFIED : 0) | (e->has_link_target ? B_LINK : 0) |
                (e->target_outside_scope ? B_OUTSIDE : 0) | (e->has_stored ? B_STORED : 0) |
                (e->is_mount ? B_MOUNT : 0) | (e->has_rdev ? B_RDEV : 0) |
                (e->unstable ? B_UNSTABLE : 0) | (e->unreadable ? B_UNREADABLE : 0) |
                (e->raced ? B_RACED : 0) | (e->writer_open ? B_WRITER_OPEN : 0) |
                (e->not_read ? B_NOT_READ : 0) | (e->partial ? B_PARTIAL : 0) |
                (e->meta ? B_META : 0) | (e->sealed ? B_SEALED : 0),
    };
    struct w w = { buf, 0, cap, 1 };
    put(&w, &h, sizeof h);
    put(&w, e->link_target, h.link_len);
    put(&w, e->xattrs, h.xattrs_len);
    put(&w, e->caps_hex, caps_len);
    if (e->has_hash)   put(&w, e->sha256_hex, 64);
    if (e->has_stored) put(&w, e->stored_hex, 64);
    if (e->has_xattrs) put(&w, e->xattrs_sha256_hex, 64);
    return w.ok ? w.n : 0;
}

struct r { const unsigned char *p; size_t n, len; int ok; };
static void get(struct r *r, void *dst, size_t len) {
    if (!r->ok || r->n + len > r->len) { r->ok = 0; return; }
    memcpy(dst, r->p + r->n, len);
    r->n += len;
}

static void get_hex64(struct r *r, char out[65], int present) {
    out[0] = '\0';
    if (!present) return;
    get(r, out, 64);
    out[64] = '\0';
}

int entry_unpack(const unsigned char *buf, size_t len, const unsigned char *path,
                 size_t path_len, struct belay_entry *e) {
    struct r r = { buf, 0, len, 1 };
    struct head h;
    get(&r, &h, sizeof h);
    if (!r.ok || path_len > ENTRY_PATH_MAX || h.link_len >= sizeof e->link_target ||
        h.xattrs_len >= sizeof e->xattrs || h.caps_len >= sizeof e->caps_hex) goto bad;
    memcpy(e->path, path, path_len);
    e->path[path_len] = '\0';
    e->path_len = path_len;
    e->size = h.size; e->ino = h.ino; e->dev = h.dev; e->nlink = h.nlink;
    e->iflags = h.iflags; e->rdev = h.rdev; e->mtime_ns = h.mtime_ns; e->ctime_ns = h.ctime_ns;
    e->mode = h.mode; e->uid = h.uid; e->gid = h.gid; e->type = (enum belay_entry_type)h.type;
    e->has_iflags = h.bits & B_IFLAGS;   e->has_caps = h.bits & B_CAPS;
    e->has_xattrs = h.bits & B_XATTRS;   e->xattrs_inline = h.bits & B_XINLINE;
    e->xattrs_unknown = h.bits & B_XUNKNOWN; e->has_hash = h.bits & B_HASH;
    e->unverified = h.bits & B_UNVERIFIED; e->has_link_target = h.bits & B_LINK;
    e->target_outside_scope = h.bits & B_OUTSIDE; e->has_stored = h.bits & B_STORED;
    e->is_mount = h.bits & B_MOUNT;      e->has_rdev = h.bits & B_RDEV;
    e->unstable = h.bits & B_UNSTABLE;   e->unreadable = h.bits & B_UNREADABLE;
    e->raced = h.bits & B_RACED;
    e->writer_open = h.bits & B_WRITER_OPEN;
    e->not_read = h.bits & B_NOT_READ;   e->partial = h.bits & B_PARTIAL;
    e->meta = h.bits & B_META;           e->sealed = h.bits & B_SEALED;
    get(&r, e->link_target, h.link_len);
    e->link_target[h.link_len] = '\0';
    e->link_target_len = h.link_len;
    get(&r, e->xattrs, h.xattrs_len);
    e->xattrs[h.xattrs_len] = '\0';
    e->xattrs_len = h.xattrs_len;
    get(&r, e->caps_hex, h.caps_len);
    e->caps_hex[h.caps_len] = '\0';
    get_hex64(&r, e->sha256_hex, e->has_hash);
    get_hex64(&r, e->stored_hex, e->has_stored);
    get_hex64(&r, e->xattrs_sha256_hex, e->has_xattrs);
    if (r.ok && r.n == len) return 0;
bad:
    belay_err_set(BELAY_ERR_IO, 0, "manifest: temporary record is malformed");
    return -1;
}
