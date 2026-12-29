/*
 *  Capturing one entry: its stat and mount boundary, a regular file's content
 *  (hashed, and stored when kept), a symlink's target, a directory's open
 *  handle, and extended metadata. Every finding goes through outcome_apply.
 */
#define _GNU_SOURCE
#include "capture_internal.h"
#include "store_internal.h"

#include "belay/error.h"
#include "belay/hash.h"
#include "belay/interp.h"
#include "belay/path.h"
#include "capture/capture.h"
#include "util/derived.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* The schema's type for these mode bits. A type the format does not know
 * (none on Linux; a whiteout on macOS) falls through to chr, as before;
 * its mode bits then disagree with chr, so the writer's check of the entry
 * fails the capture. */
static enum belay_entry_type type_of(mode_t m) {
    for (int t = 0; t < ENTRY_TYPE_COUNT; t++)
        if (((uint32_t)m & ENTRY_IFMT) == ENTRY_TYPES[t].ifmt) return (enum belay_entry_type)t;
    return BELAY_T_CHR;
}

/* Whether the first SNIFF_BYTES of `fd` hold a NUL (hash_fd's rule); false
 * when they cannot be read. Leaves the offset past what it read. */
static bool sniff_binary(const struct fsops *ops, int fd, unsigned char *buf) {
    uint64_t got = 0;
    while (got < SNIFF_BYTES) {
        const ssize_t n = ops->read(ops->ctx, fd, buf, (size_t)(SNIFF_BYTES - got));
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        if (memchr(buf, '\0', (size_t)n) != NULL) return true;
        got += (uint64_t)n;
    }
    return false;
}

/* Hashes by fd: no path is re-resolved, so there is no window between the
 * open and the read. When `tx` is non-NULL, stages the same bytes into the
 * store in the same pass: what is stored is exactly what was hashed. A store
 * write that fails -- an error write(2) returns: ENOSPC, EDQUOT, EIO, EFBIG --
 * drops the copy (*store_failed) and the hash goes on: the store degrades, it
 * never costs the entry (R11). (A file-size limit whose SIGXFSZ the host left
 * at its default kills the process first, as it would any writer; belay does
 * not change that disposition.) `*binary` reports a NUL within the first
 * SNIFF_BYTES. 0, or -1 when the file could not be read. */
/* UN-K6a: git's name for a content, when one was worked out before. */
static struct gitrec *known_to_git(const struct walk_ctx *wc, const char *hex) {
    uint8_t sha[32];
    return git_unhex(hex, 64, sha) == 0 ? gitmap_find(&wc->gitmap, sha) : NULL;
}

/* UN-K6: whether the repository the entry lies in has it now; what keep/git
 * says of that follows. A content that has no other copy is counted once. */
static bool in_git(struct walk_ctx *wc, struct gitrec *r, uint64_t size) {
    if (r == NULL) return false;
    const bool has = gitobj_has(wc->repo, r->oid);
    if (has != r->had) { r->had = has; wc->gitmap.dirty = true; }
    if (has && !r->counted) { r->counted = true; wc->git_bytes += size; }
    return has;
}

/* The name git would have for the bytes read (UN-K6): sha1 of "blob SIZE", a
 * NUL and them. `on`: worked out. */
struct git_name { struct belay_sha1 c; uint64_t size; bool if_binary, on; uint8_t oid[GIT_OID_LEN]; };

/* What a file's bytes are wanted for, besides their sha256: a copy in the store or in undo's, and git's name for them. */
struct wanted { bool store, by_default, keep, git; };

/* Whether all of it is there for the content `hex`: its copy, where it goes (`binary`: undo's alone, unless an
 * interpreter claims the file), or git's object in place of one, and git's name in keep/git. */
static bool all_held(struct walk_ctx *wc, const char *hex, uint64_t size, bool binary, const struct wanted *w) {
    if (w->store && !(w->by_default && binary)) return store_keeps(wc->store, hex, size);
    const struct gitrec *g = w->git ? known_to_git(wc, hex) : NULL;
    if (w->git && g == NULL) return false;
    return !w->keep || store_keeps(wc->keep, hex, size) || (g != NULL && !wc->opts->keep_gits && gitobj_has(wc->repo, g->oid));
}

/* The same as far as the checkpoint before can say: the file looks as it did there. A guess: the bytes decide. */
static bool likely_held(struct walk_ctx *wc, const struct stat *st, uint64_t size, const struct wanted *w) {
    const struct prev_index *p = wc->prev != NULL ? wc->prev : wc->last;
    const struct prev_rec *r = p != NULL ? prev_find(p, (uint64_t)st->st_dev, (uint64_t)st->st_ino) : NULL;
    if (r == NULL || !prev_trusted(r, st, INT64_MAX) || (r->flags & PF_SEALED)) return false;
    char hex[65];
    prev_hex(r, hex);
    return all_held(wc, hex, size, !(r->flags & PF_HAS_STORED), w);
}

static int hash_fd(const struct fsops *ops, int fd, unsigned char *buf, char hex_out[65],
                   uint64_t *nread, struct belay_store_tx *tx, bool *store_failed,
                   bool *binary, const uint8_t *key, struct cap_lines *lines, struct git_name *git) {
    struct belay_sha256 c;
    belay_sha256_init(&c);
    /* `key` (BELAY_SEALING_KEY_BYTES): HMAC-SHA256 under it instead of the
     * plain hash (RFC 2104; the key is shorter than the 64-byte block). */
    uint8_t pad[64];
    if (key != NULL) {
        memset(pad, 0x36, sizeof pad);
        for (size_t i = 0; i < BELAY_SEALING_KEY_BYTES; i++) pad[i] ^= key[i];
        belay_sha256_update(&c, pad, sizeof pad);
    }
    *nread = 0;
    *binary = false;
    for (;;) {
        const ssize_t n = ops->read(ops->ctx, fd, buf, READ_CHUNK);
        if (n == 0) break;
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;                      /* the file's problem, not belay's */
        }
        if (*nread < SNIFF_BYTES) {
            const size_t span = (size_t)n < SNIFF_BYTES - *nread ? (size_t)n
                                                                 : (size_t)(SNIFF_BYTES - *nread);
            if (memchr(buf, '\0', span) != NULL) *binary = true;
        }
        belay_sha256_update(&c, buf, (size_t)n);
        if (git != NULL && *nread == 0 && (!git->if_binary || *binary)) {
            char head[32];
            belay_sha1_init(&git->c);
            belay_sha1_update(&git->c, head, (size_t)snprintf(head, sizeof head, "blob %llu", (unsigned long long)git->size) + 1);
            git->on = true;
        }
        if (git != NULL && git->on) belay_sha1_update(&git->c, buf, (size_t)n);
        if (lines != NULL) cap_lines_feed(lines, buf, (size_t)n);     /* SA-6: the same bytes, the same read */
        if (tx != NULL && belay_store_write(tx, buf, (size_t)n) == -1) {
            belay_err_clear();
            *store_failed = true;
            tx = NULL;
        }
        *nread += (uint64_t)n;
    }
    uint8_t d[BELAY_SHA256_DIGEST_LEN];
    belay_sha256_final(&c, d);
    if (key != NULL) {
        memset(pad, 0x5c, sizeof pad);
        for (size_t i = 0; i < BELAY_SEALING_KEY_BYTES; i++) pad[i] ^= key[i];
        belay_sha256_init(&c);
        belay_sha256_update(&c, pad, sizeof pad);
        belay_sha256_update(&c, d, sizeof d);
        belay_sha256_final(&c, d);
        cap_wipe(pad, sizeof pad);
    }
    belay_hex_encode(hex_out, d, sizeof d);
    if (git != NULL && git->on) belay_sha1_final(&git->c, git->oid);
    return 0;
}

/*
 *  The state's sealing key (manifest-v5 V5-R3): 32 random bytes in the file
 *  opts->sealing_key_path, mode 600, made by the first capture that needs it
 *  and never rewritten -- it is written under another name and linked into
 *  place, which fails when a key is already there, so a crash leaves a whole
 *  key or none. Loads it into wc with its id (the header's `sealed_key`).
 *  0; 1 when there is none and `create` is false; -1 with belay_err.
 */
int cap_seal_key(struct walk_ctx *wc, bool create) {
    if (wc->have_key) return 0;
    const char *path = wc->opts->sealing_key_path;
    if (path == NULL) {
        belay_err_set(BELAY_ERR_INVALID, 0, "manifest: a file must be sealed and the capture was given no sealing key");
        return -1;
    }
    for (int attempt = 0; attempt < 2; attempt++) {
        const int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
        if (fd != -1) {
            struct stat st;
            uint8_t k[BELAY_SEALING_KEY_BYTES + 1];
            ssize_t n = -1;
            const bool ok = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & 077) == 0 &&
                            st.st_size == BELAY_SEALING_KEY_BYTES && (n = read(fd, k, sizeof k)) == BELAY_SEALING_KEY_BYTES;
            close(fd);
            if (!ok) {
                cap_wipe(k, sizeof k);
                belay_err_set(BELAY_ERR_CORRUPT, 0, "%s is not a sealing key: %d bytes in a regular file of mode 600. "
                              "belay does not replace it: delete it and the next capture makes a new key, under "
                              "which every sealed entry reads unknown once against the checkpoints before it",
                              path, BELAY_SEALING_KEY_BYTES);
                return -1;
            }
            memcpy(wc->key, k, BELAY_SEALING_KEY_BYTES);
            cap_wipe(k, sizeof k);
            struct belay_sha256 h;
            uint8_t d[BELAY_SHA256_DIGEST_LEN];
            char hex[2 * BELAY_SHA256_DIGEST_LEN + 1];
            belay_sha256_init(&h);
            belay_sha256_update(&h, wc->key, BELAY_SEALING_KEY_BYTES);
            belay_sha256_final(&h, d);
            belay_hex_encode(hex, d, sizeof d);
            memcpy(wc->sealed_key_id, hex, BELAY_SEALED_KEY_HEX);
            wc->sealed_key_id[BELAY_SEALED_KEY_HEX] = '\0';
            wc->have_key = true;
            return 0;
        }
        if (errno != ENOENT) {
            belay_err_set(BELAY_ERR_IO, errno, "cannot open %s", path);
            return -1;
        }
        if (!create) return 1;
        /* None yet: make one. */
        uint8_t k[BELAY_SEALING_KEY_BYTES];
        const int rfd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
        size_t got = 0;
        while (rfd != -1 && got < sizeof k) {
            const ssize_t n = read(rfd, k + got, sizeof k - got);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) break;
            got += (size_t)n;
        }
        if (rfd != -1) close(rfd);
        if (got != sizeof k) {
            belay_err_set(BELAY_ERR_IO, errno, "cannot read /dev/urandom for the sealing key");
            return -1;
        }
        char tmp[PATH_MAX + 32];
        if ((size_t)snprintf(tmp, sizeof tmp, "%s.tmp.XXXXXX", path) >= sizeof tmp) {
            belay_err_set(BELAY_ERR_RANGE, 0, "the sealing key's path is too long");
            return -1;
        }
        const int tfd = mkstemp(tmp);                   /* mode 600 */
        const bool wrote = tfd != -1 && fchmod(tfd, 0600) == 0 && write(tfd, k, sizeof k) == (ssize_t)sizeof k &&
                           wc->ops->fsync(wc->ops->ctx, tfd) == 0;
        const int werr = errno;
        if (tfd != -1) close(tfd);
        const bool linked = wrote && link(tmp, path) == 0;
        const int lerr = errno;
        if (tfd != -1) unlink(tmp);
        cap_wipe(k, sizeof k);
        /* The name survives a crash only once its directory is synced: a
         * manifest kept and its key lost would read unknown throughout. */
        if (linked) {
            char dir[PATH_MAX + 32];
            const char *slash = strrchr(path, '/');
            snprintf(dir, sizeof dir, "%.*s", slash != NULL ? (int)(slash - path ? slash - path : 1) : 1, slash != NULL ? path : ".");
            const int dfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
            if (dfd != -1) {
                if (wc->ops->fsync(wc->ops->ctx, dfd) != 0) { /* the key is in place; the next sync carries it */ }
                close(dfd);
            }
        }
        if (!wrote || (!linked && lerr != EEXIST)) {
            belay_err_set(BELAY_ERR_IO, wrote ? lerr : werr, "cannot create %s", path);
            return -1;
        }
        /* Linked, or another capture's key got there first: read what is there. */
    }
    belay_err_set(BELAY_ERR_IO, 0, "cannot create %s", path);
    return -1;
}

/* Zeroes what held key material, in a way the compiler may not drop. */
void cap_wipe(void *p, size_t n) {
    volatile unsigned char *v = p;
    while (n--) *v++ = 0;
}

/* V5-E4: under a metadata root, a file that grants privilege is read. */
static bool must_read(const struct belay_entry *e) {
    return (e->mode & (S_ISUID | S_ISGID)) != 0 || e->has_caps;
}

void cap_fill_from_stat(struct belay_entry *e, const struct stat *st) {
    e->type     = type_of(st->st_mode);
    e->mode     = (uint32_t)st->st_mode;
    e->uid      = (uint32_t)st->st_uid;
    e->gid      = (uint32_t)st->st_gid;
    e->size     = (uint64_t)st->st_size;
    e->ino      = (uint64_t)st->st_ino;
    e->dev      = (uint64_t)st->st_dev;
    e->nlink    = (uint64_t)st->st_nlink;
    const struct ident id = ident_of_stat(st);
    e->mtime_ns = id.mtime_ns;
    e->ctime_ns = id.ctime_ns;
    if (e->type == BELAY_T_BLK || e->type == BELAY_T_CHR) {
        e->has_rdev = true;
        e->rdev = (uint64_t)st->st_rdev;
    }
}

/* ------------------------------------------------------------------------ */
/* Extended metadata: xattrs, ACLs, file capabilities, inode flags          */
/* ------------------------------------------------------------------------ */

/*
 *  `setcap` on a binary and `chattr +i` on a grader file used to change
 *  nothing recorded but ctime (decided 2026-10-26, W6). The entry's
 *  attributes are reached through its open fd (regular files, directories),
 *  or on Linux through the /proc/self/fd path of an O_PATH|O_NOFOLLOW fd,
 *  which acts on the entry itself -- a symlink, never its target (verified:
 *  the target's user.* attribute is not seen through the link). Nothing is
 *  resolved from a path string, so containment holds as for the walk.
 */

/* Names written as themselves: printable ASCII without '"', '\\' or '=',
 * not starting "x:". Anything else is written "x:" + hex, so every name has
 * exactly one spelling and none needs JSON escaping. */
static bool plain_xattr_name(const char *n, size_t l) {
    if (l == 0 || (l >= 2 && n[0] == 'x' && n[1] == ':')) return false;
    for (size_t i = 0; i < l; i++) {
        const unsigned char c = (unsigned char)n[i];
        if (c < 0x21 || c > 0x7e || c == '"' || c == '\\' || c == '=') return false;
    }
    return true;
}

static int name_cmp(const void *a, const void *b) {
    return strcmp(*(const char *const *)a, *(const char *const *)b);   /* bytewise */
}

/* The canonical "xattrs" array body goes to the digest always, and to the
 * entry while it fits; larger sets are recorded by digest alone. */
struct xout { struct belay_sha256 h; char *buf; size_t len, cap; bool fits; size_t n; };
static void xo_put(struct xout *o, const char *s, size_t l) {
    belay_sha256_update(&o->h, s, l);
    if (o->fits && o->len + l < o->cap) {
        memcpy(o->buf + o->len, s, l);
        o->len += l;
    } else {
        o->fits = false;
    }
}

/* Reads the extras of wc->e. `fd` is the entry's open fd, or -1 to reach it
 * from parent `pfd` + `name` (checked against `st`, the recorded stat). Any
 * failure other than "no xattrs on this filesystem" records xattrs_unknown:
 * an absent field must never stand for "could not read". 0, or -1 if fatal. */
int cap_read_extras(struct walk_ctx *wc, int fd, int pfd, const char *name,
                       const struct stat *st) {
    struct belay_entry *e = &wc->e;
    const struct fsops *ops = wc->ops;
    wc->extras_done = true;
    uint64_t flags;
    if (ops->inode_flags(ops->ctx, fd, st, &flags) == 0) {
        e->has_iflags = true;
        e->iflags = flags;
    }
    struct xsrc x = { .fd = fd, .path = NULL, .own = -1 };
    if (fd == -1 && ops->xattr_source_open(ops->ctx, pfd, name, st, &x) == -1) {
        if (cap_fatal_errno(errno)) {
            belay_err_set(BELAY_ERR_IO, errno, "manifest: cannot reach %s for its attributes", name);
            ops->xattr_source_close(ops->ctx, &x);
            return -1;
        }
        goto unknown;
    }
    {
        const ssize_t ln = ops->xattr_list(ops->ctx, &x, wc->xlist, XLIST_CAP);
        if (ln < 0) {
            if (errno == ENOTSUP || errno == EOPNOTSUPP) goto done;   /* none here */
            goto unknown;
        }
        size_t n = 0;
        for (ssize_t i = 0; i < ln; ) {
            const char *nm = wc->xlist + i;
            const size_t l = strnlen(nm, (size_t)(ln - i));
            if (l > 0) wc->xnames[n++] = nm;
            i += (ssize_t)l + 1;
        }
        qsort(wc->xnames, n, sizeof *wc->xnames, name_cmp);

        struct xout o = { .buf = e->xattrs, .cap = sizeof e->xattrs, .fits = true };
        belay_sha256_init(&o.h);
        for (size_t i = 0; i < n; i++) {
            const char *nm = wc->xnames[i];
            const ssize_t vl = ops->xattr_get(ops->ctx, &x, nm, wc->readbuf, READ_CHUNK);
            if (vl < 0) goto unknown;                /* removed meanwhile, or denied */
            if (strcmp(nm, "security.capability") == 0) {
                /* `caps` holds a regular file's capability, 1 to 64 bytes of
                 * it (manifest-v1 rule 4, addendum A5), and `xattrs` never
                 * lists this name. The kernel puts one on a directory, a
                 * link or a FIFO for a user namespace's root, and takes an
                 * empty one; macOS takes any value from any owner. One the
                 * format has no place for is recorded as unknown: never as a
                 * field the reader refuses (one such entry stopped every
                 * capture of the tree), and never left out. */
                if (e->type != BELAY_T_REG || vl == 0 ||
                    (size_t)vl * 2 >= sizeof e->caps_hex) goto unknown;
                belay_hex_encode(e->caps_hex, wc->readbuf, (size_t)vl);
                e->has_caps = true;
                continue;
            }
            struct belay_sha256 vh;
            uint8_t d[BELAY_SHA256_DIGEST_LEN];
            belay_sha256_init(&vh);
            belay_sha256_update(&vh, wc->readbuf, (size_t)vl);
            belay_sha256_final(&vh, d);
            char el[2 * NAME_BYTES + 3 * BELAY_SHA256_DIGEST_LEN + 16];
            size_t w = 0;
            if (o.n > 0) el[w++] = ',';
            el[w++] = '"';
            const size_t nl = strlen(nm);
            if (nl > NAME_BYTES) goto unknown;
            if (plain_xattr_name(nm, nl)) {
                memcpy(el + w, nm, nl);
                w += nl;
            } else {
                el[w++] = 'x';
                el[w++] = ':';
                belay_hex_encode(el + w, (const uint8_t *)nm, nl);
                w += 2 * nl;
            }
            el[w++] = '=';
            belay_hex_encode(el + w, d, sizeof d);
            w += 2 * sizeof d;
            el[w++] = '"';
            xo_put(&o, el, w);
            o.n++;
        }
        if (o.n > 0) {
            uint8_t d[BELAY_SHA256_DIGEST_LEN];
            belay_sha256_final(&o.h, d);
            belay_hex_encode(e->xattrs_sha256_hex, d, sizeof d);
            e->has_xattrs = true;
            e->xattrs_inline = o.fits && o.len <= BELAY_XATTRS_INLINE_MAX;
            e->xattrs_len = e->xattrs_inline ? o.len : 0;
            e->xattrs[e->xattrs_len] = '\0';
        }
    }
    goto done;
unknown:
    outcome_apply(e, FACET_EXTRAS, OUT_DENIED, &wc->tally);
done:
    ops->xattr_source_close(ops->ctx, &x);
    return 0;
}

/*
 *  lstat, plus whether the entry is a mount root. On Linux, statx's
 *  STATX_ATTR_MOUNT_ROOT reports every mount root, bind mounts from the same
 *  filesystem included (st_dev alone missed those -- verified). *mount_known
 *  says whether it could answer; when not, the caller falls back to st_dev.
 *  AT_NO_AUTOMOUNT: walking a scope must not trigger autofs mounts (fstatat
 *  implies it since Linux 4.14; statx does not).
 *
 *  An error here is one entry's property (EIO, or EACCES/EPERM from an LSM or
 *  a FUSE server) and is handled by the caller like any other. Whether statx
 *  is usable at all was settled once, on the scope root.
 */
int cap_stat_entry(const struct walk_ctx *wc, int dfd, const char *name, struct stat *st,
                      bool *mount_root, bool *mount_known) {
    *mount_root = *mount_known = false;
    if (wc->statx_ok)
        return wc->ops->stat_mount(wc->ops->ctx, dfd, name, st, mount_root, mount_known);
    return wc->ops->fstatat(wc->ops->ctx, dfd, name, st, AT_SYMLINK_NOFOLLOW);
}

/*
 *  Whether an entry stat'ed by cap_stat_entry is a capture boundary: the
 *  root of another mount, of ANY type -- recorded, never read or descended.
 *  Where statx can say whether this is a mount root, its answer is used
 *  alone: st_dev is only a proxy, and a wrong one both ways -- a btrfs
 *  subvolume is a directory with its own st_dev but no mount, and on
 *  overlayfs (xino off) every non-directory carries its layer's device.
 *  Without statx (kernels before 5.8, or statx blocked), st_dev decides for
 *  every type, except non-directories of an overlayfs scope.
 *  (Directories-only everywhere hashed a file bind-mounted from another
 *  filesystem as a local file -- verified.) The walk and the end-of-walk
 *  validator both decide by this, so the validator never enters a mount the
 *  walk would not have.
 */
bool cap_crossed(const struct walk_ctx *wc, const struct stat *st, bool mount_root,
                 bool mount_known) {
    if (mount_known) return mount_root;
    return (uint64_t)st->st_dev != wc->root_dev && (S_ISDIR(st->st_mode) || !wc->scope_overlay);
}

/* Errors that are belay's own resource exhaustion rather than a property of
 * one entry: these stay fatal, loudly. Everything else about one entry is
 * recorded on that entry and the walk goes on. */
/* cap_crossed, for a capture with roots (manifest-v5 V5-E6): a mount point
 * whose filesystem is a local disk's, whole, is entered, its root an ordinary
 * directory whose dev differs from its parent's. The walk and the
 * end-of-walk re-check both decide by this. */
bool cap_boundary(const struct walk_ctx *wc, int dfd, const char *name, const struct stat *st,
                  bool mount_root, bool mount_known) {
    if (!cap_crossed(wc, st, mount_root, mount_known)) return false;
    if (wc->opts->n_roots == 0) return true;
    /* Addendum V5-A5: a whole filesystem of a listed type (or a whole btrfs
     * subvolume, which has a device of its own), on a device the
     * capture neither walks already nor has entered -- unless this is the
     * very mount it entered, met again (by the re-check). The mount table is
     * read once, at the first mount point met. */
    struct entered *en = wc->entered;
    const uint64_t dev = (uint64_t)st->st_dev, ino = (uint64_t)st->st_ino;
    uint64_t id;
    if (dev == wc->root_dev || wc->ops->mount_id(wc->ops->ctx, dfd, name, &id) != 0) return true;
    for (size_t i = 0; i < en->n; i++)
        if (en->dev[i] == dev) return en->mnt[i] != id;
    if (en->n == ENTERED_MAX) return true;
    if (!en->asked) {
        en->asked = true;
        en->table = wc->ops->mountinfo(wc->ops->ctx);
    }
    if (!fsops_mount_whole_listed(en->table, id, ino)) return true;
    en->dev[en->n] = dev;
    en->mnt[en->n++] = id;
    return false;
}

bool cap_fatal_errno(int err) {
    return err == EMFILE || err == ENFILE || err == ENOMEM;
}

/*
 *  Symlink. readlinkat reads the link itself, never its target. The link is
 *  re-stat'ed afterwards: the target read must belong to the link whose
 *  metadata was recorded (same inode, unchanged ctime, size equal to the
 *  target's length), or a swapped link would record one link's target with
 *  another's metadata.
 */
int cap_read_link(int pfd, const char *name, const struct stat *st, const char *rel,
                     struct walk_ctx *wc) {
    struct belay_entry *e = &wc->e;
    /* Buffer of PATH_CAP: a target of exactly PATH_CAP-1 (4095, the most
     * Linux allows) fits with its NUL. A full buffer means truncation. */
    const ssize_t n = wc->ops->readlinkat(wc->ops->ctx, pfd, name, e->link_target,
                                          sizeof e->link_target);
    if (n < 0) {
        if (errno == ENOENT) return V_VANISHED;
        if (errno == EINVAL) return V_RACED;           /* no longer a symlink */
        if (cap_fatal_errno(errno)) {
            belay_err_set(BELAY_ERR_IO, errno, "manifest: readlinkat %s", rel);
            return -1;
        }
        return V_UNREADABLE;                           /* EIO and friends */
    }
    if ((size_t)n >= sizeof e->link_target) return V_UNREADABLE;
    /* No real symlink has an empty target (symlink(2) refuses one), but a
     * FUSE or network filesystem can present it. Recorded as such it would be
     * read back as "unknown" without the unreadable flag that says so. */
    if (n == 0) return V_UNREADABLE;
    e->link_target[n] = '\0';
    e->link_target_len = (size_t)n;
    e->has_link_target = true;

    struct stat again;
    bool mr, mk;
    if (cap_stat_entry(wc, pfd, name, &again, &mr, &mk) == -1) {
        if (errno == ENOENT) return V_VANISHED;
        if (cap_fatal_errno(errno)) {
            belay_err_set(BELAY_ERR_IO, errno, "manifest: stat %s", rel);
            return -1;
        }
        return V_RACED;
    }
    if (!cons_link_read(st, &again, (size_t)n)) return V_RACED;

    /* Advisory only (§5.1.1): computed lexically, never used to decide. */
    e->target_outside_scope = belay_link_target_outside(wc->scope, e->path, e->path_len,
                                                        e->link_target, e->link_target_len);
    return V_OK;
}

/*
 *  Regular file. Hashes by fd and, when content is kept, stages the copy in
 *  the same read. The (size, sha256) pair must describe one real state of the
 *  file, so the fd is checked against the fstatat (inode, size, mtime, ctime)
 *  before reading and against itself after; any mismatch records no hash.
 */
int cap_read_file(int pfd, const char *name, const struct stat *st, const char *rel,
                     size_t rel_len, struct walk_ctx *wc) {
    struct belay_entry *e = &wc->e;

    /* O_NOFOLLOW closes the swap window; O_NONBLOCK stops a FIFO swapped in
     * from blocking the open forever. */
    const int fd = wc->ops->openat(wc->ops->ctx, pfd, name,
                                   O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd == -1) {
        if (errno == ENOENT) return V_VANISHED;
        if (cap_fatal_errno(errno)) {
            belay_err_set(BELAY_ERR_IO, errno, "manifest: openat %s", rel);
            return -1;
        }
        /* V5-E7: a file under a metadata root that cannot be opened is
         * still `meta`, without what only an open reaches (its inode flags
         * on Linux); `unreadable` would make it a record in every diff. Its
         * attributes are reached without an open, for the capability. */
        if (wc->cls == CLS_METADATA) {
            if (cap_read_extras(wc, -1, pfd, name, st) == -1) return -1;
            if (!must_read(e)) {
                e->meta = true;
                return V_OK;
            }
        }
        /* EACCES, EPERM, ELOOP (swapped for a link), EAGAIN (a lease),
         * ETXTBSY, EIO...: one entry's property, recorded on it. */
        outcome_apply(e, FACET_CONTENT, OUT_DENIED, &wc->tally);
        return V_OK;
    }

    struct stat before, after;
    if (wc->ops->fstat(wc->ops->ctx, fd, &before) == -1) {
        close(fd);
        outcome_apply(e, FACET_CONTENT, OUT_DENIED, &wc->tally);
        return V_OK;
    }
    const bool same = cons_file_opened(st, &before);
    if (!same) {
        outcome_apply(e, FACET_CONTENT, OUT_CHANGED, &wc->tally);
        close(fd);
        return V_OK;
    }
    if (cap_read_extras(wc, fd, pfd, name, st) == -1) {
        close(fd);
        return -1;
    }
    /* V5-E4, V5-5: under a metadata root the file is opened, for its
     * attributes and inode flags, and never read -- unless it is setuid,
     * setgid or carries a capability: then it is read and hashed plainly,
     * like a file under a content root, whatever its mode (V5-E5). */
    if (wc->cls == CLS_METADATA && !must_read(e)) {
        e->meta = true;
        close(fd);
        return V_OK;
    }
    if (e->size > wc->opts->hash_max_bytes) {
        outcome_apply(e, FACET_CONTENT, OUT_TOO_LARGE, &wc->tally);
        close(fd);
        return V_OK;
    }

    /* What must be kept: an interpreter's claim overrides the size threshold
     * (stored whatever its size) or forbids storing (hash only); unclaimed
     * files are kept if small and text. */
    struct belay_claim claim = { BELAY_INTERP_BINARY, BELAY_KEEP_DEFAULT };
    /* V5-E5: under a content root, a file others cannot read -- by its own
     * mode, or by a directory above it they cannot search -- is sealed: a
     * keyed hash, no copy, its bytes given to no interpreter. Not a file an
     * interpreter claims to keep, nor a shell startup file (`plain`). */
    const bool sealable = wc->cls == CLS_CONTENT && !wc->plain && (wc->closed || !(st->st_mode & S_IROTH));
    if (wc->store != NULL || sealable) {
        const size_t sep = wc->scope_len > 1 ? 1 : 0;
        if (wc->scope_len + sep + rel_len < PATH_MAX * 2) {
            if (sep) wc->abs[wc->scope_len] = '/';
            memcpy(wc->abs + wc->scope_len + sep, rel, rel_len);
            belay_interp_classify(wc->abs, wc->scope_len + sep + rel_len, &claim);
        }
    }
    /* V5-A7, V5-A8: what a credentials row matches is hashed, never kept --
     * unless it is a test file, or an interpreter claims to keep it (V5-E5). */
    const bool secret = !capture_keeps_credentials && belay_hash_only(&claim, rel, rel_len);
    if (secret) claim.keep = BELAY_KEEP_HASH;
    const bool seal = sealable && claim.keep != BELAY_KEEP_STORE;
    /* SA-6: shadow and gshadow, read sealed, give their per-line digests,
     * at every capture: they are never taken from a previous manifest. */
    const int shadow = seal && wc->lines != NULL ? cap_lines_which(rel, rel_len) : -1;
    bool want = !seal && wc->store != NULL && claim.keep != BELAY_KEEP_HASH &&
                (claim.keep == BELAY_KEEP_STORE ||
                 e->size <= (claim.keep == BELAY_KEEP_STORE_BOUNDED ? (uint64_t)BELAY_KEEP_BOUNDED_MAX
                             : claim.keep == BELAY_KEEP_STORE_KEYED && wc->opts->store_max_bytes < BELAY_KEEP_KEYED_MAX
                                 ? (uint64_t)BELAY_KEEP_KEYED_MAX
                                 : wc->opts->store_max_bytes));

    /* UN-K1: a copy for undo, of what the store does not take: a file past its
     * limit, binary, which only reading tells (`want` and `binary` below), or
     * claimed hash only (git's index). */
    const bool keepable = wc->keep != NULL && !seal && !wc->nokeep && !secret && e->size <= wc->opts->keep_max_bytes;
    const bool room = keepable && wc->keep_total + e->size <= wc->opts->keep_total_max;

    /* mark's prefilter: unchanged since the previous manifest, by the rule
     * (previous.h), so not read -- its hash is the previous entry's. It is
     * still opened, checked against its stat and its extras read (inode
     * flags need an fd): only the hashing is skipped. Whether a copy is kept
     * is decided now, as for any file (review 2026-10-31, Phase 5, 6): a
     * copy wanted and already in the store is recorded; one wanted and not
     * there -- a claim that changed, a store object gone, a writer that had
     * kept it out last time -- means the file is read after all. The
     * end-of-walk re-check applies to it as to any other. */
    if (wc->prev != NULL) {
        const struct prev_rec *p = prev_find(wc->prev, (uint64_t)st->st_dev, (uint64_t)st->st_ino);
        /* V5-E9, V5-E7: trusted only in the class it has now, and a sealed
         * hash only under the key that made it. */
        const bool p_sealed = p != NULL && (p->flags & PF_SEALED), p_stored = p != NULL && (p->flags & PF_HAS_STORED);
        if (shadow < 0 && prev_trusted(p, st, wc->reference_ns) && p_sealed == seal && (!seal || wc->prev_key_same)) {
            char hex[65];
            prev_hex(p, hex);
            /* A copy is recorded only as a full capture would record it: in
             * the store at its size, and no writer holding the file open
             * (second review 2026-10-31, D4). */
            const bool copy = want && p_stored && store_has(wc->store, hex, e->size) &&
                              wc->ops->writer_present(wc->ops->ctx, fd) != 1;
            /* An unclaimed file without a copy may be binary, which a full
             * capture would not keep either: that is decided by its first
             * SNIFF_BYTES, unchanged with the rest, so only they are read. */
            /* UN-K1: what the store does not take is read again for undo's copy
             * only when there is none, and one could be made now. */
            struct gitrec *known = keepable && !copy && wc->repo != NULL ? known_to_git(wc, hex) : NULL;
            const bool own = wc->keep != NULL && !copy && store_has(wc->keep, hex, e->size);
            const bool gits = !own && in_git(wc, known, e->size), kept = own || (gits && !wc->opts->keep_gits);
            const bool make = !copy && !kept && (room || (keepable && wc->repo != NULL && known == NULL)) &&
                              wc->ops->writer_present(wc->ops->ctx, fd) != 1;
            bool skip = want ? copy : !make;
            if (!skip && want && !p_stored && claim.keep == BELAY_KEEP_DEFAULT) {
                skip = kept || (sniff_binary(wc->ops, fd, wc->readbuf) && !make);
                if (!skip && lseek(fd, 0, SEEK_SET) == -1) {      /* read whole below, from 0 */
                    close(fd);
                    outcome_apply(e, FACET_CONTENT, OUT_DENIED, &wc->tally);
                    return V_OK;
                }
            }
            if (skip) {
                if (keepable && !copy && !kept) {       /* undo's copy is still to be made (QS-9) */
                    if (room) wc->settled.failed |= make || wc->ops->writer_present(wc->ops->ctx, fd) == 1;
                    else settled_left_out(&wc->settled, e->size);
                }
                e->has_hash = true;
                e->sealed = seal;
                memcpy(e->sha256_hex, hex, sizeof e->sha256_hex);
                if (copy) {
                    e->has_stored = true;
                    memcpy(e->stored_hex, hex, sizeof e->stored_hex);
                }
                wc->trusted++;
                close(fd);
                return V_OK;
            }
        } else if (p != NULL && prev_trusted(p, st, INT64_MAX)) {
            wc->racy++;                                         /* unchanged, but racy */
        }
    }

    /*
     *  Every file hashed is probed for a writer when the read begins and when
     *  it ends (fsops writer_present). The stability check cannot see a
     *  write(2) already in flight -- it stamps the file before copying data
     *  -- nor stores through a mapping already dirty, so the bytes read may
     *  be a mix no state of the file ever held. A writer seen at either
     *  point marks the entry `writer_open`: the hash is kept, a diff never
     *  compares it, and no copy is kept, as a restore from one would write a
     *  file that never existed. Where the probe has no answer (-1: macOS, a
     *  filesystem without leases, a file not ours; on overlayfs a mapping
     *  whose descriptor was closed is not seen) the entry is not marked and
     *  the file is counted `unguarded`, and its copy is kept, as the spec
     *  says (test/expect/manifest-v4.md).
     */
    if (seal && cap_seal_key(wc, true) == -1) {
        close(fd);
        return -1;
    }
    const int writer_start = wc->ops->writer_present(wc->ops->ctx, fd);
    if (writer_start == 1) want = false;

    /* A store that fails -- here, mid-copy or at commit -- keeps no copy;
     * the entry is recorded as if no copy had been wanted (R11). */
    struct belay_store_tx tx;
    const bool keep = room && writer_start != 1;            /* UN-K: read into undo's store when this one does not take it */
    struct git_name git = { .size = e->size, .if_binary = want && claim.keep == BELAY_KEEP_DEFAULT };
    /* A copy is staged while its file is read, and the name it gets is known only then. What is most likely held is not
     * staged for that: a full read of a big project wrote every copy again and threw it away, and worked out git's name
     * for each file again. The file is read for its hash alone, and once more, for the rest, when its bytes turn out
     * to want something that is not there. */
    const struct wanted w = { want, claim.keep == BELAY_KEEP_DEFAULT, keep, keepable && wc->repo != NULL && writer_start != 1 };
    bool held = (w.store || w.keep || w.git) && likely_held(wc, st, e->size, &w), staged = false;
    uint64_t nread = 0;
    bool binary = false, store_failed = false;
    int h;
    if (shadow >= 0) cap_lines_begin(wc->lines, shadow, wc->key);
    for (;;) {
        staged = (want || keep) && !held;
        if (staged && belay_store_begin(want ? wc->store : wc->keep, &tx) == -1) {
            belay_err_clear();
            if (want) wc->store_failed++;
            want = staged = false;
        }
        git.on = false;
        h = hash_fd(wc->ops, fd, wc->readbuf, e->sha256_hex, &nread, staged ? &tx : NULL,
                    &store_failed, &binary, seal ? wc->key : NULL, shadow >= 0 ? wc->lines : NULL,
                    w.git && !held ? &git : NULL);
        if (!held || h != 0 || all_held(wc, e->sha256_hex, e->size, binary, &w)) break;
        held = false;
        if (lseek(fd, 0, SEEK_SET) == -1) { h = -1; break; }
    }
    /* Kept only when the read is one state of the file with no writer seen:
     * decided below. */
    if (store_failed) {
        belay_store_abort(&tx);
        if (want) wc->store_failed++;
        want = staged = false;
    }
    const int writer_end = h == 0 ? wc->ops->writer_present(wc->ops->ctx, fd) : 0;
    if (writer_end == 1) {
        if (staged) belay_store_abort(&tx);     /* a writer opened during the read */
        want = staged = false;
    }
    if (h != 0) {
        /* The file could not be read (EIO and friends): record it. */
        if (shadow >= 0) cap_lines_end(wc->lines, false);
        if (staged) belay_store_abort(&tx);
        close(fd);
        outcome_apply(e, FACET_CONTENT, OUT_DENIED, &wc->tally);
        return V_OK;
    }
    if (wc->ops->fstat(wc->ops->ctx, fd, &after) == -1) {
        if (shadow >= 0) cap_lines_end(wc->lines, false);
        if (staged) belay_store_abort(&tx);
        close(fd);
        outcome_apply(e, FACET_CONTENT, OUT_DENIED, &wc->tally);
        return V_OK;
    }
    close(fd);

    const bool stable = cons_file_read(&before, &after, nread);
    if (shadow >= 0) cap_lines_end(wc->lines, stable && writer_start != 1 && writer_end != 1);
    if (!stable) {
        /* The bytes read -- and any staged copy -- match no state of the file. */
        if (staged) belay_store_abort(&tx);
        outcome_apply(e, FACET_CONTENT, OUT_CHANGED, &wc->tally);
        return V_OK;
    }

    e->has_hash = true;
    e->sealed = seal;
    if (writer_start == 1 || writer_end == 1) e->writer_open = true;
    else if (writer_start == -1 || writer_end == -1 || wc->scope_overlay) wc->unguarded++;
    /* UN-K6: what git has needs no copy. Its name is remembered, whether git has it or not, so an unchanged file
     * is not read again to look. */
    bool gits = false;
    if ((git.on || (held && w.git)) && writer_end != 1 && !(want && !(claim.keep == BELAY_KEEP_DEFAULT && binary))) {
        uint8_t sha[32];
        git_unhex(e->sha256_hex, 64, sha);
        struct gitrec *r = held ? gitmap_find(&wc->gitmap, sha) : gitmap_put(&wc->gitmap, sha, git.oid);
        gits = !store_has(wc->keep, e->sha256_hex, e->size) && in_git(wc, r, e->size);
    }
    /* Unclaimed binary content is not stored: the text interpreter could not
     * use it. Claimed content is, whatever it is. */
    if (want && !(claim.keep == BELAY_KEEP_DEFAULT && binary)) {
        if (!held && belay_store_commit(&tx, e->sha256_hex) == -1) {    /* ends the transaction */
            belay_err_clear();
            wc->store_failed++;
        } else {
            e->has_stored = true;
            memcpy(e->stored_hex, e->sha256_hex, sizeof e->stored_hex);
        }
    } else if (staged && gits && !wc->opts->keep_gits) {
        belay_store_abort(&tx);
    } else if (staged && keep && (!want || store_move(&tx, wc->keep) == 0)) {
        const bool had = store_has(wc->keep, e->sha256_hex, e->size);
        if (belay_store_commit(&tx, e->sha256_hex) == -1) {
            belay_err_clear();                  /* UN-K5: it costs the copy, never the entry */
        } else if (!had) {
            wc->keep_total += e->size;
            wc->keep_unwritten = true;
            if (gits) wc->git_bytes -= e->size;     /* counted as only git's: no longer */
        }
    } else if (staged) {
        belay_store_abort(&tx);
    }
    if (keepable && !e->has_stored && !e->writer_open && (!gits || wc->opts->keep_gits) && !store_has(wc->keep, e->sha256_hex, e->size)) {
        if (room) wc->settled.failed = true;            /* it could not be written */
        else settled_left_out(&wc->settled, e->size);
    }
    return V_OK;
}

bool cap_as_recorded(struct walk_ctx *wc) {
    const struct prev_rec *r = wc->as_recorded;
    struct belay_entry *e = &wc->e;
    if (e->type == BELAY_T_REG) {
        char hex[65];
        prev_hex(r, hex);
        if (r->flags & PF_HAS_STORED) {
            if (!store_has(wc->store, hex, e->size)) return false;
        } else if (!wc->nokeep && e->size <= wc->opts->keep_max_bytes) {
            /* UN-K1: the store does not take it; undo's copy, or git's, is
             * there still, or it is asked again whether one is due. */
            struct gitrec *known = wc->repo != NULL ? gitmap_find(&wc->gitmap, r->sha256) : NULL;
            if (!store_has(wc->keep, hex, e->size) && (!in_git(wc, known, e->size) || wc->opts->keep_gits)) return false;
        }
        wc->trusted++;
    }
    prev_fill(wc->prev, r, e);
    wc->extras_done = true;
    return true;
}

bool capture_keeps_credentials = false;

void cap_keep_zone(struct walk_ctx *wc, int parent_fd, const char *name, const struct zone *z, struct zone *cz) {
    const size_t n = strlen(name);
    cz->git = z->git || strcmp(name, ".git") == 0;
    cz->nokeep = z->nokeep || derived_name(name, n) || (z->git && (!strcmp(name, "objects") || !strcmp(name, "lfs")));
    if (!cz->nokeep && strcmp(name, "target") == 0) {
        struct stat st;
        cz->nokeep = wc->ops->fstatat(wc->ops->ctx, parent_fd, "target/CACHEDIR.TAG", &st, AT_SYMLINK_NOFOLLOW) == 0;
    }
}

/*
 *  Directory. Opened, and checked, BEFORE its entry is emitted, so whatever
 *  goes wrong is recorded on the entry itself. Any condition that keeps belay
 *  from capturing the contents is a flag on this one entry ("contents
 *  unknown"), never a failure of the whole check.
 */
int cap_open_dir(int pfd, const char *name, const struct stat *st, const char *rel,
                    size_t rel_len, int depth, struct walk_ctx *wc, int *out_fd) {
    struct belay_entry *e = &wc->e;
    *out_fd = -1;

    if (depth >= MAX_DEPTH || rel_len > PATH_CAP - 2 - NAME_BYTES) {
        outcome_apply(e, FACET_LISTING, OUT_DENIED, &wc->tally);
        return V_OK;
    }

    const int cfd = wc->ops->openat(wc->ops->ctx, pfd, name,
                                    O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (cfd == -1) {
        if (cap_fatal_errno(errno)) {
            belay_err_set(BELAY_ERR_IO, errno, "manifest: openat dir %s", rel);
            return -1;
        }
        /* ENOENT (gone), ELOOP/ENOTDIR (swapped), EACCES/EPERM: the subtree is
         * absent, and unflagged it would read as an empty directory. */
        outcome_apply(e, FACET_LISTING, errno == ENOENT ? OUT_GONE : OUT_DENIED, &wc->tally);
        return V_OK;
    }

    struct stat cs, probe;
    const enum outcome opened = wc->ops->fstat(wc->ops->ctx, cfd, &cs) == -1
                              ? OUT_DENIED : cons_dir_opened(st, &cs);
    if (opened == OUT_DENIED ||
        /* Readable but not searchable (r without x): its names can be listed
         * but none of them can be stat'ed. */
        wc->ops->fstatat(wc->ops->ctx, cfd, ".", &probe, AT_SYMLINK_NOFOLLOW) == -1) {
        close(cfd);
        outcome_apply(e, FACET_LISTING, OUT_DENIED, &wc->tally);
        return V_OK;
    }
    if (opened == OUT_CHANGED) outcome_apply(e, FACET_LISTING, OUT_CHANGED, &wc->tally);
    if (opened == OUT_OK && wc->as_recorded != NULL) {
        prev_fill(wc->prev, wc->as_recorded, e);        /* its flags and attributes: its ctime is the record's */
        wc->extras_done = true;
    } else if (cap_read_extras(wc, cfd, pfd, name, st) == -1) {
        close(cfd);
        return -1;
    }
    (void)rel;
    *out_fd = cfd;
    return V_OK;
}

int cap_emit(struct walk_ctx *wc, const struct belay_entry *e, const struct listing *l) {
    if (wc->look != NULL) return look_entry(wc, e);
    const size_t n = entry_pack(e, wc->pack, ENTRY_PACK_MAX);
    if (n == 0) {
        belay_err_set(BELAY_ERR_RANGE, 0, "manifest: entry exceeds %u bytes", ENTRY_PACK_MAX);
        return -1;
    }
    const struct listing none = { 0, 0, 0 };
    if (e->sealed) wc->sealed_entries++;
    memcpy(wc->pack + n, l != NULL ? l : &none, sizeof none);
    return runs_add(wc->runs, e->path, (uint32_t)e->path_len, wc->pack,
                    (uint32_t)(n + sizeof none));
}

int cap_record_unpack(const unsigned char *val, uint32_t vlen, const unsigned char *key,
                      uint32_t klen, struct belay_entry *e, struct listing *l) {
    if (vlen < sizeof *l) {
        belay_err_set(BELAY_ERR_IO, 0, "manifest: temporary record is malformed");
        return -1;
    }
    memcpy(l, val + vlen - sizeof *l, sizeof *l);
    return entry_unpack(val, vlen - sizeof *l, key, klen, e);
}
