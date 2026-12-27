#include "ancestry.h"

#include "belay/error.h"

#include <string.h>

enum anc ancestry_kind(const struct belay_entry *e) {
    /* Nothing lives below a non-directory -- unless it changed after it was
     * recorded, into a directory perhaps (review F5). A raced directory is
     * also unreadable or a mount (manifest rule 10): sealed. */
    if (e->type != BELAY_T_DIR) return e->raced ? ANC_RACED : ANC_NONE;
    if (e->unreadable || e->is_mount || e->not_read) return ANC_SEALED;     /* V5-D4 */
    if (e->unstable) return ANC_INCOMPLETE;
    if (e->partial) return ANC_PARTIAL;
    return ANC_NONE;
}

void ancestry_init(struct ancestry *a, enum anc root) {
    a->root = root;
    a->n = 0;
}

/* Drops the stacked entries `path` has passed for good. The top T (a prefix
 * of the buffer) still matters while `path` starts with T and the byte after
 * it is '/' (below T) or lower ("T!x" sorts before everything below T). The
 * entries under a kept top are its prefixes, so they are kept too. */
static void pop_for(struct ancestry *a, const char *path, size_t len) {
    while (a->n > 0) {
        const size_t tl = a->len[a->n - 1];
        if (len > tl && memcmp(path, a->path, tl) == 0 && (unsigned char)path[tl] <= '/') return;
        a->n--;
    }
}

void ancestry_feed(struct ancestry *a, const struct belay_entry *e) {
    if (e->path_len == 1 && e->path[0] == '.') return;      /* given up front */
    pop_for(a, e->path, e->path_len);
    if (e->path_len >= ANC_PATH_MAX) return;                 /* not a manifest path */
    memcpy(a->path, e->path, e->path_len);                   /* the stack's prefixes are kept */
    a->len[a->n] = e->path_len;
    a->kind[a->n] = (unsigned char)ancestry_kind(e);
    a->n++;
}

enum anc ancestry_at(struct ancestry *a, const char *path, size_t len, size_t *alen) {
    pop_for(a, path, len);
    for (size_t i = a->n; i > 0; i--)
        if (path[a->len[i - 1]] == '/') {
            *alen = a->len[i - 1];
            return (enum anc)a->kind[i - 1];
        }
    *alen = 0;
    return a->root;
}

enum anc ancestry_of(struct ancestry *a, const char *path, size_t len) {
    size_t alen;
    return ancestry_at(a, path, len, &alen);
}

int ancestry_find_root(struct belay_manifest_reader *r, struct belay_entry *root) {
    int rc = -1, got;
    while ((got = belay_manifest_next(r, root)) == 1) {
        if (root->path_len == 1 && root->path[0] == '.') {
            rc = 0;
            break;
        }
        if ((unsigned char)root->path[0] >= '.') break;     /* sorts after ".": no root */
    }
    if (got != -1 && rc == -1)
        belay_err_set(BELAY_ERR_CORRUPT, 0, "manifest: no entry for the scope root \".\"");
    if (rc == 0 && belay_manifest_rewind(r) == -1) return -1;
    return rc;
}

/* Whether `path` is at or below a path the manifest `h` excluded (v2): that
 * manifest did not look there, so its absence says nothing -- not captured,
 * as below a mount, never "removed" or "added" (decision 2026-11-01, 3). */
static bool excluded_covers(const struct belay_manifest_header *h, const char *path, size_t len) {
    for (size_t i = 0; i < h->n_excluded; i++) {
        const struct belay_excluded *x = &h->excluded[i];
        if (len >= x->path_len && memcmp(path, x->path, x->path_len) == 0 &&
            (len == x->path_len || path[x->path_len] == '/'))
            return true;
    }
    return false;
}

enum anc ancestry_absent(struct ancestry *a, const struct belay_manifest_header *h, const char *path, size_t len, enum belay_entry_type type) {
    size_t alen = 0;
    if (excluded_covers(h, path, len)) return ANC_SEALED;
    const enum anc absent = ancestry_at(a, path, len, &alen);
    /* manifest-v5 V5-D4b: the nearest ancestor on this side is partial. It
     * records every directory in it, and under the scope root every link, so
     * the absence of one -- or of anything deeper, which lies below such a
     * directory on the other side -- is known. A file's is known only when
     * this side's roots list it: looked for and not there. Otherwise this
     * side did not record such a name. */
    if (absent != ANC_PARTIAL) return absent;
    const size_t start = alen ? alen + 1 : 0;
    const bool direct = memchr(path + start, '/', len - start) == NULL;
    /* ... and (addendum V5-A4) a link where a directory on the way to one of
     * this side's roots is looked for. */
    const bool recorded = !direct || type == BELAY_T_DIR ||
                          (type == BELAY_T_LNK && (alen == 0 || belay_manifest_root_below(h, path, len)));
    return recorded || belay_manifest_lists_root(h, path, len) ? ANC_NONE : ANC_SEALED;
}
