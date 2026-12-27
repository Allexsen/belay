/*
 *  Stored copies, read back (belay/interp.h). Read-only: nothing here creates,
 *  writes or follows a symlink; every object is checked against its name. One
 *  is in a pack or a file of its own (test/expect/store-packs.md PK-1).
 */
#define _GNU_SOURCE
#include "belay/interp.h"
#include "belay/error.h"
#include "belay/hash.h"
#include "capture/pack.h"

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

struct belay_content {
    int dfd;
    struct packs *packs;
};

int belay_content_open(const char *store_dir, struct belay_content **out) {
    *out = NULL;
    const int dfd = open(store_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd == -1) {
        belay_err_set(BELAY_ERR_IO, errno, "content: cannot open the store %s", store_dir);
        return -1;
    }
    struct belay_content *c = malloc(sizeof *c);
    if (c == NULL) {
        close(dfd);
        belay_err_set(BELAY_ERR_NOMEM, 0, "content: out of memory");
        return -1;
    }
    c->dfd = dfd;
    if ((c->packs = packs_open(dfd)) == NULL) {
        close(dfd);
        free(c);
        return -1;
    }
    *out = c;
    return 0;
}

void belay_content_close(struct belay_content *c) {
    if (c == NULL) return;
    packs_close(c->packs);
    close(c->dfd);
    free(c);
}

static bool lower_hex64(const char *h) {
    if (h == NULL) return false;
    for (int i = 0; i < 64; i++)
        if (!((h[i] >= '0' && h[i] <= '9') || (h[i] >= 'a' && h[i] <= 'f'))) return false;
    return h[64] == '\0';
}

#define EFTYPE_NOT_REG (-1)     /* not an errno: fstatat found no regular file */

static int damaged(const char *hex) {
    belay_err_set(BELAY_ERR_CORRUPT, 0, "content: object %s is damaged in its pack", hex);
    return -1;
}

/* From a pack: 1 read, 0 in none, -1 in one and not to be had, with belay_err:
 * damaged (CORRUPT), over `max` (RANGE), no memory. */
static int from_pack(const struct belay_content *c, const char *hex, size_t max, unsigned char **buf, size_t *len) {
    uint8_t sha[32];
    uint64_t n;
    if (!pack_unhex(hex, sha) || !packs_find(c->packs, sha, &n)) return 0;
    if (n > PACK_COPY_MAX) return damaged(hex);
    if (n > max) {
        belay_err_set(BELAY_ERR_RANGE, 0, "content: object %s is larger than %zu bytes", hex, max);
        return -1;
    }
    unsigned char *b = malloc((size_t)n + 1);
    if (b == NULL) {
        belay_err_set(BELAY_ERR_NOMEM, 0, "content: out of memory");
        return -1;
    }
    if (packs_read(c->packs, sha, b) != 1) {
        free(b);
        return damaged(hex);
    }
    b[n] = '\0';
    *buf = b;
    *len = (size_t)n;
    return 1;
}

static int from_file(const struct belay_content *c, const char *hex, size_t max, unsigned char **buf, size_t *len);

int belay_content_get(const struct belay_content *c, const char *hex, size_t max,
                      unsigned char **buf, size_t *len) {
    *buf = NULL;
    *len = 0;
    if (c == NULL || !lower_hex64(hex)) {
        belay_err_set(BELAY_ERR_INVALID, 0, "content: not an object name");
        return -1;
    }
    const int got = from_pack(c, hex, max, buf, len);
    if (got == 1) return 0;
    if (got == -1 && belay_err_code() != BELAY_ERR_CORRUPT) return -1;
    if (from_file(c, hex, max, buf, len) == 0) return 0;    /* one damaged in its pack may have a file too */
    if (belay_err_code() != BELAY_ERR_CORRUPT || belay_err_errno() != ENOENT) return -1;
    if (got == -1) return damaged(hex);
    if (packs_again(c->packs)) {                            /* PK-10: a prune may have put it into one since */
        const int now = from_pack(c, hex, max, buf, len);
        if (now != 0) return now == 1 ? 0 : -1;
    }
    if (packs_unread(c->packs) != 0)
        belay_err_set(BELAY_ERR_IO, packs_unread(c->packs), "content: cannot open a pack that may hold object %s", hex);
    else
        belay_err_set(BELAY_ERR_CORRUPT, ENOENT, "content: object %s is missing", hex);
    return -1;
}

static int from_file(const struct belay_content *c, const char *hex, size_t max, unsigned char **buf, size_t *len) {
    /* Never opened unless it is a regular file: a FIFO would block the
     * diff, a device could act on being opened (review 2026-10-31, 1 and 6).
     * O_NONBLOCK covers a swap between the check and the open; fstat below
     * checks the file that was opened. */
    const char prefix[3] = { hex[0], hex[1], '\0' };
    struct stat st;
    const int pfd = openat(c->dfd, prefix, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    int fd = -1, e = errno;
    if (pfd != -1) {
        if (fstatat(pfd, hex + 2, &st, AT_SYMLINK_NOFOLLOW) == -1) e = errno;
        else if (!S_ISREG(st.st_mode)) e = EFTYPE_NOT_REG;
        else if ((fd = openat(pfd, hex + 2, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)) == -1) e = errno;
        close(pfd);
    }
    if (fd == -1) {
        if (e == ENOENT)
            belay_err_set(BELAY_ERR_CORRUPT, ENOENT, "content: object %s is missing", hex);
        else if (e == ENOMEM)
            belay_err_set(BELAY_ERR_NOMEM, 0, "content: out of memory");
        else if (e == EIO || e == EACCES || e == EPERM || e == EMFILE || e == ENFILE)
            belay_err_set(BELAY_ERR_IO, e, "content: cannot open object %s", hex);
        else            /* a symlink, a non-directory prefix, anything not a regular file */
            belay_err_set(BELAY_ERR_CORRUPT, 0, "content: object %s is not a regular file", hex);
        return -1;
    }
    if (fstat(fd, &st) == -1 || !S_ISREG(st.st_mode)) {
        close(fd);
        belay_err_set(BELAY_ERR_CORRUPT, 0, "content: object %s is not a regular file", hex);
        return -1;
    }
    if ((uint64_t)st.st_size > max) {
        close(fd);
        belay_err_set(BELAY_ERR_RANGE, 0, "content: object %s is larger than %zu bytes", hex, max);
        return -1;
    }
    unsigned char *b = malloc((size_t)st.st_size + 1);
    if (b == NULL) {
        close(fd);
        belay_err_set(BELAY_ERR_NOMEM, 0, "content: out of memory");
        return -1;
    }
    /* Read to the end, never past max: the file may have grown since fstat. */
    size_t n = 0;
    for (;;) {
        if (n == (size_t)st.st_size) {
            unsigned char extra;
            const ssize_t r = read(fd, &extra, 1);
            if (r == 0) break;
            if (r < 0 && errno == EINTR) continue;
            free(b);
            close(fd);
            belay_err_set(BELAY_ERR_CORRUPT, 0, "content: object %s changed while read", hex);
            return -1;
        }
        const ssize_t r = read(fd, b + n, (size_t)st.st_size - n);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) {
            const int re = errno;
            free(b);
            close(fd);
            if (r == 0) belay_err_set(BELAY_ERR_CORRUPT, 0, "content: object %s changed while read", hex);
            else belay_err_set(BELAY_ERR_IO, re, "content: cannot read object %s", hex);
            return -1;
        }
        n += (size_t)r;
    }
    close(fd);
    struct belay_sha256 h;
    uint8_t d[BELAY_SHA256_DIGEST_LEN];
    char got[65];
    belay_sha256_init(&h);
    belay_sha256_update(&h, b, n);
    belay_sha256_final(&h, d);
    belay_hex_encode(got, d, sizeof d);
    if (memcmp(got, hex, 64) != 0) {
        free(b);
        belay_err_set(BELAY_ERR_CORRUPT, 0, "content: object %s has content hashing to %s", hex, got);
        return -1;
    }
    b[n] = '\0';
    *buf = b;
    *len = n;
    return 0;
}
