/* See keepgit.h. */
#define _GNU_SOURCE
#include "cli/keepgit.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "belay/error.h"
#include "belay/hash.h"
#include "capture/gitobj.h"

static int keep_dir(const struct state *st) {
    return openat(st->dir_fd, "keep", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
}

static bool there(const struct state *st, const char *rel) {
    struct stat s;
    return fstatat(st->dir_fd, rel, &s, AT_SYMLINK_NOFOLLOW) == 0;
}

bool keepgit_proof(const struct state *st) { return there(st, "keep/git-proof"); }

/* An empty file of keep/'s, whose being there is what it says. */
static int set(const struct state *st, const char *name) {
    if (mkdirat(st->dir_fd, "keep", 0700) == -1 && errno != EEXIST) goto fail;
    const int dfd = keep_dir(st);
    if (dfd == -1) goto fail;
    const int rc = state_write_whole(dfd, name, "", 0, st->dir);
    close(dfd);
    return rc;
fail:
    belay_err_set(BELAY_ERR_IO, errno, "cannot write %s/keep/%s", st->dir, name);
    return -1;
}

int keepgit_proof_set(const struct state *st, bool on) {
    (void)keepgit_say_once(st);                 /* who typed it knows */
    if (on) return set(st, "git-proof");
    if (unlinkat(st->dir_fd, "keep/git-proof", 0) == 0 || errno == ENOENT) return 0;
    belay_err_set(BELAY_ERR_IO, errno, "cannot remove %s/keep/git-proof", st->dir);
    return -1;
}

uint64_t keepgit_bytes(const struct state *st) {
    char buf[32] = "";
    const int fd = openat(st->dir_fd, "keep/git-bytes", O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd == -1) return 0;
    const ssize_t n = read(fd, buf, sizeof buf - 1);
    close(fd);
    return n > 0 && buf[0] >= '0' && buf[0] <= '9' ? strtoull(buf, NULL, 10) : 0;
}

bool keepgit_say_once(const struct state *st) {
    if (there(st, "keep/git-said")) return false;
    const bool said = set(st, "git-said") == 0;         /* not written: not said, or it would be said for ever */
    belay_err_clear();
    return said;
}

static void copy_of(const uint8_t sha[32], char rel[80]) {
    char hex[65];
    belay_hex_encode(hex, sha, 32);
    snprintf(rel, 80, "keep/%.2s/%s", hex, hex + 2);
}

void keepgit_needless(const struct state *st, const struct chunk_listing *l, bool go, size_t *n, uint64_t *bytes) {
    struct gitmap m;
    if (keepgit_proof(st) && go) return;
    const int dfd = keep_dir(st);
    if (dfd == -1) return;
    struct gitobj *g = gitmap_load(&m, dfd) == 0 && m.n > 0 ? gitobj_above(st->scope.path, true) : NULL;
    close(dfd);
    for (size_t i = 0; g != NULL && i < m.n; i++) {
        char rel[80];
        struct stat s;
        if (l != NULL && chunk_listing_marked_name(l, m.v[i].sha) != 1) continue;
        copy_of(m.v[i].sha, rel);
        if (fstatat(st->dir_fd, rel, &s, AT_SYMLINK_NOFOLLOW) == -1 || !S_ISREG(s.st_mode) || !gitobj_has(g, m.v[i].oid) ||
            (go && unlinkat(st->dir_fd, rel, 0) == -1))
            continue;
        (*n)++;
        *bytes += (uint64_t)s.st_size;
    }
    gitobj_close(g);
    gitmap_free(&m);
}

int keepgit_listing(const struct state *st, bool outside, struct chunk_listing **out) {
    struct gitmap m = { 0 };
    uint8_t (*names)[CHUNK_NAME_LEN] = NULL;
    const int dfd = keep_dir(st);
    const int loaded = dfd == -1 ? 0 : gitmap_load(&m, dfd);
    if (dfd != -1) close(dfd);
    if (loaded == -1 || (m.n > 0 && (names = malloc(m.n * sizeof *names)) == NULL)) {
        gitmap_free(&m);
        belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
        return -1;
    }
    for (size_t i = 0; i < m.n; i++) memcpy(names[i], m.v[i].sha, CHUNK_NAME_LEN);
    const int rc = chunk_listing_make_with(st->dir_fd, st->dir, "keep", outside, (const uint8_t (*)[CHUNK_NAME_LEN])names, m.n, out);
    free(names);
    gitmap_free(&m);
    return rc;
}

int keepgit_prune(const struct state *st, const struct chunk_listing *l) {
    struct gitmap m;
    const int dfd = keep_dir(st);
    if (dfd == -1) return 0;
    int rc = gitmap_load(&m, dfd);
    if (rc == -1) belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
    size_t k = 0;
    for (size_t i = 0; rc == 0 && i < m.n; i++)
        if (chunk_listing_marked_name(l, m.v[i].sha) != 0) m.v[k++] = m.v[i];     /* one not listed came since: it stays */
    if (rc == 0 && k < m.n) {
        m.n = k;
        if (gitmap_save(&m, dfd) == -1) {
            belay_err_set(BELAY_ERR_IO, errno, "cannot write %s/keep/git", st->dir);
            rc = -1;
        }
    }
    if (rc == 0 || m.v != NULL) gitmap_free(&m);
    close(dfd);
    return rc;
}
