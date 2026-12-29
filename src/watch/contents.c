#define _GNU_SOURCE
#include "watch/contents.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "belay/error.h"
#include "belay/manifest.h"
#include "capture/gitobj.h"
#include "capture/ident.h"

bool content_whole(const struct belay_entry *e) {
    return e->type == BELAY_T_REG && e->has_hash && !e->sealed && !e->unverified && !e->unstable && !e->writer_open;
}

int content_now(const char *scope, const char *path, const struct belay_entry *e) {
    char abs[PATH_MAX * 2];
    struct stat s;
    if (e->type != BELAY_T_REG || snprintf(abs, sizeof abs, "%s/%s", scope, path) >= (int)sizeof abs) return -1;
    const int fd = open(abs, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd == -1) return -1;
    if (fstat(fd, &s) == 0) {
        const struct ident is = ident_of_stat(&s), was = ident_of_entry(e);
        if ((ident_diff(&is, &was) & (ID_TYPE | ID_SIZE | ID_MTIME)) == 0) return fd;
    }
    close(fd);
    return -1;
}

char *content_text(int fd, size_t max, size_t *len) {
    size_t cap = max < 65536 ? max : 65536;
    char *p = fd >= 0 ? malloc(cap + 1) : NULL;
    ssize_t k = 0;
    *len = 0;
    while (p != NULL && *len < max && ((k = read(fd, p + *len, cap - *len)) > 0 || (k == -1 && errno == EINTR))) {
        *len += k > 0 ? (size_t)k : 0;
        if (*len < cap || cap == max) continue;
        cap = cap > max / 2 ? max : cap * 2;
        char *q = realloc(p, cap + 1);
        if (q == NULL) { k = -1; break; }
        p = q;
    }
    if (fd >= 0) close(fd);
    if (k != -1) return p;
    free(p);
    return NULL;
}

static int by_content(const void *a, const void *b) { return memcmp(((const struct content *)a)->sha, ((const struct content *)b)->sha, 32); }

static int nomem(struct belay_manifest_reader *r) {
    belay_manifest_close(r);
    belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
    return -1;
}

static int read_all(struct contents *c, const char *manifest) {
    struct belay_manifest_reader *r;
    const struct belay_entry *e;
    size_t cap = 0;
    int got;
    if (belay_manifest_open(manifest, &r) == -1) return -1;
    while ((got = belay_manifest_next_ref(r, &e)) == 1) {
        if (!content_whole(e) || e->size == 0) continue;
        if (strncmp(e->path, ".git/", 5) == 0 || strstr(e->path, "/.git/") != NULL) continue;     /* a commit's message is no file moved */
        if (c->n == cap) {
            cap = cap ? cap * 2 : 4096;
            struct content *q = realloc(c->v, cap * sizeof *q);
            if (q == NULL) return nomem(r);
            c->v = q;
        }
        struct content *k = &c->v[c->n];
        k->path = NULL;
        if (git_unhex(e->sha256_hex, 64, k->sha) != 0) continue;
        if (c->paths && (k->path = strdup(e->path)) == NULL) return nomem(r);
        c->n++;
    }
    belay_manifest_close(r);
    if (got == -1) return -1;
    if (c->n > 1) qsort(c->v, c->n, sizeof *c->v, by_content);
    c->have = true;
    return 0;
}

int contents_find(struct contents *c, const char *manifest, const char *hex, const struct content **at, size_t *n) {
    struct content key;
    *at = NULL;
    *n = 0;
    if (!c->have && read_all(c, manifest) == -1) return -1;
    if (git_unhex(hex, 64, key.sha) != 0 || c->n == 0) return 0;
    const struct content *k = bsearch(&key, c->v, c->n, sizeof *c->v, by_content);
    if (k == NULL) return 0;
    while (k > c->v && memcmp(k[-1].sha, key.sha, 32) == 0) k--;
    *at = k;
    while (k + *n < c->v + c->n && memcmp(k[*n].sha, key.sha, 32) == 0) ++*n;
    return 0;
}

void contents_free(struct contents *c) {
    for (size_t i = 0; i < c->n; i++) free(c->v[i].path);
    free(c->v);
    const bool paths = c->paths;
    memset(c, 0, sizeof *c);
    c->paths = paths;
}

int finder_at(struct finder *f, const char *manifest, const char *path, const struct belay_entry **e) {
    if (f->r != NULL && strcmp(f->last, path) >= 0) finder_free(f);
    if (f->r == NULL && belay_manifest_open(manifest, &f->r) == -1) { f->r = NULL; return -1; }
    free(f->last);
    if ((f->last = strdup(path)) == NULL) {
        finder_free(f);
        belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
        return -1;
    }
    return belay_manifest_find(f->r, path, strlen(path), e);
}

void finder_free(struct finder *f) {
    belay_manifest_close(f->r);
    free(f->last);
    f->r = NULL;
    f->last = NULL;
}
