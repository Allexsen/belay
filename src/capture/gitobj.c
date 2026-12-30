/*
 *  See gitobj.h. The layouts are git's documented ones (gitformat-pack,
 *  gitrepository-layout), read with git 2.43.0: an index of version 2 is a
 *  magic, a version, 256 big-endian counts by first byte, then the names in
 *  order; a loose object is objects/xx/ and the other 38 digits.
 */
#define _GNU_SOURCE
#include "capture/gitobj.h"

#include "belay/hash.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define OPEN_MAX 8              /* a repository's packs held open; the others are opened when asked */
#define IDX_NAMES (8 + 256 * 4)

struct pack { int fd; char *name; uint32_t upto[256]; };
struct gitobj { int fd, pdfd; size_t n, last; struct pack *pack; char *at; bool sha1; };       /* last: the pack that had one last;
                                                                                      at: objects/, from where it was opened */

static uint32_t be32(const uint8_t *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }

static bool read_at(int fd, void *buf, size_t n, off_t at) {
    size_t got = 0;
    while (got < n) {
        const ssize_t r = pread(fd, (char *)buf + got, n - got, at + (off_t)got);
        if (r == -1 && errno == EINTR) continue;
        if (r <= 0) return false;
        got += (size_t)r;
    }
    return true;
}

/* The first line of a small file of git's, after `prefix`. */
static bool line_of(int dfd, const char *path, const char *prefix, char *out, size_t cap) {
    char buf[PATH_MAX + 16];
    const int fd = openat(dfd, path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd == -1) return false;
    const ssize_t n = read(fd, buf, sizeof buf - 1);
    close(fd);
    if (n <= 0) return false;
    buf[n] = '\0';
    const size_t k = strlen(prefix), len = strcspn(buf, "\r\n");
    if (strncmp(buf, prefix, k) != 0 || len <= k || len - k >= cap) return false;
    memcpy(out, buf + k, len - k);
    out[len - k] = '\0';
#ifdef _WIN32
    w_path_here(out, cap);                      /* git writes C:/... */
#endif
    return true;
}

/* `rel` as seen from `base`, into out: false when it does not fit. */
static bool from(const char *base, const char *rel, char out[PATH_MAX * 2]) {
    const int n = rel[0] == '/' ? snprintf(out, PATH_MAX * 2, "%s", rel) : snprintf(out, PATH_MAX * 2, "%s/%s", base, rel);
    return n > 0 && n < PATH_MAX * 2;
}

bool gitobj_worktree(const char *home, char out[PATH_MAX * 2]) {
    char at[PATH_MAX * 2], line[PATH_MAX];
    if (!from(home, "gitdir", at) || !line_of(AT_FDCWD, at, "", line, sizeof line) || !from(home, line, out)) return false;
    char *sl = strrchr(out, '/');                       /* its `.git`, a file */
    if (sl == NULL || sl == out) return false;
    *sl = '\0';
    return true;
}

static bool pack_open(int pdfd, const char *idx, struct pack *p) {
    char name[NAME_MAX + 1];
    const size_t n = strlen(idx);
    if (n < 5 || n > NAME_MAX - 1 || strcmp(idx + n - 4, ".idx") != 0) return false;
    memcpy(name, idx, n - 4);
    memcpy(name + n - 4, ".pack", 6);
    struct stat st;
    if (fstatat(pdfd, name, &st, 0) == -1 || !S_ISREG(st.st_mode)) return false;
    uint8_t head[IDX_NAMES];
    p->fd = openat(pdfd, idx, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (p->fd == -1) return false;
    bool ok = fstat(p->fd, &st) == 0 && S_ISREG(st.st_mode) && read_at(p->fd, head, sizeof head, 0) &&
              memcmp(head, "\377tOc\0\0\0\2", 8) == 0;
    for (int i = 0; ok && i < 256; i++) {
        p->upto[i] = be32(head + 8 + 4 * i);
        ok = i == 0 || p->upto[i] >= p->upto[i - 1];
    }
    if (ok && (uint64_t)st.st_size >= IDX_NAMES + (uint64_t)p->upto[255] * GIT_OID_LEN && (p->name = strdup(idx)) != NULL) return true;
    close(p->fd);
    return false;
}

/* The directory the `.git` in `dir` is, or names. */
static bool git_of(int dfd, const char *dir, char git[PATH_MAX * 2]) {
    char to[PATH_MAX];
    struct stat st;
    if (!from(dir, ".git", git) || fstatat(dfd, git, &st, 0) == -1) return false;
    if (S_ISREG(st.st_mode)) return line_of(dfd, git, "gitdir: ", to, sizeof to) && from(dir, to, git);
    return S_ISDIR(st.st_mode);
}

/* Whether the repository with this configuration names its objects by sha1; false when it cannot be read. By its path, not by
 * `..` from its objects: WASI follows none out of a directory. */
static bool names_sha1(int dfd, const char *config) {
    char text[8192];
    const int fd = openat(dfd, config, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    const ssize_t k = fd != -1 ? read(fd, text, sizeof text - 1) : -1;
    if (fd != -1) close(fd);
    if (k < 0) return false;
    text[k] = '\0';
    for (char *c = text; *c != '\0'; c++) *c = (char)(*c >= 'A' && *c <= 'Z' ? *c + 32 : *c);
    const char *f = strstr(text, "objectformat");
    return f == NULL || strstr(f, "sha256") == NULL;
}

struct gitobj *gitobj_open(int dfd, const char *dir) {
    char git[PATH_MAX * 2], to[PATH_MAX], at[PATH_MAX * 2];
    if (!git_of(dfd, dir, git)) return NULL;
    if (from(git, "commondir", at) && line_of(dfd, at, "", to, sizeof to)) {       /* a worktree's */
        if (!from(git, to, at)) return NULL;
        memcpy(git, at, sizeof git);
    }
    if (!from(git, "objects", at)) return NULL;
    struct gitobj *g = calloc(1, sizeof *g);
    if (g == NULL) return NULL;
    g->fd = openat(dfd, at, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (g->fd == -1 || (g->at = strdup(at)) == NULL) {
        if (g->fd != -1) close(g->fd);
        free(g);
        return NULL;
    }
    g->sha1 = from(git, "config", at) && names_sha1(dfd, at);
    g->pdfd = openat(g->fd, "pack", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    const int lfd = g->pdfd == -1 ? -1 : openat(g->pdfd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    DIR *d = lfd == -1 ? NULL : fdopendir(lfd);
    if (d == NULL) {
        if (lfd != -1) close(lfd);
        return g;                               /* loose objects only */
    }
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        struct pack p;
        if (!pack_open(g->pdfd, e->d_name, &p)) continue;
        struct pack *v = realloc(g->pack, (g->n + 1) * sizeof *v);
        if (v == NULL) { close(p.fd); free(p.name); break; }
        if (g->n >= OPEN_MAX) { close(p.fd); p.fd = -1; }
        g->pack = v;
        g->pack[g->n++] = p;
    }
    closedir(d);
    return g;
}

int gitobj_fd(const struct gitobj *g) { return g->fd; }

bool gitobj_objects(const struct gitobj *g, const char *base, char out[PATH_MAX]) {
    char at[PATH_MAX * 2];
    return from(base, g->at, at) && realpath(at, out) != NULL;
}

/* The next directory up; false at the top. */
static bool up(char *at) {
    if (at[1] == '\0') return false;
    char *slash = strrchr(at, '/');
    slash[slash == at] = '\0';                  /* of "/a", "/" */
    return true;
}

struct gitobj *gitobj_above(const char *dir) {
    char at[PATH_MAX];
    const size_t n = strlen(dir);
    if (n >= sizeof at || dir[0] != '/') return NULL;
    memcpy(at, dir, n + 1);
    struct gitobj *g;
    while ((g = gitobj_open(AT_FDCWD, at)) == NULL && up(at)) { /* the one above */ }
    return g;
}

bool gitobj_dir_above(const char *dir, char out[PATH_MAX]) {
    char at[PATH_MAX], git[PATH_MAX * 2];
    const size_t n = strlen(dir);
    if (n >= sizeof at || dir[0] != '/') return false;
    memcpy(at, dir, n + 1);
    do {
        if (git_of(AT_FDCWD, at, git)) return realpath(git, out) != NULL;
    } while (up(at));
    return false;
}

/* Whether a pack's index, open as `fd`, names `oid`. */
static bool listed(const struct pack *p, int fd, const uint8_t *oid) {
    uint32_t lo = oid[0] > 0 ? p->upto[oid[0] - 1] : 0, hi = p->upto[oid[0]];
    uint8_t some[64 * GIT_OID_LEN];
    while (hi - lo > 64) {                      /* when it is there, it is in lo .. hi */
        const uint32_t mid = lo + (hi - lo) / 2;
        if (!read_at(fd, some, GIT_OID_LEN, IDX_NAMES + (off_t)mid * GIT_OID_LEN)) return false;
        if (memcmp(some, oid, GIT_OID_LEN) <= 0) lo = mid;
        else hi = mid;
    }
    if (lo == hi || !read_at(fd, some, (size_t)(hi - lo) * GIT_OID_LEN, IDX_NAMES + (off_t)lo * GIT_OID_LEN)) return false;
    for (uint32_t k = 0; k < hi - lo; k++)
        if (memcmp(some + (size_t)k * GIT_OID_LEN, oid, GIT_OID_LEN) == 0) return true;
    return false;
}

bool gitobj_has(struct gitobj *g, const uint8_t oid[GIT_OID_LEN]) {
    if (g == NULL) return false;
    for (size_t k = 0; k < g->n; k++) {
        const size_t i = (g->last + k) % g->n;
        const struct pack *p = &g->pack[i];
        const int fd = p->fd != -1 ? p->fd : openat(g->pdfd, p->name, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
        const bool here = fd != -1 && listed(p, fd, oid);
        if (fd != -1 && fd != p->fd) close(fd);
        if (here) { g->last = i; return true; }
    }
    char hex[2 * GIT_OID_LEN + 1], name[2 * GIT_OID_LEN + 2];
    struct stat st;
    belay_hex_encode(hex, oid, GIT_OID_LEN);
    snprintf(name, sizeof name, "%.2s/%s", hex, hex + 2);
    /* an empty one is what a power loss leaves of one */
    return fstatat(g->fd, name, &st, 0) == 0 && S_ISREG(st.st_mode) && st.st_size > 0;
}

bool gitobj_alone(struct gitobj *g) {
    return g != NULL && faccessat(g->fd, "info/alternates", F_OK, 0) == -1 && errno == ENOENT;
}

bool gitobj_tells(struct gitobj *g) { return gitobj_alone(g) && g->sha1; }

void gitobj_close(struct gitobj *g) {
    if (g == NULL) return;
    for (size_t i = 0; i < g->n; i++) {
        if (g->pack[i].fd != -1) close(g->pack[i].fd);
        free(g->pack[i].name);
    }
    free(g->at);
    free(g->pack);
    if (g->pdfd != -1) close(g->pdfd);
    close(g->fd);
    free(g);
}

/* ---- keep/git ---- */

#define LINE (64 + 1 + 40 + 1 + 1 + 1)

int git_unhex(const char *hex, size_t digits, uint8_t *out) {
    for (size_t i = 0; i < digits; i++) {
        const char c = hex[i];
        const int v = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
        if (v == -1) return -1;
        out[i / 2] = (uint8_t)(i % 2 == 0 ? v << 4 : out[i / 2] | v);
    }
    return 0;
}

/* The slot `sha` is in, or the free one it would go in. */
static size_t slot_of(const struct gitmap *m, const uint8_t *sha) {
    uint64_t h;
    memcpy(&h, sha, sizeof h);                  /* a sha256's bytes are spread as they are */
    for (size_t i = (size_t)h & (m->slots - 1);; i = (i + 1) & (m->slots - 1))
        if (m->slot[i] == 0 || memcmp(m->v[m->slot[i] - 1].sha, sha, 32) == 0) return i;
}

static int slots_for(struct gitmap *m, size_t n) {
    size_t want = 64;
    while (want < n * 2) want *= 2;
    if (want <= m->slots) return 0;
    uint32_t *s = calloc(want, sizeof *s);
    struct gitrec *v = s == NULL ? NULL : realloc(m->v, want / 2 * sizeof *v);
    if (v == NULL) { free(s); return -1; }
    free(m->slot);
    m->v = v;
    m->slot = s;
    m->slots = want;
    for (size_t i = 0; i < m->n; i++) m->slot[slot_of(m, m->v[i].sha)] = (uint32_t)i + 1;
    return 0;
}

struct gitrec *gitmap_find(const struct gitmap *m, const uint8_t sha[32]) {
    if (m->n == 0) return NULL;
    const uint32_t i = m->slot[slot_of(m, sha)];
    return i == 0 ? NULL : &m->v[i - 1];
}

struct gitrec *gitmap_put(struct gitmap *m, const uint8_t sha[32], const uint8_t oid[GIT_OID_LEN]) {
    if (m->n >= UINT32_MAX - 1 || slots_for(m, m->n + 1) == -1) return NULL;
    const size_t at = slot_of(m, sha);
    struct gitrec *r = m->slot[at] == 0 ? &m->v[m->n] : &m->v[m->slot[at] - 1];
    if (m->slot[at] != 0 && memcmp(r->oid, oid, GIT_OID_LEN) == 0) return r;
    if (m->slot[at] == 0) {
        memset(r, 0, sizeof *r);
        memcpy(r->sha, sha, 32);
        m->slot[at] = (uint32_t)++m->n;
    }
    memcpy(r->oid, oid, GIT_OID_LEN);
    m->dirty = true;
    return r;
}

int gitmap_load(struct gitmap *m, int dfd) {
    memset(m, 0, sizeof *m);
    struct stat st;
    const int fd = openat(dfd, "git", O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd == -1) return 0;
    int rc = 0;
    char *buf = NULL;
    if (fstat(fd, &st) == -1 || !S_ISREG(st.st_mode) || st.st_size <= 0 || st.st_size % LINE != 0 ||
        st.st_size / LINE >= UINT32_MAX / 4)
        goto out;
    const size_t size = (size_t)st.st_size;
    if ((buf = malloc(size)) == NULL || slots_for(m, size / LINE) == -1) { rc = -1; goto out; }
    if (!read_at(fd, buf, size, 0)) goto out;
    for (size_t at = 0; at < size; at += LINE) {
        const char *l = buf + at;
        uint8_t sha[32], oid[GIT_OID_LEN];
        struct gitrec *r;
        if (git_unhex(l, 64, sha) == -1 || l[64] != ' ' || git_unhex(l + 65, 40, oid) == -1 || l[105] != ' ' ||
            (l[106] != 'g' && l[106] != '-') || l[107] != '\n') {
            gitmap_free(m);
            goto out;
        }
        if ((r = gitmap_put(m, sha, oid)) == NULL) { rc = -1; goto out; }
        r->had = l[106] == 'g';
    }
    m->dirty = false;
out:
    if (rc == -1) gitmap_free(m);
    free(buf);
    close(fd);
    return rc;
}

static int by_sha(const void *a, const void *b) {
    return memcmp(((const struct gitrec *)a)->sha, ((const struct gitrec *)b)->sha, 32);
}

int gitmap_save(struct gitmap *m, int dfd) {
    char tmp[40];
    snprintf(tmp, sizeof tmp, ".tmp-%ld-git", (long)getpid());
    const int fd = openat(dfd, tmp, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    FILE *f = fd == -1 ? NULL : fdopen(fd, "w");
    if (f == NULL) {
        if (fd != -1) close(fd);
        return -1;
    }
    if (m->n > 1) qsort(m->v, m->n, sizeof *m->v, by_sha);
    for (size_t i = 0; i < m->n; i++) {
        char sha[65], oid[2 * GIT_OID_LEN + 1];
        belay_hex_encode(sha, m->v[i].sha, 32);
        belay_hex_encode(oid, m->v[i].oid, GIT_OID_LEN);
        fprintf(f, "%s %s %c\n", sha, oid, m->v[i].had ? 'g' : '-');
    }
    const bool ok = ferror(f) == 0;
    if (fclose(f) != 0 || !ok || renameat(dfd, tmp, dfd, "git") == -1) {
        const int e = errno;
        unlinkat(dfd, tmp, 0);
        errno = e;
        return -1;
    }
    m->dirty = false;
    return 0;
}

void gitmap_free(struct gitmap *m) {
    free(m->v);
    free(m->slot);
    memset(m, 0, sizeof *m);
}
