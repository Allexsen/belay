/* Names matched and walked, and addresses as text: what libc has and Windows' has not. */
#include "belay_win.h"
#include <stdbool.h>
#include <arpa/inet.h>
#include <ftw.h>
#include <fnmatch.h>
#include <glob.h>

static int by_name(const void *a, const void *b) { return strcmp(*(char *const *)a, *(char *const *)b); }

static int add(glob_t *g, const char *path) {
    char **v = realloc(g->gl_pathv, (g->gl_pathc + 1) * sizeof *v), *s = strdup(path);
    if (v != NULL) g->gl_pathv = v;
    if (v == NULL || s == NULL) { free(s); return GLOB_NOSPACE; }
    v[g->gl_pathc++] = s;
    return 0;
}

/* What of `rest` is below `at`, one component at a time. */
static int match(const char *at, const char *rest, glob_t *g) {
    char pat[PATH_MAX], path[PATH_MAX];
    while (*rest == '/') rest++;
    const size_t n = strcspn(rest, "/");
    struct stat st;
    if (n == 0) return lstat(at, &st) == 0 ? add(g, at) : 0;
    if (n >= sizeof pat) return 0;
    memcpy(pat, rest, n);
    pat[n] = '\0';
    if (strpbrk(pat, "*?[") == NULL) {
        size_t k = 0;
        for (size_t i = 0; i < n; i++) { if (pat[i] == '\\' && i + 1 < n) i++; pat[k++] = pat[i]; }
        pat[k] = '\0';
        snprintf(path, sizeof path, "%s/%s", at, pat);
        return match(path, rest + n, g);
    }
    DIR *d = opendir(at[0] != '\0' ? at : "/");
    int rc = 0;
    for (struct dirent *e; d != NULL && rc == 0 && (e = readdir(d)) != NULL;) {
        if ((e->d_name[0] == '.' && pat[0] != '.') || fnmatch(pat, e->d_name, 0) != 0) continue;
        snprintf(path, sizeof path, "%s/%s", at, e->d_name);
        rc = match(path, rest + n, g);
    }
    if (d != NULL) closedir(d);
    return rc;
}

int glob(const char *pattern, int flags, int (*err)(const char *, int), glob_t *g) {
    (void)flags; (void)err;
    g->gl_pathc = 0;
    g->gl_pathv = NULL;
    const int rc = match(pattern[0] == '/' ? "" : ".", pattern, g);
    if (g->gl_pathc > 1) qsort(g->gl_pathv, g->gl_pathc, sizeof *g->gl_pathv, by_name);
    return rc != 0 ? rc : g->gl_pathc > 0 ? 0 : GLOB_NOMATCH;
}
void globfree(glob_t *g) {
    for (size_t i = 0; i < g->gl_pathc; i++) free(g->gl_pathv[i]);
    free(g->gl_pathv);
    g->gl_pathv = NULL;
    g->gl_pathc = 0;
}

static int below(const char *path, int (*fn)(const char *, const struct stat *, int, struct FTW *), int level, bool after) {
    struct stat st;
    const char *slash = strrchr(path, '/');
    struct FTW at = { slash != NULL ? (int)(slash - path) + 1 : 0, level };
    if (lstat(path, &st) == -1) return level == 0 ? -1 : fn(path, &st, FTW_NS, &at);
    if (!S_ISDIR(st.st_mode)) return fn(path, &st, S_ISLNK(st.st_mode) ? FTW_SL : FTW_F, &at);
    DIR *d = opendir(path);
    if (d == NULL) return fn(path, &st, FTW_DNR, &at);
    int rc = after ? 0 : fn(path, &st, FTW_D, &at);
    for (struct dirent *e; rc == 0 && (e = readdir(d)) != NULL;) {
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0) continue;
        char *s = malloc(strlen(path) + strlen(e->d_name) + 2);
        if (s == NULL) { rc = -1; break; }
        sprintf(s, "%s/%s", path, e->d_name);
        rc = below(s, fn, level + 1, after);
        free(s);
    }
    closedir(d);
    return rc != 0 || !after ? rc : fn(path, &st, FTW_DP, &at);
}
int nftw(const char *path, int (*fn)(const char *, const struct stat *, int, struct FTW *), int fds, int flags) {
    (void)fds;
    if (!(flags & FTW_PHYS)) { errno = EINVAL; return -1; }     /* never through a link */
    return below(path, fn, 0, flags & FTW_DEPTH);
}

static int four(const char *s, uint8_t out[4]) {
    for (int i = 0; i < 4; i++) {
        if (*s < '0' || *s > '9') return 0;
        int v = 0, k = 0;
        for (; *s >= '0' && *s <= '9'; s++, k++) v = v * 10 + *s - '0';
        if (k > 3 || v > 255 || (k > 1 && s[-k] == '0') || *s != (i < 3 ? '.' : '\0')) return 0;
        out[i] = (uint8_t)v;
        s++;
    }
    return 1;
}

int inet_pton(int family, const char *s, void *out) {
    uint8_t b[16] = { 0 };
    if (family == AF_INET) { if (!four(s, b)) return 0; memcpy(out, b, 4); return 1; }
    if (family != AF_INET6) { errno = EAFNOSUPPORT; return -1; }
    int n = 0, gap = -1;
    if (s[0] == ':') { if (s[1] != ':') return 0; gap = 0; s += 2; }
    while (*s != '\0') {
        const char *from = s;
        unsigned v = 0;
        int k = 0;
        for (; k < 5; k++, s++) {
            const char c = (char)(*s | 0x20);
            if (*s >= '0' && *s <= '9') v = v << 4 | (unsigned)(*s - '0');
            else if (c >= 'a' && c <= 'f') v = v << 4 | (unsigned)(c - 'a' + 10);
            else break;
        }
        if (*s == '.' && n <= 12) { if (!four(from, b + n)) return 0; n += 4; break; }
        if (k == 0 || k > 4 || n > 14) return 0;
        b[n++] = (uint8_t)(v >> 8);
        b[n++] = (uint8_t)v;
        if (*s == '\0') break;
        if (*s != ':') return 0;
        if (*++s == ':') { if (gap != -1) return 0; gap = n; s++; }
        else if (*s == '\0') return 0;
    }
    if (gap == -1 ? n != 16 : n > 14) return 0;
    if (gap != -1) { memmove(b + 16 - (n - gap), b + gap, (size_t)(n - gap)); memset(b + gap, 0, (size_t)(16 - n)); }
    memcpy(out, b, 16);
    return 1;
}

const char *inet_ntop(int family, const void *addr, char *out, socklen_t cap) {
    const uint8_t *b = addr;
    char t[INET6_ADDRSTRLEN];
    if (family == AF_INET) {
        snprintf(t, sizeof t, "%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
    } else if (family == AF_INET6) {
        int at = -1, len = 1;           /* the longest run of two or more zeros, the first of equals: RFC 5952 */
        for (int i = 0; i < 8; i++) {
            int k = 0;
            while (i + k < 8 && b[2 * (i + k)] == 0 && b[2 * (i + k) + 1] == 0) k++;
            if (k > len) { at = i; len = k; }
            i += k;
        }
        size_t n = 0;
        for (int i = 0; i < 8; i++) {
            if (i == at) { n += (size_t)snprintf(t + n, sizeof t - n, "::"); i += len - 1; continue; }
            if (i == 6 && at == 0 && (len == 6 || (len == 5 && b[10] == 0xff && b[11] == 0xff))) {
                n += (size_t)snprintf(t + n, sizeof t - n, "%s%u.%u.%u.%u", n > 0 && t[n - 1] != ':' ? ":" : "", b[12], b[13], b[14], b[15]);
                break;
            }
            n += (size_t)snprintf(t + n, sizeof t - n, "%s%x", n > 0 && t[n - 1] != ':' ? ":" : "", (unsigned)(b[2 * i] << 8 | b[2 * i + 1]));
        }
    } else {
        errno = EAFNOSUPPORT;
        return NULL;
    }
    if (strlen(t) + 1 > (size_t)cap) { errno = ENOSPC; return NULL; }
    return strcpy(out, t);
}
