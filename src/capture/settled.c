/* See settled.h. */
#define _GNU_SOURCE
#include "capture/settled.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "belay/belay.h"
#include "belay/hash.h"
#include "capture/ident.h"

#define HEAD "belay settled 1\nrules " BELAY_VERSION_STRING "\nof "
#define HEAD_LEN (sizeof HEAD - 1 + 64 + 1)
#define SETTLED_MAX (1u << 20)
#define FULL_RETRY 600          /* UN-K3a: seconds until room is looked for again */

void settled_left_out(struct settled *s, uint64_t size) {
    if (size > 0 && (s->left_out == 0 || size < s->left_out)) s->left_out = size;
}

static void feed(struct belay_sha256 *h, int dfd, const char *name) {
    struct stat st;
    int64_t v[4] = { -1, 0, 0, 0 };
    if (fstatat(dfd, name, &st, 0) == 0) {
        const struct ident i = ident_of_stat(&st);
        v[0] = (int64_t)i.dev;
        v[1] = (int64_t)i.ino;
        v[2] = i.mtime_ns;
        v[3] = i.ctime_ns;
    }
    belay_sha256_update(h, v, sizeof v);
}

/* The objects directory `dfd` as it is: an object that goes, loose or with
 * its pack, moves a time of the directory it was in. */
static void print_of(int dfd, char hex[65]) {
    struct belay_sha256 h;
    uint8_t d[BELAY_SHA256_DIGEST_LEN];
    belay_sha256_init(&h);
    feed(&h, dfd, ".");
    feed(&h, dfd, "pack");
    for (int b = 0; b < 256; b++) {
        char xx[3];
        snprintf(xx, sizeof xx, "%02x", b);
        feed(&h, dfd, xx);
    }
    belay_sha256_final(&h, d);
    belay_hex_encode(hex, d, sizeof d);
}

static bool inside(const char *path, const char *dir) {
    const size_t n = strlen(dir);
    return strcmp(dir, "/") == 0 || (strncmp(path, dir, n) == 0 && path[n] == '/');
}

void settled_repo(struct settled *s, const struct gitobj *g, const char *base, const char *scope) {
    char at[PATH_MAX], hex[65];
    if (g == NULL) return;
    if (!gitobj_objects(g, base, at) || strchr(at, '\n') != NULL) { s->bad = true; return; }
    if (scope != NULL && inside(at, scope)) return;
    print_of(gitobj_fd(g), hex);
    const size_t n = strlen(at) + 5 + 64 + 1 + 1;       /* "repo HEX PATH\n" */
    char line[PATH_MAX + 80];
    snprintf(line, sizeof line, "repo %s %s\n", hex, at);
    if (s->repos != NULL && strstr(s->repos, line) != NULL) return;
    char *q = s->repos_len + n + 1 > SETTLED_MAX ? NULL : realloc(s->repos, s->repos_len + n + 1);
    if (q == NULL) { s->bad = true; return; }
    memcpy(q + s->repos_len, line, n + 1);
    s->repos = q;
    s->repos_len += n;
}

void settled_free(struct settled *s) { free(s->repos); s->repos = NULL; }

void settled_write(const struct settled *s, int dfd) {
    char tmp[48];
    snprintf(tmp, sizeof tmp, ".tmp-%ld-settled", (long)getpid());
    unlinkat(dfd, "settled", 0);                /* first: what it said is of another capture */
    if (s->bad || s->failed || strlen(s->of) != 64) return;
    const int fd = openat(dfd, tmp, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    FILE *f = fd == -1 ? NULL : fdopen(fd, "w");
    if (f == NULL) {
        if (fd != -1) close(fd);
        return;
    }
    fprintf(f, HEAD "%s\nproof %d\nleft-out %" PRIu64 "\n%send\n", s->of, s->proof, s->left_out, s->repos != NULL ? s->repos : "");
    const bool ok = !ferror(f);
    if (fclose(f) != 0 || !ok || renameat(dfd, tmp, dfd, "settled") == -1) unlinkat(dfd, tmp, 0);
}

static char *whole(int dfd, const char *name, size_t max) {
    struct stat st;
    const int fd = openat(dfd, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    char *buf = NULL;
    if (fd != -1 && fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0 && (uint64_t)st.st_size <= max &&
        (buf = malloc((size_t)st.st_size + 1)) != NULL) {
        const ssize_t n = read(fd, buf, (size_t)st.st_size);
        if (n == st.st_size) buf[n] = '\0';
        else { free(buf); buf = NULL; }
    }
    if (fd != -1) close(fd);
    return buf;
}

/* A file left out for want of room: due when it would fit now, or when room
 * would be looked for (UN-K3a). */
static bool room_due(int dfd, uint64_t left_out, uint64_t total) {
    char *text = whole(dfd, "size", 32), *end = NULL;
    const bool known = text != NULL && text[0] >= '0' && text[0] <= '9';
    const uint64_t size = known ? strtoull(text, &end, 10) : 0;
    const bool whole_line = known && strcmp(end, "\n") == 0;
    free(text);
    if (!whole_line) return true;
    if (left_out == 0) return false;
    if (size + left_out <= total) return true;
    if (size <= total / 8 * 7) return false;
    struct stat tried;
    const time_t now = time(NULL);
    return fstatat(dfd, "full", &tried, AT_SYMLINK_NOFOLLOW) == -1 || tried.st_mtime > now || now - tried.st_mtime >= FULL_RETRY;
}

/* The file's text when it is of `of`, malloc'd; else NULL. */
static char *text_of(int dfd, const char *of) {
    char *text = whole(dfd, "settled", SETTLED_MAX + 256);
    if (text == NULL || strlen(of) != 64 || strncmp(text, HEAD, sizeof HEAD - 1) != 0 ||
        strncmp(text + sizeof HEAD - 1, of, 64) != 0 || text[HEAD_LEN - 1] != '\n') {
        free(text);
        return NULL;
    }
    return text;
}

bool settled_of(int dfd, const char *of) {
    char *text = text_of(dfd, of);
    const size_t n = text != NULL ? strlen(text) : 0;
    const bool ok = n > HEAD_LEN + 4 && strcmp(text + n - 5, "\nend\n") == 0;
    free(text);
    return ok;
}

bool settled_holds(int dfd, const char *of, uint64_t total, bool proof) {
    char *text = text_of(dfd, of), *p = text;
    bool ok = false;
    if (text == NULL) return false;
    p += HEAD_LEN;
    if (strncmp(p, proof ? "proof 1\n" : "proof 0\n", 8) != 0) goto done;
    p += 8;
    if (strncmp(p, "left-out ", 9) != 0 || p[9] < '0' || p[9] > '9') goto done;
    char *end;
    const uint64_t left_out = strtoull(p + 9, &end, 10);
    if (*end != '\n' || room_due(dfd, left_out, total)) goto done;
    for (p = end + 1; strncmp(p, "repo ", 5) == 0; p = end + 1) {
        if ((end = strchr(p, '\n')) == NULL || end - p < 5 + 64 + 2 || p[69] != ' ') goto done;
        *end = '\0';
        char now[65];
        const int fd = open(p + 70, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (fd == -1) goto done;
        print_of(fd, now);
        close(fd);
        if (strncmp(now, p + 5, 64) != 0) goto done;
    }
    ok = strcmp(p, "end\n") == 0;
done:
    free(text);
    return ok;
}
