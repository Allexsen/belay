#define _GNU_SOURCE
#include "watch/secrets.h"

#include <ctype.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "belay/json.h"
#include "watch/access.h"
#include "watch/keys.h"
#include "watch/readwatch.h"

#define FILE_MAX_ (1u << 20)
#define VALUE_MAX 8192          /* AC-8a; its longest form, three times it, is well under what is read of a memory at once */

/* explicit_bzero and memrchr, which not every system has */
static void wipe(void *p, size_t n) { for (volatile char *q = p; n-- > 0;) *q++ = 0; }
static const char *last(const char *p, int c, size_t n) {
    while (n-- > 0) if (p[n] == (char)c) return p + n;
    return NULL;
}

static uint32_t word(const char *p) { uint32_t w; memcpy(&w, p, 4); return w; }
static uint32_t hash(uint32_t w) { return (w * 2654435761u) >> 16; }

static int form(struct secrets *s, const char *p, size_t n, size_t of) {
    if (n < 4) return 0;
    for (size_t i = 0; i < s->n_nd; i++)
        if (s->nd[i].of == of && s->nd[i].n == n && memcmp(s->nd[i].p, p, n) == 0) return 0;
    if (s->n_nd == s->cap_nd) {
        const size_t c = s->cap_nd ? s->cap_nd * 2 : 32;
        struct needle *q = realloc(s->nd, c * sizeof *q);
        if (q == NULL) return -1;
        s->nd = q;
        s->cap_nd = c;
    }
    char *d = malloc(n);
    if (d == NULL) return -1;
    memcpy(d, p, n);
    s->nd[s->n_nd++] = (struct needle){ d, n, of };
    return 0;
}

/* The value as it is, in base64 at each of the three places it can start in
 * a longer text, in hex, and URL-encoded. */
static int forms(struct secrets *s, const char *v, size_t n, size_t of) {
    int rc = form(s, v, n, of);
    char *b = malloc(4 * n + 16), *in = malloc(n + 4);
    if (b == NULL || in == NULL) rc = -1;
    for (size_t pad = 0; pad < 3 && rc == 0; pad++) {
        memset(in, 0, pad);
        memcpy(in + pad, v, n);
        if (belay_base64_encode(b, 4 * n + 16, in, pad + n) < 0) { rc = -1; break; }
        const size_t from = (pad * 8 + 5) / 6, to = (pad + n) * 8 / 6;
        rc = form(s, b + from, to - from, of);
        bool url = false;
        for (size_t i = from; i < to; i++) {
            if (b[i] == '+') { b[i] = '-'; url = true; }
            if (b[i] == '/') { b[i] = '_'; url = true; }
        }
        if (url && rc == 0) rc = form(s, b + from, to - from, of);
    }
    for (int up = 0; up < 2 && rc == 0; up++) {
        for (size_t i = 0; i < n; i++) snprintf(b + 2 * i, 3, up ? "%02X" : "%02x", (unsigned char)v[i]);
        rc = form(s, b, 2 * n, of);
    }
    if (rc == 0) {
        size_t w = 0;
        for (size_t i = 0; i < n; i++) {
            if (isalnum((unsigned char)v[i]) || strchr("-_.~", v[i]) != NULL) b[w++] = v[i];
            else { snprintf(b + w, 4, "%%%02X", (unsigned char)v[i]); w += 3; }
        }
        rc = form(s, b, w, of);
    }
    if (b != NULL) wipe(b, 4 * n + 16);
    if (in != NULL) wipe(in, n + 4);
    free(b);
    free(in);
    return rc;
}

/* `sure`: a key whatever its name. */
static int add(struct secrets *s, const char *file, const char *name, size_t nl, const char *v, size_t n, bool sure) {
    if (s->n == SECRETS_MAX || n > VALUE_MAX) return 0;
    struct secret *q = realloc(s->v, (s->n + 1) * sizeof *q);
    if (q == NULL) return -1;
    s->v = q;
    struct secret *t = &s->v[s->n];
    size_t w = 0;
    for (size_t i = 0; i < nl && w + 1 < sizeof t->name; i++)
        t->name[w++] = isalnum((unsigned char)name[i]) || strchr("_-. ", name[i]) != NULL ? name[i] : '?';
    t->name[w] = '\0';
    t->path = NULL;
    t->key = (sure || key_named(name, nl)) && !key_dummy(v, n);
    t->plain = s->n_nd;
    if ((t->file = strdup(file)) == NULL) return -1;
    return forms(s, v, n, s->n++);
}

/* An e-mail address: one `@`, then labels with dots between them, the last of letters */
static bool address(const char *v, size_t n) {
    const char *at = memchr(v, '@', n), *e = v + n;
    size_t label = 0, letters = 0, labels = 1;
    if (at == NULL || at == v) return false;
    for (const char *p = at + 1; p < e; p++) {
        if (*p == '.') {
            if (label == 0) return false;
            labels++;
            label = letters = 0;
        } else if (isalnum((unsigned char)*p) || *p == '-') {
            label++;
            letters += isalpha((unsigned char)*p) != 0;
        } else return false;
    }
    return labels > 1 && letters == label && label >= 2 && label <= 24;
}

/* AC-8a's line: what a secret looks like, and what only looks like one */
static bool secret_like(const char *v, size_t n) {
    bool up = false, low = false, dig = false, host = true, dot = false;
    if (n < 12 || v[0] == '/' || (n > 1 && (v[0] == '.' || v[0] == '~') && memchr(v, '/', n) != NULL)) return false;
    for (size_t i = 0; i < n; i++) {
        const unsigned char c = (unsigned char)v[i];
        if (c <= 0x20 || c == 0x7f) return false;
        up |= isupper(c) != 0;
        low |= islower(c) != 0;
        dig |= isdigit(c) != 0;
        dot |= c == '.';
        host &= isalnum(c) || c == '.' || c == '-' || c == ':';
    }
    if (host && dot) {          /* a name or an address, a port after it: its last label is a word or a number */
        size_t e = n;
        const char *colon = memchr(v, ':', n);
        if (colon != NULL) e = (size_t)(colon - v);
        size_t b = e;
        while (b > 0 && v[b - 1] != '.') b--;
        size_t letters = 0, digits = 0;
        for (size_t i = b; i < e; i++) { letters += isalpha((unsigned char)v[i]) != 0; digits += isdigit((unsigned char)v[i]) != 0; }
        if (e - b <= 12 && (letters == e - b || digits == e - b)) return false;
    }
    if (host && memchr(v, ':', n) != NULL) return false;                        /* localhost:5432 */
    if (address(v, n)) return false;
    return ((up || low) && dig) || (up && low && n >= 20);
}

static int value(struct secrets *s, const char *file, const char *name, size_t nl, const char *v, size_t n) {
    while (n > 0 && (v[n - 1] == ' ' || v[n - 1] == '\t' || v[n - 1] == '\r' || v[n - 1] == ',' || v[n - 1] == ';')) n--;
    if (n >= 2 && (v[0] == '"' || v[0] == '\'')) {
        const char *q = memchr(v + 1, v[0], n - 1);
        if (q != NULL) { n = (size_t)(q - v) - 1; v++; }
    } else {
        const char *h = memmem(v, n, " #", 2);                                  /* a comment after it */
        if (h != NULL) n = (size_t)(h - v);
        while (n > 0 && (v[n - 1] == ' ' || v[n - 1] == '\t')) n--;
    }
    const char *sch = memmem(v, n, "://", 3);
    if (sch != NULL) {                                                          /* a URL: its password */
        const char *u = sch + 3, *e = v + n;
        const char *sl = memchr(u, '/', (size_t)(e - u));
        const char *at = last(u, '@', (size_t)((sl != NULL ? sl : e) - u));
        const char *c = at != NULL ? memchr(u, ':', (size_t)(at - u)) : NULL;
        if (c == NULL || at - c - 1 < 12) return 0;
        return add(s, file, name, nl, c + 1, (size_t)(at - c) - 1, true);
    }
    return secret_like(v, n) ? add(s, file, name, nl, v, n, false) : 0;
}

/* The name of a line `NAME=value` or `NAME: value`: its length, 0 when it is none; *v: where the value begins. */
static size_t named(const char *p, const char *z, const char **v) {
    const char *n = p;
    while (n < z && (isalnum((unsigned char)*n) || *n == '_' || *n == '-' || *n == '.')) n++;
    const char *q = n;
    while (q < z && (*q == ' ' || *q == '\t')) q++;
    if (n == p || q == z || !(*q == '=' || (*q == ':' && q + 1 < z && (q[1] == ' ' || q[1] == '\t')))) return 0;
    for (q++; q < z && (*q == ' ' || *q == '\t');) q++;
    *v = q;
    return (size_t)(n - p);
}

/* A private key's body: the line that holds its middle, as the first ones are alike in many keys. A line ends at a `\n` written out
 * too, which a key in one line has. */
static size_t line_end(const char *p, size_t n) {
    return *p == '\n' || *p == '\r' ? 1 : *p == '\\' && n > 1 && (p[1] == 'n' || p[1] == 'r') ? 2 : 0;
}
static int private_key(struct secrets *s, const char *file, const char *name, size_t nl, const char *body, size_t len) {
    size_t b = 0, e = 0;
    for (size_t at = 0, end = 0; at < len; at = e + end) {
        for (b = e = at; e < len && (end = line_end(body + e, len - e)) == 0;) e++;
        if (e >= len / 2 && e > b) break;
    }
    const size_t n = e - b;
    return n >= 24 && memchr(body + b, '-', n) == NULL ? add(s, file, name, nl, body + b, n, true) : 0;
}

int secrets_text(struct secrets *s, const char *file, const char *buf, size_t len) {
    if (memchr(buf, '\0', len) != NULL) return 0;                               /* not text: a .p12 */
    int rc = 0;
    for (size_t i = 0; i < len && rc == 0;) {
        const char *nl = memchr(buf + i, '\n', len - i);
        const size_t e = nl != NULL ? (size_t)(nl - buf) : len;
        const char *p = buf + i, *z = buf + e;
        const char *key = memmem(p, (size_t)(z - p), "PRIVATE KEY-----", 16), *v;
        i = e + 1;
        while (p < z && (*p == ' ' || *p == '\t' || *p == '-')) p++;
        if (key != NULL) {                              /* its own block; what follows is read on: certificates, other names */
            const char *body = key + 16, *end = memmem(body, (size_t)(buf + len - body), "-----END", 8);
            if ((size_t)(z - p) > 7 && memcmp(p, "export ", 7) == 0) p += 7;
            const size_t k = named(p, z, &v);
            rc = private_key(s, file, k > 0 ? p : "a private key", k > 0 ? k : 13, body, (size_t)((end != NULL ? end : buf + len) - body));
            nl = end != NULL ? memchr(end, '\n', (size_t)(buf + len - end)) : NULL;
            i = nl != NULL ? (size_t)(nl - buf) + 1 : len;
            continue;
        }
        if (p == z || *p == '#' || *p == ';' || *p == '[') continue;
        if ((size_t)(z - p) > 7 && memcmp(p, "export ", 7) == 0) p += 7;
        const char *pw = memmem(p, (size_t)(z - p), "password ", 9);            /* .netrc */
        if (pw != NULL && memchr(p, '=', (size_t)(z - p)) == NULL) {
            const char *w = v = pw + 9;
            while (w < z && *w != ' ' && *w != '\t' && *w != '\r') w++;
            if (w - v >= 12) rc = add(s, file, "password", 8, v, (size_t)(w - v), true);
            continue;
        }
        const size_t k = named(p, z, &v);
        if (k > 0) {
            rc = value(s, file, p, k, v, (size_t)(z - v));
        } else if (memmem(p, (size_t)(z - p), "://", 3) != NULL) {              /* .git-credentials */
            rc = value(s, file, "password", 8, p, (size_t)(z - p));
        }
    }
    return rc;
}

int secrets_ready(struct secrets *s) {
    memset(s->head, 0, sizeof s->head);
    memset(s->seen, 0, sizeof s->seen);
    free(s->next);
    s->next = calloc(s->n_nd + 1, sizeof *s->next);
    if (s->next == NULL) return -1;
    for (size_t i = 0; i < s->n_nd; i++) {
        const uint32_t h = hash(word(s->nd[i].p));
        s->seen[h >> 3] |= (uint8_t)(1u << (h & 7));
        s->next[i + 1] = s->head[h & 0xfff];
        s->head[h & 0xfff] = (uint32_t)i + 1;
    }
    return 0;
}

void secrets_look(const struct secrets *s, const char *buf, size_t len, bool *found) {
    if (s->n_nd == 0 || len < 4) return;
    for (size_t i = 0; i + 4 <= len; i++) {
        const uint32_t h = hash(word(buf + i));
        if (!(s->seen[h >> 3] & (1u << (h & 7)))) continue;
        for (uint32_t k = s->head[h & 0xfff]; k != 0; k = s->next[k]) {
            const struct needle *d = &s->nd[k - 1];
            if (d->n <= len - i && !found[d->of] && memcmp(buf + i, d->p, d->n) == 0) found[d->of] = true;
        }
    }
}

size_t secrets_longest(const struct secrets *s) {
    size_t m = 0;
    for (size_t i = 0; i < s->n_nd; i++) m = s->nd[i].n > m ? s->nd[i].n : m;
    return m;
}

void secrets_free(struct secrets *s) {
    for (size_t i = 0; i < s->n_nd; i++) { wipe(s->nd[i].p, s->nd[i].n); free(s->nd[i].p); }
    for (size_t i = 0; i < s->n; i++) { free(s->v[i].file); free(s->v[i].path); }
    free(s->nd);
    free(s->v);
    free(s->next);
    memset(s, 0, sizeof *s);
}

static int load(struct secrets *s, int wdfd, const char *scope) {
    struct waccess f = { 0 };
    const char *home = getenv("HOME");
    char *buf = malloc(FILE_MAX_);
    int rc = buf == NULL || access_list_read(wdfd, &f) == -1 || access_home_files(&f) == -1 ? -1 : 0;
    for (size_t i = 0; i < f.n && rc == 0; i++) {
        char path[2 * PATH_MAX];
        const bool h = f.read[i][0] == '~' && f.read[i][1] == '/';
        snprintf(path, sizeof path, "%s/%s", h ? home : scope, h ? f.read[i] + 2 : f.read[i]);
        const int fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC | (h ? 0 : O_NOFOLLOW));
        struct stat fs;
        if (fd == -1) continue;                                 /* gone, or not ours to read: nor the command's */
        size_t n = 0;
        if (fstat(fd, &fs) == 0 && S_ISREG(fs.st_mode) && fs.st_size <= (off_t)FILE_MAX_)
            for (ssize_t k; n < FILE_MAX_ && (k = read(fd, buf + n, FILE_MAX_ - n)) > 0;) n += (size_t)k;
        close(fd);
        char *shown = n > 0 ? flag_shown(f.read[i], f.len[i]) : NULL;
        size_t j = s->n;
        if (n > 0) rc = shown == NULL ? -1 : secrets_text(s, shown, buf, n);
        for (; j < s->n && rc == 0; j++) if ((s->v[j].path = strndup(f.read[i], f.len[i])) == NULL) rc = -1;
        free(shown);
        wipe(buf, n);
    }
    free(buf);
    waccess_free(&f);
    return rc == 0 ? secrets_ready(s) : -1;
}

int secrets_load(struct secrets *s, int wdfd, const char *scope) {
    struct own_read own;
    readwatch_own_begin(&own, wdfd, "../..", NULL);     /* what belay reads is no command's (AC-2) */
    const int rc = load(s, wdfd, scope);
    readwatch_own_end(&own);
    return rc;
}
