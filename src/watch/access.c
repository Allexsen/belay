#define _GNU_SOURCE
#include "watch/access.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <glob.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "belay/error.h"
#include "belay/json.h"
#include "belay/manifest.h"
#include "cli/delta.h"
#include "cli/state.h"
#include "watch/callrec.h"
#include "util/credpath.h"
#include "util/testpath.h"

#define SECRETS_MAX_SAID 64
#define RED "\xf0\x9f\x94\xb4"

int waccess_add(struct waccess *a, const char *path, size_t len) {
    for (size_t i = 0; i < a->n; i++)
        if (a->len[i] == len && memcmp(a->read[i], path, len) == 0) return 0;
    if (a->n == a->cap) {
        const size_t c = a->cap ? a->cap * 2 : 8;
        char **q = realloc(a->read, c * sizeof *q);
        if (q != NULL) a->read = q;
        size_t *ql = q != NULL ? realloc(a->len, c * sizeof *ql) : NULL;
        if (ql == NULL) return -1;
        a->len = ql;
        a->cap = c;
    }
    char *d = malloc(len + 1);
    if (d == NULL) return -1;
    memcpy(d, path, len);
    d[len] = '\0';
    a->read[a->n] = d;
    a->len[a->n++] = len;
    return 0;
}

void waccess_free(struct waccess *a) {
    for (size_t i = 0; i < a->n; i++) free(a->read[i]);
    free(a->read);
    free(a->len);
    for (size_t i = 0; i < a->n_conn; i++) {
        struct wconn *c = &a->conn[i];
        for (size_t k = 0; k < c->n_had; k++) { free(c->had[k].name); free(c->had[k].file); }
        free(c->had);
        free(c->host);
        free(c->prog);
    }
    free(a->conn);
    memset(a, 0, sizeof *a);
}

struct wconn *waccess_conn(struct waccess *a, const char *host, int port, const char *prog, bool name, bool blind) {
    for (size_t i = 0; i < a->n_conn; i++) {
        struct wconn *c = &a->conn[i];
        if (c->port != port || strcmp(c->host, host) != 0 || strcmp(c->prog, prog) != 0) continue;
        c->blind |= blind;
        return c;
    }
    struct wconn *q = realloc(a->conn, (a->n_conn + 1) * sizeof *q);
    if (q == NULL) return NULL;
    a->conn = q;
    struct wconn *c = &a->conn[a->n_conn];
    *c = (struct wconn){ .host = strdup(host), .prog = strdup(prog), .port = port, .name = name, .blind = blind };
    if (c->host == NULL || c->prog == NULL) { free(c->host); free(c->prog); return NULL; }
    a->n_conn++;
    return c;
}

int waccess_had(struct wconn *c, const char *name, const char *file) {
    for (size_t i = 0; i < c->n_had; i++)
        if (strcmp(c->had[i].name, name) == 0 && strcmp(c->had[i].file, file) == 0) return 0;
    struct whad *q = realloc(c->had, (c->n_had + 1) * sizeof *q);
    if (q == NULL) return -1;
    c->had = q;
    struct whad *h = &c->had[c->n_had];
    h->name = strdup(name);
    h->file = strdup(file);
    if (h->name == NULL || h->file == NULL) { free(h->name); free(h->file); return -1; }
    c->n_had++;
    return 0;
}

void access_host(struct wsb *b, const struct wconn *c) {
    const bool six = !c->name && strchr(c->host, ':') != NULL;
    wsb_f(b, "%s%s%s", six ? "[" : "", c->host, six ? "]" : "");
    if (!c->name || (c->port != 443 && c->port != 80)) wsb_f(b, ":%d", c->port);
}

static bool int_at(const struct jval *arr, size_t i, int64_t *out) {
    if (arr == NULL || arr->t != J_ARR || i >= arr->n || arr->kids[i].t != J_NUM || !arr->kids[i].integer) return false;
    *out = arr->kids[i].i;
    return true;
}

/* A word belay's recorder or hook wrote, read back: printable, or nothing */
static const char *plain(const struct jval *v) {
    if (v == NULL || v->t != J_STR || v->s_len == 0 || v->s_len > 512) return NULL;
    for (size_t i = 0; i < v->s_len; i++)
        if ((unsigned char)v->s[i] < 0x20 || v->s[i] == 0x7f) return NULL;
    return v->s;
}
static bool had_list(struct wconn *c, const struct jval *had) {
    for (size_t i = 0; had != NULL && had->t == J_ARR && i < had->n; i++) {
        const struct jval *h = &had->kids[i];
        const char *name = h->t == J_ARR && h->n == 2 ? plain(&h->kids[0]) : NULL, *file = name != NULL ? plain(&h->kids[1]) : NULL;
        if (file != NULL && waccess_had(c, name, file) == -1) return false;
    }
    return true;
}

/* BR-L2: at or below a directory of a package's own files */
static bool in_dependency(const char *path, size_t len) {
    static const char *const DEPS[] = { "node_modules", "site-packages" };
    for (size_t b = 0; b < len;) {
        const char *sl = memchr(path + b, '/', len - b);
        const size_t n = sl != NULL ? (size_t)(sl - path) - b : len - b;
        for (size_t i = 0; i < 2 && sl != NULL; i++)
            if (strlen(DEPS[i]) == n && memcmp(path + b, DEPS[i], n) == 0) return true;
        b += n + 1;
    }
    return false;
}

bool access_project_file(const char *path, size_t len) {
    return cred_path(path, len) && !in_dependency(path, len) && !py_test_file(path, len);
}

/* AC-2's of the home directory, in the order they are shown */
static const char *const HOME[] = { ".aws/credentials", ".git-credentials", ".kube/config", ".netrc" };

static const char *home_dir(char real[PATH_MAX]) {
    const char *home = getenv("HOME");
    return home != NULL && home[0] == '/' && realpath(home, real) != NULL && real[1] != '\0' ? real : NULL;
}

static bool is_key(const char *name) {
    const size_t n = strlen(name);
    return strncmp(name, "id_", 3) == 0 && !(n > 4 && strcmp(name + n - 4, ".pub") == 0) && strchr(name, '/') == NULL;
}

int access_home_files(struct waccess *a) {
    char real[PATH_MAX], path[PATH_MAX + 80], shown[PATH_MAX + 80];
    const char *home = home_dir(real);
    if (home == NULL) return 0;
    struct stat fs;
    for (size_t i = 0; i < sizeof HOME / sizeof HOME[0]; i++) {
        snprintf(path, sizeof path, "%s/%s", home, HOME[i]);
        snprintf(shown, sizeof shown, "~/%s", HOME[i]);
        if (stat(path, &fs) == 0 && S_ISREG(fs.st_mode) && waccess_add(a, shown, strlen(shown)) == -1) return -1;
    }
    glob_t g = { 0 };
    char *esc = malloc(2 * strlen(home) + 16);
    if (esc == NULL) return -1;
    size_t w = 0;
    for (const char *p = home; *p != '\0'; p++) {
        if (strchr("*?[]\\", *p) != NULL) esc[w++] = '\\';
        esc[w++] = *p;
    }
    memcpy(esc + w, "/.ssh/id_*", 11);
    int rc = 0;
    if (glob(esc, 0, NULL, &g) == 0)
        for (size_t i = 0; i < g.gl_pathc && rc == 0; i++) {
            const char *name = strrchr(g.gl_pathv[i], '/') + 1;
            if (!is_key(name) || stat(g.gl_pathv[i], &fs) == -1 || !S_ISREG(fs.st_mode)) continue;
            snprintf(shown, sizeof shown, "~/.ssh/%s", name);
            rc = waccess_add(a, shown, strlen(shown));
        }
    globfree(&g);
    free(esc);
    return rc;
}

bool access_name(const char *scope, const char *path, char *buf, size_t cap) {
    char real[PATH_MAX], home[PATH_MAX];
    struct stat fs;
    if (path[0] != '/' || realpath(path, real) == NULL || stat(real, &fs) == -1 || !S_ISREG(fs.st_mode)) return false;
    const size_t sl = strlen(scope);
    if (strncmp(real, scope, sl) == 0 && real[sl] == '/') {
        const char *rel = real + sl + 1;
        return access_project_file(rel, strlen(rel)) && (size_t)snprintf(buf, cap, "%s", rel) < cap;
    }
    if (home_dir(home) == NULL) return false;
    const size_t hl = strlen(home);
    if (strncmp(real, home, hl) != 0 || real[hl] != '/') return false;
    const char *rel = real + hl + 1;
    bool on = strncmp(rel, ".ssh/", 5) == 0 && is_key(rel + 5);
    for (size_t i = 0; i < sizeof HOME / sizeof HOME[0]; i++) on |= strcmp(rel, HOME[i]) == 0;
    return on && (size_t)snprintf(buf, cap, "~/%s", rel) < cap;
}

/* ---- the project's list ---- */

int access_list_write(struct state *st, struct ledger *l, long id) {
    struct manifest_file mf = { .temporary = false };
    struct belay_manifest_reader *r = NULL;
    static struct belay_entry e;
    struct wsb b = { 0 };
    size_t n = 0;
    int got = -1;
    if (manifest_acquire(st, id, &mf) == -1) return -1;
    if (belay_manifest_open(mf.path, &r) == 0) {
        while ((got = belay_manifest_next(r, &e)) == 1 && !b.bad && n < ACCESS_FILES_MAX) {
            if (e.type != BELAY_T_REG || memchr(e.path, '\0', e.path_len) != NULL || !access_project_file(e.path, e.path_len)) continue;
            wsb_f(&b, "%.*s", (int)e.path_len, e.path);
            wsb_f(&b, "%c", '\0');
            n++;
        }
        belay_manifest_close(r);
    }
    manifest_release(&mf);
    int rc = -1;
    if (got == -1) rc = -1;
    else if (b.bad) belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
    else rc = state_write_whole(l->dfd, "creds", b.p != NULL ? b.p : "", b.n, "creds");
    free(b.p);
    return rc;
}

int access_list_read(int wdfd, struct waccess *a) {
    const int fd = openat(wdfd, "creds", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd == -1) return errno == ENOENT ? 0 : -1;
    struct stat fs;
    int rc = -1;
    char *buf = NULL;
    if (fstat(fd, &fs) == 0 && S_ISREG(fs.st_mode) && fs.st_size <= (off_t)ACCESS_FILES_MAX * PATH_MAX &&
        (buf = malloc((size_t)fs.st_size + 1)) != NULL) {
        size_t n = 0;
        for (ssize_t k; n < (size_t)fs.st_size && (k = read(fd, buf + n, (size_t)fs.st_size - n)) > 0;) n += (size_t)k;
        rc = 0;
        for (size_t b = 0; b < n && rc == 0;) {
            const char *z = memchr(buf + b, '\0', n - b);
            if (z == NULL) break;
            const size_t len = (size_t)(z - (buf + b));
            if (len > 0) rc = waccess_add(a, buf + b, len);
            b += len + 1;
        }
    }
    free(buf);
    close(fd);
    return rc;
}

/* ---- what the recorders wrote ---- */

static void begun_name(const char *session, const char *call, char name[80]) {
    char ses[17], id[17];
    callrec_session(session, ses);
    callrec_session(call, id);
    snprintf(name, 80, "b-%s-%s", ses, id);
}

int access_begin(int wdfd, const char *session, const char *call, int64_t ns) {
    char name[80], path[96], text[32];
    begun_name(session, call, name);
    snprintf(path, sizeof path, "calls/%s", name);
    if (mkdirat(wdfd, "calls", 0700) == -1 && errno != EEXIST) return -1;
    const int fd = openat(wdfd, path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd == -1) return -1;
    const int n = snprintf(text, sizeof text, "%lld\n", (long long)ns);
    const bool ok = write(fd, text, (size_t)n) == n;
    close(fd);
    return ok ? 0 : -1;
}

static void net_name(const char *session, char path[64]) {
    char ses[17];
    callrec_session(session, ses);
    snprintf(path, 64, "calls/net-%s", ses);
}

bool access_net(int wdfd, const char *session) {
    char path[64];
    net_name(session, path);
    return faccessat(wdfd, path, F_OK, AT_SYMLINK_NOFOLLOW) == 0;
}

bool access_net_set(int wdfd, const char *session, bool on) {
    char path[64];
    net_name(session, path);
    if (!on) return unlinkat(wdfd, path, 0) == 0 || errno == ENOENT;
    if (mkdirat(wdfd, "calls", 0700) == -1 && errno != EEXIST) return false;
    /* made anew: a directory that takes no file now takes no call's either */
    if (unlinkat(wdfd, path, 0) == -1 && errno != ENOENT) return false;
    const int fd = openat(wdfd, path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd != -1) close(fd);
    return fd != -1;
}

static int64_t begun_at(int dfd, const char *name) {
    char text[32];
    const int fd = openat(dfd, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    const ssize_t n = fd == -1 ? 0 : read(fd, text, sizeof text - 1);
    if (fd != -1) close(fd);
    text[n > 0 ? n : 0] = '\0';
    return strtoll(text, NULL, 10);
}

int64_t access_end(int wdfd, const char *session, const char *call) {
    char name[80], path[96];
    begun_name(session, call, name);
    snprintf(path, sizeof path, "calls/%s", name);
    const int64_t ns = begun_at(wdfd, path);
    unlinkat(wdfd, path, 0);
    return ns;
}

#ifdef __linux__
/* One recorder's file: its connections are taken out of it. The line that
 * says when it began is one call's to claim (AC-11): an unclaimed file, n-...,
 * stays while an open call may be the one it was for; a claimed one, m-...,
 * until its recorder ends. *start: when it began, 0 when it says nothing. */
static void take_file(int calls, const char *name, int64_t oldest_open, int64_t *start, struct waccess *a) {
    *start = 0;
    const int fd = openat(calls, name, O_RDWR | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    struct stat fs;
    if (fd == -1) return;
    struct flock held = { .l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 1 << 30, .l_len = 1 };
    const bool alive = fcntl(fd, F_OFD_GETLK, &held) == 0 && held.l_type != F_UNLCK;       /* before the lock below: nothing more is written after */
    char *buf = NULL;
    size_t n = 0;
    if (flock(fd, LOCK_EX) == 0 && fstat(fd, &fs) == 0 && S_ISREG(fs.st_mode) && fs.st_size < (16 << 20) && (buf = malloc((size_t)fs.st_size + 1)) != NULL)
        for (ssize_t k; n < (size_t)fs.st_size && (k = read(fd, buf + n, (size_t)fs.st_size - n)) > 0;) n += (size_t)k;
    size_t keep = 0;
    for (size_t b = 0; b < n;) {
        const char *nl = memchr(buf + b, '\n', n - b);
        if (nl == NULL) break;
        const size_t len = (size_t)(nl - (buf + b));
        struct jval v;
        if (jsonr_parse(buf + b, len, &v) == 0) {
            const char *t = v.t == J_OBJ ? jstr(&v, "t") : "", *host = NULL, *prog = NULL;
            if (strcmp(t, "start") == 0) {
                *start = jint(&v, "ns", 0);
                if (b == 0) keep = len + 1;
            } else if (strcmp(t, "conn") == 0 && (host = plain(jget(&v, "host"))) != NULL && (prog = plain(jget(&v, "prog"))) != NULL) {
                struct wconn *c = waccess_conn(a, host, (int)jint(&v, "port", 0), prog, jint(&v, "name", 0) != 0, jint(&v, "blind", 0) != 0);
                if (c == NULL || !had_list(c, jget(&v, "had"))) a->conn_lost = true;
            }                                   /* "fail": no start, so its call finds none */
            jsonr_free(&v);
        } else {
            belay_err_clear();
        }
        b += len + 1;
    }
    if (!alive && (keep == 0 || name[0] == 'm' || oldest_open == 0 || *start < oldest_open)) unlinkat(calls, name, 0);
    else if (n > keep && ftruncate(fd, (off_t)keep) == -1) {}
    free(buf);
    close(fd);
}

/* One pass over the session's files; true when the call has claimed one. */
static bool take_pass(int calls, const char *ses, int64_t begun_ns, int64_t oldest, struct waccess *a) {
    DIR *d = fdopendir(openat(calls, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    char best[NAME_MAX + 1] = "";
    int64_t at = 0;
    for (const struct dirent *e; d != NULL && (e = readdir(d)) != NULL;) {
        if ((strncmp(e->d_name, "n-", 2) != 0 && strncmp(e->d_name, "m-", 2) != 0) || strncmp(e->d_name + 2, ses, 16) != 0) continue;
        int64_t start;
        /* the ending call's own may be the one: kept until it is claimed below */
        take_file(calls, e->d_name, begun_ns != 0 && (oldest == 0 || begun_ns < oldest) ? begun_ns - 1000000 : oldest, &start, a);
        if (e->d_name[0] == 'n' && begun_ns != 0 && start + 1000000 >= begun_ns && (at == 0 || start < at)) {   /* its clock is in milliseconds */
            at = start;
            snprintf(best, sizeof best, "%s", e->d_name);
        }
    }
    if (d != NULL) closedir(d);
    if (best[0] == '\0') return false;
    char to[NAME_MAX + 1];
    snprintf(to, sizeof to, "m%s", best + 1);
    if (renameat(calls, best, calls, to) == -1) return false;
    int64_t start;
    take_file(calls, to, 0, &start, a);         /* gone at once when its recorder is */
    return true;
}

void access_take(int wdfd, const char *session, const char *call, int64_t begun_ns, struct waccess *a) {
    const int calls = openat(wdfd, "calls", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    char mine[80], ses[17];
    begun_name(session, call != NULL ? call : "", mine);
    callrec_session(session, ses);
    DIR *d = calls == -1 ? NULL : fdopendir(openat(calls, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    int64_t oldest = 0;
    struct timespec now;
    clock_gettime(CLOCK_REALTIME, &now);
    for (const struct dirent *e; d != NULL && (e = readdir(d)) != NULL;) {
        if (strncmp(e->d_name, "b-", 2) != 0 || strcmp(e->d_name, mine) == 0) continue;
        const int64_t ns = begun_at(calls, e->d_name);
        if (ns < ((int64_t)now.tv_sec - 6 * 3600) * 1000000000) { unlinkat(calls, e->d_name, 0); continue; }      /* interrupted: no end came */
        if (strncmp(e->d_name + 2, ses, 16) == 0 && (oldest == 0 || ns < oldest)) oldest = ns;
    }
    if (d != NULL) closedir(d);
    /* a command sent to the background may only be starting: half a second for its recorder */
    bool got = calls != -1 && take_pass(calls, ses, begun_ns, oldest, a);
    for (int i = 0; begun_ns != 0 && !got && calls != -1 && i < 50; i++) {
        nanosleep(&(struct timespec){ 0, 10000000L }, NULL);
        got = take_pass(calls, ses, begun_ns, oldest, a);
    }
    if (begun_ns != 0 && !got) a->conn_lost = true;
    if (calls != -1) close(calls);
}
#else
void access_take(int wdfd, const char *session, const char *call, int64_t begun_ns, struct waccess *a) {
    (void)wdfd; (void)session; (void)call; (void)begun_ns; (void)a;
}
#endif

/* ---- the record's line ---- */

void access_body(struct wsb *b, const char *call, const struct waccess *a) {
    wsb_f(b, "\"call\":\"%s\",\"read\":[", call);
    size_t used = 0, kept = 0;
    for (; kept < a->n && kept < ACCESS_KEPT_MAX; kept++) {
        const size_t cap = (a->len[kept] + 2) / 3 * 4 + 1;
        if ((used += cap + 3) > WATCH_LINE_MAX / 2) break;
        char *b64 = malloc(cap);
        if (b64 == NULL || belay_base64_encode(b64, cap, a->read[kept], a->len[kept]) < 0) b->bad = true;
        else wsb_f(b, "%s\"%s\"", kept ? "," : "", b64);
        free(b64);
    }
    wsb_f(b, "],\"read_cut\":%zu,\"lost\":%d,\"net\":%d,", a->n - kept, a->lost, a->net);
    if (a->n_conn == 0 && !a->conn_lost) return;
    const size_t from = b->n;
    size_t i = 0;
    wsb_f(b, "\"conns\":[");
    for (; i < a->n_conn && b->n - from < WATCH_LINE_MAX / 4; i++) {
        const struct wconn *c = &a->conn[i];
        wsb_f(b, "%s[", i ? "," : "");
        wsb_json(b, c->host);
        wsb_f(b, ",%d,", c->port);
        wsb_json(b, c->prog);
        wsb_f(b, ",%d,%d,[", c->name, c->blind);
        for (size_t k = 0; k < c->n_had && k < 16; k++) {
            wsb_f(b, "%s[", k ? "," : "");
            wsb_json(b, c->had[k].name);
            wsb_f(b, ",");
            wsb_json(b, c->had[k].file);
            wsb_f(b, "]");
        }
        wsb_f(b, "]]");
    }
    wsb_f(b, "],\"conns_cut\":%zu,\"conns_lost\":%d,", a->n_conn - i, a->conn_lost);
}

/* "API_KEY, DB_PASS from .env and a private key from ~/.ssh/id_rsa": the ones `pick` takes; how many */
static size_t had_words(struct wsb *b, const struct wconn *c, const bool *pick) {
    size_t n = 0, more = 0;
    const char *file = NULL;
    for (size_t i = 0; i < c->n_had; i++) {
        if (pick != NULL && !pick[i]) continue;
        if (n++ >= 3) { more++; continue; }
        const bool same = file != NULL && strcmp(file, c->had[i].file) == 0;
        if (file != NULL && !same) wsb_f(b, " from %s and ", file);
        wsb_f(b, "%s%s", same ? ", " : "", c->had[i].name);
        file = c->had[i].file;
    }
    if (file != NULL) wsb_f(b, " from %s", file);
    if (more > 0) wsb_f(b, ", and %zu more", more);
    return n;
}

struct hear {
    const char *session;                /* NULL: every session */
    struct waccess *all;                /* the paths of the session's lines, and its connections */
    struct wsb *out;                    /* or: a line of the section for each, kept apart to be turned round */
    char **v;
    size_t n;
    bool bad, off;                      /* off: a line's session had its connections not recorded (AC-12) */
};

static int hear_line(void *ctx, const struct jval *line, const char *type) {
    struct hear *h = ctx;
    if (strcmp(type, "access") != 0) return 0;
    const char *session = jstr(line, "session");
    if (h->session != NULL && strcmp(session, h->session) != 0) return 0;
    const struct jval *rd = jget(line, "read");
    h->off |= jint(line, "net", 0) == 0;
    struct wsb b = { 0 };
    if (h->out != NULL) {
        char when[32];
        const time_t t = (time_t)(jint(line, "ns", 0) / 1000000000LL);
        struct tm tm;
        gmtime_r(&t, &tm);
        strftime(when, sizeof when, "%Y-%m-%dT%H:%M:%SZ", &tm);
        wsb_f(&b, "  %s  session %s", when, ledger_id_valid(session) ? session : "?");
        if (ledger_id_valid(jstr(line, "call"))) wsb_f(&b, "  call %s", jstr(line, "call"));
    }
    static char path[PATH_MAX + 8];
    size_t len, shown = 0;
    for (size_t i = 0; rd != NULL && rd->t == J_ARR && i < rd->n; i++) {
        if (rd->kids[i].t != J_STR || belay_base64_decode(path, sizeof path, &len, rd->kids[i].s) == -1) { belay_err_clear(); continue; }
        if (h->all != NULL && waccess_add(h->all, path, len) == -1) h->bad = true;
        if (h->out != NULL) {
            char *e = flag_shown(path, len);
            wsb_f(&b, "%s%s", shown++ ? ", " : "  read ", e != NULL ? e : "?");
            free(e);
        }
    }
    struct waccess here = { 0 }, *into = h->all != NULL ? h->all : &here;
    const struct jval *cs = jget(line, "conns");
    for (size_t i = 0; cs != NULL && cs->t == J_ARR && i < cs->n; i++) {
        const struct jval *k = &cs->kids[i];
        const char *host = k->t == J_ARR && k->n == 6 ? plain(&k->kids[0]) : NULL, *prog = host != NULL ? plain(&k->kids[2]) : NULL;
        int64_t port = 0, name = 0, blind = 0;
        if (prog == NULL || !int_at(k, 1, &port) || !int_at(k, 3, &name) || !int_at(k, 4, &blind)) continue;
        struct wconn *c = waccess_conn(into, host, (int)port, prog, name != 0, blind != 0);
        if (c == NULL || !had_list(c, &k->kids[5])) h->bad = true;
    }
    if (h->out != NULL) {
        const int64_t cut = jint(line, "read_cut", 0);
        if (cut > 0) wsb_f(&b, " and %lld more", (long long)cut);
        if (jint(line, "lost", 0) != 0) wsb_f(&b, "  not every read was recorded");
        for (size_t i = 0; i < here.n_conn; i++) {
            wsb_f(&b, "%s", i ? ", " : "  connection to ");
            access_host(&b, &here.conn[i]);
            wsb_f(&b, " (%s", here.conn[i].prog);
            if (here.conn[i].n_had > 0) { wsb_f(&b, "; had "); had_words(&b, &here.conn[i], NULL); }
            wsb_f(&b, ")%s", here.conn[i].blind ? " (not looked into)" : "");
        }
        if (jint(line, "conns_cut", 0) > 0) wsb_f(&b, " and %lld more", (long long)jint(line, "conns_cut", 0));
        if (jint(line, "conns_lost", 0) != 0) wsb_f(&b, "  connections not recorded");
        waccess_free(&here);
        char **q = realloc(h->v, (h->n + 1) * sizeof *q);
        if (q == NULL || b.bad) { free(b.p); h->bad = true; if (q != NULL) h->v = q; return 0; }
        h->v = q;
        h->v[h->n++] = b.p;
    }
    return 0;
}

/* AC-8's lines (`red`), then AC-7's (`noted`), for what `before`, the session's, does not have */
static void conn_lines(const struct waccess *before, const struct waccess *a, bool red, bool noted, struct wsb *out) {
    bool *told = calloc(a->n_conn + 1, sizeof *told);
    if (told == NULL) { out->bad = true; return; }
    for (size_t i = 0; i < a->n_conn; i++) {
        const struct wconn *c = &a->conn[i];
        bool pick[SECRETS_MAX_SAID] = { false }, any = false;
        for (size_t k = 0; k < c->n_had && k < SECRETS_MAX_SAID; k++) {
            bool said = false;
            for (size_t j = 0; j < before->n_conn + i; j++) {           /* the session's, and this call's before it */
                const struct wconn *o = j < before->n_conn ? &before->conn[j] : &a->conn[j - before->n_conn];
                for (size_t m = 0; strcmp(o->host, c->host) == 0 && m < o->n_had; m++)
                    said |= strcmp(o->had[m].name, c->had[k].name) == 0 && strcmp(o->had[m].file, c->had[k].file) == 0;
            }
            any |= pick[k] = !said;
        }
        if (!any) continue;
        told[i] = true;
        if (!red) continue;
        wsb_f(out, "belay: " RED " %s had ", c->prog);
        had_words(out, c, pick);
        wsb_f(out, " while connecting to ");
        access_host(out, c);
        wsb_f(out, "\n");
    }
    size_t n = 0;
    for (size_t i = 0; i < a->n_conn && noted; i++) {
        const struct wconn *c = &a->conn[i];
        bool said = false;
        for (size_t j = 0; j < before->n_conn; j++) said |= before->conn[j].port == c->port && strcmp(before->conn[j].host, c->host) == 0;
        for (size_t j = 0; j < a->n_conn; j++) said |= (told[j] || j < i) && a->conn[j].port == c->port && strcmp(a->conn[j].host, c->host) == 0;
        if (said || n++ >= 3) continue;
        wsb_f(out, "%s", n == 1 ? "belay: connection to " : ", ");
        access_host(out, c);
        wsb_f(out, " (%s)", c->prog);
    }
    if (n > 3) wsb_f(out, ", and %zu more", n - 3);
    if (n > 0) wsb_f(out, "\n");
    free(told);
}

int access_lines(const struct ledger *l, const char *session, const struct waccess *a, bool quiet, bool stop, struct wsb *out) {
    if (a->lost) wsb_f(out, "belay: " RED " not every read of this call was recorded\n");
    if (a->conn_lost) wsb_f(out, "belay: " RED " this call's connections were not recorded\n");
    if (a->n == 0 && a->n_conn == 0) return 0;
    char (*days)[11] = NULL;
    size_t n_days = 0;
    struct waccess before = { 0 };
    struct hear h = { .session = session, .all = &before };
    int rc = ledger_days(l, &days, &n_days);
    for (size_t i = 0; i < n_days && rc == 0; i++) rc = ledger_read(l, days[i], 0, hear_line, &h);
    free(days);
    size_t fresh = 0;
    for (size_t i = 0; i < a->n && rc == 0; i++) {
        const size_t was = before.n;
        if (waccess_add(&before, a->read[i], a->len[i]) == -1) { h.bad = true; break; }
        if (quiet || before.n == was) continue;                 /* SH-15; AC-3: said in this session */
        if (fresh++ >= 3) continue;
        char *e = flag_shown(a->read[i], a->len[i]);
        wsb_f(out, "%s%s", fresh == 1 ? "belay: read " : ", ", e != NULL ? e : "?");
        free(e);
    }
    if (fresh > 3) wsb_f(out, ", and %zu more", fresh - 3);
    if (fresh > 0) wsb_f(out, " (credentials)\n");
    if (rc == 0) conn_lines(&before, a, !(quiet && stop), true, out);
    waccess_free(&before);
    if (rc == 0 && h.bad) {
        belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
        rc = -1;
    }
    return rc;
}

int access_red(const struct ledger *l, const char *session, const char *day, long off, struct wsb *out) {
    char (*days)[11] = NULL;
    size_t n = 0;
    struct waccess all = { 0 }, none = { 0 };
    struct hear h = { .session = session, .all = &all };
    int rc = ledger_days(l, &days, &n);
    for (size_t i = 0; i < n && rc == 0; i++) {
        const int c = day != NULL ? strcmp(days[i], day) : i + 1 == n ? 0 : -1;
        if (c >= 0) rc = ledger_read(l, days[i], c == 0 && day != NULL ? off : 0, hear_line, &h);
    }
    free(days);
    if (rc == 0) conn_lines(&none, &all, true, false, out);
    waccess_free(&all);
    if (rc == 0 && h.bad) {
        belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
        rc = -1;
    }
    return rc;
}

int access_section(const struct ledger *l, char (*days)[11], size_t n_days, struct wsb *out) {
    struct hear h = { .out = out };
    int rc = 0;
    for (size_t i = 0; i < n_days && rc == 0; i++) rc = ledger_read(l, days[i], 0, hear_line, &h);
    if (rc == 0 && h.bad) {
        belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
        rc = -1;
    }
    if (rc == 0 && h.n > 0) {
        wsb_f(out, "\nreads and connections\n");
        for (size_t i = h.n; i-- > 0;) wsb_f(out, "%s\n", h.v[i]);
        if (h.off) wsb_f(out, "  connections: not recorded (off)\n");
    }
    for (size_t i = 0; i < h.n; i++) free(h.v[i]);
    free(h.v);
    return rc;
}
