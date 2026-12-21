#define _GNU_SOURCE
#include "watch/access.h"

#include <errno.h>
#include <fcntl.h>
#include <glob.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "belay/error.h"
#include "belay/json.h"
#include "belay/manifest.h"
#include "cli/delta.h"
#include "cli/state.h"
#include "util/credpath.h"
#include "util/testpath.h"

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
    memset(a, 0, sizeof *a);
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
    wsb_f(b, "],\"read_cut\":%zu,\"lost\":%d,", a->n - kept, a->lost);
}

struct hear {
    const char *session;                /* NULL: every session */
    struct waccess *all;                /* the paths of the session's lines */
    struct wsb *out;                    /* or: a line of the section for each, kept apart to be turned round */
    char **v;
    size_t n;
    bool bad;
};

static int hear_line(void *ctx, const struct jval *line, const char *type) {
    struct hear *h = ctx;
    if (strcmp(type, "access") != 0) return 0;
    const char *session = jstr(line, "session");
    if (h->session != NULL && strcmp(session, h->session) != 0) return 0;
    const struct jval *rd = jget(line, "read");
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
    if (h->out != NULL) {
        const int64_t cut = jint(line, "read_cut", 0);
        if (cut > 0) wsb_f(&b, " and %lld more", (long long)cut);
        if (jint(line, "lost", 0) != 0) wsb_f(&b, "  not every read was recorded");
        char **q = realloc(h->v, (h->n + 1) * sizeof *q);
        if (q == NULL || b.bad) { free(b.p); h->bad = true; if (q != NULL) h->v = q; return 0; }
        h->v = q;
        h->v[h->n++] = b.p;
    }
    return 0;
}

int access_lines(const struct ledger *l, const char *session, const struct waccess *a, struct wsb *out) {
    if (a->lost) wsb_f(out, "belay: " RED " not every read of this call was recorded\n");
    if (a->n == 0) return 0;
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
        if (before.n == was) continue;                          /* AC-3: said in this session */
        if (fresh++ >= 3) continue;
        char *e = flag_shown(a->read[i], a->len[i]);
        wsb_f(out, "%s%s", fresh == 1 ? "belay: read " : ", ", e != NULL ? e : "?");
        free(e);
    }
    if (fresh > 3) wsb_f(out, ", and %zu more", fresh - 3);
    if (fresh > 0) wsb_f(out, " (credentials)\n");
    waccess_free(&before);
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
        wsb_f(out, "  connections: not recorded (off)\n");
    }
    for (size_t i = 0; i < h.n; i++) free(h.v[i]);
    free(h.v);
    return rc;
}
