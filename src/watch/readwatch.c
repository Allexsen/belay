#define _GNU_SOURCE
#include "watch/readwatch.h"

int readwatch_own_ms = 60 * 1000;

#ifndef __linux__

bool readwatch_here(void) { return false; }
int  readwatch_start(int wdfd, const char *scope, const char *session, const char *agent, const char *call) {
    (void)wdfd; (void)scope; (void)session; (void)agent; (void)call;
    return -1;
}
bool readwatch_stop(int wdfd, const char *call, struct waccess *a) { (void)wdfd; (void)call; (void)a; return false; }
void readwatch_stop_all(int wdfd, const char *session, const char *agent, struct waccess *a) {
    (void)wdfd; (void)session; (void)agent; (void)a;
}
void readwatch_own_begin(struct own_read *o, int dfd, const char *scopes, const char *path) {
    (void)o; (void)dfd; (void)scopes; (void)path;
}
void readwatch_own_end(struct own_read *o) { (void)o; }

#else

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "belay/hash.h"
#include "cli/state.h"

#define KEY_LEN     16
#define LIFE_S      (6 * 3600)      /* a call whose end never comes */
#define OWN_MAX     64
#define ANSWER_MS   1000
#define MASK        (IN_ACCESS | IN_CLOSE_NOWRITE | IN_ATTRIB | IN_DELETE_SELF | IN_MOVE_SELF)

bool readwatch_here(void) {
    const int fd = inotify_init1(IN_CLOEXEC);
    if (fd == -1) return false;
    close(fd);
    return true;
}

/* A call's id may hold a '/': its files are named by its hash. */
static void key_of(const char *call, char key[KEY_LEN + 1]) {
    struct belay_sha256 c;
    uint8_t d[BELAY_SHA256_DIGEST_LEN];
    belay_sha256_init(&c);
    belay_sha256_update(&c, call, strlen(call));
    belay_sha256_final(&c, d);
    for (int i = 0; i < KEY_LEN / 2; i++) snprintf(key + 2 * i, 3, "%02x", d[i]);
}

static int64_t mono_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static int put_file(int dfd, const char *name, const char *text, size_t len) {
    char tmp[KEY_LEN + 16];
    snprintf(tmp, sizeof tmp, ".%s", name);
    const int fd = openat(dfd, tmp, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd == -1) return -1;
    size_t w = 0;
    for (ssize_t k; w < len && (k = write(fd, text + w, len - w)) > 0;) w += (size_t)k;
    const bool ok = close(fd) == 0 && w == len;
    if (ok && renameat(dfd, tmp, dfd, name) == 0) return 0;
    unlinkat(dfd, tmp, 0);
    return -1;
}

static char *get_file(int dfd, const char *name, size_t *len) {
    const int fd = openat(dfd, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    struct stat fs;
    char *buf = NULL;
    size_t n = 0;
    if (fd != -1 && fstat(fd, &fs) == 0 && S_ISREG(fs.st_mode) && (buf = malloc((size_t)fs.st_size + 1)) != NULL) {
        for (ssize_t k; n < (size_t)fs.st_size && (k = read(fd, buf + n, (size_t)fs.st_size - n)) > 0;) n += (size_t)k;
        buf[n] = '\0';
    }
    if (fd != -1) close(fd);
    *len = n;
    return buf;
}

static int calls_dir(int wdfd, bool make) {
    if (make && mkdirat(wdfd, "calls", 0700) == -1 && errno != EEXIST) return -1;
    return openat(wdfd, "calls", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
}

/* ---- the process that holds the marks ---- */

struct marks {
    int ino, dir_wd;
    char scope[PATH_MAX], home[PATH_MAX];
    struct waccess files;               /* what is marked, in the order it is shown */
    int *wd;
    bool *read;
    bool lost;
    struct { char name[40]; int64_t until; } own[OWN_MAX];      /* belay's readings under way */
    size_t n_own;
};

static bool own_name(const char *name) { return strncmp(name, "own-", 4) == 0 && strlen(name) < 40; }

static bool own_alive(const char *name) {
    const long pid = strtol(name + 4, NULL, 10);
    return pid > 0 && (kill((pid_t)pid, 0) == 0 || errno == EPERM);
}

static void own_mark(struct marks *m, const char *name, bool there) {
    size_t i = 0;
    while (i < m->n_own && strcmp(m->own[i].name, name) != 0) i++;
    if (!there) {
        if (i < m->n_own) m->own[i] = m->own[--m->n_own];
        return;
    }
    if (i == OWN_MAX) return;
    if (i == m->n_own) snprintf(m->own[m->n_own++].name, sizeof m->own[i].name, "%s", name);
    m->own[i].until = mono_ms() + readwatch_own_ms;
}

/* Whether belay is reading, as of the event looked at. A reading's end comes
 * in the same queue; one that is long past its time goes on while its process
 * is there, and has none when that was killed. */
static bool own_now(struct marks *m) {
    for (size_t i = m->n_own; i-- > 0;) {
        if (mono_ms() < m->own[i].until) continue;
        own_mark(m, m->own[i].name, own_alive(m->own[i].name));
    }
    return m->n_own > 0;
}

/* The readings under way when the marks are set; what a killed one left goes. */
static void own_there(struct marks *m, int calls) {
    DIR *d = fdopendir(openat(calls, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    for (const struct dirent *e; d != NULL && (e = readdir(d)) != NULL;) {
        struct stat fs;
        if (!own_name(e->d_name) || fstatat(calls, e->d_name, &fs, AT_SYMLINK_NOFOLLOW) == -1) continue;
        if (!own_alive(e->d_name) && time(NULL) - fs.st_mtime > readwatch_own_ms / 1000) unlinkat(calls, e->d_name, 0);
        else own_mark(m, e->d_name, true);
    }
    if (d != NULL) closedir(d);
}

static void mark(struct marks *m, size_t i) {
    char path[2 * PATH_MAX];
    const char *p = m->files.read[i];
    const bool home = p[0] == '~' && p[1] == '/';
    snprintf(path, sizeof path, "%s/%s", home ? m->home : m->scope, home ? p + 2 : p);
    m->wd[i] = inotify_add_watch(m->ino, path, MASK | (home ? 0 : IN_DONT_FOLLOW));
    if (m->wd[i] == -1 && errno != ENOENT && errno != ENOTDIR && errno != EACCES) m->lost = true;
}

/* The agent's own process: the nearest one above that is no shell. */
static pid_t agent_pid(void) {
    pid_t p = getppid();
    for (int i = 0; i < 6 && p > 1; i++) {
        char path[64], buf[512];
        snprintf(path, sizeof path, "/proc/%ld/stat", (long)p);
        const int fd = open(path, O_RDONLY | O_CLOEXEC);
        const ssize_t n = fd == -1 ? -1 : read(fd, buf, sizeof buf - 1);
        if (fd != -1) close(fd);
        if (n <= 0) return -1;
        buf[n] = '\0';
        char *open_p = strchr(buf, '('), *close_p = strrchr(buf, ')');
        if (open_p == NULL || close_p == NULL) return -1;
        *close_p = '\0';
        const char *comm = open_p + 1;
        if (strcmp(comm, "sh") != 0 && strcmp(comm, "bash") != 0 && strcmp(comm, "dash") != 0 && strcmp(comm, "zsh") != 0 &&
            strcmp(comm, "busybox") != 0 && strcmp(comm, "ash") != 0)
            return p;
        long up = 0;
        if (sscanf(close_p + 1, " %*c %ld", &up) != 1) return -1;
        p = (pid_t)up;
    }
    return -1;
}

static void answer(struct marks *m, int calls, const char *key) {
    char name[KEY_LEN + 8];
    size_t cap = 2, n = 0;
    for (size_t i = 0; i < m->files.n; i++) cap += m->read[i] ? m->files.len[i] + 1 : 0;
    char *text = malloc(cap);
    if (text != NULL) {
        text[n++] = m->lost ? '1' : '0';
        for (size_t i = 0; i < m->files.n; i++)
            if (m->read[i]) {
                memcpy(text + n, m->files.read[i], m->files.len[i] + 1);
                n += m->files.len[i] + 1;
            }
        snprintf(name, sizeof name, "r-%s", key);
        put_file(calls, name, text, n);
    }
    free(text);
    snprintf(name, sizeof name, "w-%s", key);
    unlinkat(calls, name, 0);
    snprintf(name, sizeof name, "s-%s", key);
    unlinkat(calls, name, 0);
}

static void hold(struct marks *m, int calls, const char *key, int agent, int ready) {
    char stop[KEY_LEN + 8];
    snprintf(stop, sizeof stop, "s-%s", key);
    const int64_t end = mono_ms() + (int64_t)LIFE_S * 1000;
    if (write(ready, "1", 1) != 1) _exit(0);
    close(ready);
    for (;;) {
        struct pollfd p[2] = { { m->ino, POLLIN, 0 }, { agent, POLLIN, 0 } };
        const int64_t left = end - mono_ms();
        const int r = left <= 0 ? 0 : poll(p, agent == -1 ? 1 : 2, left > 60000 ? 60000 : (int)left);
        if (left <= 0 || (r > 0 && agent != -1 && p[1].revents != 0 && p[0].revents == 0)) break;     /* the agent is gone */
        if (r <= 0) continue;
        _Alignas(struct inotify_event) char buf[16384];
        const ssize_t n = read(m->ino, buf, sizeof buf);
        for (ssize_t b = 0; n > 0 && b < n;) {
            const struct inotify_event *e = (const void *)(buf + b);
            b += (ssize_t)(sizeof *e + e->len);
            if (e->mask & IN_Q_OVERFLOW) { m->lost = true; continue; }
            if (e->wd == m->dir_wd) {
                if (e->len > 0 && own_name(e->name)) own_mark(m, e->name, (e->mask & IN_CREATE) != 0);
                if (e->len > 0 && (e->mask & (IN_CREATE | IN_MOVED_TO)) && strcmp(e->name, stop) == 0) {
                    answer(m, calls, key);
                    _exit(0);
                }
                continue;
            }
            const bool own = own_now(m);
            for (size_t i = 0; i < m->files.n; i++) {
                if (m->wd[i] != e->wd) continue;
                if (!own && (e->mask & (IN_ACCESS | IN_CLOSE_NOWRITE))) m->read[i] = true;
                /* another file may be at its name now (written beside it and renamed): marked too */
                if (e->mask & (IN_ATTRIB | IN_DELETE_SELF | IN_MOVE_SELF)) mark(m, i);
            }
        }
    }
    char name[KEY_LEN + 8];
    snprintf(name, sizeof name, "w-%s", key);
    unlinkat(calls, name, 0);
    _exit(0);
}

int readwatch_start(int wdfd, const char *scope, const char *session, const char *agent, const char *call) {
    static struct marks m;
    memset(&m, 0, sizeof m);
    m.ino = -1;
    char key[KEY_LEN + 1], name[KEY_LEN + 8], self[64];
    int rc = -1, ready[2] = { -1, -1 }, apfd = -1;
    const int calls = calls_dir(wdfd, true);
    const char *home = getenv("HOME");
    snprintf(m.scope, sizeof m.scope, "%s", scope);
    snprintf(m.home, sizeof m.home, "%s", home != NULL ? home : "");
    key_of(call, key);
    if (calls == -1 || access_list_read(wdfd, &m.files) == -1 || access_home_files(&m.files) == -1) goto out;
    if (m.files.n == 0) { rc = 0; goto out; }           /* nothing to mark: nothing can be read */
    m.wd = malloc(m.files.n * sizeof *m.wd);
    m.read = calloc(m.files.n, sizeof *m.read);
    m.ino = inotify_init1(IN_CLOEXEC | IN_NONBLOCK);
    if (m.wd == NULL || m.read == NULL || m.ino == -1 || pipe2(ready, O_CLOEXEC) == -1) goto out;
    snprintf(self, sizeof self, "/proc/self/fd/%d", calls);
    if ((m.dir_wd = inotify_add_watch(m.ino, self, IN_CREATE | IN_DELETE | IN_MOVED_TO)) == -1) goto out;
    own_there(&m, calls);                               /* after the directory's mark: none begins unseen */
    for (size_t i = 0; i < m.files.n; i++) mark(&m, i);
    const pid_t ap = agent_pid();
    if (ap > 0) apfd = (int)syscall(SYS_pidfd_open, ap, 0);
    fflush(NULL);
    const pid_t pid = fork();
    if (pid == 0) {
        const pid_t two = fork();
        if (two != 0) {
            if (two > 0) {
                char who[2 * WATCH_ID_MAX + 64];
                snprintf(who, sizeof who, "session %s\nagent %s\npid %ld\n", session, agent, (long)two);
                snprintf(name, sizeof name, "w-%s", key);
                if (put_file(calls, name, who, strlen(who)) == -1) { kill(two, SIGKILL); _exit(1); }
            }
            _exit(two > 0 ? 0 : 1);
        }
        setsid();
        const int null = open("/dev/null", O_RDWR | O_CLOEXEC);
        for (int i = 0; i < 3; i++) if (null != -1) dup2(null, i);
        signal(SIGPIPE, SIG_IGN);
        if (chdir("/") == -1) {}
        hold(&m, calls, key, apfd, ready[1]);
    }
    close(ready[1]);
    ready[1] = -1;
    int st = -1;
    char c;
    if (pid > 0) while (waitpid(pid, &st, 0) == -1 && errno == EINTR) {}
    if (pid > 0 && WIFEXITED(st) && WEXITSTATUS(st) == 0) rc = read(ready[0], &c, 1) == 1 ? 0 : -1;
out:
    if (ready[0] != -1) close(ready[0]);
    if (ready[1] != -1) close(ready[1]);
    if (apfd != -1) close(apfd);
    if (m.ino != -1) close(m.ino);
    if (calls != -1) close(calls);
    waccess_free(&m.files);
    free(m.wd);
    free(m.read);
    return rc;
}

/* ---- the call's end ---- */

static void stop_key(int calls, const char *key, struct waccess *a) {
    char w[KEY_LEN + 8], s[KEY_LEN + 8], r[KEY_LEN + 8];
    snprintf(w, sizeof w, "w-%s", key);
    snprintf(s, sizeof s, "s-%s", key);
    snprintf(r, sizeof r, "r-%s", key);
    const int fd = openat(calls, s, O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd != -1) close(fd);
    char *text = NULL;
    size_t len = 0;
    for (const int64_t until = mono_ms() + ANSWER_MS; fd != -1 && (text = get_file(calls, r, &len)) == NULL && mono_ms() < until;)
        nanosleep(&(struct timespec){ 0, 200000L }, NULL);
    a->lost |= text == NULL || len == 0 || text[0] != '0';
    for (size_t b = 1; text != NULL && b < len;) {
        const size_t n = strlen(text + b);
        if (n > 0 && waccess_add(a, text + b, n) == -1) a->lost = true;
        b += n + 1;
    }
    free(text);
    unlinkat(calls, r, 0);
    unlinkat(calls, s, 0);
    unlinkat(calls, w, 0);
}

bool readwatch_stop(int wdfd, const char *call, struct waccess *a) {
    const int calls = calls_dir(wdfd, false);
    if (calls == -1) return false;
    char key[KEY_LEN + 1], w[KEY_LEN + 8];
    key_of(call, key);
    snprintf(w, sizeof w, "w-%s", key);
    const bool had = faccessat(calls, w, F_OK, AT_SYMLINK_NOFOLLOW) == 0;
    if (had) stop_key(calls, key, a);
    close(calls);
    return had;
}

void readwatch_stop_all(int wdfd, const char *session, const char *agent, struct waccess *a) {
    const int calls = calls_dir(wdfd, false);
    DIR *d = calls == -1 ? NULL : fdopendir(dup(calls));
    char keys[64][KEY_LEN + 1];
    size_t n = 0;
    for (const struct dirent *e; d != NULL && n < 64 && (e = readdir(d)) != NULL;) {
        if (strncmp(e->d_name, "w-", 2) != 0 || strlen(e->d_name) != 2 + KEY_LEN) continue;
        size_t len;
        char *who = get_file(calls, e->d_name, &len), want[2 * WATCH_ID_MAX + 32];
        snprintf(want, sizeof want, "session %s\nagent %s%s", session, agent != NULL ? agent : "", agent != NULL ? "\n" : "");
        if (who != NULL && strncmp(who, want, strlen(want)) == 0) snprintf(keys[n++], KEY_LEN + 1, "%s", e->d_name + 2);
        free(who);
    }
    if (d != NULL) closedir(d);
    for (size_t i = 0; i < n; i++) stop_key(calls, keys[i], a);
    if (calls != -1) close(calls);
}

/* ---- belay's own reading ---- */

/* Whether the project of the scope directory `sfd` is `path`, in it or around it. */
static bool own_theirs(int sfd, const char *path) {
    size_t n = 0;
    char *have = get_file(sfd, "scope", &n);            /* the path, or the path and a marker after it (state.c) */
    const size_t pl = strlen(path);
    bool yes = false;
    if (have != NULL) {
        have[strcspn(have, "\n")] = '\0';
        char *mark = strstr(have, STATE_SCOPE_MARK_HEAD);
        if (mark != NULL) *mark = '\0';
        const size_t hl = strlen(have), both = hl < pl ? hl : pl;
        const char *longer = hl < pl ? path : have;
        yes = both > 0 && memcmp(have, path, both) == 0 && (hl == pl || longer[both] == '/' || longer[both - 1] == '/');
    }
    free(have);
    return yes;
}

static void own_each(const struct own_read *o, const char *path, bool begins) {
    DIR *d = o->scopes == -1 ? NULL : fdopendir(openat(o->scopes, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    for (const struct dirent *e; d != NULL && (e = readdir(d)) != NULL;) {
        if (e->d_name[0] == '.') continue;
        const int sfd = openat(o->scopes, e->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        const int wfd = sfd == -1 ? -1 : openat(sfd, "watch", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        const int calls = wfd == -1 ? -1 : calls_dir(wfd, false);
        if (calls != -1 && !begins) {
            unlinkat(calls, o->name, 0);
        } else if (calls != -1 && (path == NULL || own_theirs(sfd, path))) {
            const int fd = openat(calls, o->name, O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
            if (fd != -1) close(fd);
        }
        if (calls != -1) close(calls);
        if (wfd != -1) close(wfd);
        if (sfd != -1) close(sfd);
    }
    if (d != NULL) closedir(d);
}

void readwatch_own_begin(struct own_read *o, int dfd, const char *scopes, const char *path) {
    static unsigned n;
    snprintf(o->name, sizeof o->name, "own-%ld-%u", (long)getpid(), ++n);
    o->scopes = openat(dfd, scopes, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    own_each(o, path, true);
}

void readwatch_own_end(struct own_read *o) {
    own_each(o, NULL, false);
    if (o->scopes != -1) close(o->scopes);
    o->scopes = -1;
}

#endif
