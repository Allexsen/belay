#define _GNU_SOURCE
#include "watch/callrec.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* A name at `at`, its labels joined by dots, compression followed; the byte
 * after it in the message, or 0. What is not a letter, digit, '-', '_' or
 * '.' makes it no name. */
static size_t dns_name(const uint8_t *p, size_t n, size_t at, char *out, size_t cap) {
    size_t w = 0, end = 0;
    for (int hops = 0; at < n && hops < 40; hops++) {
        const size_t l = p[at];
        if (l == 0) {
            if (out != NULL) out[w] = '\0';
            return end != 0 ? end : at + 1;
        }
        if ((l & 0xc0) == 0xc0) {
            if (at + 1 >= n) return 0;
            if (end == 0) end = at + 2;
            at = ((l & 0x3f) << 8) | p[at + 1];
            continue;
        }
        if (l > 63 || at + 1 + l > n) return 0;
        if (out != NULL) {
            if (w + l + 2 > cap) return 0;
            if (w > 0) out[w++] = '.';
            for (size_t i = 0; i < l; i++) {
                const uint8_t c = p[at + 1 + i];
                if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_')) return 0;
                out[w++] = (char)(c >= 'A' && c <= 'Z' ? c + 32 : c);
            }
        }
        at += 1 + l;
    }
    return 0;
}

void dns_answers(const uint8_t *p, size_t n, dns_fn fn, void *ctx) {
    char name[256];
    if (n < 12 || !(p[2] & 0x80) || ((p[4] << 8) | p[5]) != 1) return;       /* an answer, to one question */
    size_t at = dns_name(p, n, 12, name, sizeof name);
    if (at == 0 || name[0] == '\0' || at + 4 > n) return;
    at += 4;
    for (int k = (p[6] << 8) | p[7]; k > 0; k--) {
        if ((at = dns_name(p, n, at, NULL, 0)) == 0 || at + 10 > n) return;
        const int type = (p[at] << 8) | p[at + 1];
        const size_t len = (size_t)((p[at + 8] << 8) | p[at + 9]);
        at += 10;
        if (at + len > n) return;
        if ((type == 1 && len == 4) || (type == 28 && len == 16)) fn(ctx, name, p + at, len);
        at += len;
    }
}

void callrec_session(const char *session, char out[17]) {
    uint64_t h = 1469598103934665603u;
    for (const char *p = session; *p != '\0'; p++) h = (h ^ (uint8_t)*p) * 1099511628211u;
    snprintf(out, 17, "%016llx", (unsigned long long)h);
}

#ifndef __linux__

bool callrec_here(void) { return false; }
_Noreturn void callrec_run(const char *scope, const char *session, char **all, int n, int cmd) {
    (void)scope; (void)session; (void)n;
    char **argv = all + cmd;
    execvp(argv[0], argv);
    fprintf(stderr, "%s: %s\n", argv[0], strerror(errno));
    _exit(errno == ENOENT ? 127 : 126);
}

#else

#include <arpa/inet.h>
#include <dirent.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <poll.h>
#include <signal.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>

#include "belay/error.h"
#include "cli/state.h"
#include "watch/secrets.h"
#include "watch/watch.h"

#ifndef SECCOMP_USER_NOTIF_FLAG_CONTINUE
#define SECCOMP_USER_NOTIF_FLAG_CONTINUE (1UL << 0)
#endif
#ifndef SYS_pidfd_open
#define SYS_pidfd_open 434
#endif
#ifndef SYS_pidfd_getfd
#define SYS_pidfd_getfd 438
#endif
#if defined(__x86_64__)
#define ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define ARCH AUDIT_ARCH_AARCH64
#else
#define ARCH 0
#endif

#ifndef SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV
#define SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV (1UL << 5)
#endif
#ifndef SECCOMP_IOCTL_NOTIF_SET_FLAGS
#define SECCOMP_IOCTL_NOTIF_SET_FLAGS SECCOMP_IOW(4, __u64)
#endif
#define SYNC_WAKE_UP (1UL << 0)            /* SECCOMP_USER_NOTIF_FD_SYNC_WAKE_UP, Linux 6.6 */
#define FILTER_FLAGS (SECCOMP_FILTER_FLAG_NEW_LISTENER | SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV)

#define CHUNK       (1u << 20)
#define LOOK_MAX    ((size_t)512 << 20)     /* AC-8b */
#define LOOK_MS     250
#define LOOK_ALL_MS 500                    /* of one process; then a tenth of its time */
#define LOOKUPS     32
#define NAMES       512
#define SEEN        1024

bool callrec_here(void) {
    if (ARCH == 0) return false;
    if (syscall(SYS_pidfd_getfd, -1, 0, 0) == -1 && errno == ENOSYS) return false;
    /* no filter given: EFAULT when the flags are known, EINVAL when one is not */
    return syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, FILTER_FLAGS, NULL) == -1 && errno == EFAULT;
}

/* ---- the filter, and its listener handed over ---- */

static int send_fd(int s, int fd) {
    char c = fd == -1 ? 'n' : 'y';
    _Alignas(struct cmsghdr) char b[CMSG_SPACE(sizeof(int))] = { 0 };
    struct iovec i = { &c, 1 };
    struct msghdr m = { .msg_iov = &i, .msg_iovlen = 1 };
    if (fd != -1) {
        m.msg_control = b;
        m.msg_controllen = sizeof b;
        struct cmsghdr *h = CMSG_FIRSTHDR(&m);
        h->cmsg_level = SOL_SOCKET;
        h->cmsg_type = SCM_RIGHTS;
        h->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(h), &fd, sizeof fd);
    }
    return sendmsg(s, &m, MSG_NOSIGNAL) == 1 ? 0 : -1;
}

static int recv_fd(int s) {
    char c;
    _Alignas(struct cmsghdr) char b[CMSG_SPACE(sizeof(int))] = { 0 };
    struct iovec i = { &c, 1 };
    struct msghdr m = { .msg_iov = &i, .msg_iovlen = 1, .msg_control = b, .msg_controllen = sizeof b };
    ssize_t k;
    while ((k = recvmsg(s, &m, MSG_CMSG_CLOEXEC)) == -1 && errno == EINTR) {}
    const struct cmsghdr *h = k == 1 && c == 'y' ? CMSG_FIRSTHDR(&m) : NULL;
    int fd = -1;
    if (h != NULL && h->cmsg_type == SCM_RIGHTS) memcpy(&fd, CMSG_DATA(h), sizeof fd);
    return fd;
}

static int filter(void) {
#define FIELD(f) (uint32_t)offsetof(struct seccomp_data, f)
#define ARG(i, hi) (uint32_t)(offsetof(struct seccomp_data, args) + 8 * (i) + ((hi) ? 4 : 0))
    struct sock_filter f[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, FIELD(arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ARCH, 0, 8),            /* another ABI: let go */
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, FIELD(nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_connect, 7, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_sendto, 1, 0),     /* the 5th argument of either: an address */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_recvfrom, 0, 4),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, ARG(4, false)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 3),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, ARG(4, true)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF),
    };
    struct sock_fprog p = { sizeof f / sizeof *f, f };
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == -1) return -1;
    return (int)syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, FILTER_FLAGS, &p);
}

/* ---- the call's file ---- */

struct rec {
    int spool;                          /* `calls/n-...`; -1: none */
    struct secrets sec;
    struct { uint8_t addr[16]; size_t len; char name[256]; } names[NAMES];
    size_t n_names;
    uint64_t seen[SEEN];                /* what was written, by its hash: each once a call */
    size_t n_seen;
    struct lookup { pid_t pid; uint64_t prog; int64_t ms, spent; bool found[SECRETS_MAX]; } last[LOOKUPS];
    unsigned turn;
    char *chunk;
};

static int64_t ms_now(clockid_t c) {
    struct timespec t;
    clock_gettime(c, &t);
    return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static void put(struct rec *r, const char *p, size_t n) {
    if (r->spool == -1 || flock(r->spool, LOCK_EX) == -1) return;
    for (ssize_t k; n > 0 && (k = write(r->spool, p, n)) > 0;) { p += k; n -= (size_t)k; }
    flock(r->spool, LOCK_UN);
}

/* ---- what a stopped process holds ---- */

static ssize_t peek(pid_t pid, uint64_t at, void *buf, size_t n) {
    struct iovec l = { buf, n }, x = { (void *)(uintptr_t)at, n };
    return process_vm_readv(pid, &l, 1, &x, 1, 0);
}

static size_t proc_file(pid_t pid, const char *name, char *buf, size_t cap) {
    char p[64];
    snprintf(p, sizeof p, "/proc/%ld/%s", (long)pid, name);
    const int fd = open(p, O_RDONLY | O_CLOEXEC);
    size_t n = 0;
    if (fd == -1) return 0;
    for (ssize_t k; n < cap && (k = read(fd, buf + n, cap - n)) > 0;) n += (size_t)k;
    close(fd);
    return n;
}

/* Where a process's arguments begin, above its stack's frames and below its
 * environment; 0 when it cannot be known. */
static uint64_t args_at(pid_t pid) {
    char b[2048];
    const size_t n = proc_file(pid, "stat", b, sizeof b - 1);
    b[n] = '\0';
    const char *p = strrchr(b, ')');
    for (int f = 2; p != NULL && f < 48; f++) p = strchr(p + 1, ' ');         /* arg_start is the 48th field */
    return p != NULL ? strtoull(p, NULL, 10) : 0;
}

/* AC-8: the program's arguments, and its writable memory in use, its
 * environment left out. false when it could not all be read in the time. */
static bool look(struct rec *r, pid_t pid, bool found[SECRETS_MAX]) {
    if (r->sec.n == 0) return true;
    const int64_t until = ms_now(CLOCK_MONOTONIC) + LOOK_MS;
    const uint64_t page = (uint64_t)sysconf(_SC_PAGESIZE), args = args_at(pid);
    const uint64_t back = (secrets_longest(&r->sec) + page - 1) / page * page;
    const size_t n = proc_file(pid, "cmdline", r->chunk, CHUNK);
    if (n == 0) return false;
    secrets_look(&r->sec, r->chunk, n, found);
    char p[64], line[512];
    snprintf(p, sizeof p, "/proc/%ld/pagemap", (long)pid);
    const int pm = open(p, O_RDONLY | O_CLOEXEC);
    snprintf(p, sizeof p, "/proc/%ld/maps", (long)pid);
    FILE *f = fopen(p, "re");
    bool all = f != NULL && pm != -1, more = true;
    size_t total = 0;
    uint64_t lo = 0, hi = 0;                    /* mappings that touch are one */
    while (all && more) {
        unsigned long a = 0, b = 0;
        char pr[8] = "";
        if ((more = fgets(line, sizeof line, f) != NULL)) {
            if (sscanf(line, "%lx-%lx %7s", &a, &b, pr) != 3 || pr[0] != 'r' || pr[1] != 'w') continue;
            if (strstr(line, "[stack]") != NULL) { if (args > a && args <= b) b = args; else all = false; }
            if (a == hi) { hi = b; continue; }
        }
        /* runs of pages in use, each read with the end of the one before it */
        uint64_t map[512], from = 0;
        for (uint64_t at = lo; at < hi && all;) {
            const uint64_t pages = (hi - at + page - 1) / page;
            const ssize_t got = pread(pm, map, (pages < 512 ? (size_t)pages : 512) * 8, (off_t)(at / page * 8));
            if (got < 8 || ms_now(CLOCK_MONOTONIC) > until) { all = false; break; }
            for (size_t i = 0; i < (size_t)got / 8; i++) {
                const bool used = (map[i] >> 62) != 0;             /* in memory, or swapped out */
                const uint64_t here = at;
                if (used && from == 0) from = here;
                at = at + page < hi ? at + page : hi;
                const uint64_t end = used ? at : here;
                if (from == 0 || (used && end - from < CHUNK && end < hi)) continue;
                if (end > from) {
                    const ssize_t g = peek(pid, from, r->chunk, (size_t)(end - from));
                    if (g > 0) secrets_look(&r->sec, r->chunk, (size_t)g, found);
                    total += (size_t)(end - from);
                }
                from = used && end < hi ? end - back : 0;
                if (total > LOOK_MAX) { all = false; break; }
            }
        }
        lo = a;
        hi = b;
    }
    if (f != NULL) fclose(f);
    if (pm != -1) close(pm);
    memset(r->chunk, 0, CHUNK);
    return all;
}

/* ---- one stop ---- */

static bool outside(const struct sockaddr_storage *a, uint8_t addr[16], size_t *len, int *port) {
    if (a->ss_family == AF_INET) {
        const struct sockaddr_in *s = (const void *)a;
        memcpy(addr, &s->sin_addr, 4);
        *len = 4;
        *port = ntohs(s->sin_port);
        return addr[0] != 127 && addr[0] != 0;
    }
    if (a->ss_family != AF_INET6) return false;
    const struct sockaddr_in6 *s = (const void *)a;
    *port = ntohs(s->sin6_port);
    if (IN6_IS_ADDR_V4MAPPED(&s->sin6_addr)) {
        memcpy(addr, (const uint8_t *)&s->sin6_addr + 12, 4);
        *len = 4;
        return addr[0] != 127 && addr[0] != 0;
    }
    memcpy(addr, &s->sin6_addr, 16);
    *len = 16;
    return !IN6_IS_ADDR_LOOPBACK(&s->sin6_addr) && !IN6_IS_ADDR_UNSPECIFIED(&s->sin6_addr);
}

static void named(void *ctx, const char *name, const uint8_t *addr, size_t len) {
    struct rec *r = ctx;
    size_t i = 0;
    while (i < r->n_names && i < NAMES && !(r->names[i].len == len && memcmp(r->names[i].addr, addr, len) == 0 && strcmp(r->names[i].name, name) == 0)) i++;
    if (i < r->n_names && i < NAMES) return;
    i = r->n_names++ % NAMES;
    if (r->n_names > 2 * NAMES) r->n_names -= NAMES;
    memcpy(r->names[i].addr, addr, len);
    r->names[i].len = len;
    snprintf(r->names[i].name, sizeof r->names[i].name, "%s", name);
}

static void connection(struct rec *r, pid_t pid, const uint8_t *addr, size_t len, int port) {
    char host[800] = "", ip[INET6_ADDRSTRLEN] = "?", comm[32] = "?";
    for (size_t i = 0, k = 0; i < r->n_names && i < NAMES; i++)         /* a shared address may have been given for more than one */
        if (r->names[i].len == len && memcmp(r->names[i].addr, addr, len) == 0 && k++ < 3) {
            const size_t w = strlen(host);
            snprintf(host + w, sizeof host - w, "%s%s", w > 0 ? " or " : "", r->names[i].name);
        }
    inet_ntop(len == 4 ? AF_INET : AF_INET6, addr, ip, sizeof ip);
    char exe[PATH_MAX], p[64];                  /* the program's file; a thread may have named itself anything */
    snprintf(p, sizeof p, "/proc/%ld/exe", (long)pid);
    const ssize_t n = readlink(p, exe, sizeof exe - 1);
    if (n > 0) {
        exe[n] = '\0';
        char *gone = strstr(exe, " (deleted)");
        if (gone != NULL) *gone = '\0';
        const char *b = strrchr(exe, '/');
        snprintf(comm, sizeof comm, "%.31s", b != NULL ? b + 1 : exe);
    }
    for (char *c = comm; *c != '\0'; c++)
        if (*c <= 0x20 || *c >= 0x7f || *c == '"' || *c == '\\') *c = '?';
    /* a program that opens many is looked into for half a second in all, then for a tenth of its time; one not
     * looked into is said not to be, beside what was last found in the same program: an exec makes it another */
    uint64_t prog = args_at(pid);
    for (ssize_t i = 0; i < n; i++) prog = (prog ^ (uint8_t)exe[i]) * 1099511628211u;
    struct lookup *l = NULL;
    for (size_t i = 0; i < LOOKUPS; i++) if (r->last[i].pid == pid) l = &r->last[i];
    if (l == NULL) {
        l = &r->last[r->turn++ % LOOKUPS];
        l->pid = 0;
    }
    if (l->pid != pid || l->prog != prog) *l = (struct lookup){ .pid = pid, .prog = prog };
    const int64_t now = ms_now(CLOCK_MONOTONIC);
    bool blind = true;
    if (l->ms == 0 || l->spent < LOOK_ALL_MS || now - l->ms >= LOOK_MS * 10) {
        memset(l->found, 0, sizeof l->found);
        blind = !look(r, pid, l->found);
        l->ms = ms_now(CLOCK_MONOTONIC);
        l->spent += l->ms - now;
    }
    struct wsb b = { 0 };
    wsb_f(&b, "{\"t\":\"conn\",\"host\":\"%s\",\"port\":%d,\"prog\":\"%s\",\"name\":%d,\"blind\":%d,\"had\":[", host[0] != '\0' ? host : ip, port,
          comm, host[0] != '\0', blind);
    for (size_t i = 0, k = 0; i < r->sec.n; i++)
        if (l->found[i]) {
            wsb_f(&b, "%s[", k++ ? "," : "");
            wsb_json(&b, r->sec.v[i].name);
            wsb_f(&b, ",");
            wsb_json(&b, r->sec.v[i].file);
            wsb_f(&b, "]");
        }
    wsb_f(&b, "]}\n");
    uint64_t h = 1469598103934665603u;
    for (size_t i = 0; i < b.n; i++) h = (h ^ (uint8_t)b.p[i]) * 1099511628211u;
    bool had = false;
    for (size_t i = 0; i < r->n_seen && i < SEEN; i++) had |= r->seen[i] == h;
    if (!had && !b.bad) {
        r->seen[r->n_seen++ % SEEN] = h;
        put(r, b.p, b.n);
    }
    free(b.p);
}

static void stop(struct rec *r, int fd) {
    struct seccomp_notif q;
    memset(&q, 0, sizeof q);
    if (ioctl(fd, SECCOMP_IOCTL_NOTIF_RECV, &q) == -1) return;
    const pid_t tid = (pid_t)q.pid;
    char st[2048];
    const size_t n = proc_file(tid, "status", st, sizeof st - 1);
    st[n] = '\0';
    const char *tg = strstr(st, "\nTgid:");
    const pid_t pid = tg != NULL ? (pid_t)strtol(tg + 6, NULL, 10) : tid;
    const int pfd = (int)syscall(SYS_pidfd_open, pid, 0);
    const int sock = pfd == -1 ? -1 : (int)syscall(SYS_pidfd_getfd, pfd, (int)q.data.args[0], 0);
    int type = 0;
    socklen_t tl = sizeof type;
    if (sock != -1) getsockopt(sock, SOL_SOCKET, SO_TYPE, &type, &tl);
    if (q.data.nr == __NR_recvfrom) {
        static uint8_t dns[4096];
        struct sockaddr_storage by;
        memset(&by, 0, sizeof by);
        socklen_t bl = sizeof by;
        const ssize_t k = type == SOCK_DGRAM ? recvfrom(sock, dns, sizeof dns, MSG_PEEK | MSG_DONTWAIT, (struct sockaddr *)&by, &bl) : -1;
        const int port = by.ss_family == AF_INET ? ntohs(((const struct sockaddr_in *)&by)->sin_port)
                       : by.ss_family == AF_INET6 ? ntohs(((const struct sockaddr_in6 *)&by)->sin6_port) : 0;
        if (k > 0 && port == 53) dns_answers(dns, (size_t)k, named, r);         /* a name server's */
    } else {
        struct sockaddr_storage a;
        memset(&a, 0, sizeof a);
        const bool con = q.data.nr == __NR_connect;
        size_t al = (size_t)q.data.args[con ? 2 : 5];
        if (al > sizeof a) al = sizeof a;
        uint8_t addr[16];
        size_t len;
        int port;
        /* a UDP connect says where its answers may come from, and sends nothing (AC-6); 53 is DNS */
        if (peek(tid, q.data.args[con ? 1 : 4], &a, al) > 0 && ioctl(fd, SECCOMP_IOCTL_NOTIF_ID_VALID, &q.id) == 0 &&
            outside(&a, addr, &len, &port) && !(type == SOCK_DGRAM && (con || port == 53)))
            connection(r, pid, addr, len, port);
    }
    if (sock != -1) close(sock);
    if (pfd != -1) close(pfd);
    struct seccomp_notif_resp go = { .id = q.id, .flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE };
    ioctl(fd, SECCOMP_IOCTL_NOTIF_SEND, &go);
}

/* ---- the recorder ---- */

/* Out of the command's group: a signal meant for the command must not end the one its connections wait for. */
static void apart(void) {
    static const int KEEP[] = { SIGPIPE, SIGTERM, SIGINT, SIGHUP, SIGQUIT, SIGUSR1, SIGUSR2, SIGALRM, SIGTSTP, SIGTTIN, SIGTTOU };
    for (size_t i = 0; i < sizeof KEEP / sizeof KEEP[0]; i++) signal(KEEP[i], SIG_IGN);
    setsid();
}

static _Noreturn void record(struct rec *r, pid_t kid, int listener, int status) {
    /* what the command's own processes would release when they end is not held open here */
    DIR *d = opendir("/proc/self/fd");
    for (const struct dirent *e; d != NULL && (e = readdir(d)) != NULL;) {
        const int fd = atoi(e->d_name);
        if (fd > 2 && fd != dirfd(d) && fd != listener && fd != status && fd != r->spool) close(fd);
    }
    if (d != NULL) closedir(d);
    const int null = open("/dev/null", O_RDWR | O_CLOEXEC);
    for (int i = 0; i < 3; i++) if (null != -1) dup2(null, i);
    if (chdir("/") == -1) {}
    sigset_t chld;
    sigemptyset(&chld);
    sigaddset(&chld, SIGCHLD);
    sigprocmask(SIG_BLOCK, &chld, NULL);
    const int sig = signalfd(-1, &chld, SFD_CLOEXEC | SFD_NONBLOCK);
    /* a signal before the stop is received can still interrupt it: received at once, where the kernel can */
    if (listener != -1) ioctl(listener, SECCOMP_IOCTL_NOTIF_SET_FLAGS, SYNC_WAKE_UP);
    bool ended = false;
    for (;;) {
        for (pid_t e;;) {
            int w;
            if ((e = waitpid(-1, &w, WNOHANG)) <= 0) break;
            if (e != kid) continue;
            ended = true;
            if (write(status, &w, sizeof w) == -1) {}
            close(status);
            status = -1;
        }
        if (listener == -1 && ended) break;
        struct pollfd p[3] = { { sig, POLLIN, 0 }, { status, 0, 0 }, { listener, POLLIN, 0 } };
        if (poll(p, 3, 1000) == -1 && errno != EINTR) break;
        struct signalfd_siginfo si;
        while (p[0].revents != 0 && read(sig, &si, sizeof si) == sizeof si) {}
        if (status != -1 && (p[1].revents & (POLLERR | POLLHUP))) {     /* the agent killed the one it waits for */
            kill(kid, SIGKILL);
            close(status);
            status = -1;
        }
        if (p[2].revents & POLLIN) stop(r, listener);
        else if (p[2].revents & (POLLHUP | POLLERR)) {                  /* the last process is gone */
            close(listener);
            listener = -1;
        }
    }
    secrets_free(&r->sec);
    _exit(0);
}

/* A process of the command's group that only shows what the whole group was
 * sent: each signal stays pending in it. */
static pid_t witness(const sigset_t *pass) {
    const pid_t me = getpid(), p = fork();
    if (p != 0) return p;
    sigprocmask(SIG_BLOCK, pass, NULL);
    prctl(PR_SET_PDEATHSIG, SIGKILL);
    for (int i = 0; i < 1024; i++) close(i);
    while (getppid() == me) pause();
    _exit(0);
}

static bool group_got(pid_t w, int sig) {
    char st[2048];
    const size_t n = proc_file(w, "status", st, sizeof st - 1);
    st[n] = '\0';
    const char *p = strstr(st, "\nShdPnd:");
    return p != NULL && ((strtoull(p + 8, NULL, 16) >> (sig - 1)) & 1) != 0;
}

/* What the agent waits for: it passes the command what was sent to it alone
 * -- the group's signals reach the command by themselves -- and dies as the
 * command did. The command waits for `go`: what it sends its own group must
 * find the witness there. */
static _Noreturn void wait_for(int in, int go, pid_t rec, pid_t kid) {
    static const int PASS[] = { SIGTERM, SIGINT, SIGHUP, SIGQUIT, SIGUSR1, SIGUSR2 };
    sigset_t pass;
    sigemptyset(&pass);
    for (size_t i = 0; i < sizeof PASS / sizeof PASS[0]; i++) {
        struct sigaction old;
        if (sigaction(PASS[i], NULL, &old) == 0 && old.sa_handler != SIG_IGN) sigaddset(&pass, PASS[i]);
    }
    sigprocmask(SIG_BLOCK, &pass, NULL);
    const int sig = signalfd(-1, &pass, SFD_CLOEXEC | SFD_NONBLOCK);
    pid_t w = witness(&pass);
    if (write(go, "g", 1) == -1) {}
    close(go);
    int st = 0;
    ssize_t k = 0;
    for (;;) {
        struct pollfd p[2] = { { in, POLLIN, 0 }, { sig, POLLIN, 0 } };
        if (poll(p, 2, -1) == -1 && errno != EINTR) break;
        for (bool again = p[1].revents != 0; again;) {
            /* the next witness is there before the last one is asked: what the group is sent, one of them has */
            const pid_t next = witness(&pass);
            struct signalfd_siginfo si;
            uint64_t sent = 0;
            while (read(sig, &si, sizeof si) == sizeof si) sent |= 1ull << si.ssi_signo;
            nanosleep(&(struct timespec){ 0, 1000000L }, NULL);         /* the group's others have it by then */
            again = false;
            for (size_t i = 0; i < sizeof PASS / sizeof PASS[0]; i++) {
                const bool late = next > 0 && group_got(next, PASS[i]);
                if ((sent >> PASS[i]) & 1 && !late && !(w > 0 && group_got(w, PASS[i]))) kill(kid, PASS[i]);
                again |= late;                                          /* one with nothing pending, for what comes next */
            }
            if (w > 0) { kill(w, SIGKILL); waitpid(w, NULL, 0); }
            w = next;
        }
        if (p[0].revents != 0) { k = read(in, &st, sizeof st); if (k != -1 || errno != EINTR) break; }
    }
    if (w > 0) { kill(w, SIGKILL); waitpid(w, NULL, 0); }
    if (k != sizeof st) {                                               /* the recorder died: no one can say how it ended */
        kill(kid, SIGKILL);
        waitpid(rec, NULL, 0);
        _exit(126);
    }
    if (WIFSIGNALED(st)) {
        const struct rlimit none = { 0, 0 };
        setrlimit(RLIMIT_CORE, &none);
        signal(WTERMSIG(st), SIG_DFL);
        sigset_t all;
        sigfillset(&all);
        sigprocmask(SIG_UNBLOCK, &all, NULL);
        kill(getpid(), WTERMSIG(st));
    }
    _exit(WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st));
}

/* The record's `calls/` for the project, and `watch/`; -1 when there is none. */
static int open_calls(const char *scope, int *wdfd, char real[PATH_MAX]) {
    struct scope sc;
    struct state st;
    st.dir_fd = st.cp_fd = st.lock_fd = -1;
    int calls = -1;
    if (scope_resolve(scope, &sc) == 0 && state_open(&sc, false, &st, NULL) == 0 && st.dir_fd != -1 &&
        (*wdfd = openat(st.dir_fd, "watch", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)) != -1 &&
        (mkdirat(*wdfd, "calls", 0700) == 0 || errno == EEXIST)) {
        snprintf(real, PATH_MAX, "%s", sc.path);
        calls = openat(*wdfd, "calls", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    }
    state_close(&st);
    belay_err_clear();
    return calls;
}

static _Noreturn void run(char **argv) {
    execvp(argv[0], argv);
    const int e = errno;
    fprintf(stderr, "%s: %s\n", argv[0], strerror(e));
    _exit(e == ENOENT ? 127 : 126);
}

static _Noreturn void unrecorded(struct rec *r, char **argv) {
    secrets_free(&r->sec);
    put(r, "{\"t\":\"fail\"}\n", 13);
    run(argv);
}

_Noreturn void callrec_run(const char *scope, const char *session, char **all, int n, int cmd) {
    static struct rec r;
    char **argv = all + cmd;
    char real[PATH_MAX], name[96], line[96], ses[17];
    int wdfd = -1, sp[2], st[2], go[2];
    r.spool = -1;
    /* one of the first three closed is the command's to find closed: held by something that goes at its exec */
    for (int i = 0; i < 3; i++) if (fcntl(i, F_GETFD) == -1 && open("/dev/null", O_RDWR | O_CLOEXEC) == -1) {}
    const int calls = open_calls(scope, &wdfd, real);
    if (calls != -1) {
        callrec_session(session, ses);
        snprintf(name, sizeof name, "n-%s-%ld-%lld", ses, (long)getpid(), (long long)ms_now(CLOCK_REALTIME));
        r.spool = openat(calls, name, O_RDWR | O_CREAT | O_EXCL | O_APPEND | O_NOFOLLOW | O_CLOEXEC, 0600);
    }
    /* held by the recorder for its life: a file no one holds is done with */
    struct flock held = { .l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 1 << 30, .l_len = 1 };
    if (r.spool == -1 || fcntl(r.spool, F_OFD_SETLK, &held) == -1) run(argv);       /* no file: the call's end says so (AC-11) */
    snprintf(line, sizeof line, "{\"t\":\"start\",\"ns\":%lld000000}\n", (long long)ms_now(CLOCK_REALTIME));
    prctl(PR_SET_DUMPABLE, 0);                  /* no core has a value in it, and no one reads it from here; an exec undoes it */
    const bool ok = callrec_here() && (r.chunk = malloc(CHUNK)) != NULL && secrets_load(&r.sec, wdfd, real) == 0 &&
                    socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sp) == 0 && pipe2(st, O_CLOEXEC) == 0 && pipe2(go, O_CLOEXEC) == 0;
    belay_err_clear();
    close(wdfd);
    close(calls);
    if (!ok) unrecorded(&r, argv);
    fflush(NULL);
    const pid_t rec = fork();
    if (rec == -1) unrecorded(&r, argv);
    if (rec > 0) {
        close(st[1]);
        close(go[0]);
        close(sp[0]);
        close(sp[1]);
        int kid = 0;
        while (read(st[0], &kid, sizeof kid) == -1 && errno == EINTR) {}
        if (kid <= 0) {                         /* it could start no process: this one is the command */
            waitpid(rec, NULL, 0);
            unrecorded(&r, argv);
        }
        close(r.spool);
        secrets_free(&r.sec);
        wait_for(st[0], go[1], rec, (pid_t)kid);
    }
    prctl(PR_SET_CHILD_SUBREAPER, 1);           /* what the command leaves behind stays below: it is read only from above */
    const pid_t kid = fork();
    if (kid == 0) {
        const int l = filter();
        send_fd(sp[1], l);
        if (l != -1) close(l);
        secrets_free(&r.sec);
        close(go[1]);
        char c;
        ssize_t k;
        while ((k = read(go[0], &c, 1)) == -1 && errno == EINTR) {}
        if (k != 1) _exit(126);                 /* the one that waits for it is gone: so is who asked */
        run(argv);
    }
    close(go[0]);
    close(go[1]);
    if (kid > 0) apart();
    /* its arguments are the command's words: a `pkill -f` for one of them is not for the recorder */
    memset(all[0], 0, (size_t)(all[n - 1] + strlen(all[n - 1]) - all[0]));
    memcpy(all[0], "belay", 5);
    close(st[0]);
    close(sp[1]);
    const int k = (int)kid;
    if (write(st[1], &k, sizeof k) == -1) {}
    if (kid == -1) _exit(0);
    const int listener = recv_fd(sp[0]);
    close(sp[0]);
    if (listener != -1) put(&r, line, strlen(line));
    else put(&r, "{\"t\":\"fail\"}\n", 13);
    record(&r, kid, listener, st[1]);
}

#endif
