/* probe: recorder.c, which also looks, at each connect, for the values in ./needles (comma-separated: a secret
 * and its encodings) in the program's arguments and writable memory. https-sink.py is a local server to send to.
 * probe: run a command under a seccomp user-notification filter that stops only connect() and
 * sendto() with an address (arg 4 not NULL); with -o, openat too. Every one is let continue. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <poll.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <signal.h>
#include <time.h>
#include <unistd.h>
#define NR offsetof(struct seccomp_data, nr)
#define LD(o) BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (o))
#define EQ(k, t, f) BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (k), (t), (f))
#define RET(v) BPF_STMT(BPF_RET | BPF_K, (v))
static int send_fd(int s, int fd) { char c = 0, b[CMSG_SPACE(4)] = {0}; struct iovec i = { &c, 1 }; struct msghdr m = { .msg_iov = &i, .msg_iovlen = 1, .msg_control = b, .msg_controllen = sizeof b }; struct cmsghdr *h = CMSG_FIRSTHDR(&m); h->cmsg_level = SOL_SOCKET; h->cmsg_type = SCM_RIGHTS; h->cmsg_len = CMSG_LEN(4); memcpy(CMSG_DATA(h), &fd, 4); return (int)sendmsg(s, &m, 0); }
static int recv_fd(int s) { char c, b[CMSG_SPACE(4)]; struct iovec i = { &c, 1 }; struct msghdr m = { .msg_iov = &i, .msg_iovlen = 1, .msg_control = b, .msg_controllen = sizeof b }; if (recvmsg(s, &m, 0) <= 0) return -1; int fd; memcpy(&fd, CMSG_DATA(CMSG_FIRSTHDR(&m)), 4); return fd; }
int main(int argc, char **argv) {
    int opens = argc > 1 && !strcmp(argv[1], "-o"); argv += 1 + opens;
    int st_pipe[2]; if (pipe2(st_pipe, O_CLOEXEC)) return 125;
    pid_t sup = fork();
    if (sup) {      /* P0: the command's status comes through the pipe; the supervisor stays for what the command left running */
        close(st_pipe[1]); int w; ssize_t k = read(st_pipe[0], &w, sizeof w);
        if (k != sizeof w) { waitpid(sup, NULL, 0); return 126; }
        if (WIFSIGNALED(w)) { signal(WTERMSIG(w), SIG_DFL); kill(getpid(), WTERMSIG(w)); }
        return WEXITSTATUS(w);
    }
    close(st_pipe[0]); prctl(PR_SET_CHILD_SUBREAPER, 1);
    int sp[2]; socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sp);
    pid_t kid = fork();
    if (kid == 0) {
        struct sock_filter f[] = { LD(offsetof(struct seccomp_data, arch)), EQ(AUDIT_ARCH_X86_64, 1, 0), RET(SECCOMP_RET_ALLOW), LD(NR),
            EQ(__NR_connect, 6, 0), EQ(opens ? __NR_openat : 0xffff, 5, 0), EQ(__NR_sendto, 0, 3),
            LD(offsetof(struct seccomp_data, args[4])), EQ(0, 0, 2), LD(offsetof(struct seccomp_data, args[4]) + 4), EQ(0, 0, 0) /* patched below */, RET(SECCOMP_RET_ALLOW) };
        /* simple layout instead: */
        struct sock_filter g[] = { LD(offsetof(struct seccomp_data, arch)), EQ(AUDIT_ARCH_X86_64, 0, 9), LD(NR), EQ(__NR_connect, 8, 0), EQ(__NR_sendmmsg, 7, 0), EQ(opens ? __NR_openat : 0xffff, 6, 0), EQ(__NR_sendto, 0, 4),
            LD(offsetof(struct seccomp_data, args[4])), EQ(0, 0, 3), LD(offsetof(struct seccomp_data, args[4]) + 4), EQ(0, 0, 1), RET(SECCOMP_RET_ALLOW), RET(SECCOMP_RET_USER_NOTIF) };
        (void)f; struct sock_fprog p = { sizeof g / sizeof *g, g };
        prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
        int fd = (int)syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_NEW_LISTENER, &p);
        if (fd < 0) { perror("seccomp"); _exit(120); }
        send_fd(sp[1], fd); close(fd); execvp(argv[0], argv); perror(argv[0]); _exit(127);
    }
    close(sp[1]); int fd = recv_fd(sp[0]);
    int nul = open("/dev/null", O_RDWR); dup2(nul, 0); dup2(nul, 1); dup2(nul, 2); FILE *log = fopen(getenv("REC_LOG") ? getenv("REC_LOG") : "/dev/null", "ae");
    int st = 0, done = 0; long n = 0;
    for (;;) {
        struct pollfd pf = { fd, POLLIN, 0 }; int r = poll(&pf, 1, done ? 1000 : 20);
        for (int w; ;) { pid_t e = waitpid(-1, &w, WNOHANG); if (e <= 0) break; if (e == kid) { done = 1; if (write(st_pipe[1], &w, sizeof w) < 0) {} close(st_pipe[1]); st = w; } }
        if (r <= 0) continue;
        if (!(pf.revents & POLLIN) && (pf.revents & POLLHUP)) { if (!done) { int w; waitpid(kid, &w, 0); if (write(st_pipe[1], &w, sizeof w) < 0) {} } break; }
        struct seccomp_notif q = {0}; if (ioctl(fd, SECCOMP_IOCTL_NOTIF_RECV, &q)) continue; n++;
        int nr = q.data.nr; char buf[256] = {0}, line[400] = "";
        unsigned long at = nr == __NR_connect ? q.data.args[1] : nr == __NR_sendto ? q.data.args[4] : q.data.args[1];
        struct iovec l = { buf, sizeof buf - 1 }, rr = { (void *)at, sizeof buf - 1 }; ssize_t got = process_vm_readv(q.pid, &l, 1, &rr, 1, 0);
        if (got <= 0 && nr != __NR_openat) { rr.iov_len = l.iov_len = 28; got = process_vm_readv(q.pid, &l, 1, &rr, 1, 0); }
        if (nr == __NR_sendmmsg) {      /* DNS: the first question's name of each message */
            for (unsigned k = 0; k < q.data.args[2] && k < 4; k++) { struct mmsghdr mm; struct iovec io; unsigned char d[300] = {0};
                struct iovec a1 = { &mm, sizeof mm }, a2 = { (char *)q.data.args[1] + k * sizeof mm, sizeof mm }; if (process_vm_readv(q.pid, &a1, 1, &a2, 1, 0) != sizeof mm) break;
                a1 = (struct iovec){ &io, sizeof io }; a2 = (struct iovec){ mm.msg_hdr.msg_iov, sizeof io }; if (process_vm_readv(q.pid, &a1, 1, &a2, 1, 0) != sizeof io) break;
                a1 = (struct iovec){ d, sizeof d - 1 }; a2 = (struct iovec){ io.iov_base, io.iov_len < sizeof d - 1 ? io.iov_len : sizeof d - 1 }; if (process_vm_readv(q.pid, &a1, 1, &a2, 1, 0) < 17) break;
                char nm[260] = ""; size_t o = 12, m = 0; while (d[o] && o + d[o] < 290 && m + d[o] < 250) { if (m) nm[m++] = '.'; memcpy(nm + m, d + o + 1, d[o]); m += d[o]; o += d[o] + 1; }
                if (!strstr(line, nm)) snprintf(line + strlen(line), sizeof line - strlen(line), "%s%s", line[0] ? " " : "asked for ", nm); } }
        else if (nr == __NR_openat) snprintf(line, sizeof line, "open %s", buf);
        else { struct sockaddr *a = (void *)buf; char ip[64] = "";
            if (a->sa_family == AF_INET) { struct sockaddr_in *s = (void *)buf; inet_ntop(AF_INET, &s->sin_addr, ip, 64); snprintf(line, sizeof line, "%s %s:%d", nr == __NR_connect ? "connect" : "sendto", ip, ntohs(s->sin_port)); }
            else if (a->sa_family == AF_INET6) { struct sockaddr_in6 *s = (void *)buf; inet_ntop(AF_INET6, &s->sin6_addr, ip, 64); snprintf(line, sizeof line, "%s [%s]:%d", nr == __NR_connect ? "connect" : "sendto", ip, ntohs(s->sin6_port)); }
            else if (a->sa_family == AF_UNIX) snprintf(line, sizeof line, "connect unix:%s", ((struct sockaddr_un *)buf)->sun_path);
            else snprintf(line, sizeof line, "connect family %d", a->sa_family); }
        if (nr == __NR_connect && (((struct sockaddr *)buf)->sa_family == AF_INET || ((struct sockaddr *)buf)->sa_family == AF_INET6)) {
            static char *nd[16]; static size_t nl[16]; static int nn; if (!nn) { static char c[2048]; int nf = open("needles", O_RDONLY | O_CLOEXEC); if (nf >= 0) { ssize_t g = read(nf, c, sizeof c - 1); c[g > 0 ? g : 0] = 0; close(nf); } for (char *p = strtok(c, ","); p && nn < 16; p = strtok(NULL, ",")) { nl[nn] = strlen(p); nd[nn++] = p; } } struct timespec t0, t1; clock_gettime(CLOCK_MONOTONIC, &t0); char pn[64]; static char big[1 << 20]; int hit_a = 0, hit_m = 0; size_t total = 0;
            snprintf(pn, 64, "/proc/%d/cmdline", q.pid); int f0 = open(pn, O_RDONLY | O_CLOEXEC); ssize_t k0 = f0 < 0 ? 0 : read(f0, big, sizeof big); if (f0 >= 0) close(f0); for (int z = 0; z < nn && k0 > 0; z++) hit_a |= memmem(big, k0, nd[z], nl[z]) != NULL;
            snprintf(pn, 64, "/proc/%d/maps", q.pid); FILE *mf = fopen(pn, "re"); char ml[512];
            while (mf && fgets(ml, sizeof ml, mf)) { unsigned long lo, hi; char pr[8]; if (sscanf(ml, "%lx-%lx %7s", &lo, &hi, pr) != 3 || pr[0] != 'r' || pr[1] != 'w' || strstr(ml, "[stack]")) continue;
                for (unsigned long at2 = lo; at2 < hi && !hit_m; at2 += sizeof big - 256) { size_t want = hi - at2 < sizeof big ? hi - at2 : sizeof big; struct iovec x = { big, want }, y = { (void *)at2, want }; ssize_t k = process_vm_readv(q.pid, &x, 1, &y, 1, 0); if (k <= 0) break; total += k; for (int z = 0; z < nn; z++) if (memmem(big, k, nd[z], nl[z])) hit_m = z + 1; } }
            if (mf) fclose(mf); clock_gettime(CLOCK_MONOTONIC, &t1);
            if (log) fprintf(log, "HOLDS argv=%d memory=%d scanned=%zuMB %.1fms\n", hit_a, hit_m, total >> 20, (t1.tv_sec - t0.tv_sec) * 1e3 + (t1.tv_nsec - t0.tv_nsec) / 1e6); }
        struct seccomp_notif_resp p = { .id = q.id, .flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE }; ioctl(fd, SECCOMP_IOCTL_NOTIF_SEND, &p);
        if (log) { char comm[64] = "?", cp[64]; snprintf(cp, 64, "/proc/%d/comm", q.pid); int c = open(cp, O_RDONLY | O_CLOEXEC); if (c >= 0) { ssize_t k = read(c, comm, 63); comm[k > 0 ? k - 1 : 0] = 0; close(c); } fprintf(log, "%s %s\n", comm, line); }
    }
    if (log) { fprintf(log, "-- %ld stops\n", n); fclose(log); }
    return WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
}
