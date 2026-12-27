#define _GNU_SOURCE 1
/* What WASI preview 1 leaves out and belay calls (test/expect/platform-wasi.md):
 * no processes, no users (uid and gid 0, WA-R1), no lock (WA-S4), temporary
 * names from getentropy (WA-S7). */
#include <errno.h>
#include <fcntl.h>
#include <spawn.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static int fill(char *t, size_t suffix) {
    size_t n = strlen(t);
    if (n < 6 + suffix || memcmp(t + n - 6 - suffix, "XXXXXX", 6) != 0) { errno = EINVAL; return -1; }
    unsigned char r[6];
    if (getentropy(r, sizeof r) != 0) return -1;
    static const char al[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    for (int i = 0; i < 6; i++) t[n - 6 - suffix + i] = al[r[i] % 62];
    return 0;
}
int mkostemp(char *t, int flags) {
    char save[7]; size_t n = strlen(t);
    if (n < 6) { errno = EINVAL; return -1; }
    memcpy(save, t + n - 6, 6);
    for (int i = 0; i < 100; i++) {
        memcpy(t + n - 6, save, 6);
        if (fill(t, 0) != 0) return -1;
        int fd = open(t, O_RDWR | O_CREAT | O_EXCL | (flags & ~O_ACCMODE), 0600);
        if (fd >= 0 || errno != EEXIST) return fd;
    }
    errno = EEXIST; return -1;
}
int mkstemp(char *t) { return mkostemp(t, 0); }
char *mkdtemp(char *t) {
    char save[7]; size_t n = strlen(t);
    if (n < 6) { errno = EINVAL; return NULL; }
    memcpy(save, t + n - 6, 6);
    for (int i = 0; i < 100; i++) {
        memcpy(t + n - 6, save, 6);
        if (fill(t, 0) != 0) return NULL;
        if (mkdir(t, 0700) == 0) return t;
        if (errno != EEXIST) return NULL;
    }
    return NULL;
}
uid_t geteuid(void) { return 0; }
uid_t getuid(void) { return 0; }
gid_t getegid(void) { return 0; }
gid_t getgid(void) { return 0; }
pid_t fork(void) { errno = ENOSYS; return -1; }
int pipe(int p[2]) { (void)p; errno = ENOSYS; return -1; }
int execlp(const char *f, const char *a, ...) { (void)f; (void)a; errno = ENOSYS; return -1; }
int execvp(const char *f, char *const v[]) { (void)f; (void)v; errno = ENOSYS; return -1; }
int kill(pid_t p, int s) { (void)p; (void)s; errno = ENOSYS; return -1; }
pid_t waitpid(pid_t p, int *s, int o) { (void)p; (void)s; (void)o; errno = ECHILD; return -1; }
int posix_spawn_file_actions_init(posix_spawn_file_actions_t *a) { (void)a; return 0; }
int posix_spawn_file_actions_destroy(posix_spawn_file_actions_t *a) { (void)a; return 0; }
int posix_spawn_file_actions_adddup2(posix_spawn_file_actions_t *a, int x, int y) { (void)a; (void)x; (void)y; return 0; }
int posix_spawn_file_actions_addclose(posix_spawn_file_actions_t *a, int x) { (void)a; (void)x; return 0; }
int posix_spawnp(pid_t *p, const char *f, const posix_spawn_file_actions_t *a,
                 const posix_spawnattr_t *s, char *const v[], char *const e[]) {
    (void)p; (void)f; (void)a; (void)s; (void)v; (void)e; return ENOSYS;
}
int posix_spawn(pid_t *p, const char *f, const posix_spawn_file_actions_t *a,
                const posix_spawnattr_t *s, char *const v[], char *const e[]) {
    (void)p; (void)f; (void)a; (void)s; (void)v; (void)e; return ENOSYS;
}
pid_t setsid(void) { errno = ENOSYS; return -1; }
/* WA-S4: no lock in preview 1; the host runs one command at a time per
 * state directory (WA-H2). */
mode_t umask(mode_t m) { (void)m; return 0; }          /* no permission bits, no owners (WA-R1) */
int fchownat(int fd, const char *p, uid_t u, gid_t g, int f) { (void)fd; (void)p; (void)u; (void)g; (void)f; errno = ENOSYS; return -1; }
int flock(int fd, int op) { (void)fd; (void)op; return 0; }
int belay_wasi_dup(int fd) {
    struct stat st;
    if (fstat(fd, &st) != 0) return -1;
    if (!S_ISDIR(st.st_mode)) { errno = ENOSYS; return -1; }
    return openat(fd, ".", O_RDONLY | O_DIRECTORY);
}
