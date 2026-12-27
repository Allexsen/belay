/* Force-included (-include) in a wasm32-wasip1 build (`make wasm`): what
 * WASI preview 1 leaves out and belay calls (wasi/compat.c). */
#ifndef BELAY_WASI_COMPAT_H
#define BELAY_WASI_COMPAT_H
#include <sys/types.h>
#ifndef ENODATA
#define ENODATA 61
#endif

#define makedev(a, b) ((dev_t)(((unsigned long long)(a) << 32) | (unsigned)(b)))
#define major(d) ((unsigned)((unsigned long long)(d) >> 32))
#define minor(d) ((unsigned)(d))
mode_t umask(mode_t);
int fchownat(int, const char *, uid_t, gid_t, int);
int mkstemp(char *);
int mkostemp(char *, int);
char *mkdtemp(char *);
uid_t geteuid(void);
uid_t getuid(void);
gid_t getegid(void);
gid_t getgid(void);
pid_t fork(void);
int pipe(int[2]);
int execlp(const char *, const char *, ...);
int execvp(const char *, char *const[]);
int kill(pid_t, int);

/* WASI p1 has no dup(): directories are reopened (see compat.c); files fail. */
int belay_wasi_dup(int);
#define dup(fd) belay_wasi_dup(fd)
#endif
