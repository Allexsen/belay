/* What only the tests call and Windows has not: force-included in a test's
 * Windows build, after belay_win.h. A call for something Windows does not
 * have at all fails with ENOSYS, and the test that needs it says so. */
#ifndef BELAY_TEST_COMPAT_H
#define BELAY_TEST_COMPAT_H
#include "belay_win.h"

struct timeval_w { time_t tv_sec; long tv_usec; };
#define timeval timeval_w
int t_utimes(const char *path, const struct timeval t[2]);
int t_truncate(const char *path, off_t size);
int t_none(void);
FILE *t_fmemopen(void *p, size_t n, const char *mode);
int t_fscanf(FILE *f, const char *fmt, ...);
int t_rand_r(unsigned *seed);
#undef fscanf
#undef truncate
#undef utimes
#define utimes t_utimes
#define truncate t_truncate
#define fmemopen t_fmemopen
#define fscanf t_fscanf
#define rand_r t_rand_r
#define chown(p, u, g) ((void)(p), t_none())
#define lchown(p, u, g) ((void)(p), t_none())
#define fchown(p, u, g) ((void)(p), t_none())
#define mkfifo(p, m) ((void)(p), t_none())
#define mkfifoat(d, p, m) ((void)(p), t_none())
#define mknod(p, m, d) ((void)(p), t_none())
#define alarm(s) ((void)(s), 0u)
#define killpg(p, s) kill(p, s)
#define getgroups(n, g) ((void)(g), 0)
#define wait(s) ((void)(s), t_none())

/* No signal is sent to a program here but by itself. */
#include <setjmp.h>
#define SIGIO 29
typedef unsigned long t_sigset;
struct sigaction { void (*sa_handler)(int); t_sigset sa_mask; int sa_flags; };
#define sigaction(s, n, o) ((void)(s), (void)(n), (void)(o), t_none())
#define sigemptyset(m) ((void)(m), 0)
#define sigjmp_buf jmp_buf
#define sigsetjmp(b, m) setjmp(b)
#define siglongjmp longjmp

/* Linux's flags of an inode, and macOS's exchange of two names. */
#define FS_IOC_GETFLAGS 1
#define FS_IOC_SETFLAGS 2
#define FS_NODUMP_FL 0x40
#define ioctl(f, w, p) ((void)(p), t_none())
#define RENAME_SWAP 2
int t_exchange(int afd, const char *a, int bfd, const char *b);
#define renameatx_np(a, b, c, d, f) t_exchange(a, b, c, d)
#endif
