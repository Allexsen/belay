#ifndef BELAY_WASI_SYS_WAIT_H
#define BELAY_WASI_SYS_WAIT_H
#include <sys/types.h>
#include <stdlib.h>   /* WIFEXITED and friends live there in wasi-libc */
#ifndef WNOHANG
#define WNOHANG 1
#endif
pid_t waitpid(pid_t, int *, int);
pid_t setsid(void);
#ifndef WIFEXITED
#define WIFEXITED(s) (((s) & 0x7f) == 0)
#define WEXITSTATUS(s) (((s) >> 8) & 0xff)
#define WIFSIGNALED(s) (((s) & 0x7f) != 0 && ((s) & 0x7f) != 0x7f)
#define WTERMSIG(s) ((s) & 0x7f)
#endif
#endif
