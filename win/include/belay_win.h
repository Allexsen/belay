/*
 *  Force-included (-include) in a Windows build: the POSIX calls belay makes,
 *  over NT (win/nt.h and the .c files beside it). belay's sources are the ones every
 *  build has. A name that Microsoft's library also has, with other rules
 *  (open, stat, FILE, off_t), is renamed here before any source sees it, so
 *  none is called by mistake.
 *
 *  What differs from Linux is in test/expect/platform-windows.md.
 */
#ifndef BELAY_WIN_H
#define BELAY_WIN_H

#ifndef __USE_MINGW_ANSI_STDIO
#define __USE_MINGW_ANSI_STDIO 1        /* %zu, %lld */
#endif
#include <sys/types.h>
#include <direct.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <io.h>
#include <limits.h>
#include <process.h>
#include <signal.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#undef tell                             /* a name belay uses itself */
#define tell belay_tell

/* ---- types ---- */
typedef int64_t w_off_t;
typedef uint64_t w_dev_t, w_ino_t, w_nlink_t;
typedef uint32_t w_mode_t, w_uid_t, w_gid_t;
typedef int64_t w_blksize_t, w_blkcnt_t;
typedef int w_pid_t;
#undef off_t
#undef dev_t
#undef ino_t
#undef mode_t
#undef pid_t
#define off_t w_off_t
#define dev_t w_dev_t
#define ino_t w_ino_t
#define nlink_t w_nlink_t
#define mode_t w_mode_t
#define uid_t w_uid_t
#define gid_t w_gid_t
#define blksize_t w_blksize_t
#define blkcnt_t w_blkcnt_t
#define pid_t w_pid_t
#undef PATH_MAX
#define PATH_MAX 4096
#undef NAME_MAX
#define NAME_MAX 255

/* ---- errno values Microsoft's library lacks ---- */
#ifndef ESTALE
#define ESTALE 2101
#endif
#ifndef EDQUOT
#define EDQUOT 2102
#endif
#ifndef EUCLEAN
#define EUCLEAN 2103
#endif
#ifndef ESHUTDOWN
#define ESHUTDOWN 2104
#endif

/* ---- open ---- */
#undef O_NONBLOCK
#undef O_CLOEXEC
#define O_CLOEXEC 0                     /* nothing here is inherited unless it is given (win/proc.c) */
#define O_NONBLOCK 0x1000000            /* no FIFO to wait for: accepted, and nothing */
#define O_DIRECTORY 0x2000000
#define O_NOFOLLOW 0x4000000
#define O_PATH 0x8000000
#define O_NOCTTY 0
#undef O_ACCMODE
#define O_ACCMODE 3
#define AT_FDCWD (-100)
#define AT_SYMLINK_NOFOLLOW 0x100
#define AT_REMOVEDIR 0x200
#define AT_SYMLINK_FOLLOW 0x400
#define AT_EACCESS 0x800
#define AT_EMPTY_PATH 0x1000
#define UTIME_NOW ((1l << 30) - 1l)
#define UTIME_OMIT ((1l << 30) - 2l)
#define F_DUPFD 0
#define F_GETFD 1
#define F_SETFD 2
#define F_GETFL 3
#define F_SETFL 4
#define F_DUPFD_CLOEXEC 1030
#define F_BARRIERFSYNC 85        /* macOS's, whose sync is as this one (WN-D1) */
#define FD_CLOEXEC 1
#undef F_OK
#undef X_OK
#undef W_OK
#undef R_OK

int w_open(const char *path, int flags, ...);
int w_openat(int dfd, const char *path, int flags, ...);
int w_close(int fd);
ssize_t w_read(int fd, void *buf, size_t n);
ssize_t w_write(int fd, const void *buf, size_t n);
ssize_t w_pread(int fd, void *buf, size_t n, off_t at);
ssize_t w_pwrite(int fd, const void *buf, size_t n, off_t at);
off_t w_lseek(int fd, off_t at, int how);
int w_ftruncate(int fd, off_t size);
int w_fsync(int fd);
int w_dup(int fd);
int w_dup2(int fd, int to);
int w_fcntl(int fd, int cmd, ...);
int w_pipe(int fd[2]);
#undef open
#undef creat
#undef close
#undef read
#undef write
#undef lseek
#undef ftruncate
#undef dup
#undef dup2
#undef pipe
#define open w_open
#define openat w_openat
#define close w_close
#define read w_read
#define write w_write
#define pread w_pread
#define pwrite w_pwrite
#define lseek w_lseek
#define ftruncate w_ftruncate
#define fsync w_fsync
#define fdatasync w_fsync
#define dup w_dup
#define dup2 w_dup2
#define fcntl w_fcntl
#define pipe w_pipe

/* ---- stat ---- */
struct w_stat {
    dev_t st_dev;
    ino_t st_ino;
    mode_t st_mode;
    nlink_t st_nlink;
    uid_t st_uid;
    gid_t st_gid;
    dev_t st_rdev;
    off_t st_size;
    blksize_t st_blksize;
    blkcnt_t st_blocks;
    struct timespec st_atim, st_mtim, st_ctim;
};
#undef stat
#undef fstat
#undef lstat
#define stat w_stat                     /* the struct and the call, as in POSIX */
#define lstat w_lstat
#define fstat w_fstat
#define fstatat w_fstatat
#define st_atime st_atim.tv_sec
#define st_mtime st_mtim.tv_sec
#define st_ctime st_ctim.tv_sec
int w_stat(const char *path, struct stat *st);
int w_lstat(const char *path, struct stat *st);
int w_fstat(int fd, struct stat *st);
int w_fstatat(int dfd, const char *path, struct stat *st, int flags);

#undef S_IFMT
#undef S_IFREG
#undef S_IFDIR
#undef S_IFCHR
#undef S_IFBLK
#undef S_IFIFO
#undef S_ISREG
#undef S_ISDIR
#undef S_ISCHR
#undef S_ISBLK
#undef S_ISFIFO
#define S_IFMT 0170000
#define S_IFSOCK 0140000
#define S_IFLNK 0120000
#define S_IFREG 0100000
#define S_IFBLK 0060000
#define S_IFDIR 0040000
#define S_IFCHR 0020000
#define S_IFIFO 0010000
#define S_ISREG(m) (((m) & S_IFMT) == S_IFREG)
#define S_ISDIR(m) (((m) & S_IFMT) == S_IFDIR)
#define S_ISCHR(m) (((m) & S_IFMT) == S_IFCHR)
#define S_ISBLK(m) (((m) & S_IFMT) == S_IFBLK)
#define S_ISFIFO(m) (((m) & S_IFMT) == S_IFIFO)
#define S_ISLNK(m) (((m) & S_IFMT) == S_IFLNK)
#define S_ISSOCK(m) (((m) & S_IFMT) == S_IFSOCK)
#undef S_ISUID
#undef S_ISGID
#undef S_ISVTX
#define S_ISUID 04000
#define S_ISGID 02000
#define S_ISVTX 01000
#undef S_IRWXU
#undef S_IRUSR
#undef S_IWUSR
#undef S_IXUSR
#undef S_IRWXG
#undef S_IRGRP
#undef S_IWGRP
#undef S_IXGRP
#undef S_IRWXO
#undef S_IROTH
#undef S_IWOTH
#undef S_IXOTH
#define S_IRWXU 0700
#define S_IRUSR 0400
#define S_IWUSR 0200
#define S_IXUSR 0100
#define S_IRWXG 0070
#define S_IRGRP 0040
#define S_IWGRP 0020
#define S_IXGRP 0010
#define S_IRWXO 0007
#define S_IROTH 0004
#define S_IWOTH 0002
#define S_IXOTH 0001
#define makedev(a, b) ((dev_t)(((unsigned long long)(a) << 32) | (unsigned)(b)))
#define major(d) ((unsigned)((unsigned long long)(d) >> 32))
#define minor(d) ((unsigned)(d))

/* ---- names ---- */
int w_mkdir(const char *path, mode_t mode);
int w_mkdirat(int dfd, const char *path, mode_t mode);
int w_rmdir(const char *path);
int w_unlink(const char *path);
int w_unlinkat(int dfd, const char *path, int flags);
int w_rename(const char *from, const char *to);
int w_renameat(int ffd, const char *from, int tfd, const char *to);
int w_link(const char *from, const char *to);
int w_linkat(int ffd, const char *from, int tfd, const char *to, int flags);
int w_symlink(const char *target, const char *path);
int w_symlinkat(const char *target, int dfd, const char *path);
ssize_t w_readlink(const char *path, char *buf, size_t n);
ssize_t w_readlinkat(int dfd, const char *path, char *buf, size_t n);
int w_chmod(const char *path, mode_t mode);
int w_fchmod(int fd, mode_t mode);
int w_fchmodat(int dfd, const char *path, mode_t mode, int flags);
int w_fchownat(int dfd, const char *path, uid_t uid, gid_t gid, int flags);
int w_futimens(int fd, const struct timespec t[2]);
int w_utimensat(int dfd, const char *path, const struct timespec t[2], int flags);
int w_access(const char *path, int mode);
int w_faccessat(int dfd, const char *path, int mode, int flags);
char *w_realpath(const char *path, char *out);
char *w_getcwd(char *buf, size_t n);
int w_chdir(const char *path);
mode_t w_umask(mode_t mask);
#undef mkdir
#undef rmdir
#undef unlink
#undef rename
#undef chmod
#undef access
#undef getcwd
#undef chdir
#undef umask
#undef remove
#define mkdir w_mkdir
#define mkdirat w_mkdirat
#define rmdir w_rmdir
#define unlink w_unlink
#define unlinkat w_unlinkat
#define rename w_rename
#define renameat w_renameat
#define link w_link
#define linkat w_linkat
#define symlink w_symlink
#define symlinkat w_symlinkat
#define readlink w_readlink
#define readlinkat w_readlinkat
#define chmod w_chmod
#define fchmod w_fchmod
#define fchmodat w_fchmodat
#define fchownat w_fchownat
#define futimens w_futimens
#define utimensat w_utimensat
#define access w_access
#define faccessat w_faccessat
#define realpath w_realpath
#define getcwd w_getcwd
#define chdir w_chdir
#define umask w_umask
#define remove w_unlink

/* ---- directories ---- */
#define DT_UNKNOWN 0
#define DT_FIFO 1
#define DT_CHR 2
#define DT_DIR 4
#define DT_BLK 6
#define DT_REG 8
#define DT_LNK 10
#define DT_SOCK 12
struct w_dirent { ino_t d_ino; unsigned char d_type; char d_name[770]; };   /* 255 UTF-16 units, as bytes */
typedef struct w_DIR w_DIR;
w_DIR *w_opendir(const char *path);
w_DIR *w_fdopendir(int fd);
struct w_dirent *w_readdir(w_DIR *d);
void w_rewinddir(w_DIR *d);
int w_closedir(w_DIR *d);
int w_dirfd(w_DIR *d);
#define dirent w_dirent
#define DIR w_DIR
#define opendir w_opendir
#define fdopendir w_fdopendir
#define readdir w_readdir
#define rewinddir w_rewinddir
#define closedir w_closedir
#define dirfd w_dirfd

/* ---- memory maps, locks, waiting ---- */
#define PROT_NONE 0
#define PROT_READ 1
#define PROT_WRITE 2
#define MAP_SHARED 1
#define MAP_PRIVATE 2
#define MAP_ANONYMOUS 0x20
#define MAP_FAILED ((void *)-1)
#define MS_ASYNC 1
#define MS_SYNC 4
void *mmap(void *at, size_t len, int prot, int flags, int fd, off_t from);
int munmap(void *p, size_t len);
int msync(void *p, size_t len, int flags);
#define LOCK_SH 1
#define LOCK_EX 2
#define LOCK_NB 4
#define LOCK_UN 8
int flock(int fd, int op);
#define POLLIN 1
#define POLLOUT 4
#define POLLERR 8
#define POLLHUP 16
#define POLLNVAL 32
struct pollfd { int fd; short events, revents; };
typedef unsigned long nfds_t;
int poll(struct pollfd *p, nfds_t n, int ms);

/* ---- processes and users ---- */
#define WNOHANG 1
#define WUNTRACED 2
#define WIFEXITED(s) (((s) & 0x7f) == 0)
#define WEXITSTATUS(s) (((s) >> 8) & 0xff)
#define WIFSIGNALED(s) (((s) & 0x7f) != 0)
#define WTERMSIG(s) ((s) & 0x7f)
#undef SIGPIPE
#undef SIGKILL
#define SIGHUP 1
#define SIGKILL 9
#define SIGUSR1 10
#define SIGUSR2 12
#define SIGPIPE 13
#define SIGALRM 14
#define SIGCHLD 17
#define SIGCONT 18
#define SIGSTOP 19
typedef struct { struct { int from, to; } dup[8]; int n; } posix_spawn_file_actions_t;
typedef struct { int unused; } posix_spawnattr_t;
int posix_spawn_file_actions_init(posix_spawn_file_actions_t *a);
int posix_spawn_file_actions_destroy(posix_spawn_file_actions_t *a);
int posix_spawn_file_actions_adddup2(posix_spawn_file_actions_t *a, int from, int to);
int posix_spawn_file_actions_addclose(posix_spawn_file_actions_t *a, int fd);
int posix_spawnp(pid_t *pid, const char *file, const posix_spawn_file_actions_t *a, const posix_spawnattr_t *attr, char *const argv[], char *const env[]);
int posix_spawn(pid_t *pid, const char *file, const posix_spawn_file_actions_t *a, const posix_spawnattr_t *attr, char *const argv[], char *const env[]);
pid_t waitpid(pid_t pid, int *status, int options);
int w_kill(pid_t pid, int sig);
/* fn(arg) in a thread, which waitpid() knows by the number returned; kill()
 * only lets it be: it ends with this process. -1 when it cannot start. */
pid_t w_beside(void (*fn)(void *), void *arg);
/* From within it: the thread ends, the process goes on. What it holds stays held till the process ends. */
void w_end_beside(void);
/* A path another program gave, C:\a or C:/a, as belay has it, /c/a: in place. */
void w_path_here(char *path, size_t cap);
/* `belay prune --keep-days 7 --watch-only` of the scope, started and left. */
void w_prune_beside(const char *scope);
pid_t w_fork(void);                     /* there is none: -1, ENOSYS */
pid_t w_setsid(void);
int w_execvp(const char *file, char *const argv[]);
int w_execlp(const char *file, const char *arg, ...);
int w_system(const char *cmd);          /* by Git Bash's sh, when it is on PATH */
pid_t w_getpid(void);
pid_t w_getppid(void);
uid_t w_getuid(void);
void (*w_signal(int sig, void (*to)(int)))(int);
#undef execvp
#undef execlp
#undef getpid
#undef signal
#define kill w_kill
#define fork w_fork
#define setsid w_setsid
#define execvp w_execvp
#define execlp w_execlp
#define system w_system
#define getpid w_getpid
#define getppid w_getppid
#define getuid w_getuid
#define geteuid w_getuid
#define getgid w_getuid
#define getegid w_getuid
#define signal w_signal

/* ---- the environment: bytes, a Windows path in it given as /c/... ---- */
extern char **w_environ;
char *w_getenv(const char *name);
int w_setenv(const char *name, const char *value, int over);
int w_unsetenv(const char *name);
#undef environ
#undef getenv
#define environ w_environ
#define getenv w_getenv
#define setenv w_setenv
#define unsetenv w_unsetenv

/* ---- strings and time ---- */
int w_clock_gettime(int clock, struct timespec *t);
int w_nanosleep(const struct timespec *t, struct timespec *left);
unsigned w_sleep(unsigned s);
int w_usleep(unsigned us);
struct tm *w_gmtime_r(const time_t *t, struct tm *out);
struct tm *w_localtime_r(const time_t *t, struct tm *out);
char *w_strndup(const char *s, size_t n);
void *memmem(const void *a, size_t an, const void *b, size_t bn);
int w_mkostemp(char *tmpl, int flags);
int w_mkstemp(char *tmpl);
char *w_mkdtemp(char *tmpl);
int fnmatch(const char *pattern, const char *s, int flags);
#define FNM_NOMATCH 1
#define FNM_PATHNAME 1
#define _SC_PAGESIZE 30
#define _SC_CLK_TCK 2
#define _SC_NPROCESSORS_ONLN 84
long w_sysconf(int what);
#undef CLOCK_REALTIME
#undef CLOCK_MONOTONIC
#define CLOCK_REALTIME 0
#define CLOCK_MONOTONIC 1
#undef clock_gettime
#undef nanosleep
#undef gmtime_r
#undef localtime_r
#undef sleep
#undef usleep
#undef mkstemp
#define clock_gettime w_clock_gettime
#define nanosleep w_nanosleep
#define sleep w_sleep
#define usleep w_usleep
#define gmtime_r w_gmtime_r
#define localtime_r w_localtime_r
#define strndup w_strndup
#define mkostemp w_mkostemp
#define mkstemp w_mkstemp
#define mkdtemp w_mkdtemp
#define sysconf w_sysconf
#undef strncasecmp
#undef strcasecmp
#define strncasecmp _strnicmp
#define strcasecmp _stricmp

/* ---- stdio, belay's own (win/stdio.c): bytes as they are, streams in memory ---- */
typedef struct w_FILE w_FILE;
extern w_FILE *const w_std[3];
typedef struct { ssize_t (*read)(void *, char *, size_t); ssize_t (*write)(void *, const char *, size_t); int (*seek)(void *, off_t *, int); int (*close)(void *); } cookie_io_functions_t;
w_FILE *w_fopen(const char *path, const char *mode);
w_FILE *w_fdopen(int fd, const char *mode);
w_FILE *w_open_memstream(char **p, size_t *n);
w_FILE *w_fopencookie(void *cookie, const char *mode, cookie_io_functions_t f);
w_FILE *w_tmpfile(void);
w_FILE *w_popen(const char *cmd, const char *mode);
int w_pclose(w_FILE *f);
int w_fclose(w_FILE *f);
int w_fflush(w_FILE *f);
size_t w_fread(void *p, size_t size, size_t n, w_FILE *f);
size_t w_fwrite(const void *p, size_t size, size_t n, w_FILE *f);
int w_fgetc(w_FILE *f);
int w_ungetc(int c, w_FILE *f);
char *w_fgets(char *s, int n, w_FILE *f);
int w_fputc(int c, w_FILE *f);
int w_fputs(const char *s, w_FILE *f);
int w_puts(const char *s);
int w_vfprintf(w_FILE *f, const char *fmt, va_list ap);
int w_fprintf(w_FILE *f, const char *fmt, ...) __attribute__((format(gnu_printf, 2, 3)));
int w_printf(const char *fmt, ...) __attribute__((format(gnu_printf, 1, 2)));
int w_dprintf(int fd, const char *fmt, ...) __attribute__((format(gnu_printf, 2, 3)));
int w_fseeko(w_FILE *f, off_t at, int how);
off_t w_ftello(w_FILE *f);
void w_rewind(w_FILE *f);
int w_feof(w_FILE *f);
int w_ferror(w_FILE *f);
void w_clearerr(w_FILE *f);
int w_fileno(w_FILE *f);
int w_setvbuf(w_FILE *f, char *buf, int mode, size_t n);
ssize_t w_getdelim(char **line, size_t *cap, int delim, w_FILE *f);
ssize_t w_getline(char **line, size_t *cap, w_FILE *f);
void w_perror(const char *s);
#undef FILE
#undef stdin
#undef stdout
#undef stderr
#undef fseeko
#undef ftello
#undef feof
#undef ferror
#undef getc
#undef putc
#undef getchar
#undef putchar
#undef popen
#undef pclose
#define FILE w_FILE
#define stdin (w_std[0])
#define stdout (w_std[1])
#define stderr (w_std[2])
#define fopen w_fopen
#define fdopen w_fdopen
#define open_memstream w_open_memstream
#define fopencookie w_fopencookie
#define tmpfile w_tmpfile
#define popen w_popen
#define pclose w_pclose
#define fclose w_fclose
#define fflush w_fflush
#define fread w_fread
#define fwrite w_fwrite
#define fgetc w_fgetc
#define getc w_fgetc
#define ungetc w_ungetc
#define fgets w_fgets
#define fputc w_fputc
#define putc w_fputc
#define putchar(c) w_fputc(c, stdout)
#define fputs w_fputs
#define puts w_puts
#define vfprintf w_vfprintf
#define fprintf w_fprintf
#define printf(...) w_printf(__VA_ARGS__)       /* not the word in format(printf, ...) */
#define dprintf w_dprintf
#define fseek(f, at, how) w_fseeko(f, at, how)
#define fseeko w_fseeko
#define ftell(f) ((long)w_ftello(f))
#define ftello w_ftello
#define rewind w_rewind
#define feof w_feof
#define ferror w_ferror
#define clearerr w_clearerr
#define fileno w_fileno
#define setvbuf w_setvbuf
#define getdelim w_getdelim
#define getline w_getline
#define perror w_perror

/* belay's main and the tests', called with bytes by win/start.c, which declares it */
#define main belay_main

#endif
