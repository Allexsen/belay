/* Memory maps, locks, waiting on pipes, time, and small things of libc's. */
#include "nt.h"
#include <bcrypt.h>

/* ---- maps ---- */

void *mmap(void *at, size_t len, int prot, int flags, int fd, off_t from) {
    (void)at;
    if (len == 0) { errno = EINVAL; return MAP_FAILED; }
    if (flags & MAP_ANONYMOUS) {
        void *p = VirtualAlloc(NULL, len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (p == NULL) { win_fail(GetLastError()); return MAP_FAILED; }
        return p;
    }
    const HANDLE h = win_handle(fd);
    if (h == NULL) return MAP_FAILED;
    const bool w = (prot & PROT_WRITE) && (flags & MAP_SHARED);
    const HANDLE m = CreateFileMappingW(h, NULL, w ? PAGE_READWRITE : prot & PROT_WRITE ? PAGE_WRITECOPY : PAGE_READONLY, 0, 0, NULL);
    if (m == NULL) { win_fail(GetLastError()); return MAP_FAILED; }
    void *p = MapViewOfFile(m, w ? FILE_MAP_WRITE : prot & PROT_WRITE ? FILE_MAP_COPY : FILE_MAP_READ, (DWORD)((uint64_t)from >> 32), (DWORD)from, len);
    const DWORD e = GetLastError();
    CloseHandle(m);                     /* the view keeps it */
    if (p == NULL) { win_fail(e); return MAP_FAILED; }
    return p;
}
int munmap(void *p, size_t len) {
    (void)len;
    return UnmapViewOfFile(p) || VirtualFree(p, 0, MEM_RELEASE) ? 0 : win_fail(GetLastError());
}
int msync(void *p, size_t len, int flags) { (void)flags; return FlushViewOfFile(p, len) ? 0 : win_fail(GetLastError()); }

/* ---- a lock on a whole file ---- */

/* Windows' lock keeps others from the bytes it covers. This one covers one
 * byte at 2^62, which no file of belay's has, so it only says "locked". */
int flock(int fd, int op) {
    const HANDLE h = win_handle(fd);
    OVERLAPPED o = { .OffsetHigh = 0x40000000 };
    if (h == NULL) return -1;
    if (op & LOCK_UN) {
        UnlockFileEx(h, 0, 1, 0, &o);
        return 0;
    }
    UnlockFileEx(h, 0, 1, 0, &o);       /* held already in the other way: given up first, as flock may */
    if (LockFileEx(h, (op & LOCK_EX ? LOCKFILE_EXCLUSIVE_LOCK : 0) | (op & LOCK_NB ? LOCKFILE_FAIL_IMMEDIATELY : 0), 0, 1, 0, &o)) return 0;
    const DWORD e = GetLastError();
    if (e == ERROR_LOCK_VIOLATION || e == ERROR_IO_PENDING) { errno = EWOULDBLOCK == EAGAIN ? EAGAIN : EWOULDBLOCK; return -1; }
    return win_fail(e);
}

/* ---- pipes ---- */

/* Waits for `us`, by a timer of its own: Sleep(1) lasts until the clock's
 * next tick, 15.6 ms. */
static void nap(HANDLE timer, LONG64 us) {
    LARGE_INTEGER t = { .QuadPart = -10 * us };
    if (timer == NULL || !SetWaitableTimer(timer, &t, 0, NULL, NULL, FALSE) || WaitForSingleObject(timer, 100) != WAIT_OBJECT_0) Sleep(1);
}

/* A pipe of CreatePipe's cannot be waited on, so it is looked at again and
 * again: after an eighth of the time waited so far, 50 us to 4 ms. */
int poll(struct pollfd *p, nfds_t n, int ms) {
    LARGE_INTEGER hz, t0, now;
    QueryPerformanceFrequency(&hz);
    QueryPerformanceCounter(&t0);
    HANDLE timer = NULL;
    for (;;) {
        int some = 0;
        for (nfds_t i = 0; i < n; i++) {
            p[i].revents = 0;
            if (p[i].fd < 0) continue;
            const HANDLE h = win_handle(p[i].fd);
            DWORD have = 0;
            if (h == NULL) p[i].revents = POLLNVAL;
            else if (GetFileType(h) != FILE_TYPE_PIPE) p[i].revents = p[i].events & (POLLIN | POLLOUT);
            else if (!PeekNamedPipe(h, NULL, 0, NULL, &have, NULL)) p[i].revents = GetLastError() == ERROR_BROKEN_PIPE ? POLLHUP : p[i].events & POLLOUT;
            else p[i].revents = (short)((have > 0 ? p[i].events & POLLIN : 0) | (p[i].events & POLLOUT));
            some += p[i].revents != 0;
        }
        QueryPerformanceCounter(&now);
        const LONG64 us = (now.QuadPart - t0.QuadPart) * 1000000 / hz.QuadPart, left = ms < 0 ? INT64_MAX : ms * 1000LL - us;
        if (some > 0 || left <= 0) {
            if (timer != NULL) CloseHandle(timer);
            return some;
        }
        if (timer == NULL) timer = CreateWaitableTimerExW(NULL, NULL, CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, TIMER_ALL_ACCESS);
        LONG64 wait = us / 8 < 50 ? 50 : us / 8 > 4000 ? 4000 : us / 8;
        nap(timer, wait < left ? wait : left);
    }
}

/* ---- time ---- */

/* The clock NTFS stamps files by, not the finer one: a file written after
 * a time read here never bears an earlier one. */
int w_clock_gettime(int clock, struct timespec *t) {
    if (clock == CLOCK_MONOTONIC) {
        LARGE_INTEGER f, c;
        QueryPerformanceFrequency(&f);
        QueryPerformanceCounter(&c);
        t->tv_sec = c.QuadPart / f.QuadPart;
        t->tv_nsec = (long)((c.QuadPart % f.QuadPart) * 1000000000LL / f.QuadPart);
        return 0;
    }
    FILETIME now;
    GetSystemTimeAsFileTime(&now);
    const int64_t u = (int64_t)((uint64_t)now.dwHighDateTime << 32 | now.dwLowDateTime) - 116444736000000000LL;
    t->tv_sec = u / 10000000;
    t->tv_nsec = (long)(u % 10000000 * 100);
    return 0;
}
int w_nanosleep(const struct timespec *t, struct timespec *left) {
    Sleep((DWORD)(t->tv_sec * 1000 + (t->tv_nsec + 999999) / 1000000));
    if (left != NULL) left->tv_sec = left->tv_nsec = 0;
    return 0;
}
unsigned w_sleep(unsigned s) { Sleep(s * 1000); return 0; }
int w_usleep(unsigned us) { Sleep((us + 999) / 1000); return 0; }
struct tm *w_gmtime_r(const time_t *t, struct tm *out) { return gmtime_s(out, t) == 0 ? out : NULL; }
struct tm *w_localtime_r(const time_t *t, struct tm *out) { return localtime_s(out, t) == 0 ? out : NULL; }

/* ---- libc's ---- */

char *w_strndup(const char *s, size_t n) {
    const size_t k = strnlen(s, n);
    char *r = malloc(k + 1);
    if (r == NULL) return NULL;
    memcpy(r, s, k);
    r[k] = '\0';
    return r;
}

void *memmem(const void *a, size_t an, const void *b, size_t bn) {
    const char *p = a, *n = b;
    if (bn == 0) return (void *)(uintptr_t)a;
    for (const char *end = p + an; (size_t)(end - p) >= bn;) {
        p = memchr(p, n[0], (size_t)(end - p) - bn + 1);
        if (p == NULL) return NULL;
        if (memcmp(p, n, bn) == 0) return (void *)(uintptr_t)p;
        p++;
    }
    return NULL;
}

static int named(char *t, int flags, bool dir) {
    static const char al[] = "abcdefghijklmnopqrstuvwxyz0123456789";     /* names differ in more than case */
    const size_t n = strlen(t);
    if (n < 6 || memcmp(t + n - 6, "XXXXXX", 6) != 0) { errno = EINVAL; return -1; }
    for (int i = 0; i < 100; i++) {
        unsigned char r[6];
        if (BCryptGenRandom(NULL, r, sizeof r, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) { errno = EIO; return -1; }
        for (int k = 0; k < 6; k++) t[n - 6 + (size_t)k] = al[r[k] % 36];
        const int fd = dir ? w_mkdir(t, 0700) : w_open(t, O_RDWR | O_CREAT | O_EXCL | (flags & ~O_ACCMODE), 0600);
        if (fd != -1 || errno != EEXIST) return fd;
    }
    return -1;
}
int w_mkostemp(char *t, int flags) { return named(t, flags, false); }
int w_mkstemp(char *t) { return named(t, 0, false); }
char *w_mkdtemp(char *t) { return named(t, 0, true) == -1 ? NULL : t; }

/* *, ? and [...] as fnmatch(3) has them, with no flag but FNM_PATHNAME. */
int fnmatch(const char *p, const char *s, int flags) {
    for (; *p; p++, s++) {
        if (*p == '*') {
            while (*p == '*') p++;
            for (;; s++) {
                if (fnmatch(p, s, flags) == 0) return 0;
                if (*s == '\0' || ((flags & FNM_PATHNAME) && *s == '/')) return FNM_NOMATCH;
            }
        }
        if (*s == '\0') return FNM_NOMATCH;
        if (*p == '?') { if ((flags & FNM_PATHNAME) && *s == '/') return FNM_NOMATCH; continue; }
        if (*p == '[') {
            const char *q = p + 1;
            const bool not = *q == '!' || *q == '^';
            bool in = false;
            if (not) q++;
            for (const char *first = q; *q && (*q != ']' || q == first); q++) {
                const unsigned char lo = (unsigned char)*q;
                unsigned char hi = lo;
                if (q[1] == '-' && q[2] && q[2] != ']') { hi = (unsigned char)q[2]; q += 2; }
                in |= (unsigned char)*s >= lo && (unsigned char)*s <= hi;
            }
            if (*q == ']') { if (in == not) return FNM_NOMATCH; p = q; continue; }
        } else if (*p == '\\' && p[1]) {
            p++;
        }
        if (*p != *s) return FNM_NOMATCH;
    }
    return *s == '\0' ? 0 : FNM_NOMATCH;
}

long w_sysconf(int what) {
    SYSTEM_INFO i;
    GetSystemInfo(&i);
    return what == _SC_PAGESIZE ? (long)i.dwPageSize : what == _SC_NPROCESSORS_ONLN ? (long)i.dwNumberOfProcessors : what == _SC_CLK_TCK ? 100 : -1;
}
