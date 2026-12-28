#include "test_compat.h"

int t_none(void) { errno = ENOSYS; return -1; }

int t_utimes(const char *path, const struct timeval t[2]) {
    struct timespec s[2];
    for (int i = 0; t != NULL && i < 2; i++) s[i] = (struct timespec){ t[i].tv_sec, t[i].tv_usec * 1000 };
    return utimensat(AT_FDCWD, path, t != NULL ? s : NULL, 0);
}

int t_truncate(const char *path, off_t size) {
    const int fd = open(path, O_WRONLY);
    if (fd == -1) return -1;
    const int rc = ftruncate(fd, size);
    close(fd);
    return rc;
}

FILE *t_fmemopen(void *p, size_t n, const char *mode) {
    FILE *f = tmpfile();
    (void)mode;
    if (f == NULL) return NULL;
    if (n > 0 && fwrite(p, 1, n, f) != n) { fclose(f); return NULL; }
    rewind(f);
    return f;
}

/* Of all that is left in the stream, which is how the tests read a number from a command. */
int t_fscanf(FILE *f, const char *fmt, ...) {
    char b[65536];
    const size_t n = fread(b, 1, sizeof b - 1, f);
    b[n] = '\0';
    va_list ap;
    va_start(ap, fmt);
    const int k = vsscanf(b, fmt, ap);
    va_end(ap);
    return k;
}

int t_rand_r(unsigned *seed) { *seed = *seed * 1103515245u + 12345u; return (int)(*seed >> 16 & 0x7fff); }

/* Not in one step, as the call it stands in for: for tests that swap two names while belay is not looking. */
int t_exchange(int afd, const char *a, int bfd, const char *b) {
    char t[PATH_MAX];
    snprintf(t, sizeof t, "%s.exchange", a);
    return renameat(afd, a, afd, t) == 0 && renameat(bfd, b, afd, a) == 0 && renameat(afd, t, bfd, b) == 0 ? 0 : -1;
}
