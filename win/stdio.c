/*
 *  stdio. Microsoft's turns "\n" into "\r\n" and has neither open_memstream
 *  nor fopencookie, and belay prints through both; so this is one small
 *  enough to read: a file number, a stream in memory, or a caller's own
 *  write, behind one buffer.
 */
#include "nt.h"

struct w_FILE {
    int fd;                             /* -1: memory or a cookie */
    bool rd, wr, eof, err, std, line;
    enum doing { IDLE, READING, WRITING } what;
    unsigned char *buf;
    size_t cap, at, have;               /* reading: buf[at..have); writing: buf[0..have) */
    int unread;                         /* a byte put back; -1: none */
    char **mem; size_t *mem_n; size_t mem_cap;      /* open_memstream's */
    void *cookie; cookie_io_functions_t io;
    HANDLE child;                       /* popen's */
    struct w_FILE *next;
};

#define BUF 65536
static struct w_FILE g_in = { .fd = 0, .rd = true, .std = true, .unread = -1 };
static struct w_FILE g_out = { .fd = 1, .wr = true, .std = true, .unread = -1 };
static struct w_FILE g_err = { .fd = 2, .wr = true, .std = true, .line = true, .unread = -1 };
w_FILE *const w_std[3] = { &g_in, &g_out, &g_err };
static w_FILE *g_open;                  /* for fflush(NULL); the worker is a thread, so under a lock */
static SRWLOCK g_lock = SRWLOCK_INIT;

static int modes(const char *m, bool *rd, bool *wr) {
    const bool plus = strchr(m, '+') != NULL, excl = strchr(m, 'x') != NULL;
    *rd = m[0] == 'r' || plus;
    *wr = m[0] != 'r' || plus;
    const int rw = plus ? O_RDWR : *wr ? O_WRONLY : O_RDONLY;
    return m[0] == 'r' ? rw : rw | O_CREAT | (excl ? O_EXCL : 0) | (m[0] == 'a' ? O_APPEND : O_TRUNC);
}

static w_FILE *stream(int fd, bool rd, bool wr) {
    w_FILE *f = calloc(1, sizeof *f);
    if (f == NULL) return NULL;
    f->fd = fd;
    f->rd = rd;
    f->wr = wr;
    f->unread = -1;
    AcquireSRWLockExclusive(&g_lock);
    f->next = g_open;
    g_open = f;
    ReleaseSRWLockExclusive(&g_lock);
    return f;
}

w_FILE *w_fdopen(int fd, const char *mode) {
    bool rd, wr;
    modes(mode, &rd, &wr);
    if (win_handle(fd) == NULL) return NULL;
    return stream(fd, rd, wr);
}

w_FILE *w_fopen(const char *path, const char *mode) {
    bool rd, wr;
    const int fd = w_open(path, modes(mode, &rd, &wr), 0666);
    if (fd == -1) return NULL;
    w_FILE *f = stream(fd, rd, wr);
    if (f == NULL) w_close(fd);
    return f;
}

w_FILE *w_open_memstream(char **p, size_t *n) {
    char *b = malloc(1);
    w_FILE *f = b != NULL ? stream(-1, false, true) : NULL;
    if (f == NULL) { free(b); return NULL; }
    b[0] = '\0';
    f->mem = p;
    f->mem_n = n;
    f->mem_cap = 1;
    *p = b;
    *n = 0;
    return f;
}

w_FILE *w_fopencookie(void *cookie, const char *mode, cookie_io_functions_t io) {
    bool rd, wr;
    modes(mode, &rd, &wr);
    w_FILE *f = stream(-1, rd, wr);
    if (f != NULL) { f->cookie = cookie; f->io = io; }
    return f;
}

w_FILE *w_tmpfile(void) {
    char name[] = "/tmp/belay_tmp_XXXXXX";
    const int fd = w_mkstemp(name);
    if (fd == -1) return NULL;
    w_unlink(name);
    return w_fdopen(fd, "w+b");
}

static int put(w_FILE *f, const char *p, size_t n) {
    if (f->mem != NULL) {
        if (*f->mem_n + n + 1 > f->mem_cap) {
            size_t c = f->mem_cap;
            while (c < *f->mem_n + n + 1) c = c < 256 ? 256 : c * 2;
            char *b = realloc(*f->mem, c);
            if (b == NULL) { f->err = true; errno = ENOMEM; return -1; }
            *f->mem = b;
            f->mem_cap = c;
        }
        memcpy(*f->mem + *f->mem_n, p, n);
        *f->mem_n += n;
        (*f->mem)[*f->mem_n] = '\0';
        return 0;
    }
    while (n > 0) {
        const ssize_t k = f->fd >= 0 ? w_write(f->fd, p, n) : f->io.write != NULL ? f->io.write(f->cookie, p, n) : (ssize_t)n;
        if (k <= 0) { f->err = true; return -1; }
        p += k;
        n -= (size_t)k;
    }
    return 0;
}

/* What is written goes out; what was read ahead is given back to the file. */
static int settle(w_FILE *f) {
    int rc = 0;
    if (f->what == WRITING && f->have > 0) rc = put(f, (const char *)f->buf, f->have);
    if (f->what == READING && f->fd >= 0 && (f->at < f->have || f->unread != -1))
        w_lseek(f->fd, -(off_t)(f->have - f->at) - (f->unread != -1), SEEK_CUR);     /* a pipe's stays read */
    f->at = f->have = 0;
    f->unread = -1;
    f->what = IDLE;
    return rc;
}

static bool ready(w_FILE *f, enum doing what) {
    if (what == READING ? !f->rd : !f->wr) { errno = EBADF; f->err = true; return false; }
    if (f->what != what) { if (settle(f) == -1) return false; f->what = what; }
    if (f->buf == NULL) {
        if ((f->buf = malloc(BUF)) == NULL) { f->err = true; return false; }
        f->cap = BUF;
    }
    return true;
}

size_t w_fwrite(const void *p, size_t size, size_t n, w_FILE *f) {
    const size_t want = size * n;
    if (want == 0 || !ready(f, WRITING)) return 0;
    if (f->have + want > f->cap && f->have > 0) {
        const size_t h = f->have;
        f->have = 0;
        if (put(f, (const char *)f->buf, h) == -1) return 0;
    }
    if (want >= f->cap) return put(f, p, want) == -1 ? 0 : n;
    memcpy(f->buf + f->have, p, want);
    f->have += want;
    if (f->line || f->mem != NULL) {    /* a stream in memory is right after each write */
        const size_t h = f->have;
        f->have = 0;
        if (put(f, (const char *)f->buf, h) == -1) return 0;
    }
    return n;
}

static bool more(w_FILE *f) {
    if (!ready(f, READING)) return false;
    if (f == &g_in) w_fflush(w_std[1]);
    const ssize_t k = f->fd >= 0 ? w_read(f->fd, f->buf, f->cap) : f->io.read != NULL ? f->io.read(f->cookie, (char *)f->buf, f->cap) : 0;
    f->at = 0;
    f->have = k > 0 ? (size_t)k : 0;
    if (k == 0) f->eof = true;
    if (k < 0) f->err = true;
    return k > 0;
}

int w_fgetc(w_FILE *f) {
    if (f->unread != -1) { const int c = f->unread; f->unread = -1; return c; }
    if ((f->what != READING || f->at >= f->have) && !more(f)) return EOF;
    return f->buf[f->at++];
}

int w_ungetc(int c, w_FILE *f) {
    if (c == EOF) return EOF;
    f->unread = (unsigned char)c;
    f->eof = false;
    return c;
}

size_t w_fread(void *p, size_t size, size_t n, w_FILE *f) {
    char *o = p;
    size_t want = size * n, got = 0;
    if (want == 0) return 0;
    if (f->unread != -1) { o[got++] = (char)f->unread; f->unread = -1; }
    while (got < want) {
        if ((f->what != READING || f->at >= f->have) && !more(f)) break;
        const size_t k = f->have - f->at < want - got ? f->have - f->at : want - got;
        memcpy(o + got, f->buf + f->at, k);
        f->at += k;
        got += k;
    }
    return got / size;
}

ssize_t w_getdelim(char **line, size_t *cap, int delim, w_FILE *f) {
    size_t n = 0;
    if (*line == NULL) *cap = 0;
    for (;;) {
        const unsigned char *from;
        unsigned char one;
        size_t k;
        if (f->unread != -1) { one = (unsigned char)f->unread; f->unread = -1; from = &one; k = 1; }
        else {
            if ((f->what != READING || f->at >= f->have) && !more(f)) break;
            from = f->buf + f->at;
            const unsigned char *e = memchr(from, delim, f->have - f->at);
            k = e != NULL ? (size_t)(e - from) + 1 : f->have - f->at;
            f->at += k;
        }
        if (n + k + 1 > *cap) {
            size_t c = *cap ? *cap : 128;
            while (c < n + k + 1) c *= 2;
            char *b = realloc(*line, c);
            if (b == NULL) { f->err = true; return -1; }
            *line = b;
            *cap = c;
        }
        memcpy(*line + n, from, k);
        n += k;
        if ((unsigned char)(*line)[n - 1] == (unsigned char)delim) break;
    }
    if (n == 0) return -1;
    (*line)[n] = '\0';
    return (ssize_t)n;
}
ssize_t w_getline(char **line, size_t *cap, w_FILE *f) { return w_getdelim(line, cap, '\n', f); }

char *w_fgets(char *s, int n, w_FILE *f) {
    int k = 0;
    while (k < n - 1) {
        const int c = w_fgetc(f);
        if (c == EOF) break;
        s[k++] = (char)c;
        if (c == '\n') break;
    }
    if (k == 0) return NULL;
    s[k] = '\0';
    return s;
}

int w_fputc(int c, w_FILE *f) { const char b = (char)c; return w_fwrite(&b, 1, 1, f) == 1 ? (unsigned char)c : EOF; }
int w_fputs(const char *s, w_FILE *f) { const size_t n = strlen(s); return n == 0 || w_fwrite(s, 1, n, f) == n ? 0 : EOF; }
int w_puts(const char *s) { return w_fputs(s, w_std[1]) == EOF || w_fputc('\n', w_std[1]) == EOF ? EOF : 0; }

int w_vfprintf(w_FILE *f, const char *fmt, va_list ap) {
    char b[2048], *p = b;
    va_list again;
    va_copy(again, ap);
    int n = vsnprintf(b, sizeof b, fmt, ap);
    if (n >= (int)sizeof b) {
        p = malloc((size_t)n + 1);
        if (p == NULL) n = -1;
        else vsnprintf(p, (size_t)n + 1, fmt, again);
    }
    va_end(again);
    if (n > 0 && w_fwrite(p, 1, (size_t)n, f) != (size_t)n) n = -1;
    if (p != b) free(p);
    return n;
}
int w_fprintf(w_FILE *f, const char *fmt, ...) { va_list ap; va_start(ap, fmt); const int n = w_vfprintf(f, fmt, ap); va_end(ap); return n; }
int w_printf(const char *fmt, ...) { va_list ap; va_start(ap, fmt); const int n = w_vfprintf(w_std[1], fmt, ap); va_end(ap); return n; }
int w_dprintf(int fd, const char *fmt, ...) {
    w_FILE f = { .fd = fd, .wr = true, .line = true, .unread = -1 };
    va_list ap;
    va_start(ap, fmt);
    const int n = w_vfprintf(&f, fmt, ap);
    va_end(ap);
    free(f.buf);
    return n;
}

int w_fflush(w_FILE *f) {
    if (f != NULL) {
        if (f->what != WRITING) return 0;
        const size_t h = f->have;
        f->have = 0;
        return h > 0 ? put(f, (const char *)f->buf, h) : 0;
    }
    int rc = w_fflush(&g_out) | w_fflush(&g_err);
    AcquireSRWLockShared(&g_lock);
    for (w_FILE *g = g_open; g != NULL; g = g->next) rc |= w_fflush(g);
    ReleaseSRWLockShared(&g_lock);
    return rc;
}

int w_fseeko(w_FILE *f, off_t at, int how) {
    if (settle(f) == -1) return -1;
    f->eof = false;
    if (f->fd < 0) { errno = ESPIPE; return -1; }
    return w_lseek(f->fd, at, how) == -1 ? -1 : 0;
}
off_t w_ftello(w_FILE *f) {
    if (f->mem != NULL) return (off_t)*f->mem_n;
    if (f->fd < 0) { errno = ESPIPE; return -1; }
    const off_t at = w_lseek(f->fd, 0, SEEK_CUR);
    if (at == -1) return -1;
    return f->what == WRITING ? at + (off_t)f->have : at - (off_t)(f->have - f->at) - (f->unread != -1);
}
void w_rewind(w_FILE *f) { w_fseeko(f, 0, SEEK_SET); f->err = false; }
int w_feof(w_FILE *f) { return f->eof; }
int w_ferror(w_FILE *f) { return f->err; }
void w_clearerr(w_FILE *f) { f->eof = f->err = false; }
int w_fileno(w_FILE *f) { if (f->fd < 0) errno = EBADF; return f->fd; }
int w_setvbuf(w_FILE *f, char *buf, int mode, size_t n) { (void)buf; (void)n; f->line = mode != _IOFBF; return 0; }

int w_fclose(w_FILE *f) {
    if (!f->std) {
        AcquireSRWLockExclusive(&g_lock);
        for (w_FILE **q = &g_open; *q != NULL; q = &(*q)->next) if (*q == f) { *q = f->next; break; }
        ReleaseSRWLockExclusive(&g_lock);
    }
    int rc = settle(f);
    if (f->err) rc = -1;
    if (f->fd < 0 && f->io.close != NULL && f->io.close(f->cookie) != 0) rc = -1;
    if (f->fd >= 0 && w_close(f->fd) == -1) rc = -1;
    free(f->buf);
    if (f->std) { f->buf = NULL; f->fd = -1; return rc; }
    free(f);
    return rc == 0 ? 0 : EOF;
}

void w_perror(const char *s) { w_fprintf(w_std[2], "%s: %s\n", s, strerror(errno)); }

/* ---- a command's output or input ---- */

w_FILE *w_popen(const char *cmd, const char *mode) {
    int p[2];
    pid_t pid;
    if (w_pipe(p) == -1) return NULL;
    const bool in = mode[0] == 'r';
    posix_spawn_file_actions_t a;
    posix_spawn_file_actions_init(&a);
    posix_spawn_file_actions_adddup2(&a, p[in ? 1 : 0], in ? 1 : 0);
    char *argv[] = { (char *)"sh", (char *)"-c", (char *)cmd, NULL };
    const int e = posix_spawnp(&pid, "sh", &a, NULL, argv, w_environ);
    w_close(p[in ? 1 : 0]);
    if (e != 0) { w_close(p[in ? 0 : 1]); errno = e; return NULL; }
    w_FILE *f = w_fdopen(p[in ? 0 : 1], in ? "r" : "w");
    if (f != NULL) f->child = (HANDLE)(intptr_t)pid;
    return f;
}
int w_pclose(w_FILE *f) {
    const pid_t pid = (pid_t)(intptr_t)f->child;
    int st = -1;
    w_fclose(f);
    return waitpid(pid, &st, 0) == -1 ? -1 : st;
}
