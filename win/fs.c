/*
 *  Files: opened, asked about, named and removed, by POSIX's rules over NT.
 *  A number stands for a handle through Microsoft's own table, so what it
 *  gives a new process, and closes at the end, is right by itself. Every
 *  file is opened shared for everything: belay is in no other program's way.
 */
#include "nt.h"

#define SHARE_ALL (FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
#define COMMON (FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_FOR_BACKUP_INTENT)
#ifndef IO_REPARSE_TAG_LX_SYMLINK
#define IO_REPARSE_TAG_LX_SYMLINK 0xA000001DL
#endif

int win_fail(DWORD e) {
    switch (e) {
    case ERROR_FILE_NOT_FOUND: case ERROR_PATH_NOT_FOUND: case ERROR_INVALID_NAME: case ERROR_BAD_NETPATH: case ERROR_BAD_NET_NAME:
    case ERROR_DELETE_PENDING: case ERROR_INVALID_DRIVE: case ERROR_BAD_PATHNAME: case ERROR_NOT_READY: errno = ENOENT; break;
    case ERROR_ACCESS_DENIED: case ERROR_SHARING_VIOLATION: case ERROR_PRIVILEGE_NOT_HELD: case ERROR_CANT_ACCESS_FILE: case ERROR_WRITE_PROTECT: errno = EACCES; break;
    case ERROR_FILE_EXISTS: case ERROR_ALREADY_EXISTS: errno = EEXIST; break;
    case ERROR_DIR_NOT_EMPTY: errno = ENOTEMPTY; break;
    case ERROR_DIRECTORY: errno = ENOTDIR; break;
    case ERROR_DISK_FULL: case ERROR_HANDLE_DISK_FULL: errno = ENOSPC; break;
    case ERROR_DISK_QUOTA_EXCEEDED: errno = EDQUOT; break;
    case ERROR_NOT_ENOUGH_MEMORY: case ERROR_OUTOFMEMORY: case ERROR_COMMITMENT_LIMIT: errno = ENOMEM; break;
    case ERROR_TOO_MANY_OPEN_FILES: errno = EMFILE; break;
    case ERROR_INVALID_HANDLE: errno = EBADF; break;
    case ERROR_NOT_SAME_DEVICE: errno = EXDEV; break;
    case ERROR_BROKEN_PIPE: case ERROR_NO_DATA: case ERROR_PIPE_NOT_CONNECTED: errno = EPIPE; break;
    case ERROR_FILENAME_EXCED_RANGE: errno = ENAMETOOLONG; break;
    case ERROR_TOO_MANY_LINKS: errno = EMLINK; break;
    case ERROR_CANT_RESOLVE_FILENAME: errno = ELOOP; break;
    case ERROR_INVALID_PARAMETER: case ERROR_NEGATIVE_SEEK: errno = EINVAL; break;
    case ERROR_NOT_SUPPORTED: case ERROR_INVALID_FUNCTION: case ERROR_CALL_NOT_IMPLEMENTED: errno = ENOTSUP; break;
    case ERROR_LOCK_VIOLATION: errno = EAGAIN; break;
    case ERROR_USER_MAPPED_FILE: case ERROR_BUSY: errno = EBUSY; break;
    case ERROR_FILE_TOO_LARGE: errno = EFBIG; break;
    default: errno = EIO;
    }
    return -1;
}

int win_fail_nt(NTSTATUS s) {
    switch ((ULONG)s) {
    case 0xC0000056u: errno = ENOENT; return -1;            /* being deleted */
    case 0xC00000BAu: errno = EISDIR; return -1;
    case 0xC0000103u: errno = ENOTDIR; return -1;
    case 0xC0000121u: errno = EBUSY; return -1;             /* CANNOT_DELETE: mapped by some program */
    default: return win_fail(RtlNtStatusToDosError(s));
    }
}

/* ---- numbers ---- */

#define FDS 8192
static struct { uint64_t dev; int flags; bool root, known; } g_fd[FDS];

HANDLE win_handle(int fd) {
    if (fd < 0 || fd >= FDS) { errno = EBADF; return NULL; }
    const HANDLE h = (HANDLE)_get_osfhandle(fd);
    if (h == INVALID_HANDLE_VALUE || h == NULL || (intptr_t)h == -2) { errno = EBADF; return NULL; }
    return h;
}

int win_fd(HANDLE h, int flags) {
    const int fd = _open_osfhandle((intptr_t)h, _O_BINARY | _O_NOINHERIT);
    if (fd == -1) { CloseHandle(h); errno = EMFILE; return -1; }
    if (fd >= FDS) { _close(fd); errno = EMFILE; return -1; }
    g_fd[fd].flags = flags;
    g_fd[fd].root = g_fd[fd].known = false;
    return fd;
}

bool win_fd_is_root(int fd) { return fd >= 0 && fd < FDS && g_fd[fd].root; }

static uint64_t dev_of(HANDLE h) {
    FILE_ID_INFO id;
    if (GetFileInformationByHandleEx(h, FileIdInfo, &id, sizeof id)) return id.VolumeSerialNumber;
    BY_HANDLE_FILE_INFORMATION b;
    return GetFileInformationByHandle(h, &b) ? b.dwVolumeSerialNumber : 0;
}

uint64_t win_dev_of_fd(int fd) {
    if (fd < 0 || fd >= FDS) return 0;
    if (!g_fd[fd].known) {
        const HANDLE h = win_handle(fd);
        g_fd[fd].dev = h != NULL ? dev_of(h) : 0;
        g_fd[fd].known = true;
    }
    return g_fd[fd].dev;
}

int w_close(int fd) {
    if (win_handle(fd) == NULL) return -1;
    g_fd[fd].root = g_fd[fd].known = false;
    return _close(fd);
}

int w_dup(int fd) {
    const HANDLE h = win_handle(fd), me = GetCurrentProcess();
    HANDLE n;
    if (h == NULL) return -1;
    if (!DuplicateHandle(me, h, me, &n, 0, FALSE, DUPLICATE_SAME_ACCESS)) return win_fail(GetLastError());
    const int to = win_fd(n, g_fd[fd].flags);
    if (to != -1) g_fd[to] = g_fd[fd];
    return to;
}

int w_dup2(int fd, int to) {
    if (win_handle(fd) == NULL) return -1;
    if (to < 0 || to >= FDS) { errno = EBADF; return -1; }
    if (fd == to) return to;
    if (_dup2(fd, to) != 0) return -1;
    g_fd[to] = g_fd[fd];
    return to;
}

static int flushed(int fd, ULONG flags);

int w_fcntl(int fd, int cmd, ...) {
    if (win_handle(fd) == NULL) return -1;
    switch (cmd) {
    case F_DUPFD: case F_DUPFD_CLOEXEC: return w_dup(fd);
    case F_GETFD: return FD_CLOEXEC;    /* no handle of belay's is a child's but the ones given it */
    case F_SETFD: return 0;
    case F_GETFL: return g_fd[fd].flags & (O_ACCMODE | O_APPEND | O_NONBLOCK);
    case F_BARRIERFSYNC: return flushed(fd, 0);
    case F_SETFL: return 0;             /* only O_NONBLOCK can be asked, and is nothing here */
    default: errno = EINVAL; return -1;
    }
}

/* ---- open ---- */

/* A link as belay has it: a symbolic link, or a junction. Other reparse
 * points (a file kept in the cloud, one compressed) are what they stand for. */
bool win_is_link(ULONG attributes, ULONG tag) {
    return (attributes & FILE_ATTRIBUTE_REPARSE_POINT) &&
           (tag == IO_REPARSE_TAG_SYMLINK || tag == IO_REPARSE_TAG_MOUNT_POINT || tag == IO_REPARSE_TAG_LX_SYMLINK);
}

/* Its content, or a directory's entries, are not here: reading would fetch them (WN-L3). */
#define ELSEWHERE (FILE_ATTRIBUTE_OFFLINE | 0x00040000u /* RECALL_ON_OPEN */ | 0x00400000u /* RECALL_ON_DATA_ACCESS */)

static int stat_handle(HANDLE h, struct nt_stat *st) {
    IO_STATUS_BLOCK io;
    const NTSTATUS s = NtQueryInformationFile(h, &io, st, sizeof *st, NT_FILE_STAT);
    if (NT_OK(s)) return 0;
    /* an older Windows, or a file system that does not know it */
    FILE_BASIC_INFO b;
    BY_HANDLE_FILE_INFORMATION i;
    FILE_ATTRIBUTE_TAG_INFO t = { 0, 0 };
    if (!GetFileInformationByHandleEx(h, FileBasicInfo, &b, sizeof b) || !GetFileInformationByHandle(h, &i)) return win_fail(GetLastError());
    GetFileInformationByHandleEx(h, FileAttributeTagInfo, &t, sizeof t);
    memset(st, 0, sizeof *st);
    st->id.QuadPart = (LONGLONG)((uint64_t)i.nFileIndexHigh << 32 | i.nFileIndexLow);
    st->created = b.CreationTime; st->accessed = b.LastAccessTime; st->written = b.LastWriteTime;
    st->changed = b.ChangeTime.QuadPart != 0 ? b.ChangeTime : b.LastWriteTime;
    st->size.QuadPart = (LONGLONG)((uint64_t)i.nFileSizeHigh << 32 | i.nFileSizeLow);
    st->alloc = st->size;
    st->attributes = i.dwFileAttributes;
    st->tag = t.ReparseTag;
    st->links = i.nNumberOfLinks;
    return 0;
}

static NTSTATUS nt_open(struct win_at *at, ACCESS_MASK access, ULONG how, ULONG options, ULONG attributes, HANDLE *h) {
    IO_STATUS_BLOCK io;
    return NtCreateFile(h, access | SYNCHRONIZE, &at->oa, &io, NULL, attributes, SHARE_ALL, how, options | COMMON, NULL, 0);
}

int w_openat(int dfd, const char *path, int flags, ...) {
    mode_t mode = 0666;
    if (flags & O_CREAT) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    struct win_at at;
    if (win_at(dfd, path, &at) == -1) return -1;
    if (at.root) {                      /* a handle of some directory stands for it: only its number is asked */
        WCHAR w[MAX_PATH];
        if (GetWindowsDirectoryW(w, MAX_PATH) < 3) { errno = ENOENT; return -1; }
        w[3] = 0;
        const HANDLE h = CreateFileW(w, FILE_READ_ATTRIBUTES, SHARE_ALL, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        if (h == INVALID_HANDLE_VALUE) return win_fail(GetLastError());
        const int fd = win_fd(h, flags);
        if (fd != -1) g_fd[fd].root = true;
        return fd;
    }
    const int rw = flags & O_ACCMODE;
    ACCESS_MASK access = FILE_READ_ATTRIBUTES;
    if (!(flags & O_PATH)) {
        if (rw == O_RDONLY || rw == O_RDWR) access |= FILE_GENERIC_READ;
        if (rw != O_RDONLY) access |= FILE_GENERIC_WRITE;
    } else if (flags & O_DIRECTORY) {
        access |= FILE_TRAVERSE;
    }
    const ULONG how = !(flags & O_CREAT) ? FILE_OPEN : flags & O_EXCL ? FILE_CREATE : FILE_OPEN_IF;
    ULONG options = flags & O_DIRECTORY ? FILE_DIRECTORY_FILE : rw != O_RDONLY || (flags & O_CREAT) ? FILE_NON_DIRECTORY_FILE : 0;
    const bool nofollow = (flags & O_NOFOLLOW) || ((flags & O_CREAT) && (flags & O_EXCL));
    if (nofollow) options |= FILE_OPEN_REPARSE_POINT;
    HANDLE h;
    NTSTATUS s = nt_open(&at, access, how, options, mode & 0200 ? FILE_ATTRIBUTE_NORMAL : FILE_ATTRIBUTE_READONLY, &h);
    /* A name whose file is being removed is not free until the handle that removes it closes: an instant */
    for (int i = 0; i < 100 && (ULONG)s == 0xC0000056u && (flags & O_CREAT); i++) {
        Sleep(1);
        s = nt_open(&at, access, how, options, mode & 0200 ? FILE_ATTRIBUTE_NORMAL : FILE_ATTRIBUTE_READONLY, &h);
    }
    if (!NT_OK(s)) return win_fail_nt(s);
    if (nofollow && how != FILE_CREATE) {
        FILE_ATTRIBUTE_TAG_INFO t = { 0, 0 };
        GetFileInformationByHandleEx(h, FileAttributeTagInfo, &t, sizeof t);
        if (win_is_link(t.FileAttributes, t.ReparseTag)) {
            if (!(flags & O_PATH)) { CloseHandle(h); errno = flags & O_DIRECTORY ? ENOTDIR : ELOOP; return -1; }
        } else if ((t.FileAttributes & ELSEWHERE) && rw != O_WRONLY && !(flags & O_PATH)) {
            CloseHandle(h);
            errno = EACCES;
            return -1;
        } else if (t.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {       /* not a link: what it stands for */
            CloseHandle(h);
            if (!NT_OK(s = nt_open(&at, access, how, options & ~FILE_OPEN_REPARSE_POINT, 0, &h))) return win_fail_nt(s);
        }
    }
    if (flags & O_TRUNC) {
        FILE_END_OF_FILE_INFO e = { .EndOfFile = { .QuadPart = 0 } };
        if (!SetFileInformationByHandle(h, FileEndOfFileInfo, &e, sizeof e)) { const DWORD x = GetLastError(); CloseHandle(h); return win_fail(x); }
    }
    return win_fd(h, flags);
}

int w_open(const char *path, int flags, ...) {
    va_list ap;
    va_start(ap, flags);
    const int mode = flags & O_CREAT ? va_arg(ap, int) : 0;
    va_end(ap);
    return w_openat(AT_FDCWD, path, flags, mode);
}

/* ---- reading and writing ---- */

ssize_t w_read(int fd, void *buf, size_t n) {
    const HANDLE h = win_handle(fd);
    DWORD got = 0;
    if (h == NULL) return -1;
    if (ReadFile(h, buf, n > (1u << 30) ? 1u << 30 : (DWORD)n, &got, NULL)) return got;
    const DWORD e = GetLastError();
    if (e == ERROR_BROKEN_PIPE || e == ERROR_HANDLE_EOF) return 0;
    if (e == ERROR_INVALID_FUNCTION) { errno = EISDIR; return -1; }
    return win_fail(e);
}

ssize_t w_write(int fd, const void *buf, size_t n) {
    const HANDLE h = win_handle(fd);
    DWORD put = 0;
    OVERLAPPED end = { .Offset = 0xffffffffu, .OffsetHigh = 0xffffffffu };      /* "at the end, wherever that is by then" */
    if (h == NULL) return -1;
    return WriteFile(h, buf, n > (1u << 30) ? 1u << 30 : (DWORD)n, &put, g_fd[fd].flags & O_APPEND ? &end : NULL) ? (ssize_t)put : win_fail(GetLastError());
}

/* At an offset, without moving the file's own: NT's call moves it for a
 * handle that waits, so it is put back. No two threads of belay share one. */
static ssize_t at_offset(int fd, void *in, const void *out, size_t n, off_t at) {
    const HANDLE h = win_handle(fd);
    LARGE_INTEGER zero = { .QuadPart = 0 }, was;
    if (h == NULL) return -1;
    if (at < 0) { errno = EINVAL; return -1; }
    if (!SetFilePointerEx(h, zero, &was, FILE_CURRENT)) return win_fail(GetLastError());
    OVERLAPPED o = { .Offset = (DWORD)at, .OffsetHigh = (DWORD)((uint64_t)at >> 32) };
    DWORD k = 0;
    const DWORD want = n > (1u << 30) ? 1u << 30 : (DWORD)n;
    const BOOL ok = in != NULL ? ReadFile(h, in, want, &k, &o) : WriteFile(h, out, want, &k, &o);
    const DWORD e = GetLastError();
    SetFilePointerEx(h, was, NULL, FILE_BEGIN);
    return ok ? (ssize_t)k : e == ERROR_HANDLE_EOF ? 0 : win_fail(e);
}
ssize_t w_pread(int fd, void *buf, size_t n, off_t at) { return at_offset(fd, buf, NULL, n, at); }
ssize_t w_pwrite(int fd, const void *buf, size_t n, off_t at) { return at_offset(fd, NULL, buf, n, at); }

off_t w_lseek(int fd, off_t at, int how) {
    const HANDLE h = win_handle(fd);
    LARGE_INTEGER to = { .QuadPart = at }, now;
    if (h == NULL) return -1;
    if (GetFileType(h) != FILE_TYPE_DISK) { errno = ESPIPE; return -1; }
    return SetFilePointerEx(h, to, &now, (DWORD)how) ? now.QuadPart : win_fail(GetLastError());
}

int w_ftruncate(int fd, off_t size) {
    const HANDLE h = win_handle(fd);
    FILE_END_OF_FILE_INFO e = { .EndOfFile = { .QuadPart = size } };
    if (h == NULL) return -1;
    return SetFileInformationByHandle(h, FileEndOfFileInfo, &e, sizeof e) ? 0 : win_fail(GetLastError());
}

/* As macOS's (WN-D1): what was written is handed to the disk, which may keep
 * it in its own memory; F_BARRIERFSYNC has the disk write out all it keeps.
 * A directory's entries are NTFS's journal's to keep: it cannot be flushed
 * through a handle that only reads, and need not be. */
static int flushed(int fd, ULONG flags) {
    const HANDLE h = win_handle(fd);
    IO_STATUS_BLOCK io;
    if (h == NULL) return -1;
    const NTSTATUS s = NtFlushBuffersFileEx(h, flags, NULL, 0, &io);
    if (NT_OK(s) || s == ST_ACCESS_DENIED || s == ST_INVALID_DEVICE_REQUEST) return 0;
    if (flags != 0 && (s == ST_INVALID_PARAMETER || s == ST_NOT_SUPPORTED)) return flushed(fd, 0);      /* another file system's */
    return win_fail_nt(s);
}
int w_fsync(int fd) { return flushed(fd, 2 /* FLUSH_FLAGS_NO_SYNC */); }

int w_pipe(int fd[2]) {
    HANDLE r, w;
    if (!CreatePipe(&r, &w, NULL, 1 << 16)) return win_fail(GetLastError());
    if ((fd[0] = win_fd(r, O_RDONLY)) == -1) { CloseHandle(w); return -1; }
    if ((fd[1] = win_fd(w, O_WRONLY)) == -1) { w_close(fd[0]); return -1; }
    return 0;
}

/* ---- stat ---- */

static struct timespec ts_of(LARGE_INTEGER t) {
    const int64_t u = t.QuadPart - 116444736000000000LL;     /* 100 ns since 1601 */
    int64_t s = u / 10000000, n = u % 10000000;
    if (n < 0) { s--; n += 10000000; }
    return (struct timespec){ .tv_sec = s, .tv_nsec = (long)(n * 100) };
}

static void fill(struct stat *st, const struct nt_stat *n, uint64_t dev) {
    memset(st, 0, sizeof *st);
    const bool link = win_is_link(n->attributes, n->tag), dir = !link && (n->attributes & FILE_ATTRIBUTE_DIRECTORY);
    st->st_dev = dev;
    st->st_ino = (uint64_t)n->id.QuadPart;
    st->st_mode = link ? S_IFLNK | 0777 : dir ? S_IFDIR | 0755 : S_IFREG | (n->attributes & FILE_ATTRIBUTE_READONLY ? 0444 : 0644);
    st->st_nlink = dir || n->links == 0 ? 1 : n->links;
    st->st_size = dir || link ? 0 : n->size.QuadPart;       /* a link's: its caller's, who knows its name */
    st->st_blksize = 4096;
    st->st_blocks = dir || link ? 0 : (n->alloc.QuadPart + 511) / 512;
    st->st_atim = ts_of(n->accessed);
    st->st_mtim = ts_of(n->written);
    st->st_ctim = ts_of(n->changed);
}

/* "/" itself, which Windows has not: a directory of the one user there is. */
static void fill_root(struct stat *st) {
    memset(st, 0, sizeof *st);
    st->st_mode = S_IFDIR | 0755;
    st->st_nlink = 1;
    st->st_ino = 1;
}

int w_fstat(int fd, struct stat *st) {
    const HANDLE h = win_handle(fd);
    struct nt_stat n;
    if (h == NULL) return -1;
    if (g_fd[fd].root) { fill_root(st); return 0; }
    const DWORD type = GetFileType(h);
    if (type != FILE_TYPE_DISK) {
        memset(st, 0, sizeof *st);
        st->st_mode = (type == FILE_TYPE_PIPE ? S_IFIFO : S_IFCHR) | 0600;
        st->st_nlink = 1;
        return 0;
    }
    if (stat_handle(h, &n) == -1) return -1;
    fill(st, &n, win_dev_of_fd(fd));
    return 0;
}

int w_fstatat(int dfd, const char *path, struct stat *st, int flags) {
    struct win_at at;
    struct nt_stat n;
    IO_STATUS_BLOCK io;
    if (path[0] == '\0' && (flags & AT_EMPTY_PATH)) return w_fstat(dfd, st);
    if (win_at(dfd, path, &at) == -1) return -1;
    if (at.root) { fill_root(st); return 0; }
    /* Asked by name, without opening it: what an entry costs (WN-S1). Never
     * from the directory's listing, which is not told of every write. */
    if ((flags & AT_SYMLINK_NOFOLLOW) && at.dir != NULL && at.name.Length > 0) {
        const NTSTATUS s = NtQueryInformationByName(&at.oa, &io, &n, sizeof n, NT_FILE_STAT);
        if (NT_OK(s) && !win_is_link(n.attributes, n.tag)) { fill(st, &n, win_dev_of_fd(dfd)); return 0; }
        if (!NT_OK(s) && s != ST_INVALID_INFO_CLASS && s != ST_INVALID_PARAMETER && s != ST_NOT_SUPPORTED && s != ST_INVALID_DEVICE_REQUEST &&
            s != ST_ACCESS_DENIED) return win_fail_nt(s);
    }
    HANDLE h;
    const bool nofollow = flags & AT_SYMLINK_NOFOLLOW;
    NTSTATUS s = nt_open(&at, FILE_READ_ATTRIBUTES, FILE_OPEN, nofollow ? FILE_OPEN_REPARSE_POINT : 0, 0, &h);
    if (!NT_OK(s)) return win_fail_nt(s);
    if (stat_handle(h, &n) == -1) { CloseHandle(h); return -1; }
    if (GetFileType(h) != FILE_TYPE_DISK) {                 /* /dev/null */
        memset(st, 0, sizeof *st);
        st->st_mode = S_IFCHR | 0666;
        st->st_nlink = 1;
    } else {
        fill(st, &n, dev_of(h));
    }
    CloseHandle(h);
    if (S_ISLNK(st->st_mode)) {         /* how long its target is, as POSIX has it */
        char t[PATH_MAX];
        const ssize_t k = w_readlinkat(dfd, path, t, sizeof t);
        if (k > 0) st->st_size = k;
    }
    return 0;
}
int w_lstat(const char *path, struct stat *st) { return w_fstatat(AT_FDCWD, path, st, AT_SYMLINK_NOFOLLOW); }
int w_stat(const char *path, struct stat *st) { return w_fstatat(AT_FDCWD, path, st, 0); }

int w_faccessat(int dfd, const char *path, int mode, int flags) {
    struct stat st;
    if (w_fstatat(dfd, path, &st, flags & AT_SYMLINK_NOFOLLOW) == -1) return -1;
    if ((mode & 2 /* W_OK */) && !(st.st_mode & 0200)) { errno = EACCES; return -1; }
    return 0;
}
int w_access(const char *path, int mode) { return w_faccessat(AT_FDCWD, path, mode, 0); }

/* ---- directories ---- */

struct w_DIR { int fd; bool restart, done; ULONG at, have; struct w_dirent e; _Alignas(8) unsigned char buf[1 << 16]; };

w_DIR *w_fdopendir(int fd) {
    struct stat st;
    if (w_fstat(fd, &st) == -1) return NULL;
    if (!S_ISDIR(st.st_mode)) { errno = ENOTDIR; return NULL; }
    w_DIR *d = malloc(sizeof *d);
    if (d == NULL) return NULL;
    d->fd = fd;
    d->restart = true;
    d->done = win_fd_is_root(fd);
    d->have = d->at = 0;
    return d;
}

w_DIR *w_opendir(const char *path) {
    const int fd = w_open(path, O_RDONLY | O_DIRECTORY);
    if (fd == -1) return NULL;
    w_DIR *d = w_fdopendir(fd);
    if (d == NULL) { const int e = errno; w_close(fd); errno = e; }
    return d;
}

struct w_dirent *w_readdir(w_DIR *d) {
    if (d->done) return NULL;
    if (d->at >= d->have) {
        IO_STATUS_BLOCK io;
        const HANDLE h = win_handle(d->fd);
        if (h == NULL) return NULL;
        const NTSTATUS s = NtQueryDirectoryFile(h, NULL, NULL, NULL, &io, d->buf, sizeof d->buf, (FILE_INFORMATION_CLASS)NT_DIR_EXTD, FALSE, NULL, d->restart);
        d->restart = false;
        if (s == ST_NO_MORE_FILES || s == ST_NO_SUCH_FILE) { d->done = true; return NULL; }
        if (!NT_OK(s)) { win_fail_nt(s); return NULL; }
        d->at = 0;
        d->have = (ULONG)io.Information;
    }
    const struct nt_dirent *e = (const struct nt_dirent *)(d->buf + d->at);
    d->at = e->next ? d->at + e->next : d->have;
    if (win_bytes(e->name, e->name_len / sizeof(WCHAR), d->e.d_name, sizeof d->e.d_name) == -1) return NULL;
    memcpy(&d->e.d_ino, e->id, sizeof d->e.d_ino);
    d->e.d_type = win_is_link(e->attributes, e->tag) ? DT_LNK : e->attributes & FILE_ATTRIBUTE_DIRECTORY ? DT_DIR : DT_REG;
    return &d->e;
}

void w_rewinddir(w_DIR *d) { d->restart = true; d->done = win_fd_is_root(d->fd); d->at = d->have = 0; }
int w_dirfd(w_DIR *d) { return d->fd; }
int w_closedir(w_DIR *d) { const int fd = d->fd; free(d); return w_close(fd); }

int w_mkdirat(int dfd, const char *path, mode_t mode) {
    struct win_at at;
    HANDLE h;
    (void)mode;                         /* who may enter it is its parent's to say, as for all that is made there */
    if (win_at(dfd, path, &at) == -1) return -1;
    if (at.root || at.name.Length == 0) { errno = EEXIST; return -1; }
    const NTSTATUS s = nt_open(&at, FILE_READ_ATTRIBUTES, FILE_CREATE, FILE_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT, FILE_ATTRIBUTE_NORMAL, &h);
    if (!NT_OK(s)) {
        struct stat st;                 /* a drive itself, or a directory one may not write in: there all the same */
        win_fail_nt(s);
        const int e = errno;
        errno = w_fstatat(dfd, path, &st, AT_SYMLINK_NOFOLLOW) == 0 ? EEXIST : e;
        return -1;
    }
    CloseHandle(h);
    return 0;
}
int w_mkdir(const char *path, mode_t mode) { return w_mkdirat(AT_FDCWD, path, mode); }

/* ---- names removed, moved and added ---- */

int w_unlinkat(int dfd, const char *path, int flags) {
    struct win_at at;
    HANDLE h;
    IO_STATUS_BLOCK io;
    if (win_at(dfd, path, &at) == -1) return -1;
    if (at.root || at.name.Length == 0) { errno = EINVAL; return -1; }
    const bool dir = flags & AT_REMOVEDIR;
    NTSTATUS s = nt_open(&at, DELETE | FILE_READ_ATTRIBUTES, FILE_OPEN, FILE_OPEN_REPARSE_POINT | (dir ? FILE_DIRECTORY_FILE : 0), 0, &h);
    if (!NT_OK(s)) return win_fail_nt(s);
    FILE_ATTRIBUTE_TAG_INFO t = { 0, 0 };
    GetFileInformationByHandleEx(h, FileAttributeTagInfo, &t, sizeof t);
    const bool link = win_is_link(t.FileAttributes, t.ReparseTag);
    if (dir ? link : !link && (t.FileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {      /* a link to a directory is a link */
        CloseHandle(h);
        errno = dir ? ENOTDIR : EISDIR;
        return -1;
    }
    /* DELETE | POSIX_SEMANTICS | IGNORE_READONLY: the name is gone when this handle closes, whoever has the file open */
    ULONG ex = 0x1 | 0x2 | 0x10;
    s = NtSetInformationFile(h, &io, &ex, sizeof ex, (FILE_INFORMATION_CLASS)NT_DISPOSITION_EX);
    if (s == ST_INVALID_PARAMETER || s == ST_INVALID_INFO_CLASS || s == ST_NOT_SUPPORTED || s == ST_INVALID_DEVICE_REQUEST) {
        BOOLEAN del = TRUE;             /* not NTFS: gone when the last handle closes */
        s = NtSetInformationFile(h, &io, &del, sizeof del, (FILE_INFORMATION_CLASS)NT_DISPOSITION);
    }
    CloseHandle(h);
    return NT_OK(s) ? 0 : win_fail_nt(s);
}
int w_unlink(const char *path) { return w_unlinkat(AT_FDCWD, path, 0); }
int w_rmdir(const char *path) { return w_unlinkat(AT_FDCWD, path, AT_REMOVEDIR); }

/* FILE_RENAME_INFORMATION and FILE_LINK_INFORMATION are the same bytes. */
struct nt_name { ULONG flags; HANDLE dir; ULONG len; WCHAR name[PATH_MAX + 16]; };

static int name_as(HANDLE h, struct win_at *to, ULONG flags, int what, int plain) {
    static _Thread_local struct nt_name r;
    IO_STATUS_BLOCK io;
    r.flags = flags;
    r.dir = to->dir;
    r.len = to->name.Length;
    memcpy(r.name, to->name.Buffer, to->name.Length);
    r.name[to->name.Length / sizeof(WCHAR)] = 0;
    const ULONG size = (ULONG)(offsetof(struct nt_name, name) + r.len + sizeof(WCHAR));
    NTSTATUS s = NtSetInformationFile(h, &io, &r, size, (FILE_INFORMATION_CLASS)what);
    if (plain != 0 && (s == ST_INVALID_PARAMETER || s == ST_INVALID_INFO_CLASS || s == ST_NOT_SUPPORTED || s == ST_INVALID_DEVICE_REQUEST)) {
        r.flags = 1;                    /* not NTFS: replaces what nobody has open */
        s = NtSetInformationFile(h, &io, &r, size, (FILE_INFORMATION_CLASS)plain);
    }
    return NT_OK(s) ? 0 : win_fail_nt(s);
}

int w_renameat(int ffd, const char *from, int tfd, const char *to) {
    struct win_at a, b;
    HANDLE h;
    if (win_at(ffd, from, &a) == -1 || win_at(tfd, to, &b) == -1) return -1;
    if (a.root || b.root || a.name.Length == 0 || b.name.Length == 0) { errno = EINVAL; return -1; }
    const NTSTATUS s = nt_open(&a, DELETE | FILE_READ_ATTRIBUTES, FILE_OPEN, FILE_OPEN_REPARSE_POINT, 0, &h);
    if (!NT_OK(s)) return win_fail_nt(s);
    /* REPLACE_IF_EXISTS | POSIX_SEMANTICS | IGNORE_READONLY */
    int rc = name_as(h, &b, 0x1 | 0x2 | 0x40, NT_RENAME_EX, NT_RENAME);
    if (rc == -1 && (errno == EACCES || errno == EEXIST)) {
        /* What POSIX lets a name replace: a file a file, a directory an empty one. */
        struct stat sa, sb;
        const int e = errno;
        if (w_fstatat(ffd, from, &sa, AT_SYMLINK_NOFOLLOW) == 0 && w_fstatat(tfd, to, &sb, AT_SYMLINK_NOFOLLOW) == 0) {
            const bool da = S_ISDIR(sa.st_mode), db = S_ISDIR(sb.st_mode);
            if (da && !db) errno = ENOTDIR;
            else if (!da && db) errno = EISDIR;
            else if (da && sa.st_ino != sb.st_ino && w_unlinkat(tfd, to, AT_REMOVEDIR) == 0) rc = name_as(h, &b, 0x2, NT_RENAME_EX, NT_RENAME);
            else if (!da) errno = e;
        } else {
            errno = e;
        }
    }
    const int e = errno;
    CloseHandle(h);
    errno = e;
    return rc;
}
int w_rename(const char *from, const char *to) { return w_renameat(AT_FDCWD, from, AT_FDCWD, to); }

int w_linkat(int ffd, const char *from, int tfd, const char *to, int flags) {
    struct win_at a, b;
    HANDLE h;
    if (win_at(ffd, from, &a) == -1 || win_at(tfd, to, &b) == -1) return -1;
    if (a.root || b.root || b.name.Length == 0) { errno = EINVAL; return -1; }
    const NTSTATUS s = nt_open(&a, FILE_WRITE_ATTRIBUTES, FILE_OPEN, flags & AT_SYMLINK_FOLLOW ? 0 : FILE_OPEN_REPARSE_POINT, 0, &h);
    if (!NT_OK(s)) return win_fail_nt(s);
    const int rc = name_as(h, &b, 0, NT_LINK, 0);
    const int e = errno;
    CloseHandle(h);
    errno = e;
    return rc;
}
int w_link(const char *from, const char *to) { return w_linkat(AT_FDCWD, from, AT_FDCWD, to, 0); }

/* ---- links ---- */

/* The reparse data of a symbolic link and of a junction (REPARSE_DATA_BUFFER). */
struct reparse { ULONG tag; USHORT len, zero; USHORT sub_at, sub_len, print_at, print_len; };
#define JUNCTION "\\??\\"

ssize_t w_readlinkat(int dfd, const char *path, char *buf, size_t n) {
    struct win_at at;
    HANDLE h;
    DWORD got;
    static _Thread_local _Alignas(8) unsigned char raw[MAXIMUM_REPARSE_DATA_BUFFER_SIZE];
    char text[PATH_MAX];
    if (win_at(dfd, path, &at) == -1) return -1;
    if (at.root) { errno = EINVAL; return -1; }
    const NTSTATUS s = nt_open(&at, FILE_READ_ATTRIBUTES, FILE_OPEN, FILE_OPEN_REPARSE_POINT, 0, &h);
    if (!NT_OK(s)) return win_fail_nt(s);
    const BOOL ok = DeviceIoControl(h, FSCTL_GET_REPARSE_POINT, NULL, 0, raw, sizeof raw, &got, NULL);
    CloseHandle(h);
    if (!ok) { errno = EINVAL; return -1; }                 /* not a link */
    const struct reparse *r = (const struct reparse *)raw;
    int k;
    if (r->tag == IO_REPARSE_TAG_LX_SYMLINK && r->len > 4 && (size_t)r->len - 4 < sizeof text) {      /* WSL's: a version, then bytes */
        k = r->len - 4;
        memcpy(text, raw + 12, (size_t)k);
        text[k] = '\0';
    } else if (r->tag == IO_REPARSE_TAG_SYMLINK) {
        const WCHAR *names = (const WCHAR *)(raw + 20);
        const bool print = r->print_len > 0;
        k = win_bytes(names + (print ? r->print_at : r->sub_at) / 2, (print ? r->print_len : r->sub_len) / 2, text, sizeof text);
        if (k == -1) return -1;
        for (int i = 0; i < k; i++) if (text[i] == '\\') text[i] = '/';
        if (k > 2 && text[1] == ':' && text[2] == '/') { char *p = win_posix_path(text); if (p == NULL) return -1; k = snprintf(text, sizeof text, "%s", p); free(p); }
    } else if (r->tag == IO_REPARSE_TAG_MOUNT_POINT) {      /* a junction keeps NTFS's own prefix: WN-L2 */
        const WCHAR *names = (const WCHAR *)(raw + 16);
        k = win_bytes(names + r->sub_at / 2, r->sub_len / 2, text, sizeof text);
        if (k == -1) return -1;
    } else {
        errno = EINVAL;
        return -1;
    }
    const size_t m = (size_t)k < n ? (size_t)k : n;
    memcpy(buf, text, m);
    return (ssize_t)m;
}
ssize_t w_readlink(const char *path, char *buf, size_t n) { return w_readlinkat(AT_FDCWD, path, buf, n); }

static int junction(struct win_at *at, const char *target) {
    WCHAR t[PATH_MAX];
    const int n = win_wide(target, t, PATH_MAX);
    if (n == -1) return -1;
    const size_t bytes = (size_t)n * 2, total = 16 + bytes + 2 + 2;
    unsigned char *raw = calloc(1, total);
    if (raw == NULL) return -1;
    struct reparse *r = (struct reparse *)raw;
    r->tag = IO_REPARSE_TAG_MOUNT_POINT;
    r->len = (USHORT)(total - 8);
    r->sub_len = (USHORT)bytes;
    r->print_at = (USHORT)(bytes + 2);
    memcpy(raw + 16, t, bytes);
    HANDLE h;
    DWORD got;
    const NTSTATUS s = nt_open(at, GENERIC_WRITE | DELETE, FILE_CREATE, FILE_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT, 0, &h);
    if (!NT_OK(s)) { free(raw); return win_fail_nt(s); }
    const BOOL ok = DeviceIoControl(h, FSCTL_SET_REPARSE_POINT, raw, (DWORD)total, NULL, 0, &got, NULL);
    const DWORD e = GetLastError();
    if (!ok) { FILE_DISPOSITION_INFO d = { TRUE }; SetFileInformationByHandle(h, FileDispositionInfo, &d, sizeof d); }
    CloseHandle(h);
    free(raw);
    return ok ? 0 : win_fail(e);
}

int w_symlinkat(const char *target, int dfd, const char *path) {
    struct win_at at;
    if (win_at(dfd, path, &at) == -1) return -1;
    if (at.root || at.name.Length == 0) { errno = EEXIST; return -1; }
    if (strncmp(target, JUNCTION, 4) == 0) return junction(&at, target);
    /* Windows wants to know whether it names a directory: asked of what is there, from where the link will be. */
    char full[PATH_MAX], *native = NULL;
    if (strncmp(target, "/tmp", 4) == 0 && (target[4] == '/' || target[4] == '\0')) {      /* no program but Git Bash knows it */
        struct win_at t;
        char b[PATH_MAX * 3];
        if (win_at(AT_FDCWD, target, &t) == -1 || win_bytes(t.buf + 4, wcslen(t.buf + 4), b, sizeof b) == -1) return -1;
        native = strdup(b);
    } else {
        native = win_native_path(target);
    }
    WCHAR wl[PATH_MAX], wt[PATH_MAX];
    if (native == NULL) return -1;
    if (at.dir != NULL) {
        const int k = win_name_of(at.dir, full, sizeof full);
        if (k == -1) { free(native); return -1; }
        const size_t l = strlen(full);
        if ((size_t)snprintf(full + l, sizeof full - l, "/%s", path) >= sizeof full - l) { free(native); errno = ENAMETOOLONG; return -1; }
    } else {
        snprintf(full, sizeof full, "%s", path);
    }
    struct stat st;
    char where[PATH_MAX * 2];
    const char *base = strrchr(full, '/');
    if (native[0] == '/' || native[1] == ':' || base == NULL) snprintf(where, sizeof where, "%s", target);
    else snprintf(where, sizeof where, "%.*s/%s", (int)(base - full), full, target);
    const bool dir = w_stat(where, &st) == 0 && S_ISDIR(st.st_mode);
    for (char *p = native; *p; p++) if (*p == '/') *p = '\\';
    struct win_at abs;
    int rc = win_at(AT_FDCWD, full, &abs);
    if (rc == 0) rc = win_wide(native, wt, PATH_MAX) == -1 ? -1 : 0;
    free(native);
    if (rc == -1) return -1;
    memcpy(wl, abs.buf, abs.name.Length + sizeof(WCHAR));
    wl[1] = '\\';                       /* \??\C:\... to \\?\C:\..., as Win32 has it */
    /* 2: allowed without privileges where the developer mode is on */
    if (CreateSymbolicLinkW(wl, wt, (dir ? 1u : 0u) | 2u) || CreateSymbolicLinkW(wl, wt, dir ? 1u : 0u)) return 0;
    const DWORD e = GetLastError();
    if (e == ERROR_PRIVILEGE_NOT_HELD) { errno = EPERM; return -1; }
    return win_fail(e);
}
int w_symlink(const char *target, const char *path) { return w_symlinkat(target, AT_FDCWD, path); }

/* ---- mode and times ---- */

static int attributes_of(int dfd, const char *path, int flags, HANDLE *h) {
    struct win_at at;
    if (win_at(dfd, path, &at) == -1) return -1;
    if (at.root) { errno = EPERM; return -1; }
    const NTSTATUS s = nt_open(&at, FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES, FILE_OPEN, flags & AT_SYMLINK_NOFOLLOW ? FILE_OPEN_REPARSE_POINT : 0, 0, h);
    return NT_OK(s) ? 0 : win_fail_nt(s);
}

static int set_mode(HANDLE h, mode_t mode) {
    FILE_BASIC_INFO b;
    int rc = GetFileInformationByHandleEx(h, FileBasicInfo, &b, sizeof b) ? 0 : win_fail(GetLastError());
    if (rc == 0 && !(b.FileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {         /* a directory's says nothing of who may write in it */
        const DWORD was = b.FileAttributes;
        b.FileAttributes = mode & 0200 ? was & ~(DWORD)FILE_ATTRIBUTE_READONLY : was | FILE_ATTRIBUTE_READONLY;
        if (b.FileAttributes == 0) b.FileAttributes = FILE_ATTRIBUTE_NORMAL;
        if (b.FileAttributes != was) {
            b.CreationTime.QuadPart = b.LastAccessTime.QuadPart = b.LastWriteTime.QuadPart = b.ChangeTime.QuadPart = 0;    /* as they are */
            rc = SetFileInformationByHandle(h, FileBasicInfo, &b, sizeof b) ? 0 : win_fail(GetLastError());
        }
    }
    CloseHandle(h);
    return rc;
}
int w_fchmodat(int dfd, const char *path, mode_t mode, int flags) { HANDLE h; return attributes_of(dfd, path, flags, &h) == -1 ? -1 : set_mode(h, mode); }
int w_chmod(const char *path, mode_t mode) { return w_fchmodat(AT_FDCWD, path, mode, 0); }

/* The file a number stands for, opened again for its attributes. */
static int again(int fd, HANDLE *h) {
    const HANDLE was = win_handle(fd);
    if (was == NULL) return -1;
    UNICODE_STRING none = { 0, 0, NULL };
    OBJECT_ATTRIBUTES oa;
    IO_STATUS_BLOCK io;
    InitializeObjectAttributes(&oa, &none, 0, was, NULL);
    const NTSTATUS s = NtCreateFile(h, FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | SYNCHRONIZE, &oa, &io, NULL, 0, SHARE_ALL, FILE_OPEN, COMMON, NULL, 0);
    return NT_OK(s) ? 0 : win_fail_nt(s);
}
int w_fchmod(int fd, mode_t mode) { HANDLE h; return again(fd, &h) == -1 ? -1 : set_mode(h, mode); }

/* No owners here (WN-R1): asked for the one there is, done; for another, refused. */
int w_fchownat(int dfd, const char *path, uid_t uid, gid_t gid, int flags) {
    (void)dfd; (void)path; (void)flags;
    if ((uid == 0 || uid == (uid_t)-1) && (gid == 0 || gid == (gid_t)-1)) return 0;
    errno = EPERM;
    return -1;
}

static int set_times(HANDLE h, const struct timespec t[2]) {
    FILE_BASIC_INFO b;
    LARGE_INTEGER *to[2] = { &b.LastAccessTime, &b.LastWriteTime };
    FILETIME now;
    memset(&b, 0, sizeof b);
    GetSystemTimeAsFileTime(&now);
    for (int i = 0; i < 2; i++) {
        if (t == NULL || t[i].tv_nsec == UTIME_NOW) to[i]->QuadPart = (LONGLONG)((uint64_t)now.dwHighDateTime << 32 | now.dwLowDateTime);
        else if (t[i].tv_nsec != UTIME_OMIT) to[i]->QuadPart = t[i].tv_sec * 10000000LL + t[i].tv_nsec / 100 + 116444736000000000LL;
    }
    const int rc = SetFileInformationByHandle(h, FileBasicInfo, &b, sizeof b) ? 0 : win_fail(GetLastError());
    CloseHandle(h);
    return rc;
}
int w_futimens(int fd, const struct timespec t[2]) { HANDLE h; return again(fd, &h) == -1 ? -1 : set_times(h, t); }
int w_utimensat(int dfd, const char *path, const struct timespec t[2], int flags) { HANDLE h; return attributes_of(dfd, path, flags, &h) == -1 ? -1 : set_times(h, t); }

/* ---- where ---- */

int win_name_of(HANDLE h, char *out, size_t cap) {
    WCHAR w[PATH_MAX];
    char b[PATH_MAX * 3];
    const DWORD n = GetFinalPathNameByHandleW(h, w, PATH_MAX, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    if (n == 0) return win_fail(GetLastError());
    if (n >= PATH_MAX) { errno = ENAMETOOLONG; return -1; }
    if (win_bytes(w, n, b, sizeof b) == -1) return -1;
    char *p = win_posix_path(b);
    if (p == NULL) return -1;
    const bool fits = (size_t)snprintf(out, cap, "%s", p) < cap;
    free(p);
    if (!fits) { errno = ENAMETOOLONG; return -1; }
    return 0;
}

char *w_realpath(const char *path, char *out) {
    struct win_at at;
    HANDLE h;
    char b[PATH_MAX];
    if (path[0] == '\0') { errno = ENOENT; return NULL; }
    if (win_at(AT_FDCWD, path, &at) == -1) return NULL;
    if (at.root) {
        snprintf(b, sizeof b, "/");
    } else {
        const NTSTATUS s = nt_open(&at, FILE_READ_ATTRIBUTES, FILE_OPEN, 0, 0, &h);
        if (!NT_OK(s)) { win_fail_nt(s); return NULL; }
        const int rc = win_name_of(h, b, sizeof b);
        CloseHandle(h);
        if (rc == -1) return NULL;
    }
    if (out == NULL) return strdup(b);
    strcpy(out, b);
    return out;
}

char *w_getcwd(char *buf, size_t n) {
    WCHAR w[PATH_MAX];
    char b[PATH_MAX * 3];
    const DWORD k = GetCurrentDirectoryW(PATH_MAX, w);
    if (k == 0 || k >= PATH_MAX || win_bytes(w, k, b, sizeof b) == -1) { errno = ENOENT; return NULL; }
    char *p = win_posix_path(b);
    if (p == NULL) return NULL;
    if (buf == NULL) return p;
    const bool fits = (size_t)snprintf(buf, n, "%s", p) < n;
    free(p);
    if (!fits) { errno = ERANGE; return NULL; }
    return buf;
}

int w_chdir(const char *path) {
    struct win_at at;
    if (win_at(AT_FDCWD, path, &at) == -1) return -1;
    if (at.root) { errno = ENOENT; return -1; }
    const bool unc = wcsncmp(at.buf + 4, L"UNC\\", 4) == 0;
    WCHAR *p = at.buf + 4;
    if (unc) { p += 2; p[0] = '\\'; }
    return SetCurrentDirectoryW(p) ? 0 : win_fail(GetLastError());
}

mode_t w_umask(mode_t m) { static mode_t was = 022; const mode_t r = was; was = m; return r; }
