/*
 *  Names. Inside belay a path is /c/Users/me/proj, the form Git Bash shows
 *  (platform-windows.md WN-P1); NT is given \??\C:\Users\me\proj, or a name
 *  in an open directory, which no length limit, no reserved name (NUL, CON)
 *  and no trailing dot of Win32's changes.
 */
#include "nt.h"

int win_wide(const char *s, WCHAR *out, size_t cap) {
    const unsigned char *p = (const unsigned char *)s;
    size_t n = 0;
    while (*p) {
        uint32_t c;
        if (*p < 0x80) c = *p++;
        else if ((*p & 0xe0) == 0xc0 && (p[1] & 0xc0) == 0x80 && *p >= 0xc2) { c = (uint32_t)(*p & 0x1f) << 6 | (p[1] & 0x3f); p += 2; }
        else if ((*p & 0xf0) == 0xe0 && (p[1] & 0xc0) == 0x80 && (p[2] & 0xc0) == 0x80) {
            c = (uint32_t)(*p & 0x0f) << 12 | (uint32_t)(p[1] & 0x3f) << 6 | (p[2] & 0x3f);
            if (c < 0x800) { errno = EILSEQ; return -1; }
            p += 3;
        } else if ((*p & 0xf8) == 0xf0 && (p[1] & 0xc0) == 0x80 && (p[2] & 0xc0) == 0x80 && (p[3] & 0xc0) == 0x80) {
            c = (uint32_t)(*p & 7) << 18 | (uint32_t)(p[1] & 0x3f) << 12 | (uint32_t)(p[2] & 0x3f) << 6 | (p[3] & 0x3f);
            if (c < 0x10000 || c > 0x10ffff) { errno = EILSEQ; return -1; }
            p += 4;
        } else { errno = EILSEQ; return -1; }
        if (n + 2 >= cap) { errno = ENAMETOOLONG; return -1; }
        if (c >= 0x10000) { out[n++] = (WCHAR)(0xd800 + ((c - 0x10000) >> 10)); out[n++] = (WCHAR)(0xdc00 + ((c - 0x10000) & 0x3ff)); }
        else out[n++] = (WCHAR)c;
    }
    out[n] = 0;
    return (int)n;
}

int win_bytes(const WCHAR *s, size_t n, char *out, size_t cap) {
    size_t k = 0;
    for (size_t i = 0; i < n; i++) {
        uint32_t c = s[i];
        if (c >= 0xd800 && c < 0xdc00 && i + 1 < n && s[i + 1] >= 0xdc00 && s[i + 1] < 0xe000) c = 0x10000 + ((c - 0xd800) << 10) + (s[++i] - 0xdc00u);
        if (k + 4 >= cap) { errno = ENAMETOOLONG; return -1; }
        if (c < 0x80) out[k++] = (char)c;
        else if (c < 0x800) { out[k++] = (char)(0xc0 | c >> 6); out[k++] = (char)(0x80 | (c & 0x3f)); }
        else if (c < 0x10000) { out[k++] = (char)(0xe0 | c >> 12); out[k++] = (char)(0x80 | ((c >> 6) & 0x3f)); out[k++] = (char)(0x80 | (c & 0x3f)); }
        else { out[k++] = (char)(0xf0 | c >> 18); out[k++] = (char)(0x80 | ((c >> 12) & 0x3f)); out[k++] = (char)(0x80 | ((c >> 6) & 0x3f)); out[k++] = (char)(0x80 | (c & 0x3f)); }
    }
    out[k] = '\0';
    return (int)k;
}

static bool letter(char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); }
static bool slash(char c) { return c == '/' || c == '\\'; }
static bool drive(const char *s) { return letter(s[0]) && s[1] == ':' && slash(s[2]); }

char *win_posix_path(const char *s) {
    if (strncmp(s, "\\\\?\\UNC\\", 8) == 0) {
        char *r = strdup(s + 6);        /* C\server\share: its first two bytes become // */
        if (r == NULL) return NULL;
        for (char *p = r; *p; p++) if (*p == '\\') *p = '/';
        r[0] = '/';
        return r;
    }
    if (strncmp(s, "\\\\?\\", 4) == 0) s += 4;
    const bool d = drive(s);
    char *r = strdup(s);
    if (r == NULL || (!d && !(s[0] == '\\' && s[1] == '\\'))) return r;
    if (d) { r[1] = (char)(letter(s[0]) ? s[0] | 0x20 : s[0]); r[0] = '/'; }
    for (char *p = r; *p; p++) if (*p == '\\') *p = '/';
    size_t n = strlen(r);
    while (n > 1 && r[n - 1] == '/') r[--n] = '\0';
    return r;
}

char *win_native_path(const char *s) {
    const char *eq = strchr(s, '=');
    const char *p = s[0] != '/' && eq != NULL && eq[1] == '/' ? eq + 1 : s;
    if (p[0] != '/' || !letter(p[1]) || (p[2] != '/' && p[2] != '\0')) return strdup(s);
    const size_t head = (size_t)(p - s), n = strlen(s);
    char *r = malloc(n + 2);
    if (r == NULL) return NULL;
    memcpy(r, s, head);
    r[head] = (char)(p[1] & ~0x20);
    r[head + 1] = ':';
    if (p[2] == '\0') { r[head + 2] = '/'; r[head + 3] = '\0'; }
    else memcpy(r + head + 2, p + 2, n - head - 2 + 1);
    return r;
}

/* `path`'s components into out with single backslashes, "." dropped and ".."
 * taken off what is before it; *up: how many ".." were left over. */
static int components(const WCHAR *p, WCHAR *out, size_t cap, size_t at, size_t floor, int *up) {
    size_t n = at;
    *up = 0;
    while (*p) {
        while (*p == '/') p++;
        const WCHAR *e = p;
        while (*e && *e != '/') {
            /* on NTFS `a:b` is a stream of the file a, not a name; a backslash is no name either */
            if (*e == ':' || *e == '\\') { errno = ENOENT; return -1; }
            e++;
        }
        const size_t k = (size_t)(e - p);
        if (k == 0) break;
        if (k == 1 && p[0] == '.') { p = e; continue; }
        if (k == 2 && p[0] == '.' && p[1] == '.') {
            if (n > floor) { while (n > floor && out[n - 1] != '\\') n--; if (n > floor) n--; }
            else (*up)++;
            p = e;
            continue;
        }
        if (k > 255 || n + k + 2 >= cap) { errno = ENAMETOOLONG; return -1; }
        if (n > 0 && out[n - 1] != '\\') out[n++] = '\\';
        memcpy(out + n, p, k * sizeof *p);
        n += k;
        p = e;
    }
    out[n] = 0;
    return (int)n;
}

/* An absolute path, /c/... or //server/share/..., as NT's. */
static int absolute(const WCHAR *p, struct win_at *at) {
    static const WCHAR DOS[] = L"\\??\\";
    WCHAR *b = at->buf;
    int up;
    memcpy(b, DOS, sizeof DOS);
    if (p[0] == '/' && p[1] == '/' && p[2] != '/' && p[2] != 0) {
        memcpy(b + 4, L"UNC", 6);
        return components(p + 1, b, PATH_MAX, 7, 7, &up);
    }
    while (p[0] == '/' && p[1] == '/') p++;
    if (p[1] == 0) { at->root = true; return 0; }
    if (wcscmp(p, L"/dev/null") == 0) { memcpy(b + 4, L"NUL", 8); return 7; }
    if (wcsncmp(p, L"/tmp", 4) == 0 && (p[4] == '/' || p[4] == 0)) {         /* as Git Bash mounts it */
        WCHAR t[MAX_PATH + 2];
        DWORD n = GetTempPathW(MAX_PATH + 1, t);
        if (n == 0 || n > MAX_PATH) { errno = ENOENT; return -1; }
        /* the long form of a name given as PROGRA~1 */
        WCHAR full[PATH_MAX];
        const DWORD m = GetLongPathNameW(t, full, PATH_MAX);
        const WCHAR *use = m > 0 && m < PATH_MAX ? full : t;
        size_t k = wcslen(use);
        while (k > 0 && use[k - 1] == '\\') k--;
        memcpy(b + 4, use, k * sizeof *use);
        return components(p + 4, b, PATH_MAX, 4 + k, 4 + k, &up);
    }
    const WCHAR d = p[1] | 0x20;
    if (d < 'a' || d > 'z' || (p[2] != '/' && p[2] != 0)) { errno = ENOENT; return -1; }     /* no other name is in / */
    b[4] = d & ~0x20;
    b[5] = ':';
    b[6] = '\\';
    b[7] = 0;
    return components(p + 2, b, PATH_MAX, 7, 7, &up);
}

int win_at(int dfd, const char *path, struct win_at *at) {
    static _Thread_local WCHAR w[PATH_MAX + 1];
    char *own = NULL;
    int n, up = 0;
    at->dir = NULL;
    at->root = false;
    at->dfd = dfd;
    if (path[0] != '/' && (drive(path) || (path[0] == '\\' && path[1] == '\\'))) {
        if ((own = win_posix_path(path)) == NULL) return -1;
        path = own;
    }
    n = win_wide(path, w, PATH_MAX);
    const bool abs = path[0] == '/';
    free(own);
    if (n == -1) return -1;
    if (abs) {
        n = absolute(w, at);
    } else if (dfd == AT_FDCWD) {
        if (n == 0) { errno = ENOENT; return -1; }
        WCHAR cwd[PATH_MAX];
        const DWORD k = GetCurrentDirectoryW(PATH_MAX, cwd);
        if (k == 0 || k >= PATH_MAX) return win_fail(GetLastError());
        size_t c = k, floor = 7;
        while (c > 3 && cwd[c - 1] == '\\') c--;
        if (cwd[0] == '\\' && cwd[1] == '\\') {                              /* \\server\share\... */
            memcpy(at->buf, L"\\??\\UNC", 14);
            if (7 + c >= PATH_MAX) { errno = ENAMETOOLONG; return -1; }
            memcpy(at->buf + 7, cwd + 1, (c - 1) * sizeof *cwd);
            c += 6;
        } else {
            if (4 + c >= PATH_MAX) { errno = ENAMETOOLONG; return -1; }
            memcpy(at->buf, L"\\??\\", 8);
            memcpy(at->buf + 4, cwd, c * sizeof *cwd);
            c += 4;
        }
        at->buf[c] = 0;
        n = components(w, at->buf, PATH_MAX, c, floor, &up);
    } else if (win_fd_is_root(dfd)) {   /* "/", which Windows has not: the drives are in it */
        memmove(w + 1, w, ((size_t)n + 1) * sizeof *w);
        w[0] = '/';
        n = absolute(w, at);
    } else {
        HANDLE h = win_handle(dfd);
        if (h == NULL) return -1;
        n = components(w, at->buf, PATH_MAX, 0, 0, &up);
        at->dir = h;
        if (n != -1 && up > 0) {        /* above the directory: by its full name */
            char full[PATH_MAX];
            if (win_name_of(h, full, sizeof full) == -1) return -1;
            size_t k = strlen(full);
            for (int i = 0; i < up; i++) { while (k > 1 && full[k - 1] != '/') k--; if (k > 1) k--; }
            WCHAR rest[PATH_MAX], top[PATH_MAX];
            memcpy(rest, at->buf, ((size_t)n + 1) * sizeof *rest);
            full[k] = '\0';
            at->dir = NULL;
            if (win_wide(full, top, PATH_MAX) == -1 || (n = absolute(top, at)) == -1) return -1;
            if (at->root) { errno = ENOENT; return -1; }
            for (WCHAR *q = rest; *q; q++) if (*q == '\\') *q = '/';
            int none;
            n = components(rest, at->buf, PATH_MAX, (size_t)n, 7, &none);
        }
    }
    if (n == -1) return -1;
    at->name.Buffer = at->buf;
    at->name.Length = at->name.MaximumLength = (USHORT)(n * (int)sizeof(WCHAR));
    InitializeObjectAttributes(&at->oa, &at->name, OBJ_CASE_INSENSITIVE, at->dir, NULL);
    return 0;
}

void w_path_here(char *path, size_t cap) {
    char *p = win_posix_path(path);
    if (p != NULL && strlen(p) < cap) strcpy(path, p);
    free(p);
}
