/*
 *  Processes, and the environment. A child is given exactly the three
 *  handles it is meant to have; its arguments and variables that name files
 *  are given as Windows' own programs read them, C:/... for /c/....
 */
#include "nt.h"

#define CHILDREN 64
struct child { pid_t pid; HANDLE h; bool thread, left; };
static struct child g_child[CHILDREN];  /* the worker, a thread, starts git; its supervisor waits for it: under a lock */
static SRWLOCK g_lock = SRWLOCK_INIT;

static bool keep(HANDLE h, pid_t pid, bool thread) {
    bool kept = false;
    AcquireSRWLockExclusive(&g_lock);
    for (int i = 0; i < CHILDREN && !kept; i++)
        if (g_child[i].h == NULL) { g_child[i] = (struct child){ pid, h, thread, false }; kept = true; }
    ReleaseSRWLockExclusive(&g_lock);
    return kept;
}
#define KILLED 0x40000000u              /* the exit code of a child ended by w_kill, with the signal */

int posix_spawn_file_actions_init(posix_spawn_file_actions_t *a) { a->n = 0; return 0; }
int posix_spawn_file_actions_destroy(posix_spawn_file_actions_t *a) { a->n = 0; return 0; }
int posix_spawn_file_actions_adddup2(posix_spawn_file_actions_t *a, int from, int to) {
    if (a->n == (int)(sizeof a->dup / sizeof a->dup[0]) || to < 0 || to > 2) return EINVAL;
    a->dup[a->n].from = from;
    a->dup[a->n++].to = to;
    return 0;
}
int posix_spawn_file_actions_addclose(posix_spawn_file_actions_t *a, int fd) { (void)a; (void)fd; return 0; }

struct wide { WCHAR *p; size_t n, cap; bool bad; };
static void add(struct wide *w, const WCHAR *s, size_t n) {
    if (w->n + n + 2 > w->cap) {
        const size_t c = (w->n + n + 2) * 2;
        WCHAR *q = realloc(w->p, c * sizeof *q);
        if (q == NULL) { w->bad = true; return; }
        w->p = q;
        w->cap = c;
    }
    memcpy(w->p + w->n, s, n * sizeof *s);
    w->n += n;
    w->p[w->n] = 0;
}
static WCHAR *wide_of(const char *s) {
    const size_t cap = strlen(s) + 3;
    WCHAR *w = malloc(cap * sizeof *w);
    if (w != NULL && win_wide(s, w, cap) == -1) { free(w); return NULL; }
    return w;
}

/* One argument, always in quotes: read back the same by Microsoft's rules
 * and by Git Bash's, which would expand a bare `*`. */
static void quoted(struct wide *w, const WCHAR *s) {
    add(w, L"\"", 1);
    for (size_t back = 0;; s++) {
        if (*s == '\\') { back++; continue; }
        if (*s == 0 || *s == '"') back *= 2;
        for (; back > 0; back--) add(w, L"\\", 1);
        if (*s == 0) break;
        if (*s == '"') add(w, L"\\", 1);
        add(w, s, 1);
    }
    add(w, L"\"", 1);
}

/* The program `file` names, by PATH; *script: a .cmd or .bat, which only cmd.exe runs. */
static int found(const char *file, WCHAR *out, DWORD cap, bool *script) {
    static const WCHAR *const EXT[] = { L".exe", L".cmd", L".bat" };
    char *n = win_native_path(file);
    WCHAR *w = n != NULL ? wide_of(n) : NULL;
    free(n);
    if (w == NULL) return ENOENT;
    for (WCHAR *p = w; *p; p++) if (*p == '/') *p = '\\';
    DWORD k = 0;
    int i = 0;
    for (; i < 3; i++) if ((k = SearchPathW(NULL, w, EXT[i], cap, out, NULL)) > 0 && k < cap) break;
    free(w);
    if (i == 3) return ENOENT;
    *script = k > 4 && (_wcsicmp(out + k - 4, L".cmd") == 0 || _wcsicmp(out + k - 4, L".bat") == 0);
    return 0;
}

static int started(const WCHAR *exe, bool script, char *const argv[], char *const env[], const HANDLE std[3], bool wait_for, pid_t *pid) {
    struct wide line = { 0 }, vars = { 0 };
    HANDLE give[3], list[3];
    size_t n_list = 0;
    int rc = 0;
    if (script) add(&line, L"cmd.exe /d /s /c \"", 18);
    for (int i = 0; argv[i] != NULL; i++) {
        char *n = win_native_path(argv[i]);
        WCHAR *w = n != NULL ? wide_of(n) : NULL;
        free(n);
        if (w == NULL) { free(line.p); return EILSEQ; }
        if (i > 0) add(&line, L" ", 1);
        quoted(&line, script && i == 0 ? exe : w);
        free(w);
    }
    if (script) add(&line, L"\"", 1);
    for (int i = 0; env != NULL && env[i] != NULL; i++) {
        char *n = win_native_path(env[i]);
        WCHAR *w = n != NULL ? wide_of(n) : NULL;
        free(n);
        if (w != NULL) add(&vars, w, wcslen(w) + 1);
        free(w);
    }
    add(&vars, L"\0", 1);
    if (line.bad || vars.bad) { free(line.p); free(vars.p); return ENOMEM; }
    const HANDLE me = GetCurrentProcess();
    for (int i = 0; i < 3; i++) {
        give[i] = NULL;
        if (std[i] != NULL && DuplicateHandle(me, std[i], me, &give[i], 0, TRUE, DUPLICATE_SAME_ACCESS)) list[n_list++] = give[i];
    }
    SIZE_T size = 0;
    InitializeProcThreadAttributeList(NULL, 1, 0, &size);
    STARTUPINFOEXW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.StartupInfo.cb = sizeof si;
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si.StartupInfo.hStdInput = give[0];
    si.StartupInfo.hStdOutput = give[1];
    si.StartupInfo.hStdError = give[2];
    si.lpAttributeList = malloc(size);
    if (si.lpAttributeList == NULL || !InitializeProcThreadAttributeList(si.lpAttributeList, 1, 0, &size) ||
        (n_list > 0 && !UpdateProcThreadAttribute(si.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, list, n_list * sizeof *list, NULL, NULL)) ||
        !CreateProcessW(script ? NULL : exe, line.p, NULL, NULL, n_list > 0, CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW,
                        env != NULL ? vars.p : NULL, NULL, &si.StartupInfo, &pi)) {
        win_fail(GetLastError());
        rc = errno;
    } else {
        CloseHandle(pi.hThread);
        if (!wait_for || !keep(pi.hProcess, (pid_t)pi.dwProcessId, false)) CloseHandle(pi.hProcess);
        if (pid != NULL) *pid = (pid_t)pi.dwProcessId;
    }
    if (si.lpAttributeList != NULL) DeleteProcThreadAttributeList(si.lpAttributeList);
    free(si.lpAttributeList);
    for (int i = 0; i < 3; i++) if (give[i] != NULL) CloseHandle(give[i]);
    free(line.p);
    free(vars.p);
    return rc;
}

int posix_spawnp(pid_t *pid, const char *file, const posix_spawn_file_actions_t *a, const posix_spawnattr_t *attr, char *const argv[], char *const env[]) {
    WCHAR exe[PATH_MAX];
    HANDLE std[3];
    bool script;
    (void)attr;
    const int e = found(file, exe, PATH_MAX, &script);
    if (e != 0) return e;
    w_fflush(NULL);
    for (int i = 0; i < 3; i++) std[i] = win_handle(i);
    for (int i = 0; a != NULL && i < a->n; i++) if ((std[a->dup[i].to] = win_handle(a->dup[i].from)) == NULL) return EBADF;
    return started(exe, script, argv, env, std, true, pid);
}

void w_prune_beside(const char *scope) {
    WCHAR exe[PATH_MAX];
    const HANDLE none[3] = { NULL, NULL, NULL };
    const DWORD k = GetModuleFileNameW(NULL, exe, PATH_MAX);
    char *argv[] = { (char *)"belay", (char *)"prune", (char *)"--scope", (char *)(uintptr_t)scope, (char *)"--keep-days", (char *)"7", (char *)"--watch-only", NULL };
    const WCHAR *name = k > 0 && k < PATH_MAX ? wcsrchr(exe, '\\') : NULL;
    if (name == NULL || _wcsnicmp(name + 1, L"belay", 5) != 0) return;      /* a test of belay is no belay */
    started(exe, false, argv, w_environ, none, false, NULL);
}
int posix_spawn(pid_t *pid, const char *file, const posix_spawn_file_actions_t *a, const posix_spawnattr_t *attr, char *const argv[], char *const env[]) {
    return posix_spawnp(pid, file, a, attr, argv, env);
}

pid_t waitpid(pid_t pid, int *status, int options) {
    struct child c = { 0 };
    int at = -1;
    AcquireSRWLockShared(&g_lock);
    for (int i = 0; i < CHILDREN && at == -1; i++) if (g_child[i].h != NULL && g_child[i].pid == pid) { c = g_child[i]; at = i; }
    ReleaseSRWLockShared(&g_lock);
    if (at == -1) { errno = ECHILD; return -1; }
    DWORD code = 0;
    if (!c.left) {                      /* one let be is not waited for: it ends with this process */
        if (WaitForSingleObject(c.h, options & WNOHANG ? 0 : INFINITE) == WAIT_TIMEOUT) return 0;
        if (!c.thread && !GetExitCodeProcess(c.h, &code)) code = 255;
    } else {
        code = KILLED | SIGKILL;
    }
    CloseHandle(c.h);
    AcquireSRWLockExclusive(&g_lock);
    g_child[at].h = NULL;
    ReleaseSRWLockExclusive(&g_lock);
    if (status != NULL) *status = (code & 0xffffff00u) == KILLED ? (int)(code & 0x7f) : (int)(code & 0xff) << 8;
    return pid;
}

struct beside { void (*fn)(void *); void *arg; };
static unsigned __stdcall beside(void *p) {
    const struct beside b = *(const struct beside *)p;
    free(p);
    b.fn(b.arg);
    return 0;
}

void w_end_beside(void) { _endthreadex(0); }

pid_t w_beside(void (*fn)(void *), void *arg) {
    struct beside *b = malloc(sizeof *b);
    if (b == NULL) return -1;
    *b = (struct beside){ fn, arg };
    unsigned id;
    /* the stack a process has on Linux: paths are 4 KB, and kept on it */
    const uintptr_t h = _beginthreadex(NULL, 8u << 20, beside, b, STACK_SIZE_PARAM_IS_A_RESERVATION, &id);
    if (h == 0) { free(b); return -1; }
    const pid_t pid = (pid_t)(0x40000000u | id);            /* no process's number, which are smaller */
    if (!keep((HANDLE)h, pid, true)) CloseHandle((HANDLE)h);
    return pid;
}

int w_kill(pid_t pid, int sig) {
    bool thread = false;
    AcquireSRWLockExclusive(&g_lock);
    for (int i = 0; i < CHILDREN && !thread; i++)
        if (g_child[i].h != NULL && g_child[i].thread && g_child[i].pid == pid) { g_child[i].left |= sig != 0; thread = true; }
    ReleaseSRWLockExclusive(&g_lock);
    if (thread) return 0;
    const HANDLE h = OpenProcess(SYNCHRONIZE | (sig != 0 ? PROCESS_TERMINATE : 0u), FALSE, (DWORD)pid);
    if (h == NULL) { errno = GetLastError() == ERROR_ACCESS_DENIED ? EPERM : ESRCH; return -1; }
    int rc = 0;
    if (WaitForSingleObject(h, 0) == WAIT_OBJECT_0) { errno = ESRCH; rc = -1; }
    else if (sig != 0 && !TerminateProcess(h, KILLED | (unsigned)sig)) rc = win_fail(GetLastError());
    CloseHandle(h);
    return rc;
}

pid_t w_fork(void) { errno = ENOSYS; return -1; }
pid_t w_setsid(void) { errno = ENOSYS; return -1; }
int w_execvp(const char *file, char *const argv[]) { (void)file; (void)argv; errno = ENOSYS; return -1; }
int w_execlp(const char *file, const char *arg, ...) { (void)file; (void)arg; errno = ENOSYS; return -1; }

int w_system(const char *cmd) {
    char *argv[] = { (char *)"sh", (char *)"-c", (char *)cmd, NULL };
    pid_t pid;
    int st = -1;
    const int e = posix_spawnp(&pid, "sh", NULL, NULL, argv, w_environ);
    if (e != 0) { errno = e; return 127 << 8; }
    return waitpid(pid, &st, 0) == -1 ? -1 : st;
}

pid_t w_getpid(void) { return (pid_t)GetCurrentProcessId(); }
pid_t w_getppid(void) {
    struct { PVOID exit, peb, affinity, priority, pid, parent; } b = { 0 };     /* PROCESS_BASIC_INFORMATION */
    NtQueryInformationProcess(GetCurrentProcess(), ProcessBasicInformation, &b, sizeof b, NULL);
    return (pid_t)(uintptr_t)b.parent;
}
uid_t w_getuid(void) { return 0; }

/* Only what a program may ask of another by hand is there: Ctrl-C and an end. */
void (*w_signal(int sig, void (*to)(int)))(int) {
    if (sig != SIGINT && sig != SIGTERM && sig != SIGABRT && sig != SIGSEGV && sig != SIGFPE && sig != SIGILL) return SIG_DFL;
#undef signal
    return signal(sig, to);
}

/* ---- the environment ---- */

char **w_environ;                       /* as Windows has it: another program is given it unchanged */
static char **g_posix;                  /* beside it, what w_getenv says of each */
static size_t g_vars, g_cap;
static SRWLOCK g_env = SRWLOCK_INIT;    /* only w_getenv's: belay changes no variable once its worker runs */

static bool room(void) {
    if (g_vars + 2 <= g_cap) return true;
    const size_t c = g_cap ? g_cap * 2 : 128;
    char **e = realloc(w_environ, c * sizeof *e), **p = realloc(g_posix, c * sizeof *p);
    if (e != NULL) w_environ = e;
    if (p != NULL) g_posix = p;
    if (e == NULL || p == NULL) return false;
    g_cap = c;
    return true;
}

static size_t var(const char *name, size_t n) {
    size_t i = 0;
    while (i < g_vars && !(_strnicmp(w_environ[i], name, n) == 0 && w_environ[i][n] == '=')) i++;
    return i;
}

void win_environment(void) {
    WCHAR *all = GetEnvironmentStringsW();
    for (const WCHAR *w = all; w != NULL && *w; w += wcslen(w) + 1) {
        const size_t n = wcslen(w), cap = n * 3 + 5;
        char *s = malloc(cap);
        if (s == NULL || win_bytes(w, n, s, cap) == -1 || !room()) { free(s); break; }
        g_posix[g_vars] = NULL;
        w_environ[g_vars++] = s;
        w_environ[g_vars] = NULL;
    }
    if (all != NULL) FreeEnvironmentStringsW(all);
    if (w_environ == NULL && room()) w_environ[0] = NULL;
}

char *w_getenv(const char *name) {
    const size_t n = strlen(name), i = var(name, n);
    if (i == g_vars) return strcmp(name, "HOME") == 0 ? w_getenv("USERPROFILE") : NULL;
    char *v = w_environ[i] + n + 1;
    const bool path = ((v[0] >= 'A' && v[0] <= 'Z') || (v[0] >= 'a' && v[0] <= 'z')) && v[1] == ':' && (v[2] == '\\' || v[2] == '/');
    if ((!path && !(v[0] == '\\' && v[1] == '\\')) || strchr(v, ';') != NULL) return v;
    AcquireSRWLockExclusive(&g_env);
    if (g_posix[i] == NULL) g_posix[i] = win_posix_path(v);
    char *p = g_posix[i];
    ReleaseSRWLockExclusive(&g_env);
    return p;
}

static void tell_windows(const char *name, const char *value) {
    WCHAR *n = wide_of(name), *v = value != NULL ? wide_of(value) : NULL;
    if (n != NULL) SetEnvironmentVariableW(n, v);
    free(n);
    free(v);
}

int w_setenv(const char *name, const char *value, int over) {
    const size_t n = strlen(name), i = var(name, n);
    if (n == 0 || strchr(name, '=') != NULL) { errno = EINVAL; return -1; }
    if (i < g_vars && !over) return 0;
    char *s = malloc(n + strlen(value) + 2);
    if (s == NULL || !room()) { free(s); errno = ENOMEM; return -1; }
    sprintf(s, "%s=%s", name, value);
    if (i < g_vars) { free(w_environ[i]); free(g_posix[i]); }
    else { g_vars++; w_environ[g_vars] = NULL; }
    w_environ[i] = s;
    g_posix[i] = NULL;
    char *native = win_native_path(value);
    tell_windows(name, native != NULL ? native : value);
    free(native);
    return 0;
}

int w_unsetenv(const char *name) {
    const size_t i = var(name, strlen(name));
    if (i == g_vars) return 0;
    free(w_environ[i]);
    free(g_posix[i]);
    g_vars--;
    w_environ[i] = w_environ[g_vars];
    g_posix[i] = g_posix[g_vars];
    w_environ[g_vars] = NULL;
    tell_windows(name, NULL);
    return 0;
}
