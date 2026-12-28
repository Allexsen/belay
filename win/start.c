/* Where a Windows build of belay begins: its arguments and variables as
 * bytes, its three streams untouched by "\r\n", then belay's own main. */
#include "nt.h"

void win_environment(void);
static UINT g_was;

static void quiet(const wchar_t *a, const wchar_t *b, const wchar_t *c, unsigned d, uintptr_t e) { (void)a; (void)b; (void)c; (void)d; (void)e; }
static void last(void) {
    w_fflush(NULL);
    if (g_was != 0) SetConsoleOutputCP(g_was);
}

#undef main
int belay_main();                       /* a test's has no arguments */
int wmain(int argc, wchar_t **wargv) {
    _set_invalid_parameter_handler(quiet);      /* a closed number is EBADF, not the end */
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX);
    for (int fd = 0; fd < 3; fd++) if (win_handle(fd) != NULL) _setmode(fd, _O_BINARY);
    DWORD mode;
    const HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    if (GetConsoleMode(out, &mode)) {           /* a window: belay prints UTF-8 */
        g_was = GetConsoleOutputCP();
        SetConsoleOutputCP(CP_UTF8);
        SetConsoleMode(out, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
    }
    atexit(last);
    win_environment();
    char **argv = calloc((size_t)argc + 1, sizeof *argv);
    if (argv == NULL) return 4;
    for (int i = 0; i < argc; i++) {
        const size_t n = wcslen(wargv[i]), cap = n * 3 + 5;
        char *s = malloc(cap);
        if (s == NULL || win_bytes(wargv[i], n, s, cap) == -1) return 4;
        argv[i] = win_posix_path(s);
        free(s);
        if (argv[i] == NULL) return 4;
    }
    return belay_main(argc, argv);
}
