/*
 *  What is Windows' own (test/expect/platform-windows.md): the layer in win/
 *  by itself, then belay over it. Every other test runs here as elsewhere,
 *  but for those of test/accounting/skips/windows.txt.
 */
#include "../../win/nt.h"
#include "belay_test.h"
#include "belay/error.h"
#include "cli/cli.h"
#include "watch/run.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <glob.h>
#include <arpa/inet.h>
#include <stdbool.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

static char g_dir[300], g_scope[340], g_state[340];
static char *g_out, *g_err;

static int belay(const char *first, ...) {
    char *argv[32] = { "belay", (char *)first };
    int argc = 2;
    va_list ap;
    va_start(ap, first);
    const char *a;
    while (argc < 31 && (a = va_arg(ap, const char *)) != NULL) argv[argc++] = (char *)a;
    va_end(ap);
    free(g_out);
    free(g_err);
    size_t on, en;
    FILE *out = open_memstream(&g_out, &on), *err = open_memstream(&g_err, &en);
    const int rc = cli_main(argc, argv, out, err);
    fclose(out);
    fclose(err);
    return rc;
}
static int step(const char *a, const char *b) { return belay("watch", "step", "--scope", g_scope, "--session", "s", a, b, NULL); }

static const char *at(const char *rel) {
    static char b[4][700];
    static int i;
    i = (i + 1) % 4;
    snprintf(b[i], sizeof b[i], "%s/%s", g_scope, rel);
    return b[i];
}
static void put(const char *rel, const char *text) {
    FILE *f = fopen(at(rel), "wb");
    if (f == NULL) { BELAY_FAIL("cannot write %s: %s", rel, strerror(errno)); return; }
    fputs(text, f);
    fclose(f);
}
static const char *text_of(const char *rel) {
    static char b[4096];
    FILE *f = fopen(at(rel), "rb");
    if (f == NULL) return "(none)";
    b[fread(b, 1, sizeof b - 1, f)] = '\0';
    fclose(f);
    return b;
}
static int gone(const char *p, const struct stat *st, int what, struct FTW *w) {
    (void)what; (void)w;
    chmod(p, 0644);
    if (S_ISDIR(st->st_mode)) rmdir(p); else unlink(p);
    return 0;
}
static void fresh(void) {
    nftw(g_scope, gone, 16, FTW_DEPTH | FTW_PHYS);
    nftw(g_state, gone, 16, FTW_DEPTH | FTW_PHYS);
    REQUIRE(mkdir(g_scope, 0755) == 0 && mkdir(g_state, 0700) == 0);
    put("a.txt", "one\n");
}

/* ---- names ---- */

TEST(a_path_in_any_of_its_forms_is_one) {                       /* WN-P1 */
    fresh();
    char win[700], fwd[700], real[PATH_MAX];
    REQUIRE(strncmp(g_scope, "/c/", 3) == 0 || strncmp(g_scope, "/d/", 3) == 0);
    snprintf(fwd, sizeof fwd, "%c:%s", g_scope[1] & ~0x20, g_scope + 2);
    snprintf(win, sizeof win, "%s", fwd);
    for (char *p = win; *p; p++) if (*p == '/') *p = '\\';
    const char *const FORMS[] = { g_scope, fwd, win };
    for (int i = 0; i < 3; i++) {
        REQUIRE(realpath(FORMS[i], real) != NULL);
        ASSERT_EQ_STR(g_scope, real);
        ASSERT_EQ_INT(0, belay("check", "--scope", FORMS[i], NULL));
    }
    ASSERT_EQ_INT(0, belay("log", "--scope", win, NULL));
    ASSERT_TRUE(strstr(g_out, "check 3 ") != NULL);
    setenv("BELAY_FORM", win, 1);
    ASSERT_EQ_STR(g_scope, getenv("BELAY_FORM"));               /* a variable that is a path; a list of them stays */
    setenv("BELAY_FORM", "C:\\a;C:\\b", 1);
    ASSERT_EQ_STR("C:\\a;C:\\b", getenv("BELAY_FORM"));
    unsetenv("BELAY_FORM");
}

TEST(parents_and_dots_in_a_path_are_as_elsewhere) {
    fresh();
    REQUIRE(mkdir(at("d"), 0755) == 0 && mkdir(at("d/e"), 0755) == 0);
    struct stat a, b;
    const int d = open(at("d/e"), O_RDONLY | O_DIRECTORY);
    REQUIRE(d != -1 && stat(at("a.txt"), &a) == 0);
    ASSERT_EQ_INT(0, fstatat(d, "../../a.txt", &b, 0));
    ASSERT_TRUE(a.st_ino == b.st_ino && a.st_dev == b.st_dev);
    ASSERT_EQ_INT(0, stat(at("d/./e/../../a.txt"), &b));
    ASSERT_TRUE(a.st_ino == b.st_ino);
    ASSERT_EQ_INT(0, fstatat(d, ".", &b, 0));
    ASSERT_TRUE(S_ISDIR(b.st_mode));
    close(d);
    const int root = open("/", O_RDONLY | O_DIRECTORY);         /* which only the layer has */
    char drive[2] = { g_scope[1], '\0' };
    ASSERT_EQ_INT(0, fstatat(root, drive, &b, 0));
    ASSERT_TRUE(S_ISDIR(b.st_mode));
    ASSERT_EQ_INT(-1, fstatat(root, "etc", &b, 0));
    ASSERT_EQ_INT(ENOENT, errno);
    close(root);
}

TEST(a_name_that_is_not_text_comes_back_as_it_was) {            /* WN-P2 */
    fresh();
    ASSERT_EQ_INT(0, step("--first-ok", NULL));
    static const char *const N[] = { ("Gr\xc3\xbc\xc3\x9f" "e"), "\xe6\x97\xa5\xe6\x9c\xac", "\xf0\x9f\xa6\x80", "half\xed\xa0\xbd", "a.", "NUL", "trailing " };
    for (size_t i = 0; i < sizeof N / sizeof *N; i++) put(N[i], N[i]);
    ASSERT_EQ_INT(0, step(NULL, NULL));
    size_t seen = 0;
    DIR *d = opendir(g_scope);
    for (struct dirent *e; d != NULL && (e = readdir(d)) != NULL;)
        for (size_t i = 0; i < sizeof N / sizeof *N; i++) seen += strcmp(e->d_name, N[i]) == 0;
    if (d != NULL) closedir(d);
    ASSERT_EQ_INT((int)(sizeof N / sizeof *N), (int)seen);
    for (size_t i = 0; i < sizeof N / sizeof *N; i++) ASSERT_EQ_INT(0, unlink(at(N[i])));
    ASSERT_EQ_INT(0, step("--begin", "c1"));
    ASSERT_EQ_INT(0, step("--finish", "c1"));
    ASSERT_EQ_INT(0, belay("undo", "--scope", g_scope, "--session", "s", "--step", "2", NULL));
    for (size_t i = 0; i < sizeof N / sizeof *N; i++) ASSERT_EQ_STR(N[i], text_of(N[i]));
}

TEST(a_streams_name_is_no_file) {                               /* WN-P4 */
    fresh();
    ASSERT_EQ_INT(-1, open(at("a.txt:zone"), O_WRONLY | O_CREAT, 0644));
    ASSERT_EQ_INT(ENOENT, errno);
    ASSERT_EQ_INT(0, step("--first-ok", NULL));
    char cmd[900];
    snprintf(cmd, sizeof cmd, "printf 'Set-Content -LiteralPath \"%%s\" -Stream zone -Value x' \"$(cygpath -w '%s')\" > '%s/s.ps1' && powershell -NoProfile -ExecutionPolicy Bypass -File \"$(cygpath -w '%s/s.ps1')\"", at("a.txt"), g_dir, g_dir);
    ASSERT_EQ_INT(0, system(cmd));
    ASSERT_EQ_INT(0, step(NULL, NULL));
    ASSERT_EQ_STR("belay: outside tool calls: 1 change: a.txt metadata changed\n", g_out);
    ASSERT_EQ_STR("one\n", text_of("a.txt"));
}

TEST(a_new_case_is_a_new_name_and_undo_gives_the_old) {         /* WN-P3 */
    fresh();
    ASSERT_EQ_INT(0, step("--first-ok", NULL));
    ASSERT_EQ_INT(0, rename(at("a.txt"), at("A.txt")));
    ASSERT_EQ_INT(0, step(NULL, NULL));
    ASSERT_TRUE(strstr(g_out, "A.txt") != NULL && strstr(g_out, "a.txt") != NULL);
    ASSERT_EQ_INT(0, belay("undo", "--scope", g_scope, "--session", "s", "--step", "1", NULL));
    DIR *d = opendir(g_scope);
    bool lower = false, upper = false;
    for (struct dirent *e; d != NULL && (e = readdir(d)) != NULL;) { lower |= strcmp(e->d_name, "a.txt") == 0; upper |= strcmp(e->d_name, "A.txt") == 0; }
    if (d != NULL) closedir(d);
    ASSERT_TRUE(lower && !upper);
    ASSERT_EQ_STR("one\n", text_of("a.txt"));
}

/* ---- links ---- */

TEST(links_and_junctions_are_links_and_come_back) {             /* WN-L1, WN-L2 */
    fresh();
    REQUIRE(mkdir(at("lib"), 0755) == 0);
    put("lib/x", "x\n");
    if (symlink("lib", at("to_dir")) == -1 && errno == EPERM) SKIP("links need the developer mode here");
    ASSERT_EQ_INT(0, symlink("a.txt", at("to_file")));
    ASSERT_EQ_INT(0, symlink("nowhere", at("dangling")));
    char target[700], cmd[900], buf[700];
    snprintf(cmd, sizeof cmd, "cmd //c mklink //J \"$(cygpath -w '%s')\" \"$(cygpath -w '%s')\" > /dev/null", at("junction"), at("lib"));
    REQUIRE(system(cmd) == 0);
    struct stat st;
    static const char *const L[] = { "to_dir", "to_file", "dangling", "junction" };
    for (int i = 0; i < 4; i++) { ASSERT_EQ_INT(0, lstat(at(L[i]), &st)); if (!S_ISLNK(st.st_mode)) BELAY_FAIL("%s is no link", L[i]); }
    ASSERT_EQ_INT(0, stat(at("to_dir"), &st));
    ASSERT_TRUE(S_ISDIR(st.st_mode));
    ssize_t n = readlink(at("junction"), target, sizeof target - 1);
    REQUIRE(n > 0);
    target[n] = '\0';
    ASSERT_TRUE(strncmp(target, "\\??\\", 4) == 0 && strstr(target, "\\lib") != NULL);
    ASSERT_EQ_INT(0, step("--first-ok", NULL));
    ASSERT_EQ_INT(0, belay("manifest", "--scope", g_scope, "--id", "1", NULL));
    ASSERT_TRUE(strstr(g_out, "\"path\":\"to_dir/x\"") == NULL && strstr(g_out, "\"path\":\"junction/x\"") == NULL);   /* never entered */
    for (int i = 0; i < 4; i++) ASSERT_EQ_INT(0, unlink(at(L[i])));
    ASSERT_EQ_STR("x\n", text_of("lib/x"));                     /* the link went, not what it names */
    ASSERT_EQ_INT(0, step(NULL, NULL));
    ASSERT_EQ_INT(0, belay("undo", "--scope", g_scope, "--session", "s", "--step", "1", NULL));
    static const char *const T[] = { "lib", "a.txt", "nowhere", NULL };
    for (int i = 0; i < 4; i++) {
        n = readlink(at(L[i]), buf, sizeof buf - 1);
        if (n < 0) { BELAY_FAIL("%s did not come back", L[i]); continue; }
        buf[n] = '\0';
        ASSERT_EQ_STR(T[i] != NULL ? T[i] : target, buf);
    }
    ASSERT_EQ_STR("x\n", text_of("junction/x"));
    ASSERT_EQ_STR("x\n", text_of("to_dir/x"));
}

static bool wide(const char *path, WCHAR *out, size_t cap) {
    char *n = win_native_path(path);
    const int k = n != NULL ? win_wide(n, out, cap) : -1;
    free(n);
    for (int i = 0; i < k; i++) if (out[i] == L'/') out[i] = L'\\';
    return k > 0;
}

/* What the cloud files interface (cldapi.dll, Windows 10 1709) is asked for, as cfapi.h has it. */
struct cf_registration { ULONG size; const WCHAR *name, *version; const void *root; DWORD root_len; const void *file; DWORD file_len; GUID id; };
struct cf_policies { ULONG size; USHORT hydration, hydration_mod, population, population_mod; DWORD in_sync, hard_link, management; };
struct cf_placeholder { const WCHAR *name; FILE_BASIC_INFO basic; LARGE_INTEGER bytes; const void *id; DWORD id_len, flags; HRESULT result; LONGLONG usn; };

TEST(a_file_that_is_only_in_the_cloud_is_not_fetched) {         /* WN-L3 */
    fresh();
    put("off", "off\n");
    WCHAR root[700], off[700];
    REQUIRE(wide(g_scope, root, 700) && wide(at("off"), off, 700));
    ASSERT_TRUE(SetFileAttributesW(off, FILE_ATTRIBUTE_OFFLINE));               /* how an archive marks one */
    const HMODULE cf = LoadLibraryW(L"cldapi.dll");
    REQUIRE(cf != NULL);
    HRESULT (WINAPI *const reg)(const WCHAR *, const struct cf_registration *, const struct cf_policies *, DWORD) = (void *)GetProcAddress(cf, "CfRegisterSyncRoot");
    HRESULT (WINAPI *const make)(const WCHAR *, struct cf_placeholder *, DWORD, DWORD, DWORD *) = (void *)GetProcAddress(cf, "CfCreatePlaceholders");
    HRESULT (WINAPI *const unreg)(const WCHAR *) = (void *)GetProcAddress(cf, "CfUnregisterSyncRoot");
    REQUIRE(reg != NULL && make != NULL && unreg != NULL);
    const struct cf_registration r = { .size = sizeof r, .name = L"belay test", .version = L"1", .id = { 0x6d2f3a10, 1, 2, { 1, 2, 3, 4, 5, 6, 7, 8 } } };
    const struct cf_policies p = { .size = sizeof p, .hydration = 2 /* full */, .population = 3 /* always full */ };
    const HRESULT made = reg(root, &r, &p, 0);
    if (made != 0) { BELAY_FAIL("CfRegisterSyncRoot: %lx", (unsigned long)made); return; }
    struct cf_placeholder f = { .name = L"cloud.txt", .bytes = { .QuadPart = 1000 }, .id = "x", .id_len = 1, .flags = 2 /* in sync */ };
    f.basic.FileAttributes = FILE_ATTRIBUTE_NORMAL;
    f.basic.CreationTime.QuadPart = f.basic.LastWriteTime.QuadPart = f.basic.ChangeTime.QuadPart = f.basic.LastAccessTime.QuadPart = 133500000000000000LL;
    DWORD done = 0;
    const HRESULT put_there = make(root, &f, 1, 0, &done);
    if (put_there != 0) BELAY_FAIL("CfCreatePlaceholders: %lx %lx", (unsigned long)put_there, (unsigned long)f.result);
    struct stat st;
    ASSERT_EQ_INT(0, lstat(at("cloud.txt"), &st));
    ASSERT_TRUE(S_ISREG(st.st_mode) && st.st_size == 1000);
    ASSERT_EQ_INT(-1, open(at("cloud.txt"), O_RDONLY | O_NOFOLLOW));
    ASSERT_EQ_INT(EACCES, errno);
    const int64_t t0 = (int64_t)GetTickCount64();
    ASSERT_EQ_INT(0, step("--first-ok", NULL));
    ASSERT_TRUE((int64_t)GetTickCount64() - t0 < 5000);         /* nobody was asked for it */
    printf("      %s", g_out);
    ASSERT_EQ_INT(0, belay("manifest", "--scope", g_scope, "--id", "1", NULL));
    ASSERT_TRUE(strstr(g_out, "\"path\":\"cloud.txt\"") != NULL && strstr(g_out, "\"unreadable\":2") != NULL);
    ASSERT_EQ_INT(0, step(NULL, NULL));
    ASSERT_EQ_STR("", g_out);
    unreg(root);
    SetFileAttributesW(off, FILE_ATTRIBUTE_NORMAL);
}

/* ---- what a stat shows ---- */

TEST(a_write_is_seen_while_the_file_is_still_open_and_through_its_other_name) {     /* WN-S1 */
    fresh();
    ASSERT_EQ_INT(0, link(at("a.txt"), at("b.txt")));
    put("held", "0123\n");
    ASSERT_EQ_INT(0, step("--first-ok", NULL));
    usleep(50000);
    const int fd = open(at("held"), O_WRONLY);
    ASSERT_EQ_INT(4, (int)write(fd, "WXYZ", 4));                /* not closed, not flushed, the same size */
    ASSERT_EQ_INT(0, step(NULL, NULL));
    ASSERT_EQ_STR("belay: outside tool calls: 1 change: held modified\n", g_out);
    close(fd);
    usleep(50000);
    const int other = open(at("b.txt"), O_WRONLY | O_APPEND);
    ASSERT_EQ_INT(4, (int)write(other, "two\n", 4));
    close(other);
    ASSERT_EQ_INT(0, step(NULL, NULL));
    ASSERT_TRUE(strstr(g_out, "2 changes: a.txt modified; b.txt modified") != NULL);
}

TEST(a_write_through_a_map_is_found_when_every_file_is_read) {  /* WN-S2 */
    fresh();
    put("mapped", "0123456789\n");
    ASSERT_EQ_INT(0, step("--first-ok", NULL));
    usleep(50000);
    const int fd = open(at("mapped"), O_RDWR);
    char *m = mmap(NULL, 11, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    REQUIRE(m != MAP_FAILED);
    m[0] = 'M';
    munmap(m, 11);
    close(fd);
    int at_step = 0;
    for (int i = 1; i <= 60 && at_step == 0; i++) {
        ASSERT_EQ_INT(0, step(NULL, NULL));
        if (strstr(g_out, "mapped modified") != NULL) at_step = i;
    }
    if (at_step == 0) BELAY_FAIL("not found in %d steps", 60);
    printf("      found at step %d\n", at_step);
}

/* ---- files that are open, and locks ---- */

TEST(what_is_open_can_be_read_replaced_and_removed) {           /* WN-C4 */
    fresh();
    put("new", "new\n");
    char b[8] = "";
    const int fd = open(at("a.txt"), O_RDONLY);
    ASSERT_EQ_INT(0, rename(at("new"), at("a.txt")));
    ASSERT_EQ_INT(4, (int)read(fd, b, 4));
    ASSERT_EQ_STR("one\n", b);                                  /* the one that was open reads on */
    ASSERT_EQ_STR("new\n", text_of("a.txt"));
    const int again = open(at("a.txt"), O_RDONLY);
    ASSERT_EQ_INT(0, unlink(at("a.txt")));
    ASSERT_EQ_INT(-1, access(at("a.txt"), F_OK));
    put("a.txt", "third\n");                                    /* and its name is free at once */
    ASSERT_EQ_STR("third\n", text_of("a.txt"));
    close(fd);
    close(again);
    ASSERT_EQ_INT(0, chmod(at("a.txt"), 0444));
    struct stat st;
    ASSERT_EQ_INT(0, stat(at("a.txt"), &st));
    ASSERT_EQ_INT(0444, (int)(st.st_mode & 0777));
    ASSERT_EQ_INT(-1, open(at("a.txt"), O_WRONLY));
    ASSERT_EQ_INT(EACCES, errno);
    ASSERT_EQ_INT(0, unlink(at("a.txt")));                      /* as on Linux: the directory's to say */
}

TEST(a_lock_is_a_lock_and_covers_no_byte_of_the_file) {         /* WN-C2 */
    fresh();
    const int a = open(at("a.txt"), O_RDWR), b = open(at("a.txt"), O_RDWR);
    ASSERT_EQ_INT(0, flock(a, LOCK_EX));
    ASSERT_EQ_INT(-1, flock(b, LOCK_EX | LOCK_NB));
    ASSERT_EQ_INT(EWOULDBLOCK, errno);
    char c;
    ASSERT_EQ_INT(1, (int)read(b, &c, 1));                      /* read by others all the same */
    ASSERT_EQ_INT(0, flock(a, LOCK_UN));
    ASSERT_EQ_INT(0, flock(b, LOCK_SH));
    ASSERT_EQ_INT(0, flock(a, LOCK_SH | LOCK_NB));
    ASSERT_EQ_INT(-1, flock(a, LOCK_EX | LOCK_NB));
    close(b);
    ASSERT_EQ_INT(0, flock(a, LOCK_EX | LOCK_NB));
    close(a);
}

/* ---- streams, programs, and small calls ---- */

TEST(a_stream_gives_back_its_bytes) {                           /* WN-C5 */
    fresh();
    FILE *f = fopen(at("s"), "w+");
    REQUIRE(f != NULL);
    fputs("line\r\nline 2\n", f);
    fprintf(f, "%zu %lld %s\n", (size_t)1 << 40, -5ll, "x");
    rewind(f);
    char *line = NULL;
    size_t cap = 0;
    ASSERT_EQ_INT(6, (int)getline(&line, &cap, f));
    ASSERT_EQ_STR("line\r\n", line);
    ASSERT_EQ_INT('l', fgetc(f));
    ASSERT_EQ_INT(7, (int)ftell(f));
    ASSERT_EQ_INT('l', ungetc('l', f));
    ASSERT_EQ_INT(7, (int)getline(&line, &cap, f));
    ASSERT_EQ_INT(0, fseek(f, -3, SEEK_END));
    ASSERT_EQ_INT(' ', fgetc(f));
    ASSERT_EQ_INT(0, fseek(f, 0, SEEK_END));
    fputs("end", f);
    ASSERT_EQ_INT(0, fclose(f));
    free(line);
    ASSERT_EQ_STR("line\r\nline 2\n1099511627776 -5 x\nend", text_of("s"));
    f = fopen(at("s"), "a");
    fputs("!", f);
    fclose(f);
    ASSERT_TRUE(strstr(text_of("s"), "end!") != NULL);
    char *mem = NULL;
    size_t n = 0;
    f = open_memstream(&mem, &n);
    for (int i = 0; i < 30000; i++) fputs("abc", f);
    fclose(f);
    ASSERT_EQ_INT(90000, (int)n);
    ASSERT_TRUE(mem[89999] == 'c' && mem[90000] == '\0');
    free(mem);
    /* a file opened to append can be cut, and goes on at its end */
    const int fd = open(at("a.txt"), O_WRONLY | O_APPEND);
    ASSERT_EQ_INT(4, (int)write(fd, "two\n", 4));
    ASSERT_EQ_INT(0, ftruncate(fd, 4));
    ASSERT_EQ_INT(4, (int)write(fd, "3rd\n", 4));
    close(fd);
    ASSERT_EQ_STR("one\n3rd\n", text_of("a.txt"));
}

TEST(a_program_gets_its_arguments_and_paths_as_windows_has_them) {
    fresh();
    static const char *const A[] = { "plain", "two words", "a\"quote", "back\\slash\\", "*.txt", "", "tab\there", "Gr\xc3\xbc\xc3\x9f" };
    char cmd[2000];
    int st, p[2];
    char *argv[16] = { "python", "-c", "import sys; sys.stdout.buffer.write('|'.join(sys.argv[1:]).encode())" };
    int n = 3;
    for (size_t i = 0; i < sizeof A / sizeof *A; i++) argv[n++] = (char *)A[i];
    argv[n++] = "/c/Users/x";
    argv[n++] = "--dir=/d/y";
    argv[n] = NULL;
    REQUIRE(pipe(p) == 0);
    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_adddup2(&fa, p[1], 1);
    pid_t pid;
    REQUIRE(posix_spawnp(&pid, "python", &fa, NULL, argv, environ) == 0);
    close(p[1]);
    size_t got = 0;
    for (ssize_t k; (k = read(p[0], cmd + got, sizeof cmd - 1 - got)) > 0;) got += (size_t)k;
    cmd[got] = '\0';
    close(p[0]);
    ASSERT_EQ_INT(pid, waitpid(pid, &st, 0));
    ASSERT_TRUE(WIFEXITED(st) && WEXITSTATUS(st) == 0);
    ASSERT_EQ_STR("plain|two words|a\"quote|back\\slash\\|*.txt||tab\there|Gr\xc3\xbc\xc3\x9f|C:/Users/x|--dir=D:/y", cmd);
    ASSERT_EQ_INT(3 << 8, system("exit 3"));
    ASSERT_EQ_INT(ENOENT, posix_spawnp(&pid, "no-such-program-here", NULL, NULL, argv, environ));
}

TEST(addresses_and_patterns_are_read_as_elsewhere) {
    static const struct { const char *in, *out; } V6[] = {
        { "::", "::" }, { "::1", "::1" }, { "1::", "1::" }, { "2001:db8::8:800:200c:417a", "2001:db8::8:800:200c:417a" },
        { "2001:DB8:0:0:8:800:200C:417A", "2001:db8::8:800:200c:417a" }, { "1:0:0:2:0:0:0:3", "1:0:0:2::3" },
        { "::ffff:192.0.2.1", "::ffff:192.0.2.1" }, { "1:2:3:4:5:6:7:8", "1:2:3:4:5:6:7:8" }, { "1:0:3:4:5:6:7:8", "1:0:3:4:5:6:7:8" },
    };
    char t[INET6_ADDRSTRLEN];
    struct in6_addr a;
    for (size_t i = 0; i < sizeof V6 / sizeof *V6; i++) {
        if (inet_pton(AF_INET6, V6[i].in, &a) != 1) { BELAY_FAIL("%s is refused", V6[i].in); continue; }
        ASSERT_EQ_STR(V6[i].out, inet_ntop(AF_INET6, &a, t, sizeof t));
    }
    static const char *const BAD6[] = { "", ":", ":::", "1:2:3", "1::2::3", "12345::", "1:2:3:4:5:6:7:8:9", "::1:", "g::", "::1.2.3" };
    for (size_t i = 0; i < sizeof BAD6 / sizeof *BAD6; i++) if (inet_pton(AF_INET6, BAD6[i], &a) != 0) BELAY_FAIL("\"%s\" is taken", BAD6[i]);
    static const char *const BAD4[] = { "", "1.2.3", "1.2.3.4.5", "256.1.1.1", "01.2.3.4", "1.2.3.4 ", "a.b.c.d" };
    for (size_t i = 0; i < sizeof BAD4 / sizeof *BAD4; i++) if (inet_pton(AF_INET, BAD4[i], &a) != 0) BELAY_FAIL("\"%s\" is taken", BAD4[i]);
    static const struct { const char *p, *s; int match; } G[] = {
        { "id_*", "id_rsa", 1 }, { "id_*", "xid_rsa", 0 }, { "*.p?m", "k.pem", 1 }, { "[a-c]x", "bx", 1 }, { "[!a-c]x", "bx", 0 }, { "[]x]", "]", 1 },
        { "a\\*", "a*", 1 }, { "a\\*", "ab", 0 }, { "*", "", 1 }, { "a*b*c", "axxbyyc", 1 }, { "a*b*c", "axxbyy", 0 },
    };
    for (size_t i = 0; i < sizeof G / sizeof *G; i++) if ((fnmatch(G[i].p, G[i].s, 0) == 0) != G[i].match) BELAY_FAIL("%s on %s", G[i].p, G[i].s);
}

/* ---- the commands ---- */

TEST(what_windows_has_not_is_refused_and_said) {                /* WN-C3 */
    fresh();
    ASSERT_EQ_INT(3, belay("check", "--system", NULL));
    ASSERT_TRUE(strstr(g_err, "--system reads a machine by the places Linux keeps things") != NULL);
    ASSERT_EQ_INT(3, belay("watch", "start", "--system", NULL));
    ASSERT_TRUE(belay("check", "--docker", "x", "--scope", "/app", NULL) != 0);
    ASSERT_TRUE(strstr(g_err, "Linux only") != NULL);
}

static int sh_in(const char *cmd) {
    char full[2000];
    snprintf(full, sizeof full, "cd '%s' && { %s; } > /dev/null 2>&1", g_scope, cmd);
    return system(full);
}

TEST(gits_lock_is_minded_and_a_dead_undos_goes) {               /* undo UN-13a, UN-16 */
    fresh();
    ASSERT_EQ_INT(0, sh_in("git init -q && git config user.name n && git config user.email n@n && git add -A && git commit -qm one"));
    ASSERT_EQ_INT(0, step("--first-ok", NULL));
    ASSERT_EQ_INT(0, step("--begin", "c1"));
    ASSERT_EQ_INT(0, sh_in("echo two >> a.txt && git commit -qam two"));
    ASSERT_EQ_INT(0, step("--finish", "c1"));
    put(".git/index.lock", "DIRC");                             /* git's own, or one it left */
    ASSERT_EQ_INT(1, belay("undo", "--scope", g_scope, NULL));
    ASSERT_TRUE(strstr(g_out, "git is running, or left index.lock behind") != NULL);
    ASSERT_EQ_STR("DIRC", text_of(".git/index.lock"));
    ASSERT_EQ_STR("one\n", text_of("a.txt"));
    ASSERT_EQ_INT(0, belay("undo", "--scope", g_scope, "--redo", NULL));
    char mine[60];
    snprintf(mine, sizeof mine, "belay undo %ld\n", 999999996L);        /* of a process there is not */
    put(".git/index.lock", mine);
    ASSERT_EQ_INT(0, belay("undo", "--scope", g_scope, NULL));
    ASSERT_EQ_STR("(none)", text_of(".git/index.lock"));
    ASSERT_EQ_STR("one\n", text_of("a.txt"));
    ASSERT_EQ_INT(0, sh_in("test \"$(git log --format=%s)\" = one && test -z \"$(git status --porcelain)\""));
}

static const char *g_self;
static int g_stall = 30;
static void stall(const char *stage) { if (strcmp(stage, "capturing") == 0) sleep(g_stall); }

TEST(a_step_past_its_limit_counts_though_its_process_is_gone) { /* WN-C1, TM-3 */
    fresh();
    ASSERT_EQ_INT(0, step("--first-ok", NULL));
    put("d.txt", "d\n");
    char cmd[1500];
    snprintf(cmd, sizeof cmd, "BELAY_TEST_STALL='%s' '%s' > '%s/out'", g_scope, g_self, g_dir);
    for (int i = 0; i < 3; i++) {
        ASSERT_EQ_INT(4, WEXITSTATUS(system(cmd)));
        ASSERT_EQ_STR("belay: \xf0\x9f\x94\xb4 could not record in 1 s: capturing\n", text_of("../out"));
    }
    ASSERT_EQ_INT(4, step(NULL, NULL));
    ASSERT_TRUE(strstr(g_out, "not recording: capturing this directory takes longer than") != NULL);
    ASSERT_EQ_INT(0, belay("watch", "step", "--scope", g_scope, "--session", "s2", NULL));      /* another starts afresh */
    ASSERT_TRUE(strstr(g_out, "the previous step did not finish") != NULL && strstr(g_out, "d.txt added") != NULL);
    ASSERT_EQ_INT(4, step(NULL, NULL));                         /* and does not clear it */
    /* two, and one that ends: not in a row */
    fresh();
    ASSERT_EQ_INT(0, step("--first-ok", NULL));
    for (int round = 0; round < 2; round++) {
        for (int i = 0; i < 2; i++) ASSERT_EQ_INT(4, WEXITSTATUS(system(cmd)));
        ASSERT_EQ_INT(0, step(NULL, NULL));
    }
}

/* The worker is late, and gets to its end before the process has said so: it ends itself alone. */
TEST(a_late_worker_does_not_end_the_process) {                  /* WN-C1 */
    fresh();
    ASSERT_EQ_INT(0, step("--first-ok", NULL));
    put("d.txt", "d\n");
    char cmd[1500];
    snprintf(cmd, sizeof cmd, "BELAY_TEST_LATE='%s' '%s' > '%s/out'", g_scope, g_self, g_dir);
    ASSERT_EQ_INT(4, WEXITSTATUS(system(cmd)));
    ASSERT_EQ_STR("belay: \xf0\x9f\x94\xb4 could not record in 1 s: capturing\nstill here\n", text_of("../out"));
    ASSERT_EQ_INT(0, step(NULL, NULL));                         /* and wrote nothing */
    ASSERT_TRUE(strstr(g_out, "d.txt added") != NULL);
}

TEST(processes_at_once_count_each_change_once) {                /* WN-C2 */
    fresh();
    ASSERT_EQ_INT(0, step("--first-ok", NULL));
    char cmd[1500], name[32];
    for (int i = 0; i < 60; i++) { snprintf(name, sizeof name, "f%02d", i); put(name, name); }
    snprintf(cmd, sizeof cmd, "for i in 1 2 3 4 5 6 7 8; do BELAY_TEST_STEP='%s' '%s' > /dev/null || echo bad > '%s/bad' & done; wait", g_scope, g_self, g_dir);
    ASSERT_EQ_INT(0, system(cmd));
    ASSERT_EQ_STR("(none)", text_of("../bad"));
    ASSERT_EQ_INT(0, belay("watch", "receipt", "--scope", g_scope, NULL));
    int seen = 0;
    for (const char *p = g_out; (p = strstr(p, "\n  A f")) != NULL; p++) seen++;
    ASSERT_EQ_INT(60, seen);
}

int main(int argc, char **argv) {
    const char *const one = getenv("BELAY_TEST_STEP");
    if (one != NULL) return belay("watch", "step", "--scope", one, "--session", "s", NULL);
    const char *const late = getenv("BELAY_TEST_LATE"), *const stalled = late != NULL ? late : getenv("BELAY_TEST_STALL");
    if (stalled != NULL) {                                      /* a hook's process, whose step is too slow */
        watch_stage_hook = stall;
        if (late != NULL) g_stall = 2;
        const int rc = belay("watch", "step", "--scope", stalled, "--session", "s", "--deadline", "1", NULL);
        if (late != NULL) sleep(8);                             /* the worker is through by then */
        fputs(g_out, stdout);
        if (late != NULL) fputs("still here\n", stdout);
        fflush(stdout);
        _exit(rc);
    }
    char self[PATH_MAX];
    g_self = argc > 0 ? realpath(argv[0], self) : NULL;
    char real[PATH_MAX];
    snprintf(g_dir, sizeof g_dir, "/tmp/belay_windows_%d", (int)getpid());
    if (mkdir(g_dir, 0700) == -1 || realpath(g_dir, real) == NULL) return 1;
    snprintf(g_dir, sizeof g_dir, "%.250s", real);
    snprintf(g_scope, sizeof g_scope, "%s/proj", g_dir);
    snprintf(g_state, sizeof g_state, "%s/state", g_dir);
    setenv("BELAY_STATE_DIR", g_state, 1);
    RUN(a_path_in_any_of_its_forms_is_one);
    RUN(parents_and_dots_in_a_path_are_as_elsewhere);
    RUN(a_name_that_is_not_text_comes_back_as_it_was);
    RUN(a_streams_name_is_no_file);
    RUN(a_new_case_is_a_new_name_and_undo_gives_the_old);
    RUN(links_and_junctions_are_links_and_come_back);
    RUN(a_file_that_is_only_in_the_cloud_is_not_fetched);
    RUN(a_write_is_seen_while_the_file_is_still_open_and_through_its_other_name);
    RUN(a_write_through_a_map_is_found_when_every_file_is_read);
    RUN(what_is_open_can_be_read_replaced_and_removed);
    RUN(a_lock_is_a_lock_and_covers_no_byte_of_the_file);
    RUN(a_stream_gives_back_its_bytes);
    RUN(a_program_gets_its_arguments_and_paths_as_windows_has_them);
    RUN(addresses_and_patterns_are_read_as_elsewhere);
    RUN(what_windows_has_not_is_refused_and_said);
    RUN(gits_lock_is_minded_and_a_dead_undos_goes);
    RUN(processes_at_once_count_each_change_once);
    RUN(a_step_past_its_limit_counts_though_its_process_is_gone);
    RUN(a_late_worker_does_not_end_the_process);
    nftw(g_dir, gone, 16, FTW_DEPTH | FTW_PHYS);
    return belay_test_report();
}
