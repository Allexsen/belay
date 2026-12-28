/*
 *  Inside the layer only: windows.h, the few calls of ntdll it does not
 *  declare, and what the layer's files share. NT's own calls are used, not
 *  Win32's, for what POSIX has and Win32 has not: a name looked up in an
 *  open directory, a name removed or replaced while the file is open, and a
 *  file asked about without being opened.
 */
#ifndef BELAY_WIN_NT_H
#define BELAY_WIN_NT_H

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winioctl.h>
#include <winternl.h>
#include <stdbool.h>
#include "belay_win.h"

#ifndef CREATE_WAITABLE_TIMER_HIGH_RESOLUTION
#define CREATE_WAITABLE_TIMER_HIGH_RESOLUTION 0x00000002      /* Windows 10 1803 */
#endif

#define NT_OK(s) ((s) >= 0)
#define ST_NO_MORE_FILES ((NTSTATUS)0x80000006L)
#define ST_NO_SUCH_FILE ((NTSTATUS)0xC000000FL)
#define ST_INVALID_INFO_CLASS ((NTSTATUS)0xC0000003L)
#define ST_INVALID_PARAMETER ((NTSTATUS)0xC000000DL)
#define ST_NOT_SUPPORTED ((NTSTATUS)0xC00000BBL)
#define ST_INVALID_DEVICE_REQUEST ((NTSTATUS)0xC0000010L)
#define ST_FILE_IS_A_DIRECTORY ((NTSTATUS)0xC00000BAL)
#define ST_ACCESS_DENIED ((NTSTATUS)0xC0000022L)
#define ST_NAME_COLLISION ((NTSTATUS)0xC0000035L)

/* FileStatInformation, FileIdExtdDirectoryInformation, FileAttributeTagInformation */
struct nt_stat { LARGE_INTEGER id, created, accessed, written, changed, alloc, size; ULONG attributes, tag, links; ACCESS_MASK access; };
struct nt_dirent { ULONG next, index; LARGE_INTEGER created, accessed, written, changed, size, alloc; ULONG attributes, name_len, ea, tag; unsigned char id[16]; WCHAR name[1]; };
#define NT_FILE_STAT 68
#define NT_DIR_EXTD 60
#define NT_DISPOSITION 13
#define NT_DISPOSITION_EX 64
#define NT_RENAME 10
#define NT_RENAME_EX 65
#define NT_LINK 11

NTSTATUS NTAPI NtQueryInformationByName(POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK, PVOID, ULONG, int);
NTSTATUS NTAPI NtQueryDirectoryFile(HANDLE, HANDLE, PIO_APC_ROUTINE, PVOID, PIO_STATUS_BLOCK, PVOID, ULONG, FILE_INFORMATION_CLASS, BOOLEAN, PUNICODE_STRING, BOOLEAN);
NTSTATUS NTAPI NtFlushBuffersFileEx(HANDLE, ULONG, PVOID, ULONG, PIO_STATUS_BLOCK);
NTSTATUS NTAPI NtSetInformationFile(HANDLE, PIO_STATUS_BLOCK, PVOID, ULONG, FILE_INFORMATION_CLASS);

/* errno from an NTSTATUS, and from GetLastError's codes. Each returns -1. */
int win_fail_nt(NTSTATUS s);
int win_fail(DWORD error);

/* ---- names (win/path.c) ---- */
/* Bytes to UTF-16 and back. A lone surrogate is three bytes (WTF-8), so any
 * name comes back as it was. The units or bytes written without the NUL;
 * -1/ENAMETOOLONG when they do not fit, -1/EILSEQ for bytes that are none. */
int win_wide(const char *s, WCHAR *out, size_t cap);
int win_bytes(const WCHAR *s, size_t n, char *out, size_t cap);
/* A path as this process has it from C:\a\b, C:/a/b or \\server\share\a:
 * /c/a/b, //server/share/a; any other string as it is. malloc'd. */
char *win_posix_path(const char *s);
/* The other way, for another program: /c/a/b -> C:/a/b, also after a `=`. malloc'd. */
char *win_native_path(const char *s);

/* What a call names: a directory handle (NULL: `name` is absolute) and a name in it. */
struct win_at { HANDLE dir; UNICODE_STRING name; OBJECT_ATTRIBUTES oa; int dfd; bool root; WCHAR buf[PATH_MAX + 16]; };
int win_at(int dfd, const char *path, struct win_at *at);

/* ---- open files (win/fs.c) ---- */
HANDLE win_handle(int fd);              /* NULL and EBADF when it is none */
int win_fd(HANDLE h, int flags);        /* a number for h, which is closed when there is none */
/* The full name of an open file, /c/..., into out. 0, or -1. */
int win_name_of(HANDLE h, char *out, size_t cap);
bool win_is_link(ULONG attributes, ULONG tag);
uint64_t win_dev_of_fd(int dfd);
bool win_fd_is_root(int fd);

#endif
