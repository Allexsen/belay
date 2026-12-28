/* nftw(3) with FTW_PHYS, and FTW_DEPTH or not (win/names.c). */
#ifndef BELAY_WIN_FTW_H
#define BELAY_WIN_FTW_H
#include "belay_win.h"
enum { FTW_F, FTW_D, FTW_DNR, FTW_NS, FTW_SL, FTW_DP };
#define FTW_PHYS 1
#define FTW_DEPTH 8
struct FTW { int base, level; };
int nftw(const char *path, int (*fn)(const char *, const struct stat *, int, struct FTW *), int fds, int flags);
#endif
