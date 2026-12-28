/* glob(3), with *, ? and [...] in any component (win/names.c). */
#ifndef BELAY_WIN_GLOB_H
#define BELAY_WIN_GLOB_H
#include "belay_win.h"
#define GLOB_NOSPACE 1
#define GLOB_ABORTED 2
#define GLOB_NOMATCH 3
typedef struct { size_t gl_pathc; char **gl_pathv; } glob_t;
int glob(const char *pattern, int flags, int (*err)(const char *, int), glob_t *g);
void globfree(glob_t *g);
#endif
