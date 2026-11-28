#define _GNU_SOURCE
#include "watch/bigadd.h"

#include <stdlib.h>

/* not yet: the tests come first */
int wbig_record(struct wbig *b, const char *path, size_t len, bool added, bool marked) {
    (void)b; (void)path; (void)len; (void)added; (void)marked;
    return 0;
}

int wbig_end(struct wbig *b, const char *scope, const struct dtlist *const lists[2], char **out) {
    (void)b; (void)scope; (void)lists;
    *out = NULL;
    return 0;
}

void wbig_free(struct wbig *b) { (void)b; }
