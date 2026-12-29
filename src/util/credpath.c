#include "util/credpath.h"

#include <string.h>

#include "util/pattern.h"

struct credrow { const char *pattern; bool file; };

#define CRED_ROW(p, f, ...) { p, f },
static const struct credrow ROWS[] = { CRED_ROWS(CRED_ROW) };

bool cred_path(const char *path, size_t len) {
    for (size_t i = 0; i < sizeof ROWS / sizeof ROWS[0]; i++) {
        const unsigned m = pattern_match(ROWS[i].pattern, strlen(ROWS[i].pattern), path, len, PATTERN_DOTS | PATTERN_NOCASE);
        if (ROWS[i].file ? (m & PATTERN_SELF) != 0 : m != 0) return true;      /* BR-L1 */
    }
    return false;
}
