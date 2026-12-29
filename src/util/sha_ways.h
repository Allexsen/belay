/* The two ways sha256.c and sha1.c compute a block, for the tests that hold them to each other. */
#ifndef BELAY_UTIL_SHA_WAYS_H
#define BELAY_UTIL_SHA_WAYS_H

#include <stdbool.h>

/* Test hooks: true, and the processor's own instructions are not used. */
extern bool belay_sha256_plain, belay_sha1_plain;
/* Whether this processor has them. */
bool belay_sha256_has_fast(void);
bool belay_sha1_has_fast(void);

#endif
