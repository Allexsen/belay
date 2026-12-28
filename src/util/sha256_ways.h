/* The two ways sha256.c computes a block, for the test that holds them to each other. */
#ifndef BELAY_UTIL_SHA256_WAYS_H
#define BELAY_UTIL_SHA256_WAYS_H

#include <stdbool.h>

/* Test hook: true, and the processor's own instructions are not used. */
extern bool belay_sha256_plain;
/* Whether this processor has them. */
bool belay_sha256_has_fast(void);

#endif
