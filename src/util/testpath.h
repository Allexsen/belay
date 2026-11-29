/*
 *  The test-file rule (test/expect/policy-v1.md, "Test file"; decision 175),
 *  defined once: `touches_tests` and `tests_weakened` read it, and so does a
 *  capture, for which a test file is never a credentials path
 *  (manifest-v5-addendum V5-A8).
 */
#ifndef BELAY_UTIL_TESTPATH_H
#define BELAY_UTIL_TESTPATH_H

#include <stdbool.h>
#include <stddef.h>

/* Whether `path` (relative to the scope) is a test file. */
bool test_file(const char *path, size_t n);

#endif
