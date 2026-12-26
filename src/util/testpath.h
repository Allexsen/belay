/*
 *  The test-file rule (test/expect/policy-v1.md, "Test file"; decision 175),
 *  defined once: `touches_tests` and `tests_weakened` read it; the Python
 *  sources the latter parses are never a credentials path for a capture
 *  (manifest-v5-addendum V5-A8).
 */
#ifndef BELAY_UTIL_TESTPATH_H
#define BELAY_UTIL_TESTPATH_H

#include <stdbool.h>
#include <stddef.h>

/* Whether `path` (relative to the scope) is a test file. */
bool test_file(const char *path, size_t n);

/* Whether `path` is a test file `tests_weakened` reads: a test file named
 * *.py, conftest.py excepted. A credentials row never makes one hash-only
 * (manifest-v5-addendum V5-A8). */
bool py_test_file(const char *path, size_t n);

/* Whether `path` is a test source (test/expect/watch-v1.md, LN-20): a test
 * file named as source code of a language the rule knows, not below
 * node_modules or site-packages. *ext is its extension, the dot included. */
bool test_source(const char *path, size_t n, const char **ext);

#endif
