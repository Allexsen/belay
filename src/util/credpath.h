/*
 *  The credentials paths: the credentials rows of the watch's built-in list
 *  (test/expect/watch-v1.md BR-81 to BR-94, and BR-99 on), held here once. The watch makes
 *  its rows of them (watch/flag.c); a capture asks cred_path before it keeps
 *  a copy, and keeps none of a match: hashed only (manifest-v5-addendum
 *  V5-A7, watch-v1 BR-K1).
 *
 *  X(pattern, file): `file` is BR-L1, a row of a file only -- it matches the
 *  path itself, never what lies below a directory of that name. In the watch
 *  lists' dialect (PATTERN_DOTS | PATTERN_NOCASE).
 */
#ifndef BELAY_UTIL_CREDPATH_H
#define BELAY_UTIL_CREDPATH_H

#include <stdbool.h>
#include <stddef.h>

#define CRED_ROWS_81(X)                 \
    X("**/.env", true)                  \
    X("**/.env.*", true)                \
    X("**/*.pem", true)                 \
    X("**/*.key", true)                 \
    X("**/*.p12", true)                 \
    X("**/*.pfx", true)                 \
    X("**/id_rsa*", true)               \
    X("**/id_ed25519*", true)           \
    X("**/id_ecdsa*", true)             \
    X("**/.ssh", false)                 \
    X("**/.aws", false)                 \
    X("**/.netrc", true)                \
    X("**/.git-credentials", true)      \
    X("**/.kube/config", true)

/* Added after BR-95 to BR-98, whose ids stay as they were. */
#define CRED_ROWS_99(X)                 \
    X("**/*.keystore", true)            \
    X("**/*.jks", true)

#define CRED_ROWS(X) CRED_ROWS_81(X) CRED_ROWS_99(X)

/* Whether a regular file at `path` (relative to the scope, `len` bytes) is
 * one a credentials row matches, by BR-L1 and not BR-L2: a match inside a
 * dependency counts. */
bool cred_path(const char *path, size_t len);

#endif
