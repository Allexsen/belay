/*
 *  A small JSON reader: one line of diff.v1, one checkpoint's meta.json, a
 *  protect spec. Bounded (depth, size), no recursion past JSONR_DEPTH;
 *  values point into a copy the caller frees with jsonr_free. Lenient
 *  where its callers check for themselves: a string's UTF-8, a key given
 *  twice, a number's exact form (`integer` says whether it had none of
 *  `.`, `e`, `E`).
 */
#ifndef BELAY_UTIL_JSONR_H
#define BELAY_UTIL_JSONR_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define JSONR_DEPTH 8

enum jtype { J_NULL, J_BOOL, J_NUM, J_STR, J_ARR, J_OBJ };

struct jval {
    enum jtype t;
    bool b;
    double num;
    int64_t i;              /* J_NUM written as an integer */
    bool integer;           /* J_NUM: written without '.', 'e' or 'E' */
    char *s;                /* J_STR: decoded, NUL-terminated; s_len bytes */
    size_t s_len;
    struct jval *kids;      /* J_ARR, J_OBJ: n of them */
    char **keys;            /* J_OBJ: one per kid */
    size_t n;
};

/* Parses `text` (len bytes) into *out. 0, or -1 (malformed, too deep). */
int jsonr_parse(const char *text, size_t len, struct jval *out);
/* A file that is not belay's own, nested as deep as `depth`: what JSON.parse takes and nothing else, but for bytes that are no
 * UTF-8. A key with a NUL in it is one nobody asks for; a number's value is not to be used. -2: it is deeper. */
int jsonr_parse_deep(const char *text, size_t len, int depth, struct jval *out);
void jsonr_free(struct jval *v);

/* The member `key` of an object, or NULL. */
const struct jval *jget(const struct jval *obj, const char *key);
/* Its string, or "" ; its integer, or `def`. */
const char *jstr(const struct jval *obj, const char *key);
int64_t jint(const struct jval *obj, const char *key, int64_t def);

#endif
