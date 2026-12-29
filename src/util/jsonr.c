#include "util/jsonr.h"

#include <stdlib.h>
#include <string.h>

struct cur { const char *p, *e; int depth, most; bool strict, deeper; };

static void ws(struct cur *c) { while (c->p < c->e && (*c->p == ' ' || *c->p == '\t' || *c->p == '\n' || *c->p == '\r')) c->p++; }

static int hexv(char h) {
    if (h >= '0' && h <= '9') return h - '0';
    if (h >= 'a' && h <= 'f') return h - 'a' + 10;
    if (h >= 'A' && h <= 'F') return h - 'A' + 10;
    return -1;
}

static void put_utf8(char *o, size_t *w, unsigned cp) {
    if (cp < 0x80) o[(*w)++] = (char)cp;
    else if (cp < 0x800) { o[(*w)++] = (char)(0xC0 | cp >> 6); o[(*w)++] = (char)(0x80 | (cp & 0x3F)); }
    else if (cp < 0x10000) { o[(*w)++] = (char)(0xE0 | cp >> 12); o[(*w)++] = (char)(0x80 | (cp >> 6 & 0x3F));
                             o[(*w)++] = (char)(0x80 | (cp & 0x3F)); }
    else { o[(*w)++] = (char)(0xF0 | cp >> 18); o[(*w)++] = (char)(0x80 | (cp >> 12 & 0x3F));
           o[(*w)++] = (char)(0x80 | (cp >> 6 & 0x3F)); o[(*w)++] = (char)(0x80 | (cp & 0x3F)); }
}

static int str(struct cur *c, char **out, size_t *len) {
    if (c->p >= c->e || *c->p != '"') return -1;
    c->p++;
    /* Sized by this string's own raw length, which bounds its decoded length
     * (\uXXXX: 6 bytes in, at most 3 out) -- not the rest of the line
     * (review 2026-10-31, Phase 5, 16: memory was quadratic in the line). */
    const char *q = c->p;
    while (q < c->e && *q != '"') q += *q == '\\' && q + 1 < c->e ? 2 : 1;
    char *o = malloc((size_t)(q - c->p) + 1);
    if (o == NULL) return -1;
    size_t w = 0;
    while (c->p < c->e && *c->p != '"') {
        if (c->strict && (unsigned char)*c->p < 0x20) { free(o); return -1; }
        if (*c->p != '\\') { o[w++] = *c->p++; continue; }
        if (++c->p >= c->e) break;
        const char k = *c->p++;
        switch (k) {
        case '"': o[w++] = '"'; break;
        case '\\': o[w++] = '\\'; break;
        case '/': o[w++] = '/'; break;
        case 'b': o[w++] = '\b'; break;
        case 'f': o[w++] = '\f'; break;
        case 'n': o[w++] = '\n'; break;
        case 'r': o[w++] = '\r'; break;
        case 't': o[w++] = '\t'; break;
        case 'u': {
            if (c->e - c->p < 4) { free(o); return -1; }
            unsigned cp = 0;
            for (int i = 0; i < 4; i++) {
                const int h = hexv(c->p[i]);
                if (h < 0) { free(o); return -1; }
                cp = cp * 16 + (unsigned)h;
            }
            c->p += 4;
            put_utf8(o, &w, cp);
            break;
        }
        default: free(o); return -1;
        }
    }
    if (c->p >= c->e) { free(o); return -1; }
    c->p++;
    o[w] = '\0';
    *out = o;
    *len = w;
    return 0;
}

static int val(struct cur *c, struct jval *v);

static int grow(struct jval *v, size_t *cap, bool keys) {
    if (v->n < *cap) return 0;
    const size_t nc = *cap ? *cap * 2 : 4;
    struct jval *k = realloc(v->kids, nc * sizeof *k);
    if (k == NULL) return -1;
    v->kids = k;
    if (keys) {
        char **kk = realloc(v->keys, nc * sizeof *kk);
        if (kk == NULL) return -1;
        v->keys = kk;
    }
    *cap = nc;
    return 0;
}

/* A number as JSON has it, whole: its length, or 0. */
static size_t number(const char *p, size_t n) {
    size_t i = 0;
#define DIGITS() do { const size_t at = i; while (i < n && p[i] >= '0' && p[i] <= '9') i++; if (i == at) return 0; } while (0)
    if (i < n && p[i] == '-') i++;
    if (i < n && p[i] == '0') i++;
    else DIGITS();
    if (i < n && p[i] == '.') { i++; DIGITS(); }
    if (i < n && (p[i] == 'e' || p[i] == 'E')) {
        i++;
        if (i < n && (p[i] == '+' || p[i] == '-')) i++;
        DIGITS();
    }
#undef DIGITS
    return i;
}

static int val(struct cur *c, struct jval *v) {
    memset(v, 0, sizeof *v);
    ws(c);
    if (c->p >= c->e) return -1;
    const char ch = *c->p;
    if (ch == '{' || ch == '[') {
        if (++c->depth > c->most) { c->deeper = true; return -1; }
        const bool obj = ch == '{';
        v->t = obj ? J_OBJ : J_ARR;
        c->p++;
        size_t cap = 0;
        ws(c);
        if (c->p < c->e && *c->p == (obj ? '}' : ']')) { c->p++; c->depth--; return 0; }
        for (;;) {
            if (grow(v, &cap, obj) == -1) return -1;
            if (obj) {
                ws(c);
                size_t kl;
                if (str(c, &v->keys[v->n], &kl) == -1) return -1;
                if (strlen(v->keys[v->n]) != kl) {                                      /* a NUL: no key */
                    if (!c->strict) { free(v->keys[v->n]); return -1; }
                    memcpy(v->keys[v->n], "\1", 2);
                }
                ws(c);
                if (c->p >= c->e || *c->p != ':') { free(v->keys[v->n]); return -1; }
                c->p++;
            }
            if (val(c, &v->kids[v->n]) == -1) {     /* the child as far as it got: not yet counted */
                jsonr_free(&v->kids[v->n]);
                if (obj) free(v->keys[v->n]);
                return -1;
            }
            v->n++;
            ws(c);
            if (c->p < c->e && *c->p == ',') { c->p++; continue; }
            if (c->p < c->e && *c->p == (obj ? '}' : ']')) { c->p++; c->depth--; return 0; }
            return -1;
        }
    }
    if (ch == '"') { v->t = J_STR; return str(c, &v->s, &v->s_len); }
    if (c->e - c->p >= 4 && memcmp(c->p, "true", 4) == 0) { v->t = J_BOOL; v->b = true; c->p += 4; return 0; }
    if (c->e - c->p >= 5 && memcmp(c->p, "false", 5) == 0) { v->t = J_BOOL; c->p += 5; return 0; }
    if (c->e - c->p >= 4 && memcmp(c->p, "null", 4) == 0) { v->t = J_NULL; c->p += 4; return 0; }
    if (c->strict && (ch == '-' || (ch >= '0' && ch <= '9'))) {
        const size_t n = number(c->p, (size_t)(c->e - c->p));
        if (n == 0) return -1;
        v->t = J_NUM;
        c->p += n;
        return 0;
    }
    if (ch == '-' || (ch >= '0' && ch <= '9')) {
        char buf[64];
        size_t n = 0;
        bool integer = true;
        while (c->p < c->e && n < sizeof buf - 1 &&
               (strchr("+-0123456789", *c->p) || *c->p == '.' || *c->p == 'e' || *c->p == 'E')) {
            if (*c->p == '.' || *c->p == 'e' || *c->p == 'E') integer = false;
            buf[n++] = *c->p++;
        }
        buf[n] = '\0';
        v->t = J_NUM;
        v->num = strtod(buf, NULL);
        /* a number no int64 holds is clamped: the conversion is undefined otherwise (found by fuzz_watch) */
        v->i = integer ? strtoll(buf, NULL, 10)
             : v->num >= 9223372036854775807.0 ? INT64_MAX
             : v->num <= -9223372036854775808.0 ? INT64_MIN
             : v->num != v->num ? 0 : (int64_t)v->num;
        v->integer = integer;
        return 0;
    }
    return -1;
}

static int parse(struct cur *c, struct jval *out) {
    if (val(c, out) == -1) { jsonr_free(out); return c->deeper ? -2 : -1; }
    ws(c);
    if (c->p != c->e) { jsonr_free(out); return -1; }
    return 0;
}

int jsonr_parse(const char *text, size_t len, struct jval *out) {
    struct cur c = { text, text + len, 0, JSONR_DEPTH, false, false };
    return parse(&c, out) == 0 ? 0 : -1;
}

int jsonr_parse_deep(const char *text, size_t len, int depth, struct jval *out) {
    struct cur c = { text, text + len, 0, depth, true, false };
    return parse(&c, out);
}

void jsonr_free(struct jval *v) {
    if (v == NULL) return;
    free(v->s);
    for (size_t i = 0; i < v->n; i++) {
        jsonr_free(&v->kids[i]);
        if (v->keys) free(v->keys[i]);
    }
    free(v->kids);
    free(v->keys);
    memset(v, 0, sizeof *v);
}

const struct jval *jget(const struct jval *o, const char *key) {
    if (o == NULL || o->t != J_OBJ) return NULL;
    for (size_t i = 0; i < o->n; i++)
        if (strcmp(o->keys[i], key) == 0) return &o->kids[i];
    return NULL;
}

const char *jstr(const struct jval *o, const char *key) {
    const struct jval *v = jget(o, key);
    return v != NULL && v->t == J_STR ? v->s : "";
}

int64_t jint(const struct jval *o, const char *key, int64_t def) {
    const struct jval *v = jget(o, key);
    return v != NULL && v->t == J_NUM ? v->i : def;
}
