#include "watch/installs.h"

#include <string.h>
#include <strings.h>

#include "util/jsonr.h"

/* Run by npm 11, pnpm 12, Yarn 1 and 4 or bun 1.5; and by Composer 2.11. */
static const char *const NODE[] = {
    "preinstall", "install", "postinstall", "preprepare", "prepare", "postprepare", "prepublish", "predependencies", "dependencies", "postdependencies",
    "pnpm:devPreinstall", NULL };
static const char *const COMPOSER[] = {
    "init", "command", "pre-command-run", "pre-install-cmd", "post-install-cmd", "pre-update-cmd", "post-update-cmd", "pre-autoload-dump", "post-autoload-dump",
    "pre-file-download", "post-file-download", "pre-package-install", "post-package-install", "pre-package-update", "post-package-update", "pre-package-uninstall",
    "post-package-uninstall", "pre-operations-exec", "pre-pool-create", NULL };

#define DEPTH 1000

/* Of a name given twice the last counts, as JSON.parse has it. */
static const struct jval *last_of(const struct jval *o, const char *key) {
    for (size_t i = o != NULL && o->t == J_OBJ ? o->n : 0; i-- > 0;)
        if (strcmp(o->keys[i], key) == 0) return &o->kids[i];
    return NULL;
}

/* The script's next string from *at on, a string being a list of one; NULL: there is none. */
static const struct jval *next(const struct jval *v, size_t *at) {
    const size_t n = v == NULL ? 0 : v->t == J_STR ? 1 : v->t == J_ARR ? v->n : 0;
    while (*at < n) {
        const struct jval *s = v->t == J_STR ? v : &v->kids[*at];
        ++*at;
        if (s->t == J_STR && s->s_len > 0) return s;
    }
    return NULL;
}

static bool same(const struct jval *a, const struct jval *b) {
    for (size_t i = 0, j = 0;;) {
        const struct jval *x = next(a, &i), *y = next(b, &j);
        if (x == NULL || y == NULL) return x == y;
        if (x->s_len != y->s_len || memcmp(x->s, y->s, x->s_len) != 0) return false;
    }
}

/* false: it is nested deeper than is read. */
static bool read_json(const char *p, size_t n, struct jval *out) {
    memset(out, 0, sizeof *out);
    if (p != NULL && n >= 3 && memcmp(p, "\xef\xbb\xbf", 3) == 0) { p += 3; n -= 3; }
    const int rc = p != NULL ? jsonr_parse_deep(p, n, DEPTH, out) : -1;
    if (rc != 0) memset(out, 0, sizeof *out);
    return rc != -2;
}

bool scripts_new(const char *path, size_t n, const char *was, size_t was_n, const char *is, size_t is_n) {
    const char *const *name = n >= 13 && strncasecmp(path + n - 13, "composer.json", 13) == 0 ? COMPOSER : NODE;
    struct jval a, b;
    bool news = false;
    if (!read_json(is, is_n, &b)) return true;
    const struct jval *now = last_of(&b, "scripts");
    read_json(now != NULL ? was : NULL, was_n, &a);
    const struct jval *then = last_of(&a, "scripts");
    for (; now != NULL && !news && *name != NULL; name++) {
        const struct jval *s = last_of(now, *name);
        size_t at = 0;
        news = next(s, &at) != NULL && !same(s, last_of(then, *name));
    }
    jsonr_free(&a);
    jsonr_free(&b);
    return news;
}
