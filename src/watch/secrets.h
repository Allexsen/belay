/*
 *  The values of the credentials files (watch-access AC-8, AC-8a), held in
 *  memory while a call runs to look for them where it connects from. Nothing
 *  here writes one anywhere: what leaves is a name and a file.
 */
#ifndef BELAY_WATCH_SECRETS_H
#define BELAY_WATCH_SECRETS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define SECRETS_MAX 256

/* "API_KEY", ".env" as it is shown, and as it is (secrets_load's). `key`: one that watch-keys KF-3 looks for in files; `plain`: its
 * needle as it is written. */
struct secret { char name[64]; char *file, *path; bool key; size_t plain; };
struct needle { char *p; size_t n; size_t of; };        /* one form of the value of secret `of` */
struct secrets {
    struct secret *v;
    size_t n;
    struct needle *nd;
    size_t n_nd, cap_nd;
    uint32_t *next, head[1 << 12];                      /* the forms by the hash of their first four bytes, 1-based */
    uint8_t seen[1 << 13];                              /* a bit for each 16-bit hash there is a form of */
};

/* The values in a file's text, `file` as it is shown. 0, or -1 (memory). */
int  secrets_text(struct secrets *s, const char *file, const char *buf, size_t len);
/* After the last text and before the first look. */
int  secrets_ready(struct secrets *s);
/* Sets found[i] for each secret i that has a form in the bytes. */
void secrets_look(const struct secrets *s, const char *buf, size_t len, bool *found);
/* The longest form: what two chunks of one memory must overlap by. */
size_t secrets_longest(const struct secrets *s);
void secrets_free(struct secrets *s);                   /* the values overwritten first */

/* Reads every credentials file of the project (its list, `watch/creds`) and
 * of the home directory. `wdfd`: `watch/`, open. 0, or -1. */
int  secrets_load(struct secrets *s, int wdfd, const char *scope);

#endif
