/*
 *  Reads and connections of a tool call (test/expect/watch-access.md, AC):
 *  what is a credentials file, the list of them a call's marks are set on,
 *  and the `access` line of the record, its words and its receipt section.
 *  Names only: no file's content passes through here.
 */
#ifndef BELAY_WATCH_ACCESS_H
#define BELAY_WATCH_ACCESS_H

#include <stdbool.h>
#include <stddef.h>

#include "watch/ledger.h"
#include "watch/watch.h"

#define ACCESS_FILES_MAX 1024   /* AC-2: of the project's */
#define ACCESS_KEPT_MAX  256    /* AC-13: of one call's */

/* Paths as they are shown and kept: relative to the project, or "~/...". */
struct waccess {
    char **read;
    size_t *len;
    size_t n, cap;
    bool lost;                  /* AC-4: marks were set, and not every read is known */
};
int  waccess_add(struct waccess *a, const char *path, size_t len);      /* once each; 0, or -1 (memory) */
void waccess_free(struct waccess *a);

/* Whether a project's path is on the list (AC-2): a credentials row's, outside a dependency. */
bool access_project_file(const char *path, size_t len);

/* The home directory's files on the list that are there, sorted: "~/..." into *a. */
int access_home_files(struct waccess *a);

/* The name of the file at the absolute `path` as the list has it, into buf;
 * false when it is not on it. `scope`: the project, resolved. */
bool access_name(const char *scope, const char *path, char *buf, size_t cap);

/* `watch/creds`: the project's files of checkpoint `id`, each ended by a NUL.
 * Written by a step's worker, read when a call begins. 0, or -1. */
int access_list_write(struct state *st, struct ledger *l, long id);
int access_list_read(int wdfd, struct waccess *a);

/* The body of an `access` line (AC-13). */
void access_body(struct wsb *b, const char *call, const struct waccess *a);

/* AC-3's line for what this call read and no earlier `access` line of the session holds. 0, or -1. */
int access_lines(const struct ledger *l, const char *session, const struct waccess *a, struct wsb *out);

/* AC-12's section, nothing when no call had one. 0, or -1. */
int access_section(const struct ledger *l, char (*days)[11], size_t n_days, struct wsb *out);

#endif
