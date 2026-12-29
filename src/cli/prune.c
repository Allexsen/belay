/*
 *  belay prune (test/expect/state-retention.md, PR-1..PR-10, KP-3): removes
 *  checkpoints outside the limits given, then the store's copies and the
 *  chunk objects no remaining root or manifest reaches (PR-6', WR-15'). The
 *  only thing in belay that deletes from the state directory.
 *
 *  Everything a run will do is decided first, reading every manifest that
 *  stays: one that doesn't read stops the run with nothing removed, and
 *  --dry-run takes the same path, so what it says is what a run would do.
 *
 *  That reading takes minutes on a busy scope, and every capture would wait
 *  for it. So it is done without the lock, and again under the lock for what
 *  was captured meanwhile: a new checkpoint can name a stored copy that nothing
 *  else named, and what it names must not be swept. The locked pass plans
 *  again, and marks from every checkpoint that stays and the unlocked pass did
 *  not mark from: one captured meanwhile, and one the unlocked pass let go
 *  that stays now (PR-6'''). Both listings (objects/ and store/) are made
 *  once, by the unlocked pass, as mapped files of sorted names (chunk.h's
 *  chunk_listing): what a capture writes after them is not listed, so not
 *  swept, and a mark is never taken back. A dry run's listings are files
 *  outside the state directory, which it leaves as it was (PR-7'').
 *
 *  state_keep_room, at the end, is no prune: it takes undo's copies of the
 *  oldest steps when keep/ is nearly full (undo.md UN-K3a), and nothing else.
 */
#define _GNU_SOURCE

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "watch/ledger.h"
#include "belay/interp.h"
#include "belay/error.h"
#include "capture/pack.h"
#include "packsweep.h"
#include "belay/manifest.h"
#include "cli.h"
#include "cli_internal.h"
#include "delta.h"
#include "keepgit.h"
#include "chunk.h"
#include "chunk_file.h"
#include "state.h"

#define NS_PER_DAY 86400000000000LL

void (*prune_between_passes)(void) = NULL;
void (*prune_between_days)(void) = NULL;
void (*prune_step)(const char *step) = NULL;
int64_t (*prune_clock)(void) = NULL;

/* The listings and what the unlocked pass marked in them: the ids it marked
 * from (sorted), and the newest it saw. The locked pass marks from every
 * checkpoint that stays and is not among those ids (PR-6'''): one captured
 * meanwhile, and one the unlocked pass let go that stays now (another
 * prune kept it, or removed newer ones, or the clock stepped back). */
struct marks {
    struct chunk_listing *store, *objects, *keep;    /* keep: undo's copies (undo.md UN-K4) */
    long *ids;
    size_t n_ids, cap_ids;
    long upto;
    const char *scope;                      /* PR-6'' */
};

static bool marked_from(const struct marks *m, long id) {
    for (size_t lo = 0, hi = m->n_ids; lo < hi;) {
        const size_t mid = lo + (hi - lo) / 2;
        if (m->ids[mid] == id) return true;
        if (m->ids[mid] < id) lo = mid + 1; else hi = mid;
    }
    return false;
}

static int by_id(const void *a, const void *b) {
    const long x = *(const long *)a, y = *(const long *)b;
    return (x > y) - (x < y);
}

static int remember_marked(struct marks *m, long id) {
    if (m->n_ids == m->cap_ids) {
        const size_t cap = m->cap_ids ? m->cap_ids * 2 : 64;
        long *q = realloc(m->ids, cap * sizeof *q);
        if (q == NULL) {
            belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
            return -1;
        }
        m->ids = q;
        m->cap_ids = cap;
    }
    m->ids[m->n_ids++] = id;
    return 0;
}

struct plan {
    bool *goes;                 /* per checkpoint in the list */
    size_t n_goes, n_kept;
    uint64_t bytes;
    struct marks *m;
    size_t n_swept;             /* store copies */
    uint64_t swept_bytes;
    size_t n_objects;           /* chunk objects (PR-7') */
    uint64_t objects_bytes;
    long *stale;                /* directories without a meta.json, below the newest id */
    size_t n_stale;
    char (*temps)[80];          /* store/.tmp-* and keep/.tmp-* a killed capture left (PR-11) */
    size_t n_temps;
    long *rewrite;              /* deltas that stay, whose base goes (PR-4) */
    size_t n_rewrite;
    uint64_t grows;             /* what those whole files will take */
};

static bool all_hex(const char *s, size_t n) {
    for (size_t i = 0; i < n; i++)
        if (!((s[i] >= '0' && s[i] <= '9') || (s[i] >= 'a' && s[i] <= 'f'))) return false;
    return s[n] == '\0';
}

/* A killed capture's temporaries: store/.tmp-*, older than a day (PR-11). A
 * running capture holds the lock, and these are removed only under it; a day
 * covers a dry run, which holds none. */
static int store_temps(const struct state *st, const char *sub, int64_t now, struct plan *p) {
    const int fd = openat(st->dir_fd, sub, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd == -1) return errno == ENOENT ? 0 : (belay_err_set(BELAY_ERR_CORRUPT, errno, "%s/%s is not a store belay made", st->dir, sub), -1);
    DIR *d = fdopendir(fd);
    if (d == NULL) {
        close(fd);
        belay_err_set(BELAY_ERR_IO, errno, "cannot list %s/%s", st->dir, sub);
        return -1;
    }
    size_t cap = p->n_temps;
    int rc = 0;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        struct stat s;
        if (strncmp(e->d_name, ".tmp-", 5) != 0 || strlen(e->d_name) >= 64) continue;
        if (fstatat(fd, e->d_name, &s, AT_SYMLINK_NOFOLLOW) == -1 || !S_ISREG(s.st_mode)) continue;
        if ((int64_t)s.st_mtime * 1000000000LL > now - NS_PER_DAY) continue;
        if (p->n_temps == cap) {
            cap = cap ? cap * 2 : 16;
            char (*q)[80] = realloc(p->temps, cap * sizeof *q);
            if (q == NULL) {
                belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
                rc = -1;
                break;
            }
            p->temps = q;
        }
        snprintf(p->temps[p->n_temps++], sizeof *p->temps, "%s/%.64s", sub, e->d_name);
        p->swept_bytes += (uint64_t)s.st_size;
    }
    closedir(d);
    return rc;
}

static int mark_entry(const struct belay_entry *e, void *ctx) {
    struct plan *p = ctx;
    uint8_t name[CHUNK_NAME_LEN];
    /* PR-6'', UN-K4: no copy is reached through a hash-only path (V5-A8) */
    if ((!e->has_stored && !e->has_hash) || belay_hash_only_path(p->m->scope, e->path, e->path_len)) return 0;
    if (e->has_stored && chunk_unhex(e->stored_hex, name) == 0) chunk_listing_mark(p->m->store, name);
    if (e->has_hash && !e->sealed && chunk_unhex(e->sha256_hex, name) == 0) chunk_listing_mark(p->m->keep, name);
    return 0;
}

/* PR-6': what a chunked checkpoint that stays reaches, marked. An object
 * that does not read stops the run before anything goes (CH-9), named with
 * the checkpoint that reaches it. */
static int mark_root(const struct state *st, long id, struct marks *m) {
    struct chunk_root r;
    struct chunk_store *s;
    const int got = chunk_checkpoint_open(st, id, &r, &s);
    if (got != 0) {
        if (got == CHUNK_GONE) belay_err_set(BELAY_ERR_CORRUPT, 0, "%s/checkpoints/%ld has no root", st->dir, id);
        return -1;
    }
    const int rc = chunk_mark_root(s, &r, m->objects, m->store, m->keep, m->scope);
    if (rc != 0) {
        char why[1024];
        snprintf(why, sizeof why, "%s", belay_err_msg());
        belay_err_set(BELAY_ERR_CORRUPT, belay_err_errno(), "%s (reached from checkpoint %ld, which stays)", why, id);
    }
    chunk_root_free(&r);
    chunk_store_close(s);
    return rc == 0 ? 0 : -1;
}

/* What is not marked in a listing under `sub`, counted with its bytes: a copy's
 * own, in a pack too (store-packs.md PK-7). */
static void unmarked(const struct state *st, const struct chunk_listing *l, const char *sub, const struct packs *packs, size_t *n,
                     uint64_t *bytes) {
    for (size_t i = 0; i < chunk_listing_count(l); i++) {
        if (chunk_listing_marked(l, i)) continue;
        char hex[65], rel[80];
        struct stat s;
        chunk_hex(chunk_listing_name(l, i), hex);
        snprintf(rel, sizeof rel, "%s/%.2s/%s", sub, hex, hex + 2);
        errno = 0;
        const bool file = fstatat(st->dir_fd, rel, &s, AT_SYMLINK_NOFOLLOW) == 0 && S_ISREG(s.st_mode);
        uint64_t len = 0;
        const bool gone = !file && errno == ENOENT;
        if (gone && (packs == NULL || !packs_find(packs, chunk_listing_name(l, i), &len)))
            continue;                                   /* a content keep/git names, without a copy */
        (*n)++;
        *bytes += file ? (uint64_t)s.st_size : len;
    }
}

/* The sweep of one listing: every name not marked, removed. */
static int sweep(const struct state *st, const struct chunk_listing *l, const char *sub, bool step) {
    for (size_t i = 0; i < chunk_listing_count(l); i++) {
        if (chunk_listing_marked(l, i)) continue;
        char hex[65], rel[80];
        chunk_hex(chunk_listing_name(l, i), hex);
        snprintf(rel, sizeof rel, "%s/%.2s/%s", sub, hex, hex + 2);
        if (unlinkat(st->dir_fd, rel, 0) == -1 && errno != ENOENT) {
            belay_err_set(BELAY_ERR_IO, errno, "cannot remove %s/%s", st->dir, rel);
            return -1;
        }
        if (step && prune_step != NULL) prune_step("object");
    }
    return 0;
}

static void step_done(const char *step) {
    if (prune_step != NULL) prune_step(step);
}

/* What belay writes in a checkpoint's directory, a killed capture's leftovers
 * included (manifest_write.c). Anything else is not belay's to remove. */
static bool ours(const char *n) {
    /* manifest.ndjson.tmp: a delta being made whole again (PR-4) when its prune was killed */
    return !strcmp(n, "manifest.ndjson") || !strcmp(n, "manifest.ndjson.tmp") || !strcmp(n, "manifest.delta") ||
           !strcmp(n, "manifest.delta.tmp") ||
           !strcmp(n, "meta.json") || !strcmp(n, "meta.json.tmp") ||
           !strcmp(n, "shadow.lines") || !strncmp(n, "shadow.lines.tmp.", 17) ||       /* SA-6 */
           !strcmp(n, "runtime.ndjson") || !strncmp(n, "runtime.ndjson.tmp.", 19) ||   /* runtime-v1 */
           !strncmp(n, "diff-from-", 10) || !strncmp(n, "manifest.ndjson.tmp.", 20) || !strncmp(n, "manifest.ndjson.run.", 20) ||
           /* a chunked checkpoint's root, its temporary, the walk's temporaries beside it (state-chunks.md) */
           !strcmp(n, "manifest.root") || !strncmp(n, "manifest.root.tmp.", 18) || !strncmp(n, "manifest.root.run.", 18);
}

/* What a checkpoint's directory holds, in bytes. Refused here, before anything
 * goes, if it holds what belay did not write: a dry run says so too, and a run
 * never stops half way for it. */
static int dir_bytes(const struct state *st, long id, uint64_t *bytes) {
    char name[16];
    snprintf(name, sizeof name, "%ld", id);
    const int fd = openat(st->cp_fd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    DIR *d = fd == -1 ? NULL : fdopendir(fd);
    if (d == NULL) {
        if (fd != -1) close(fd);
        belay_err_set(BELAY_ERR_CORRUPT, errno, "%s/checkpoints/%ld is not a directory belay made", st->dir, id);
        return -1;
    }
    struct dirent *e;
    int rc = 0;
    while ((e = readdir(d)) != NULL) {
        struct stat s;
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
        if (!ours(e->d_name)) {
            belay_err_set(BELAY_ERR_CORRUPT, 0, "%s/checkpoints/%ld holds what belay did not write", st->dir, id);
            rc = -1;
            break;
        }
        if (fstatat(fd, e->d_name, &s, AT_SYMLINK_NOFOLLOW) == 0 && S_ISREG(s.st_mode)) *bytes += (uint64_t)s.st_size;
    }
    closedir(d);
    return rc;
}

/* A killed capture's run directory: the sorter's files, then itself. */
static void remove_run_dir(int parent, const char *name) {
    const int fd = openat(parent, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    DIR *d = fd == -1 ? NULL : fdopendir(fd);
    if (d == NULL) {
        if (fd != -1) close(fd);
        return;
    }
    struct dirent *e;
    while ((e = readdir(d)) != NULL)
        if (strcmp(e->d_name, ".") && strcmp(e->d_name, "..")) unlinkat(fd, e->d_name, 0);
    closedir(d);
    unlinkat(parent, name, AT_REMOVEDIR);
}

/* The directories under checkpoints/ with no meta.json, below `newest`: a
 * capture that failed, or a removal a crash cut short (PR-8). One above it
 * stays until a capture completes past it: removed sooner, its id would be
 * taken again (CH-15a). */
static int stale_dirs(const struct state *st, long newest, struct plan *p) {
    const int fd = dup(st->cp_fd);
    DIR *d = fd == -1 ? NULL : fdopendir(fd);
    if (d == NULL) {
        if (fd != -1) close(fd);
        belay_err_set(BELAY_ERR_IO, errno, "cannot list %s/checkpoints", st->dir);
        return -1;
    }
    rewinddir(d);
    size_t cap = 0;
    int rc = 0;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        const long id = state_id_parse(e->d_name);
        struct stat s;
        char meta[32];
        if (id == 0 || id >= newest) continue;
        snprintf(meta, sizeof meta, "%ld/meta.json", id);
        if (fstatat(st->cp_fd, meta, &s, AT_SYMLINK_NOFOLLOW) == 0 || errno != ENOENT) continue;
        if (p->n_stale == cap) {
            cap = cap ? cap * 2 : 16;
            long *q = realloc(p->stale, cap * sizeof *q);
            if (q == NULL) {
                belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
                rc = -1;
                break;
            }
            p->stale = q;
        }
        p->stale[p->n_stale++] = id;
    }
    closedir(d);
    return rc;
}

/* A checkpoint's directory, gone: meta.json first, so what a crash leaves is
 * no checkpoint (PR-8). Only what belay writes there is removed: anything
 * else is corrupt state, and stays. */
static int remove_checkpoint(const struct state *st, long id) {
    char name[16];
    snprintf(name, sizeof name, "%ld", id);
    const int fd = openat(st->cp_fd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd == -1) {
        belay_err_set(BELAY_ERR_CORRUPT, errno, "%s/checkpoints/%ld is not a directory belay made", st->dir, id);
        return -1;
    }
    if (unlinkat(fd, "meta.json", 0) == -1 && errno != ENOENT) {
        close(fd);
        belay_err_set(BELAY_ERR_IO, errno, "cannot remove %s/checkpoints/%ld/meta.json", st->dir, id);
        return -1;
    }
    const int dup_fd = dup(fd);
    DIR *d = dup_fd == -1 ? NULL : fdopendir(dup_fd);
    if (d == NULL) {
        if (dup_fd != -1) close(dup_fd);
        close(fd);
        belay_err_set(BELAY_ERR_IO, errno, "cannot list %s/checkpoints/%ld", st->dir, id);
        return -1;
    }
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        const char *n = e->d_name;
        if (ours(n) && unlinkat(fd, n, 0) == -1 && errno == EISDIR) remove_run_dir(fd, n);
        else if (ours(n) && errno == EPERM) remove_run_dir(fd, n);      /* macOS says so of a directory */
    }
    closedir(d);
    close(fd);
    if (unlinkat(st->cp_fd, name, AT_REMOVEDIR) == -1) {
        belay_err_set(BELAY_ERR_CORRUPT, errno, "%s/checkpoints/%ld holds what belay did not write", st->dir, id);
        return -1;
    }
    return 0;
}

/* The id in a cached diff's name, diff-from-<id>.ndjson, or 0 if it isn't one. */
static long cached_since(const char *name) {
    if (strncmp(name, "diff-from-", 10) != 0) return 0;
    const char *id = name + 10, *dot = strchr(id, '.');
    char digits[16];
    if (dot == NULL || strcmp(dot, ".ndjson") != 0 || (size_t)(dot - id) >= sizeof digits) return 0;
    memcpy(digits, id, (size_t)(dot - id));
    digits[dot - id] = '\0';
    return state_id_parse(digits);
}

/* A cached diff from a checkpoint that is gone, held by one that stays
 * (PR-5): counted into *bytes, and removed when `remove`. */
static int orphan_diffs(const struct state *st, long id, const struct checkpoint *list, const bool *goes, size_t n,
                        bool remove, uint64_t *bytes) {
    char name[16];
    snprintf(name, sizeof name, "%ld", id);
    const int fd = openat(st->cp_fd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    const int dup_fd = fd == -1 ? -1 : dup(fd);
    DIR *d = dup_fd == -1 ? NULL : fdopendir(dup_fd);
    if (d == NULL) {
        if (dup_fd != -1) close(dup_fd);
        if (fd != -1) close(fd);
        belay_err_set(BELAY_ERR_IO, errno, "cannot list %s/checkpoints/%ld", st->dir, id);
        return -1;
    }
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        const long since = cached_since(e->d_name);
        if (since == 0) continue;
        bool stays = false;
        for (size_t lo = 0, hi = n; lo < hi;) {
            const size_t mid = lo + (hi - lo) / 2;
            if (list[mid].id == since) { stays = !goes[mid]; break; }
            if (list[mid].id < since) lo = mid + 1; else hi = mid;
        }
        if (stays) continue;
        struct stat s;
        if (fstatat(fd, e->d_name, &s, AT_SYMLINK_NOFOLLOW) == 0 && S_ISREG(s.st_mode)) *bytes += (uint64_t)s.st_size;
        if (remove) unlinkat(fd, e->d_name, 0);
    }
    closedir(d);
    close(fd);
    return 0;
}

static void ranges(FILE *out, const struct checkpoint *list, const bool *pick, size_t n, bool json) {
    bool first = true;
    for (size_t i = 0; i < n; i++) {
        if (!pick[i]) continue;
        size_t j = i;
        while (j + 1 < n && pick[j + 1] && list[j + 1].id == list[j].id + 1) j++;
        if (json) fprintf(out, "%s[%ld,%ld]", first ? "" : ",", list[i].id, list[j].id);
        else if (i == j) fprintf(out, "%s%ld", first ? "" : ", ", list[i].id);
        else fprintf(out, "%s%ld-%ld", first ? "" : ", ", list[i].id, list[j].id);
        first = false;
        i = j;
    }
}

/* ---- the watch record (state-retention-watch.md) ---- */

struct wplan {
    struct ledger l;
    bool have;                  /* there is a record that can be read */
    bool unreadable;            /* WR-9: there is one, and no line of it parses: left whole */
    char (*days)[11];
    size_t n_days;
    bool *day_goes;
    char (*lists)[65];          /* list files no remaining line names (WR-5) */
    size_t n_lists;
    uint64_t bytes;
    /* while a day is read */
    const struct checkpoint *cps;
    const bool *goes;
    size_t n_cps;
    bool remains;               /* a checkpoint the day names stays */
    char (*named)[65];          /* the lists the remaining days' lines name */
    size_t n_named, cap_named;
    bool bad;
};

static bool cp_stays(const struct wplan *w, long id) {
    for (size_t lo = 0, hi = w->n_cps; lo < hi;) {
        const size_t mid = lo + (hi - lo) / 2;
        if (w->cps[mid].id == id) return !w->goes[mid];
        if (w->cps[mid].id < id) lo = mid + 1; else hi = mid;
    }
    return false;
}

static int wplan_names(void *ctx, const struct jval *line, const char *type) {
    struct wplan *w = ctx;
    if (strcmp(type, "step") == 0)
        w->remains |= cp_stays(w, (long)jint(line, "from", 0)) || cp_stays(w, (long)jint(line, "to", 0));
    return 0;
}

static int wplan_lists(void *ctx, const struct jval *line, const char *type) {
    struct wplan *w = ctx;
    (void)type;
    const char *hex = jstr(jget(line, "state"), "list");
    if (strlen(hex) != 64) return 0;
    for (size_t i = 0; i < w->n_named; i++)
        if (strcmp(w->named[i], hex) == 0) return 0;
    if (w->n_named == w->cap_named) {
        const size_t c = w->cap_named ? w->cap_named * 2 : 8;
        char (*q)[65] = realloc(w->named, c * sizeof *q);
        if (q == NULL) { w->bad = true; return 1; }
        w->named = q;
        w->cap_named = c;
    }
    memcpy(w->named[w->n_named++], hex, 65);
    return 0;
}

static void wplan_size(const struct wplan *w, const char *name, uint64_t *bytes) {
    struct stat s;
    if (fstatat(w->l.dfd, name, &s, AT_SYMLINK_NOFOLLOW) == 0 && S_ISREG(s.st_mode)) *bytes += (uint64_t)s.st_size;
}

/* Which days of the record go with the checkpoints of this run (WR-4), and
 * which list files then (WR-5). 0, or -1 with belay_err. */
static int wplan_days(struct wplan *w, const struct checkpoint *cps, const bool *goes, size_t n) {
    if (!w->have) return 0;
    w->cps = cps;
    w->goes = goes;
    w->n_cps = n;
    if (ledger_days(&w->l, &w->days, &w->n_days) == -1) return -1;
    w->day_goes = calloc(w->n_days + 1, sizeof *w->day_goes);
    if (w->day_goes == NULL) {
        belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
        return -1;
    }
    for (size_t i = 0; i < w->n_days; i++) {
        char name[40];
        if (i + 1 == w->n_days) {               /* the newest day's two files are never removed (WR-5) */
            if (ledger_read(&w->l, w->days[i], 0, wplan_lists, w) != 0) return -1;
            continue;
        }
        w->remains = false;
        if (ledger_read(&w->l, w->days[i], 0, wplan_names, w) != 0) return -1;
        if (w->remains) {
            if (ledger_read(&w->l, w->days[i], 0, wplan_lists, w) != 0) return -1;
            continue;
        }
        w->day_goes[i] = true;
        snprintf(name, sizeof name, "ledger-%s.ndjson", w->days[i]);
        wplan_size(w, name, &w->bytes);
        snprintf(name, sizeof name, "receipt-%s.txt", w->days[i]);
        wplan_size(w, name, &w->bytes);
    }
    if (w->bad) {
        belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
        return -1;
    }
    /* a list file no remaining line names, and that is not the one in force */
    const int fd = dup(w->l.dfd);
    DIR *d = fd == -1 ? NULL : fdopendir(fd);
    if (d == NULL) {
        if (fd != -1) close(fd);
        belay_err_set(BELAY_ERR_IO, errno, "cannot list %s", w->l.dir);
        return -1;
    }
    rewinddir(d);
    struct dirent *e;
    size_t cap = 0;
    while ((e = readdir(d)) != NULL) {
        const char *hex = e->d_name + 5;
        if (strncmp(e->d_name, "list-", 5) != 0 || strlen(hex) != 64 || !all_hex(hex, 64)) continue;
        bool named = strcmp(hex, w->l.st.list) == 0;
        for (size_t i = 0; i < w->n_named && !named; i++) named = strcmp(w->named[i], hex) == 0;
        if (named) continue;
        if (w->n_lists == cap) {
            cap = cap ? cap * 2 : 8;
            char (*q)[65] = realloc(w->lists, cap * sizeof *q);
            if (q == NULL) {
                closedir(d);
                belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
                return -1;
            }
            w->lists = q;
        }
        memcpy(w->lists[w->n_lists++], hex, 65);
        wplan_size(w, e->d_name, &w->bytes);
    }
    closedir(d);
    return 0;
}

/* WR-7: for each day its ledger file first and its receipt file after, then
 * the list files. A receipt file whose ledger file is gone is read by
 * nothing, so a crash between the two leaves valid state. */
static int wplan_remove(struct wplan *w) {
    for (size_t i = 0; i < w->n_days; i++) {
        char name[40];
        if (!w->day_goes[i]) continue;
        snprintf(name, sizeof name, "ledger-%s.ndjson", w->days[i]);
        if (unlinkat(w->l.dfd, name, 0) == -1 && errno != ENOENT) {
            belay_err_set(BELAY_ERR_IO, errno, "cannot remove %s/%s", w->l.dir, name);
            return -1;
        }
        if (prune_between_days != NULL) prune_between_days();
        snprintf(name, sizeof name, "receipt-%s.txt", w->days[i]);
        if (unlinkat(w->l.dfd, name, 0) == -1 && errno != ENOENT) {
            belay_err_set(BELAY_ERR_IO, errno, "cannot remove %s/%s", w->l.dir, name);
            return -1;
        }
    }
    for (size_t i = 0; i < w->n_lists; i++) {
        char name[80];
        snprintf(name, sizeof name, "list-%s", w->lists[i]);
        if (unlinkat(w->l.dfd, name, 0) == -1 && errno != ENOENT) {
            belay_err_set(BELAY_ERR_IO, errno, "cannot remove %s/%s", w->l.dir, name);
            return -1;
        }
    }
    /* a receipt file a crash left without its ledger file, read by nothing; and a count of killed steps (TM-3) no step
     * has asked for in a day */
    const int fd = dup(w->l.dfd);
    DIR *d = fd == -1 ? NULL : fdopendir(fd);
    if (d == NULL) {
        if (fd != -1) close(fd);
        return 0;
    }
    rewinddir(d);
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        char ledger[40];
        struct stat fs;
        if (strlen(e->d_name) == 21 && strncmp(e->d_name, "slow-", 5) == 0 && all_hex(e->d_name + 5, 16) &&
            fstatat(w->l.dfd, e->d_name, &fs, AT_SYMLINK_NOFOLLOW) == 0 && fs.st_mtime < time(NULL) - 86400)
            unlinkat(w->l.dfd, e->d_name, 0);
        if (strlen(e->d_name) != 22 || strncmp(e->d_name, "receipt-", 8) != 0 || strcmp(e->d_name + 18, ".txt") != 0) continue;
        snprintf(ledger, sizeof ledger, "ledger-%.10s.ndjson", e->d_name + 8);
        if (fstatat(w->l.dfd, ledger, &fs, AT_SYMLINK_NOFOLLOW) == -1 && errno == ENOENT && strncmp(e->d_name + 8, w->l.day, 10) != 0)
            unlinkat(w->l.dfd, e->d_name, 0);
    }
    closedir(d);
    return fsync(w->l.dfd) == 0 ? 0 : (belay_err_set(BELAY_ERR_IO, errno, "cannot sync %s", w->l.dir), -1);
}

static void wplan_days_out(FILE *out, const struct wplan *w, bool json) {
    bool first = true;
    for (size_t i = 0; i < w->n_days; i++) {
        if (!w->day_goes[i]) continue;
        fprintf(out, json ? "%s\"%s\"" : "%s%s", first ? "" : json ? "," : ", ", w->days[i]);
        first = false;
    }
}

static void wplan_free(struct wplan *w) {
    free(w->days);
    free(w->day_goes);
    free(w->lists);
    free(w->named);
    ledger_close(&w->l);
}

static int prune(struct state *st, long days, long last, long from, const long *ids, size_t n_ids, bool watch_only,
                 bool dry, bool json, bool quiet, bool real, struct marks *m, FILE *out, FILE *err) {
    m->scope = st->scope.path;              /* PR-6'': each entry's path judged against this scope */
    struct checkpoint *list = NULL;
    size_t n = 0;
    struct plan p = { 0 };
    int rc = 0;
    bool *kept = NULL;
    struct wplan w;
    memset(&w, 0, sizeof w);
    w.l.dfd = -1;
    if (ledger_open(st, false, &w.l) == -1) { rc = cli_failed(err); goto out; }
    w.unreadable = w.l.unreadable;              /* WR-9: said, and left whole */
    w.have = w.l.dfd != -1 && !w.l.unreadable && w.l.day[0] != '\0';
    if (st->cp_fd == -1 || state_list(st, &list, &n) == -1 || n == 0) {
        if (belay_err_code() != BELAY_OK) { rc = cli_failed(err); goto out; }
        if (n_ids > 0) {
            char why[64];
            snprintf(why, sizeof why, "no checkpoint %ld", ids[0]);
            rc = cli_usage(err, why);
            goto out;
        }
        if (json) fprintf(out, "{\"dry_run\":%s,\"removed\":0,\"remaining\":0,\"kept\":0,\"bytes\":0,\"store_objects\":0,"
                               "\"store_temps\":0,\"store_bytes\":0,\"unfinished\":0,\"ids\":[],\"kept_ids\":[],\"watch_days\":[],"
                               "\"watch_bytes\":0,\"objects\":0,\"objects_bytes\":0}\n", real ? "false" : "true");
        else fputs("no checkpoints of the scope\n", out);
        goto out;
    }
    p.goes = calloc(n, sizeof *p.goes);
    kept = calloc(n, sizeof *kept);
    p.rewrite = calloc(n, sizeof *p.rewrite);
    if (p.goes == NULL || kept == NULL || p.rewrite == NULL) {
        belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
        rc = cli_failed(err);
        goto out;
    }
    for (size_t k = 0; k < n_ids; k++) {
        bool found = false;
        for (size_t i = 0; i < n && !found; i++)
            if (list[i].id == ids[k]) found = kept[i] = true;
        if (!found) {
            char why[64];
            snprintf(why, sizeof why, "no checkpoint %ld", ids[k]);
            rc = cli_usage(err, why);
            goto out;
        }
    }
    if (from > list[n - 1].id) {
        char why[160];
        snprintf(why, sizeof why, "--keep-from %ld is past the newest checkpoint, %ld: it protects nothing", from, list[n - 1].id);
        rc = cli_usage(err, why);
        goto out;
    }
    struct timespec t;
    clock_gettime(CLOCK_REALTIME, &t);
    const int64_t now = prune_clock != NULL ? prune_clock() : (int64_t)t.tv_sec * 1000000000LL + t.tv_nsec;
    /* A limit further back than the clock's start keeps everything: days *
     * NS_PER_DAY must not wrap, or asking to keep more would keep less. */
    const int64_t cutoff = days > now / NS_PER_DAY ? INT64_MIN : now - (int64_t)days * NS_PER_DAY;
    for (size_t i = 0; i < n; i++) {
        const bool newest = i + 1 == n;
        const bool in_age = days >= 0 && list[i].created_ns >= cutoff;
        const bool in_last = last >= 0 && n - i <= (size_t)last;
        const bool from_on = from > 0 && list[i].id >= from;
        kept[i] = kept[i] || list[i].kept;
        if (kept[i]) p.n_kept++;
        /* WR-3: the checkpoint the next watch step diffs against; WR-15: only the watch's own */
        const bool cursor = w.have && list[i].id == w.l.st.cursor && list[i].created_ns == w.l.st.cursor_ns;
        if (newest || kept[i] || in_age || in_last || from_on || cursor || (watch_only && !list[i].watch)) continue;
        p.goes[i] = true;
        p.n_goes++;
        if (dir_bytes(st, list[i].id, &p.bytes) == -1) { rc = cli_failed(err); goto out; }
    }
    /* Everything that stays is read before anything goes. */
    p.m = m;
    /* PR-7'': a dry run's listings outside the state, which it does not write */
    if (m->store == NULL && (chunk_listing_make_store(st->dir_fd, st->dir, !real, &m->store) == -1 ||
                             keepgit_listing(st, !real, &m->keep) == -1 ||
                             chunk_listing_make(st->dir_fd, st->dir, "objects", !real, &m->objects) == -1)) {
        rc = cli_failed(err);
        goto out;
    }
    if (stale_dirs(st, list[n - 1].id, &p) == -1) {
        rc = cli_failed(err);
        goto out;
    }
    for (size_t i = 0; i < p.n_stale; i++) {
        if (dir_bytes(st, p.stale[i], &p.bytes) == -1) { rc = cli_failed(err); goto out; }
    }
    for (size_t i = 0; i < n; i++)
        if (!p.goes[i] && orphan_diffs(st, list[i].id, list, p.goes, n, false, &p.bytes) == -1) { rc = cli_failed(err); goto out; }
    const size_t n_before = m->n_ids;
    for (size_t i = 0; i < n; i++) {
        if (p.goes[i] || marked_from(m, list[i].id)) continue;
        if (manifest_is_chunked(st, list[i].id)) {
            if (mark_root(st, list[i].id, m) == -1) { rc = cli_failed(err); goto out; }
        } else {
            struct manifest_file mf;
            if (manifest_acquire(st, list[i].id, &mf) == -1) { rc = cli_failed(err); goto out; }
            const int read = belay_manifest_read(mf.path, mark_entry, &p);
            manifest_release(&mf);
            if (read == -1) { rc = cli_failed(err); goto out; }
        }
        if (remember_marked(m, list[i].id) == -1) { rc = cli_failed(err); goto out; }
    }
    if (m->n_ids > n_before) qsort(m->ids, m->n_ids, sizeof *m->ids, by_id);
    /* A delta that stays and whose base goes (PR-4). */
    for (size_t i = 0; i < n; i++) {
        long base;
        uint64_t size, stored;
        if (p.goes[i]) continue;
        if (manifest_delta_base(st, list[i].id, &base, &size, &stored) == -1) { rc = cli_failed(err); goto out; }
        if (base == 0) continue;
        bool gone = true;
        for (size_t lo = 0, hi = n; lo < hi;) {
            const size_t mid = lo + (hi - lo) / 2;
            if (list[mid].id == base) { gone = p.goes[mid]; break; }
            if (list[mid].id < base) lo = mid + 1; else hi = mid;
        }
        if (!gone) continue;
        p.rewrite[p.n_rewrite++] = list[i].id;
        p.bytes += stored;
        p.grows += size;
    }
    p.bytes = p.bytes > p.grows ? p.bytes - p.grows : 0;
    m->upto = list[n - 1].id;
    if (store_temps(st, "store", now, &p) == -1 || store_temps(st, "keep", now, &p) == -1) { rc = cli_failed(err); goto out; }
    if (wplan_days(&w, list, p.goes, n) == -1) { rc = cli_failed(err); goto out; }
    const int sfd = openat(st->dir_fd, "store", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    struct packs *packs = sfd == -1 ? NULL : packs_open(sfd);
    if (sfd != -1 && packs == NULL) {
        close(sfd);
        rc = cli_failed(err);
        goto out;
    }
    unmarked(st, m->store, "store", packs, &p.n_swept, &p.swept_bytes);
    packs_close(packs);
    if (sfd != -1) close(sfd);
    unmarked(st, m->keep, "keep", NULL, &p.n_swept, &p.swept_bytes);
    if (!keepgit_proof(st)) keepgit_needless(st, m->keep, false, &p.n_swept, &p.swept_bytes);       /* UN-K9 */
    unmarked(st, m->objects, "objects", NULL, &p.n_objects, &p.objects_bytes);
    if (!dry) {
        for (size_t i = 0; i < n; i++)
            if (kept[i] && !list[i].kept && state_keep(st, list[i].id) == -1) { rc = cli_failed(err); goto out; }
        for (size_t i = 0; i < p.n_rewrite; i++)
            if (manifest_make_whole(st, p.rewrite[i]) == -1) { rc = cli_failed(err); goto out; }
        step_done("rewrites");
        for (size_t i = 0; i < n; i++)
            if (p.goes[i] && remove_checkpoint(st, list[i].id) == -1) { rc = cli_failed(err); goto out; }
        for (size_t i = 0; i < p.n_stale; i++)
            if (remove_checkpoint(st, p.stale[i]) == -1) { rc = cli_failed(err); goto out; }
        uint64_t counted = 0;
        for (size_t i = 0; i < n; i++)
            if (!p.goes[i] && orphan_diffs(st, list[i].id, list, p.goes, n, true, &counted) == -1) { rc = cli_failed(err); goto out; }
        step_done("checkpoints");
        /* The removals land before the sweep starts: a checkpoint must never
         * outlive, after a power cut, the objects it refers to. */
        if (fsync(st->cp_fd) == -1) {
            belay_err_set(BELAY_ERR_IO, errno, "cannot sync %s/checkpoints", st->dir);
            rc = cli_failed(err);
            goto out;
        }
        step_done("fsync");
        /* PR-8': the store sweep, then the object sweep, then the record. */
        if (sweep(st, m->store, "store", false) == -1 || sweep(st, m->keep, "keep", false) == -1) { rc = cli_failed(err); goto out; }
        size_t gone = 0;
        uint64_t freed = 0;                             /* counted above */
        keepgit_needless(st, m->keep, true, &gone, &freed);
        if (keepgit_prune(st, m->keep) == -1) { rc = cli_failed(err); goto out; }
        unlinkat(st->dir_fd, "keep/size", 0);           /* the next capture adds it up again */
        for (size_t i = 0; i < p.n_temps; i++) {
            char rel[80];
            snprintf(rel, sizeof rel, "%s", p.temps[i]);
            if (unlinkat(st->dir_fd, rel, 0) == -1 && errno != ENOENT) {
                belay_err_set(BELAY_ERR_IO, errno, "cannot remove %s/%s", st->dir, rel);
                rc = cli_failed(err);
                goto out;
            }
        }
        step_done("store");
        if (sweep(st, m->objects, "objects", true) == -1) { rc = cli_failed(err); goto out; }
        step_done("objects");
        /* the record last (WR-7) */
        if (w.have && wplan_remove(&w) == -1) { rc = cli_failed(err); goto out; }
        step_done("watch");
        /* the packs after all of it: they need room, which the rest makes (PK-7) */
        if (packsweep(st, m->store) == -1) { rc = cli_failed(err); goto out; }
        step_done("packs");
    }
    if (quiet) goto out;
    if (json) {
        fprintf(out, "{\"dry_run\":%s,\"removed\":%zu,\"remaining\":%zu,\"kept\":%zu,\"bytes\":%" PRIu64
                ",\"store_objects\":%zu,\"store_temps\":%zu,\"store_bytes\":%" PRIu64 ",\"unfinished\":%zu,\"ids\":[",
                dry ? "true" : "false", p.n_goes, n - p.n_goes, p.n_kept, p.bytes, p.n_swept, p.n_temps, p.swept_bytes, p.n_stale);
        ranges(out, list, p.goes, n, true);
        fputs("],\"kept_ids\":[", out);
        ranges(out, list, kept, n, true);
        fputs("],\"watch_days\":[", out);
        wplan_days_out(out, &w, true);
        fprintf(out, "],\"watch_bytes\":%" PRIu64 ",\"objects\":%zu,\"objects_bytes\":%" PRIu64 "}\n", w.bytes, p.n_objects,
                p.objects_bytes);
    } else {
        const char *verb = dry ? "would remove" : "removed";
        fprintf(out, "%s %zu of %zu checkpoints, %" PRIu64 " bytes", verb, p.n_goes, n, p.bytes);
        if (p.n_goes) {
            fputs(": ", out);
            ranges(out, list, p.goes, n, false);
        }
        fprintf(out, "\n%s %zu store objects", verb, p.n_swept);
        if (p.n_temps) fprintf(out, " and %zu left by killed captures", p.n_temps);
        fprintf(out, ", %" PRIu64 " bytes\n", p.swept_bytes);
        /* PR-7': the chunk objects no remaining root reaches */
        fprintf(out, "%s %zu manifest objects, %" PRIu64 " bytes\n", verb, p.n_objects, p.objects_bytes);
        if (p.n_stale) fprintf(out, "%s %zu unfinished directories\n", verb, p.n_stale);
        if (p.n_kept) {
            fprintf(out, "kept %zu: ", p.n_kept);
            ranges(out, list, kept, n, false);
            fputc('\n', out);
        }
        size_t wd = 0;
        for (size_t i = 0; i < w.n_days; i++) wd += w.day_goes[i];
        if (wd > 0 || w.n_lists > 0) {
            fprintf(out, "%s %zu day%s of the watch record, %" PRIu64 " bytes", verb, wd, wd == 1 ? "" : "s", w.bytes);
            if (wd > 0) fputs(": ", out);
            wplan_days_out(out, &w, false);
            fputc('\n', out);
        }
        if (w.unreadable) fputs("the watch record cannot be read: it is left whole\n", out);
    }
out:
    wplan_free(&w);
    free(list);
    free(kept);
    free(p.goes);
    free(p.stale);
    free(p.rewrite);
    free(p.temps);
    return rc;
}

/* Digits only, at most STATE_ID_DIGITS of them, as --full-every. */
static bool number(const char *s, long *v) {
    const size_t n = s == NULL ? 0 : strlen(s);
    if (n == 0 || n > STATE_ID_DIGITS || strspn(s, "0123456789") != n) return false;
    *v = strtol(s, NULL, 10);
    return true;
}

int cmd_prune(int argc, char **argv, FILE *out, FILE *err) {
    const char *scope = NULL, *docker = NULL, *system_root = NULL;
    long days = -1, last = -1, from = 0;
    bool dry = false, json = false, watch_only = false, system = false;
    struct marks m = { 0 };
    long *ids = calloc((size_t)argc, sizeof *ids);
    size_t n_ids = 0;
    int rc = 0;
    if (ids == NULL) return cli_usage(err, "out of memory");
    for (int i = 2; i < argc; i++) {
        const char *a = argv[i];
        if (!strcmp(a, "--dry-run")) { dry = true; continue; }
        if (!strcmp(a, "--json")) { json = true; continue; }
        if (!strcmp(a, "--watch-only")) { watch_only = true; continue; }
        if (!strcmp(a, "--system")) {                   /* watch-system WS-1 */
            if (system) { rc = cli_usage(err, "--system given twice"); goto done; }
            system = true;
            continue;
        }
        const bool known = !strcmp(a, "--scope") || !strcmp(a, "--docker") || !strcmp(a, "--keep-days") ||
                           !strcmp(a, "--system-root") ||
                           !strcmp(a, "--keep-last") || !strcmp(a, "--keep-id") || !strcmp(a, "--keep-from");
        char why[256];
        if (!known) {
            snprintf(why, sizeof why, "unknown option %.200s", a);
            rc = cli_usage(err, why);
            goto done;
        }
        if (i + 1 >= argc) {
            snprintf(why, sizeof why, "%s needs a value", a);
            rc = cli_usage(err, why);
            goto done;
        }
        const char *v = argv[++i];
        long x = 0;
        if (strcmp(a, "--keep-id") && ((!strcmp(a, "--scope") && scope) || (!strcmp(a, "--docker") && docker) ||
                                       (!strcmp(a, "--system-root") && system_root) ||
                                       (!strcmp(a, "--keep-days") && days >= 0) || (!strcmp(a, "--keep-last") && last >= 0) ||
                                       (!strcmp(a, "--keep-from") && from))) {
            snprintf(why, sizeof why, "%s given twice", a);
            rc = cli_usage(err, why);
            goto done;
        }
        if (!strcmp(a, "--scope")) scope = v;
        else if (!strcmp(a, "--docker")) docker = v;
        else if (!strcmp(a, "--system-root")) system_root = v;     /* cli_system_scope */
        else if (!strcmp(a, "--keep-days") ? !number(v, &days) : !strcmp(a, "--keep-last") ? !number(v, &last) : false) {
            snprintf(why, sizeof why, "%s needs a number", a);
            rc = cli_usage(err, why);
            goto done;
        } else if (!strcmp(a, "--keep-id") || !strcmp(a, "--keep-from")) {
            x = state_id_parse(v);
            if (x == 0) {
                snprintf(why, sizeof why, "%s needs a checkpoint id", a);
                rc = cli_usage(err, why);
                goto done;
            }
            if (!strcmp(a, "--keep-id")) ids[n_ids++] = x;
            else from = x;
        }
    }
    if ((system || system_root != NULL) && (rc = cli_system_scope(system, system_root, &scope, docker, err)) != 0) goto done;
    if (scope == NULL) { rc = cli_usage(err, "--scope DIR is required"); goto done; }
    if (days < 0 && last < 0) { rc = cli_usage(err, "--keep-days or --keep-last is required"); goto done; }
    struct state st;
    /* The long read, with no lock: nothing is written, and captures go on. */
    rc = cli_open_scope(scope, docker, false, false, &st, err);
    if (rc) goto done;
    rc = prune(&st, days, last, from, ids, n_ids, watch_only, true, json, !dry, !dry, &m, out, err);
    state_close(&st);
    if (rc || dry || m.upto == 0) goto done;    /* nothing there: no state made for it */
    if (prune_between_passes != NULL) prune_between_passes();
    rc = cli_open_scope(scope, docker, false, true, &st, err);
    if (rc) goto done;
    rc = prune(&st, days, last, from, ids, n_ids, watch_only, false, json, false, true, &m, out, err);
    state_close(&st);
done:
    chunk_listing_free(m.store);
    chunk_listing_free(m.keep);
    chunk_listing_free(m.objects);
    free(m.ids);
    free(ids);
    return rc;
}

/* belay manifest (ST-8): for whatever needs a manifest, rather than reading the
 * state directory. */
int cmd_manifest(int argc, char **argv, FILE *out, FILE *err) {
    const char *scope = NULL, *docker = NULL, *id_text = NULL, *system_root = NULL;
    bool system = false;
    for (int i = 2; i < argc; i++) {
        if (!strcmp(argv[i], "--system") && !system) {      /* watch-system WS-1 */
            system = true;
            continue;
        }
        const char **val = !strcmp(argv[i], "--scope") ? &scope : !strcmp(argv[i], "--docker") ? &docker
                         : !strcmp(argv[i], "--id") ? &id_text
                         : !strcmp(argv[i], "--system-root") ? &system_root : NULL;
        char why[256];
        if (val == NULL || i + 1 >= argc || *val != NULL) {
            snprintf(why, sizeof why, "%s: unknown, given twice, or missing its value", argv[i]);
            return cli_usage(err, why);
        }
        *val = argv[++i];
    }
    const long id = state_id_parse(id_text);
    if (system || system_root != NULL) {
        const int sr = cli_system_scope(system, system_root, &scope, docker, err);
        if (sr) return sr;
    }
    if (scope == NULL) return cli_usage(err, "--scope DIR is required");
    if (id == 0) return cli_usage(err, "--id needs a checkpoint id");
    struct state st;
    int rc = cli_open_scope(scope, docker, false, false, &st, err);
    if (rc) return rc;
    struct manifest_file mf;
    const int exists = state_checkpoint_exists(&st, id);
    if (exists != 1) {
        char why[64];
        belay_err_clear();
        snprintf(why, sizeof why, "no checkpoint %ld", id);
        rc = cli_usage(err, why);
    } else if (manifest_is_chunked(&st, id)) {
        /* CH-10: every object of it checked, then printed. */
        if (chunk_checkpoint_write(&st, id, NULL) == -1 || chunk_checkpoint_write(&st, id, out) == -1) rc = cli_failed(err);
    } else if (manifest_acquire(&st, id, &mf) == -1) {
        rc = cli_failed(err);
    } else {
        FILE *f = fopen(mf.path, "r");
        char buf[65536];
        size_t k;
        if (f == NULL) {
            belay_err_set(BELAY_ERR_IO, errno, "cannot read %s", mf.path);
            rc = cli_failed(err);
        } else {
            while ((k = fread(buf, 1, sizeof buf, f)) > 0) fwrite(buf, 1, k, out);
            fclose(f);
        }
        manifest_release(&mf);
    }
    state_close(&st);
    return rc;
}

/* ---- room for undo's copies (undo.md UN-K3a) ---- */

/* What keep/ holds, as its last capture wrote it: 0 without that. */
static uint64_t keep_size(const struct state *st) {
    char buf[32] = "";
    const int fd = openat(st->dir_fd, "keep/size", O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd == -1) return 0;
    const ssize_t n = read(fd, buf, sizeof buf - 1);
    close(fd);
    return n > 0 && buf[0] >= '0' && buf[0] <= '9' ? strtoull(buf, NULL, 10) : 0;
}

/* The bytes of the copies marked now and not in `before`. */
static uint64_t newly_marked(const struct state *st, const struct chunk_listing *l, const uint8_t *before) {
    uint64_t bytes = 0;
    for (size_t i = 0; i < chunk_listing_count(l); i++) {
        if (!chunk_listing_marked(l, i) || (before[i / 8] >> (i % 8)) & 1) continue;
        char hex[65], rel[80];
        struct stat s;
        chunk_hex(chunk_listing_name(l, i), hex);
        snprintf(rel, sizeof rel, "keep/%.2s/%s", hex, hex + 2);
        if (fstatat(st->dir_fd, rel, &s, AT_SYMLINK_NOFOLLOW) == 0) bytes += (uint64_t)s.st_size;
    }
    return bytes;
}

static int keep_mark(const struct state *st, long id, struct chunk_listing *objects, struct chunk_listing *keep) {
    struct chunk_root r;
    struct chunk_store *s;
    if (chunk_checkpoint_open(st, id, &r, &s) != 0) return -1;
    const int rc = chunk_mark_root(s, &r, objects, NULL, keep, NULL);
    chunk_root_free(&r);
    chunk_store_close(s);
    return rc == 0 ? 0 : -1;
}

void state_keep_room(const struct state *st) {
    const uint64_t most = state_keep_total / 8 * 7, upto = state_keep_total / 4 * 3;
    uint64_t size = keep_size(st), needless = 0;
    size_t some = 0;
    if (size <= most) return;
    struct stat tried;
    const time_t now = time(NULL);
    if (fstatat(st->dir_fd, "keep/full", &tried, AT_SYMLINK_NOFOLLOW) == 0 && tried.st_mtime <= now && now - tried.st_mtime < 600)
        return;
    keepgit_needless(st, NULL, true, &some, &needless);        /* UN-K9: these cost no undo */
    if (some > 0) {
        char left[32];
        size = needless < size ? size - needless : 0;
        const int n = snprintf(left, sizeof left, "%" PRIu64 "\n", size), dfd = openat(st->dir_fd, "keep", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (dfd == -1 || state_write_whole(dfd, "size", left, (size_t)n, st->dir) == -1) unlinkat(st->dir_fd, "keep/size", 0);
        if (dfd != -1) close(dfd);
        belay_err_clear();
        if (size <= most) return;
    }
    struct checkpoint *list = NULL;
    struct chunk_listing *objects = NULL, *keep = NULL;
    uint8_t *before = NULL;
    size_t n = 0, len = 0, from;
    uint64_t held = 0;
    if (state_list(st, &list, &n) == -1 || chunk_listing_make(st->dir_fd, st->dir, "keep", false, &keep) == -1 ||
        chunk_listing_make(st->dir_fd, st->dir, "objects", false, &objects) == -1)
        goto out;
    uint8_t *marks = chunk_listing_marks(keep, &len);
    if ((before = malloc(len)) == NULL) goto out;
    for (from = n; from > 0; from--) {
        memcpy(before, marks, len);
        const uint64_t more = keep_mark(st, list[from - 1].id, objects, keep) == 0 ? newly_marked(st, keep, before) : UINT64_MAX;
        if (more == UINT64_MAX || (from < n && held + more > upto)) {
            memcpy(marks, before, len);         /* this one's go, and every older one's */
            break;
        }
        held += more;
    }
    if (from == n) goto out;                    /* the newest does not read */
    unlinkat(st->dir_fd, "keep/size", 0);       /* first: without it the next capture adds up what is there */
    if (sweep(st, keep, "keep", false) == -1) goto out;
    char text[32];
    const int kfd = openat(st->dir_fd, "keep", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    const int k = snprintf(text, sizeof text, "%" PRIu64 "\n", held);
    if (kfd != -1 && state_write_whole(kfd, "size", text, (size_t)k, st->dir) == 0 && held > most)
        state_write_whole(kfd, "full", "", 0, st->dir);         /* its time is what is read, above */
    if (kfd != -1) close(kfd);
out:
    belay_err_clear();
    free(before);
    free(list);
    chunk_listing_free(keep);
    chunk_listing_free(objects);
}
