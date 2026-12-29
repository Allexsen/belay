#define _GNU_SOURCE
#include "watch/gitsrc.h"

#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "belay/error.h"

int gitsrc_open(const struct state *st, struct gitsrc *g) {
    memset(g, 0, sizeof *g);
    const int dfd = openat(st->dir_fd, "keep", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd == -1) return 0;
    const int rc = gitmap_load(&g->map, dfd);
    close(dfd);
    if (rc == 0) return 0;
    belay_err_set(BELAY_ERR_NOMEM, 0, "out of memory");
    return -1;
}

void gitsrc_close(struct gitsrc *g) {
    for (int i = 0; i < 2; i++) gitobj_close(g->repo[i].obj);
    gitmap_free(&g->map);
}

struct gitobj *gitsrc_repo(struct gitsrc *g, const char *dir) {
    for (int i = 0; i < 2; i++)
        if (g->repo[i].obj != NULL && strcmp(g->repo[i].dir, dir) == 0) return g->repo[i].obj;
    struct gitobj *o = strlen(dir) < PATH_MAX ? gitobj_open(AT_FDCWD, dir) : NULL;
    if (o == NULL) return NULL;
    gitobj_close(g->repo[g->next].obj);
    snprintf(g->repo[g->next].dir, PATH_MAX, "%s", dir);
    g->repo[g->next].obj = o;
    g->next = !g->next;
    return o;
}

const struct gitrec *gitsrc_find(const struct gitsrc *g, const char *hex) {
    uint8_t sha[32];
    return git_unhex(hex, 64, sha) == 0 ? gitmap_find(&g->map, sha) : NULL;
}

bool gitsrc_above(const struct state *st, struct gitsrc *g, const char *path, const uint8_t oid[GIT_OID_LEN], char dir[PATH_MAX * 2]) {
    if (snprintf(dir, PATH_MAX * 2, "%s/%s", st->scope.path, path) >= PATH_MAX * 2) return false;
    for (char *slash; (slash = strrchr(dir, '/')) != NULL && dir[1] != '\0';) {
        slash[slash == dir] = '\0';
        struct gitobj *o = gitsrc_repo(g, dir);
        if (o != NULL && gitobj_has(o, oid)) return true;
    }
    return false;
}
