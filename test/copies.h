/*
 *  A state's copies as files, wherever they are (test/expect/store-packs.md
 *  PK-1): each copy of the store under `state`'s only scope, in a pack or not,
 *  into `to`/<2 hex>/<62 hex>, made anew. For tests that look at what is kept.
 */
#pragma once

#include "capture/pack.h"
#include "belay/hash.h"

#include <dirent.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* How many copies packs hold, one in two of them counted twice; -1: no store. */
static int copies_out(const char *state, const char *to) {
    char cmd[2600], rel[1200], hex[65];
    static unsigned char buf[PACK_COPY_MAX];
    snprintf(cmd, sizeof cmd, "rm -rf '%s' && mkdir -p '%s' && cd '%s'/scopes/*/store 2>/dev/null && "
             "for x in [0-9a-f][0-9a-f]; do [ ! -d \"$x\" ] || cp -R \"$x\" '%s/'; done && pwd", to, to, state, to);
    FILE *p = popen(cmd, "r");
    if (p == NULL) return -1;
    char dir[1100] = "";
    if (fgets(dir, sizeof dir, p) == NULL) dir[0] = '\0';
    pclose(p);
    dir[strcspn(dir, "\n")] = '\0';
    const int fd = dir[0] == '\0' ? -1 : open(dir, O_RDONLY | O_DIRECTORY);
    if (fd == -1) return -1;
    struct packs *k = packs_open(fd);
    int n = 0;
    for (size_t i = 0; k != NULL && i < packs_count(k); i++) {
        for (size_t j = 0; j < packs_copies(k, i); j++) {
            struct pack_copy c;
            packs_copy(k, i, j, &c);
            n++;
            if (packs_read_at(k, i, j, buf) != 1) continue;
            belay_hex_encode(hex, c.sha, 32);
            snprintf(rel, sizeof rel, "%s/%.2s", to, hex);
            mkdir(rel, 0700);
            snprintf(rel, sizeof rel, "%s/%.2s/%s", to, hex, hex + 2);
            FILE *f = fopen(rel, "w");
            if (f == NULL) continue;
            fwrite(buf, 1, c.len, f);
            fclose(f);
        }
    }
    packs_close(k);
    close(fd);
    return n;
}
