#define _GNU_SOURCE
/*
 *  Fuzz target for a pack of the store (test/expect/store-packs.md PK-4,
 *  PK-5): the input is the file. The properties: no input makes the reader
 *  crash or read out of bounds; a copy it gives has its sha256; and a pack
 *  written from what one holds, blocks taken over whole where they can be,
 *  reads back the same copies (PK-7).
 */
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "belay/error.h"
#include "belay/hash.h"
#include "capture/pack.h"

static const char IN[] = "pack/0000000000000000000000000000000000000000000000000000000000000001";

static bool right(const uint8_t sha[32], const uint8_t *b, size_t n) {
    struct belay_sha256 c;
    uint8_t d[32];
    belay_sha256_init(&c);
    belay_sha256_update(&c, b, n);
    belay_sha256_final(&c, d);
    return memcmp(d, sha, 32) == 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static int dfd = -1;
    static unsigned char buf[PACK_COPY_MAX];
    static uint32_t at[64];
    if (dfd == -1) {
        char dir[] = "/tmp/belay_fuzz_pack.XXXXXX";
        if (mkdtemp(dir) == NULL || (dfd = open(dir, O_RDONLY | O_DIRECTORY)) == -1 || mkdirat(dfd, "pack", 0700) == -1) abort();
    }
    const int fd = openat(dfd, IN, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd == -1 || write(fd, data, size) != (ssize_t)size) abort();
    close(fd);
    struct packs *p = packs_open(dfd);
    if (p == NULL) abort();
    if (packs_count(p) == 1) {
        struct pack_writer *w = pack_begin(dfd);
        if (w == NULL) abort();
        size_t n = 0;
        struct pack_copy c, first = { 0 };
        for (size_t k = 0; k < packs_copies(p, 0) && k < 4096; k++) {
            uint64_t len;
            packs_copy(p, 0, k, &c);
            if (packs_find(p, c.sha, &len) && len <= sizeof buf && packs_read(p, c.sha, buf) == 1 && !right(c.sha, buf, (size_t)len)) abort();
            if (packs_read_at(p, 0, k, buf) == 1) {
                if (!right(c.sha, buf, c.len)) abort();
            }
            if (n == 0) first = c;
            if (n < 64 && c.block == first.block) at[n++] = (uint32_t)k;
        }
        if (n > 0) (void)pack_take(w, p, 0, first.block, at, n);
        for (size_t k = 0; k < packs_copies(p, 0) && k < 4096; k++) {
            packs_copy(p, 0, k, &c);
            if (c.len > 0 && packs_read_at(p, 0, k, buf) == 1 && pack_add(w, c.sha, buf, c.len) != 0) abort();
        }
        char name[65], rel[80];
        if (pack_finish(w, name) != 0) abort();
        struct packs *q = packs_open(dfd);
        size_t made = 0;
        while (q != NULL && made < packs_count(q) && strcmp(packs_name(q, made), name) != 0) made++;
        if (q == NULL || (made == packs_count(q)) != (name[0] == '\0')) abort();
        for (size_t k = 0; k < packs_copies(p, 0) && k < 4096; k++) {
            packs_copy(p, 0, k, &c);
            if (packs_read_at(p, 0, k, buf) != 1) continue;
            bool there = c.len == 0;            /* PK-2: none in a pack belay writes */
            for (size_t j = 0; name[0] != '\0' && j < packs_copies(q, made) && !there; j++) {
                struct pack_copy d;
                packs_copy(q, made, j, &d);
                there = memcmp(d.sha, c.sha, 32) == 0 && packs_read_at(q, made, j, buf) == 1;
            }
            if (!there) abort();
        }
        packs_close(q);
        snprintf(rel, sizeof rel, "pack/%s", name);
        unlinkat(dfd, rel, 0);
    }
    packs_close(p);
    belay_err_clear();
    return 0;
}
