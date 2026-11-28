/*
 *  Driver for the independent chunk model (scripts/chunk-model/independent.py).
 *  It feeds a logical manifest through chunk.h's API, so the model can check
 *  the C's objects and root; and reads a root back through the C reader, so
 *  the two readers can be compared. Public declarations only (src/cli/chunk.h).
 *
 *    drive encode STATE_DIR MANIFEST [ROOT_NAME]   objects under STATE_DIR/objects,
 *                                                  the root as STATE_DIR/ROOT_NAME
 *                                                  (default manifest.root); prints stats
 *    drive read   STATE_DIR [ROOT_NAME]            the logical manifest on stdout,
 *                                                  by the C reader
 *    drive check  STATE_DIR [ROOT_NAME]            the C read-back (chunk_root_check)
 */
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "belay/error.h"
#include "cli/chunk.h"

static int fail(const char *what)
{
    fprintf(stderr, "drive: %s: %s\n", what, belay_err_msg());
    return 1;
}

static int open_dir(const char *path, bool create)
{
    if (create && mkdir(path, 0700) != 0 && errno != EEXIST) {
        perror(path);
        return -1;
    }
    int fd = open(path, O_RDONLY | O_DIRECTORY);
    if (fd < 0)
        perror(path);
    return fd;
}

int main(int argc, char **argv)
{
    if (argc < 3) {
        fprintf(stderr, "usage: drive encode|read|check STATE_DIR ...\n");
        return 2;
    }
    const char *mode = argv[1], *dir = argv[2];
    bool enc = strcmp(mode, "encode") == 0;
    if (!enc && strcmp(mode, "read") != 0 && strcmp(mode, "check") != 0) {
        fprintf(stderr, "drive: unknown mode %s\n", mode);
        return 2;
    }
    const char *root_name = enc ? (argc > 4 ? argv[4] : "manifest.root")
                                : (argc > 3 ? argv[3] : "manifest.root");
    int dfd = open_dir(dir, enc);
    if (dfd < 0)
        return 1;
    struct chunk_store *s;
    if (chunk_store_open(dfd, dir, enc, &s) != 0)
        return fail("store open");
    struct chunk_root r;
    memset(&r, 0, sizeof r);

    if (enc) {
        if (argc < 4) {
            fprintf(stderr, "usage: drive encode STATE_DIR MANIFEST [ROOT_NAME]\n");
            return 2;
        }
        FILE *in = fopen(argv[3], "rb");
        if (!in) {
            perror(argv[3]);
            return 1;
        }
        if (chunk_encode_file(s, in, &r) != 0)
            return fail("encode");
        fclose(in);
        if (chunk_store_sync(s) != 0)
            return fail("sync");
        if (chunk_root_publish(dfd, root_name, root_name, &r) != 0)
            return fail("publish");
        const struct chunk_store_stats *st = chunk_store_stats(s);
        printf("written %zu reused %zu bytes %llu root %s\n", st->written, st->reused,
               (unsigned long long)st->written_bytes, root_name);
        chunk_root_free(&r);
        chunk_store_close(s);
        return 0;
    }

    if (chunk_root_load(dfd, root_name, root_name, NULL, &r) != 0)
        return fail("root load");
    if (strcmp(mode, "check") == 0) {
        if (chunk_root_check(s, &r) != 0)
            return fail("check");
        printf("ok\n");
    } else {
        if (chunk_root_write(s, &r, stdout) != 0)
            return fail("read");
        fflush(stdout);
    }
    chunk_root_free(&r);
    chunk_store_close(s);
    return 0;
}
