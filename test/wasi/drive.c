/*
 *  A driver for test/wasi/test_wasi.py, built natively and for wasm32-wasip1
 *  from the same source (test/expect/platform-wasi.md):
 *
 *    drive legacy ARGS...                 belay ARGS with the test-only switch
 *                                         that writes legacy checkpoints (CH-12)
 *    drive swap VICTIM ELSEWHERE ARGS...  belay ARGS; once the scope is resolved,
 *                                         VICTIM is moved aside and a link to
 *                                         ELSEWHERE put in its place (WA-S1)
 *    drive index MANIFEST DIR SCOPE PATH...
 *                                         the index of MANIFEST, built in DIR, and
 *                                         whether mark may trust each PATH by it (WA-S5)
 */
#define _POSIX_C_SOURCE 200809L
#include "capture/fsops.h"
#include "capture/previous.h"
#include "cli/cli.h"
#include "cli/state.h"

#include "belay/error.h"
#include "belay/manifest.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static const char *victim, *elsewhere;

static void swap(const char *resolved) {
    (void)resolved;
    char aside[4096];
    snprintf(aside, sizeof aside, "%s.aside", victim);
    if (rename(victim, aside) != 0 || symlink(elsewhere, victim) != 0)
        fprintf(stderr, "drive: swap: %s\n", strerror(errno));
}

static const char *tmp_dir;
static FILE *tmp_in_dir(void *ctx) {
    (void)ctx;
    char p[4096];
    snprintf(p, sizeof p, "%s/drive.XXXXXX", tmp_dir);
    const int fd = mkstemp(p);
    if (fd == -1) return NULL;
    unlink(p);
    return fdopen(fd, "w+");
}

int main(int argc, char **argv) {
    if (argc >= 2 && !strcmp(argv[1], "legacy")) {
        state_legacy_write = true;
        return cli_main(argc - 1, argv + 1, stdout, stderr);
    }
    if (argc >= 4 && !strcmp(argv[1], "swap")) {
        victim = argv[2];
        elsewhere = argv[3];
        scope_resolve_hook = swap;
        argv[3] = argv[0];
        return cli_main(argc - 3, argv + 3, stdout, stderr);
    }
    if (argc >= 5 && !strcmp(argv[1], "index")) {
        tmp_dir = argv[3];
        struct belay_manifest_opts o;
        memset(&o, 0, sizeof o);
        o.index_dir = argv[3];
        o.hash_max_bytes = BELAY_HASH_MAX_BYTES_DEFAULT;
        o.store_max_bytes = BELAY_STORE_MAX_BYTES_DEFAULT;
        struct prev_index *p = NULL;
        struct prev_info info;
        const char *why = NULL;
        const int rc = prev_load(fsops_default(), argv[2], argv[4], 0, &o, tmp_in_dir, NULL, &p, &info, &why);
        if (rc != 0) {
            fprintf(stderr, "drive: index: %s\n", rc == 1 ? why : belay_err_msg());
            return 1;
        }
        printf("built %d\n", info.built);
        for (int i = 5; i < argc; i++) {
            const struct prev_rec *r = prev_find_path(p, argv[i], strlen(argv[i]));
            printf("%s: %s\n", argv[i], r == NULL ? "absent" : prev_find(p, r->dev, r->ino) == r ? "trusted" : "distrusted");
        }
        prev_free(p);
        return 0;
    }
    fputs("usage: drive legacy ARGS... | swap VICTIM ELSEWHERE ARGS... | index MANIFEST DIR SCOPE PATH...\n", stderr);
    return 2;
}
