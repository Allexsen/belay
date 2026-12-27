/*
 *  The commands and options a WASI build refuses (test/expect/platform-wasi.md
 *  WA-C2 to WA-C6, WA-C8), before anything is read or written.
 */
#include "belay_wasi.h"
#include "cli/cli.h"

#include <string.h>

int belay_wasi_refuse(int argc, char **argv, FILE *err) {
    if (argc < 2) return 0;
    const char *cmd = argv[1], *what = NULL;
    if (!strcmp(cmd, "baseline")) what = "baseline export";       /* WA-C2: policy and the bundle stay native */
    else if (!strcmp(cmd, "verify")) what = "verify";
    else if (!strcmp(cmd, "hook")) what = "hook";                 /* WA-C6: the hook forks */
    else if (!strcmp(cmd, "undo")) what = "undo";                 /* WA-C8: no permission bits to put back */
    else
        for (int i = 2; i < argc && what == NULL; i++)
            if (!strcmp(argv[i], "--system") || !strcmp(argv[i], "--system-root")) what = argv[i];   /* WA-C4 */
            else if (!strcmp(cmd, "watch") && !strcmp(argv[i], "--deadline")) what = argv[i];       /* WA-C3: none to keep */
    if (what == NULL) return 0;
    fprintf(err, "belay: %s: not in a WASI build\n", what);
    return EXIT_REFUSED;
}
