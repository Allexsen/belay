/*
 *  belay entry point: the command line (src/cli/cli.c).
 *
 *  belay records and reports, and undoes when asked (src/watch/undo.c); it
 *  contains nothing. A session engine is deferred and has no code here.
 */
#include "cli/cli.h"

#include <stdio.h>

int main(int argc, char **argv) {
    return cli_main(argc, argv, stdout, stderr);
}
