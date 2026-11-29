/*
 *  belay entry point: the command line (src/cli/cli.c).
 *
 *  belay records and reports; it contains nothing and undoes nothing. A
 *  session engine (containment and undo) is deferred and has no code here.
 */
#include "cli/cli.h"

#include <stdio.h>

int main(int argc, char **argv) {
    return cli_main(argc, argv, stdout, stderr);
}
