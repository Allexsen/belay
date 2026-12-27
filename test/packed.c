/* Linked into a suite, every copy it makes goes into a pack, the first too
 * (make test-packed; test/expect/store-packs.md PK-1, PK-2). */
#include "capture/store_internal.h"

__attribute__((constructor)) static void packed(void) { store_loose_first = 0; }
