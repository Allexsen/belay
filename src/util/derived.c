#include "util/derived.h"

#include <string.h>

bool derived_name(const char *name, size_t len) {
    static const char *const NAMES[] = {
        "node_modules", "bower_components", ".venv", "venv", "site-packages", "__pycache__", ".next", ".nuxt",
        ".svelte-kit", ".turbo", ".parcel-cache", ".gradle", ".tox", ".nox", ".mypy_cache", ".pytest_cache",
        ".ruff_cache", ".terraform",
    };
    for (size_t i = 0; i < sizeof NAMES / sizeof NAMES[0]; i++)
        if (strlen(NAMES[i]) == len && memcmp(NAMES[i], name, len) == 0) return true;
    return false;
}
