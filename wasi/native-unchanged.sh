#!/bin/sh
#
# A native build is byte-for-byte unchanged by the WASI build
# (test/expect/platform-wasi.md WA-U1): every object file and the binary
# built from BASE and from HEAD, with the same compiler and flags, compared.
#
#   wasi/native-unchanged.sh [--if-wasi] BASE [HEAD]
#
# --if-wasi (CI): only when the change is one for WASI -- it touches wasi/ or
# src/platform/fsops_wasi.c, or adds or removes a line naming __wasi__. A
# change of the native code itself has nothing to hold equal.
#
# Each tree is exported (git archive) outside any repository, with HEAD's
# BELAY_VERSION_STRING in its header, so both report the version
# <HEAD's>+unknown (scripts/version.sh) and nothing but the sources differ:
# a release's version bump is not a difference. CC and CFLAGS are passed
# through.

set -eu
only=
[ "${1:-}" != --if-wasi ] || { only=1; shift; }
base=${1:?usage: wasi/native-unchanged.sh [--if-wasi] BASE [HEAD]}
head=${2:-HEAD}
if [ -n "$only" ]; then
    files=$(git diff --name-only "$base" "$head" -- wasi src/platform/fsops_wasi.c)
    lines=$(git diff -G__wasi__ --name-only "$base" "$head" -- src include)
    if [ -z "$files$lines" ]; then
        echo "native-unchanged: nothing for WASI in $(git rev-parse --short "$base")..$(git rev-parse --short "$head"): not compared"
        exit 0
    fi
fi
W=$(mktemp -d "${TMPDIR:-/tmp}/belay-unchanged.XXXXXX")
trap 'rm -rf "${W:?}"' EXIT
for side in base head; do
    eval rev=\$$side
    mkdir "$W/$side"
    git archive "$rev" | tar -x -C "$W/$side"
    v=$(git show "$head:include/belay/belay.h" | grep '^#define BELAY_VERSION_STRING ')
    awk -v v="$v" '/^#define BELAY_VERSION_STRING / { print v; next } { print }' \
        "$W/$side/include/belay/belay.h" > "$W/$side.h" && mv "$W/$side.h" "$W/$side/include/belay/belay.h"
    make -s -C "$W/$side" all > "$W/$side.log" 2>&1 || { tail -20 "$W/$side.log" >&2; exit 1; }
    (cd "$W/$side" && find build -name '*.o' | LC_ALL=C sort) > "$W/$side.objects"
done
if ! cmp -s "$W/base.objects" "$W/head.objects"; then
    echo "native-unchanged: FAIL: the object files differ in name:" >&2
    diff "$W/base.objects" "$W/head.objects" >&2 || true
    exit 1
fi
fail=0 n=0
while read -r o; do
    n=$((n + 1))
    cmp -s "$W/base/$o" "$W/head/$o" || { echo "native-unchanged: FAIL: $o differs" >&2; fail=1; }
done < "$W/base.objects"
cmp -s "$W/base/bin/belay" "$W/head/bin/belay" || { echo "native-unchanged: FAIL: bin/belay differs" >&2; fail=1; }
[ $fail = 0 ] || exit 1
echo "native-unchanged: $n object files and bin/belay, $(git rev-parse --short "$base") and $(git rev-parse --short "$head"): the same bytes"
