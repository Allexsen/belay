#!/bin/sh
#
# belay both ways (test/expect/platform-wasi.md WA-R6): stands in for the
# binary in scripts/e2e.sh. Each call runs the native binary and then the WASI
# build on the same tree, at the same moment, each with a state directory of
# its own (the WASI build's is $BELAY_STATE_DIR.wasi, an argument naming the
# native one renamed with it); logs both, and answers as the native binary did,
# so e2e.sh's own expectations hold. test_wasi.py compares the logs.
#
#   BOTH_NATIVE=bin/belay BOTH_WASM=build/wasm/belay.wasm BOTH_LOG=DIR NODE=node \
#     test/wasi/both.sh ARGS...
#
# The WASI build sees the host's / at / (the scope's path is the same both
# ways); node:wasi passes arguments as JS strings, so a path that is not UTF-8
# cannot be named to it (test_wasi.py says which call that is).

set -u
: "${BOTH_NATIVE:?}" "${BOTH_WASM:?}" "${BOTH_LOG:?}" "${NODE:?}"
here=$(cd "$(dirname "$0")" && pwd)
n=$(ls "$BOTH_LOG" | grep -c '\.native\.rc$')
k=$(printf '%03d' "$n")
printf '%s\n' "$@" > "$BOTH_LOG/$k.args"
"$BOTH_NATIVE" "$@" > "$BOTH_LOG/$k.native.out" 2> "$BOTH_LOG/$k.native.err"
rc=$?
echo "$rc" > "$BOTH_LOG/$k.native.rc"

state=${BELAY_STATE_DIR:-}
set -- "$@"
i=0; m=$#
while [ $i -lt $m ]; do
    a=$1; shift
    if [ -n "$state" ] && [ "$a" = "$state" ]; then a=$state.wasi; fi
    set -- "$@" "$a"
    i=$((i + 1))
done
env_args=
[ -n "$state" ] && env_args="--env BELAY_STATE_DIR=$state.wasi"
# shellcheck disable=SC2086
"$NODE" --no-warnings "$here/run.mjs" --wasm "$BOTH_WASM" --dir /=/ $env_args \
    --env "TMPDIR=${TMPDIR:-/tmp}" -- "$@" > "$BOTH_LOG/$k.wasi.out" 2> "$BOTH_LOG/$k.wasi.err"
echo $? > "$BOTH_LOG/$k.wasi.rc"

cat "$BOTH_LOG/$k.native.out"
cat "$BOTH_LOG/$k.native.err" >&2
exit "$rc"
