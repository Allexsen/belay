#!/usr/bin/env bash
# The diff oracle over a WASI build: run.sh's runs, the driver and the binary built for
# wasm32-wasip1 and run under Node's node:wasi through wasi.mjs (a host as
# test/expect/platform-wasi.md WA-H1 asks: `/` preopened at the host's `/`, the state's
# directory and $TMPDIR at themselves).
#
#   NODE=node BELAY_WASM=build/wasm/belay.wasm scripts/oracle/run_wasi.sh DRIVER_WASM [n-bases] [seed]
#
# DRIVER_WASM is driver.c built for WASI (`make oracle-wasi` builds it). The reference,
# the corpus and the comparison are run.sh's, unchanged. platform-wasi.md WA-R6: every diff
# outcome, event and finding follows the native rules from the manifests' fields, so the
# corpus (manifests written by gen_corpus.py, not captured) is held to the same reference
# with no exception; credentials.py builds real trees, whose WASI captures differ from a
# native build's only in WA-R1 to WA-R4 (modes, owners, xattrs, writer probe, mounts), none
# of which it predicts or reads. Exit 0 only when, for both seeds, every pair agrees, and
# credentials.py and its selftest pass.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
DRIVER_WASM=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
N=${2:-200}; SEED=${3:-20261030}
NODE=${NODE:-node}
NODE=$(command -v "$NODE")
BELAY_WASM=$(cd "$(dirname "$BELAY_WASM")" && pwd)/$(basename "$BELAY_WASM")
RANDOM_SEED=$(od -An -N4 -tu4 /dev/urandom | tr -d ' ')
WORK=$(mktemp -d "${TMPDIR:-/tmp}/belay_oracle_wasi.XXXXXX"); trap 'rm -rf "$WORK"' EXIT
for pair in "driver:$DRIVER_WASM" "belay:$BELAY_WASM"; do
    printf '#!/bin/sh\nexec %s --no-warnings %s %s "$@"\n' "'$NODE'" "'$HERE/wasi.mjs'" "'${pair#*:}'" > "$WORK/${pair%%:*}"
    chmod 755 "$WORK/${pair%%:*}"
done
echo "=== WASI build: $("$WORK/belay" --version) (node:wasi, $("$NODE" --version))"
status=0
for s in "$SEED" "$RANDOM_SEED"; do
    echo "=== seed $s, $N random bases (reproduce: scripts/oracle/run_wasi.sh $1 $N $s)"
    rm -rf "$WORK/corpus"
    python3 -I -B "$HERE/gen_corpus.py" "$WORK/corpus" "$N" "$s" > "$WORK/count"
    python3 -I -B "$HERE/compare.py" "$WORK/driver" "$WORK/corpus" || status=1
done
echo "=== credentials (scripts/oracle/credentials.py), the WASI binary"
BELAY_BIN="$WORK/belay" python3 -I -B "$HERE/credentials.py" || status=1
BELAY_BIN="$WORK/belay" python3 -I -B "$HERE/credentials.py" --selftest || status=1
[ "$status" -eq 0 ] && echo "=== oracle-wasi: PASS" || echo "=== oracle-wasi: FAIL (seeds $SEED and $RANDOM_SEED)"
exit "$status"
