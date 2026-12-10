#!/bin/sh
# Build bin/belay.wasm with wasi-sdk (WASI_SDK=path). Probe only.
set -e
cd "$(dirname "$0")/.."
W=${WASI_SDK:?set WASI_SDK}
OUT=${OUT:-build-wasm}
mkdir -p "$OUT" bin
make -s build/gen/belay_build_version.h >/dev/null 2>&1 || true
CC="$W/bin/clang --target=wasm32-wasip1 --sysroot=$W/share/wasi-sysroot"
CFLAGS="-O2 -std=c11 -Wall -Wextra -Wno-unused-parameter -Iinclude -Isrc -Ibuild/gen -Iwasi/include -include wasi_compat.h \
 -D_WASI_EMULATED_MMAN -D_WASI_EMULATED_SIGNAL -D_WASI_EMULATED_PROCESS_CLOCKS -D_WASI_EMULATED_GETPID \
 -DMINIZ_NO_STDIO -DMINIZ_NO_TIME -DMINIZ_NO_ARCHIVE_APIS -DMINIZ_NO_ZLIB_APIS -DMINIZ_NO_ZLIB_COMPATIBLE_NAMES"
SRC="$(ls src/*.c src/util/*.c src/schema/*.c src/capture/*.c src/diff/*.c src/interp/*.c src/policy/*.c src/cli/*.c src/watch/*.c) src/vendor/miniz/miniz.c src/platform/fsops_posix.c src/platform/fsops_wasi.c wasi/compat.c"
OBJS=
for f in $SRC; do
  o="$OUT/$(echo "$f" | tr / _).o"
  $CC $CFLAGS -c "$f" -o "$o" 2>>"$OUT/warn.log"
  OBJS="$OBJS $o"
done
$CC -O2 -Wl,-z,stack-size=4194304 -Wl,--initial-memory=16777216 -o bin/belay.wasm $OBJS -lwasi-emulated-mman -lwasi-emulated-signal -lwasi-emulated-process-clocks -lwasi-emulated-getpid
