#!/bin/sh
# Every test binary under Git Bash, several at once: run.sh DIR_OF_EXES OUT_DIR. 0 when all passed and the skips are the listed ones.
E=$1 O=$2; mkdir -p "$O"; export E O MSYS=winsymlinks:nativestrict BELAY_ACCOUNTING=test/accounting BELAY_SKIP_PROFILE=${BELAY_SKIP_PROFILE-windows}; unset CLAUDE_CODE_ENTRYPOINT
export BELAY_LOOK_ROUNDS=${BELAY_LOOK_ROUNDS:-120}      # each of its changes starts a shell: a second here, 40 ms on Linux
ls test/accounting/tests | sed 's/\.txt$//' | grep -vx test_wasi | xargs -P ${JOBS:-6} -I{} sh -c 's=$(date +%s); timeout ${LIMIT:-900} "$E/{}.exe" > "$O/{}" 2>&1; echo "$? $(( $(date +%s) - s )) {}"' > "$O/res"
sort -k2 -n -r "$O/res" | head -5 | awk '{ print $3 ": " $2 " s" }'
awk '$1 == 0' "$O/res" | wc -l | xargs echo "passed:"; awk '$1 != 0' "$O/res" | sort -k3
for t in $(awk '$1 != 0 { print $3 }' "$O/res" | sort); do echo "== $t"; grep '^FAIL' "$O/$t"; grep -vE '^(ok|SKIP|$)' "$O/$t" | grep -vE 'cannot change permissions|Function not implemented|^accounting' | head -${LINES_EACH:-60} | cut -c1-240; done
grep -h '^accounting: .* not declared' "$O"/test_* | sort
! awk '$1 != 0' "$O/res" | grep -q .
