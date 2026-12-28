#!/bin/sh
# belay killed at random moments, and what it leaves: kill.sh BELAY [ROUNDS] (undo UN-16, chunk-store, state-retention)
# In each round files change, then a mark, a prune or an undo is killed somewhere in its run. After it:
#   belay log answers, every checkpoint it lists reads back whole, no file of the project is half written,
#   and the next mark records what is on disk.
B=$1 N=${2:-60} BIG=${BIG:-120}
T=$(mktemp -d) || exit 1
P="$T/proj"; export BELAY_STATE_DIR="$T/state"; mkdir "$P" "$P/src" "$BELAY_STATE_DIR"
die() { echo "FAIL  round $r, $what killed after ${at:-?} ms: $*"; echo "kept: $T"; exit 1; }
ms() { echo $(( $(date +%s%N) / 1000000 )); }
rand() { od -An -N4 -tu4 /dev/urandom | tr -d ' '; }
# Every file has one word on 2,000 lines: one with two words, or fewer lines, is half written.
fill() { awk -v w="$1" -v d="$P/src" -v n=$BIG 'BEGIN { for (i = 0; i < n; i++) { f = d "/f" i; for (k = 0; k < 2000; k++) print w > f; close(f) } }'; }
whole() { awk -v n=$BIG 'FNR == 1 { w = $0 } $0 != w { bad = 1 } { len[FILENAME] = FNR } END { for (f in len) { k++; if (len[f] != 2000) bad = 1 } exit bad || k != n }' "$P"/src/*; }
hook() { printf '{"session_id":"s1","transcript_path":"/dev/null","cwd":"%s","hook_event_name":"%s","tool_name":"Bash","tool_use_id":"t%s","tool_input":{"command":"true"}}' "$P" "$1" "$r" | CLAUDE_PROJECT_DIR="$P" "$B" hook claude-code "$2" > /dev/null; }
r=0 what=nothing at=0
fill word0; hook SessionStart start
"$B" check --scope "$P" > /dev/null || die "the first check failed"
killed=0 mark=0 prune=0 undo=0
while [ $r -lt $N ]; do
    r=$((r + 1))
    case $((r % 3)) in
    1) what=mark; fill "word$r"; set -- mark --scope "$P" ;;
    2) what=prune; "$B" mark --scope "$P" > /dev/null || die "the mark before failed"; set -- prune --scope "$P" --keep-last 3 ;;
    0) what=undo; hook UserPromptSubmit prompt; hook PreToolUse pre; fill "word$r"; hook PostToolUse post; set -- undo --scope "$P" ;;
    esac
    eval "took=\$$what"
    if [ "$took" = 0 ]; then                    # the first of each runs to its end, to know how long that is
        t=$(ms); "$B" "$@" > "$T/out" 2>&1 || die "it failed: $(cat "$T/out")"
        took=$(( $(ms) - t )); eval "$what=$took"; at=end
    else
        at=$(( $(rand) % (took + took / 8 + 1) ))
        timeout -s KILL "$((at / 1000)).$(printf %03d $((at % 1000)))" "$B" "$@" > "$T/out" 2>&1; rc=$?
        case $rc in 137) killed=$((killed + 1)) ;; 0) ;; *) die "exit $rc: $(cat "$T/out")" ;; esac
    fi
    whole || die "a file of the project is half written"
    "$B" log --scope "$P" --json > "$T/log" 2> "$T/err" || die "log: $(cat "$T/err")"
    ids=$(grep -oE '"id": ?[0-9]+' "$T/log" | grep -oE '[0-9]+$')
    [ -n "$ids" ] || die "log lists no checkpoint"
    for id in $ids; do "$B" manifest --scope "$P" --id "$id" > "$T/m" 2> "$T/err" || die "checkpoint $id: $(cat "$T/err")"; done
    if [ $what = undo ]; then "$B" undo --scope "$P" > "$T/out" 2>&1; rc=$?; [ $rc -le 3 ] || die "the undo after it: $(cat "$T/out")"; whole || die "the undo after it left a file half written"; fi
    "$B" mark --scope "$P" --json > "$T/mark" 2> "$T/err" || die "the next mark: $(cat "$T/err")"
    id=$(grep -oE '"id": ?[0-9]+' "$T/mark" | head -1 | grep -oE '[0-9]+$')
    "$B" manifest --scope "$P" --id "$id" > "$T/m" 2> "$T/err" || die "the next mark's manifest: $(cat "$T/err")"
    for f in "$P/src/f0" "$P/src/f$((BIG - 1))"; do
        grep -q "\"sha256\":\"$(sha256sum < "$f" | cut -c1-64)\"" "$T/m" || die "the next mark does not have $f as it is"
    done
done
echo "killed $killed of $((N - 3)) runs (a whole mark took $mark ms, a prune $prune, an undo $undo): every state left was valid"
rm -rf "$T"
[ $killed -ge $((N / 3)) ] || { echo "FAIL  too few were killed to say so"; exit 1; }
