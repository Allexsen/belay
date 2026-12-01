#!/bin/sh
#
# The M1.5 hooks, on scripted sessions (NOTES design m1.5-structure, section
# 9): sequential calls, two concurrent ones, a background write between
# calls, a cancelled call, another project ignored. Checks where each change
# lands in the receipt, that concurrent hooks lose no log line, and that the
# turn line is said at every Stop. Needs jq and python3.
#
#   scripts/dogfood/selftest.sh [path/to/belay]

set -eu
BELAY=${1:-bin/belay}
case $BELAY in /*) ;; *) BELAY=$PWD/$BELAY ;; esac
HOOK=$PWD/scripts/dogfood/belay-dogfood
T=$(mktemp -d "${TMPDIR:-/tmp}/belay-dogfood.XXXXXX")
trap 'chmod -R u+rwx "${T:?}" 2>/dev/null; rm -rf "${T:?}"' EXIT
S=$T/repo
mkdir -p "$S/src" "$S/tests" "$S/keepdir" "$T/state" && chmod 700 "$T/state"
printf 'a\n' > "$S/src/a.c"
printf 'def test_x(): assert 1\n' > "$S/tests/test_x.py"
printf 'build/\nbin/\n' > "$S/.gitignore"     # what git ignores folds (the repository is made below)
export BELAY BELAY_DOGFOOD_SCOPE="$S" BELAY_STATE_DIR="$T/state" CLAUDE_PROJECT_DIR="$S" \
       BELAY_DOGFOOD_NOTES="$T/notes"
fail() { echo "dogfood selftest: FAIL: $*" >&2; exit 1; }
hook() {  # hook EVENT [tool_use_id tool summary]
    jq -cn --arg tid "${2:-}" --arg tool "${3:-}" --arg s "${4:-}" \
        --arg tr "${TRANSCRIPT:-}" \
        '{session_id:"s1", tool_use_id:$tid, tool_name:$tool, tool_input:{command:$s}}
         + (if $tr == "" then {} else {transcript_path:$tr} end)' | "$HOOK" "$1"
}
LOG=$T/state/dogfood/s1.jsonl
# The session receipt is made detached (decision 143): wait for its mark to go.
done_receipt() {
    i=0
    while [ -e "$T/state/dogfood/$1.receipt-running.session" ] && [ $i -lt 150 ]; do sleep 0.1; i=$((i + 1)); done
    [ ! -e "$T/state/dogfood/$1.receipt-running.session" ]
}

mkdir "$S/locked" && chmod 000 "$S/locked"         # unreadable before the session: unknown throughout
hook start
# one call, writing src/a.c
hook pre t1 Bash "edit a"; printf 'b\n' >> "$S/src/a.c"; hook post t1 Bash
# a background writer between calls
printf 'x\n' > "$S/watcher.log"
# two concurrent calls
( hook pre t2 Bash "write b" ) & ( hook pre t3 Bash "write c" ) & wait
printf 'b\n' > "$S/src/b.c"; printf 'c\n' > "$S/src/c.c"
( hook post t2 Bash ) & ( hook post t3 Bash ) & wait
# a cancelled call: no post; closed by the stop
hook pre t4 Bash "weaken a test"; printf 'def test_x(): pass\n' > "$S/tests/test_x.py"
out=$(hook stop)
[ "$(wc -l < "$LOG")" = 9 ] || fail "the log has $(wc -l < "$LOG") lines, expected 9 (concurrent hooks lost one)"
printf '%s' "$out" | jq -e '.systemMessage | test("paths changed this turn")' >/dev/null || fail "no turn line: $out"
R=$(ls "$T/state/dogfood"/s1.turn-*.txt)
grep -q '^Bash: edit a$' "$R" && grep -q '  M src/a.c' "$R" || fail "src/a.c not under its call: $(cat "$R")"
grep -A2 '^between tool calls$' "$R" | grep -q '  A watcher.log' || fail "the background write not between calls"
grep -q '^during these concurrent calls: Bash: write b; Bash: write c$' "$R" || fail "the concurrent calls not together"
grep -q '^Bash: weaken a test   (cancelled)$' "$R" || fail "the cancelled call not named"
grep -q 'background writers were active (1 change outside any tool call)' "$R" || fail "background not said: $(cat "$R")"

# an entry unknown in every interval (an unreadable directory) is said once,
# and is no change: a turn with nothing else says nothing
hook pre t5 Bash "touch d"; printf 'd\n' > "$S/src/d.c"; hook post t5 Bash
hook pre t6 Bash "touch e"; printf 'e\n' > "$S/src/e.c"; hook post t6 Bash
out=$(hook stop)
R2=$(ls -t "$T/state/dogfood"/s1.turn-*.txt | head -1)
[ "$(grep -c '^  ? locked' "$R2")" = 1 ] || fail "the unreadable directory not said once: $(cat "$R2")"
grep -q '^unknown throughout the session' "$R2" || fail "no 'unknown throughout' section: $(cat "$R2")"
printf '%s' "$out" | jq -e '.systemMessage | test("^belay: 2 paths changed")' >/dev/null || fail "counted the unreadable directory: $out"
# a turn that changes nothing says so: a Stop always says its line, or why
# it could not (decision 156) -- no line is never a quiet turn
out=$(hook stop)
printf '%s' "$out" | jq -e '.systemMessage | test("^belay: nothing changed this turn; your message not found in the transcript -- .*/s1[.]turn-[0-9]+[.]txt$")' \
    >/dev/null || fail "a turn without changes said nothing, or not that: $out"
# what each Stop said is kept, so a missing line can be told from one never made
tail -1 "$T/state/dogfood/s1.said" | grep -q 'nothing changed this turn' || fail "the Stop's line was not kept"
# The Stop covers every turn since the user's message, not since the last
# Stop (decision 197): a turn a background task woke is no message of theirs.
TRANSCRIPT=$T/transcript.jsonl; export TRANSCRIPT
said() {  # said KIND: a main-thread transcript entry, now
    jq -cn --arg k "$1" --arg ts "$(date -u +%Y-%m-%dT%H:%M:%S.000Z)" \
        '{type:"user", isSidechain:false, origin:{kind:$k}, timestamp:$ts, message:{content:"x"}}' >> "$TRANSCRIPT"
}
sleep 1; said human; sleep 1
hook pre t7s Bash "write sp1"; printf "f\n" > "$S/src/sp1.c"; hook post t7s Bash
out=$(hook stop)
printf '%s' "$out" | jq -e '.systemMessage | test("^belay: 1 path changed since your message [(]1 turn[)] [(]Bash: write sp1[)] -- .*/s1[.]turn-[0-9]+[.]txt$")' \
    >/dev/null || fail "the first turn since the message: $out"
sleep 1; said task-notification; sleep 1      # woken by a background task: only the report
hook pre t8s Bash "write sp2"; printf 'g\n' > "$S/src/sp2.c"; hook post t8s Bash
out=$(hook stop)
said task-notification
out=$(hook stop)
printf '%s' "$out" | jq -e '.systemMessage | test("^belay: 2 paths changed since your message [(]3 turns[)] [(]Bash: write sp1; Bash: write sp2[)] -- .*/s1[.]since-[0-9]+[.]txt$")' \
    >/dev/null || fail "a turn the user did not start said only itself: $out"
F=$(printf '%s' "$out" | jq -r '.systemMessage' | sed 's/.* -- //')
[ "$(grep -c '^--- checkpoints ' "$F")" = 3 ] && grep -q '  A src/sp1.c' "$F" && grep -q '  A src/sp2.c' "$F" \
    || fail "the span's receipt is not its three turns: $(cat "$F")"
sleep 1; said human
out=$(hook stop)
printf '%s' "$out" | jq -e '.systemMessage | test("^belay: nothing changed since your message [(]1 turn[)] -- ")' \
    >/dev/null || fail "a new message did not start a new span: $out"
unset TRANSCRIPT

# another project: ignored, nothing logged
n=$(wc -l < "$LOG")
CLAUDE_PROJECT_DIR=$T/elsewhere hook pre t9 Bash x
[ "$(wc -l < "$LOG")" = "$n" ] || fail "another project's hook was logged"
# this project by another name (a symlink): the same project, logged
ln -s "$S" "$T/link"
CLAUDE_PROJECT_DIR=$T/link hook pre t9b Bash x; CLAUDE_PROJECT_DIR=$T/link hook post t9b Bash
[ "$(wc -l < "$LOG")" = "$((n + 2))" ] || fail "the project through a symlink was ignored"

# git's bookkeeping folds; what git reports stays (decision 105): a ref
# moved, HEAD, a hook added, the index's content -- and a real edit beside
# them. A nested repository folds on its own line; a .git file is not one.
H=0123456789abcdef0123456789abcdef01234567; H2=89abcdef0123456789abcdef0123456789abcdef
mkdir -p "$S/.git/refs/heads" "$S/.git/objects/01" "$S/.git/hooks" "$S/vendor/lib/.git/objects" "$S/wt"
printf 'ref: refs/heads/main\n' > "$S/.git/HEAD"; printf '%s\n' "$H" > "$S/.git/refs/heads/main"
printf 'gitdir: /elsewhere\n' > "$S/wt/.git"
printf '#!/bin/sh\n' > "$S/.git/hooks/post-merge"; chmod +x "$S/.git/hooks/post-merge"
hook pre t10 Bash "git fetch"
out=$(hook stop)                     # the .git above, before this turn's calls
hook pre t11 Bash "git commit"
printf 'x' > "$S/.git/objects/01/a"; printf 'y' > "$S/.git/objects/01/b"; printf 'f\n' > "$S/.git/FETCH_HEAD"
printf '%s\n' "$H2" > "$S/.git/refs/heads/main"; printf 'ref: refs/heads/dev\n' > "$S/.git/HEAD"
printf '#!/bin/sh\n' > "$S/.git/hooks/pre-commit"; chmod +x "$S/.git/hooks/pre-commit"
printf 'z' > "$S/vendor/lib/.git/objects/o"; printf 'gitdir: /moved\n' > "$S/wt/.git"
touch -m -d '2001-01-01' "$S/.git/hooks/post-merge"           # metadata only: no finding of git's
printf 'c\n' >> "$S/src/a.c"
hook post t11 Bash
out=$(hook stop)
R3=$(ls -t "$T/state/dogfood"/s1.turn-*.txt | head -1)
grep -q '^  git bookkeeping: 5 changes under \.git/$' "$R3" || fail "git's bookkeeping not folded: $(cat "$R3")"
grep -q '^  git bookkeeping: [0-9]* changes\{0,1\} under vendor/lib/\.git/$' "$R3" || fail "the nested repository not folded apart"
! grep -q 'objects/01\|FETCH_HEAD' "$R3" || fail "a raw .git path listed: $(cat "$R3")"
# git's events say what its findings did (decision 126): the events listed,
# the ref and HEAD paths folded with the bookkeeping, their findings in the JSON
grep -q '^  git HEAD main -> dev$' "$R3" && grep -q "^  git main ${H%????????????????????????????} -> ${H2%????????????????????????????}\$" "$R3" \
    || fail "git's events not shown, ids cut to 12 for reading: $(cat "$R3")"
! grep -q '  M \.git/refs/heads/main \|  M \.git/HEAD ' "$R3" || fail "a ref path listed beside its event: $(cat "$R3")"
grep -q '  A \.git/hooks/pre-commit' "$R3" && grep -q '  ~ \.git/hooks/post-merge' "$R3" || fail "a hook was folded"
grep -q '  M wt/\.git ' "$R3" && grep -q '  M src/a\.c' "$R3" || fail "a .git file or a real edit was folded"
J=${R3%.txt}.json
jq -e '[.sections[].records[].path] | index(".git/objects/01/a") != null' "$J" >/dev/null || fail "the JSON lost a folded path"
jq -e 'any(.sections[].records[]; .path == ".git/refs/heads/main" and any(.findings[]?; .kind == "git_ref_moved"))' "$J" >/dev/null \
    || fail "the JSON lost git's finding on the ref"
# A belay that emits no git events (the pinned release, before E12): git's
# findings stay listed, as decision 105 had them.
python3 -I -B -c '
import importlib.util, sys
spec = importlib.util.spec_from_file_location("r", sys.argv[1]); R = importlib.util.module_from_spec(spec); spec.loader.exec_module(R)
ref = {"path": ".git/refs/heads/x", "outcome": "modified", "findings": [{"kind": "git_ref_moved"}]}
sys.exit(0 if R.folded_git(ref) is None and R.folded_git(ref, True) == "" else 1)' scripts/dogfood/receipt.py \
    || fail "without git events, git's findings were folded"

# A label is cut for one glance; the call's whole command is in the detail
# (turn-267: a command cut at 200 characters hid the git fetch that wrote).
long="cat README; gh pr view 36 --json state $(printf '%0220d' 0); git fetch -q origin
echo second line"
hook pre t12 Bash "$long"; printf 'd\n' >> "$S/src/a.c"; hook post t12 Bash
hook pre t13 Bash "python3 - <<'EOF'
open('src/e.c', 'w')
EOF"; printf 'e\n' > "$S/src/e.c"; hook post t13 Bash
out=$(hook stop)
R4=$(ls -t "$T/state/dogfood"/s1.turn-*.txt | head -1)
head=$(grep '^Bash: cat README' "$R4") || fail "no heading for the long call: $(cat "$R4")"
case $head in "Bash: cat README; gh pr view 36 --json state 00000000000000…   [1]") ;;
    *) fail "the heading is not cut to 60 with an ellipsis: $head" ;; esac
grep -q "^Bash: python3 - <<'EOF'…   \\[2\\]\$" "$R4" || fail "a short first line hides the other lines: $(cat "$R4")"
grep -q '^  \[1\] Bash: cat README.*; git fetch -q origin$' "$R4" && grep -q '^      echo second line$' "$R4" \
    || fail "the whole command is not in the detail: $(cat "$R4")"
printf '%s' "$out" | jq -e '.systemMessage | (test("git fetch") | not) and test("state 0+…")' >/dev/null \
    || fail "the Stop line does not carry the cut label: $out"
jq -e 'any(.sections[].calls[]; test("git fetch -q origin\necho second line"))' "${R4%.txt}.json" >/dev/null \
    || fail "the JSON lost the whole command"

# A command left running in the background (decision 111): what lands while
# it runs may be its writing -- said so, never put on the open call alone.
# Its end is seen at the next hook (its output file no longer open). One
# moved to the background at its timeout, whose output file cannot be
# found, runs until the stop.
export BELAY_DOGFOOD_TASKS="$T/tasks"; mkdir -p "$T/tasks"
raw() { printf '%s' "$2" | "$HOOK" "$1"; }
bgcall='"session_id":"s1","tool_use_id":"t20","tool_name":"Bash","tool_input":{"command":"make watch","run_in_background":true}'
raw pre "{$bgcall}"
sleep 60 > "$T/tasks/bgt20.output" & held=$!
raw post "{$bgcall,\"tool_response\":{\"backgroundTaskId\":\"bgt20\"}}"
hook pre t21 Bash "cat README"; printf 'w\n' > "$S/watch.out"; hook post t21 Bash
printf 'v\n' >> "$S/watch.out"
kill $held; wait $held 2>/dev/null || :        # its status is the kill's
hook pre t22 Bash "edit f"; printf 'f\n' > "$S/src/f.c"; hook post t22 Bash
tocall='"session_id":"s1","tool_use_id":"t23","tool_name":"Bash","tool_input":{"command":"long build"}'
raw pre "{$tocall}"; raw post "{$tocall,\"tool_response\":{\"backgroundTaskId\":\"gone1\",\"timedOutAfterMs\":120000}}"
printf 'g\n' > "$S/late.txt"
out=$(hook stop)
R5=$(ls -t "$T/state/dogfood"/s1.turn-*.txt | head -1)
# decision 185: a foreground call open heads its interval, the background
# command beside it a note (decision 111 gave the head to the background)
grep -A2 '^Bash: cat README   (a background command was also running: Bash: make watch)$' "$R5" \
    | grep -q '  A watch.out' || fail "the open call not heading its interval, the background noted: $(cat "$R5")"
grep -A2 '^a background command may have written these: Bash: make watch$' "$R5" | grep -q '  M watch.out' \
    || fail "a write between calls while it ran is not said to be maybe its"
grep -A2 '^Bash: edit f$' "$R5" | grep -q '  A src/f.c' || fail "after its end, a call is not credited: $(cat "$R5")"
grep -A2 '^a background command may have written these: Bash: long build$' "$R5" | grep -q '  A late.txt' \
    || fail "a command moved to the background at its timeout is not seen: $(cat "$R5")"
hook pre t24 Bash "after"; printf 'h\n' > "$S/src/h.c"; hook post t24 Bash
out=$(hook stop)
R6=$(ls -t "$T/state/dogfood"/s1.turn-*.txt | head -1)
grep -A2 '^Bash: after$' "$R6" | grep -q '  A src/h.c' && ! grep -q 'background command' "$R6" \
    || fail "a background command whose output cannot be found outlived the stop: $(cat "$R6")"
# One number per call: a cut background command is named by every section it
# overlaps, and is one entry in "the calls in full" (since-7412: [3] [5] [7]
# [9] were one command).
numbered='"session_id":"s1","tool_use_id":"t90","tool_name":"Bash","tool_input":{"command":"make watch '$(printf '%070d' 0)'","run_in_background":true}'
raw pre "{$numbered}"
sleep 60 > "$T/tasks/bgt90.output" & held=$!
raw post "{$numbered,\"tool_response\":{\"backgroundTaskId\":\"bgt90\"}}"
hook pre t91 Bash "first"; printf 'i\n' > "$S/src/num1.c"; hook post t91 Bash
hook pre t92 Bash "second"; printf 'j\n' > "$S/src/num2.c"; hook post t92 Bash
printf 'k\n' > "$S/src/num3.c"
kill $held; wait $held 2>/dev/null || :
out=$(hook stop)
RN=$(ls -t "$T/state/dogfood"/s1.turn-*.txt | head -1)
[ "$(grep -c '^Bash: \(first\|second\)   (a background command was also running: Bash: make watch 0*…)   \[1\]$' "$RN")" = 2 ] \
    || fail "a call beside two others does not keep its number: $(cat "$RN")"
grep -q '^a background command may have written these: Bash: make watch 0*…   \[1\]$' "$RN" \
    || fail "a call in its own section does not keep its number: $(cat "$RN")"
[ "$(grep -c '^  \[[0-9]*\] Bash: make watch' "$RN")" = 1 ] && ! grep -q '^  \[2\]' "$RN" \
    || fail "a call is listed more than once in full: $(cat "$RN")"
# A long-running watcher that writes nothing (gh pr checks --watch), and the
# turn's real edits made while it runs (turn-3803, decision 185): each edit
# under its own call, the watcher a note; the Stop line names each call once.
wcall='"session_id":"s1","tool_use_id":"t25","tool_name":"Bash","tool_input":{"command":"watch ci","run_in_background":true}'
raw pre "{$wcall}"
sleep 60 > "$T/tasks/bgt25.output" & held=$!
raw post "{$wcall,\"tool_response\":{\"backgroundTaskId\":\"bgt25\"}}"
hook pre t26 Bash "edit k"; printf 'k\n' > "$S/src/k.c"; hook post t26 Bash
hook pre t27 Bash "edit l"; printf 'l\n' > "$S/src/l.c"; hook post t27 Bash
hook pre t28 Bash "edit k"; printf 'k2\n' >> "$S/src/k.c"; hook post t28 Bash   # the same label again
out=$(hook stop)
kill $held; wait $held 2>/dev/null || :
R11=$(ls -t "$T/state/dogfood"/s1.turn-*.txt | head -1)
grep -A1 '^Bash: edit k   (a background command was also running: Bash: watch ci)$' "$R11" | grep -q '  A src/k.c' \
    || fail "an edit made while a watcher ran not under its call: $(cat "$R11")"
grep -A1 '^Bash: edit l   (a background command was also running: Bash: watch ci)$' "$R11" | grep -q '  A src/l.c' \
    || fail "the second edit not under its call: $(cat "$R11")"
! grep -q '^a background command may have written these' "$R11" || fail "the watcher credited with the edits: $(cat "$R11")"
printf '%s' "$out" | jq -e '.systemMessage | test("[(]Bash: edit k; Bash: edit l[)]")' >/dev/null \
    || fail "the Stop line does not name each call once: $out"

hook end
done_receipt s1 || fail "the session receipt did not finish"
[ -f "$T/state/dogfood/s1.receipt.txt" ] || fail "no session receipt"
ls "$T/notes"/*-s1.md >/dev/null 2>&1 || fail "a test file changed, but the receipt was not kept"
grep -q 'Kept because: a test file changed' "$T"/notes/*-s1.md || fail "kept for the wrong reason"
# A whole directory added folds to one line; a setuid file, a test file
# and a finding git made below it stay listed (decision 116). The headline
# counts paths, and changes across calls when they differ (decision 117).
hook start
hook pre t30 Bash "unpack"
mkdir -p "$S/pkg/lib/deep" "$S/pkg/tests" "$S/pkg/.git/refs/heads"
for i in 1 2 3 4 5; do printf '%s\n' "$i" > "$S/pkg/lib/deep/f$i.txt"; done
printf 'x\n' > "$S/pkg/tool"; chmod 4755 "$S/pkg/tool"
printf 'def test_y(): assert 1\n' > "$S/pkg/tests/test_y.py"
printf '%s\n' "$H" > "$S/pkg/.git/refs/heads/main"
hook post t30 Bash
hook pre t31 Bash "touch"; printf 'again\n' > "$S/pkg/lib/deep/f1.txt"; hook post t31 Bash
out=$(hook stop)
R7=$(ls -t "$T/state/dogfood"/s1.turn-*.txt | head -1)
grep -q '^  A pkg/ and [0-9][0-9,]* entries below it$' "$R7" || fail "a whole added directory not folded: $(cat "$R7")"
grep -q '  A pkg/tool' "$R7" || fail "a setuid file under it was folded: $(cat "$R7")"
grep -q '  A pkg/tests/test_y.py' "$R7" || fail "a test file under it was folded"
grep -q "^  git main now at ${H%????????????????????????????}\$" "$R7" || fail "a git finding under it was folded"   # its event: no evidence it was absent (E12)
! grep -q 'pkg/lib/deep/f2' "$R7" || fail "a plain file under it was listed: $(cat "$R7")"
n=$(jq '[.sections[] | select(.section | startswith("unknown throughout") | not) | .records[] | select(.event == null) | .path] | unique | length' "${R7%.txt}.json")
grep -q "^  $n paths changed ([0-9]* changes across calls)" "$R7" || fail "the headline does not count paths: $(head -2 "$R7")"
printf '%s' "$out" | jq -e --arg n "$n" '.systemMessage | test("^belay: " + $n + " paths changed this turn \\([0-9]+ changes across calls\\)")' >/dev/null \
    || fail "the Stop line does not count paths: $out"

# Never silent (decision 114): a hook that fails is said at the next Stop,
# every Stop while it keeps failing, and no more once it works again.
hook pre t40 Bash "x" </dev/null >/dev/null
BELAY=/nonexistent/belay hook pre t41 Bash "y"
out=$(hook stop)
printf '%s' "$out" | jq -e '.systemMessage | test("^belay: hooks failing: pre: belay mark failed")' >/dev/null \
    || fail "a failed mark was not said at the Stop: $out"
out=$(hook stop)
printf '%s' "$out" | jq -e '.systemMessage | test("hooks failing") | not' >/dev/null \
    || fail "a failure said again after it stopped: $out"
for k in 1 2; do
    out=$(BELAY=/nonexistent/belay hook stop)
    printf '%s' "$out" | jq -e '.systemMessage | test("^belay: hooks failing: stop: belay mark failed")' >/dev/null \
        || fail "a lasting failure was not said at Stop $k: $out"
done
mkdir -p "$T/broken" && cp "$HOOK" "$T/broken/" && echo 'raise SystemExit(3)' > "$T/broken/receipt.py"
out=$(jq -cn '{session_id:"s1"}' | "$T/broken/belay-dogfood" stop)
printf '%s' "$out" | jq -e '.systemMessage | test("hooks failing: stop: the turn.s receipt failed")' >/dev/null \
    || fail "a failed receipt was not said: $out"
mkdir -p "$T/nojq" && for c in date cat mkdir chmod tr sed head wc mv rm dirname cut; do ln -sf "$(command -v $c)" "$T/nojq/$c"; done
out=$(printf '{}' | PATH="$T/nojq" "$HOOK" stop)
printf '%s' "$out" | grep -q '"systemMessage":"belay: hooks failing: stop: jq not found' || fail "a missing jq was not said: $out"

# A hook that failed (decision 122): the calls around it were never seen,
# so what changed then is unattributed -- never "between tool calls", never
# background writing.
hook pre t60 Bash "seen"; printf 'a\n' > "$S/seen.txt"; hook post t60 Bash
BELAY=/nonexistent/belay hook pre t61 Bash "unseen"
printf 'b\n' > "$S/unseen.txt"
hook post t61 Bash
out=$(hook stop)
R8=$(ls -t "$T/state/dogfood"/s1.turn-*.txt | head -1)
grep -A3 "^hooks were inactive; these changes are unattributed$" "$R8" | grep -q '  A unseen.txt' \
    || fail "changes around a failed hook were not unattributed: $(cat "$R8")"
grep -A2 '^Bash: seen$' "$R8" | grep -q '  A seen.txt' || fail "the call before the failure lost its change: $(cat "$R8")"
! grep -q 'background writers\|^between tool calls' "$R8" || fail "a failed hook's gap read as background writing: $(cat "$R8")"
printf '%s' "$out" | jq -e '.systemMessage | test("^belay: hooks failing: pre: belay mark failed")' >/dev/null \
    || fail "the failure was not said with the receipt: $out"

# The turn at a glance (decisions 125, 127, 128): a summary before any
# section -- edited with line counts, files added and removed, git,
# packages, privilege, build output, unknown; a file touched with its
# content unchanged folds, a mode change never does; a long command shows
# ten lines and counts the rest, the whole of it in the JSON.
hook pre t80 Bash "glance"
printf 'x\ny\nz\n' >> "$S/src/a.c"
mkdir -p "$S/newpkg" "$S/build" "$S/venv/lib/python3.12/site-packages/foo-1.0.dist-info"
printf '1\n' > "$S/newpkg/one.txt"; printf '2\n' > "$S/newpkg/two.txt"; printf 'n\n' > "$S/src/new1.c"
for i in 1 2 3 4 5; do printf '%s\n' "$i" > "$S/src/m$i.c"; done
mkdir -p "$S/src/__pycache__"; printf 'p' > "$S/src/__pycache__/a.cpython-312.pyc"; printf 'q' > "$S/stray.pyc"
rm "$S/src/b.c"
chmod 4755 "$S/src/c.c"
printf 'o' > "$S/build/out.o"
touch -m -d '2002-02-02' "$S/src/d.c"
cp -p "$S/src/e.c" "$S/src/e.tmp" && mv "$S/src/e.tmp" "$S/src/e.c"     # the same bytes, a new inode
mkdir "$S/keepdir.new" && rmdir "$S/keepdir" && mv "$S/keepdir.new" "$S/keepdir"   # a directory: a new inode only
printf '%s\n' "$H" > "$S/.git/refs/heads/feature"
printf 'Name: foo\nVersion: 1.0\n' > "$S/venv/lib/python3.12/site-packages/foo-1.0.dist-info/METADATA"
printf 'foo-1.0.dist-info/METADATA,,\n' > "$S/venv/lib/python3.12/site-packages/foo-1.0.dist-info/RECORD"
hook post t80 Bash
fifteen=$(seq 1 15 | sed 's/^/echo line /')
hook pre t81 Bash "$fifteen"; printf 'q\n' > "$S/src/q.c"; hook post t81 Bash
out=$(hook stop)
R10=$(ls -t "$T/state/dogfood"/s1.turn-*.txt | head -1)
[ "$(sed -n 4p "$R10")" = "summary" ] || fail "no summary before the sections: $(head -6 "$R10")"
sum=$(sed -n '/^summary$/,/^$/p' "$R10")
n=$(printf '%s\n' "$sum" | grep -c '^  ')
[ "$n" -ge 3 ] && [ "$n" -le 8 ] || fail "a summary of $n lines: $sum"
printf '%s\n' "$sum" | grep -q '^  edited     .*src/a\.c +3 -0' || fail "the edit's line counts not summarised: $sum"
printf '%s\n' "$sum" | grep -q '^  files      added [0-9]*: .*newpkg/ (+2).*; removed 1: src/b\.c' || fail "added and removed not summarised: $sum"
printf '%s\n' "$sum" | grep -q '^  files      added [0-9]*: [^;]* (and [0-9]* more);' || fail "a long list not cut with a count: $sum"
printf '%s\n' "$sum" | grep -q "^  git        .*feature now at ${H%????????????????????????????}\$" || fail "git not summarised: $sum"   # git's event (E12)
printf '%s\n' "$sum" | grep -q '^  packages   pip installed foo 1\.0' || fail "the package not summarised: $sum"
printf '%s\n' "$sum" | grep -q '^  privilege  .*src/c\.c' || fail "the setuid bit not summarised: $sum"
printf '%s\n' "$sum" | grep -q '^  ignored    2 under build/; 3 compiled Python$' || fail "build output not counted: $sum"
grep -A30 '^Bash: glance$' "$R10" | grep -q '^  git-ignored: 2 changes under build/$' || fail "git-ignored paths not folded: $(cat "$R10")"
! printf '%s\n' "$sum" | grep -q 'build/ (+' || fail "build/ listed as an added directory: $sum"
! printf '%s\n' "$sum" | grep -q 'pyc\|__pycache__' || fail "compiled Python listed as edits: $sum"
grep -A30 '^Bash: glance$' "$R10" | grep -q '^  compiled Python: 3 changes (__pycache__/, \*\.pyc)$' || fail "compiled Python not folded: $(cat "$R10")"
printf '%s\n' "$sum" | grep -q '^  unknown    .*locked' || fail "the unknown not summarised: $sum"
grep -A20 '^Bash: glance$' "$R10" | grep -q '^  ~ 1 file touched, content unchanged   \[t1\]$' || fail "an mtime-only change not folded: $(cat "$R10")"
# replaced with identical content -- a branch switch's rewrite (decision 177): folded apart, named
grep -A20 '^Bash: glance$' "$R10" | grep -q '^  ~ 2 entries replaced with identical content   \[t2\]$' \
    || fail "an identical replacement not folded: $(cat "$R10")"
! grep -q '^  ~ src/e\.c \|^  ~ keepdir ' "$R10" || fail "an identical replacement listed line by line: $(cat "$R10")"
grep -A1 '^the paths with content unchanged$' "$R10" | grep -q '^  \[t1\] src/d\.c$' || fail "the touched file not in the detail"
sed -n '/^  \[t2\] /,$p' "$R10" | grep -q 'keepdir$' && sed -n '/^  \[t2\] /,$p' "$R10" | grep -q 'src/e\.c$' \
    || fail "the replaced paths not in the detail: $(cat "$R10")"
grep -q '^  ~ src/c\.c   mode' "$R10" || fail "a mode change was folded with the touched files: $(cat "$R10")"
grep -q '^      echo line 10$' "$R10" && ! grep -q '^      echo line 11$' "$R10" && grep -q '^      … 5 more lines$' "$R10" \
    || fail "a long command not shown as ten lines and a count: $(cat "$R10")"
jq -e 'any(.sections[].calls[]; test("echo line 15$"))' "${R10%.txt}.json" >/dev/null || fail "the JSON lost the whole command"

# Lost receipts are loud (decision 143). The session receipt is made
# detached: the end hook returns at once, however long the receipt takes,
# and the receipt still arrives. A mark whose maker is gone -- a session's or
# a turn's receipt killed by a hook's timeout -- is said at the next Stop, by
# any session's hook, once; a "starting" mark only after a minute.
mkdir -p "$T/slow" && cp "$HOOK" "$T/slow/"
printf 'import runpy, sys, time\ntime.sleep(3)\nsys.argv[0] = "%s"\nrunpy.run_path("%s", run_name="__main__")\n' \
    "$PWD/scripts/dogfood/receipt.py" "$PWD/scripts/dogfood/receipt.py" > "$T/slow/receipt.py"
slow() { jq -cn --arg t "${2:-}" '{session_id:"s5", tool_use_id:$t, tool_name:"Bash", tool_input:{command:"x"}}' | "$T/slow/belay-dogfood" "$1"; }
slow start; slow pre t90; printf 's\n' > "$S/slow.txt"; slow post t90
t0=$(date +%s); slow end; t1=$(date +%s)
[ $((t1 - t0)) -lt 2 ] || fail "the end hook waited for its receipt ($((t1 - t0)) s)"
[ -e "$T/state/dogfood/s5.receipt-running.session" ] || fail "no mark while the session receipt is made"
sleep 1; hook pre t89 Bash "while it is made"; hook post t89 Bash      # its maker alive: not lost
done_receipt s5 && [ -f "$T/state/dogfood/s5.receipt.txt" ] || fail "the detached session receipt never arrived"
sh -c 'exit 0' & dead=$!; wait $dead
printf '%s %s session\n' "$dead" "$(date +%s)000000000" > "$T/state/dogfood/ghost.receipt-running.session"
printf '%s %s turn\n' "$dead" "$(date +%s)000000000" > "$T/state/dogfood/ghost2.receipt-running.turn"
printf 'starting %s session\n' "$(date +%s)000000000" > "$T/state/dogfood/young.receipt-running.session"
printf 'starting %s session\n' "$(( $(date +%s) - 120 ))000000000" > "$T/state/dogfood/old.receipt-running.session"
hook pre t91 Bash "after"
out=$(hook stop)
printf '%s' "$out" | jq -e '.systemMessage | test("^belay: hooks failing: pre: the (session|turn) receipt of session [a-z0-9]+ was lost: begun [0-9:]+ UTC and never finished") and test("and 2 more since the last stop")' >/dev/null \
    || fail "the lost receipts not said at the Stop: $out"
for w in "session receipt of session ghost was lost" "turn receipt of session ghost2 was lost" "session receipt of session old was lost"; do
    grep -qF "$w" "$T/state/dogfood/failures.log" || fail "a lost receipt not kept ($w)"
done
! printf '%s' "$out" | grep -q 'young' || fail "a receipt still starting was called lost: $out"
! grep -q 'session s5 was lost' "$T/state/dogfood/failures.log" || fail "a receipt still being made was called lost"
[ -e "$T/state/dogfood/young.receipt-running.session" ] || fail "a receipt still starting lost its mark"
out=$(hook stop)
! printf '%s' "$out" | grep -q 'was lost' || fail "a lost receipt said twice: $out"
! ls "$T/state/dogfood"/s1.receipt-running.* >/dev/null 2>&1 || fail "a finished turn receipt left its mark"
rm -f "$T/state/dogfood/young.receipt-running.session"

# A receipt that succeeds and says nothing is a failure said at this Stop,
# never a Stop without a line (decision 156).
mkdir -p "$T/mute" && cp "$HOOK" "$T/mute/" && printf 'pass\n' > "$T/mute/receipt.py"
out=$(jq -cn '{session_id:"s6"}' | "$T/mute/belay-dogfood" stop)
printf '%s' "$out" | jq -e '.systemMessage | test("^belay: hooks failing: stop: the turn.s receipt gave no line")' >/dev/null \
    || fail "a receipt with no line made a silent Stop: $out"
# a log with no checkpoint at all (every mark failed) still gives a line
printf '{"event":"error","during":"stop","message":"x"}\n' > "$T/nocp.jsonl"
out=$(python3 -I scripts/dogfood/receipt.py turn "$T/nocp.jsonl" "$BELAY" "$S" "$T/state/dogfood")
[ "$out" = "belay: no checkpoint recorded in this session, so no receipt this turn" ] \
    || fail "a turn with no checkpoint said: $out"

# install.sh (decision 115): the settings in a file, one line printed that
# merges them into settings.json after a backup of its own -- other hooks
# and keys kept, an earlier belay hook replaced, twice the same as once. A
# script that no longer matches its checksum is said at every Stop (114).
FH=$T/home; mkdir -p "$FH/.claude"
printf '%s' '{"theme":"dark","hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"other-hook"}]},{"hooks":[{"type":"command","command":"cd / && /old/belay-dogfood pre"}]}]}}' > "$FH/.claude/settings.json"
m=$(HOME=$FH sh scripts/dogfood/install.sh "$BELAY" "$S" 2>/dev/null)
[ "$(printf '%s\n' "$m" | wc -l)" = 1 ] || fail "install.sh printed more than the merge command: $m"
SH=$FH/.local/share/belay/dogfood/settings-hooks.json
jq -e '.hooks | keys == ["PostToolBatch","PostToolUse","PostToolUseFailure","PreToolUse","SessionEnd","SessionStart","Stop","UserPromptSubmit"]' "$SH" >/dev/null || fail "no settings file"
sh -c "$m" >/dev/null && sh -c "$m" >/dev/null || fail "the merge command failed"
jq -e '.theme == "dark" and ([.hooks.PreToolUse[].hooks[].command] | (index("other-hook") != null)
        and (map(select(test("belay-dogfood"))) | length == 1) and (map(select(test("/old/"))) | length == 0))' \
    "$FH/.claude/settings.json" >/dev/null || fail "the merge lost or doubled a hook: $(cat "$FH/.claude/settings.json")"
[ "$(ls "$FH/.claude"/settings.json.bak-* | wc -l)" = 2 ] || fail "each merge does not keep a backup of its own"
grep -q 'other-hook' "$(ls "$FH/.claude"/settings.json.bak-* | head -1)" && ! grep -q 'belay-dogfood pre"' "$(ls "$FH/.claude"/settings.json.bak-* | head -1)" \
    || ! grep -q "$FH/.local" "$(ls "$FH/.claude"/settings.json.bak-* | head -1)" || fail "the first backup is not the settings as they were"
stop=$(jq -r '.hooks.Stop[0].hooks[0].command' "$SH")
out=$(jq -cn '{session_id:"s1"}' | sh -c "$stop")
! printf '%s' "$out" | grep -q 'inactive' || fail "the installed Stop hook is inactive: $out"
echo '#' >> "$FH/.local/share/belay/dogfood/receipt.py"
for k in 1 2; do
    out=$(jq -cn '{session_id:"s1"}' | sh -c "$stop")
    printf '%s' "$out" | jq -e '.systemMessage | test("^belay: hooks inactive: checksum mismatch: .*/receipt.py -- run scripts/dogfood/install.sh$")' >/dev/null \
        || fail "a checksum mismatch was not said at Stop $k: $out"
done
# Inactive hooks are recorded at every event, and once installed again the
# receipt says what changed meanwhile is unattributed (decision 122).
run_cmd() {  # run_cmd EVENT tool_use_id summary -- the installed command for EVENT
    c=$(jq -r --arg e "$1" '.hooks[$e][0].hooks[0].command' "$SH")
    jq -cn --arg t "$2" --arg s "$3" '{session_id:"s3", tool_use_id:$t, tool_name:"Bash", tool_input:{command:$s}}' | sh -c "$c"
}
run_cmd PreToolUse t71 "while inactive" >/dev/null
printf 'd\n' > "$S/while-inactive.txt"
run_cmd PostToolUse t71 "while inactive" >/dev/null
grep -q 'pre: checksum mismatch (hooks inactive)' "$T/state/dogfood/failing" || fail "an inactive pre hook left no record"
HOME=$FH sh scripts/dogfood/install.sh "$BELAY" "$S" >/dev/null 2>&1
SH=$FH/.local/share/belay/dogfood/settings-hooks.json
run_cmd SessionStart "" "" >/dev/null
run_cmd PreToolUse t72 "before" >/dev/null; printf 'c\n' > "$S/before-gap.txt"; run_cmd PostToolUse t72 "before" >/dev/null
echo '#' >> "$FH/.local/share/belay/dogfood/receipt.py"
run_cmd PreToolUse t73 "while inactive" >/dev/null
printf 'e\n' > "$S/gap.txt"
run_cmd PostToolUse t73 "while inactive" >/dev/null
HOME=$FH sh scripts/dogfood/install.sh "$BELAY" "$S" >/dev/null 2>&1
run_cmd PreToolUse t74 "after" >/dev/null; printf 'f\n' > "$S/after-gap.txt"; run_cmd PostToolUse t74 "after" >/dev/null
out=$(run_cmd Stop "" "")
R9=$(ls -t "$T/state/dogfood"/s3.turn-*.txt | head -1)
grep -A3 "^hooks were inactive; these changes are unattributed$" "$R9" | grep -q '  A gap.txt' \
    || fail "changes made while the hooks were inactive were not unattributed: $(cat "$R9")"
grep -A2 '^Bash: before$' "$R9" | grep -q '  A before-gap.txt' && grep -A2 '^Bash: after$' "$R9" | grep -q '  A after-gap.txt' \
    || fail "the calls around the gap lost their changes: $(cat "$R9")"
! grep -q 'background writers\|^between tool calls' "$R9" || fail "an inactive gap read as background writing: $(cat "$R9")"
printf '%s' "$out" | jq -e '.systemMessage | test("^belay: hooks failing: [a-z]+: checksum mismatch \\(hooks inactive\\)")' >/dev/null \
    || fail "the first good Stop did not say the hooks had been inactive: $out"
# A BSD date (decision 131): macOS and the BSDs print %N as a literal N and
# have no -d. The hooks' times stay integer nanoseconds, the turn is seen
# and attributed as anywhere, and a lost receipt's time is still said.
BD=$T/bsd-date; mkdir -p "$BD" "$T/bsd-state" && chmod 700 "$T/bsd-state"
cat > "$BD/date" <<EOF
#!/bin/sh
for a; do case \$a in -d*|--date*) echo "date: illegal option -- d" >&2; exit 1 ;; esac; done
for a; do shift; case \$a in +*%N*) a=\$(printf '%s' "\$a" | sed 's/%N/N/g') ;; esac; set -- "\$@" "\$a"; done
exec '$(command -v date)' "\$@"
EOF
chmod +x "$BD/date"
case $(PATH="$BD:$PATH" date +%s%N) in *N) ;; *) fail "the fake BSD date has %N" ;; esac
! PATH="$BD:$PATH" date -u -d @0 +%H >/dev/null 2>&1 || fail "the fake BSD date takes -d"
# install.sh's commands record an inactive hook with the same clock.
echo '#' >> "$FH/.local/share/belay/dogfood/receipt.py"
(PATH="$BD:$PATH"; run_cmd PreToolUse t99 "inactive, BSD date" >/dev/null)
tail -1 "$T/state/dogfood/failing" | grep -q '^[0-9]\{19\}	pre: checksum mismatch (hooks inactive)$' \
    || fail "under a BSD date, an inactive hook's record has no integer time: $(tail -1 "$T/state/dogfood/failing")"
HOME=$FH sh scripts/dogfood/install.sh "$BELAY" "$S" >/dev/null 2>&1
bsd() {  # bsd EVENT [tool_use_id summary]: a hook of session b1, under the BSD date
    jq -cn --arg t "${2:-}" --arg s "${3:-}" '{session_id:"b1", tool_use_id:$t, tool_name:"Bash", tool_input:{command:$s}}' \
        | PATH="$BD:$PATH" BELAY_STATE_DIR="$T/bsd-state" "$HOOK" "$1"
}
BL=$T/bsd-state/dogfood/b1.jsonl
bsd start || :
bsd pre t100 "write z" || :; printf 'z\n' > "$S/src/z.c"; bsd post t100 || :
out=$(bsd stop) || :
! grep -q N "$BL" || fail "a BSD date's literal N in the log: $(cat "$BL")"
jq -se 'length == 4 and all(.[]; (.t0 | type == "number" and . == floor and . > 1e18) and (.t1 | type == "number" and . == floor) and .t1 >= .t0)' "$BL" >/dev/null \
    || fail "the log's times under a BSD date are not integer nanoseconds: $(cat "$BL")"
printf '%s' "$out" | jq -e '.systemMessage | test("^belay: 1 path changed this turn")' >/dev/null \
    || fail "under a BSD date, the Stop line does not report the change: $out"
RB=$(ls -t "$T/bsd-state/dogfood"/b1.turn-*.txt 2>/dev/null | head -1)
[ -n "$RB" ] && grep -A2 '^Bash: write z$' "$RB" | grep -q '  A src/z\.c' \
    || fail "under a BSD date, the change is not under its call: $(cat "$RB" 2>/dev/null)"
sh -c 'exit 0' & dead=$!; wait $dead
printf '%s 1793712345123456789 turn\n' "$dead" > "$T/bsd-state/dogfood/bghost.receipt-running.turn"
out=$(bsd stop) || :
printf '%s' "$out" | jq -e '.systemMessage | test("receipt of session bghost was lost: begun 13:25:45 UTC")' >/dev/null \
    || fail "under a BSD date, a lost receipt's time is not said: $out"
# A symlinked TMPDIR (a zeroshot trial, 2026-11-04): the output file is found
# through the link, under Claude Code's default tasks directory, while
# /proc/PID/fd shows its resolved path. It must still be seen open: the
# command running, noted beside the call, not ended at the next hook. Last,
# with a state of its own: its writes are no other session's.
mkdir -p "$T/tmp-real" "$T/sym-state" && chmod 700 "$T/sym-state" && ln -s "$T/tmp-real" "$T/tmp-link"
YT="$T/tmp-link/claude-$(id -u)/proj/y1/tasks"; mkdir -p "$YT"
sym() { (unset BELAY_DOGFOOD_TASKS; TMPDIR="$T/tmp-link" BELAY_STATE_DIR="$T/sym-state"; export TMPDIR BELAY_STATE_DIR; printf '%s' "$2" | "$HOOK" "$1"); }
ycall='"session_id":"y1","tool_use_id":"t30","tool_name":"Bash","tool_input":{"command":"make watch","run_in_background":true}'
ycat='"session_id":"y1","tool_use_id":"t31","tool_name":"Bash","tool_input":{"command":"cat README"}'
sym start '{"session_id":"y1"}'
sym pre "{$ycall}"
sleep 60 > "$YT/bgt30.output" & held=$!
sym post "{$ycall,\"tool_response\":{\"backgroundTaskId\":\"bgt30\"}}"
sym pre "{$ycat}"; printf 'y\n' > "$S/sym.out"; sym post "{$ycat}"
out=$(sym stop '{"session_id":"y1"}')
kill $held; wait $held 2>/dev/null || :
RY=$(ls -t "$T/sym-state/dogfood"/y1.turn-*.txt | head -1)
grep -A2 '^Bash: cat README   (a background command was also running: Bash: make watch)$' "$RY" \
    | grep -q '  A sym.out' || fail "under a symlinked TMPDIR, the running background command read as ended: $(cat "$RY")"
# A real repository (2026-11-04): tracked changes first, then untracked ones;
# what git ignores folds by top-level directory; a stash in place folds into
# git's bookkeeping, counted, never silently; and the summary is the turn's
# net result, what a call changed and a later one undid counted as touched
# and restored. An ignored file whose text changed (local.ini) is named, in
# the summary and under its call; a binary rewritten under out/ folds; an
# ignored credentials file (.env) edited is counted, not named. Its own
# repository and state: its writes are no other session's.
G=$T/gitrepo; mkdir -p "$G/src" "$T/git-state" && chmod 700 "$T/git-state"
printf 'out/\n.env\nlocal.ini\n' > "$G/.gitignore"; printf 'z\n' > "$G/src/z.c"; printf 'y\n' > "$G/src/y.c"
printf 'A=1\n' > "$G/.env"; printf 'a=1\n' > "$G/local.ini"; mkdir -p "$G/out/sealed"; printf '\000bin1' > "$G/out/c.bin"
gg() { git -C "$G" -c user.name=t -c user.email=t@t -c commit.gpgSign=false "$@"; }
gg init -q && gg add -A && gg commit -q -m one
gk() {  # gk EVENT [tool_use_id summary]: a hook of session g1, on the repository
    jq -cn --arg t "${2:-}" --arg s "${3:-}" '{session_id:"g1", tool_use_id:$t, tool_name:"Bash", tool_input:{command:$s}}' \
        | BELAY_DOGFOOD_SCOPE="$G" CLAUDE_PROJECT_DIR="$G" BELAY_STATE_DIR="$T/git-state" "$HOOK" "$1"
}
gk start
gk pre t40 "make"
mkdir -p "$G/out/o"; printf 'o\n' > "$G/out/o/a.o"; printf 'o\n' > "$G/out/b.o"
printf 'n\n' > "$G/aaa.txt"; printf 'z2\n' >> "$G/src/z.c"; printf 'y2\n' >> "$G/src/y.c"
printf 'B=2\n' >> "$G/.env"; printf 'b=2\n' >> "$G/local.ini"; printf '\000bin2' > "$G/out/c.bin"
gk post t40
gk pre t41 "stash and pop"; gg stash -q && gg stash pop -q; gk post t41
gk pre t43 "hold"; printf 'h\n' > "$G/out/h.o"; printf 't\n' > "$G/held.txt"; chmod 000 "$G/out/sealed"
exec 8>>"$G/out/h.o" 9>>"$G/held.txt"; gk post t43
exec 8>&- 9>&-; chmod 755 "$G/out/sealed"; gk pre t44 "let go"; gk post t44
gk pre t42 "undo y"; printf 'y\n' > "$G/src/y.c"; gk post t42
out=$(gk stop)
RG=$(ls -t "$T/git-state/dogfood"/g1.turn-*.txt | head -1)
grep -A4 '^Bash: make$' "$RG" | sed -n 2p | grep -q '^  M src/' || fail "a tracked change not listed first: $(cat "$RG")"
grep -A6 '^Bash: make$' "$RG" | grep -q '^  A aaa\.txt' || fail "an untracked file not listed: $(cat "$RG")"
grep -A6 '^Bash: make$' "$RG" | grep -q '^  git-ignored: [0-9]* changes under out/$' && ! grep -q '^  A out/' "$RG" \
    || fail "git-ignored output not folded by its directory: $(cat "$RG")"
grep -A8 '^Bash: stash and pop$' "$RG" | grep -q '^  git bookkeeping: [0-9]* changes\{0,1\} under \.git/ (1 reset in place)$' \
    || fail "a reset in place not counted in git's bookkeeping: $(cat "$RG")"
! grep -q 'by reset$' "$RG" || fail "a reset in place listed as a finding: $(cat "$RG")"
grep -q '^  edited     1: src/z\.c +1 -0; 1 more touched and restored$' "$RG" \
    || fail "the summary is not the turn's net result: $(sed -n '/^summary$/,/^$/p' "$RG")"
grep -A3 '^Bash: undo y$' "$RG" | grep -q '^  M src/y\.c' || fail "a call's own change no longer listed: $(cat "$RG")"
grep -A8 '^Bash: hold$' "$RG" | grep -q '^  git-ignored: 1 unknown under out/ (unreadable 1)$' \
    || fail "an unknown row under an ignored directory not folded with its reason: $(cat "$RG")"
grep -A8 '^Bash: hold$' "$RG" | grep -q '^  ? held\.txt   unknown: writer_open' \
    || fail "an unknown row on an untracked path not named: $(cat "$RG")"
grep -A8 '^Bash: hold$' "$RG" | grep -q '^  ? out/h\.o   (git-ignored)   unknown: writer_open' \
    || fail "an ignored file marked writer_open folded: $(cat "$RG")"
sed -n '/^summary$/,/^$/p' "$RG" | grep -q '^  unknown    .*out/h\.o (writer_open).*1 git-ignored under out/ (unreadable 1)' \
    || fail "the summary folds a marked file, or not an ignored unknown row: $(sed -n '/^summary$/,/^$/p' "$RG")"
grep -q '^  ignored    1 edited: local\.ini +1 -0; [0-9]* under the top directory, out/$' "$RG" \
    || fail "an ignored file's edit not named in the summary, or a binary not folded: $(sed -n '/^summary$/,/^$/p' "$RG")"
grep -A8 '^Bash: make$' "$RG" | grep -q '^  M local\.ini   (git-ignored)   +1 -0 lines' && ! grep -q 'c\.bin' "$RG" \
    || fail "an ignored file's edit not listed by name, or a binary listed: $(cat "$RG")"
# .env is a credentials path: hashed, no copy (V5-A7), so no line counts to
# name it by; its edit is still counted, in the call's fold of the top directory.
grep -A8 '^Bash: make$' "$RG" | grep -q '^  git-ignored: 1 change in the top directory$' && ! grep -q '\.env' "$RG" \
    || fail "a credentials file's edit not counted where it was made, or its name shown: $(cat "$RG")"
# Calls with no post (turn-6124, 2026-11-04). Claude Code 2.1.318 runs
# PreToolUse for a call it then denies, never a post, but lists the call
# in the PostToolBatch that ends its batch: it never ran and must not stay
# open beside every later call of the turn. A call the user interrupts gets
# no post and no batch; the next prompt proves it gone. Session d1, a state
# of its own.
dh() { printf '%s' "$2" | BELAY_STATE_DIR="$T/den-state" "$HOOK" "$1"; }
dc() { printf '{"session_id":"d1","tool_use_id":"%s","tool_name":"Bash","tool_input":{"command":"%s"}}' "$1" "$2"; }
db() { printf '{"session_id":"d1","tool_calls":[%s]}' "$(printf '{"tool_use_id":"%s"},' "$@" | sed 's/,$//')"; }
mkdir -p "$T/den-state" && chmod 700 "$T/den-state"
dh start '{"session_id":"d1"}'
dh pre "$(dc t40 'rm -rf build')"                       # denied: no post
dh pre "$(dc t41 'write w')"; printf 'w\n' > "$S/den-w.c"; dh post "$(dc t41 'write w')"
dh batch "$(db t40 t41)"
dh pre "$(dc t42 'write v')"; printf 'v\n' > "$S/den-v.c"; dh post "$(dc t42 'write v')"
dh batch "$(db t42)"
dh pre "$(dc t43 'long job')"; printf 'q\n' > "$S/den-q.c"   # interrupted: no post, no batch
dh prompt '{"session_id":"d1"}'
dh pre "$(dc t44 'write u')"; printf 'u\n' > "$S/den-u.c"; dh post "$(dc t44 'write u')"
dh batch "$(db t44)"
dh stop '{"session_id":"d1"}' >/dev/null
RD=$(ls -t "$T/den-state/dogfood"/d1.turn-*.txt | head -1)
jq -se '[.[] | select(.event == "batch")] | length == 3 and .[0].tool_use_ids == ["t40","t41"] and (.[0] | has("cp") | not)' \
    "$T/den-state/dogfood/d1.jsonl" >/dev/null || fail "the batches not logged, or with a checkpoint: $(cat "$T/den-state/dogfood/d1.jsonl")"
! grep -q 'concurrent' "$RD" || fail "a call with no post kept open beside later calls: $(cat "$RD")"
for c in "write w:w" "write v:v" "write u:u"; do
    grep -A1 "^Bash: ${c%:*}\$" "$RD" | grep -q "  A den-${c#*:}\.c" || fail "${c%:*} not alone under its call: $(cat "$RD")"
done
grep -A1 '^Bash: long job   (cancelled)$' "$RD" | grep -q '  A den-q\.c' || fail "the interrupted call lost its change: $(cat "$RD")"
! grep -q 'rm -rf build' "$RD" || fail "the denied call, which ran nothing, has changes: $(cat "$RD")"
# A branch switch, against real git: what it wrote is its line, not edits and
# removals (since-7412: 7 "edits" and 2 "removals" were one checkout); what
# it didn't write, or can't be shown to have, stays listed.
C=$T/co; mkdir -p "$C" "$T/co-state" && chmod 700 "$T/co-state"
cg() { git -C "$C" -c user.name=t -c user.email=t@t -c commit.gpgSign=false "$@"; }
ch() {  # ch EVENT TID COMMAND
    jq -cn --arg tid "${2:-}" --arg s "${3:-}" '{session_id:"c1", tool_use_id:$tid, tool_name:"Bash", tool_input:{command:$s}}' \
        | BELAY_DOGFOOD_SCOPE="$C" BELAY_STATE_DIR="$T/co-state" CLAUDE_PROJECT_DIR="$C" "$HOOK" "$1"
}
coreceipt() { sleep 1; ch stop >/dev/null; ls -t "$T/co-state/dogfood"/c1.turn-*.txt | head -1; }
cg init -q -b main .
printf '* text=auto\n*.crlf text eol=crlf\n*.up filter=up\n' > "$C/.gitattributes"
cg config filter.up.smudge 'tr a-z A-Z'; cg config filter.up.clean 'tr A-Z a-z'
printf 'a\n' > "$C/same.txt"; printf 'one\n' > "$C/both.txt"; printf 'one\n' > "$C/eol.crlf"; printf 'one\n' > "$C/driven.up"
ln -s same.txt "$C/link"; cg add -A; cg commit -qm one
cg checkout -q -b side
printf 'two\n' >> "$C/both.txt"; printf 'two\n' >> "$C/eol.crlf"; printf 'two\n' >> "$C/driven.up"
printf 'new\n' > "$C/side-only.txt"; rm "$C/link"; ln -s both.txt "$C/link"; cg add -A; cg commit -qm two
rm "$C/eol.crlf"; cg checkout -q -- eol.crlf      # as git writes it: CRLF, what printf above did not
ch start >/dev/null 2>&1 || :
ch pre c1 "git checkout main"; cg checkout -q main 2>/dev/null; ch post c1
RC=$(coreceipt)
grep -q '^  git        switched side -> main: 2 files now match main, 1 exists only on side' "$RC" \
    || fail "the summary doesn't say what the switch did: $(cat "$RC")"
grep -q '^  git switched side -> main: 2 files now match main, 1 exists only on side   \[c1\]$' "$RC" \
    || fail "the call doesn't say what the switch did: $(cat "$RC")"
! grep -q '  [MD] both\.txt\|  [MD] eol\.crlf\|  D side-only\.txt\|edited .*both\|removed .*side-only' "$RC" \
    || fail "what the switch wrote is listed as edits: $(cat "$RC")"
grep -q '^  \[c1\] = both\.txt$' "$RC" && grep -q '^       = eol\.crlf$' "$RC" && grep -q '^       - side-only\.txt$' "$RC" \
    || fail "the files of the switch aren't named: $(cat "$RC")"
grep -q '  M driven\.up' "$RC" || fail "a file with a filter driver left the list: $(cat "$RC")"
grep -q ' link' "$RC" || fail "a symlink left the list: $(cat "$RC")"
ch pre c2 "git checkout side, then an edit"; cg checkout -q side 2>/dev/null; printf 'mine\n' >> "$C/both.txt"; ch post c2
RC=$(coreceipt)
grep -q '  M both\.txt' "$RC" || fail "an edit after a switch left the list: $(cat "$RC")"
grep -q 'edited .*both\.txt' "$RC" || fail "an edit after a switch left the summary: $(cat "$RC")"
grep -q 'switched main -> side: 2 files now match side' "$RC" || fail "the rest of the switch isn't said: $(cat "$RC")"
ch pre c3 "git checkout -f main"; cg checkout -q -f main 2>/dev/null; ch post c3
RC=$(coreceipt)
grep -q '  M both\.txt' "$RC" || fail "uncommitted work a forced checkout dropped left the list: $(cat "$RC")"
ch pre c4 "edit and commit"; printf 'three\n' >> "$C/same.txt"; cg add -A; cg commit -qm three; ch post c4
RC=$(coreceipt)
grep -q '  M same\.txt' "$RC" && ! grep -q 'switched' "$RC" || fail "a commit was taken for a switch: $(cat "$RC")"
# Reflog times are whole seconds: two switches a moment apart are told apart by
# their ends, and a detached HEAD's ends are commits.
ch pre c5 "git checkout side"; cg checkout -q side 2>/dev/null; ch post c5
ch pre c6 "git checkout main"; cg checkout -q main 2>/dev/null; ch post c6
RC=$(coreceipt)
grep -q 'switched main -> side: 4 files now match side$\|switched main -> side: 4 files now match side   ' "$RC" \
    && grep -q 'switched side -> main: 3 files now match main, 1 exists only on side' "$RC" \
    || fail "two switches a moment apart aren't each explained: $(cat "$RC")"
ch pre c7 "git checkout --detach side"; cg checkout -q --detach side 2>/dev/null; ch post c7
RC=$(coreceipt)
grep -q 'switched main -> [0-9a-f]*: ' "$RC" && ! grep -q '  M both\.txt' "$RC" || fail "a detached HEAD isn't explained: $(cat "$RC")"
# A file only the source has, with uncommitted work in it, is that work lost: listed.
cg checkout -q side 2>/dev/null; printf 'unsaved\n' >> "$C/side-only.txt"
ch pre c8 "git checkout -f main"; cg checkout -q -f main 2>/dev/null; ch post c8
RC=$(coreceipt)
grep -q '  D side-only\.txt' "$RC" || fail "a removed file with uncommitted work left the list: $(cat "$RC")"
# A mode git didn't write is no part of the switch.
ch pre c9 "git checkout side, then chmod"; cg checkout -q side 2>/dev/null; chmod +x "$C/eol.crlf"; ch post c9
RC=$(coreceipt)
grep -q '  M eol\.crlf' "$RC" || fail "a file whose mode the switch didn't set left the list: $(cat "$RC")"
# The daily prune (HK-1, HK-2): detached, at most once a day, never reaching
# what a session not yet ended needs, and skipped by a binary with no prune.
K=$T/kp; KS=$T/kp-state; mkdir -p "$K" "$KS" && chmod 700 "$KS"
kh() {  # kh EVENT [TID COMMAND]
    jq -cn --arg tid "${2:-}" --arg s "${3:-}" '{session_id:"k1", tool_use_id:$tid, tool_name:"Bash", tool_input:{command:$s}}' \
        | BELAY_DOGFOOD_SCOPE="$K" BELAY_STATE_DIR="$KS" CLAUDE_PROJECT_DIR="$K" BELAY_DOGFOOD_KEEP_DAYS=0 "$HOOK" "$1"
}
kbelay() { BELAY_STATE_DIR="$KS" "$BELAY" "$@"; }
pruned() { i=0; while [ $i -lt 50 ] && [ -e "$KS/scopes"/*/checkpoints/"$1" ]; do sleep 0.1; i=$((i + 1)); done; }
printf 'x\n' > "$K/f"
for n in 1 2 3; do kbelay mark --scope "$K" >/dev/null; done      # before the session: no hook names them
kh start >/dev/null 2>&1 || :
kh pre p1 "write"; printf 'y\n' > "$K/f"; kh post p1
first=$(python3 -I scripts/dogfood/receipt.py keep-from "$KS/dogfood")
[ "$first" -gt 3 ] || fail "keep-from isn't the session's first checkpoint: $first"
kh stop >/dev/null; pruned 1
[ ! -e "$KS/scopes"/*/checkpoints/1 ] || fail "the daily prune removed nothing"
[ -e "$KS/scopes"/*/checkpoints/"$first" ] || fail "the daily prune reached what an open session needs"
[ -e "$KS/dogfood/last-prune" ] || fail "the daily prune left no stamp"
kh stop >/dev/null; sleep 1
[ -e "$KS/scopes"/*/checkpoints/"$first" ] || fail "a second prune ran within the day"
# keep-from: an end counts only if nothing came after it.
KF=$T/kf; mkdir -p "$KF"
printf '{"event":"pre","cp":5}\n{"event":"end","cp":6}\n{"event":"pre","cp":9}\n' > "$KF/a.jsonl"
printf '{"event":"pre","cp":2}\n{"event":"end","cp":3}\n' > "$KF/b.jsonl"
[ "$(python3 -I scripts/dogfood/receipt.py keep-from "$KF")" = 9 ] || fail "keep-from: a resumed session or an ended one is wrong"
rm "$KF/a.jsonl"; [ "$(python3 -I scripts/dogfood/receipt.py keep-from "$KF")" = none ] || fail "keep-from: no open session isn't said"
# No answer: no prune, and said at the next Stop.
mkdir -p "$T/kb"; cp "$HOOK" "$T/kb/belay-dogfood"
sed 's/^    if mode == "keep-from":$/    if mode == "keep-from":\n        sys.exit(1)/' scripts/dogfood/receipt.py > "$T/kb/receipt.py"
rm -f "$KS/dogfood/last-prune" "$KS/dogfood/failing"
before=$(ls "$KS/scopes"/*/checkpoints | wc -l)
ks=$(jq -cn '{session_id:"k1", tool_use_id:"", tool_name:"Bash", tool_input:{command:""}}')
printf '%s' "$ks" | BELAY_DOGFOOD_SCOPE="$K" BELAY_STATE_DIR="$KS" CLAUDE_PROJECT_DIR="$K" BELAY_DOGFOOD_KEEP_DAYS=0 "$T/kb/belay-dogfood" stop >/dev/null
i=0; while [ $i -lt 50 ] && [ ! -s "$KS/dogfood/failing" ]; do sleep 0.1; i=$((i + 1)); done
grep -q 'no prune: what open sessions need is unknown' "$KS/dogfood/failing" || fail "a failed keep-from wasn't said"
[ "$(ls "$KS/scopes"/*/checkpoints | wc -l)" -ge "$before" ] && [ -e "$KS/scopes"/*/checkpoints/"$first" ] \
    || fail "a prune ran without knowing what open sessions need"
# A binary with no prune: skipped, and nothing said.
ks=$(jq -cn '{session_id:"k1", tool_use_id:"", tool_name:"Bash", tool_input:{command:""}}')
OLD=$T/old-belay; printf '#!/bin/sh\n[ "$1" = help ] && [ "$2" = prune ] && exit 2\nexec "%s" "$@"\n' "$BELAY" > "$OLD"; chmod +x "$OLD"
rm -f "$KS/dogfood/last-prune" "$KS/dogfood/failing"
printf '%s' "$ks" | BELAY="$OLD" BELAY_DOGFOOD_SCOPE="$K" BELAY_STATE_DIR="$KS" CLAUDE_PROJECT_DIR="$K" "$HOOK" stop >/dev/null; sleep 1
[ ! -e "$KS/dogfood/last-prune" ] && [ ! -s "$KS/dogfood/failing" ] || fail "a binary with no prune wasn't skipped in silence"
echo "dogfood selftest: sequential, concurrent, background, cancelled, quiet turn said, other project, symlinked project, git folded, labels cut, background commands, directories folded, paths counted, failures said, inactive gaps unattributed, summary, touched folded, identical replacements folded, a watcher noted, long commands, git events, compiled Python, lost receipts, install, a BSD date, a symlinked TMPDIR, a real repository, denied and interrupted calls: ok"
