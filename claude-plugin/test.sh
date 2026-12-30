#!/bin/sh
# The Claude Code plugin's wrapper, run as Claude Code runs it: an event as
# its argument, the hook's JSON on standard input. What the lines say is the
# binary's and is tested there (test/test_watch_cli.c); here: that the
# wrapper always exits 0, passes the event and the input through, fetches
# only the pinned binary and runs it only when its sha256 is the pinned one.
#
#   claude-plugin/test.sh BELAY_BINARY
BIN=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
HERE=$(cd "$(dirname "$0")" && pwd)
HOOK=$HERE/hooks/belay-hook
tmp=${TMPDIR:-/tmp}; [ ${#tmp} -le 40 ] || tmp=/tmp         # a Mac's own is long, and a path over 80 characters is shown cut
T=$(mktemp -d "$tmp/belay-plugin.XXXXXX") || exit 1
trap 'rm -rf "$T"' EXIT
fails=0
n=0
# A Mac's sh is bash 3.2, which expands the braces of "$(f "{$S,...}")": the hook's input would come out in pieces
[ -z "$BASH_VERSION" ] || set +B
ok() { n=$((n + 1)); printf 'ok    %s\n' "$1"; }
bad() { n=$((n + 1)); fails=$((fails + 1)); printf 'FAIL  %s\n      want: %s\n      got:  %s\n' "$1" "$2" "$3"; }
is() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "$2" "$3"; fi; }
has() { case $3 in *"$2"*) ok "$1" ;; *) bad "$1" "...$2..." "$3" ;; esac; }
RED=$(printf '\360\237\224\264')

mkdir -p "$T/proj" "$T/state" "$T/home" "$T/data" && chmod 700 "$T/state"
export BELAY_STATE_DIR="$T/state" CLAUDE_PROJECT_DIR="$T/proj" HOME="$T/home" CLAUDE_PLUGIN_DATA="$T/data"
unset CLAUDE_CODE_ENTRYPOINT BELAY_BIN BELAY_PIN BELAY_RELEASE_URL CLAUDE_PLUGIN_OPTION_EVERY_CALL
export BELAY_LINES=all          # a line for each call; as it comes, further down
S='"session_id":"plug-1","cwd":"/nowhere"'
hook() { printf '%s' "$2" | BELAY_BIN=$BIN sh "$HOOK" "$1"; }

# ---- with a binary given: the event and the input go through ----
case $(uname -s) in Linux) reads= ;; *) reads=" · reads by commands are not recorded here" ;; esac
is "a session's start says what it records" "{\"systemMessage\":\"belay: recording $(cd "$T/proj" && pwd -P)$reads\"}" "$(hook start "{$S,\"source\":\"startup\"}")"
hook prompt "{$S,\"prompt\":\"go\"}" >/dev/null
hook pre "{$S,\"tool_use_id\":\"toolu_1\"}" >/dev/null
echo x > "$T/proj/a.txt"
is "a call's change is one line, in the hook's JSON" '{"systemMessage":"belay: 1 change: a.txt added"}' \
   "$(hook post "{$S,\"tool_use_id\":\"toolu_1\"}")"
mkdir -p "$T/proj/.git/hooks" && printf '#!/bin/sh\n' > "$T/proj/.git/hooks/pre-push"
out=$(hook stop "{$S}")
has "what is flagged leads the Stop's lines" "belay: $RED outside tool calls: .git/hooks/pre-push added (git hook)" "$out"
has "and the totals end them, with the receipt's command" 'changed this turn: 1 in 1 tool call, ' "$out"
has "the receipt command is answered by the hook" '{"decision":"block","reason":"belay receipt  ' \
    "$(hook receipt "{$S,\"command_name\":\"belay:receipt\"}")"
has "and the undo command, which here only says what it would do" '{"decision":"block","reason":"belay would undo the call of ' \
    "$(hook undo "{$S,\"command_name\":\"belay:undo\",\"command_args\":\"preview\"}")"

# ---- a turn's own calls; a subagent's call closed at a Stop that does not list it (SM-10, TM-5) ----
P='"prompt_id":"pp-1"'
hook prompt "{$S,$P,\"prompt\":\"again\"}" >/dev/null
hook pre "{$S,\"prompt_id\":\"pp-0\",\"agent_id\":\"ag-1\",\"tool_use_id\":\"toolu_2\"}" >/dev/null
echo y > "$T/proj/own-1.txt"
hook pre "{$S,$P,\"tool_use_id\":\"toolu_3\"}" >/dev/null
echo z > "$T/proj/own-2.txt"
hook post "{$S,$P,\"tool_use_id\":\"toolu_3\"}" >/dev/null
is "a turn's totals count its own calls, and the rest apart" \
   "{\"systemMessage\":\"belay: 1 changed this turn in 1 tool call, and 1 not by its tool calls $(printf '\302\267') full receipt: /belay:receipt\"}" \
   "$(hook stop "{$S,$P,\"background_tasks\":[]}")"
echo w > "$T/proj/own-3.txt"
is "and a subagent's call the Stop did not list as running is closed" \
   '{"systemMessage":"belay: outside tool calls: 1 change: own-3.txt added"}' "$(hook prompt "{$S,\"prompt_id\":\"pp-2\",\"prompt\":\"next\"}")"

# ---- as it comes: nothing at a call that needs no telling, the turn's files at its end, and the option (watch-show.md) ----
asis() (unset BELAY_LINES; hook "$@")
asis prompt "{$S,\"prompt_id\":\"pp-3\",\"prompt\":\"more\"}" >/dev/null
asis pre "{$S,\"prompt_id\":\"pp-3\",\"tool_use_id\":\"toolu_4\"}" >/dev/null
echo q > "$T/proj/own-4.txt"
is "as it comes, a call that made a file is not spoken of" "" "$(asis post "{$S,\"prompt_id\":\"pp-3\",\"tool_use_id\":\"toolu_4\"}")"
is "and the turn's end names it, with the way back" \
   "{\"systemMessage\":\"belay: own-4.txt new $(printf '\302\267') /belay:undo $(printf '\302\267') /belay:receipt\"}" "$(asis stop "{$S,\"prompt_id\":\"pp-3\"}")"
asis pre "{$S,\"prompt_id\":\"pp-3\",\"tool_use_id\":\"toolu_5\"}" >/dev/null
echo q > "$T/proj/own-5.txt"
is "with the plugin's option on, the call has its line" '{"systemMessage":"belay: 1 change: own-5.txt added"}' \
   "$(CLAUDE_PLUGIN_OPTION_EVERY_CALL=true asis post "{$S,\"prompt_id\":\"pp-3\",\"tool_use_id\":\"toolu_5\"}")"

# ---- Codex: the agent goes through, its events are the binary's, its manifest is Claude Code's (codex-hook.md) ----
codex() { printf '%s' "$2" | BELAY_BIN=$BIN sh "$HOOK" "$1" codex; }
C="\"session_id\":\"plug-cx\",\"cwd\":\"$T/proj\",\"turn_id\":\"tt-1\""
codex prompt "{$C,\"prompt\":\"go\"}" >/dev/null
codex pre "{$C,\"tool_name\":\"Bash\",\"tool_use_id\":\"call_1\"}" >/dev/null
echo v > "$T/proj/cx.txt"
codex post "{$C,\"tool_name\":\"Bash\",\"tool_use_id\":\"call_1\"}" >/dev/null
has "a Codex turn ends with Codex's words" 'belay: 1 changed this turn in 1 tool call' "$(codex stop "{$C}")"
has "and its undo is a message" '{"decision":"block","reason":"belay undid the turn of ' "$(codex prompt "{$C,\"turn_id\":\"tt-2\",\"prompt\":\"\$belay:undo\"}")"
is "the change is gone" "" "$(ls "$T/proj/cx.txt" 2>/dev/null)"
is "every event of the Codex hooks is one the binary has" "$("$BIN" hook --help | sed -n 's/.*belay hook codex \([a-z|-]*\).*/\1/p' | tr '|' '\n' | sort)" \
   "$(sed -n 's/.*belay-hook\\" \([a-z-]*\) codex.*/\1/p' "$HERE/hooks/codex.json" | sort)"
for k in version description homepage; do
    is "the two manifests agree: $k" "$(grep "\"$k\"" "$HERE/.claude-plugin/plugin.json" | head -n 1)" "$(grep "\"$k\"" "$HERE/.codex-plugin/plugin.json" | head -n 1)"
done
for k in hooks skills; do
    f=$(sed -n "s/.*\"$k\": \"\.\/\([^\"]*\)\".*/\1/p" "$HERE/.codex-plugin/plugin.json")
    if [ -n "$f" ] && [ -e "$HERE/$f" ]; then ok "the Codex manifest names its $k: $f"; else bad "the Codex manifest names its $k" "a path that is there" "$f"; fi
done

# ---- exit status 0, whatever happens ----
for case in "no argument|" "an unknown event|bogus" "input that is not JSON|pre"; do
    name=${case%%|*}; arg=${case#*|}
    printf 'not json' | BELAY_BIN=$BIN sh "$HOOK" $arg >/dev/null 2>&1
    is "exit 0: $name" 0 $?
done
printf '{}' | BELAY_BIN=/bin/false sh "$HOOK" pre >/dev/null 2>&1; is "exit 0: a binary that fails" 0 $?
printf '{}' | BELAY_BIN="$T/no-such-binary" sh "$HOOK" pre >/dev/null 2>&1; is "exit 0: a binary that is not there" 0 $?

# ---- a binary that cannot run or dies is a line on every event that can show one, never silence (review of #132, 2) ----
printf '#!/bin/sh\nkill -SEGV $$\n' > "$T/crashes" && chmod +x "$T/crashes"
printf '#!/bin/sh\necho not json\nexit 3\n' > "$T/garbage" && chmod +x "$T/garbage"
# never random bytes: what the system cannot run the shell reads as a script, and would do what they happen to say
printf '\177ELF) damaged\n' > "$T/corrupt" && chmod +x "$T/corrupt"
mkdir "$T/adir"
for b in /bin/false "$T/no-such-binary" "$T/crashes" "$T/garbage" "$T/corrupt" "$T/adir"; do
    for ev in start pre post prompt stop; do
        out=$(printf '{%s}' "$S" | BELAY_BIN=$b sh "$HOOK" $ev 2>/dev/null); rc=$?
        is "exit 0: $(basename "$b") at $ev" 0 $rc
        has "and a line says belay did not run: $(basename "$b") at $ev" "{\"systemMessage\":\"belay: $RED not recording: belay could not run" "$out"
        case $out in *'not json'*) bad "what a failed binary printed is not passed on: $ev" "(nothing of it)" "$out" ;; *) ok "what a failed binary printed is not passed on: $ev" ;; esac
    done
    is "at a session's end nothing can be shown: $(basename "$b")" "" "$(printf '{%s}' "$S" | BELAY_BIN=$b sh "$HOOK" end 2>/dev/null)"
done
is "a control character in what is said cannot break the JSON" 1 \
   "$(printf '{%s}' "$S" | BELAY_BIN="$T/no
such	binary" sh "$HOOK" stop 2>/dev/null | wc -l | tr -d ' ')"
printf '{}' | BELAY_BIN=$BIN CLAUDE_PROJECT_DIR=/nonexistent sh "$HOOK" stop >/dev/null 2>&1; is "exit 0: a directory that is not there" 0 $?
has "and a directory that is not there is a line, not silence" "belay: $RED could not record: " \
    "$(printf '{%s}' "$S" | BELAY_BIN=$BIN CLAUDE_PROJECT_DIR=/nonexistent sh "$HOOK" stop)"
case $(grep -c -E '^[[:space:]]*set +-[a-z]*[eu]' "$HOOK") in 0) ok "the wrapper sets neither -e nor -u" ;; *) bad "the wrapper sets neither -e nor -u" 0 "it does" ;; esac

# ---- the pinned binary: fetched once, run only when its sha256 is the pinned one ----
case $(uname -s)-$(uname -m) in
    Linux-x86_64) target=linux-x86_64 ;; Linux-aarch64|Linux-arm64) target=linux-arm64 ;; Darwin-arm64) target=macos-arm64 ;; Darwin-x86_64) target=macos-x86_64 ;;
    MINGW*|MSYS*|CLANGARM64*) target=windows-x86_64.exe ;; *) target= ;;
esac
if [ -n "$target" ]; then
    sum() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }
    mkdir -p "$T/rel/vtest" && cp "$BIN" "$T/rel/vtest/belay-vtest-$target"
    case $target in windows*) rel=file:///$(cygpath -m "$T/rel") ;; *) rel=file://$T/rel ;; esac         # as curl has it there
    pinned() { printf '%s' "$2" | BELAY_PIN="$T/pin" BELAY_RELEASE_URL="$rel" sh "$HOOK" "$1"; }

    printf 'version unreleased\n' > "$T/pin"
    is "an unreleased pin says so at a session's start" "{\"systemMessage\":\"belay: $RED not recording: this plugin names no released belay yet\"}" \
       "$(pinned start "{$S,\"source\":\"startup\"}")"
    is "without a binary a tool call says nothing" "" "$(pinned pre "{$S,\"tool_use_id\":\"t\"}")"
    has "and a turn's end says why again" "belay: $RED not recording: this plugin names no released belay yet" "$(pinned stop "{$S}")"

    printf 'version vtest\n%s %s\n' "$target" 0000000000000000000000000000000000000000000000000000000000000000 > "$T/pin"
    has "a download whose sha256 is not the pinned one is not run" "not the pinned one: not run" "$(pinned start "{$S,\"source\":\"startup\"}")"
    is "and is not kept" "" "$(ls "$T/data/bin" 2>/dev/null)"

    printf 'version vtest\nother-target abc\n' > "$T/pin"
    has "a platform the pin has no binary for is said" "not recording: belay vtest has no binary for " "$(pinned start "{$S,\"source\":\"startup\"}")"

    printf '# a comment\nversion vtest\n%s %s\n' "$target" "$(sum "$BIN")" > "$T/pin"
    is "the pinned binary is fetched at a session's start, and run" "{\"systemMessage\":\"belay: recording $(cd "$T/proj" && pwd -P)$reads\"}" "$(pinned start "{$S,\"source\":\"resume\"}")"
    is "kept under its version" "belay-vtest" "$(ls "$T/data/bin")"
    # sha256sum writes a \ before the sum of a file whose name has one: every path of Windows' own form, as Codex gives it there
    case $target in windows*) mkdir "$T/data2"; back=$(cygpath -w "$T/data2") ;; *) back="$T/da\\ta" ;; esac
    is "fetched into a path with a \\ in it all the same" "{\"systemMessage\":\"belay: recording $(cd "$T/proj" && pwd -P)$reads\"}" "$(CLAUDE_PLUGIN_DATA=$back pinned start "{$S,\"source\":\"resume\"}")"
    is "and kept" "belay-vtest" "$(ls "$back/bin")"
    echo y > "$T/proj/b.txt"
    rm -rf "$T/rel"
    is "and not fetched again" '{"systemMessage":"belay: outside tool calls: 1 change: b.txt added"}' "$(pinned pre "{$S,\"tool_use_id\":\"toolu_2\"}")"
    pinned start "{$S,\"source\":\"startup\"}" >/dev/null 2>&1; is "exit 0: with the release gone and the binary here" 0 $?
    # an event starts the shell and belay, and nothing else: with no program to be found it is the same line
    SH=$(command -v sh); mkdir "$T/none"
    echo y2 > "$T/proj/b2.txt"
    is "an event starts no program but belay" '{"systemMessage":"belay: 1 change: b2.txt added"}' \
       "$(printf '{%s,"tool_use_id":"toolu_2b"}' "$S" | PATH="$T/none" BELAY_PIN="$T/pin" "$SH" "$HOOK" pre 2>&1)"
    # damaged after it was fetched: said, removed, and fetched again at the next start
    mkdir -p "$T/rel/vtest" && cp "$BIN" "$T/rel/vtest/belay-vtest-$target"
    case $target in windows*) head -c 5000 "$BIN" ;; *) cat "$T/corrupt" ;; esac > "$T/data/bin/belay-vtest"       # there only what begins as a program is one to -x
    has "a fetched binary that no longer runs is a line" "belay: $RED not recording: belay could not run" "$(pinned stop "{$S}" 2>/dev/null)"
    is "and it is removed, being no longer the pinned one" "" "$(ls "$T/data/bin")"
    is "the next start fetches it again, and it runs" "{\"systemMessage\":\"belay: recording $(cd "$T/proj" && pwd -P)$reads\"}" "$(pinned start "{$S,\"source\":\"resume\"}" 2>/dev/null)"
    is "kept again" "belay-vtest" "$(ls "$T/data/bin")"
    # cut to nothing (the power went as it was written): a shell runs that as an empty script, and it says all is well
    : > "$T/data/bin/belay-vtest"
    has "an empty one is none: a turn's end says it is not here" "belay's binary is not here yet" "$(pinned stop "{$S}")"
    is "and the next start fetches it" "{\"systemMessage\":\"belay: recording $(cd "$T/proj" && pwd -P)$reads\"}" "$(pinned start "{$S,\"source\":\"resume\"}")"
    echo z > "$T/proj/c.txt"
    has "and records" 'c.txt added' "$(pinned pre "{$S,\"tool_use_id\":\"toolu_3\"}")"
    # the plugin updated while a session is open: the next prompt fetches the new version, and is recorded (TL-19)
    rm -f "$T/data/bin/belay-vtest"
    has "with the binary not there yet, a turn's end says when it comes" "belay's binary is not here yet; it is fetched with the next prompt" "$(pinned stop "{$S}")"
    is "a tool call says nothing" "" "$(pinned pre "{$S,\"tool_use_id\":\"toolu_4\"}")"
    is "and neither fetches it" "" "$(ls "$T/data/bin")"
    pinned prompt "{$S,\"prompt\":\"x\",\"prompt_id\":\"p9\"}" > "$T/said"
    is "the next prompt fetches it, and says nothing of it" "" "$(grep 'not recording' "$T/said")"
    is "it is there" "belay-vtest" "$(ls "$T/data/bin")"
    pinned pre "{$S,\"prompt_id\":\"p9\",\"tool_use_id\":\"toolu_5\"}" >/dev/null; echo z > "$T/proj/d.txt"
    has "and that prompt's calls are recorded" 'd.txt added' "$(pinned post "{$S,\"prompt_id\":\"p9\",\"tool_use_id\":\"toolu_5\"}")"
    # one that cannot be had is asked for once: then the reason, until a session starts
    rm -f "$T/data/bin/belay-vtest"; mv "$T/rel/vtest" "$T/rel/away"
    why="{\"systemMessage\":\"belay: $RED not recording: could not fetch belay vtest; it is tried again when a session starts\"}"
    is "a prompt that cannot fetch it says so" "$why" "$(pinned prompt "{$S,\"prompt\":\"x\"}")"
    mv "$T/rel/away" "$T/rel/vtest"
    is "the next prompt says it without trying" "$why" "$(pinned prompt "{$S,\"prompt\":\"x\"}")"
    is "and the turn's end" "$why" "$(pinned stop "{$S}")"
    is "nothing was fetched" "" "$(ls "$T/data/bin")"
    has "a session's start tries again" "belay: recording " "$(pinned start "{$S,\"source\":\"resume\"}" 2>/dev/null)"
    is "and leaves nothing else of it there" "belay-vtest" "$(ls -A "$T/data/bin" | grep vtest)"
    rm -rf "$T/rel"
    # what is at the binary's path is not a file: said as that, every time, and nothing hangs (re-review, 2 and 3)
    rm -f "$T/data/bin/belay-vtest" && mkdir "$T/data/bin/belay-vtest"
    has "a directory where the binary should be is said to be no file" "is not a file" "$(pinned stop "{$S}" 2>/dev/null)"
    has "and is not called damaged and removed" "is not a file" "$(pinned stop "{$S}" 2>/dev/null)"
    rmdir "$T/data/bin/belay-vtest"
    case $target in windows*) ;; *)             # Windows has no FIFO
    if command -v timeout >/dev/null 2>&1; then limit='timeout 10'; else limit="perl $T/limit 10"; printf 'alarm shift; exec @ARGV\n' > "$T/limit"; fi      # a Mac has none
    mkfifo "$T/data/bin/belay-vtest" && chmod 755 "$T/data/bin/belay-vtest"
    has "a FIFO there does not hang the wrapper" "is not a file" "$(printf '{%s}' "$S" | BELAY_PIN="$T/pin" BELAY_RELEASE_URL="$rel" $limit sh "$HOOK" stop 2>/dev/null)"
    ;; esac
    rm -f "$T/data/bin/belay-vtest"
    # an intact binary that fails is kept, also where no sha256 tool can say it is intact (re-review, 4)
    printf '#!/bin/sh\necho ran >> "$CLAUDE_PLUGIN_DATA/ran"\nexit 7\n' > "$T/data/bin/belay-vtest" && chmod 755 "$T/data/bin/belay-vtest"
    printf 'version vtest\n%s %s\n' "$target" "$(sum "$T/data/bin/belay-vtest")" > "$T/pin"
    has "an intact binary that fails is a line" "could not run (status 7)" "$(pinned stop "{$S}" 2>/dev/null)"
    is "and is kept" "belay-vtest" "$(ls "$T/data/bin")"
    is "and was run once" "ran" "$(cat "$T/data/ran")"
    case $target in windows*) ;; *)             # nor does a program linked to from elsewhere find its libraries there
    mkdir "$T/nosha" && for c in sh sed tr cut head uname dirname basename rm mkdir chmod mv cat curl; do ln -s "$(command -v $c)" "$T/nosha/$c"; done
    has "with no sha256 tool it is still a line" "could not run (status 7)" "$(printf '{%s}' "$S" | PATH="$T/nosha" BELAY_PIN="$T/pin" BELAY_RELEASE_URL="$rel" sh "$HOOK" stop 2>/dev/null)"
    is "and still kept: no tool is no proof of damage" "belay-vtest" "$(ls "$T/data/bin")"
    ;; esac
    rm -rf "$T/data"
    printf '# a comment\nversion vtest\n%s %s\n' "$target" "$(sum "$BIN")" > "$T/pin"
    has "a fetch that fails is a line" "not recording: could not fetch belay vtest" "$(pinned start "{$S,\"source\":\"startup\"}")"
    pinned start "{$S}" >/dev/null 2>&1; is "exit 0: a fetch that fails" 0 $?
else
    ok "the fetch is not tested on $(uname -s) $(uname -m): the plugin has no binary for it"
fi

# ---- which binary a machine gets (TL-20): each faked on PATH, each target's "binary" a script that says its name ----
mkdir -p "$T/any/fake" "$T/any/rel/vtest"
printf '#!/bin/sh\ncase $1 in -m) echo "$FAKE_M" ;; *) echo "$FAKE_S" ;; esac\n' > "$T/any/fake/uname"
printf '#!/bin/sh\n[ "$*" = "-n sysctl.proc_translated" ] && [ -n "$FAKE_ROSETTA" ] && echo "$FAKE_ROSETTA"\n' > "$T/any/fake/sysctl"
chmod 755 "$T/any/fake/uname" "$T/any/fake/sysctl"
anysum() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }
printf 'version vtest\n' > "$T/any/pin"
for t in linux-x86_64 linux-arm64 macos-arm64 macos-x86_64 windows-x86_64.exe; do
    printf '#!/bin/sh\ncat >/dev/null\necho %s\n' "$t" > "$T/any/rel/vtest/belay-vtest-$t"
    printf '%s %s\n' "$t" "$(anysum "$T/any/rel/vtest/belay-vtest-$t")" >> "$T/any/pin"
done
case $(uname -s) in MINGW*|MSYS*) anyrel=file:///$(cygpath -m "$T/any/rel") ;; *) anyrel=file://$T/any/rel ;; esac
any() { rm -rf "$T/any/data"; printf '{%s}' "$S" | FAKE_S=$1 FAKE_M=$2 FAKE_ROSETTA=$3 PATH="$T/any/fake:$PATH" CLAUDE_PLUGIN_DATA="$T/any/data" \
    BELAY_PIN="$T/any/pin" BELAY_RELEASE_URL="$anyrel" sh "$HOOK" start; }
is "Linux on x86_64" linux-x86_64 "$(any Linux x86_64)"
is "Linux on arm64, as Linux says it" linux-arm64 "$(any Linux aarch64)"
is "a Mac on Apple silicon" macos-arm64 "$(any Darwin arm64)"
is "a Mac on Intel" macos-x86_64 "$(any Darwin x86_64)"
is "and one that says it is not translated" macos-x86_64 "$(any Darwin x86_64 0)"
is "an Apple silicon Mac whose shell is translated" macos-arm64 "$(any Darwin x86_64 1)"
is "Git Bash on Windows" windows-x86_64.exe "$(any MINGW64_NT-10.0-26100 x86_64)"
is "Git Bash on Windows on ARM" windows-x86_64.exe "$(any MINGW64_NT-10.0-26100-ARM64 aarch64)"
is "and one that says arm64" windows-x86_64.exe "$(any CLANGARM64_NT-10.0-26100-ARM64 aarch64)"
has "a machine there is no binary for is said" "not recording: belay vtest has no binary for FreeBSD amd64" "$(any FreeBSD amd64)"

# ---- a macOS older than the pinned release needs (TL-17): an Apple silicon Mac faked on PATH ----
mkdir -p "$T/mac/fake" "$T/mac/rel"
printf '#!/bin/sh\ncase $1 in -m) echo arm64 ;; *) echo Darwin ;; esac\n' > "$T/mac/fake/uname"
printf '#!/bin/sh\n[ "$1" = -productVersion ] && [ -n "$FAKE_MACOS" ] && echo "$FAKE_MACOS"\n' > "$T/mac/fake/sw_vers"
chmod 755 "$T/mac/fake/uname" "$T/mac/fake/sw_vers"
printf 'version vtest\nmacos-arm64 %s\nmacos-min 15.0\n' 0000000000000000000000000000000000000000000000000000000000000000 > "$T/mac/pin"
mac() { printf '%s' "$3" | FAKE_MACOS=$1 PATH="$T/mac/fake:$PATH" CLAUDE_PLUGIN_DATA="$T/mac/data" \
    BELAY_PIN="${MACPIN:-$T/mac/pin}" BELAY_RELEASE_URL="file://$T/mac/rel" sh "$HOOK" "$2"; }
is "on macOS 14.6, a release that needs 15.0 is said once at a session's start, and not fetched" \
    "{\"systemMessage\":\"belay: $RED not recording: belay vtest needs macOS 15 or later (this is 14.6); build from source or update macOS\"}" \
    "$(mac 14.6 start "{$S,\"source\":\"startup\"}")"
is "and nothing is fetched" "" "$(ls "$T/mac/data/bin" 2>/dev/null)"
is "a turn's end then says nothing" "" "$(mac 14.6 stop "{$S}")"
is "nor does a tool call" "" "$(mac 14.6 pre "{$S,\"tool_use_id\":\"t\"}")"
mac 14.6 start "{$S}" >/dev/null 2>&1; is "exit 0: a macOS too old" 0 $?
mkdir -p "$T/mac/data/bin" && printf '#!/bin/sh\necho ran\n' > "$T/mac/data/bin/belay-vtest" && chmod 755 "$T/mac/data/bin/belay-vtest"
has "a binary already fetched is not run on it either" "needs macOS 15 or later (this is 14.6)" "$(mac 14.6 start "{$S}")"
is "nor by any event after it" "" "$(mac 14.6 pre "{$S,\"tool_use_id\":\"t\"}")"
rm -rf "$T/mac/data"
has "macOS 15.0 itself is not too old: the fetch goes ahead" "could not fetch belay vtest" "$(mac 15.0 start "{$S}")"
has "nor is 26.1" "could not fetch belay vtest" "$(mac 26.1 start "{$S}")"
has "with no answer from sw_vers there is no check" "could not fetch belay vtest" "$(mac '' start "{$S}")"
sed '/^macos-min/d' "$T/mac/pin" > "$T/mac/pin.nomin"
has "with no macos-min in the pin there is no check" "could not fetch belay vtest" "$(MACPIN=$T/mac/pin.nomin mac 14.6 start "{$S}")"
printf 'version vtest\nmacos-arm64 0\nmacos-min 13.3\n' > "$T/mac/pin.13"
has "a minimum of 13.3 is said as 13.3, and 13.2.1 is older" "needs macOS 13.3 or later (this is 13.2.1)" "$(MACPIN=$T/mac/pin.13 mac 13.2.1 start "{$S}")"
has "and 13.10 is not" "could not fetch belay vtest" "$(MACPIN=$T/mac/pin.13 mac 13.10 start "{$S}")"
printf '#!/bin/sh\ncase $1 in -m) echo x86_64 ;; *) echo Darwin ;; esac\n' > "$T/mac/fake/uname"
printf 'version vtest\nmacos-x86_64 0\nmacos-min 15.0\n' > "$T/mac/pin.intel"
has "an Intel Mac too old is told the same" "needs macOS 15 or later (this is 14.6)" "$(MACPIN=$T/mac/pin.intel mac 14.6 start "{$S}")"
has "and one that is not, is not" "could not fetch belay vtest" "$(MACPIN=$T/mac/pin.intel mac 15.1 start "{$S}")"

# ---- the manifests name what exists ----
for arg in $(sed -n 's/.*belay-hook\\" \([a-z-]*\).*/\1/p' "$HERE/hooks/hooks.json"); do
    printf '{}' | "$BIN" hook claude-code "$arg" >/dev/null 2>&1; rc=$?
    has "hooks.json's event '$arg' is one the binary's help names" "$arg" "$("$BIN" help hook)"
    is "and exits $rc" 0 $rc
done
# ---- a hook that cannot start stops nothing (TL-18): its command, as the agent runs it, with the plugin gone ----
for f in hooks codex; do
    sed -n 's/^ *"command": "\(.*\)",*$/\1/p' "$HERE/hooks/$f.json" | sed 's/\\"/"/g' > "$T/commands"
    is "$f.json: each event has a command" "$(grep -c '"type": "command"' "$HERE/hooks/$f.json")" "$(grep -c . "$T/commands")"
    while IFS= read -r c; do
        CLAUDE_PLUGIN_ROOT=$T/gone sh -c "$c" </dev/null >/dev/null 2>&1; is "$f.json: with the plugin gone it fails, and does not say block: $c" 1 $?
        printf '{}' | CLAUDE_PLUGIN_ROOT=$HERE BELAY_BIN=$BIN sh -c "$c" >/dev/null 2>&1; is "and with it there it exits 0" 0 $?
    done < "$T/commands"
done
# ---- Codex on Windows: hooks run by PowerShell, and as a rule no sh on PATH (platform-windows.md, WN-H1) ----
is "codex.json: Windows has every event, in the same order" "$(sed -n 's/.*belay-hook\\" \([a-z-]*\) codex.*/\1/p' "$HERE/hooks/codex.json")" \
   "$(sed -n 's/.*"commandWindows": "cmd\.exe \/d \/c \\"${CLAUDE_PLUGIN_ROOT}\\\\hooks\\\\belay-hook\.cmd\\" \([a-z-]*\) codex".*/\1/p' "$HERE/hooks/codex.json")"
case $target in windows*)
    sys=$(cygpath "$SYSTEMROOT")/System32 git="/c/Program Files/Git"
    wcmd() { printf '{%s}' "$C" | PATH=$1 BELAY_BIN=$BIN "$sys/cmd.exe" //c "$(cygpath -w "$HERE/hooks/belay-hook.cmd")" "$2" codex; }
    none() { (cd "$T/a" && PROGRAMFILES='C:\none' ProgramW6432='C:\none' LOCALAPPDATA='C:\none' USERPROFILE='C:\none' wcmd "$sys" "$1"); }
    mkdir -p "$T/a" "$T/bin" && cp "$(cygpath "$COMSPEC")" "$T/bin/sh.exe"          # ..\bin\sh.exe from $T/a: not one to run
    says="{\"systemMessage\":\"belay: recording $(cd "$T/proj" && pwd -P)$reads\"}"
    is "with git's cmd directory alone on PATH, its sh is found" "$says" "$(wcmd "$sys:$git/cmd" start)"
    is "with its mingw64/bin" "$says" "$(wcmd "$sys:$git/mingw64/bin" start)"
    is "with an sh on PATH and no git" "$says" "$(PROGRAMFILES='C:\none' ProgramW6432='C:\none' wcmd "$sys:$git/usr/bin" start)"
    is "with neither on PATH, where the installer puts it" "$says" "$(wcmd "$sys" start)"
    for e in start stop; do
        is "with no Git at all, $e says so" '{"systemMessage":"belay: \ud83d\udd34 not recording: belay'"'"'s hooks need Git for Windows, and it is not found"}' "$(none $e | tr -d '\r')"
    done
    is "and a call does not" "" "$(none pre)"
    none pre >/dev/null 2>&1; is "exit 0: no Git at all" 0 $?
    # as Codex has it: the command given to a PowerShell, 7 or the one Windows comes with, or to cmd.exe; a space in the plugin's path
    mkdir -p "$T/a b" && cp -r "$HERE/hooks" "$T/a b/hooks"; root=$(cygpath -w "$T/a b")
    c=$(sed -n 's/^ *"commandWindows": "\(.*\) start codex".*/\1 start codex/p' "$HERE/hooks/codex.json" | sed 's/\\\(.\)/\1/g')
    c=${c%%'${CLAUDE_PLUGIN_ROOT}'*}$root${c#*'${CLAUDE_PLUGIN_ROOT}'}
    printf '{%s}' "$C" | BELAY_BIN=$BIN CODEX_SAYS=$c python -I -c 'import os, subprocess, sys
line, data = os.environ["CODEX_SAYS"], sys.stdin.buffer.read()
for sh in (["pwsh", "-NoProfile", "-Command", line], ["powershell", "-NoProfile", "-Command", line], "cmd.exe /C \"%s\"" % line):
    r = subprocess.run(sh, input=data, capture_output=True); sys.stdout.buffer.write(b"%d " % r.returncode + r.stdout.strip() + b"\n")' > "$T/shells"
    is "the same from PowerShell 7, from Windows PowerShell and from cmd.exe, byte for byte" "0 $says
0 $says
0 $says" "$(cat "$T/shells")"
;; esac
is "Claude Code is told to go on when one fails" "$(grep -c '"type": "command"' "$HERE/hooks/hooks.json")" "$(grep -c '"onFailure": "continue"' "$HERE/hooks/hooks.json")"
is "hooks.json registers eleven events" 11 "$(grep -c 'belay-hook' "$HERE/hooks/hooks.json")"
has "the receipt command's file is there" "disable-model-invocation: true" "$(cat "$HERE/commands/receipt.md")"
has "and the undo command's" "disable-model-invocation: true" "$(cat "$HERE/commands/undo.md")"

# ---- the release check (state-chunks.md PL-1): the pin names the release, and its binaries ----
CHECK=$HERE/../scripts/check-plugin-pin.sh
tag=$(awk '$1 == "version" { print $2; exit }' "$HERE/hooks/pin")
awk -v t="$tag" 'NF == 2 && $1 != "version" && $1 != "macos-min" && $1 !~ /^#/ { print $2 "  belay-" t "-" $1 }' "$HERE/hooks/pin" > "$T/SUMS"
sh "$CHECK" "$tag" "$T/SUMS" >/dev/null 2>&1; is "the pin agrees with its own release" 0 $?
sh "$CHECK" "${tag}x" >/dev/null 2>&1; is "and is refused for another tag" 1 $?
mkdir -p "$T/pl/hooks" "$T/pl/.claude-plugin" && cp "$HERE/.claude-plugin/plugin.json" "$T/pl/.claude-plugin/"
sed 's/^version .*/version v0.0.0-older/' "$HERE/hooks/pin" > "$T/pl/hooks/pin"
has "and when the pin alone names another release" "pinned to v0.0.0-older" "$(sh "$CHECK" "$tag" "$T/SUMS" "$T/pl" 2>&1)"
cp "$HERE/hooks/pin" "$T/pl/hooks/pin" && sed 's/"version": *"[^"]*"/"version": "0.0.0-older"/' "$HERE/.claude-plugin/plugin.json" > "$T/pl/.claude-plugin/plugin.json"
has "and when plugin.json alone does" "version 0.0.0-older" "$(sh "$CHECK" "$tag" "$T/SUMS" "$T/pl" 2>&1)"
sed '1s/^./x/' "$T/SUMS" > "$T/SUMS.bad"
has "and when a binary's sha256 is not the release's" "is pinned to" "$(sh "$CHECK" "$tag" "$T/SUMS.bad" 2>&1)"
{ cat "$T/SUMS"; echo "00  belay-$tag-other-cpu"; echo "00  belay-$tag-wasm32-wasip1.wasm"; } > "$T/SUMS.more"
is "and when the release has a binary for a platform not pinned, WebAssembly's aside" "$HERE/hooks/pin: the release has a binary for other-cpu, not pinned" "$(sh "$CHECK" "$tag" "$T/SUMS.more" "$HERE" 2>&1)"

printf '\n%d run, %d failed\n' "$n" "$fails"
[ "$fails" -eq 0 ]
