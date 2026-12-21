#!/bin/sh
# One `claude -p --model haiku` session in a fresh directory, with a plugin whose SessionStart hook writes the
# recorder into CLAUDE_ENV_FILE (REC=1) or does nothing (REC=0). No user hooks or plugins load.
#   cc -O2 -o recorder recorder.c
#   sh run.sh SCRATCH NAME REC PERMISSIONS_JSON PROMPT_FILE
# Compare two runs: python3 -I cmp.py LOG_A LOG_B DIR_A DIR_B
H=$(cd "$(dirname "$0")" && pwd); mkdir -p "$1"; S=$(cd "$1" && pwd); n=$2
mkdir -p "$S/plug/.claude-plugin" "$S/plug/hooks" "$S/proj-$n/sub" "$S/proj-$n/sub2"
echo '{"name":"probe","version":"0.0.1","description":"probe"}' > "$S/plug/.claude-plugin/plugin.json"
echo "{\"hooks\":{\"SessionStart\":[{\"hooks\":[{\"type\":\"command\",\"command\":\"sh $H/start.sh\"}]}]}}" > "$S/plug/hooks/hooks.json"
(cd "$S/proj-$n" && git init -q . && echo v > victim.txt)
h="[{\"matcher\":\"Bash\",\"hooks\":[{\"type\":\"command\",\"command\":\"python3 -I $H/hook.py\"}]}]"
echo "{\"permissions\":$4,\"hooks\":{\"PreToolUse\":$h,\"PostToolUse\":$h,\"PostToolUseFailure\":$h}}" > "$S/s-$n.json"
cd "$S/proj-$n" && env -u CLAUDECODE XDG_STATE_HOME="$S/state" PROBE_REC="$3" PROBE_START="$S/start-$n" PROBE_WRAP=0 \
    PROBE_WRAPPER=x PROBE_LOG="$S/log-$n.ndjson" timeout 280 claude -p --model haiku --setting-sources project \
    --plugin-dir "$S/plug" --settings "$S/s-$n.json" --output-format json "$(cat "$H/$5")" > "$S/out-$n.json" 2> "$S/err-$n.txt"
echo "$n: exit $?, victim.txt $([ -e victim.txt ] && echo kept || echo removed)"
