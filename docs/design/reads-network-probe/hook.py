#!/usr/bin/env python3
# PreToolUse/PostToolUse probe hook: logs the input; on PreToolUse of Bash,
# returns updatedInput with the command wrapped (PROBE_WRAP=1).
import json, os, sys, shlex, time
d = json.load(sys.stdin)
log = os.environ.get("PROBE_LOG", "/dev/null")
with open(log, "a") as f:
    f.write(json.dumps({"t": time.time(), "ev": d.get("hook_event_name"), "tool": d.get("tool_name"),
                        "id": d.get("tool_use_id"), "input": d.get("tool_input"),
                        "resp": d.get("tool_response"), "error": d.get("error"), "keys": sorted(d.keys())}) + "\n")
if d.get("hook_event_name") != "PreToolUse" or d.get("tool_name") != "Bash" or os.environ.get("PROBE_WRAP") != "1":
    sys.exit(0)
ti = dict(d["tool_input"])
wrap = os.environ["PROBE_WRAPPER"]
q = shlex.quote
c = ti["command"]
ti["command"] = (q(wrap) + " " + q(c)) if os.environ.get("PROBE_FORM") == "simple" else (
    '__belay_f=$(mktemp "${TMPDIR:-/tmp}/belay-call.XXXXXX") && '
    '{ declare -f; alias -p; shopt -p; set +o; } >| "$__belay_f" 2>/dev/null; '
    + q(wrap) + ' --call ' + q(d.get("tool_use_id", "")) + ' --state "$__belay_f" -- "$BASH" ' + q(c) + '\n'
    '__belay_s=$?; if [ -s "$__belay_f" ]; then \\builtin cd -- "$(cat "$__belay_f")"; '
    'rm -f "$__belay_f"; (exit $__belay_s); else rm -f "$__belay_f"; exit $__belay_s; fi')
out = {"hookSpecificOutput": {"hookEventName": "PreToolUse", "updatedInput": ti}}
if os.environ.get("PROBE_DECISION"):
    out["hookSpecificOutput"]["permissionDecision"] = os.environ["PROBE_DECISION"]
print(json.dumps(out))
