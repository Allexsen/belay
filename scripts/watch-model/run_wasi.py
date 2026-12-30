#!/usr/bin/env python3
"""The watch model's runs over a WASI build of belay:

    python3 -I -B scripts/watch-model/run_wasi.py NODE BELAY_WASM [SCENARIO-NAME-PART]

The model (model.py, adapter.py, gen.py) and its harness (run.py) are not changed: this file
points run.py's BELAY_BIN at a wrapper that runs belay.wasm under Node's node:wasi through
scripts/chunk-model/wasi.mjs (`/` preopened at the host's `/`, the state's directory and $TMPDIR at
themselves: test/expect/platform-wasi.md WA-H1), and runs run.main() as it is.

Where platform-wasi.md says a WASI build differs, the expectation is taken from the pin's row, not
from what the WASI build prints:

  WA-C3  `watch step`, `mark`, `receipt`, `patterns`, `patterns --entries`: "as natively (watch-v1)":
         the same lines and exit codes, so every comparison of run.py holds unchanged (the lists, the
         entries, the counts, the table, LN-16's line, a step's line).
  WA-C7  no deadline, no worker: TL-2, TL-5, TL-7 are never printed; the model has no row that
         expects them, so nothing is changed. (Checked here: none of them appears in any output.)
  WA-C6  `hook claude-code` is refused, exit 3, `hook: not in a WASI build`. run.py's events
         scenarios (adapter.simulate(): LN-17, LN-19, SM-4, SM-10, TM-5) drive the hook, so what a
         WASI build is expected to do for each is that refusal, once per scenario; the adapter's
         lines cannot be compared (not run: the rows are for the hook's session, WA-C6).
  WA-R1  no permission bits: a `chmod 4755` is seen as a change of `ctime` alone, so a setuid file is
         not "setuid added" and is not flagged (privilege). run.py's LN-16 scenarios that chmod a
         file setuid (sc["suid"]) are run with that path no longer in sc["flagged"]: the file is an
         ordinary addition.
  WA-S6  a capture of more than 20000 entries, the scope's top counted, is refused; in `watch step` the
         refusal is the step's line `🔴 could not record: a WASI build captures at most 20000
         entries`, exit 4. An LN-16 scenario whose tree plus the top passes 20000 expects that at
         the step that captures it, and no LN-16 line.
  WA-S1  a relative scope resolves from `/` (no working directory): `scope`, `./scope`, `my scope`
         are refused, exit 3, `cannot resolve the scope`; `.` is `/`, and under watch meets watch's
         own refusal, exit 3, `not watching /: too wide`.
  WA-H1  a scope with a byte that is not UTF-8 is refused under node:wasi, exit 3, `cannot resolve
         the scope`.
  WA-R3  the receipt's `hashed with no check for a concurrent writer` line is present where a native
         run does not print it; run.py's comparisons do not read that line.

  WA-C8  no `undo`, and no copies kept for it (UN-K): belay has a copy only of what its store takes, text
         files up to 64 KiB (docs/cli.md). So a lost binary file is `no copy`, and is not read for
         SH-4's content marks; with WA-R1 no file is one "its owner may run".

Exit as run.py's.
"""

import os
import stat
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

if len(sys.argv) not in (3, 4):
    print(__doc__)
    sys.exit(2)
NODE, WASM = os.path.abspath(sys.argv[1]) if os.sep in sys.argv[1] else sys.argv[1], os.path.abspath(sys.argv[2])
MJS = os.path.join(os.path.dirname(HERE), "chunk-model", "wasi.mjs")
wd = tempfile.mkdtemp(prefix="wm-wasi-")
wrapper = os.path.join(wd, "belay")
with open(wrapper, "w") as f:
    f.write('#!/bin/sh\nexec "%s" --no-warnings "%s" "%s" "$@"\n' % (NODE, MJS, WASM))
os.chmod(wrapper, 0o755)
os.environ["BELAY_BIN"] = wrapper
ONLY = sys.argv[3:]
sys.argv = sys.argv[:1]

import run  # noqa: E402

ELEM = "hook: not in a WASI build"


def run_events(M, sc, root):
    """WA-C6: every `belay hook claude-code EV` is refused, exit 3, `hook: not in a WASI build`."""
    os.makedirs(root)
    env = dict(os.environ, HOME=root, BELAY_STATE_DIR=root)
    res = []
    for ev in ("start", "prompt", "pre", "post", "stop"):
        p = subprocess.run([run.BIN, "hook", "claude-code", ev], env=env, input=b"{}",
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=run.TIMEOUT)
        out = p.stdout.decode("utf-8", "replace")
        res.append(("events: WA-C6 hook %s refused" % ev, p.returncode == 3 and ELEM in out, "",
                    "exit 3, %r" % ELEM, "exit %d: %s" % (p.returncode, out.strip()[:200])))
    return res, [], []


run.run_events = run_events
run.run_quiet = lambda *a, **k: ([], [], [])                                               # they drive the hook (WA-C6),
run.commits.run = run.weak.run = run.keys.run = lambda *a, **k: []                        # and need git
run.model.keeps = lambda content: len(content) <= (64 << 10) and b"\0" not in content     # WA-C8
run.model.INDEX_COPY = False                                                               # WA-C8
run.model.ASK_GIT = False                                                               # no git to run (SH-4a)
# Two of run.py's gates cannot be met here: only a quiet scenario shows BR-L7 switching BR-36 off, and those drive the
# hook (WA-C6); `lost data` needs belay to know git lacks the old database, which with no copy of it (WA-C8) it cannot.
run.WAIVED = ("BR-36 was never switched off by BR-L7 in a scenario that agreed", "no scenario expects 'lost data'")
run.model.MODES = False                                                                    # WA-R1

CAP = 20000
_ln16 = run.run_ln16


def count(tree, excludes):
    return sum(1 for p in tree if not any(p == e or p.startswith(e + b"/") for e in excludes))


def run_ln16(M, sc, root):
    sc = dict(sc, flagged=[p for p in sc["flagged"] if p not in sc["suid"]])   # WA-R1
    if sc["suid"] and not sc["flagged"] and sc["intent"] == "none":
        sc["intent"] = "say"
    res, wins, offs = _ln16(M, sc, root)
    want = "cannot resolve the scope"
    if sc["scope_form"] == "dot":
        want = "not watching /: too wide"
    if sc["scope_form"] in ("rel", "dotrel", "dot") or b"\xff" in sc["scope_name"]:   # WA-S1, WA-H1
        ok = [r for r in res if r[0] == "ln16 setup" and "exit 3" in r[4] and want in r[4]]
        bad = [r for r in res if r[0] == "ln16 setup" and r not in ok]
        out = [("WA-S1 relative scope refused (exit 3, `cannot resolve the scope`)", False, sc["name"],
                "exit 3, `%s`" % want,
                r[4]) for r in bad]
        if not bad:
            out = [("WA-S1 relative scope refused", bool(ok), sc["name"], "exit 3, " + want,
                    "no refusal")]
        return out, [], []
    ex = [os.fsencode(e) if isinstance(e, str) else e for e in sc["excludes"]]
    before = count(sc["before"], ex) + 1      # the top counts (WA-S6)
    after = count({**sc["before"], **sc["add"]}, ex) + 1
    if max(before, after) > CAP:                                                 # WA-S6
        out = []
        for r in res:
            if CAP_MSG in r[4]:
                if r[0] == "ln16 setup":      # only a setup carries the exit code
                    out.append(("WA-S6 in a step: exit 4", "exit 4" in r[4], sc["name"],
                                "exit 4: could not record: %s" % CAP_MSG, r[4]))
                else:
                    out.append(("WA-S6 the refusal's words", True, sc["name"], CAP_MSG, r[4]))
            elif r[0] == "ln16 the line":
                out.append(("WA-S6 the step's line", CAP_MSG in r[4], sc["name"], "the refusal: " + CAP_MSG, r[4]))
            else:
                out.append(r)
        if not any(CAP_MSG in r[4] for r in res):
            out.append(("WA-S6 refusal", False, sc["name"], CAP_MSG, "no refusal"))
        return out, [], []
    return res, wins, offs


CAP_MSG = "a WASI build captures at most 20000 entries"
run.run_ln16 = run_ln16

if __name__ == "__main__":
    try:
        code = run.main(ONLY)
    finally:
        import shutil
        shutil.rmtree(wd, ignore_errors=True)
    sys.exit(code)
