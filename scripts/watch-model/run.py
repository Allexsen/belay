#!/usr/bin/env python3
"""watch-model's black-box harness: `belay watch patterns` against model.py.

For each scenario of gen.py: build the tree in a temporary directory, record it with
`belay watch step --scope DIR --session m --first-ok` (a fresh BELAY_STATE_DIR, mode 0700, and
a HOME, both beside the directory, never above it), then compare with the model:

  the list     what the step said of `.belay-donttouch` (nothing, `line N is not a pattern`, a
               limit passed, could not be read)
  entries      `belay watch patterns --entries`: for every entry of the tree, the kind, level
               and reason, or that no list covers it
  counts       `belay watch patterns`: the user's patterns in order with their counts and the
               `matches nothing` mark, and each built-in row's count
  the table    that the rows printed are the pin's (pattern, label, limits), 100 of them

And LN-16 (a large addition under one directory): for each "ln16" scenario of gen.py, a first
step on the tree, a second after the scenario's changes, and the end of the second step's line
against model.ln16(): the words that name the directory and the exclude, or nothing. Also that
a later step with no addition, and the receipt and a summary, say nothing of it.

And the adapter's events (adapter.py, gen.py's "events" scenarios): `belay hook claude-code` driven
with the hook JSON of a session (start, prompt, pre, post, stop; a file held open by this process;
a sparse file over the hash limit), every event's lines against adapter.simulate(), then the
receipt's headings and its "held open by a writer" and "not read on either side" lines: LN-17,
LN-19, SM-10, SM-4, TM-5.

Every disagreement is printed in full: scenario, path, what the model says, what belay says.
A gate, as policy-model has: every row must have won an entry at least once, and been switched
off at least once by each limit it carries, with belay agreeing there.

BELAY_BIN names the binary (default: the repository's bin/belay); WM_WORKDIR the directory the
scenarios are built in (default: a temporary directory, removed afterwards); WM_JOBS how many
run at once (default 8).

Exit: 0 every comparison agreed and the gate holds; 1 a disagreement, a failed self-test or
the gate; 2 no binary; 3 the binary has no `watch` command.
"""

import concurrent.futures
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import adapter   # noqa: E402
import gen       # noqa: E402
import model     # noqa: E402
import selftest  # noqa: E402

REPO = model.REPO
BIN = os.environ.get("BELAY_BIN") or os.path.join(REPO, "bin", "belay")
TIMEOUT = 120

# A process another thread is starting has a copy of every file open here until its exec, and to belay such a file
# still has a writer ("not compared"). So nothing is started while one is written.
WRITES = threading.Lock()


class Popen(subprocess.Popen):
    def __init__(self, *a, **k):
        with WRITES:
            super().__init__(*a, **k)


subprocess.Popen = Popen


def belay(args, env):
    p = subprocess.run([BIN] + args, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       timeout=TIMEOUT)
    return p.returncode, p.stdout


def unescape(b):
    """A shown path back to bytes: `\\xNN` and a doubled backslash."""
    out = bytearray()
    i = 0
    while i < len(b):
        if b[i:i + 2] == b"\\\\":
            out += b"\\"
            i += 2
        elif b[i:i + 2] == b"\\x" and re.match(rb"[0-9a-fA-F]{2}", b[i + 2:i + 4]):
            out.append(int(b[i + 2:i + 4], 16))
            i += 4
        else:
            out.append(b[i])
            i += 1
    return bytes(out)


def build(sc, root):
    scope = os.path.join(root, "scope")
    os.mkdir(root)
    os.mkdir(scope)
    os.mkdir(os.path.join(root, "home"))
    os.mkdir(os.path.join(root, "state"), 0o700)
    for path in sorted(sc["tree"]):
        ty = sc["tree"][path]
        full = os.path.join(scope, path)
        if ty == "d":
            os.mkdir(full)
        elif ty == "l":
            os.symlink(sc["links"][path], full)
        else:
            with WRITES, open(full, "wb") as f:
                if path == ".belay-donttouch" and sc["dt"] is not None:
                    f.write(sc["dt"])
                else:
                    f.write(b"x\n")
    env = dict(os.environ)
    env["HOME"] = os.path.join(root, "home")
    env["BELAY_STATE_DIR"] = os.path.join(root, "state")
    env.pop("BELAY_SESSION", None)
    return scope, env


def status_of_step(out):
    """What the step said of `.belay-donttouch`."""
    text = out.decode("utf-8", "replace")
    for line in text.split("\n"):
        if not line.startswith("belay: \U0001F534 "):
            continue
        m = re.search(r"\.belay-donttouch: line (\d+) is not a pattern", line)
        if m:
            return ("line", int(m.group(1))), line
        if "could not read .belay-donttouch" in line:
            return ("unreadable",), line
        if ".belay-donttouch: " in line:
            return ("limit",), line
    if text.strip():
        return ("other",), text.strip()
    return ("ok",), ""


def show_status(st):
    return {"ok": "a valid list, or no file (the step says nothing)", "none": "no file",
            "line": "invalid: line %s is not a pattern" % (st[1] if len(st) > 1 else "?"),
            "limit": "invalid: a limit is passed", "unreadable": "could not be read",
            "other": "another line"}[st[0]]


def bpath(*parts):
    return b"/".join(p if isinstance(p, bytes) else os.fsencode(p) for p in parts)


def ln16_tail(r):
    """What the model says a line must end in: (text for a report, a checker of the line)."""
    N = r["N"]
    cmd = ("; to stop recording it: " + r["command"]) if r["command"] else ""
    if r["exact"] and not r["cut"]:
        tail = " \u00b7 %s: %d added%s" % (r["shown"], N, cmd)
        return "ends in %r" % tail, lambda line: line.endswith(tail)
    if r["exact"]:
        rx = re.compile(r" \u00b7 (.*)\u2026(.*): %d added%s$" % (N, re.escape(cmd)), re.S)

        def chk(line):
            m = rx.search(line)
            return bool(m and m.group(1) and m.group(2) and r["shown"].startswith(m.group(1))
                        and r["shown"].endswith(m.group(2))
                        and len(m.group(1)) + len(m.group(2)) < len(r["shown"]))
        return ("ends in ` \u00b7 HEAD\u2026TAIL: %d added%s`, HEAD and TAIL the start and end of %r" % (N, cmd, r["shown"])), chk
    rx = re.compile(r" \u00b7 [^\u00b7]*: %d added$" % N)
    return ("ends in ` \u00b7 NAME: %d added` (a multi-byte character escaped; no command words)" % N),\
        lambda line: bool(rx.search(line)) and "to stop recording it" not in line and \
        not re.search("[\u200b\u202e]", line)


def run_ln16(M, sc, root):
    res = []
    name = sc["scope_name"]
    rootb = os.fsencode(root)
    scope = bpath(rootb, name)
    os.mkdir(root)
    os.mkdir(scope)
    os.mkdir(bpath(rootb, b"home"))
    os.mkdir(bpath(rootb, b"state"), 0o700)
    env = dict(os.environ)
    env["HOME"] = os.path.join(root, "home")
    env["BELAY_STATE_DIR"] = os.path.join(root, "state")
    env.pop("BELAY_SESSION", None)
    form = sc["scope_form"]
    arg = {"abs": scope, "dot": b".", "rel": name, "dotrel": b"./" + name, "slash": scope + b"/"}[form]
    cwd = scope if form == "dot" else rootb if form in ("rel", "dotrel") else None

    def bel(args, cwd=cwd):
        p = subprocess.run([BIN] + args, env=env, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           timeout=300)
        return p.returncode, p.stdout.decode("utf-8", "replace")

    def mk(path, ty, content=b""):
        full = bpath(scope, path)
        if ty == "d":
            os.mkdir(full)
        elif ty == "l":
            os.symlink(b"nowhere", full)
        else:
            with WRITES:
                fd = os.open(full, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
                if content:
                    os.write(fd, content)
                os.close(fd)

    before, add = sc["before"], sc["add"]
    mods = set(sc["mods"])
    for path in sorted(before):
        mk(path, before[path], sc["dt"] if path == b".belay-donttouch" and sc["dt"] is not None
           else b"old\n" if path in mods else b"")
    for e in sc["excludes"]:
        rc, out = bel(["exclude", "--scope", scope, "--add", e], None)
        if rc != 0:
            res.append(("ln16 setup", False, "", "exclude %r added" % e, "exit %d: %s" % (rc, out[:200])))
    rc, out1 = bel(["watch", "step", "--scope", arg, "--session", "m", "--first-ok"])
    if rc != 0:
        res.append(("ln16 setup", False, "", "the first step exits 0", "exit %d: %s" % (rc, out1[:200])))
    if sc["side"]:
        bel(["watch", "mark", "--scope", arg, "--session", "m", "--name", "m0"])

    after = dict(before)
    for path in sorted(sc["rm"], reverse=True):
        full = bpath(scope, path)
        (os.rmdir if before.get(path) == "d" else os.unlink)(full)
        del after[path]
    for path in sc["mods"]:
        with WRITES, open(bpath(scope, path), "wb") as f:
            f.write(b"new content\n")
    for path in sorted(add):
        if path in before and before[path] != add[path]:
            os.unlink(bpath(scope, path))
        elif path in before and add[path] == "d":
            after[path] = "d"
            continue
        mk(path, add[path])
        after[path] = add[path]
    for path in sc["suid"]:
        os.chmod(bpath(scope, path), 0o4755)

    status, user = model.list_in_force(before, sc["dt"])
    try:
        r = model.ln16(M, before, after, user, arg, sc["excludes"], mods, sc["flagged"])
    except ValueError as e:
        return [("ln16 model", False, "", "a scenario the model can decide", str(e))], [], []
    if (r is None) != (sc["intent"] == "none"):
        res.append(("ln16 scenario intent", False, "", "the scenario means %r" % sc["intent"],
                    "the model says %s" % ("nothing" if r is None else "%r: %s" % (r["D"], r["N"]))))

    if sc["only_first"]:
        out2 = out1
    else:
        rc, out2 = bel(["watch", "step", "--scope", arg, "--session", "m"])
        if rc != 0:
            res.append(("ln16 setup", False, "", "the second step exits 0", "exit %d: %s" % (rc, out2[:300])))
    line = out2.rstrip("\n").split("\n")[-1] if out2.strip() else ""
    if r is None:
        ok = "to stop recording it" not in out2
        msays = "nothing about an exclude"
    else:
        msays, chk = ln16_tail(r)
        ok = chk(line) and ("to stop recording it" in line) == (r["command"] is not None)
    res.append(("ln16 the line", ok, sc["name"], msays, line if len(line) < 600 else line[:250] + " ... " + line[-300:]))

    if sc["then_mod"]:
        with WRITES, open(bpath(scope, b"base.txt"), "wb") as f:
            f.write(b"changed\n")
        rc, out3 = bel(["watch", "step", "--scope", arg, "--session", "m"])
        res.append(("ln16 a step with no addition", "to stop recording it" not in out3 and rc == 0, sc["name"],
                    "nothing about an exclude", out3.strip()[:300] + (" [exit %d]" % rc if rc else "")))
    if sc["side"]:
        rc, rec = bel(["watch", "receipt", "--scope", arg])
        rc2, summ = bel(["watch", "summary", "--scope", arg, "--session", "m", "--since", "m0"])
        res.append(("ln16 receipt and summary", "to stop recording it" not in rec and "to stop recording it" not in summ,
                    sc["name"], "nothing about an exclude", "receipt exit %d, summary exit %d (%s)" % (rc, rc2, summ.strip()[:200])))
    return res, [], []


def hook_input(ev, scope):
    """The JSON a Claude Code hook would hand `belay hook claude-code`, from one event of gen.py."""
    d = {"session_id": "s1", "cwd": scope}
    k = ev["ev"]
    if k == "start":
        d["source"] = ev["source"]
    elif k == "prompt":
        d.update(prompt_id=ev["pid"], prompt="go")
    elif k in ("pre", "post"):
        d.update(prompt_id=ev["pid"], tool_name=ev["tool"], tool_use_id=ev["id"], tool_input={})
        if ev.get("agent"):
            d["agent_id"] = ev["agent"]
        if ev.get("task_id"):
            d["tool_input"] = {"task_id": ev["task_id"]}
    elif k == "stop":
        d["prompt_id"] = ev["pid"]
        if ev["bg"] is not None:
            d["background_tasks"] = [{"id": i, "type": t} for i, t in ev["bg"]]
    return json.dumps(d)


HOOK_NAME = {"start": "start", "prompt": "prompt", "pre": "pre", "post": "post", "stop": "stop"}


def run_events(M, sc, root):
    """The adapter's events against adapter.py: every event's lines, then the receipt's sections."""
    res = []
    scope = os.path.join(root, "proj")
    os.makedirs(scope)
    os.mkdir(os.path.join(root, "home"))
    os.mkdir(os.path.join(root, "state"), 0o700)
    env = dict(os.environ)
    env.update(HOME=os.path.join(root, "home"), BELAY_STATE_DIR=os.path.join(root, "state"),
               CLAUDE_PROJECT_DIR=scope)
    env.pop("BELAY_SESSION", None)
    held = {}
    try:
        for name, h, big in sc["init"]:
            path = os.path.join(scope, name)
            with WRITES, open(path, "wb") as f:
                if big:
                    f.truncate(70 << 20)
                else:
                    f.write(b"first\n")
            if h:
                held[name] = open(path, "ab")
        try:
            outs, sess = adapter.simulate(sc, scope)
        except adapter.Ambiguous as e:
            return [("events model", False, "", "a scenario the model can decide", str(e))], [], []
        for i, ev in enumerate(sc["events"]):
            k = ev["ev"]
            if k == "op":
                path = os.path.join(scope, ev["name"])
                op = ev["op"]
                if op == "add":
                    with WRITES, open(path, "wb") as f:
                        f.write(b"new\n")
                elif op == "append":
                    fh = held.get(ev["name"])
                    if fh:
                        fh.write(b"more\n")
                        fh.flush()
                    else:
                        with WRITES, open(path, "ab") as f:
                            f.write(b"more\n")
                elif op == "touch":
                    os.utime(path, ns=(time.time_ns(), time.time_ns() + 7))
                elif op == "keep_mtime":
                    st = os.stat(path)
                    with WRITES, open(path, "r+b") as f:
                        f.write(b"Z")
                    os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))
                elif op == "unhold":
                    with WRITES:
                        held.pop(ev["name"]).close()
                continue
            p = subprocess.run([BIN, "hook", "claude-code", HOOK_NAME[k]], env=env, cwd=scope,
                               input=hook_input(ev, scope).encode(), stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, timeout=TIMEOUT)
            text = p.stdout.decode("utf-8", "replace").strip()
            got = []
            if text:
                try:
                    got = json.loads(text).get("systemMessage", "").split("\n")
                except ValueError:
                    got = ["(not JSON) " + text[:200]]
            want = outs[i]
            what = "%s %s" % (k, ev.get("id") or ev.get("pid") or ev.get("source") or "")
            res.append(("events: lines", got == want, "#%d %s" % (i, what.strip()), "\n".join(want) or "(nothing)",
                        "\n".join(got) or "(nothing)"))
        for fh in held.values():
            fh.flush()
        p = subprocess.run([BIN, "watch", "receipt", "--scope", scope], env=env, stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, timeout=TIMEOUT)
        text = p.stdout.decode("utf-8", "replace")
        secs = {}
        for blk in re.split(r"(?m)^==== ", text)[1:]:
            lines = blk.split("\n")
            m = re.search(r"step (\d+)  (.*)$", lines[0])
            if m:
                secs[int(m.group(1))] = (m.group(2).strip(), "\n".join(lines[1:]))
        for n, changes, nheld, unread, calls in sess.receipt:
            heading, body = secs.get(n, (None, ""))
            wantcalls = "outside tool calls" if not calls else "call " + ", ".join(calls)
            res.append(("events: receipt heading", heading is not None and set(heading.replace("call ", "").split(", ")) ==
                        set(wantcalls.replace("call ", "").split(", ")), "step %d" % n, wantcalls, heading or "no such step"))
            for cnt, tail in ((nheld, "held open by a writer, and nothing compared changed (--all lists them)"),
                              (unread, "not read on either side, and nothing compared changed (--all lists them)")):
                m = re.search(r"(?m)^  (\d+) " + re.escape(tail) + "$", body)
                got = int(m.group(1)) if m else 0
                res.append(("events: receipt, records that are no change", got == cnt, "step %d: %s" % (n, tail.split(",")[0]),
                            str(cnt), str(got)))
        extra = sorted(set(secs) - set(r[0] for r in sess.receipt))
        res.append(("events: receipt, steps", not extra, "", "steps %s" % [r[0] for r in sess.receipt], "also %s" % extra))
    finally:
        for fh in held.values():
            fh.close()
    return res, [], []


def run_scenario(M, sc, root):
    """A list of comparisons: (what, agreed, path or '', model says, belay says)."""
    if sc.get("kind") == "ln16":
        return run_ln16(M, sc, root)
    if sc.get("kind") == "events":
        return run_events(M, sc, root)
    res = []
    scope, env = build(sc, root)
    tree = {p.encode(): t for p, t in sc["tree"].items()}
    status, user = model.list_in_force(tree, sc["dt"])

    rc, out = belay(["watch", "step", "--scope", scope, "--session", "m", "--first-ok"], env)
    bstatus, bline = status_of_step(out)
    mclass = ("ok",) if status[0] in ("ok", "none") else status[:2] if status[0] == "line" else status[:1]
    mshow = show_status(mclass) + (" (%s)" % status[-1] if status[0] in ("line", "limit") else "")
    res.append(("list", mclass == bstatus, ".belay-donttouch", mshow,
                show_status(bstatus) + (": " + bline if bline else "") + ("" if rc == 0 else " [exit %d]" % rc)))

    rc, out = belay(["watch", "patterns", "--scope", scope, "--entries"], env)
    seen = {}
    for line in out.split(b"\n"):
        if not line:
            continue
        f = line.split(b"\t")
        if len(f) != 4:
            res.append(("entries", False, "", "a line KIND<TAB>LEVEL<TAB>REASON<TAB>PATH", repr(line)))
            continue
        path = unescape(f[3])
        v = tuple(x.decode("utf-8", "replace") for x in f[:3])
        if path in seen:
            res.append(("entries", False, path.decode("utf-8", "replace"), "one line an entry", "a second line: %r" % (v,)))
        seen[path] = v
    if rc != 0:
        res.append(("entries", False, "", "exit 0", "exit %d: %r" % (rc, out[:300])))
    wins = []
    for path in sorted(tree):
        c = M.classify(path, tree[path], user)
        want = None if c is None else c[:3]
        got = seen.pop(path, None)
        res.append(("entries", want == got, "%s (%s)" % (path.decode(), {"d": "directory", "f": "file", "l": "symlink"}[tree[path]]),
                    "\t".join(want) if want else "no list covers it" + why_not(M, path, tree[path]),
                    "\t".join(got) if got else "no list covers it"))
        if c is not None and c[3] is not None and want == got:
            wins.append(c[3])
    top = M.classify_top(user)                           # the directory itself, shown as `.`
    want = None if top is None else top[:3]
    got = seen.pop(b".", None)
    res.append(("entries", want == got, ". (the watched directory itself)",
                "\t".join(want) if want else "no list covers it", "\t".join(got) if got else "no list covers it"))
    for path, got in sorted(seen.items()):
        res.append(("entries", False, path.decode("utf-8", "replace"), "no such entry in the tree", "\t".join(got)))

    rc, out = belay(["watch", "patterns", "--scope", scope], env)
    lines = out.decode("utf-8", "replace").split("\n")
    busers, brows, in_rows, nrows = [], [], False, None
    for line in lines:
        m = re.match(r"built-in list: (\d+) rows", line)
        if m:
            in_rows, nrows = True, int(m.group(1))
        elif line.startswith("  "):
            (brows if in_rows else busers).append(line[2:].split("\t"))
    musers = [(M.user_count(u, tree), u) for u in user]
    for i in range(max(len(musers), len(busers))):
        mu = musers[i] if i < len(musers) else None
        bu = busers[i] if i < len(busers) else None
        ms = "no such pattern" if mu is None else "%d\t%s%s" % (mu[0], mu[1].decode("utf-8", "replace"),
                                                                 "\tmatches nothing" if mu[0] == 0 else "")
        bs = "no such pattern" if bu is None else "\t".join(bu)
        if mu is not None and bu is not None and len(bu) >= 2:
            # a pattern is shown escaped like a path; compare its bytes
            same = (str(mu[0]) == bu[0] and unescape(bu[1].encode("utf-8", "surrogateescape")) == mu[1]
                    and (bu[2:] == ["matches nothing"]) == (mu[0] == 0))
        else:
            same = False
        res.append(("counts: user patterns", same, "pattern %d" % (i + 1), ms, bs))
    table_ok = nrows == len(M.rows) == len(brows)
    table_bad = "" if table_ok else "%s rows announced, %d printed" % (nrows, len(brows))
    for r, br in zip(M.rows, brows):
        want_lim = r.limits_text.replace("`", "")
        if len(br) < 3 or br[1] != r.pattern or br[2] != r.label or \
                (br[3] if len(br) > 3 else "--") not in (want_lim, "" if want_lim == "--" else want_lim):
            table_ok = False
            table_bad = table_bad or "%s printed as %r" % (r.id, br)
        n = M.row_count(r, tree)
        res.append(("counts: built-in rows", len(br) >= 1 and br[0] == str(n), "%s %s" % (r.id, r.pattern),
                    str(n), br[0] if br else "nothing"))
    res.append(("the table as printed", table_ok, "", "the pin's %d rows: pattern, label, limits" % len(M.rows),
                table_bad or "the same"))

    offs = []
    for path, ty in tree.items():
        nc = model.split(path)
        for r in M.rows:
            if model.row_applies(r, nc, ty):
                continue
            for lim in ("L1", "L2", "L4"):
                if model.row_applies(r, nc, ty, ignore=(lim,)):
                    offs.append((r.id, lim))
    ok_all = all(x[1] for x in res)
    return res, wins, (offs if ok_all else [])


def why_not(M, path, etype):
    """For a disagreement's text: the rows a limit switched off for this entry."""
    nc = model.split(path)
    out = []
    for r in M.rows:
        if model.row_applies(r, nc, etype):
            continue
        for lim in ("L1", "L2", "L4"):
            if model.row_applies(r, nc, etype, ignore=(lim,)):
                out.append("%s is off by BR-%s" % (r.id, lim))
    return " (%s)" % "; ".join(out) if out else ""


def main(argv):
    if selftest.main():
        return 1
    if not os.path.exists(BIN):
        print("no binary at %s (make bin/belay, or set BELAY_BIN)" % BIN)
        return 2
    p = subprocess.run([BIN, "help", "watch"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if p.returncode != 0 or b"belay watch patterns" not in p.stdout:
        print("belay watch is not built in %s: nothing to compare yet (exit 3)" % BIN)
        return 3

    M = model.Model()
    scs = gen.scenarios()
    only = argv[0] if argv else None
    if only:
        scs = [s for s in scs if only in s["name"]]
    work = os.environ.get("WM_WORKDIR")
    made = None
    if not work:
        made = work = tempfile.mkdtemp(prefix="belay-watch-model-")
    os.makedirs(work, exist_ok=True)
    home = os.path.realpath(os.path.expanduser("~"))
    if (home + os.sep).startswith(os.path.realpath(work) + os.sep):
        print("WM_WORKDIR %s is above HOME: belay would not watch a directory in it" % work)
        return 2

    results = [None] * len(scs)

    def one(i):
        root = os.path.join(work, "s%04d" % i)
        if os.path.exists(root):
            shutil.rmtree(root)
        try:
            return run_scenario(M, scs[i], root)
        except Exception as e:  # a scenario that could not be run is a disagreement, in full
            return [("could not run", False, "", "a run", "%s: %s" % (type(e).__name__, e))], [], []
        finally:
            if made:
                shutil.rmtree(root, ignore_errors=True)

    with concurrent.futures.ThreadPoolExecutor(int(os.environ.get("WM_JOBS", "8"))) as ex:
        for i, r in enumerate(ex.map(one, range(len(scs)))):
            results[i] = r
    if made:
        shutil.rmtree(made, ignore_errors=True)

    cats, order, bad = {}, [], 0
    won, off = set(), set()
    for sc, (res, wins, offs) in zip(scs, results):
        won.update(wins)
        off.update(offs)
        c = cats.setdefault(sc["category"], [0, 0, 0])
        if sc["category"] not in order:
            order.append(sc["category"])
        c[2] += 1
        for what, agreed, path, msays, bsays in res:
            c[1] += 1
            if agreed:
                c[0] += 1
                continue
            bad += 1
            print("DISAGREE [%s] %s: %s" % (sc["name"], what, path))
            print("  model: %s" % msays)
            print("  belay: %s" % bsays)
    print("%-58s %9s  %s" % ("category (scenarios)", "agreed", "total"))
    tot = [0, 0]
    for k in order:
        a, t, n = cats[k]
        tot[0] += a
        tot[1] += t
        print("%-58s %9d / %d" % ("%s (%d)" % (k, n), a, t))
    print("%-58s %9d / %d" % ("all (%d)" % len(scs), tot[0], tot[1]))

    gate = []
    if not only:
        for r in M.rows:
            if r.id not in won:
                gate.append("%s never won an entry with belay agreeing" % r.id)
            for lim, has in (("L1", r.not_dir), ("L2", r.not_dep), ("L4", bool(r.excepts))):
                if has and (r.id, lim) not in off:
                    gate.append("%s was never switched off by BR-%s in a scenario that agreed" % (r.id, lim))
    for g in gate:
        print("GATE " + g)
    print("%d scenarios; %d comparisons; %d disagreements" % (len(scs), tot[1], bad))
    print("not modelled: BR-L3 (not in a new directory) needs a change, not a current entry")
    print("not modelled (adapter): notifications as turns, an unreadable background_tasks, another session's steps, hook fields beyond a row's")
    return 1 if bad or gate else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
