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
  the table    that the rows printed are the pin's (pattern, label, limits), 103 of them

And LN-16 (a large addition under one directory): for each "ln16" scenario of gen.py, a first
step on the tree, a second after the scenario's changes, and the end of the second step's line
against model.ln16(): the words that name the directory and the exclude, or nothing. Also that
a later step with no addition, and the receipt and a summary, say nothing of it.

And FK-0c (watch-show SH-2 to SH-5): each "lost" scenario of gen.py builds a directory with a git
repository (or none, or one above it), takes `belay watch step`s with and without a call open and a
`prompt` mark, removes, empties, moves and checks out files, and compares each step's line with
model.lost(): the names said `not in git`, their form, and that they lead the line.
`--seeds A-B` runs only the random ones of those seeds.

And weaker tests (weak.py, SH-12a), lost commits (commits.py, SH-5a) and keys in files (keys.py, watch-keys.md), through
the hook too.

And the quiet lines (quiet.py, watch-show SH-9 to SH-12): a turn of calls in a project, the hook's lines at
each call and at the Stop. `--seeds` runs the random ones of these too.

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
import commits   # noqa: E402
import gen       # noqa: E402
import keys      # noqa: E402
import model     # noqa: E402
import quiet     # noqa: E402
import selftest  # noqa: E402
import weak      # noqa: E402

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
                f.write(gen.content_of(sc, path))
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
               CLAUDE_PROJECT_DIR=scope,
               BELAY_LINES="all")        # watch-show SH-8: every line watch-v1 has, which adapter.py models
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


LOST_ITEM = re.compile(r"^(.*) (removed|emptied|changed back|lost data) \((?:(not in git|edits not in git)(, no copy)?|(no copy))\)$")
GIT_ITEM = re.compile(r"^(.*) (removed|replaced) \(the repository and its history\)$")


def parse_lost(out):
    """(named items as model.lost() gives them, N of `and more flagged: N lost`, whether one led the
    line behind a red circle or there is none, every other named item) from a step's output."""
    named, more, leads, others = [], 0, True, []
    for line in out.split("\n"):
        if not line.startswith("belay: "):
            continue
        body = line[len("belay: "):]
        red = body.startswith("\U0001F534 ")
        if red:
            body = body[2:]
        if body.startswith("outside tool calls: "):
            body = body[len("outside tool calls: "):]
        items = body.split(" \u00b7 ")[0].split("; ")
        here = []
        for i, it in enumerate(items):
            m, g = LOST_ITEM.match(it), GIT_ITEM.match(it)
            if g:
                here.append(i)
                named.append((g.group(1).encode(), g.group(2), None, False))
            elif m:
                here.append(i)
                named.append((m.group(1).encode(), m.group(2), m.group(3), bool(m.group(4) or m.group(5))))
            elif it.startswith("and ") and " more flagged: " in it:
                m = re.search(r"(?:: |, )(\d+) lost(?:,|$)", it)
                more += int(m.group(1)) if m else 0
            else:
                others.append(it)
        if here and (not red or here[0] != 0):
            leads = False
    return named, more, leads, others


def show_lost(items):
    return "; ".join(sorted("%s %s%s%s" % (p.decode(), w, " (%s)" % ph if ph else "", " no copy" if nc else "")
                            for p, w, ph, nc in items)) or "nothing lost"


def _short(ops):
    """A scenario's ops for a report, long contents cut."""
    return "[%s]" % ", ".join("(%s)" % ", ".join(repr(x) if len(repr(x)) < 100 else "%r...%d bytes" % (x[:40], len(x))
                                                 for x in op) for op in ops)


def run_lost(M, sc, root):
    """FK-0c: the scenario's changes and steps in a real directory, each step's line against model.lost()."""
    res = []
    root = os.path.realpath(os.path.dirname(root)) + "/" + os.path.basename(root)
    os.mkdir(root)
    for d in ("home", "state"):
        os.mkdir(os.path.join(root, d), 0o700)
    repo = os.path.join(root, "repo")
    mode = sc["repo"]
    scope = os.path.join(repo, "sub") if mode == "above" else repo
    origin = os.path.join(root, "origin")
    env = dict(os.environ)
    env.pop("BELAY_SESSION", None)
    for k in [k for k in env if k.startswith("GIT_")]:
        del env[k]
    env.update(HOME=os.path.join(root, "home"), BELAY_STATE_DIR=os.path.join(root, "state"),
               CLAUDE_CODE_ENTRYPOINT="cli", GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_NOSYSTEM="1",
               GIT_CEILING_DIRECTORIES=root, GIT_AUTHOR_NAME="m", GIT_AUTHOR_EMAIL="m@example.invalid",
               GIT_COMMITTER_NAME="m", GIT_COMMITTER_EMAIL="m@example.invalid")

    def git(args, data=None, cwd=None):
        args = ["-c", "protocol.file.allow=always"] + [origin if a == "@ORIGIN" else a for a in args]
        return subprocess.run(["git"] + args, cwd=cwd or (scope if os.path.isdir(scope) else repo), env=env,
                              input=data, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=TIMEOUT)

    def full(p):
        return os.path.join(scope, p)

    def write(p, content):
        os.makedirs(os.path.dirname(full(p)) or scope, exist_ok=True)
        with WRITES, open(full(p), "wb") as f:
            f.write(content)

    def read(q):
        with open(q, "rb") as f:
            return f.read()

    def rel(q):
        return os.fsencode(os.path.relpath(q, scope))

    def walk():
        """The regular files but what is below a .git, those named HEAD anywhere, the .git directories
        and the directories that have a .git."""
        tree, heads, gitdirs, repos = {}, {}, {}, []
        links, worktrees = {}, set()
        for d, dirs, files in os.walk(scope):
            inside = ".git" in os.path.relpath(d, scope).split(os.sep)
            if ".git" in dirs or ".git" in files:
                repos.append(d)
            if ".git" in dirs:
                gitdirs[rel(os.path.join(d, ".git"))] = os.path.join(d, ".git")
            for n in files:
                q = os.path.join(d, n)
                if os.path.islink(q) and not inside:
                    links[rel(q)] = os.fsencode(os.readlink(q))
                if n == ".git" and d != scope and b"/.git/worktrees/" in read(q):
                    worktrees.add(rel(d) + b"/")
                if os.path.isfile(q) and not os.path.islink(q):
                    if not inside:
                        tree[rel(q)] = read(q)
                    if n == "HEAD":
                        heads[rel(q)] = read(q)
        return tree, heads, gitdirs, repos, links, worktrees

    def snapshot():
        tree, heads, gitdirs, repodirs, links, worktrees = walk()
        if mode == "above" and os.path.isdir(os.path.join(repo, ".git")):
            repodirs = [repo] + repodirs
        repos = {}                                       # prefix of the files below -> what its git says
        for d in repodirs:
            prefix = b"" if d in (scope, repo) else rel(d) + b"/"
            dot = os.path.join(d, ".git")
            gd = dot
            if os.path.isfile(dot):
                gd = os.path.normpath(os.path.join(d, read(dot).decode().partition("gitdir:")[2].strip()))
                if os.sep + "worktrees" + os.sep in gd:  # no index SH-4a asks, and its objects are above
                    continue
            out = git(["rev-parse", "--show-object-format"], cwd=d)
            if out.returncode:
                continue
            algo = out.stdout.decode().strip()
            here = scope if d == repo else d
            index, cut = {}, b""
            for e in git(["ls-files", "-s", "-z"], cwd=here).stdout.split(b"\0"):
                if e:
                    meta, _, p = e.partition(b"\t")
                    index[prefix + p] = meta.split()[1].decode()
            repos[prefix] = {"dir": d, "algo": algo, "index": index,
                             "has_index": os.path.isfile(os.path.join(gd, "index")), "objdir": os.path.join(gd, "objects"),
                             "lookable": model.ASK_GIT or (algo == "sha1" and not os.path.exists(
                                 os.path.join(gd, "objects/info/alternates"))),
                             "sha1": algo == "sha1",
                             "blind": algo != "sha1" or os.path.exists(os.path.join(gd, "objects/info/alternates"))}
        for g, path in gitdirs.items():                  # SH-4a: a submodule's index, wherever its files are
            for d, _, files in os.walk(os.path.join(path, "modules")):
                if "index" not in files or "config" not in files:
                    continue
                wt = git(["config", "-f", os.path.join(d, "config"), "core.worktree"]).stdout.decode().strip()
                where = os.path.normpath(os.path.join(d, wt))
                prefix = rel(where) + b"/"
                if wt and prefix not in repos and not prefix.startswith(b"..") :
                    index = {}
                    for e in git(["--git-dir=" + d, "--work-tree=" + d, "ls-files", "-s", "-z"], cwd=d).stdout.split(b"\0"):
                        if e:
                            meta, _, p = e.partition(b"\t")
                            index[prefix + p] = meta.split()[1].decode()
                    repos[prefix] = {"dir": where, "algo": "sha1", "index": index, "has_index": True, "sha1": True,
                                     "objdir": os.path.join(d, "objects"), "lookable": True,
                                     "blind": os.path.exists(os.path.join(d, "objects/info/alternates")),
                                     "nodot": True}     # no .git there: an index of before, no repository now
        own_of = {}                                      # prefix -> the index and logs of its own repository
        if mode == "above" and os.path.isdir(os.path.join(repo, ".git")):
            repodirs = [repo] + [d for d in repodirs if d != repo]
        for d in repodirs:
            prefix = b"" if d in (scope, repo) else rel(d) + b"/"

            def gitpath(name):
                out = git(["rev-parse", "--git-path", name], cwd=scope if d == repo else d)
                if out.returncode:
                    return None
                return os.path.join(scope if d == repo else d, out.stdout.decode().strip())

            def stat(q):
                if q is None or not os.path.isfile(q):
                    return None
                st = os.stat(q)
                return (st.st_size, st.st_mtime_ns, st.st_ino)

            def content(q):
                return read(q) if q is not None and os.path.isfile(q) else None

            own_of[prefix] = {"index": stat(gitpath("index")), "head": content(gitpath("logs/HEAD")),
                              "stash": content(gitpath("logs/refs/stash"))}
            # SH-6: of a log outside, the stash's changed when its file, or with none its directory, was written
            where = gitpath("logs/refs/stash")
            if where is not None:
                where = where if os.path.isfile(where) else os.path.dirname(where)
                st = os.stat(where) if os.path.exists(where) else None
                own_of[prefix]["written"] = st and (st.st_mtime_ns, st.st_ino)
        dots = {}
        for g, path in gitdirs.items():
            log = os.path.join(path, "logs", "HEAD")
            d = os.path.dirname(path)
            prefix = b"" if d == scope else rel(d) + b"/"
            named = set(git(["for-each-ref", "--format=%(objectname)", "refs/remotes"], cwd=d).stdout.decode().split())
            if git(["remote"], cwd=d).stdout.strip():    # SH-5: a tag, where its ref says the commit
                pfile = os.path.join(path, "packed-refs")
                lines = read(pfile).decode().split("\n") if os.path.isfile(pfile) else []
                peeled = {a.split(" ")[0]: b[1:] for a, b in zip(lines, lines[1:]) if b.startswith("^")}
                for o in git(["for-each-ref", "--format=%(objectname)", "refs/tags"], cwd=d).stdout.decode().split():
                    named.add(peeled.get(o, o))          # an annotated tag's own id is no commit
            dots[g] = {"log": read(log) if os.path.isfile(log) else None, "dir": d,
                       "lookable": repos.get(prefix, {}).get("lookable", False),
                       "remotes": named}
        runnable = set(p for p in tree if os.stat(os.path.join(os.fsencode(scope), p)).st_mode & 0o100)
        at = {}                                          # FK-0a: was it written again?
        for p in list(tree) + list(links):
            st = os.lstat(os.path.join(os.fsencode(scope), p))
            at[p] = (st.st_ino, st.st_ctime_ns)
        return dict({"tree": tree, "heads": heads, "repos": repos, "dots": dots, "x": runnable, "own": own_of}, at=at,
                    links=links, worktrees=worktrees)

    def above(snap, path):
        """The prefixes of the repositories above the path, the nearest first."""
        return sorted((p for p in snap["repos"] if path.startswith(p)), key=len, reverse=True)

    def credential(p):
        c = M.classify(p, "f", [])
        # BR-82: a template is no credentials file, and no copy is kept of one all the same (BR-K1)
        name = p.split(b"/")[-1].lower()
        template = name.startswith(b".env") and name.endswith((b".example", b".sample", b".template", b".dist"))
        return template or c is not None and c[0] == "credentials"

    def held(objdir, names, algo):
        """The names among a repository's own objects, loose or packed (not its alternates')."""
        out = set(n for n in names if os.path.isfile(os.path.join(objdir, n[:2], n[2:])))
        pack = os.path.join(objdir, "pack")
        for f in os.listdir(pack) if os.path.isdir(pack) else ():
            if f.endswith(".idx"):
                lines = git(["show-index", "--object-format=" + algo], read(os.path.join(pack, f)),
                            cwd=root).stdout.decode().split("\n")
                out |= names & set(line.split()[1] for line in lines if line)
        return out

    def asked(d, names):
        """SH-4a: git's own answer."""
        out = git(["cat-file", "--batch-check"], "".join(n + "\n" for n in names).encode(), cwd=d)
        return set(line.split()[0] for line in out.stdout.decode().split("\n")
                   if line and not line.endswith(" missing"))

    def known(snap_b, snap_a, spoken_tree, gone_top, copied):
        """model.lost()'s `has`, from the two ends of a step."""
        forms = []
        for t in (spoken_tree, snap_a["tree"], snap_b["tree"]):
            for c in t.values():
                forms += model.git_forms(c)
        found = {}
        for prefix, r in snap_a["repos"].items():
            if not forms or r.get("nodot"):
                continue
            names = set(model.blob_name(c, r["algo"]) for c in forms)
            d = scope if r["dir"] == repo else r["dir"]
            found[prefix] = asked(d, names) if model.ASK_GIT \
                else held(r["objdir"], names, r["algo"]) if r["algo"] == "sha1" else set()   # by names of sha1

        def taken(prefix, path):
            """SH-4a: the path's contents in what git took itself in the step."""
            r = snap_a["repos"][prefix]
            d = scope if r["dir"] == repo else r["dir"]
            logs_a, logs_b = snap_a["own"].get(prefix, {}), snap_b["own"].get(prefix, {})
            old = (logs_b.get("head") or b"").split(b"\n")
            gained = b"\n".join(x for x in (logs_a.get("head") or b"").split(b"\n") if x not in old)
            commits = model.log_ids(gained)[-16:]
            stashed = model.log_ids(logs_a.get("stash"))[-16:]
            name = (path if mode != "above" or prefix else b"sub/" + path)[len(prefix):]
            out = []
            for c in commits + stashed + [x + "^3" for x in stashed]:
                got = git(["cat-file", "blob", c.encode() + b":" + name], cwd=d)
                if not got.returncode:
                    out.append(got.stdout)
            return out

        def has(path, content):
            if snap_a["tree"].get(path) == content:          # named from the file itself
                return ask(path, content, copied | {content})
            return ask(path, content, copied)

        def ask(path, content, copied):
            now = [p for p in above(snap_a, path) if not snap_a["repos"][p].get("nodot")]
            then = above(snap_b, path)
            indexed = [p for p in then if snap_b["repos"][p]["has_index"]]
            br = indexed[0] if indexed else None
            at_hand = br is not None and model.INDEX_COPY and not (mode == "above" and br == b"")   # READING 35
            # SH-4a: a repository with no index file lists nothing: there is nothing not at hand
            if br is None and any(not (mode == "above" and p == b"") for p in then):
                at_hand = True
            if br == b"" and gone_top:           # that index does not count, at hand or not
                at_hand = True
            ib = None
            if br is not None and at_hand and not (br == b"" and gone_top):
                ib = snap_b["repos"][br]["index"].get(path)
            nr = now[0] if now else None
            algo = (snap_a["repos"][nr] if now else snap_b["repos"][then[0]] if then else {"algo": "sha1"})["algo"]
            objects = set()
            for p in now:
                objects |= found.get(p, set())
            in_now = False
            if now and model.ASK_GIT:
                r = snap_a["repos"][nr]
                d = scope if r["dir"] == repo else r["dir"]
                in_now = path in r["index"] or git(["rev-parse", "-q", "--verify",
                                                    b"HEAD:./" + path[len(nr):]], cwd=d).returncode == 0
            return model.git_has(content, {"repo_now": bool(now), "repo_before": bool(then), "algo": algo,
                                           "objects": objects, "before_at_hand": at_hand, "index_before": ib,
                                           "in_now": in_now,
                                           "taken": model.ASK_GIT and bool(now) and model.took_itself(content, taken(nr, path)),
                                           "blind": not model.ASK_GIT and any(snap_a["repos"][p]["blind"] for p in now)},
                                 copied)
        return has

    # -- the start
    if mode == "shared" or any("@ORIGIN" in op for op in sc["setup"] + sc["ops"]):
        git(["init", "-q", "-b", "main", origin], cwd=root)
        for n, c in (("o.txt", b"origin one\n"), ("lib/o2.txt", b"origin two\n")):
            os.makedirs(os.path.dirname(os.path.join(origin, n)), exist_ok=True)
            with WRITES, open(os.path.join(origin, n), "wb") as f:
                f.write(c)
        git(["add", "-A"], cwd=origin)
        git(["commit", "-qm", "o"], cwd=origin)
    if mode == "shared":
        git(["clone", "-q", "--shared", origin, repo], cwd=root)
    else:
        os.mkdir(repo)
    if not os.path.isdir(scope):
        os.mkdir(scope)
    if mode in ("top", "above", "sha256"):
        git(["init", "-q", "-b", "main"] + (["--object-format=sha256"] if mode == "sha256" else []) + [repo])
    for op in sc["setup"]:
        if op[0] == "write":
            write(op[1], op[2])
        elif op[0] == "chmod":
            os.chmod(full(op[1]), 0o755)
        else:
            git(list(op[1:]))
    donttouch = []
    if sc["dt"]:
        donttouch = model.parse_donttouch(sc["dt"])[1]

    copied = set()
    snaps = []                      # one for each step: the checkpoint it leaves
    markers, starts, calls = {}, {}, set()
    records = []                    # one for each step, as model.own() reads them

    def record(prev, snap, open_sessions, undo=False):
        dot = lambda s: {g: b"" for g in s["dots"]}
        records.append({"before": prev["tree"] if prev else {}, "after": snap["tree"], "open": open_sessions,
                        "undo": undo, "dbefore": dot(prev) if prev else {}, "dafter": dot(snap)})
    closed = False
    ops = [("step",)] + sc["ops"]
    for op in ops:
        k = op[0]
        if k in ("step", "mark") and mode == "above":
            time.sleep(1.1)          # SH-6: a log outside goes by the second of the before checkpoint
        if k == "mark":
            s = op[1] if len(op) > 1 else "m"
            rc, out = belay(["watch", "mark", "--scope", scope, "--session", s, "--name", "prompt"], env)
            if rc:
                res.append(("lost setup", False, sc["name"], "mark exits 0", "exit %d: %r" % (rc, out[:200])))
            markers[s] = len(snaps) - 1
        elif k == "close":
            s = op[2] if len(op) > 2 else "m"
            rc, out = belay(["watch", "close", "--scope", scope, "--session", s, "--id", op[1]], env)
            if rc:
                res.append(("lost setup", False, sc["name"], "close exits 0", "exit %d: %r" % (rc, out[:200])))
            calls.discard((s, op[1]))
            closed = True
        elif k == "step":
            s = op[3] if len(op) > 3 else "m"
            args = ["watch", "step", "--scope", scope, "--session", s]
            if s not in starts:
                args.append("--first-ok")
            if len(op) > 1 and op[1]:
                args += ["--" + op[1], op[2]]
            snap = snapshot()
            copied.update(c for p, c in snap["tree"].items() if not credential(p) and model.keeps(c))
            want = set()
            open_sessions = set(x for x, _ in calls)
            if snaps:
                prev = snaps[-1]
                at = model.spoken_at(open_sessions, s, markers, starts)
                spoken = snaps[at] if at is not None else snap

                def has_commit(g, cid):
                    d = snap["dots"][g]["dir"]
                    return git(["cat-file", "-e", cid + "^{commit}"], cwd=d).returncode == 0

                mine = open_sessions or {s}
                began = [starts[x] for x in mine if x in starts]
                since = min(began) if began else len(records)
                dot_records = [{"before": r["dbefore"], "after": r["dafter"], "open": r["open"], "undo": r["undo"]}
                               for r in records]
                gitdirs = model.sh5(prev["dots"], snap["dots"], snap["heads"], has_commit, spoken["dots"],
                                    lambda g: model.own(dot_records, mine, since, g, {}))

                def index_written(path):
                    at_ = [p for p in snap["own"] if path.startswith(p)]
                    if not at_:
                        return False
                    p = max(at_, key=len)
                    now_ = snap["own"][p]["index"]
                    return now_ is not None and now_ != prev["own"].get(p, {}).get("index")

                step = {"called": bool(calls) or closed, "spoken": spoken["tree"], "before": prev["tree"],
                        "after": snap["tree"], "gitdirs": gitdirs, "runnable": spoken["x"],
                        "own": lambda p: model.own(records, mine, since, p, snap["tree"]),
                        "index_written": index_written}
                gone_top = model.top_gone(prev["dots"], snap["dots"])
                want = model.lost(step, known(prev, snap, spoken["tree"], gone_top, copied), copied, donttouch)
            rc, out = belay(args, env)
            text = out.decode("utf-8", "replace").strip()
            named, more, leads, others = parse_lost(text)
            starts.setdefault(s, len(snaps))
            record(snaps[-1] if snaps else None, snap, open_sessions)
            snaps.append(snap)
            closed = False
            if len(op) > 1 and op[1]:
                (calls.add if op[1] == "begin" else calls.discard)((s, op[2]))
            ok = (rc == 0 and leads and len(set(named)) == len(named) and set(named) <= want
                  and len(named) + more == len(want))
            # SH-5: what goes with a .git is noted (the line does not tell a note from a flag but in this count)
            for g, w, ph, _ in want:
                if ph is None and w in ("removed", "replaced") and re.search(r"more flagged: [^;]*git hooks", text):
                    ok = False
            res.append(("lost: a step's line", ok, "step %d" % len(snaps),
                        show_lost(want) + ("" if not want else ", named first"),
                        (text or "(nothing)") + (" [exit %d]" % rc if rc else "")))
            sc.setdefault("_named", []).extend(want)
            last_text = text
        elif k == "undo":                                    # UN-4, UN-5: a step, then the undo's own call
            s = op[1] if len(op) > 1 else "m"
            mid = snapshot()
            belay(["watch", "step", "--scope", scope, "--session", s], env)
            record(snaps[-1], mid, set(x for x, _ in calls))
            snaps.append(mid)
            rc, out = belay(["undo", "--scope", scope, "--session", s], env)
            snap = snapshot()
            copied.update(c for p, c in snap["tree"].items() if not credential(p) and model.keeps(c))
            record(snaps[-1], snap, {s}, undo=True)
            snaps.append(snap)
            if snap["tree"] != mid["tree"]:
                sc["_undone"] = True
        elif k == "sh6":                                     # SH-6: which of these the summary flags
            prev, snap = snaps[-2], snaps[-1]
            rc, out = belay(["watch", "summary", "--scope", scope, "--session", "m", "--since", "q"], env)
            text = out.decode("utf-8", "replace")
            flagged = " ".join(line.split(" flagged: ", 1)[1] for line in text.split("\n") if " flagged: " in line)
            want_f, got_f = [], []
            for p in (os.fsencode(x) for x in op[1]):
                b, a = prev["tree"].get(p), snap["tree"].get(p)
                if re.search(r"(?:^|; )" + re.escape(p.decode()) + " ", flagged):
                    got_f.append(p)
                link, was_link = snap["links"].get(p), prev["links"].get(p)
                if link is not None:
                    a = None
                    if link == was_link and prev["at"].get(p) == snap["at"].get(p):
                        continue
                elif a == b and was_link is None and prev["at"].get(p) == snap["at"].get(p):
                    continue
                if was_link is not None:                     # what was there before is the link
                    b = was_link
                # FK-0: as at the session's start; FK-0a: written, and as at the step's start
                as_began = a is not None and (a == b or a == snaps[starts["m"]]["tree"].get(p))
                # FK-0b: a test file is flagged emptied or removed, not added or merely modified
                test = b"tests" in p.split(b"/")
                if test and (b is None or (a and a != b)) and not as_began:
                    continue
                # LN-20: not one that moved: a test source after the step has its content
                if test and a is None and any(c == b and q.endswith(p[p.rfind(b"."):]) and b"tests" in q.split(b"/")
                                              for q, c in snap["tree"].items()):
                    continue
                pre = max([x for x in snap["own"] if p.startswith(x)], key=len)
                old, new = prev["own"].get(pre, {}), snap["own"][pre]
                d, rest = os.path.join(os.fsencode(scope), pre), p[len(pre):]

                def at(rev, d=d, rest=rest):
                    r = git(["rev-parse", "-q", "--verify", os.fsencode(rev) + b":./" + rest], cwd=d)
                    return r.stdout.decode().strip() if r.returncode == 0 else None

                c = a if a is not None else link if link is not None else b
                here = a if a is not None else link
                algo = git(["rev-parse", "--show-object-format"], cwd=d).stdout.decode().strip() or "sha1"
                names = () if here is None else [model.blob_name(x, algo) for x in model.git_forms(here)]
                have_copied = copied | {link} if link is not None else copied
                outside = mode == "above" and pre == b""
                stash = new["stash"]
                if outside and old.get("written") != new.get("written"):
                    stash = (stash or b"") + b"\0written"
                before_names = () if b is None else [model.blob_name(x, algo) for x in model.git_forms(b)]
                wrote = model.git_wrote(old.get("head"), new["head"], old.get("stash"), stash, as_began,
                                        any(p.startswith(w) for w in prev["worktrees"] ^ snap["worktrees"]),
                                        at if model.ASK_GIT else None, a is None and link is None, names,
                                        outside, before_names)
                have = known(prev, snap, {p: c}, False, have_copied)(p, c)
                if not (wrote and have):
                    want_f.append(p)
            res.append(("lost: what git did", rc == 0 and want_f == got_f, "step %d" % len(snaps),
                        "flagged: %s" % ([p.decode() for p in want_f]), text.strip() or "(nothing)"))
            sc["_sh6"] = sc.get("_sh6", []) + [(len(want_f), len(op[1]))]
        elif k == "span":                                   # a marker of the model's own
            belay(["watch", "mark", "--scope", scope, "--session", "m", "--name", "q"], env)
        elif k == "flags":                                  # SH-5: flagged since `span`: these, none else under a .git
            rc, out = belay(["watch", "summary", "--scope", scope, "--session", "m", "--since", "q"], env)
            text = out.decode("utf-8", "replace")
            flagged = " ".join(line.split(" flagged: ", 1)[1] for line in text.split("\n") if " flagged: " in line)
            under = re.findall(r"(?:^|; )((?:[^ ;]+/)?\.git/[^ ;]+) ", flagged)
            ok = rc == 0 and all(e in flagged for e in op[1]) and all(any(e.startswith(u) for e in op[1]) for u in under) \
                and not re.search(r"more flagged: [^;]*git hooks", flagged)
            res.append(("lost: what is flagged", ok, "step %d" % len(snaps), "flagged: %s" % (", ".join(op[1]) or "nothing under .git"),
                        text.strip() or "(nothing)"))
        elif k == "quiet":                                  # SH-6: the step before this flagged nothing
            res.append(("lost: no flag", "\U0001F534" not in last_text, "step %d" % len(snaps), "no red circle",
                        last_text or "(nothing)"))
        elif k == "git":
            git(list(op[1:]))
        elif k == "link":
            if os.path.isfile(full(op[1])):
                os.unlink(full(op[1]))
                os.symlink(op[2], full(op[1]))
        elif k == "put":
            if not os.path.isdir(full(op[1])):
                write(op[1], op[2])
        elif k in ("rmgit", "reinit", "mvgit", "rmtree"):
            d = os.path.join(scope, op[1]) if len(op) > 1 else scope
            dot = d if k == "rmtree" else os.path.join(d, ".git")
            if os.path.isdir(dot):
                if k == "mvgit":
                    if not os.path.exists(os.path.join(d, "old-git")):
                        os.rename(dot, os.path.join(d, "old-git"))
                else:
                    algo = git(["rev-parse", "--show-object-format"], cwd=d).stdout.decode().strip() or "sha1"
                    shutil.rmtree(dot)
                    if k == "reinit":
                        git(["init", "-q", "-b", "main", "--object-format=" + algo], cwd=d)
        else:
            p = op[1]
            if not os.path.isfile(full(p)):
                continue
            if k == "rm":
                os.unlink(full(p))
            elif k == "empty":
                write(p, b"")
            elif k == "edit":
                write(p, op[2])
            elif k in ("mv", "cp"):
                if not os.path.isdir(full(op[2])) and op[2] != p:
                    os.makedirs(os.path.dirname(full(op[2])) or scope, exist_ok=True)
                    with WRITES:
                        (os.replace if k == "mv" else shutil.copyfile)(full(p), full(op[2]))
    bad = [r for r in res if not r[1]]
    if bad:
        res = [(w, a, pth, m, b + "\n  scenario: repo=%s dt=%r setup=%r ops=%r" % (sc["repo"], sc["dt"], _short(sc["setup"]), _short(sc["ops"]))
                if r_i == 0 else b) for r_i, (w, a, pth, m, b) in enumerate(bad)] + [r for r in res if r[1]]
    return res, [], []


def run_quiet(M, sc, root):
    """watch-show SH-9 to SH-12: the hook's lines at each call and at the Stop, quiet as it comes."""
    scope = os.path.join(root, "proj")
    os.makedirs(scope)
    os.mkdir(os.path.join(root, "home"))
    os.mkdir(os.path.join(root, "state"), 0o700)
    env = dict(os.environ)
    for k in ("BELAY_SESSION", "BELAY_LINES", "CLAUDE_PLUGIN_OPTION_EVERY_CALL"):
        env.pop(k, None)
    env.update(HOME=os.path.join(root, "home"), BELAY_STATE_DIR=os.path.join(root, "state"), CLAUDE_PROJECT_DIR=scope)

    def write(p, content):
        q = os.path.join(os.fsencode(scope), p)
        os.makedirs(os.path.dirname(q), exist_ok=True)
        if os.path.islink(q):
            os.unlink(q)                                      # never written through
        with WRITES, open(q, "wb") as f:
            f.write(content)

    def hook(ev):
        p = subprocess.run([BIN, "hook", "claude-code", HOOK_NAME[ev["ev"]]], env=env, cwd=scope,
                           input=hook_input(ev, scope).encode(), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           timeout=TIMEOUT)
        text = p.stdout.decode("utf-8", "replace").strip()
        if not text:
            return []
        try:
            msg = json.loads(text).get("systemMessage", "")
        except ValueError:
            return ["(not JSON) " + text[:200]]
        return msg.split("\n") if msg else []

    for p, c in sc["init"]:
        write(p, c)
    calls, (groups, way, files) = quiet.simulate(M, sc)
    hook({"ev": "start", "source": "startup"})
    hook({"ev": "prompt", "pid": "p1"})
    res = []
    for i, ops in enumerate(sc["calls"]):
        call = {"pid": "p1", "id": "t%d" % i, "tool": "Bash"}
        hook(dict(call, ev="pre"))
        for op in ops:
            q = os.path.join(os.fsencode(scope), op[1])
            if op[0] == "write":
                write(op[1], op[2])
            elif op[0] == "rm" and (os.path.isfile(q) or os.path.islink(q)):
                os.unlink(q)
            elif op[0] == "link":                             # a relative target, inside the project
                os.makedirs(os.path.dirname(q), exist_ok=True)
                if os.path.lexists(q):
                    os.unlink(q)
                os.symlink(op[2], q)
            elif op[0] == "rmtree" and os.path.isdir(q):
                shutil.rmtree(q)
        got = hook(dict(call, ev="post"))
        g, wy = calls[i]
        if g:
            want = quiet.check_red(g, wy, got[0] if len(got) == 1 else None)
        else:
            want = None if not got else "(nothing)"
        res.append(("quiet: at a call", want is None, "call %d" % i, want, "\n".join(got) or "(nothing)"))
    got = hook({"ev": "stop", "pid": "p1", "bg": []})
    bad = []
    rest = list(got)
    if groups:
        want = quiet.check_red(groups, way, rest.pop(0) if rest else None)
        if want:
            bad.append(want)
    if files:
        want = quiet.check_files(files, rest.pop(0) if rest else None)
        if want:
            bad.append(want)
    if rest:
        bad.append("no further line")
    res.append(("quiet: at the turn's end", not bad, "stop", " / ".join(bad), "\n".join(got) or "(nothing)"))
    offs = []
    if all(r[1] for r in res):                       # BR-L7 off, at a step
        if any(op[0] == "write" and op[1].endswith(b".pth") and not model.runs_code(op[2])
               for ops in sc["calls"] for op in ops):
            offs = [(r.id, "L7") for r in M.rows if r.only_code]
    else:
        res = [(a, b, c, d, e + "\n  scenario: init=%r calls=%r" % (_short(sc["init"]), [_short(o) for o in sc["calls"]])
                if not b else e) for a, b, c, d, e in res]
    return res, [], offs


def run_scenario(M, sc, root):
    if sc.get("kind") == "keys":
        return keys.run(sc, root, BIN, hook_input, sc.setdefault("_keys", [])), [], []
    if sc.get("kind") == "weak":
        return weak.run(sc, root, BIN, hook_input, sc.setdefault("_said", [])), [], []
    if sc.get("kind") == "commits":
        return commits.run(sc, root, BIN, hook_input, sc.setdefault("_kinds", [])), [], []
    """A list of comparisons: (what, agreed, path or '', model says, belay says)."""
    if sc.get("kind") == "ln16":
        return run_ln16(M, sc, root)
    if sc.get("kind") == "events":
        return run_events(M, sc, root)
    if sc.get("kind") == "quiet":
        return run_quiet(M, sc, root)
    if sc.get("kind") == "lost":
        return run_lost(M, sc, root)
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
        c = M.classify(path, tree[path], user)              # BR-L7: `patterns` goes by the name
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


WAIVED = ()                              # gates a build cannot meet (run_wasi.py)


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
    seeds = None
    if argv[:1] == ["--seeds"]:
        a, _, b = argv[1].partition("-")
        seeds, argv = range(int(a), int(b or a) + 1), argv[2:]
    if seeds is None:
        scs = gen.scenarios() + quiet.hand(gen.db, gen.PTH_CONTENTS) + quiet.randomized(range(1, 121), gen.db) \
            + quiet.script_chains(range(1, 121)) \
            + commits.hand() + commits.chains(range(1, 121)) \
            + weak.hand() + weak.chains(range(1, 121)) \
            + keys.hand() + keys.chains(range(1, 121))
    else:
        scs = gen.lost_seeded(seeds) + quiet.randomized(seeds, gen.db) + quiet.script_chains(seeds) + commits.chains(seeds) + weak.chains(seeds) \
            + keys.chains(seeds)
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
    if not only and seeds is None:
        for r in M.rows:
            if r.id not in won and not r.only_install:          # BR-L8 flags only at a step: below
                gate.append("%s never won an entry with belay agreeing" % r.id)
            for lim, has in (("L1", r.not_dir), ("L2", r.not_dep), ("L4", bool(r.excepts)), ("L7", r.only_code)):
                if has and (r.id, lim) not in off and not r.only_install:     # it never wins an entry
                    gate.append("%s was never switched off by BR-%s in a scenario that agreed" % (r.id, lim))
    if not only and seeds is None:                       # the quiet lines' own: each was expected somewhere
        said = [quiet.simulate(M, sc) for sc in scs if sc.get("kind") == "quiet"]
        texts = [g[1] for calls, stop in said for groups in [c[0] for c in calls] + [stop[0]] for g in groups]
        for need in ("new install script: ", "install script changed: ", "/ (", "data gone from ", "data gone, with no copy, from ", "changed and put back", " and "):
            if not any(need in t for t in texts):
                gate.append("no quiet scenario expects %r" % need)
        if not any(p.split(b"/")[-1] in quiet.LOCKS for _, stop in said for p in stop[2]):
            gate.append("no quiet scenario expects a lockfile among a turn's files")
    if not only and seeds is None:                       # SH-5a: each way of letting go was lost somewhere
        kinds = set(k for sc in scs for k in sc.get("_kinds", ()))
        for need in ("delete", "reset", "push", "stash"):
            if kinds and need not in kinds and any(sc.get("kind") == "commits" and "_kinds" in sc for sc in scs):
                gate.append("no commits scenario expects a %s" % need)
    if not only and seeds is None:                       # SH-12a: said in red, and beside the files
        said = set(k for sc in scs for k in sc.get("_said", ()))
        for need in ("red", "beside"):
            if said and need not in said and any(sc.get("kind") == "weak" and "_said" in sc for sc in scs):
                gate.append("no weak scenario expects %r" % need)
    if not only and seeds is None:                       # watch-keys: each form of item said, and none
        said = set(k for sc in scs for k in sc.get("_keys", ()))
        for need in ("nothing", "a shape", "N keys from .env", "API_KEY from .env", "password from ~/.netrc",
                     "private key from ~/.ssh/id_x",
                     "N keys committed", "N keys from .env committed", "password committed", "a shape committed"):
            if said and need not in said and any(sc["name"] == "keys netrc" and "_keys" in sc for sc in scs):
                gate.append("no keys scenario expects %r" % need)
    gate = [g for g in gate if g not in WAIVED]
    for g in gate:
        print("GATE " + g)
    print("%d scenarios; %d comparisons; %d disagreements" % (len(scs), tot[1], bad))
    print("not modelled: BR-L3 (not in a new directory) needs a change, not a current entry")
    if not only:
        seen = set((w, nc) for sc in scs for _, w, _, nc in sc.get("_named", ()))
        need = [("removed", False), ("removed", True), ("emptied", False), ("changed back", False),
                ("lost data", False), ("lost data", True)]
        for w, nc in need:
            text = "no scenario expects %r%s" % (w, " with no copy" if nc else "")
            if (w, nc) not in seen and text not in WAIVED:
                print("GATE " + text)
                gate.append(w)
        print("FK-0c: %d expected names over %d scenarios" % (sum(len(sc.get("_named", ())) for sc in scs),
                                                             sum(sc.get("kind") == "lost" for sc in scs)))
    print("not modelled (adapter): notifications as turns, an unreadable background_tasks, another session's steps, hook fields beyond a row's")
    return 1 if bad or gate else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
