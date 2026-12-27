#!/usr/bin/env python3
"""Black-box harness: build each scenario, record it with belay, undo, compare with model.py.

usage: run.py [--seeds A-B] [--jobs N] [-v] [--only NAME]
"""
import argparse
import concurrent.futures
import hashlib
import json
import os
import random
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import traceback

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gen      # noqa: E402
import model    # noqa: E402
from model import Entry  # noqa: E402

BIN = os.path.abspath(os.environ.get("BELAY_BIN") or os.path.join(os.getcwd(), "bin", "belay"))
BIG = model.LIMIT + 1     # just over UN-K1's limit


def content(kind, n):
    if kind == "t":
        return b"text %d\n" % n
    if kind == "gitcfg":
        return b"[core]\n\trepositoryformatversion = 0\n\tbare = false\n\tlogallrefupdates = true\n# %d\n" % n
    if kind == "t64":
        return (b"%d " % n) + b"x" * model.STORE_MAX
    size = {"b": 300, "big": BIG, "max": model.LIMIT}[kind]
    seed = hashlib.sha256(b"%s %d" % (kind.encode(), n)).digest()
    return (b"\0" + seed * (size // len(seed) + 1))[:size]


class World:
    """One scenario's directory, its snapshots and the history the model reads."""

    def __init__(self, sc, root, live):
        self.live = live
        self.root = root
        self.tree = os.path.join(root, "tree")
        self.wt = sc.get("wt", False)
        self.scope = os.path.join(self.tree, "proj") if sc["sub"] else \
            os.path.join(self.tree, "wt") if self.wt else self.tree
        for d in ("tree", "home", "state"):
            os.mkdir(os.path.join(root, d), 0o700 if d == "state" else 0o755)
        if sc["sub"] or self.wt:
            os.mkdir(self.scope)
        e = {k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "BELAY_", "XDG_", "CLAUDE"))}
        e.update(HOME=os.path.join(root, "home"), XDG_STATE_HOME=os.path.join(root, "state"),
                 BELAY_STATE_DIR=os.path.join(root, "state"), GIT_CONFIG_NOSYSTEM="1",
                 GIT_CONFIG_GLOBAL="/dev/null", GIT_OPTIONAL_LOCKS="0")
        self.env = e
        self.history = []
        self.open = []
        self.blobs = {}          # sha256 -> git blob sha1
        self.cache = {}
        self.proof = False
        self.last = None
        self.excluded = set()
        self.sealed = {}
        self.headlog = b""
        self.notes = {}          # UN-15: session -> names to be told

    # ---- programs
    def run(self, args, stdin=None, cwd=None):
        p = subprocess.run(args, env=self.env, cwd=cwd or self.root, input=stdin, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, timeout=120)
        return p.returncode, p.stdout, p.stderr

    def belay(self, *args, stdin=None):
        if not self.live:
            return 0, b"", b""
        return self.run([BIN] + list(args), stdin)

    def git(self, d, *args, stdin=None):
        return self.run(["git", "-C", d, "-c", "user.name=m", "-c", "user.email=m@m", "-c", "gc.auto=0",
                         "-c", "maintenance.auto=false", "-c", "core.autocrlf=false"] + list(args), stdin)

    # ---- edits
    def path(self, p):
        return os.fsencode(self.scope) + b"/" + os.fsencode(p)

    def clear(self, full):
        if os.path.islink(full) or (os.path.exists(full) and not os.path.isdir(full)):
            os.unlink(full)
        elif os.path.isdir(full):
            shutil.rmtree(full)

    def parents(self, p):
        cur = os.fsencode(self.scope)
        for c in os.fsencode(p).split(b"/")[:-1]:
            cur += b"/" + c
            if os.path.islink(cur) or (os.path.lexists(cur) and not os.path.isdir(cur)):
                os.unlink(cur)
            if not os.path.isdir(cur):
                os.mkdir(cur)

    def edit(self, op):
        try:
            self.edit_(op)
        except PermissionError:      # a directory nobody may write in: the program doing it fails too
            pass

    def edit_(self, op):
        k = op[0]
        if k == "w":
            self.parents(op[1])
            full = self.path(op[1])
            mode = None
            if os.path.isfile(full) and not os.path.islink(full):
                mode = stat.S_IMODE(os.stat(full).st_mode)
                if not mode & 0o200:
                    os.chmod(full, mode | 0o200)
            else:
                self.clear(full)
            with open(full, "wb") as f:
                f.write(content(*op[2]))
            if mode is not None:
                os.chmod(full, mode)
        elif k == "rm":
            full = self.path(op[1])
            if os.path.lexists(full) or os.path.exists(full):
                self.clear(full)
        elif k == "mv":
            a, b = self.path(op[1]), self.path(op[2])
            if os.path.lexists(a) and not (b + b"/").startswith(a + b"/"):
                self.parents(op[2])
                if os.path.lexists(a) and not os.path.isdir(b):
                    if os.path.isdir(a) and os.path.lexists(b):
                        os.unlink(b)
                    os.replace(a, b)
        elif k == "mkdir":
            self.parents(op[1])
            full = self.path(op[1])
            if not os.path.isdir(full) or os.path.islink(full):
                self.clear(full) if os.path.lexists(full) else None
                os.mkdir(full)
        elif k == "chmod":
            full = self.path(op[1])
            if os.path.lexists(full) and not os.path.islink(full) and not os.path.isdir(full):
                os.chmod(full, op[2])
            elif os.path.isdir(full) and not os.path.islink(full):
                os.chmod(full, op[2] | 0o700)
        elif k in ("ln", "fifo"):
            p = op[2] if k == "ln" else op[1]
            self.parents(p)
            full = self.path(p)
            if os.path.lexists(full):
                self.clear(full)
            if k == "ln":
                os.symlink(os.fsencode(op[1]), full)
            else:
                os.mkfifo(full, 0o644)
        elif k == "touch":
            full = self.path(op[1])
            if os.path.isfile(full) and not os.path.islink(full):
                os.utime(full, ns=(10 ** 18, 10 ** 18 + random.randrange(10 ** 9)))
        elif k == "dchmod":
            full = self.path(op[1]) if op[1] != "." else os.fsencode(self.scope)
            if os.path.isdir(full) and not os.path.islink(full):
                if not op[2] & 0o400 and os.access(full, os.R_OK):
                    self.snapshot()
                    rel = b"" if op[1] == "." else os.fsencode(op[1])
                    self.sealed[rel] = {q: e for q, e in self.truth.items() if model.under(q, rel)}
                os.chmod(full, op[2])
        elif k == "sleep":
            time.sleep(op[1])
        elif k == "worktree":
            main = os.path.join(self.tree, "main")
            os.mkdir(main)
            self.git(main, "init", "-q", "-b", "main")
            for n, d in (("f", b"one\n"), ("g", b"two\n")):
                with open(os.path.join(main, n), "wb") as f:
                    f.write(d)
            self.git(main, "add", "-A")
            self.git(main, "commit", "-qm", "0")
            os.rmdir(self.scope)
            self.git(main, "worktree", "add", "-q", "-b", "side", self.scope)
        elif k == "git":
            d = {".": self.scope, "^": self.tree}.get(op[1]) or os.path.join(self.scope, op[1])
            if op[2] == "init":
                os.makedirs(d, exist_ok=True)
            elif self.repo_of(os.fsencode(d)) is None:
                return
            self.git(d, *op[2:])

    # ---- snapshots
    def snapshot(self):
        out = {}
        unread = set()
        st = os.lstat(self.scope)
        out[b""] = Entry("d", stat.S_IMODE(st.st_mode), "", 0, False, (0, st.st_ino, 0))

        def walk(d, rel):
            try:
                entries = list(os.scandir(d))
            except PermissionError:
                unread.add(rel[:-1])
                return
            for ent in entries:
                p = rel + ent.name
                st = os.lstat(ent.path)
                mode, m = stat.S_IMODE(st.st_mode), st.st_mode
                stamp = (st.st_mtime_ns, st.st_ino, st.st_ctime_ns)   # a ctime that moved makes a step (LN-17)
                if stat.S_ISDIR(m):
                    out[p] = Entry("d", mode, "", 0, False, stamp)
                    walk(ent.path, p + b"/")
                elif stat.S_ISLNK(m):
                    out[p] = Entry("l", 0o777, os.readlink(ent.path), 0, False, stamp)
                elif stat.S_ISREG(m):
                    key = (st.st_ino, st.st_mtime_ns, st.st_ctime_ns, st.st_size)
                    got = self.cache.get(key)
                    if got is None:
                        with open(ent.path, "rb") as f:
                            data = f.read()
                        sha = hashlib.sha256(data).hexdigest()
                        text = b"\0" not in data
                        if text:
                            try:
                                data.decode()
                            except UnicodeDecodeError:
                                text = False
                        self.blobs[sha] = hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()
                        got = self.cache[key] = (sha, text)
                    out[p] = Entry("f", mode, got[0], st.st_size, got[1], stamp)
                else:
                    out[p] = Entry("p", mode, "", 0, False, stamp)
        walk(os.fsencode(self.scope), b"")
        for d in sorted(unread):
            out.update(self.sealed.get(d, {}))
        excl = {e for e in self.excluded if e in out}
        hidden = (frozenset(unread), frozenset(excl))
        self.truth, self.hidden = out, hidden
        return {p: e for p, e in out.items() if model.known(out, hidden, p) is not model.UNKNOWN}

    def repo_of(self, d):
        top = os.fsencode(self.tree)
        while d.startswith(top):
            if os.path.isfile(d + b"/.git") or os.path.isdir(d + b"/.git") and os.path.exists(d + b"/.git/HEAD"):
                return d
            d = os.path.dirname(d)
        return None

    def repos(self, tree):
        """{prefix: directory}: repositories in the directory, and b'^' for one above it."""
        out = {}
        sc = os.fsencode(self.scope)
        for p, e in tree.items():
            c = p.split(b"/")
            if c[-1] == b".git" and e.t == "d" and p + b"/HEAD" in tree:
                pre = b"/".join(c[:-1])
                out[pre] = sc + (b"/" + pre if pre else b"")
        if self.wt:
            out[b"^"] = sc
        elif self.scope != self.tree and self.repo_of(os.fsencode(self.tree)):
            out[b"^"] = os.fsencode(self.tree)
        return out

    def has(self, d, shas):
        shas = sorted(shas)
        if not shas:
            return set()
        rc, o, _ = self.git(d, "cat-file", "--batch-check", stdin="".join(self.blobs[s] + "\n" for s in shas).encode())
        return {s for s, line in zip(shas, o.split(b"\n")) if not line.endswith(b"missing")} if rc == 0 else set()

    def githas(self, tree):
        repos = self.repos(tree)
        by = {}
        for p, e in tree.items():
            if e.t != "f" or model.git_split(p):
                continue
            near = [r for r in repos if r not in (b"", b"^") and p.startswith(r + b"/")]
            r = max(near, key=len) if near else b"" if b"" in repos else b"^" if b"^" in repos else None
            if r is not None:
                by.setdefault(r, {})[p] = e.sha
        out = {}
        for r, files in by.items():
            got = self.has(repos[r], set(files.values()))
            out.update({p: s in got for p, s in files.items()})
        return out

    def gitstate(self, pre, d, tree):
        base = (pre + b"/" if pre else b"") + b".git/"
        gd = d + b"/.git"
        files = {}
        for root, _, names in os.walk(gd):
            for n in names:
                full = os.path.join(root, n)
                rel = full[len(gd) + 1:]
                if os.path.isfile(full):
                    files[rel] = full

        def read(f):
            with open(f, "rb") as fh:
                return fh.read()

        def q(*a):
            rc, o, _ = self.git(d, *a)
            return (rc, o)

        refs = q("for-each-ref", "--format=%(refname) %(objectname)")
        refs = tuple(x for x in refs[1].split(b"\n") if x and not x.startswith(b"refs/remotes/"))
        ops = (b"MERGE_", b"CHERRY_PICK_HEAD", b"REVERT_HEAD", b"REBASE_HEAD", b"AUTO_MERGE", b"SQUASH_MSG",
               b"BISECT_", b"rebase-merge/", b"rebase-apply/", b"sequencer/")
        head = read(files[b"HEAD"]) if b"HEAD" in files else b""
        group = tuple(sorted((r, read(f)) for r, f in files.items()
                             if r.startswith(ops) or (r.startswith(b"logs/") and not r.startswith(b"logs/refs/remotes/"))))
        index = q("ls-files", "-s", "-v")[1]
        state = (head, refs, index, tuple(x for x in refs if x.startswith(b"refs/stash ")), group)
        rest = []
        known = (b"objects/", b"refs/", b"logs/", b"hooks/", b"info/") + ops
        for r, f in files.items():
            if r.startswith(known) or r in (b"HEAD", b"index", b"index.lock", b"packed-refs", b"config",
                                            b"FETCH_HEAD", b"ORIG_HEAD", b"COMMIT_EDITMSG", b"gc.log"):
                continue
            rest.append((r, read(f)))
        return {"state": state, "objects": frozenset(r for r in files if r.startswith(b"objects/")),
                "other": tuple(sorted(rest)), "lock": b"index.lock" in files,
                "answers": (q("rev-parse", "HEAD"), state[3], refs)}

    def extras(self, g, repos):
        """git's status and fsck, fsck is asked only around an undo."""
        for r, x in g.items():
            rc, out, err = self.git(repos[r], "fsck", "--no-dangling")
            x["staged_gone"] = bool(rc) and self.only_staged_gone(repos[r], out + err)
            x["fsck"] = 0 if x["staged_gone"] else rc

    def only_staged_gone(self, repo, said):
        """UN-13a: "a file that was staged and never committed, whose object `git prune --expire=now`
        took since, is staged again without it" -- and nothing else is wrong."""
        gone = set()
        for line in said.splitlines():
            m = re.match(rb"missing blob ([0-9a-f]{40})$", line)
            if not m:
                return False
            gone.add(m.group(1))
        for c in self.git(repo, "rev-list", "--all", "--reflog")[1].split():
            if any(x in self.git(repo, "ls-tree", "-r", c.decode())[1] for x in gone):
                return False
        return bool(gone)

    def observe(self):
        tree = self.snapshot()
        repos = self.repos(tree)
        g = {r: self.gitstate(r, d, tree) for r, d in repos.items() if r != b"^"}
        for r, x in g.items():
            x["status"] = self.git(repos[r], "status", "--porcelain")[1]
        return tree, g, self.githas(tree)

    def step(self, session, calls, interrupted=False):
        tree, g, has = self.observe()
        before, gbefore, tb, hb = self.last or (tree, g, self.truth, self.hidden)
        log = self.outside_log()
        moved, self.headlog = self.last is not None and log != self.headlog, log
        self.history.append({"ev": "step", "calls": list(calls), "session": session, "interrupted": interrupted,
                             "before": before, "after": tree, "gbefore": gbefore, "gafter": g, "githas": has,
                             "hb": hb, "ha": self.hidden, "tb": tb, "ta": self.truth, "headmoved": moved})
        self.last = (tree, g, self.truth, self.hidden)

    def outside_log(self):
        """HEAD's log in git's data outside the directory (UN-13b)."""
        d = self.scope if self.wt else self.tree if self.scope != self.tree else None
        if d is None or self.repo_of(os.fsencode(d)) is None:
            return b""
        rc, o, _ = self.git(d, "rev-parse", "--absolute-git-dir")
        try:
            with open(o.strip() + b"/logs/HEAD", "rb") as f:
                return f.read()
        except OSError:
            return b""

    def present(self, tree):
        """{repo: the commits its refs ever named that it still has} (UN-13a)."""
        out = {}
        repos = self.repos(tree)
        named = {}
        for ev in self.history:
            if ev["ev"] == "step":
                for r, x in ev["gafter"].items():
                    for c, v in model.parts(x).items():
                        if c[0] in ("ref", "HEAD") and not v.startswith(b"ref:"):
                            named.setdefault(r, set()).add(v.strip())
        for r, shas in named.items():
            if r in repos:
                rc, o, _ = self.git(repos[r], "cat-file", "--batch-check", stdin=b"".join(x + b"\n" for x in shas))
                out[r] = {x for x, line in zip(shas, o.split(b"\n")) if not line.endswith(b"missing")}
        return out

    def gitnow(self, tree):
        return {r: self.has(d, self.blobs) for r, d in self.repos(tree).items()}


class Fail(Exception):
    pass


def unescape(s):
    return re.sub(rb"\\\\|\\x([0-9a-fA-F]{2})",
                  lambda m: b"\\" if m.group(1) is None else bytes([int(m.group(1), 16)]), s)


WORDS = (b"changed back", b"restored", b"moved back", b"removed")


def shown_name(p):
    return "./" if p == b"" else p.decode("utf-8", "replace")


def parse(text):
    r = {"header": "", "listed": {}, "more": None, "left": {}, "special": 0, "installed": {}, "gitline": [],
         "tail": "", "text": text}
    lines = text.rstrip(b"\n").split(b"\n")
    r["header"] = lines[0].decode("utf-8", "replace")
    left = False
    for ln in lines[1:]:
        if ln == b"left as they are:":
            left = True
        elif not ln.startswith(b"  "):
            r["tail"] = ln.decode("utf-8", "replace")
        elif not left:
            body = ln[2:]
            m = re.match(rb"(?:and )?(\d+) more", body)
            if m:
                r["more"] = int(m.group(1))
            elif body.startswith(b".git  ") or re.search(rb"/\.git  ", body):
                r["gitline"].append(body.decode("utf-8", "replace"))
            else:
                path, _, word = body.rpartition(b"  ")
                if word not in WORDS:
                    raise Fail("line not understood: %r" % ln)
                q = unescape(path).rstrip(b"/")
                r["listed"][b"" if q == b"." else q] = word.decode()
        else:
            body = ln[2:]
            if body.endswith(b"HEAD was moved there, outside this directory"):
                r["outside"] = body
                continue
            m = re.match(rb"(\d+) special files?$", body)
            n = re.match(rb"(.*)/: (\d+) changed; install or build again to match$", body)
            if m:
                r["special"] += int(m.group(1))
            elif n:
                r["installed"][unescape(n.group(1))] = int(n.group(2))
            else:
                k = re.match(rb"(.*?): ((?:no copy|changed |index: |this |some ).*)$", body, re.S)
                if k is None:
                    k = re.match(rb"(.*?): (.*)$", body, re.S)
                path, why = (k.group(1), k.group(2)) if k else (body, b"")
                g = re.match(rb"((?:.*/)?\.git): (.*)$", body, re.S)
                if g:
                    path, why = g.group(1), g.group(2)
                q = unescape(path).rstrip(b"/")
                r["left"][b"" if q == b"." else q] = why.decode("utf-8", "replace")
    return r


def is_git_name(p):
    return p == b".git" or p.endswith(b"/.git") or p.startswith(b".git  ")


# What the pin leaves open is accepted, one line each.  model.plans() gives one outcome for every reading
# of FLAGS, and belay agrees when it matches any of them:
#   cand_mixed       UN-2/UN-3: a mixed step's files count when the unit to undo is chosen, or not
#   takenback_done   UN-2/UN-16a: a unit whose changes were all taken back counts as done, or not
#   mixed_before_left UN-3/UN-6: a mixed step before the unit's own change leaves the path, or not
#   mk_parent        UN-10: a missing parent is made for what is put back, or that is left
#   idle_all_takes   UN-3/UN-4: an `all` that put nothing back still takes its mixed steps, or not
#   keeper_installed UN-16a: a directory kept only by installed files counts as left for that, or not
#   again_whole      UN-3/UN-16a: `all` on a done unit takes the whole unit again, or what UN-3 left
#   mixed_git_blocks UN-3/UN-13: any mixed change to git leaves it, or only one to the same parts
#   opens_dirs       UN-9/UN-10: a directory without write permission is opened to write in it, or not
#   look_after_open  UN-6a: whether belay can look into a shut directory the undo itself does not open
#   unread_cand      UN-2/UN-16a: a unit whose only changes were not read is picked, or passed over
#   root_unnamed     UN-6a: the left-out path itself, never read by the unit, is named, or not known
#   self_pruned      UN-K9 (one per content): a copy of what git has since is gone, by a prune belay ran of its own, or is not
#   (no flag) UN-12: a directory on the way to a counted installed path is counted too when its times moved
#   installed_dir_named UN-12/UN-6a: an installed directory itself that was not read is named, or counted
#   redo_keeps_earlier UN-4: a redone `all` leaves the unit done by the undo before it, or not
# and in compare() below:
#   UN-6a/UN-10: a directory named on the way to an unread file says it for the file
#   UN-10: what keeps a directory may be named, or the directory
#   UN-13b: HEAD moved outside, where the pin does not say whether the unit's own move is meant
#   UN-13a: git's status and fsck after a staged, never committed object was pruned away
# and in gen.py: `step N` is not asked where a directory is shut or left out, since captures then take
# step numbers (watch-v1 LN-13) the harness cannot tell from the trees.
def compare(o, ob, mutant=None):
    """Differences between one acceptable outcome and what was observed."""
    d = []
    if o.kind == "running":
        if "still running" not in ob["report"]["header"]:
            d.append("expected 'a tool call is still running', said %r" % ob["report"]["header"])
        if ob["tree_diff"](ob["now"]):
            d.append("tree changed while a call runs: %r" % ob["tree_diff"](ob["now"]))
        return d
    rep = ob["report"]
    dry = ob["dry"]
    want = ob["now"] if dry else model.apply(ob["now"], o)
    diff = [x for x in ob["tree_diff"](want) if x[0] not in (set() if dry else o.free)]
    for p, w, got in diff:
        d.append("tree %r: model %s, belay %s" % (p, show(w), show(got)))
    if ob["exit"] is not None and ob["exit"] not in o.exit:
        d.append("exit status: model %s, belay %s" % (sorted(o.exit), ob["exit"]))
    if o.kind == "nothing":
        if not rep["header"].startswith("nothing to undo") or rep["listed"]:
            d.append("expected 'nothing to undo', said %r %r" % (rep["header"], rep["listed"]))
        return d
    if o.kind in ("nothing-redo", "nostep"):
        if rep["listed"] or rep["left"]:
            d.append("expected nothing done (%s), listed %r" % (o.kind, rep["listed"]))
        return d
    acts = {p: w for p, (w, _) in o.actions.items() if p not in o.free}
    listed = {p: w for p, w in rep["listed"].items() if p not in o.free}
    limit = model.shown_limit(mutant)
    if len(o.actions) > limit:
        if len(rep["listed"]) != limit or rep["more"] != len(o.actions) - limit:
            d.append("%d paths: expected %d listed and the rest counted, got %d and %s more"
                     % (len(o.actions), limit, len(rep["listed"]), rep["more"]))
        for p, w in listed.items():
            if acts.get(p) != w:
                d.append("listed %r %s, model %s" % (p, w, acts.get(p)))
    elif acts != listed:
        for p in sorted(set(acts) | set(listed)):
            if acts.get(p) != listed.get(p):
                d.append("said of %r: model %s, belay %s" % (p, acts.get(p), listed.get(p)))
    if o.actions and not o.free:
        m = re.search(r": (\d+) paths? ", rep["header"])
        if not m or int(m.group(1)) != len(o.actions):
            d.append("first line %r, model puts back %d" % (rep["header"], len(o.actions)))
        if dry and "would" not in rep["header"]:
            d.append("dry run's first line %r" % rep["header"])
        if not dry and "redo" not in rep["tail"] and "undoes it" not in rep["tail"]:
            d.append("no line saying how to take it back")
    bleft = {p: w for p, w in rep["left"].items() if not is_git_name(p) and p not in o.free}
    for p, why in o.left.items():
        if p in o.free:
            continue
        if p in o.unread:          # naming a directory on the way covers what is in it
            q = p
            while q not in bleft and b"/" in q:
                q = q.rsplit(b"/", 1)[0]
            if q in bleft and bleft[q] in why:
                continue
        if p not in bleft:
            d.append("%r left (%s) not named" % (p, sorted(why) if why else "any reason"))
        elif why and bleft[p] not in why:
            d.append("%r: model says %s, belay %r" % (p, sorted(why), bleft[p]))
    named = set(bleft) | set(rep["installed"])
    for p, stay in o.keeps.items():
        if p in o.free or p in named:
            continue
        for k in stay:          # each thing that keeps it, or a directory on the way to it, is named
            if any(x.startswith(k + b"/") for x in stay):
                continue
            chain = k
            while chain != p and chain not in named:
                chain = chain.rsplit(b"/", 1)[0]
            if chain == p:
                d.append("%r stays for %r, and neither is named" % (p, k))
                break
    for p in bleft:
        if p not in o.left and p not in o.maybe and p not in o.keeps and not any(model.under(x, p) for x in o.unread):
            d.append("belay leaves %r (%s), model does not" % (p, bleft[p]))
    if rep["special"] != len(o.special):
        d.append("special files: model %d %r, belay %d" % (len(o.special), sorted(o.special), rep["special"]))
    if set(rep["installed"]) != set(o.installed) or any(rep["installed"][t] not in o.installed[t]
                                                        for t in o.installed):
        d.append("installed: model %r, belay %r" % (o.installed, rep["installed"]))
    gleft = [p for p in rep["left"] if is_git_name(p)]
    said_outside = bool(rep.get("outside"))
    if said_outside != o.outside and not o.outside_maybe:
        d.append("HEAD moved outside the directory: model %s, belay %s" % (o.outside, said_outside))
    for r, (how, x) in o.git.items():
        name = (r + b"/" if r else b"") + b".git"
        after = ob["gafter"].get(r)
        if how == "back":
            now_p = model.parts(ob["gnow"].get(r))
            want_p = now_p if dry else x
            got_p = model.parts(after)
            if got_p != want_p:
                d.append("git %r should go back: state differs %s" % (name, gdiff(want_p, got_p)))
            elif not dry and after:
                if after.get("fsck", 0) != 0:
                    d.append("git fsck fails after undo")
                # git's status is that of the unit's start when the whole tree and git's state are
                start = o.start and o.start["gbefore"].get(r)
                if start and model.parts(start) == got_p and not ob["tree_diff"](o.start["before"]) \
                        and not after.get("staged_gone") and not ob.get("unseen") \
                        and after["status"] != start["status"]:
                    d.append("git status: then %r, now %r" % (start["status"], after["status"]))
            old, new = model.head_commit(now_p), model.head_commit(x)
            if old and new and old != new:
                sha = new[:7].decode()
                if not any(sha in ln for ln in rep["gitline"]):
                    d.append("no '.git ... at %s again' line: %r" % (sha, rep["gitline"]))
            if any(p == name for p in gleft):
                d.append("belay says git left, model says back")
        else:
            now_g = ob["gnow"].get(r)
            if model.parts(after) != model.parts(now_g):
                d.append("git %r should be left (%s), changed: %s" % (name, x, gdiff(model.parts(now_g), model.parts(after))))
            if rep["gitline"]:
                d.append("git should be left (%s), belay says %r" % (x, rep["gitline"]))
            if name not in rep["left"] and not any(p.startswith(name) for p in rep["left"]):
                d.append("git left (%s) but not named" % x)
    for r, g in ob["gnow"].items():
        after = ob["gafter"].get(r)
        if r not in o.git and model.parts(after) != model.parts(g):
            d.append("git %r changed by undo, model: untouched: %s" % (r, gdiff(model.parts(g), model.parts(after))))
        if after and not g["objects"] <= after["objects"]:
            d.append("objects removed by undo")
    for p in gleft:
        r = p[:-5] if p.endswith(b"/.git") else b""
        if r not in o.git and r not in o.maybe_git:
            d.append("belay says git left (%r), model says nothing of git" % rep["left"][p])
    return d


def gdiff(want, got):
    return ", ".join("%r: %r != %r" % (c, want.get(c), got.get(c))
                     for c in sorted(set(want) | set(got)) if want.get(c) != got.get(c))[:600]


def show(e):
    if e is None:
        return "absent"
    return "%s %o %s" % (e.t, e.mode, e.sha if e.t == "l" else "%s/%d" % (e.sha[:8], e.size) if e.t == "f" else "")


def tree_diff(got, unseen=()):
    def f(want):
        out = []
        for p in sorted(set(want) | set(got)):
            if not model.git_plain(p):
                continue
            w, g = want.get(p), got.get(p)
            if any(model.under(p, d) for d in unseen):
                continue          # under a directory the undo itself closed: not to be seen
            if not model.same(w, g):
                out.append((p, w, g))
        return out
    return f


def request(w, kw):
    return {"session": kw.get("session"), "step": kw.get("step"), "redo": bool(kw.get("redo")),
            "all": bool(kw.get("all")), "open": bool(w.open), "dry": bool(kw.get("dry")), "gitnow": w.gitnow(w.last[0]), "present": w.present(w.last[0])}


def synth(o, now, gnow, dry):
    """What a belay that agrees with the outcome `o` would be observed to do (for the selftest)."""
    tree = now if dry else model.apply(now, o)
    g = dict(gnow)
    if not dry:
        for r, (how, x) in o.git.items():
            if how == "back":
                g[r] = dict(gnow[r], parts=x) if r in gnow else {"parts": x, "objects": frozenset()}
                start = o.start and o.start["gbefore"].get(r)
                if start:
                    g[r]["status"] = start["status"]
    n = len(o.actions)
    listed = dict(sorted((p, w) for p, (w, _) in o.actions.items())[:20])
    head = {"nothing": "nothing to undo", "running": "a tool call is still running"}.get(o.kind)
    if head is None:
        head = "belay %s the turn: %d paths put back" % ("would undo" if dry else "undid", n)
    left = {p: sorted(r)[0] if r else "x" for p, r in o.left.items()}
    gitline = []
    for r, (how, x) in o.git.items():
        new = how == "back" and model.head_commit(x)
        if new and r in gnow and new != model.head_commit(model.parts(gnow[r])):
            gitline.append(".git  at %s again" % new[:7].decode())
        if how == "left":
            left[(r + b"/" if r else b"") + b".git"] = x
    for p, stay in o.keeps.items():
        if not all(k in left or k in o.installed for k in stay):
            left[p] = "not empty"
    for x, why_ in list(left.items()):
        pass
    rep = {"outside": o.outside, "header": head, "listed": listed, "more": n - 20 if n > 20 else None, "left": left,
           "special": len(o.special), "installed": {t: max(c) for t, c in o.installed.items()},
           "gitline": gitline, "tail": "belay undo --redo takes this back"}
    return {"report": rep, "tree_diff": tree_diff(tree), "now": now, "exit": min(o.exit), "dry": dry,
            "gnow": gnow, "gafter": g}


def do_undo(w, kw, res):
    hook = kw.get("via") == "hook"
    session = kw.get("session")
    if hook and w.open and all(c[0] == session for c in w.open):
        w.step(None, w.open)       # UN-5: the command is answered, so the open call was interrupted
        w.open = []
    else:
        w.step(None, w.open)
    req = request(w, kw)
    now, gnow = w.last[0], w.last[1]
    w.extras(gnow, w.repos(now))
    truth_now, truth_hidden = w.truth, w.hidden
    hist = list(w.history)
    outs = model.plans(hist, req)
    dry = bool(kw.get("dry"))
    rc = None
    if w.live:
        if hook:
            args = " ".join(x for x in (["step %d" % kw["step"]] if kw.get("step") else []) +
                            (["redo"] if kw.get("redo") else []) + (["all"] if kw.get("all") else []) +
                            (["preview"] if dry else []))
            ev = {"session_id": session, "cwd": w.scope, "hook_event_name": "UserPromptExpansion",
                  "command_name": "belay:undo", "command_args": args, "prompt": "/belay:undo " + args}
            code, o, e = w.belay("hook", "claude-code", "undo", "--scope", w.scope, stdin=json.dumps(ev).encode())
            try:
                text = json.loads(o)["reason"].encode()
            except (ValueError, KeyError):
                raise Fail("hook undo: rc %d, stdout %r, stderr %r" % (code, o[:300], e[:300]))
        else:
            a = ["undo", "--scope", w.scope]
            if session:
                a += ["--session", session]
            if kw.get("step"):
                a += ["--step", str(kw["step"])]
            a += [f for k, f in (("redo", "--redo"), ("all", "--all"), ("dry", "--dry-run")) if kw.get(k)]
            rc, o, e = w.belay(*a)
            text = o if o.strip() else e
        tree, g, _ = w.observe()
        w.extras(g, w.repos(tree))
        closed = w.hidden[0] - truth_hidden[0]
        ob = {"report": parse(text), "tree_diff": tree_diff(w.truth, closed), "now": truth_now, "exit": rc, "dry": dry,
              "gnow": gnow, "gafter": g,
              "unseen": bool(w.excluded) or any(truth_hidden) or any(w.hidden)}   # status speaks of paths the trees do not hold
        diffs = [compare(x, ob) for x in outs]
        best = min(range(len(outs)), key=lambda i: len(diffs[i]))
        chosen = outs[best]
    else:
        chosen = outs[0]
        ob = synth(chosen, now, gnow, dry)
        diffs, best, text = [[]], 0, b""
    res["cases"].append((hist, req, ob, dry))
    res["undos"] += 1
    if diffs[best]:
        a = "undo %s" % ({k: v for k, v in kw.items()})
        res["bad"].append("%s\n    %s\n  belay said:\n    %s" % (
            a, "\n    ".join(diffs[best][:14]), text.decode("utf-8", "replace").replace("\n", "\n    ")[:1500]))
        return False
    if w.live and res["cover"]:
        for m, rule in model.MUTANTS.items():
            if rule in res["covered"]:
                continue
            if all(compare(x, ob, m) for x in model.plans(hist, req, m)):
                res["covered"].add(rule)
    if dry or chosen.kind != "undo":
        return True
    if chosen.actions and chosen.unit is not None and req["step"] is None and not req["redo"] and w.live:
        names = [p for p in chosen.actions if p not in chosen.free]
        w.notes.setdefault(chosen.unit[0], []).append(names)
    if not w.live:     # no belay: do to the tree what the model asks
        apply_fake(w, now, model.apply(now, chosen))
    start = len(w.history)
    w.step("belay-undo", [("belay-undo", None, "belay-undo-%d" % start)])
    if not model.recorded_change(w.history[-1]) and w.history[-1]["gbefore"] == w.history[-1]["gafter"]:
        w.history.pop()
    index = len(w.history) - 1
    put = len(chosen.actions) + sum(g[0] == "back" for g in chosen.git.values())
    left = len(chosen.left) + len(chosen.special) + len(chosen.installed) + len(chosen.keeps) \
        + sum(g[0] == "left" for g in chosen.git.values()) + chosen.outside
    unit = None if req["step"] is not None else chosen.unit
    w.history.append({"ev": "undo", "unit": unit, "put": put, "left": left, "step_index": index,
                      "redo_of": chosen.redo_of, "took": chosen.took, "left_only": model.left_only(chosen), "refused": chosen.refused})
    return True


def apply_fake(w, now, want):
    """selftest.py's stand-in for belay: the model's tree (paths git owns are left as they are)."""
    root = want.get(b"") or now.get(b"")
    now = {p: e for p, e in now.items() if p}
    want = {p: e for p, e in want.items() if p}
    modes = {}                              # directory -> the bits it ends with
    if root:
        os.chmod(w.scope, 0o755)
    for p, e in sorted(now.items()):
        full = w.path(os.fsdecode(p))
        if e.t == "d" and os.path.isdir(full):
            modes[p] = want[p].mode if p in want and want[p].t == "d" else e.mode
            os.chmod(full, e.mode | 0o700)
    for p in sorted(now, key=len, reverse=True):
        if model.git_plain(p) and (p not in want or want[p].t != now[p].t):
            full = w.path(os.fsdecode(p))
            if now[p].t != "d":
                os.unlink(full)
            elif not os.listdir(full):
                os.rmdir(full)
    for p in sorted(want, key=len):
        e = want[p]
        if not model.git_plain(p) or model.same(e, now.get(p)):
            continue
        full = w.path(os.fsdecode(p))
        if e.t == "d":
            if not os.path.isdir(full):
                os.mkdir(full)
            modes[p] = e.mode
        elif e.t == "l":
            if os.path.lexists(full):
                os.unlink(full)
            os.symlink(e.sha, full)
        elif e.t == "f":
            src = [q for q, x in now.items() if x.t == "f" and x.sha == e.sha]
            if src and os.path.isfile(w.path(os.fsdecode(src[0]))):
                with open(w.path(os.fsdecode(src[0])), "rb") as f:
                    data = f.read()
            else:
                data = b"fake " + e.sha.encode()
            with open(full, "wb") as f:
                f.write(data)
            os.chmod(full, e.mode)
    for p in sorted(modes, key=len, reverse=True):
        full = w.path(os.fsdecode(p))
        if os.path.isdir(full):
            os.chmod(full, modes[p])


def do_op(w, op, res):
    k = op[0]
    if k == "exclude":
        w.belay("exclude", "--scope", w.scope, "--" + op[1], op[2])
        w.excluded.add(os.fsencode(op[2])) if op[1] == "add" else w.excluded.discard(os.fsencode(op[2]))
    elif k in ("dchmod", "sleep", "worktree"):
        w.edit(op)
    elif k in ("w", "rm", "mv", "mkdir", "chmod", "ln", "fifo", "touch", "git"):
        w.edit(op)
    elif k == "undo":
        return do_undo(w, op[1], res)
    elif k == "tick":
        w.step(op[1], w.open)
        w.belay("watch", "step", "--scope", w.scope, "--session", op[1], "--first-ok")
    elif k in ("begin", "finish"):
        _, s, cid = op
        w.step(s, w.open)
        rc, o, e = w.belay("watch", "step", "--scope", w.scope, "--session", s, "--" + k, cid, "--first-ok")
        if rc or b"could not record" in o:
            raise Fail("watch step: %r %r %r" % (rc, o, e))
        w.open = w.open + [(s, None, cid)] if k == "begin" else [c for c in w.open if c[2] != cid]
    elif k in ("start", "prompt", "pre", "post", "stop"):
        s, t = op[1], op[2]
        cut = [c for c in w.open if c[0] == s and c[1] != t] if k == "prompt" else []
        w.step(s, w.open, interrupted=bool(cut))
        ev = {"session_id": s, "cwd": w.scope, "hook_event_name": {
            "start": "SessionStart", "prompt": "UserPromptSubmit", "pre": "PreToolUse", "post": "PostToolUse",
            "stop": "Stop"}[k]}
        if t:
            ev["prompt_id"] = t
        if k == "start":
            ev["source"] = "startup"
        if k == "prompt":
            ev["prompt"] = "go on"
        if k in ("pre", "post"):
            ev.update(tool_name="Bash", tool_use_id=op[3], tool_input={"command": "x"})
        rc, o, e = w.belay("hook", "claude-code", k, "--scope", w.scope, stdin=json.dumps(ev).encode())
        if rc or b"could not record" in o:
            raise Fail("hook %s: %r %r %r" % (k, rc, o, e))
        if w.live and k == "prompt":
            told = ""
            for line in o.split(b"\n"):
                if b"additionalContext" in line:
                    told = json.loads(line)["hookSpecificOutput"]["additionalContext"]
            due = w.notes.pop(s, None)
            wrong = []
            if not due and "undid what you changed" in told:
                wrong.append("told again, or a session that had no undo: %r" % told[:300])
            for names in due or []:
                if "undid" not in told:
                    wrong.append("not told of the undo")
                elif len(names) <= 20:
                    for p in names:
                        q = shown_name(p).rstrip("/") or "."
                        q = '"%s' % q.replace("\\", "\\\\").replace("\n", "\\x0a").replace('"', '\\"')
                        if q not in told and q[:-1] + '/"' not in told:
                            wrong.append("name %s not in what the agent is told: %r" % (q, told[:400]))
            if wrong:
                res["bad"].append("UN-15: " + "; ".join(wrong[:3]))
                return False
        if k == "prompt":
            w.open = [c for c in w.open if c not in cut]
        elif k == "pre":
            w.open = w.open + [(s, t, op[3])]
        elif k == "post":
            w.open = [c for c in w.open if c[2] != op[3]]
        elif k == "stop":
            w.open = [c for c in w.open if c[0] != s]
    elif k == "gitproof":
        w.belay("undo", "--scope", w.scope, "--git-proof", "on" if op[1] else "off")
        tree, g, has = w.observe()
        anygit = set().union(*w.gitnow(tree).values()) if w.repos(tree) else set()
        w.history.append({"ev": "gitproof", "on": op[1], "tree": tree, "githas": has, "anygit": anygit})
    elif k == "prune":
        rc, o, e = w.belay("prune", "--scope", w.scope, "--keep-last", "999999999")
        if rc:
            raise Fail("prune: %r %r %r" % (rc, o, e))
        tree = w.snapshot()
        top = w.repos(tree)
        d = top.get(b"", top.get(b"^"))
        w.history.append({"ev": "prune", "toprepo": w.has(d, w.blobs) if d else set()})
    return True


def run_scenario(sc, live=True, cover=True):
    res = {"cover": cover, "name": sc["name"], "bad": [], "undos": 0, "covered": set(), "cases": []}
    root = tempfile.mkdtemp(prefix="umodel-")
    try:
        w = World(sc, root, live)
        for op in sc["ops"]:
            if not do_op(w, op, res):
                break        # after a disagreement the two no longer share a history
    except Exception:
        res["bad"].append("harness: " + traceback.format_exc()[-1500:])
    finally:
        for d in (root, os.path.join(root, "tree")):
            if os.path.isdir(d):
                os.chmod(d, 0o755)
        for d, dirs, _ in os.walk(root):
            for n in dirs:
                p = os.path.join(d, n)
                if not os.path.islink(p):
                    os.chmod(p, os.stat(p).st_mode | 0o700)
        shutil.rmtree(root, ignore_errors=True)
    return res


def job(sc):
    r = run_scenario(sc, cover=not sc["name"].startswith("seed "))
    del r["cases"]
    return r


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seeds", default="1-160")
    ap.add_argument("--jobs", type=int, default=min(4, os.cpu_count() or 1))
    ap.add_argument("--only")
    ap.add_argument("-v", action="store_true")
    a = ap.parse_args()
    if not os.access(BIN, os.X_OK):
        print("no binary at", BIN)
        return 2
    lo, _, hi = a.seeds.partition("-")
    scs = gen.hand() + [gen.rand(s) for s in range(int(lo), int(hi or lo) + 1)]
    if a.only:
        scs = [s for s in scs if s["name"] == a.only]
    covered, bad, undos = set(), 0, 0
    with concurrent.futures.ProcessPoolExecutor(a.jobs) as ex:
        for r in ex.map(job, scs, chunksize=1):
            covered |= r["covered"]
            undos += r["undos"]
            if r["bad"]:
                bad += 1
                print("=== %s\n  %s" % (r["name"], "\n  ".join(r["bad"])))
            elif a.v:
                print("ok  %s (%d undos)" % (r["name"], r["undos"]))
    rules = sorted(set(model.MUTANTS.values()))
    missing = [] if a.only else [x for x in rules if x not in covered]
    print("coverage (decisive in an agreeing case): " + " ".join(
        "%s=%s" % (x, "yes" if x in covered else "NO") for x in rules))
    print("%d scenarios, %d undos, %d scenarios disagree, %d rules not exercised %s"
          % (len(scs), undos, bad, len(missing), ",".join(missing)))
    return 1 if bad or missing else 0


if __name__ == "__main__":
    sys.exit(main())
