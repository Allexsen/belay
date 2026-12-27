#!/usr/bin/env python3
"""belay undo against snapshots taken by this script (test/expect/undo.md UN-2 to UN-12).

Random turns of random calls change a random tree, with edits of nobody's between them; the turns are then
undone, and redone. Before and after, this script reads the tree itself: it never asks belay what was there.

    undo_prop.py BELAY [--seeds A-B] [--jobs N] [-v]
"""
import argparse, collections, concurrent.futures, os, random, shutil, stat, subprocess, sys, tempfile

BIG = 10 * 1024 * 1024
SEEN = collections.Counter()
DERIVED = ("node_modules", ".venv", "__pycache__")


def note(says, words):
    text = "\n".join(says)
    for w in words: SEEN[w] += text.count(w)


def snap(root):
    """path -> (type, mode, content or target); '.' left out."""
    out = {}
    for d, dirs, files in os.walk(root):
        for n in dirs + files:
            p = os.path.join(d, n)
            s = os.lstat(p)
            rel = os.path.relpath(p, root)
            if stat.S_ISLNK(s.st_mode):
                out[rel] = ("l", 0, os.readlink(p))
            elif stat.S_ISDIR(s.st_mode):
                out[rel] = ("d", s.st_mode & 0o7777, None)
            elif stat.S_ISREG(s.st_mode):
                with open(p, "rb") as f:
                    out[rel] = ("f", s.st_mode & 0o7777, f.read())
            else:
                out[rel] = ("s", s.st_mode & 0o7777, s.st_ino)
    return out


class Tree:
    def __init__(self, r, root, commit=None):
        self.r, self.root, self.commit = r, root, commit

    def paths(self, kind=None):
        return sorted(p for p, v in snap(self.root).items() if kind is None or v[0] in kind)

    def content(self):
        r = self.r.random()
        if r < 0.55:
            return bytes(self.r.choices(b"abc\n", k=self.r.randrange(0, 60)))
        if r < 0.8:
            return b"\0" + self.r.randbytes(self.r.randrange(1, 300))
        if r < 0.98:
            return self.r.randbytes(self.r.randrange(65000, 200000))
        return b"big" + self.r.randbytes(8) + bytes(BIG)

    def fresh(self):
        d = self.r.choice([""] + self.paths("d"))
        n = self.r.choice(["a", "b", "c", "a-b", "a.b", "d e", "é", "x\ny", ".env", ".env.old", "z" * 60, "node_modules", "e%d" % self.r.randrange(9)])
        return os.path.join(d, n)

    def op(self):
        r, root = self.r, self.root
        k = r.choices(["new", "edit", "rm", "chmod", "mkdir", "rmtree", "mv", "link", "swap", "fifo", "same", "append", "mvkept"],
                      [6, 6, 4, 3, 3, 2, 4, 2, 2, 0.3, 1, 2, 5])[0]
        if self.commit and r.random() < 0.15: self.commit()
        files, dirs = self.paths("f"), self.paths("d")
        at = lambda p: os.path.join(root, p)
        try:
            if k == "new":
                p = self.fresh()
                if not os.path.lexists(at(p)):
                    with open(at(p), "wb") as f: f.write(self.content())
                    os.chmod(at(p), r.choice([0o644, 0o600, 0o755]))
            elif k == "edit" and files:
                p = at(r.choice(files)); c = self.content()
                if r.random() < 0.5:
                    with open(p, "wb") as f: f.write(c)
                else:
                    with open(p + ".tmp~", "wb") as f: f.write(c)
                    os.rename(p + ".tmp~", p)
            elif k == "append" and files:
                with open(at(r.choice(files)), "ab") as f: f.write(b"more\n")
            elif k == "rm" and files:
                os.unlink(at(r.choice(files)))
            elif k == "chmod" and files + dirs:
                p = r.choice(files + dirs); os.chmod(at(p), r.choice([0o755, 0o700, 0o711] if p in dirs else [0o644, 0o755, 0o600, 0o444]))
            elif k == "mkdir":
                p = self.fresh()
                if not os.path.lexists(at(p)): os.mkdir(at(p))
            elif k == "rmtree" and dirs:
                shutil.rmtree(at(r.choice(dirs)))
            elif k == "mv" and files + dirs:
                s, t = r.choice(files + dirs), self.fresh()
                if not os.path.lexists(at(t)) and not (t + "/").startswith(s + "/"): os.rename(at(s), at(t))
            elif k == "mvkept":                 # what there is no copy of, moved (UN-8a)
                some = [f for f in files if secret(f) or os.path.getsize(at(f)) > BIG]
                if some:
                    s = r.choice(some); t = self.fresh()
                    if not os.path.lexists(at(t)): os.rename(at(s), at(t))
            elif k == "link":
                p = self.fresh()
                if os.path.islink(at(p)): os.unlink(at(p))
                if not os.path.lexists(at(p)): os.symlink(r.choice(["a", "../x", "/etc/hosts", "nowhere"]), at(p))
            elif k == "swap" and files:
                p = r.choice(files); os.unlink(at(p))
                if r.random() < 0.5: os.mkdir(at(p)); open(at(os.path.join(p, "in")), "w").close()
                else: os.symlink("b", at(p))
            elif k == "fifo":
                p = self.fresh()
                if not os.path.lexists(at(p)): os.mkfifo(at(p))
            elif k == "same" and files:
                p = at(r.choice(files))
                with open(p, "rb") as f: c = f.read()
                with open(p, "wb") as f: f.write(c)
        except PermissionError:
            pass


def derived(p):
    return any(c in DERIVED for c in p.split("/"))


def secret(p):
    return any(c in (".env", ".env.old") for c in p.split("/")[-1:])


def check(before_after, now, got, code, text):
    """What undo was to do with every path, from the snapshots. A list of complaints."""
    bad, left = [], False
    paths = set(now) | set(got)
    for b, a in before_after: paths |= set(b) | set(a)
    target = {}
    for p in sorted(paths):
        t = last = None; changed = broken = False
        for b, a in before_after:
            if b.get(p) != a.get(p):
                if not changed: t, changed = b.get(p), True
                elif last != b.get(p): broken = True
                last = a.get(p)
        if changed and not broken and last == now.get(p): target[p] = t
        elif changed and t != now.get(p) and not derived(p): left = True
    for p in sorted(paths):
        n, g = now.get(p), got.get(p)
        if p not in target:
            if n != g: bad.append("%r was not the turn's to touch: %s" % (p, short(n, g)))
            continue
        t = target[p]
        if g == t: continue
        kept = g == n
        if derived(p) and kept: left = left or t != n; continue
        # what may stand in the way: no copy, a special file, a directory with something left in it, a parent that is not there
        content = (n and n[0] == "f" and (secret(p) or len(n[2]) > BIG)) or (t and t[0] == "f" and (secret(p) or len(t[2]) > BIG))
        special = (n and n[0] == "s") or (t and t[0] == "s")
        inside = g and g[0] == "d" and any(q.startswith(p + "/") for q in got)
        parent = os.path.dirname(p)
        orphan = t and parent and (parent not in got or got[parent][0] != "d")
        if (kept or (n and n[0] == "d" and g is None)) and (content or special or inside or orphan):
            if content or special or orphan: left = True
            continue
        bad.append("%r: %s, to be %s" % (p, short(n, g), short(t, t)))
    if left and code == 0: bad.append("something was left and the exit status is 0")
    if code not in (0, 1): bad.append("exit status %d" % code)
    if code == 1 and "left as they are" not in text: bad.append("exit status 1 and nothing said")
    return bad


def short(a, b):
    s = lambda v: "none" if v is None else "%s %o %s" % (v[0], v[1], (repr(v[2][:20]) + " (%d)" % len(v[2])) if isinstance(v[2], (bytes, str)) else v[2])
    return "%s -> %s" % (s(a), s(b))


def run(belay, seed, verbose):
    r = random.Random(seed)
    top = tempfile.mkdtemp(prefix="undo-prop.")
    root = os.path.join(top, "p")
    env = dict(os.environ, HOME=os.path.join(top, "home"), XDG_STATE_HOME=os.path.join(top, "st"))
    os.mkdir(root); os.mkdir(env["HOME"])
    says = []
    def cmd(*a):
        q = subprocess.run([belay, *a], cwd=root, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        says.append("$ belay %s   [%d]\n%s" % (" ".join(a), q.returncode, q.stdout.decode("utf-8", "replace")))
        return q.returncode, says[-1]
    def step(*a):
        if cmd("watch", "step", "--scope", ".", "--session", "s", *a)[0] != 0: raise RuntimeError(says[-1])
    bad = []
    try:
        # half the trees lie in a repository that has some of their contents, at some time (UN-K6): the .git is above
        # the directory, so that the snapshots are the files' alone
        git = lambda *a: subprocess.run(["git", "-C", top, "-c", "user.name=n", "-c", "user.email=n@n", *a], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        def commit():
            git("add", "-A", "p"); git("commit", "-qm", "x")
            if r.random() < 0.3: git("repack", "-dq")
        repo = seed % 2 == 0
        if repo: git("init", "-q")
        t = Tree(r, root, commit if repo else None)
        if r.random() < 0.4:                    # something no copy is kept of, to be moved (UN-8a)
            with open(os.path.join(root, ".env"), "wb") as f: f.write(b"KEY=%d\n" % seed)
        for _ in range(r.randrange(3, 14)): t.op()
        step("--first-ok")
        turns = []
        for i in range(r.randrange(1, 4)):              # each a call: its own unit
            calls = []
            if r.random() < 0.35:
                for _ in range(r.randrange(1, 3)): t.op()       # nobody's
            step("--begin", "c%d" % i)
            b = snap(root)
            for _ in range(r.randrange(1, 9)): t.op()
            step("--finish", "c%d" % i)
            turns.append((b, snap(root)))
        if r.random() < 0.35:
            for _ in range(r.randrange(1, 3)): t.op()
        live = [x for x in turns if x[0] != x[1]]       # a turn that only wrote a file again as it was is none
        for x in reversed(live):
            now = snap(root)
            code, text = cmd("undo", "--scope", ".", "--dry-run")
            if snap(root) != now: bad.append("a dry run changed something")
            code, text = cmd("undo", "--scope", ".")
            got = snap(root)
            bad += check([x], now, got, code, text)
            if "undid nothing" in text:
                if "changed since" not in text and all(derived(p) for p in set(x[0]) | set(x[1]) if x[0].get(p) != x[1].get(p)): continue
                break                                       # asked again it would be the same one
            if r.random() < 0.5:
                code, text = cmd("undo", "--scope", ".", "--redo")
                again = snap(root)
                if code == 0 and again != now: bad.append("redone, it is not as it was: %s" % [p for p in set(now) | set(again) if now.get(p) != again.get(p)])
                bad += check([(now, got)], got, again, code, text)
                break
            if bad: break
        if any(".belay-undo-" in p for p in snap(root)): bad.append("a temporary was left")
        for d, _, files in os.walk(env["XDG_STATE_HOME"]):
            if os.path.basename(d) != "keep" or "git" not in files: continue
            with open(os.path.join(d, "git")) as f: lines = f.read().splitlines()
            has = lambda x: os.path.exists(os.path.join(d, x[:2], x[2:64]))
            SEEN["only in git"] += sum(1 for x in lines if x.endswith(" g") and not has(x))
    finally:
        subprocess.run(["chmod", "-R", "u+rwx", top], stderr=subprocess.DEVNULL)
        shutil.rmtree(top)
    note(says, SAYS)
    if bad or verbose: print("seed %d: %s\n%s" % (seed, "; ".join(bad) or "ok", "\n".join(says)), flush=True)
    return not bad


def git_run(belay, seed, verbose):
    """The same with real git commands in the calls: git's own answers before and after (UN-13)."""
    r = random.Random(seed)
    top = tempfile.mkdtemp(prefix="undo-prop.")
    root = os.path.join(top, "p")
    env = dict(os.environ, HOME=os.path.join(top, "home"), XDG_STATE_HOME=os.path.join(top, "st"), GIT_CONFIG_NOSYSTEM="1",
               GIT_AUTHOR_NAME="n", GIT_AUTHOR_EMAIL="n@n", GIT_COMMITTER_NAME="n", GIT_COMMITTER_EMAIL="n@n", GIT_EDITOR="true",
               GIT_MERGE_AUTOEDIT="no")
    os.mkdir(root); os.mkdir(env["HOME"])
    says = []
    def cmd(*a):
        q = subprocess.run(a, cwd=root, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        says.append("$ %s   [%d]\n%s" % (" ".join(a), q.returncode, q.stdout.decode("utf-8", "replace")))
        return q.returncode, says[-1]
    def ask(*a):
        q = subprocess.run(["git", "--no-optional-locks", *a], cwd=root, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        return q.stdout
    def state():
        return {"files": {p: v for p, v in snap(root).items() if p.split("/")[0] != ".git" or p.startswith(".git/hooks/")}, "head": ask("rev-parse", "HEAD"), "on": ask("symbolic-ref", "HEAD"),
                "refs": ask("for-each-ref"), "stash": ask("stash", "list"), "index": ask("ls-files", "-s"), "log": ask("reflog", "HEAD"),
                "going": sorted(p for p in os.listdir(os.path.join(root, ".git")) if p.startswith(("MERGE", "AUTO_MERGE", "CHERRY", "REVERT", "REBASE_", "rebase", "seq"))),
                "status": ask("status", "--porcelain")}
    n = [0]
    def edit():
        n[0] += 1
        if r.random() < 0.3:                    # an image or so: belay leaves it to git (UN-K6)
            with open(os.path.join(root, r.choice("ci")), "wb") as f: f.write(b"\0" + r.randbytes(200))
            return
        with open(os.path.join(root, r.choice("abc")), r.choice("wa")) as f: f.write("%d\n" % n[0])
    def op():
        k = r.choice(["edit", "edit", "add", "commit", "commit", "branch", "checkout", "hard", "stash", "pop", "merge", "rebase", "pick", "restore", "tag",
                      "clean", "rm", "mv", "amend", "status", "hook", "repack"])
        heads = [h[11:].decode() for h in ask("for-each-ref", "--format=%(refname)", "refs/heads").split() if h.startswith(b"refs/heads/")] or ["main"]
        if k == "edit": edit()
        elif k == "add": cmd("git", "add", "-A")
        elif k == "commit": edit(); cmd("git", "add", "-A"); cmd("git", "commit", "-qm", "c%d" % n[0])
        elif k == "branch": n[0] += 1; cmd("git", "checkout", "-q", "-b", r.choice(["b%d", "x/b%d"]) % n[0])
        elif k == "checkout": cmd("git", "checkout", "-q", *r.choice([[], ["-f"]]), r.choice(heads))
        elif k == "hard": cmd("git", "reset", "-q", "--hard", r.choice(["HEAD", "HEAD~1"]))
        elif k == "stash": cmd("git", "stash", "-q", "-u")
        elif k == "pop": cmd("git", "stash", "pop", "-q")
        elif k == "merge": cmd("git", "merge", "-q", r.choice(heads))
        elif k == "rebase": cmd("git", "rebase", "-q", r.choice(heads))
        elif k == "pick": cmd("git", "cherry-pick", r.choice(heads))
        elif k == "restore": cmd("git", "checkout", "-q", "--", ".")
        elif k == "tag": n[0] += 1; cmd("git", "tag", "t%d" % n[0])
        elif k == "clean": cmd("git", "clean", "-fdq")
        elif k == "rm": cmd("git", "rm", "-qf", r.choice("abc"))
        elif k == "mv": cmd("git", "mv", r.choice("abc"), "d%d" % n[0])
        elif k == "amend": cmd("git", "commit", "-q", "--amend", "-m", "again")
        elif k == "status": cmd("git", "status", "-s")
        elif k == "hook":
            p = os.path.join(root, ".git", "hooks"); os.makedirs(p, exist_ok=True)
            with open(os.path.join(p, "post-x"), "a") as f: f.write("x\n")
        elif k == "repack" and r.random() < 0.3: cmd("git", "repack", "-adq")
    bad = []
    step = lambda *a: cmd(belay, "watch", "step", "--scope", ".", "--session", "s", *a)
    try:
        cmd("git", "init", "-q", "-b", "main")
        for f in "abc": edit()
        cmd("git", "add", "-A"); cmd("git", "commit", "-qm", "one")
        for _ in range(r.randrange(0, 6)): op()
        step("--first-ok")
        seen = [state()]
        for i in range(r.randrange(1, 4)):
            step("--begin", "c%d" % i)
            for _ in range(r.randrange(1, 6)): op()
            step("--finish", "c%d" % i)
            if r.random() < 0.5: cmd("git", "status", "-s")     # an editor asks, and git writes its index again
            seen.append(state())
        steps = [i for i in range(len(seen) - 1) if seen[i] != seen[i + 1]]
        for i in reversed(steps):
            code, text = cmd(belay, "undo", "--scope", ".")
            got = state()
            if "objects were packed" in text: break
            hooks_only = {k: v for k, v in seen[i].items()} == got
            if code != 0: bad.append("exit status %d" % code)
            if not hooks_only: bad.append("not as before the call: %s" % ["%s %r, not %r" % (k, got[k], seen[i][k]) for k in got if got[k] != seen[i][k]])
            if b"missing" in ask("fsck", "--no-dangling"): bad.append("fsck: an object is missing")
            if bad: break
            if r.random() < 0.3:
                code, text = cmd(belay, "undo", "--scope", ".", "--redo")
                if state() != seen[i + 1]: bad.append("not as after the call: %s" % [k for k, v in state().items() if v != seen[i + 1][k]])
                break
    finally:
        shutil.rmtree(top)
    note(says, GIT_SAYS)
    if bad or verbose: print("seed %d (git): %s\n%s" % (seed, "; ".join(bad) or "ok", "\n".join(says)), flush=True)
    return not bad


SAYS = ("changed back", "restored", "removed", "moved back", "put back\n", "changed since", "no copy: over 10 MiB", "no copy: credentials",
        "special file", "install or build again", " again: ", "undid nothing of", "only in git")
GIT_SAYS = (" again\n", "staged files as before", "some of its objects were packed")


def main():
    a = argparse.ArgumentParser()
    a.add_argument("belay"); a.add_argument("--seeds", default="1-200"); a.add_argument("--jobs", type=int, default=os.cpu_count())
    a.add_argument("-v", action="store_true"); a.add_argument("--git", action="store_true", help="calls of real git commands")
    o = a.parse_args()
    lo, hi = map(int, o.seeds.split("-"))
    with concurrent.futures.ThreadPoolExecutor(o.jobs) as ex:
        ok = list(ex.map(lambda s: (git_run if o.git else run)(os.path.abspath(o.belay), s, o.v), range(lo, hi + 1)))
    print("undo: %d runs, %d wrong" % (len(ok), ok.count(False)))
    never = [w.strip() for w in (GIT_SAYS if o.git else SAYS) if SEEN[w] == 0] if len(ok) >= 60 else []
    if o.v: print(dict(SEEN))
    if never: print("undo: never said, so never tried: %s" % ", ".join(never))
    return 0 if all(ok) and not never else 1


sys.exit(main())
