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
WINDOWS = os.name == "nt"
if WINDOWS: sys.stdout.reconfigure(encoding="utf-8")
ROOT = not WINDOWS and os.geteuid() == 0


def unlink(p):
    if WINDOWS and not os.path.islink(p): os.chmod(p, 0o644)        # what is read only is not removed there
    os.unlink(p)


def rmtree(top):
    def again(how, p, e):
        os.chmod(p, 0o644)
        how(p)
    if WINDOWS: shutil.rmtree(top, onexc=again)
    else: shutil.rmtree(top)


def ignores_case():
    """Whether the disk takes `a` and `A` for one name, as macOS's usual one does."""
    with tempfile.TemporaryDirectory(prefix="undo-prop.") as d:
        os.mkdir(os.path.join(d, "a"))
        return os.path.exists(os.path.join(d, "A"))


ONE_NAME = ignores_case()


def note(says, words):
    text = "\n".join(says)
    for w in words: SEEN[w] += text.count(w)


class Snap(dict):
    out = ()                                    # what belay was told to leave out then


def known(s, p):
    """Whether belay could know of p when s was taken: not in a directory nobody may read, nor left out (UN-6a)."""
    parts = p.split("/")
    return not any(s.get("/".join(parts[:i]), ("", 1))[:2] == ("d", 0) for i in range(1, len(parts))) and \
           not any(x in s and (p == x or p.startswith(x + "/")) for x in s.out)


def seen(s):
    return {p: v for p, v in s.items() if known(s, p)}


def snap(root, out=()):
    """path -> (type, mode, content or target)."""
    s = Snap({".": ("d", os.lstat(root).st_mode & 0o7777, None)})
    s.out = tuple(out)
    walk(root, root, s)
    return s


def walk(root, top, out):
    for d, dirs, files in os.walk(top):
        for n in dirs + files:
            p = os.path.join(d, n)
            s = os.lstat(p)
            rel = os.path.relpath(p, root).replace(os.sep, "/")
            if stat.S_ISLNK(s.st_mode):
                out[rel] = ("l", 0, os.readlink(p).replace(os.sep, "/"))
            elif stat.S_ISDIR(s.st_mode):
                out[rel] = ("d", s.st_mode & 0o7777, None)
                if s.st_mode & 0o7777 == 0:     # opened for a look
                    os.chmod(p, 0o700)
                    walk(root, p, out)
                    os.chmod(p, 0)
                    dirs.remove(n)
            elif stat.S_ISREG(s.st_mode):
                with open(p, "rb") as f:
                    out[rel] = ("f", s.st_mode & 0o7777, f.read())
            else:
                out[rel] = ("s", s.st_mode & 0o7777, s.st_ino)


class Tree:
    def __init__(self, r, root, commit=None, exclude=None):
        self.r, self.root, self.commit, self.exclude, self.out = r, root, commit, exclude, []

    def paths(self, kind=None):
        return sorted(p for p, v in snap(self.root).items() if p != "." and (kind is None or v[0] in kind))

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
        n = self.r.choice(["a", "b", "c", "a-b", "a.b", "d e", "é", "x\ny" if not WINDOWS else "日本", ".env", ".env.old", "z" * 60, "node_modules", "e%d" % self.r.randrange(9)])
        return d + "/" + n if d else n

    def op(self):
        r, root = self.r, self.root
        k = r.choices(["new", "edit", "rm", "chmod", "mkdir", "rmtree", "mv", "link", "swap", "fifo", "same", "append", "mvkept", "recase"],
                      [6, 6, 4, 3, 3, 2, 4, 2, 2, 0.3, 1, 2, 5, 2])[0]
        if self.commit and r.random() < 0.15: self.commit()
        files, dirs = self.paths("f"), self.paths("d")
        at = lambda p: os.path.join(root, p)
        if self.exclude and r.random() < 0.2:       # what no record then knows
            if r.random() < 0.3 and self.out:
                self.exclude("--remove", self.out.pop(r.randrange(len(self.out))))
            elif r.random() < 0.4 and dirs:
                p = r.choice(dirs)
                if p not in self.out and self.exclude("--add", p): self.out.append(p)
            elif r.random() < 0.8 and dirs:
                p = at(r.choice(dirs))
                try: os.chmod(p, 0 if os.lstat(p).st_mode & 0o7777 else 0o755)
                except PermissionError: pass
            else:
                os.chmod(root, r.choice([0o700, 0o755, 0o750]))
            return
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
                    try: os.replace(p + ".tmp~", p)
                    except PermissionError: unlink(p + ".tmp~")     # Windows replaces no read-only file
            elif k == "append" and files:
                with open(at(r.choice(files)), "ab") as f: f.write(b"more\n")
            elif k == "rm" and files:
                unlink(at(r.choice(files)))
            elif k == "chmod" and files + dirs:
                p = r.choice(files + dirs); os.chmod(at(p), r.choice([0o755, 0o700, 0o711] if p in dirs else [0o644, 0o755, 0o600, 0o444]))
            elif k == "mkdir":
                p = self.fresh()
                if not os.path.lexists(at(p)): os.mkdir(at(p))
            elif k == "rmtree" and dirs:
                rmtree(at(r.choice(dirs)))
            elif k == "mv" and files + dirs:
                s, t = r.choice(files + dirs), self.fresh()
                if not os.path.lexists(at(t)) and not (t + "/").startswith(s + "/"): os.rename(at(s), at(t))
            elif k == "mvkept":                 # what there is no copy of, moved (UN-8a)
                some = [f for f in files if secret(f) or os.path.getsize(at(f)) > BIG]
                if some:
                    s = r.choice(some); t = self.fresh()
                    if not os.path.lexists(at(t)): os.rename(at(s), at(t))
            elif k == "recase" and files + dirs:    # one name to a disk that ignores case, as macOS's (UN-10)
                p = r.choice(files + dirs); d, n = os.path.split(p); t = (d + "/" if d else "") + n.swapcase()
                if not os.path.lexists(at(t)) or os.path.samestat(os.lstat(at(p)), os.lstat(at(t))): os.rename(at(p), at(t))
            elif k == "link":
                p = self.fresh()
                if os.path.islink(at(p)): os.unlink(at(p))
                if not os.path.lexists(at(p)): os.symlink(r.choice(["a", "../x", "/etc/hosts", "nowhere"]), at(p))
            elif k == "swap" and files:
                p = r.choice(files); unlink(at(p))
                if r.random() < 0.5: os.mkdir(at(p)); open(at(os.path.join(p, "in")), "w").close()
                else: os.symlink("b", at(p))
            elif k == "fifo" and not WINDOWS:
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
    return p.split("/")[-1].lower() in (".env", ".env.old")


def check(before_after, now, got, code, text):
    """What undo was to do with every path, from the snapshots. A list of complaints."""
    bad, left = [], False
    paths = set(now) | set(got)
    for b, a in before_after: paths |= set(b) | set(a)
    target = {}
    for p in sorted(paths):
        t = last = None; changed = broken = False
        for b, a in before_after:
            if not known(b, p) or not known(a, p):          # left, and said unless it is seen to be as before
                if known(a, p): left = left or (p in a and known(now, p) and not derived(p))
                elif known(b, p) and p in b: left = left or b[p] != got.get(p)
                broken = True
            elif b.get(p) != a.get(p):
                if not changed: t, changed = b.get(p), True
                elif last != b.get(p): broken = True
                last = a.get(p)
        if changed and not known(now, p): left = left or t != got.get(p)
        elif changed and not broken and last == now.get(p): target[p] = t
        elif changed and t != now.get(p) and not derived(p): left = True
    # on a disk that ignores case: what p's name is taken by there, and whether that was to make room and could have
    twins = {}
    if ONE_NAME:
        for q in got: twins.setdefault(q.lower(), []).append(q)
    twin = lambda p: next((q for q in twins.get(p.lower(), ()) if q != p), None)
    comes = {p.lower(): t for p, t in target.items() if t is not None} if ONE_NAME else {}
    nocopy = lambda v, p: v and (v[0] == "s" or (v[0] == "f" and (secret(p) or len(v[2]) > BIG)))
    def stays(q):
        if q not in target or target[q] is not None or nocopy(got[q], q) or derived(q): return True
        return full(q) if got[q][0] == "d" else q.lower() not in comes
    def full(p): return any(q.startswith(p + "/") and stays(q) for q in got)
    for p in sorted(paths):
        n, g = now.get(p), got.get(p)
        if p not in target:
            if n is None and comes.get(p.lower()) == g: continue            # back, in a directory that has another case now
            if n != g: bad.append("%r was not the turn's to touch: %s" % (p, short(n, g)))
            continue
        t = target[p]
        if g == t: continue
        if t is None and comes.get(p.lower()) == g and "/" in p and stays(os.path.dirname(p)): continue     # the same, in one that stays
        kept = g == n
        if derived(p) and kept: left = left or t != n; continue
        # what may stand in the way: no copy, a special file, a directory with something left in it, a parent that is not there
        content = (n and n[0] == "f" and (secret(p) or len(n[2]) > BIG)) or (t and t[0] == "f" and (secret(p) or len(t[2]) > BIG))
        special = (n and n[0] == "s") or (t and t[0] == "s")
        inside = g and g[0] == "d" and full(p)
        parent = os.path.dirname(p)
        orphan = t and parent and (parent not in got or got[parent][0] != "d")
        taken = twin(p)
        if t and g is None and taken and taken not in target and got[taken] == t: continue
        if t and g is None and taken and stays(taken): left = True; continue
        if (kept or (n and n[0] == "d" and g is None)) and (content or special or inside or orphan):
            if content or special or orphan or inside: left = True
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
    now_ = lambda: snap(root, t.out)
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
        t = Tree(r, root, commit if repo else None, (lambda how, p: cmd("exclude", "--scope", ".", how, p)[0] == 0) if seed % 3 == 0 and not ROOT and not WINDOWS else None)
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
            b = now_()
            for _ in range(r.randrange(1, 9)): t.op()
            step("--finish", "c%d" % i)
            turns.append((b, now_()))
        if r.random() < 0.35:
            for _ in range(r.randrange(1, 3)): t.op()
        live = [x for x in turns if seen(x[0]) != seen(x[1])]       # a turn that only wrote a file again as it was is none
        for x in reversed(live):
            now = now_()
            code, text = cmd("undo", "--scope", ".", "--dry-run")
            if now_() != now: bad.append("a dry run changed something")
            code, text = cmd("undo", "--scope", ".")
            got = now_()
            bad += check([x], now, got, code, text)
            if "undid nothing" in text:
                rows = set(p for p in set(x[0]) | set(x[1]) if seen(x[0]).get(p) != seen(x[1]).get(p))
                if "changed since" not in text and all(derived(p) or not all(known(s, p) for s in (x[0], x[1], now)) for p in rows): continue
                break                                       # asked again it would be the same one
            if r.random() < 0.5:
                code, text = cmd("undo", "--scope", ".", "--redo")
                again = now_()
                other = [p for p in set(now) | set(again) if now.get(p) != again.get(p) and known(now, p) and known(got, p)]
                if code == 0 and other: bad.append("redone, it is not as it was: %s" % other)
                bad += check([(now, got)], got, again, code, text)
                break
            if bad: break
        if any(".belay-undo-" in p for p in now_()): bad.append("a temporary was left")
        for d, _, files in os.walk(env["XDG_STATE_HOME"]):
            if os.path.basename(d) != "keep" or "git" not in files: continue
            with open(os.path.join(d, "git")) as f: lines = f.read().splitlines()
            has = lambda x: os.path.exists(os.path.join(d, x[:2], x[2:64]))
            SEEN["only in git"] += sum(1 for x in lines if x.endswith(" g") and not has(x))
    finally:
        if not WINDOWS: subprocess.run(["chmod", "-R", "u+rwx", top], stderr=subprocess.DEVNULL)
        rmtree(top)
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
        rmtree(top)
    note(says, GIT_SAYS)
    if bad or verbose: print("seed %d (git): %s\n%s" % (seed, "; ".join(bad) or "ok", "\n".join(says)), flush=True)
    return not bad


SAYS = ("changed back", "restored", "removed", "moved back", "put back\n", "changed since", "no copy: over 10 MiB", "no copy: credentials",
        "special file", "not read before", "not read since", "./  changed back", "install or build again", " again: ", "undid nothing of", "only in git")
NOT_THERE = ("special file", "not read before", "not read since", "./  changed back")      # no FIFO, and no directory is shut
GIT_SAYS = (" again\n", "staged files as before", "some of its objects were packed")


def one(job):
    """In a process of its own: a thread starting one would hold what the others are writing open, for belay too."""
    how, belay, seed, verbose = job
    SEEN.clear()
    return how(belay, seed, verbose), SEEN.copy()


def main():
    a = argparse.ArgumentParser()
    a.add_argument("belay"); a.add_argument("--seeds", default="1-200"); a.add_argument("--jobs", type=int, default=os.cpu_count())
    a.add_argument("-v", action="store_true"); a.add_argument("--git", action="store_true", help="calls of real git commands")
    o = a.parse_args()
    lo, hi = map(int, o.seeds.split("-"))
    ok = []
    with concurrent.futures.ProcessPoolExecutor(o.jobs) as ex:
        for good, seen in ex.map(one, [(git_run if o.git else run, os.path.abspath(o.belay), s, o.v) for s in range(lo, hi + 1)]):
            ok.append(good)
            SEEN.update(seen)
    print("undo: %d runs, %d wrong" % (len(ok), ok.count(False)))
    never = [w.strip() for w in (GIT_SAYS if o.git else SAYS) if SEEN[w] == 0 and not (WINDOWS and w in NOT_THERE)] if len(ok) >= 60 else []
    if o.v: print(dict(SEEN))
    if never: print("undo: never said, so never tried: %s" % ", ".join(never))
    return 0 if all(ok) and not never else 1


if __name__ == "__main__": sys.exit(main())
