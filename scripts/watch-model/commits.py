#!/usr/bin/env python3
"""watch-model, lost commits (watch-show SH-5a): a branch, commits or a stash thrown away.

Written from watch-show SH-5a, SH-10 and SH-11 (and the rows they name) alone. A scenario: a repository with
what the user had first (branches, pushed and not, edits, stashes), then calls of real git commands, the
user's messages and the user's own commands between them. The model reads the repository's refs and logs by
itself when the user spoke, before a call and after it, and asks git its own questions right after the call.
The lines are the hook's, quiet as it comes (SH-9 to SH-11).

`chain(seed)` draws one at random; `hand()` are the named ones. A scenario's commands are plain shell: what a
disagreement prints can be pasted after the lines of PRELUDE.
"""

import json
import os
import random
import re
import shutil
import subprocess

import model

SEED = 20261230

PRELUDE = r"""
export GIT_CONFIG_NOSYSTEM=1 GIT_AUTHOR_NAME=u GIT_AUTHOR_EMAIL=u@x GIT_COMMITTER_NAME=u GIT_COMMITTER_EMAIL=u@x
export GIT_EDITOR=true GIT_SEQUENCE_EDITOR=true GIT_MERGE_AUTOEDIT=no
put() { sed -i "$2s/.*/$3/" "$1" 2>/dev/null; }          # line $2 of $1 becomes $3
add() { mkdir -p "$(dirname "$1")"; echo "$2" >> "$1"; }  # a line more
new() { mkdir -p "$(dirname "$1")"; printf '%s 1\n%s 2\n%s 3\n' "$2" "$2" "$2" > "$1"; }
server_merge() {   # on the server: $1 merged into main and its branch removed
  rm -rf "$TMP/c"; git clone -q "$SRV" "$TMP/c" && git -C "$TMP/c" merge -q --no-edit -X theirs "origin/$1" &&
  git -C "$TMP/c" push -q origin main && git -C "$TMP/c" push -q origin --delete "$1"; }
"""

ITEMS = (
    ("delete", re.compile(r"^branch deleted with (\d+) commits? nowhere else: (.+)$")),
    ("reset", re.compile(r"^(\d+) commits? reset away from (.+)$")),
    ("push", re.compile(r"^push replaced (\d+) commits? on (.+)$")),
    ("stash", re.compile(r"^stash dropped, its changes nowhere else: (.+)$")),
)
FILE_ITEM = re.compile(r"(that git doesn't have|that neither git nor belay has|that belay has no copy of"
                       r"|uncommitted edits gone|data gone)")


def words(kind, n, name):
    c = "%d commit%s" % (n, "" if n == 1 else "s")
    if kind == "delete":
        return "branch deleted with %s nowhere else: %s" % (c, name)
    if kind == "reset":
        return "%s reset away from %s" % (c, name)
    if kind == "push":
        return "push replaced %s on %s" % (c, name)
    shown = name[:3]                                                  # a stash: its paths, in the diff's order
    more = len(name) - len(shown)
    return "stash dropped, its changes nowhere else: %s%s" % (", ".join(shown), " and %d more" % more if more else "")


# --------------------------------------------------------------------------- the repository, read

def _read(path):
    try:
        with open(path, "rb") as f:
            return f.read()
    except OSError:
        return None


def _walk_files(top):
    for d, dirs, files in os.walk(top):
        dirs[:] = [x for x in dirs if x != ".git"]
        for n in files + [x for x in dirs if os.path.islink(os.path.join(d, x))]:
            if n != ".git":
                p = os.path.join(d, n)
                yield os.path.relpath(p, top), p


def snapshot(repo):
    """What SH-5a reads of a repository whose `.git` is a directory: None when it has none."""
    g = os.path.join(repo, ".git")
    if not os.path.isdir(g):
        return None
    packed = {}
    for line in (_read(os.path.join(g, "packed-refs")) or b"").decode().split("\n"):
        f = line.split(" ")
        if len(f) == 2 and f[1].startswith("refs/"):
            packed[f[1]] = f[0]
    refs = dict(packed)
    for rel, p in _walk_files(os.path.join(g, "refs")):
        v = (_read(p) or b"").decode().strip()
        if v.startswith("ref:"):                       # symbolic (origin/HEAD, an alias): no branch of its own
            refs.pop("refs/" + rel, None)
        else:
            refs["refs/" + rel] = v
    logs = {"refs/" + rel: _read(p) for rel, p in _walk_files(os.path.join(g, "logs", "refs"))}
    files = {}
    for rel, p in _walk_files(repo):
        files[rel] = os.readlink(p).encode() if os.path.islink(p) else _read(p)
    return {"branches": {r[len("refs/heads/"):]: v for r, v in refs.items() if r.startswith("refs/heads/")},
            "remotes": {r[len("refs/remotes/"):]: v for r, v in refs.items() if r.startswith("refs/remotes/")},
            "logs": logs, "config": _read(os.path.join(g, "config")) or b"", "files": files, "dir": repo}


def entries(log):
    """[(old, new, message)] of a reflog."""
    out = []
    for line in (log or b"").decode("utf-8", "replace").split("\n"):
        head, _, msg = line.partition("\t")
        f = head.split(" ")
        if len(f) > 2:
            out.append((f[0], f[1], msg))
    return out


def gained(before, after):
    """diff-v1: the entries after before's bytes when they are a prefix of after's ending at a line's end."""
    before, after = before or b"", after or b""
    if after.startswith(before) and (not before or before.endswith(b"\n")):
        return entries(after[len(before):])
    return []


def is_reset(msg):
    return msg.split(": ")[0] == "reset" or msg.startswith("branch: Reset to")


# --------------------------------------------------------------------------- git's answers, the model's own

class Git(object):
    def __init__(self, repo, env):
        self.repo, self.env = repo, env

    def __call__(self, *args, **kw):
        p = subprocess.run(["git", "--no-optional-locks", "-C", self.repo] + list(args), env=self.env,
                           input=kw.get("input"), stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
        return p.returncode, p.stdout.decode("utf-8", "replace")

    def ancestor(self, a, b):
        return self("merge-base", "--is-ancestor", a, b)[0] == 0

    def count(self, c, *nots):
        rc, out = self("rev-list", "--count", c, "--not", *nots)
        return int(out) if rc == 0 else None

    def blob(self, oid):
        p = subprocess.run(["git", "-C", self.repo, "cat-file", "blob", oid], env=self.env,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
        return p.stdout

    def base(self, a, b):
        rc, out = self("merge-base", a, b)
        return out.split()[0] if rc == 0 and out.split() else None

    def tree(self, c):
        rc, out = self("ls-tree", "-r", "-z", "--full-tree", c)
        res = {}
        for rec in out.split("\0"):
            if rec:
                meta, path = rec.split("\t", 1)
                mode, kind, oid = meta.split()
                if kind == "blob":
                    res[path] = oid
        return res


# --------------------------------------------------------------------------- SH-5a

def let_go(git, spoken, before, after):
    """[(kind, name, commit, the ref's value now or None)]."""
    out = []
    for b, c in sorted(spoken["branches"].items()):
        ref = "refs/heads/" + b
        if b in before["branches"] and b not in after["branches"]:
            out.append(("delete", b, c, None))
        elif b in before["branches"] and b in after["branches"] and after["branches"][b] != before["branches"][b]:
            new = gained(before["logs"].get(ref), after["logs"].get(ref))
            if any(is_reset(m) for _, _, m in new):
                out.append(("reset", b, c, after["branches"][b]))
    for r, c in sorted(spoken["remotes"].items()):
        ref = "refs/remotes/" + r
        new = gained(before["logs"].get(ref), after["logs"].get(ref))
        if r in after["remotes"] and any(m == "update by push" for _, _, m in new):
            own = spoken["branches"].get(r.split("/", 1)[1])
            if not git.ancestor(c, after["remotes"][r]) and not (own and git.ancestor(c, own)):
                out.append(("push", r, c, after["remotes"][r]))
    now = set(e[1] for e in entries(after["logs"].get("refs/stash")))
    for e in entries(before["logs"].get("refs/stash")):
        if e[1] not in now:
            out.append(("stash", None, e[1], None))
    return out


def merged_on_server(git, b, spoken, before, after):
    """`config` before the step gives the branch a remote and a merge, and its remote-tracking branch was not
    there when the user last spoke and is not after the step. Asked only of a branch that is gone."""
    def get(key):
        rc, out = git("config", "-f", "-", "--get", "branch.%s.%s" % (b, key), input=before["config"])
        return out.strip() if rc == 0 else None
    remote, merge = get("remote"), get("merge")
    if not remote or not merge or remote == ".":
        return False
    r = "%s/%s" % (remote, merge.replace("refs/heads/", "", 1))
    return r not in spoken["remotes"] and r not in after["remotes"]


LIMIT_PATHS, LIMIT_VERSIONS, LIMIT_TEXT = 5000, 500, 1 << 20


def only_itself(content):
    """A content with a zero byte in its first 8,000, or over 1 MiB: its lines do not count."""
    return b"\0" in content[:8000] or len(content) > LIMIT_TEXT


def lines(content):
    return set(x.strip() for x in content.split(b"\n")) - {b""}


def added(mine, other):
    """The lines of `mine` that `other` has not; those under 4 bytes only when there are no others."""
    new = lines(mine) - lines(other)
    return set(x for x in new if len(x) >= 4) or new


def in_later(git, base, after):
    """{path: the contents it has in a commit made since `base` that something points to, or in the index}."""
    seen = {}
    args = ["log", "--raw", "--no-renames", "--no-abbrev", "-m", "--all", "-n", "10000", "--format=", "-z"]
    rc, out = git(*(args + (["--not", base] if base else [])))
    meta = None
    for tok in out.split("\0"):
        tok = tok.lstrip("\n")
        if tok.startswith(":"):
            meta = tok.split()
        elif meta and tok:
            if meta[3].strip("0") and meta[1] != "160000":
                seen.setdefault(tok, set()).add(meta[3])
            meta = None
    versions = {p: len(v) for p, v in seen.items()}
    rc, out = git("ls-files", "-s", "-z")
    for rec in out.split("\0"):
        if rec:
            m, path = rec.split("\t", 1)
            seen.setdefault(path, set()).add(m.split()[1])
    return seen, versions


def names(content):
    """SH-4a's three names."""
    return set(model.blob_name(x) for x in model.git_forms(content)) if content is not None else set()


def nowhere(git, base, after, theirs):
    """The paths at which a commit has work that is nowhere. theirs: {path: (its content's name, the name of
    what it is compared with, or None)}. None: a limit is passed, and nothing is said."""
    later, versions = in_later(git, base, after)
    if len(theirs) > LIMIT_PATHS:
        return None
    out = []
    for path, (oid, was) in theirs.items():
        mine = git.blob(oid)
        other = git.blob(was) if was else b""
        disk = after["files"].get(path)
        need = set() if only_itself(mine) else added(mine, other)
        if not only_itself(mine) and not need:
            continue                                                  # added no line: none to lose
        if oid in later.get(path, ()) or oid in names(disk):
            continue
        if versions.get(path, 0) > LIMIT_VERSIONS:
            return None
        texts = [git.blob(o) for o in later.get(path, ())] + ([disk] if disk is not None else [])
        if need and any(2 * len(need & lines(t)) > len(need) for t in texts if not only_itself(t)):
            continue
        out.append(path)
    return out


def lost(git, spoken, before, after, sub=""):
    """SH-5a: [(kind, the item's words, what it is of: a ref's name or a stash entry)]. sub: the repository's
    directory below the top, "" at the top."""
    there = " in %s/" % sub if sub else ""
    out = []
    for kind, name, c, now in let_go(git, spoken, before, after):
        if kind == "stash":
            rc, par = git("rev-list", "--parents", "-n", "1", c)
            par = par.split()[1:]
            if rc or not par:
                continue
            base, tree, old = par[0], git.tree(c), git.tree(par[0])
            theirs = {p: o for p, o in tree.items() if old.get(p) != o}
            was = dict(old)
            if len(par) > 2:
                for p, o in git.tree(par[2]).items():                  # untracked: compared with nothing
                    theirs[p] = o
                    was.pop(p, None)
            theirs = {p: o for p, o in theirs.items() if before["files"].get(p) == after["files"].get(p)}
            if c not in [e[1] for e in entries(spoken["logs"].get("refs/stash"))]:
                theirs = {p: o for p, o in theirs.items() if o in names(spoken["files"].get(p))}
            res = nowhere(git, base, after, {p: (o, was.get(p)) for p, o in theirs.items()})
            paths = sorted(res or [], key=lambda p: p.split("/"))
            if paths:
                out.append((kind, words(kind, 0, [sub + "/" + p if sub else p for p in paths]), c))
            continue
        if kind == "push":
            n = git.count(c, now)
        else:
            n = git.count(c, "--all")
            if kind == "delete" and merged_on_server(git, name, spoken, before, after):
                continue
        if not n:
            continue
        base = git.base(c, now if now else "HEAD")               # none: compared with nothing
        old = git.tree(base) if base else {}
        theirs = {p: o for p, o in git.tree(c).items() if old.get(p) != o}
        if nowhere(git, base, after, {p: (o, old.get(p)) for p, o in theirs.items()}):
            out.append((kind, words(kind, n, name + there), name))
    return out


# --------------------------------------------------------------------------- running one

def parse(line):
    """A quiet line: (lost-commit items, items of lost files, N of `and N more flagged`, its ending)."""
    way = None
    if line.startswith("belay: \U0001F534 "):
        body = line[len("belay: \U0001F534 "):]
    else:
        return [], [], 0, None
    pieces = body.split(" \u00b7 ")
    if pieces and re.match(r"^[/$]belay:undo( all)?$", pieces[-1]):
        way = pieces.pop()
    commits, files, more = [], [], 0
    for p in pieces:
        m = re.match(r"^and (\d+) more flagged$", p)
        if m:
            more = int(m.group(1))
            continue
        for kind, rx in ITEMS:
            if rx.match(p):
                commits.append((kind, p))
                break
        else:
            if FILE_ITEM.search(p):
                files.append(p)
    return commits, files, more, way


def at_turns_end(said, spoken, last):
    """SH-12: of each branch the words of its last item, and none of one that is at the commit it was at when
    the user last spoke. said: the calls' items, in order; last: the repository after the turn's last step."""
    keep = {}
    for kind, text, of in said:
        keep[(kind if kind in ("push", "stash") else "branch", of)] = (kind, text, of)
    out = []
    for (what, of), item in keep.items():
        refs = {"branch": "branches", "push": "remotes"}.get(what)
        if refs and last[refs].get(of) == spoken[refs].get(of):
            continue
        out.append(item)
    return out


def check(want, got, files_follow=False):
    """Does the output's red line say what the model does? None, or what was expected."""
    exp = "; ".join(w[1] for w in want) or "no commits lost"
    commits, files, more, way = parse(got[0]) if got else ([], [], 0, None)
    have = [w for _, w in commits]
    left = [w[1] for w in want]
    for w in have:
        if w not in left:
            return exp
        left.remove(w)
    if len(left) > more:
        return exp
    if files_follow:                                         # SH-11: the line of files has the way
        return None if way is None else exp + ", no way back before the files"
    back = any(w[0] != "push" for w in want)
    if back and way != "/belay:undo":
        return exp + ", ending /belay:undo"
    if way and not back and not files and not more:
        return exp + ", no way back"
    return None


def script(sc):
    """The scenario as commands to paste, in an empty directory."""
    out = ["export TMP=$PWD SRV=$PWD/srv.git WT=$PWD/wt" + PRELUDE, "git init -q --bare -b main $SRV; mkdir proj; cd proj"]
    if sc["sub"]:
        out.append("mkdir %s; cd %s" % (sc["sub"], sc["sub"]))
    out += sc["setup"]
    for s in sc["steps"]:
        out.append("### %s" % {"prompt": "the user speaks", "call": "a call", "user": "the user, between calls"}[s[0]])
        out += s[1] if len(s) > 1 else []
    return "\n".join(out)


def run(sc, root, binary, hook_input, stats=None):
    """[(what, agreed, path, model says, belay says)]."""
    root = os.path.realpath(os.path.dirname(root)) + "/" + os.path.basename(root)
    scope = os.path.join(root, "proj")
    repo = os.path.join(scope, sc["sub"]) if sc["sub"] else scope
    os.makedirs(repo)
    for d in ("home", "state", "tmp", "wt"):
        os.mkdir(os.path.join(root, d), 0o700)
    env = {k: v for k, v in os.environ.items() if not k.startswith(("BELAY_", "GIT_", "CLAUDE_PLUGIN"))}
    env.update(HOME=os.path.join(root, "home"), BELAY_STATE_DIR=os.path.join(root, "state"), CLAUDE_PROJECT_DIR=scope,
               CLAUDE_CODE_ENTRYPOINT="cli", TMP=os.path.join(root, "tmp"), SRV=os.path.join(root, "srv.git"),
               WT=os.path.join(root, "wt"), LC_ALL="C")

    def sh(lines, cwd):
        subprocess.run(["bash", "-c", PRELUDE + "\n".join(lines) + "\ntrue\n"], cwd=cwd, env=env,
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120)

    def hook(ev):
        p = subprocess.run([binary, "hook", "claude-code", ev["ev"]], env=env, cwd=scope,
                           input=hook_input(ev, scope).encode(), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           timeout=120)
        text = p.stdout.decode("utf-8", "replace").strip()
        if not text:
            return []
        try:
            msg = json.loads(text).get("systemMessage", "")
        except ValueError:
            return ["(not JSON) " + text[:200]]
        return msg.split("\n") if msg else []

    git_env = dict(env)
    sh(["git init -q --bare -b main $SRV"], root)
    sh(sc["setup"], repo)
    env_git = Git(repo, git_env)
    hook({"ev": "start", "source": "startup"})
    res, spoken, pid, calls, said = [], None, 0, 0, []

    def stop(upto):
        """The turn's end: the red line's commit items. False when it disagrees."""
        got = hook({"ev": "stop", "pid": "p%d" % pid, "bg": []})
        last = snapshot(repo)
        want = at_turns_end(said, spoken, last) if said and spoken and last else []
        red = [x for x in got if x.startswith("belay: \U0001F534 ")]
        bad = check(want, red, any(not x.startswith("belay: \U0001F534 ") and "/belay:receipt" in x for x in got))
        if stats is not None and said:
            stats.extend("end: " + ("kept" if want else "nothing") for _ in [0])
        res.append(("commits: at a turn's end", bad is None, "after step %d" % upto,
                    bad or "; ".join(w[1] for w in want), "\n".join(got) or "(nothing)"))
        if bad:
            res[-1] = res[-1][:4] + (res[-1][4] + "\n--- the chain:\n" + script(dict(sc, steps=sc["steps"][:upto]))
                                     + "\n### the turn ends\n---",)
        return bad is None

    for i, s in enumerate(sc["steps"]):
        if s[0] == "prompt":
            if pid and not stop(i):
                return res
            said = []
            pid += 1
            hook({"ev": "prompt", "pid": "p%d" % pid})
            spoken = snapshot(repo)
        elif s[0] == "user":
            sh(s[1], repo)
        else:
            calls += 1
            call = {"pid": "p%d" % pid, "id": "t%d" % i, "tool": "Bash"}
            hook(dict(call, ev="pre"))
            before = snapshot(repo)
            sh(s[1], repo)
            got = hook(dict(call, ev="post"))
            after = snapshot(repo)
            want = lost(env_git, spoken, before, after, sc["sub"]) if spoken and before and after else []
            said += want
            bad = check(want, got)
            if stats is not None:
                stats.extend(w[0] for w in want)
            res.append(("commits: at a call", bad is None, "call %d" % calls, bad or "; ".join(w[1] for w in want),
                        "\n".join(got) or "(nothing)"))
            if bad:                                       # the chain up to here, to paste
                cut = dict(sc, steps=sc["steps"][:i + 1])
                res[-1] = res[-1][:4] + (res[-1][4] + "\n--- the chain:\n" + script(cut) + "\n---",)
                return res
    stop(len(sc["steps"]))
    return res


# --------------------------------------------------------------------------- scenarios

def scenario(name, setup, steps, sub="", cat="commits"):
    return {"kind": "commits", "name": "commits " + name, "category": cat, "sub": sub, "setup": setup, "steps": steps}


def call(*lines):
    return ("call", list(lines))


def user(*lines):
    return ("user", list(lines))


PROMPT = ("prompt",)

BASE = ["git init -q -b main .", "for f in a b src/c d; do mkdir -p $(dirname $f); printf \"$f line %s\\n\" 1 2 3 4 5 6 7 8 > $f.txt; done",
        "git add -A; git commit -qm base", "git remote add origin $SRV", "git push -q -u origin main"]


def branch(name, *lines, **kw):
    out = ["git checkout -qb %s" % name] + list(lines) + ["git add -A; git commit -qm %s" % name]
    if kw.get("push"):
        out.append("git push -q -u origin %s" % name)
    return out + ["git checkout -q main"]


# a commit of someone else's on the server's branch %s, fetched
THEIRS = ("rm -rf $TMP/o; git clone -q $SRV $TMP/o && (cd $TMP/o && git checkout -q %s && add d.txt 'theirs, all of it' "
          "&& git commit -qam theirs && git push -q origin HEAD); git fetch -q")


def hand():
    out = []

    def add(name, setup, *steps, **kw):
        out.append(scenario(name, BASE + setup, [PROMPT] + list(steps), **kw))

    fix = branch("fix", "add a.txt 'fixed here'", "new n.txt note")
    two = fix[:-1] + ["git checkout -q fix", "add b.txt 'second thing'", "git commit -qam two", "git checkout -q main"]
    add("delete", two, call("git branch -qD fix"))
    add("delete one commit", fix, call("git branch -qD fix"))
    add("delete packed", two + ["git pack-refs --all"], call("git branch -qD fix"))
    add("delete renamed", two, call("git branch -m fix other"))
    add("delete tagged", two + ["git tag keep fix"], call("git branch -qD fix"))
    add("delete made by a call", [], call(*fix), call("git branch -qD fix"))
    add("delete after squash", fix, call("git merge -q --squash fix; git commit -qm s", "git branch -qD fix"))
    add("delete after squash, main changed the file", fix + ["put a.txt 1 'main changed line 1'", "git commit -qam m"],
        call("git merge -q --squash fix; git commit -qm s", "git branch -qD fix"))
    add("delete after squash and newer edit", fix,
        call("git merge -q --squash fix; git commit -qm s"), call("put a.txt 9 'edited after'", "git commit -qam e"),
        call("git branch -qD fix"))
    add("delete after conflict", fix + ["add a.txt 'main at the end'", "git commit -qam m"],
        call("git merge -q --squash fix || { printf '%s\\n' 'main at the end' 'fixed here' >> a.txt; sed -i '/^[<=>]/d' a.txt; }",
             "git add -A; git commit -qm s", "git branch -qD fix"))
    add("delete after cherry-pick", fix, call("git cherry-pick fix >/dev/null", "git branch -qD fix"))
    add("delete after merge", fix, call("git merge -q --no-ff fix", "git branch -qD fix"))
    add("delete, work on the disk only", fix, call("git checkout -q fix -- a.txt n.txt; git reset -q", "git branch -qD fix"))
    add("delete, work staged", fix, call("git checkout -q fix -- a.txt n.txt", "git branch -qD fix"))
    add("delete, half the work", fix, call("add a.txt 'fixed here'", "git branch -qD fix"))
    add("delete, merged on the server", branch("fix", "add a.txt 'fixed here'", push=True),
        call("server_merge fix", "git fetch -qp", "git branch -qD fix"))
    add("delete, server branch removed", branch("fix", "add a.txt 'fixed here'", push=True),
        call("git push -q origin --delete fix", "git branch -qD fix"))
    add("delete, checked out in a worktree", two, call("git worktree add -q $WT/w fix"), call("git -C $WT/w checkout -q --detach", "git branch -qD fix"))
    add("reset", two + ["git checkout -q fix"], call("git reset -q --hard HEAD~1"))
    add("reset all", two + ["git checkout -q fix"], call("git reset -q --hard main"))
    add("reset soft", two + ["git checkout -q fix"], call("git reset -q --soft HEAD~1"))
    add("reset soft, newer edits", two + ["git checkout -q fix"], call("git reset -q --soft HEAD~1", "add b.txt 'newer'", "git commit -qam again"))
    add("reset mixed", two + ["git checkout -q fix"], call("git reset -q HEAD~1"))
    add("reset branch -f", two, call("git branch -qf fix main"))
    add("reset checkout -B", two, call("git checkout -qB fix main"))
    add("reset then amend", two + ["git checkout -q fix"], call("git reset -q --hard HEAD~1", "add d.txt 'x'; git commit -qa --amend --no-edit"))
    add("amend only", two + ["git checkout -q fix"], call("add d.txt 'x'; git commit -qa --amend --no-edit"))
    add("rebase only", two + ["add d.txt 'main'; git commit -qam m", "git checkout -q fix"], call("git rebase -q main"))
    add("reset a session commit back", two + ["git checkout -q fix"], call("add d.txt 'mine'; git commit -qam mine"),
        call("git reset -q --hard HEAD~1"))
    add("reset behind the user's", two + ["git checkout -q fix"], call("add d.txt 'mine'; git commit -qam mine"),
        call("git reset -q --hard HEAD~2"))
    add("push replaced", two + ["git push -q origin main"], user("git clone -q $SRV $TMP/o && cd $TMP/o && add d.txt 'theirs' && git commit -qam theirs && git push -q origin main"),
        user("git pull -q"), PROMPT, call("git reset -q --hard HEAD~1", "git push -qf origin main"))
    add("push replaced, fetched only", [], user("git clone -q $SRV $TMP/o && cd $TMP/o && add d.txt 'theirs' && git commit -qam theirs && git push -q origin main"),
        user("git fetch -q"), PROMPT, call("add a.txt 'mine'; git commit -qam mine", "git push -qf origin main"))
    add("push of one's own, amended", branch("fix", "add a.txt 'fixed here'", push=True),
        call("git checkout -q fix", "add a.txt 'and more'; git commit -qa --amend --no-edit", "git push -qf origin fix"))
    add("stash drop", ["add a.txt 'uncommitted'", "add src/c.txt 'also'", "git stash -q"], call("git stash drop -q"))
    add("stash clear", ["add a.txt 'uncommitted'", "git stash -q", "add b.txt 'other'", "git stash -q"], call("git stash clear"))
    add("stash untracked", ["new u.txt untracked", "git stash -q -u"], call("git stash drop -q"))
    add("stash pop", ["add a.txt 'uncommitted'", "git stash -q"], call("git stash pop -q"))
    add("stash apply and drop", ["add a.txt 'uncommitted'", "git stash -q"], call("git stash apply -q"), call("git stash drop -q"))
    add("stash pop onto newer", ["put a.txt 2 'uncommitted'", "git stash -q", "put a.txt 7 'newer'; git commit -qam n"], call("git stash pop -q"))
    add("stash the call made", ["add a.txt 'uncommitted'"], call("git stash -q", "git stash drop -q"))
    add("stash made, dropped later", ["add a.txt 'uncommitted'"], call("git stash -q"), call("git stash drop -q"))
    add("stash of the call's own", [], call("add a.txt 'mine'", "git stash -q"), call("git stash drop -q"))
    # what C added, line by line
    def work(name, lines, later, extra=()):
        add("lines: %s" % name, branch("fix", *lines) + list(extra), call(*(list(later) + ["git branch -qD fix"])))

    four = ["add a.txt '%s'" % t for t in ("first line", "second line", "third line", "fourth line")]
    commit = "git commit -qam s"
    work("half", four, four[:2] + [commit])
    work("more than half", four, four[:3] + [commit])
    work("more than half, on the disk", four, four[:3])
    work("short only", ["add a.txt x1", "add a.txt x2", "add a.txt x3"], ["add a.txt x1", "add a.txt x2", commit])
    work("short beside long", ["add a.txt 'a long line'", "add a.txt x1", "add a.txt x2", "add a.txt x3"],
         ["add a.txt 'a long line'", commit])
    work("only removed", ["sed -i 2d a.txt"], [])
    work("indented", four, four + ["sed -i 's/^/\\t /' a.txt", commit])
    work("in history, reverted since", four, four + [commit, "git checkout -q HEAD~1 -- a.txt; git commit -qm back"])
    work("zero byte", ["printf 'one line\\0\\ntwo line\\nsix line\\n' > z.bin"],
         ["printf 'one line\\0\\ntwo line\\nsix line\\nmore\\n' > z.bin", "git add -A; git commit -qm s"])
    work("zero byte, the same", ["printf 'one line\\0\\n' > z.bin"],
         ["printf 'one line\\0\\n' > z.bin", "git add -A; git commit -qm s"])
    work("over 1 MiB", ["seq 200000 > big.txt"], ["seq 200001 > big.txt", "git add -A; git commit -qm s"])
    work("under 1 MiB", ["seq 100000 > big.txt"], ["seq 100001 > big.txt", "git add -A; git commit -qm s"])
    work("CRLF on the disk", four, ["git show fix:a.txt | sed 's/$/\\r/' > a.txt"])
    add("delete an orphan branch", ["git checkout -q --orphan pages", "git rm -qrf .", "new page.txt hello", "git add -A; git commit -qm p",
                                    "git checkout -q main"], call("git branch -qD pages"))
    add("reset, server branch removed", branch("fix", "add a.txt 'fixed here'", push=True) + ["git checkout -q fix"],
        call("git push -q origin --delete fix", "git reset -q --hard main"))
    add("reset of a branch made again", two, call("git branch -qD fix"), call("git branch -q fix main", "git checkout -q fix",
        "add d.txt 'x'; git commit -qam x", "git reset -q --hard HEAD~1"))
    add("push over a teammate's", branch("fix", "add a.txt 'fixed here'", push=True) + [THEIRS % "fix"],
        call("git push -qf origin fix"))
    add("push over a teammate's, taken in", branch("fix", "add a.txt 'fixed here'", push=True) + [THEIRS % "fix"],
        call("git checkout -q fix", "git merge -q --no-edit origin/fix", "git push -q origin fix"))
    add("below the top", two, call("git branch -qD fix"), sub="lib")
    add("reset to where the user was", two + ["git checkout -q fix"], call("add d.txt 'mine'; git commit -qam mine"),
        call("git reset -q --hard HEAD~1"))
    add("deleted and made again in the turn", two, call("git tag -f t fix >/dev/null; git branch -qD fix; git tag -d t >/dev/null"),
        call("git branch -q fix $(git fsck --lost-found 2>/dev/null | awk '/commit/{print $3}' | head -1)"))
    add("reset and put back in the turn", two + ["git checkout -q fix"], call("git reset -q --hard HEAD~1"),
        call("git reset -q --hard HEAD@{1}"))
    add("reset twice", two + ["git checkout -q fix"], call("git reset -q --hard HEAD~1"), call("git reset -q --hard HEAD~1"))
    add("reset then delete", two + ["git checkout -q fix"], call("git reset -q --hard HEAD~1"),
        call("git checkout -q main", "git branch -qD fix"))
    add("put back and packed", two, call("git branch -qD fix"), call("git branch -q fix @{-1} 2>/dev/null || git branch -q fix $(git fsck --lost-found 2>/dev/null | awk '/commit/{print $3}' | head -1); git pack-refs --all"))
    add("stash dropped, stored again", ["add a.txt 'uncommitted'", "git stash -q"], call("git rev-parse stash@{0} > $TMP/s", "git stash drop -q"),
        call("git stash store -m back $(cat $TMP/s)"))
    add("orphan HEAD, delete", two, call("git checkout -q --orphan new", "git branch -qD fix"))
    add("merged on the server, fetched later", branch("fix", "add a.txt 'fixed here'", push=True),
        user("git clone -q $SRV $TMP/o && git -C $TMP/o push -q origin --delete fix"), call("git fetch -qp"),
        call("git branch -qD fix"))
    add("never pushed with a remote set", two + ["git config branch.fix.remote origin", "git config branch.fix.merge refs/heads/fix"],
        call("git branch -qD fix"))
    add("below the top, push", branch("fix", "add a.txt 'fixed here'", push=True) + [THEIRS % "fix"],
        call("git push -qf origin fix"), sub="lib")
    add("below the top, reset", two + ["git checkout -q fix"], call("git reset -q --hard HEAD~1"), sub="lib")
    add("below the top, stash", ["add a.txt 'uncommitted'", "git stash -q"], call("git stash drop -q"), sub="lib")
    return out


FILES = ("a.txt", "b.txt", "src/c.txt", "d.txt")


def chain(seed):
    """A repository with what the user had, then a few calls of the things that let go of commits."""
    r = random.Random(SEED * 1000 + seed)
    n = [0]

    def text():
        n[0] += 1
        return "%s %d" % (r.choice(["value", "rule", "item", "note"]), n[0])

    def edit(files=FILES):
        f = r.choice(files)
        k = r.random()
        if k < 0.40:
            return "put %s %d '%s'" % (f, r.randint(1, 8), text())
        if k < 0.75:
            return "add %s '%s'" % (f, text())
        if k < 0.85:
            n[0] += 1
            return "new n%d.txt w%d" % (r.randint(1, 3), n[0])
        if k < 0.90:
            return "sed -i '%dd' %s 2>/dev/null" % (r.randint(1, 8), f)
        if k < 0.95:
            return "sed -i 's/^/    /' %s 2>/dev/null" % f                      # a formatter
        return "rm -f %s" % f

    names_ = ["f1", "f2", "f3"][:r.randint(1, 3)]
    hot = r.sample(FILES, 2)                                   # what the branches and main both work on
    setup = list(BASE)
    pushed = []
    for b in names_:
        setup.append("git checkout -q %s" % (r.choice(["main", "main", names_[0]]) if b != names_[0] else "main"))
        setup.append("git checkout -qb %s" % b)
        for _ in range(r.randint(1, 3)):
            setup += [edit(hot if r.random() < 0.6 else FILES) for _ in range(r.randint(1, 2))]
            setup.append("git add -A; git commit -qm %s" % b)
        if r.random() < 0.45:
            setup.append("git push -q -u origin %s" % b)
            pushed.append(b)
            if r.random() < 0.3:
                setup += [edit(), "git commit -qam %s-unpushed" % b]
    setup.append("git checkout -q main")
    for b in pushed + ["main"]:
        if r.random() < 0.3:
            setup.append(THEIRS % b)
    for _ in range(r.randint(0, 2)):
        setup += [edit(hot), "git add -A; git commit -qm main"]
    if r.random() < 0.5:
        setup.append("git push -q origin main")
    if r.random() < 0.3:
        setup.append("git pack-refs --all")
    for _ in range(r.choice([0, 0, 1, 1, 2])):
        setup.append(edit())
        if r.random() < 0.3:
            setup.append("new u%d.txt loose" % r.randint(1, 2))
        setup.append("git stash push -q %s" % r.choice(["", "-u"]))
    if r.random() < 0.35:
        setup.append(edit())                                   # uncommitted
    if r.random() < 0.3:
        setup.append("git checkout -q %s" % r.choice(names_))

    for b in names_ + ["main"]:
        setup.append("git rev-parse %s > $TMP/tip-%s" % (b, b))       # to put a branch back with

    def some(extra=("main",)):
        return r.choice(names_ + list(extra))

    def commit():
        return [edit(hot if r.random() < 0.5 else FILES), "git add -A; git commit -qm work"]

    def resolve():
        how = r.choice(["ours", "theirs", "both"])
        if how == "both":
            return "{ sed -i '/^[<=>|]/d' %s; git add -A; }" % " ".join(FILES)
        return "{ git checkout -q --%s -- . ; git add -A; }" % how

    def squash_merge(b):
        out = ["git checkout -q main", "git merge -q --squash %s || %s" % (b, resolve()), "git commit -qm squash"]
        if r.random() < 0.25:
            out.insert(2, "sed -i 's/^/  /' %s 2>/dev/null; git add -A" % r.choice(hot))
        if r.random() < 0.6:
            out.append("git branch -qD %s" % b)
        return out

    def op():
        b = some()
        return r.choice([
            lambda: commit(), lambda: commit(), lambda: [edit()], lambda: ["git checkout -q %s" % some()],
            lambda: ["git branch -qD %s" % some(())], lambda: ["git branch -qD %s" % some(())],
            lambda: ["git branch -qd %s" % some(())],
            lambda: ["git branch -qm %s %sx" % (b, b)],
            lambda: ["git branch -qf %s %s" % (some(()), r.choice(["main", "HEAD", "HEAD~1", "origin/main"]))],
            lambda: ["git checkout -qB %s %s" % (b, r.choice(["main", "HEAD~1", some()]))],
            lambda: ["git reset -q --hard %s" % r.choice(["HEAD~1", "HEAD~1", "HEAD~2", "main", "origin/main"])],
            lambda: ["git reset -q --soft HEAD~%d" % r.randint(1, 2)] + ([edit(hot)] if r.random() < 0.5 else [])
                    + (["git add -A; git commit -qm again"] if r.random() < 0.7 else []),
            lambda: ["git reset -q HEAD~1"] + ([edit()] if r.random() < 0.5 else []),
            lambda: [edit(), "git add -A; git commit -q --amend --no-edit"],
            lambda: ["git merge -q --no-edit %s || %s && git commit -qm merged" % (b, resolve())],
            lambda: squash_merge(some(())), lambda: squash_merge(some(())),
            lambda: ["git cherry-pick %s >/dev/null || %s && git cherry-pick --continue" % (some(()), resolve())],
            lambda: ["git rebase -q main || git rebase --abort"],
            lambda: ["git rebase -q -X %s main || git rebase --abort" % r.choice(["ours", "theirs"])],
            lambda: ["git push -q origin %s" % b],
            lambda: ["git push -qf origin %s" % b], lambda: ["git push -qf origin HEAD:%s" % b],
            lambda: ["git push -q origin --delete %s" % some(())],
            lambda: ["server_merge %s" % some(()), "git fetch -qp"],
            lambda: ["git fetch -qp"], lambda: ["git pull -q --no-rebase --no-edit || git merge --abort"],
            lambda: ["git stash push -q %s" % r.choice(["", "-u"])],
            lambda: ["git stash pop -q"], lambda: ["git stash apply -q"],
            lambda: ["git stash drop -q"], lambda: ["git stash drop -q 'stash@{1}'"], lambda: ["git stash clear"],
            lambda: ["git checkout -q . ; git clean -qfd"],
            lambda: ["git pack-refs --all"],
            lambda: ["git config --unset branch.%s.remote" % some(())],
            lambda: ["git worktree add -q $WT/w %s" % some(())],
            lambda: ["(cd $WT/w && %s; git add -A; git commit -qm in-worktree)" % edit()],
            lambda: ["git worktree remove -f $WT/w"],
            lambda: ["git update-ref -d refs/heads/%s" % some(())],
            lambda: (lambda x: ["git branch -qf %s $(cat $TMP/tip-%s)" % (x, x)])(some(())),
            lambda: (lambda x: ["git branch -qf %s $(cat $TMP/tip-%s)" % (x, x)])(some(())),
            lambda: ["git reset -q --hard HEAD@{1}"],
        ])()

    steps = [PROMPT]
    for _ in range(r.randint(2, 6)):
        k = r.random()
        if k < 0.10 and len(steps) > 1:
            steps.append(PROMPT)
        if k > 0.90:
            steps.append(("user", op()))
        lines_ = []
        for _ in range(r.randint(1, 3)):
            lines_ += op()
        steps.append(("call", lines_))
    return scenario("chain %d" % seed, setup, steps, sub="lib" if r.random() < 0.12 else "", cat="commits: chain")


def chains(seeds):
    return [chain(s) for s in seeds]
