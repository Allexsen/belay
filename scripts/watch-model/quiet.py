#!/usr/bin/env python3
"""watch-model, the quiet lines: what the Claude Code adapter shows at a call and at a turn's end.

Written from watch-show SH-4, SH-9 to SH-12 (and the rows they name) alone. A turn: a project with no git
repository, the user's prompt, then calls that write and remove files. So git has nothing of it, belay has a
copy of everything but the credentials files, and what a call made is its own (SH-2a).

Not modelled: LN-2, LN-7's escaping and cuts, LN-8's caps, FK-0a, FK-1, red connections, a second session.
"""

import json
import random
import re

import model

SEED = 20261229
LOCKS = (b"bun.lock", b"Cargo.lock", b"composer.lock", b"deno.lock", b"flake.lock", b"Gemfile.lock", b"mix.lock",
         b"Pipfile.lock", b"Podfile.lock", b"poetry.lock", b"pubspec.lock", b"uv.lock", b"yarn.lock")
RED = "belay: \U0001F534 "
WAY = " \u00b7 /belay:undo"


def label_words(label, word):
    """SH-10: FK-2, FK-3, FK-5 to FK-8, with the row's label."""
    if label.startswith("runs "):
        label = "file that " + label
    elif label == "editor runs it":
        label = "editor task"
    return {"added": "new %s" % label, "removed": "%s removed" % label, "modified": "%s changed" % label}[word]


def lost_words(what, nocopy, n):
    if what == "data":
        return "data gone, with no copy, from" if nocopy else "data gone from"
    who = "that neither git nor belay has" if nocopy else "that git doesn't have"
    return "%s %s %s" % ("file" if n == 1 else "%d files" % n, "deleted" if what == "removed" else "emptied", who)


def is_copy(path):
    return not (path.split(b"/")[-1].startswith(b".env") or path.endswith((b".pem", b".key")))


class Link(bytes):
    """A symbolic link in a tree here: its target's bytes."""


def copy(path, content):
    """What belay has of a content: none of a credentials file's, of one over 10 MiB, or of no file."""
    if content is None or isinstance(content, Link):
        return None
    return content if is_copy(path) and len(content) <= 10 << 20 else None


def is_test(path):
    return b"tests" in path.split(b"/")[:-1] and path.endswith(b".js")


def dirs_of(tree):
    return set(b"/".join(p.split(b"/")[:k]) for p in tree for k in range(1, len(p.split(b"/"))))


class Item(object):
    def __init__(self, path, isdir, what, word, rank, nocopy=False, label=None):
        self.path, self.isdir, self.what, self.word, self.rank = path, isdir, what, word, rank
        self.nocopy, self.label = nocopy, label
        self.step = 0                                        # the step it was first flagged in

    def place(self):
        """SH-10: at a turn's end an earlier step's first, then the diff's order."""
        return (self.step, self.path.split(b"/"))

    def key(self):
        if self.what == "back":
            return (self.rank, "back")
        if self.what == "lost":
            return (self.rank, "lost", self.word, self.nocopy)
        if self.what == "test":
            return (self.rank, "test", self.word)
        return (self.rank, label_words(self.label, self.word))


def step_items(M, spoken, before, after, dirs_before, dirs_after, own):
    """The flagged items of one call's step. own: the paths a call added (SH-2a)."""
    out = []
    test_rank = M.kinds.index("test files") if "test files" in M.kinds else 0
    plain = set(after.values())
    for p in sorted(set(before) | set(after) | dirs_before | dirs_after):
        isdir = p in (dirs_before | dirs_after) and p not in before and p not in after
        was = p in (dirs_before if isdir else before)
        now = p in (dirs_after if isdir else after)
        a, b = before.get(p), after.get(p)
        if was == now and (isdir or a == b):
            continue
        word = "added" if not was else "removed" if not now else "modified"
        if not isdir and p in spoken and was and p not in own and spoken[p] and not model.left_out(p):
            then = spoken[p]
            what = None
            if word == "removed" or (word == "modified" and b == b""):
                what = "removed" if word == "removed" else "emptied"
                if then in plain or a in plain:              # moved
                    what = None
            elif word == "modified" and then not in plain and a not in plain and b.startswith(model.SQLITE):
                copied = {then, a} if is_copy(p) else set()
                if model.data_lost(then, a, b, copied):
                    what = "data"
            if what:
                out.append(Item(p, False, "lost", what, -1 if is_copy(p) else -2, not is_copy(p)))
                out[-1].rank = (-1, 0 if not is_copy(p) else 1)
                continue
        if not isdir and p in spoken and now and b == spoken[p] and a != b:      # FK-0: put back
            r = M.winning_row(p, "f", b, step=(copy(p, a), copy(p, b)))
            if r is not None and not r.noted and not (r.noted_modified and word == "modified") or \
                    r is None and is_test(p):
                out.append(Item(p, False, "back", "modified", (M.kinds.index("put back"), 0)))
            continue
        parent = p.rpartition(b"/")[0]
        row = M.winning_row(p, "d" if isdir else "f", None if isdir or not now else b,
                            step=(copy(p, a), copy(p, b)) if now else None,
                            new_dir=not was and bool(parent) and parent not in dirs_before)       # BR-L3
        if row is not None and row.only_code and not now:
            row = None                                       # BR-L7: only a file that is there after the step
        if row is not None:
            if word == "modified" and row.id in ("BR-4", "BR-5", "BR-6", "BR-7"):       # BR-L9
                name = model.git_setting(copy(p, a), copy(p, b))
                if name:
                    out.append(Item(p, isdir, "row", word, (M.kinds.index(row.kind), 0), label="git setting " + name))
                    continue
            if row.noted or (row.noted_modified and word == "modified"):
                continue
            if isdir and word == "modified":
                continue
            out.append(Item(p, isdir, "row", word, (M.kinds.index(row.kind), 0), label=row.label))
        elif not isdir and is_test(p) and p in spoken and spoken[p] and (word == "removed" or b == b""):
            out.append(Item(p, False, "test", "removed" if word == "removed" else "emptied", (test_rank, 0)))
    return out


def group(items):
    """SH-10: [(rank, text, items counted, paths counted)] in FK's order."""
    groups = {}
    for it in items:
        groups.setdefault(it.key(), []).append(it)
    out = []
    for key, members in groups.items():
        members.sort(key=Item.place)
        below = lambda d: [m for m in members if m.path.startswith(d + b"/")]
        holders = [m for m in members if below(m.path)]
        leaves = [m for m in members if m not in holders]
        named, covered = [], set()                           # (sort key, text, leaves it stands for)
        for d in sorted(holders, key=Item.place):
            under = [m for m in leaves if m.path.startswith(d.path + b"/")]
            if len(under) > 3 and not any(m.path in covered for m in under):
                named.append((min(m.place() for m in under), "%s/ (%d files)" % (d.path.decode(), len(under)),
                              len(under)))
                covered.update(m.path for m in under)
        named += [(m.place(), m.path.decode(), 1) for m in leaves if m.path not in covered]
        named.sort()
        shown = named[:3]
        more = len(leaves) - sum(n for _, _, n in shown)
        text = ", ".join(t for _, t, _ in shown) + (" and %d more" % more if more else "")
        first = members[0]
        if first.what == "back":
            words = "changed and put back"
        elif first.what == "lost":
            words = lost_words(first.word, first.nocopy, len(leaves))
        elif first.what == "test":
            words = "test file %s" % first.word
        else:
            words = label_words(first.label, first.word)
        sep = " " if words.endswith(" from") else ": "
        out.append((first.rank, first.place(), words + sep + text, len(leaves)))
    out.sort(key=lambda g: g[:2])                            # those of one kind by their first item
    return [(rank, text, n) for rank, _, text, n in out]


def file_changes(start, end):
    """SH-12's second line: {path: new|deleted|changed}."""
    out = {}
    for p in set(start) | set(end):
        # a lockfile counts when it is below none of SH-4's directories (asked with a name no rule has)
        lock = p.split(b"/")[-1] in LOCKS and not model.left_out(b"/".join(p.split(b"/")[:-1] + [b"f"]))
        if b".git" in p.split(b"/") or (model.left_out(p) and not lock):
            continue
        if start.get(p) == end.get(p):
            continue
        out[p] = "new" if p not in start else "deleted" if p not in end else "changed"
    return out


def apply(tree, ops):
    for op in ops:
        if op[0] == "write":
            tree[op[1]] = op[2]
        elif op[0] == "link":
            tree[op[1]] = Link(op[2])
        elif op[0] == "rm":
            tree.pop(op[1], None)
        elif op[0] == "rmtree":
            for p in [p for p in tree if p.startswith(op[1] + b"/")]:
                del tree[p]


def simulate(M, sc):
    """[(flagged groups, way) for each call], (flagged groups, way, {file: word}) for the Stop."""
    spoken = dict(sc["init"])
    tree = dict(spoken)
    dirs = dirs_of(tree)
    calls, every, own = [], [], set()
    for ops in sc["calls"]:
        before, dbefore = dict(tree), set(dirs)
        apply(tree, ops)
        gone = [op[1] for op in ops if op[0] == "rmtree"]
        dirs = set(d for d in dirs if not any(d == g or d.startswith(g + b"/") for g in gone)) | dirs_of(tree)
        items = step_items(M, spoken, before, tree, dbefore, set(dirs), own)
        for i in items:
            i.step = len(calls)
        own |= set(tree) - set(before)
        way = any(i.what == "lost" and not i.nocopy for i in items)
        calls.append((group(items), way))
        every += items
    files = file_changes(spoken, tree)
    sdirs, last = dirs_of(spoken), {}
    first_word, first_step = {}, {}
    for it in every:
        k = (it.path, it.rank[0])                            # of each kind a path once
        first_word.setdefault(k, it.word)
        first_step.setdefault(k, it.step)
        last[k] = it
    keep = []
    for k, it in last.items():
        p = it.path
        there_then = p in (sdirs if it.isdir else spoken)
        there_now = p in (dirs if it.isdir else tree)
        if it.what != "back" and (not there_then and not there_now) or it.what != "back" and there_then and there_now and not it.isdir and spoken[p] == tree[p]:
            continue
        if it.what == "row" and first_word[k] == "added" and there_now:
            step = first_step[k]
            it = Item(p, it.isdir, "row", "added", it.rank, label=it.label)
            it.step = step
        keep.append(it)
    way = any(i.what == "lost" and not i.nocopy for i in keep) and not files
    return calls, (group(keep), way, files)


def check_red(groups, way, line):
    """Is `line` SH-9's line of these groups? None, or what was expected."""
    want = RED + " \u00b7 ".join(g[1] for g in groups[:3])
    if len(groups) > 3:
        want += " \u00b7 and %d more flagged" % sum(g[2] for g in groups[3:])
    want += WAY if way else ""
    return None if line == want else want


def check_files(files, line):
    """SH-12's files line."""
    tail = " \u00b7 /belay:undo \u00b7 /belay:receipt"
    order = ("changed", "new", "deleted")
    if len(files) <= 3:                                      # by path
        want = "belay: " + ", ".join("%s %s" % (p.decode(), files[p])
                                     for p in sorted(files, key=lambda p: p.split(b"/"))) + tail
        return None if line == want else want
    parts = []
    for w in order:
        n = sum(1 for v in files.values() if v == w)
        if n:
            parts.append("%d %s%s" % (n, "" if parts else "file " if n == 1 else "files ", w))
    want = "belay: " + ", ".join(parts) + tail
    return None if line == want else want


# --------------------------------------------------------------------------- scenarios

def scenario(name, init, calls, cat="quiet"):
    return {"kind": "quiet", "name": "quiet " + name, "category": cat,
            "init": [(p.encode(), c) for p, c in init], "calls": [[tuple(
                x.encode() if i == 1 or i == 2 and op[0] == "link" else x for i, x in enumerate(op)) for op in ops] for ops in calls]}


def w(p, c=None):
    return ("write", p, c if c is not None else ("%s\n" % p).encode())


def many(d, n):
    return [w("%s/f%02d" % (d, i)) for i in range(n)]


def hand(db, pth=()):
    out = []

    def add(name, init, *calls):
        out.append(scenario(name, init, list(calls)))

    # SH-10: a directory stands for what is in it
    for n in (1, 2, 3, 4, 5, 18):
        add("husky %d" % n, [], many(".husky", n))
    add("husky nested", [], many(".husky/_", 5) + many(".husky", 1))
    add("husky two below", [], many(".husky/a", 2) + many(".husky/b", 2))
    add("husky deep few", [], many(".husky/a", 5) + many(".husky/b", 1))
    add("husky and lefthook", [], many(".husky", 5) + [w("lefthook.yml")])
    add("husky into one there", [(".husky/old", b"o\n")], many(".husky", 6))
    add("husky removed", [(".husky/f%02d" % i, b"%d\n" % i) for i in range(6)], [("rmtree", ".husky")])
    add("husky changed", [(".husky/f%02d" % i, b"%d\n" % i) for i in range(6)], many(".husky", 6))
    add("claude commands", [], many(".claude/commands", 7))
    add("five agent files", [], [w(p) for p in ("CLAUDE.md", "a/CLAUDE.md", "b/CLAUDE.md", "c/CLAUDE.md", "d/CLAUDE.md")])
    add("two kinds", [], many(".husky", 4) + [w("CLAUDE.md"), w(".github/workflows/ci.yml")])
    add("files gone", [("d/f%02d" % i, b"%d\n" % i) for i in range(5)], [("rmtree", "d")])
    add("test gone", [("tests/a.js", b"1\n")], [("rm", "tests/a.js")])
    add("made and removed", [], many(".husky", 5), [("rmtree", ".husky")])
    add("new then changed", [], [w("CLAUDE.md")], [w("CLAUDE.md", b"more\n")])
    add("changed back", [("CLAUDE.md", b"one\n")], [w("CLAUDE.md", b"two\n")], [w("CLAUDE.md", b"one\n")])
    # SH-12: lockfiles
    for lock in LOCKS:
        lock = lock.decode()
        add("lock %s" % lock, [(lock, b"1\n")], [w(lock, b"2\n")])
    add("other lock", [("x.lock", b"1\n"), ("package-lock.json", b"1\n")], [w("x.lock", b"2\n"), w("flake.lock"), w("a.log")])
    add("other lock only", [("x.lock", b"1\n")], [w("x.lock", b"2\n")])
    add("lock spelled otherwise", [], [w("UV.lock"), w("my-yarn.lock")])
    add("lock under vendor", [], [w("vendor/uv.lock"), w("vendor/x.js"), w("node_modules/a/yarn.lock")])
    add("many files", [("f%d" % i, b"%d\n" % i) for i in range(6)],
        [w("f%d" % i, b"new %d\n" % i) for i in range(3)] + [("rm", "f3"), w("g"), w("h"), w("uv.lock")])
    add("many new", [], many("src", 5))
    # SH-3a, SH-10
    big, small = db(40, tag=1), db(8, tag=2)
    add("data gone", [("dev.db", big)], [w("dev.db", small)])
    add("data gone twice", [("dev.db", big), ("data/x.db", db(40, tag=3))], [w("dev.db", small), w("data/x.db", db(4, tag=4))])
    add("data gone no copy", [(".env.db", big)], [w(".env.db", small)])
    add("data gone and back", [("dev.db", big)], [w("dev.db", small)], [w("dev.db", big)])
    add("data gone and a file", [("dev.db", big), ("notes", b"n\n")], [w("dev.db", small), ("rm", "notes")])
    # BR-L7, BR-82
    sp = "venv/lib/python3.12/site-packages/"
    add("pth path only", [], [w(sp + "p.pth", b"/home/x/src\n")])
    add("pth with code", [], [w(sp + "p.pth", b"import os\n")])
    add("pth gains code", [(sp + "p.pth", b"/a\n")], [w(sp + "p.pth", b"/a\nimport os\n")])
    add("pth loses code", [(sp + "p.pth", b"import os\n")], [w(sp + "p.pth", b"/a\n")])
    add("pth with code removed", [(sp + "p.pth", b"import os\n")], [("rm", sp + "p.pth")])
    add("pth by name", [], [w(sp + n, b"import os\n") for n in ("__editable__.demo-0.1.pth", "distutils-precedence.pth",
                                                             "a1_coverage.pth")])
    add("pth by name near", [], [w(sp + "a2_coverage.pth", b"import os\n")])
    add("gitmodules in a dependency", [], [w("node_modules/a/.gitmodules")])
    add("gitmodules", [], [w(".gitmodules")])
    add("env template", [], [w(".env.example"), w("app/.env.sample"), w(".env.template"), w(".env.x.dist")])
    add("env real", [], [w(".env.local")])
    for i, c in enumerate(pth):
        add("pth content %d" % i, [], [w(sp + "p.pth", c)])
    # BR-101 to BR-103, BR-L8, BR-L2
    def pj(scripts, **more):
        return json.dumps(dict(name="x", scripts=scripts, **more), indent=1).encode() + b"\n"

    # BR-L9: a setting git runs something by
    cfg = lambda *l: ("[core]\n\trepositoryformatversion = 0\n" + "".join(l)).encode()
    lfs = '[filter "lfs"]\n\tclean = git-lfs clean -- %f\n\tprocess = git-lfs filter-process\n'
    for i, after in enumerate((
            cfg("\thooksPath = h\n"), cfg("\tpager = sh -c x; y\n\thooksPath = h\n", "[alias]\n\tz = !rm\n"),
            cfg("[user]\n\tname = a\n"), cfg("\tpager = less -R\n"), cfg("\tpager = less; x\n"),
            cfg("\teditor = code -w\n"), cfg("\tfsmonitor = true\n"), cfg("\tfsmonitor = /x/f\n"),
            cfg("[alias]\n\tco = checkout\n"), cfg("[credential]\n\thelper = store\n"),
            cfg('[credential "https://h.invalid"]\n\thelper = !f\n'), cfg('[diff "a.b"]\n\ttextconv = x\n'),
            cfg(lfs), cfg('[filter "x"]\n\tsmudge = y\n'), cfg('[includeIf "gitdir:/a/"]\n\tpath = i\n'),
            cfg("[core]\n\tsshCommand = \n"), cfg("[[[\n", "\thooksPath = h\n"),
            cfg('[remote "o"]\n\turl = u\n'))):
        add("git config %d" % i, [(".git/config", cfg())], [w(".git/config", after)])
    add("git config the same setting", [(".git/config", cfg("\thooksPath = h\n"))],
        [w(".git/config", cfg("\thooksPath = h\n\tx = 1\n"))])
    add("git config another value", [(".git/config", cfg("\thooksPath = h\n"))],
        [w(".git/config", cfg("\thooksPath = i\n"))])
    base = pj({"test": "jest", "build": "tsc"})
    runs = pj({"test": "jest", "build": "tsc", "postinstall": "node x.js"})

    def script(name, after, before=base, path="package.json"):
        add("scripts %s" % name, [(path, before)] if before is not None else [], [w(path, after)])

    script("added", runs)
    script("changed", pj({"postinstall": "curl x"}), runs)
    script("removed", base, runs)
    script("another field", pj({"test": "jest", "build": "tsc", "postinstall": "node x.js"}, version="2"), runs)
    script("not run by any", pj({"prepublishOnly": "x", "build": "y", "prestart": "z"}))
    for n in model.NPM_RUNS:
        script("npm %s" % n, pj({n: "x"}))
    for n in model.COMPOSER_RUNS + ("post-root-package-install", "post-create-project-cmd", "postinstall", "test"):
        script("composer %s" % n, pj({n: "x"}), path="composer.json")
    script("a composer name in package.json", pj({"post-install-cmd": "x"}))
    script("new file", runs, None)
    script("new file, none", base, None)
    script("BOM", b"\xef\xbb\xbf" + runs)
    script("BOM before and after", b"\xef\xbb\xbf" + runs, runs)
    script("escaped name", b'{"scr\\u0069pts": {"post\\u0069nstall": "x"}}')
    script("escaped value, the same", b'{"scripts": {"postinstall": "node \\u0078.js"}}', runs)
    script("twice, last none", b'{"scripts": {"postinstall": "x", "postinstall": ""}}')
    script("twice, last some", b'{"scripts": {"postinstall": "", "postinstall": "x"}}')
    script("scripts twice", b'{"scripts": {"postinstall": "x"}, "scripts": {}}')
    script("a list", pj({"postinstall": ["a", "b"]}), path="composer.json")
    script("a list reordered", pj({"post-install-cmd": ["b", "a"]}), pj({"post-install-cmd": ["a", "b"]}), "composer.json")
    script("a string for a list", pj({"post-install-cmd": "a"}), pj({"post-install-cmd": ["a"]}), "composer.json")
    script("an empty list", pj({"post-install-cmd": []}), path="composer.json")
    script("a list of nothing", pj({"post-install-cmd": [""]}), path="composer.json")
    script("a number", pj({"postinstall": 1}))
    script("a list with a number", pj({"postinstall": ["x", 1]}))
    script("an object", pj({"postinstall": {"a": "b"}}))
    script("null", pj({"postinstall": None}))
    script("an empty string", pj({"postinstall": ""}))
    script("a space", pj({"postinstall": " "}))
    script("scripts a list", pj(["postinstall"]))
    script("top a list", b'[{"scripts": {"postinstall": "x"}}]')
    script("broken", runs[:-4])
    script("trailing comma", b'{"scripts": {"postinstall": "x",}}')
    script("comment", b'// x\n{"scripts": {"postinstall": "x"}}')
    script("NaN", b'{"n": NaN, "scripts": {"postinstall": "x"}}')
    script("a tab in a string", b'{"scripts": {"postinstall": "a\tb"}}')
    script("no UTF-8", b'{"author": "\xff", "scripts": {"postinstall": "x"}}')
    script("NUL after", runs + b"\0")
    script("a very big number", b'{"n": %s, "scripts": {"postinstall": "x"}}' % (b"9" * 5000))
    script("a lone surrogate", b'{"scripts": {"postinstall": "\\ud800"}}')
    script("two surrogates that differ", b'{"scripts": {"postinstall": "\\ud801"}}',
           b'{"scripts": {"postinstall": "\\ud800"}}')
    script("NUL in a string", b'{"scripts": {"postinstall": "a\\u0000b"}}', b'{"scripts": {"postinstall": "a\\u0000c"}}')
    deep = lambda d, rest=b', "scripts": {"postinstall": "x"}': (                           # d: the top counts
        b'{"a": ' + b"[" * (d - 1) + b"]" * (d - 1) + rest + b"}")
    for d in (1000, 1001):
        script("depth %d" % d, deep(d))
        script("depth %d before" % d, deep(1), deep(d))
        script("depth %d, no script" % d, deep(d, b""))
        script("depth %d before, no script after" % d, base, deep(d))
    script("no UTF-8, the byte changed", b'{"scripts": {"postinstall": "\xfe"}}', b'{"scripts": {"postinstall": "\xff"}}')
    script("no UTF-8, the same", b'{"v": 1, "scripts": {"postinstall": "\xff"}}', b'{"scripts": {"postinstall": "\xff"}}')
    for n in (30, 63, 64, 100, 5000, 100000):
        script("nested %d" % n, b'{"a": ' + b"[" * n + b"]" * n + b', "scripts": {"postinstall": "x"}}')
    script("broken before", runs, b"{")
    pad = lambda n, c: c[:-2] + b" " * n + c[-2:]
    script("over 4 MiB, no script", pad(4 << 20, base))
    script("under 4 MiB, no script", pad((4 << 20) - 200, base))
    script("over 4 MiB before", runs, pad(4 << 20, runs))
    script("over 10 MiB before", runs, pad(10 << 20, runs))
    add("scripts link", [("package.json", base), ("p.json", base)], [("link", "package.json", "p.json")])
    add("scripts after a link", [("p.json", base)], [("link", "package.json", "p.json")], [w("package.json", base)])
    add("scripts new directory", [], [w("app/package.json", runs)])
    add("scripts new file in an old directory", [("app/a", b"a\n")], [w("app/package.json", runs)])
    add("scripts changed, then another field", [("package.json", base)], [w("package.json", runs)],
        [w("package.json", pj({"test": "jest", "build": "tsc", "postinstall": "node x.js"}, version="3"))])
    add("scripts changed, then back", [("package.json", base)], [w("package.json", runs)], [w("package.json", base)])
    add("scripts removed, put back", [("package.json", runs)], [w("package.json", base)], [w("package.json", runs)])
    add("scripts other case", [("Package.json", base), ("x/Composer.JSON", base)],
        [w("Package.json", runs), w("x/Composer.JSON", pj({"post-install-cmd": "x"}))])
    for d in ("node_modules/a", "vendor", "vendor/a", "vendor/a/b", "vendor/bundle/ruby", "Pods", "Pods/a", "pods/a",
              "Vendor/a/b", "xvendor/a/b", "a/vendor/b/c", "vendor/vendor/x"):
        script("in %s" % d, runs, path=d + "/package.json")
        add("BR-L2 %s" % d, [("%s/keep" % d, b"k\n")], [w("%s/AGENTS.md" % d), w("%s/.husky/pre-commit" % d)])
    add("vendor package made", [("keep", b"k\n")], [w("vendor/o/n/AGENTS.md"), w("vendor/o/AGENTS.md"),
                                                    w("Pods/AGENTS.md"), w("Pods/n/AGENTS.md")])
    add("start file", [], [w(sp + "p.start", b"mod:fn\n")])
    add("start file changed", [(sp + "p.start", b"a:b\n")], [w(sp + "p.start", b"c:d\n")])
    add("start file removed", [(sp + "p.start", b"a:b\n")], [("rm", sp + "p.start")])
    add("start outside", [], [w("p.start"), w("x/p.start"), w(sp + "n/p.start")])
    return out


NAMES_ODD = ("postinstall", "install", "preinstall", "prepare", "dependencies", "pnpm:devPreinstall", "post-install-cmd",
             "pre-autoload-dump", "command", "test", "build", "prepublishOnly", "start")


def random_json(rnd):
    """A package.json or composer.json, some of them odd."""

    def string(s):
        if rnd.random() < 0.15:                               # written with escapes
            i = rnd.randrange(len(s) + 1) if s else 0
            return '"' + s[:i] + "".join("\\u%04x" % ord(c) for c in s[i:i + 2]) + s[i + 2:] + '"'
        return json.dumps(s)

    def value():
        k = rnd.random()
        v = rnd.choice(["a", "node x.js", "b", ""])
        if k < 0.65:
            return string(v)
        if k < 0.80:
            return "[" + ", ".join(string(rnd.choice(["a", "b", ""])) for _ in range(rnd.randint(0, 2))) + "]"
        return rnd.choice(["1", "null", "true", "{}", '["a", 1]', '{"a": "b"}'])

    pairs = ["%s: %s" % (string(rnd.choice(NAMES_ODD)), value()) for _ in range(rnd.randint(0, 4))]
    body = "{" + ", ".join(pairs) + "}"
    if rnd.random() < 0.06:
        body = rnd.choice(["[" + body + "]", '"x"', "null"])
    fields = ['"name": "x"', "%s: %s" % (string("scripts"), body)]
    if rnd.random() < 0.08:
        fields.append('"scripts": ' + rnd.choice(["{}", '{"postinstall": "z"}', "null"]))
    if rnd.random() < 0.1:
        fields.append('"deep": ' + "[" * 30 + "]" * 30)
    if rnd.random() < 0.3:
        fields.append('"version": "%d"' % rnd.randint(1, 99))
    rnd.shuffle(fields)
    text = "{" + ",\n ".join(fields) + "}\n"
    data = text.encode()
    k = rnd.random()
    if k < 0.08:
        data = b"\xef\xbb\xbf" + data
    elif k < 0.11:
        data = data[:rnd.randrange(len(data) - 2)]
    elif k < 0.13:
        data = data.replace(b"}\n", b",}\n")
    elif k < 0.15:
        data = b"// c\n" + data
    return data


JSON_PATHS = ("package.json", "package.json", "composer.json", "app/package.json", "app/composer.json",
              "new/package.json", "node_modules/a/package.json", "vendor/a/composer.json", "vendor/a/b/package.json",
              "Pods/x/package.json", "vendor/a/b/AGENTS.md", "vendor/a/AGENTS.md")


def script_chains(seeds):
    out = []
    for seed in seeds:
        rnd = random.Random(SEED * 1000 + 500000 + seed)
        names = sorted(set(rnd.sample(JSON_PATHS, rnd.randint(1, 4))))
        init = [(p, random_json(rnd)) for p in names if rnd.random() < 0.7]
        if rnd.random() < 0.7:
            init.append(("app/keep", b"k\n"))
        seen = [c for _, c in init]
        calls, now = [], dict(init)                           # never the same again: FK-0a is not modelled here
        for _ in range(rnd.randint(1, 4)):
            ops = []
            for p in rnd.sample(names, rnd.randint(1, len(names))):
                if rnd.random() < 0.1:
                    ops.append(("rm", p))
                else:
                    again = [c for c in seen if c != now.get(p)]
                    if again and rnd.random() < 0.2:
                        c = rnd.choice(again)                           # a content of before
                    else:
                        c = random_json(rnd)
                        while c == now.get(p):
                            c = random_json(rnd)
                        seen.append(c)
                    ops.append(("write", p, c))
            for op in ops:
                now[op[1]] = op[2] if op[0] == "write" else None
            calls.append(ops)
        out.append(scenario("scripts chain %d" % seed, init, calls, "quiet: scripts"))
    return out


POOL = ([".husky/h%d" % i for i in range(6)] + [".husky/_/u%d" % i for i in range(5)]
        + [".claude/commands/c%d.md" % i for i in range(5)]
        + ["CLAUDE.md", "a/CLAUDE.md", ".github/workflows/ci.yml", "lefthook.yml", ".env.local", ".env.example",
           "src/a.txt", "src/b.txt", "uv.lock", "yarn.lock", "x.lock", "a.log", "tests/a.js",
           "site-packages/p.pth", "site-packages/a1_coverage.pth", ".gitmodules", "node_modules/a/.gitmodules",
           "dev.db", "data/app.db"])


def randomized(seeds, db):
    out = []
    for seed in seeds:
        rnd = random.Random(SEED * 1000 + seed)
        n = [0]

        def content(p):
            n[0] += 1
            if p.endswith(".db"):
                pages = rnd.choice([8, 16, 20, 40, 80])
                return db(pages, rnd.choice([0, 0, pages // 2, pages - 1]), tag=n[0])
            if p.endswith(".pth"):
                return rnd.choice([b"/a\n", b"import os\n"]) + b"# %d\n" % n[0]
            return b"%d\n" % n[0]

        names = rnd.sample(POOL, rnd.randint(3, 14))
        if rnd.random() < 0.4:
            names += [p for p in POOL if p.startswith(".husky/")]
        names = sorted(set(names))
        init = [(p, content(p)) for p in names if rnd.random() < 0.4]
        calls = []
        for _ in range(rnd.randint(1, 3)):
            ops = []
            for p in rnd.sample(names, rnd.randint(1, len(names))):
                if rnd.random() < 0.25:
                    ops.append(("rm", p))
                else:
                    ops.append(("write", p, content(p)))
            calls.append(ops)
        out.append(scenario("random %d" % seed, init, calls, "quiet: random"))
    return out
