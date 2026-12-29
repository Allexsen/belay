#!/usr/bin/env python3
"""watch-model, the quiet lines: what the Claude Code adapter shows at a call and at a turn's end.

Written from watch-show SH-4, SH-9 to SH-12 (and the rows they name) alone. A turn: a project with no git
repository, the user's prompt, then calls that write and remove files. So git has nothing of it, belay has a
copy of everything but the credentials files, and what a call made is its own (SH-2a).

At a Stop over several steps the rows state no order for a group's paths ("the diff's order" is one step's),
and none for two groups of one kind anywhere: any order is taken there.

Not modelled: LN-2, LN-7's escaping and cuts, LN-8's caps, FK-0a, FK-1, red connections, a second session.
"""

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


def is_test(path):
    return b"tests" in path.split(b"/")[:-1] and path.endswith(b".js")


def dirs_of(tree):
    return set(b"/".join(p.split(b"/")[:k]) for p in tree for k in range(1, len(p.split(b"/"))))


class Item(object):
    def __init__(self, path, isdir, what, word, rank, nocopy=False, label=None):
        self.path, self.isdir, self.what, self.word, self.rank = path, isdir, what, word, rank
        self.nocopy, self.label = nocopy, label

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
            r = M.winning_row(p, "f", b)
            if r is not None and not r.noted and not (r.noted_modified and word == "modified") or \
                    r is None and is_test(p):
                out.append(Item(p, False, "back", "modified", (M.kinds.index("put back"), 0)))
            continue
        row = M.winning_row(p, "d" if isdir else "f", None if isdir or not now else b)
        if row is not None and row.only_code and not now:
            row = None                                       # BR-L7: only a file that is there after the step
        if row is not None:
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
        members.sort(key=lambda i: i.path.split(b"/"))
        below = lambda d: [m for m in members if m.path.startswith(d + b"/")]
        holders = [m for m in members if below(m.path)]
        leaves = [m for m in members if m not in holders]
        named, covered = [], set()                           # (sort key, text, leaves it stands for)
        for d in sorted(holders, key=lambda m: m.path.split(b"/")):
            under = [m for m in leaves if m.path.startswith(d.path + b"/")]
            if len(under) > 3 and not any(m.path in covered for m in under):
                named.append((d.path.split(b"/"), "%s/ (%d files)" % (d.path.decode(), len(under)), len(under)))
                covered.update(m.path for m in under)
        named += [(m.path.split(b"/"), m.path.decode(), 1) for m in leaves if m.path not in covered]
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
        out.append((first.rank, words + sep + text, len(leaves), words + sep, [(t, n) for _, t, n in named]))
    out.sort(key=lambda g: g[0])
    return out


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
        own |= set(tree) - set(before)
        way = any(i.what == "lost" and not i.nocopy for i in items)
        calls.append((group(items), way))
        every += items
    files = file_changes(spoken, tree)
    sdirs, last = dirs_of(spoken), {}
    first_word = {}
    for it in every:
        k = (it.path, it.rank[0])                            # of each kind a path once
        first_word.setdefault(k, it.word)
        last[k] = it
    keep = []
    for k, it in last.items():
        p = it.path
        there_then = p in (sdirs if it.isdir else spoken)
        there_now = p in (dirs if it.isdir else tree)
        if it.what != "back" and (not there_then and not there_now) or it.what != "back" and there_then and there_now and not it.isdir and spoken[p] == tree[p]:
            continue
        if it.what == "row" and first_word[k] == "added" and there_now:
            it = Item(p, it.isdir, "row", "added", it.rank, label=it.label)
        keep.append(it)
    way = any(i.what == "lost" and not i.nocopy for i in keep) and not files
    return calls, (group(keep), way, files)


def is_group(piece, g, loose):
    """Is `piece` this group? loose: its paths in any order."""
    if piece == g[1]:
        return True
    _, _, n, head, named = g
    if not loose or not piece.startswith(head):
        return False
    m = re.match(r"(.*?)(?: and (\d+) more)?$", piece[len(head):])
    shown, sizes = m.group(1).split(", "), dict(named)
    return (len(set(shown)) == len(shown) == min(3, len(named)) and all(x in sizes for x in shown)
            and int(m.group(2) or 0) == n - sum(sizes[x] for x in shown))


def check_red(groups, way, line, loose=False):
    """Is `line` SH-9's line of these groups? None, or what was expected."""
    want = RED + " \u00b7 ".join(g[1] for g in groups[:3])
    if len(groups) > 3:
        want += " \u00b7 and %d more flagged" % sum(g[2] for g in groups[3:])
    want += WAY if way else ""
    if line == want:
        return None
    if line is None or not line.startswith(RED) or not line.endswith(WAY if way else ""):
        return want
    body = line[len(RED):len(line) - (len(WAY) if way else 0)].split(" \u00b7 ")
    more = body.pop() if len(groups) > 3 and body[-1].startswith("and ") else None
    left, ranks = list(groups), []
    for piece in body:
        hit = next((g for g in left if is_group(piece, g, loose)), None)
        if hit is None:
            return want
        left.remove(hit)
        ranks.append(hit[0])
    if len(body) != min(3, len(groups)) or ranks != sorted(g[0] for g in groups)[:len(body)]:
        return want
    if left and more != "and %d more flagged" % sum(g[2] for g in left):
        return want
    return None


def check_files(files, line):
    """SH-12's files line."""
    tail = " \u00b7 /belay:undo \u00b7 /belay:receipt"
    order = ("changed", "new", "deleted")
    if len(files) <= 3:
        want = sorted("%s %s" % (p.decode(), w) for p, w in files.items())
        if line is not None and line.startswith("belay: ") and line.endswith(tail) and \
                sorted(line[len("belay: "):-len(tail)].split(", ")) == want:
            return None
        return "belay: " + ", ".join(want) + tail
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
                x.encode() if i == 1 else x for i, x in enumerate(op)) for op in ops] for ops in calls]}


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
