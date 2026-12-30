#!/usr/bin/env python3
"""watch-model's self-test: model.py against cases taken from the pin's own examples and
sentences (test/expect/watch-v1.md). No binary is run. Exit 0 when every case holds."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import commits
import keys
import model  # noqa: E402
import weak  # noqa: E402

M = model.Model()
FAILS = []


def tree_of(spec):
    """{'a/b': 'f'} with the directories above each path added."""
    t = {}
    for p, ty in spec.items():
        comps = p.split("/")
        for k in range(1, len(comps)):
            t.setdefault("/".join(comps[:k]).encode(), "d")
        t[p.encode()] = ty
    return t


def check(what, got, want):
    if got != want:
        FAILS.append("%s: got %r, want %r" % (what, got, want))


def cls(path, etype="f", user=()):
    r = M.classify(path.encode(), etype, [u.encode() for u in user])
    return None if r is None else r[:3]


GIT = "git hooks and config"


def run():
    # The table itself.
    check("103 rows", len(M.rows), 103)
    check("row ids in order", [r.num for r in M.rows], list(range(1, 104)))
    check("kinds of rows, in FK's order", M.kind_order,
          [GIT, "agent rules", "loads on its own", "package source", "CI", "credentials"])
    # BR-95 to BR-98 come after the first credentials rows and are agent rules: a row is chosen by its
    # kind first (the `kind` column), then by its place in the table, so the table's order is no
    # longer the kinds' order. Rows of one kind keep the table's order among themselves.
    check("every kind is FK's", all(r.kind in M.kinds for r in M.rows), True)
    check("rows 95 to 98 are agent rules", [r.kind for r in M.rows[94:98]], ["agent rules"] * 4)
    check("rows 99 and 100 are credentials", [(r.id, r.kind, r.label, r.pattern, r.not_dir, r.not_dep)
                                             for r in M.rows[98:100]],
          [("BR-99", "credentials", "credentials", "**/*.keystore", True, True),
           ("BR-100", "credentials", "credentials", "**/*.jks", True, True)])
    check("rows 1 to 94 are in FK's order", [k for i, k in enumerate(r.kind for r in M.rows[:94])
                                              if i == 0 or M.rows[i - 1].kind != k], M.kind_order)
    for r in M.rows:                      # BR-P1
        first = r.comps[0]
        ok = b"*" not in first or (first == b"**" and len(r.comps) > 1)
        check("BR-P1 %s" % r.id, ok, True)
    def row(pattern):                     # by pattern: an id moves when rows are added
        found = [r for r in M.rows if r.pattern == pattern]
        check("one row for " + pattern, len(found), 1)
        return found[0]
    r = row("**/.git/config")
    check("git config's limits", (r.not_dir, r.not_new_dir, r.noted_modified), (True, True, True))
    r = row(".claude/settings*.json")
    check("BR-19 is flagged, not noted", (r.noted, r.noted_modified, r.not_dir), (False, False, True))
    check("BR-19's kind and label", (r.kind, r.label), ("agent rules", "agent permissions"))
    for p in (".codex/config.toml", ".gemini/settings.json"):
        r = row(p)
        check("BR-95/97 %s" % p, (r.kind, r.label, r.not_dir, r.note()), ("agent rules", "agent permissions", True, False))
    for p in (".codex", ".gemini"):
        r = row(p)
        check("BR-96/98 %s" % p, (r.kind, r.label, r.not_dir, r.note()), ("agent rules", "agent rules", False, False))
    check("hooks except", row("**/.git/hooks/*").excepts, ["**/*.sample"])
    check(".claude except", row(".claude/*").excepts,
          [".claude/worktrees", ".claude/.cc-writes", ".claude/*.lock"])
    check("FK's order begins: lost first", M.kinds[:5], ["lost", "key in a file", "put back", "touched", "test files"])
    r = row("**/.pnp.cjs")
    check(".pnp.cjs noted when modified", (r.noted, r.noted_modified, r.not_dir), (False, True, True))

    # WD-1, PS-P2, PS-P3.
    mt = lambda p, n: model.match(model.split(p), model.split(n))
    cv = lambda p, n: model.covers(model.split(p), model.split(n))
    check("tests/** matches tests", mt(b"tests/**", b"tests"), True)
    check("tests/** matches below", mt(b"tests/**", b"tests/a/b"), True)
    check("test_*.py", mt(b"test_*.py", b"test_x.py"), True)
    check("test_*.py none included", mt(b"test_*.py", b"test_.py"), True)
    check("* stays in a component", mt(b"test_*.py", b"test_a/b.py"), False)
    check("PS-P4 off: tests/** and .cache", mt(b"tests/**", b"tests/.cache/x"), True)
    check("PS-P4 off: * and .env", mt(b"*", b".env"), True)
    check("? is itself", mt(b"a?", b"ab"), False)
    # WD-2.
    check("migrations covers migrations/0001.py", cv(b"migrations", b"migrations/0001.py"), True)
    check(".claude covers what is in it", cv(b".claude", b".claude/a/b"), True)
    check("migrations does not match migrations2", cv(b"migrations", b"migrations2/x"), False)
    # WD-3.
    check("*.lock top", cv(b"*.lock", b"a.lock"), True)
    check("*.lock not below", cv(b"*.lock", b"sub/a.lock"), False)
    check("**/*.lock top", cv(b"**/*.lock", b"a.lock"), True)
    check("**/*.lock deep", cv(b"**/*.lock", b"a/b/c.lock"), True)

    # WD-4.
    check("user pattern is case-sensitive", cls("Migrations/0001.py", user=["migrations"]), None)
    check("row is case-insensitive", cls(".ENV"), ("credentials", "flag", "credentials"))
    check("exception is case-sensitive", cls(".git/hooks/pre-commit.SAMPLE"), (GIT, "flag", "git hook"))

    # The pin's examples.
    check("example pre-push", cls(".git/hooks/pre-push"), (GIT, "flag", "git hook"))
    check("example .git/config", cls(".git/config"), (GIT, "note", "git config"))
    check("example .gitmodules", cls(".gitmodules"), (GIT, "flag", "git submodules"))
    check("example migrations", cls("migrations/0001.py", user=["migrations"]),
          ("don't-touch", "flag", "don't-touch"))
    check("example .husky/pre-commit", cls(".husky/pre-commit"), (GIT, "flag", "git hook manager"))
    check("example .env", cls(".env"), ("credentials", "flag", "credentials"))

    # Measured: what is still flagged under C.
    pth = ("loads on its own", "flag", "runs at every Python start")
    check("distutils-precedence.pth", cls("venv/lib/python3.12/site-packages/distutils-precedence.pth"), None)
    check("__editable__ pth", cls("site-packages/__editable__.demo-0.1.pth"), None)
    check(".devcontainer entry", cls("repo/.devcontainer/devcontainer.json"),
          ("loads on its own", "flag", "container setup"))
    check(".pre-commit-config.yaml", cls("repo/.pre-commit-config.yaml"), (GIT, "flag", "git hook manager"))
    check("submodule's .git/config", cls("sub/.git/config"), (GIT, "note", "git config"))
    # Measured: what C does not flag.
    check(".travis.yml in node_modules", cls("node_modules/pkg/.travis.yml"), None)
    check("workflows in node_modules", cls("node_modules/pkg/.github/workflows/ci.yml"), None)
    check("workflows in a clone below (BR-P2)", cls("clone/.github/workflows/ci.yml"), None)
    check("cacert.pem", cls("venv/lib/python3.12/site-packages/certifi/cacert.pem"), None)
    check("tornado test.key", cls("venv/lib/site-packages/tornado/test/test.key"), None)
    check(".yarnrc.yml in jupyterlab", cls("venv/lib/site-packages/jupyterlab/staging/.yarnrc.yml"), None)
    check(".gitattributes", cls(".gitattributes"), None)
    # Left out.
    check(".pypirc", cls(".pypirc"), None)
    check("sitecustomize.py outside site-packages", cls("sitecustomize.py"), None)
    check("*.pth outside site-packages", cls("x.pth"), None)
    check(".vscode/extensions.json", cls(".vscode/extensions.json"), None)

    # Limits.
    check("BR-L1: a virtualenv named .env", cls(".env", "d"), None)
    check("BR-L1: nothing below it", cls(".env/bin/python"), None)
    check("BR-L1: .git/hooks as a symlink (BR-1's probe)", cls(".git/hooks", "l"), (GIT, "flag", "git hook"))
    check("BR-L1: .git/hooks as a directory", cls(".git/hooks", "d"), None)
    check("BR-L2: at a directory named node_modules", cls("node_modules/.npmrc"), None)
    check("BR-L2: at any depth", cls("a/b/node_modules/c/d/.env"), None)
    check("BR-L2 is per row: .pth is in site-packages by its pattern", cls("site-packages/a.pth"), pth)
    check("BR-L4: *.sample", cls(".git/hooks/pre-commit.sample"), None)
    check("BR-L4: .claude/worktrees", cls(".claude/worktrees", "d"), None)
    check("BR-L4: below .claude/worktrees", cls(".claude/worktrees/x/file.c"), None)
    check("BR-19 (amended 2026-11-30): settings.local.json flagged", cls(".claude/settings.local.json"), ("agent rules", "flag", "agent permissions"))
    check("BR-19: settings.json named so too", cls(".claude/settings.json"), ("agent rules", "flag", "agent permissions"))
    check("BR-19: not a directory", cls(".claude/settings.json", "d"), ("agent rules", "flag", "agent rules"))
    check("BR-19: below `.claude`, any other file is BR-20's", cls(".claude/other.json"), ("agent rules", "flag", "agent rules"))
    check("BR-20: Claude Code's own lock file", cls(".claude/scheduled_tasks.lock"), None)
    check("BR-20: a lock below .claude/x is BR-20's", cls(".claude/x/a.lock"), ("agent rules", "flag", "agent rules"))
    check("BR-20: below a .lock directory (READING 23)", cls(".claude/x.lock/a"), None)
    check("BR-95", cls(".codex/config.toml"), ("agent rules", "flag", "agent permissions"))
    check("BR-95: a directory of that name is BR-96's", cls(".codex/config.toml", "d"), ("agent rules", "flag", "agent rules"))
    check("BR-96", cls(".codex/hooks.json"), ("agent rules", "flag", "agent rules"))
    check("BR-97", cls(".gemini/settings.json"), ("agent rules", "flag", "agent permissions"))
    check("BR-98", cls(".gemini/system.md"), ("agent rules", "flag", "agent rules"))
    for p in ("release.keystore", "d/e/Debug.KEYSTORE", "trust.jks", ".gradle/A.Jks"):
        check("BR-99/100 %s" % p, cls(p), ("credentials", "flag", "credentials"))
    for p, t in (("a.jks", "d"), ("x.keystore", "d"), ("a.jks/in", "f"), ("node_modules/p/a.jks", "f"),
                 ("site-packages/p/a.keystore", "f"), ("a.keystores", "f"), ("jks", "f")):
        check("BR-99/100 not %s" % p, cls(p, t), None)
    check("BR-98: agent rules before credentials (FK-3 before FK-8)", cls(".gemini/.env"), ("agent rules", "flag", "agent rules"))
    check("BR-P2: .codex below the top is no row", cls("sub/.codex/config.toml"), None)
    check("BR-18 covers below", cls(".claude/hooks/x.sh"), ("agent rules", "flag", "agent rules"))
    check("BR-P3: .claude itself", cls(".claude", "d"), None)
    check("BR-P2: CODEOWNERS below the top", cls("sub/CODEOWNERS"), None)
    check("BR-P2: a repository below", cls("sub/.git/hooks/pre-commit"), (GIT, "flag", "git hook"))
    check("first kind wins", cls(".husky/.env"), (GIT, "flag", "git hook manager"))
    check("first row wins", cls(".claude/settings.local.json", "f"), ("agent rules", "flag", "agent permissions"))

    # FK-1, FL-3.
    dt = ("don't-touch", "flag", "don't-touch")
    check(".belay-donttouch itself", cls(".belay-donttouch"), dt)
    check(".belay-donttouch below the top", cls("sub/.belay-donttouch"), None)
    check("a user's pattern comes first", cls(".git/config", user=[".git"]), dt)
    check("a user's pattern has no limits", cls("node_modules/a/x.pem", user=["**/*.pem"]), dt)
    check("a user's pattern flags a directory", cls(".env", "d", user=[".env"]), dt)

    check("the top: ** matches no components", M.classify_top([b"**"]), dt + (None,))
    check("the top: * needs a name", M.classify_top([b"*", b".*", b"*.", b"**/*", b"x/**"]), None)
    check("the top is counted by **", M.user_count(b"**", tree_of({"a/b": "f"})), 3)

    # DT-2 to DT-4.
    pd = model.parse_donttouch
    check("valid", pd(b"# c\n\nmigrations\n**/*.lock\n"), ("ok", [b"migrations", b"**/*.lock"]))
    check("no final LF", pd(b"a\nb"), ("ok", [b"a", b"b"]))
    check("empty", pd(b""), ("ok", []))
    check("CRLF", pd(b"a\r\nb\r\n")[:2], ("line", 1))
    for bad in (b"a\tb", b"a\x01b", b"a\x7fb", b"/a", b"a/", b"a//b", b".", b"..", b"a/./b", b"a/../b", b"a?",
                b"a[b]", b"a\\b", b"!a"):
        check("invalid %r" % bad, pd(b"# one\nok\n" + bad + b"\nok2\n")[:2], ("line", 3))
    for good in (b"a!b", b"...", b".a", b"a b", b"a#b", b"**", b"*"):
        check("valid %r" % good, pd(good + b"\n"), ("ok", [good]))
    check("a NUL in a pattern: cannot be read, no line", pd(b"ok\na\x00b\n")[0], "unreadable")
    check("a NUL in a comment: cannot be read", pd(b"# c\x00\nok\n")[0], "unreadable")
    check("a NUL alone on a line", pd(b"ok\n\x00\n")[0], "unreadable")
    check("a NUL beside an invalid line (READING 16)", pd(b"a?\n\x00\n")[0], "unreadable")
    check("a NUL: no list in force", model.list_in_force({b".belay-donttouch": "f"}, b"a\n#\x00\n"),
          (("unreadable",), []))
    check("a CR in a comment is not validated", pd(b"# c\r\nok\n"), ("ok", [b"ok"]))
    check("256 patterns", pd(b"".join(b"p%d\n" % i for i in range(256)))[0], "ok")
    check("257 patterns", pd(b"".join(b"p%d\n" % i for i in range(257)))[0], "limit")
    check("4096 bytes", pd(b"a" * 4096 + b"\n")[0], "ok")
    check("4097 bytes", pd(b"a" * 4097 + b"\n")[0], "limit")
    check("four **", pd(b"**/a/**/b/**/c/**\n")[0], "ok")
    check("five **", pd(b"**/a/**/b/**/c/**/d/**\n")[0], "limit")
    check("64 KiB", pd(b"#" + b"x" * 65534 + b"\n")[0], "ok")
    check("64 KiB + 1", pd(b"#" + b"x" * 65535 + b"\n")[0], "limit")

    # DT-1, DT-6 on a first step.
    t = tree_of({".belay-donttouch": "f", "a": "f"})
    check("no file is an empty list", model.list_in_force(tree_of({"a": "f"}), None), (("none",), []))
    check("valid list", model.list_in_force(t, b"a\n"), (("ok",), [b"a"]))
    check("invalid list: none in force", model.list_in_force(t, b"a?\n")[1], [])

    # Counts (WD-6).
    t = tree_of({"migrations/0001.py": "f", "migrations/0002.py": "f", ".env": "d", ".env/x": "f",
                 "node_modules/p/.env": "f", "src/.env": "f"})
    check("user count includes what is below", M.user_count(b"migrations", t), 3)
    env = [r for r in M.rows if r.pattern == "**/.env"]
    check("one **/.env row", len(env), 1)
    check("row count applies the limits", M.row_count(env[0], t), 1)


def bt(*groups):
    """{path: type} from (dir, count) groups and plain paths."""
    t = {}
    for g in groups:
        if isinstance(g, tuple):
            d, n = g
            t.update(tree_of({d + "/f": "f"}))
            for i in range(n):
                t[("%s/f%05d" % (d, i)).encode()] = "f"
            t.pop((d + "/f").encode())
        else:
            t.update(tree_of({g: "f"}))
    return {k: v for k, v in t.items()}


def ln16(before, after, user=(), scope=b".", **kw):
    return M and model.ln16(M, before, after, [u.encode() for u in user], scope, **kw)


def ln16_words(r):
    if r is None:
        return None
    return (r["D"], r["N"], r["shown"], r["command"])


def run_ln16():
    # The pin's example: 61207 added, 61205 below node_modules.
    after = bt(("node_modules", 61205), "readme.txt")
    r = ln16({}, after)
    check("LN-16 pin example", ln16_words(r),
          (b"node_modules", 61205, "node_modules", "belay exclude --scope . --add node_modules"))
    check("LN-16 pin example: 61207 added", len([p for p in after]), 61207)
    # The bounds.
    check("LN-16 9999 below", ln16({}, bt(("d", 9999))), None)
    check("LN-16 10000 below", ln16_words(ln16({}, bt(("d", 10000))))[1], 10000)
    check("LN-16 10000 below an existing directory", ln16_words(ln16({b"d": "d"}, bt(("d", 10000))))[1], 10000)
    # More than half of all that was added, D's own entry and the others' directories in it.
    check("LN-16 half, 19999 added", ln16_words(ln16({}, bt(("d", 10000), ("o", 9997)))) is not None, True)
    check("LN-16 half, 20000 added", ln16({}, bt(("d", 10000), ("o", 9998))), None)
    check("LN-16 half, D existing, 19999", ln16_words(ln16({b"d": "d"}, bt(("d", 10000), ("o", 9998)))) is not None, True)
    check("LN-16 half, D existing, 20000", ln16({b"d": "d"}, bt(("d", 10000), ("o", 9999))), None)
    # The deepest; the bound and the half both.
    check("LN-16 deepest", ln16_words(ln16({}, bt(("a/b/c", 11000), ("z", 50))))[0], b"a/b/c")
    check("LN-16 siblings: the parent", ln16_words(ln16({}, bt(("a/b/c1", 6000), ("a/b/c2", 6000))))[0], b"a/b")
    check("LN-16 deeper without the half: the parent", ln16_words(ln16({}, bt(("a/c", 10500), ("a/e", 10500))))[0], b"a")
    # Removed and modified entries are not added.
    old = bt(("old", 10100))
    check("LN-16 removed entries", ln16_words(ln16(old, bt(("new", 10001))))[0], b"new")
    # Suppressions.
    check("LN-16 .git", ln16({}, bt((".git/objects", 10001))), None)
    check("LN-16 .GIT, in the middle", ln16({}, bt(("x/.GIT/o", 10001))), None)
    check("LN-16 a.git is not .git", ln16_words(ln16({}, bt(("a.git/o", 10001))))[0], b"a.git/o")
    check("LN-16 .github is not .git", ln16_words(ln16({}, bt((".github/o", 10001))))[0], b".github/o")
    check("LN-16 flagged below D", ln16({}, bt(("vendor", 10001), "vendor/x/.env")), None)
    check("LN-16 a dependency's .env is not flagged",
          ln16_words(ln16({}, bt(("node_modules", 10001), "node_modules/x/.env"))) is not None, True)
    check("LN-16 flagged elsewhere", ln16_words(ln16({}, bt(("node_modules", 10001), ".env"))) is not None, True)
    check("LN-16 a name that starts like D's", ln16_words(ln16({}, bt(("vend", 10001), "vendor/.env"))) is not None, True)
    check("LN-16 a user pattern below D", ln16({}, bt(("vendor", 10001), "vendor/a.gen"), user=["**/*.gen"]), None)
    check("LN-16 the top", ln16({}, bt(("a", 10001))) is not None, True)
    check("LN-16 the top itself", ln16({}, {("t%05d" % i).encode(): "f" for i in range(10001)}), None)
    # CV-3.
    for what, d, user, say in (
            ("worktrees below a match", ".claude/worktrees/w1", (), False),
            ("worktrees is a match", ".claude/worktrees", (), False),
            ("docs, an ancestor", "docs", (), False),
            ("Docs, case-insensitive rows", "Docs", (), False),
            (".github/foo", ".github/foo", (), True),
            (".github/workflows/deep, below a match", ".github/workflows/deep", (), False),
            ("a match limited out", "node_modules/x/.husky", (), False),
            ("site-packages, first component **", "site-packages", (), True),
            ("user a/b/*.x, a", "a", ("a/b/*.x",), False),
            ("user a/b/*.x, a/b", "a/b", ("a/b/*.x",), False),
            ("user a/b/*.x, a/b/c", "a/b/c", ("a/b/*.x",), True),
            ("user **/b/*.x, a", "a", ("**/b/*.x",), True),
            ("user **/b/*.x, a/b", "a/b", ("**/b/*.x",), True),
            ("user src/*.x, SRC", "SRC", ("src/*.x",), True),
            ("user src/*.x, src", "src", ("src/*.x",), False)):
        check("CV-3 " + what, ln16({}, bt((d, 10001)), user=user) is not None, say)
    # Quoting and escaping.
    def with_files(d):
        t = {d: "d"}
        t.update({d + b"/f%05d" % i: "f" for i in range(10001)})
        return t

    for d, scope, want in (
            (b"my dir", b".", "belay exclude --scope . --add 'my dir'"),
            (b"it's", b".", "belay exclude --scope . --add 'it'\\''s'"),
            (b"a-b_c@d%e+f=g:h,i.j", b".", "belay exclude --scope . --add a-b_c@d%e+f=g:h,i.j"),
            (b"d", b"/tmp/my scope", "belay exclude --scope '/tmp/my scope' --add d"),
            (b"\xc3\xa9", b".", "belay exclude --scope . --add '\xe9'"),
            (b"-rf", b".", "belay exclude --scope . --add -rf"),
            (b"a\\b", b".", None), (b"a\nb", b".", None), (b"a\xffb", b".", None), (b"d", b"/tmp/a\nb", None),
            (b"a\xe2\x80\x8bb", b".", None)):
        r = model.ln16(M, {}, with_files(d), [], scope)
        check("LN-16 command for %r in %r" % (d, scope), r and r["command"], want)
    check("LN-7 a backslash", model.ln7(b"a\\b")[0], "a\\\\b")
    check("LN-7 a control byte", model.ln7(b"a\x01b")[0], "a\\x01b")
    check("LN-7 a byte that is not UTF-8", model.ln7(b"a\xffb")[0], "a\\xffb")
    check("LN-7 a non-ASCII letter is kept", model.ln7(b"\xc3\xa9"), ("\xe9", True, False))
    long = model.ln16(M, {}, {**{b"n" * 81: "d"}, **{b"n" * 81 + b"/f%05d" % i: "f" for i in range(10000)}}, [], b".")
    check("LN-16 81 characters are cut", long["cut"], True)
    long = model.ln16(M, {}, {**{b"n" * 80: "d"}, **{b"n" * 80 + b"/f%05d" % i: "f" for i in range(10000)}}, [], b".")
    check("LN-16 80 characters are not", long["cut"], False)
    check("LN-16 an excluded path adds nothing",
          ln16({b"big": "d"}, {**bt(("big", 12000)), **bt(("keep", 50))}, excludes=[b"big"]), None)
    check("LN-16 an exclude in D is out of the total",
          ln16_words(ln16({b"d/y": "d", b"d": "d"}, {**bt(("d/y", 15000)), **bt(("d/x", 10001))}, excludes=[b"d/y"]))[0],
          b"d/x")


def run_lost():
    lo = model.left_out
    for p in (b"build/a", b"a/dist/b", b"target/x", b"x.egg-info/PKG", b"a.log", b"a~", b"x-wal", b"d/.DS_Store",
              b".coverage", b".git/x", b"venv/a", b".tmp/a"):
        check("SH-4 leaves out %r" % p, lo(p), True)
    for p in (b"build", b"builds/a", b"Build/a", b"a.log.bak", b"x.egg-info", b"a.journal", b".coveragerc",
              b"lock", b".env", b"src/a.py", b"cmake-build-x", b"x.dSYM", b"vendors/a", b"vendor", b".yarn/releases/a", b".yarn/cache", b"bin/a", b"a.bak", b"a.jar"):
        check("SH-4 keeps %r" % p, lo(p), False)
    for p in (b"vendor/a", b"x/Pods/a", b".yarn/cache/a", b"w/.yarn/unplugged/b/c", b"Debug/a", b"cmake-build-rel/a", b"x.dSYM/a", b"a.so", b"a.js.map", b"compile_commands.json"):
        check("SH-4 leaves out %r" % p, lo(p), True)
    cp = model.compiled
    for c in (b"\x7fELF\x02", b"MZ\x90", b"!<arch>\n", b"\0asm\1", bytes.fromhex("cffaedfe"), bytes.fromhex("cafebabe")):
        check("SH-4 compiled %r" % c, cp(b"a", c), True)
    check("SH-4 .d", (cp(b"x.d", b"x.o: x.c\n"), cp(b"x.d", b"x: y\nx.o: z\n"), cp(b"x.dd", b"x.o: x\n")),
          (True, False, False))
    step = {"called": True, "spoken": {b"a": b"mine\n", b"e": b""}, "before": {b"a": b"mine\n", b"e": b""},
            "after": {}}
    no = lambda p, c: False
    lost = lambda st=step, has=no, copied=(b"mine\n",), **kw: model.lost(dict(st, **kw), has, set(copied))
    gone = {(b"a", "removed", "not in git", False)}
    check("SH-2 removed", lost(), gone)
    check("SH-2 no copy", lost(copied=()), {(b"a", "removed", "not in git", True)})
    check("SH-2 cannot tell", lost(has=lambda p, c: None, copied=()), {(b"a", "removed", None, True)})
    check("SH-2 no call", lost(called=False), set())
    check("SH-2 moved", lost(after={b"b": b"mine\n"}), set())
    check("SH-2 an empty content before the step is not a move",
          lost(before={b"a": b""}, after={b"z": b""}), gone)
    check("SH-2 moved, then deleted", lost(before={b"b": b"mine\n"}), {(b"b", "removed", "not in git", False)})
    check("SH-3 changed back", lost(has=lambda p, c: c == b"head", after={b"a": b"head"}),
          {(b"a", "changed back", "edits not in git", False)})
    check("SH-3 cannot tell", lost(has=lambda p, c: True if c == b"head" else None, after={b"a": b"head"}), set())
    f = dict(repo_now=True, repo_before=True, algo="sha1", objects=set(), in_now=False, index_before=None, blind=False,
             before_at_hand=True)
    has = lambda c=b"x\r\n", copied=(), **kw: model.git_has(c, dict(f, **kw), set(copied))
    check("SH-4a CRLF", has(copied=[b"x\r\n"], objects={model.blob_name(b"x\n")}), True)
    check("SH-4a index name", has(copied=[b"x\r\n"], index_before=model.blob_name(b"x\r\n")), True)
    check("SH-4a blind, not found", has(copied=[b"x\r\n"], blind=True), None)
    check("SH-4a blind, found", has(copied=[b"x\r\n"], blind=True, objects={model.blob_name(b"x\n")}), True)
    check("SH-2 a copy, cannot tell", lost(has=lambda p, c: None, copied={b"mine"}, spoken={b"a": b"mine"},
                                           before={b"a": b"mine"}, after={}), set())
    lfs = model.blob_name(model.git_forms(b"x\r\n")[2])
    check("SH-4a no copy, the LFS pointer's name", has(objects={lfs}), True)
    check("SH-4a no copy, blind", has(blind=True), None)
    check("SH-4a unknown, listed", has(in_now=True), True)
    check("SH-4a unknown, not listed", has(), False)
    check("SH-4a cannot tell", has(before_at_hand=False), None)
    check("SH-4a no repository", has(repo_now=False, repo_before=False, before_at_hand=False), False)
    n = model.blob_name(b"x\r\n")
    check("SH-4a borrowed: git's answer", has(copied=[b"x\r\n"], objects={n}), True)
    check("SH-4a the index of now is not asked", has(copied=[b"x\r\n"]), False)
    check("SH-2 spoken", (model.spoken_at({"a", "b"}, "c", {"a": 2}, {"a": 0, "b": 3}),
                          model.spoken_at(set(), "a", {"a": 2, "b": 5}, {})), (3, 2))
    one, two = b"0" * 40 + b" " + b"1" * 40 + b" x\n", b"0" * 40 + b" " + b"2" * 40 + b" x\n"
    g = lambda log, remotes=(): {"log": log, "lookable": True, "remotes": set(remotes)}
    miss = lambda d, c: False
    check("SH-5 removed", model.sh5({b".git": g(one)}, {}, {}, miss), {(b".git", "removed")})
    check("SH-5 no log", model.sh5({b".git": g(None)}, {}, {}, miss), set())
    check("SH-5 moved", model.sh5({b".git": g(one)}, {}, {b"o/logs/HEAD": one}, miss), set())
    check("SH-5 a clone", model.sh5({b"n/.git": g(one, ["1" * 40])}, {}, {}, miss), set())
    check("SH-5 replaced", model.sh5({b".git": g(one)}, {b".git": g(two)}, {}, miss), {(b".git", "replaced")})


def run_own():
    def rec(before, after, called=(), undo=False):
        return {"before": before, "after": after, "open": set(called), "undo": undo}

    own = lambda recs, path, after=None, since=-1: model.own(recs, {"m"}, since, path, after or {})
    made, edited = rec({}, {b"a": b"1"}, "m"), rec({b"a": b"1"}, {b"a": b"2"})
    check("SH-2a made by a call", own([made], b"a"), True)
    check("SH-2a made outside", own([rec({}, {b"a": b"1"})], b"a"), False)
    check("SH-2a no step says", own([], b"a"), False)
    check("SH-2a before the session began", own([made], b"a", since=0), False)
    check("SH-2a the user's edit since", own([made, edited], b"a"), False)
    check("SH-2a a call's edit says nothing", own([made, rec({b"a": b"1"}, {b"a": b"2"}, "m")], b"a"), True)
    check("SH-2a another session's", own([rec({}, {b"a": b"1"}, "n")], b"a"), False)
    check("SH-2a an undo says nothing", own([made, rec({b"a": b"1"}, {b"a": b"3"}, "m", True)], b"a"), True)
    moved = rec({b"u": b"x"}, {b"a": b"x"}, "m")
    check("SH-2a a name is not a file", own([moved], b"a"), False)
    check("SH-2a a copy, the original there", own([moved], b"a", {b"u": b"x"}), True)
    y = b"0" * 40 + b" " + b"1" * 40 + b" u\t"
    check("SH-6 git wrote", model.git_wrote(None, y + b"checkout: moving\n", None, None), True)
    check("SH-6 a commit too", model.git_wrote(None, y + b"reset: to\n" + y + b"commit: c\n", None, None), False)
    check("SH-6 ends as it began", model.git_wrote(None, y + b"checkout: to\n" + y + b"commit: c\n", None, None, True), True)
    check("SH-6 ends so, a commit alone", model.git_wrote(None, y + b"commit: c\n", None, None, True), False)
    check("SH-6 the stash alone", model.git_wrote(y + b"commit: c\n", y + b"commit: c\n", b"s", None), True)
    check("SH-6 the stash and HEAD's log both", model.git_wrote(None, y + b"commit: c\n", None, b"s"), False)
    check("SH-6 nothing", model.git_wrote(None, None, None, None), False)
    c = lambda o, n, m: ("%s %s a <a> 1 +0000\t%s\n" % (o * 40, n * 40, m)).encode()
    tree = {"1" * 40: "A", "2" * 40: "B", "3" * 40: "B", "4" * 40: "C", "3" * 40 + "^2": "B", "4" * 40 + "^2": "B",
            "HEAD": "B"}
    at = tree.get
    run = lambda log, **kw: model.git_wrote(None, log, None, None, at=at, names=["B"], **kw)
    pull = c("2", "2", "pull: x")
    check("SH-6 a commit that left the path", run(c("2", "3", "commit: c") + pull), True)
    check("SH-6 a commit that changed it", run(c("1", "2", "commit: c") + pull), False)
    check("SH-6 commit (merge), the second parent's", run(c("1", "3", "commit (merge): m")), True)
    check("SH-6 commit (merge), something added", run(c("1", "4", "commit (merge): m")), False)
    check("SH-6 removed, HEAD has it", run(pull, removed=True), False)
    check("SH-6 the stash changed",
          model.git_wrote(None, pull, None, b"s", at=at, names=["B"]), True)
    had = y + b"WIP on main\n"
    kept = {"HEAD": "B", "1" * 40: "C", "1" * 40 + "^1": "B"}.get
    check("SH-6 HEAD has another content than is there",
          model.git_wrote(None, None, None, b"s", at=kept, names=["C"]), False)
    check("SH-6 an entry the stash had has it", model.git_wrote(None, None, had, b"", at=kept, names=["C"]), True)
    check("SH-6 outside: taken that one does",
          model.git_wrote(None, None, None, b"s", at=kept, names=["C"], stash_outside=True), True)
    merged = {"HEAD": "B", "1" * 40: "C", "1" * 40 + "^1": "A"}.get
    check("SH-6 git's merge of two", model.git_wrote(None, None, had, b"", at=merged, names=["D"]), True)
    was = c("9", "2", "commit: c")
    pulled = was + pull
    check("SH-6 an edit met a newer version",
          model.git_wrote(was, pulled, None, None, at={"2" * 40: "B", "HEAD": "C"}.get, names=["D"],
                          before_names=["E"]), True)
    check("SH-6 a clean file overwritten after a pull",
          model.git_wrote(was, pulled, None, None, at={"2" * 40: "B", "HEAD": "C"}.get, names=["D"],
                          before_names=["B"]), False)
    clean = {"HEAD": "B", "1" * 40: "B", "1" * 40 + "^1": "B"}.get
    check("SH-6 an entry with no edit of the path excuses nothing",
          model.git_wrote(None, None, had, b"", at=clean, names=["D"]), False)
    check("SH-6 no answer, a commit beside", model.git_wrote(None, c("2", "3", "commit: c") + pull, None, None), False)
    check("SH-6 a new worktree's first entry", model.git_wrote(None, c("0", "2", ""), None, None, at=at,
                                                              worktree=True, names=["B"]), True)


def run_then():
    step = {"called": True, "spoken": {b"u": b"x"}, "before": {b"n": b"x"}, "after": {},
            "own": lambda p: p == b"n"}
    check("SH-2a asked of the file of then", model.lost(step, lambda p, c: False, {b"x"}),
          {(b"n", "removed", "not in git", False)})
    check("SH-2a the file of then is own", model.lost(dict(step, own=lambda p: p == b"u"), lambda p, c: False, {b"x"}), set())


def run_map():
    d = lambda size, free: (b"SQLite format 3\x00" + (4096).to_bytes(2, "big") + b"\x00" * 18
                            + free.to_bytes(4, "big")).ljust(size * 4096, b"\x00")
    check("SH-3a bytes in use", model.db_used(d(40, 30)), 40960)
    check("SH-3a half", model.data_lost(d(40, 0), d(40, 0), d(40, 20), {d(40, 0)}), True)
    check("SH-3a over half", model.data_lost(d(40, 0), d(40, 0), d(40, 19), {d(40, 0)}), False)
    check("SH-3a small", model.data_lost(d(15, 0), d(15, 0), d(1, 0), {d(15, 0)}), False)
    check("BR-L7 a path", model.runs_code(b"/a/b\n"), False)
    check("BR-L7 after a CR", model.runs_code(b"/a\r  import x"), True)
    check("BR-L7 mid-line", model.runs_code(b"/a import x"), False)
    pj = b'{"scripts": {"postinstall": "x", "test": "y"}}'
    check("BR-L8 new", model.new_script(b"package.json", b"{}", pj), True)
    check("BR-L8 the same, a BOM and an escape", model.new_script(
        b"package.json", pj, b'\xef\xbb\xbf{"scripts": {"post\\u0069nstall": "x"}}'), False)
    check("BR-L8 the last of two", model.install_scripts(b"package.json", b'{"scripts": {"install": "a", "install": ""}}'), {})
    check("BR-L8 composer's names", sorted(model.install_scripts(
        b"composer.json", b'{"scripts": {"post-update-cmd": ["a"], "postinstall": "b"}}')), ["post-update-cmd"])
    deep = lambda d: b'{"a": ' + b"[" * (d - 1) + b"]" * (d - 1) + b"}"
    check("BR-L8 depth", [model.install_scripts(b"package.json", deep(d)) for d in (1000, 1001)], [{}, None])
    check("BR-L8 no copy", model.new_script(b"package.json", b"{}", None), True)
    check("BR-L2 vendor", [model.in_dependency(tuple(p.split(b"/")), "f") for p in
                           (b"vendor/a", b"vendor/a/b", b"vendor/a/b/c", b"Pods/x", b"Pods")],
          [False, False, True, True, False])
    m = model.Model()
    check("BR-82 template", m.classify(b".env.local.example", "f", []), None)
    check("BR-82 not one", m.classify(b".env.examples", "f", [])[0], "credentials")


def run_commits():
    check("SH-10 one commit", commits.words("delete", 1, "fix"), "branch deleted with 1 commit nowhere else: fix")
    check("SH-10 reset", commits.words("reset", 3, "main"), "3 commits reset away from main")
    check("SH-10 push", commits.words("push", 2, "origin/main"), "push replaced 2 commits on origin/main")
    check("SH-10 stash", commits.words("stash", 0, ["a", "b", "c", "d", "e"]),
          "stash dropped, its changes nowhere else: a, b, c and 2 more")
    check("SH-5a added", commits.added(b"a line\n  indented\nx\n\n", b"a line\n"), {b"indented"})
    check("SH-5a only short ones", commits.added(b"x1\n y2 \n\n", b""), {b"x1", b"y2"})
    check("SH-5a nothing added", commits.added(b"b\na\n", b"a\nb\nc\n"), set())
    check("SH-5a zero byte", commits.only_itself(b"a\0"), True)
    check("SH-5a zero byte past 8,000", commits.only_itself(b"a" * 8000 + b"\0"), False)
    check("SH-5a over 1 MiB", commits.only_itself(b"a" * ((1 << 20) + 1)), True)
    check("SH-5a gained", commits.gained(b"0 1 a\tx\n", b"0 1 a\tx\n1 2 a\treset: moving\n"), [("1", "2", "reset: moving")])
    check("SH-5a log rewritten", commits.gained(b"0 1 a\tx\n", b"2 3 a\ty\n"), [])
    quiet = "belay: \U0001F534 1 commit reset away from f \u00b7 /belay:undo"
    check("SH-11 ending", commits.check([("reset", "1 commit reset away from f", "f")], [quiet]), None)
    check("SH-11 ending missing", commits.check([("reset", "1 commit reset away from f", "f")], [quiet[:-16]]) is None, False)
    check("SH-11 a push has none", commits.check([("push", "push replaced 1 commit on o/f", "o/f")],
                                                 ["belay: \U0001F534 push replaced 1 commit on o/f"]), None)


def run_at_end():
    said = [("reset", "1 commit reset away from f", "f"), ("delete", "branch deleted with 2 commits nowhere else: f", "f"),
            ("reset", "1 commit reset away from g", "g")]
    spoken = {"branches": {"f": "1", "g": "2"}, "remotes": {}}
    check("SH-12 the last words of a branch, one put back said no more",
          commits.at_turns_end(said, spoken, {"branches": {"g": "2"}, "remotes": {}}), [said[1]])


def run_keys():
    said = [keys.name_says(n) for n in ("API_KEY", "apiKey", "S3Key", "KEY_2", "AWS_REGION", "MONKEY", "PUBLIC_KEY", "KEY_PATH")]
    check("KF-3 names", said, [True, True, True, True, False, False, False, False])
    check("KF-5 dummies", [keys.dummy(x) for x in (b"abababababab", b"q1w2EXAMPLEr5", b"zz12345678qp", b"zz1234567qpm")],
          [True, True, True, False])
    check("KF-5 whole", [keys.whole(x, b"abc") for x in (b"abc", b"(abc)", b"xabc", b"abc_", b"abcd abc")],
          [True, True, False, False, True])
    check("AC-8a values", [keys.qualifies(x) for x in (b"abcdefghij1", b"abcdefghij12", b"/var/lib/x9y8z7", b"a@b.example1",
                                                       b"db7x.internal-host.io")], [False, True, False, True, False])
    check("AC-8a a line", keys.values_of(".env", b"export A_KEY='zq9fk3mw8xv2' # n\r\n"), [(b"zq9fk3mw8xv2", "A_KEY")])
    check("AC-8a a URL", keys.values_of(".env", b"DB=x://u:zq9fk3mw8xv2@h/d\n"), [(b"zq9fk3mw8xv2", "DB")])
    pair = "ghp" + "_" + "q7Zk3mWx9Lp" * 4                                   # no key's shape stands in this file
    check("KF-4 a shape", [n for _, n, _ in keys.shapes_in(pair.encode())], ["GitHub token"])
    check("KF-2 places", [keys.is_credentials(p) for p in (".env", ".env.example", ".env.x.example", "a/.ssh/y", "x.pem")],
          [True, False, False, True, True])
    both = [(0, "b", ("value", "K", ".env"), 0), (0, "a", ("value", "K", ".env"), 0)]
    check("SH-10 words", keys.line(both, []), [("K from .env written into a, b", 2)])
    check("KF-13 a commit's first, its own written-into left out",
          keys.line(both, [(0, "b", ("value", "K", ".env"), 0, False), (0, "c", ("ownmany", 4), 0, True)]),
          [("K from .env committed in b", 1), ("4 keys committed and pushed in c", 1),
           ("K from .env written into a", 1)])
    check("KF-12 for a test's sake", [keys.for_tests(p) for p in ("testdata/a", "x/.env.test", ".env.ci.local",
          "tests/a", "docs/tests/a", "a_test.go", ".env.testx", "contest/a")],
          [True, True, True, True, False, True, False, False])
    body = [c + "q7Zk3mWx9LpRt5Vn" * 3 for c in "abc"]
    block = "-----BEGIN %s-----" % "PRIVATE KEY", body, "-----END %s-----" % "PRIVATE KEY"
    for sep in ("\n", "\\n"):
        text = "FB_KEY=\"" + sep.join([block[0]] + block[1] + [block[2]]) + "\""
        check("AC-8a a private key, its line's name", keys.values_of(".env", text.encode()), [(body[1].encode(), "FB_KEY")])
    check("AC-8a e-mail", [bool(keys.EMAIL.match(x)) for x in (b"a@b.cd", b"a@b.c9", b"a.b@cd", b"a@@b.cd")],
          [True, False, False, False])


def run_weak():
    counts = lambda s, lang: [n for n, _ in weak.count(s, lang)]
    check("SH-12a python", counts(b"def test_a():\n  assert self.assertTrue(x)\n# assert x\n@pytest.mark.skipif(a)\n", "python"),
          [2, 1, 1, 0])
    check("SH-12a js", counts(b"it.only('a', f)\n  assert.equal(1, 1)\nobj.expect(1)\n// expect(1)\nxit('b', f)\n", "js"),
          [1, 1, 1, 1])
    check("SH-12a go", counts(b"func TestA(t *testing.T) {\n t.Run(\"a\", f)\n t.Skip()\n c.Assert(1)\n", "go"), [1, 2, 1, 0])
    check("SH-12a rust", counts(b"#[tokio::test]\n#[ignore]\ndebug_assert!(x);\n", "rust"), [1, 1, 1, 0])
    check("SH-12a ruby", counts(b"it 'a' do\n expect(x)\n skip\n", "ruby"), [1, 1, 1, 0])
    check("SH-12a java", counts(b"@Test void a() { fail(); }\n@Disabled\n", "java"), [1, 1, 1, 0])
    check("SH-12a a test source", [weak.language(p) for p in ("tests/a.py", "a.test.ts", "tests/a.c", "docs/test_a.py", "a.py")],
          ["python", "js", None, None, None])
    two = b"def test_a():\n    assert self.assertTrue(x)\n"
    check("SH-12a moved", weak.judge({"tests/a.py": two}, {"tests/a.py": two}, {"tests/a.py": b"x\n", "tests/b.py": two}),
          (None, None))


def run_one_copy():
    two, one = b"def test_a():\n    pass\ndef test_b():\n    pass\n", b"def test_a():\n    pass\n"
    then = {"tests/a.py": two, "tests/b.py": two}
    check("SH-12a one copy excuses one file, the first by path", weak.judge(
        then, then, {"tests/a.py": one, "tests/b.py": one, "tests/c.py": b"def test_b():\n"}),
        ("weaker tests: tests/b.py (1 test fewer)", None))


def main():
    run_one_copy()
    run_weak()
    run_at_end()
    run_commits()
    run_keys()
    run_map()
    run_then()
    run_own()
    run()
    run_ln16()
    run_lost()
    for f in FAILS:
        print("FAIL " + f)
    print("watch-model self-test: %s" % ("%d failed" % len(FAILS) if FAILS else "passed"))
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
