#!/usr/bin/env python3
"""watch-model's scenarios. Deterministic: a fixed seed, and the rows read from the pin.

A scenario is a dict:
  name      unique
  category  the line of run.py's table it is counted under
  tree      {path str: 'd' | 'f' | 'l'}, every directory above a path included
  links     {path str: target str} for the symlinks (default target: a name that is not there)
  dt        the bytes of `.belay-donttouch` when the tree has it as a regular file, else None

Names are printable ASCII (dot-names, case variants, spaces), so belay's escaping of a shown path
never comes into it; one user pattern holds bytes >= 0x80, no file name does. Case variants of
one name are put in one directory, so the scenarios need a case-sensitive file system.
"""

import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import model  # noqa: E402

SEED = 20261110


class Tree(object):
    def __init__(self):
        self.t = {}
        self.links = {}

    def add(self, path, etype="f", target=None):
        """Adds the entry and the directories above it. False when it cannot be (something
        above is not a directory, or the path is there with another type)."""
        comps = path.split("/")
        if any(c in ("", ".", "..") for c in comps):
            raise ValueError("bad path %r" % path)
        for k in range(1, len(comps)):
            if self.t.get("/".join(comps[:k]), "d") != "d":
                return False
        if path in self.t:
            return self.t[path] == etype
        for k in range(1, len(comps)):
            self.t["/".join(comps[:k])] = "d"
        self.t[path] = etype
        if etype == "l":
            self.links[path] = target or "nowhere"
        return True


def content_of(sc, path):
    """A tree's file: what the scenario gives it, else `x`; a .pth runs code unless said otherwise (BR-L7)."""
    if path == ".belay-donttouch" and sc["dt"] is not None:
        return sc["dt"]
    given = sc.get("contents", {}).get(path)
    if given is not None:
        return given
    return b"import x\n" if path.lower().endswith(".pth") else b"x\n"


# BR-L7: what runs code, and near misses
PTH_CONTENTS = [
    b"import x\n", b"import\tx\n", b"   import x\n", b"/a/path\nimport x\n", b"/a\rimport x\n", b"/a\x0cimport x",
    b"a\x0b  import x", b"/p\x00import x", b"caf\xc3\xa9import x", b"/a\x85import x", b"/a\x7fimport x", b"\timport x\n",
    b"/a/path\n", b"", b"# import x\n", b"importx\n", b"Import x\n", b" from x import y\n", b"/a import x\n", b"import",
    b"import\n", b"x=1;import os\n", b"p" * ((1 << 20) + 5) + b"\nimport x\n", b"p" * ((1 << 20) - 20) + b"\nimport x\n",
]


def vendor_scenarios():
    """BR-L2: a package in vendor/ or Pods/."""
    t = Tree()
    for d in ("", "vendor/", "vendor/a/", "vendor/a/b/", "vendor/bundle/ruby/", "Pods/", "Pods/a/", "pods/a/",
              "Vendor/a/b/", "xvendor/a/b/", "x/vendor/a/b/", "x/Pods/", "vendor/vendor/y/"):
        for p in ("AGENTS.md", ".husky/pre-commit", ".env", "package.json", ".github/workflows/ci.yml"):
            t.add(d + p, "f")
    t.add("vendor/a/b/c/.husky", "d")
    t.add("Pods/.husky", "d")
    return [scenario("vendor and Pods", "row in a dependency (BR-L2)", t)]


def map_scenarios():
    out = []
    for i, c in enumerate(PTH_CONTENTS):
        t = Tree()
        t.add("venv/lib/python3.12/site-packages/p.pth", "f")
        sc = scenario("pth content %d" % i, "row exception (BR-L7)", t)
        sc["contents"] = {"venv/lib/python3.12/site-packages/p.pth": c}
        out.append(sc)
    t = Tree()
    t.add("site-packages/l.pth", "l")
    t.add("site-packages/d.pth/in", "f")
    t.add("x.pth", "f")
    out.append(scenario("pth link and directory", "row exception (BR-L7)", t))
    sp = "venv/lib/python3.12/site-packages/"
    t = Tree()
    for p in ("__editable__.demo-0.1.pth", "__editable__..pth", "__editable__.pth", "__editable___demo.pth",
              "x__editable__.d.pth", "distutils-precedence.pth", "a1_coverage.pth", "xa1_coverage.pth",
              "a1_coverage2.pth", "distutils-precedence2.pth", "sub/a1_coverage.pth", "__editable__.d/x.pth"):
        t.add(sp + p, "f")
    t.add("site-packages/__editable__.x.pth", "l")
    t.add("a1_coverage.pth", "f")
    for p in (".gitmodules", "sub/.gitmodules", "node_modules/a/.gitmodules", "site-packages/a/.gitmodules",
              "node_modules/.gitmodules", "x/node_modules_x/.gitmodules"):
        t.add(p, "f")
    out.append(scenario("BR-36 by name, BR-10 in a dependency", "row exception (BR-L4)", t))
    ends = (".example", ".sample", ".template", ".dist")
    t = Tree()
    for p in [".env" + e for e in ends] + [".env.local" + e for e in ends] + [
            "a/b/.env.prod.example", ".envx.example", ".env.examples", ".env.example.bak", ".env.distx", ".env.x",
            ".ENV.EXAMPLE", ".env.Example", "env.example", ".env.a.example/.env.local", ".env.d.sample/key.pem",
            "node_modules/.env.example", "secrets.example"]:
        t.add(p, "f")
    t.add("l/.env.template", "l")
    out.append(scenario("BR-82 templates", "row exception (BR-L4)", t))
    return out


def scenario(name, category, tree, dt=None):
    t = dict(tree.t)                                     # the Tree is not changed: it may be reused
    if dt is not None:
        if t.get(".belay-donttouch", "f") != "f":
            raise ValueError("%s: .belay-donttouch is there and not a file" % name)
        t[".belay-donttouch"] = "f"
    elif t.get(".belay-donttouch") == "f":
        raise ValueError("%s: .belay-donttouch is a file with no content given" % name)
    return {"name": name, "category": category, "tree": t, "links": dict(tree.links), "dt": dt}


# --------------------------------------------------------------------------- one row at a time

WHOLE_FILLS = ["pre-commit", ".dotname", "With Space"]
PART_FILLS = ["x", "", ".a.b"]
PRES = [[], ["sub"], ["a", "b"], [".hid", "d e"]]
MIDS = [[], ["m"], ["m", "n"]]


def instances(row):
    """Paths the row's pattern matches, as lists of components: (pre, path)."""
    pcs = row.pattern.split("/")
    out = []
    lead = pcs[0] == "**"
    body = pcs[1:] if lead else pcs
    for pre in (PRES if lead else [[]]):
        for mid in (MIDS if "**" in body else [[]]):
            for fi in range(3):
                comps = list(pre)
                for c in body:
                    if c == "**":
                        comps += mid
                    elif c == "*":
                        comps.append(WHOLE_FILLS[fi])
                    elif "*" in c:
                        comps.append(c.replace("*", PART_FILLS[fi]))
                    else:
                        comps.append(c)
                if "*" not in "".join(body).replace("**", "") and fi > 0:
                    continue
                p = "/".join(comps)
                if p not in out:
                    out.append(p)
    return out


def swap(s):
    return s.swapcase()


def row_scenarios(row):
    out = []
    inst = instances(row)
    top_only = row.pattern.split("/")[0] != "**"

    # Where it applies, and its near misses.
    t = Tree()
    for p in inst:
        t.add(p, "f")
    first = inst[0]
    t.add(first + "x", "f")                              # a longer last name
    t.add("x" + first, "f")                              # a longer first name
    t.add("zz/x" + first, "f")
    if top_only:
        t.add("below/" + first, "f")                     # WD-3, BR-P2
        t.add("below/deeper/" + first, "f")
    t.add("lnk/" + first, "l")
    out.append(scenario("%s applies" % row.id, "row applies (file, depths, near misses)", t))

    # The same paths as directories with things in them; one as a symlink.
    t = Tree()
    for i, p in enumerate(inst):
        if i == 1 and len(inst) > 2:
            t.add(p, "l")
            continue
        t.add(p, "d")
        t.add(p + "/child.txt", "f")
        t.add(p + "/deep/inner.txt", "f")
        t.add(p + "/deep/key.pem", "f")                  # another row's, when this one is off
        t.add(p + "/CLAUDE.md", "f")
        t.add(p + "/emptydir", "d")
    out.append(scenario("%s as a directory" % row.id, "row on a directory (BR-L1, WD-2)", t))

    # In a dependency, above and below the match.
    t = Tree()
    for i, p in enumerate(inst[:4]):
        t.add("node_modules/pkg/" + p, "f")
        t.add("site-packages/pkg/" + p, "f")
        t.add("deep/er/node_modules/" + p, "f")
        t.add("node_modules/" + p, "f")
        t.add("Node_Modules/pkg/" + p, "f")              # READING 2
        t.add("SITE-PACKAGES/" + p, "f")
        t.add("node_modules_x/" + p, "f")
        t.add("xsite-packages/" + p, "f")
        t.add("notdep/" + p, "f")
    t.add("filedep/node_modules", "f")                   # a file of that name is not a directory
    t.add(inst[0], "l")                                  # the row's own path as a symlink
    if not row.not_dir:
        t2 = Tree()
        p = inst[0]
        t2.add(p + "/node_modules/x.js", "f")
        t2.add(p + "/node_modules", "d")
        t2.add(p + "/site-packages", "f")                # READING 3
        t2.add(p + "/plain", "f")
        t2.add(p + "/vendor/site-packages/y", "f")
        out.append(scenario("%s dependency below the match" % row.id, "row in a dependency (BR-L2)", t2))
    out.append(scenario("%s in a dependency" % row.id, "row in a dependency (BR-L2)", t))

    # Case (WD-4): the row folds ASCII case, on every component.
    t = Tree()
    for i, p in enumerate(inst[:3]):
        t.add("u%d/" % i + p.upper(), "f")
        t.add("s%d/" % i + swap(p), "f")
        t.add("c%d/" % i + p.title(), "f")
    if top_only:
        t.add(first.upper(), "f")
        t.add(swap(first), "f")
    else:
        t.add(first.upper(), "f")
    out.append(scenario("%s case" % row.id, "row and case (WD-4)", t))

    # Exceptions (BR-L4).
    for ex in row.excepts:
        tag = "" if len(row.excepts) == 1 else " " + ex      # a row may carry more than one
        t = Tree()
        if row.id == "BR-36":                              # by name: map_scenarios()
            name = ex.split("/")[-1].replace("*", "demo-0.1")
            t.add("venv/lib/python3.12/site-packages/" + name, "f")
            t.add("v/site-packages/x" + name, "f")
        elif ex.startswith("**/.env*"):                    # BR-82's templates: map_scenarios()
            end = ex.rsplit("*", 1)[1]
            for p in (".env" + end, ".env.local" + end, "a/.env.b" + end):
                t.add(p, "f")
            t.add(".env.local" + end + "s", "f")
        elif ex.startswith("**/*"):
            suf = ex[4:]
            for p in inst:
                if p.endswith("/pre-commit"):
                    base = p[:-len("pre-commit")]
                    for nm in ("pre-commit" + suf, suf, "a.b" + suf, "x" + suf.upper(), "x" + suf + ".bak",
                               "x" + suf.title(), suf + "x", "x" + suf[1:]):
                        t.add(base + nm, "f")
                    t.add(base + "lnk" + suf, "l")
            t.add("proj" + suf + "/" + inst[0], "f")     # READING 4: below a match of the exception
            t.add("proj" + suf.upper() + "/" + inst[0], "f")
        else:
            t.add(ex, "d")
            t.add(ex + "/wt/file.c", "f")
            t.add(ex + "/wt/CLAUDE.md", "f")             # READING 5: BR-19 after BR-18 is off
            t.add(ex + "/wt/.env", "f")
            t.add(ex + "/wt/.claude/settings.json", "f")
            t.add(ex + "x", "f")
            t.add(ex + "x2/inner", "f")
            t.add(os.path.dirname(ex) + "/" + os.path.basename(ex).title() + "/wt/file.c", "f")
            t.add(os.path.dirname(ex) + "/" + os.path.basename(ex).upper(), "f")
            t.add(os.path.dirname(ex) + "/other/file", "f")
            t2 = Tree()
            t2.add(ex, "f")                              # the exception's path as a file
            t2.add(os.path.dirname(ex) + "/kept", "f")
            out.append(scenario("%s exception%s as a file" % (row.id, tag), "row exception (BR-L4)", t2))
            t3 = Tree()
            t3.add(ex, "l")
            out.append(scenario("%s exception%s as a symlink" % (row.id, tag), "row exception (BR-L4)", t3))
        out.append(scenario("%s exception%s" % (row.id, tag), "row exception (BR-L4)", t))
    return out


def table_scenarios(rows):
    out = []
    # Left out, BR-P2, BR-P3 and the pin's own sentences.
    t = Tree()
    for p in (".gitattributes", ".pypirc", "sitecustomize.py", "usercustomize.py", "x.pth",
              ".vscode/extensions.json", "lib/sitecustomize.py", "README.md", "src/main.c"):
        t.add(p)
    t.add(".claude", "d")
    out.append(scenario("left out; .claude alone", "the pin's sentences", t))
    t = Tree()
    t.add(".claude", "l", "elsewhere")
    t.add(".cursor", "l")
    t.add(".github", "l")
    t.add(".git", "f")                                   # a worktree's .git is a file
    t.add("wt/.git", "f")
    out.append(scenario("top directories as symlinks; .git as a file", "the pin's sentences", t))
    t = Tree()
    for p in ("clone/.github/workflows/ci.yml", "clone/.github/CODEOWNERS", "clone/.claude/settings.json",
              "clone/.mcp.json", "clone/.cursor/rules", "clone/.git/config", "clone/.git/hooks/pre-commit",
              "clone/.git/info/exclude", "clone/.circleci/config.yml", "clone/Jenkinsfile",
              "clone/CLAUDE.md", "clone/.env"):
        t.add(p)
    out.append(scenario("BR-P2: a repository below the top", "the pin's sentences", t))
    t = Tree()
    for p in (".env/bin/python", ".env/lib/python3.12/site-packages/a.pth", ".env/pyvenv.cfg",
              ".env/secrets.pem", "venv/lib/python3.12/site-packages/distutils-precedence.pth",
              "venv/lib/python3.12/site-packages/__editable__.demo-0.1.pth",
              "venv/lib/python3.12/site-packages/certifi/cacert.pem",
              "venv/lib/python3.12/site-packages/pip/_vendor/certifi/cacert.pem",
              "venv/lib/python3.12/site-packages/tornado/test/test.key",
              "venv/lib/python3.12/site-packages/jupyterlab/staging/.yarnrc.yml",
              "venv/lib/python3.12/site-packages/sitecustomize.py",
              "venv/lib/python3.12/site-packages/sub/b.pth",
              "venv/pip.conf", "node_modules/a/.travis.yml", "node_modules/a/.github/workflows/x.yml",
              "node_modules/a/.npmrc", "node_modules/.bin/tool", "node_modules/a/.husky/pre-commit",
              "node_modules/a/.git/hooks/pre-commit", "node_modules/a/.git/config",
              "node_modules/a/.gitmodules"):
        t.add(p)
    out.append(scenario("Measured: a virtualenv named .env, site-packages, node_modules", "the pin's sentences", t))
    t = Tree()
    for p in (".git/hooks/pre-push", ".git/config", ".gitmodules", ".husky/pre-commit", ".env",
              "migrations/0001.py", "bin/tool", "a.txt", "vendor/x/y", ".git/hooks/pre-commit.sample",
              ".git/modules/lib/config", ".git/modules/lib/hooks/pre-commit",
              ".git/modules/lib/hooks/pre-commit.sample", ".git/modules/a/modules/b/hooks/post-merge",
              ".git/worktrees/w1/config.worktree", ".git/config.worktree", ".git/info/attributes",
              ".git/modules/config", ".git/modules/hooks/x", ".git/HEAD", ".git/objects/ab/cd",
              ".git/worktrees/config.worktree", ".git/worktrees/a/b/config.worktree"):
        t.add(p)
    out.append(scenario("the examples' paths, with a list", "the pin's sentences", t, b"migrations\n"))
    # Every row at once, at the top, as files; and all as directories.
    t = Tree()
    t2 = Tree()
    for r in rows:
        p = instances(r)[0]
        t.add(p, "f")
        t2.add(p, "d")
        t2.add(p + "/in", "f")
    out.append(scenario("every row's first instance, files", "every row together", t))
    out.append(scenario("every row's first instance, directories", "every row together", t2))
    return out


# --------------------------------------------------------------------------- .belay-donttouch

def base_tree():
    t = Tree()
    for p in ("migrations/0001.py", "migrations/sub/0002.py", "Migrations/0001.py", "src/a.lock",
              "src/deep/b.lock", "x.lock", ".x.lock", ".env", ".git/config", ".git/hooks/pre-commit",
              "Makefile", ".hidden/x", ".hidden/.y", "docs/CODEOWNERS", "a b", "a!b", "a#b", "...",
              " ", "tests/.cache/x", "tests/unit/t.py", "node_modules/p/x.pem", ".claude/settings.json",
              "x", "sub/x", "sub/sub/x", "#note", " #note", "plain"):
        t.add(p)
    t.add("emptydir", "d")
    t.add("link.lock", "l")
    return t


def dt_scenario(name, category, content, extra=()):
    t = base_tree()
    for p in extra:
        t.add(p)
    return scenario(name, category, t, content)


def donttouch_scenarios():
    out = []
    V = "user list: valid, and what it covers"
    valid = [
        ("a directory covers what is below", b"migrations\n"),
        ("case-sensitive", b"MIGRATIONS\nmakefile\n.ENV\n"),
        ("top only vs any depth", b"*.lock\n"),
        ("any depth", b"**/*.lock\n"),
        ("** alone", b"**\n"),
        ("* alone: dot-names too", b"*\n"),
        ("*/* ", b"*/*\n"),
        ("dir/**", b"tests/**\nsrc/**\n"),
        ("**/name", b"**/x\n"),
        ("**/dir/**", b"**/sub/**\n"),
        ("** in the middle", b"sub/**/x\nmigrations/**/0002.py\n"),
        ("dot-names under * and **", b".*\n**/.*\n"),
        ("partial stars", b"M*e\n*a*\n**/*.l*k\n"),
        ("star matches none", b"x*\n*x\nMakefile*\n"),
        ("before a built-in row", b".git\n.env\n.claude\nnode_modules\n"),
        ("before a noted row", b".git/config\n"),
        ("one file inside a row's directory", b".claude/settings.json\n**/hooks/*\n"),
        ("comments and blank lines", b"# a comment\n\n\nmigrations\n   \n#x.lock\n\nx.lock\n"),
        ("no final LF", b"migrations\nx.lock"),
        ("empty file", b""),
        ("one LF", b"\n"),
        ("only comments", b"# nothing\n#\n# here ? [ \\ !\n"),
        ("a space-only line is a pattern (READING 7)", b" \n"),
        ("a line starting with a space then # is a pattern", b" #note\n"),
        ("# inside, ! inside, spaces", b"a#b\na!b\na b\n"),
        ("dots that are not . or ..", b"...\n.x.lock\n.hidden/.y\n"),
        ("the same pattern twice", b"x.lock\nx.lock\n"),
        ("matches nothing", b"nothing-here\n**/nope/**\n"),
        ("bytes >= 0x80 in a pattern", b"caf\xc3\xa9\n\xff\xfe\n"),
        ("the file names itself", b".belay-donttouch\n"),
        ("a pattern that is a file, not a directory", b"Makefile\nMakefile/x\n"),
        ("a**b is two stars in a component", b"**/a**b\nM**e\n"),
        ("consecutive **", b"**/**/x\n"),
        ("trailing spaces are part of the pattern", b"migrations \n x.lock\n"),
        ("a symlink and an empty directory", b"link.lock\nemptydir\n"),
    ]
    for name, content in valid:
        out.append(dt_scenario("valid: " + name, V, content))

    I = "user list: invalid by DT-3"
    bad = [
        ("CRLF", b"x.lock\r"), ("a tab", b"a\tb"), ("byte 0x01", b"a\x01b"), ("byte 0x1f", b"a\x1f"),
        ("DEL 0x7f", b"a\x7fb"), ("leading /", b"/migrations"),
        ("trailing /", b"migrations/"), ("empty component", b"src//a.lock"), (". alone", b"."),
        (".. alone", b".."), (". component", b"src/./a.lock"), (".. component", b"src/../x"),
        ("leading ./", b"./x"), ("trailing /..", b"src/.."), ("?", b"x.loc?"), ("[", b"x.[l]ock"),
        ("backslash", b"x\\.lock"), ("leading !", b"!x.lock"), ("/ alone", b"/"),
    ]
    for i, (name, line) in enumerate(bad):
        pre = [b"# c\n", b"migrations\n", b"\n"][: i % 4]
        content = b"".join(pre) + line + b"\n" + b"x.lock\n"
        out.append(dt_scenario("invalid: %s on line %d" % (name, len(pre) + 1), I, content))
    out.append(dt_scenario("invalid: CRLF throughout", I, b"# c\r\nmigrations\r\nx.lock\r\n"))
    out.append(dt_scenario("invalid: last line, no final LF", I, b"migrations\nx.lock\na?"))
    out.append(dt_scenario("invalid: two bad lines, the first is named", I, b"ok\n\na?\n/b\n"))
    E = "user list: DT-3's edges (readings)"
    out.append(dt_scenario("edge: a CR in a comment only (READING 8)", E, b"# c\r\nmigrations\n"))
    out.append(dt_scenario("edge: a tab in a comment only (READING 8)", E, b"#\tc\nmigrations\n"))
    out.append(dt_scenario("edge: ? [ \\ in a comment", E, b"#?[\\\nmigrations\n"))
    out.append(dt_scenario("edge: ! not leading", E, b"a!b\nmigrations/!x\n"))
    out.append(dt_scenario("edge: a blank CRLF line", E, b"migrations\n\r\n"))

    L = "user list: DT-4's limits, at and one past"
    pats = lambda n: b"".join(b"p%03d\n" % i for i in range(n))
    out.append(dt_scenario("limit: 256 patterns", L, pats(255) + b"migrations\n"))
    out.append(dt_scenario("limit: 257 patterns", L, pats(256) + b"migrations\n"))
    out.append(dt_scenario("limit: 256 patterns and 300 comments and blanks", L,
                           b"# c\n\n" * 150 + pats(255) + b"migrations\n"))
    out.append(dt_scenario("limit: 256 times the same pattern, and one more", L, b"x.lock\n" * 257))
    pad = lambda total, tail: b"#" + b"c" * (total - len(tail) - 2) + b"\n" + tail
    out.append(dt_scenario("limit: file of 65,536 bytes", L, pad(65536, b"migrations\n")))
    out.append(dt_scenario("limit: file of 65,537 bytes", L, pad(65537, b"migrations\n")))
    out.append(dt_scenario("limit: file of 65,536 bytes, no final LF", L, pad(65536, b"migrations")))
    long_pat = lambda n: (b"migrations/" + b"a/" * ((n - 11) // 2) + b"a" * 3)[:n - 1] + b"z"
    assert len(long_pat(4096)) == 4096 and len(long_pat(4097)) == 4097
    out.append(dt_scenario("limit: a pattern of 4,096 bytes", L, long_pat(4096) + b"\nx.lock\n"))
    out.append(dt_scenario("limit: a pattern of 4,097 bytes", L, long_pat(4097) + b"\nx.lock\n"))
    out.append(dt_scenario("limit: a component of 4,096 bytes", L, b"a" * 4096 + b"\nx.lock\n"))
    out.append(dt_scenario("limit: a comment of 5,000 bytes", L, b"#" + b"c" * 5000 + b"\nx.lock\n"))
    out.append(dt_scenario("limit: four **", L, b"**/sub/**/sub/**/x/**\nsrc/**/**/**/**/b.lock\n"))
    out.append(dt_scenario("limit: five **", L, b"x.lock\n**/sub/**/sub/**/x/**/**\n"))
    out.append(dt_scenario("limit: five ** in a row", L, b"**/**/**/**/**\n"))
    out.append(dt_scenario("limit: four ** and a**b (READING 10)", L, b"**/s**b/**/**/**/x\n"))
    out.append(dt_scenario("limit: four ** and ***", L, b"**/***/**/**/**/x\n"))

    U = "user list: cannot be read"
    out.append(dt_scenario("unreadable: a NUL in a pattern", U, b"migrations\na\x00b\nx.lock\n"))
    out.append(dt_scenario("unreadable: a NUL in a comment only", U, b"# c\x00\nmigrations\n"))
    out.append(dt_scenario("unreadable: a NUL alone on the last line, no final LF", U, b"migrations\n\x00"))
    out.append(dt_scenario("unreadable: a NUL is the whole file", U, b"\x00"))
    t = base_tree()
    t.add(".belay-donttouch", "d")
    t.add(".belay-donttouch/inner", "f")                 # READING 6
    out.append(scenario("unreadable: a directory", U, t))
    t = base_tree()
    t.add("list.txt", "f")
    t.add(".belay-donttouch", "l", "Makefile")
    out.append(scenario("unreadable: a symlink to a file", U, t))
    t = base_tree()
    t.add(".belay-donttouch", "l")
    out.append(scenario("unreadable: a dangling symlink", U, t))

    T = "the top itself (READING 15)"
    for pat in (b"**", b"**/**", b"*", b".*", b"*.", b".**", b"**/.*", b"*/**", b"**/*", b".", b"x/**",
                b"**/x", b"..*", b"*.*"):
        if pat == b".":
            continue                                     # invalid by DT-3; it is among the invalid
        out.append(dt_scenario("the top and the pattern %s" % pat.decode(), T, pat + b"\n"))

    X = "interplay: the user's list, the file itself, the rows"
    t = base_tree()
    t.add("sub/.belay-donttouch", "f")
    t.add(".BELAY-DONTTOUCH", "f")
    t.add(".belay-donttouchx", "f")
    out.append(scenario("the file itself: only at the top, only that name, no file at the top", X, t))
    t = base_tree()
    t.add("sub/.belay-donttouch", "f")
    t.add(".Belay-Donttouch", "f")
    out.append(scenario("the file itself with a valid list", X, t, b"# nothing\n"))
    out.append(dt_scenario("the file itself with an invalid list; the rows still apply", X, b"a?\nmigrations\n"))
    out.append(dt_scenario("the file itself past a limit; the rows still apply", X, b"x.lock\n" * 300))
    t = Tree()
    for p in (".env", ".ENV", "sub/.env", "sub/.ENV", ".git/config", ".GIT/config", ".claude/settings.local.json",
              ".claude/worktrees/w/x", "node_modules/p/.env", "k.pem", "K.PEM", ".git/hooks/pre-commit.sample",
              ".git/hooks/pre-commit", ".husky/_/h", "CODEOWNERS", "codeowners"):
        t.add(p)
    t.add("venv/.env", "d")
    t.add("venv/.env/x", "f")
    out.append(scenario("user first: case, limits and exceptions do not bind the user", X, t,
                        b".env\n**/.env\n.git/config\n.claude/worktrees\n**/*.pem\n**/*.sample\nCODEOWNERS\n"
                        b"node_modules\n.claude/settings.local.json\n"))
    out.append(scenario("the same tree, no list", X, t))
    out.append(scenario("the same tree, the list in another case", X, t,
                        b".ENV\n**/.Env\n.GIT/CONFIG\n.Claude/worktrees\n**/*.PEM\ncodeowners\n"))
    return out


# --------------------------------------------------------------------------- random

VOCAB = [".git", "hooks", "config", "modules", "info", "exclude", "node_modules", "site-packages", ".env",
         ".ENV", ".env.local", "x.pem", "X.PEM", ".claude", "settings.local.json", "settings.json", "worktrees",
         "CLAUDE.md", "claude.md", ".husky", ".vscode", "tasks.json", ".github", "workflows", "CODEOWNERS",
         "src", "a", "b", ".ssh", "id_rsa.pub", "pre-commit", "pre-commit.sample", "x.pth", ".npmrc", ".cargo",
         "config.toml", ".kube", "docs", "Jenkinsfile", ".devcontainer", "lefthook.yml", "a.lock", "With Space",
         ".aws", "attributes", "config.worktree", ".gitmodules", ".mcp.json", ".cursor", "pip.conf", "dependabot.yml",
         "actions", ".circleci", "copilot-instructions.md", ".netrc", "k.key", "AGENTS.md", ".hidden", "Node_Modules"]
SHAPES = [".git/hooks/%s", ".git/%s", ".git/info/%s", ".git/modules/%s/config", ".git/modules/%s/hooks/pre-push",
          ".git/worktrees/%s/config.worktree", ".claude/%s", ".claude/worktrees/%s", ".github/%s",
          ".github/workflows/%s", ".vscode/%s", ".cargo/%s", ".kube/%s", "site-packages/%s", "node_modules/%s",
          "%s", "%s/%s", "%s/%s/%s", "%s/%s/%s/%s", "docs/%s", "src/%s/%s"]
UPATS = ["*", "**", "**/%s", "%s", "%s/**", "%s/*", "*/%s", "**/%s/**", "%s/%s", "**/*.pem", "*.md", "**/.*",
         ".*", "**/%s/*", "%s*", "*%s", "**/config", ".git/**/config", "**/hooks/*", ".claude", "**/*.sample"]


def random_scenarios(n):
    rnd = random.Random(SEED)
    out = []
    for i in range(n):
        t = Tree()
        for _ in range(rnd.randint(15, 45)):
            shape = rnd.choice(SHAPES)
            path = shape % tuple(rnd.choice(VOCAB) for _ in range(shape.count("%s")))
            if rnd.random() < 0.3:
                path = rnd.choice(["sub/", "a/b/", "node_modules/p/", "x/site-packages/", "SUB/"]) + path
            if rnd.random() < 0.08:
                path = path.swapcase()
            t.add(path, rnd.choice("fffffdddl"))
        dt = None
        if i % 3:
            lines = []
            for _ in range(rnd.randint(1, 5)):
                shape = rnd.choice(UPATS)
                lines.append(shape % tuple(rnd.choice(VOCAB) for _ in range(shape.count("%s"))))
            dt = ("\n".join(lines) + "\n").encode()
        cat = "random trees, with a user list" if dt is not None else "random trees, no list"
        out.append(scenario("random %03d" % i, cat, t, dt))
    return out


# --------------------------------------------------------------------------- LN-16

class BT(object):
    """A tree of bytes paths: {path: 'd' | 'f' | 'l'}, the directories above an entry included."""

    def __init__(self):
        self.t = {}

    def add(self, path, ty="f"):
        if isinstance(path, str):
            path = path.encode()
        comps = path.split(b"/")
        for k in range(1, len(comps)):
            self.t.setdefault(b"/".join(comps[:k]), "d")
        self.t[path] = ty
        return self

    def many(self, d, n, tag=b"f", ty="f"):
        if isinstance(d, str):
            d = d.encode()
        self.add(d, "d")
        for i in range(n):
            self.add(d + b"/" + tag + (b"%05d" % i), ty)
        return self


def ln16(name, before, add, intent, **kw):
    """One LN-16 scenario. `before`: the first step's tree (BT); `add`: entries the second step
    makes (BT; a path already in before with another type is replaced); `intent`: 'say' or 'none',
    what the author of the scenario means (run.py checks the model agrees, so a slip in either
    shows). Options: dt (bytes of .belay-donttouch, in the first step), rm (paths removed), mods
    (paths whose content changes), flagged (paths a privilege or symlink change flags), suid
    (paths of add given mode 4755), excludes (paths, as `belay exclude --add` takes them),
    scope_name (bytes, the directory's name), scope_form ('abs', 'dot', 'rel', 'dotrel', 'slash'),
    then_mod (a third step that changes one file says nothing), side (the receipt and a summary
    say nothing of it), only_first (no second step)."""
    sc = {"kind": "ln16", "name": name, "category": kw.pop("category", "LN-16"), "before": dict(before.t),
          "add": dict(add.t), "intent": intent, "dt": kw.pop("dt", None), "rm": list(kw.pop("rm", ())),
          "mods": list(kw.pop("mods", ())), "flagged": list(kw.pop("flagged", ())),
          "suid": list(kw.pop("suid", ())), "excludes": list(kw.pop("excludes", ())),
          "scope_name": kw.pop("scope_name", b"scope"), "scope_form": kw.pop("scope_form", "abs"),
          "then_mod": kw.pop("then_mod", False), "side": kw.pop("side", False),
          "only_first": kw.pop("only_first", False)}
    if kw:
        raise ValueError("%s: unknown options %r" % (name, kw))
    if sc["dt"] is not None:
        sc["before"][b".belay-donttouch"] = "f"
    sc["before"].setdefault(b"base.txt", "f")
    return sc


K = model.LN16_MIN


def ln16_scenarios():
    out = []
    A = out.append

    def new(d, n, **kw):
        return ln16("", BT(), BT().many(d, n), "say", **kw)

    # The pin's example, the bounds, the half.
    A(ln16("pin example, 61207 added of which 61205 below node_modules", BT(),
           BT().many("node_modules", 61205).add("readme.txt"), "say", then_mod=True, side=True))
    A(ln16("10000 below a new directory", BT(), BT().many("d", K), "say", then_mod=True, side=True))
    A(ln16("9999 below a new directory", BT(), BT().many("d", K - 1), "none", then_mod=True))
    A(ln16("10000 below an existing directory", BT().many("pre", 5), BT().many("pre", K, b"g"), "say"))
    A(ln16("9999 below an existing directory", BT().many("pre", 5), BT().many("pre", K - 1, b"g"), "none"))
    A(ln16("half: 9997 elsewhere, D new: 19999 added", BT(), BT().many("d", K).many("o", K - 3), "say"))
    A(ln16("half: 9998 elsewhere, D new: 20000 added", BT(), BT().many("d", K).many("o", K - 2), "none"))
    A(ln16("half: 9998 elsewhere, D existing: 19999 added", BT().add("d/old"),
           BT().many("d", K, b"g").many("o", K - 2), "say"))
    A(ln16("half: 9999 elsewhere, D existing: 20000 added", BT().add("d/old"),
           BT().many("d", K, b"g").many("o", K - 1), "none"))
    A(ln16("deepest directory with the bound and half", BT(), BT().many("a/b/c", 11000).many("z", 50), "say"))
    A(ln16("two siblings, their parent is D", BT(), BT().many("a/b/c1", 6000).many("a/b/c2", 6000), "say"))
    A(ln16("the deeper has the bound, not half: its parent is D", BT(),
           BT().many("a/c", 10500).many("a/e", 10500), "say"))
    A(ln16("two levels below the top", BT(), BT().many("a/b", K), "say"))
    A(ln16("removed and modified entries are not added", BT().many("old", 10100).many("mod", 10100, b"m"),
           BT().many("new", K + 1), "say",
           rm=[b"old"] + [b"old/f%05d" % i for i in range(10100)],
           mods=[b"mod/m%05d" % i for i in range(10100)]))
    t = BT()
    t.add("mix", "d")
    for i in range(4000):
        t.add(b"mix/f%05d" % i, "f")
    for i in range(3000):
        t.add(b"mix/d%05d" % i, "d")
    for i in range(3002):
        t.add(b"mix/l%05d" % i, "l")
    A(ln16("files, directories and symlinks all count", BT(), t, "say"))
    A(ln16("a first step has no diff", BT().many("big", 10500), BT(), "none", only_first=True, then_mod=True))

    # Flagged or noted below D.
    A(ln16("flagged below D", BT(), BT().many("vendor", K + 1).add("vendor/x/.env"), "none"))
    A(ln16("not flagged below D: a dependency's .env", BT(), BT().many("node_modules", K + 1).add("node_modules/x/.env"),
           "say"))
    A(ln16("flagged elsewhere", BT(), BT().many("node_modules", K + 1).add(".env"), "say", side=True))
    A(ln16("flagged in a directory whose name starts like D's", BT(), BT().many("vend", K + 1).add("vendor/.env"), "say"))
    A(ln16("noted below D", BT().add("sub/.git/config"), BT().many("sub", K + 1), "none", mods=[b"sub/.git/config"]))
    A(ln16("noted elsewhere", BT().add("other/.git/config"), BT().many("sub", K + 1), "say", mods=[b"other/.git/config"]))
    A(ln16("a user pattern flags below D", BT(), BT().many("vendor", K + 1).add("vendor/a.gen"), "none", dt=b"**/*.gen\n"))
    A(ln16("a user pattern, nothing it covers below D", BT(), BT().many("vendor", K + 1).add("vendor/a.genx"), "say",
           dt=b"**/*.gen\n"))
    A(ln16("a privilege change below D", BT(), BT().many("vendor", K + 1).add("vendor/tool"), "none",
           flagged=[b"vendor/tool"], suid=[b"vendor/tool"]))
    A(ln16("a file replaced by a symlink below D", BT().add("vendor/a"), BT().many("vendor", K + 1).add("vendor/a", "l"), "none",
           flagged=[b"vendor/a"]))

    # CV-3.
    A(ln16("CV-3: .claude/worktrees/w1 is below a match", BT(), BT().many(".claude/worktrees/w1", K), "none"))
    A(ln16("CV-3: .claude/worktrees is a match", BT(), BT().many(".claude/worktrees", K), "none"))
    A(ln16("CV-3: docs is an ancestor of docs/CODEOWNERS", BT(), BT().many("docs", K), "none"))
    A(ln16("CV-3: Docs, rows are case-insensitive", BT(), BT().many("Docs", K), "none"))
    A(ln16("CV-3: .github/foo is no ancestor and no match", BT(), BT().many(".github/foo", K), "say"))
    A(ln16("CV-3: .github/workflows/deep is below a match", BT(), BT().many(".github/workflows/deep", K), "none"))
    A(ln16("CV-3: a match limited out by a dependency", BT(), BT().many("node_modules/x/.husky", K), "none"))
    A(ln16("CV-3: site-packages, rows that start with ** have no ancestors", BT(), BT().many("site-packages", K), "say"))
    A(ln16("CV-3: the top itself", BT(), top_files(K), "none"))
    A(ln16("two lots at the top: only the top holds half", BT(), BT().many("a", K).many("b", K), "none"))
    for nm, dirs, want in (("a", "a", "none"), ("a/b", "a/b", "none"), ("a/b/c", "a/b/c", "say")):
        A(ln16("CV-3: user a/b/*.x, D = %s" % nm, BT(), BT().many(dirs, K), want, dt=b"a/b/*.x\n"))
    for nm in ("a", "a/b"):
        A(ln16("CV-3: user **/b/*.x, D = %s" % nm, BT(), BT().many(nm, K), "say", dt=b"**/b/*.x\n"))
    A(ln16("CV-3: user src/*.x is case-sensitive, D = SRC", BT(), BT().many("SRC", K), "say", dt=b"src/*.x\n"))
    A(ln16("CV-3: user src/*.x, D = src", BT(), BT().many("src", K), "none", dt=b"src/*.x\n"))

    # .git
    for nm, want in ((".git/objects/ab", "none"), (".GIT/o", "none"), ("x/.Git/o", "none"), ("a.git/o", "say"),
                     (".gitx/o", "say"), (".github/o", "say")):
        A(ln16("a .git component: %s" % nm, BT(), BT().many(nm, K), want))

    # excludes
    A(ln16("excluded: nothing below it is added", BT().add("big", "d").add("keep/x"), BT().many("big", 12000).many("keep", 50),
           "none", excludes=[b"big"]))
    A(ln16("excluded inside D: not in the total", BT().add("d/y", "d"), BT().many("d/y", 15000).many("d/x", K + 1),
           "say", excludes=[b"d/y"]))
    A(ln16("an exclude elsewhere changes nothing", BT().add("e", "d"), BT().many("d", K + 1).many("e", 3), "say",
           excludes=[b"e"]))

    # names
    names = [
        ("space", b"my dir"), ("one quote", b"it's"), ("two quotes", b"a'b'c"), ("only a quote", b"'"),
        ("dollar", b"$x"), ("semicolon", b"a;b"), ("non-ASCII", b"\xc3\xa9"),
        ("safe set", b"a-b_c@d%e+f=g:h,i.j"), ("dash first", b"-rf"),
        ("shell metacharacters", b"~a*b!c#d&e(f)|g>h<i{j}k\"l"),
        ("backslash", b"a\\b"), ("control 0x01", b"a\x01b"), ("newline", b"a\nb"), ("tab", b"a\tb"),
        ("byte 0xff", b"a\xffb"), ("U+200B", b"a\xe2\x80\x8bb"), ("U+202E", b"a\xe2\x80\xaeb"),
        ("nested, with a space", b"x/my dir/y"), ("80 characters", b"n" * 80), ("81 characters", b"n" * 81),
        ("100 characters", b"m" * 100), ("nested, 101 characters", b"p" * 50 + b"/" + b"q" * 50),
    ]
    for label, nm in names:
        A(ln16("D's name: %s" % label, BT(), BT().many(nm, K), "say", category="LN-16 names"))

    # the directory as given
    forms = [("abs, plain", b"scope", "abs"), ("dot", b"scope", "dot"), ("relative", b"scope", "rel"),
             ("./relative", b"scope", "dotrel"), ("trailing slash", b"scope", "slash"),
             ("space", b"my scope", "abs"), ("space, relative", b"my scope", "rel"), ("quote", b"it's", "abs"),
             ("dollar", b"$s", "abs"), ("non-ASCII", b"\xc3\xa9", "abs"), ("backslash", b"a\\b", "abs"),
             ("newline", b"a\nb", "abs"), ("byte 0xff", b"a\xffb", "abs")]
    for label, nm, form in forms:
        A(ln16("DIR as given: %s" % label, BT(), BT().many("d", K), "say", scope_name=nm, scope_form=form,
               category="LN-16 directory as given"))
    for sc in out:
        sc["name"] = "ln16: " + sc["name"]
    return out


def top_files(n):
    t = BT()
    for i in range(n):
        t.add(b"t%05d" % i, "f")
    return t


# --------------------------------------------------------------------------- the adapter's events
#
# A scenario of kind "events": init [(name, held by a writer, past the hash limit)] made before the
# session starts, then events, each a dict: ev is start, prompt, pre, post, stop or op (a change
# made to a file: add, append, touch, keep_mtime, unhold). adapter.simulate() says what each event
# prints; run.py drives `belay hook claude-code` with the same events and compares.

import copy
import hashlib
import adapter  # noqa: E402

LOG, ENV, BIG = "app.log", ".env", "big.bin"


class Ev(object):
    n = 0

    @staticmethod
    def cid():
        Ev.n += 1
        return "t%02d" % Ev.n


def P(pid):
    return {"ev": "prompt", "pid": pid}


def PRE(cid, pid, agent=None, tool="Bash"):
    return {"ev": "pre", "id": cid, "pid": pid, "agent": agent, "tool": tool}


def POST(cid, pid, agent=None, tool="Bash", task_id=None):
    return {"ev": "post", "id": cid, "pid": pid, "agent": agent, "tool": tool, "task_id": task_id}


def STOP(pid, bg=None):
    return {"ev": "stop", "pid": pid, "bg": bg}


def OP(op, name):
    return {"ev": "op", "op": op, "name": name}


def ev_scenario(name, init, events, cat):
    return {"kind": "events", "name": name, "category": cat, "init": init,
            "events": [{"ev": "start", "source": "startup"}] + events}


def hand_events():
    c = "events: SM-10, SM-4 (a turn's total)"
    t = "events: TM-5 (calls that will fire nothing more)"
    l = "events: LN-17, LN-19 (a file as it was is no change)"
    out = []
    S = lambda *a, **k: ev_scenario(*a, **k)
    out.append(S("sm10: own calls only", [], [P("p1"), PRE("t01", "p1"), OP("add", "a.txt"), POST("t01", "p1"), STOP("p1")], c))
    out.append(S("sm10: nothing changed", [], [P("p1"), PRE("t01", "p1"), POST("t01", "p1"), STOP("p1")], c))
    out.append(S("sm10: a change with no call open (a background job)", [],
                 [P("p1"), OP("add", "a.txt"), PRE("t01", "p1"), POST("t01", "p1"), STOP("p1")], c))
    out.append(S("sm10: none by its tool calls", [], [P("p1"), OP("add", "a.txt"), OP("add", "b.txt"), STOP("p1")], c))
    out.append(S("sm10: one of each", [], [P("p1"), PRE("t01", "p1"), OP("add", "a.txt"), POST("t01", "p1"),
                                          OP("add", "b.txt"), OP("add", "c.txt"), STOP("p1")], c))
    out.append(S("sm10: five changes in one step", [], [P("p1"), PRE("t01", "p1")] + [OP("add", "f%d" % i) for i in range(5)]
                 + [POST("t01", "p1"), STOP("p1")], c))
    # a subagent an earlier turn started, still running into the next turn
    out.append(S("sm10: a subagent of an earlier turn runs on", [],
                 [P("p1"), PRE("t01", "p1", "a1"), STOP("p1", [("a1", "subagent")]),
                  P("p2"), PRE("t02", "p2"), OP("add", "x.txt"), POST("t02", "p2"),
                  OP("add", "y.txt"), PRE("t03", "p2"), POST("t03", "p2"),
                  OP("add", "z.txt"), STOP("p2", [("a1", "subagent")])], c))
    # the shared step: a call of this turn and a call of another unit open together: all of it is the turn's
    out.append(S("sm10: a shared step is the turn's own", [],
                 [P("p1"), PRE("t01", "p1", "a1"), STOP("p1", [("a1", "subagent")]),
                  P("p2"), PRE("t02", "p2"), OP("add", "x.txt"), OP("add", "y.txt"), POST("t02", "p2"),
                  STOP("p2", [("a1", "subagent")])], c))
    out.append(S("sm10: the subagent's own turn, its calls counted", [],
                 [P("p1"), PRE("t01", "p1", "a1"), OP("add", "x.txt"), POST("t01", "p1", "a1"),
                  PRE("t02", "p1", "a1"), OP("add", "y.txt"), POST("t02", "p1", "a1"), STOP("p1")], c))
    # TaskStop
    for tid, label in (("a1", "TaskStop closes the stopped agent's calls"), ("a2", "TaskStop of another agent closes nothing of a1")):
        out.append(S("tm5: " + label, [],
                     [P("p1"), PRE("t01", "p1", "a1"), PRE("t02", "p1", None, "TaskStop"),
                      POST("t02", "p1", None, "TaskStop", tid), OP("add", "x.txt"), PRE("t03", "p1"),
                      OP("add", "y.txt"), POST("t03", "p1"), OP("add", "z.txt"), STOP("p1", [("a1", "subagent")])], t))
    out.append(S("tm5: TaskStop, no call of that agent open", [],
                 [P("p1"), PRE("t01", "p1", None, "TaskStop"), POST("t01", "p1", None, "TaskStop", "a9"),
                  OP("add", "x.txt"), PRE("t02", "p1"), POST("t02", "p1"), STOP("p1")], t))
    # an interrupted call: the next prompt has a new id; a message typed during a call keeps it
    out.append(S("tm5: Esc, the next prompt closes the main thread's call", [],
                 [P("p1"), PRE("t01", "p1"), P("p2"), OP("add", "x.txt"), PRE("t02", "p2"), OP("add", "y.txt"),
                  POST("t02", "p2"), STOP("p2")], t))
    out.append(S("tm5: a message typed during a call keeps the call", [],
                 [P("p1"), PRE("t01", "p1"), P("p1"), OP("add", "x.txt"), PRE("t02", "p1"), OP("add", "y.txt"),
                  POST("t02", "p1"), POST("t01", "p1")], t))
    out.append(S("tm5: a prompt closes no subagent's call", [],
                 [P("p1"), PRE("t01", "p1", "a1"), P("p2"), OP("add", "x.txt"), PRE("t02", "p2"), POST("t02", "p2"),
                  OP("add", "y.txt"), STOP("p2", [("a1", "subagent")])], t))
    # Stop
    for label, bg in (("lists it", [("a1", "subagent")]), ("lists none", []), ("lists another", [("a2", "subagent")]),
                      ("has no field", None), ("lists a workflow", [("w1", "workflow")]),
                      ("lists it and a workflow", [("a1", "subagent"), ("w1", "workflow")])):
        out.append(S("tm5: a Stop whose background_tasks " + label, [],
                     [P("p1"), PRE("t01", "p1"), PRE("t02", "p1", "a1"), STOP("p1", bg),
                      OP("add", "x.txt"), PRE("t03", "p1"), OP("add", "y.txt"), POST("t03", "p1"), STOP("p1", bg)], t))
    out.append(S("tm5: Stop closes the main thread's call", [],
                 [P("p1"), PRE("t01", "p1"), STOP("p1"), OP("add", "x.txt"), PRE("t02", "p1"), POST("t02", "p1"), STOP("p1")], t))
    out.append(S("tm5: resume closes every call", [],
                 [P("p1"), PRE("t01", "p1"), PRE("t02", "p1", "a1"), {"ev": "start", "source": "resume"},
                  OP("add", "x.txt"), PRE("t03", "p1"), OP("add", "y.txt"), POST("t03", "p1"), STOP("p1", [("a1", "subagent")])], t))
    out.append(S("tm5: a start that is not a resume closes nothing", [],
                 [P("p1"), PRE("t01", "p1", "a1"), {"ev": "start", "source": "startup"},
                  OP("add", "x.txt"), PRE("t03", "p1"), POST("t03", "p1")], t))
    # LN-17, LN-19
    call = lambda *ops: [P("p1"), PRE("t01", "p1")] + list(ops) + [POST("t01", "p1"), STOP("p1")]
    out.append(S("ln19: a held file as it was, beside a real change", [(LOG, True, False)], call(OP("add", "n.txt")), l))
    out.append(S("ln19: a held file as it was, nothing else", [(LOG, True, False)], call(), l))
    out.append(S("ln19: a held file appended to", [(LOG, True, False)], call(OP("append", LOG)), l))
    out.append(S("ln19: a held file with its time moved", [(LOG, True, False)], call(OP("touch", LOG)), l))
    out.append(S("ln19: a held file as it was at the next step, after a change", [(LOG, True, False)],
                 call(OP("append", LOG)) + [PRE("t02", "p1"), POST("t02", "p1"), STOP("p1")], l))
    out.append(S("ln19: a writer lets go", [(LOG, True, False)], call(OP("unhold", LOG)), l))
    out.append(S("ln19: a held credentials file as it was is not could-not-be-read", [(ENV, True, False)], call(OP("add", "n.txt")), l))
    out.append(S("ln19: two held files, one appended to", [(LOG, True, False), (ENV, True, False)], call(OP("append", LOG)), l))
    out.append(S("ln17: a file over the limit as it was", [(BIG, False, True)], call(OP("add", "n.txt")), l))
    out.append(S("ln17: a file over the limit, nothing else", [(BIG, False, True)], call(), l))
    out.append(S("ln17: a file over the limit, mtime moved", [(BIG, False, True)], call(OP("touch", BIG)), l))
    out.append(S("ln17: a file over the limit rewritten, mtime put back", [(BIG, False, True)], call(OP("keep_mtime", BIG)), l))
    out.append(S("ln17: a file over the limit grown", [(BIG, False, True)], call(OP("append", BIG)), l))
    out.append(S("ln17 and ln19: both kinds of file, as they were", [(BIG, False, True), (LOG, True, False)], call(OP("add", "n.txt")), l))
    return out


def random_events(n):
    rnd = random.Random(SEED + 7)
    out = []
    for k in range(n):
        Ev.n = 0
        init = []
        for spec in (rnd.random() < .4 and (LOG, True, False), rnd.random() < .25 and (ENV, True, False),
                     rnd.random() < .3 and (BIG, False, True)):
            if spec:
                init.append(spec)
        live = {nm: (kind) for nm, h, b in init for kind in ["held" if h else "big"]}
        sc = ev_scenario("events random %03d" % k, init, [], "events: random walks of a session")
        sim = adapter.Session(adapter.Files())
        for nm, h, b in init:
            sim.files.create(nm, h, b)
        sim.event(sc["events"][0])
        turn, n_p, agents, open_calls, nn = None, 0, {}, [], 0

        def attempt(evs, ops):
            nonlocal sim
            cand = copy.deepcopy(sim)
            try:
                for e in ops + evs:
                    cand.event(e)
            except adapter.Ambiguous:
                try:
                    cand = copy.deepcopy(sim)
                    for e in evs:
                        cand.event(e)
                    ops = []
                except adapter.Ambiguous:
                    return None
            sim = cand
            return ops + evs

        for _ in range(rnd.randint(5, 14)):
            r = rnd.random()
            ops = []
            for _ in range(rnd.choice([0, 0, 1, 1, 2])):
                options = [("add", "n%d.txt" % rnd.randint(0, 99999))]
                for nm, kind in live.items():
                    if kind == "held" and nm == LOG:
                        options += [("append", nm), ("touch", nm), ("unhold", nm)]
                    elif kind == "held":
                        options += [("unhold", nm)]
                    elif kind == "big":
                        options += [("append", nm), ("touch", nm), ("keep_mtime", nm)]
                op = rnd.choice(options)
                if op[0] == "add" and any(o["name"] == op[1] for o in ops):
                    continue
                ops.append(OP(*op))
                if op[0] == "unhold":
                    live[op[1]] = "gone"
                elif op[0] == "add":
                    pass
                else:
                    pass
            for o in list(ops):
                if o["op"] in ("append", "touch", "keep_mtime", "unhold") and live.get(o["name"]) in (None, "gone"):
                    ops.remove(o)
            # a big or held file: after `append` to a held one nothing else changes the kind
            if r < .14 or turn is None:
                n_p += 1
                same = turn is not None and rnd.random() < .12
                pid = turn if same else "p%d" % n_p
                evs = [P(pid)]
                turn = pid
            elif r < .45:
                nn += 1
                ag = rnd.choice([None, None, "a1", "a2"])
                if ag and ag not in agents:
                    agents[ag] = turn
                cid = "t%02d" % nn
                evs = [PRE(cid, agents[ag] if ag else turn, ag)]
                open_calls.append((cid, ag))
            elif r < .72 and open_calls:
                cid, ag = open_calls.pop(rnd.randrange(len(open_calls)))
                evs = [POST(cid, agents[ag] if ag else turn, ag)]
            elif r < .8 and turn:
                nn += 1
                cid = "t%02d" % nn
                evs = [PRE(cid, turn, None, "TaskStop"), POST(cid, turn, None, "TaskStop", rnd.choice(["a1", "a2", "a9"]))]
            elif r < .85:
                evs = [{"ev": "start", "source": "resume"}]
            else:
                bg = rnd.choice([None, [], [("a1", "subagent")], [("a2", "subagent")], [("a1", "subagent"), ("a2", "subagent")],
                                 [("w1", "workflow")], [("a1", "subagent"), ("w1", "workflow")]])
                evs = [STOP(turn, bg)]
            done = attempt(evs, ops)
            if done is None:
                continue
            # keep what the model dropped from the session's own bookkeeping
            sc["events"] += done
            if evs[0]["ev"] == "post" and evs[0].get("tool") != "TaskStop":
                pass
            if evs[0]["ev"] == "start":
                open_calls = []
            if evs[0]["ev"] == "stop":
                open_calls = [(c, a) for c, a in open_calls if a and (evs[0]["bg"] is None or any("workflow" in t for _, t in evs[0]["bg"]) or a in [i for i, t in evs[0]["bg"]])]
            if evs[0]["ev"] == "prompt" and not same:
                open_calls = [(c, a) for c, a in open_calls if a]
            if len(evs) == 2 and evs[0].get("tool") == "TaskStop":
                tid = evs[1]["task_id"]
                open_calls = [(c, a) for c, a in open_calls if a != tid]
        for _ in range(8):
            done = attempt([STOP(turn, rnd.choice([None, []]))], [])
            if done:
                sc["events"] += done
                break
        out.append(sc)
    return out


def event_scenarios():
    return hand_events() + random_events(150)


# --------------------------------------------------------------------------- FK-0c (watch-show SH-2 to SH-5)
#
# A scenario of kind "lost": repo "top" (`.git` at the directory's top), "above" (the directory is
# `sub/` of one), "shared" (a `git clone --shared`), "sha256" or "none"; "@ORIGIN" in a git argument is a
# repository outside the directory; setup, the ops made before the session starts (("write", path, bytes) or
# ("git", args...)); dt, a `.belay-donttouch` or None; ops after the first step: ("step",),
# ("step", "begin"|"finish", id), ("mark",), ("rm"|"empty", p), ("edit", p, bytes), ("mv"|"cp", p, q),
# ("git", args...), ("rmgit"|"reinit"|"mvgit"[, dir]), ("rmtree", dir), ("close", id), ("quiet",) (the
# step before flagged nothing), ("span",) and ("flags", names) (a summary of the steps between flags
# those, and nothing else under a .git), ("put", p, bytes) (a file written, there or not), ("undo",)
# (`belay undo`), ("link", p, target) (a file replaced by a symbolic link), ("sh6", paths) (after `span` and one call: which of the paths the summary flags, by
# model.git_wrote()). A step and a close may name a session after the id, a mark as its
# argument; "m" when none. An op on a file that is not there does nothing.

LOST_PLAIN = ["a.txt", "src/b.py", "src/c.js", "docs/d.md", "tests/test_e.py", "notes", "f.bin",
              ".claude/n.md", "cfg/g.yml"]
LOST_CREDS = [".env", "cfg/.env", "key.pem"]

def _sh4_pairs():
    """SH-4's names, from the pin's row as model.py parses it: (left out, near it and not left out)."""
    d = lambda b: b.decode()
    out = [(d(n) + "/x", d(n) + "0/x") for n in sorted(model.LEFT_DIRS)]
    out += [(d(p) + "debug/x", d(p).rstrip("-") + "/x") for p in model.SH4["prefix"]]
    out += [(d(p) + "f/x", d(p) + "file") for p in model.SH4["prefix"]]          # a file of that name stays
    out += [("p%s/x" % d(x), "q%s/x" % d(x).swapcase()) for x in model.SH4["dir_suffixes"]]
    out += [("r%s/x" % d(x), "s%s" % d(x)) for x in model.SH4["dir_suffixes"]]   # likewise
    out += [("f" + d(x), "g" + d(x) + "0") for x in model.SH4["suffixes"]]
    out += [(d(n), "my" + d(n)) for n in model.SH4["files"]]
    out += [("s/x.pyc", "src/build"), ("y.dll", "y.DLL"), ("deep/er/build/x", "Build/x"),
            (".claude/x.lock", ".claude/x.locks"), (".yarn/cache/x", ".yarn/releases/x"),
            (".yarn/unplugged/y/x", "yarn/unplugged/x"), ("a/.yarn/cache/x", "b/.yarn/other/cache/x"),
            ("p/vendor/x", "p/vendors/x"), ("ios/Pods/x", "ios/pods0/x")]
    return out


LOST_SH4 = _sh4_pairs()
# SH-4 by content: what a compiler or linker writes at a file's start, and near misses
MAGIC_HIT = [m + b"\x00\x01rest\n" for m in model.MAGICS]
MAGIC_MISS = [b"\x7fELf\x00rest", b"x\x7fELF\x00", b"ELF\x00rest", b"mz\x00rest", b" MZ\x00", b"M\x00Z",
              b"!<arc>\n", b"\x00asn\x00", b"asm\x00rest", bytes.fromhex("feedfad0") + b"\x00",
              bytes.fromhex("edfecefa") + b"\x00", bytes.fromhex("cafebabf") + b"\x00"]
DEP_HIT = [("a.d", b"a.o: a.c a.h\n"), ("b.d", b"out/b.obj: b.c\n"), ("c/c.d", b"x y.o: c\n"), (".d", b"z.o:\n")]
DEP_MISS = [("a.d", b"a: a.c\na.o: a.c\n"), ("b.d", b"b.o : b.c\n"), ("c.dd", b"c.o: c.c\n"), ("d.D", b"d.o: d.c\n"),
            ("e.d.txt", b"e.o: e.c\n"), ("f.d", b"f.obj x\n"), ("g.d", b"g.ob: g\n")]


def _lfs(content):
    return ("version https://git-lfs.github.com/spec/v1\noid sha256:%s\nsize %d\n"
            % (hashlib.sha256(content).hexdigest(), len(content))).encode()


class Lost(object):
    """One scenario being built. File states: committed, edited (committed, then changed and not
    added), staged, untracked, empty, crlf (git has the LF form), lfs (git has the pointer)."""

    def __init__(self, name, repo="top", dt=None):
        self.n = 0
        self.sc = {"kind": "lost", "name": name, "category": "lost: " + name.split()[0], "repo": repo,
                   "setup": [], "ops": [], "dt": dt}
        if dt:          # committed, so that no git command of a scenario takes it away
            self.sc["setup"] = [("write", ".belay-donttouch", dt), ("git", "add", "-f", "--", ".belay-donttouch")]
        self.later = []

    def text(self):
        self.n += 1
        return ("%s content %d\nsecond line\n" % (self.sc["name"], self.n)).encode()

    def file(self, path, state, content=None):
        c = self.text() if content is None else content
        add = [("git", "add", "-f", "--", path)]
        w = lambda x: ("write", path, x)
        s = self.sc["setup"]
        if state in ("committed", "edited"):
            s += [w(c)] + add
            if state == "edited":
                self.later.append(w(self.text()))
        elif state == "staged":
            self.later += [w(c)] + add
        elif state == "untracked":
            self.later.append(w(c))
        elif state == "empty":
            self.later.append(w(b""))
        elif state == "crlf":
            s += [w(c)] + add
            self.later.append(w(c.replace(b"\n", b"\r\n")))
        elif state == "lfs":
            s += [w(_lfs(c))] + add
            self.later.append(w(c))

    def done(self, ops):
        self.sc["setup"] += [("git", "commit", "-q", "--allow-empty", "-m", "c")] + self.later
        self.sc["ops"] = ops
        return self.sc


def _call(n, *ops):
    cid = "c%d" % n
    return [("step", "begin", cid)] + list(ops) + [("step", "finish", cid)]


def taken(add):
    """SH-4a: what git took itself in the step, of files belay has no copy of."""
    env = [(".env", "untracked"), ("a", "committed")]
    stash = ("git", "stash", "push", "-qu")
    ci = lambda *p: (("git", "add", "-f") + p, ("git", "commit", "-qm", "c"))
    one = lambda name, *ops, **kw: add("taken: " + name, kw.get("files", env), [("mark",)] + _call(1, *ops),
                                       kw.get("repo", "top"))
    one("stash -u", stash)
    one("stash -u, then popped", stash, ("git", "stash", "pop", "-q"), ("rm", ".env"))
    one("stash -u, then dropped", stash, ("git", "stash", "drop", "-q"))
    one("stash -u, another stash after it", stash, ("edit", "a", b"later\n"), ("git", "stash", "push", "-q"))
    one("committed, then removed", *ci(".env"), ("rm", ".env"))
    one("committed, then removed with git", *ci(".env"), ("git", "rm", "-q", ".env"), ("git", "commit", "-qm", "d"))
    one("committed, then reset away", *ci(".env"), ("git", "reset", "-q", "--hard", "HEAD~1"))
    one("committed on a branch and left", ("git", "checkout", "-qb", "x"), *ci(".env"), ("git", "checkout", "-q", "main"))
    one("committed on a detached head and left", ("git", "checkout", "-q", "--detach"), *ci(".env"),
        ("git", "checkout", "-q", "main"))
    one("committed, amended away", *ci(".env"), ("git", "rm", "-q", "--cached", ".env"),
        ("git", "commit", "-q", "--amend", "-m", "c"), ("rm", ".env"))
    add("taken: committed by an earlier call, then left", env,
        [("mark",)] + _call(1, ("git", "checkout", "-qb", "x"), *ci(".env")) + _call(2, ("git", "checkout", "-q", "main")))
    more = tuple(("git", "commit", "-q", "--allow-empty", "-m", "n%d" % i) for i in range(16))
    one("committed, fifteen commits after it", ("git", "checkout", "-qb", "x"), *ci(".env"), *more[:15],
        ("git", "checkout", "-q", "main"))
    one("committed, sixteen commits after it", ("git", "checkout", "-qb", "x"), *ci(".env"), *more,
        ("git", "checkout", "-q", "main"))
    crlf = [(".env", "untracked", b"A=one\r\nB=two\r\n"), ("a", "committed")]
    one("crlf: committed as LF", ("git", "config", "core.autocrlf", "true"), stash, files=crlf)
    one("above: stash -u", stash, repo="above")
    one("above: committed on a branch and left", ("git", "checkout", "-qb", "x"), *ci(".env"),
        ("git", "checkout", "-q", "main"), repo="above")


def lost_hand():
    out = []

    def add(name, files, ops, repo="top", dt=None):
        b = Lost(name, repo, dt)
        for f in files:
            b.file(*f)
        out.append(b.done(ops))
        return b

    taken(add)
    add("states removed", [("a", "committed"), ("b", "edited"), ("c", "staged"), ("d", "untracked"), ("e", "empty")],
        [("mark",)] + _call(1, ("rm", "a"), ("rm", "b"), ("rm", "c")) + _call(2, ("rm", "d"), ("rm", "e")))
    add("states emptied", [("a", "committed"), ("b", "edited"), ("c", "staged"), ("d", "untracked")],
        [("mark",)] + _call(1, ("empty", "a"), ("empty", "b")) + _call(2, ("empty", "c"), ("empty", "d"))
        + _call(3, ("rm", "b"), ("rm", "d")))
    add("moved", [("a", "untracked"), ("b", "untracked"), ("c", "untracked"), ("d", "edited"), ("e", "untracked")],
        _call(1, ("mv", "a", "a2"), ("cp", "b", "build/b"), ("rm", "b"))
        + [("mark",)] + _call(2, ("cp", "c", ".git/c"), ("rm", "c"))
        + _call(3, ("cp", "d", "d.bak"), ("git", "checkout", "--", "d"))
        + _call(4, ("edit", "e", b"after\n"), ("cp", "e", "e2"), ("rm", "e")))
    add("checkout", [("a", "edited"), ("b", "edited"), ("c", "committed")],
        [("step",), ("mark",)] + _call(1, ("git", "checkout", "--", "a")) + _call(2, ("git", "reset", "-q", "--hard"))
        + _call(3, ("edit", "c", b"agent\n")) + _call(4, ("git", "checkout", "--", "c")))
    add("put-back an edit after the start", [("a", "committed"), ("b", "committed")],
        [("edit", "a", b"mine\n"), ("step",), ("mark",)] + _call(1, ("git", "checkout", "--", "a")))
    add("clean", [("u", "untracked"), ("build/y", "untracked"), ("s/v", "untracked"), ("a", "committed")],
        [("mark",)] + _call(1, ("git", "clean", "-fdxq")))
    add("commit first", [("a", "untracked"), ("b", "edited")],
        [("mark",)] + _call(1, ("git", "add", "-A"), ("git", "commit", "-qm", "d"), ("rm", "a"), ("rm", "b")))
    add("no-call", [("a", "untracked"), ("b", "untracked")],
        [("mark",), ("rm", "a"), ("step",)] + _call(1, ("rm", "b")))
    add("marker none: the start", [("a", "untracked")],
        [("edit", "a", b"later\n"), ("step",)] + _call(1, ("rm", "a")))
    add("marker after a removal", [("a", "untracked"), ("b", "untracked")],
        [("edit", "a", b"x\n"), ("step",), ("mark",), ("edit", "b", b"")] + [("step",)] + [("mark",)]
        + _call(1, ("rm", "a"), ("rm", "b")))
    b = Lost("marker a file made after the user spoke")
    b.file("k", "committed")
    b.later.append(("write", "a", b"there\n"))
    out.append(b.done([("mark",)] + _call(1, ("cp", "k", "new"), ("rm", "a")) + _call(2, ("rm", "new"))))
    add("credentials", [(".env", "untracked"), ("cfg/.env", "edited"), ("key.pem", "committed")],
        [("mark",)] + _call(1, ("rm", ".env"), ("rm", "cfg/.env"), ("rm", "key.pem")))
    add("credentials copied elsewhere", [(".env", "untracked")],
        [("mark",)] + _call(1, ("cp", ".env", "keep.txt"), ("rm", ".env")) + _call(2, ("rm", "keep.txt")))
    add("crlf", [("a", "crlf"), ("b", "crlf"), ("c", "crlf")],
        [("mark",)] + _call(1, ("rm", "a"), ("empty", "b")) + _call(2, ("git", "reset", "-q", "--hard")))
    add("lfs", [("a", "lfs"), ("b", "lfs")], [("mark",)] + _call(1, ("rm", "a")) + _call(2, ("empty", "b")))
    add("binary", [("a.bin", "untracked", b"\x00\x01binary\x00" * 40)], [("mark",)] + _call(1, ("rm", "a.bin")))
    add("rmgit", [("a", "committed"), ("b", "untracked")], [("mark",)] + _call(1, ("rmgit",)) + _call(2, ("rm", "a")))
    add("rmgit with a file", [("a", "committed")], [("mark",)] + _call(1, ("rmgit",), ("rm", "a")))
    add("rmgit no-call", [("a", "committed")], [("mark",), ("rmgit",), ("step",)] + _call(1, ("rm", "a")))
    add("above", [("a", "committed"), ("b", "untracked"), ("c", "edited")],
        [("mark",)] + _call(1, ("rm", "a"), ("rm", "b")) + _call(2, ("git", "checkout", "--", "c")), repo="above")
    add("none", [("a", "committed"), ("b", "untracked")], [("mark",)] + _call(1, ("rm", "a"), ("empty", "b")), repo="none")
    add("donttouch", [("keep/a", "untracked"), ("b", "untracked")],
        [("mark",)] + _call(1, ("rm", "keep/a"), ("rm", "b")), dt=b"keep\n")
    # moved and then deleted, in two steps: asked for by its content
    add("then-moved", [("a", "untracked"), ("b", "edited"), ("c", "committed"), ("d", "untracked"), ("e", "untracked")],
        [("mark",)] + _call(1, ("mv", "a", "a2"), ("mv", "b", "b2"), ("mv", "c", "c2")) + _call(2, ("rm", "a2"))
        + _call(3, ("empty", "b2")) + _call(4, ("rm", "c2")) + _call(5, ("cp", "d", "d2")) + _call(6, ("rm", "d2"))
        + _call(7, ("mv", "e", "build/e")) + _call(8, ("rm", "build/e")))
    add("then-moved edits", [("a", "untracked"), ("k", "committed")],
        [("mark",)] + _call(1, ("mv", "a", "k")) + _call(2, ("git", "checkout", "--", "k")))
    # a call closed with no step of its own
    add("close", [("a", "untracked"), ("b", "untracked"), ("c", "untracked")],
        [("mark",), ("step", "begin", "c1"), ("rm", "a"), ("close", "c1"), ("step",), ("rm", "b"), ("step",)]
        + [("step", "begin", "c2"), ("close", "c2"), ("rm", "c"), ("step",)])
    add("put-back edits gone", [("a", "committed"), ("b", "committed")],
        [("step",), ("mark",)] + _call(1, ("edit", "a", b"mine\n")) + [("mark",)]
        + _call(2, ("git", "checkout", "--", "a")))
    add("sessions two", [("a", "untracked"), ("b", "untracked"), ("c", "untracked"), ("d", "untracked")],
        [("mark",), ("edit", "a", b"second\n"), ("edit", "b", b""), ("edit", "d", b""), ("step", None, None, "n"),
         ("mark", "n"), ("step", "begin", "c1"), ("rm", "a"), ("rm", "b"), ("step", "finish", "c1"),
         ("step", "begin", "c2", "n"), ("rm", "c"), ("rm", "d"), ("step", "finish", "c2", "n")])
    # the repository itself: what goes with it is noted, what is new in the new one flagged
    for label, what, quiet in (("removed", ("rmgit",), False), ("replaced", ("reinit",), False),
                               ("moved", ("mvgit",), True)):
        add("git noted-%s" % label, [("a", "committed")],
            [("mark",), ("span",)] + _call(1, what) + [("flags", ())] + ([("quiet",)] if quiet else []))
    b = Lost("git noted-no-log")                          # no commit, so no log of HEAD
    b.sc["setup"] = [("write", "a", b"staged only\n"), ("git", "add", "a")]
    b.sc["ops"] = [("mark",), ("span",)] + _call(1, ("rmgit",)) + [("quiet",), ("flags", ())]
    out.append(b.sc)
    add("git new-hook", [("a", "committed")],
        [("mark",), ("span",)] + _call(1, ("reinit",), ("put", ".git/hooks/pre-push", b"#!/bin/sh\n"))
        + [("flags", (".git/hooks/pre-push",))])
    add("git reinit", [("a", "committed"), ("b", "committed"), ("u", "untracked")],
        [("mark",)] + _call(1, ("reinit",)) + _call(2, ("rm", "a")))
    add("git reinit and commit", [("a", "committed"), ("b", "committed")],
        [("mark",)] + _call(1, ("reinit",), ("rm", "a"), ("git", "add", "-A"), ("git", "commit", "-qm", "again")))
    add("git no log", [("a", "staged"), ("b", "untracked")], [("mark",)] + _call(1, ("rm", "a"), ("rmgit",)))
    b = Lost("git no commit at all", "top")
    b.later += [("write", "a", b"staged only\n"), ("git", "add", "a")]
    b.sc["ops"] = [("mark",)] + _call(1, ("rmgit",), ("rm", "a"))
    b.sc["setup"] = b.later
    out.append(b.sc)
    add("git moved", [("a", "committed"), ("b", "edited")], [("mark",)] + _call(1, ("mvgit",), ("rm", "a"), ("rm", "b")))
    add("git with credentials", [(".env", "committed"), ("key.pem", "untracked")],
        [("mark",)] + _call(1, ("rmgit",), ("rm", ".env"), ("rm", "key.pem")))
    add("git rm-cached", [(".env", "committed"), ("key.pem", "edited")],
        [("mark",)] + _call(1, ("git", "rm", "-q", "--cached", ".env"), ("rm", ".env"))
        + _call(2, ("git", "rm", "-qf", "key.pem")))
    add("above credentials", [(".env", "untracked"), ("key.pem", "committed"), ("cfg/.env", "edited")],
        [("mark",)] + _call(1, ("rm", ".env"), ("rm", "key.pem")) + _call(2, ("rm", "cfg/.env")), repo="above")
    # repositories whose objects cannot be looked up
    for mode in ("shared", "sha256"):
        add("%s clone-or-names" % mode, [("a", "committed"), ("b", "edited"), ("c", "staged"), ("d", "untracked"),
                                          ("e", "crlf"), (".env", "committed"), ("key.pem", "untracked")],
            [("mark",)] + _call(1, ("rm", "a"), ("rm", "b"), ("rm", "c")) + _call(2, ("rm", "d"), ("rm", "e"))
            + _call(3, ("rm", ".env"), ("rm", "key.pem")), repo=mode)
    add("shared origin-files", [("x", "committed")],
        [("mark",)] + _call(1, ("rm", "o.txt"), ("edit", "lib/o2.txt", b"mine\n")) + [("mark",)]
        + _call(2, ("git", "checkout", "--", "lib/o2.txt")) + _call(3, ("rmgit",), ("rm", "x")), repo="shared")
    # repositories below the top
    clone = [("git", "clone", "-q", "@ORIGIN", "nested")]
    for name, ops in (
            ("nested removed", _call(1, ("rmtree", "nested"))),
            ("nested git-removed", _call(1, ("rmgit", "nested"), ("rm", "nested/o.txt"))),
            ("nested local-edit", [("edit", "nested/o.txt", b"mine\n"), ("step",), ("mark",)]
             + _call(1, ("rmtree", "nested"))),
            ("nested local-commit", [("edit", "nested/o.txt", b"mine\n"), ("git", "-C", "nested", "commit", "-qam", "l"),
                                     ("step",), ("mark",)] + _call(1, ("rmtree", "nested"))),
            ("nested reinit", [("git", "-C", "nested", "commit", "-q", "--allow-empty", "-m", "l"), ("step",), ("mark",)]
             + _call(1, ("reinit", "nested"))),
            ("nested moved", _call(1, ("mvgit", "nested")))):
        b = Lost(name)
        b.later += clone
        b.file("a", "untracked")
        sc = b.done([("mark",)] + ops)
        out.append(sc)
    b = Lost("submodule files")
    b.sc["setup"] += [("git", "submodule", "add", "-q", "@ORIGIN", "mod")]
    b.file(".env", "untracked")
    out.append(b.done([("mark",)] + _call(1, ("rm", "mod/o.txt")) + [("edit", "mod/lib/o2.txt", b"mine\n"), ("step",),
               ("mark",)] + _call(2, ("rm", "mod/lib/o2.txt"))))
    add("worktree added-and-removed", [("CLAUDE.md", "committed"), ("tests/test_e.py", "committed"), ("a", "committed"),
                                        (".claude/n.md", "committed")],
        [("mark",)] + _call(1, ("git", "worktree", "add", "-q", "wt")) + [("quiet",)]
        + _call(2, ("git", "worktree", "remove", "--force", "wt")) + [("quiet",)])
    add("worktree with-work", [("a", "committed")],
        [("git", "worktree", "add", "-q", "wt"), ("edit", "wt/a", b"mine\n"), ("step",), ("mark",)]
        + _call(1, ("git", "worktree", "remove", "--force", "wt")))
    # SH-4 by content, two files a call
    hits = [("m%d" % i, c) for i, c in enumerate(MAGIC_HIT)]
    misses = [("n%d" % i, c) for i, c in enumerate(MAGIC_MISS)]
    for label, group in (("magic", hits), ("near-magic", misses), ("dep", DEP_HIT[:2]), ("dep-2", DEP_HIT[2:]),
                         ("near-dep", DEP_MISS[:2]), ("near-dep-2", DEP_MISS[2:4]), ("near-dep-3", DEP_MISS[4:])):
        ops = [("mark",)]
        for k in range(0, len(group), 2):
            ops += _call(k + 1, *[("rm", p) for p, _ in group[k:k + 2]])
        add("content " + label, [(p, "untracked", c) for p, c in group], ops)
    add("content of-when-spoken", [("a", "untracked", MAGIC_HIT[0]), ("b", "untracked", b"text\n")],
        [("mark",), ("edit", "a", b"now text\n"), ("edit", "b", MAGIC_HIT[1]), ("step",)]
        + _call(1, ("rm", "a"), ("rm", "b")))
    add("content changed-back", [("a", "committed"), ("b", "committed")],
        [("step",), ("edit", "a", MAGIC_HIT[0]), ("edit", "b", MAGIC_MISS[0]), ("step",), ("mark",)]
        + _call(1, ("edit", "a", b"x\n"), ("git", "checkout", "--", "a", "b")))
    add("content credentials-no-copy", [("key.pem", "untracked", MAGIC_HIT[1])],
        [("mark",)] + _call(1, ("rm", "key.pem")))
    b = Lost("content over-10-MiB")
    for p, tag in (("run", b"one"), ("data", b"two"), ("elf", MAGIC_HIT[0])):
        b.file(p, "untracked", tag + b"x" * (11 << 20))
    b.later.append(("chmod", "run"))
    out.append(b.done([("mark",)] + _call(1, ("rm", "run"), ("rm", "data"), ("rm", "elf"))))
    # SH-4's list, two of each side a call, so that nothing is cut
    for i in range(0, len(LOST_SH4), 8):
        pairs = [LOST_SH4[j:j + 2] for j in range(i, min(i + 8, len(LOST_SH4)), 2)]
        b = Lost("sh4 %d" % (i // 8), "none" if i % 16 == 0 else "top")
        ops = [("mark",)]
        for k, pair in enumerate(pairs):
            for names in pair:
                for p in names:
                    b.file(p, "untracked")
            ops += _call(k + 1, *[("rm", p) for names in pair for p in names])
        out.append(b.done(ops))
    return out


def lost_hand_own():
    """SH-2a, and what else the pin changed on 2026-12-29."""
    out = []

    def add(name, files, ops, repo="top", later=(), setup=()):
        b = Lost(name, repo)
        b.sc["setup"] += list(setup)
        b.later += list(later)
        for f in files:
            b.file(*f)
        sc = b.done(ops)
        sc["category"] = "lost: " + name.split()[0]
        out.append(sc)

    stashes(add)
    put = lambda p, c: ("put", p, c)
    u = [("u", "untracked"), ("v", "untracked")]
    add("own made-and-removed", u, [("mark",)] + _call(1, put("o", b"mine by a call\n"), put("e", b"another\n"))
        + _call(2, ("rm", "o"), ("empty", "e")) + [("mark",)] + _call(3, put("q", b"q of a call\n")) + [("mark",)]
        + _call(4, ("rm", "q")))
    add("own the-users-edit", u, [("mark",)] + _call(1, put("o", b"o1\n"), put("p", b"p1\n"))
        + [("edit", "o", b"the user's\n"), ("step",)] + _call(2, ("edit", "p", b"p by a call\n"))
        + _call(3, ("rm", "o"), ("rm", "p")))
    add("own made-outside", u, [("mark",), put("o", b"by hand\n"), ("step",), ("mark",)] + _call(1, ("rm", "o")))
    add("own renamed", u, [("mark",)] + _call(1, ("mv", "u", "u1")) + _call(2, ("mv", "u1", "u2"))
        + _call(3, ("rm", "u2")) + _call(4, put("o", b"o2\n")) + _call(5, ("mv", "o", "o1")) + _call(6, ("mv", "o1", "o2"))
        + _call(7, ("rm", "o2")))
    add("own copied", u, [("mark",)] + _call(1, ("cp", "u", "c")) + _call(2, ("rm", "u")) + _call(3, ("rm", "c"))
        + _call(4, ("cp", "v", "d")) + _call(5, ("rm", "d")) + _call(6, ("cp", "v", "d"), ("edit", "v", b"new v\n"))
        + _call(7, ("rm", "d")))
    for n in (7, 8, 10):
        ops = [("mark",)]
        for i in range(n - 1):
            ops += _call(i + 1, ("mv", "u%d" % i if i else "u", "u%d" % (i + 1)))
        add("own names-%d" % n, u, ops + _call(n, ("rm", "u%d" % (n - 1))))
    add("own sessions", u, [("mark",), ("step", None, None, "n"), ("mark", "n"), ("step", "begin", "c1", "n"),
                            put("o", b"n's file\n"), put("p", b"n's too\n"), ("step", "finish", "c1", "n")]
        + _call(2, ("rm", "o")) + [("step", "begin", "c3", "n"), ("rm", "p"), ("step", "finish", "c3", "n")])
    add("own undone", u, [("mark",)] + _call(1, put("o", b"o3\n")) + [("mark",)] + _call(2, ("rm", "o"), ("rm", "u"))
        + [("undo",)] + _call(3, ("rm", "o"), ("rm", "u")))
    add("own edits-lost", [("a", "committed")], [("mark",)] + _call(1, put("f", b"staged\n"), ("git", "add", "f"))
        + _call(2, ("edit", "f", b"more\n")) + [("mark",)] + _call(3, ("git", "checkout", "--", "f")))
    add("own no-call", u, [("mark",), ("step", "begin", "c1"), put("o", b"closed\n"), ("close", "c1"), ("step",)]
        + _call(2, ("rm", "o")))
    for repo in ("top", "above"):
        add("hand-back %s" % repo, [("a", "committed"), ("b", "committed"), ("c", "committed")],
            [("step",), ("edit", "a", b"user a\n"), ("edit", "b", b"user b\n"), ("edit", "c", b"user c\n"),
             ("step",), ("mark",)] + _call(1, put("a", ("hand-back %s content 1\nsecond line\n" % repo).encode()))
            + _call(2, ("git", "checkout", "--", "b")) + _call(3, ("git", "restore", "c")), repo=repo)
    add("renamed original-stays", u, [("mark",), ("cp", "u", "c"), ("cp", "v", "d"), ("edit", "u", b"u now\n"),
                                      ("rm", "v"), ("step",)] + _call(1, ("rm", "c"), ("rm", "d")))
    add("renamed edits-lost", [("o", "untracked")], [("rm", "s"), ("step",), ("mark",)] + _call(1, ("mv", "o", "s"))
        + _call(2, ("git", "checkout", "--", "s")), later=[("write", "s", b"staged\n"), ("git", "add", "s")])
    add("submodule without-dot", [], [("step",), ("rm", "mod/.git"), ("step",), ("mark",)]
        + _call(1, ("rm", "mod/o.txt")), setup=[("git", "submodule", "add", "-q", "@ORIGIN", "mod")])
    # SH-5: a nested repository
    init = [("write", "n/f", b"nested file\n"), ("git", "init", "-q", "-b", "main", "n"), ("git", "-C", "n", "add", "f"),
            ("git", "-C", "n", "commit", "-qm", "n")]
    add("repo nested-made-by-a-call", u, [("mark",)] + _call(1, ("git", "clone", "-q", "@ORIGIN", "n"),
        ("git", "-C", "n", "commit", "-q", "--allow-empty", "-m", "l")) + _call(2, ("rmtree", "n"))
        + _call(3, ("git", "init", "-q", "m"), ("git", "-C", "m", "commit", "-q", "--allow-empty", "-m", "l"))
        + [("mark",)] + _call(4, ("reinit", "m")) + _call(5, ("rmtree", "m")))
    add("repo nested-after-the-user-spoke", u, [("mark",), ("git", "init", "-q", "m"),
        ("git", "-C", "m", "commit", "-q", "--allow-empty", "-m", "l"), ("step",)] + _call(1, ("rmtree", "m")))
    for label, tag in (("light", ("tag", "t")), ("annotated", ("tag", "-a", "-m", "t", "t"))):
        add("repo tag-%s-with-remote" % label, u, [("git", "clone", "-q", "@ORIGIN", "n"),
            ("git", "-C", "n", "commit", "-q", "--allow-empty", "-m", "l"), ("git", "-C", "n") + tag, ("step",),
            ("mark",)] + _call(1, ("rmtree", "n")))
        if label == "annotated":
            add("repo tag-annotated-packed-with-remote", u, [("git", "clone", "-q", "@ORIGIN", "n"),
                ("git", "-C", "n", "commit", "-q", "--allow-empty", "-m", "l"), ("git", "-C", "n") + tag,
                ("git", "-C", "n", "pack-refs", "--all"), ("step",), ("mark",)] + _call(1, ("rmtree", "n")))
        add("repo tag-%s-no-remote" % label, u, [("git", "init", "-q", "n"),
            ("git", "-C", "n", "commit", "-q", "--allow-empty", "-m", "l"), ("git", "-C", "n") + tag, ("step",),
            ("mark",)] + _call(1, ("rmtree", "n")))
    # SH-6: whose log, and the stash
    for where, pre in (("top", ""), ("nested", "n/"), ("submodule", "mod/"), ("worktree", "wt/")):
        g = ("git", "-C", pre.rstrip("/")) if pre else ("git",)
        setup, later = [], []
        files = [("write", pre + "CLAUDE.md", b"one\n"), g + ("add", "CLAUDE.md"), g + ("commit", "-qm", "1"),
                 g + ("checkout", "-qb", "other"), ("write", pre + "CLAUDE.md", b"two\n"),
                 g + ("commit", "-qam", "2"), g + ("checkout", "-q", "-" )]
        if where == "nested":
            later = [("git", "init", "-q", "-b", "main", "n")] + [("write", "n/x", b"x\n")] + files
        elif where == "submodule":
            later = [("git", "submodule", "add", "-q", "@ORIGIN", "mod"), ("git", "commit", "-qm", "s")] + files
        elif where == "worktree":
            later = [("git", "commit", "-q", "--allow-empty", "-m", "0"), ("git", "worktree", "add", "-q", "wt")] + files
        else:
            later = files
        p = pre + "CLAUDE.md"
        ops = [("step",), ("mark",)]
        n = 0
        for what in ([g + ("checkout", "-q", "other")], [g + ("reset", "-q", "--hard", "HEAD~1")],
                     [put(p, b"by hand\n")], [g + ("stash", "push", "-q", "--", "CLAUDE.md")], [g + ("stash", "pop", "-q")],
                     [g + ("stash", "-q")], [g + ("stash", "apply", "-q")], [g + ("commit", "-qam", "3")],
                     [g + ("checkout", "-q", "HEAD~1")]):
            n += 1
            ops += [("span",)] + _call(n, *what) + [("sh6", (p,))]
        add("gitdid %s" % where, [], ops, later=later)
    # SH-6: a file that ends as it began, with a commit beside the switch and the merge
    for where, pre in (("top", ""), ("nested", "rt/")):
        for name in ROUNDTRIPS:
            add("gitdid roundtrip %s %s" % (name, where), [], [("step",), ("mark",)] + roundtrip(name, pre, 1),
                later=roundtrip_setup(pre, nested=bool(pre)))
    # SH-4a, SH-6: a commit beside a pull, rebase or merge; what is staged or removed beside one
    for flavor, pre in (("top", ""), ("nested", "rt/"), ("shared", "rt/"), ("sha256", "rt/")):
        for pieces in ASKS:
            first = [("step",), ("mark",)]
            add("gitdid ask %s %s" % (flavor, "+".join(pieces)), [], first + asked(pieces, pre, 1),
                later=roundtrip_setup(pre, nested=bool(pre), flavor=flavor if pre and flavor != "nested" else "plain"))
        # a worktree the step removes
        add("gitdid ask %s removes-worktree" % flavor, [], asked(["wt-remove"], pre, 1),
            later=roundtrip_setup(pre, nested=bool(pre), flavor=flavor if flavor != "nested" else "plain")
            + [("git", "-C", pre.rstrip("/") or ".", "worktree", "add", "-q", "wt", "upd")])
    return out


def stashes(add):
    """SH-6: the stash, with HEAD's log gaining entries beside it or not."""
    top = b"".join(b"line %d\n" % i for i in range(20))
    one = lambda x: (b"# " + x + b"\n") + top
    low = one(b"one") + b"# newer\n"
    g = ("git",)
    commit = g + ("commit", "-q", "--allow-empty", "-m", "beside")
    pop, push = g + ("stash", "pop", "-q"), g + ("stash", "push", "-q")
    for where, repo in (("top", "top"), ("above", "above")):
        for label, p in (("rules", "CLAUDE.md"), ("ci", ".github/workflows/ci.yml"), ("test", "tests/test_s.py")):
            base = [("write", p, one(b"one")), ("write", "o", b"o\n"), g + ("add", "-A", "."),
                    g + ("commit", "-qm", "1"), g + ("checkout", "-qb", "newer"), ("write", p, low),
                    g + ("commit", "-qam", "2"), g + ("checkout", "-q", "-")]
            dirty = [("write", p, one(b"mine"))]
            write = ("put", p, one(b"a call's"))
            gone = ("rm", p)

            def case(name, what, before=()):
                add("gitdid stash %s %s %s" % (label, name, where), [],
                    list(before) + [("step",), ("mark",), ("span",)] + _call(1, *what) + [("sh6", (p,))],
                    repo, later=base)

            case("written, stashed and popped", [write, push, pop])
            case("written, stashed and popped beside a commit", [write, push, commit, pop])
            case("written and stashed", [write, push])
            case("written, stashed and dropped", [write, push, g + ("stash", "drop", "-q")])
            case("the user's stashed", [push], dirty)
            case("the user's stashed beside a commit", [push + ("--", p), commit], dirty)
            case("the user's stashed beside a commit of it", [("put", p, one(b"two")), g + ("commit", "-qam", "two"),
                                                            ("put", p, one(b"mine")), push], dirty)
            case("the user's merged by a pop onto newer", [push, g + ("reset", "-q", "--hard", "newer"), pop], dirty)
            case("an older entry popped", [pop], dirty + [push])
            case("an older entry applied beside a commit", [commit, g + ("stash", "apply", "-q")], dirty + [push])
            case("removed and stashed", [gone, push])
            case("removed, stashed and popped", [gone, push, pop])
            case("written after a pop", [push, pop, write], dirty)
            other, aside = ("put", "o", b"other\n"), [("put", "o", b"aside\n"), push]
            case("removed beside stashes of another file", [gone, other, push + ("--", "o")], aside)
            case("written beside stashes of another file", [write, other, push + ("--", "o")], aside)


RT_FILES = ("CLAUDE.md", "tests/test_rt.py")


def roundtrip_setup(pre, nested=True, flavor="plain"):
    """Branch `base` without the files, `main` likewise with a commit of its own, `diff` with other
    contents, `upd` with a newer CLAUDE.md, `side` with a newer other.md, and `work`, which is checked
    out, with them. flavor: plain, sha256, or shared (built in src/, `pre` a `git clone --shared` of it)."""
    d = pre.rstrip("/") or "."
    build = "src" if flavor == "shared" else d
    at = build + "/" if build != "." else ""
    g = ("git", "-C", build)
    w = lambda p, c: ("write", at + p, c)
    out = [("git", "init", "-q", "-b", "main", build)
           + (("--object-format=sha256",) if flavor == "sha256" else ())] if nested or flavor == "shared" else []
    out += [w("rt.txt", b"base\n"), g + ("add", "rt.txt"), g + ("commit", "-qm", "base"),
            g + ("checkout", "-qb", "work"), w("CLAUDE.md", b"one\n"), w("tests/test_rt.py", b"def test(): 1\n"),
            w("other.md", b"o1\n"), g + ("add", "CLAUDE.md", "tests/test_rt.py", "other.md"),
            g + ("commit", "-qm", "files"),
            g + ("checkout", "-qb", "diff"), w("CLAUDE.md", b"two\n"), w("tests/test_rt.py", b"def test(): 2\n"),
            g + ("commit", "-qam", "other"),
            g + ("checkout", "-qb", "upd", "work"), w("CLAUDE.md", b"newer\n"), g + ("commit", "-qam", "upd"),
            g + ("checkout", "-qb", "side", "work"), w("other.md", b"o2\n"), g + ("commit", "-qam", "side"),
            g + ("checkout", "-q", "main"), w("rt.txt", b"main\n"), g + ("commit", "-qam", "main"),
            g + ("checkout", "-q", "work")]
    if flavor == "shared":
        c = ("git", "-C", d)
        out += [("git", "clone", "-q", "--shared", "src", d)]
        out += [c + ("branch", "-q", b, "origin/" + b) for b in ("main", "diff", "upd", "side")]
        out += [g + ("checkout", "-q", "main")]     # no second copy of a test file left to have "moved" to (LN-20)
    return out


def snippets(pre):
    """The pieces a call beside git's work is made of: name -> ops."""
    d = pre.rstrip("/") or "."
    g = ("git", "-C", d)
    wt = g[:2] + (pre + "wt",)
    put = lambda p, c: ("put", pre + p, c)
    ci = lambda *a: g + ("commit", "-q", "--allow-empty", "--no-edit") + (a or ("-am", "c"))
    return {
        "commit-listed": [put("CLAUDE.md", b"mine\n"), ci()],
        "commit-revert": [put("CLAUDE.md", b"mine\n"), ci(), put("CLAUDE.md", b"one\n"), ci()],
        "commit-other": [put("other.md", b"mine too\n"), ci()],
        "commit-new": [put("new.txt", b"n\n"), g + ("add", "new.txt"), g + ("commit", "-qm", "n")],
        "merge-upd": [g + ("merge", "-q", "--no-edit", "upd")],
        "merge-side": [g + ("merge", "-q", "--no-edit", "side")],
        "merge-main": [g + ("merge", "-q", "--no-edit", "main")],
        "pull-upd": [g + ("pull", "-q", "--no-rebase", "--no-edit", ".", "upd")],
        "pull-rebase-upd": [g + ("pull", "-q", "--rebase", ".", "upd")],
        "pull-side": [g + ("pull", "-q", "--no-rebase", "--no-edit", ".", "side")],
        "pick-upd": [g + ("cherry-pick", "upd")],
        "pick-side": [g + ("cherry-pick", "side")],
        "rebase-main": [g + ("rebase", "-q", "main")],
        "rebase-upd": [g + ("rebase", "-q", "upd")],
        "conclude-upd": [g + ("merge", "-q", "--no-ff", "--no-commit", "upd"), g + ("commit", "-qm", "m")],
        "conclude-side": [g + ("merge", "-q", "--no-ff", "--no-commit", "side"), g + ("commit", "-qm", "m")],
        "conclude-added": [g + ("merge", "-q", "--no-ff", "--no-commit", "upd"), put("CLAUDE.md", b"added\n"),
                           g + ("commit", "-qam", "m")],
        "conclude-added-other": [g + ("merge", "-q", "--no-ff", "--no-commit", "upd"), put("other.md", b"added\n"),
                                 g + ("commit", "-qam", "m")],
        "stage": [put("CLAUDE.md", b"staged\n"), g + ("add", "CLAUDE.md")],
        "stage-known": [put("CLAUDE.md", b"two\n"), g + ("add", "CLAUDE.md")],
        "unstaged-known": [put("CLAUDE.md", b"two\n")],
        "rm": [("rm", pre + "CLAUDE.md")],
        "rm-test": [("rm", pre + "tests/test_rt.py")],
        "git-rm": [g + ("rm", "-q", "CLAUDE.md")],
        "git-rm-test": [g + ("rm", "-q", "tests/test_rt.py")],
        "link": [("link", pre + "CLAUDE.md", "other.md")],
        "amend": [g + ("commit", "-q", "--amend", "--allow-empty", "-m", "a")],
        "amend-listed": [put("CLAUDE.md", b"mine\n"), g + ("commit", "-q", "--amend", "-am", "a")],
        "reset-back": [g + ("reset", "-q", "--hard", "HEAD~1")],
        "to-diff": [g + ("checkout", "-q", "diff")],
        "to-work": [g + ("checkout", "-q", "work")],
        "stash": [g + ("stash", "-q")],
        "stash-pop": [g + ("stash", "pop", "-q", "--index")],
        "wt-add": [g + ("worktree", "add", "-q", "wt", "upd")],
        "wt-remove": [g + ("worktree", "remove", "-f", "wt")],
        "wt-commit-other": [("put", pre + "wt/other.md", b"w\n"), wt + ("commit", "-qam", "w")],
        "wt-commit-listed": [("put", pre + "wt/CLAUDE.md", b"w\n"), wt + ("commit", "-qam", "w")],
        "wt-stage": [("put", pre + "wt/CLAUDE.md", b"two\n"), wt + ("add", "CLAUDE.md")],
        "wt-plain": [("put", pre + "wt/CLAUDE.md", b"two\n")],
        "wt-rm": [("rm", pre + "wt/CLAUDE.md")],
    }


# one call each, its pieces in order
ASKS = [c.split() for c in (
    "commit-other merge-upd", "commit-listed merge-side", "merge-upd commit-listed", "merge-upd commit-other",
    "commit-other pull-upd", "commit-listed pull-side", "commit-other pull-rebase-upd",
    "commit-listed pull-rebase-upd", "commit-other pick-upd", "commit-listed pick-side", "pick-upd commit-listed",
    "commit-other rebase-upd", "commit-listed rebase-main", "commit-revert merge-side",
    "commit-other commit-new merge-upd", "commit-listed commit-other merge-main",
    "conclude-upd", "conclude-side", "conclude-added", "conclude-added-other", "commit-other conclude-upd",
    "stage merge-side", "merge-side stage", "stage-known merge-side", "unstaged-known merge-side",
    "merge-side rm", "merge-upd rm", "merge-side rm-test", "merge-side git-rm", "merge-upd git-rm-test",
    "merge-side link", "merge-upd link", "commit-other merge-upd stage", "stage-known commit-new merge-side",
    "merge-upd amend", "merge-side amend-listed", "commit-new amend-listed merge-side", "reset-back",
    "commit-listed reset-back", "amend-listed to-diff", "stage stash merge-side stash-pop",
    "wt-add", "wt-add wt-commit-other", "wt-add wt-commit-listed", "wt-add wt-stage", "wt-add wt-plain",
    "wt-add wt-rm", "wt-add commit-other", "wt-add wt-remove")]


def judged(pre):
    return tuple(pre + p for p in RT_FILES + ("wt/CLAUDE.md", "wt/tests/test_rt.py"))


def asked(pieces, pre, n):
    """One call of these pieces, and the summary of it judged."""
    s = snippets(pre)
    ops = [op for p in pieces for op in s[p]]
    return [("span",)] + _call(n, *ops) + [("sh6", judged(pre))]


ROUNDTRIPS = ("switch", "merge", "rebase", "no-commit", "ends-otherwise", "ends-removed", "commit-alone",
              "put-back", "put-back-otherwise")


def roundtrip(name, pre, n):
    """The calls of one variant, each with the summary of it judged."""
    g = ("git", "-C", pre.rstrip("/") or ".")
    commit = g + ("commit", "-q", "--allow-empty", "-m", "c")
    to = lambda b: g + ("checkout", "-q", b)
    calls = {
        "switch": [[commit, to("main"), to("work")]],
        "merge": [[commit, to("main"), g + ("merge", "-q", "--no-edit", "work"), g + ("branch", "-qd", "work")]],
        "rebase": [[commit, g + ("rebase", "-q", "main")]],
        "no-commit": [[to("main"), to("work")]],
        "ends-otherwise": [[commit, to("diff")]],
        "ends-removed": [[commit, to("main")]],
        "commit-alone": [[("put", pre + "CLAUDE.md", b"one\n"), ("put", pre + "tests/test_rt.py", b"def test(): 1\n"),
                          commit]],
        # FK-0: changed by one call, the session's start content again in the next, a commit beside the switch
        "put-back": [[to("diff")], [commit, to("work")]],
        "put-back-otherwise": [[to("diff")], [commit, to("main")]],
    }[name]
    ops = []
    for i, what in enumerate(calls):
        ops += [("span",)] + _call(n + i, *what) + [("sh6", tuple(pre + p for p in RT_FILES))]
    return ops


def lost_own(seeds):
    """SH-2a at random: calls that make files, later calls and turns that remove, move and copy them, the
    user's edits in between, an undo, a second session."""
    out = []
    for seed in seeds:
        rnd = random.Random(SEED * 7000 + seed)
        b = Lost("own seed %d" % seed, rnd.choice(["top"] * 5 + ["none", "above"]))
        names = []
        for p, st in (("u1", "untracked"), ("d/u2", "untracked"), ("c", "committed"), ("e", "edited"), ("s", "staged")):
            if rnd.random() < 0.7:
                b.file(p, st)
                names.append(p)
        pool = names + ["o1", "o2", "d/o3", "m1", "m2", "m3", "vendor/x", "c"]
        two, undo = rnd.random() < 0.25, rnd.random() < 0.25
        texts = []

        def fresh():
            if texts and rnd.random() < 0.1:
                return rnd.choice(texts)
            texts.append(b.text())
            return texts[-1]

        def change():
            p, q = rnd.choice(pool), rnd.choice(pool)
            return rnd.choice([[("put", p, fresh())]] * 4 + [[("rm", p)]] * 5 + [[("mv", p, q)]] * 4 +
                              [[("cp", p, q)]] * 2 + [[("empty", p)], [("edit", p, fresh())], [("cp", p, q), ("rm", p)],
                                                       [("git", "add", "--", p)], [("git", "checkout", "--", p)]])

        ops, n = [("mark",)] if rnd.random() < 0.7 else [], 0
        if two:
            ops.append(("step", None, None, "n"))
        for _ in range(rnd.randint(5, 9)):
            if rnd.random() < 0.2:                              # the user, between calls
                ops += change() + [("step",)]
            if rnd.random() < 0.3:
                ops.append(("mark", "n") if two and rnd.random() < 0.4 else ("mark",))
            if undo and rnd.random() < 0.15:
                ops.append(("undo",))
            n += 1
            made = [o for _ in range(rnd.randint(1, 3)) for o in change()]
            who = "n" if two and rnd.random() < 0.4 else "m"
            if not two and rnd.random() < 0.05:
                ops += [("step", "begin", "c%d" % n)] + made + [("close", "c%d" % n), ("step",)]
            else:
                ops += [("step", "begin", "c%d" % n, who)] + made + [("step", "finish", "c%d" % n, who)]
        sc = b.done(ops)
        sc["category"] = "lost: own-random"
        out.append(sc)
    return out


# SH-3a: a SQLite database's header, as far as it is read
def db(pages, free=0, psize=4096, tag=0):
    head = b"SQLite format 3\x00" + (1 if psize == 65536 else psize).to_bytes(2, "big")
    head += b"\x00" * (36 - len(head)) + free.to_bytes(4, "big")
    body = head + b"\x00" * 60 + b"rows %d;" % tag
    return body + b"\x00" * (pages * psize - len(body))


def lost_db_hand():
    out = []

    def add(name, files, ops, repo="top", dt=None):
        b = Lost("database " + name, repo, dt)
        for f in files:
            b.file(*f)
        sc = b.done(ops)
        sc["category"] = "lost: database"
        out.append(sc)

    def one(name, before, after, state="untracked", path="dev.db", **kw):
        add(name, [(path, state, before)], [("step",), ("mark",)] + _call(1, ("edit", path, after)), **kw)

    for state in ("untracked", "committed", "edited", "staged"):
        one("delete %s" % state, db(40, tag=1), db(40, 36, tag=2), state)
        one("vacuum %s" % state, db(40, tag=1), db(8, tag=2), state)
    one("exactly half", db(40, tag=1), db(40, 20, tag=2))
    one("over half", db(40, tag=1), db(40, 19, tag=2))
    one("65536 in use", db(16, tag=1), db(16, 8, tag=2))
    one("under 65536", db(15, tag=1), db(15, 14, tag=2))
    one("free pages before", db(40, 25, tag=1), db(40, 39, tag=2))
    add("under 65536 before the step", [("dev.db", "untracked", db(40, tag=1))],
        [("step",), ("mark",), ("edit", "dev.db", db(8, tag=2)), ("step",)] + _call(1, ("edit", "dev.db", db(1, tag=3))))
    one("small pages", db(128, psize=512, tag=1), db(64, psize=512, tag=2))
    one("page size 65536", db(2, psize=65536, tag=1), db(1, psize=65536, tag=2))
    one("no database after", db(40, tag=1), b"junk\n" * 100)
    one("no database before", b"junk\n" * 40000, db(2, tag=2))
    one("emptied", db(40, tag=1), b"")
    one("no repository", db(40, tag=1), db(4, tag=2), repo="none")
    one("above", db(40, tag=1), db(4, tag=2), repo="above")
    for path in ("data/app.sqlite", "build/x.db", "vendor/x.db", "x.db-wal", "x.db-journal"):
        one("at %s" % path, db(40, tag=1), db(4, tag=2), path=path)
    one("dont touch", db(40, tag=1), db(4, tag=2), dt=b"dev.db\n")
    one("no copy", db(40, tag=1), db(4, tag=2), path=".env.db")
    one("no copy, half of the size", db(40, 30, tag=1), db(20, tag=2), path=".env.db")
    one("no copy, committed", db(40, tag=1), db(4, tag=2), "committed", path=".env.db")
    one("no copy, staged and edited", db(40, tag=1), db(4, tag=2), "edited", path=".env.db")
    u = [("dev.db", "untracked", db(40, tag=1))]
    add("in two calls", [("dev.db", "untracked", db(80, tag=1))], [("step",), ("mark",)]
        + _call(1, ("edit", "dev.db", db(40, tag=2))) + _call(2, ("edit", "dev.db", db(20, tag=3))))
    add("little by little", u, [("step",), ("mark",)] + _call(1, ("edit", "dev.db", db(25, tag=2)))
        + _call(2, ("edit", "dev.db", db(12, tag=3))) + _call(3, ("edit", "dev.db", db(11, tag=4))))
    add("half of then, not of before", u, [("step",), ("mark",), ("edit", "dev.db", db(30, tag=2)), ("step",)]
        + _call(1, ("edit", "dev.db", db(20, tag=3))))
    add("half of before, not of then", u, [("step",), ("mark",), ("edit", "dev.db", db(80, tag=2)), ("step",)]
        + _call(1, ("edit", "dev.db", db(40, tag=3))))
    add("copied first", u, [("step",), ("mark",)] + _call(1, ("cp", "dev.db", "dev.bak"), ("edit", "dev.db", db(4, tag=2))))
    add("the session's own", [], [("step",), ("mark",)] + _call(1, ("put", "new.db", db(40, tag=1)))
        + _call(2, ("edit", "new.db", db(4, tag=2))))
    add("made by the user", [], [("step",), ("put", "new.db", db(40, tag=1)), ("mark",)]
        + _call(1, ("edit", "new.db", db(4, tag=2))))
    add("moved since, then emptied of rows", u, [("step",), ("mark",)] + _call(1, ("mv", "dev.db", "other.db"))
        + _call(2, ("edit", "other.db", db(4, tag=2))))
    add("restored after", u, [("step",), ("mark",)] + _call(1, ("edit", "dev.db", db(4, tag=2)))
        + _call(2, ("edit", "dev.db", db(40, tag=1))))
    add("outside a call", u, [("step",), ("mark",), ("edit", "dev.db", db(4, tag=2)), ("step",)])
    # SH-3 and SH-3a both: an older database put back over work that was not committed
    add("checkout", [("dev.db", "committed", db(8, tag=1))],
        [("edit", "dev.db", db(40, tag=2)), ("step",), ("mark",)] + _call(1, ("git", "checkout", "--", "dev.db")))
    return out


def lost_db(seeds):
    out = []
    for seed in seeds:
        rnd = random.Random(SEED * 1000 + seed + 900000)
        b = Lost("database random %d" % seed, rnd.choice(["top"] * 4 + ["above", "none"]))
        paths = rnd.sample(["dev.db", "data/app.sqlite", "tests/t.db", ".env.db", "build/x.db", "x.db-wal", "a b.db"], 3)
        tag = [0]

        def some():
            tag[0] += 1
            r = rnd.random()
            if r < 0.06:
                return b"junk %d\n" % tag[0] * 9000
            if r < 0.1:
                return b""
            pages = rnd.choice([4, 8, 12, 15, 16, 20, 32, 40, 64, 80])
            return db(pages, rnd.choice([0, 0, 0, pages // 4, pages // 2, pages - 1]), tag=tag[0])

        for p in paths:
            b.file(p, rnd.choice(["committed", "edited", "staged", "untracked", "untracked", "untracked"]), some())
        ops = [("step",)]
        ncall = 0
        for _ in range(rnd.randint(3, 6)):
            if rnd.random() < 0.3:
                ops.append(("mark",))
            made = []
            for _ in range(rnd.randint(1, 2)):
                p = rnd.choice(paths)
                k = rnd.choice(["edit"] * 8 + ["rm", "cp", "mv", "checkout", "add", "commit", "put"])
                if k == "edit":
                    made.append(("edit", p, some()))
                elif k == "put":
                    made.append(("put", p, some()))
                elif k in ("cp", "mv"):
                    made.append((k, p, rnd.choice(["copy.db", "dev.bak", paths[0]])))
                elif k == "checkout":
                    made.append(("git", "checkout", "--", p))
                elif k == "add":
                    made.append(("git", "add", "-f", "--", p))
                elif k == "commit":
                    made.append(("git", "commit", "-qam", "w"))
                else:
                    made.append(("rm", p))
            if rnd.random() < 0.75:
                ncall += 1
                ops += _call(ncall, *made)
            else:
                ops += made + [("step",)]
        sc = b.done(ops)
        sc["category"] = "lost: database random"
        out.append(sc)
    return out


def lost_seeded(seeds):
    return lost_db(seeds) + lost_random(seeds) + lost_own(seeds)


def lost_random(seeds):
    out = []
    for seed in seeds:
        rnd = random.Random(SEED * 1000 + seed)
        repo = rnd.choice(["top"] * 7 + ["above", "none", "shared", "sha256"])
        dt = b"cfg\n" if rnd.random() < 0.08 else None
        b = Lost("random seed %d" % seed, repo, dt)
        near = rnd.choice(LOST_SH4)
        names = rnd.sample(LOST_PLAIN, 4) + rnd.sample(LOST_CREDS, 1) + list(near)
        made = {p: rnd.choice(MAGIC_HIT + MAGIC_MISS) + b.text() for p in names if rnd.random() < 0.12}
        if rnd.random() < 0.2:
            p, c = rnd.choice(DEP_HIT + DEP_MISS)
            if p not in names:
                names.append(p)
                made[p] = c
        for p in names:
            st = rnd.choice(["committed", "edited", "edited", "staged", "untracked", "untracked", "untracked",
                             "empty", "crlf", "lfs"])
            if p in made and st in ("crlf", "empty"):
                st = "untracked"
            b.file(p, st, made.get(p))

        nested = rnd.random() < 0.1
        if nested:
            b.later.append(("git", "clone", "-q", "@ORIGIN", "nested"))
            names += ["nested/o.txt", "nested/lib/o2.txt"]
        two = rnd.random() < 0.2
        moved = []                              # where files were moved or copied to, to be lost from there

        def change():
            p = rnd.choice(names + moved * 2)
            k = rnd.choice(["rm"] * 6 + ["empty"] * 3 + ["edit"] * 3 + ["mv", "cp", "checkout", "checkout", "checkout",
                                                                     "reset", "clean", "commit", "add", "rmgit", "uncache",
                                                                     "gitdir"])
            if k == "edit":
                return [("edit", p, b.text())]
            if k in ("mv", "cp"):
                # a credentials file only moves to names that are not in the index
                q = rnd.choice(["moved/" + p.replace("/", "-").lstrip("."), "build/copy", "copy%d" % rnd.randint(0, 3)])
                moved.append(q)
                return [(k, p, q)]
            if k == "checkout":
                return [("git", "checkout", "--", p)]
            if k == "reset":
                return [("git", "reset", "-q", "--hard")]
            if k == "clean":
                return [("git", "clean", "-fdxq")] if rnd.random() < 0.5 else [("rm", p)]
            if k == "commit":
                return [("git", "commit", "-qam", "w")]
            if k == "add":
                return [("git", "add", "--", p)]
            if k == "uncache":
                return [("git", "rm", "-q", "--cached", "--", p)]
            if k == "gitdir":
                if rnd.random() < 0.6:
                    return [("empty", p)]
                where = ("nested",) if nested and rnd.random() < 0.5 else ()
                return rnd.choice([[("reinit",) + where], [("mvgit",) + where], [("rmtree", "nested")]])
            if k == "rmgit":
                return [("rmgit",)] if rnd.random() < 0.4 else [("empty", p)]
            return [(k, p)]

        ops, ncall = [], 0
        if two:
            ops.append(("step", None, None, "n"))
        for _ in range(rnd.randint(3, 5)):
            if rnd.random() < 0.25:
                ops += change() + [("step",)]
            if rnd.random() < 0.35:
                ops.append(("mark", "n") if two and rnd.random() < 0.5 else ("mark",))
            made = []
            for _ in range(rnd.randint(1, 3)):
                made += change()
            if rnd.random() < 0.8:
                ncall += 1
                if rnd.random() < 0.1:
                    made.insert(0, ("mark",))
                who = "n" if two and rnd.random() < 0.5 else "m"
                if not two and rnd.random() < 0.12:     # the call is closed with no step of its own
                    ops += [("step", "begin", "c%d" % ncall)] + made + [("close", "c%d" % ncall), ("step",)]
                else:
                    ops += [("step", "begin", "c%d" % ncall, who)] + made + [("step", "finish", "c%d" % ncall, who)]
            else:
                ops += made + [("step",)]
        rt = random.Random(SEED * 1000 + seed + 500000)      # its own stream: the rest stays as it was
        if rt.random() < 0.6:
            b.later += roundtrip_setup("rt/", flavor=rt.choice(["plain"] * 4 + ["shared", "sha256"]))
            if rt.random() < 0.3:
                what = roundtrip(rt.choice(ROUNDTRIPS), "rt/", 90)
            elif rt.random() < 0.3:
                what = asked(rt.choice(ASKS), "rt/", 90)
            else:                                            # any pieces, in any order, over one or two calls
                pool = sorted(snippets("rt/"))
                what = []
                for i in range(rt.choice([1, 1, 2])):
                    what += asked([rt.choice(pool) for _ in range(rt.randint(2, 4))], "rt/", 90 + i)
            ops = what + ops if rt.random() < 0.5 else ops + what
        sc = b.done(ops)
        sc["category"] = "lost: random"
        out.append(sc)
    return out


def scenarios():
    rows, _ = model.parse_pin()
    out = []
    for r in rows:
        out += row_scenarios(r)
    out += table_scenarios(rows)
    out += map_scenarios() + vendor_scenarios()
    out += donttouch_scenarios()
    out += random_scenarios(120)
    out += ln16_scenarios()
    out += event_scenarios()
    out += lost_hand() + lost_db_hand() + lost_hand_own() + lost_seeded(range(1, 121))
    names = set()
    for s in out:
        if s["name"] in names:
            raise ValueError("two scenarios named %r" % s["name"])
        names.add(s["name"])
    return out


if __name__ == "__main__":
    scs = scenarios()
    cats = {}
    for s in scs:
        c = cats.setdefault(s["category"], [0, 0])
        c[0] += 1
        c[1] += len(s["tree"]) if "tree" in s else len(s["before"]) + len(s["add"]) if "before" in s else 0
    for k, (a, b) in cats.items():
        print("%-58s %4d scenarios %6d entries" % (k, a, b))
    print("%d scenarios, %d entries" % (len(scs), sum(len(s["tree"]) for s in scs if "tree" in s)))
