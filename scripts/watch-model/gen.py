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
        if ex.startswith("**/*"):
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


def scenarios():
    rows, _ = model.parse_pin()
    out = []
    for r in rows:
        out += row_scenarios(r)
    out += table_scenarios(rows)
    out += donttouch_scenarios()
    out += random_scenarios(120)
    out += ln16_scenarios()
    out += event_scenarios()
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
