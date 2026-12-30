#!/usr/bin/env python3
"""watch-model: an independent model of one part of test/expect/watch-v1.md.

FK-0c (a file, or edits, that git does not have, gone: test/expect/watch-show.md SH-2 to SH-5) is
modelled by lost() at the end.

The question it answers: which list does a current entry of a watched directory fall under, and
at what level. Written from the pin's words alone (WD-1 to WD-4, FK's order of kinds, BR-L1,
BR-L2, BR-L4, BR-L5, BR-L6, the BR table, DT-1 to DT-4); no matcher was read or copied. The
built-in rows and the order of kinds are parsed out of the pin's own tables at run time.

Out of scope: BR-L3 (not in a new directory) depends on a change between two steps, not on a
current entry, so it is parsed and ignored. FK-4, FK-9 to FK-12 likewise are about changes.

Readings taken where the pin leaves a choice are marked "READING n" and listed in READINGS.

LN-16 (a large addition under one directory says so, and names the exclude) is modelled by
ln16() at the end: from the step's two trees, the changes and the lists, the words a step's line
must end in, or that it says nothing. Written from the pin's LN-16, LN-7 and CV-3 and the escaping
paragraph of docs/cli.md; no implementation was read.

Paths and patterns are bytes. A tree is a dict {path bytes: type}, type one of 'd' (directory),
'f' (regular file), 'l' (symlink).
"""

import os
import json
import subprocess
import sys
import re

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
PIN = os.path.join(REPO, "test", "expect", "watch-v1.md")

DONTTOUCH = b".belay-donttouch"
DONTTOUCH_KIND = "don't-touch"
DEPENDENCY_NAMES = (b"node_modules", b"site-packages")

MAX_FILE = 64 * 1024
MAX_PATTERNS = 256
MAX_PATTERN_BYTES = 4096
MAX_DOUBLE_STARS = 4

READINGS = {
    1: "BR-L1: a row with 'not a directory' never covers below a match; it applies only to an "
       "entry that itself matches and is not a directory. A symlink is not a directory.",
    2: "BR-L2: the names node_modules and site-packages are compared as bytes (case-sensitive), "
       "although the row itself is matched case-insensitively (WD-4 speaks of the row only).",
    3: "BR-L2: 'at or below a directory named': tested on the entry's own path; the entry itself "
       "counts as 'at' only when it is a directory.",
    4: "BR-L4: the exception is matched against the whole path from the top, case-sensitively, "
       "with WD-2 ('or lies below its match'), so `proj.sample/.git/hooks/pre-commit` is excepted.",
    5: "First row wins among the rows that APPLY: a row its limit switches off does not stop a "
       "later row (`.env/key.pem` is credentials by BR-83; `.claude/worktrees/x/CLAUDE.md` is "
       "agent rules by BR-19).",
    6: "FK-1: `.belay-donttouch` at the top is don't-touch whatever its type and whether or not "
       "its content is valid; nothing below it (were it a directory) is covered by that clause.",
    7: "DT-2: no trimming. A blank line is an empty line; a line of spaces is a pattern; `#` is a "
       "comment only as the line's first byte.",
    8: "DT-3: a comment line is not a pattern and is not validated (a control byte other than "
       "NUL in a comment does not make the file invalid). A NUL is not a reading: DT-3 as "
       "amended says a file holding one anywhere, a comment included, cannot be read.",
    9: "DT-3: 'a control byte other than NUL' is 0x01-0x1f and 0x7f; bytes >= 0x80 are ordinary.",
    10: "DT-4: 'at most four `**`' counts components that are exactly `**`; `a**b` is two `*` "
        "inside a component and counts for nothing.",
    11: "DT-4: 256 counts patterns, not lines; comments and blank lines are free. Every DT-4 "
        "overrun (also a pattern past 4,096 bytes, although PS-P1 has that bound too) is 'the "
        "limit passed', not 'line N is not a pattern'.",
    12: "DT-1/DT-6: a `.belay-donttouch` that is not a regular file has no stored copy, so it "
        "'cannot be read'; the list in force is then empty.",
    13: "BR-L5 for a current entry: level 'note' (the interface's rule: note for 'noted' and "
        "'noted when modified').",
    14: "A pattern's lines are split on LF only; a final line needs no LF.",
    16: "DT-3/DT-4: a file that both holds a NUL and passes a limit of DT-4 (or has an invalid "
        "line) cannot be read: with no stored copy there is nothing to measure or to number. "
        "The pin does not order the two; no scenario rests on it.",
    17: "LN-16: `more than half of them` is of ALL the step's added entries (a new directory's own "
        "entry, and added entries under other directories, included): below(D) * 2 > added. "
        "Entries below an excluded path are not added (not compared) and are not in the total.",
    18: "LN-16: no fallback. D is the deepest directory meeting both bounds; when a suppression "
        "applies to D nothing is said, a shallower directory is not named instead.",
    19: "LN-16: CV-3 for the top itself (D = the watched directory, shown `.`): the top is an "
        "ancestor of everything a row could match, so an exclude of it is flagged: nothing is said.",
    20: "LN-16: `flagged or noted something below D` is any change of the step (added, removed, "
        "modified, a file replaced by a symlink, a privilege change) whose entry is under D, D's own "
        "entry not included. A current-entry classification (READING 13) stands for it; the "
        "scenarios avoid BR-L3 (a new directory), and ln16() refuses one that depends on it.",
    21: "LN-16: an ASCII name over 80 characters (after escaping) is cut in its middle with `…` "
        "before the colon; the pin does not say where, so only that the shown name starts and ends "
        "as the escaped name does, and holds the `…`, is compared. The command keeps D whole.",
    22: "LN-7 escaping, for the bytes this model decides: a backslash is `\\\\`, a control byte "
        "0x01-0x1f or 0x7f and a byte that is not UTF-8 is `\\xNN`. A valid non-ASCII character "
        "that docs/cli.md says is escaped (a control, a format or bidi character) is escaped as "
        "some `\\xNN` run: the model knows only that it is (words end at `added`), not its form.",
    23: "BR-20's `except .claude/*.lock` is BR-L4's exception like the row's others, so it covers what "
        "lies below its match too: a directory `.claude/x.lock/` and what is in it are no match, "
        "although SH-7 speaks of a `.lock` file directly in `.claude/`.",
    24: "SH-3: `from one git does not have` is the content of when the user last spoke (SH-2's, `the "
        "same`), not the content before the step. An agent's own uncommitted edit of a file that was "
        "committed when the user spoke, checked out again, is not named.",
    26: "SH-2: `the step leaves removed` is the step's diff having the path removed, whatever it held "
        "before the step (a file already emptied by an earlier step, then removed, is named). "
        "`emptied` needs a step that changed it to 0 bytes.",
    32: "SH-4: a Mach-O mark `either way round` is its four bytes in either order (feedface: fe ed fa "
        "ce or ce fa ed fe); the marks are compared at the file's first byte.",
    28: "SH-4: the directory names and the suffixes are compared as bytes, case-sensitively. `below a "
        "directory named` is a directory above the file, so a file named `build` is not left out; "
        "`target` needs no CACHEDIR.TAG here; a file named `x.egg-info`, `x.dSYM` or `cmake-build-x` is "
        "not left out.",
    33: "SH-2, `the newest prompt marker ... among those of the sessions with a call open`: the newest "
        "is the one at the latest checkpoint, a session with no marker counting with its start's.",
    36: "SH-4a, `its .git ... was made anew (SH-5)`: HEAD's log is gone or begins again, whatever "
        "became of the commit it named, which SH-5 asks only for `replaced`.",
    38: "SH-2a, `since the sessions ... began`: the steps after the start checkpoint of the first of them "
        "to begin. A call closed with no step of its own is not `open` in the step that follows.",
    40: "SH-4a, `in the index or in HEAD's commit now, by git's answer`: where git gives no answer "
        "neither is asked, only the index of before the step",
    41: "SH-6, `no other entry changed the path`: the others are the entries whose first word is not "
        "one of the list; a `commit (merge)` is one, though it also counts as `one at least`",
    42: "SH-6, `a file that ends as it began ... is git's with one such entry among them`: HEAD's "
        "commit is not asked of it",
    43: "SH-6, `what it has at it`: the object's name, not its mode",
    45: "BR-L7: a symbolic link of the name cannot be read as the file it is, so the row applies to it",
    46: "SH-3a, a content of before with no copy: whether it was a database is not asked",
    39: "SH-2a: where several files of before had the content and are gone, it is the session's own only "
        "when each of them is.",
    31: "SH-3: `The same, for a file the step leaves modified` takes SH-2's `Not one that moved` with "
        "it: edits that are at another path after the step are not lost.",
    15: "The watched directory itself is an entry (belay lists it as `.`; taken after the first "
        "run, the pin does not say). Its path relative to the top has no component, so by PS-P2 "
        "only a pattern whose every component is `**` matches it; `*`, `.*` and `*.` do not: `.` "
        "is not a name it has. A pattern that matches a directory below covers nothing above.",
    68: "SH-12a's table, `a word is letters, digits and _`: ASCII ones; any other byte ends a word.",
    70: "SH-6, `one of the last 16 entries ... will do in HEAD's place`: it has at the path what is there (or "
        "its third parent has), of a removed path nothing; `a file may be git's merge of two ... that git has "
        "the content is enough`: `such an entry` counts when the stash's log "
        "changed",
    69: "BR-L8, `nested deeper than 1,000`: arrays and objects, the outermost 1, of a file that is JSON.",
}


# --------------------------------------------------------------------------- the pin's tables

class Row(object):
    __slots__ = ("id", "num", "kind", "label", "pattern", "limits_text", "not_dir", "not_dep",
                 "not_new_dir", "excepts", "noted_modified", "noted", "only_code", "comps", "fcomps",
                 "except_comps", "only_install")

    def note(self):
        return self.noted or self.noted_modified


def _cells(line):
    return [c.strip() for c in line.strip().strip("|").split("|")]


def _unquote(s):
    s = s.strip()
    if len(s) >= 2 and s[0] == "`" and s[-1] == "`":
        return s[1:-1]
    return s


def parse_pin(text=None):
    """(rows, kinds): the BR rows in the table's order, and FK's kinds in FK's order."""
    if text is None:
        with open(PIN, "r", encoding="utf-8") as f:
            text = f.read()
    rows, kinds = [], []
    for line in text.split("\n"):
        m = re.match(r"^\| (BR|FK)-(\d+[a-z]?) \|", line)
        if not m:
            continue
        c = _cells(line)
        if m.group(1) == "FK":
            kinds.append(c[1])
            continue
        if len(c) != 6:
            raise ValueError("BR row with %d cells: %s" % (len(c), line))
        r = Row()
        r.id, r.num, r.kind, r.label = c[0], int(m.group(2)), c[1], c[2]
        r.pattern = _unquote(c[3])
        r.limits_text = c[4]
        r.not_dir = r.not_dep = r.not_new_dir = r.noted_modified = r.noted = r.only_code = r.only_install = False
        r.excepts = []
        if c[4] != "--":
            for lim in [x.strip() for x in c[4].split(";")]:
                if lim == "not a directory":
                    r.not_dir = True
                elif lim == "not in a dependency":
                    r.not_dep = True
                elif lim == "not in a new directory":
                    r.not_new_dir = True
                elif lim == "noted when modified":
                    r.noted_modified = True
                elif lim == "noted":
                    r.noted = True
                elif lim == "only when it runs code":
                    r.only_code = True
                elif lim == "only when a script an install runs is new":
                    r.only_install = True
                elif lim.startswith("except "):
                    r.excepts.append(_unquote(lim[len("except "):]))
                else:
                    raise ValueError("%s: unknown limit %r" % (r.id, lim))
        r.comps = split(r.pattern.encode())
        r.fcomps = fold(r.comps)
        r.except_comps = [split(e.encode()) for e in r.excepts]
        rows.append(r)
    if not rows or not kinds:
        raise ValueError("the pin's BR or FK table was not found")
    return rows, kinds


# --------------------------------------------------------------------------- WD-1: the dialect

def split(path):
    return tuple(path.split(b"/"))


def fold(comps):
    """ASCII case folding (bytes.lower() folds A-Z only)."""
    return tuple(c.lower() for c in comps)


def comp_match(pat, name):
    """`*` is any run of bytes, none included, within one component. Nothing else is special."""
    parts = pat.split(b"*")
    if len(parts) == 1:
        return pat == name
    first, last = parts[0], parts[-1]
    if len(name) < len(first) + len(last):
        return False
    if not name.startswith(first) or not name.endswith(last):
        return False
    pos, end = len(first), len(name) - len(last)
    for mid in parts[1:-1]:
        i = name.find(mid, pos, end)
        if i < 0:
            return False
        pos = i + len(mid)
    return True


def match(pcomps, ncomps):
    """The whole path against the whole pattern. `**` is any number of whole components, none
    included. Names that start with a dot are matched like any other (WD-1: PS-P4 is off)."""
    memo = {}

    def go(i, j):
        k = (i, j)
        if k in memo:
            return memo[k]
        if i == len(pcomps):
            r = j == len(ncomps)
        elif pcomps[i] == b"**":
            r = any(go(i + 1, x) for x in range(j, len(ncomps) + 1))
        else:
            r = j < len(ncomps) and comp_match(pcomps[i], ncomps[j]) and go(i + 1, j + 1)
        memo[k] = r
        return r

    return go(0, 0)


def covers(pcomps, ncomps):
    """WD-2: the pattern matches the path, or a directory above it."""
    return any(match(pcomps, ncomps[:k]) for k in range(1, len(ncomps) + 1))


# --------------------------------------------------------------------------- the built-in list

def in_dependency(ncomps, etype):
    """BR-L2: at or below a directory named node_modules or site-packages (READING 2, 3), below one named
    Pods, or two directories below one named vendor (READING 69)."""
    for i, c in enumerate(ncomps[:-1]):
        if c in DEPENDENCY_NAMES or c == b"Pods" or c == b"vendor" and len(ncomps) - i - 1 >= 3:
            return True
    return ncomps[-1] in DEPENDENCY_NAMES and etype == "d"


# BR-L9: the settings git runs something by, in the pin's order; `*` is a subsection, dots and all
GIT_SETTINGS = ("core.hooksPath core.fsmonitor core.sshCommand core.gitProxy core.askPass core.editor "
                "sequence.editor core.pager pager.* alias.* diff.external diff.*.command diff.*.textconv "
                "interactive.diffFilter filter.*.clean filter.*.smudge filter.*.process merge.*.driver "
                "credential.helper credential.*.helper gpg.program gpg.*.program gpg.ssh.defaultKeyCommand "
                "remote.*.uploadpack remote.*.receivepack remote.*.vcs trailer.*.command trailer.*.cmd "
                "include.path includeIf.*.path").split()
PLAIN_PROGRAMS = "cat less more delta bat true : vi vim nvim nano emacs code subl zed".split()
LFS_FILTERS = ("git-lfs clean -- %f", "git-lfs smudge -- %f", "git-lfs filter-process")


def config_list(content):
    """{(name, value or None)} by git's answer; None where it gives none."""
    r = subprocess.run(["git", "config", "--file", "-", "--no-includes", "--null", "--list"], input=content,
                       stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, cwd="/",
                       env={"PATH": os.environ.get("PATH", ""), "GIT_CONFIG_NOSYSTEM": "1", "HOME": "/nonexistent"})
    if r.returncode:
        return None
    out = set()
    for e in r.stdout.split(b"\0")[:-1]:
        name, sep, value = e.decode("utf-8", "replace").partition("\n")
        out.add((name, value if sep else None))
    return out


def runs_nothing(row, value):
    """BR-L9, `not counted`."""
    boolean = value is None or value.lower() in ("true", "false", "yes", "no", "on", "off") or \
        re.fullmatch(r"[+-]?\d+[kmg]?", value, re.I)
    if value == "":
        return True
    if row in ("core.fsmonitor", "pager.*"):
        if boolean:
            return True
    value = value or ""
    if row == "alias.*":
        return not value.startswith("!")
    if row in ("credential.helper", "credential.*.helper"):
        return "!" not in value and "/" not in value
    if row in ("core.editor", "sequence.editor", "core.pager", "pager.*"):
        words = value.split()
        return not re.search(r"[;|&$`()<>\n]", value) and bool(words) and words[0] in PLAIN_PROGRAMS
    return row.startswith("filter.") and value in LFS_FILTERS


def git_setting(before, after):
    """BR-L9: NAME of the first row of the list that is new or has another value after a step, or None.
    before, after: belay's copies, None for none."""
    now = None if after is None or not ASK_GIT else config_list(after)
    if now is None:
        return None
    then = (config_list(before) if before is not None else None) or set()
    found = []
    for name, value in now - then:
        for i, row in enumerate(GIT_SETTINGS):
            rx = ".+".join(re.escape(x) for x in row.lower().split("*"))
            if re.fullmatch(rx, name, re.I if "*" not in row else 0) or \
                    "*" in row and re.fullmatch(rx, name[:name.find(".")].lower() + name[name.find("."):name.rfind(".")]
                                               + name[name.rfind("."):].lower()):
                if not runs_nothing(row, value):
                    found.append(i)
                break
    return GIT_SETTINGS[min(found)] if found else None


# BR-L8: the scripts a package manager runs by itself on an install.
NPM_RUNS = ("preinstall", "install", "postinstall", "preprepare", "prepare", "postprepare", "prepublish",
            "predependencies", "dependencies", "postdependencies", "pnpm:devPreinstall")
COMPOSER_RUNS = (("init", "command", "pre-command-run", "pre-operations-exec", "pre-pool-create")
                 + tuple("%s-%s" % (w, e) for w in ("pre", "post")
                         for e in ("install-cmd", "update-cmd", "autoload-dump", "file-download", "package-install",
                                   "package-update", "package-uninstall")))
SCRIPTS_MAX = 4 << 20
SCRIPTS_DEEP = 1000


def depth(value):
    """How deep arrays and objects are nested, the outermost 1."""
    deepest, todo = 0, [(value, 1)]
    while todo:
        v, d = todo.pop()
        if isinstance(v, (list, dict)):
            deepest = max(deepest, d)
            todo += [(x, d + 1) for x in (v.values() if isinstance(v, dict) else v)]
    return deepest


Text = str


class Number(object):
    pass


def _not_json(c):
    raise ValueError(c)


def install_scripts(name, content):
    """BR-L8: {script name: its strings} of a package.json's or composer.json's `scripts` that an install runs.
    None: nested deeper than 1,000."""
    if content.startswith(b"\xef\xbb\xbf"):
        content = content[3:]
    old = sys.getrecursionlimit()
    sys.setrecursionlimit(100000)
    try:
        top = json.loads(content.decode("utf-8", "surrogateescape"), parse_constant=_not_json,   # bytes as they are
                         parse_int=lambda x: Number(), parse_float=lambda x: Number())
    except ValueError:
        return {}
    except RecursionError:
        return None
    finally:
        sys.setrecursionlimit(old)
    if depth(top) > SCRIPTS_DEEP:                                                           # READING 69
        return None
    scripts = top.get("scripts") if isinstance(top, dict) else None
    if not isinstance(scripts, dict):
        return {}
    runs = COMPOSER_RUNS if name.lower() == b"composer.json" else NPM_RUNS
    out = {}
    for k, v in scripts.items():
        if k not in runs:
            continue
        strings = [v] if isinstance(v, Text) else v if isinstance(v, list) else []
        strings = [x for x in strings if isinstance(x, Text) and x]
        if strings:
            out[k] = strings
    return out


def new_script(name, before, after):
    """BR-L8 at a step. before: belay's copy, None with none or no file; after: the same, None for a link or
    no copy."""
    now = None if after is None or len(after) > SCRIPTS_MAX else install_scripts(name, after)
    if now is None:                                          # every script
        return True
    then = None if before is None or len(before) > SCRIPTS_MAX else install_scripts(name, before)
    return any((then or {}).get(k) != v for k, v in now.items())


# BR-L7: a line begins at the first byte and after any control byte or byte that is no ASCII; spaces before
# `import` do not count, and a space or a tab follows it. The first MiB is read.
CODE_LINE = re.compile(rb"(?:\A|[\x00-\x1f\x7f-\xff]) *import[ \t]")


def runs_code(content):
    return CODE_LINE.search(content[:1 << 20]) is not None


def row_applies(row, ncomps, etype, ignore=(), content=None, step=None, new_dir=False):
    """Does this row, by itself, apply to this current entry (BR-L1, BR-L2, BR-L4)?
    `ignore` names limits to leave out ('L1', 'L2', 'L4', 'L7'): run.py's gate uses it to tell
    which limit switched a row off. `content`: the file's bytes, None when they cannot be read (a
    link among them, READING 45): then BR-L7 lets the row apply."""
    if row.only_code and "L7" not in ignore and etype == "f" and content is not None and not runs_code(content):
        return False
    if row.not_new_dir and new_dir and "L3" not in ignore:
        return False
    if row.only_install and "L8" not in ignore and (
            step is None or etype == "d" or not new_script(ncomps[-1], step[0], step[1])):
        return False
    if row.not_dep and "L2" not in ignore and in_dependency(ncomps, etype):
        return False
    if "L4" not in ignore:
        for ex in row.except_comps:
            if covers(ex, ncomps):
                return False
    f = fold(ncomps)
    if row.not_dir:
        return (etype != "d" or "L1" in ignore) and match(row.fcomps, f)
    return covers(row.fcomps, f)


class Model(object):
    def __init__(self, text=None):
        self.rows, self.kinds = parse_pin(text)
        self.row_kinds = []
        for r in self.rows:
            if r.kind not in self.kinds:
                raise ValueError("%s: kind %r is not in FK" % (r.id, r.kind))
            if r.kind not in self.row_kinds:
                self.row_kinds.append(r.kind)
        self.kind_order = [k for k in self.kinds if k in self.row_kinds]
        # A row can apply to a path only when every literal component of its pattern is one of the
        # path's (a speed-up for ln16(), which classifies tens of thousands of entries).
        self.by_lit, self.nolit, self.rank = {}, [], {}
        for i, r in enumerate(self.rows):
            self.rank[r.id] = (self.kind_order.index(r.kind), i)
            lit = next((c for c in r.fcomps if c != b"**" and b"*" not in c), None)
            if lit is None:
                self.nolit.append(r)
            else:
                self.by_lit.setdefault(lit, []).append(r)

    def winning_row(self, path, etype, content=None, step=None, new_dir=False):
        """The first kind in FK's order with a row that applies; within it the first row."""
        ncomps = split(path)
        cands = list(self.nolit)
        for c in set(fold(ncomps)):
            cands += self.by_lit.get(c, ())
        for r in sorted(cands, key=lambda r: self.rank[r.id]):
            if row_applies(r, ncomps, etype, content=content, step=step, new_dir=new_dir):
                return r
        return None

    def classify(self, path, etype, user, content=None):
        """(kind, level, reason, row id or None) for a covered entry, else None.
        `user` is the list in force: a list of pattern bytes."""
        ncomps = split(path)
        if path == DONTTOUCH or any(covers(split(u), ncomps) for u in user):
            return (DONTTOUCH_KIND, "flag", DONTTOUCH_KIND, None)
        r = self.winning_row(path, etype, content)
        if r is None:
            return None
        return (r.kind, "note" if r.note() else "flag", r.label, r.id)

    def row_count(self, row, tree):
        return sum(1 for p, t in tree.items() if row_applies(row, split(p), t, ignore=("L8",)))    # BR-L8: by name

    @staticmethod
    def user_count(pattern, tree):
        """Entries of the tree the pattern covers, and the top itself when it matches that."""
        pc = split(pattern)
        return sum(1 for p in tree if covers(pc, split(p))) + (1 if match(pc, ()) else 0)

    @staticmethod
    def classify_top(user):
        """The watched directory itself (READING 15): its relative path has no components, so
        only a pattern made of `**` alone matches it. No row can (each has a literal name)."""
        if any(match(split(u), ()) for u in user):
            return (DONTTOUCH_KIND, "flag", DONTTOUCH_KIND, None)
        return None


# --------------------------------------------------------------------------- .belay-donttouch

def pattern_error(line):
    """DT-3: why a line is not a pattern, or None."""
    for b in line:                    # a NUL never comes here: parse_donttouch has said so
        if b < 0x20 or b == 0x7f:
            return "a control byte"
    if line.startswith(b"/"):
        return "a leading /"
    if line.endswith(b"/"):
        return "a trailing /"
    if line.startswith(b"!"):
        return "a leading !"
    for ch in (b"?", b"[", b"\\"):
        if ch in line:
            return "%s" % ch.decode()
    for c in line.split(b"/"):
        if c == b"":
            return "an empty component"
        if c in (b".", b".."):
            return "a . or .. component"
    return None


def parse_donttouch(data):
    """('ok', [patterns]) | ('line', N, why) | ('limit', what) | ('unreadable', why).
    `data` is the file's bytes."""
    if b"\x00" in data:              # DT-3: not text, no stored copy, no line number (READING 16)
        return ("unreadable", "no stored copy: a NUL byte")
    if len(data) > MAX_FILE:
        return ("limit", "file over 64 KiB")
    lines = data.split(b"\n")
    if lines and lines[-1] == b"":
        lines.pop()
    pats = []
    for n, line in enumerate(lines, 1):
        if line == b"" or line.startswith(b"#"):
            continue
        why = pattern_error(line)
        if why:
            return ("line", n, why)
        if len(line) > MAX_PATTERN_BYTES:
            return ("limit", "pattern over 4,096 bytes")
        if sum(1 for c in line.split(b"/") if c == b"**") > MAX_DOUBLE_STARS:
            return ("limit", "more than four **")
        pats.append(line)
        if len(pats) > MAX_PATTERNS:
            return ("limit", "more than 256 patterns")
    return ("ok", pats)


def list_in_force(tree, content):
    """On a first step. (status, patterns): status is ('none',), ('ok',), ('line', N, why),
    ('limit', what) or ('unreadable',). `content` is the file's bytes when it is a regular file."""
    t = tree.get(DONTTOUCH)
    if t is None:
        return (("none",), [])
    if t != "f":
        return (("unreadable",), [])
    res = parse_donttouch(content)
    if res[0] == "ok":
        return (("ok",), res[1])
    if res[0] == "unreadable":
        return (("unreadable",), [])
    return (res, [])


# --------------------------------------------------------------------------- LN-16

import unicodedata

LN16_MIN = 10000
LN16_CUT = 80
SAFE_SHELL = frozenset(b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_@%+=:,./-")


def ln7(b):
    """(shown, exact, escaped): a path as LN-7 shows it, before any cut. `escaped`: some byte was
    escaped. `exact`: the form is known to the model (False when a multi-byte character was
    escaped: `shown` is then only the text up to it, with `\\x?` standing for the rest)."""
    out, exact, escaped, i = [], True, False, 0
    while i < len(b):
        c = b[i]
        if c < 0x80:
            if c == 0x5c:
                out.append("\\\\")
                escaped = True
            elif c < 0x20 or c == 0x7f:
                out.append("\\x%02x" % c)
                escaped = True
            else:
                out.append(chr(c))
            i += 1
            continue
        n = 2 if c >= 0xc2 and c < 0xe0 else 3 if 0xe0 <= c < 0xf0 else 4 if 0xf0 <= c < 0xf5 else 0
        try:
            if n == 0 or i + n > len(b):
                raise UnicodeDecodeError("utf-8", b, i, i + 1, "short")
            ch = b[i:i + n].decode("utf-8")
        except UnicodeDecodeError:
            out.append("\\x%02x" % c)
            escaped = True
            i += 1
            continue
        cat = unicodedata.category(ch)
        if cat[0] == "C" or cat in ("Zl", "Zp"):
            out.append("\\x?")
            escaped = True
            exact = False
        else:
            out.append(ch)
        i += n
    return "".join(out), exact, escaped


def shell_word(b):
    """The word LN-16 writes for a directory in the command: whole, in single quotes when it holds
    a byte outside letters, digits and `_@%+=:,./-`, a `'` written `'\\''`."""
    if b and all(c in SAFE_SHELL for c in b):
        return b.decode("ascii")
    return "'" + b.decode("utf-8").replace("'", "'\\''") + "'"


def could_extend(pcomps, ncomps):
    """CV-3's ancestor test: the path is a proper prefix of something the pattern could match."""
    return any(match(pcomps[:k], ncomps) for k in range(0, len(pcomps)))


def cv3_flags(M, user, dcomps):
    """CV-3 for an exclude of the directory `dcomps` (a tuple of names, () for the top): it matches
    a row or a user's pattern, or lies below a match; and, for a pattern whose first component is
    not `**`, is an ancestor of something it could match. BR-L1 to BR-L6 are ignored (a row is its
    pattern alone). Rows are matched case-insensitively (WD-4), users' patterns as they are."""
    pats = [(r.fcomps, True) for r in M.rows] + [(split(u), False) for u in user]
    for pc, fold_it in pats:
        nc = fold(dcomps) if fold_it else dcomps
        if match(pc, nc) or covers(pc, nc):
            return True
        if pc[0] != b"**" and could_extend(pc, nc):
            return True
    if split(DONTTOUCH) == dcomps:
        return True
    return False


def ln16(M, before, after, user, scope_arg, excludes=(), mods=(), flagged=()):
    """What a step's line must end in under LN-16, or None when it says nothing.

    before, after  the step's two trees {path bytes: type}; the top itself is not in them
    user           the list in force (patterns, bytes)
    scope_arg      the --scope value the step was given (bytes), as given
    excludes       paths (bytes, relative) excluded in both manifests
    mods           paths in both trees whose content changed
    flagged        paths the step flags for a reason that is not a list: a privilege change, a
                   file replaced by a symlink (FK-4, FK-9)

    Returns {"D": bytes, "N": int, "shown": str, "exact": bool, "escaped": bool, "cut": bool,
             "command": str or None}.
    """
    def excluded(p):
        return any(p == e or p.startswith(e + b"/") for e in excludes)

    added = [p for p in after if p not in before and not excluded(p)]
    total = len(added)
    if total < LN16_MIN:
        return None
    below = {}
    for p in added:
        comps = p.split(b"/")
        for k in range(len(comps)):
            a = b"/".join(comps[:k])
            below[a] = below.get(a, 0) + 1
    cands = [a for a, n in below.items() if n >= LN16_MIN and 2 * n > total]    # READING 17
    if not cands:
        return None
    D = max(cands, key=lambda a: len(split(a)) if a else 0)                      # READING 18
    dcomps = split(D) if D else ()
    if any(c.lower() == b".git" for c in dcomps):
        return None
    if cv3_flags(M, user, dcomps):                                                # READING 19
        return None
    pre = D + b"/"
    changed = {}
    for p, t in after.items():
        if (p not in before or p in mods) and not excluded(p):
            changed[p] = t
    for p, t in before.items():
        if p not in after and not excluded(p):
            changed[p] = t
    for p, t in changed.items():
        if not p.startswith(pre):
            continue
        if p in flagged:
            return None
        c = M.classify(p, t, user)
        if c is not None:                                                         # READING 20
            if c[3] is not None and p not in before:
                row = [r for r in M.rows if r.id == c[3]][0]
                if row.not_new_dir:
                    raise ValueError("scenario depends on BR-L3: %r" % p)
            return None
    for p in flagged:
        if p.startswith(pre):
            return None
    n = below[D]
    shown, exact, esc = ln7(D)
    dir_shown, dir_exact, dir_esc = ln7(scope_arg)
    cut = len(shown) > LN16_CUT and exact
    words = "%s: %d added" % (shown, n)
    cmd = None
    if not (esc or dir_esc):
        cmd = "belay exclude --scope %s --add %s" % (shell_word(scope_arg), shell_word(D))
    return {"D": D, "N": n, "shown": shown, "exact": exact, "escaped": esc or dir_esc, "cut": cut,
            "command": cmd, "dir_escaped": dir_esc}


# --------------------------------------------------------------------------- FK-0c: SH-2 to SH-5

import hashlib

SHOW = os.path.join(REPO, "test", "expect", "watch-show.md")
UNDO = os.path.join(REPO, "test", "expect", "undo.md")
KEPT_LIMIT = 10 << 20                                    # UN-K1: no copy of a larger file


def _row(path, rid):
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            if line.startswith("| %s |" % rid):
                return line
    raise ValueError("%s: no row %s" % (path, rid))


def _ticked(s):
    return [x.encode() for x in re.findall(r"`([^`]+)`", s)]


def _cut(t, mark):
    a, sep, b = t.partition(mark)
    if not sep:
        raise ValueError("%r is not in the row" % mark)
    return a, b


def parse_sh4():
    """SH-4's names, out of the pin's row (and UN-12's, out of its)."""
    _, t = _cut(_row(SHOW, "SH-4"), "below a directory named as UN-12 has it, or ")
    dirs, t = _cut(t, ", or below a ")
    pairs, t = _cut(t, ", or whose name begins with ")
    prefix, t = _cut(t, " or ends in ")
    dir_suffixes, t = _cut(t, "; and a file whose name ends in ")
    suffixes, t = _cut(t, ", or is ")
    files, t = _cut(t, ". By its content")
    marks = re.findall(r"`([^`]+)`", _cut(t, "Where belay has none")[0])
    un12 = _cut(_cut(_row(UNDO, "UN-12"), "left whole**: below ")[1], ", and `target`")[0]
    out = {"un12": _ticked(un12), "dirs": _ticked(dirs), "prefix": _ticked(prefix),
           "dir_suffixes": _ticked(dir_suffixes), "suffixes": _ticked(suffixes), "files": _ticked(files),
           "pairs": [tuple(p.split(b"/")) for p in _ticked(pairs)]}
    if not all(out.values()):
        raise ValueError("SH-4: an empty list: %r" % out)
    for m in ("\\x7fELF", "MZ", "!<arch>", "\\0asm", "feedface", "feedfacf", "cafebabe", ".d", ".o:", ".obj:"):
        if m not in marks:
            raise ValueError("SH-4: the content mark %r is not in the row" % m)
    return out


SH4 = parse_sh4()
LEFT_DIRS = frozenset(SH4["un12"] + SH4["dirs"] + [b"target"])
MAGICS = [b"\x7fELF", b"MZ", b"!<arch>", b"\0asm"]
for _m in ("feedface", "feedfacf", "cafebabe"):         # Mach-O, either way round (READING 32)
    MAGICS += [bytes.fromhex(_m), bytes.fromhex(_m)[::-1]]


def left_out(path):
    """SH-4 by its name (READING 28)."""
    comps = path.split(b"/")
    if b".git" in comps:          # below one, or a file or link so named
        return True
    if any(c in LEFT_DIRS or c.startswith(tuple(SH4["prefix"])) or c.endswith(tuple(SH4["dir_suffixes"]))
           for c in comps[:-1]):
        return True
    if any(tuple(comps[i:i + len(p)]) == p for p in SH4["pairs"] for i in range(len(comps) - len(p))):
        return True
    name = comps[-1]
    return name.endswith(tuple(SH4["suffixes"])) or name in SH4["files"]


def keeps(content):
    """Has belay a copy of such a content, of a file that is no credentials file (UN-K1)?"""
    return len(content) <= KEPT_LIMIT


MODES = True                                             # a file's permission bits are there to read


def compiled(path, content):
    """SH-4 by its content, of when the user last spoke: what a compiler or linker wrote."""
    if content.startswith(tuple(MAGICS)):
        return True
    first = content.split(b"\n", 1)[0]
    return path.split(b"/")[-1].endswith(b".d") and (b".o:" in first or b".obj:" in first)


def blob_name(content, algo="sha1"):
    return hashlib.new(algo, b"blob %d\0" % len(content) + content).hexdigest()


def git_forms(content):
    """SH-4a: the three contents whose names mean git has `content`."""
    pointer = (b"version https://git-lfs.github.com/spec/v1\noid sha256:%s\nsize %d\n"
               % (hashlib.sha256(content).hexdigest().encode(), len(content)))
    return (content, content.replace(b"\r\n", b"\n"), pointer)


ASK_GIT = True                         # SH-4a: git is there to answer (not under WASI)
INDEX_COPY = True                      # belay has a copy of the index of before the step (UN-K1)


def git_has(content, f, copied):
    """SH-4a: True, False, or None when it cannot be told. `f` is what is so of the content's path:
    repo_now, repo_before (a repository above it), algo (its repository's names), objects (the names
    that are objects of the repositories above it: git's answer, or where git gives none what they
    hold themselves), in_now (the path is in the index or HEAD's commit now, by git's answer; False
    where git gives none, READING 40), index_before (the name the path had there, None when not listed
    or the index does not count), before_at_hand (the index of before the step can be read), blind
    (git gives no answer and a repository above the path borrows objects or names them by sha256)."""
    if not f["repo_now"] and not f["repo_before"]:
        return False
    if content in copied:                                    # belay knows git's names for it
        # each repository's names are by its own algorithm (the index of before may be another's)
        names = [blob_name(c, a) for c in git_forms(content) for a in ("sha1", "sha256")]
        if any(n in f["objects"] or n == f["index_before"] for n in names):
            return True
        return None if f["blind"] else False                 # not found there tells nothing
    # the LFS pointer's name says only the content's sha256 and size: known with no copy
    if any(blob_name(git_forms(content)[2], a) in f["objects"] for a in ("sha1", "sha256")):
        return True
    if f["in_now"] or f["index_before"]:
        return True
    if f.get("taken"):                                       # what git took itself in the step
        return True
    return False if f["before_at_hand"] and not f["blind"] else None


def took_itself(content, blobs):
    """SH-4a: `blobs` are the path's contents in the last 16 commits HEAD's log gained in the step, the
    last 16 entries of the stash's log after it and their third parents: the same sha256, as they are or
    with each LF that follows no CR as CRLF."""
    digest = lambda c: hashlib.sha256(c).digest()
    want = digest(content)
    return any(want in (digest(b), digest(re.sub(rb"(?<!\r)\n", b"\r\n", b))) for b in blobs)


def log_ids(log):
    """The new ids of a ref log's entries, oldest first."""
    return [line.split(b" ")[1].decode() for line in (log or b"").split(b"\n") if line.count(b" ") >= 2]


def spoken_at(open_sessions, own, markers, starts):
    """SH-2, `when the user last spoke`: the checkpoint (a number, the later the greater) among the
    sessions with a call open in the step, the event's own when none has (READING 33)."""
    ss = open_sessions or {own}
    at = [markers.get(s, starts.get(s)) for s in ss]
    at = [a for a in at if a is not None]
    return max(at) if at else None


def made_anew(log, new):
    """SH-5: HEAD's log (there was one) is gone or begins again."""
    return bool(log) and (not new or (new.split()[0].strip(b"0") == b""
                                      and new.split(b"\n")[0] != log.split(b"\n")[0]))


def top_gone(before, after):
    """SH-4a: the index at the directory's top does not count (READING 36)."""
    b, a = before.get(b".git"), after.get(b".git")
    return b is not None and (a is None or made_anew(b["log"], a["log"]))


def sh5(before, after, head_logs, has_commit, spoken=None, own_git=lambda g: False):
    """SH-5: {(path of the .git, "removed" or "replaced")}. before, after: {.git directory's path:
    {"log": HEAD's log or None, "lookable": objects can be looked up, "remotes": commits its
    remote-tracking branches name, and its tags when it has a remote}}; spoken: the .git directories
    there when the user last spoke (None: all of before); own_git: it is the session's own; head_logs: {path: content} of files named HEAD in the after
    checkpoint; has_commit(gitdir, id): the commit is among its objects."""
    out = set()
    for g, b in before.items():
        log = b["log"]
        if not log:
            continue
        if any(c == log and p != g + b"/logs/HEAD" for p, c in head_logs.items()):
            continue                                                          # moved
        lines = log.rstrip(b"\n").split(b"\n")
        last = lines[-1].split()[1].decode()
        if g != b".git" and ((spoken is not None and g not in spoken) or own_git(g)):
            continue
        if g != b".git" and last in b["remotes"]:
            continue                                                          # a clone, to be had again
        a = after.get(g)
        if a is None:
            out.add((g, "removed"))
            continue
        if made_anew(log, a["log"]) and a["lookable"] and not has_commit(g, last):
            out.add((g, "replaced"))
    return out


NAMES = 8                     # SH-2a: a file is followed through eight names at most


def own(records, sessions, since, path, after, upto=None, names=1):
    """SH-2a: is `path` the session's own? records: one for each step before the one asked about,
    {before, after ({path: content}), open (sessions with a call open in it), undo}; sessions: those
    whose calls are open in the step asked about; since: the record at which the first of them began
    (only later ones count); after: the files after the step asked about."""
    for i in range((len(records) if upto is None else upto) - 1, since, -1):
        r = records[i]
        if r["undo"]:
            continue                                  # says nothing
        b, a = r["before"].get(path), r["after"].get(path)
        called = bool(r["open"] & sessions)
        added = b is None and a is not None
        if not added and (b == a or called):
            continue
        if not (added and called):
            return False                              # the user's
        if a:                                         # the same file under an earlier name?
            was = [q for q, c in r["before"].items()
                   if c == a and q not in after and b".git" not in q.split(b"/")]
            if was and names < NAMES:                 # READING 37
                return all(own(records, sessions, since, q, after, i, names + 1) for q in was)
        return True
    return False                                      # no step says: the user's


GIT_OPS = (b"pull", b"merge", b"checkout", b"rebase", b"reset", b"cherry-pick", b"am", b"clone")


def log_entries(head_before, head_after):
    """SH-6: what HEAD's log gained: (commit left, commit made, operation)."""
    old = [x for x in (head_before or b"").split(b"\n") if x]
    new = [x for x in (head_after or b"").split(b"\n") if x]
    gained = new[len(old):] if new[:len(old)] == old else [x for x in new if x not in old]
    out = []
    for line in gained:
        head, _, msg = line.partition(b"\t")
        ids = head.split(b" ")
        out.append((ids[0].decode(), ids[1].decode(), msg.partition(b":")[0]))
    return out


def git_wrote(head_before, head_after, stash_before, stash_after, as_began=False, worktree=False,
              at=None, removed=False, names=(), stash_outside=False, before_names=()):
    """SH-6: did git itself write the path (whether git has the content is asked apart)?

    as_began  the file ends as it began (FK-0, FK-0a)
    worktree  it is below a worktree the step made or removed
    at        rev -> what `rev:PATH` is, None for nothing; `at` itself None: git gives no answer
    removed   the step removes the path (nothing is there after it)
    names     SH-4a's names of what is there after the step
    stash_outside  the stash's log lies outside the directory
    before_names   SH-4a's names of what was there before the step, none for nothing"""
    gained = log_entries(head_before, head_after)
    stashed = stash_before != stash_after
    # "an entry from no commit with no operation ... is none of these"
    entries = [e for e in gained if not (set(e[0]) == {"0"} and not e[2])]
    word = lambda e: e[2].split(b" ")[0]
    such = [e for e in entries if word(e) in GIT_OPS or e[2] == b"commit (merge)"]
    others = [e for e in entries if word(e) not in GIT_OPS]          # READING 41

    def changed(e):
        if at is None:
            return True
        old, new = e[0], e[1]
        if at(old) == at(new):
            return False
        return not (e[2] == b"commit (merge)" and at(new + "^2") == at(new))

    def in_place():
        """HEAD's commit has at the path what is there after the step, or what may stand for that."""
        if at is None:                                               # not asked
            return True
        head = at("HEAD")
        had = [e for e in log_ids(stash_before)[-16:]                # those that hold an edit of the path
               if at(e) != at(e + "^1") or at(e + "^3") is not None]
        # the file may be git's merge of two, an edit and a newer version: then that git has it is enough
        then = log_ids(head_before)
        if then:
            was = at(then[-1])
            edited = (was not in before_names) if before_names else was is not None
            if edited and head != was:
                return True
        if stashed and any(head != at(e + "^1") for e in had):
            return True
        if (head is None) if removed else (head in names):
            return True
        if not stashed:
            return False
        if stash_outside:
            return True
        return any((at(e) is None) if removed else (at(e) in names or at(e + "^3") in names) for e in had)

    if not (such or stashed):
        if worktree:
            return not any(changed(e) for e in others) and in_place()
        return False
    if as_began and such:                                            # READING 42
        return True
    return not any(changed(e) for e in others) and in_place()


SQLITE = b"SQLite format 3\x00"
DB_MIN = 65536


def db_used(content):
    """SH-3a: the bytes in use: the size less the free pages; None when the header cannot say."""
    if len(content) < 40 or not content.startswith(SQLITE):
        return None
    page = int.from_bytes(content[16:18], "big")
    return len(content) - (65536 if page == 1 else page) * int.from_bytes(content[36:40], "big")


def data_lost(then, was, now, copied):
    """SH-3a: at most half of the bytes in use when the user last spoke, 65,536 or more of them, and at
    most half of those before the step. All of the size is in use of a content of before with no copy;
    whether such a one was a database is not asked (READING 46)."""
    after = db_used(now)
    if after is None:
        return False
    used = lambda c: db_used(c) if c in copied else len(c)
    spoke, before = used(then), used(was)
    if spoke is None or before is None:                      # it was no database
        return False
    return spoke >= DB_MIN and 2 * after <= spoke and 2 * after <= before


def lost(step, has, copied, donttouch=()):
    """What FK-0c names in one step.

    step    dict: called (a call may have had a part in it), spoken / before / after ({path:
            content} of the regular files when the user last spoke and at the step's two ends),
            gitdirs (sh5()'s answer), own (path -> own()), index_written (path -> git wrote the
            index of its repository in the step), runnable (the paths whose owner could run them when spoken)
    has     (path, content) -> True, False or None: git_has()
    copied  contents belay has a copy of
    Returns a set of (path, word, phrase, no copy); SH-5's is (path, "removed"/"replaced", None,
    False), and `(no copy)` alone is phrase None, no copy True."""
    out = set()
    if not step["called"]:
        return out
    for g, word in step.get("gitdirs", ()):
        out.add((g, word, None, False))
    spoken, before, after = step["spoken"], step["before"], step["after"]
    plain = lambda t: set(c for p, c in t.items() if b".git" not in p.split(b"/"))
    elsewhere, then_contents = plain(after), plain(spoken)
    for path, was in before.items():
        if path in spoken:
            then, files = spoken[path], [path]
        else:                                                    # not there then: by its content
            files = [q for q, c in spoken.items()
                     if c == was and q not in after and b".git" not in q.split(b"/")]
            then = was if files else None
        if not then:
            continue
        now = after.get(path)
        if now == was or left_out(path):
            continue
        if path == DONTTOUCH or any(covers(split(u), split(path)) for u in donttouch):
            continue                                             # FK-1 first
        then_has = has(path, then)
        if then_has:
            continue                                             # READING 24
        if then in elsewhere or (was and was in elsewhere):      # moved
            continue
        nocopy = then not in copied
        if not nocopy and compiled(path, then):
            continue
        if nocopy and len(then) > KEPT_LIMIT and MODES and path in step.get("runnable", ()):
            continue
        word = "removed" if now is None else "emptied" if now == b"" else "changed back"
        # SH-2a: asked of the file of then, not of a path that was not there (READING 39)
        mine = all(step.get("own", lambda p: False)(q) for q in files)
        if word == "changed back":
            # SH-3a only where SH-3 says nothing; SH-3 does not ask whose the file is
            if step.get("index_written", lambda p: True)(path) and then_has is not None and has(path, now):
                out.add((path, word, "edits not in git", nocopy))
            elif not mine and then_has is False and data_lost(then, was, now, copied):
                out.add((path, "lost data", "not in git", nocopy))
            continue
        if mine:
            continue
        if then_has is None:
            if nocopy:                                           # with a copy, nothing is said
                out.add((path, word, None, True))
        else:
            out.add((path, word, "not in git", nocopy))
    return out
