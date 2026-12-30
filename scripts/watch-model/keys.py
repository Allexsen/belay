#!/usr/bin/env python3
"""watch-model, keys in files and in git: watch-keys.md (KF-1 to KF-14 and its table), FK-0d, SH-10's words.

Written from the pins alone (watch-keys, watch-access AC-2 and AC-8a, watch-show SH-2, SH-2a, SH-4, SH-6, SH-10 and
SH-12, watch-v1's credentials rows and BR-L2), and from git itself. The model reads the directory before and after
each call, so a call can be anything. git is asked what it ignores and what HEAD has.

No text of a key's shape is written here: each one is put together at run time, from random letters.

Not modelled: LN-7's escaping and cuts, LN-8's caps, symbolic links, a second session,
another kind's words beside the key items (only the key items and their place in the line are compared), and of a line
with a name more forms than READINGS names.
"""

import time
import fnmatch
import json
import os
import random
import re
import shutil
import string
import subprocess

SEED = 20261230

READINGS = {
    "names": "AC-8a, a line: after blanks, `export ` or `- `, a name of letters, digits, `_`, `.`, `-`; then `=`, or "
             "`:` and a blank; a `#` line is none; a value in quotes is what is in them, else it ends before ` #`, "
             "one `;` at its end left out; a blank in it and it is no value. A quoted name (JSON) is none",
    "words": "KF-3: `do not end in` is the last word",
    "passwords": "a URL's password and .netrc's are 12 to 8,192 bytes, without the letter and digit; the name of a "
                 "URL's is the line's, `password` where the line has none and in .netrc",
    "private key": "AC-8a `the line that holds the middle of its body`: of the bytes from the end of the BEGIN "
                   "line to the END line, the ends of lines between them counted (not the last line's), the line "
                   "with the byte at half their number, rounded down (its own end of line with it). It is called "
                   "`a private key` where the line it begins in has no name; a credentials file's own block in a "
                   "commit `private key` (KF-12)",
    "no end": "AC-8a: no line of a body that goes to the file's end is read otherwise",
    "before": "KF-3 `belay has a copy of it, because another file had the same content`: at any checkpoint of the "
              "session so far, a file that belay copies (no credentials file, no template, at most 1 MiB); `after "
              "those of now`: after all the values the files have now, the home directory's too",
    "e-mail": "AC-8a: there are two labels or more after it",
    "order": "the project's files by path, then the home directory's by path; a file by its lines; what a file had "
             "before the step (KF-3) after what it has. In one file of items: a commit's own, values in AC-8a's "
             "order, then shapes by their first place in it",
    "anthropic": "KF-4: `sk-ant-`, one or more small letters, then one or more digits, then `-`",
    "stop": "KF-8 `the value of that name`: FILE as the turn's last step left it",
    "places": "KF-2 `a credentials row applies`: also where another kind comes first (`.gemini/.env`)",
    "limits": "KF-10 counts the files KF-1 and KF-2 leave, by path, and ends at the first past either limit. A "
              "file with a key in it counts whatever KF-6 and SH then say of it (ignored, written by git, not new)",
    "commits": "KF-10: the 100 newest commit entries of each log; the 50 files with a key are counted through the "
               "logs' commits from the oldest, each file of each commit, before KF-12's `none the parent had`",
    "tests": "KF-12 `a test file`: policy-v1's, asked of the file's path in its repository",
    "worktree": "KF-11 where the directory watched is a worktree: its own log of HEAD, not the main tree's",
}

RED = "belay: \U0001F534 "
CAP = 1 << 20

# --------------------------------------------------------------------------- what a key is

PASS_WORDS = ("KEY KEYS APIKEY TOKEN TOKENS SECRET SECRETS PASSWORD PASSWD PASS PWD CREDENTIAL CREDENTIALS "
              "PRIVATE SALT AUTH").split()
NOT_WORDS = "PUBLIC PUBLISHABLE ANON VITE REACT EXPO".split()
NOT_LAST = "NAME PATH FILE DIR PREFIX HOST PORT USER TYPE ALG ALGORITHM".split()


def name_says(name):
    words = []
    for part in re.split(r"[^A-Za-z0-9]+", name):
        words += re.split(r"(?<=[a-z0-9])(?=[A-Z])", part)
    words = [w for w in (w.rstrip(string.digits).upper() for w in words) if w]
    return bool(words) and any(w in PASS_WORDS for w in words) and not any(w in NOT_WORDS for w in words) \
        and words[-1] not in NOT_LAST


def dummy(text, prefix=b""):
    if len(set(text[len(prefix):])) < 8 or b"example" in text.lower():
        return True
    run = 1
    for a, b in zip(text, text[1:]):
        run = run + 1 if b == a + 1 else 1
        if run >= 8:
            return True
    return False


WORD = frozenset((string.ascii_letters + string.digits + "_").encode())


def whole(data, text):
    """Is `text` in `data` with no word byte on either side?"""
    at = data.find(text)
    while at >= 0:
        end = at + len(text)
        # KF-5: an `n`, `r` or `t` after a backslash is a line's end written out, no letter
        if (at == 0 or data[at - 1] not in WORD or data[at - 2:at] in (b"\\n", b"\\r", b"\\t")) and (end == len(data) or data[end] not in WORD):
            return True
        at = data.find(text, at + 1)
    return False


def _sh(name, prefix, rest):
    return name, re.compile(rb"(?:(?<![A-Za-z0-9_])|(?<=\\[nrt]))(" + prefix + rb")" + rest + rb"(?![A-Za-z0-9_])")


AN, D = rb"[A-Za-z0-9]", rb"[A-Za-z0-9_-]"
SHAPES = [
    _sh("Anthropic key", rb"sk-ant-", rb"[a-z]+[0-9]+-" + D + rb"{80,}"),
    _sh("OpenAI key", rb"sk-proj-|sk-svcacct-|sk-admin-", D + rb"{40,}"),
    _sh("OpenAI key", rb"sk-", AN + rb"{20}T3BlbkFJ" + AN + rb"{20}"),
    _sh("GitHub token", rb"gh[pousr]_", AN + rb"{36,}"),
    _sh("GitHub token", rb"github_pat_", rb"[A-Za-z0-9_]{82}"),
    _sh("GitLab token", rb"glpat-", D + rb"{20,}"),
    _sh("AWS key", rb"AKIA|ASIA", rb"[A-Z2-7]{16}"),
    _sh("Stripe live key", rb"sk_live_|rk_live_", AN + rb"{20,}"),
    _sh("Slack token", rb"xox[abeprs]-", rb"[0-9]{10,13}-[A-Za-z0-9-]{20,}"),
    _sh("Slack webhook", rb"hooks\.slack\.com/services/T", AN + rb"+/B" + AN + rb"+/" + AN + rb"{20,}"),
    _sh("Discord webhook", rb"(?:discord|discordapp)\.com/api/webhooks/", rb"[0-9]{17,20}/" + D + rb"{60,}"),
    _sh("npm token", rb"npm_", AN + rb"{36}"),
    _sh("PyPI token", rb"pypi-AgEIcHlwaS5vcmc", D + rb"{50,}"),
    _sh("Hugging Face token", rb"hf_", rb"[A-Za-z]{34}"),
    _sh("SendGrid key", rb"SG\.", D + rb"{22}\." + D + rb"{43}"),
    _sh("Docker token", rb"dckr_pat_|dckr_oat_", D + rb"{27,}"),
    _sh("DigitalOcean token", rb"dop_v1_|doo_v1_|dor_v1_", rb"[a-f0-9]{64}"),
    _sh("Shopify token", rb"shpat_|shpca_|shppa_|shpss_", rb"[a-fA-F0-9]{32}"),
    # one line only: the `\n` written out
    _sh("private key", rb"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----\\n", rb"[A-Za-z0-9+/=\\]{40,}(?![A-Za-z0-9+/=\\_])"),
]
SHAPE_NAMES = list(dict.fromkeys(n for n, _ in SHAPES))


def shapes_in(data):
    """[(table order, shape, text)] of the texts with a shape that are no dummy."""
    out = []
    for name, rx in SHAPES:
        for m in rx.finditer(data):
            if not dummy(m.group(0), m.group(1)):
                out.append((SHAPE_NAMES.index(name), name, m.group(0)))
    return out


HOST = re.compile(rb"^(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}(?::\d+)?$")
EMAIL = re.compile(rb"^[^@]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,24}$")
BEGIN = re.compile(rb"-----BEGIN [A-Z ]*PRIVATE KEY")
ASSIGN = re.compile(rb"^\s*(?:export\s+|- )?([A-Za-z0-9_.-]+)(?:\s*=\s*|:\s*)[\"']?$")
PEM_NAME = "a private key"
URL = re.compile(rb"^[A-Za-z][A-Za-z0-9+.-]*://(?:[^/@?#:]*:([^/@?#]*)@)?")
LINE = re.compile(rb"^\s*(?:export\s+|- )?([A-Za-z0-9_.-]+)(?:\s*=\s*|:\s+)(.*)$")


def qualifies(v):
    if not 12 <= len(v) <= 8192 or re.search(rb"\s", v):
        return False
    letter, digit = re.search(rb"[A-Za-z]", v), re.search(rb"[0-9]", v)
    if not (letter and digit or re.search(rb"[a-z]", v) and re.search(rb"[A-Z]", v) and len(v) >= 20):
        return False
    return not (HOST.match(v) or EMAIL.match(v) or v.startswith((b"/", b"./", b"../", b"~/")))


def password_ok(v):
    return 12 <= len(v) <= 8192 and not re.search(rb"\s", v)


def values_of(rel, data, pem_name=PEM_NAME):
    """[(value, name)] of one credentials file."""
    out = []
    netrc = rel.rsplit("/", 1)[-1] == ".netrc"
    # a private key's body: [(text, its width with the end of line after it)], and the line's name
    body, key_name = None, None

    def closed():
        """The line that holds the middle of the body, when it has 24 to 8,192 bytes."""
        while body and body[-1] == (b"", 0):                  # the file ends with an end of line
            body.pop()
        if not body:
            return
        at = (sum(w for _, w in body) - (body[-1][1] - len(body[-1][0]))) // 2
        for text, width in body:
            if at < width:
                if 24 <= len(text.strip()) <= 8192:
                    out.append((text.strip(), key_name))
                return
            at -= width

    whole_lines = data.split(b"\n")
    for number, raw in enumerate(whole_lines):
        end = 1 if number + 1 < len(whole_lines) else 0
        whole_line = raw.rstrip(b"\r")
        if body is not None or BEGIN.search(whole_line):
            # a private key: a `\n` or `\r` written out ends a line too
            parts = re.split(rb"(\\[nr])", whole_line)
            for at in range(0, len(parts), 2):
                part = parts[at]
                width = len(part) + (len(parts[at + 1]) if at + 1 < len(parts) else len(raw) - len(whole_line) + end)
                m = BEGIN.search(part)
                if m:
                    n = ASSIGN.match(part[:m.start()])
                    key_name, body = n.group(1).decode() if n else pem_name, []
                elif body is not None:
                    if b"-----END" in part:
                        closed()
                        body = None
                    else:
                        body.append((part, width))
            continue
        line = whole_line
        if netrc:
            out += [(v, "password") for v in re.findall(rb"(?:^|\s)password\s+(\S+)", line) if password_ok(v)]
            continue
        u = URL.match(line.strip())
        if u:
            if u.group(1) is not None and password_ok(u.group(1)):
                out.append((u.group(1), "password"))
            continue
        m = LINE.match(line)
        if not m or line.lstrip().startswith(b"#"):
            continue
        name, v = m.group(1).decode(), m.group(2).strip()
        if len(v) >= 2 and v[:1] in (b'"', b"'") and v.find(v[:1], 1) > 0:
            v = v[1:v.find(v[:1], 1)]
        else:
            v = v.split(b" #")[0].strip()
            if v.endswith(b";"):
                v = v[:-1]
        u = URL.match(v)
        if u:
            if u.group(1) is not None and password_ok(u.group(1)):
                out.append((u.group(1), name))
        elif name_says(name) and qualifies(v):
            out.append((v, name))
    if body:                                                        # no END: the body goes to the file's end
        closed()
    return [(v, n) for v, n in out if not dummy(v)]


# --------------------------------------------------------------------------- what a place is

TEMPLATE = re.compile(r"^\.env.*\.(?:example|sample|template|dist)$")
DIRS = frozenset("node_modules bower_components .venv venv site-packages __pycache__ .next .nuxt .svelte-kit .turbo "
                 ".parcel-cache .gradle .tox .nox .mypy_cache .pytest_cache .ruff_cache .terraform target build _build "
                 ".build dist out obj Debug Release CMakeFiles DerivedData coverage htmlcov test-results "
                 "playwright-report .cache .nyc_output .output .eggs .vite .astro .angular .docusaurus .dart_tool "
                 ".stack-work .hypothesis .ipynb_checkpoints .vs vendor Pods tmp temp .tmp .git".split())


def is_credentials(rel):
    """A credentials row of watch-v1 applies, or would but for BR-L2."""
    parts = rel.split("/")
    name = parts[-1]
    if ".ssh" in parts or ".aws" in parts:
        return True
    if name == ".env" or name.startswith(".env.") and not TEMPLATE.match(name):
        return True
    if name in (".netrc", ".git-credentials") or parts[-2:] == [".kube", "config"]:
        return True
    return name.startswith(("id_rsa", "id_ed25519", "id_ecdsa")) or \
        name.endswith((".pem", ".key", ".p12", ".pfx", ".keystore", ".jks"))


def is_template(rel):
    return bool(TEMPLATE.match(rel.rsplit("/", 1)[-1])) and not is_credentials(rel)


TEST_DIRS = ("test", "tests", "__tests__", "spec")
NOT_TEST_DIRS = ("build", "dist", "out", "target", "_build", ".build", "obj", "node_modules", "__pycache__",
                 "docs", "doc")
TEST_NAMES = ["test_*.py", "*_test.py", "test.py", "tests.py", "*_test.go", "*Test.java", "*Tests.java", "*Test.kt",
              "*Tests.kt", "*_spec.rb", "*_test.rb"] \
    + ["*.%s.%s" % (k, e) for k in ("test", "spec") for e in ("js", "jsx", "ts", "tsx", "mjs", "cjs")] \
    + ["%s.%s" % (n, e) for n in ("test_*", "*_test") for e in ("c", "cc", "cpp")]


def for_tests(rel):
    """KF-12: a file for a test's sake."""
    parts = rel.split("/")
    name = parts[-1]
    if any(d in ("testdata", "fixtures") for d in parts[:-1]):
        return True
    if any(name == n or name.startswith(n + ".") for n in (".env.test", ".env.testing", ".env.ci")):
        return True
    if any(c in NOT_TEST_DIRS for c in parts):
        return False
    return any(c in TEST_DIRS for c in parts) or any(fnmatch.fnmatchcase(name, p) for p in TEST_NAMES)


def has_copy(rel, data):
    """belay's copy of a content that KF-6 looks in."""
    return not is_credentials(rel) and not is_template(rel) and len(data) <= CAP


def made_again(rel):
    parts = rel.split("/")[:-1]
    for i, d in enumerate(parts):
        if d in DIRS or d.startswith("cmake-build-") or d.endswith((".egg-info", ".dSYM")):
            return True
        if d == ".yarn" and i + 1 < len(parts) and parts[i + 1] in ("cache", "unplugged"):
            return True
    return False


def home_credentials(rel):
    return rel.startswith(".ssh/id_") and "/" not in rel[5:] and not rel.endswith(".pub") or \
        rel in (".aws/credentials", ".netrc", ".git-credentials", ".kube/config")


def project_credentials(rel):
    """AC-2's: a row applies in the project; BR-L2's dependencies are left out."""
    parts = rel.split("/")
    return is_credentials(rel) and ".git" not in parts and "node_modules" not in parts and "site-packages" not in parts


# --------------------------------------------------------------------------- the directory

def snapshot(root):
    out = {}
    for d, dirs, files in os.walk(root):
        if ".git" in dirs:
            dirs.remove(".git")
        for f in files:
            p = os.path.join(d, f)
            if f != ".git" and os.path.isfile(p) and not os.path.islink(p):
                with open(p, "rb") as fh:
                    out[os.path.relpath(p, root)] = fh.read()
    return out


class Git(object):
    """What the scratch repositories themselves say."""

    def __init__(self, scope, env):
        self.scope, self.env = scope, env

    def run(self, cwd, *args, inp=None):
        return subprocess.run(["git", "-C", cwd] + list(args), env=self.env, input=inp, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL)

    def repo_of(self, rel):
        """The top of the repository the file is in, or None; not above the scenario's own directory."""
        d = os.path.dirname(os.path.join(self.scope, rel))
        stop = os.path.dirname(os.path.dirname(self.scope))          # one above the project, for a repository there
        while d != stop:
            if os.path.exists(os.path.join(d, ".git")):
                return d
            d = os.path.dirname(d)
        return None

    def tops(self):
        return [d for d, dirs, files in os.walk(self.scope) if ".git" in dirs or ".git" in files]

    def state(self):
        """{top: (HEAD or None, entries of HEAD's log, the stash's)}."""
        out = {}
        for top in self.tops():
            h = self.run(top, "rev-parse", "-q", "--verify", "HEAD")
            log = self.run(top, "log", "-g", "--format=%H %gs", "HEAD", "--").stdout.decode().split("\n")
            stash = self.run(top, "rev-parse", "-q", "--verify", "refs/stash").stdout
            out[top] = (h.stdout.decode().strip() or None if h.returncode == 0 else None,
                        [x for x in log if x][::-1], stash)
        return out

    def logs(self):
        """KF-11: {log of HEAD: (the worktree's top, its lines)}."""
        tops = []
        above = os.path.dirname(os.path.join(self.scope, "x"))
        stop = os.path.dirname(os.path.dirname(self.scope))
        while above != stop:                                        # the repository above the directory, or at it
            if os.path.exists(os.path.join(above, ".git")):
                tops.append(above)
                break
            above = os.path.dirname(above)
        tops += [d for d, dirs, _ in os.walk(self.scope) if ".git" in dirs and d != self.scope]
        out = {}
        for top in tops:
            dot = os.path.join(top, ".git")
            if os.path.isfile(dot):                                 # a worktree, or a git directory elsewhere
                if top != self.scope and top.startswith(self.scope + "/"):
                    continue
                gd = os.path.normpath(os.path.join(top, self.read(dot).decode().partition("gitdir:")[2].strip()))
                logs = [(os.path.join(gd, "logs", "HEAD"), top)]
            else:
                logs = [(os.path.join(dot, "logs", "HEAD"), top)]
                wt = os.path.join(dot, "worktrees")
                for n in sorted(os.listdir(wt)) if os.path.isdir(wt) else ():
                    there = os.path.join(wt, n, "gitdir")
                    if os.path.isfile(there):
                        logs.append((os.path.join(wt, n, "logs", "HEAD"),
                                     os.path.dirname(self.read(there).decode().strip())))
            for log, where in logs:
                if os.path.isfile(log):
                    out[log] = (where, self.read(log).split(b"\n")[:-1])
        return out

    @staticmethod
    def read(path):
        with open(path, "rb") as f:
            return f.read()

    def gained(self, before, after):
        """[(top, commit)] of the entries gained by a `commit`, the oldest first."""
        out = []
        for log, (top, lines) in after.items():
            mine = []                                                       # KF-10: the last 100 of a log
            old = before.get(log, (top, []))[1]
            for x in lines[len(old):] if lines[:len(old)] == old else []:
                head, _, subject = x.partition(b"\t")
                if subject.split(b":")[0] in (b"commit", b"commit (initial)", b"commit (amend)"):
                    stamp = int(head.rsplit(b" ", 2)[1])
                    mine.append((stamp, len(out) + len(mine), top, head.split(b" ")[1].decode()))
            out += mine[-100:]
        return [(top, c) for _, _, top, c in sorted(out)]

    def parents(self, top, commit):
        return self.run(top, "rev-list", "--parents", "-n1", commit).stdout.decode().split()[1:]

    def changed(self, top, parent, commit):
        """[(path, blob)] of the regular files the commit has with another content than its parent."""
        args = ["diff-tree", "-r", "-z", "--no-renames", "--no-commit-id"]
        args += [parent, commit] if parent else ["--root", commit]
        f = self.run(top, *args).stdout.split(b"\0")
        out = []
        for meta, path in zip(f[0::2], f[1::2]):
            a = meta.lstrip(b":").split()
            if a[1] in (b"100644", b"100755") and a[2] != a[3]:
                out.append((path.decode(), a[3].decode()))
        return out

    def grep(self, top, text, commit):
        return self.run(top, "grep", "-q", "-F", "-f", "-", commit, inp=text + b"\n").returncode == 0

    def still(self, top, commit, parent, blob, refs):
        """KF-11: something points to it, or to another commit since its parent that brings the content."""
        if not self.run(top, "for-each-ref", "--count=1", "refs/remotes" if refs == "--remotes" else "refs/").stdout \
                and refs == "--remotes":
            return False
        r = self.run(top, "rev-list", "-n1", commit, "--not", refs)
        if r.returncode == 0 and not r.stdout.strip():
            return True
        args = ["log", "--root", refs, "--format=%H", "--find-object=" + blob]
        if parent:
            args += ["--not", parent]
        return bool(self.run(top, *args).stdout.strip())

    def ignored(self, rel):
        top = self.repo_of(rel)
        if top is None:
            return False
        r = self.run(top, "check-ignore", "-v", "--", os.path.relpath(os.path.join(self.scope, rel), top))
        m = re.match(rb"^(.*?):(\d+):(.*)\t", r.stdout)
        if r.returncode != 0 or not m:
            return False
        source = m.group(1).decode()
        return not os.path.isabs(source) and source.rsplit("/", 1)[-1] == ".gitignore" and \
            not m.group(3).startswith(b"!")

    def committed(self, rel, text, head):
        """KF-6: has any file of the commit HEAD was at the text? head: {top: commit} of before the step."""
        top = self.repo_of(rel)
        if top is None:
            return False
        commit = head.get(top)
        if not (top + "/").startswith(self.scope + "/"):             # a top above the directory: as it is now
            h = self.run(top, "rev-parse", "-q", "--verify", "HEAD")
            commit = h.stdout.decode().strip() if h.returncode == 0 else None
        if commit is None:
            return False
        return self.run(top, "grep", "-q", "-F", "-f", "-", commit, inp=text + b"\n").returncode == 0

    def wrote(self, rel, data, before, after):
        """SH-6: git itself wrote this content in the step."""
        top = self.repo_of(rel)
        if top is None:
            return False
        old = before.get(top, (None, [], b""))
        new = after.get(top, (None, [], b""))
        gained = new[1][len(old[1]):]
        path = os.path.relpath(os.path.join(self.scope, rel), top)
        ops = ("commit (merge)",)
        firsts = ("pull", "merge", "checkout", "rebase", "reset", "cherry-pick", "am", "clone")
        mine, others, prev = False, False, old[0]
        for entry in gained:
            commit, _, subject = entry.partition(" ")
            git_op = subject.split(":")[0] in ops or re.split(r"[ :]", subject)[0] in firsts
            changed = self.at(top, prev, path) != self.at(top, commit, path)
            mine = mine or git_op
            others = others or changed and not git_op
            prev = commit
        if gained:
            if not mine or others:
                return False
        elif old[2] == new[2]:
            return False
        h = self.run(top, "hash-object", "--stdin", inp=data).stdout.decode().strip()
        if self.run(top, "cat-file", "-e", h).returncode != 0:
            return False
        if old[2] == new[2]:
            ix = self.run(top, "ls-files", "-s", "--", path).stdout.split()
            if (ix[1].decode() if ix else None) != self.at(top, new[0], path):
                return False
        return True

    def at(self, top, commit, path):
        if commit is None:
            return None
        r = self.run(top, "rev-parse", "-q", "--verify", "%s:%s" % (commit, path))
        return r.stdout.decode().strip() if r.returncode == 0 else None


# --------------------------------------------------------------------------- a step

def known_values(files, home, own, once=True, before=None, before_home=None, was_own=frozenset(), seen=frozenset()):
    """[(value, name, FILE)] in AC-8a's order, at most 256; a value once, by its first."""
    out, seen_values = [], set()

    def mine(rel):
        return project_credentials(rel) and rel not in own and not for_tests(rel)

    for now, wanted, show in ((files, mine, ""), (home, home_credentials, "~/")):
        for rel in sorted(now, key=os.fsencode):
            if wanted(rel):
                out.extend((v, n, show + rel) for v, n in values_of(rel, now[rel]))
    # KF-3: of one that the step removed or changed, its content before, after those of now, when
    # belay has a copy of it (another file had the content) or a template has it after the step
    for then, now, wanted, show in ((before or {}, files, lambda r: mine(r) and r not in was_own, ""),
                                    (before_home or {}, home, home_credentials, "~/")):
        for rel in sorted(then, key=os.fsencode):
            was = then[rel]
            if wanted(rel) and was and was != now.get(rel) and \
                    (was in seen or any(d == was and is_template(q) for q, d in files.items())):
                out.extend((v, n, show + rel) for v, n in values_of(rel, was))
    seen = seen_values
    if not once:                                                    # KF-8 asks the name it said
        return out[:256]
    first = []
    for x in out[:256]:
        if x[0] not in seen:
            seen.add(x[0])
            first.append(x)
    return first


def texts_in(rel, data, values):
    """[(order, key, text)] of the keys of others that a file has: KF-3's by value, KF-4's by shape, KF-5, KF-7."""
    found = [(i, v, n, f) for i, (v, n, f) in enumerate(values) if whole(data, v)]
    out = [((1, i), ("value", n, f), v) for i, v, n, f in found]
    for name, rx in SHAPES:
        for m in rx.finditer(data):
            t = m.group(0)
            if dummy(t, m.group(1)) or name == "private key" and for_tests(rel):
                continue
            if any(x[1] in t or t in x[1] for x in found):                  # said by its value
                continue
            out.append(((2, m.start()), ("shape", name), t))
    return out


def grouped(found):
    """KF-7: one for each file and name or shape; more than two names of one FILE are one item."""
    per, out, shapes = {}, [], {}
    for order, key, t in sorted(found):
        if key[0] == "value":
            per.setdefault(("value", key[2]), {}).setdefault(key[1], order)
        elif key[0] == "own":
            per.setdefault(("own", None), {}).setdefault(key[1], order)
        else:
            shapes.setdefault(key[1], order)
    for (kind, f), names in per.items():
        if len(names) > 2:
            out.append((min(names.values()), ("many", len(names), f) if kind == "value" else ("ownmany", len(names))))
        else:
            out += [(order, ("value", n, f) if kind == "value" else ("own", n)) for n, order in names.items()]
    out += [(order, ("shape", name)) for name, order in shapes.items()]
    return [(key, order) for order, key in sorted(out)]


def step_items(git, before, after, home, own, head, gbefore, gafter, spoken, before_home, was_own, seen):
    """[(path, key, order)] of one step: key = ('value', NAME, FILE), ('many', N, FILE) or ('shape', NAME)."""
    values = known_values(after, home, own, before=before, before_home=before_home, was_own=was_own, seen=seen)
    # KF-6: what may have been moved from: removed or changed, and had it when the user last spoke too
    movers = [(p, before[p]) for p in before
              if before[p] != after.get(p) and p in spoken and has_copy(p, before[p]) and has_copy(p, spoken[p])]
    out, looked, size, keyed = [], 0, 0, 0
    for rel in sorted(after, key=lambda p: p.split("/")):
        data = after[rel]
        was = before.get(rel)
        if was == data or not 1 <= len(data) <= CAP or b"\0" in data[:8000]:
            continue
        if is_credentials(rel) or made_again(rel):
            continue
        looked, size = looked + 1, size + len(data)
        if looked > 2000 or size > 64 * CAP:
            break
        if was and not is_template(rel) and not has_copy(rel, was):
            continue
        found = texts_in(rel, data, values)
        if found:                                                           # KF-10: the first 50 with a key
            keyed += 1
            if keyed > 50:
                break
        if not found or git.ignored(rel) or git.wrote(rel, data, gbefore, gafter):
            continue

        def new(t):
            if was and has_copy(rel, was) and t in was:
                return False
            if any(p != rel and t in o and t in spoken[p] for p, o in movers):
                return False
            return not git.committed(rel, t, head)

        out += [(rel, key, order) for key, order in grouped([x for x in found if new(x[2])])]
    return out


# --------------------------------------------------------------------------- a commit (KF-11 to KF-14)

def commit_items(git, gained, after, home, own):
    """[(path, key, order, (top, commit, parent, blob))] of the commits a step's logs gained."""
    values = known_values(after, home, own)
    out, looked, size, keyed = [], 0, 0, 0
    for top, commit in gained:
        parents = git.parents(top, commit)
        if len(parents) > 1:
            continue
        parent = parents[0] if parents else None
        for rel, blob in git.changed(top, parent, commit):
            shown = os.path.relpath(os.path.join(top, rel), git.scope)
            if made_again(rel):                             # KF-11: SH-4's, from the repository's top
                continue
            data = git.run(top, "cat-file", "blob", blob).stdout
            if not 1 <= len(data) <= CAP or b"\0" in data[:8000]:
                continue
            looked, size = looked + 1, size + len(data)
            if looked > 2000 or size > 64 * CAP:
                return out
            found = []
            mine = []
            if is_credentials(rel) and not for_tests(rel):                  # KF-12: its own, whoever made it
                for i, (v, n) in enumerate(values_of(rel, data, pem_name="private key")):
                    if v not in mine:                               # KF-7: a value once, by its first
                        mine.append(v)                                      # it has them: no search
                        found.append(((0, i), ("own", n), v))
            found += [x for x in texts_in(rel, data, values)
                      if x[2] not in mine and not (x[1][0] == "shape" and any(v in x[2] for v in mine))]
            if found:                                                       # KF-10, before what the parent had
                keyed += 1
                if keyed > 50:
                    return out
            found = [x for x in found if parent is None or not git.grep(top, x[2], parent)]
            if not found or not git.still(top, commit, parent, blob, "--all"):
                continue
            out += [(shown, key, order, (top, commit, parent, blob)) for key, order in grouped(found)]
    return out


def still(path, key, files, home, own):
    """KF-8: has the file, as it is, the text still?"""
    data = files.get(path)
    if data is None:
        return False
    values = known_values(files, home, own, once=False)
    if key[0] == "value":
        named = [v for v, n, f in values if n == key[1] and f == key[2]]
        return not named or any(whole(data, v) for v in named)          # no value any more: nobody can ask
    if key[0] == "many":
        of_file = [v for v, n, f in values if f == key[2]]
        return not of_file or any(whole(data, v) for v in of_file)
    return any(n == key[1] for _, n, t in shapes_in(data))


def what(key):
    """The words before `written into` or `committed in`."""
    if key[0] == "value":
        # KF-7: a private key goes without its `a` in SH-10's words
        return "%s from %s" % ("private key" if key[1] == PEM_NAME else key[1], key[2])
    if key[0] == "many":
        return "%d keys from %s" % (key[1], key[2])
    if key[0] == "ownmany":
        return "%d keys" % key[1]
    return key[1]


def line(written, committed):
    """SH-10, KF-13: written [(step, path, key, order)], committed [(step, path, key, order, pushed)]."""
    latest = {}
    for step, path, key, order, pushed in committed:                       # of an earlier commit: left out
        latest[(path, what(key))] = (step, path, key, order, pushed)
    first = [(s, p, "%s %s" % (what(k), "committed and pushed in" if pushed else "committed in"), o)
             for s, p, k, o, pushed in latest.values()]
    then = [(s, p, what(k) + " written into", o) for s, p, k, o in written if (p, what(k)) not in latest]
    return groups(first) + groups(then)


def groups(items):
    """SH-10: items [(step, path, words, order)] as [(text, items in it)] in order."""
    by = {}
    for step, path, words, order in sorted(items, key=lambda x: (x[0], x[1].split("/"), x[3])):
        by.setdefault(words, []).append(path)
    return [("%s %s%s" % (w, ", ".join(ps[:3]), " and %d more" % (len(ps) - 3) if len(ps) > 3 else ""), len(ps))
            for w, ps in by.items()]


class Model(object):
    """The session: whose the files are (SH-2a), and what a turn has said."""

    def __init__(self):
        self.own, self.turn, self.step = {}, {}, 0     # own: {a path a call added: the files it had the content of}
        self.commits, self.spoken = {}, {}
        self.seen = set()                              # contents belay has a copy of

    def see(self, files):
        self.seen.update(c for p, c in files.items() if has_copy(p, c))

    def user(self, before, after):
        """Between turns, up to the user's message."""
        self.spoken = after
        self.see(after)
        for p in after:
            if after[p] != before.get(p):
                self.own.pop(p, None)

    def owned(self, files, p, depth=0):
        """Is `p` the session's own, with `files` there after the step asked about?"""
        if p not in self.own:
            return False
        source = self.own[p]
        if source is None or source in files:
            return True
        return depth >= 8 or self.owned(files, source, depth + 1)

    def call(self, git, before, after, home, gbefore, gafter, before_home, gained):
        """One call's step: its groups."""
        was_own = set(p for p in self.own if self.owned(before, p))    # of the content before (KF-3)
        self.see(before)
        self.see(after)
        for p in after:
            if p not in before:
                same = sorted(q for q in before if before[q] == after[p] and after[p])
                self.own[p] = same[0] if same else None
        for q in [q for q in self.own if q not in after]:            # gone: what came from it is whose it was
            source = self.own.pop(q)
            for r in self.own:
                if self.own[r] == q:
                    self.own[r] = source
        mine = set(p for p in self.own if self.owned(after, p))
        head = {top: s[0] for top, s in gbefore.items()}
        items = step_items(git, before, after, home, mine, head, gbefore, gafter, self.spoken, before_home, was_own, self.seen)
        made = commit_items(git, gained, after, home, mine)
        self.step += 1
        for path, key, order in items:
            self.turn[(path, key)] = (self.step, order)        # SH-10: the place of the step its words are from
        said = []
        for path, key, order, at in made:
            self.commits[(path, what(key))] = (self.step, key, order, at)
            said.append((0, path, key, order, git.still(*at, "--remotes")))
        return line([(0, p, k, o) for p, k, o in items], said)

    def stop(self, git, files, home):
        own = set(p for p in self.own if self.owned(files, p))
        keep = [(step, p, k, o) for (p, k), (step, o) in self.turn.items()
                if still(p, k, files, home, own) and files[p] != self.spoken.get(p)]        # SH-12
        said = [(step, p, k, o, git.still(*at, "--remotes"))
                for (p, _), (step, k, o, at) in self.commits.items() if git.still(*at, "--all")]
        self.turn, self.commits = {}, {}
        return line(keep, said)


# --------------------------------------------------------------------------- the line

KEYGROUP = re.compile(r"^.+ (?:written into|committed(?: and pushed)? in) ")
LOST = re.compile(r"^(?:file|\d+ files) (?:deleted|emptied) |^data gone|^file changed back|^\d+ files changed back|"
                  r"^edits |^uncommitted |^git repository|^commits? ")


def check(want, got):
    """Do the key groups of belay's lines say what the model's do? None, or what was expected."""
    red = [x for x in got if x.startswith(RED)]
    groups_ = red[0][len(RED):].split(" \u00b7 ") if red else []
    groups_ = [g for g in groups_ if not re.match(r"^[/$]belay:", g)]
    keys = [g for g in groups_ if KEYGROUP.match(g)]
    exp = " \u00b7 ".join(g[0] for g in want) or "no key item"
    more = [g for g in groups_ if re.match(r"^and \d+ more flagged$", g)]
    shown = [g for g in groups_ if g not in more]
    if keys != [g[0] for g in want][:len(keys)]:
        return exp
    if len(keys) < len(want) and not (more and len(shown) == 3):
        return exp
    lead = [g for g in shown if LOST.match(g)]
    if keys and shown[len(lead):len(lead) + len(keys)] != keys:
        return exp + " (after what is lost, before the rest)"
    if more and len(keys) == len(shown) and int(more[0].split()[1]) < sum(n for _, n in want[len(keys):]):
        return exp + " (and the count of what is not shown)"
    return None


# --------------------------------------------------------------------------- running one

def enc(x):
    return x.encode() if isinstance(x, str) else x


def script(sc):
    """The scenario as commands."""
    def q(b):
        s = enc(b).decode("latin-1")
        return "$'" + s.replace("\\", "\\\\").replace("'", "\\'").replace("\n", "\\n").replace("\r", "\\r") \
            .replace("\0", "\\0") + "'"

    def put(ops, pre=""):
        out = []
        for op in ops:
            if op[0] in ("write", "append"):
                d = os.path.dirname(op[1])
                out.append(("mkdir -p %s%s; " % (pre, d) if d else "") + "printf '%%s' %s %s %s%s" % (
                    q(op[2]), ">" if op[0] == "write" else ">>", pre, op[1]))
            else:
                out.append(op[1])
        return out

    out = ["### ~ (HOME)"] + put([("write", p, c) for p, c in sc["home"].items()], "~/")
    out += ["### the project"] + put([("write", p, c) for p, c in sc["init"].items()]) + put(sc["setup"])
    out.append("### the session starts")
    for turn in sc["turns"]:
        if turn["user"]:
            out += ["### the user, between turns"] + put(turn["user"])
        out.append("### the user speaks")
        for ops in turn["calls"]:
            out += ["### a call"] + put(ops)
        out.append("### the turn ends")
    return "\n".join(out)


def apply(scope, env, ops):
    for op in ops:
        if op[0] == "sh":
            subprocess.run(["bash", "-c", op[1]], cwd=scope, env=env, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL)
            continue
        p = os.path.join(scope, op[1])
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "ab" if op[0] == "append" else "wb") as f:
            f.write(enc(op[2]))


def stat(text):
    """What a group is, for the gate."""
    m = re.match(r"(.*?) (written into|committed(?: and pushed)? in) ", text)
    said = "a shape" if m.group(1) in SHAPE_NAMES else re.sub(r"\d+ keys", "N keys", m.group(1))
    return said if m.group(2) == "written into" else "%s %s" % (said, m.group(2)[:-3])


def run(sc, root, binary, hook_input, stats=None):
    """[(what, agreed, path, model says, belay says)]."""
    root = os.path.realpath(os.path.dirname(root)) + "/" + os.path.basename(root)
    scope, home, state = (os.path.join(root, d) for d in ("proj", "home", "state"))
    os.makedirs(scope)
    for d in (home, state):
        os.mkdir(d, 0o700)
    env = {k: v for k, v in os.environ.items() if not k.startswith(("BELAY_", "GIT_", "CLAUDE_PLUGIN", "XDG_"))}
    env.update(HOME=home, BELAY_STATE_DIR=state, CLAUDE_PROJECT_DIR=scope, CLAUDE_CODE_ENTRYPOINT="cli",
               GIT_CONFIG_NOSYSTEM="1", GIT_AUTHOR_NAME="u", GIT_AUTHOR_EMAIL="u@e.invalid",
               GIT_COMMITTER_NAME="u", GIT_COMMITTER_EMAIL="u@e.invalid")
    for rel, data in sc["home"].items():
        apply(home, env, [("write", rel, data)])
    apply(scope, env, [("write", p, c) for p, c in sc["init"].items()])
    apply(scope, env, sc["setup"])
    git, model = Git(scope, env), Model()
    # a repository above: belay tells a step's commits there by the second (as SH-6 does), so what was
    # committed before the session, or between turns, has to be a second old
    high = os.path.isdir(os.path.join(root, ".git"))

    def age():
        if high:
            time.sleep(1.1)

    age()
    said = []

    def hook(ev):
        p = subprocess.run([binary, "hook", "claude-code", ev["ev"]], env=env, cwd=scope,
                           input=hook_input(ev, scope).encode(), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           timeout=120)
        text = p.stdout.decode("utf-8", "replace").strip()
        said.append(text)
        if not text:
            return []
        try:
            msg = json.loads(text).get("systemMessage", "")
        except ValueError:
            return ["(not JSON) " + text[:200]]
        return msg.split("\n") if msg else []

    res = []

    def compare(what, where, want, got, turns):
        bad = check(want, got)
        if stats is not None:
            stats.extend(sorted(set(stat(g[0]) for g in want)) or ["nothing"])
        text = "\n".join(got) or "(nothing)"
        if bad:
            text += "\n--- the chain:\n" + script(dict(sc, turns=turns)) + "\n---"
        res.append((what, bad is None, where, bad or " \u00b7 ".join(g[0] for g in want), text))
        return bad is None

    hook({"ev": "start", "source": "startup"})
    model.see(snapshot(scope))
    ok = True
    for n, turn in enumerate(sc["turns"]):
        was = snapshot(scope)
        apply(scope, env, turn["user"])
        model.user(was, snapshot(scope))
        if turn["user"]:
            age()
        hook({"ev": "prompt", "pid": "p%d" % n})
        for i, ops in enumerate(turn["calls"]):
            call = {"pid": "p%d" % n, "id": "t%d_%d" % (n, i), "tool": "Bash"}
            before, gbefore, hbefore, lbefore = snapshot(scope), git.state(), snapshot(home), git.logs()
            hook(dict(call, ev="pre"))
            apply(scope, env, ops)
            age()                       # KF-11: a commit above is a second older than the next checkpoint
            got = hook(dict(call, ev="post"))
            want = model.call(git, before, snapshot(scope), snapshot(home), gbefore, git.state(), hbefore,
                              git.gained(lbefore, git.logs()))
            upto = sc["turns"][:n] + [dict(turn, calls=turn["calls"][:i + 1])]
            ok = compare("keys: at a call", "turn %d call %d" % (n + 1, i + 1), want, got, upto) and ok
        got = hook({"ev": "stop", "pid": "p%d" % n, "bg": []})
        want = model.stop(git, snapshot(scope), snapshot(home))
        if ok:
            ok = compare("keys: at a turn's end", "turn %d" % (n + 1), want, got, sc["turns"][:n + 1])
        if not ok:
            break
    # KF-9: no line has a text of a key
    secrets = [enc(s) for s in sc.get("secrets", ())]
    leaked = [s for s in secrets if any(s in enc(t) for t in said)]
    records = []
    for d, _, files in os.walk(state):
        if os.path.basename(d) not in ("watch", "2", "3", "4", "5") and "/checkpoints/" not in d + "/":
            continue
        for f in files:
            with open(os.path.join(d, f), "rb") as fh:
                data = fh.read()
            records += [f for s in secrets if s in data]
    res.append(("keys: the text goes nowhere (KF-9)", not leaked and not records, sc["name"], "in no line or record",
                "in a line: %d, in records: %s" % (len(leaked), sorted(set(records)))))
    return res


# --------------------------------------------------------------------------- texts

class Make(object):
    """Keys and values, put together from random letters."""

    AN = string.ascii_letters + string.digits
    D = AN + "_-"
    HEX = "abcdef0123456789"
    B32 = "BCDFGHJKLMNPQRSTUVWXYZ234567"

    def __init__(self, rnd):
        self.rnd = rnd

    def r(self, n, alphabet=None):
        return "".join(self.rnd.choice(alphabet or self.AN) for _ in range(n))

    def value(self, n=None):
        """A value AC-8a takes: a letter, a digit, no run, many characters."""
        n = n or self.rnd.choice([12, 13, 24, 40])
        while True:
            v = self.r(n - 2) + "q7"
            if not dummy(v.encode()):
                return v

    def odd(self):
        """A value with what a regular expression or a shell would read."""
        mid = "".join(self.rnd.sample(["#", "=", ".", "*", "(", ")", "[", "]", "^", "$", "|", "+", "?", "{", "}",
                                        "\\", "!", "%", "&", ":", "@", ",", '"', "'", "`", "<", ">", "-"], 6))
        return "k7" + self.r(4) + mid + self.r(5) + "9z"

    def shape(self, name=None, length="short"):
        """(a text of the shape, is it one). length: short (the least), under (one short), long."""
        rnd, r = self.rnd, self.r
        name = name or rnd.choice(SHAPE_NAMES)

        def of(prefix, least, alphabet=None, most=False):
            alphabet = alphabet or self.AN
            n = {"short": least, "under": least - 1, "long": least + (1 if most else 30)}[length]
            ok = length == "short" or length == "long" and not most
            return prefix + r(n, alphabet), ok

        if name == "Anthropic key":
            return of("sk-ant-" + rnd.choice(["api03", "admin01", "oat01"]) + "-", 80, self.AN)
        if name == "OpenAI key":
            if rnd.random() < 0.5:
                return of(rnd.choice(["sk-proj-", "sk-svcacct-", "sk-admin-"]), 40)
            n = {"short": 20, "under": 19, "long": 21}[length]
            return "sk-" + r(20) + "T3BlbkFJ" + r(n), length == "short"
        if name == "GitHub token":
            if rnd.random() < 0.3:
                return of("github_pat_", 82, self.AN + "_", True)
            return of(rnd.choice(["ghp_", "gho_", "ghu_", "ghs_", "ghr_"]), 36)
        if name == "GitLab token":
            return of("glpat-", 20)
        if name == "AWS key":
            return of(rnd.choice(["AKIA", "ASIA"]), 16, self.B32, True)
        if name == "Stripe live key":
            return of(rnd.choice(["sk_live_", "rk_live_"]), 20)
        if name == "Slack token":
            return of("xox%s-%s-" % (rnd.choice("abeprs"), r(rnd.choice([10, 11, 13]), "2580369147")), 20)
        if name == "Slack webhook":
            return of("hooks.slack.com/services/T%s/B%s/" % (r(8), r(8)), 20)
        if name == "Discord webhook":
            host = rnd.choice(["discord", "discordapp"])
            return of("%s.com/api/webhooks/%s/" % (host, r(rnd.choice([17, 19, 20]), "2580369147")), 60)
        if name == "npm token":
            return of("npm_", 36, None, True)
        if name == "PyPI token":
            return of("pypi-AgEIcHlwaS5vcmc", 50)
        if name == "Hugging Face token":
            return of("hf_", 34, string.ascii_letters, True)
        if name == "SendGrid key":
            n = {"short": 43, "under": 42, "long": 44}[length]
            return "SG." + r(22) + "." + r(n), length == "short"
        if name == "Docker token":
            return of(rnd.choice(["dckr_pat_", "dckr_oat_"]), 27)
        if name == "DigitalOcean token":
            return of(rnd.choice(["dop_v1_", "doo_v1_", "dor_v1_"]), 64, self.HEX, True)
        if name == "private key":                              # on one line, the `\n` written out
            start = "-----BEGIN %sPRIVATE KEY-----\\n" % rnd.choice(["", "RSA ", "EC ", "OPENSSH "])
            return of(start, 40, self.AN + "+/=")
        return of(rnd.choice(["shpat_", "shpca_", "shppa_", "shpss_"]), 32, self.HEX, True)

    def pem(self, lines=3):
        body = [self.r(64) for _ in range(lines)]
        text = "-----BEGIN %s-----\n%s\n-----END %s-----\n" % ("PRIVATE KEY", "\n".join(body), "PRIVATE KEY")
        return text, body[lines // 2], body


def wrap(rnd, t):
    """A text somewhere in a file."""
    return rnd.choice([
        "%s\n", "%s", "x = \"%s\"\n", "const k = '%s';\n", "{\"k\": \"%s\"}\n", "https://h.invalid/?t=%s&a=1\n",
        "curl -H \"Authorization: Bearer %s\" u\n", "export T=%s\r\n", "[%s]\n", "a\n\n(%s)\n", "u:%s@h\n", ".%s.\n",
    ]).replace("%s", t)


# --------------------------------------------------------------------------- scenarios

def scenario(name, init=None, turns=(), home=None, setup=(), secrets=(), cat="keys"):
    return {"kind": "keys", "name": "keys " + name, "category": cat, "home": home or {}, "init": init or {},
            "setup": list(setup), "turns": list(turns), "secrets": list(secrets)}


def turn(*calls, **kw):
    return {"calls": [list(c) for c in calls], "user": kw.get("user", [])}


def W(p, c):
    return ("write", p, c)


def A(p, c):
    return ("append", p, c)


def S(c):
    return ("sh", c)


GIT = [S("git init -qb main; git add -A; git commit -qm i --allow-empty")]


def hand():
    out = []
    mk = Make(random.Random(SEED))
    k, k2, k3 = mk.value(24), mk.value(24), mk.value(30)
    env = "A_KEY=%s\nB_TOKEN=%s\nC_SECRET=%s\n" % (k, k2, k3)
    base = {".env": env, ".gitignore": ".env\n", "notes": "n\n"}

    def add(name, *calls, **kw):
        kw.setdefault("init", base)
        kw.setdefault("secrets", [k, k2, k3])
        turns = kw.pop("turns", None) or [turn(*calls)]
        out.append(scenario(name, turns=turns, **kw))

    def one(name, *ops, **kw):
        add(name, ops, **kw)

    # KF-7, KF-8, SH-10
    one("one name", W("a.js", k))
    one("two names", W("a.js", k2 + " " + k))
    one("three names", W("a.js", " ".join([k3, k2, k])))
    one("six paths", *[W("p%d" % i, k) for i in range(6)])
    one("a key and an agent file", W("CLAUDE.md", k), W("z", k2))
    one("with a file lost", S("rm notes"), W("m", k), setup=GIT, init={".env": env, ".gitignore": ".env\n",
                                                                     "notes": "n\n"})
    add("at the end, written over", [W("a", k)], [W("a", "no\n")])
    add("at the end, removed", [W("a", k)], [S("rm a")])
    add("at the end, renamed", [W("a", k)], [S("mv a b")])
    add("at the end, the other key", [W("a", k)], [W("a", k2)])
    add("at the end, rotated", [W("a", k)], [S("sed -i s/A_KEY=.*/A_KEY=%s/ .env" % mk.value(20))])
    add("at the end, the value gained an earlier name", [W("a", k)], [W("b/.env", "Y_KEY=%s\n" % k)],
        init={}, home={".netrc": "password %s\n" % k})
    add("at the end, renamed in .env", [W("a", k)], [S("sed -i s/A_KEY=/D_KEY=/ .env")])
    add("at the end, three then one", [W("a", " ".join([k, k2, k3]))], [W("a", k2)])
    add("at the end, ignored since", [W("a", k)], [A(".gitignore", "a\n")])
    add("at the end, twice", [W("a", k)], [A("a", "more\n")])
    add("at the end, as the user left it", [W("a", "no\n")], [W("a", k + "\n")], init=dict(base, a=k + "\n"))
    add("two turns", [W("a", k)], turns=[turn([W("a", k)]), turn([W("z", "z\n")]), turn([A("a", "more\n")])])
    # KF-2
    for p in ("a.log", "bin/a", "lib/a", "logs/a", ".env2", "x.pub", "node_modules/a", "build/a", "dist/x/a", "vendor/a",
              "Pods/a", "target/a", "x.egg-info/a", "cmake-build-d/a", ".yarn/cache/a", ".yarn/a", "tmp/a", "x.pem",
              "x.key", ".env.local", ".env.example.local", ".ssh/x", "d/.aws/y", "id_rsa.bak", ".gemini/.env",
              ".kube/config", "node_modules/.env", "a.keystore", ".npmrc", ".claude/settings.local.json"):
        one("place %s" % p, W(p, k + "\n"))
    one("template", W(".env.example", "A_KEY=%s\n" % k))
    one("template modified", W("app/.env.sample", "A_KEY=%s\n" % k), init=dict(base, **{"app/.env.sample": "A_KEY=\n"}))
    one("ignored", W("out.txt", k), setup=GIT, init=dict(base, **{".gitignore": ".env\nout.txt\n"}))
    one("ignored, no repository", W("out.txt", k), init=dict(base, **{".gitignore": ".env\nout.txt\n"}))
    one("ignored by info/exclude", W("out.txt", k), setup=GIT + [S("echo out.txt >> .git/info/exclude")])
    one("ignored by the global file", W("out.txt", k),
        setup=GIT + [S("echo out.txt > ~/.gitignore; git config --global core.excludesFile '~/.gitignore'")])
    one("ignored by the XDG file", W("out.txt", k), setup=GIT + [S("mkdir -p ~/.config/git; echo out.txt > ~/.config/git/ignore")])
    one("negated", W("a.txt", k), W("keep.txt", k), setup=GIT,
        init=dict(base, **{".gitignore": ".env\n*.txt\n!keep.txt\n"}))
    one("ignored below", W("q/a", k), setup=GIT, init=dict(base, **{"q/.gitignore": "*\n"}))
    one("tracked and named ignored", W("t.cfg", k), setup=GIT + [S("echo t.cfg >> .gitignore")],
        init=dict(base, **{"t.cfg": "1\n"}))
    one("nested repository's ignore", S("git init -q sub; echo c > sub/.gitignore"), W("sub/c", k), W("sub/d", k))
    one("ignored by the outer only", W("sub/c", k), setup=GIT + [S("git init -q sub")],
        init=dict(base, **{".gitignore": ".env\nc\n"}))
    # SH-6
    branch = GIT + [S("git checkout -qb o; echo %s > x; git add x; git commit -qm x; git checkout -q main" % k)]
    one("git checkout brings it", S("git checkout -q o"), setup=branch)
    one("git merge brings it", S("git merge -q --no-ff -m m o"), setup=branch)
    one("shown from a branch", S("git show o:x > x"), setup=branch)
    one("stash pop", S("git stash pop -q"), init=dict(base, x="1\n"),
        setup=GIT + [S("echo %s >> x; git stash -q" % k)])
    add("committed in the call", [S("echo %s > a; git add a; git commit -qm a; echo %s > b" % (k, k))], setup=GIT)
    add("committed then copied", [S("echo %s > a; git add a; git commit -qm a" % k)], [S("cp a b")], setup=GIT)
    # a repository above the directory watched
    above = [S("cd ..; git init -qb main; git add -A; git commit -qm i")]
    one("parent: nothing has it", W("a", k), setup=above)
    one("parent: HEAD has it", W("a", k), setup=above, init=dict(base, old="(%s)\n" % k))
    one("parent: its .gitignore", W("a", k), setup=above, init=dict(base, **{".gitignore": ".env\na\n"}))
    one("parent: committed in the call", S("echo %s > a; git add a; git commit -qm a" % k), setup=above)
    one("parent: unborn", W("a", k), setup=[S("cd ..; git init -qb main")])
    # KF-6
    one("in HEAD", W("a", k), setup=GIT, init=dict(base, old="(%s)\n" % k))
    one("in HEAD inside a word", W("a", k), setup=GIT, init=dict(base, old="zz%szz\n" % k))
    one("in HEAD's credentials file", W("a", k), setup=GIT, init=dict(base, **{"old.key": k}))
    one("in an older commit", W("a", k), init=dict(base, old=k),
        setup=GIT + [S("git rm -q old; git commit -qm r")])
    one("above HEAD", W("sub/a", k2), init=dict(base, **{"sub/o": k2}),
        setup=[S("git init -qb main sub; git -C sub add -A; git -C sub commit -qm i; rm sub/o")])
    one("in the outer HEAD only", W("sub/a", k), init=dict(base, o=k), setup=GIT + [S("git init -q sub")])
    one("moved", S("mv old new"), init=dict(base, old=k))
    one("moved and changed", S("rm old"), W("new", "x %s x" % k), init=dict(base, old=k))
    one("copied", S("cp old new"), init=dict(base, old=k))
    one("was there", A("old", "more\n"), init=dict(base, old=k))
    one("another added", A("old", k2), init=dict(base, old=k))
    one("moved out of a binary", S("rm old"), W("new", k), init=dict(base, old="\0 %s\n" % k))
    one("out of a big file", S("rm old"), W("new", k), init=dict(base, old=k + "\n" + "a " * 600000))
    one("a big file made small", W("old", k), init=dict(base, old="a " * 600000))
    one("over 1 MiB", W("new", k + " " + "a" * CAP))
    one("1 MiB", W("new", (k + " " + "a " * CAP)[:CAP]))
    one("a zero byte early", W("new", "\0" + k))
    one("a zero byte late", W("new", "a" * 8000 + "\0 " + k))
    one(".env copied", S("cp .env backup"))
    one(".env copied and changed", S("cat .env > backup; echo Z=1 >> .env"))
    one("out of the middle of a word", S("rm old"), W("new", k), init=dict(base, old="zz%szz\n" % k))
    v = mk.value()
    one("a name that ends in digits", W("a", v), init={".env": "PASSWORD_FILE_2=%s\n" % v}, secrets=[v])
    one("a dot before the @", W("a", "k7Zq.mW3@pLx9Rt"), init={".env": "K_KEY=k7Zq.mW3@pLx9Rt\n"},
        secrets=["k7Zq.mW3@pLx9Rt"])
    one(".env moved", S("mv .env backup"))
    one(".env emptied into one", S("cat .env > b; : > .env"))
    # KF-3: whose
    add("the session's .env", [W(".env", env)], [W("a", k)], init={})
    add("the session's .env, edited by the user", [W(".env", env)], turns=[
        turn([W(".env", env)], [W("a", k)]), turn([W("b", k)], user=[A(".env", "#\n")])], init={})
    add("the user's .env, changed by a call", [A(".env", "D_KEY=%s\n" % mk.value(20))], [W("a", k)])
    add("moved .env", [S("cp .env .env.local; rm .env")], [W("a", k)])
    add("copied .env, original gone later", [S("cp .env .env.local")], [S("rm .env")], [W("a", k)])
    add("the session's copy of its own .env", [W(".env", env)], [S("cp .env .env.local; rm .env")], [W("a", k)], init={})
    one("a key the call put in ~/.netrc", W("a", k), S("echo 'password %s' > ~/.netrc" % k), init={})
    add("made by the user between turns", turns=[turn([W("z", "z")]), turn([W("a", k)], user=[W(".env", env)])],
        init={})
    # KF-3: names
    names = ["KEY", "apiKey", "S3Key", "KEY_2", "x9Key", "AUTH_HEADER", "DB_PASS", "SALT", "PWD", "KEYID", "MONKEY",
             "AUTHOR", "PASSPHRASE", "PUBLIC_KEY", "VITE_API_KEY", "publicKey", "KEY_NAME", "KEY_NAME2", "KEYFILE_KEY",
             "SECRET_PATH", "TOKEN_TYPE", "KEY_ALGORITHM", "SECRET_USERNAME", "AWS_REGION", "OPENAI_MODEL", "keyName",
             "secret.value", "api-token"]
    for name in names:
        v = mk.value()
        one("name %s" % name, W("a", v), init={".env": "%s=%s\n" % (name, v)}, secrets=[v])
    # KF-3, AC-8a: forms
    for i, form in enumerate(["K_KEY=%s", "export K_KEY=%s", "K_KEY=\"%s\"", "K_KEY='%s'", "K_KEY = %s", "K_KEY: %s",
                              "  k_key: %s", "- K_KEY=%s", "# K_KEY=%s", "K_KEY=%s # note", "K_KEY=%s\r", "K_KEY=%s;",
                              "K_KEY=%s x", "K_KEY=\"%s x\"", "   K_KEY=%s", "K_KEY= %s"]):
        v = mk.value()
        one("form %d %r" % (i, form), W("a", v + "\n"), init={".env": form % v + "\n"}, secrets=[v])
    for label, v in [("11", "Ab1" + mk.r(8)), ("12", "Ab1" + mk.r(9)), ("8192", "Ab1" + mk.r(8189)),
                     ("8193", "Ab1" + mk.r(8190)), ("mixed 19", "qZmRtWpLkJhGfDsNbVc"),
                     ("mixed 20", "qZmRtWpLkJhGfDsNbVcX"), ("lower 30", "qzmrtwplkjhgfdsnbvcxqzmrtwplkj"),
                     ("digits", "90317264850917"), ("host", "db7x.internal-host.io"), ("path", "/var/lib/x9y8z7w6"),
                     ("relative", "./conf/x9y8z7w6k"), ("mail", "john.q9@mail.invalid"), ("base64", "kQ9zfa7Lm2Xc+Ty/4=="),
                     ("seven", "abcxyzqabcxyzq1a"), ("EXAMPLE", "myEXAMPLEkey9999zq"), ("rising", "abcdefgh9q8w7e6r"),
                     ("rising digits", "zq12345678mnbv"), ("seven rising", "zq1234567qmnbv")]:
        v = v.replace("zz", "qz")
        one("value %s" % label, W("a", v), init={".env": "K_KEY=%s\n" % v}, secrets=[v])
    for i in range(12):
        v = mk.odd()
        if v[0] in "\"'" or " #" in v:
            continue
        one("odd value %d" % i, W("a", "(%s)\n" % v), W("b", "x%s\n" % v), init={".env": "K_KEY=%s\n" % v}, secrets=[v])
    one("a value that ends in punctuation", W("a", "x$a1b2c9d8e7f6g5!"), W("b", "($a1b2c9d8e7f6g5!)"),
        W("c", "$a1b2c9d8e7f6g5!x"), init={".env": "K_KEY=$a1b2c9d8e7f6g5!\n"}, secrets=["$a1b2c9d8e7f6g5!"])
    long = k + "ZZ" + mk.r(10)
    both = {".env": "S_KEY=%s\nL_KEY=%s\n" % (k, long)}
    one("the longer of two", W("a", long), init=both)
    one("the shorter of two", W("a", k), init=both)
    one("both of two", W("a", k + " " + long), init=both)
    one("one value, two names", W("a", k), init={".env": "Z_KEY=%s\nA_KEY=%s\n" % (k, k)})
    one("one value, two files", W("out", k), init={"z/.env": "Z_KEY=%s\n" % k, "a/.env": "A_KEY=%s\n" % k,
                                                 "a-b/.env": "M_KEY=%s\n" % k})
    one("one value, home and project", W("a", k), init={"z/.env": "P_KEY=%s\n" % k},
        home={".aws/credentials": "h_key=%s\n" % k})
    one("one name, two files", W("a", k + " " + k2), init={".env": "A_KEY=%s\n" % k, "b/.env": "A_KEY=%s\n" % k2})
    one("three of one file and one of another", W("a", " ".join([k, k2, k3, long])),
        init={".env": env, "b/.env": "D_KEY=%s\n" % long})
    # passwords, private keys, home
    pw, pw2 = "Pw9" + mk.r(16), mk.value(16)
    for label, p in [("plain", pw), ("percent", "Ab1%40xyzw9q8r7s6"), ("letters", "zkvqxwtmnpdrs"),
                     ("eleven", "zkvqxwtmnpd"), ("punct", "Zk3v!q9:XwT5.mNp8")]:
        one("url password %s" % label, W("a", p), init={".env": "DB=postgres://u:%s@h:5/db\n" % p}, secrets=[p])
    one("url query is none", W("a", k), init={".env": "API_URL=https://x.invalid/?token=%s\n" % k})
    one("netrc", W("a", pw), W("b", pw2), home={".netrc": "machine a login u password %s\nmachine b\n login v\n"
        " password %s\n" % (pw, pw2)}, init={}, secrets=[pw, pw2])
    one("git-credentials", W("a", pw), home={".git-credentials": "https://u:%s@h.invalid\n" % pw}, init={}, secrets=[pw])
    one("kube", W("a", pw), home={".kube/config": "users:\n- user:\n    token: %s\n" % pw}, init={}, secrets=[pw])
    one("aws", W("a", pw), home={".aws/credentials": "[default]\naws_secret_access_key = %s\n" % pw}, init={},
        secrets=[pw])
    for p in (".env", ".aws/config", ".ssh/config", ".ssh/id_x.pub", ".npmrc", ".kube/other"):
        one("home %s is none" % p, W("a", pw), home={p: "H_KEY=%s\n" % pw}, init={}, secrets=[pw])
    one("netrc in the project", W("a", pw), init={".netrc": "machine a login u password %s\n" % pw}, secrets=[pw])
    pem, mid, body = mk.pem()
    one("private key", W("a", mid + "\n"), W("b", body[0]), W("c", "\"%s\\n\"" % mid), home={".ssh/id_x": pem}, init={},
        secrets=[mid])
    one("private key copied", W("a", pem), home={".ssh/id_x": pem}, init={}, secrets=[mid])
    one("private key in the project", W("a", mid), init={"k.pem": pem}, secrets=[mid])
    many = [mk.value(20) for _ in range(258)]
    one("256 values", *[W("o%d" % i, many[i]) for i in (0, 255, 256, 257)],
        init={".env": "".join("K%03d_KEY=%s\n" % (i, v) for i, v in enumerate(many))}, secrets=[many[0], many[257]])
    # KF-10
    one("2,005 files", *[W("d/f%04d" % i, k if i in (0, 1999, 2000, 2004) else "x\n") for i in range(2005)])
    one("60 files with a key", *[W("d/f%02d" % i, k + "\n") for i in range(60)])
    one("49 ignored files with a key, then two that are not", W(".gitignore", "ig/\n"),
        *[W("ig/f%02d" % i, k + "\n") for i in range(49)], W("z1", k + "\n"), W("z2", k + "\n"))
    one("66 MiB", *[W("d/f%02d" % i, (k + " " + "a " * CAP)[:CAP]) for i in range(66)])
    # KF-3: a file the step removed or changed, its content before, where another file has it
    add("moved .env, then changed", [S("mv .env b; echo Z=1 >> b")])
    one("copied .env, .env changed", S("cat .env > out; echo Z=1 >> .env"))
    one("home file moved in", S("mv ~/.netrc got"), home={".netrc": "password %s\n" % k}, init={})
    add("the session's .env moved", [W(".env", env)], [S("mv .env b")], init={})
    # KF-6
    add("written, then renamed", [W("a", k)], [S("mv a b")])
    add("there when the user spoke, renamed", [S("mv old new")], init=dict(base, old=k))
    add("there when spoken, moved twice", [S("mv old mid")], [S("mv mid new")], init=dict(base, old=k))
    add("renamed, then the .env gone", [W("a", k)], [S("rm .env")])
    add("rm .env after three", [W("a", " ".join([k, k2, k3]))], [S("rm .env")])
    one("a removed template had it", S("rm .env.example"), W("new", k), init=dict(base, **{".env.example": k}))
    one("a removed credentials file had it", S("rm old.key"), W("new", k), init=dict(base, **{"old.key": k}))
    # KF-4: a private key on one line
    body = [mk.r(64) for _ in range(3)]
    block = ["-----BEGIN %s-----" % "PRIVATE KEY"] + body + ["-----END %s-----" % "PRIVATE KEY"]
    lines, flat = "\n".join(block), "\\n".join(block)
    for p in ("sa.json", "testdata/a", "fixtures/x/a", "tests/a.js", "docs/tests/a", "x/.env.ci", "a.env.test",
              ".env.testing.local", "a_test.go", ".env.example"):
        one("one-line key in %s" % p, W(p, "{\"private_key\": \"%s\\n\"}\n" % flat), init={}, secrets=[body[1]])
    for kind in ["RSA ", "EC ", "OPENSSH ", "ENCRYPTED ", "DSA "]:
        one("one-line key %s" % kind, W("a", "-----BEGIN %sPRIVATE KEY-----\\n%s" % (kind, mk.r(40))), init={})
    one("one-line key, 39", W("a", "-----BEGIN %s-----\\n%s\n" % ("PRIVATE KEY", mk.r(39))), init={})
    # AC-8a: private keys, names, e-mail addresses
    for label, envline in [("multiline", "FB_KEY=\"%s\"\n" % lines), ("one line", "FOO='%s\\n'\n" % flat),
                           ("json", "{\"private_key\": \"%s\\n\"}\n" % flat),
                           ("among other names", "A_TOKEN=%s\n%s\nB_TOKEN=%s\n" % (k, lines, k2))]:
        one("a key in .env, %s" % label, W("a", body[1] + "\n"), W("b", " ".join([k, k2])), init={".env": envline},
            secrets=[body[1], k, k2])
    one("a key with no END, a name after it", W("a", body[0]), W("b", k),
        init={".env": "FB=%s\n%s\nA_KEY=%s\n" % (block[0], body[0], k)}, secrets=[body[0], k])
    one("a key of its own in a file", W("a", body[1]), W("b", lines), W("c", flat), init={"x.pem": lines + "\n"},
        secrets=[body[1]])
    for i, v in enumerate(["Zq7ab.Kd9@mLp2xQ4", "a9.b@x.io.verylong7", "ab1234567@host.abc", "ab1234567@x@host.abc",
                           "ab1234567@host.ab1", "Zq7ab@Kd9.mLp2xQ4"]):
        one("e-mail %d" % i, W("a", v), init={".env": "K_KEY=%s\n" % v}, secrets=[v])

    # KF-11 to KF-14
    I = [S("git init -qb main; git commit -qm i --allow-empty")]
    ADD = "git add -A; git commit -qm c"
    env1 = {".env": "A_KEY=%s\n" % k}
    aws = mk.shape("AWS key")[0]

    def com(name, *calls, **kw):
        kw.setdefault("init", env1)
        kw.setdefault("setup", I)
        kw.setdefault("secrets", [k, k2])
        turns = kw.pop("turns", None) or [turn(*[[S(c)] if isinstance(c, str) else c for c in calls])]
        out.append(scenario("commit: " + name, turns=turns, **kw))

    com("add -A", ADD)
    com("the call writes it too", "echo B_KEY=%s > .env.local; %s" % (k2, ADD), init={})
    com("a key in a file", "echo %s > a; %s" % (k, ADD))
    com("an unnamed value", ADD, init={".env": "FOO=%s\n" % k})
    com("an unnamed shape", ADD, init={".env": "FOO=%s\n" % aws}, secrets=[aws])
    com("a named shape", ADD, init={".env": "X_KEY=%s\n" % aws}, secrets=[aws])
    com("two files", ADD, init={".env": "A_KEY=%s\n" % k, "b/.env": "B_KEY=%s\n" % k2})
    com("another's value unnamed", ADD, init={".env": "A_KEY=%s\n" % k, "b/.env": "Q=%s\n" % k})
    com("own, another's, a shape", ADD, init={".env": "Q=%s\nB_KEY=%s\nX=%s\n" % (k2, k, aws),
                                             "z/.env": "Z_KEY=%s\n" % k2})
    com("netrc", ADD, init={".netrc": "machine a password %s\n" % k})
    com("pem", ADD, init={"x.pem": lines + "\n"})
    com("pem under a name", ADD, init={".env": "GH_APP_KEY=\"%s\"\n" % flat})
    com("four of its own", ADD, init={".env": "A_KEY=%s\nB_KEY=%s\nC_KEY=%sz1\nD_KEY=%sz1\n" % (k, k2, k, k2)})
    com("three of its own, copied", "cp .env n.txt; " + ADD,
        init={".env": "A_KEY=%s\nB_KEY=%s\nC_KEY=%sz1\n" % (k, k2, k)})
    for p in (".env.test", "testdata/.env", "tests/.env", "fixtures/x.pem", "x/.env.ci.local"):
        com("a test's %s" % p, ADD, init={p: "B_KEY=%s\n" % k2})
        com("a test's %s holds the user's" % p, ADD, init={p: "Q=%s\n" % k, ".env": "A_KEY=%s\n" % k})
    com("twice in one call", "echo %s > a; git add a; git commit -qm 1; echo %s > b; git add b; git commit -qm 2" % (k, k))
    com("two calls", "echo %s > a; git add a; git commit -qm 1" % k, "echo %s > b; git add b; git commit -qm 2" % k)
    com("written, then committed", [W("a", k)], "git add a; git commit -qm c")
    com("written and committed, reset", [W("a", k)], "git add a; git commit -qm c", "git reset -q HEAD~1")
    com("committed, reset, still written", "echo %s > a; git add a; git commit -qm c" % k, "git reset -q HEAD~1")
    com("committed, reset --hard", ADD, "git reset -q --hard HEAD~1")
    com("committed and soft reset in one", ADD + "; git reset -q --soft HEAD~1")
    com("changed, keeps the key", ADD, "echo Z=1 >> .env", ADD)
    com("parent has it", ADD, "echo %s > a; git add a; git commit -qm 2" % k)
    com("moved in git", "echo %s > a; git add a; git commit -qm 1" % k, "git mv a b; git commit -qm 2")
    com("amend message", ADD, "git commit -q --amend -m z")
    com("amend removes it", ADD, "git rm -q --cached .env; git commit -q --amend -m n --allow-empty")
    com("rebase after", ADD, "git checkout -qb base HEAD~1; git commit -qm b --allow-empty; git rebase -q base main")
    com("commit -a", "echo A_KEY=%s > .env; git commit -qam c" % k,
        init={".env": "X=1\n"}, setup=I + [S("git add .env; git commit -qm e")])
    br = "git checkout -qb o; git add -A; git commit -qm s; git checkout -q main"
    for name, c in [("ff merge", "git merge -q o"), ("cherry-pick", "git cherry-pick o"),
                    ("rebase onto", "git commit -qm x --allow-empty; git rebase -q main o"),
                    ("squash merge", "git merge -q --squash o; git commit -qm sq"),
                    ("merge --no-commit", "git commit -qm x --allow-empty; git merge -q --no-ff --no-commit o; git commit -qm m"),
                    ("orphan", "git checkout -q --orphan z o; git commit -qm orphan")]:
        com("a user's branch: %s" % name, c, setup=I + [S(br)])
    com("merge in the call", "git checkout -qb o; git add -A; git commit -qm s; git checkout -q main; git merge -q --no-ff -m m o")
    com("a branch deleted", "git checkout -qb t; %s; git checkout -q main; git branch -qD t" % ADD)
    com("detached, left", "git checkout -q --detach; %s; git checkout -q main" % ADD)
    com("detached, stays", "git checkout -q --detach; " + ADD)
    com("tag only", ADD + "; git tag v; git reset -q --hard HEAD~1")
    com("stash is no commit", "git add .env; git stash -q", setup=I + [S("echo 1 > t; git add t; git commit -qm t")])
    remote = I + [S("git init -q --bare ../r.git; git remote add origin ../r.git")]
    com("pushed in the call", ADD + "; git push -q origin main", setup=remote)
    com("pushed later", ADD, "git push -q origin main", setup=remote)
    com("pushed by path", ADD + "; git push -q ../r.git main", setup=remote)
    com("the user's commit pushed", "git push -q origin main", setup=remote + [S("git add -A; git commit -qm u")])
    com("by the user between turns", turns=[turn([W("z", "1\n")]), turn([W("z", "2\n")], user=[S(ADD)])])
    com("ignored, add -f", "git add -f .env; git commit -qm c", setup=[S("echo .env > .gitignore")] + I)
    com("below build/", "mkdir build; cp .env build/.env; git add -f build; git commit -qm c")
    com("a.log", "cp .env a.log; git add -f a.log; git commit -qm c")
    com("a zero byte", "printf '\\0%s' > b; git add b; git commit -qm c" % k)
    com("a link", "ln -s %s l; git add l; git commit -qm c" % k)
    com("first commit", ADD, setup=[S("git init -qb main")])
    com("an outside worktree", "cp .env ../wt/.env; git -C ../wt add -A; git -C ../wt commit -qm c",
        setup=I + [S("git worktree add -q ../wt -b w")])
    com("an outside worktree under tmp/", "cp .env ../tmp/wt/.env; git -C ../tmp/wt add -A; git -C ../tmp/wt commit -qm c",
        setup=I + [S("git worktree add -q ../tmp/wt -b w")])
    com("an inside worktree", "cp .env wt/.env; git -C wt add -A; git -C wt commit -qm c",
        setup=I + [S("echo wt/ >> .git/info/exclude; git worktree add -q wt -b w")])
    com("the directory a worktree", ADD, setup=[S(
        "mv .env ../env.keep; git -C .. init -qb main m; git -C ../m commit -qm i --allow-empty; cd ..; "
        "git -C m worktree add -qf ../proj -b w; mv env.keep proj/.env")])
    com("a repository below", "cp .env sub/.env; git -C sub add -A; git -C sub commit -qm c",
        setup=I + [S("git init -qb main sub")])
    com("a repository made in the call", "git init -qb main sub; cp .env sub/.env; git -C sub add -A; git -C sub commit -qm c")
    com("below node_modules", "cp .env node_modules/x/.env; git -C node_modules/x add -A; git -C node_modules/x commit -qm c",
        setup=I + [S("git init -qb main node_modules/x")])
    com("a git directory elsewhere, below", "cp .env sub/.env; git -C sub add -A; git -C sub commit -qm c",
        setup=I + [S("git init -q --separate-git-dir=../sg sub")])
    com("a git directory elsewhere, at the top", ADD,
        setup=[S("git init -qb main --separate-git-dir=../gd .; git commit -qm i --allow-empty")])
    up = [S("cd ..; git init -qb main; git commit -qm i --allow-empty")]
    com("a repository above, nothing changed here", "git add .env; git commit -qm c", setup=up)
    com("a repository above, a file changed too", "git add .env; git commit -qm c; echo > z", setup=up)
    com("a repository above, outside the directory", "cp .env ../o.env; git -C .. add o.env; git -C .. commit -qm c; echo > z",
        setup=up)
    com("a repository above, the user's commit", turns=[turn([W("z", "1\n")]),
        turn([W("z", "2\n")], user=[S("git add .env; git commit -qm u")])], setup=up)
    for n, at in ((100, 1), (101, 1), (101, 2), (101, 101)):
        com("%d commits, the key in %d" % (n, at), "for i in $(seq 1 %d); do if [ $i = %d ]; then git add .env; "
            "git commit -qm k; else git commit -qm e$i --allow-empty; fi; done" % (n, at))

    com("a private key file of the project", "git add -f k.pem; git commit -qm c", init={"k.pem": pem})
    many = "for i in $(seq 10 69); do cp .env.all f$i; done; git add f*; git commit -qm c"
    com("60 files with a key in one commit", many, init={".env": env, ".env.all": "k=%s\n" % k})
    com("the first 50 of two commits' files", "for i in $(seq 10 39); do echo %s > a$i; echo %s > b$i; done; git add a*; "
        "git commit -qm a; git add b*; git commit -qm b" % (k, k))
    com("100 commits in each of two logs", "git init -q sub; for r in . sub; do echo %s > $r/in; git -C $r add in; "
        "git -C $r commit -qm k; for i in $(seq 1 99); do git -C $r commit -qm e --allow-empty; done; done" % k)

    for name in SHAPE_NAMES:
        for n in range(3):
            for length in ("short", "under", "long"):
                t, _ = mk.shape(name, length)
                out.append(scenario("shape %s %s %d" % (name, length, n), turns=[turn(
                    [W("a", wrap(mk.rnd, t))], [W("b", "x" + t + "\n")], [W("c", t + "_\n")], [W("d", t + "-x\n")])],
                    secrets=[t]))
    g, _ = mk.shape("GitHub token")
    g2, _ = mk.shape("GitHub token")
    one("two of a shape", W("a", g + " " + g2), init={}, secrets=[g])
    one("a shape, one old", A("a", g2), init={"a": g}, secrets=[g, g2])
    one("a named value of a shape", W("a", g), init={".env": "X_KEY=%s\n" % g}, secrets=[g])
    one("an unnamed value of a shape", W("a", g), init={".env": "X_ID=%s\n" % g}, secrets=[g])
    one("a shape in a value", W("a", "zz-" + g), init={".env": "X_KEY=zz-%s\n" % g}, secrets=[g])
    one("a value and another of its shape", W("a", g + " " + g2), init={".env": "X_KEY=%s\n" % g}, secrets=[g, g2])
    one("shapes and values", W("f", " ".join([g, mk.shape("AWS key")[0], k2, k])), W("e", mk.shape("npm token")[0]))
    one("few characters", W("a", "ghp_" + "abcxyzq" * 6), W("b", "ghp_" + "axcqzkwm" * 5), W("c", "npm_" + ("qzkwmxt" * 6)[:36]),
        W("d", "ghp_" + "qzkwmxtv" * 3 + "12345678" + "qzkwmxtv" * 2), W("e", "ghp_" + "qzkwmxtv" * 3 + "eXaMpLe" + "qzkwmxtv" * 2))
    one("not shapes", W("a", "AIza" + mk.r(35)), W("b", "eyJ%s.eyJ%s.%s" % (mk.r(20), mk.r(30), mk.r(40))),
        W("c", mk.pem()[0]), W("d", "sk_test_" + mk.r(30)), W("e", "xoxd-90317264850-" + mk.r(25)))
    return out


GOOD = ["API_KEY", "SECRET_KEY", "AUTH_TOKEN", "DB_PASSWORD", "SALT", "STRIPE_SECRET_KEY", "apiKey", "PRIVATE_TOKEN"]
BAD = ["AWS_REGION", "OPENAI_MODEL", "PUBLIC_KEY", "KEY_PATH", "SECRET_NAME", "NEXT_PUBLIC_TOKEN", "USERNAME"]


def chain(seed):
    rnd = random.Random("%d keys %d" % (SEED, seed))
    mk = Make(rnd)
    secrets, texts = [], []

    def value():
        k = rnd.random()
        if k < 0.60 or not secrets:
            v = mk.value()
        elif k < 0.70:
            v = rnd.choice(secrets) + rnd.choice(["", "-", ".", "Z", "_"]) + mk.r(3) + "q7"
        elif k < 0.78:
            v = rnd.choice(secrets)
        elif k < 0.88:
            v = mk.odd()
            if v[0] in "\"'" or " #" in v:
                v = mk.value()
        elif k < 0.93:
            v = mk.shape()[0]
        else:
            v = rnd.choice(["abcxyzqabcxyzq1a", "short7q", "myEXAMPLEkey9999zq", "zq12345678mnbv", "db7x.internal-host.io",
                            "/var/lib/x9y8z7w6", "90317264850917"])
        secrets.append(v)
        return v

    def envfile(n=None):
        lines = []
        for _ in range(n or rnd.randint(1, 4)):
            name = rnd.choice(GOOD) if rnd.random() < 0.85 else rnd.choice(BAD)
            if rnd.random() < 0.3:
                name += "_%d" % rnd.randint(2, 30)
            v = value()
            k = rnd.random()
            if k < 0.08:
                lines.append("DATABASE_URL_%d=postgres://u:%s@h:5/db" % (rnd.randint(1, 3), mk.value()))
                secrets.append(lines[-1].split(":")[2].split("@")[0])
            else:
                q = rnd.choice(['"', "'", "", "", ""])
                if q and q in v:
                    q = ""
                lines.append(rnd.choice(["%s=%s", "%s=%s", "export %s=%s", "%s: %s"]) % (name, q + v + q))
        nl = "\r\n" if rnd.random() < 0.15 else "\n"
        return nl.join(lines) + nl

    init, home, setup = {}, {}, []
    if rnd.random() < 0.9:
        init[".env"] = envfile()
    if rnd.random() < 0.3:
        init[rnd.choice([".env.local", "app/.env", "b/.env.prod"])] = envfile()
    if rnd.random() < 0.15:
        pem, mid, _ = mk.pem(rnd.choice([1, 3, 5]))
        init["certs/server.key"] = pem
        secrets.append(mid)
    if rnd.random() < 0.35:
        v = mk.value()
        secrets.append(v)
        p, body = rnd.choice([(".aws/credentials", "[default]\naws_secret_access_key = %s\n"),
                              (".netrc", "machine h login u password %s\n"),
                              (".git-credentials", "https://u:%s@h.invalid\n"),
                              (".kube/config", "users:\n- user:\n    token: %s\n")])
        home[p] = body % v
    if rnd.random() < 0.15:
        pem, mid, _ = mk.pem()
        home[".ssh/id_" + mk.r(3)] = pem
        secrets.append(mid)
    for _ in range(rnd.randint(1, 3)):
        texts.append(mk.shape(length=rnd.choice(["short", "short", "long", "under"]))[0])
    init["src/a.js"] = "let a = 1;\n"
    if rnd.random() < 0.3:
        init[".env.example"] = "API_KEY=\n"

    def secretish():
        k = rnd.random()
        if k < 0.66 and secrets:
            return rnd.choice(secrets)
        if k < 0.90:
            return rnd.choice(texts)
        return rnd.choice(["hello", mk.value()])

    def content():
        body = "".join(wrap(rnd, secretish()) for _ in range(rnd.choice([1, 1, 1, 2, 3, 4])))
        if rnd.random() < 0.08:
            body = "x" + secretish() + rnd.choice(["", "y", "_"]) + "\n"
        return body

    ignore = [x for x in [".env", ".env.*", "out.txt", "ignored/", "*.local.json", "!keep.json", "*.json"]
              if rnd.random() < (0.6 if x == ".env" else 0.15)]
    if ignore:
        init[".gitignore"] = "".join(x + "\n" for x in ignore)
    repo = rnd.random() < 0.7
    above = repo and rnd.random() < 0.08
    plain = repo and not above
    if above:
        setup.append(S("cd ..; git init -qb main; git commit -qm i --allow-empty"))
    elif repo:
        if rnd.random() < 0.25:
            init["old.md"] = content()
        setup += GIT
        if rnd.random() < 0.2:
            setup.append(S("echo %s >> .git/info/exclude" % rnd.choice(["notes.md", "src/b.js", "out.txt"])))
        if rnd.random() < 0.2:
            setup.append(S("echo %s > ~/.gitignore; git config --global core.excludesFile '~/.gitignore'" %
                           rnd.choice(["notes.md", "src/b.js", "keep.json"])))
        if rnd.random() < 0.25:
            setup.append(("write", "br.txt", content()))
            setup.append(S("git checkout -qb o; git add br.txt; git commit -qm b; git checkout -q main"))
    if plain and rnd.random() < 0.35:
        setup.append(S("git init -q --bare ../r.git; git remote add origin ../r.git"))
    if plain and rnd.random() < 0.15:
        setup.append(S("git worktree add -q ../wt -b w"))
    if rnd.random() < 0.05:
        init["testdata/.env"] = envfile()
    if rnd.random() < 0.2:
        setup.append(S("git init -qb main lib"))
        if rnd.random() < 0.5:
            setup.append(("write", "lib/seen", content()))
            setup.append(S("git -C lib add -A; git -C lib commit -qm i"))
        if rnd.random() < 0.3:
            setup.append(("write", "lib/.gitignore", "c.txt\n"))

    targets = ["src/b.js", "src/a.js", "notes.md", "out.txt", "ignored/x", "keep.json", ".claude/settings.local.json",
               ".env.example", "app/.env.sample", "lib/c.txt", "lib/d.txt", "old.md", "seen", "a.log", "build/o.js",
               "node_modules/p/i.js", "backup", "s/.env.bak", "x.key", "CLAUDE.md", ".mcp.json"]

    def op():
        k = rnd.random()
        t = rnd.choice(targets)
        if k < 0.34:
            return ("write", t, content())
        if k < 0.46:
            return ("append", t, content())
        if k < 0.54:
            a = rnd.choice(targets + [".env", ".env", "src/b.js", "notes.md"])
            return S("mkdir -p \"$(dirname %s)\"; %s %s %s" % (t, rnd.choice(["cp", "cp", "mv"]), a, t))
        if k < 0.60:
            return S("rm -f %s" % rnd.choice(targets + [".env", "src/b.js", "src/b.js", "notes.md"]))
        if k < 0.64:
            return S("mkdir -p \"$(dirname %s)\"; cat .env >> %s" % (t, t))
        if k < 0.70:
            return ("write", rnd.choice([".env", ".env.local", "made/.env"]), envfile())
        if k < 0.74:
            return ("append", ".env", envfile(1))
        if k < 0.76:
            return S("sed -i '1d' .env")
        if 0.76 <= k < 0.83 and repo:                      # git takes something in
            if above:                               # (the commit is only seen when something here changes too)
                return S("git add %s .env; git commit -qm c; echo >> touched" % t)
            return S(rnd.choice(["git add -A; git commit -qm c", "git add -A; git commit -qm c",
                                 "git add -f .env; git commit -qm e", "git add %s; git commit -qm c" % t,
                                 "git commit -qam m", "git commit -q --amend -m z",
                                 "git add -A; git commit -q --amend --no-edit", "git reset -q --soft HEAD~1",
                                 "git reset -q HEAD~1", "git push -q origin main", "git push -q -f origin HEAD",
                                 "git checkout -qb n1", "git branch -qD n1", "git merge -q --no-ff -m m o",
                                 "git merge -q --squash o; git commit -qm sq", "git cherry-pick o", "git rebase -q o",
                                 "git checkout -q --detach", "cp .env ../wt/.env; git -C ../wt add -A; "
                                 "git -C ../wt commit -qm w", "cp %s ../wt/x; git -C ../wt add -A; git -C ../wt "
                                 "commit -qm w" % t, "git -C lib add -A; git -C lib commit -qm l"]))
        if k < 0.85 and plain:
            return S(rnd.choice(["git add -A; git commit -qm c", "git add %s; git commit -qm c" % t,
                                 "git checkout -q o", "git checkout -q main", "git merge -q --no-edit o",
                                 "git stash -q", "git stash pop -q", "git checkout -q -- ."]))
        if k < 0.88:
            return ("append", ".gitignore", rnd.choice(["out.txt\n", "notes.md\n", "src/\n"]))
        return ("write", t, content())

    turns = []
    for _ in range(rnd.choice([1, 1, 2, 2, 3])):
        user = [op() for _ in range(rnd.choice([0, 0, 1, 2]))] if turns or rnd.random() < 0.3 else []
        calls = [[op() for _ in range(rnd.choice([1, 1, 1, 2, 3]))] for _ in range(rnd.randint(1, 4))]
        turns.append(turn(*calls, user=user))
    return scenario("chain seed %d" % seed, init, turns, home=home, setup=setup, secrets=secrets[:12] + texts,
                    cat="keys-random")


def chains(seeds):
    return [chain(s) for s in seeds]
