#!/usr/bin/env python3
"""An independent model of prune's object sweep, and the runs that compare the binary with it.

Written from the pin rows PR-6', PR-7', PR-8', WR-15' (state-chunks.md; amendments in
state-retention.md and state-retention-watch.md), CH-15, and the rows they cite (CH-2, CH-5, CH-9,
CH-12, PR-1 to PR-3, PR-11). Nothing here was derived from src/. It reads objects through
independent.py (itself written from the pin) and shares nothing with the C code.

READINGS (where the pin text does not decide; the plainest reading taken):
 S1 "reaches": a root reaches its record's `object`, `pre` and `post` objects, through every L to
    its parts, and through every D's `S` items (a D or an L); an object's children are the
    objects its items name. P objects reach no object. `stored` of an entry (`E` item, or a `V`
    line or a P line, found as the key "stored" of the JSON line) names a store copy: the 64 hex
    digits are the copy's file name, `store/<2 hex>/<62 hex>`, as the objects' are.
 S2 "a root that stays" is the root of a checkpoint that stays, a directory under checkpoints/ with
    a meta.json. A directory with no meta.json is no checkpoint (WR-15 says so); its root reaches
    nothing.
 S3 a legacy checkpoint is one with a manifest.ndjson (whole file) and no manifest.root; its
    lines are JSON, each entry's "stored" marks a store copy. A manifest.delta is private to the
    state directory (ST-3), so it is not modelled.
 S4 the bytes PR-7' counts are the sizes of the files removed (object file bytes, store file
    bytes), not payload bytes; `objects` and `store_objects` count files.
 S5 PR-1 to PR-3 select which checkpoints stay: a checkpoint is removed only when outside every
    limit given (older than --keep-days N by its created_ns; not among the last --keep-last N ids),
    never when newest, kept (log's "kept", or --keep-id), or id >= --keep-from.
 S8 the bytes `store_bytes` says are the bytes the store sweep frees, PR-11's temporaries included
    (PR-7 "the store's objects and bytes"; PR-11 is the same run's store work); `store_objects`
    counts copies only and `store_temps` the temporaries.
 S9 the cursor (WR-2, WR-3) is the checkpoint of the watch's last step, the highest id the watch wrote.
 S6 a store file named `.tmp-*` older than a day is PR-11's, counted as `store_temps`, not as a
    store object; a younger one stays. A file under objects/ or store/ whose name is not the 64 hex
    digits split 2 + 62 is not an object or a copy and is never counted as one.
 S13 PR-6'' / V5-A7 / V5-A8: an entry (a regular file) is hash-only when its scope-relative path (a chunked
    entry's path is its frame's prefix + name) is a credentials path -- the basename `.env`, `.env.*`,
    `*.pem`, `*.key`, `*.p12`, `*.pfx`, `id_rsa*`, `id_ed25519*`, `id_ecdsa*`, `.netrc`, `.git-credentials`,
    `.kube/config`, or any file below a `.ssh` or `.aws` component (BR-L2 not applied: a match inside
    node_modules counts) -- except `.ssh/authorized_keys` and `authorized_keys2`, and except a Python test
    source (`*.py`, not conftest.py, no build/doc directory component, below a test/tests/__tests__/spec
    component or named test_*.py, *_test.py, test.py, tests.py). Such an entry marks no copy.
 S14 "reached at another path": an object is judged at the prefix it is reached at; reached at two or more
    prefixes (across every staying root, or twice in one) every copy below it is kept, credentials
    included, and the objects below it likewise. A legacy manifest has no objects: each line is judged by
    its own path. The rule's two directory-name exceptions (interpreter claims under .git/hooks etc.) are
    not modelled; no generated path uses them.
 S15 CH-15a: "above the newest" is an id greater than every complete checkpoint's; "a capture completes
    past it" is the next capture, whose id the pin says is past every directory.
 S7 the sweep is never done in a dry run: nothing under the state directory changes (PR-7'': tmp/
    included; only the lock file is aside, as before), and the `$TMPDIR` the run was given stays empty.
 S16 PR-6''' (two_pass below): `--keep-id` makes a checkpoint kept for good (KP-3), so a prune between
    the passes that gives it keeps the checkpoint for the other run's locked plan; a prune between the
    passes is a whole prune (its own plan and sweep, none of its passes interleaved with the other's);
    the unlocked pass only marks, the sweep is the locked pass's; a checkpoint captured between the
    passes is the newest and so stays by its plan. The objects present at the sweep are those the
    state holds then. "Reads" is: every object the checkpoint reaches is present after the sweep. A
    pass-1 mark of a checkpoint another prune then removed is kept as a mark (it only keeps more).
 S17 a model checkpoint's reach is a random set of abstract objects, shared between checkpoints; an
    object no checkpoint reaches (garbage) is present from the start; a checkpoint's created time is
    its id in days; a clock step is a change of `now` between the passes of up to three days either
    way (--keep-days N keeps a checkpoint created at or after now - N days, S5).
"""
import binascii
import json
import os
import re
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import independent as ind  # noqa: E402

MUTANT = os.environ.get("CHUNK_SWEEP_MUTANT", "")   # the model's own mutants (selftest sets them)
HEX62 = re.compile(r"[0-9a-f]{62}")
STORED_RE = re.compile(rb'"stored":"([0-9a-f]{64})"')


# ---- the state's layout ---------------------------------------------------------------------

def scope_dir(state):
    d = os.path.join(state, "scopes")
    names = sorted(os.listdir(d))
    assert len(names) == 1, names
    return os.path.join(d, names[0])


def listing(sd, kind):
    """{hexname: file size} of objects/ or store/ (S6)."""
    out = {}
    base = os.path.join(sd, kind)
    if not os.path.isdir(base):
        return out
    for shard in os.listdir(base):
        sp = os.path.join(base, shard)
        if not (re.fullmatch(r"[0-9a-f]{2}", shard) and os.path.isdir(sp)):
            continue
        for fn in os.listdir(sp):
            if HEX62.fullmatch(fn):
                out[shard + fn] = os.lstat(os.path.join(sp, fn)).st_size
    return out


def store_temps(sd, now, day=86400):
    base = os.path.join(sd, "store")
    old, young = [], []
    if not os.path.isdir(base):
        return old, young
    for root, _, files in os.walk(base):
        for fn in files:
            if fn.startswith(".tmp-"):
                p = os.path.join(root, fn)
                (old if now - os.lstat(p).st_mtime > day else young).append((p, os.lstat(p).st_size))
    return old, young


def checkpoints(sd):
    """{id: dir} of checkpoint directories; `meta` says whether meta.json exists."""
    out = {}
    cd = os.path.join(sd, "checkpoints")
    for n in os.listdir(cd):
        if n.isdigit():
            p = os.path.join(cd, n)
            out[int(n)] = (p, os.path.exists(os.path.join(p, "meta.json")))
    return out


# ---- the reachable set (PR-6', S1, S2, S3) ---------------------------------------------------

BUILD_DIRS = {b"build", b"dist", b"out", b"target", b"_build", b".build", b"obj", b"node_modules", b"__pycache__"}
DOC_DIRS = {b"docs", b"doc"}
TEST_DIRS = {b"test", b"tests", b"__tests__", b"spec"}
CRED_SUFFIX = (b".pem", b".key", b".p12", b".pfx")
CRED_PREFIX = (b"id_rsa", b"id_ed25519", b"id_ecdsa")


def python_test_source(path):
    """V5-A8 (1): a Python source that is a test file (policy-v1, "Test file"), conftest.py excepted."""
    comps = path.split(b"/")
    base = comps[-1]
    if not base.endswith(b".py") or base == b"conftest.py":
        return False
    if any(c in BUILD_DIRS or c in DOC_DIRS for c in comps):
        return False
    if any(c in TEST_DIRS for c in comps[:-1]):
        return True
    return (base.startswith(b"test_") or base.endswith(b"_test.py") or base in (b"test.py", b"tests.py"))


def hash_only(path):
    """V5-A7 and V5-A8: a regular file at this path (relative to the scope) keeps no copy: a credentials
    row (BR-81 to BR-94, BR-L1 holds, BR-L2 does not) matches it, it is no Python test source, and no
    interpreter claims to keep it (`.ssh/authorized_keys`, `authorized_keys2`)."""
    if python_test_source(path):
        return False
    comps = path.split(b"/")
    base = comps[-1]
    below = comps[:-1]
    if b".ssh" in below or b".aws" in below:
        if base in (b"authorized_keys", b"authorized_keys2") and below[-1:] == [b".ssh"]:
            return False
        return True
    return (base == b".env" or base.startswith(b".env.") or base.endswith(CRED_SUFFIX)
            or base.startswith(CRED_PREFIX) or base in (b".netrc", b".git-credentials")
            or comps[-2:] == [b".kube", b"config"])


class Reach:
    """PR-6'': what the mark reaches. An object is read with its directory's path (the prefix it is first
    reached at); reached again at the same prefix it is not read again, at another every copy below it is
    kept. An entry whose path is hash-only (and that sits below an object reached at one prefix, or in a
    manifest line of its own) marks no copy."""

    def __init__(self, sd):
        self.sd = sd
        self.rep = ind.Report()
        self.store = ind.Store(sd, self.rep)
        self.objects = set()
        self.seen = set()
        self.info = {}          # object -> [(rel path bytes or None, abs path or None, stored)]
        self.prefixes = {}      # object -> set of prefixes
        self.lines = []         # (abs path, stored) of verbatim and legacy lines
        self.errors = []
        self.read_count = {}    # object -> times decoded (once, CH-9)

    def line_entry(self, ln):
        for m in STORED_RE.finditer(ln):
            try:
                path, o = ind.line_path(ln)
            except Exception:
                path, o = None, {}
            self.lines.append((path, o.get("type", "reg"), m.group(1).decode()))

    def mark_object(self, name, prefix=b""):
        if (name, prefix) in self.seen:
            return
        self.seen.add((name, prefix))
        self.objects.add(name)
        self.prefixes.setdefault(name, set()).add(prefix)
        if name not in self.info:
            self.read_count[name] = self.read_count.get(name, 0) + 1
            kind, n, payload = self.store.get(name)
            direct, kids = [], []
            if kind == ind.KIND_L:
                if MUTANT != "skip_lists":
                    kids = [(c, b"") for c in ind.parse_l(payload, n, self.rep, "L")]
            elif kind == ind.KIND_P:
                lines, _ = ind.parse_p(payload, n, self.rep, "P")
                for ln in lines:
                    self.line_entry(ln)
            else:
                self.collect(ind.parse_d(payload, n, self.rep, "D"), b"", direct, kids)
            self.info[name] = (direct, kids)
        direct, kids = self.info[name]
        for c, rel in kids:
            self.mark_object(c, prefix + rel)

    def collect(self, items, rel, direct, kids):
        for tag, name, data, span in items:
            if tag == ind.E:
                st = data["f"].get("stored")
                if st is not None:
                    direct.append((rel + name, data["type"], st.decode() if isinstance(st, bytes) else st))
            elif tag == ind.V:
                self.line_entry(data)
            elif tag == ind.S:
                if MUTANT != "skip_s":
                    kids.append((data, rel + name + b"/"))
            else:
                self.collect(data[0], rel + name + b"/", direct, kids)

    def mark_root(self, path):
        rec = ind.parse_root(open(path, "rb").read(ind.ROOT_MAX + 2), self.rep)
        for k in ("object", "pre", "post"):
            if rec[k]:
                self.mark_object(rec[k])

    def mark_legacy(self, path):
        with open(path, "rb") as f:
            for ln in f:
                self.line_entry(ln)

    def mark_checkpoint(self, cdir):
        root = os.path.join(cdir, "manifest.root")
        whole = os.path.join(cdir, "manifest.ndjson")
        if os.path.exists(root):
            self.mark_root(root)
        elif os.path.exists(whole):
            self.mark_legacy(whole)
        else:
            self.errors.append("%s: neither manifest.root nor manifest.ndjson" % cdir)

    @property
    def copies(self):
        out = set()
        for name, (direct, kids) in self.info.items():
            P = self.prefixes[name]
            for rel, ty, st in direct:
                if ty != "reg" or MUTANT == "mark_hashonly" or (len(P) > 1 and MUTANT != "skip_other_path"):
                    out.add(st)
                elif any(not hash_only(pf + rel) for pf in P):
                    out.add(st)
        for path, ty, st in self.lines:
            if path is None or ty != "reg" or MUTANT == "mark_hashonly" or not hash_only(path):
                out.add(st)
        return out


def reachable(sd, stay_ids):
    r = Reach(sd)
    cps = checkpoints(sd)
    for i in sorted(stay_ids):
        p, has_meta = cps[i]
        r.mark_checkpoint(p)
    return r


def expected(sd, stay_ids, now):
    """What prune must leave and what a dry run must say: the model's answer for state `sd`."""
    r = reachable(sd, stay_ids)
    objs, store = listing(sd, "objects"), listing(sd, "store")
    gone_o = {n: s for n, s in objs.items() if n not in r.objects}
    rcopies = r.copies
    gone_s = {n: s for n, s in store.items() if n not in rcopies}
    old, _ = store_temps(sd, now)
    temp_bytes = sum(b for _, b in old)
    return {
        "reach_objects": r.objects, "reach_copies": rcopies, "reach": r, "errors": r.errors,
        "objects": len(gone_o), "objects_bytes": sum(gone_o.values()),
        "store_objects": len(gone_s), "store_bytes": sum(gone_s.values()) + temp_bytes,
        "store_temps": len(old),
        "keep_objects": set(objs) - set(gone_o), "keep_store": set(store) - set(gone_s),
    }


def compare_disk(exp, after_objects, after_store):
    """Violations of the model by what is on disk after a run (the model's checks)."""
    v = []
    for n in sorted(exp["reach_objects"] - set(after_objects)):
        v.append("PR-6' reachable object %s is gone" % n[:12])
    for n in sorted(exp["keep_store"] - set(after_store)):
        v.append("PR-6' reachable store copy %s is gone" % n[:12])
    for n in sorted(set(after_objects) - exp["reach_objects"]):
        v.append("PR-6' unreachable object %s is left" % n[:12])
    for n in sorted(set(after_store) - exp["reach_copies"]):
        v.append("PR-6' unreachable store copy %s is left" % n[:12])
    return v


def selection(cps, kept, now_ns, created, keep_days=None, keep_last=None, keep_ids=(), keep_from=None,
              watch_only=False, watch_ids=()):
    """S5: the ids that stay."""
    ids = sorted(i for i, (p, m) in cps.items() if m)
    newest = ids[-1]
    last = set(ids[-keep_last:]) if keep_last else set()
    stay = set()
    for i in ids:
        outside = True
        if keep_days is not None and created[i] >= now_ns - keep_days * 86400 * 10 ** 9:
            outside = False
        if keep_last is not None and i in last:
            outside = False
        if watch_only and i not in watch_ids:
            outside = False   # WR-15: a checkpoint not the watch's stays
        cursor = bool(watch_ids) and i == max(watch_ids)    # WR-3 (S9), whatever the options
        if (i == newest or i in kept or cursor or i in keep_ids or (keep_from is not None and i >= keep_from)
                or not outside):
            stay.add(i)
    return stay


# ---- the runs --------------------------------------------------------------------------------

import hashlib  # noqa: E402
import random  # noqa: E402
import subprocess  # noqa: E402
import time  # noqa: E402


def sh(cmd, env, check=True):
    e = dict(os.environ)
    e.update(env)
    r = subprocess.run(cmd, env=e, capture_output=True)
    if check and r.returncode != 0:
        raise RuntimeError("%s -> %d: %s" % (" ".join(cmd), r.returncode, r.stderr.decode(errors="replace")[:300]))
    return r


def gen_tree(rng, root):
    """A tree with shared content (equal files), a big directory, nested directories, a file over the
    store's limit, hard links and symlinks."""
    pool = [("pool%d\n" % i).encode() * rng.randint(1, 40) for i in range(rng.randint(4, 12))]
    os.makedirs(root, exist_ok=True)
    state = {"pool": pool}
    dirs = [root]
    for d in range(rng.randint(3, 9)):
        p = os.path.join(rng.choice(dirs), "d%d" % d)
        os.makedirs(p, exist_ok=True)
        dirs.append(p)
    big = os.path.join(root, "big")
    os.makedirs(big)
    dirs.append(big)
    for i in range(rng.choice([70, 90, 400, 1500, 6000])):
        write(os.path.join(big, "file-with-a-longish-name-%05d.dat" % i), rng, pool, 0.3)
    for i in range(rng.randint(10, 60)):
        write(os.path.join(rng.choice(dirs), "g%d" % i), rng, pool, 0.5)
    open(os.path.join(root, "huge"), "wb").write(os.urandom(70000))
    open(os.path.join(root, "empty"), "wb").close()
    try:
        os.link(os.path.join(root, "huge"), os.path.join(root, "huge.link"))
        os.symlink("huge", os.path.join(root, "sym"))
    except OSError:
        pass
    return state


def write(path, rng, pool, share):
    with open(path, "wb") as f:
        if rng.random() < share:
            f.write(rng.choice(pool))
        else:
            f.write(("u%d %s\n" % (rng.getrandbits(40), path)).encode() * rng.randint(1, 30))


def files_of(root):
    out = []
    for r, ds, fs in os.walk(root):
        for f in fs:
            p = os.path.join(r, f)
            if not os.path.islink(p):
                out.append(p)
    return sorted(out)


def edit_tree(rng, root, pool):
    fs = files_of(root)
    for _ in range(rng.randint(1, 6)):
        op = rng.choice(["rewrite", "add", "delete", "dupe", "renamedir", "touch", "append"])
        fs = files_of(root)
        if not fs:
            op = "add"
        try:
            if op == "rewrite":
                write(rng.choice(fs), rng, pool, 0.3)
            elif op == "add":
                d = rng.choice([r for r, _, _ in os.walk(root)])
                write(os.path.join(d, "n%d" % rng.getrandbits(30)), rng, pool, 0.5)
            elif op == "delete":
                os.unlink(rng.choice(fs))
            elif op == "dupe":
                src = rng.choice(fs)
                shutil.copyfile(src, src + ".dup%d" % rng.getrandbits(20))
            elif op == "renamedir":
                ds = [r for r, _, _ in os.walk(root) if r != root]
                d = rng.choice(ds)
                os.rename(d, d + "_r%d" % rng.getrandbits(16))
            elif op == "touch":
                os.utime(rng.choice(fs), None)
            else:
                with open(rng.choice(fs), "ab") as f:
                    f.write(b"more\n")
        except OSError:
            pass


def build_state(belay, work, name, seed, watch=False):
    """A scope of generated trees, several captures with edits between: returns (state, scope)."""
    rng = random.Random(seed)
    base = os.path.join(work, name)
    shutil.rmtree(base, ignore_errors=True)
    state, scope = os.path.join(base, "state"), os.path.join(base, "scope")
    os.makedirs(state, mode=0o700)
    env = {"BELAY_STATE_DIR": state}
    st = gen_tree(rng, scope)
    n = rng.randint(5, 9)
    wids = set()
    for i in range(n):
        if i:
            edit_tree(rng, scope, st["pool"])
        if watch and i:
            before = {c["id"] for c in log_json(belay, state, scope)}
            if rng.random() < 0.7:
                sh([belay, "watch", "step", "--scope", scope, "--session", "s1", "--first-ok"], env)
                wids |= {c["id"] for c in log_json(belay, state, scope)} - before
                continue
        cmd = rng.choice([["check"], ["mark"], ["mark"], ["mark", "--full"], ["mark", "--keep"]]) if i else ["check"]
        sh([belay] + cmd[:1] + ["--scope", scope] + cmd[1:], env)
    if watch:
        return state, scope, wids
    return state, scope


def build_sysroot_state(belay, work, name, seed):
    """A `--system-root` tree of homes (V5 root lines: P objects), captured and edited a few times."""
    rng = random.Random(seed)
    base = os.path.join(work, name)
    shutil.rmtree(base, ignore_errors=True)
    state, root = os.path.join(base, "state"), os.path.join(base, "root")
    os.makedirs(state, mode=0o700)
    pool = [("pool%d\n" % i).encode() * 5 for i in range(5)]
    pw = ["root:x:0:0:root:/root:/bin/sh"]
    for d in ("etc", "usr/bin", "var/log", "root"):
        os.makedirs(os.path.join(root, d))
    for i in range(1, 13):
        h = os.path.join(root, "home", "user%d" % i)
        for d in ("Documents", ".ssh", ".config/systemd/user"):
            os.makedirs(os.path.join(h, d))
        pw.append("user%d:x:%d:%d::/home/user%d:/bin/sh" % (i, 1000 + i, 1000 + i, i))
        write(os.path.join(h, ".bashrc"), rng, pool, 0.5)
        write(os.path.join(h, ".ssh/authorized_keys"), rng, pool, 0.1)
        write(os.path.join(h, ".ssh/id_ed25519"), rng, pool, 0.1)
        write(os.path.join(h, "Documents/d.txt"), rng, pool, 0.5)
    open(os.path.join(root, "etc/passwd"), "w").write("\n".join(pw) + "\n")
    open(os.path.join(root, "etc/shadow"), "w").write("root:SHADOW:1::::::\n")
    open(os.path.join(root, "usr/bin/tool"), "w").write("tool\n")
    env = {"BELAY_STATE_DIR": state}
    for i in range(rng.randint(4, 7)):
        if i:
            edit_tree(rng, root, pool)
        sh([belay, "check" if i == 0 else rng.choice(["check", "mark"]), "--system-root", root], env)
    return state, root


def kinds_of(sd):
    stt = ind.Store(sd, ind.Report())
    out = {}
    for n in listing(sd, "objects"):
        k = ind.KIND_NAME[stt.get(n)[0]]
        out[k] = out.get(k, 0) + 1
    return out


def log_json(belay, state, scope):
    r = sh([belay, "log", "--scope" if os.path.basename(scope) != "root" else "--system-root", scope, "--json"], {"BELAY_STATE_DIR": state})
    return [json.loads(ln) for ln in r.stdout.decode().splitlines() if ln.startswith("{")]


def tree_sig(state, with_tmp=False):
    """Everything under the state but the lock file (and tmp/, unless with_tmp: PR-7'', a dry run's):
    path, size, mtime, content hash."""
    out = []
    for r, ds, fs in os.walk(state):
        ds.sort()
        rel = os.path.relpath(r, state)
        if not with_tmp and (rel.endswith("tmp") or "/tmp/" in rel + "/" or os.path.basename(r) == "tmp"):
            ds[:] = []
            continue
        for f in sorted(fs):
            if f == "lock":
                continue
            p = os.path.join(r, f)
            s = os.lstat(p)
            out.append((os.path.join(rel, f), s.st_size, s.st_mtime_ns, hashlib.sha256(open(p, "rb").read()).hexdigest()))
        out += [(os.path.join(rel, d), "dir") for d in ds]
    return out


def plant(sd, rng, donor_sd, stay_reach):
    """Orphans: an object of another state (valid, reached by none here), a store copy nothing names,
    an old and a young store temp."""
    n = 0
    for name in sorted(listing(donor_sd, "objects")):
        if name not in stay_reach and name not in listing(sd, "objects"):
            dst = os.path.join(sd, "objects", name[:2], name[2:])
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copyfile(os.path.join(donor_sd, "objects", name[:2], name[2:]), dst)
            n += 1
            if n >= 3:
                break
    h = hashlib.sha256(b"orphan %d" % rng.getrandbits(30)).hexdigest()
    os.makedirs(os.path.join(sd, "store", h[:2]), exist_ok=True)
    open(os.path.join(sd, "store", h[:2], h[2:]), "wb").write(b"orphan copy\n" * rng.randint(1, 50))
    os.makedirs(os.path.join(sd, "store"), exist_ok=True)
    old = os.path.join(sd, "store", ".tmp-old%d" % rng.getrandbits(20))
    young = os.path.join(sd, "store", ".tmp-young%d" % rng.getrandbits(20))
    open(old, "wb").write(b"killed capture\n")
    open(young, "wb").write(b"running capture\n")
    t = time.time() - 3 * 86400
    os.utime(old, (t, t))
    return old, young


def copy_state(src, dst):
    shutil.rmtree(dst, ignore_errors=True)
    subprocess.run(["cp", "-a", src, dst], check=True)


JSON_KEYS = ("removed", "remaining", "store_objects", "store_temps", "store_bytes", "objects", "objects_bytes", "ids", "watch_days")


def ids_of(ranges):
    out = set()
    for a, b in ranges:
        out.update(range(a, b + 1))
    return out


def one_run(belay, work, tag, state, scope, donor, opts, rng, results, say, unfinished=None, watch_ids=None):
    """One option set on a copy of `state`: plants, model, dry-run (text and json), real run, model."""
    st = os.path.join(work, "run-" + tag.replace("/", "_"))
    copy_state(state, st)
    env = {"BELAY_STATE_DIR": st}
    sd = scope_dir(st)
    lg = log_json(belay, state, scope)
    created = {c["id"]: c["created_ns"] for c in lg}
    kept = {c["id"] for c in lg if c["kept"]}
    if unfinished:
        os.unlink(os.path.join(sd, "checkpoints", str(unfinished), "meta.json"))
        lg = [c for c in lg if c["id"] != unfinished]
        created.pop(unfinished, None)
    cps = checkpoints(sd)
    o = {"keep_days": None, "keep_last": None, "keep_ids": (), "keep_from": None, "watch_ids": set(watch_ids or ())}
    args = []
    i = 0
    while i < len(opts):
        if opts[i] == "--watch-only":
            args.append("--watch-only")
            o["watch_only"], o["watch_ids"] = True, set(watch_ids or ())
            i += 1
            continue
        k, v = opts[i], opts[i + 1]
        args += [k, str(v)]
        if k == "--keep-days":
            o["keep_days"] = int(v)
        elif k == "--keep-last":
            o["keep_last"] = int(v)
        elif k == "--keep-id":
            o["keep_ids"] = tuple(o["keep_ids"]) + (int(v),)
        elif k == "--keep-from":
            o["keep_from"] = int(v)
        i += 2
    stay = selection(cps, kept, time.time_ns(), created, **o)
    pre_reach = reachable(sd, stay)
    plant(sd, rng, scope_dir(donor), pre_reach.objects)
    exp = expected(sd, stay, time.time())
    before_o, before_s = listing(sd, "objects"), listing(sd, "store")
    old, young = store_temps(sd, time.time())
    label = "%-18s" % tag
    bad = []
    if exp["errors"]:
        bad += exp["errors"]
    # dry run, json
    sig = tree_sig(st, with_tmp=True)
    base = [belay, "prune", "--scope" if os.path.basename(scope) != "root" else "--system-root", scope] + args
    dry_tmp = st + ".dry-tmpdir"
    os.makedirs(dry_tmp, exist_ok=True)
    r = sh(base + ["--dry-run", "--json"], dict(env, TMPDIR=dry_tmp), check=False)
    if r.returncode != 0:
        bad.append("dry-run --json exit %d: %s" % (r.returncode, r.stderr.decode()[:150]))
        dj = {}
    else:
        dj = json.loads(r.stdout.decode().strip().splitlines()[-1])
    if tree_sig(st, with_tmp=True) != sig:
        bad.append("S7 / PR-7'' a dry run changed the state directory (tmp/ included)")
    if os.listdir(dry_tmp):
        bad.append("PR-7'' a dry run left %s in its $TMPDIR" % os.listdir(dry_tmp)[:2])
    shutil.rmtree(dry_tmp, ignore_errors=True)
    r2 = sh(base + ["--dry-run"], env, check=False)
    txt = r2.stdout.decode()
    for key in ("objects", "objects_bytes", "store_objects", "store_bytes", "store_temps"):
        if dj.get(key) != exp[key]:
            bad.append("PR-7' dry-run json %s=%s, model %s" % (key, dj.get(key), exp[key]))
    if dj.get("removed", 0) != len([i for i, (p, m) in cps.items() if m]) - len(stay):
        bad.append("PR-2/3 dry-run json removed=%s, model %d" % (dj.get("removed"), len([i for i, (p, m) in cps.items() if m]) - len(stay)))
    m = re.search(r"would remove (\d+) manifest objects, (\d+) bytes", txt)
    if exp["objects"] and not m:
        bad.append("PR-7' dry-run text has no 'manifest objects' line")
    elif m and (int(m.group(1)), int(m.group(2))) != (exp["objects"], exp["objects_bytes"]):
        bad.append("PR-7' dry-run text says %s objects %s bytes, model %d, %d" % (m.group(1), m.group(2), exp["objects"], exp["objects_bytes"]))
    m = re.search(r"would remove (\d+) store objects(?: and (\d+) left by killed captures)?, (\d+) bytes", txt)
    if (exp["store_objects"] or exp["store_temps"]) and not m:
        bad.append("PR-7' dry-run text has no 'store objects' line")
    elif m and (int(m.group(1)), int(m.group(2) or 0), int(m.group(3))) != (exp["store_objects"], exp["store_temps"], exp["store_bytes"]):
        bad.append("PR-7' dry-run text says %s store objects, %s temps, %s bytes, model %d, %d, %d" % (
            m.group(1), m.group(2), m.group(3), exp["store_objects"], exp["store_temps"], exp["store_bytes"]))
    # the real run
    r = sh(base + ["--json"], env, check=False)
    if r.returncode != 0:
        bad.append("run exit %d: %s" % (r.returncode, r.stderr.decode()[:150]))
        rj = {}
    else:
        rj = json.loads(r.stdout.decode().strip().splitlines()[-1])
    for key in ("removed", "remaining", "store_objects", "store_bytes", "store_temps", "objects", "objects_bytes", "ids"):
        if dj.get(key) != rj.get(key):
            bad.append("PR-7' dry run says %s=%s, the run %s" % (key, dj.get(key), rj.get(key)))
    after = checkpoints(sd)
    got = {i for i, (p, m) in after.items() if m}
    if got != stay:
        bad.append("PR-2/3 checkpoints left %s, model %s" % (sorted(got), sorted(stay)))
    unf_left = [i for i, (p, m) in after.items() if not m]
    if unf_left:
        bad.append("WR-15 directory without meta.json left: %s" % unf_left)
    ao, as_ = listing(sd, "objects"), listing(sd, "store")
    bad += compare_disk(exp, ao, as_)
    if set(ao) != exp["keep_objects"] or set(as_) != exp["keep_store"]:
        bad.append("PR-6' what is left differs from before minus the model's unreachable "
                   "(objects %d vs %d, copies %d vs %d)" % (len(ao), len(exp["keep_objects"]), len(as_), len(exp["keep_store"])))
    for p, _ in old:
        if os.path.exists(p):
            bad.append("PR-11 old store temp left")
    for p, _ in young:
        if not os.path.exists(p):
            bad.append("PR-11 young store temp removed")
    # every staying checkpoint reads back with the binary
    for i in sorted(stay):
        rr = sh([belay, "manifest", "--scope" if os.path.basename(scope) != "root" else "--system-root", scope, "--id", str(i)], env, check=False)
        meta = json.load(open(os.path.join(sd, "checkpoints", str(i), "meta.json")))
        want = meta.get("manifest_sha256")
        if rr.returncode != 0 or (want and hashlib.sha256(rr.stdout).hexdigest() != want):
            bad.append("a staying checkpoint %d does not read back (exit %d)" % (i, rr.returncode))
    # the model's reachable set from the state after: the same, and a second run removes nothing
    r3 = sh(base + ["--json"], env, check=False)
    if r3.returncode == 0:
        j3 = json.loads(r3.stdout.decode().strip().splitlines()[-1])
        if (j3.get("objects"), j3.get("store_objects"), j3.get("removed")) != (0, 0, 0):
            bad.append("a second run removes more: %s" % {k: j3.get(k) for k in ("removed", "objects", "store_objects")})
    else:
        bad.append("second run exit %d" % r3.returncode)
    line = "%s %d staying of %d | objects %d->%d (reach %d, removed %d/%dB), copies %d->%d (reach %d, removed %d/%dB)" % (
        label, len(stay), len([1 for p, m in cps.values() if m]), len(before_o), len(ao), len(exp["reach_objects"]),
        exp["objects"], exp["objects_bytes"], len(before_s), len(as_), len(exp["reach_copies"]),
        exp["store_objects"], exp["store_bytes"])
    results.append((not bad, "  " + line + ("" if not bad else "  DISAGREES: " + "; ".join(bad)[:700])))
    say(results[-1][1])
    shutil.rmtree(st, ignore_errors=True)
    return not bad


def selftest(work, state, results, say, mstate=None):
    """The checker can fail: one reachable object deleted and one unreachable object left."""
    global MUTANT
    sd = scope_dir(state)
    cps = checkpoints(sd)
    ids = sorted(i for i, (p, m) in cps.items() if m)
    stay = {ids[-1]}
    exp = expected(sd, stay, time.time())
    before_o, before_s = listing(sd, "objects"), listing(sd, "store")
    # a correct after-state: nothing wrong
    ok0 = compare_disk(exp, {n: before_o[n] for n in exp["keep_objects"]}, {n: before_s[n] for n in exp["keep_store"]})
    results.append((not ok0, "  selftest: a correct after-state raises no violation (%d)" % len(ok0)))
    say(results[-1][1])
    ro = sorted(exp["reach_objects"])[0]
    ao = {n: before_o[n] for n in exp["keep_objects"] if n != ro}
    unreach = sorted(set(before_o) - exp["reach_objects"])
    # a reachable object deleted
    v1 = compare_disk(exp, ao, {n: before_s[n] for n in exp["keep_store"]})
    results.append((any("reachable object" in x and "gone" in x for x in v1), "  selftest: one reachable object deleted is caught: %s" % (v1[:1],)))
    say(results[-1][1])
    # an unreachable object left (made: a copy of a reachable one under a new name, or a leftover)
    fake = "ff" * 32
    ao2 = {n: before_o[n] for n in exp["keep_objects"]}
    ao2[unreach[0] if unreach else fake] = 1
    v2 = compare_disk(exp, ao2, {n: before_s[n] for n in exp["keep_store"]})
    results.append((any("unreachable object" in x for x in v2), "  selftest: one unreachable object left is caught: %s" % (v2[:1],)))
    say(results[-1][1])
    cs = sorted(exp["reach_copies"] & set(before_s))
    as3 = {n: before_s[n] for n in exp["keep_store"] if not cs or n != cs[0]}
    v3 = compare_disk(exp, {n: before_o[n] for n in exp["keep_objects"]}, as3)
    results.append((not cs or any("store copy" in x and "gone" in x for x in v3), "  selftest: one reachable store copy deleted is caught"))
    say(results[-1][1])
    as4 = {n: before_s[n] for n in exp["keep_store"]}
    as4["ee" * 32] = 3
    v4 = compare_disk(exp, {n: before_o[n] for n in exp["keep_objects"]}, as4)
    results.append((any("unreachable store copy" in x for x in v4), "  selftest: one unreachable store copy left is caught"))
    say(results[-1][1])
    # a mutant of the model that skips list parts, or S items, marks too little against a state
    # that has them: what the binary leaves (the true keep sets) would then be "unreachable, left"
    msd = scope_dir(mstate or state)
    mstay = {i for i, (p, m) in checkpoints(msd).items() if m}
    mexp = expected(msd, mstay, time.time())
    mo, ms = listing(msd, "objects"), listing(msd, "store")
    for mut in ("skip_lists", "skip_s"):
        old_m, MUTANT = MUTANT, mut
        e2 = expected(msd, mstay, time.time())
        MUTANT = old_m
        v5 = compare_disk(e2, {n: mo[n] for n in mexp["keep_objects"]}, {n: ms[n] for n in mexp["keep_store"]})
        results.append((len(e2["reach_objects"]) < len(mexp["reach_objects"]) and bool(v5),
                        "  selftest: the model with the mark %s marks %d of %d objects and is caught against the true result: %s" % (
                            mut, len(e2["reach_objects"]), len(mexp["reach_objects"]), v5[:1])))
        say(results[-1][1])
    # the mark: skipping list/S items (a model mutant) makes the reach smaller than the whole
    r = Reach(sd)
    r.mark_checkpoint(cps[ids[-1]][0])
    full = len(r.objects)
    rr = Reach(sd)
    rr.mark_root_only = True
    rec = ind.parse_root(open(os.path.join(cps[ids[-1]][0], "manifest.root"), "rb").read(), rr.rep)
    just = {rec["object"]}
    results.append((full >= len(just) and (full > len(just) or full == 1), "  selftest: the mark follows more than the root object (%d vs %d)" % (full, len(just))))
    say(results[-1][1])


def legacy_try(belay, work, state, scope, results, say, name="legacy"):
    """No documented way writes a legacy checkpoint: try converting a copy (manifest.root to a
    manifest.ndjson from `belay manifest`) and see whether the binary takes it; model from the pin."""
    st = os.path.join(work, name)
    copy_state(state, st)
    env = {"BELAY_STATE_DIR": st}
    sd = scope_dir(st)
    ids = sorted(i for i, (p, m) in checkpoints(sd).items() if m)
    conv = ids[: max(1, len(ids) // 2)]
    for i in conv:
        d = os.path.join(sd, "checkpoints", str(i))
        man = sh([belay, "manifest", "--scope", scope, "--id", str(i)], env).stdout
        open(os.path.join(d, "manifest.ndjson"), "wb").write(man)
        os.unlink(os.path.join(d, "manifest.root"))
        meta = json.load(open(os.path.join(d, "meta.json")))
        for k in ("root_sha256", "manifest_sha256", "manifest_size"):
            meta.pop(k, None)
        open(os.path.join(d, "meta.json"), "w").write(json.dumps(meta, separators=(",", ":")) + "\n")
    return st, conv


def finding(results, say, ok, text):
    """A disagreement with the pin text is a finding: shown as one, and counted as a failure only under
    CM_SWEEP_STRICT=1 (the caller decides whether the pin or the binary moves)."""
    strict = os.environ.get("CM_SWEEP_STRICT") == "1"
    results.append((ok or not strict, "  " + text + ("" if ok else "  FINDING (disagrees with the pin's text)")))
    say(results[-1][1])


SHA_RE = re.compile(rb'"sha256":"([0-9a-f]{64})"')


def build_cred_state(belay, drive, work, name, legacy):
    """A state as an earlier release wrote it: credentials files WITH store copies. No documented switch
    writes one (the pin's "test-only switch" is not in `belay help`), so: capture a tree with the built
    binary, then give each credentials entry of each checkpoint a `stored` equal to its sha256 (the
    layout: `store/<2 hex>/<62 hex>`, the file's bytes), place those copies by hand, and write each
    checkpoint again with the model-independent C encoder of `drive` (chunked) or as manifest.ndjson
    (legacy, meta.json without the three manifest keys)."""
    base = os.path.join(work, name)
    shutil.rmtree(base, ignore_errors=True)
    state, scope = os.path.join(base, "state"), os.path.join(base, "scope")
    os.makedirs(state, mode=0o700)
    env = {"BELAY_STATE_DIR": state}
    contents = {}
    W = lambda rel, data: (os.makedirs(os.path.dirname(os.path.join(scope, rel)) or scope, exist_ok=True),
                           open(os.path.join(scope, rel), "wb").write(data))
    W(".env", b"SECRET-A\n")
    W("shared.txt", b"SECRET-A\n")
    W(".env.local", b"SECRET-B unique\n")
    W("tests/.env", b"SECRET-C tests\n")
    W("tests/test_id_rsa.py", b"def test_a():\n    assert 1\n")
    W("id_rsa_test.py", b"assert True\n")
    W(".ssh/id_rsa", b"SECRET-E key\n")
    W(".ssh/authorized_keys", b"ssh-ed25519 AAAA pub\n")
    W("tests/fixtures/server.key", b"SECRET-K fixture\n")
    for d in ("big", "solo"):
        for i in range(80):
            W("%s/f%03d.txt" % (d, i), ("%s %d\n" % (d, i)).encode())
    W("big/.env", b"SECRET-G in a moved directory\n")
    W("solo/.env", b"SECRET-H in a directory that stays put\n")

    def snap():
        for r, _, fs in os.walk(scope):
            for f in fs:
                d = open(os.path.join(r, f), "rb").read()
                contents[hashlib.sha256(d).hexdigest()] = d
    sh([belay, "check", "--scope", scope], env)
    snap()
    os.rename(os.path.join(scope, "big"), os.path.join(scope, "big2"))
    sh([belay, "mark", "--scope", scope], env)
    snap()
    shutil.copytree(os.path.join(scope, "big2"), os.path.join(scope, "big_copy"))
    W(".env", b"SECRET-A prime\n")
    sh([belay, "mark", "--scope", scope], env)
    snap()
    sd = scope_dir(state)
    tmp = os.path.join(work, name + "-enc")
    for i, (cdir, has_meta) in sorted(checkpoints(sd).items()):
        man = sh([belay, "manifest", "--scope", scope, "--id", str(i)], env).stdout
        out = []
        for ln in man.splitlines(keepends=True):
            try:
                pth, o = ind.line_path(ln.rstrip(b"\n"))
            except Exception:
                pth, o = None, {}
            if pth is not None and o.get("type") == "reg" and "stored" not in o and "sha256" in o and hash_only(pth) and not python_test_source(pth):
                m = SHA_RE.search(ln)
                h = m.group(1).decode()
                ln = ln[:m.end()] + b',"stored":"' + m.group(1) + b'"' + ln[m.end():]
                dst = os.path.join(sd, "store", h[:2], h[2:])
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                open(dst, "wb").write(contents[h])
            out.append(ln)
        man2 = b"".join(out)
        meta_p = os.path.join(cdir, "meta.json")
        meta = open(meta_p, "rb").read()
        if legacy:
            os.unlink(os.path.join(cdir, "manifest.root"))
            open(os.path.join(cdir, "manifest.ndjson"), "wb").write(man2)
            m = json.loads(meta)
            for k in ("root_sha256", "manifest_sha256", "manifest_size"):
                m.pop(k, None)
            open(meta_p, "w").write(json.dumps(m, separators=(",", ":")) + "\n")
        else:
            shutil.rmtree(tmp, ignore_errors=True)
            mf = os.path.join(work, name + "-man")
            open(mf, "wb").write(man2)
            subprocess.run([drive, "encode", tmp, mf, "manifest.root"], check=True, capture_output=True)
            for sdir in os.listdir(os.path.join(tmp, "objects")):
                for f in os.listdir(os.path.join(tmp, "objects", sdir)):
                    dst = os.path.join(sd, "objects", sdir, f)
                    os.makedirs(os.path.dirname(dst), exist_ok=True)
                    shutil.copyfile(os.path.join(tmp, "objects", sdir, f), dst)
            shutil.copyfile(os.path.join(tmp, "manifest.root"), os.path.join(cdir, "manifest.root"))
            root = open(os.path.join(cdir, "manifest.root"), "rb").read()
            meta = re.sub(rb'"manifest_sha256":"[0-9a-f]{64}"', b'"manifest_sha256":"' + hashlib.sha256(man2).hexdigest().encode() + b'"', meta)
            meta = re.sub(rb'"manifest_size":\d+', b'"manifest_size":%d' % len(man2), meta)
            meta = re.sub(rb'"root_sha256":"[0-9a-f]{64}"', b'"root_sha256":"' + hashlib.sha256(root).hexdigest().encode() + b'"', meta)
            open(meta_p, "wb").write(meta)
    return state, scope, contents


def cred_checks(belay, work, state, scope, contents, legacy, results, say):
    """The pin's named cases, from the pin's words and not from the model: after a prune that leaves only
    the newest checkpoint (3) the copies of `.env`-like files go, the same bytes held by another file stay,
    `id_rsa_test.py` and `tests/test_id_rsa.py` stay, `tests/.env` goes, a directory moved whole keeps its
    credentials copy (two paths), a directory that stayed put loses it; and a diff over a kept old
    checkpoint fails nothing."""
    h = lambda b: hashlib.sha256(b).hexdigest()
    must_go = {"A prime (.env, c3)": b"SECRET-A prime\n", ".env.local": b"SECRET-B unique\n", "tests/.env": b"SECRET-C tests\n",
               ".ssh/id_rsa": b"SECRET-E key\n", "tests/fixtures/server.key": b"SECRET-K fixture\n",
               "solo/.env": b"SECRET-H in a directory that stays put\n",
               "big2/.env and big_copy/.env (c3 alone: each object reached at one path)": b"SECRET-G in a moved directory\n"}
    must_stay = {"shared.txt (same bytes as c1's .env)": b"SECRET-A\n", "id_rsa_test.py": b"assert True\n",
                 "tests/test_id_rsa.py": b"def test_a():\n    assert 1\n", ".ssh/authorized_keys": b"ssh-ed25519 AAAA pub\n"}
    st = os.path.join(work, "credrun-%s" % ("legacy" if legacy else "chunked"))
    copy_state(state, st)
    env = {"BELAY_STATE_DIR": st}
    sd = scope_dir(st)
    pre = {n for n in listing(sd, "store")}
    r = sh([belay, "prune", "--scope", scope, "--keep-last", "1"], env, check=False)
    post = set(listing(sd, "store"))
    bad = []
    if r.returncode != 0:
        bad.append("prune exit %d" % r.returncode)
    for k, v in must_go.items():
        if h(v) in post or h(v) not in pre:
            bad.append("%s: copy %s" % (k, "left" if h(v) in post else "was never there"))
    for k, v in must_stay.items():
        if h(v) not in post:
            bad.append("%s: copy gone" % k)
    tag = "legacy" if legacy else "chunked"
    finding(results, say, not bad, "PR-6'' (%s) named cases: %d copies removed, %d kept as the pin says%s" % (
        tag, len(must_go) - sum(1 for k, v in must_go.items() if h(v) in post), sum(1 for v in must_stay.values() if h(v) in post),
        ("; " + "; ".join(bad)) if bad else ""))
    # checkpoints 1 and 3 stay: big/ of 1 and big2/ of 3 are one object (a directory moved whole, its
    # files unchanged) reached at two paths: every copy below it is kept, the credentials copy included
    st2 = os.path.join(work, "credrun2-" + tag)
    copy_state(state, st2)
    env2 = {"BELAY_STATE_DIR": st2}
    sh([belay, "prune", "--scope", scope, "--keep-id", "1", "--keep-last", "1"], env2, check=False)
    g = h(b"SECRET-G in a moved directory\n") in set(listing(scope_dir(st2), "store"))
    finding(results, say, g != legacy, "PR-6'' (%s) a directory moved whole between kept checkpoints 1 and 3 keeps its credentials copy (an object at two paths; a legacy manifest has no objects: its lines are judged by their own paths, so removed): %s" % (tag, "kept" if g else "removed"))
    d = sh([belay, "diff", "--scope", scope, "--since", "1", "--to", "3"], env2, check=False)
    finding(results, say, d.returncode in (0, 1) and not d.stderr, "PR-6'' (%s) a diff over a kept old checkpoint (1 to 3) after the prune: exit %d %s" % (
        tag, d.returncode, d.stderr.decode()[:120].strip()))
    shutil.rmtree(st, ignore_errors=True)
    shutil.rmtree(st2, ignore_errors=True)


# ---- CH-17 and CH-18 -----------------------------------------------------------------------------
# READINGS S10-S12: S10 `mark --full` (every file read, no prefilter: log says prefilter.used false) is
# the capture that takes nothing by name; CH-17 says only a capture "prefiltered against the newest
# checkpoint" takes. S11 an outside checker sees "byte for byte those of a capture that takes nothing":
# the same objects (names and bytes) in both states, and equal `object`, `pre`, `post` and `lines` of the
# roots (the record's `sha256` and `size` carry the header's timestamps, so they differ), and equal
# logical manifests but for the header and trailer lines. S12 CH-18 "each stream receives exactly the
# bytes its own read would give": a diff over chunked checkpoints equals the diff over the same
# checkpoints held as legacy manifests (never shared, CH-18), in text and in --json, and in exit code.

CIMPL_ENV = {"CHUNK_MODEL_INLINE": "frame", "CHUNK_MODEL_B": "encoded", "CHUNK_MODEL_P": "always"}


def edit_named(rng, root, step, state):
    """One edit from the rows' edge cases (CH-17): a rename, a type change both ways, a directory
    emptied, a file moved between directories, a directory entry changed with children unchanged, one
    file appended to, a file removed below a directory, a directory moved whole, a hard link, nothing."""
    dirs = sorted(r for r, _, _ in os.walk(root) if r != root)
    files = [f for f in files_of(root) if os.path.getsize(f) < 60000]
    ops = ["rename", "file_to_dir", "dir_to_file", "empty", "move_file", "chmod_dir", "touch_dir", "append", "remove",
           "move_dir", "hardlink", "symlink", "nothing", "add"]
    op = ops[step % len(ops)] if step < len(ops) else rng.choice(ops)
    try:
        if op == "rename":
            d = rng.choice(dirs)
            os.rename(d, d + "_ren")
        elif op == "file_to_dir":
            f = rng.choice(files)
            os.unlink(f)
            os.mkdir(f)
            write(os.path.join(f, "inside"), rng, state["pool"], 0.5)
        elif op == "dir_to_file":
            d = rng.choice([x for x in dirs if "big" not in x] or dirs)
            shutil.rmtree(d)
            write(d, rng, state["pool"], 0.5)
        elif op == "empty":
            d = rng.choice(dirs)
            for f in os.listdir(d):
                p = os.path.join(d, f)
                shutil.rmtree(p) if os.path.isdir(p) and not os.path.islink(p) else os.unlink(p)
        elif op == "move_file":
            f = rng.choice(files)
            os.rename(f, os.path.join(rng.choice(dirs), "moved%d" % rng.getrandbits(20)))
        elif op == "chmod_dir":
            d = rng.choice(dirs)
            os.chmod(d, 0o750)
        elif op == "touch_dir":
            os.utime(rng.choice(dirs), (1_700_000_000, 1_700_000_000))
        elif op == "append":
            with open(rng.choice(files), "ab") as fh:
                fh.write(b"appended\n")
        elif op == "remove":
            os.unlink(rng.choice(files))
        elif op == "move_dir":
            a, b = rng.choice(dirs), rng.choice(dirs)
            if not (b + "/").startswith(a + "/"):
                os.rename(a, os.path.join(b, "mv%d" % rng.getrandbits(16)))
        elif op == "hardlink":
            os.link(rng.choice(files), os.path.join(rng.choice(dirs), "hl%d" % rng.getrandbits(20)))
        elif op == "symlink":
            os.symlink("big", os.path.join(rng.choice(dirs), "sl%d" % rng.getrandbits(20)))
        elif op == "add":
            write(os.path.join(rng.choice(dirs), "new%d" % rng.getrandbits(20)), rng, state["pool"], 0.5)
    except (OSError, IndexError):
        op += "(skipped)"
    return op


def object_bytes(sd):
    return {n: open(os.path.join(sd, "objects", n[:2], n[2:]), "rb").read() for n in listing(sd, "objects")}


def root_fields(path):
    rec = ind.parse_root(open(path, "rb").read(), ind.Report())
    return (rec["object"], rec["pre"], rec["post"], rec["lines"])


def body(man):
    """The logical manifest without its header and trailer lines (they carry the capture's own times)."""
    ls = man.splitlines(keepends=True)
    return b"".join(ls[1:-1])


def taking_equal(a_sd, b_sd, i, man_a, man_b):
    """The checks on one pair of checkpoints (A took by name, B took nothing): list of violations."""
    v = []
    ra = root_fields(os.path.join(a_sd, "checkpoints", str(i), "manifest.root"))
    rb = root_fields(os.path.join(b_sd, "checkpoints", str(i), "manifest.root"))
    if ra != rb:
        v.append("CH-17 checkpoint %d: root (object, pre, post, lines) differs from the capture that took nothing" % i)
    if body(man_a) != body(man_b):
        v.append("CH-17 checkpoint %d: the logical manifests differ beyond the header and trailer" % i)
    return v


def model_verify(sd, i, man_path):
    env = dict(os.environ)
    env.update(CIMPL_ENV)
    r = subprocess.run([sys.executable, "-I", "-B", os.path.join(HERE, "independent.py"), "verify", sd,
                        "checkpoints/%d/manifest.root" % i, "--expect", man_path], env=env, capture_output=True)
    out = r.stdout.decode(errors="replace")
    viol = [ln for ln in out.splitlines() if ln.startswith("VIOLATION")]
    return r.returncode, viol, ("rebuild=equal" in out)


def legacy_copy(belay, scope, state, dst):
    """A copy of `state` with every checkpoint held as a whole legacy manifest (never shared, CH-18)."""
    copy_state(state, dst)
    env = {"BELAY_STATE_DIR": dst}
    sd = scope_dir(dst)
    for i, (cdir, _) in sorted(checkpoints(sd).items()):
        man = sh([belay, "manifest", "--scope", scope, "--id", str(i)], env).stdout
        open(os.path.join(cdir, "manifest.ndjson"), "wb").write(man)
        os.unlink(os.path.join(cdir, "manifest.root"))
        m = json.loads(open(os.path.join(cdir, "meta.json")).read())
        for k in ("root_sha256", "manifest_sha256", "manifest_size"):
            m.pop(k, None)
        open(os.path.join(cdir, "meta.json"), "w").write(json.dumps(m, separators=(",", ":")) + "\n")
    return dst


def taking_runs(belay, work, results, say, nseeds=None):
    nseeds = nseeds or int(os.environ.get("CM_SWEEP_TAKING", "4"))
    nck = ndiff = nbad = 0
    for seed in range(nseeds):
        rng = random.Random(7000 + seed)
        base = os.path.join(work, "take%d" % seed)
        shutil.rmtree(base, ignore_errors=True)
        scope = os.path.join(base, "scope")
        sa, sb = os.path.join(base, "A"), os.path.join(base, "B")
        os.makedirs(sa, mode=0o700)
        os.makedirs(sb, mode=0o700)
        ea, eb = {"BELAY_STATE_DIR": sa}, {"BELAY_STATE_DIR": sb}
        st = gen_tree(rng, scope)
        for d in ("c1/c2/c3", "c1/x", "e1"):
            os.makedirs(os.path.join(scope, d), exist_ok=True)
            for k in range(rng.randint(2, 6)):
                write(os.path.join(scope, d, "k%d" % k), rng, st["pool"], 0.5)
        bad = []
        steps = 16
        ops = []
        for step in range(steps + 1):
            if step:
                ops.append(edit_named(rng, scope, step - 1, st))
            sh([belay, "check" if step == 0 else "mark", "--scope", scope], ea)
            sh([belay, "check" if step == 0 else "mark", "--scope", scope] + ([] if step == 0 else ["--full"]), eb)
        asd, bsd = scope_dir(sa), scope_dir(sb)
        # the objects and the roots, byte for byte
        oa, ob = object_bytes(asd), object_bytes(bsd)
        if oa != ob:
            bad.append("CH-17 the objects differ: %d only in the taking state, %d only in the other, %d unequal" % (
                len(set(oa) - set(ob)), len(set(ob) - set(oa)), sum(1 for n in set(oa) & set(ob) if oa[n] != ob[n])))
        lg = log_json(belay, sa, scope)
        used = sum(1 for c in lg if c["prefilter"]["used"])
        mans = {}
        for i in range(1, steps + 2):
            ma = sh([belay, "manifest", "--scope", scope, "--id", str(i)], ea).stdout
            mb = sh([belay, "manifest", "--scope", scope, "--id", str(i)], eb).stdout
            bad += taking_equal(asd, bsd, i, ma, mb)
            mp = os.path.join(base, "man%d" % i)
            open(mp, "wb").write(ma)
            rc, viol, eq = model_verify(asd, i, mp)
            if rc != 0 or viol or not eq:
                bad.append("independent reader on checkpoint %d: exit %d, %s" % (i, rc, viol[:1]))
            mans[i] = ma
            nck += 1
        # CH-18: a diff over chunked checkpoints equals the diff over the same ones held as legacy
        leg = legacy_copy(belay, scope, sa, os.path.join(base, "A-legacy"))
        el = {"BELAY_STATE_DIR": leg}
        pairs = [(i, i + 1) for i in range(1, steps + 1)] + [(1, steps + 1)] + [tuple(sorted(rng.sample(range(1, steps + 2), 2))) for _ in range(6)]
        for a, b in pairs:
            for extra in ([], ["--json"], ["--all", "--exit-code"]):
                cmd = [belay, "diff", "--scope", scope, "--since", str(a), "--to", str(b)] + extra
                x, y = sh(cmd, ea, check=False), sh(cmd, el, check=False)
                ndiff += 1
                if (x.returncode, x.stdout, x.stderr) != (y.returncode, y.stdout, y.stderr):
                    bad.append("CH-18 diff %d..%d %s: chunked and legacy differ (exit %d/%d, %d/%d bytes)" % (
                        a, b, " ".join(extra), x.returncode, y.returncode, len(x.stdout), len(y.stdout)))
        nbad += len(bad)
        results.append((not bad, "  CH-17/18 taking%d: %d checkpoints (%d prefiltered captures), %d objects equal in both states, edits %s; %d diffs against legacy%s" % (
            seed, steps + 1, used, len(oa), ",".join(ops), len(pairs) * 3, ("  DISAGREES: " + "; ".join(bad)[:600]) if bad else "")))
        say(results[-1][1])
    return nck, ndiff


def taking_selftest(belay, work, results, say):
    """The CH-17/18 checks can fail: a different checkpoint's root, a flipped object byte, an altered diff."""
    base = os.path.join(work, "take0")
    asd, bsd = scope_dir(os.path.join(base, "A")), scope_dir(os.path.join(base, "B"))
    scope = os.path.join(base, "scope")
    ea = {"BELAY_STATE_DIR": os.path.join(base, "A")}
    m1 = sh([belay, "manifest", "--scope", scope, "--id", "1"], ea).stdout
    m2 = sh([belay, "manifest", "--scope", scope, "--id", "2"], ea).stdout
    v = taking_equal(asd, asd, 1, m1, m2)
    results.append((bool(v), "  selftest: a taking state whose logical manifest is another checkpoint's is caught: %s" % v[:1]))
    say(results[-1][1])
    # a root that differs: checkpoint 1's compared with the last one's
    last = max(checkpoints(asd))
    shutil.copyfile(os.path.join(asd, "checkpoints", str(last), "manifest.root"), os.path.join(work, "root-last"))
    ra = root_fields(os.path.join(asd, "checkpoints", "1", "manifest.root"))
    rl = root_fields(os.path.join(work, "root-last"))
    results.append((ra != rl, "  selftest: two different checkpoints' roots compare unequal (the root check can fail)"))
    say(results[-1][1])
    # a flipped object byte: the independent reader refuses
    tmp = os.path.join(work, "take-flip")
    copy_state(os.path.join(base, "A"), tmp)
    fsd = scope_dir(tmp)
    names = sorted(listing(fsd, "objects"))
    p = os.path.join(fsd, "objects", names[0][:2], names[0][2:])
    data = bytearray(open(p, "rb").read())
    data[-1] ^= 1
    open(p, "wb").write(bytes(data))
    mp = os.path.join(work, "flip-man")
    open(mp, "wb").write(m1)
    bad_any = False
    for i in sorted(checkpoints(fsd)):
        rc, viol, eq = model_verify(fsd, i, mp)
        if rc != 0 or viol or not eq:
            bad_any = True
            break
    results.append((bad_any, "  selftest: a flipped object byte is caught by the independent reader (checkpoint %d)" % i))
    say(results[-1][1])
    shutil.rmtree(tmp, ignore_errors=True)
    # an altered diff: two different diffs compare unequal
    d1 = sh([belay, "diff", "--scope", scope, "--since", "1", "--to", "2"], ea, check=False)
    d2 = sh([belay, "diff", "--scope", scope, "--since", "1", "--to", str(last)], ea, check=False)
    results.append((d1.stdout != d2.stdout, "  selftest: the diff comparison sees two different diffs as different"))
    say(results[-1][1])


def cred_selftest(work, state, results, say):
    """The PR-6'' mark can fail: a model that marks through a hash-only entry, or skips the rule of an
    object reached at another path, is caught against the true (rule-following) result."""
    global MUTANT
    sd = scope_dir(state)
    stay = {min(checkpoints(sd)), max(checkpoints(sd))}
    good = expected(sd, stay, time.time())
    so, ss = listing(sd, "objects"), listing(sd, "store")
    after_o = {n: so[n] for n in good["keep_objects"]}
    after_s = {n: ss[n] for n in good["keep_store"]}
    for mut in ("mark_hashonly", "skip_other_path"):
        old, MUTANT = MUTANT, mut
        e2 = expected(sd, stay, time.time())
        MUTANT = old
        v = compare_disk(e2, after_o, after_s)
        results.append((bool(v) and e2["reach_copies"] != good["reach_copies"],
                        "  selftest: the model with the PR-6'' mark mutant %s (%d copies reached, %d true) is caught: %s" % (
                            mut, len(e2["reach_copies"]), len(good["reach_copies"]), v[:1])))
        say(results[-1][1])


def ch15(belay, work, state, scope, results, say):
    """CH-15a: what prune takes of a killed capture's leftovers. (a) a directory below the newest id with
    no meta.json (its root temporary with it) goes; (b) a directory above the newest with only a root
    temporary, and (c) one with a root and no meta.json, stay, and the next capture takes the id past
    them (an id is never reused); after it, prune removes them; (d) a root temporary beside a root that
    stays is left in place. In every case prune exits 0, and the sweep is the model's (an unfinished
    directory's root reaches nothing)."""
    for tag, mk in (("a below newest, root temporary", "a"), ("b above newest, temp only", "b"),
                    ("c above newest, root without meta", "c"), ("d beside a staying root", "d")):
        st = os.path.join(work, "ch15" + mk)
        copy_state(state, st)
        env = {"BELAY_STATE_DIR": st}
        sd = scope_dir(st)
        ids = sorted(checkpoints(sd))
        top = ids[-1]
        cdir = lambda i: os.path.join(sd, "checkpoints", str(i))
        root_of = lambda i: os.path.join(cdir(i), "manifest.root")
        if mk == "a":
            where = cdir(ids[1])
            os.unlink(os.path.join(where, "meta.json"))
            shutil.copyfile(root_of(ids[1]), os.path.join(where, "manifest.root.tmp.4242"))
            os.unlink(root_of(ids[1]))
            leftover = where
            stays = False
        elif mk == "b":
            leftover = cdir(top + 1)
            os.makedirs(leftover)
            shutil.copyfile(root_of(top), os.path.join(leftover, "manifest.root.tmp.4242"))
            stays = True
        elif mk == "c":
            leftover = cdir(top + 1)
            os.makedirs(leftover)
            shutil.copyfile(root_of(ids[0]), os.path.join(leftover, "manifest.root"))
            stays = True
        else:
            leftover = os.path.join(cdir(top), "manifest.root.tmp.77")
            shutil.copyfile(root_of(top), leftover)
            stays = True
        exp = expected(sd, {top}, time.time())
        r = sh([belay, "prune", "--scope", scope, "--keep-last", "1"], env, check=False)
        present = os.path.exists(leftover)
        dv = compare_disk(exp, listing(sd, "objects"), listing(sd, "store"))
        ok = r.returncode == 0 and present == stays and not dv
        extra = ""
        if mk in ("b", "c"):
            r2 = sh([belay, "mark", "--scope", scope], env, check=False)
            new_ids = sorted(checkpoints(sd))
            r3 = sh([belay, "prune", "--scope", scope, "--keep-last", "1"], env, check=False)
            gone = not os.path.exists(leftover)
            ok = ok and r2.returncode == 0 and new_ids[-1] == top + 2 and r3.returncode == 0 and gone
            extra = "; next capture is id %s (never reused: %d), after it the directory is %s" % (new_ids[-1], top + 2, "gone" if gone else "STILL THERE")
        finding(results, say, ok, "CH-15a (%s): exit %d, leftover %s%s, sweep violations %s" % (
            tag, r.returncode, "stays" if present else "gone", extra, dv[:2]))
        shutil.rmtree(st, ignore_errors=True)


# ---- PR-6''': the two passes of one prune, an arbitrary change of plan between them ----------------

import itertools  # noqa: E402

DAY = 86400 * 10 ** 9


class TP:
    """An abstract state: checkpoint ids and what each reaches, created (id in days), kept, the watch's,
    the objects present (garbage included). `gone` remembers every checkpoint's reach, removed or not."""

    def __init__(self, reach, watch, garbage):
        self.reach = {i: frozenset(o) for i, o in reach.items()}
        self.gone = dict(self.reach)
        self.created = {i: i * DAY for i in reach}
        self.kept, self.watch = set(), set(watch)
        self.present = set().union(*self.reach.values()) | set(garbage)

    def plan(self, o, now_days):
        """S5 with the run's options `o`, the clock `now_days`; --keep-id makes a checkpoint kept for good
        (KP-3, S16) before the plan."""
        self.kept |= {k for k in o.get("keep_ids", ()) if k in self.reach}
        cps = {i: (None, True) for i in self.reach}
        wo = o.get("watch_only", False)
        return selection(cps, self.kept, now_days * DAY, self.created, keep_days=o.get("keep_days"),
                         keep_last=o.get("keep_last"), watch_only=wo, watch_ids=self.watch if wo else ())

    def capture(self, new_objs, day):
        i = max(self.reach) + 1
        self.reach[i] = self.gone[i] = frozenset(new_objs)
        self.created[i] = day * DAY
        self.present |= set(new_objs)

    def whole_prune(self, o, now_days):
        """Another prune, taken whole: its plan, then its own sweep (one pass, the correct rule)."""
        stay = self.plan(o, now_days)
        for i in [i for i in self.reach if i not in stay]:
            del self.reach[i]
            self.watch.discard(i)
        self.present &= set().union(*self.reach.values())


def two_pass(st, a, between, now1, now2):
    """One prune `a` over `st` (changed in place by `between`, a list of steps): pass 1 plans at `now1` and
    marks from what stays; `between` runs; pass 2 plans anew at `now2`, marks from every staying
    checkpoint pass 1 did not mark from, and sweeps. Returns (violations, ids pass 2 keeps that pass 1 let go)."""
    seen = set(st.reach)
    stay1 = st.plan(a, now1)
    for step in between:
        step(st)
    stay2 = st.plan(a, now2)
    m2 = {i for i in stay2 if i not in stay1}                                # PR-6''': the rule
    marked = set()
    for i in stay1 | m2:
        marked |= st.gone[i]
    after = st.present & marked                                              # the sweep
    v = ["PR-6''' checkpoint %d stays and does not read: %d object(s) swept" % (i, len(st.reach[i] - after))
         for i in sorted(stay2) if st.reach[i] - after]
    v += ["an object nothing marks is left" for g in (st.present - marked) if g in after]
    return v, (stay2 - stay1) & seen


def two_pass_cases(say, seeds=(1, 2, 3), sample=4000):
    """Exhaustive over the options, the watch's checkpoints and the steps between for 2 and 3
    checkpoints, seeded random for 4 to 6, each over three random reach tables. Returns
    (cases, violations, cases with a checkpoint pass 2 keeps that pass 1 let go)."""
    total = bad = interesting = 0
    first = []

    def a_opts(n):
        for kd, kl, ki, wo in itertools.product((None, 1, 3), (None, 1, 2, 3), (None,) + tuple(range(1, n + 1)), (False, True)):
            if kd is not None or kl is not None:
                yield {"keep_days": kd, "keep_last": kl, "keep_ids": (ki,) if ki else (), "watch_only": wo}

    def b_opts(n):
        for kl, ki, wo in itertools.product((1, 2, 3), (None,) + tuple(range(1, n + 1)), (False, True)):
            yield {"keep_last": kl, "keep_ids": (ki,) if ki else (), "watch_only": wo}

    for n in range(2, 7):
        exhaustive = n <= 3
        subs = [set(c) for r in range(n + 1) for c in itertools.combinations(range(1, n + 1), r)]
        for seed in seeds:
            rng = random.Random(seed * 100 + n)
            pool = ["o%d" % k for k in range(8)]
            reach = {i: rng.sample(pool, rng.randint(1, 4)) for i in range(1, n + 1)}
            cases = []
            for w in (subs if exhaustive else rng.sample(subs, min(6, len(subs)))):
                for a in a_opts(n):
                    for bo, ev in [(None, "none"), (None, "cap")] + [(b, e) for b in b_opts(n) for e in ("b", "b+cap", "cap+b")]:
                        for d2 in (0, 3, -3):
                            cases.append((w, a, bo, ev, d2))
            if not exhaustive:
                cases = rng.sample(cases, min(sample, len(cases)))
            for w, a, bo, ev, d2 in cases:
                now1 = n + 1
                st = TP(reach, w, ["garbage"])
                steps = {"none": [], "cap": [lambda s: s.capture(["new", "o0"], now1)],
                         "b": [lambda s: s.whole_prune(bo, now1)],
                         "b+cap": [lambda s: s.whole_prune(bo, now1), lambda s: s.capture(["new", "o0"], now1)],
                         "cap+b": [lambda s: s.capture(["new", "o0"], now1), lambda s: s.whole_prune(bo, now1)]}[ev]
                v, late = two_pass(st, a, steps, now1, now1 + d2)
                total += 1
                interesting += bool(late)
                if v:
                    bad += 1
                    if len(first) < 2:
                        first.append((n, sorted(w), a, bo, ev, d2, v[0]))
    say("  PR-6''': %d two-pass cases (2 to 6 checkpoints; a prune, a capture or a clock step between the passes), "
        "%d with a checkpoint pass 2 keeps that pass 1 let go, %d violations %s" % (total, interesting, bad, first))
    return total, bad, interesting


def two_pass_review_case():
    """The review's case: 5 checkpoints, prune `--keep-last 1`; between its passes another prune
    `--keep-last 1 --keep-id 2`. Returns the violations."""
    st = TP({1: ["a"], 2: ["b", "c"], 3: ["d"], 4: ["e"], 5: ["f"]}, set(), ["g"])
    v, late = two_pass(st, {"keep_last": 1}, [lambda s: s.whole_prune({"keep_last": 1, "keep_ids": (2,)}, 6)], 6, 6)
    return v, late


def two_pass_checks(results, say):
    total, bad, interesting = two_pass_cases(say)
    results.append((bad == 0 and interesting > 0, "  PR-6''': every checkpoint that stays reads, over %d cases (%d with a plan that changed)" % (total, interesting)))
    say(results[-1][1])
    rv, late = two_pass_review_case()
    results.append((not rv and late == {2}, "  PR-6''': the review's case (5 checkpoints; --keep-last 1, and between the passes --keep-last 1 --keep-id 2): "
                    "checkpoint %s kept by pass 2 only, %s" % (sorted(late), rv or "every checkpoint that stays reads")))
    say(results[-1][1])


OPTION_SETS = [
    ("keep-last1", ["--keep-last", 1]),
    ("keep-last2-id", ["--keep-last", 2, "--keep-id", 1]),
    ("keep-from", ["--keep-from", "MID", "--keep-last", 1]),
    ("days7-last1", ["--keep-days", "7", "--keep-last", 1]),
    ("days0", ["--keep-days", "0"]),
    ("days0-last3", ["--keep-days", "0", "--keep-last", 3]),
]


def run_all(work, belay, results, say, nstates=None, drive=None):
    nstates = nstates or int(os.environ.get("CM_SWEEP_STATES", "6"))
    sw = os.path.join(work, "sweep")
    os.makedirs(sw, exist_ok=True)
    states = [build_state(belay, sw, "gen%d" % k, 1000 + k) for k in range(nstates)]
    for k, (state, scope) in enumerate(states):
        donor = states[(k + 1) % len(states)][0]
        ids = sorted(c["id"] for c in log_json(belay, state, scope))
        say("  state gen%d: %d checkpoints, objects by kind %s, %d store copies" % (
            k, len(ids), kinds_of(scope_dir(state)), len(listing(scope_dir(state), "store"))))
        rng = random.Random(k)
        for tag, opts in OPTION_SETS:
            o = [(ids[len(ids) // 2] if x == "MID" else x) for x in opts]
            one_run(belay, sw, "gen%d/%s" % (k, tag), state, scope, donor, o, rng, results, say)
        if len(ids) > 3:
            one_run(belay, sw, "gen%d/unfinished" % k, state, scope, donor, ["--keep-last", 2], rng, results, say, unfinished=ids[1])
    for k in range(max(2, nstates // 2)):
        state, scope, wids = build_state(belay, sw, "watch%d" % k, 2000 + k, watch=True)
        ids = sorted(c["id"] for c in log_json(belay, state, scope))
        say("  state watch%d: %d checkpoints, the watch's %s, %d objects, %d store copies" % (
            k, len(ids), sorted(wids), len(listing(scope_dir(state), "objects")), len(listing(scope_dir(state), "store"))))
        rng = random.Random(500 + k)
        for tag, opts in (("w-last1", ["--keep-last", 1, "--watch-only"]), ("w-days0", ["--keep-days", "0", "--watch-only"]),
                          ("w-last2-from", ["--keep-last", 2, "--keep-from", ids[len(ids) // 2], "--watch-only"]),
                          ("plain-days0", ["--keep-days", "0"])):
            one_run(belay, sw, "watch%d/%s" % (k, tag), state, scope, states[0][0], opts, rng, results, say, watch_ids=wids)
    for k in range(2):
        state, scope = build_sysroot_state(belay, sw, "sys%d" % k, 3000 + k)
        sd = scope_dir(state)
        kinds = {}
        rep = ind.Report()
        stt = ind.Store(sd, rep)
        for n in listing(sd, "objects"):
            kinds[ind.KIND_NAME[stt.get(n)[0]]] = kinds.get(ind.KIND_NAME[stt.get(n)[0]], 0) + 1
        ids = sorted(c["id"] for c in log_json(belay, state, scope))
        sysstate = state
        say("  state sys%d (--system-root): %d checkpoints, objects by kind %s, %d store copies" % (k, len(ids), kinds, len(listing(sd, "store"))))
        rng = random.Random(900 + k)
        for tag, opts in (("keep-last1", ["--keep-last", 1]), ("keep-last2-id", ["--keep-last", 2, "--keep-id", 1]), ("days0", ["--keep-days", "0"])):
            one_run(belay, sw, "sys%d/%s" % (k, tag), state, scope, states[0][0], opts, rng, results, say)
    if drive:
        for legacy in (False, True):
            cst, cscope, contents = build_cred_state(belay, drive, sw, "cred-legacy" if legacy else "cred-chunked", legacy)
            say("  state cred-%s: %d checkpoints written with credentials copies by hand (no documented switch), %d store copies" % (
                "legacy" if legacy else "chunked", len(checkpoints(scope_dir(cst))), len(listing(scope_dir(cst), "store"))))
            cred_checks(belay, sw, cst, cscope, contents, legacy, results, say)
            rng = random.Random(4000 + legacy)
            for tag, opts in (("keep-last1", ["--keep-last", 1]), ("keep-id1-last1", ["--keep-last", 1, "--keep-id", 1]),
                              ("keep-last2", ["--keep-last", 2]), ("days0", ["--keep-days", "0"])):
                one_run(belay, sw, "cred-%s/%s" % ("legacy" if legacy else "chunked", tag), cst, cscope, states[0][0], opts, rng, results, say)
            if not legacy:
                cred_selftest(sw, cst, results, say)
    two_pass_checks(results, say)
    taking_runs(belay, sw, results, say)
    taking_selftest(belay, sw, results, say)
    ch15(belay, sw, states[0][0], states[0][1], results, say)
    selftest(sw, sysstate, results, say, mstate=states[2][0] if len(states) > 2 else None)
    for k in range(min(2, len(states))):
        lstate, conv = legacy_try(belay, sw, states[k][0], states[k][1], results, say, "legacy%d" % k)
        lscope = states[k][1]
        say("  legacy state %d: checkpoints %s are manifest.ndjson (converted from a chunked copy), the rest chunked" % (k, conv))
        rng = random.Random(77 + k)
        for tag, opts in (("keep-last1", ["--keep-last", 1]), ("keep-id-legacy", ["--keep-last", 1, "--keep-id", conv[0]]),
                          ("keep-from", ["--keep-from", conv[-1], "--keep-last", 1]), ("days0", ["--keep-days", "0"])):
            one_run(belay, sw, "leg%d/%s" % (k, tag), lstate, lscope, states[(k + 1) % len(states)][0], opts, rng, results, say)
    return states
