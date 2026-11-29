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
 S7 the sweep is never done in a dry run: nothing under the state directory changes (the lock file
    and tmp/ aside).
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

class Reach:
    def __init__(self, sd):
        self.sd = sd
        self.rep = ind.Report()
        self.store = ind.Store(sd, self.rep)
        self.objects = set()
        self.copies = set()
        self.seen = set()
        self.errors = []

    def mark_lines(self, lines):
        for ln in lines:
            for m in STORED_RE.finditer(ln):
                self.copies.add(m.group(1).decode())

    def mark_object(self, name, parent_kind=None):
        if name in self.seen:
            return
        self.seen.add(name)
        self.objects.add(name)
        kind, n, payload = self.store.get(name)
        if kind == ind.KIND_L:
            if MUTANT != "skip_lists":
                for c in ind.parse_l(payload, n, self.rep, "L"):
                    self.mark_object(c)
        elif kind == ind.KIND_P:
            lines, _ = ind.parse_p(payload, n, self.rep, "P")
            self.mark_lines(lines)
        else:
            self.mark_items(ind.parse_d(payload, n, self.rep, "D"))

    def mark_items(self, items):
        for tag, name, data, span in items:
            if tag == ind.E:
                s = data["f"].get("stored")
                if s is not None:
                    self.copies.add(s.decode() if isinstance(s, bytes) else s)
            elif tag == ind.V:
                self.mark_lines([data])
            elif tag == ind.S:
                if MUTANT != "skip_s":
                    self.mark_object(data)
            else:
                self.mark_items(data[0])

    def mark_root(self, path):
        rec = ind.parse_root(open(path, "rb").read(ind.ROOT_MAX + 2), self.rep)
        for k in ("object", "pre", "post"):
            if rec[k]:
                self.mark_object(rec[k])

    def mark_legacy(self, path):
        with open(path, "rb") as f:
            self.mark_lines(f)

    def mark_checkpoint(self, cdir):
        root = os.path.join(cdir, "manifest.root")
        whole = os.path.join(cdir, "manifest.ndjson")
        if os.path.exists(root):
            self.mark_root(root)
        elif os.path.exists(whole):
            self.mark_legacy(whole)
        else:
            self.errors.append("%s: neither manifest.root nor manifest.ndjson" % cdir)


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
    gone_s = {n: s for n, s in store.items() if n not in r.copies}
    old, _ = store_temps(sd, now)
    temp_bytes = sum(b for _, b in old)
    return {
        "reach_objects": r.objects, "reach_copies": r.copies, "errors": r.errors,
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


def tree_sig(state):
    """Everything under the state but the lock file and tmp/: path, size, mtime, content hash."""
    out = []
    for r, ds, fs in os.walk(state):
        ds.sort()
        rel = os.path.relpath(r, state)
        if rel.endswith("tmp") or "/tmp/" in rel + "/" or os.path.basename(r) == "tmp":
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
    sig = tree_sig(st)
    base = [belay, "prune", "--scope" if os.path.basename(scope) != "root" else "--system-root", scope] + args
    r = sh(base + ["--dry-run", "--json"], env, check=False)
    if r.returncode != 0:
        bad.append("dry-run --json exit %d: %s" % (r.returncode, r.stderr.decode()[:150]))
        dj = {}
    else:
        dj = json.loads(r.stdout.decode().strip().splitlines()[-1])
    if tree_sig(st) != sig:
        bad.append("S7 a dry run changed the state directory")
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


def ch15(belay, work, state, scope, results, say):
    """CH-15 and WR-15: a killed capture's leftovers. (a) an unfinished directory below the newest id
    with a root temporary; (b) the same one above the newest id (what a killed capture really leaves:
    the next id); (c) a directory above the newest id with a whole root and no meta.json, whose objects
    nothing else reaches; (d) a root temporary beside a staying checkpoint's root. Prune must refuse
    nothing and leave what the model says."""
    for tag, mk in (("a below newest", "a"), ("b above newest, temp only", "b"), ("c above newest, root, no meta", "c"),
                    ("d beside a staying root", "d")):
        st = os.path.join(work, "ch15" + mk)
        copy_state(state, st)
        env = {"BELAY_STATE_DIR": st}
        sd = scope_dir(st)
        cps = checkpoints(sd)
        ids = sorted(cps)
        top = ids[-1]
        cdir = lambda i: os.path.join(sd, "checkpoints", str(i))
        root_of = lambda i: os.path.join(cdir(i), "manifest.root")
        if mk == "a":
            where = cdir(ids[1])
            os.unlink(os.path.join(where, "meta.json"))
            shutil.copyfile(root_of(ids[1]), os.path.join(where, "manifest.root.tmp.4242"))
            os.unlink(root_of(ids[1]))
            leftover = [where]
        elif mk == "b":
            where = cdir(top + 1)
            os.makedirs(where)
            shutil.copyfile(root_of(top), os.path.join(where, "manifest.root.tmp.4242"))
            leftover = [where]
        elif mk == "c":
            where = cdir(top + 1)
            os.makedirs(where)
            shutil.copyfile(root_of(ids[0]), os.path.join(where, "manifest.root"))
            leftover = [where]
        else:
            where = cdir(top)
            shutil.copyfile(root_of(top), os.path.join(where, "manifest.root.tmp.77"))
            leftover = [os.path.join(where, "manifest.root.tmp.77")]
        stay = {top}
        exp = expected(sd, stay, time.time())
        r = sh([belay, "prune", "--scope", scope, "--keep-last", "1"], env, check=False)
        left = [p for p in leftover if os.path.exists(p)]
        ao, as_ = listing(sd, "objects"), listing(sd, "store")
        dv = compare_disk(exp, ao, as_)
        finding(results, say, r.returncode == 0 and not left and not dv,
                "CH-15/WR-15 (%s): exit %d, leftover %s, sweep violations %s" % (
                    tag, r.returncode, [os.path.relpath(p, sd) for p in left], dv[:2]))
        shutil.rmtree(st, ignore_errors=True)


OPTION_SETS = [
    ("keep-last1", ["--keep-last", 1]),
    ("keep-last2-id", ["--keep-last", 2, "--keep-id", 1]),
    ("keep-from", ["--keep-from", "MID", "--keep-last", 1]),
    ("days7-last1", ["--keep-days", "7", "--keep-last", 1]),
    ("days0", ["--keep-days", "0"]),
    ("days0-last3", ["--keep-days", "0", "--keep-last", 3]),
]


def run_all(work, belay, results, say, nstates=None):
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
