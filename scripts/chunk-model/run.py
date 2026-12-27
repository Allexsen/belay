#!/usr/bin/env python3
"""The chunk model's runs: python3 -I -B scripts/chunk-model/run.py DRIVE BELAY

DRIVE is build/chunk-model/drive (drive.c), BELAY bin/belay. Everything is made in
$CM_WORKDIR (default: a new directory under $TMPDIR), never in the state directory
of the user: belay runs with BELAY_STATE_DIR there, on copies of /usr/share/doc and
(CM_SHARE=1, the default) /usr/share, and on a `--system-root` tree of 12 homes.

 1. scopes -> `belay manifest` -> the C encoder (drive) -> the model (independent.py):
    every object checked, the stream rebuilt and compared with the input, the
    structural rules; and the C's own reader against the input.
 2. generated edge cases (gen.py): a 200,000-entry directory (and 400,000: a list of
    lists), 64/65-entry subtrees, B's boundary byte by byte, forced cuts, a rename,
    127 nested directories with the longest lines, random entries over every field,
    v1-v4 headers, 65,536 racy lines; the sibling test.
 4. prune's object sweep (sweep.py, from PR-6', PR-7', PR-8', WR-15', CH-15): generated states (several
    captures with edits, shared objects and store copies, watch checkpoints, a --system-root tree,
    converted legacy checkpoints), each pruned under several options with --dry-run, --json and a real
    run, against the model's reachable set (credentials copies, PR-6''; CH-15a; CH-17/18: captures that
    take objects against captures that take none, and diffs over chunked against legacy copies), counts and bytes; its selftest. CM_SWEEP=0 skips it,
    CM_SWEEP_STATES=N sets the generated states, CM_SWEEP_STRICT=1 makes a FINDING a failure.
 3. the model can fail: mutated bytes (flipped, cut, renamed, a rewritten root),
    hash-consistent structural mutants (an object inlined or not against the rules, a
    wrong cut, a wrong list), and mutants of the model itself.

The checker runs under the pin's rules for CH-4 and CH-4a as amended to the measured
rule (the "c-reading" column: a frame's own count, encoded bytes, P objects cut at their
natural positions); `CM_READINGS=literal` runs it under the first wording ("its subtree's
lines", logical bytes, P objects held to SPLIT), kept for the record (the "pin" column). Exit 0 when every
rebuild is equal and no rule is broken under the chosen reading.
"""
import binascii
import hashlib
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import independent as ind  # noqa: E402

PIN = {"CHUNK_MODEL_INLINE": "literal", "CHUNK_MODEL_B": "lines", "CHUNK_MODEL_P": "split"}
CIMPL = {"CHUNK_MODEL_INLINE": "frame", "CHUNK_MODEL_B": "encoded", "CHUNK_MODEL_P": "always"}
MODEL = os.path.join(HERE, "independent.py")
GEN = os.path.join(HERE, "gen.py")

results = []      # (ok, text)


def asc(s):
    return s.encode("ascii", "backslashreplace").decode()


def say(s=""):
    print(asc(s), flush=True)


def run(cmd, env=None, log=None, check=True):
    e = dict(os.environ)
    e.update(env or {})
    r = subprocess.run(cmd, env=e, capture_output=True)
    if log:
        with open(log, "ab") as f:
            f.write(b"$ " + " ".join(cmd).encode() + b"\n" + r.stdout + r.stderr)
    if check and r.returncode != 0:
        raise SystemExit("failed: %s\n%s" % (" ".join(cmd), r.stderr.decode(errors="replace")[:500]))
    return r


def model(state, root="manifest.root", expect=None, env=None, extra=()):
    cmd = [sys.executable, "-I", "-B", MODEL, "verify", state, root] + list(extra)
    if expect:
        cmd += ["--expect", expect]
    r = run(cmd, env=env, check=False)
    out = r.stdout.decode(errors="replace")
    viol = [ln for ln in out.splitlines() if ln.startswith("VIOLATION")]
    stats = {}
    for ln in out.splitlines():
        if ln.startswith("model: "):
            for kv in ln[7:].split():
                k, _, v = kv.partition("=")
                stats[k] = v
    return r.returncode, out, viol, stats


class Case:
    def __init__(self, work, drive):
        self.work, self.drive = work, drive
        self.log = os.path.join(work, "log.txt")

    def encode(self, name, manifest, root="manifest.root", fresh=True):
        st = os.path.join(self.work, "st-" + name)
        if fresh and os.path.exists(st):
            shutil.rmtree(st)
        r = run([self.drive, "encode", st, manifest, root], log=self.log, check=False)
        return st, r

    def case(self, name, manifest, note=""):
        """One manifest through the C encoder, the model (both readings) and the C reader."""
        st, r = self.encode(name, manifest)
        if r.returncode != 0:
            results.append((False, "%-14s the C encoder refused: %s" % (name, r.stderr.decode()[:200].strip())))
            say(results[-1][1])
            return None
        written = r.stdout.decode().split()
        out = {}
        for tag, env in (("pin", PIN), ("c", CIMPL)):
            rc, text, viol, stats = model(st, "manifest.root", manifest, env=env)
            out[tag] = (rc, viol, stats, text)
        rc_c = run([self.drive, "read", st], log=None, check=False)
        c_equal = rc_c.returncode == 0 and hashlib.sha256(rc_c.stdout).digest() == sha_file(manifest)
        stats = out["pin"][2]
        rebuilt = stats.get("rebuild") == "equal" and out["pin"][0] != 4
        if out["pin"][0] == 4:
            rebuilt = False
        use = out["pin" if os.environ.get("CM_READINGS") == "literal" else "c"]
        ok = rebuilt and c_equal and not use[1] and use[0] == 0
        line = ("%-14s %7s entries %-5s objects %-5s rebuild=%-7s C-reader=%-5s violations: pin %-3d  c-reading %-3d" % (
            name, stats.get("entries", "?"), written[1] if len(written) > 1 else "?", stats.get("objects_read", "?"),
            "equal" if rebuilt else "DIFFERS", "equal" if c_equal else "DIFF",
            len(out["pin"][1]), len(out["c"][1])))
        results.append((ok, line + (("  " + note) if note else "")))
        say(results[-1][1])
        if out["pin"][0] == 4:
            say("    CORRUPT: " + out["pin"][3].strip()[:300])
        # the first distinct pin violations, grouped by rule
        seen = {}
        for v in out["pin"][1]:
            rule = v.split("]")[0] + "]"
            seen.setdefault(rule, []).append(v)
        for rule, vs in sorted(seen.items()):
            say("    pin %s x%d, e.g. %s" % (rule, len(vs), asc(vs[0][len(rule) + 1:][:230])))
        for v in out["c"][1][:3]:
            say("    c-reading " + asc(v[:260]))
        return st, stats


def sha_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for ch in iter(lambda: f.read(1 << 20), b""):
            h.update(ch)
    return h.digest()


# ---- the checks on stores -------------------------------------------------------------------------------

def read_object(st, name):
    p = os.path.join(st, "objects", name[:2], name[2:])
    return open(p, "rb").read()


def wrap(kind, payload, nitems):
    z = zlib.compressobj(6, zlib.DEFLATED, -15)
    zb = z.compress(payload) + z.flush()
    hdr = b"BLYO" + bytes([1, kind, 0, 0]) + struct.pack("<IIII", len(payload), nitems, binascii.crc32(payload) & 0xFFFFFFFF, len(zb))
    return hdr + zb


def put(st, kind, payload, nitems):
    name = hashlib.sha256(bytes([kind]) + payload).hexdigest()
    p = os.path.join(st, "objects", name[:2], name[2:])
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "wb") as f:
        f.write(wrap(kind, payload, nitems))
    return name


def root_record(st, name="manifest.root"):
    return open(os.path.join(st, name), "rb").read()


def set_root(st, rec_updates, name="manifest.root"):
    """Rewrite fields of the record's first line (object=, sha256=, size= ...)."""
    rec = root_record(st, name)
    first, rest = rec.split(b"\n", 1)
    for k, v in rec_updates.items():
        first = first.replace(('"%s":"' % k).encode() + rec_field(first, k) + b'"', ('"%s":"%s"' % (k, v)).encode())
    open(os.path.join(st, name), "wb").write(first + b"\n" + rest)


def rec_field(first, k):
    i = first.index(('"%s":"' % k).encode()) + len(k) + 4
    return first[i:first.index(b'"', i)]


DRIVE = None


def expect_caught(label, st, expect, want_codes=(1, 4), env=None, root="manifest.root", extra=(), c_reader=True):
    # under the readings the C's output agrees with: the clean store has no violation, so what is
    # reported is the mutant's
    rc, out, viol, stats = model(st, root, expect, env=env or CIMPL, extra=extra)
    ok = rc in want_codes
    first = (viol[0] if viol else out.strip().splitlines()[0] if out.strip() else "")[:130]
    cx = ""
    if DRIVE and rc == 4 and c_reader:
        # the C's reader on the same store: it must refuse what the model finds corrupt
        rr = run([DRIVE, "read", st, root], check=False)
        cx = " | C reader: %s" % ("refused (exit %d)" % rr.returncode if rr.returncode else "ACCEPTED")
        if rr.returncode == 0:
            ok = False
    results.append((ok, "  mutant %-44s %s (exit %d) %s%s" % (label, "CAUGHT" if ok else "MISSED", rc, first, cx)))
    say(results[-1][1])
    return ok


def copy_store(src, dst):
    if os.path.exists(dst):
        shutil.rmtree(dst)
    shutil.copytree(src, dst)
    return dst


def byte_mutants(work, st, manifest):
    """Mutated bytes of a store that verifies: each must be caught."""
    say("\nmutated bytes (store of %s):" % os.path.basename(st))
    # the largest D object makes the bytes mutants non-trivial
    sizes = {}
    for d in os.listdir(os.path.join(st, "objects")):
        for f in os.listdir(os.path.join(st, "objects", d)):
            sizes[d + f] = os.path.getsize(os.path.join(st, "objects", d, f))
    big = max(sizes, key=sizes.get)
    small = min(sizes, key=sizes.get)

    def mutate(label, fn, target=big, **kw):
        m = copy_store(st, os.path.join(work, "mut"))
        p = os.path.join(m, "objects", target[:2], target[2:])
        data = bytearray(open(p, "rb").read())
        out = fn(data)
        if out is not None:
            data = out
        open(p, "wb").write(bytes(data))
        expect_caught(label, m, manifest, **kw)

    def flip(i, bit=0x01):
        def f(d):
            d[i if i >= 0 else len(d) + i] ^= bit
        return f
    mutate("flip a bit of the compressed stream (middle)", lambda d: flip(24 + (len(d) - 24) // 2)(d))
    mutate("flip a bit of the last byte", flip(-1))
    mutate("cut the last byte", lambda d: d[:-1])
    mutate("append a byte", lambda d: d + b"\0")
    mutate("a file of one byte", lambda d: d[:1])
    mutate("magic changed", flip(0))
    mutate("version 2", lambda d: d.__setitem__(4, 2))
    mutate("kind changed D<->P", lambda d: d.__setitem__(5, 3 if d[5] != 3 else 1))
    mutate("a reserved byte set", flip(6))
    mutate("payload length declares 2 GiB", lambda d: d.__setitem__(slice(8, 12), struct.pack("<I", 2 << 30)))
    mutate("payload length one more", lambda d: d.__setitem__(slice(8, 12), struct.pack("<I", struct.unpack("<I", d[8:12])[0] + 1)))
    mutate("item count one more", lambda d: d.__setitem__(slice(12, 16), struct.pack("<I", struct.unpack("<I", d[12:16])[0] + 1)))
    mutate("crc32 field flipped", flip(16))
    mutate("compressed length one less", lambda d: d.__setitem__(slice(20, 24), struct.pack("<I", struct.unpack("<I", d[20:24])[0] - 1)))
    mutate("compressed length 2 GiB", lambda d: d.__setitem__(slice(20, 24), struct.pack("<I", 2 << 30)))
    # an object under another object's name (the hash and the name disagree)
    m = copy_store(st, os.path.join(work, "mut"))
    a, b = big, small
    pa, pb = os.path.join(m, "objects", a[:2], a[2:]), os.path.join(m, "objects", b[:2], b[2:])
    da, db = open(pa, "rb").read(), open(pb, "rb").read()
    open(pa, "wb").write(db)
    open(pb, "wb").write(da)
    expect_caught("two objects swap names", m, manifest)
    # an object removed
    m = copy_store(st, os.path.join(work, "mut"))
    os.unlink(os.path.join(m, "objects", big[:2], big[2:]))
    expect_caught("an object missing", m, manifest)
    # an object replaced by a symlink
    m = copy_store(st, os.path.join(work, "mut"))
    pth = os.path.join(m, "objects", big[:2], big[2:])
    os.rename(pth, pth + ".real")
    os.symlink(pth + ".real", pth)
    expect_caught("an object that is a symbolic link", m, manifest)
    # a stray file in objects/
    m = copy_store(st, os.path.join(work, "mut"))
    open(os.path.join(m, "objects", big[:2], "stray"), "wb").write(b"x")
    expect_caught("a stray file in a shard directory", m, manifest, c_reader=False)
    # the root record
    rec = root_record(st)
    first, rest = rec.split(b"\n", 1)
    mans = [
        ("root: sha256 digit changed", lambda: _digit(first, b'"sha256":"') + b"\n" + rest),
        ("root: size changed", lambda: _size(first, +1) + b"\n" + rest),
        ("root: lines changed", lambda: first.replace(b'"lines":', b'"lines":9') + b"\n" + rest),
        ("root: object name changed", lambda: _digit(first, b'"object":"') + b"\n" + rest),
        ("root: a space after a colon", lambda: first.replace(b'"object":', b'"object": ') + b"\n" + rest),
        ("root: keys out of order", lambda: first.replace(b'"codec":"deflate"', b'"x":1').replace(b'"belay_root":1,', b'"codec":"deflate","belay_root":1,') + b"\n" + rest),
        ("root: trailer line cut", lambda: first + b"\n" + rest[:-10]),
        ("root: no final newline", lambda: first + b"\n" + rest[:-1]),
        ("root: header and trailer swapped", lambda: first + b"\n" + b"\n".join(reversed(rest.rstrip(b"\n").split(b"\n"))) + b"\n"),
        ("root: header line changed (one digit)", lambda: first + b"\n" + rest.replace(b'"created_ns":1', b'"created_ns":2', 1)),
        ("root: 256 KiB and one byte", lambda: first + b"\n" + rest + b"x" * (256 * 1024)),
    ]
    for label, fn in mans:
        m = copy_store(st, os.path.join(work, "mut"))
        open(os.path.join(m, "manifest.root"), "wb").write(fn())
        expect_caught(label, m, manifest)


def _digit(first, key):
    i = first.index(key) + len(key)
    c = first[i:i + 1]
    return first[:i] + (b"0" if c != b"0" else b"1") + first[i + 1:]


def _size(first, d):
    i = first.index(b'"size":') + 7
    j = first.index(b",", i)
    return first[:i] + str(int(first[i:j]) + d).encode() + first[j:]


def structural_mutants(work, drive, gen_dir):
    """Hash-consistent mutants: every object valid, the root record right, the stream
    rebuilt equal where it can be, and a rule of the pin broken. Only the structural
    checker can catch these."""
    say("\nhash-consistent structural mutants (small tree: i = 5 files, s = 100, v = 6 links with 3,000-byte targets):")
    sys.path.insert(0, HERE)
    import gen
    L = [gen.entry(".", "dir", ino=2, nlink=5, mtime=10)]
    ino = 100
    for d, n in (("i", 5), ("s", 100)):
        L.append(gen.entry(d, "dir", ino=ino, nlink=2, mtime=20))
        ino += 1
        for k in range(n):
            ino += 1
            L.append(gen.entry("%s/f%03d" % (d, k), "reg", size=k, mtime=30 + k, ino=ino, sha256=gen.sha(ino)))
    L.append(gen.entry("v", "dir", ino=ino + 1, nlink=2, mtime=20))
    for k in range(6):
        tgt = bytes([97 + (k + i) % 26 for i in range(3000)])
        L.append(gen.entry("v/link%d" % k, "lnk", mode=0o120777, size=len(tgt), mtime=30, ino=ino + 2 + k, link_target=tgt))
    man = os.path.join(work, "mut-small.ndjson")
    gen.emit(L, man)
    base = os.path.join(work, "st-mut-small")
    if os.path.exists(base):
        shutil.rmtree(base)
    run([drive, "encode", base, man], check=True)
    rc, out, viol, stats = model(base, "manifest.root", man, env=CIMPL)
    results.append((rc == 0 and not viol, "  base store of the small tree: %s (exit %d)" % ("clean under the C's readings" if rc == 0 and not viol else "NOT CLEAN " + (viol[0] if viol else out)[:200], rc)))
    say(results[-1][1])
    rootrec = ind.parse_root(root_record(base), ind.Report())
    rep = ind.Report()
    store = ind.Store(base, rep)
    kind, n, payload = store.get(rootrec["object"])
    assert kind == ind.KIND_D, "root frame is not a single D"
    b = ind.Buf(payload, 0, len(payload), rep, "root")
    items = ind.parse_frame(b, rep)

    def piece(i):
        s, e = items[i][3]
        return payload[s:e]

    def name_hdr(i):
        """tag-less part of an item's header (k, m, name bytes), as coded."""
        s, e = items[i][3]
        bb = ind.Buf(payload, s + 1, e, rep, "x")
        bb.u()
        m = bb.u()
        return payload[s + 1:bb.p + m]

    def find(tag, name):
        for i, it in enumerate(items):
            if it[0] == tag and it[1] == name:
                return i
        raise KeyError((tag, name))

    def rebuild(new_items_bytes, count):
        newp = ind.varint_bytes(count) + b"".join(new_items_bytes)
        nm = put(m, ind.KIND_D, newp, count)
        first = root_record(m).split(b"\n", 1)
        rec = first[0].replace(rootrec["object"].encode(), nm.encode()) + b"\n" + first[1]
        open(os.path.join(m, "manifest.root"), "wb").write(rec)

    def fresh(label, fn, env=CIMPL, want_rule=None, equal=True):
        nonlocal m
        m = copy_store(base, os.path.join(work, "mut"))
        fn()
        rc, out, viol, stats = model(m, "manifest.root", man, env=env)
        hit = [v for v in viol if want_rule is None or want_rule in v]
        ok = rc == 1 and bool(hit)
        eq = stats.get("rebuild") == "equal"
        results.append((ok, "  mutant %-52s %s [%s] (exit %d, rebuild %s)" % (
            label, "CAUGHT" if ok else "MISSED", (hit[0] if hit else (viol[0] if viol else "no violation"))[:140], rc, "equal" if eq else "differs")))
        say(results[-1][1])
    m = None

    # S -> I: the 100-file subtree inlined (T)
    def s_to_i(name):
        def f():
            i = find(ind.S, name)
            child = store.get(items[i][2])[2]
            new = []
            for k, _ in enumerate(items):
                if k == i:
                    new.append(bytes([ind.I]) + name_hdr(i) + ind.varint_bytes(len(child)) + child)
                else:
                    new.append(piece(k))
            rebuild(new, len(items))
        return f
    fresh("the 100-entry subtree inlined (T = 64)", s_to_i(b"s"), want_rule="CH-4")

    def i_to_s(name):
        def f():
            i = find(ind.I, name)
            s, e = items[i][3]
            bb = ind.Buf(payload, s + 1, e, rep, "x")
            bb.u()
            mm = bb.u()
            bb.take(mm)
            ln = bb.u()
            body = payload[bb.p:bb.p + ln]
            cnt = len(items[i][2][0])
            nm = put(m, ind.KIND_D, body, cnt)
            new = []
            for k, _ in enumerate(items):
                if k == i:
                    new.append(bytes([ind.S]) + name_hdr(i) + binascii.unhexlify(nm))
                else:
                    new.append(piece(k))
            rebuild(new, len(items))
        return f
    fresh("the 5-entry subtree kept as an object", i_to_s(b"i"), want_rule="CH-4")

    # the 10-entry subtree with a 20 KiB line is an object; inlined it breaks B
    def v_inline():
        i = find(ind.S, b"v")
        child = store.get(items[i][2])[2]
        new = [bytes([ind.I]) + name_hdr(k) + ind.varint_bytes(len(child)) + child if k == i else piece(k) for k in range(len(items))]
        rebuild(new, len(items))
    fresh("a subtree of 6 entries, 18 KB, inlined (B)", v_inline, want_rule="CH-4")

    # two items swapped: out of order
    def swap():
        i, j = find(ind.E, b"i"), find(ind.E, b"s")
        new = [piece(k) for k in range(len(items))]
        new[i], new[j] = new[j], new[i]
        rebuild(new, len(items))
    fresh("two items of the frame out of order", swap, want_rule="CH-2")

    # (a cut that needs no re-coding: put the single S child's hash in a list of one)
    def list_of_one():
        i = find(ind.S, b"s")
        d = binascii.unhexlify(items[i][2])
        lname = put(m, ind.KIND_L, ind.varint_bytes(1) + d, 1)
        new = [bytes([ind.S]) + name_hdr(k) + binascii.unhexlify(lname) if k == i else piece(k) for k in range(len(items))]
        rebuild(new, len(items))
    fresh("a frame of one segment wrapped in a list of one", list_of_one, want_rule="CH-4a")

    def deep_lists(levels):
        def f():
            i = find(ind.S, b"s")
            d = items[i][2]
            for _ in range(levels):
                d = put(m, ind.KIND_L, ind.varint_bytes(1) + binascii.unhexlify(d), 1)
            new = [bytes([ind.S]) + name_hdr(k) + binascii.unhexlify(d) if k == i else piece(k) for k in range(len(items))]
            rebuild(new, len(items))
        return f
    fresh("lists five levels deep", deep_lists(5), want_rule="CH-4a")

    # a D object in the place of an L (and the reverse is Corrupt)
    def e_item_dropped():
        # drop the 'i' directory's subtree: the stream is shorter: caught by the record
        i = find(ind.I, b"i")
        rebuild([piece(k) for k in range(len(items)) if k != i], len(items) - 1)
    fresh("a subtree's item dropped (stream shorter)", e_item_dropped, want_rule="CH-5")

    # an entry's mtime varint changed: stream differs, every hash right
    def entry_bit():
        i = find(ind.E, b"s")
        s, e = items[i][3]
        raw = bytearray(piece(i))
        raw[-3] ^= 0x01
        new = [bytes(raw) if k == i else piece(k) for k in range(len(items))]
        rebuild(new, len(items))
    fresh("a bit of an entry's coded fields changed", entry_bit, want_rule=None)


# ---- model mutants --------------------------------------------------------------------------------------------

def model_mutants(work, cases):
    say("\nmutants of the model itself (each must fail where the clean model passes):")
    for mut, case, env in (
        ("no_zigzag", "codec", CIMPL),
        ("mtime_abs", "codec", CIMPL),
        ("dev_prev", "codec", CIMPL),
        ("stored_same_off", "codec", CIMPL),
        ("name_noprefix", "doc", CIMPL),
        ("t65", "subtree", CIMPL),
        ("cut_k128", "big", CIMPL),
        ("cut_k128", "big400k", CIMPL),
        ("skip_crc", "doc-crc", CIMPL),
        ("skip_sha", "doc-sha", CIMPL),
    ):
        if case not in cases:
            say("  (skipped %s: no case %s)" % (mut, case))
            continue
        st, man = cases[case]
        e = dict(env)
        clean_rc = model(st, "manifest.root", man, env=e)[0]
        e["CHUNK_MODEL_MUTANT"] = mut
        rc, out, viol, stats = model(st, "manifest.root", man, env=e)
        if mut in ("skip_crc", "skip_sha"):
            # the unmutated model must catch the bad store, the mutated one (a check removed) must not
            ok = clean_rc == 4 and rc != 4
            results.append((ok, "  mutant %-16s a check removed: clean model exit %d, mutated exit %d on %s: %s" % (
                mut, clean_rc, rc, case, "the check is what catches it" if ok else "NOT SHOWN")))
        else:
            ok = clean_rc == 0 and rc != 0
            results.append((ok, "  mutant %-16s clean exit %d, mutated exit %d on %s: %s" % (
                mut, clean_rc, rc, case, "CAUGHT" if ok else "MISSED")))
        say(results[-1][1])


# ---- the scenarios -----------------------------------------------------------------------------------------------------

def make_scopes(work, belay, share):
    sc = os.path.join(work, "scopes")
    os.makedirs(sc, exist_ok=True)
    state = os.path.join(work, "state-main")
    os.makedirs(state, mode=0o700, exist_ok=True)
    env = {"BELAY_STATE_DIR": state}
    log = os.path.join(work, "log.txt")
    man = {}
    names = [("doc", "/usr/share/doc")] + ([("share", "/usr/share")] if share else [])
    for nm, src in names:
        dst = os.path.join(sc, nm)
        if not os.path.exists(dst):
            run(["cp", "-a", src, dst], log=log, check=False)
        run([belay, "check", "--scope", dst], env=env, log=log)
        out = os.path.join(work, "in", nm + ".ndjson")
        os.makedirs(os.path.dirname(out), exist_ok=True)
        r = run([belay, "manifest", "--scope", dst, "--id", "1"], env=env, log=log)
        open(out, "wb").write(r.stdout)
        man[nm] = out
    # a machine in small: 12 homes, sealed files, partial and not_read directories (v5 root lines)
    root = os.path.join(work, "sysroot")
    st2 = os.path.join(work, "state-sys")
    if not os.path.exists(root):
        os.makedirs(st2, mode=0o700, exist_ok=True)
        for d in ("etc", "usr/bin", "usr/local/bin", "var/log", "var/lib", "root", "proc"):
            os.makedirs(os.path.join(root, d), exist_ok=True)
        pw = ["root:x:0:0:root:/root:/bin/sh"]
        for i in range(1, 13):
            u = "user%d" % i
            h = os.path.join(root, "home", u)
            for d in ("Documents", ".ssh", ".config/systemd/user", ".gnupg"):
                os.makedirs(os.path.join(h, d), exist_ok=True)
            pw.append("%s:x:%d:%d::/home/%s:/bin/sh" % (u, 1000 + i, 1000 + i, u))
            open(os.path.join(h, ".bashrc"), "w").write("export A=1\n")
            open(os.path.join(h, ".ssh/authorized_keys"), "w").write("ssh-ed25519 AAAA key %s\n" % u)
            open(os.path.join(h, ".ssh/id_ed25519"), "w").write("KEY %s\n" % u)
            os.chmod(os.path.join(h, ".ssh/id_ed25519"), 0o600)
            open(os.path.join(h, ".config/systemd/user/a.service"), "w").write("[Unit]\n")
            open(os.path.join(h, "Documents/d.txt"), "w").write("d\n")
            os.chmod(h, 0o755)
        open(os.path.join(root, "etc/passwd"), "w").write("\n".join(pw) + "\n")
        open(os.path.join(root, "etc/shadow"), "w").write("root:SHADOW:1::::::\n")
        os.chmod(os.path.join(root, "etc/shadow"), 0o640)
        open(os.path.join(root, "usr/bin/tool"), "w").write("tool\n")
        open(os.path.join(root, "usr/local/bin/l"), "w").write("local\n")
        open(os.path.join(root, "root/secret"), "w").write("ROOTSECRET\n")
        os.chmod(os.path.join(root, "root"), 0o700)
        open(os.path.join(root, "top.txt"), "w").write("t\n")
        os.symlink("usr/bin", os.path.join(root, "bin"))
        for d in (".", "etc", "usr", "var", "home"):
            os.chmod(os.path.join(root, d), 0o755)
    env2 = {"BELAY_STATE_DIR": st2}
    run([belay, "check", "--system-root", root], env=env2, log=log)
    out = os.path.join(work, "in", "sys12.ndjson")
    r = run([belay, "manifest", "--system-root", root, "--id", "1"], env=env2, log=log)
    open(out, "wb").write(r.stdout)
    man["sys12"] = out
    return man


def main(argv):
    if len(argv) < 3:
        print(__doc__)
        return 2
    global DRIVE
    drive, belay = os.path.abspath(argv[1]), os.path.abspath(argv[2])
    DRIVE = drive
    work = os.environ.get("CM_WORKDIR") or tempfile.mkdtemp(prefix="chunk-model-")
    os.makedirs(os.path.join(work, "in"), exist_ok=True)
    say("workdir %s" % work)
    share = os.environ.get("CM_SHARE", "1") != "0"
    big = os.environ.get("CM_BIG", "1") != "0"
    c = Case(work, drive)
    cases = {}
    say("\n== belay manifests of real scratch scopes, through the C encoder, the model, the C reader ==")
    man = make_scopes(work, belay, share)
    for nm, p in man.items():
        r = c.case(nm, p)
        if r:
            cases[nm] = (r[0], p)
    say("\n== generated edge cases ==")

    def gen(name, *args, out=None):
        out = out or os.path.join(work, "in", name + ".ndjson")
        run([sys.executable, "-I", GEN, name, out] + [str(a) for a in args], log=c.log)
        return out
    plan = [("codec", []), ("codecclean", []), ("subtree", []), ("sib64", []), ("sib65", []), ("renA", []), ("renB", []),
            ("bound", []), ("forced", []), ("deep", [])]
    if big:
        plan += [("big", []), ("big1", []), ("big400k", [])]
    for name, args in plan:
        p = gen(name, 1, *args)
        if name in ("renB", "big1"):
            continue
        r = c.case(name, p, "(a list of lists)" if name == "big400k" else "")
        if r:
            cases[name] = (r[0], p)
    # versions 1 to 4 of the headers and trailers over the doc scope's entries
    for v in (1, 2, 3, 4):
        p = os.path.join(work, "in", "doc-v%d.ndjson" % v)
        run([sys.executable, "-I", GEN, "version", p, man["doc"], str(v)], log=c.log)
        r = c.case("doc-v%d" % v, p)
        if r:
            cases["doc-v%d" % v] = (r[0], p)
    # 65,536 racy lines (events basis) after the last entry of the /usr/share manifest (or doc's)
    src = man.get("share") or man["doc"]
    n_entries = sum(1 for _ in open(src, "rb")) - 2
    if n_entries >= 65536:
        p = os.path.join(work, "in", "racy.ndjson")
        run([sys.executable, "-I", GEN, "racy", p, src], log=c.log)
        r = c.case("racy65536", p, "(post: P objects and a list)")
        if r:
            cases["racy"] = (r[0], p)
    else:
        say("racy65536    skipped: the scope has %d entries (CM_SHARE=1 for 68,136)" % n_entries)

    say("\n== pin tests that count objects ==")
    # rename of a 1,000-entry directory: only the root frame's object is new
    st, r = c.encode("renA", os.path.join(work, "in", "renA.ndjson"))
    r = run([drive, "encode", st, os.path.join(work, "in", "renB.ndjson"), "manifest2.root"], log=c.log, check=False)
    w = r.stdout.decode().split()
    ok = r.returncode == 0 and int(w[1]) <= 2
    results.append((ok, "  CH-2 rename of a directory of 1,000 entries: %s object(s) written, %s reused (pin: only its ancestors')" % (w[1], w[3])))
    say(results[-1][1])
    rc, out, viol, stats = model(st, "manifest2.root", os.path.join(work, "in", "renB.ndjson"), env=CIMPL)
    results.append((rc == 0, "  ... the renamed manifest's root rebuilds equal (exit %d)" % rc))
    say(results[-1][1])
    if big:
        st = os.path.join(work, "st-big")
        r = run([drive, "encode", st, os.path.join(work, "in", "big1.ndjson"), "manifest2.root"], log=c.log, check=False)
        w = r.stdout.decode().split()
        ok = r.returncode == 0 and int(w[1]) <= 3
        results.append((ok, "  CH-4a one file added to a 200,000-entry directory: %s objects written, %s bytes (pin: at most 2 segment or list objects plus its ancestors; prototype 3 objects, 32 KB)" % (w[1], w[5])))
        say(results[-1][1])
        rc, out, viol, stats = model(st, "manifest2.root", os.path.join(work, "in", "big1.ndjson"), env=CIMPL)
        results.append((rc == 0, "  ... that root rebuilds equal (exit %d)" % rc))
        say(results[-1][1])
    # the sibling test (CH-4): adding a file to a 64-entry subtree changes no sibling's item bytes
    sib = sibling_test(c, work)
    results.append((sib[0], "  CH-4 sibling test: " + sib[1]))
    say(results[-1][1])

    byte_mutants(work, cases["doc"][0] if "doc" in cases else cases["codec"][0],
                 cases["doc"][1] if "doc" in cases else cases["codec"][1])
    structural_mutants(work, drive, HERE)
    # stores for the model mutants that remove a check: a doc store with a flipped crc / name
    if "doc" in cases:
        st, p = cases["doc"]
        big_obj = max((d + f for d in os.listdir(os.path.join(st, "objects")) for f in os.listdir(os.path.join(st, "objects", d))),
                      key=lambda n: os.path.getsize(os.path.join(st, "objects", n[:2], n[2:])))
        for tag, off in (("doc-crc", 16), ("doc-sha", None)):
            m = copy_store(st, os.path.join(work, "st-" + tag))
            pth = os.path.join(m, "objects", big_obj[:2], big_obj[2:])
            data = bytearray(open(pth, "rb").read())
            if off is not None:
                data[off] ^= 1
            else:
                # a different payload under the same name: rewrap the object with one byte changed
                # -- one the parser still takes: a byte of its structure would be refused with or without the hash
                kind, n, payload = ind.check_object_bytes(bytes(data), big_obj)
                for at in range(len(payload) // 2, min(len(payload), len(payload) // 2 + 64)):
                    changed = bytearray(payload)
                    changed[at] ^= 1
                    data = bytearray(wrap(kind, bytes(changed), n))
                    open(pth, "wb").write(bytes(data))
                    if model(m, "manifest.root", p, env=dict(os.environ, CHUNK_MODEL_MUTANT="skip_sha"))[0] != 4:
                        break
            open(pth, "wb").write(bytes(data))
            cases[tag] = (m, p)
    model_mutants(work, cases)

    if os.environ.get("CM_SWEEP", "1") != "0":
        import sweep
        say("\n== prune's sweep (PR-6', PR-7', PR-8', WR-15', CH-15): the binary against sweep.py over generated states ==")
        n0 = len(results)
        sweep.run_all(work, belay, results, say, drive=drive)
        say("  %d sweep checks, %d failed" % (len(results) - n0, sum(1 for ok, _ in results[n0:] if not ok)))

    bad = [t for ok, t in results if not ok]
    say("\n== %d checks, %d failed ==" % (len(results), len(bad)))
    for t in bad:
        say("FAILED: " + t.strip()[:300])
    say("readings taken where the pin is silent: python3 -I scripts/chunk-model/independent.py readings")
    return 1 if bad else 0


def sibling_test(c, work):
    a = os.path.join(work, "in", "sib64.ndjson")
    b = os.path.join(work, "in", "sib65.ndjson")
    out = []
    items = []
    for nm, p in (("sib64", a), ("sib65", b)):
        st = os.path.join(work, "st-" + nm)
        rec = ind.parse_root(root_record(st), ind.Report())
        rep = ind.Report()
        store = ind.Store(st, rep)
        k, n, payload = store.get(rec["object"])
        its = ind.parse_d(payload, n, rep, "root")
        items.append((payload, its))
    (pa, ia), (pb, ib) = items
    if len(ia) != len(ib):
        return False, "the root frames differ in item count (%d, %d)" % (len(ia), len(ib))
    diffs = []
    for x, y in zip(ia, ib):
        if (x[0], x[1]) != (y[0], y[1]) or pa[x[3][0]:x[3][1]] != pb[y[3][0]:y[3][1]]:
            diffs.append((x[0], y[0], x[1]))
    names = {d[2] for d in diffs}
    # the changed directory's item alone (inlined with 64, an object with 65), and the entry of
    # the directory itself if its coded mtime/nlink moved: here neither does
    ok = names == {b"c"} and all(d[0] in (ind.I, ind.S) and d[1] in (ind.I, ind.S) for d in diffs)
    return ok, "%d of %d items differ: %s (the 64-entry subtree c is %s, then %s)" % (
        len(diffs), len(ia), sorted(names), "inlined" if any(d[0] == ind.I for d in diffs) else "an object",
        "inlined" if any(d[1] == ind.I for d in diffs) else "an object")


if __name__ == "__main__":
    sys.exit(main(sys.argv))
