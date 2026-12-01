#!/usr/bin/env python3
"""Generated logical manifests (v5, canonical) for the chunk model's edge cases.

    gen.py NAME OUT.ndjson [SEED]

NAME: big (one directory of 200,000 files), subtree (64/65-entry subtrees, a
10-entry one with a 20 KiB line), deep (127 nested directories each with the
longest line the format allows), codec (random entries over every field, every
type and every flag, extreme numbers), versions (the doc scope under v1 to v4
headers is made by run.py, not here), racy:IN (IN's manifest with 65,536 racy
lines), sib64 and sib65 (the sibling test: sib65 is sib64 with one file added to
a 64-entry subtree).

Standard library only. Every line is the canonical serialization of manifest-v1
to v5 (key order, escapes), written here from those pins, not from belay's code.
"""
import base64
import hashlib
import json
import random
import re
import sys

HASH_MAX = 67108864
SCOPE = "/gen/scope"
HEADER = ('{"belay_manifest":5,"created_ns":1795000000000000000,"scopes":["%s"],"hash":"sha256",'
          '"hash_max_bytes":%d,"store_max_bytes":65536,"excluded":[],"walk_start_ns":1795000000000000000,'
          '"source":null,"roots":0,"basis":"walk"}' % (SCOPE, HASH_MAX))


def esc(b):
    o = bytearray()
    for c in b:
        if c == 0x22:
            o += b'\\"'
        elif c == 0x5C:
            o += b"\\\\"
        elif c == 8:
            o += b"\\b"
        elif c == 12:
            o += b"\\f"
        elif c == 10:
            o += b"\\n"
        elif c == 13:
            o += b"\\r"
        elif c == 9:
            o += b"\\t"
        elif c < 0x20:
            o += b"\\u00%02x" % c
        else:
            o.append(c)
    return bytes(o)


def sval(b):
    try:
        b.decode("utf-8")
        return b'"' + esc(b) + b'"', False
    except UnicodeDecodeError:
        return b'"' + base64.b64encode(b) + b'"', True


KEYS = ["iflags", "caps", "xattrs", "xattrs_sha256", "xattrs_unknown", "sha256", "unverified", "unstable",
        "rdev", "link_target", "target_outside_scope", "stored", "mount", "unreadable", "raced",
        "writer_open", "not_read", "partial", "meta", "sealed"]
MODE_T = {"reg": 0o100000, "dir": 0o040000, "lnk": 0o120000, "fifo": 0o010000, "sock": 0o140000,
          "blk": 0o060000, "chr": 0o020000}


def entry(path, typ, mode=None, uid=1000, gid=1000, size=0, mtime=1, ctime=None, ino=1, dev=2096, nlink=1, **kw):
    """One canonical entry line (bytes, no newline). kw: the optional fields."""
    if isinstance(path, str):
        path = path.encode()
    if mode is None:
        mode = MODE_T[typ] | (0o755 if typ == "dir" else 0o644)
    if ctime is None:
        ctime = mtime
    o = bytearray(b"{")
    pv, isb = sval(path)
    o += (b'"path_b64":' if isb else b'"path":') + pv
    o += b',"type":"%s","mode":%d,"uid":%d,"gid":%d' % (typ.encode(), mode, uid, gid)
    nr = kw.get("not_read")
    if not nr:
        o += b',"size":%d,"mtime_ns":%d,"ctime_ns":%d' % (size, mtime, ctime)
    o += b',"ino":%d,"dev":%d' % (ino, dev)
    if not nr:
        o += b',"nlink":%d' % nlink
    for k in KEYS:
        if k not in kw or kw[k] is None or kw[k] is False:
            continue
        v = kw[k]
        if k in ("iflags", "rdev"):
            o += b',"%s":%d' % (k.encode(), v)
        elif k in ("caps", "xattrs_sha256", "sha256", "stored"):
            o += b',"%s":"%s"' % (k.encode(), v.encode() if isinstance(v, str) else v)
        elif k == "xattrs":
            o += b',"xattrs":[' + b",".join(b'"' + esc(x) + b'"' for x in v) + b"]"
        elif k == "link_target":
            tv, tb = sval(v)
            o += (b',"link_target_b64":' if tb else b',"link_target":') + tv
        else:
            o += b',"%s":true' % k.encode()
    o += b"}"
    return bytes(o)


def sha(i):
    return hashlib.sha256(b"content %d" % i).hexdigest()


def trailer(lines, extra=None):
    cnt = {"unreadable": 0, "unstable": 0, "mounts": 0, "raced": 0, "writer_open": 0, "not_read": 0,
           "meta": 0, "sealed": 0}
    n = 0
    for ln in lines:
        if ln.startswith(b'{"path'):
            n += 1
            for k, kk in (("unreadable", "unreadable"), ("unstable", "unstable"), ("mount", "mounts"),
                          ("raced", "raced"), ("writer_open", "writer_open"), ("not_read", "not_read"),
                          ("meta", "meta"), ("sealed", "sealed")):
                if b',"%s":true' % k.encode() in ln:
                    # a flag as a key of the entry, not inside a string: keys follow a comma and
                    # the line is generated here, strings never hold `,"k":true`
                    cnt[kk] += 1
    return ('{"belay_manifest_end":%d,"vanished":0,"unreadable":%d,"unstable":%d,"mounts":%d,"raced":%d,'
            '"trusted":0,"reference":"none","read_all":"check","writer_open":%d,"unguarded":0,'
            '"not_read":%d,"meta":%d,"sealed":%d,"carried":0,"racy":%d}'
            % (n, cnt["unreadable"], cnt["unstable"], cnt["mounts"], cnt["raced"], cnt["writer_open"],
               cnt["not_read"], cnt["meta"], cnt["sealed"], extra or 0)).encode()


def emit(path_lines, out, racy=()):
    """path_lines: entry lines in any order (sorted here by path bytes)."""
    def key(ln):
        o = json.loads(ln)
        return base64.b64decode(o["path_b64"]) if "path_b64" in o else o["path"].encode()
    ents = sorted(path_lines, key=key)
    ks = [key(x) for x in ents]
    assert all(a < b for a, b in zip(ks, ks[1:])), "duplicate path"
    with open(out, "wb") as f:
        f.write(HEADER.encode() + b"\n")
        for ln in ents:
            f.write(ln + b"\n")
        for r in racy:
            f.write(b'{"racy":"' + esc(r) + b'"}\n')
        f.write(trailer(ents, len(racy)) + b"\n")
    return len(ents)


def tree_dirs(paths):
    """The directory entries needed above `paths` (strings)."""
    d = set()
    for p in paths:
        parts = p.split("/")
        for i in range(1, len(parts)):
            d.add("/".join(parts[:i]))
    return sorted(d)


# ---- the cases ----------------------------------------------------------------------------

def case_big(out, seed, extra=0, n=200000):
    """One directory of 200,000 files (and `extra` more at the end of the names: the pin's
    "one file added to a 200,000-entry directory" test)."""
    rnd = random.Random(seed)
    L = [entry(".", "dir", ino=2, nlink=3, mtime=10), entry("big", "dir", ino=3, nlink=2, mtime=11)]
    t = 1700000000000000000
    for i in range(n):
        t += rnd.randrange(1, 5_000_000_000)
        L.append(entry("big/f%06d" % i, "reg", size=rnd.randrange(0, 100000), mtime=t,
                       ctime=t + rnd.randrange(0, 1000), ino=1000 + i * 3 + rnd.randrange(3), sha256=sha(i),
                       **({"iflags": 524288} if i % 7 else {})))
    for j in range(extra):
        t += 1000
        L.append(entry("big/f%06dx" % (100000 + j), "reg", size=3, mtime=t, ino=5_000_000 + j, sha256=sha(10 ** 7 + j)))
    return emit(L, out)


def case_sib(out, seed, extra):
    """Sibling test: dirs a..e, `c` holds 64 files (65 when extra). Inode numbers are fixed per
    directory, so that adding a file moves no other entry's coded fields."""
    L = [entry(".", "dir", ino=2, nlink=8, mtime=10)]
    for di, d in enumerate("abcde"):
        rnd = random.Random(seed * 10 + di)
        base = 1000 * (di + 1)
        L.append(entry(d, "dir", ino=base, nlink=2, mtime=20))
        n = 64 if d == "c" else 5 + ord(d) % 7
        if d == "c" and extra:
            n = 65
        for i in range(n):
            L.append(entry("%s/f%03d" % (d, i), "reg", size=rnd.randrange(100), mtime=30 + i, ino=base + 1 + i, sha256=sha(base + i)))
    return emit(L, out)


def case_subtree(out, seed):
    """64 and 65 entries flat and nested, and 10 entries with a 20 KiB line."""
    rnd = random.Random(seed)
    L = [entry(".", "dir", ino=2, nlink=9, mtime=10)]
    ino = [100]

    def f(p, **kw):
        ino[0] += 1
        L.append(entry(p, "reg", size=rnd.randrange(1000), mtime=40 + ino[0], ino=ino[0], sha256=sha(ino[0]), **kw))

    def d(p):
        ino[0] += 1
        L.append(entry(p, "dir", ino=ino[0], nlink=2, mtime=20 + ino[0]))
    for name, n in (("t64", 64), ("t65", 65), ("t1", 1)):
        d(name)
        for i in range(n):
            f("%s/f%03d" % (name, i))
    # nested: 64 lines in the subtree in all (one dir line + 63 files... split over two levels)
    for name, total in (("n64", 64), ("n65", 65)):
        d(name)
        d(name + "/sub")
        rest = total - 1
        for i in range(rest // 2):
            f("%s/a%03d" % (name, i))
        for i in range(rest - rest // 2):
            f("%s/sub/b%03d" % (name, i))
    # ten entries, one with a ~20 KiB line (a link whose target is 3400 control bytes: 6 bytes each)
    d("big20k")
    for i in range(9):
        f("big20k/f%d" % i)
    tgt = bytes([1 + i % 8 for i in range(3400)])
    ino[0] += 1
    L.append(entry("big20k/link", "lnk", mode=0o120777, size=len(tgt), mtime=50, ino=ino[0], link_target=tgt))
    # exactly at the edge of B: many short entries of about 16 KiB of lines in all, under 64 entries
    d("edge")
    for i in range(30):
        ino[0] += 1
        tg = b"t" * 440
        L.append(entry("edge/l%02d" % i, "lnk", mode=0o120777, size=len(tg), mtime=60, ino=ino[0], link_target=tg))
    return emit(L, out)


def case_deep(out, seed):
    """127 nested directories (path depth 128 with the root's child), each holding the longest
    line the format's limits (A1, A3, A4, a line of at most 65,536 bytes) allow."""
    L = [entry(".", "dir", ino=2, nlink=3, mtime=10)]
    ino = 100
    comp = bytes([1 + i % 8 for i in range(30)])    # a control-byte component: 6 bytes in a path
    names = []
    path = []
    biggest = 0
    for lvl in range(127):
        # components of 30 control bytes while the raw path stays within 4095 bytes
        nm = comp[:max(1, 27)] + b"%03d" % lvl
        path.append(nm)
        p = b"/".join(path)
        ino += 1
        L.append(entry(p, "dir", ino=ino, nlink=2, mtime=20))
        names.append(p)
        # a link with a 4000-control-byte target, and xattrs up to 8192 bytes of array body
        tgt = bytes([1 + i % 8 for i in range(4000)])
        xs = []
        body = 2
        k = 0
        while True:
            e = "user.k%04d=%s" % (k, sha(k))
            if body + len(e) + 3 > 8192:
                break
            xs.append(e.encode())
            body += len(e) + 3
            k += 1
        ino += 1
        lp = p + b"/" + bytes([5]) * 20
        if len(lp) <= 4095:
            ln = entry(lp, "lnk", mode=0o120777, size=len(tgt), mtime=30, ino=ino, link_target=tgt, xattrs=xs)
            biggest = max(biggest, len(ln))
            L.append(ln)
    sys.stderr.write("deep: longest line %d bytes\n" % biggest)
    return emit(L, out)


def case_codec(out, seed, n=4000, weird=True):
    """Random valid entries over every field, type and flag, with extreme numbers."""
    rnd = random.Random(seed)
    L = [entry(".", "dir", ino=2, nlink=5, mtime=10, iflags=524288)]
    dirs = ["."]
    ino = 1000
    I64 = 2 ** 63
    times = [-1, 0, 1, 1700000000123456789, -I64, I64 - 1, -2 ** 62, 2 ** 62]
    used = set()

    def rtime():
        return rnd.choice(times) if rnd.random() < 0.3 else rnd.randrange(1600000000000000000, 1800000000000000000)

    def rname():
        k = rnd.random()
        if k < 0.1:
            nb = bytes(rnd.randrange(1, 256) for _ in range(rnd.randrange(2, 12))).replace(b"/", b"_").replace(b"\0", b"_")
            return nb
        if k < 0.2:
            return "é-%d-日本" % rnd.randrange(1000)
        if k < 0.25:
            return bytes([rnd.randrange(1, 32) for _ in range(3)]) + b"%d" % rnd.randrange(100)
        return "n%d" % rnd.randrange(10 ** 6)

    for i in range(n):
        parent = rnd.choice(dirs)
        nm = rname()
        nmb = nm.encode() if isinstance(nm, str) else nm
        pb = (b"" if parent == "." else parent.encode() if isinstance(parent, str) else parent)
        path = (pb + b"/" + nmb) if pb else nmb
        if path in used or path == b".":
            continue
        used.add(path)
        ino += rnd.choice([1, 1, 1, 7, 100, -3, 10 ** 12, 2 ** 63 + 5, 0])
        ino = ino % 2 ** 64
        dev = rnd.choice([2096, 2096, 2096, 2097, 0, 2 ** 40])
        kw = {}
        mt = rtime()
        ct = mt if rnd.random() < 0.5 else rtime()
        mode_low = rnd.choice([0o644, 0o755, 0o600, 0o4755, 0o2755, 0o1777, 0])
        base = dict(uid=rnd.choice([0, 1000, 1000, 65534, 2 ** 32 - 1]), gid=rnd.choice([0, 1000, 1000, 65534]),
                    mtime=mt, ctime=ct, ino=ino, dev=dev, nlink=rnd.choice([1, 1, 1, 2, 3, 65000]))
        typ = rnd.choice(["reg"] * 9 + ["dir"] * 3 + ["lnk"] * 2 + ["fifo", "sock", "blk", "chr"])
        ext = rnd.random()
        if ext < 0.4:
            kw["iflags"] = rnd.choice([524288, 524288, 0, 16, 2 ** 31])
        meta_ok = True
        if typ == "reg":
            sz = rnd.choice([0, 1, 100, 4096, 10 ** 6, HASH_MAX, HASH_MAX + 1, 2 ** 40])
            h = sha(i)
            r = rnd.random()
            if sz > HASH_MAX:
                kw["unverified"] = True
            elif r < 0.55:
                kw["sha256"] = h
                if rnd.random() < 0.5:
                    kw["stored"] = h
                elif rnd.random() < 0.3:
                    kw["writer_open"] = True
                elif rnd.random() < 0.3:
                    kw["sealed"] = True
            elif r < 0.65:
                kw["unverified"] = True
                kw["unstable"] = True
            elif r < 0.72:
                kw["unverified"] = True
                kw["unreadable"] = True
            elif r < 0.8:
                kw["meta"] = True
            else:
                kw["sha256"] = h
            if kw.get("unverified") and sz <= HASH_MAX and not (kw.get("unstable") or kw.get("unreadable")):
                kw = {k: v for k, v in kw.items() if k != "unverified"}
                kw["sha256"] = h
            xr = rnd.random()
            if xr < 0.15:
                kw["caps"] = "%02x" % rnd.randrange(256) + "".join("%02x" % rnd.randrange(256) for _ in range(rnd.randrange(1, 20)))
            elif xr < 0.3:
                names = rnd.sample(range(50), rnd.randrange(1, 4))
                kw["xattrs"] = [b"user.a%d=%s" % (x, sha(rnd.randrange(9)).encode()) for x in sorted(names, key=lambda x: b"user.a%d" % x)]
                if weird and rnd.random() < 0.15:
                    kw["xattrs"] = kw["xattrs"] * 2    # not strictly sorted: not a canonical line (kept verbatim)
            elif xr < 0.35:
                kw["xattrs_sha256"] = sha(i + 7)
            elif xr < 0.4:
                kw["xattrs_unknown"] = True
            if rnd.random() < 0.05:
                kw["raced"] = True
            L.append(entry(path, "reg", mode=MODE_T["reg"] | mode_low, size=sz, **base, **kw))
        elif typ == "dir":
            r = rnd.random()
            if r < 0.1:
                kw["unreadable"] = True
            elif r < 0.15:
                kw["unstable"] = True
            elif r < 0.2:
                kw["not_read"] = True
            elif r < 0.25:
                kw["partial"] = True
            elif r < 0.3:
                kw["mount"] = True
                kw.pop("iflags", None)
            if kw.get("not_read"):
                base = {k: v for k, v in base.items() if k in ("uid", "gid", "ino", "dev")}
            xr = rnd.random()
            if xr < 0.15 and not kw.get("mount"):
                kw["xattrs"] = [b"user.d=" + sha(1).encode()]
            if rnd.random() < 0.05 and (kw.get("unreadable") or kw.get("mount")):
                kw["raced"] = True
            L.append(entry(path, "dir", mode=MODE_T["dir"] | rnd.choice([0o755, 0o700, 0o1777]), size=rnd.choice([0, 4096]),
                           **base, **kw))
            if not any(kw.get(k) for k in ("unreadable", "mount", "not_read")):
                dirs.append(path)
        elif typ == "lnk":
            tgt = rnd.choice([b"x", b"a/b/c", "é-target".encode(), bytes([0xff, 0xfe, 0x41]), b"d" * 300, b"with\"quote\\and\ttab"])
            if rnd.random() < 0.15:
                tgt = b"/etc/" + tgt   # absolute, outside the scope
                kw["target_outside_scope"] = True
            elif rnd.random() < 0.1:
                kw["target_outside_scope"] = True
                tgt = b"../" * 3 + tgt   # climbs above the root from any depth <= 3 below it
                if path.count(b"/") > 2:
                    kw.pop("target_outside_scope")
                    tgt = b"q" + tgt[9:]
            kw["link_target"] = tgt
            if rnd.random() < 0.1:
                kw.pop("iflags", None)
            L.append(entry(path, "lnk", mode=MODE_T["lnk"] | 0o777, size=len(tgt), **base, **kw))
        elif typ in ("blk", "chr"):
            kw["rdev"] = rnd.choice([0, 259, 2 ** 40 + 5])
            kw.pop("iflags", None)
            L.append(entry(path, typ, mode=MODE_T[typ] | 0o660, **base, **kw))
        else:
            kw.pop("iflags", None)
            L.append(entry(path, typ, mode=MODE_T[typ] | 0o644, **base, **kw))
    return emit(L, out)


def case_bound(out, seed):
    """B's boundary: 401 directories of 20 links each, the last one's target one byte longer
    than the one before, so the frames' encoded sizes step by one byte across 16,384."""
    L = [entry(".", "dir", ino=2, nlink=3, mtime=10)]
    ino = 100
    for k in range(401):
        dn = "bnd%03d" % k
        ino += 1
        L.append(entry(dn, "dir", ino=ino, nlink=2, mtime=20))
        for j in range(19):
            ino += 1
            tg = b"t" * 800
            L.append(entry("%s/l%02d" % (dn, j), "lnk", mode=0o120777, size=800, mtime=30, ino=ino, link_target=tg))
        ino += 1
        tg = b"u" * (700 + k)
        L.append(entry("%s/m" % dn, "lnk", mode=0o120777, size=len(tg), mtime=30, ino=ino, link_target=tg))
    return emit(L, out)


def case_forced(out, seed):
    """A directory whose items are about 4 KiB each, named so that none is a natural cut: every
    cut is forced by M."""
    import binascii
    L = [entry(".", "dir", ino=2, nlink=3, mtime=10), entry("fz", "dir", ino=3, nlink=2, mtime=11)]
    ino = 100
    i = 0
    n = 0
    while n < 150:
        nm = "z%05d" % i
        i += 1
        if binascii.crc32(nm.encode()) % 256 == 0:
            continue
        n += 1
        ino += 1
        tg = bytes([97 + (ino + k) % 26 for k in range(4000)])
        L.append(entry("fz/" + nm, "lnk", mode=0o120777, size=len(tg), mtime=30 + n, ino=ino, link_target=tg))
    return emit(L, out)


def case_rename(out, seed, renamed):
    """A directory of 1,000 files, and the same one under another name (the pin's rename test)."""
    rnd = random.Random(seed)
    L = [entry(".", "dir", ino=2, nlink=5, mtime=10)]
    for d in ("m1", "m2"):
        L.append(entry(d, "dir", ino=3 + len(L), nlink=2, mtime=11))
        for i in range(30):
            L.append(entry("%s/f%d" % (d, i), "reg", size=i, mtime=12, ino=1000 + len(L), sha256=sha(i)))
    name = "zz" if renamed else "aa"
    L.append(entry(name, "dir", ino=500, nlink=2, mtime=13))
    for i in range(1000):
        L.append(entry("%s/f%04d" % (name, i), "reg", size=rnd.randrange(999), mtime=14 + i, ino=600 + i, sha256=sha(5000 + i)))
    return emit(L, out)


def case_version(inp, out, v):
    """`inp`'s manifest with a version-`v` header and trailer (entries as they are)."""
    lines = open(inp, "rb").read().split(b"\n")[:-1]
    hdr = json.loads(lines[0])
    trl = json.loads(lines[-1])
    h5 = ["belay_manifest", "created_ns", "scopes", "hash", "hash_max_bytes", "store_max_bytes", "excluded",
          "walk_start_ns", "source", "roots", "basis"]
    t5 = ["belay_manifest_end", "vanished", "unreadable", "unstable", "mounts", "raced", "trusted", "reference",
          "read_all", "writer_open", "unguarded", "not_read", "meta", "sealed", "carried", "racy"]
    hk = {1: h5[:6], 2: h5[:8], 3: h5[:9], 4: h5[:9], 5: h5}[v]
    tk = {1: t5[:6], 2: t5[:9], 3: t5[:9], 4: t5[:11], 5: t5}[v]
    hdr["belay_manifest"] = v
    dump = lambda o, ks: json.dumps({k: o[k] for k in ks}, separators=(",", ":"), ensure_ascii=False).encode()
    with open(out, "wb") as f:
        f.write(dump(hdr, hk) + b"\n")
        for ln in lines[1:-1]:
            f.write(ln + b"\n")
        f.write(dump(trl, tk) + b"\n")
    return v


def case_racy(inp, out, n=65536):
    """`inp`'s manifest (v5) with its first n entry paths as racy lines, basis events."""
    lines = open(inp, "rb").read().split(b"\n")[:-1]
    hdr, body, trl = lines[0], lines[1:-1], lines[-1]
    paths = []
    for ln in body:
        if ln.startswith(b'{"path":"'):
            o = json.loads(ln)
            paths.append(o["path"].encode())
        if len(paths) >= n:
            break
    assert len(paths) == n, "only %d entries" % len(paths)
    hdr = hdr.replace(b'"basis":"walk"', b'"basis":"events"')
    trl = re.sub(rb'"racy":\d+', b'"racy":%d' % n, trl)
    with open(out, "wb") as f:
        f.write(hdr + b"\n")
        for ln in body:
            f.write(ln + b"\n")
        for p in paths:
            f.write(b'{"racy":"' + esc(p) + b'"}\n')
        f.write(trl + b"\n")
    return n


def main(argv):
    name, out = argv[1], argv[2]
    if name == "version":
        case_version(argv[3], out, int(argv[4]))
        return 0
    if name == "racy":
        n = case_racy(argv[3], out)
        print("racy lines", n)
        return 0
    seed = int(argv[3]) if len(argv) > 3 else 1
    fn = {"big": case_big, "big1": lambda o, s: case_big(o, s, 1),
          "big400k": lambda o, s: case_big(o, s, 0, 400000), "subtree": case_subtree, "deep": case_deep, "codec": case_codec, "codecclean": lambda o, s: case_codec(o, s, 4000, False),
          "bound": case_bound, "forced": case_forced, "renA": lambda o, s: case_rename(o, s, False),
          "renB": lambda o, s: case_rename(o, s, True),
          "sib64": lambda o, s: case_sib(o, s, False), "sib65": lambda o, s: case_sib(o, s, True)}[name]
    print("%s: %d entries" % (name, fn(out, seed)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
