#!/usr/bin/env python3
"""An independent reader and structural checker for belay's chunk manifests.

Written from test/expect/state-chunks.md (the pin, "The byte layout" included)
and the logical manifest pins (manifest-v1 to v5) alone; nothing here was
derived from the C implementation. Standard library only; run with python3 -I.

    independent.py verify STATE_DIR ROOT [--expect FILE] [--out FILE] [--no-scan]
    independent.py check-root ROOT          (the record's shape alone)

verify
  * every object of the store (all files under objects/, not only the ones the
    root reaches, unless --no-scan): header, caps, crc32, sha256 against the
    name, and the kind's own layout (CH-2, CH-9a);
  * the root record's shape (CH-5), its three lines;
  * the logical manifest rebuilt from the root, byte for byte: its sha256, size
    and line count against the root's, and against --expect when given;
  * the pin's structural rules, from the bytes alone: inlining (CH-4, T and B),
    segment caps and cuts (CH-4a, M, SPLIT, K), list shape and levels (at most
    4), P objects, item order and names, and the root record's pre and post.

Exit 0: all hold. 1: a rule is broken or the rebuild differs. 4: an object or
the record is corrupt (CH-9a).

READINGS taken where the pin is silent or ambiguous are marked "READING" below
and listed by `readings()`; a result that holds only under a reading is a NOTE,
not a pass or a violation.
"""
import base64
import binascii
import hashlib
import json
import os
import re
import stat
import sys
import zlib

M = 128 * 1024
SPLIT = 32 * 1024
K = 256
T = 64
B = 16 * 1024
ROOT_MAX = 256 * 1024
LIST_LEVELS = 4
LINE_MAX = 65536
NAME_MAX = 4096

KIND_D, KIND_L, KIND_P = 1, 2, 3
KIND_NAME = {KIND_D: "D", KIND_L: "L", KIND_P: "P"}
TYPES = ["reg", "dir", "lnk", "fifo", "sock", "blk", "chr"]
# The presence bitmap's bits, in the pin's order (bit i is field 11 + i).
PRES = ["iflags", "caps", "xattrs", "xattrs_sha256", "xattrs_unknown", "sha256",
        "unverified", "unstable", "rdev", "link_target", "target_outside_scope",
        "stored", "mount", "unreadable", "raced", "writer_open", "not_read",
        "partial", "meta", "sealed"]
FLAGS = {"xattrs_unknown", "unverified", "unstable", "target_outside_scope", "mount",
         "unreadable", "raced", "writer_open", "not_read", "partial", "meta", "sealed"}

# A mutant of the model itself (scripts/chunk-model/run.py proves the checks
# bite by running with one of these set); empty in normal use.
MUTANT = os.environ.get("CHUNK_MODEL_MUTANT", "")
# How IN-1's "its subtree's lines" is read (see R13): "literal" or "frame".
INLINE = os.environ.get("CHUNK_MODEL_INLINE", "literal")
# How B is counted (R6): "lines" the logical lines' bytes (with or without their newlines),
# "encoded" the frame's encoded item bytes (its count varint left out), "any" all three (a violation only against all).
BMEAS = os.environ.get("CHUNK_MODEL_B", "lines")
# R7 for P objects: "split" cuts only an over-SPLIT list ("P objects likewise"); "always" accepts
# a cut at a natural position whatever the size ("cut as segments are, by the CRC-32 of the line").
PCUT = os.environ.get("CHUNK_MODEL_P", "split")


def readings():
    return list(READINGS)


READINGS = [
    "R1 a subtree item (S or I) is named by its directory's own name, no trailing slash; its frame's "
    "prefix is the parent's prefix + name + '/'; its sort key (and CRC-32 for cuts) is name + '/'",
    "R2 the scope root '.' is an ordinary item (E or V) of the root frame, whose prefix is empty; "
    "the root frame is not itself a subtree item",
    "R3 'the previous entry' of the same-as bits and of the differences is the previous E item of the "
    "frame (V, S, I items leave the state alone); 'the frame's first entry' is its first E item",
    "R4 a not_read directory's size, mtime_ns, ctime_ns and nlink are coded as the values 0 (state "
    "afterwards: 0), and the serialized line omits those four keys",
    "R5 'from 0 ... when the previous one's is -1': the mtime base is 0 for a first entry and "
    "whenever the previous entry's mtime_ns is -1",
    "R6 B counts a subtree's bytes as its logical lines (with or without their newlines: either is "
    "accepted); CHUNK_MODEL_B=encoded counts the frame's encoded bytes instead, =any accepts all three; "
    "a result that holds under one count and not another is a NOTE",
    "R7 a frame is 'over SPLIT' when its segments' payloads together exceed SPLIT; an over-SPLIT "
    "frame is cut after EVERY item whose crc32 mod K is below its weight (and where forced); an S "
    "item's weight is not given: cuts are allowed after it up to its subtree's entry count, and "
    "required from weight 1",
    "R8 a list is cut and listed again as the pin's 'Cuts' paragraph says: over SPLIT when "
    "8 + 32 n > SPLIT; the CRC-32 of a name is over its 32 raw bytes; levels = L objects in a chain",
    "R9 'deflate's bound for M' is taken as M + M/8 + M/64 + 11 (only a hostile header is over it)",
    "R10 a segment's forced cut is judged with a slack of 16 bytes (the pin's 'items' bytes plus 10')",
    "R11 a P object's line is cut by its crc32 over the line without its newline",
    "R12 varints are read leniently (a non-minimal LEB128 is accepted and counted as a NOTE)",
    "R14 P objects ('P objects likewise', 'cut as segments are'): cut only when the lines together exceed SPLIT "
    "(CHUNK_MODEL_P=always accepts natural cuts at any size)",
    "R13 IN-1's 'its subtree's lines': CHUNK_MODEL_INLINE=literal (default) counts every line below the "
    "directory, nested objects included, and weighs an inlined subtree by that; =frame counts what the "
    "directory's own frame holds, a nested object (S) as one entry and no lines",
]


class Corrupt(Exception):
    """An object or the record fails CH-9a / CH-5 (exit 4)."""


class Report:
    def __init__(self):
        self.violations = []   # (rule, text): broken under every reading
        self.notes = {}        # text -> count: holds only under a reading, or odd but allowed
        self.stats = {}

    def v(self, rule, text):
        if len(self.violations) < 200:
            self.violations.append((rule, text))
        else:
            self.stats["violations_dropped"] = self.stats.get("violations_dropped", 0) + 1

    def note(self, text):
        self.notes[text] = self.notes.get(text, 0) + 1

    def inc(self, key, n=1):
        self.stats[key] = self.stats.get(key, 0) + n

    def mx(self, key, val):
        if val > self.stats.get(key, 0):
            self.stats[key] = val


# ---- numbers -----------------------------------------------------------------

class Buf:
    """A bounded cursor over bytes."""

    def __init__(self, data, pos, end, rep, what):
        self.d, self.p, self.end, self.rep, self.what = data, pos, end, rep, what

    def u(self):
        v = 0
        shift = 0
        n = 0
        while True:
            if self.p >= self.end:
                raise Corrupt("%s: a varint runs past its end" % self.what)
            b = self.d[self.p]
            self.p += 1
            n += 1
            v |= (b & 0x7F) << shift
            if not b & 0x80:
                break
            shift += 7
            if n >= 10:
                raise Corrupt("%s: a varint of more than 10 bytes" % self.what)
        if n > 1 and b == 0:
            self.rep.note("a varint not minimal (accepted)")
        return v    # up to 70 bits: a signed difference of two 64-bit values is 2d, 66 bits

    def s(self):
        z = self.u()
        if MUTANT == "no_zigzag":
            return z
        return z >> 1 if z % 2 == 0 else -((z + 1) >> 1)

    def take(self, n):
        if n < 0 or self.p + n > self.end:
            raise Corrupt("%s: %d bytes run past the end" % (self.what, n))
        r = self.d[self.p:self.p + n]
        self.p += n
        return r


# ---- one object ------------------------------------------------------------------

def zbound(n):
    return n + (n >> 3) + (n >> 6) + 11


def check_object_bytes(data, hexname, rep=None):
    """CH-2 and CH-9a on one file's bytes; (kind, nitems, payload) or Corrupt."""
    what = "object " + hexname[:12]
    if len(data) < 24:
        raise Corrupt("%s: %d bytes, less than a header" % (what, len(data)))
    if data[:4] != b"BLYO":
        raise Corrupt("%s: bad magic" % what)
    if data[4] != 1:
        raise Corrupt("%s: version %d" % (what, data[4]))
    kind = data[5]
    if kind not in KIND_NAME:
        raise Corrupt("%s: kind %d" % (what, kind))
    if data[6:8] != b"\0\0":
        raise Corrupt("%s: reserved bytes not zero" % what)
    plen = int.from_bytes(data[8:12], "little")
    nitems = int.from_bytes(data[12:16], "little")
    crc = int.from_bytes(data[16:20], "little")
    zlen = int.from_bytes(data[20:24], "little")
    if plen > M:
        raise Corrupt("%s: declares %d payload bytes, past M" % (what, plen))
    if zlen > zbound(M):
        raise Corrupt("%s: declares %d compressed bytes, past the bound" % (what, zlen))
    if len(data) != 24 + zlen:
        raise Corrupt("%s: file is %d bytes, header and declared length make %d"
                      % (what, len(data), 24 + zlen))
    d = zlib.decompressobj(-15)
    try:
        out = d.decompress(data[24:], plen + 1)
    except zlib.error as e:
        raise Corrupt("%s: deflate: %s" % (what, e))
    if len(out) != plen:
        raise Corrupt("%s: inflates to %s bytes, declared %d" % (what, ">" if len(out) > plen else len(out), plen))
    if not d.eof or d.unused_data or d.unconsumed_tail:
        raise Corrupt("%s: the stream does not end at the declared length" % what)
    if MUTANT != "skip_crc" and (binascii.crc32(out) & 0xFFFFFFFF) != crc:
        raise Corrupt("%s: crc32 mismatch" % what)
    if MUTANT != "skip_sha":
        got = hashlib.sha256(bytes([kind]) + out).hexdigest()
        if got != hexname:
            raise Corrupt("%s: sha256 of kind and payload is %s" % (what, got))
    return kind, nitems, out


class Store:
    def __init__(self, state_dir, rep):
        self.dir = state_dir
        self.rep = rep
        self.cache = {}
        self.cache_bytes = 0
        self.verified = set()

    def path(self, hexname):
        return os.path.join(self.dir, "objects", hexname[:2], hexname[2:])

    def raw(self, hexname):
        if not re.fullmatch(r"[0-9a-f]{64}", hexname):
            raise Corrupt("bad object name %r" % hexname)
        p = self.path(hexname)
        try:
            fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW)
        except FileNotFoundError:
            raise Corrupt("object %s is missing" % hexname[:12])
        except OSError as e:
            raise Corrupt("object %s: %s" % (hexname[:12], e))
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise Corrupt("object %s is not a regular file" % hexname[:12])
            if st.st_size > 24 + zbound(M):
                raise Corrupt("object %s is %d bytes, past the bound" % (hexname[:12], st.st_size))
            return os.read(fd, st.st_size + 1)
        finally:
            os.close(fd)

    def get(self, hexname):
        c = self.cache.get(hexname)
        if c is not None:
            return c
        kind, n, payload = check_object_bytes(self.raw(hexname), hexname, self.rep)
        self.rep.inc("objects_read")
        self.rep.mx("max_payload", len(payload))
        self.rep.mx("max_payload_" + KIND_NAME[kind], len(payload))
        if self.cache_bytes < 512 << 20:
            self.cache[hexname] = (kind, n, payload)
            self.cache_bytes += len(payload)
        self.verified.add(hexname)
        return kind, n, payload


# ---- entries --------------------------------------------------------------------------

def esc(b):
    out = bytearray()
    for c in b:
        if c == 0x22:
            out += b'\\"'
        elif c == 0x5C:
            out += b"\\\\"
        elif c == 8:
            out += b"\\b"
        elif c == 12:
            out += b"\\f"
        elif c == 10:
            out += b"\\n"
        elif c == 13:
            out += b"\\r"
        elif c == 9:
            out += b"\\t"
        elif c < 0x20:
            out += b"\\u00%02x" % c
        else:
            out.append(c)
    return bytes(out)


def utf8ok(b):
    try:
        b.decode("utf-8")
        return True
    except UnicodeDecodeError:
        return False


def b64(b):
    return base64.b64encode(b)


def serialize_entry(path, e):
    """The canonical line (no newline) of an entry's fields (manifest-v1..v5)."""
    o = bytearray(b"{")
    if utf8ok(path):
        o += b'"path":"' + esc(path) + b'"'
    else:
        o += b'"path_b64":"' + b64(path) + b'"'
    o += b',"type":"%s"' % e["type"].encode()
    o += b',"mode":%d,"uid":%d,"gid":%d' % (e["mode"], e["uid"], e["gid"])
    nr = "not_read" in e["flags"]
    if not nr:
        o += b',"size":%d,"mtime_ns":%d,"ctime_ns":%d' % (e["size"], e["mtime"], e["ctime"])
    o += b',"ino":%d,"dev":%d' % (e["ino"], e["dev"])
    if not nr:
        o += b',"nlink":%d' % e["nlink"]
    f = e["f"]
    flags = e["flags"]
    if "iflags" in f:
        o += b',"iflags":%d' % f["iflags"]
    if "caps" in f:
        o += b',"caps":"' + f["caps"] + b'"'
    if "xattrs" in f:
        o += b',"xattrs":' + f["xattrs"]
    if "xattrs_sha256" in f:
        o += b',"xattrs_sha256":"' + f["xattrs_sha256"] + b'"'
    if "xattrs_unknown" in flags:
        o += b',"xattrs_unknown":true'
    if "sha256" in f:
        o += b',"sha256":"' + f["sha256"] + b'"'
    for k in ("unverified", "unstable"):
        if k in flags:
            o += b',"%s":true' % k.encode()
    if "rdev" in f:
        o += b',"rdev":%d' % f["rdev"]
    if "link_target" in f:
        t = f["link_target"]
        if utf8ok(t):
            o += b',"link_target":"' + esc(t) + b'"'
        else:
            o += b',"link_target_b64":"' + b64(t) + b'"'
    for k in ("target_outside_scope",):
        if k in flags:
            o += b',"%s":true' % k.encode()
    if "stored" in f:
        o += b',"stored":"' + f["stored"] + b'"'
    for k in ("mount", "unreadable", "raced", "writer_open", "not_read", "partial", "meta", "sealed"):
        if k in flags:
            o += b',"%s":true' % k.encode()
    o += b"}"
    return bytes(o)


class EState:
    """The entry codec's state of one frame, segment or inlined frame."""

    def __init__(self):
        self.have = False
        self.mode = self.uid = self.gid = self.nlink = self.ino = 0
        self.mtime = 0
        self.have_iflags = False
        self.iflags = 0
        self.have_dev0 = False
        self.dev0 = 0


def decode_entry(b, st, rep):
    pres = b.u()
    if pres >> 20:
        raise Corrupt("%s: presence bits past the schema" % b.what)
    if b.p >= b.end:
        raise Corrupt("%s: an entry ends at its type" % b.what)
    ty = b.d[b.p]
    b.p += 1
    if ty >= len(TYPES):
        raise Corrupt("%s: entry type %d" % (b.what, ty))
    same = b.u()
    if same >> 8:
        raise Corrupt("%s: same-as bits past the codec" % b.what)
    present = {PRES[i] for i in range(20) if pres >> i & 1}
    e = {"type": TYPES[ty], "f": {}, "flags": {p for p in present if p in FLAGS}}

    def prev(field, bit):
        if same & bit:
            if not st.have:
                raise Corrupt("%s: 'same as previous' on the first entry of a frame" % b.what)
            return getattr(st, field)
        return b.u()

    e["mode"] = prev("mode", 1)
    e["uid"] = prev("uid", 2)
    e["gid"] = prev("gid", 4)
    e["nlink"] = prev("nlink", 8)
    if same & 16:
        if not st.have_dev0:
            raise Corrupt("%s: 'same dev as the first entry' with no first entry" % b.what)
        e["dev"] = st.dev0
    else:
        e["dev"] = b.u()
    e["size"] = b.u()
    d = b.s()
    if MUTANT == "mtime_abs":
        base = 0
    else:
        base = 0 if (not st.have or st.mtime == -1) else st.mtime
    e["mtime"] = base + d
    if same & 32:
        e["ctime"] = e["mtime"]
    else:
        e["ctime"] = e["mtime"] + b.s()
    e["ino"] = (0 if not st.have else st.ino) + b.s()
    f = e["f"]
    if "iflags" in present:
        if same & 64:
            if not st.have_iflags:
                raise Corrupt("%s: 'same iflags' with none before in the frame" % b.what)
            f["iflags"] = st.iflags
        else:
            f["iflags"] = b.u()
    elif same & 64:
        raise Corrupt("%s: 'same iflags' on an entry with none" % b.what)
    if "rdev" in present:
        f["rdev"] = b.u()
    for k in ("caps", "xattrs", "link_target"):
        if k in present:
            f[k] = b.take(b.u())
    for k in ("xattrs_sha256", "sha256"):
        if k in present:
            f[k] = binascii.hexlify(b.take(32))
    if "stored" in present:
        if same & 128:
            if "sha256" not in f:
                raise Corrupt("%s: 'stored is sha256' with no sha256" % b.what)
            if MUTANT == "stored_same_off":
                f["stored"] = b"0" * 64
            else:
                f["stored"] = f["sha256"]
        else:
            f["stored"] = binascii.hexlify(b.take(32))
    elif same & 128:
        raise Corrupt("%s: 'stored is sha256' on an entry with no stored" % b.what)
    if "not_read" in present:
        # R4: the codec carries 0; the line has none of the four.
        for k in ("size", "mtime", "ctime", "nlink"):
            if e[k] != 0:
                rep.v("CH-2", "a not_read entry carries %s = %d, not 0" % (k, e[k]))
    # state
    st.have = True
    st.mode, st.uid, st.gid, st.nlink = e["mode"], e["uid"], e["gid"], e["nlink"]
    st.ino = e["ino"]
    st.mtime = e["mtime"]
    if "iflags" in f:
        st.have_iflags = True
        st.iflags = f["iflags"]
    if not st.have_dev0 or MUTANT == "dev_prev":
        st.have_dev0 = True
        st.dev0 = e["dev"]
    for k in ("size", "ino", "dev", "mode", "uid", "gid", "nlink"):
        if not 0 <= e[k] < 1 << 64:
            raise Corrupt("%s: %s out of range" % (b.what, k))
    for k in list(f):
        if k in ("iflags", "rdev") and not 0 <= f[k] < 1 << 64:
            raise Corrupt("%s: %s out of range" % (b.what, k))
    for k in ("mtime", "ctime"):
        if not -(1 << 63) <= e[k] < 1 << 63:
            raise Corrupt("%s: %s out of int64" % (b.what, k))
    return e


# ---- frames -------------------------------------------------------------------------------

E, V, S, I = 0, 1, 2, 3


def parse_frame(b, rep, level=0):
    """A frame (varint count, then items) from the cursor: a list of items
    (tag, name, data, (start, end)); `data`: E entry dict, V line, S hex name,
    I (items, body length)."""
    n = b.u()
    if n > (b.end - b.p) // 2 + 1:
        raise Corrupt("%s: %d items cannot fit" % (b.what, n))
    st = EState()
    items = []
    prev = b""
    for _ in range(n):
        start = b.p
        if b.p >= b.end:
            raise Corrupt("%s: items end early" % b.what)
        tag = b.d[b.p]
        b.p += 1
        if tag > 3:
            raise Corrupt("%s: item tag %d" % (b.what, tag))
        k = b.u()
        m = b.u()
        if k > len(prev):
            raise Corrupt("%s: a name shares %d bytes of a %d-byte name" % (b.what, k, len(prev)))
        if MUTANT == "name_noprefix":
            k = 0
        name = prev[:k] + b.take(m)
        if len(name) > NAME_MAX:
            raise Corrupt("%s: a name of %d bytes" % (b.what, len(name)))
        prev = name
        if tag == E:
            data = decode_entry(b, st, rep)
        elif tag == V:
            ln = b.u()
            data = b.take(ln)
        elif tag == S:
            data = binascii.hexlify(b.take(32)).decode()
        else:
            ln = b.u()
            if b.p + ln > b.end:
                raise Corrupt("%s: an inlined frame runs past its end" % b.what)
            sub = Buf(b.d, b.p, b.p + ln, rep, b.what + " (inlined)")
            inner = parse_frame(sub, rep, level + 1)
            if sub.p != sub.end:
                raise Corrupt("%s: an inlined frame leaves %d bytes" % (b.what, sub.end - sub.p))
            b.p += ln
            data = (inner, ln)
        items.append((tag, name, data, (start, b.p)))
    return items


def varint_bytes(x):
    v = bytearray()
    while True:
        c = x & 0x7F
        x >>= 7
        v.append(c | (0x80 if x else 0))
        if not x:
            return bytes(v)


def parse_d(payload, nitems, rep, what):
    b = Buf(payload, 0, len(payload), rep, what)
    items = parse_frame(b, rep)
    if b.p != len(payload):
        raise Corrupt("%s: %d bytes after the last item" % (what, len(payload) - b.p))
    if len(items) != nitems:
        raise Corrupt("%s: header counts %d items, the frame %d" % (what, nitems, len(items)))
    return items


def parse_l(payload, nitems, rep, what):
    b = Buf(payload, 0, len(payload), rep, what)
    n = b.u()
    if n != nitems:
        raise Corrupt("%s: header counts %d names, the list %d" % (what, nitems, n))
    if len(payload) - b.p != 32 * n:
        raise Corrupt("%s: a list of %d names is %d bytes" % (what, n, len(payload) - b.p))
    return [binascii.hexlify(b.take(32)).decode() for _ in range(n)]


def parse_p(payload, nitems, rep, what):
    b = Buf(payload, 0, len(payload), rep, what)
    lines = []
    spans = []
    for _ in range(nitems):
        s = b.p
        ln = b.u()
        lines.append(b.take(ln))
        spans.append((s, b.p))
    if b.p != len(payload):
        raise Corrupt("%s: %d bytes after the last line" % (what, len(payload) - b.p))
    return lines, spans


# ---- lists (CH-4a) ----------------------------------------------------------------------------

def crc(b):
    return binascii.crc32(b) & 0xFFFFFFFF


def l_payload(rawnames):
    n = len(rawnames)
    v = bytearray()
    x = n
    while True:
        c = x & 0x7F
        x >>= 7
        v.append(c | (0x80 if x else 0))
        if not x:
            break
    return bytes(v) + b"".join(rawnames)


def l_name(rawnames):
    return hashlib.sha256(bytes([KIND_L]) + l_payload(rawnames)).digest()


def cut_list(names):
    """The pin's cut of a list over SPLIT (R8): parts of names."""
    k = K if MUTANT != "cut_k128" else 128
    parts, cur = [], []
    for nm in names:
        if cur and 8 + 32 * (len(cur) + 1) > M:
            parts.append(cur)
            cur = []
        cur.append(nm)
        if crc(nm) % k == 0:
            parts.append(cur)
            cur = []
    if cur:
        parts.append(cur)
    return parts


def expected_list_root(leaves):
    """The name (raw 32 bytes) and the number of levels of the list that
    names `leaves` (raw names) as the pin cuts and lists them; one leaf is
    named directly."""
    if len(leaves) == 1:
        return leaves[0], 0
    cur = leaves
    levels = 0
    while True:
        levels += 1
        if 8 + 32 * len(cur) <= SPLIT:
            return l_name(cur), levels
        cur = [l_name(p) for p in cut_list(cur)]
        if levels > 40:
            return None, levels


def resolve(store, hexname, want, rep, what, shape):
    """The leaf objects (D or P, hex names, in order) a frame or P reference
    names, through lists; records the list shape in `shape` (levels)."""
    kind, n, payload = store.get(hexname)
    if kind == want:
        return [hexname], 0
    if kind != KIND_L:
        raise Corrupt("%s: %s object where %s or L was expected" % (what, KIND_NAME[kind], KIND_NAME[want]))
    names = parse_l(payload, n, rep, what)
    if not names:
        raise Corrupt("%s: an empty list" % what)
    leaves = []
    depth = 0
    for nm in names:
        sub, d = resolve(store, nm, want, rep, what, shape)
        leaves += sub
        depth = max(depth, d)
    return leaves, depth + 1


# ---- the sink: the logical stream ------------------------------------------------------------

class Sink:
    def __init__(self, out=None, expect=None):
        self.sha = hashlib.sha256()
        self.size = 0
        self.lines = 0
        self.out = out
        self.expect = expect
        self.first_diff = None
        self.last_path = None
        self.entries = 0

    def line(self, ln):
        data = ln + b"\n"
        self.sha.update(data)
        self.size += len(data)
        self.lines += 1
        if self.out:
            self.out.write(data)
        if self.expect is not None and self.first_diff is None:
            want = self.expect.readline()
            if want != data:
                self.first_diff = (self.lines, want[:300], data[:300])


def line_path(ln):
    """The raw path of a V line (JSON)."""
    o = json.loads(ln.decode("utf-8"))
    if "path" in o:
        return o["path"].encode("utf-8"), o
    if "path_b64" in o:
        return base64.b64decode(o["path_b64"], validate=True), o
    return None, o


class Walker:
    def __init__(self, store, rep, sink):
        self.store, self.rep, self.sink = store, rep, sink
        self.last_path = None

    # -- one frame by reference (S, or the root object)
    def frame_ref(self, hexname, prefix, what, depth):
        rep = self.rep
        shape = {}
        leaves, levels = resolve(self.store, hexname, KIND_D, rep, what, shape)
        rep.mx("max_list_levels", levels)
        if levels > LIST_LEVELS:
            rep.v("CH-4a", "%s: a list %d levels deep (at most %d)" % (what, levels, LIST_LEVELS))
        self.check_list_shape(hexname, leaves, what)
        segs = []
        items = []
        for ln in leaves:
            kind, n, payload = self.store.get(ln)
            it = parse_d(payload, n, rep, "D " + ln[:12])
            segs.append((len(payload), it))
            items += it
        if len(leaves) > 1 and levels == 0:
            rep.v("CH-4a", "%s: several segments with no list" % what)
        total = sum(s[0] for s in segs)
        return items, segs, total

    def check_list_shape(self, hexname, leaves, what):
        raw = [binascii.unhexlify(x) for x in leaves]
        exp, lv = expected_list_root(raw)
        if exp is None or binascii.hexlify(exp).decode() != hexname:
            self.rep.v("CH-4a", "%s: its list is not the one the pin's cut gives for its %d segments"
                       % (what, len(leaves)))

    # -- walk items, emit lines; returns (entries, logical bytes, held entries, held bytes)
    # "held": what the frame itself holds, a subtree kept as an object (S) counting as one
    # entry and no bytes (INLINE reading "frame"); entries and bytes are the whole subtree's
    # lines (reading "literal", the pin's words: "its subtree's lines").
    def items(self, items, prefix, what, depth, segs=None, total=None, enc_len=None):
        rep = self.rep
        count = 0
        nbytes = 0
        hcount = 0
        hbytes = 0
        dirs = {}
        prev_key = None
        weights = []   # per item: (lowW, highW)
        for tag, name, data, span in items:
            if b"/" in name or not name or b"\0" in name:
                rep.v("CH-2", "%s: item name %r is not a single component" % (what, name[:60]))
            key = name + b"/" if tag in (S, I) else name
            if prev_key is not None and key <= prev_key:
                rep.v("CH-2", "%s: item order: %r after %r" % (what, key[:60], prev_key[:60]))
            prev_key = key
            if tag in (E, V):
                if tag == E:
                    ln = serialize_entry(prefix + name, data)
                    ty = data["type"]
                    rep.inc("e_items")
                else:
                    ln = data
                    rep.inc("v_items")
                    try:
                        p, o = line_path(ln)
                        ty = o.get("type")
                        if p != prefix + name:
                            rep.v("CH-2", "%s: a V item %r holds the line of %r" % (what, name[:60], (p or b"")[:60]))
                    except Exception as ex:
                        rep.v("CH-2", "%s: a V item is not a manifest line (%s)" % (what, ex))
                        ty = None
                if len(ln) > LINE_MAX:
                    rep.v("manifest-v1 A2", "%s: a line of %d bytes" % (what, len(ln)))
                self.emit(ln, prefix + name, what)
                count += 1
                nbytes += len(ln) + 1
                hcount += 1
                hbytes += len(ln) + 1
                if ty == "dir":
                    dirs[name] = True
                weights.append((1, 1))
            else:
                if not dirs.get(name):
                    rep.v("CH-2", "%s: a subtree item %r with no directory entry before it" % (what, name[:60]))
                sub = prefix + name + b"/"
                label = what + "/" + name.decode("utf-8", "replace")
                if tag == I:
                    inner, ln = data
                    c, nb, hc, hb = self.items(inner, sub, label, depth + 1, enc_len=ln)
                    enc = ln - len(varint_bytes(len(inner)))    # the items' bytes, without the count
                    rep.inc("i_items")
                    if c == 0:
                        rep.note("an inlined subtree with no entries")
                else:
                    if depth > 130:
                        raise Corrupt("%s: directories nested past any limit" % what)
                    its, sg, tot = self.frame_ref(data, sub, label, depth + 1)
                    c, nb, hc, hb = self.items(its, sub, label, depth + 1, segs=sg, total=tot)
                    enc = tot - sum(len(varint_bytes(len(si))) for _p, si in sg)
                    rep.inc("s_items")
                self.check_inline(tag, c, nb, hc, hb, enc, what, name)
                count += c
                nbytes += nb
                if tag == I:
                    hcount += hc
                    hbytes += hb
                    weights.append((hc if INLINE == "frame" else c, hc if INLINE == "frame" else c))
                else:
                    hcount += 1
                    weights.append((1, c if INLINE == "literal" else 1))
        if segs is not None:
            self.check_cuts(items, segs, total, weights, what)
        return count, nbytes, hcount, hbytes

    def emit(self, ln, path, what):
        if self.last_path is not None and not path > self.last_path:
            self.rep.v("manifest-v1", "%s: path %r is not after %r" % (what, path[:80], self.last_path[:80]))
        self.last_path = path
        self.sink.line(ln)
        self.sink.entries += 1

    def check_inline(self, tag, c, nb, hc, hb, enc, what, name):
        """IN-1 (CH-4): inlined when at most T entries and at most B bytes. Two
        readings of "its subtree's lines" (INLINE): "literal", every line below the
        directory, nested objects included; "frame", what its own frame holds. B is
        counted three ways (R6); only a disagreement with all three is a violation."""
        rep = self.rep
        T_ = T if MUTANT != "t65" else 65
        if INLINE == "literal":
            n_, meas = c, [nb, nb - c, enc]
        else:
            n_, meas = hc, [hb, hb - hc, enc]
        use = {"lines": [0, 1], "encoded": [2], "any": [0, 1, 2]}[BMEAS]
        should_all = [n_ <= T_ and m <= B for m in meas]
        should = [should_all[i] for i in use]
        actual = tag == I
        if actual not in should:
            rep.v("CH-4", "%s: %r holds %d entries (%d in its subtree), %d logical bytes, %d encoded: %s (T=%d, B=%d; "
                  "reading %s)" % (what, name[:60], hc, c, nb, enc, "inlined" if actual else "an object",
                                   T_, B, INLINE))
        elif not all(s_ == actual for s_ in should):
            names = ["logical bytes with newlines", "logical bytes without newlines", "the frame's encoded item bytes"]
            rep.note("inlining depends on how B counts (R6): %s; agrees with: %s" % (
                "inlined" if actual else "an object",
                ", ".join(names[i] for i in use if should_all[i] == actual)))
        # what the other reading would say, for the record
        if INLINE == "literal":
            alt = hc <= T_ and hb <= B
        else:
            alt = c <= T_ and nb <= B
        if alt != should_all[use[0]]:
            rep.inc("inline_readings_differ")
        if actual:
            rep.mx("max_inlined_enc", enc)
            rep.mx("max_inlined_entries", c)
            rep.mx("max_inlined_held", hc)
            rep.mx("max_inlined_bytes", nb)
        else:
            rep.inc("subtree_objects")
            rep.stats["min_object_enc"] = min(rep.stats.get("min_object_enc", 1 << 60), enc)
            rep.stats["min_object_subtree"] = min(rep.stats.get("min_object_subtree", 1 << 60), c)

    def check_cuts(self, items, segs, total, weights, what):
        """CH-4a, SP-1: M, SPLIT, K and the cut positions (R7, R10)."""
        rep = self.rep
        for plen, _it in segs:
            if plen > M:
                rep.v("CH-4a", "%s: a segment of %d bytes (M=%d)" % (what, plen, M))
        over = total > SPLIT
        if not over and len(segs) > 1:
            rep.v("CH-4a", "%s: %d segments for a frame of %d bytes (SPLIT=%d)" % (what, len(segs), total, SPLIT))
        # index of items by segment
        pos = 0
        ends = []   # the global index of the last item of each segment
        for _plen, it in segs:
            pos += len(it)
            ends.append(pos - 1)
        endset = set(ends)
        k = K if MUTANT != "cut_k128" else 128
        nsegs = len(segs)
        # items' crc
        for i, (tag, name, data, span) in enumerate(items):
            key = name + b"/" if tag in (S, I) else name
            lo, hi = weights[i]
            natural_lo = crc(key) % k < lo
            natural_hi = crc(key) % k < hi
            last_item = i == len(items) - 1
            if i in endset and not last_item:
                if not natural_hi:
                    # forced (R10): the segment's items plus the next item plus 10 would pass M.
                    # The next item is measured as it is in its own segment (a fresh state, so never
                    # smaller than where the writer weighed it): a margin of 0 or less is certain.
                    si = ends.index(i)
                    plen = segs[si][0]
                    cv = len(varint_bytes(len(segs[si][1])))
                    nxt = items[i + 1][3]
                    nlen = nxt[1] - nxt[0]
                    margin = (plen - cv) + nlen + 10 - M
                    rep.stats["forced_margin_min"] = min(rep.stats.get("forced_margin_min", 1 << 30), margin)
                    if margin <= 0:
                        rep.v("CH-4a", "%s: a segment closed after %r with no natural cut and room for the next "
                              "item (items %d + next %d + 10 <= M)" % (what, name[:40], plen - cv, nlen))
                    else:
                        rep.inc("forced_cuts")
                else:
                    rep.inc("natural_cuts")
            elif over and natural_lo and not last_item:
                rep.v("CH-4a", "%s: item %r is a natural cut (crc32 mod %d = %d < %d) in a frame over SPLIT "
                      "and no segment ends there" % (what, name[:40], k, crc(key) % k, lo))
        if nsegs > 1:
            rep.inc("multi_segment_frames")
            rep.mx("max_segments", nsegs)


# ---- P objects (the root lines and the racy lines) -------------------------------------------------------

def read_p(store, hexname, rep, what):
    leaves, levels = resolve(store, hexname, KIND_P, rep, what, {})
    rep.mx("max_list_levels", levels)
    if levels > LIST_LEVELS:
        rep.v("CH-4a", "%s: a list %d levels deep" % (what, levels))
    raw = [binascii.unhexlify(x) for x in leaves]
    exp, _lv = expected_list_root(raw)
    if exp is None or binascii.hexlify(exp).decode() != hexname:
        rep.v("CH-4a", "%s: its list is not the one the pin's cut gives for its %d P objects" % (what, len(leaves)))
    lines = []
    total = 0
    parts = []
    for ln in leaves:
        kind, n, payload = store.get(ln)
        ls, spans = parse_p(payload, n, rep, "P " + ln[:12])
        parts.append((len(payload), ls, spans))
        lines += ls
        total += len(payload)
        if len(payload) > M:
            rep.v("CH-4a", "%s: a P object of %d bytes" % (what, len(payload)))
    for i, ln in enumerate(lines):
        if len(ln) > LINE_MAX:
            rep.v("manifest-v1 A2", "%s: a line of %d bytes" % (what, len(ln)))
    over = total > SPLIT or PCUT == "always"
    if not over and len(parts) > 1:
        rep.v("CH-4a", "%s: %d P objects for %d bytes, under SPLIT (%d)" % (what, len(parts), total, SPLIT))
    # cuts: after a line whose crc32 mod K is 0 (weight 1), or forced
    idx = 0
    ends = set()
    for plen, ls, spans in parts:
        idx += len(ls)
        ends.add(idx - 1)
    pi = 0
    start = 0
    for i, ln in enumerate(lines):
        nat = crc(ln) % K < 1
        lastl = i == len(lines) - 1
        if i in ends and not lastl:
            if not nat:
                # which part: find it
                acc = 0
                for plen, ls, spans in parts:
                    acc += len(ls)
                    if acc - 1 == i:
                        break
                nxt = lines[i + 1]
                nlen = len(nxt) + (1 if len(nxt) < 128 else 2 if len(nxt) < 16384 else 3)
                if plen + nlen + 10 <= M - 16:
                    rep.v("CH-4a", "%s: a P object closed after a line with no natural cut and room" % what)
        elif over and nat and not lastl:
            rep.v("CH-4a", "%s: line %d is a natural cut in a P list over SPLIT and no object ends there" % (what, i))
    return lines


# ---- the root record --------------------------------------------------------------------------------------

ROOT_RE = re.compile(
    rb'\{"belay_root":1,"object":"([0-9a-f]{64})","pre":(null|"[0-9a-f]{64}"),"post":(null|"[0-9a-f]{64}"),'
    rb'"sha256":"([0-9a-f]{64})","size":(0|[1-9][0-9]*),"lines":(0|[1-9][0-9]*),"codec":"deflate"\}')


def parse_root(rec, rep):
    if len(rec) > ROOT_MAX:
        raise Corrupt("root record: %d bytes, past 256 KiB" % len(rec))
    parts = rec.split(b"\n")
    if len(parts) != 4 or parts[3] != b"":
        raise Corrupt("root record: not exactly three newline-ended lines")
    m = ROOT_RE.fullmatch(parts[0])
    if not m:
        raise Corrupt("root record: first line is not the pin's record")
    r = {
        "object": m.group(1).decode(),
        "pre": None if m.group(2) == b"null" else m.group(2)[1:-1].decode(),
        "post": None if m.group(3) == b"null" else m.group(3)[1:-1].decode(),
        "sha256": m.group(4).decode(),
        "size": int(m.group(5)),
        "lines": int(m.group(6)),
        "header": parts[1],
        "trailer": parts[2],
    }
    if not r["header"].startswith(b'{"belay_manifest":') or b"belay_manifest_end" in r["header"]:
        raise Corrupt("root record: second line is not a manifest header")
    if not r["trailer"].startswith(b'{"belay_manifest_end":'):
        raise Corrupt("root record: third line is not a manifest trailer")
    return r


def jint(line, key):
    m = re.search(rb'[{,]"%s":(-?[0-9]+)[,}]' % key.encode(), line)
    return int(m.group(1)) if m else None


def verify_root(state_dir, rootname, expect_path=None, out_path=None, scan=True):
    rep = Report()
    store = Store(state_dir, rep)
    rootpath = os.path.join(state_dir, rootname)
    st = os.lstat(rootpath)
    if not stat.S_ISREG(st.st_mode):
        raise Corrupt("root record is not a regular file")
    with open(rootpath, "rb") as f:
        rec = f.read(ROOT_MAX + 2)
    rep.stats["root_sha256"] = hashlib.sha256(rec).hexdigest()
    rep.stats["root_bytes"] = len(rec)
    root = parse_root(rec, rep)

    # every object of the store
    if scan:
        n = 0
        od = os.path.join(state_dir, "objects")
        for shard in sorted(os.listdir(od)):
            if not re.fullmatch(r"[0-9a-f]{2}", shard):
                rep.v("CH-1", "objects/%s: not a shard directory" % shard)
                continue
            for fn in sorted(os.listdir(os.path.join(od, shard))):
                if not re.fullmatch(r"[0-9a-f]{62}", fn):
                    rep.v("CH-1", "objects/%s/%s: not an object name" % (shard, fn))
                    continue
                kind, nitems, payload = check_object_bytes(store.raw(shard + fn), shard + fn, rep)
                n += 1
                rep.mx("scan_max_payload", len(payload))
                if len(payload) > M:
                    rep.v("CH-4a", "object %s%s: payload %d past M" % (shard, fn[:8], len(payload)))
        rep.stats["objects_scanned"] = n

    expect = open(expect_path, "rb") if expect_path else None
    out = open(out_path, "wb") if out_path else None
    sink = Sink(out=out, expect=expect)
    sink.line(root["header"])
    pre_lines = []
    if root["pre"]:
        pre_lines = read_p(store, root["pre"], rep, "pre")
        for ln in pre_lines:
            sink.line(ln)
    w = Walker(store, rep, sink)
    items, segs, total = w.frame_ref(root["object"], b"", "root", 0)
    w.items(items, b"", "root", 0, segs=segs, total=total)
    post_lines = []
    if root["post"]:
        post_lines = read_p(store, root["post"], rep, "post")
        for ln in post_lines:
            sink.line(ln)
    sink.line(root["trailer"])
    if out:
        out.close()

    # the record against the stream (CH-5, CH-7's check)
    if sink.sha.hexdigest() != root["sha256"]:
        rep.v("CH-5", "the rebuilt stream's sha256 is %s, the root's %s" % (sink.sha.hexdigest(), root["sha256"]))
    if sink.size != root["size"]:
        rep.v("CH-5", "the rebuilt stream is %d bytes, the root's size %d" % (sink.size, root["size"]))
    if sink.lines != root["lines"]:
        rep.v("CH-5", "the rebuilt stream is %d lines, the root's lines %d" % (sink.lines, root["lines"]))
    if expect is not None:
        extra = expect.read(1)
        if sink.first_diff:
            ln, want, got = sink.first_diff
            rep.v("CH-2", "line %d differs: expected %r, rebuilt %r" % (ln, want, got))
        elif extra:
            rep.v("CH-2", "the expected manifest is longer than the rebuilt stream")
        expect.close()
    # pre and post against the header and trailer (V5-A1, V5-A2)
    hv = jint(root["header"], "belay_manifest")
    roots_n = jint(root["header"], "roots")
    racy_n = jint(root["trailer"], "racy")
    if hv is not None and hv >= 5:
        if roots_n is None or racy_n is None:
            rep.v("manifest-v5", "v5 header or trailer without roots or racy counts")
        else:
            if len(pre_lines) != roots_n:
                rep.v("CH-5", "the header counts %d root lines, pre holds %d" % (roots_n, len(pre_lines)))
            if len(post_lines) != racy_n:
                rep.v("CH-5", "the trailer counts %d racy lines, post holds %d" % (racy_n, len(post_lines)))
        for ln in pre_lines:
            if not (ln.startswith(b'{"root":') or ln.startswith(b'{"root_b64":')):
                rep.v("V5-A1", "a pre line that is not a root line: %r" % ln[:60])
        for ln in post_lines:
            if not (ln.startswith(b'{"racy":') or ln.startswith(b'{"racy_b64":')):
                rep.v("V5-A2", "a post line that is not a racy line: %r" % ln[:60])
    else:
        if root["pre"] or root["post"]:
            rep.v("CH-5", "pre or post set for a manifest before v5")
    end = jint(root["trailer"], "belay_manifest_end")
    if end is not None and end != sink.entries:
        rep.note("trailer counts %d entries, the stream has %d entry lines" % (end, sink.entries))
    rep.stats["rebuild"] = ("equal" if (expect is not None and not sink.first_diff) else
                            "differs" if sink.first_diff else "not-compared")
    rep.stats["lines"] = sink.lines
    rep.stats["bytes"] = sink.size
    rep.stats["sha256"] = sink.sha.hexdigest()
    rep.stats["entries"] = sink.entries
    return rep


def main(argv):
    sys.setrecursionlimit(20000)
    if len(argv) < 2 or argv[1] not in ("verify", "check-root", "readings"):
        print(__doc__)
        return 2
    if argv[1] == "readings":
        for r in readings():
            print(r)
        return 0
    if argv[1] == "check-root":
        rep = Report()
        try:
            with open(argv[2], "rb") as f:
                parse_root(f.read(ROOT_MAX + 2), rep)
        except Corrupt as e:
            print("CORRUPT: %s" % e)
            return 4
        print("root record ok")
        return 0
    args = argv[2:]
    expect = out = None
    scan = True
    pos = []
    i = 0
    while i < len(args):
        if args[i] == "--expect":
            expect = args[i + 1]
            i += 2
        elif args[i] == "--out":
            out = args[i + 1]
            i += 2
        elif args[i] == "--no-scan":
            scan = False
            i += 1
        else:
            pos.append(args[i])
            i += 1
    if len(pos) < 1:
        print(__doc__)
        return 2
    state = pos[0]
    root = pos[1] if len(pos) > 1 else "manifest.root"
    try:
        rep = verify_root(state, root, expect, out, scan)
    except Corrupt as e:
        print("CORRUPT: %s" % e)
        return 4
    print("model: %s" % " ".join("%s=%s" % kv for kv in sorted(rep.stats.items())))
    for text, n in sorted(rep.notes.items()):
        print("NOTE x%d: %s" % (n, text))
    for rule, text in rep.violations:
        print("VIOLATION [%s] %s" % (rule, text))
    if rep.violations:
        return 1
    print("OK: every object verified, rebuild equal, structure holds")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
