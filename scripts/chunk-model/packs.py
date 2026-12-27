#!/usr/bin/env python3
"""An independent reader (and, to plant states, writer) of packed copies, from
test/expect/store-packs.md PK-1, PK-2, PK-4 and PK-5 alone. Raw deflate by zlib, names by hashlib.
Nothing here was derived from src/.

READINGS (where the pin text does not decide):
 K1 "The blocks, one after another": the first begins at byte 32, each where the one before ends,
    and the last ends where the tables begin. The tables are exactly blocks * 16 + copies * 44 bytes.
 K2 "each the raw deflate stream of whole copies put end to end": the copies the table gives a block
    cover its inflated bytes exactly, with no gap and no overlap, and no block is empty. A gap would
    be bytes no copy accounts for (PK-7: none of a removed copy's bytes are left).
 K3 "sorted by sha256": strictly ascending, so one pack lists a content once.
 K4 a copy in a pack is 1 to 65,536 bytes (PK-2).
 K5 "is closed once its blocks take 64 MiB": the compressed blocks but the last take less than 64 MiB.
 K6 PK-5: a pack that fails any of these is one "that cannot be used"; a copy whose bytes are not its
    sha256 is `damaged` and does not spoil the others.
"""
import hashlib
import os
import stat
import struct
import zlib

MAGIC = b"BLYP"
HEADER = 32
BLOCK_MAX = 131072
BLOCK_CLOSE = 65536
COPY_MAX = 65536
PACK_COPIES = 65536
PACK_BYTES = 64 << 20


class BadPack(Exception):
    pass


class Pack:
    def __init__(self):
        self.name = ""
        self.size = 0
        self.blocks = []      # (compressed bytes, inflated bytes, [sha in offset order])
        self.copies = {}      # sha hex -> (block, offset, length)
        self.damaged = set()  # sha hex whose bytes are not its own

    def data(self, sha):
        b, off, ln = self.copies[sha]
        return self.blocks[b][1][off:off + ln]


def need(ok, why):
    if not ok:
        raise BadPack(why)


def read_pack(path, name=None):
    """The pack at `path`, checked against every rule of the format; BadPack says which one failed."""
    name = name or os.path.basename(path)
    st = os.lstat(path)
    need(stat.S_ISREG(st.st_mode), "not a regular file")
    with open(path, "rb") as f:
        raw = f.read()
    need(len(raw) >= HEADER, "shorter than the header")
    magic, ver, z3, nblocks, ncopies, tables, z8 = struct.unpack("<4sB3sIIQ8s", raw[:HEADER])
    need(magic == MAGIC, "magic")
    need(ver == 1, "version byte")
    need(z3 == b"\0" * 3 and z8 == b"\0" * 8, "reserved bytes not zero")
    need(ncopies <= PACK_COPIES, "more than 65,536 copies")
    need(HEADER <= tables <= len(raw), "the tables' place")
    need(len(raw) - tables == nblocks * 16 + ncopies * 44, "header and size disagree")
    need(hashlib.sha256(raw[:HEADER] + raw[tables:]).hexdigest() == name, "the name is not sha256(header, tables)")
    p = Pack()
    p.name, p.size = name, len(raw)
    at, pos, table = HEADER, tables, []
    for i in range(nblocks):
        off, clen, ln = struct.unpack_from("<QII", raw, pos)
        pos += 16
        need(off == at, "block %d is not after the one before" % i)
        need(off + clen <= tables, "block %d past the tables" % i)
        need(0 < ln <= BLOCK_MAX, "block %d's inflated length %d" % (i, ln))
        table.append((off, clen, ln))
        at = off + clen
    need(at == tables, "bytes between the last block and the tables")
    need(not table or tables - HEADER - table[-1][1] < PACK_BYTES, "a block added after 64 MiB")
    entries, last = [], None
    for i in range(ncopies):
        sha = raw[pos:pos + 32]
        b, off, ln = struct.unpack_from("<III", raw, pos + 32)
        pos += 44
        need(last is None or sha > last, "copy table not sorted by sha256")
        last = sha
        need(b < nblocks, "a copy's block")
        need(0 < ln <= COPY_MAX, "a copy of %d bytes" % ln)
        need(off + ln <= table[b][2], "a copy past its block")
        entries.append((sha.hex(), b, off, ln))
    for i, (off, clen, ln) in enumerate(table):
        d = zlib.decompressobj(-15)
        try:
            out = d.decompress(raw[off:off + clen], ln + 1)
        except zlib.error as e:
            raise BadPack("block %d does not inflate: %s" % (i, e))
        need(d.eof and not d.unused_data and not d.unconsumed_tail and len(out) == ln,
             "block %d is not one deflate stream of its length" % i)
        inside = sorted((o, n, s) for s, b, o, n in entries if b == i)
        end = 0
        for o, n, _ in inside:
            need(o == end, "block %d: bytes no copy accounts for, or two copies over one another" % i)
            end = o + n
        need(end == ln, "block %d: bytes after its last copy" % i)
        p.blocks.append((raw[off:off + clen], out, [s for _, _, s in inside]))
    for sha, b, off, ln in entries:
        p.copies[sha] = (b, off, ln)
        if hashlib.sha256(p.blocks[b][1][off:off + ln]).hexdigest() != sha:
            p.damaged.add(sha)
    return p


def closed_as_a_capture(p):
    """PK-4 "a capture closes a block once it holds 65,536 or more": of a pack a capture wrote, every
    block but the last holds that much, and none took a copy after it did. Returns violations."""
    v = []
    for i, (_, out, shas) in enumerate(p.blocks):
        if i + 1 < len(p.blocks) and len(out) < BLOCK_CLOSE:
            v.append("block %d closed at %d bytes" % (i, len(out)))
        if len(out) - p.copies[shas[-1]][2] >= BLOCK_CLOSE:
            v.append("block %d took a copy after %d bytes" % (i, len(out) - p.copies[shas[-1]][2]))
    return v


def build(contents, names=None, level=6):
    """(name, file bytes) of a pack of `contents` (a list of bytes). `names` gives a copy another
    sha256 than its own (a damaged copy)."""
    blocks, cur, entries = [], b"", []
    for i, c in enumerate(contents):
        sha = bytes.fromhex(names[i]) if names and names.get(i) else hashlib.sha256(c).digest()
        entries.append((sha, len(blocks), len(cur), len(c)))
        cur += c
        if len(cur) >= BLOCK_CLOSE:
            blocks.append(cur)
            cur = b""
    if cur:
        blocks.append(cur)
    body, table = b"", b""
    for b in blocks:
        z = zlib.compressobj(level, zlib.DEFLATED, -15)
        comp = z.compress(b) + z.flush()
        table += struct.pack("<QII", HEADER + len(body), len(comp), len(b))
        body += comp
    for sha, b, off, ln in sorted(entries):
        table += sha + struct.pack("<III", b, off, ln)
    head = struct.pack("<4sB3sIIQ8s", MAGIC, 1, b"\0" * 3, len(blocks), len(entries), HEADER + len(body), b"\0" * 8)
    return hashlib.sha256(head + table).hexdigest(), head + body + table


def write(store_dir, contents, names=None, level=6):
    """Put a pack of `contents` into <store_dir>/pack/; returns its name."""
    name, raw = build(contents, names, level)
    d = os.path.join(store_dir, "pack")
    os.makedirs(d, mode=0o700, exist_ok=True)
    with open(os.path.join(d, name), "wb") as f:
        f.write(raw)
    return name
