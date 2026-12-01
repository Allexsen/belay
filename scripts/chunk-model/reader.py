#!/usr/bin/env python3
"""An independent reader of chunk manifests, written from test/expect/state-chunks.md alone
(CH-1, CH-2, CH-5 and "The byte layout") and the manifest's own pins for how an entry is
spelt as a line (manifest-v1.md and v5's), never from belay's code.

    reader.py STATE_DIR ROOT EXPECT [ROOT EXPECT ...]

Checks every file under STATE_DIR/objects/: the header's fields, the file's length, the raw
deflate stream ending at the declared length, the CRC-32, and the name (sha256 of the kind
byte and the payload). Then rebuilds each ROOT record's logical manifest and compares it, byte
for byte, with the file EXPECT, and with the record's own sha256, size and line count.

Exit 0 when everything agrees; 1 with one line per disagreement. Run with python3 -I.
"""
import base64
import hashlib
import json
import os
import struct
import sys
import zlib

M = 128 * 1024
LINE_MAX = 65536
LIST_LEVELS = 4
KINDS = {1: 'D', 2: 'L', 3: 'P'}
TYPES = ['reg', 'dir', 'lnk', 'fifo', 'sock', 'blk', 'chr']
# The schema's field order (manifest-v1.md, v4's writer_open, v5's four flags); the optional
# ones from `iflags` on are the presence bitmap's bits.
FIELDS = ['path', 'type', 'mode', 'uid', 'gid', 'size', 'mtime_ns', 'ctime_ns', 'ino', 'dev',
          'nlink', 'iflags', 'caps', 'xattrs', 'xattrs_sha256', 'xattrs_unknown', 'sha256',
          'unverified', 'unstable', 'rdev', 'link_target', 'target_outside_scope', 'stored',
          'mount', 'unreadable', 'raced', 'writer_open', 'not_read', 'partial', 'meta', 'sealed']
OPTIONAL = FIELDS[11:]
FLAGS = {'xattrs_unknown', 'unverified', 'unstable', 'target_outside_scope', 'mount',
         'unreadable', 'raced', 'writer_open', 'not_read', 'partial', 'meta', 'sealed'}

problems = []


class Bad(Exception):
    pass


class Cur:
    def __init__(self, b, i=0, end=None):
        self.b, self.i, self.end = b, i, len(b) if end is None else end

    def byte(self):
        if self.i >= self.end:
            raise Bad('past the end')
        self.i += 1
        return self.b[self.i - 1]

    def take(self, n):
        if n > self.end - self.i:
            raise Bad('past the end')
        self.i += n
        return self.b[self.i - n:self.i]

    def varint(self):
        n = s = 0
        for _ in range(10):
            c = self.byte()
            n |= (c & 0x7f) << s
            s += 7
            if c < 0x80:
                return n
        raise Bad('varint over 10 bytes')

    def signed(self):
        z = self.varint()
        return z >> 1 if z % 2 == 0 else -((z + 1) >> 1)


def read_object(path, name):
    with open(path, 'rb') as f:
        data = f.read()
    if len(data) < 24:
        raise Bad('shorter than a header')
    magic, ver, kind, zero, ulen, nitems, crc, zlen = struct.unpack('<4sBBHIIII', data[:24])
    if magic != b'BLYO' or ver != 1 or kind not in KINDS or zero != 0:
        raise Bad('header')
    if ulen > M:
        raise Bad('payload over M')
    if len(data) != 24 + zlen:
        raise Bad('file is not header + compressed length')
    d = zlib.decompressobj(-15)
    payload = d.decompress(data[24:], ulen)
    if len(payload) != ulen or not d.eof or d.unconsumed_tail or d.unused_data:
        raise Bad('stream is not the declared length')
    if zlib.crc32(payload) != crc:
        raise Bad('crc32')
    if hashlib.sha256(bytes([kind]) + payload).hexdigest() != name:
        raise Bad('name is not sha256(kind, payload)')
    return KINDS[kind], payload, nitems


def check_store(state):
    objs = {}
    top = os.path.join(state, 'objects')
    for shard in sorted(os.listdir(top)):
        for rest in sorted(os.listdir(os.path.join(top, shard))):
            name = shard + rest
            if len(shard) != 2 or len(rest) != 62:
                problems.append('objects/%s/%s: not a name' % (shard, rest))
                continue
            try:
                objs[name] = read_object(os.path.join(top, shard, rest), name)
            except Bad as e:
                problems.append('objects/%s/%s: %s' % (shard, rest, e))
    return objs


def esc(b):
    """A JSON string body as the manifest spells it: \\" \\\\ \\b \\f \\n \\r \\t, \\u00xx for other
    control bytes, every other byte as it is."""
    short = {0x22: b'\\"', 0x5c: b'\\\\', 0x08: b'\\b', 0x0c: b'\\f', 0x0a: b'\\n', 0x0d: b'\\r', 0x09: b'\\t'}
    out = bytearray()
    for c in b:
        if c in short:
            out += short[c]
        elif c < 0x20:
            out += b'\\u%04x' % c
        else:
            out.append(c)
    return bytes(out)


def text(key, b):
    try:
        b.decode('utf-8')
        return b'"%s":"%s"' % (key.encode(), esc(b))
    except UnicodeDecodeError:
        return b'"%s_b64":"%s"' % (key.encode(), base64.b64encode(b))


def line_of(path, e):
    parts = [text('path', path)]
    for k in FIELDS[1:]:
        if k not in e:
            continue
        v = e[k]
        if k in FLAGS:
            parts.append(b'"%s":true' % k.encode())
        elif k in ('type', 'caps', 'xattrs_sha256', 'sha256', 'stored'):
            parts.append(b'"%s":"%s"' % (k.encode(), v))
        elif k == 'xattrs':
            parts.append(b'"xattrs":' + v)
        elif k == 'link_target':
            parts.append(text('link_target', v))
        else:
            parts.append(b'"%s":%d' % (k.encode(), v))
    return b'{' + b','.join(parts) + b'}'


class State:
    def __init__(self):
        self.prev = None
        self.iflags = None
        self.dev0 = None


def entry(c, st):
    pres = c.varint()
    if pres >> len(OPTIONAL):
        raise Bad('presence bits past the schema')
    has = {k for i, k in enumerate(OPTIONAL) if pres >> i & 1}
    t = c.byte()
    if t >= len(TYPES):
        raise Bad('type')
    same = c.varint()
    if same >> 8:
        raise Bad('same-as bits past the layout')
    p = st.prev
    e = {'type': TYPES[t].encode()}
    for bit, k in ((1, 'mode'), (2, 'uid'), (4, 'gid'), (8, 'nlink')):
        if same & bit:
            if p is None:
                raise Bad('same as no previous entry')
            e[k] = p[k]
        else:
            e[k] = c.varint()
    if same & 16:
        if st.dev0 is None:
            raise Bad('same dev as no first entry')
        e['dev'] = st.dev0
    else:
        e['dev'] = c.varint()
    e['size'] = c.varint()
    base = 0 if p is None or p['mtime_ns'] == -1 else p['mtime_ns']
    e['mtime_ns'] = base + c.signed()
    e['ctime_ns'] = e['mtime_ns'] if same & 32 else e['mtime_ns'] + c.signed()
    e['ino'] = (0 if p is None else p['ino']) + c.signed()
    if 'iflags' in has:
        if same & 64:
            if st.iflags is None:
                raise Bad('same iflags as none')
            e['iflags'] = st.iflags
        else:
            e['iflags'] = c.varint()
    if 'rdev' in has:
        e['rdev'] = c.varint()
    for k in ('caps', 'xattrs', 'link_target'):
        if k in has:
            e[k] = c.take(c.varint())
    for k in ('xattrs_sha256', 'sha256'):
        if k in has:
            e[k] = c.take(32).hex().encode()
    if 'stored' in has:
        e['stored'] = e['sha256'] if same & 128 else c.take(32).hex().encode()
    for k in has & FLAGS:
        e[k] = True
    st.prev = e
    if 'iflags' in e:
        st.iflags = e['iflags']
    if st.dev0 is None:
        st.dev0 = e['dev']
    for k in ('size', 'mode', 'uid', 'gid', 'nlink', 'dev', 'ino'):
        if e[k] < 0:
            raise Bad('negative %s' % k)
    out = dict(e)
    if 'not_read' in has:
        for k in ('size', 'mtime_ns', 'ctime_ns', 'nlink'):
            del out[k]
    return out


class Reader:
    def __init__(self, objs):
        self.objs = objs

    def get(self, h, kinds):
        name = h.hex()
        if name not in self.objs:
            raise Bad('object %s missing or bad' % name)
        kind, payload, n = self.objs[name]
        if kind not in kinds:
            raise Bad('object %s is a %s, wanted %s' % (name, kind, kinds))
        return kind, payload, n

    def hashes(self, payload, n):
        c = Cur(payload)
        if c.varint() != n:
            raise Bad('list count')
        hs = [c.take(32) for _ in range(n)]
        if c.i != len(payload):
            raise Bad('list trailing bytes')
        return hs

    def plines(self, h, level, out):
        kind, payload, n = self.get(h, 'LP')
        if kind == 'L':
            if level >= LIST_LEVELS:
                raise Bad('lists too deep')
            for c in self.hashes(payload, n):
                self.plines(c, level + 1, out)
            return
        c = Cur(payload)
        for _ in range(n):
            ln = c.varint()
            if ln > LINE_MAX:
                raise Bad('line over the limit')
            out.append(c.take(ln))
        if c.i != len(payload):
            raise Bad('P trailing bytes')

    def ref(self, h, prefix, depth, level, out):
        kind, payload, n = self.get(h, 'LD')
        if kind == 'L':
            if level >= LIST_LEVELS:
                raise Bad('lists too deep')
            for c in self.hashes(payload, n):
                self.ref(c, prefix, depth, level + 1, out)
            return
        c = Cur(payload)
        if c.varint() != n:
            raise Bad('frame count')
        self.frame(c, n, prefix, depth, out)
        if c.i != len(payload):
            raise Bad('frame trailing bytes')

    def frame(self, c, n, prefix, depth, out):
        if depth > 130:
            raise Bad('too deep')
        st = State()
        prev = b''
        for _ in range(n):
            tag = c.byte()
            k = c.varint()
            if k > len(prev):
                raise Bad('name shares more than the previous')
            name = prev[:k] + c.take(c.varint())
            prev = name
            if tag == 0:
                out.append(line_of(prefix + name, entry(c, st)))
            elif tag == 1:
                ln = c.varint()
                if ln > LINE_MAX:
                    raise Bad('line over the limit')
                out.append(c.take(ln))
            elif tag == 2:
                self.ref(c.take(32), prefix + name + b'/', depth + 1, 0, out)
            elif tag == 3:
                ln = c.varint()
                sub = Cur(c.b, c.i, c.i + ln)
                if ln > c.end - c.i:
                    raise Bad('inlined frame past the end')
                m = sub.varint()
                self.frame(sub, m, prefix + name + b'/', depth + 1, out)
                if sub.i != sub.end:
                    raise Bad('inlined frame length')
                c.i += ln
            else:
                raise Bad('tag %d' % tag)


def parse_root(rec):
    if len(rec) > 256 * 1024:
        raise Bad('root record over 256 KiB')
    parts = rec.split(b'\n')
    if len(parts) != 4 or parts[3] != b'':
        raise Bad('root record is not three lines')
    keys = ['belay_root', 'object', 'pre', 'post', 'sha256', 'size', 'lines', 'codec']
    pairs = json.loads(parts[0], object_pairs_hook=list)
    if [k for k, _ in pairs] != keys:
        raise Bad('root record keys')
    d = dict(pairs)
    if d['belay_root'] != 1 or d['codec'] != 'deflate':
        raise Bad('root record version')
    if json.dumps(d, separators=(',', ':')).encode() != parts[0]:
        raise Bad('root record not canonical')
    return d, parts[1], parts[2]


def rebuild(objs, rec):
    d, header, trailer = parse_root(rec)
    rd = Reader(objs)
    lines = [header]
    if d['pre'] is not None:
        rd.plines(bytes.fromhex(d['pre']), 0, lines)
    rd.ref(bytes.fromhex(d['object']), b'', 0, 0, lines)
    if d['post'] is not None:
        rd.plines(bytes.fromhex(d['post']), 0, lines)
    lines.append(trailer)
    data = b''.join(l + b'\n' for l in lines)
    if len(data) != d['size'] or len(lines) != d['lines'] or hashlib.sha256(data).hexdigest() != d['sha256']:
        raise Bad('the rebuilt stream is not the one the record names')
    return data


def main(argv):
    if len(argv) < 4 or len(argv) % 2 != 0:
        print(__doc__.strip().split('\n')[2].strip())
        return 2
    objs = check_store(argv[1])
    if not objs:
        problems.append('no objects')
    for root, expect in zip(argv[2::2], argv[3::2]):
        with open(root, 'rb') as f:
            rec = f.read()
        with open(expect, 'rb') as f:
            want = f.read()
        try:
            got = rebuild(objs, rec)
            if got != want:
                at = next((i for i in range(min(len(got), len(want))) if got[i] != want[i]), min(len(got), len(want)))
                problems.append('%s: rebuilt %d bytes, expected %d; first difference at %d: %r' %
                                (root, len(got), len(want), at, got[max(0, at - 40):at + 40]))
        except (Bad, ValueError, KeyError) as e:
            problems.append('%s: %s' % (root, e))
    for p in problems:
        print(p)
    print('%d objects, %d roots: %s' % (len(objs), (len(argv) - 2) // 2, 'agree' if not problems else 'DISAGREE'))
    return 1 if problems else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
