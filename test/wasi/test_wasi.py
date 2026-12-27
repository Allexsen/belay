#!/usr/bin/env python3
"""The WASI build against its pin, test/expect/platform-wasi.md, and the rows it
amends in capture-scale.md, state-chunks.md and state-retention-watch.md.

Each test names its rows. belay.wasm runs under node:wasi (test/wasi/run.mjs),
in throwaway directories only; the native binary of the same tree runs beside
it where a row compares the two. `make wasm-check` runs it:

    NODE=node BELAY=bin/belay BELAY_WASM=build/wasm/belay.wasm \\
    DRIVE=build/wasi/drive DRIVE_WASM=build/wasm/drive.wasm \\
        python3 -I -B test/wasi/test_wasi.py [ROW-OR-NAME...]
"""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
RUN = os.path.join(HERE, 'run.mjs')
BOTH = os.path.join(HERE, 'both.sh')
NODE = os.environ.get('NODE', 'node')


def _path(var, default):
    return os.path.abspath(os.path.join(ROOT, os.environ.get(var, default)))


BELAY = _path('BELAY', 'bin/belay')
WASM = _path('BELAY_WASM', 'build/wasm/belay.wasm')
DRIVE = _path('DRIVE', 'build/wasi/drive')
DRIVE_WASM = _path('DRIVE_WASM', 'build/wasm/drive.wasm')

XATTR_KEYS = ('iflags', 'xattrs', 'xattrs_sha256', 'caps', 'xattrs_unknown')
CAP = 20000


class Fail(Exception):
    pass


def check(cond, msg):
    if not cond:
        raise Fail(msg)


def eq(want, got, what):
    if want != got:
        raise Fail(f'{what}: expected {want!r}, got {got!r}')


def run(cmd, env=None):
    p = subprocess.run(cmd, capture_output=True, env=env, stdin=subprocess.DEVNULL)
    return p.returncode, p.stdout.decode('utf-8', 'replace'), p.stderr.decode('utf-8', 'replace')


def wasm(args, dirs, env=None, opts=(), module=None):
    cmd = [NODE, '--no-warnings', RUN, '--wasm', module or WASM]
    for g, h in dirs.items():
        cmd += ['--dir', f'{g}={h}']
    for k, v in (env or {}).items():
        cmd += ['--env', f'{k}={v}']
    return run(cmd + list(opts) + ['--'] + list(args))


def native(args, state, prog=None):
    env = {'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'BELAY_STATE_DIR': state, 'LC_ALL': 'C'}
    return run([prog or BELAY] + list(args), env)


def write(path, data, mode=None):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'w') as f:
        f.write(data)
    if mode is not None:
        os.chmod(path, mode)


def listing(d):
    """Everything under d: path, type, size, mtime and a file's bytes' hash."""
    out = []
    for top, dirs, files in os.walk(d):
        for n in sorted(dirs + files):
            p = os.path.join(top, n)
            st = os.lstat(p)
            h = ''
            if os.path.isfile(p) and not os.path.islink(p):
                with open(p, 'rb') as f:
                    h = hashlib.sha256(f.read()).hexdigest()
            out.append((os.path.relpath(p, d), st.st_mode, st.st_size, st.st_mtime_ns, h))
    return sorted(out)


class Case:
    """A throwaway directory: the scope proj/ and the state state/, preopened
    as /proj and /state."""

    def __init__(self):
        self.T = os.path.realpath(tempfile.mkdtemp(prefix='belay-wasi.'))
        self.P = os.path.join(self.T, 'proj')
        self.S = os.path.join(self.T, 'state')
        os.mkdir(self.P)
        os.mkdir(self.S, 0o700)
        self.dirs = {'/proj': self.P, '/state': self.S}
        self.env = {'BELAY_STATE_DIR': '/state'}

    def w(self, *args, opts=(), dirs=None, env=None):
        return wasm(args, dirs or self.dirs, env or self.env, opts)

    def ok(self, *args, opts=()):
        rc, out, err = self.w(*args, opts=opts)
        check(rc == 0, f'{" ".join(args)}: exit {rc}: {err.strip()}')
        return out

    def manifest(self, cid, scope='/proj'):
        out = self.ok('manifest', '--scope', scope, '--id', str(cid))
        lines = [json.loads(x) for x in out.splitlines()]
        header, trailer = lines[0], lines[-1]
        entries = [x for x in lines[1:-1] if 'path' in x]
        racy = [x['racy'] for x in lines[1:-1] if 'racy' in x]
        return header, entries, racy, trailer

    def scope_dir(self, state=None):
        base = os.path.join(state or self.S, 'scopes')
        (only,) = os.listdir(base)
        return os.path.join(base, only)

    def close(self):
        for top, dirs, _ in os.walk(self.T):
            for n in dirs:
                try:
                    os.chmod(os.path.join(top, n), 0o700)
                except OSError:
                    pass
        shutil.rmtree(self.T, ignore_errors=True)


TESTS = []


def test(*rows):
    def reg(fn):
        TESTS.append((rows, fn))
        return fn
    return reg


# ---- the build ----

@test('WA-B2')
def version_says_wasi(c):
    rc, n, _ = native(['--version'], c.S)
    eq(0, rc, 'native --version')
    rc, w, _ = c.w('--version')
    eq(0, rc, '--version')
    eq(n.rstrip('\n') + ' (wasi)\n', w, '--version')


# ---- what a WASI build does not have ----

@test('WA-R1')
def no_permission_bits_no_owners(c):
    write(f'{c.P}/f', 'one\n', 0o640)
    write(f'{c.P}/x', '#!/bin/sh\n', 0o755)
    write(f'{c.P}/d/g', 'g\n')
    os.chmod(f'{c.P}/d', 0o750)
    c.ok('check', '--scope', '/proj')
    _, entries, _, _ = c.manifest(1)
    eq(5, len(entries), 'entries')
    for e in entries:
        eq(0, e['mode'] & 0o7777, f'{e["path"]}: mode & 07777')
        eq(0, e['uid'], f'{e["path"]}: uid')
        eq(0, e['gid'], f'{e["path"]}: gid')
    os.chmod(f'{c.P}/f', 0o4755)
    os.chmod(f'{c.P}/d', 0o700)
    out = c.ok('diff', '--scope', '/proj', '--since', '1', '--json')
    records = [json.loads(x) for x in out.splitlines()[1:-1]]
    by = {r['path']: r for r in records if 'path' in r}
    eq(['f'], sorted(by), f'records (the chmod moves ctime, and only that):\n{out}')
    eq('metadata_only', by['f']['outcome'], 'f: outcome')
    eq(['ctime_ns'], by['f']['changed'], 'f: changed')
    eq(1, json.loads(out.splitlines()[-1])['dir_timestamps_only'], 'dir_timestamps_only (d)')
    for x in out.splitlines():
        check(not re.search(r'"(mode|uid|gid)"|setuid|setgid|permission|owner', x), f'a permission or owner read: {x}')
    out = c.ok('diff', '--scope', '/proj', '--since', '1')
    for word in ('privilege', 'setuid', 'mode ', 'owner', 'permission'):
        check(word not in out, f'"{word}" in the receipt:\n{out}')


@test('WA-R2')
def no_inode_flags_no_xattrs(c):
    write(f'{c.P}/f', 'one\n')
    write(f'{c.P}/d/g', 'g\n')
    os.symlink('f', f'{c.P}/l')
    os.symlink('../f', f'{c.P}/d/dl')
    c.ok('check', '--scope', '/proj')
    _, entries, _, _ = c.manifest(1)
    eq({'dir', 'reg', 'lnk'}, {e['type'] for e in entries}, 'types')
    for e in entries:
        for k in XATTR_KEYS:
            check(k not in e, f'{e["path"]} ({e["type"]}) carries {k}')
    rc, out, err = c.w('diff', '--scope', '/proj', '--since', '1', '--exit-code')
    eq(0, rc, f'diff of an unchanged scope (a record?):\n{out}{err}')


@test('WA-R3')
def no_writer_probe(c):
    write(f'{c.P}/a', 'one\n')
    write(f'{c.P}/b', 'two\n')
    c.ok('check', '--scope', '/proj')
    write(f'{c.P}/a', 'one\nmore\n')
    out = c.ok('diff', '--scope', '/proj', '--since', '1')
    _, e1, _, t1 = c.manifest(1)
    _, e2, _, t2 = c.manifest(2)
    check(t1['unguarded'] > 0, f'unguarded {t1["unguarded"]}: no file counted')
    line = f'hashed with no check for a concurrent writer: {t1["unguarded"]} before, {t2["unguarded"]} after'
    check(line in out, f'no line "{line}" in:\n{out}')
    eq(0, t1['writer_open'], 'writer_open')
    for e in e1 + e2:
        check('writer_open' not in e, f'{e["path"]} carries writer_open')


@test('WA-R4')
def mount_by_dev(c):
    os.mkdir(f'{c.P}/mnt')
    write(f'{c.P}/a', 'a\n')
    script = f'mount -t tmpfs none "{c.P}/mnt" && echo x > "{c.P}/mnt/x" && exec "$@"'
    cmd = ['unshare', '-rm', 'sh', '-c', script, 'sh', NODE, '--no-warnings', RUN, '--wasm', WASM,
           '--dir', f'/proj={c.P}', '--dir', f'/state={c.S}', '--env', 'BELAY_STATE_DIR=/state',
           '--', 'check', '--scope', '/proj']
    rc, _, err = run(cmd)
    eq(0, rc, f'check with a tmpfs below the scope (unshare -rm): {err.strip()}')
    _, entries, _, trailer = c.manifest(1)
    by = {e['path']: e for e in entries}
    check(by['mnt'].get('mount') is True, f'mnt: {by["mnt"]}')
    check(by['mnt']['dev'] != by['.']['dev'], 'mnt: the same dev as the root')
    check(not any(p.startswith('mnt/') for p in by), f'below a mount: {sorted(by)}')
    eq(1, trailer['mounts'], 'mounts')


@test('WA-R5')
def identity_is_the_hosts(c):
    write(f'{c.P}/f', 'one\n')
    write(f'{c.P}/d/g', 'gg\n')
    os.link(f'{c.P}/f', f'{c.P}/h')
    os.symlink('f', f'{c.P}/l')
    c.ok('check', '--scope', '/proj')
    _, entries, _, _ = c.manifest(1)
    eq(6, len(entries), 'entries')
    for e in entries:
        st = os.lstat(os.path.join(c.P, e['path']))
        for k, v in (('dev', st.st_dev), ('ino', st.st_ino), ('nlink', st.st_nlink), ('size', st.st_size),
                     ('mtime_ns', st.st_mtime_ns), ('ctime_ns', st.st_ctime_ns)):
            eq(v, e[k], f'{e["path"]}: {k}')


# ---- both ways: the e2e corpus of `make check` (WA-R6, WA-C1) ----

MASKS = [
    (re.compile(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ'), 'TIME'),                       # times
    (re.compile(r'\b\d{16,}\b'), 'NS'),
    (re.compile(r'"(ino|dev)":\d+'), r'"\1":N'),                                     # identity
    (re.compile(r'"(before|after)_sha256":"[0-9a-f]{64}"'), r'"\1_sha256":SHA'),     # of manifests: of the above
    (re.compile(r'"(before|after)_unguarded":\d+'), r'"\1_unguarded":N'),            # WA-R3
    (re.compile(r'"(trusted|racy)":\d+'), r'"\1":N'),           # the prefilter: how close a file's ctime came to a walk
    (re.compile(r'\d+ files not read again'), 'N files not read again'),
    (re.compile(r'\.wasi\b'), ''),                                                   # the WASI build's own state
    (re.compile(r'"mode":(\d+)'), lambda m: f'"mode":{int(m.group(1)) & 0o170000}'),  # WA-R1: a manifest's
    (re.compile(r'"(uid|gid)":\d+'), r'"\1":0'),
    (re.compile(r',"(iflags|xattrs_unknown|xattrs_sha256|caps)":[^,}]+'), ''),        # WA-R2
    (re.compile(r',"xattrs":\[[^\]]*\]'), ''),
    (re.compile(r'"unguarded":\d+'), '"unguarded":N'),                                # WA-R3
    # prune: a manifest object's size is of the lines above
    (re.compile(r'(\d+ manifest objects?), \d+ bytes'), r'\1, N bytes'),
    (re.compile(r'"objects_bytes":\d+'), '"objects_bytes":N'),
]
R3_LINE = re.compile(r'^\s*hashed with no check for a concurrent writer: \d+ before, \d+ after$')
R1_NATIVE = re.compile(r'^privilege$|setuid|setgid|sticky|\(mode 0\d+ -> 0?\d+\)|"changed":\["mode"\]')
R1_WASI = re.compile(r'^\s*~ (\S+)\s+ctime_ns$|^\{"path":"([^"]+)","outcome":"metadata_only","type":"[a-z]+",'
                     r'"changed":\["ctime_ns"\]')


def masked(text):
    for rx, rep in MASKS:
        text = rx.sub(rep, text)
    return text


def compare_call(k, args, n, w):
    """The two sides of one call: what differs must be WA-R1 or WA-R3's."""
    eq(n['rc'], w['rc'], f'call {k} ({" ".join(args)}): exit')
    for s in ('out', 'err'):
        a, b = masked(n[s]).splitlines(), masked(w[s]).splitlines()
        if a == b:
            continue
        b = [x for x in b if not R3_LINE.match(x)]
        moded = {m.group(0) for x in a if R1_NATIVE.search(x) for m in [re.search(r'[\w./-]+(?=\s+setuid|\s+setgid)|(?<="path":")[^"]+', x)] if m}
        a = [x for x in a if not R1_NATIVE.search(x)]
        keep = []
        for x in b:
            m = R1_WASI.match(x)
            if m and (m.group(1) or m.group(2)) in moded:
                continue
            keep.append(x)
        b = keep
        squash = lambda xs: [x for i, x in enumerate(xs) if x.strip() or (i > 0 and xs[i - 1].strip())]
        if squash(a) != squash(b):
            import difflib
            d = '\n'.join(difflib.unified_diff(a, b, 'native', 'wasi', lineterm='', n=1))
            raise Fail(f'call {k} ({" ".join(args)}): std{s} differs beyond WA-R1 to WA-R4:\n{d[:3000]}')


def both_ways(c, script, *script_args):
    log = os.path.join(c.T, 'log')
    os.mkdir(log)
    env = dict(os.environ, BOTH_NATIVE=BELAY, BOTH_WASM=WASM, BOTH_LOG=log, NODE=NODE, TMPDIR=c.T)
    p = subprocess.run(['sh', script] + list(script_args), cwd=ROOT, env=env, capture_output=True,
                       stdin=subprocess.DEVNULL)
    check(p.returncode == 0, f'{script} with test/wasi/both.sh: exit {p.returncode}\n'
                             f'{p.stderr.decode("utf-8", "replace")[-2000:]}')
    calls = sorted({n.split('.')[0] for n in os.listdir(log)})
    check(len(calls) > 0, 'no call logged')
    compared = 0
    for k in calls:
        with open(f'{log}/{k}.args', 'rb') as f:
            raw = f.read()
        args = raw.decode('utf-8', 'replace').splitlines()
        side = {}
        for s in ('native', 'wasi'):
            side[s] = {'rc': int(open(f'{log}/{k}.{s}.rc').read())}
            for o in ('out', 'err'):
                with open(f'{log}/{k}.{s}.{o}', 'rb') as f:
                    side[s][o] = f.read().decode('utf-8', 'replace')
        try:
            raw.decode('utf-8')
        except UnicodeDecodeError:
            # node:wasi passes arguments as JS strings: a path that is not
            # UTF-8 cannot be named to the WASI build (test/wasi/both.sh).
            continue
        compare_call(k, args, side['native'], side['wasi'])
        compared += 1
    return compared


@test('WA-R6', 'WA-C1')
def e2e_corpus_both_ways(c):
    n = both_ways(c, 'scripts/e2e.sh', os.path.join(HERE, 'both.sh'))
    check(n >= 30, f'only {n} calls compared')


@test('WA-R6', 'WA-C1')
def other_commands_both_ways(c):
    """What e2e.sh does not call: exclude, manifest, log's text, prune, help."""
    script = os.path.join(c.T, 'more.sh')
    with open(script, 'w') as f:
        f.write(f'''set -eu
B={os.path.join(HERE, 'both.sh')}
S={c.P}
export BELAY_STATE_DIR={c.S}
mkdir -p "$S/src" "$S/node_modules/x"
printf 'a\\n' > "$S/src/a.py"; printf 'x\\n' > "$S/node_modules/x/i.js"
$B check --scope "$S" > /dev/null
$B exclude --scope "$S" --add node_modules > /dev/null
$B exclude --scope "$S" > /dev/null
printf 'b\\n' >> "$S/src/a.py"; printf 'new\\n' > "$S/src/b.py"
$B mark --scope "$S" > /dev/null
$B manifest --scope "$S" --id 2 > /dev/null
$B log --scope "$S" > /dev/null
$B diff --scope "$S" --since 1 --to 2 --all > /dev/null
$B prune --scope "$S" --keep-last 1 --dry-run > /dev/null
$B prune --scope "$S" --keep-last 1 --json > /dev/null
$B log --scope "$S" --json > /dev/null
$B exclude --scope "$S" --remove node_modules > /dev/null
$B help > /dev/null
$B help diff > /dev/null
''')
    eq(13, both_ways(c, script), 'calls compared')


# ---- the scope and the state ----

@test('WA-S1')
def scope_swapped_after_resolution_is_refused(c):
    write(f'{c.T}/proj/src/a', 'a\n')
    write(f'{c.T}/elsewhere/src/a', 'elsewhere\n')
    rc, _, err = wasm(['swap', '/t/proj', 'elsewhere', 'check', '--scope', '/t/proj/src'], {'/t': c.T},
                      {'BELAY_STATE_DIR': '/t/state'}, module=DRIVE_WASM)
    eq(3, rc, f'a component swapped for a link: {err.strip()}')
    check('changed during resolution' in err, err)
    check(not os.path.exists(f'{c.S}/scopes') or not any(
        os.listdir(os.path.join(f'{c.S}/scopes', d, 'checkpoints')) for d in os.listdir(f'{c.S}/scopes')),
        'a checkpoint was taken')
    # natively the same (test_cli's case, here through the same driver)
    check(os.path.islink(f'{c.T}/proj'), 'the swap was not made')
    os.remove(f'{c.T}/proj')
    os.rename(f'{c.T}/proj.aside', f'{c.T}/proj')
    rc, _, err = native(['swap', f'{c.T}/proj', 'elsewhere', 'check', '--scope', f'{c.T}/proj/src'], c.S, DRIVE)
    eq(3, rc, f'natively: {err.strip()}')


@test('WA-S1')
def scope_outside_every_preopen_is_refused(c):
    for scope in ('/', '/elsewhere/x', '/proj/../proj'):
        rc, out, err = c.w('check', '--scope', scope)
        eq(3, rc, f'check --scope {scope}')
        check(f'cannot resolve the scope {scope}' in err, err)
        eq('', out, 'stdout')


@test('WA-S1')
def scope_from_the_longest_preopen(c):
    empty = os.path.join(c.T, 'root')
    os.mkdir(empty)
    write(f'{c.P}/f', 'f\n')
    rc, _, err = c.w('check', '--scope', '/proj', dirs={'/': empty, '/proj': c.P, '/state': c.S})
    eq(0, rc, err.strip())
    header, entries, _, _ = c.manifest(1)
    eq(['/proj'], header['scopes'], 'scopes')
    check('f' in {e['path'] for e in entries}, 'the scope read is not /proj')
    key = hashlib.sha256(b'/proj').hexdigest()[:16]
    check(os.path.isdir(f'{c.S}/scopes/{key}'), 'the state is not keyed by the guest path')


@test('WA-S1', 'WA-H1')
def scope_under_a_preopen_of_one_component_or_slash(c):
    write(f'{c.P}/sub/f', 'f\n')
    for dirs, scope in (({'/work': c.P, '/state': c.S}, '/work'), ({'/work': c.P, '/state': c.S}, '/work/sub'),
                        ({'/': c.T}, f'/proj'), ({'/': c.T}, '/proj/sub')):
        env = {'BELAY_STATE_DIR': '/state'}
        rc, _, err = wasm(['check', '--scope', scope], dirs, env)
        eq(0, rc, f'{scope} under {sorted(dirs)}: {err.strip()}')
    for scope in ('/a/b', '/a/b/sub'):
        s2 = os.path.join(c.T, 'state-ab')
        os.makedirs(s2, exist_ok=True)
        rc, out, err = wasm(['check', '--scope', scope], {'/a/b': c.P, '/s': s2}, {'BELAY_STATE_DIR': '/s'})
        eq(3, rc, f'{scope} under a preopen /a/b')
        eq('', out, 'stdout')
        check(f'cannot resolve the scope {scope}' in err, err)
        eq([], os.listdir(s2), 'the state was written')


@test('WA-S2')
def no_ownership_checks(c):
    ww = os.path.join(c.T, 'ww')
    os.mkdir(ww)
    os.chmod(ww, 0o777)
    write(f'{c.P}/f', 'f\n')
    rc, _, err = native(['check', '--scope', c.P], f'{ww}/state')
    eq(3, rc, 'natively, a state below a directory others can write')
    check('writable by others' in err, err)
    rc, _, err = c.w('check', '--scope', '/proj', dirs={'/proj': c.P, '/ww': ww}, env={'BELAY_STATE_DIR': '/ww/state'})
    eq(0, rc, err.strip())


def trace_of(path):
    with open(path) as f:
        return [x.split() for x in f.read().splitlines()]


@test('WA-S3', 'DU-1', 'CH-7')
def durability_is_the_hosts(c):
    for i in range(5):
        write(f'{c.P}/d{i}/f', f'{i}\n')
    trace = os.path.join(c.T, 'trace')
    c.ok('check', '--scope', '/proj', opts=['--trace', trace])
    t = trace_of(trace)
    objects_dir = os.path.join(c.scope_dir(), 'objects')
    objects = {f'{s}/{n}' for s in os.listdir(objects_dir) for n in os.listdir(f'{objects_dir}/{s}')}
    check(objects, 'no object written')
    opened, synced_at = {}, {}
    for i, x in enumerate(t):
        if x[0] == 'path_open' and x[-1].isdigit():
            opened[int(x[-1])] = x[3]
            if x[3] == '..' or x[3].endswith('/..'):
                raise Fail(f'a directory\'s parent opened: {" ".join(x)}')
        elif x[0] == 'fd_sync' and opened.get(int(x[1])) in objects:
            synced_at.setdefault(opened[int(x[1])], i)
        elif x[0] == 'fd_close':
            opened.pop(int(x[1]), None)
    eq(sorted(objects), sorted(synced_at), 'objects fd_synced (DU-1: each)')
    made = lambda name: [i for i, x in enumerate(t) if x[0] == 'path_open' and int(x[2]) & 1 and name in x[3]]
    roots, metas = made('manifest.root.tmp'), made('meta.json')
    check(roots and metas, f'roots {roots}, metas {metas}')
    check(max(synced_at.values()) < min(roots) < min(metas),
          'CH-7: not the objects synced, then the root, then meta.json')


@test('WA-S4', "CH-11'", "WR-8'")
def no_lock(c):
    write(f'{c.P}/f', 'f\n')
    c.ok('check', '--scope', '/proj')
    write(f'{c.P}/f', 'g\n')
    c.ok('mark', '--scope', '/proj')
    c.ok('prune', '--scope', '/proj', '--keep-last', '1')
    check(os.path.isfile(os.path.join(c.scope_dir(), 'lock')), 'no lock file')
    out = c.ok('log', '--scope', '/proj')
    eq(1, len(out.splitlines()), 'checkpoints after prune')


@test('WA-S5', 'SC-M3a')
def index_bytes_and_racy_entries(c):
    """One manifest, a racy line in it: its index built by both builds is the
    same bytes, and by either the racy entry is not trusted (mark reads it
    again), the others are. Only a capture from events (a watch's) names racy
    paths, and a WASI build takes none (WA-C3): the manifest is a mark's, made
    one from events."""
    write(f'{c.P}/f', 'aaaa')
    write(f'{c.P}/g', 'gggg')
    c.ok('check', '--scope', '/proj')
    write(f'{c.P}/h', 'hhhh')
    c.ok('mark', '--scope', '/proj')
    lines = c.ok('manifest', '--scope', '/proj', '--id', '2').splitlines()
    trailer = json.loads(lines[-1])
    eq(0, trailer['racy'], 'racy')
    trailer['racy'] = 1
    lines[-1:] = ['{"racy":"f"}', json.dumps(trailer, separators=(',', ':'))]
    check('"basis":"walk"' in lines[0], lines[0])
    lines[0] = lines[0].replace('"basis":"walk"', '"basis":"events"')
    m = os.path.join(c.T, 'm')
    os.makedirs(f'{m}/native')
    os.makedirs(f'{m}/wasi')
    with open(f'{m}/manifest', 'w') as fh:
        fh.write('\n'.join(lines) + '\n')
    want = 'built 1\nf: distrusted\ng: trusted\nh: trusted\n'
    rc, out, err = run([DRIVE, 'index', f'{m}/manifest', f'{m}/native', '/proj', 'f', 'g', 'h'])
    eq(0, rc, f'native index: {err.strip()}')
    eq(want, out, 'native')
    rc, out, err = wasm(['index', '/m/manifest', '/m/wasi', '/proj', 'f', 'g', 'h'], {'/m': m}, module=DRIVE_WASM)
    eq(0, rc, f'WASI index: {err.strip()}')
    eq(want, out, 'WASI')
    a, b = sorted(os.listdir(f'{m}/native')), sorted(os.listdir(f'{m}/wasi'))
    eq(a, b, 'index files')
    check(any(x.endswith('.recs') for x in a), f'no index: {a}')
    for x in a:
        with open(f'{m}/native/{x}', 'rb') as p, open(f'{m}/wasi/{x}', 'rb') as q:
            check(p.read() == q.read(), f'{x}: the two builds\' bytes differ')


@test('WA-S5')
def every_shared_mapping_is_listed(c):
    want = set()
    with open(os.path.join(HERE, 'map-shared.txt')) as f:
        for line in f:
            if line.strip() and not line.startswith('#'):
                path, code, answer = line.rstrip('\n').split('\t')
                check(answer.strip(), f'{path}: no answer')
                want.add((path, code.strip()))
    have = set()
    for top, _, files in os.walk(os.path.join(ROOT, 'src')):
        if '/vendor' in top:
            continue
        for n in files:
            if n.endswith(('.c', '.h')):
                p = os.path.join(top, n)
                with open(p) as f:
                    for line in f:
                        if 'MAP_SHARED' in line:
                            have.add((os.path.relpath(p, ROOT), line.strip()))
    eq(sorted(want), sorted(have), 'MAP_SHARED in src/ (test/wasi/map-shared.txt)')


def tree(root, entries):
    """`entries` entries in all, the root included: 99 directories, then files."""
    n = 1
    dirs = [f'{root}/d{i:02}' for i in range(min(99, entries - 1))]
    for d in dirs:
        os.mkdir(d)
        n += 1
    i = 0
    while n < entries:
        with open(f'{dirs[i % len(dirs)]}/f{i:05}', 'w') as f:
            f.write(f'{i}\n')
        i += 1
        n += 1


@test('WA-S6', 'SC-M2')
def entry_cap(c):
    tree(c.P, CAP)
    out = c.ok('check', '--scope', '/proj', '--json')
    eq(CAP, json.loads(out)['entries'], 'entries')
    write(f'{c.P}/one-more', 'x\n')
    before = listing(c.S)
    for cmd in (['mark'], ['check'], ['diff', '--since', '1']):
        rc, out, err = c.w(*cmd, '--scope', '/proj')
        eq(3, rc, f'{cmd[0]} at {CAP + 1} entries: {err.strip()}')
        check(f'a WASI build captures at most {CAP} entries' in err, err)
        eq('', out, 'stdout')
        check(listing(c.S) == before, f'{cmd[0]}: the state changed')
    c.ok('exclude', '--scope', '/proj', '--add', 'd00')          # excluded: not an entry
    c.ok('mark', '--scope', '/proj')
    # a fresh state: no checkpoint
    # a fresh state: left as it was, the directories belay would have made included
    s2 = os.path.join(c.T, 'state2')
    os.mkdir(s2, 0o700)
    for root in ('/state', '/state/a/b'):
        rc, _, err = c.w('check', '--scope', '/proj', dirs={'/proj': c.P, '/state': s2}, env={'BELAY_STATE_DIR': root})
        eq(3, rc, err.strip())
        check(f'a WASI build captures at most {CAP} entries' in err, err)
        eq([], listing(s2), f'a fresh state at {root} after the refusal')


@test('WA-S7', "PR-7''")
def dry_run_listings_in_tmpdir(c):
    write(f'{c.P}/f', 'f\n')
    c.ok('check', '--scope', '/proj')
    write(f'{c.P}/f', 'g\n')
    c.ok('mark', '--scope', '/proj')
    before = listing(c.S)
    args = ('prune', '--scope', '/proj', '--keep-last', '1', '--dry-run')
    rc, out, err = c.w(*args)
    eq(4, rc, 'no /tmp preopened, no TMPDIR')
    check('cannot open /tmp for a temporary file' in err, err)
    tmp, x = os.path.join(c.T, 'tmp'), os.path.join(c.T, 'x')
    os.mkdir(tmp)
    os.mkdir(x)
    rc, out, err = c.w(*args, dirs=dict(c.dirs, **{'/tmp': tmp}))
    eq(0, rc, f'/tmp preopened: {err.strip()}')
    eq([], os.listdir(tmp), '/tmp after')
    rc, out, err = c.w(*args, dirs=dict(c.dirs, **{'/x': x}), env=dict(c.env, TMPDIR='/x'))
    eq(0, rc, f'TMPDIR=/x preopened: {err.strip()}')
    eq([], os.listdir(x), '$TMPDIR after')
    check(listing(c.S) == before, 'a dry run changed the state')


@test('WA-S8', 'CH-12')
def legacy_state_refused(c):
    write(f'{c.P}/f', 'one\n')
    for kind in ('check', 'mark', 'mark'):
        rc, _, err = native(['legacy', kind, '--scope', c.P], c.S, DRIVE)
        eq(0, rc, f'legacy {kind}: {err.strip()}')
        write(f'{c.P}/f', 'one\ntwo\n')
    cp = os.path.join(c.scope_dir(), 'checkpoints')
    check(os.path.isfile(f'{cp}/1/manifest.ndjson'), f'no legacy whole file: {sorted(os.listdir(cp + "/1"))}')
    check(os.path.isfile(f'{cp}/2/manifest.delta'), f'no legacy delta: {sorted(os.listdir(cp + "/2"))}')
    # a second state: one whole legacy checkpoint
    s2 = os.path.join(c.T, 'state2')
    rc, _, err = native(['legacy', 'check', '--scope', c.P], s2, DRIVE)
    eq(0, rc, err.strip())
    for state in (c.S, s2):
        before = listing(state)
        for args in (['check'], ['mark'], ['diff', '--since', '1'], ['log'], ['log', '--json'],
                     ['manifest', '--id', '1'], ['exclude', '--add', 'x'], ['exclude'],
                     ['prune', '--keep-last', '1'], ['prune', '--keep-last', '1', '--dry-run']):
            rc, out, err = wasm([args[0], '--scope', c.P] + args[1:], {'/': '/'},
                                {'BELAY_STATE_DIR': state, 'TMPDIR': c.T})
            eq(3, rc, f'{" ".join(args)} on legacy state: {err.strip()}')
            check('a WASI build reads chunk state only' in err, err)
            eq('', out, 'stdout')
            check(listing(state) == before, f'{" ".join(args)}: the state changed')


# ---- the commands ----

def refused(c, args, line):
    rc, out, err = c.w(*args)
    eq(3, rc, f'{" ".join(args)}: exit')
    eq('', out, f'{" ".join(args)}: stdout')
    check(line in err, f'{" ".join(args)}: no "{line}" in: {err.strip()}')
    check(os.listdir(c.S) == [], f'{" ".join(args)}: the state was written')


@test('WA-C2')
def baseline_and_verify_refused(c):
    refused(c, ['baseline', 'export', '--scope', '/proj', '--out', '/proj/b.json'], 'baseline export: not in a WASI build')
    refused(c, ['verify', '--scope', '/proj', '--baseline', '/proj/b.json', '--baseline-sha256', '0' * 64],
            'verify: not in a WASI build')


# The session of WA-C3's test: each call, and what the WASI build must print for it
# ('' nothing; None: compared with the native build's only).
RED = '\U0001f534'
WATCH_SESSION = [
    ('watch step --scope "$S" --session s1 --first-ok --begin c1', ''),
    ('watch mark --scope "$S" --session s1 --name m0', ''),
    ('printf \'def test_ok():\\n    assert False\\n\' > "$S/tests/test_app.py"', None),
    ('watch step --scope "$S" --session s1 --finish c1', 'belay: 1 change: tests/test_app.py modified\n'),
    ('watch step --scope "$S" --session s1 --begin c2', ''),
    ('printf \'def test_ok():\\n    assert True\\n\' > "$S/tests/test_app.py"', None),
    ('watch step --scope "$S" --session s1 --finish c2', f'belay: {RED} tests/test_app.py put back (as before step 1)\n'),
    ('watch step --scope "$S" --session s1 --begin c3', ''),
    ('touch "$S/tests/test_app.py"', None),
    ('watch step --scope "$S" --session s1 --finish c3', f'belay: {RED} tests/test_app.py touched (content as before)\n'),
    ('watch mark --scope "$S" --session s1 --name m1', ''),
    ('printf \'y = 2\\n\' >> "$S/app.py"', None),
    ('watch step --scope "$S" --session s1', 'belay: outside tool calls: 1 change: app.py modified\n'),
    ('watch summary --scope "$S" --session s1 --since m1', None),
    ('watch summary --scope "$S" --session s1 --since m0', None),
    ('watch close --scope "$S" --session s1 --all', ''),
    ('watch receipt --scope "$S"', None),
    ('watch receipt --scope "$S" --all', None),
    ('watch receipt --scope "$S" --max-lines 3', None),
    ('watch receipt --scope "$S" --path', None),
    ('watch patterns --scope "$S"', None),
    ('watch patterns --scope "$S" --entries', None),
]


@test('WA-C3', 'WA-C7')
def watch_session_both_ways(c):
    """A test file changed in one call and put back in the next, touched in a
    third, a change outside calls: natively and under WASI on one tree
    (test/wasi/both.sh), every call compared; the WASI build's lines exactly."""
    write(f'{c.P}/tests/test_app.py', 'def test_ok():\n    assert True\n')
    write(f'{c.P}/app.py', 'x = 1\n')
    script = os.path.join(c.T, 'session.sh')
    with open(script, 'w') as f:
        f.write(f'set -eu\nB={BOTH}\nS={c.P}\nexport BELAY_STATE_DIR={c.S}\n')
        for line, _ in WATCH_SESSION:
            f.write(f'$B {line} > /dev/null\n' if line.startswith('watch ') else line + '\n')
    calls = [want for line, want in WATCH_SESSION if line.startswith('watch ')]
    eq(len(calls), both_ways(c, script), 'calls compared')
    log = os.path.join(c.T, 'log')
    out = lambda k, side='wasi': open(f'{log}/{k:03d}.{side}.out', encoding='utf-8').read()
    for k, want in enumerate(calls):
        eq('0', open(f'{log}/{k:03d}.wasi.rc').read().strip(), f'call {k}: exit')
        if want is not None:
            eq(want, out(k), f'call {k} ({open(f"{log}/{k:03d}.args").read().split()[:2]}): its line')
    summary = out(calls.index(None) + 1)
    eq(f'belay: {RED} 2 flagged: tests/test_app.py put back (as before step 1); tests/test_app.py touched (content as before)\n'
       'belay: 4 changed since m0, 1 put back, 1 touched: 3 in 3 calls, 1 outside calls\n', summary, 'the summary since m0')
    receipt = out(calls.index(None) + 3)
    check(receipt.startswith('belay receipt  ' + c.P + '\n\nput back\n'
                             '  tests/test_app.py: changed at step 1, as at the start again at step 2\n'),
          f'the receipt:\n{receipt[:600]}')
    for head in ('session s1  step 1  call c1', 'session s1  step 2  call c2', 'session s1  step 3  call c3',
                 'session s1  step 4  outside tool calls'):
        check(head in receipt, f'no "{head}" in the receipt:\n{receipt[:2000]}')
    check('\n  tests/test_app.py touched (content as before)\n' in receipt, f'the receipt says no touched:\n{receipt}')


@test('WA-C7')
def watch_instance_ended_mid_step(c):
    """The host ends the instance during a step's capture: nothing printed, the
    host's exit; the next step says the previous did not finish and covers it."""
    write(f'{c.P}/a.txt', 'a\n')
    eq('', c.ok('watch', 'step', '--scope', '/proj', '--session', 's', '--first-ok'), 'the first step')
    with open(f'{c.P}/a.txt', 'a') as f:
        f.write('b\n')
    rc, out, _ = c.w('watch', 'step', '--scope', '/proj', '--session', 's', opts=['--stop-on-open', 'a.txt'])
    check(rc != 0, 'the ended instance exited 0')
    eq('', out, 'the ended step printed')
    eq(f'belay: {RED} the previous step did not finish\nbelay: outside tool calls: 1 change: a.txt modified\n',
       c.ok('watch', 'step', '--scope', '/proj', '--session', 's'), 'the next step')


@test('WA-C3', 'WA-C4')
def watch_deadline_and_system_refused(c):
    refused(c, ['watch', 'step', '--scope', '/proj', '--session', 's', '--deadline', '5'], '--deadline: not in a WASI build')
    refused(c, ['watch', 'close', '--scope', '/proj', '--session', 's', '--all', '--deadline', '5'],
            '--deadline: not in a WASI build')
    for args in (['watch', 'step', '--system', '--session', 's'], ['watch', 'start', '--system'],
                 ['watch', 'stop', '--system'], ['watch', 'receipt', '--system'], ['watch', 'patterns', '--system']):
        refused(c, args, '--system: not in a WASI build')
    refused(c, ['watch', 'step', '--system-root', '/proj', '--session', 's'], '--system-root: not in a WASI build')


@test('WA-C4')
def system_refused(c):
    for args in (['check', '--system'], ['mark', '--system'], ['diff', '--system', '--since', '1'], ['log', '--system'],
                 ['manifest', '--system', '--id', '1']):
        refused(c, args, '--system: not in a WASI build')
    for args in (['check', '--system-root', '/proj'], ['mark', '--system-root', '/proj'], ['log', '--system-root', '/proj'],
                 ['diff', '--system-root', '/proj', '--since', '1'], ['manifest', '--system-root', '/proj', '--id', '1']):
        refused(c, args, '--system-root: not in a WASI build')


@test('WA-C5')
def docker_refused(c):
    refused(c, ['check', '--docker', 'c1', '--scope', '/'], '--docker c1: the host reader is Linux only (host-reader H-C1)')


@test('WA-C6')
def hook_refused(c):
    refused(c, ['hook', 'claude-code', 'start', '--scope', '/proj'], 'hook: not in a WASI build')


@test('WA-C8')
def undo_refused_and_no_copies_kept(c):
    refused(c, ['undo', '--scope', '/proj'], 'undo: not in a WASI build')
    write(f'{c.P}/bin', 'x\0' * 40000)
    c.ok('watch', 'step', '--scope', '/proj', '--session', 's', '--first-ok')
    eq([], [d for d, _, _ in os.walk(c.S) if os.path.basename(d) == 'keep'], 'copies for undo')


# ---- the host ----

@test('WA-H3')
def host_without_file_times_refused(c):
    write(f'{c.P}/f', 'f\n')
    for cmd in (['check'], ['mark'], ['exclude', '--add', 'x']):
        rc, out, err = c.w(*cmd, '--scope', '/proj', opts=['--zero-times'])
        eq(3, rc, f'{cmd[0]} on a host with no file times: {err.strip()}')
        check('the WASI host reports no file times' in err, err)
        eq([], os.listdir(c.S), 'the state was written')


@test('WA-H4')
def object_replaced_by_a_link_refused(c):
    write(f'{c.P}/f', 'f\n')
    dirs, env = {'/': '/'}, {'BELAY_STATE_DIR': c.S}
    rc, _, err = wasm(['check', '--scope', c.P], dirs, env)
    eq(0, rc, err.strip())
    objects = os.path.join(c.scope_dir(), 'objects')
    shard = sorted(os.listdir(objects))[0]
    name = sorted(os.listdir(f'{objects}/{shard}'))[0]
    obj = f'{objects}/{shard}/{name}'
    shutil.copyfile(obj, f'{c.T}/copy')
    os.remove(obj)
    os.symlink(f'{c.T}/copy', obj)
    before = listing(c.S)
    n_rc, n_out, n_err = native(['manifest', '--scope', c.P, '--id', '1'], c.S)
    eq(4, n_rc, f'natively: {n_err.strip()}')
    check('not a file belay wrote' in n_err, n_err)
    rc, out, err = wasm(['manifest', '--scope', c.P, '--id', '1'], dirs, env)
    eq((n_rc, n_out, n_err), (rc, out, err), 'manifest of a state whose object is a link: native, then WASI')
    check(listing(c.S) == before, 'the state changed')


@test('WA-H4')
def link_swapped_in_at_the_walks_open(c):
    write(f'{c.P}/f', 'hello\n')
    os.link(f'{c.P}/f', f'{c.P}/f.hard')          # the link's target is the inode the walk lstat'ed
    rc, _, err = c.w('check', '--scope', '/proj', opts=['--swap-on-open', f'{c.P}/f=f.hard'])
    eq(0, rc, err.strip())
    check(os.path.islink(f'{c.P}/f'), 'the swap was not made')
    _, entries, _, _ = c.manifest(1)
    f = {e['path']: e for e in entries}['f']
    # natively the open fails ELOOP: the entry stays what lstat saw, its
    # content unreadable (capture.c: "ELOOP (swapped for a link)")
    eq('reg', f['type'], f'f: {f}')
    check(f.get('unreadable') is True, f'f not unreadable: {f}')
    check('sha256' not in f, f'f read through the link: {f}')


def account(want):
    """With BELAY_ACCOUNTING=<dir> and no test named on the command line, the tests
    that exist are exactly <dir>/tests/test_wasi.txt (as test/belay_test.h holds a C
    binary to its list). None of these tests skips: a skip would be a test that
    returns without checking, and there is none, so the skips list is empty and
    this runs no test under a skip profile. Returns True when the lists differ."""
    d = os.environ.get('BELAY_ACCOUNTING')
    if not d or want:
        return False
    with open(os.path.join(ROOT, d, 'tests', 'test_wasi.txt')) as f:
        listed = [l.strip() for l in f if l.strip() and not l.startswith('#')]
    have = [fn.__name__ for _, fn in TESTS]
    bad = False
    for name in sorted(set(have) - set(listed)):
        print(f'FAIL    accounting: {name} is not in tests/test_wasi.txt')
        bad = True
    for name in sorted(set(listed) - set(have)):
        print(f'FAIL    accounting: {name} is listed and does not exist')
        bad = True
    if len(have) != len(set(have)):
        print('FAIL    accounting: two tests of one name')
        bad = True
    return bad


def main(argv):
    want = set(argv)
    failed = ran = 0
    for rows, fn in TESTS:
        if want and not (want & set(rows)) and fn.__name__ not in want:
            continue
        c = Case()
        ran += 1
        try:
            fn(c)
            print(f'ok      {", ".join(rows)}: {fn.__name__}')
        except Fail as e:
            failed += 1
            print(f'FAIL    {", ".join(rows)}: {fn.__name__}: {e}')
        except Exception as e:      # noqa: BLE001 -- a test that cannot run fails
            failed += 1
            print(f'FAIL    {", ".join(rows)}: {fn.__name__}: {type(e).__name__}: {e}')
        finally:
            c.close()
        sys.stdout.flush()
    print(f'wasm-check: {ran - failed} of {ran} passed')
    bad = account(want)
    return 1 if failed or ran == 0 or bad else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
