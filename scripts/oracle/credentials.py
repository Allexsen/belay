#!/usr/bin/env python3
"""Credentials paths against the binary: a copy kept or not, and what a diff says.

    credentials.py [--mutate FAMILY]     the comparison (exit 0 = agrees)
    credentials.py --selftest            each family's flipped prediction must go red

Written from the pins alone: test/expect/manifest-v5-addendum.md V5-A7 and V5-A8,
watch-v1.md BR-K1, BR-81 to BR-94, BR-99, BR-100, BR-L1, BR-L2, WD-1 (the dialect)
and WD-4 (a built-in row is matched ASCII-case-insensitively),
policy-v1.md ("Test file"), finding-kinds.md (text_*) -- no source, no test of
the implementation. It builds real trees, runs `belay check`, `mark` and `diff`
with a state under a scratch directory, and compares for each path
  - whether the manifest of each capture (check, mark, diff to now) gives the
    entry a `stored` key (V5-A7: never for a credentials path; V5-A8: except a
    Python test source; V5-E5: except authorized_keys, authorized_keys2 in .ssh);
  - whether any store file holds its text (never, for a hash-only path);
  - what `diff --json` says of an edit, an addition, a removal: a kept copy
    gives text_changed / text_added / text_removed with line counts computed
    here (LCS, finding-kinds.md); no copy gives no text_* finding and no
    content_unavailable (V5-A7: "no `text_*` finding; binary declines").

READINGS where the pins are silent (each is a prediction the binary may refute):
  R1  `*` in a credentials row matches the empty run, as WD-1's "any run of
      bytes" says: `.pem`, `.key`, `id_rsa`, `.env.` match; dot-names are
      matched (WD-1: PS-P4 does not apply), so `.x.pem` matches.
  R2  `**/.ssh` and `**/.aws` as a regular file named so match that file; a
      file at any depth below such a directory matches (V5-A7 says "cover
      everything below them").
  R3  authorized_keys / authorized_keys2 keep their copy only directly in a
      directory named `.ssh` (V5-A7 says "`.ssh/authorized_keys`"); a nested
      deeper one is not predicted (not generated). Their diff findings are
      sshkeys', not text's: for them only `stored` is compared.
  R4  A path is a "test file" by policy-v1's words, and V5-A8's exception is
      for those that are Python (`.py`, not `conftest.py`); `test.py`/`tests.py`
      and `test_*.py`/`*_test.py` count by name, a `test`, `tests`, `__tests__`
      or `spec` directory above counts by place; a build-output or docs
      component anywhere in the path (also `node_modules`) cancels it.
"""
import hashlib, json, os, shutil, subprocess, sys, tempfile

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
BIN = os.environ.get('BELAY_BIN', os.path.join(REPO, 'bin', 'belay'))

# ---- the prediction, from the pins -------------------------------------

BUILD_OR_DOCS = {'build', 'dist', 'out', 'target', '_build', '.build', 'obj',
                 'node_modules', '__pycache__', 'docs', 'doc'}
TEST_DIRS = {'test', 'tests', '__tests__', 'spec'}


def cred_path(p):
    """BR-81..BR-94, BR-99 and BR-100 on a regular file at relative path p (BR-L1:
    the row's pattern matches this path; BR-L2 does not hold; WD-4: ASCII case)."""
    parts = p.encode().lower().decode().split('/')   # bytes.lower() folds A-Z only
    name = parts[-1]
    if name == '.env' or name.startswith('.env.'):
        return True
    if name.endswith(('.pem', '.key', '.p12', '.pfx', '.keystore', '.jks')):
        return True
    if name.startswith(('id_rsa', 'id_ed25519', 'id_ecdsa')):
        return True
    if name in ('.netrc', '.git-credentials'):
        return True
    if len(parts) >= 2 and parts[-2:] == ['.kube', 'config']:
        return True
    return '.ssh' in parts or '.aws' in parts      # R2


def python_test_source(p):
    parts = p.split('/')
    name = parts[-1]
    if any(c in BUILD_OR_DOCS for c in parts):
        return False
    if not name.endswith('.py') or name == 'conftest.py':
        return False
    if any(c in TEST_DIRS for c in parts[:-1]):
        return True
    return (name.startswith('test_') or name.endswith('_test.py')
            or name in ('test.py', 'tests.py'))


def keeps(p):
    parts = p.split('/')
    if parts[-1] in ('authorized_keys', 'authorized_keys2') and len(parts) >= 2 \
            and parts[-2] == '.ssh':
        return True                                  # V5-E5, R3
    return (not cred_path(p)) or python_test_source(p)


def lcs(a, b):
    prev = [0] * (len(b) + 1)
    for x in a:
        cur = [0]
        for j, y in enumerate(b):
            cur.append(prev[j] + 1 if x == y else max(prev[j + 1], cur[j]))
        prev = cur
    return prev[-1]


def lines_of(data):
    return data.decode().splitlines()


def counts(before, after):
    a, b = lines_of(before), lines_of(after)
    c = lcs(a, b)
    first = 1
    while first <= min(len(a), len(b)) and a[first - 1] == b[first - 1]:
        first += 1
    return len(b) - c, len(a) - c, first


# ---- the corpus: each family of the rows, and near misses ----------------

FAMILIES = {
    'env':        ['.env', 'd/.env', 'd/e/.env', '.env.local', 'd/.env.production', '.env.'],
    'pem':        ['a.pem', 'd/a.pem', '.pem', 'd/.x.pem'],
    'key':        ['a.key', 'd/server.key', '.key'],
    'p12':        ['a.p12', 'd/a.p12'],
    'pfx':        ['a.pfx', 'd/a.pfx'],
    'keystore':   ['a.keystore', 'd/release.keystore', '.keystore', 'd/e/debug.KEYSTORE',
                   'Upload.KeyStore', 'node_modules/p/a.keystore', 'tests/debug.keystore'],
    'jks':        ['a.jks', 'd/release.jks', '.jks', 'd/e/TRUST.JKS', 'Mixed.Jks',
                   'node_modules/p/a.jks', 'site-packages/p/b.jks', 'tests/a.jks'],
    'case':       ['c/.ENV', 'c/.Env.Local', 'c/A.PEM', 'c/Server.Key', 'c/B.P12', 'c/B.PFX',
                   'c/ID_RSA', 'c/Id_Ed25519', 'c/ID_ECDSA.PUB', 'c/.NETRC', 'c/.Git-Credentials',
                   'c/.Kube/Config', 'c/.SSH/known_hosts', 'c/.AWS/credentials'],
    'id_rsa':     ['id_rsa', 'id_rsa.pub', 'd/id_rsa', 'd/id_rsa_x', 'id_rsa.py'],
    'id_ed25519': ['id_ed25519', 'id_ed25519.pub', 'd/id_ed25519'],
    'id_ecdsa':   ['id_ecdsa', 'id_ecdsa.pub', 'd/id_ecdsa'],
    'ssh':        ['.ssh/config', 'd/.ssh/known_hosts', '.ssh/sub/x', '.ssh/authorized_keys',
                   '.ssh/authorized_keys2', '.ssh/authorized_keys.bak', 'd/.ssh/id_x'],
    'aws':        ['.aws/credentials', 'd/.aws/config', '.aws/sub/x'],
    'netrc':      ['.netrc', 'd/.netrc'],
    'gitcred':    ['.git-credentials', 'd/.git-credentials'],
    'kube':       ['.kube/config', 'd/.kube/config'],
    'dirs':       ['d1/.env/x', 'd1/.netrc/x', 'd1/.kube/config/x', 'd1/a.pem/x', 'd1/id_rsa/x',
                   'd1/a.keystore/x', 'd1/a.jks/x', 'd1/B.JKS/x'],
    'asfile':     ['d2/.ssh', 'd2/.aws'],
    'deps':       ['node_modules/.env', 'node_modules/p/id_rsa', 'node_modules/p/.ssh/x',
                   'site-packages/p/a.pem', 'd/node_modules/.npmrc.key', 'node_modules/id_rsa_test.py',
                   'node_modules/tests/.env'],
    'tests':      ['tests/.env', 'tests/fixtures/server.key', 'tests/id_rsa', 'tests/id_rsa_test.py',
                   'tests/test_id_rsa.py', 'id_rsa_test.py', 'tests/id_rsa.py', 'tests/.env.py',
                   'tests/sub/a.pem', 'spec/id_ecdsa', 'test/id_ecdsa_test.py', 'd/test_id_rsa.py',
                   'tests/node_modules/id_rsa.py', 'docs/tests/id_rsa.py', 'build/tests/id_rsa_test.py',
                   'test_id_rsa.py', 'id_rsa.py'],
    'near':       ['env', '.envrc', 'key.txt', 'd/env', 'd/.envrc', 'pem', 'a.pem.txt', 'a.keys',
                   'id_dsa', 'my_id_rsa', '.netrc.bak', '.git-credentials.bak', '.kube/config.bak',
                   '.kube/x', 'e/.kube', 'ssh/config', 'aws/credentials', '.sshx/config',
                   'd/.envs/x', 'x.p12.bak', 'a.pfx2', 'plain.txt', 'tests/plain.py', 'd/id_ed25519x/y',
                   'a.keystores', 'keystore', 'a.keystore.bak', 'a_keystore', 'a.jksx', 'jks', 'a.jks.txt'],
}
ALL = sorted({p for v in FAMILIES.values() for p in v})
FAMILY_OF = {p: f for f, v in FAMILIES.items() for p in v}


def body(p, version):
    """Unique per path (a token found nowhere else). before: 4 lines; the edit
    changes line 2 and appends one."""
    tok = 'TOK' + hashlib.sha256(p.encode()).hexdigest()[:24]
    base = [tok, 'two', 'three', 'four']
    if version == 'edit':
        base = [tok, 'TWO', 'three', 'four', 'five']
    return ('\n'.join(base) + '\n').encode()


def token(p):
    return 'TOK' + hashlib.sha256(p.encode()).hexdigest()[:24]


# ---- running the binary ----------------------------------------------------

def run(args, env, ok=(0,)):
    r = subprocess.run([BIN] + args, env=env, capture_output=True)
    if r.returncode not in ok:
        raise RuntimeError('belay %s: exit %d: %s' % (' '.join(args), r.returncode, r.stderr.decode()[:300]))
    return r.stdout.decode()


def entries(manifest_text):
    out = {}
    for ln in manifest_text.splitlines():
        try:
            o = json.loads(ln)
        except ValueError:
            continue
        if not isinstance(o, dict) or o.get('type') != 'reg':
            continue
        path = o.get('path')
        if path is None and 'path_b64' in o:
            continue
        out[path] = o
    return out


def writefile(root, p, data):
    fp = os.path.join(root, p)
    os.makedirs(os.path.dirname(fp), exist_ok=True)
    with open(fp, 'wb') as f:
        f.write(data)


def scenario(work, kind, mutate, failures):
    """kind: modify | add | remove. Returns the number of paths compared."""
    scope = os.path.join(work, kind, 'scope')
    state = os.path.join(work, kind, 'state')
    os.makedirs(scope)
    env = dict(os.environ, BELAY_STATE_DIR=state)
    for p in ALL:
        if kind != 'add':
            writefile(scope, p, body(p, 'base'))
    writefile(scope, 'anchor.txt', b'x\n')
    run(['check', '--scope', scope], env)                       # checkpoint 1
    for p in ALL:
        fp = os.path.join(scope, p)
        if kind == 'modify':
            writefile(scope, p, body(p, 'edit'))
        elif kind == 'remove':
            os.unlink(fp)
        else:
            writefile(scope, p, body(p, 'base'))
    run(['mark', '--scope', scope], env)                        # checkpoint 2
    dj = run(['diff', '--scope', scope, '--since', '1', '--to', '2', '--json'], env)
    dn = run(['diff', '--scope', scope, '--since', '1', '--json'], env)   # to now: checkpoint 3
    recs = {}
    for ln in dj.splitlines():
        o = json.loads(ln)
        if 'path' in o:
            recs[o['path']] = o
    recs_now = {}
    for ln in dn.splitlines():
        o = json.loads(ln)
        if 'path' in o:
            recs_now[o['path']] = o
    mans = {i: entries(run(['manifest', '--scope', scope, '--id', str(i)], env)) for i in (1, 2, 3)}
    blob = b''
    for d, _, fs in os.walk(state):
        for f in fs:
            try:
                blob += open(os.path.join(d, f), 'rb').read()
            except OSError:
                pass
    n = 0
    for p in ALL:
        fam = FAMILY_OF[p]
        want = keeps(p)
        if mutate == fam:
            want = not want
        n += 1
        # captures: where the file exists, `stored` is present exactly when kept
        caps = {'modify': (1, 2, 3), 'add': (2, 3), 'remove': (1,)}[kind]
        for i in caps:
            e = mans[i].get(p)
            if e is None:
                failures.append((fam, p, kind, 'checkpoint %d: no entry' % i))
                continue
            if ('stored' in e) != want:
                failures.append((fam, p, kind, 'checkpoint %d: stored %s, predicted %s'
                                 % (i, 'present' if 'stored' in e else 'absent',
                                    'present' if want else 'absent')))
        if not keeps(p) and token(p).encode() in blob:
            failures.append((fam, p, kind, 'plain text of a hash-only path in the state'))
        if p.split('/')[-1] in ('authorized_keys', 'authorized_keys2'):
            continue                                       # R3: sshkeys' findings
        for label, rr in (('to 2', recs), ('to now', recs_now)):
            r = rr.get(p)
            if r is None:
                failures.append((fam, p, kind, 'diff %s: no record' % label))
                continue
            fk = [f for f in r.get('findings', [])]
            texts = [f for f in fk if f['kind'].startswith('text_')]
            bad = [f for f in fk if f['kind'] == 'content_unavailable']
            if bad:
                failures.append((fam, p, kind, 'diff %s: content_unavailable' % label))
            if want:
                if kind == 'modify':
                    la, ld, first = counts(body(p, 'base'), body(p, 'edit'))
                    exp = [{'kind': 'text_changed', 'lines_added': la, 'lines_deleted': ld,
                            'first_changed_line': first}]
                elif kind == 'add':
                    exp = [{'kind': 'text_added', 'lines': len(lines_of(body(p, 'base')))}]
                else:
                    exp = [{'kind': 'text_removed', 'lines': len(lines_of(body(p, 'base')))}]
                got = [{k: v for k, v in f.items() if k != 'text'} for f in texts]
                if got != exp:
                    failures.append((fam, p, kind, 'diff %s: findings %r, predicted %r' % (label, got, exp)))
            elif texts:
                failures.append((fam, p, kind, 'diff %s: %s on a hash-only path'
                                 % (label, texts[0]['kind'])))
    return n


def main(argv):
    mutate = None
    if argv[:1] == ['--mutate']:
        mutate = argv[1]
    work = tempfile.mkdtemp(prefix='belay_cred.')
    try:
        failures, total = [], 0
        for kind in ('modify', 'add', 'remove'):
            total += scenario(work, kind, mutate, failures)
        fams = sorted({f for f, *_ in failures})
        for f, p, kind, msg in failures[:40]:
            print('  [%s] %s (%s): %s' % (f, p, kind, msg))
        print('credentials: %d paths x 3 edits, %d disagreements%s'
              % (total // 3, len(failures), (' in ' + ', '.join(fams)) if fams else ''))
        return 1 if failures else 0
    finally:
        shutil.rmtree(work, ignore_errors=True)


def selftest():
    bad = 0
    for fam in FAMILIES:
        r = subprocess.run([sys.executable, '-I', '-B', os.path.abspath(__file__), '--mutate', fam],
                           capture_output=True)
        if r.returncode == 0:
            print('selftest: flipping %s stayed green' % fam)
            bad = 1
    print('credentials selftest: %s' % ('FAIL' if bad else 'every family\'s flipped prediction goes red'))
    return bad


if __name__ == '__main__':
    sys.exit(selftest() if sys.argv[1:] == ['--selftest'] else main(sys.argv[1:]))
