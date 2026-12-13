#!/usr/bin/env python3
"""The chunk model's runs over a WASI build of belay:

    python3 -I -B scripts/chunk-model/run_wasi.py NODE DRIVE_WASM BELAY_WASM [NATIVE_BELAY]

The model (independent.py, sweep.py) and its runs (run.py) are not changed: this file runs
them with belay.wasm, and drive.c built for wasm32-wasip1, in the place of the native binaries,
each under Node's node:wasi through wasi.mjs (a host as test/expect/platform-wasi.md WA-H1 asks:
`/` preopened at the host's `/`, the state's directory and $TMPDIR at themselves). What differs
from run.py is only where platform-wasi.md says a WASI build differs; each such expectation is
taken from the pin's text and cites its row:

  WA-S6  /usr/share (68,128 entries here) is over the cap: its capture is refused (exit 3, "a WASI
         build captures at most 20000 entries", the state unchanged). Its manifest, which run.py
         feeds the encoder (the 65,536 racy lines case), is then the native binary's (NATIVE_BELAY,
         when given): the input is native, the encoder that writes and the model that reads are not.
         The cap itself: 20,000 entries captured, 20,001 refused, the state unchanged.
  WA-C4  `--system-root` is refused (exit 3, "--system-root: not in a WASI build"); run.py's tree
         of 12 homes is then captured by NATIVE_BELAY for the encoder only, and the sweep's two
         --system-root states are replaced by the refusal.
  WA-C3  `watch` is refused (exit 3, "watch: not in a WASI build"); the sweep's watch states are
         replaced by the refusal.
  WA-S8  a state holding a legacy checkpoint is refused by every command (exit 3, "a WASI build
         reads chunk state only", the state unchanged); the sweep's legacy states (the converted
         ones and the credentials state written as legacy) and CH-18's legacy copies are replaced
         by that refusal. CH-17 (taking against a capture that takes nothing) runs as natively.
  WA-R1  every entry's mode is its type's bits alone (& 07777 is 0), uid and gid 0; a chmod of a
         file and of a directory gives one record, the file's, metadata_only of ctime_ns, and
         dir_timestamps_only 1; no mode, permission or owner named.
  WA-R2  no entry carries iflags, xattrs, xattrs_sha256, caps or xattrs_unknown, links included;
         an unchanged scope diffs to no record.
  WA-R3  no entry carries writer_open; on a `check` every regular file hashed counts in the
         trailer's unguarded; the receipt after check, edit, `diff --since 1` prints
         "hashed with no check for a concurrent writer: N before, M after" with the trailers' counts.
  WA-R4  a mount root is decided by dev alone: an entry whose dev differs from the scope root's is
         `mount`, nothing below it; the trailer's `mounts` counts them (CM_WASI_MOUNT_SCOPE, default
         /mnt, read only: when nothing below it is on another filesystem, not verified).
  WA-H4  an object of objects/ replaced by a link to a copy of its bytes: `manifest` refused as
         natively (exit 4, "not a file belay wrote"), the state unchanged. (run.py's own mutant "an
         object that is a symbolic link" asks the same of drive.wasm's reader.) The walk's swap of a
         file for a link at its open needs a hook in the host: not run here.

Besides run.py's checks of the encoder's objects (drive.wasm), the model also verifies the stores
the WASI binary itself writes (`check`, then independent.py on checkpoints/1/manifest.root against
`belay manifest --id 1`). Exit 0 when every check holds.
"""
import json
import os
import random
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import run as R  # noqa: E402
import sweep as SW  # noqa: E402

WASI_MJS = os.path.join(HERE, "wasi.mjs")
NATIVE = None          # NATIVE_BELAY, or None
NATIVE_MAKE_SCOPES = R.make_scopes

# ---- what platform-wasi.md says, as the runner holds the output to it ----------------------------
TYPE_BITS = {"reg": 0o100000, "dir": 0o040000, "lnk": 0o120000}           # WA-R1
NO_KEYS = ("iflags", "xattrs", "xattrs_sha256", "caps", "xattrs_unknown")  # WA-R2
CAP = 20000                                                                # WA-S6
CAP_LINE = "a WASI build captures at most 20000 entries"                   # WA-S6
LEGACY_LINE = "a WASI build reads chunk state only"                        # WA-S8
WATCH_LINE = "watch: not in a WASI build"                                  # WA-C3
SYSROOT_LINE = "--system-root: not in a WASI build"                        # WA-C4
SYSTEM_LINE = "--system: not in a WASI build"                              # WA-C4
UNGUARDED_RE = re.compile(r"hashed with no check for a concurrent writer: (\d+) before, (\d+) after")  # WA-R3


def shim(path, node, wasm):
    with open(path, "w") as f:
        f.write("#!/bin/sh\nexec '%s' --no-warnings '%s' '%s' \"$@\"\n" % (node, WASI_MJS, wasm))
    os.chmod(path, 0o755)
    return path


def say(s=""):
    R.say(s)


def result(ok, text):
    R.results.append((ok, text))
    say(text)


def sh(cmd, env, check=True, timeout=None):
    e = dict(os.environ)
    e.update(env)
    r = subprocess.run(cmd, env=e, capture_output=True, timeout=timeout)
    if check and r.returncode != 0:
        raise RuntimeError("%s -> %d: %s" % (" ".join(cmd), r.returncode, r.stderr.decode(errors="replace")[:300]))
    return r


def lines_of(data):
    out = []
    for ln in data.splitlines():
        if ln.strip():
            out.append(json.loads(ln))
    return out


def manifest_checks(label, data):
    """WA-R1, WA-R2, WA-R3 on one manifest's bytes: a list of violations."""
    ls = lines_of(data)
    head, entries, trailer = ls[0], ls[1:-1], ls[-1]
    v = []
    hashed = 0
    for e in entries:
        p = e.get("path", e.get("path_b64"))
        mode = e.get("mode", 0)
        if mode & 0o7777:
            v.append("WA-R1 %s: mode %o carries permission bits" % (p, mode))
        if e.get("type") in TYPE_BITS and mode != TYPE_BITS[e["type"]]:
            v.append("WA-R1 %s: mode %d is not the %s type's bits %d" % (p, mode, e["type"], TYPE_BITS[e["type"]]))
        if e.get("uid", 0) != 0 or e.get("gid", 0) != 0:
            v.append("WA-R1 %s: uid %s gid %s" % (p, e.get("uid"), e.get("gid")))
        for k in NO_KEYS:
            if k in e:
                v.append("WA-R2 %s (%s): carries %s" % (p, e.get("type"), k))
        if "writer_open" in e:
            v.append("WA-R3 %s: carries writer_open" % p)
        if e.get("type") == "reg" and "sha256" in e:
            hashed += 1
    if trailer.get("writer_open", 0) != 0:
        v.append("WA-R3 trailer writer_open %s" % trailer.get("writer_open"))
    if trailer.get("read_all") == "check" and trailer.get("unguarded") != hashed:
        v.append("WA-R3 trailer unguarded %s, regular files hashed %d (a `check` hashes every one)" % (trailer.get("unguarded"), hashed))
    return v, len(entries), hashed, head, trailer


def refused(label, belay, args, env, line, state=None, code=3, unchanged=False, timeout=600):
    """A refusal the pin states: exit `code`, the line, and (when the pin says so) the state unchanged."""
    before = SW.tree_sig(state, with_tmp=True) if state and os.path.isdir(state) else None
    r = sh([belay] + args, env, check=False, timeout=timeout)
    text = (r.stdout + r.stderr).decode(errors="replace")
    bad = []
    if r.returncode != code:
        bad.append("exit %d, pin %d" % (r.returncode, code))
    if line not in text:
        bad.append("no line '%s' (got: %s)" % (line, text.strip()[:160]))
    if unchanged and before is not None:
        after = SW.tree_sig(state, with_tmp=True)
        if after != before:
            new_ = sorted(str(x[0]) for x in set(after) - set(before))
            gone = sorted(str(x[0]) for x in set(before) - set(after))
            bad.append("the state changed: new %s%s" % (new_[:6], (", gone or changed %s" % gone[:4]) if gone else ""))
    result(not bad, "  %-52s %s%s" % (label, "refused as the pin says" if not bad else "DISAGREES", ("  " + "; ".join(bad)) if bad else ""))
    return not bad


def verify_own_store(label, belay, state, scope, cid=1):
    """The model on the store the WASI binary wrote: checkpoint `cid` against `belay manifest --id`."""
    env = {"BELAY_STATE_DIR": state}
    man = sh([belay, "manifest", "--scope", scope, "--id", str(cid)], env).stdout
    mp = os.path.join(os.path.dirname(state), "%s-%d.ndjson" % (label, cid))
    open(mp, "wb").write(man)
    sd = SW.scope_dir(state)
    rc, out, viol, stats = R.model(sd, "checkpoints/%d/manifest.root" % cid, mp, env=R.CIMPL)
    ok = rc == 0 and not viol and stats.get("rebuild") == "equal"
    result(ok, "  %-14s the WASI binary's own store, checkpoint %d: %s entries, %s objects read, rebuild=%s, exit %d%s" % (
        label, cid, stats.get("entries", "?"), stats.get("objects_read", "?"), stats.get("rebuild", "?"), rc,
        ("  " + "; ".join(viol[:3])) if viol else ""))
    return man


def count_entries(top):
    n = 1
    for r, ds, fs in os.walk(top):
        n += len(ds) + len(fs)
    return n


# ---- the scopes of run.py, as a WASI build can capture them ---------------------------------------

def make_scopes_wasi(work, belay, share):
    sc = os.path.join(work, "scopes")
    os.makedirs(sc, exist_ok=True)
    log = os.path.join(work, "log.txt")
    man = {}
    names = [("doc", "/usr/share/doc")] + ([("share", "/usr/share")] if share else [])
    for nm, src in names:
        dst = os.path.join(sc, nm)
        if not os.path.exists(dst):
            R.run(["cp", "-a", src, dst], log=log, check=False)
        state = os.path.join(work, "state-" + nm)
        shutil.rmtree(state, ignore_errors=True)
        os.makedirs(state, mode=0o700)
        env = {"BELAY_STATE_DIR": state}
        out = os.path.join(work, "in", nm + ".ndjson")
        n = count_entries(dst)
        if n > CAP:
            refused("WA-S6 %s (%d entries) captured" % (nm, n), belay, ["check", "--scope", dst], env, CAP_LINE,
                    state=state, unchanged=True)
            if NATIVE:
                st_n = os.path.join(work, "state-native-" + nm)
                os.makedirs(st_n, mode=0o700, exist_ok=True)
                R.run([NATIVE, "check", "--scope", dst], env={"BELAY_STATE_DIR": st_n}, log=log)
                r = R.run([NATIVE, "manifest", "--scope", dst, "--id", "1"], env={"BELAY_STATE_DIR": st_n}, log=log)
                open(out, "wb").write(r.stdout)
                man[nm] = out
                say("  %-14s the encoder's input is the native binary's manifest (WA-S6)" % nm)
            continue
        R.run([belay, "check", "--scope", dst], env=env, log=log)
        data = verify_own_store(nm, belay, state, dst)
        open(out, "wb").write(data)
        man[nm] = out
        v, ne, nh, _, tr = manifest_checks(nm, data)
        result(not v, "  %-14s WA-R1/R2/R3 on the manifest: %d entries, %d hashed, unguarded %s%s" % (
            nm, ne, nh, tr.get("unguarded"), ("  " + "; ".join(v[:4])) if v else ""))
    # run.py's machine in small: refused (WA-C4); the encoder's input then the native binary's
    root = os.path.join(work, "sysroot")
    os.makedirs(os.path.join(root, "etc"), exist_ok=True)
    open(os.path.join(root, "etc", "passwd"), "w").write("root:x:0:0:root:/root:/bin/sh\n")
    st2 = os.path.join(work, "state-sys")
    shutil.rmtree(st2, ignore_errors=True)
    os.makedirs(st2, mode=0o700)
    refused("WA-C4 check --system-root", belay, ["check", "--system-root", root], {"BELAY_STATE_DIR": st2}, SYSROOT_LINE)
    refused("WA-C4 manifest --system-root", belay, ["manifest", "--system-root", root, "--id", "1"], {"BELAY_STATE_DIR": st2}, SYSROOT_LINE)
    refused("WA-C4 check --system", belay, ["check", "--system"], {"BELAY_STATE_DIR": st2}, SYSTEM_LINE)
    if NATIVE:
        shutil.rmtree(root, ignore_errors=True)
        m2 = NATIVE_MAKE_SCOPES(os.path.join(work, "native-sys"), NATIVE, False)
        if "sys12" in m2:
            man["sys12"] = m2["sys12"]
            say("  %-14s the encoder's input is the native binary's --system-root manifest (WA-C4)" % "sys12")
    pin_checks(work, belay)
    return man


# ---- platform-wasi.md's rows on a capture, from the pin's text -------------------------------------

def fresh(work, name):
    base = os.path.join(work, "pin", name)
    shutil.rmtree(base, ignore_errors=True)
    scope, state = os.path.join(base, "scope"), os.path.join(base, "state")
    os.makedirs(scope)
    os.makedirs(state, mode=0o700)
    return scope, state, {"BELAY_STATE_DIR": state}


def pin_checks(work, belay):
    say("\n== platform-wasi.md on the WASI binary's own captures ==")
    # WA-R2: a regular file, a directory, links (to a file, to a directory, dangling, absolute)
    scope, state, env = fresh(work, "r2")
    os.makedirs(os.path.join(scope, "d"))
    open(os.path.join(scope, "f"), "w").write("f\n")
    open(os.path.join(scope, "d", "g"), "w").write("g\n")
    os.symlink("f", os.path.join(scope, "lf"))
    os.symlink("d", os.path.join(scope, "ld"))
    os.symlink("nowhere", os.path.join(scope, "ln"))
    os.symlink("/etc", os.path.join(scope, "la"))
    sh([belay, "check", "--scope", scope], env)
    data = verify_own_store("r2", belay, state, scope)
    v, ne, nh, _, tr = manifest_checks("r2", data)
    result(not v, "  WA-R1/R2/R3 a file, a directory, four links: %d entries, none carries %s, unguarded %s%s" % (
        ne, "/".join(NO_KEYS), tr.get("unguarded"), ("  " + "; ".join(v)) if v else ""))
    sh([belay, "check", "--scope", scope], env)
    d = sh([belay, "diff", "--scope", scope, "--since", "1", "--to", "2", "--json"], env, check=False)
    recs = [x for x in lines_of(d.stdout) if "path" in x or "path_b64" in x]
    result(d.returncode == 0 and not recs, "  WA-R2 two captures of it, unchanged: diff exit %d, %d records%s" % (
        d.returncode, len(recs), ("  " + json.dumps(recs[:2])) if recs else ""))

    # WA-H4: an object of objects/ replaced by a link to a copy of its bytes: `manifest` refused as
    # natively (exit 4, "not a file belay wrote"), the state unchanged
    sd = SW.scope_dir(state)
    obj = sorted(SW.listing(sd, "objects"))[0]
    op = os.path.join(sd, "objects", obj[:2], obj[2:])
    cp = os.path.join(os.path.dirname(state), "object-copy")
    shutil.copyfile(op, cp)
    os.unlink(op)
    os.symlink(cp, op)
    refused("WA-H4 an object that is a link to its bytes: manifest", belay, ["manifest", "--scope", scope, "--id", "1"], env,
            "not a file belay wrote", state=state, code=4, unchanged=True)
    os.unlink(op)
    shutil.copyfile(cp, op)

    # WA-R1: chmod of a file and of a directory between two captures (host side)
    scope, state, env = fresh(work, "r1")
    os.makedirs(os.path.join(scope, "d"))
    open(os.path.join(scope, "d", "child"), "w").write("c\n")
    open(os.path.join(scope, "tool"), "w").write("#!/bin/sh\n")
    os.chmod(os.path.join(scope, "tool"), 0o644)
    sh([belay, "check", "--scope", scope], env)
    time.sleep(0.02)
    os.chmod(os.path.join(scope, "tool"), 0o4755)
    os.chmod(os.path.join(scope, "d"), 0o700)
    sh([belay, "mark", "--scope", scope], env)
    d = sh([belay, "diff", "--scope", scope, "--since", "1", "--to", "2", "--json"], env, check=False)
    ls = lines_of(d.stdout)
    recs = [x for x in ls if "outcome" in x]
    tr = ls[-1] if ls else {}
    want = [{"path": "tool", "outcome": "metadata_only", "changed": ["ctime_ns"]}]
    got = [{k: x.get(k) for k in ("path", "outcome", "changed")} for x in recs]
    t = sh([belay, "diff", "--scope", scope, "--since", "1", "--to", "2"], env, check=False)
    txt = (t.stdout + t.stderr).decode(errors="replace")
    named = [w for w in ("mode", "permission", "owner", "setuid", "uid", "gid") if w in txt.lower()]
    named_json = [w for w in ("mode", "uid", "gid") if any(w in (x.get("changed") or []) for x in recs)]
    ok = got == want and tr.get("dir_timestamps_only") == 1 and not named and not named_json
    result(ok, "  WA-R1 chmod 4755 of a file and 700 of a directory: records %s, dir_timestamps_only %s; the receipt names %s" % (
        json.dumps(got), tr.get("dir_timestamps_only"), named or "no mode, permission or owner"))
    for i in (1, 2):
        v, *_ = manifest_checks("r1", sh([belay, "manifest", "--scope", scope, "--id", str(i)], env).stdout)
        result(not v, "  WA-R1 checkpoint %d of it: every mode & 07777 is 0, uid and gid 0%s" % (i, ("  " + "; ".join(v[:3])) if v else ""))

    # WA-R3: check, edit, diff --since 1: the line, with the counts the manifests' trailers give
    scope, state, env = fresh(work, "r3")
    open(os.path.join(scope, "a"), "w").write("a\n")
    open(os.path.join(scope, "b"), "w").write("b\n")
    sh([belay, "check", "--scope", scope], env)
    time.sleep(0.02)
    open(os.path.join(scope, "a"), "w").write("a, edited\n")
    t = sh([belay, "diff", "--scope", scope, "--since", "1"], env, check=False)
    txt = (t.stdout + t.stderr).decode(errors="replace")
    m = UNGUARDED_RE.search(txt)
    ids = sorted(c["id"] for c in SW.log_json(belay, state, scope))
    tr1 = lines_of(sh([belay, "manifest", "--scope", scope, "--id", "1"], env).stdout)[-1]
    want_before = tr1.get("unguarded")
    want_after = None
    if len(ids) > 1:
        want_after = lines_of(sh([belay, "manifest", "--scope", scope, "--id", str(ids[-1])], env).stdout)[-1].get("unguarded")
    ok = bool(m) and int(m.group(1)) == want_before and (want_after is None or int(m.group(2)) == want_after)
    result(ok, "  WA-R3 check, edit, diff --since 1: %s; trailers: before %s, after %s%s" % (
        ("'%s'" % m.group(0)) if m else "NO such line", want_before,
        want_after if want_after is not None else "(no checkpoint written)", "" if want_after is not None else "  (after: not verified)"))

    # WA-S6: 20,000 entries captured, 20,001 refused, the state unchanged
    scope, state, env = fresh(work, "s6")
    for k in range(CAP - 1):
        open(os.path.join(scope, "f%05d" % k), "w").write("%d\n" % k)
    r = sh([belay, "check", "--scope", scope], env, check=False, timeout=900)
    result(r.returncode == 0, "  WA-S6 a flat scope of %d entries: check exit %d %s" % (
        count_entries(scope), r.returncode, r.stderr.decode(errors="replace").strip()[:120]))
    if r.returncode == 0:
        verify_own_store("s6-20000", belay, state, scope)
    open(os.path.join(scope, "one-more"), "w").write("x\n")
    refused("WA-S6 the same, %d entries: mark" % count_entries(scope), belay, ["mark", "--scope", scope], env,
            CAP_LINE, state=state, unchanged=True, timeout=900)
    scope2, state2, env2 = fresh(work, "s6b")
    os.rmdir(scope2)
    shutil.copytree(scope, scope2)
    refused("WA-S6 a fresh state, %d entries: check" % count_entries(scope2), belay, ["check", "--scope", scope2], env2,
            CAP_LINE, state=state2, unchanged=True, timeout=900)
    shutil.rmtree(os.path.dirname(scope), ignore_errors=True)
    shutil.rmtree(os.path.dirname(scope2), ignore_errors=True)

    # WA-R4: a mount root decided by dev alone (read only; the state is ours)
    mscope = os.environ.get("CM_WASI_MOUNT_SCOPE", "/mnt")
    if not os.path.isdir(mscope):
        result(True, "  WA-R4 not verified: %s is not a directory" % mscope)
        return
    rdev = os.lstat(mscope).st_dev
    expect, mounts = set(), set()
    for r_, ds, fs in os.walk(mscope):
        keep = []
        for nm in ds + fs:
            p = os.path.join(r_, nm)
            rel = os.path.relpath(p, mscope)
            expect.add(rel)
            st = os.lstat(p)
            if stat.S_ISDIR(st.st_mode) and st.st_dev != rdev:
                mounts.add(rel)
            elif stat.S_ISDIR(st.st_mode) and nm in ds:
                keep.append(nm)
        ds[:] = [d_ for d_ in ds if d_ in keep]
        if len(expect) > 2000:
            break
    if not mounts or len(expect) > 2000:
        result(True, "  WA-R4 not verified: %s has %s" % (mscope, "no mount root below it" if not mounts else "too many entries"))
        return
    _, state, env = fresh(work, "r4")
    r = sh([belay, "check", "--scope", mscope], env, check=False, timeout=300)
    if r.returncode != 0:
        result(False, "  WA-R4 check --scope %s: exit %d %s" % (mscope, r.returncode, r.stderr.decode(errors="replace")[:200]))
        return
    ls = lines_of(sh([belay, "manifest", "--scope", mscope, "--id", "1"], env).stdout)
    ents = {e["path"]: e for e in ls[1:-1] if "path" in e}
    got_m = {p for p, e in ents.items() if e.get("mount")}
    below = [p for p in ents if any(p.startswith(m_ + "/") for m_ in mounts)]
    got = set(ents) - {"."}
    ok = got_m == mounts and not below and got == expect and ls[-1].get("mounts") == len(mounts)
    result(ok, "  WA-R4 %s: mount roots %s (dev differs from the root's: %s), nothing below them%s, trailer mounts %s" % (
        mscope, sorted(got_m), sorted(mounts), "" if not below else " (BELOW: %s)" % below[:3], ls[-1].get("mounts")))
    if got != expect:
        result(False, "  WA-R4 entries differ from the walk by dev: only in the manifest %s, only on disk %s" % (
            sorted(got - expect)[:5], sorted(expect - got)[:5]))


# ---- the sweep (sweep.py) as a WASI build can run it -----------------------------------------------

def to_legacy(belay, scope, src, dst, ids=None):
    """A copy of state `src` with checkpoints `ids` (default: every one) held as whole legacy manifests,
    as sweep.legacy_try and sweep.legacy_copy make one, but every manifest read from `src` first: a WASI
    build refuses the copy as soon as it holds one (WA-S8), so it cannot read the copy's next checkpoint."""
    SW.copy_state(src, dst)
    env = {"BELAY_STATE_DIR": src}
    sd = SW.scope_dir(dst)
    ids = ids or sorted(i for i, (p, m) in SW.checkpoints(sd).items() if m)
    mans = {i: SW.sh([belay, "manifest", "--scope", scope, "--id", str(i)], env).stdout for i in ids}
    for i in ids:
        d = os.path.join(sd, "checkpoints", str(i))
        open(os.path.join(d, "manifest.ndjson"), "wb").write(mans[i])
        os.unlink(os.path.join(d, "manifest.root"))
        meta = json.load(open(os.path.join(d, "meta.json")))
        for k in ("root_sha256", "manifest_sha256", "manifest_size"):
            meta.pop(k, None)
        open(os.path.join(d, "meta.json"), "w").write(json.dumps(meta, separators=(",", ":")) + "\n")
    return dst, ids


def legacy_refusals(belay, tag, state, scope):
    """WA-S8: every command on a state holding a legacy checkpoint: exit 3, the line, the state unchanged."""
    env = {"BELAY_STATE_DIR": state}
    ids = sorted(SW.checkpoints(SW.scope_dir(state)))
    cmds = [["check"], ["mark"], ["mark", "--full"], ["diff", "--since", str(ids[0])],
            ["diff", "--since", str(ids[0]), "--to", str(ids[-1])], ["diff", "--since", str(ids[0]), "--to", str(ids[-1]), "--json"],
            ["log"], ["log", "--json"], ["manifest", "--id", str(ids[0])], ["manifest", "--id", str(ids[-1])],
            ["prune", "--keep-last", "1"], ["prune", "--keep-last", "1", "--dry-run"]]
    for c in cmds:
        refused("WA-S8 %s: %s" % (tag, " ".join(c)), belay, c[:1] + ["--scope", scope] + c[1:], env, LEGACY_LINE,
                state=state, unchanged=True)


def taking_runs_wasi(belay, work, results, say_, nseeds=None):
    """sweep.taking_runs with its CH-18 half replaced by WA-S8: CH-17 as natively; the legacy copy of
    the taking state is refused by `diff` (the comparison CH-18 makes has no legacy side here)."""
    nseeds = nseeds or int(os.environ.get("CM_SWEEP_TAKING", "4"))
    for seed in range(nseeds):
        rng = random.Random(7000 + seed)
        base = os.path.join(work, "take%d" % seed)
        shutil.rmtree(base, ignore_errors=True)
        scope = os.path.join(base, "scope")
        sa, sb = os.path.join(base, "A"), os.path.join(base, "B")
        os.makedirs(sa, mode=0o700)
        os.makedirs(sb, mode=0o700)
        ea, eb = {"BELAY_STATE_DIR": sa}, {"BELAY_STATE_DIR": sb}
        st = SW.gen_tree(rng, scope)
        for d in ("c1/c2/c3", "c1/x", "e1"):
            os.makedirs(os.path.join(scope, d), exist_ok=True)
            for k in range(rng.randint(2, 6)):
                SW.write(os.path.join(scope, d, "k%d" % k), rng, st["pool"], 0.5)
        bad = []
        steps = 16
        ops = []
        for step in range(steps + 1):
            if step:
                ops.append(SW.edit_named(rng, scope, step - 1, st))
            SW.sh([belay, "check" if step == 0 else "mark", "--scope", scope], ea)
            SW.sh([belay, "check" if step == 0 else "mark", "--scope", scope] + ([] if step == 0 else ["--full"]), eb)
        asd, bsd = SW.scope_dir(sa), SW.scope_dir(sb)
        oa, ob = SW.object_bytes(asd), SW.object_bytes(bsd)
        if oa != ob:
            bad.append("CH-17 the objects differ: %d only in the taking state, %d only in the other, %d unequal" % (
                len(set(oa) - set(ob)), len(set(ob) - set(oa)), sum(1 for n in set(oa) & set(ob) if oa[n] != ob[n])))
        lg = SW.log_json(belay, sa, scope)
        used = sum(1 for c in lg if c["prefilter"]["used"])
        for i in range(1, steps + 2):
            ma = SW.sh([belay, "manifest", "--scope", scope, "--id", str(i)], ea).stdout
            mb = SW.sh([belay, "manifest", "--scope", scope, "--id", str(i)], eb).stdout
            bad += SW.taking_equal(asd, bsd, i, ma, mb)
            mp = os.path.join(base, "man%d" % i)
            open(mp, "wb").write(ma)
            rc, viol, eq = SW.model_verify(asd, i, mp)
            if rc != 0 or viol or not eq:
                bad.append("independent reader on checkpoint %d: exit %d, %s" % (i, rc, viol[:1]))
            v, *_ = manifest_checks("take", ma)
            bad += v[:2]
        results.append((not bad, "  CH-17 taking%d: %d checkpoints (%d prefiltered captures), %d objects equal in both states, edits %s%s" % (
            seed, steps + 1, used, len(oa), ",".join(ops), ("  DISAGREES: " + "; ".join(bad)[:600]) if bad else "")))
        say_(results[-1][1])
        leg, _ = to_legacy(belay, scope, sa, os.path.join(base, "A-legacy"))
        refused("WA-S8 (CH-18's legacy copy) taking%d: diff" % seed, belay,
                ["diff", "--scope", scope, "--since", "1", "--to", str(steps + 1)], {"BELAY_STATE_DIR": leg}, LEGACY_LINE,
                state=leg, unchanged=True)


def run_all_wasi(work, belay, results, say_, nstates=None, drive=None):
    nstates = nstates or int(os.environ.get("CM_SWEEP_STATES", "6"))
    sw = os.path.join(work, "sweep")
    os.makedirs(sw, exist_ok=True)
    states = [SW.build_state(belay, sw, "gen%d" % k, 1000 + k) for k in range(nstates)]
    for k, (state, scope) in enumerate(states):
        donor = states[(k + 1) % len(states)][0]
        ids = sorted(c["id"] for c in SW.log_json(belay, state, scope))
        say_("  state gen%d: %d checkpoints, objects by kind %s, %d store copies" % (
            k, len(ids), SW.kinds_of(SW.scope_dir(state)), len(SW.listing(SW.scope_dir(state), "store"))))
        rng = random.Random(k)
        for tag, opts in SW.OPTION_SETS:
            o = [(ids[len(ids) // 2] if x == "MID" else x) for x in opts]
            SW.one_run(belay, sw, "gen%d/%s" % (k, tag), state, scope, donor, o, rng, results, say_)
        if len(ids) > 3:
            SW.one_run(belay, sw, "gen%d/unfinished" % k, state, scope, donor, ["--keep-last", 2], rng, results, say_, unfinished=ids[1])
    # the watch states: refused (WA-C3)
    for k in range(max(2, nstates // 2)):
        state, scope = SW.build_state(belay, sw, "watch%d" % k, 2000 + k)
        env = {"BELAY_STATE_DIR": state}
        refused("WA-C3 watch%d: watch step" % k, belay, ["watch", "step", "--scope", scope, "--session", "s1", "--first-ok"], env, WATCH_LINE)
        refused("WA-C3 watch%d: watch receipt" % k, belay, ["watch", "receipt", "--scope", scope, "--session", "s1"], env, WATCH_LINE)
        refused("WA-C3 watch%d: watch receipt --all" % k, belay, ["watch", "receipt", "--all", "--scope", scope], env, WATCH_LINE)
        if k == 0:
            refused("WA-C3 watch --system", belay, ["watch", "step", "--system"], env, WATCH_LINE)
    # the --system-root states: refused (WA-C4)
    for k in range(2):
        base = os.path.join(sw, "sys%d" % k)
        shutil.rmtree(base, ignore_errors=True)
        state, root = os.path.join(base, "state"), os.path.join(base, "root")
        os.makedirs(state, mode=0o700)
        os.makedirs(os.path.join(root, "etc"))
        open(os.path.join(root, "etc/passwd"), "w").write("root:x:0:0:root:/root:/bin/sh\n")
        env = {"BELAY_STATE_DIR": state}
        for c in (["check"], ["mark"], ["prune", "--keep-last", "1"], ["log", "--json"]):
            refused("WA-C4 sys%d: %s --system-root" % (k, c[0]), belay, c[:1] + ["--system-root", root] + c[1:], env, SYSROOT_LINE)
    if drive:
        cst, cscope, contents = SW.build_cred_state(belay, drive, sw, "cred-chunked", False)
        say_("  state cred-chunked: %d checkpoints written with credentials copies by hand (no documented switch), %d store copies" % (
            len(SW.checkpoints(SW.scope_dir(cst))), len(SW.listing(SW.scope_dir(cst), "store"))))
        SW.cred_checks(belay, sw, cst, cscope, contents, False, results, say_)
        rng = random.Random(4000)
        for tag, opts in (("keep-last1", ["--keep-last", 1]), ("keep-id1-last1", ["--keep-last", 1, "--keep-id", 1]),
                          ("keep-last2", ["--keep-last", 2]), ("days0", ["--keep-days", "0"])):
            SW.one_run(belay, sw, "cred-chunked/" + tag, cst, cscope, states[0][0], opts, rng, results, say_)
        SW.cred_selftest(sw, cst, results, say_)
        # sweep.build_cred_state(legacy=True) writes the same checkpoints as manifest.ndjson
        lst, _ = to_legacy(belay, cscope, cst, os.path.join(sw, "cred-legacy-state"))
        legacy_refusals(belay, "cred-legacy", lst, cscope)
    SW.two_pass_checks(results, say_)
    taking_runs_wasi(belay, sw, results, say_)
    SW.taking_selftest(belay, sw, results, say_)
    SW.ch15(belay, sw, states[0][0], states[0][1], results, say_)
    SW.selftest(sw, states[0][0], results, say_, mstate=states[2][0] if len(states) > 2 else None)
    for k in range(min(2, len(states))):
        ids = sorted(i for i, (p, m) in SW.checkpoints(SW.scope_dir(states[k][0])).items() if m)
        lstate, conv = to_legacy(belay, states[k][1], states[k][0], os.path.join(sw, "legacy%d" % k), ids[: max(1, len(ids) // 2)])
        say_("  legacy state %d: checkpoints %s are manifest.ndjson (converted from a chunked copy), the rest chunked" % (k, conv))
        legacy_refusals(belay, "legacy%d" % k, lstate, states[k][1])
    return states


def main(argv):
    global NATIVE
    if len(argv) < 4:
        print(__doc__)
        return 2
    node, drive_wasm, belay_wasm = argv[1], os.path.abspath(argv[2]), os.path.abspath(argv[3])
    NATIVE = os.path.abspath(argv[4]) if len(argv) > 4 else None
    work = os.environ.get("CM_WORKDIR") or tempfile.mkdtemp(prefix="chunk-model-wasi-")
    os.environ["CM_WORKDIR"] = work
    bindir = os.path.join(work, "wasi-bin")
    os.makedirs(bindir, exist_ok=True)
    belay = shim(os.path.join(bindir, "belay"), node, belay_wasm)
    drive = shim(os.path.join(bindir, "drive"), node, drive_wasm)
    v = subprocess.run([belay, "--version"], capture_output=True)
    say("WASI build: %s (node:wasi, %s)" % (v.stdout.decode().strip(), subprocess.run([node, "--version"], capture_output=True).stdout.decode().strip()))
    R.make_scopes = make_scopes_wasi
    SW.run_all = run_all_wasi
    return R.main([argv[0], drive, belay])


if __name__ == "__main__":
    sys.exit(main(sys.argv))
