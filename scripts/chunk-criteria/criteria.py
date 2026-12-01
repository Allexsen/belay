#!/usr/bin/env python3
"""The release criteria of chunk manifests (test/expect/state-chunks.md RC-1, RC-2, RC-3, as the
author reworded them 2026-11-29): a baseline build (today's release) and the candidate, each with
its own state, run the same watch steps on two scopes, and one table says each number and whether
it passes its row. It reports; it changes no bound.

    criteria.py --baseline BIN --candidate BIN --tree DIR --work DIR
                [--tree-made TEXT] [--entries 500000] [--rounds 8] [--reads 3] [--scopes a,b]

  (a) the tree at --tree, copied into WORK/a/tree (the copy is what is edited);
  (b) a synthetic tree of --entries entries made by gen_tree.py into WORK/b/tree (kept and reused
      by a later run with the same parameters).

Per scope: a first step for each build, one warm quiet step each, then --rounds rounds, each a
quiet step of both builds and an edit step of both (one file appended to, then both step), the
build that runs first alternating round by round. Reads: `manifest --id N > /dev/null` of the
newest checkpoint and of three older ones (a quarter, half and three quarters along), --reads
times each after one warm read, the median. Memory: a watch step after an edit, a capture
(`mark`), `manifest` of the newest, `diff --since <oldest sampled> --to <newest>` and
`prune --keep-last 2`, each under a data-segment limit of 64 MiB (RLIMIT_DATA, as `prlimit
--data`), peak RSS from wait4 (prlimit(1) execs belay, so nothing of this interpreter counts); the same, prune as a dry run, under an address-space limit of
64 MiB, reported only. Writes only under --work. Exit 0 when every row passes, 1 when one does
not, 2 on bad usage.
"""
import argparse
import json
import os
import platform
import shutil
import statistics
import subprocess
import sys
import time

MIB64 = 64 << 20
RC1_BOUND, RC2_BOUND = 1.2, 2.0
HERE = os.path.dirname(os.path.abspath(__file__))


def run(binary, args, state, limit=None, stdout=subprocess.DEVNULL):
    """One command: (exit code, wall seconds, peak RSS KiB, last line of stderr)."""
    # Peak RSS from /usr/bin/time, which forks itself and execs: Linux carries the old image's
    # high-water mark across exec, and this interpreter's (spawned by vfork) would hide belay's.
    # prlimit(1) sets the limit and execs belay.
    pre = [] if limit is None else ["prlimit", f"--{limit}={MIB64}", "--"]
    env = dict(os.environ, XDG_STATE_HOME=state)
    env.pop("BELAY_STATE_DIR", None)
    rss_file = os.path.join(state, ".criteria-rss")
    t0 = time.perf_counter()
    p = subprocess.run(["/usr/bin/time", "-f", "%M", "-o", rss_file] + pre + [binary] + args, stdout=stdout,
                       stderr=subprocess.PIPE, env=env)
    wall = time.perf_counter() - t0
    with open(rss_file) as f:
        lines = f.read().split()
    os.unlink(rss_file)
    rss = int(lines[-1]) if lines and lines[-1].isdigit() else -1
    tail = [l for l in p.stderr.decode(errors="replace").strip().splitlines() if not l.startswith("Command exited")]
    return p.returncode, wall, rss, (tail[-1] if tail else "")


def shape(tree):
    """Entries, and files and directories per directory (mean, median)."""
    files, dirs, n = [], [], 0
    for _, ds, fs in os.walk(tree):
        files.append(len(fs))
        dirs.append(len(ds))
        n += len(fs) + len(ds)
    return {"entries": n, "directories": len(files),
            "files_per_dir": (round(statistics.mean(files), 1), statistics.median(files)),
            "dirs_per_dir": (round(statistics.mean(dirs), 2), statistics.median(dirs))}


def p95(xs):
    s = sorted(xs)
    return s[max(0, -(-95 * len(s) // 100) - 1)]


def ids_of(binary, tree, state):
    env = dict(os.environ, XDG_STATE_HOME=state)
    env.pop("BELAY_STATE_DIR", None)
    out = subprocess.run([binary, "log", "--scope", tree, "--json"], env=env, capture_output=True, check=True).stdout
    return [json.loads(l)["id"] for l in out.decode().splitlines() if l.strip()]


class Fail(Exception):
    pass


def scope_run(name, tree, made, builds, a, out):
    states = {b: os.path.join(a.work, name, "st-" + b) for b in builds}
    for s in states.values():
        shutil.rmtree(s, ignore_errors=True)
        os.makedirs(s, mode=0o700)
    sh = shape(tree)
    out.append(f"scope {name}: {tree}")
    out.append(f"  made: {made}")
    out.append(f"  entries {sh['entries']}, directories {sh['directories']}; files a directory mean {sh['files_per_dir'][0]}, "
               f"median {sh['files_per_dir'][1]}; directories a directory mean {sh['dirs_per_dir'][0]}, median {sh['dirs_per_dir'][1]}")
    step = ["watch", "step", "--scope", tree, "--session", "s1"]

    def must(b, args, limit=None):
        rc, wall, rss, err = run(builds[b], args, states[b], limit)
        if rc != 0:
            raise Fail(f"scope {name}, {b}: {' '.join(args[:2])} exits {rc}: {err}")
        return wall, rss

    order = list(builds)
    first = {b: must(b, step + ["--first-ok"]) for b in order}
    for b in order:
        must(b, step)                                   # warm
    edits = sorted(os.path.join(dp, f) for dp, _, fs in os.walk(tree) for f in fs
                   if os.path.relpath(dp, tree).count(os.sep) < 3)
    quiet = {b: [] for b in builds}
    edit = {b: [] for b in builds}
    for i in range(a.rounds):
        o = order if i % 2 == 0 else order[::-1]
        for b in o:
            quiet[b].append(must(b, step)[0])
        with open(edits[(i * 7919) % len(edits)], "a") as f:
            f.write(f"criteria round {i}\n")
        for b in o:
            edit[b].append(must(b, step)[0])
    res = {"first": first, "quiet": quiet, "edit": edit, "reads": {}, "mem": {}, "as": {}}
    # RC-2: reads
    for b in order:
        ids = ids_of(builds[b], tree, states[b])
        picks = [("newest", ids[-1])] + [(f"{q}/4 along", ids[(len(ids) - 1) * q // 4]) for q in (1, 2, 3)]
        res["reads"][b] = []
        for label, cid in picks:
            args = ["manifest", "--scope", tree, "--id", str(cid)]
            must(b, args)
            ts = [must(b, args)[0] for _ in range(a.reads)]
            res["reads"][b].append((label, cid, statistics.median(ts)))
        res["ids"] = res.get("ids", {})
        res["ids"][b] = (ids[(len(ids) - 1) // 4], ids[-1])
    # RC-3: memory, then the address space (reported only)
    for b in order:
        old, new = res["ids"][b]
        with open(edits[-1], "a") as f:
            f.write(f"criteria memory {b}\n")
        cmds = [("watch step", step), ("capture (mark)", ["mark", "--scope", tree]),
                ("manifest", ["manifest", "--scope", tree, "--id", str(new)]),
                ("diff", ["diff", "--scope", tree, "--since", str(old), "--to", str(new)])]
        prune = ("prune", ["prune", "--scope", tree, "--keep-last", "2"])
        res["as"][b] = []
        for label, args in cmds + [(prune[0], prune[1] + ["--dry-run"])]:
            rc, wall, rss, err = run(builds[b], args, states[b], "as")
            res["as"][b].append((label, rc, rss, err))
        res["mem"][b] = []
        for label, args in cmds + [prune]:
            rc, wall, rss, err = run(builds[b], args, states[b], "data")
            ok = rc == 0 or (label == "diff" and rc == 1)
            res["mem"][b].append((label, ok, rc, rss, wall, err))
    return res


def table(name, res, builds, out):
    base, cand = "baseline", "candidate"
    ok_all = True
    out.append(f"  RC-1, a watch step's wall time (s), rounds alternating which build runs first; bound {RC1_BOUND}x")
    out.append(f"    {'':10} {'baseline':>9} {'candidate':>9} {'ratio':>6}  verdict")
    for kind in ("quiet", "edit"):
        for stat, f in (("median", statistics.median), ("p95", p95)):
            bv, cv = f(res[kind][base]), f(res[kind][cand])
            r = cv / bv if bv > 0 else float("inf")
            ok = r <= RC1_BOUND
            ok_all &= ok
            out.append(f"    {kind + ' ' + stat:10} {bv:9.3f} {cv:9.3f} {r:6.2f}  {'pass' if ok else 'FAIL'}")
    for kind in ("quiet", "edit"):
        out.append(f"    {kind} samples, baseline: {' '.join(f'{x:.2f}' for x in res[kind][base])}")
        out.append(f"    {kind} samples, candidate: {' '.join(f'{x:.2f}' for x in res[kind][cand])}")
    out.append(f"    first step: baseline {res['first'][base][0]:.2f} s, candidate {res['first'][cand][0]:.2f} s")
    out.append(f"  RC-2, `manifest --id N > /dev/null` (s, median); bound under {RC2_BOUND} s for the candidate; ratio reported")
    out.append(f"    {'checkpoint':14} {'baseline':>9} {'candidate':>9} {'ratio':>6}  verdict")
    for (label, bid, bt), (_, cid, ct) in zip(res["reads"][base], res["reads"][cand]):
        ok = ct < RC2_BOUND
        ok_all &= ok
        out.append(f"    {label + ' (' + str(cid) + ')':14} {bt:9.3f} {ct:9.3f} {ct / bt if bt else float('inf'):6.2f}  {'pass' if ok else 'FAIL'}")
    out.append("  RC-3, under a data-segment limit of 64 MiB: exit, peak RSS (MiB, reported, not bounded: it counts the mapped index)")
    out.append(f"    {'command':16} {'baseline':>16} {'candidate':>16}  verdict   (address space 64 MiB, reported: baseline / candidate)")
    for (label, bok, brc, brss, _, berr), (_, cok, crc, crss, _, cerr), ab, ac in zip(
            res["mem"][base], res["mem"][cand], res["as"][base], res["as"][cand]):
        ok_all &= cok
        asb = "pass" if ab[1] == 0 or (label == "diff" and ab[1] == 1) else f"exit {ab[1]}"
        asc = "pass" if ac[1] == 0 or (label == "diff" and ac[1] == 1) else f"exit {ac[1]}"
        out.append(f"    {label:16} {('exit ' + str(brc)) + f' {brss / 1024:6.1f}':>16} {('exit ' + str(crc)) + f' {crss / 1024:6.1f}':>16}"
                   f"  {'pass' if cok else 'FAIL':7}   {asb} / {asc}")
        if not cok:
            out.append(f"      candidate: {cerr}")
    prune_b = res["mem"][base][-1][4]
    prune_c = res["mem"][cand][-1][4]
    out.append(f"    prune --keep-last 2 took {prune_b:.2f} s (baseline), {prune_c:.2f} s (candidate)")
    return ok_all


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--baseline", required=True)
    ap.add_argument("--candidate", required=True)
    ap.add_argument("--tree", help="scope (a), a directory (copied)")
    ap.add_argument("--tree-made", default="", help="how scope (a)'s tree was made, for the record")
    ap.add_argument("--work", required=True)
    ap.add_argument("--entries", type=int, default=500000)
    ap.add_argument("--rounds", type=int, default=8)
    ap.add_argument("--reads", type=int, default=3)
    ap.add_argument("--scopes", default="a,b")
    a = ap.parse_args()
    scopes = a.scopes.split(",")
    if "a" in scopes and not a.tree:
        ap.error("--tree is required for scope a")
    a.work = os.path.abspath(a.work)
    builds = {"baseline": os.path.abspath(a.baseline), "candidate": os.path.abspath(a.candidate)}
    out = []
    ver = {b: subprocess.run([p, "--version"], capture_output=True).stdout.decode().strip() for b, p in builds.items()}
    out.append("chunk-criteria (test/expect/state-chunks.md RC-1, RC-2, RC-3, reworded 2026-11-29)")
    out.append(f"  baseline:  {builds['baseline']}: {ver['baseline']}")
    out.append(f"  candidate: {builds['candidate']}: {ver['candidate']}")
    out.append(f"  machine: {platform.node()}, {platform.release()}, {os.cpu_count()} cpus; load at start {os.getloadavg()[0]:.2f}; "
               f"rounds {a.rounds}, reads {a.reads}")
    ok = True
    for s in scopes:
        if s == "a":
            tree = os.path.join(a.work, "a", "tree")
            shutil.rmtree(tree, ignore_errors=True)
            os.makedirs(os.path.dirname(tree), exist_ok=True)
            shutil.copytree(a.tree, tree, symlinks=True)
            made = f"a copy of {os.path.abspath(a.tree)}" + (f" ({a.tree_made})" if a.tree_made else "")
        else:
            tree = os.path.join(a.work, "b", "tree")
            want = f"gen_tree.py {a.entries} 8 16 42"
            stamp = os.path.join(a.work, "b", "tree.made")
            have = open(stamp).read().strip() if os.path.exists(stamp) else ""
            if have != want or not os.path.isdir(tree):
                shutil.rmtree(tree, ignore_errors=True)
                os.makedirs(os.path.dirname(tree), exist_ok=True)
                subprocess.run([sys.executable, "-I", os.path.join(HERE, "gen_tree.py"), tree, str(a.entries), "8", "16", "42"],
                               check=True, stdout=subprocess.DEVNULL)
                with open(stamp, "w") as f:
                    f.write(want + "\n")
                made = f"scripts/chunk-criteria/{want} (8 subdirectories and 16 files a directory, breadth first; seed 42)"
            else:
                made = (f"scripts/chunk-criteria/{want} (8 subdirectories and 16 files a directory, breadth first; seed 42), "
                        "made by an earlier run and edited by its rounds")
        try:
            res = scope_run(s, tree, made, builds, a, out)
        except Fail as e:
            out.append(f"  FAIL: {e}")
            ok = False
            continue
        ok &= table(s, res, builds, out)
        out.append("")
    out.append(f"load at end {os.getloadavg()[0]:.2f}")
    out.append("verdict: " + ("every row passes" if ok else "a row FAILS"))
    print("\n".join(out))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
