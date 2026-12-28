#!/usr/bin/env python3
"""What a watch step costs, against a bare walk (test/expect/quiet-step.md QS-8, edit-step.md ES-5).

    python3 bench/step/step.py [--files 5000,20000,66000] [--runs 7] BELAY [BELAY ...]

For each size it makes a tree of that many small files, ten to a directory, in a
throwaway directory, and gives the median time of: a walk that stats each entry;
a step with nothing changed; a step after one file was appended to. Every belay
gets a state directory of its own. Warm: what is timed was done twice before.
"""
import argparse, os, shutil, statistics, subprocess, sys, tempfile, time


def make_tree(top, files):
    for i in range(files):
        d = os.path.join(top, "d%03d" % (i // 1000), "s%02d" % (i // 10 % 100))
        if i % 10 == 0:
            os.makedirs(d)
        with open(os.path.join(d, "f%02d.txt" % (i % 10)), "w") as f:
            f.write("file %d\n" % i + "x" * (i % 700) + "\n")


def walk(top):
    n = 0
    with os.scandir(top) as it:
        for e in it:
            e.stat(follow_symlinks=False)
            n += 1
            if e.is_dir(follow_symlinks=False):
                n += walk(e.path)
    return n


def timed(fn, runs):
    out = []
    for _ in range(runs):
        t = time.perf_counter()
        fn()
        out.append((time.perf_counter() - t) * 1000)
    return statistics.median(out)


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--files", default="5000,20000,66000")
    a.add_argument("--runs", type=int, default=7)
    a.add_argument("belay", nargs="+")
    a = a.parse_args()
    base = tempfile.mkdtemp(prefix="belay-step-")
    env = dict(os.environ, CLAUDE_CODE_ENTRYPOINT="cli")
    print("| files | bare walk | " + " | ".join("%s: quiet | edit" % b for b in a.belay) + " |")
    print("|---|---|" + "---|---|" * len(a.belay))
    try:
        for files in (int(x) for x in a.files.split(",")):
            top = os.path.join(base, "t%d" % files)
            make_tree(top, files)
            edited = os.path.join(top, "d%03d" % (files // 2000), "s50" if files >= 2000 else "s00", "f05.txt")
            walk(top)
            row = ["%d" % files, "%.0f ms" % timed(lambda: walk(top), a.runs)]
            for k, belay in enumerate(a.belay):
                env["BELAY_STATE_DIR"] = os.path.join(base, "state%d-%d" % (files, k))

                def step(*more):
                    r = subprocess.run([belay, "watch", "step", "--scope", top, "--session", "bench", *more],
                                       env=env, capture_output=True, text=True)
                    if r.returncode != 0:
                        sys.exit("%s exits %d: %s" % (belay, r.returncode, r.stderr))
                    return r.stdout

                def edit():
                    with open(edited, "a") as f:
                        f.write("more\n")
                    if "f05.txt modified" not in step():
                        sys.exit("%s: a step did not tell the edit" % belay)

                step("--first-ok")
                edit(), edit(), step(), step()
                row += ["%.0f ms" % timed(step, a.runs), "%.0f ms" % timed(edit, a.runs)]
            print("| " + " | ".join(row) + " |", flush=True)
            shutil.rmtree(top)
    finally:
        shutil.rmtree(base)


if __name__ == "__main__":
    main()
