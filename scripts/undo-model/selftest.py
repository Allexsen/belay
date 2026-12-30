#!/usr/bin/env python3
"""Breaks the model one rule at a time and checks that a comparison against the true model notices.

No belay: the hand scenarios and some random ones run with the model's answers applied to the tree
(run.py's live=False), and every mutant's answers are compared with what the true model says would be
observed.  Exit 1 when a mutant goes unnoticed or the true model does not agree with itself.
"""
import concurrent.futures
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gen      # noqa: E402
import model    # noqa: E402
import run      # noqa: E402


def job(sc):
    res = run.run_scenario(sc, live=False)
    noticed, wrong = set(), []
    wrong += res["bad"]
    for hist, req, ob, _ in res["cases"]:
        if all(run.compare(o, ob) for o in model.plans(hist, req)):
            wrong.append("the true model disagrees with itself: %s" % run.compare(model.plans(hist, req)[0], ob))
        for m in model.MUTANTS:
            if m not in noticed and all(run.compare(o, ob, m) for o in model.plans(hist, req, m)):
                noticed.add(m)
    return sc["name"], noticed, wrong


def main():
    scs = gen.hand() + [gen.rand(s) for s in range(1, 21)] + [gen.rand_cut(s) for s in range(1, 7)]
    noticed, failed = set(), False
    with concurrent.futures.ProcessPoolExecutor(min(4, os.cpu_count() or 1)) as ex:
        for name, got, wrong in ex.map(job, scs):
            noticed |= got
            if wrong:
                failed = True
                print("=== %s: %s" % (name, wrong[0][:600]))
    missed = [m for m in model.MUTANTS if m not in noticed]
    for m in missed:
        print("unnoticed: %s (%s)" % (m, model.MUTANTS[m]))
    print("%d mutants of %d rules, %d noticed, %d unnoticed"
          % (len(model.MUTANTS), len(set(model.MUTANTS.values())), len(noticed), len(missed)))
    return 1 if missed or failed else 0


if __name__ == "__main__":
    sys.exit(main())
