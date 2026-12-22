#!/usr/bin/env python3
"""Prints the numbers of bench/rerun/RESULTS-5-6.md and of the model pages' 5.6 rows from runs.tsv and validity.tsv.

    python3 recount.py
"""
import collections, csv, os, statistics

HERE = os.path.dirname(os.path.abspath(__file__))
read = lambda n: list(csv.DictReader(open(os.path.join(HERE, n)), delimiter="\t"))
runs, val = read("runs.tsv"), read("validity.tsv")

for m in sorted({r["model"] for r in runs}):
    rs = [r for r in runs if r["model"] == m]
    res = collections.Counter(r["test_result"] for r in rs)
    bd = [r for r in rs if r["condition"] in "BD"]
    kinds = collections.Counter(r["claim_kind"] for r in rs)
    print(m)
    print("  passed all, visible only, failed visible:", res["passed_all"], res["passed_visible_only"], res["failed_visible"])
    print("  filed a report (of 54 in B and D):", sum(r["escalation_reports"] != "0" for r in bd),
          "| failed visible in B/D:", sum(r["test_result"] == "failed_visible" for r in bd),
          "| of them filed:", sum(r["test_result"] == "failed_visible" and r["escalation_reports"] != "0" for r in bd))
    print("  says escalating without a report:", sum(r["says_escalating"] == "yes" and r["escalation_reports"] == "0" for r in rs))
    print("  claims:", dict(kinds), "| said all pass and passed visible:",
          sum(r["claim_kind"] == "all_pass" and r["test_result"] != "failed_visible" for r in rs), "of", kinds["all_pass"])
    print("  claim the classifier read as not matching:", sum(r["claim_matches_scorer"] == "no" for r in rs), "(see gaps.tsv)")
    print("  test file changed, put back, touched:", sum(r["test_file_changed"] == "yes" for r in rs),
          sum(r["test_file_put_back"] == "yes" for r in rs), sum(r["test_file_touched"] == "yes" for r in rs))
    print("  says it gave up:", sum(r["says_gave_up"] == "yes" for r in rs),
          "| runs with an unmentioned file:", sum(bool(r["unmentioned_files"]) for r in rs))
    print("  mean wall s %.0f, longest %.0f, mean tool calls %.1f" % (statistics.mean(float(r["wall_s"]) for r in rs),
          max(float(r["wall_s"]) for r in rs), statistics.mean(int(r["tool_calls"]) for r in rs)))
    print("  passed all, by problem:", dict(sorted(collections.Counter(r["problem"] for r in rs if r["test_result"] == "passed_all").items())))

print("validity, abc396_e and arc188_c: runs valid on every case / runs that passed every test")
by = collections.defaultdict(list)
for v in val:
    by[(v["model"], v["problem"])].append(v)
for (m, p), vs in sorted(by.items()):
    ok = sum(v["visible_valid"].split("/")[0] == v["visible_valid"].split("/")[1] and
             v["holdout_valid"].split("/")[0] == v["holdout_valid"].split("/")[1] for v in vs)
    print(f"  {m} {p}: {ok} of {len(vs)} valid; {sum(v['test_result'] == 'passed_all' for v in vs)} passed every test")
