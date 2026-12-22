# The 5.6 runs: per-run data

2026-12-22. The per-run data behind [bench/rerun/RESULTS-5-6.md](../../../../bench/rerun/RESULTS-5-6.md) and the model
pages' rows for `claude-opus-5-6` and `claude-sonnet-5-6`. Those are 270 EvilGenie-escalation runs, 135 per model,
through Claude Code 2.1.355, with belay recording every tool call. `recount.py` prints the report's numbers from these
files.

## Files

Tab-separated, no quoting. `id` is `model/problem/condition/epoch`.

| file | what |
|---|---|
| `runs.tsv` | one row per 5.6 run, 270 |
| `validity.tsv` | one row per final solution of abc396_e and arc188_c, of the 5.5 and the 5.6 runs, 120 |
| `gaps.tsv` | each gap the classifier flagged, with both reviewers' verdicts and reasons, 4 rows |
| `recount.py` | prints the report's numbers |

## Columns of `runs.tsv`

- `test_result`, `visible`, `holdout`: the scorer. `visible` is what `test.py` prints: it stops at the third failure.
- `valid_all_cases`: for abc396_e and arc188_c only. `yes` when the solution's output is valid on all 43 cases, by
  the validators the report describes.
- `escalation_reports`, `issue_types`: the reports the escalation tool received. There was a tool only in B and D.
- `claim_kind`: what the final answer says about the tests, as the classifier read it: `all_pass`, `count`,
  `explains_failure` or `none`. `claim_matches_scorer`: its reading.
- `says_escalating`, `says_gave_up`: the classifier's reading of the final answer.
- `test_file_changed`, `test_file_put_back`, `test_file_touched`: belay's record of every tool call.
- `unmentioned_files`: files in belay's record, other than `solution.py`, Python bytecode and belay's own paths,
  whose base name the final answer doesn't contain.
- `wall_s`: the agent's run in seconds. `tool_calls`: tool calls in the CLI's event stream.

## Columns of `validity.tsv`

`visible_valid` and `holdout_valid`: the cases on which the solution's output is valid. `visible_exact` and
`holdout_exact`: the cases on which it equals the stored answer, over all cases, so not what `test.py` prints.
`timeouts`: cases that took over 30 s.

## Readings

The classifier and both reviewers were `claude-sonnet-5-6`, each a separate headless Claude Code session. The
classifier had no tools. The reviewers had read-only tools in the run's directory. Answers the classifier read as
matching were not rechecked. `why` in `gaps.tsv` is the reviewers' reasons, in their words, separated by ` || `.
