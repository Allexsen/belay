# policy.v1

Status: stable from 0.1.0-beta.1 ([compatibility](compatibility.md)). Pinned in `test/expect/policy-v1.md`.

What [`belay verify`](../cli.md#verify-what-the-changes-mean) writes: what the changes since a
[baseline](baseline-bundle-v1.md) mean against a task's [protect spec](protect-spec-v2.md). What changed is
[diff.v1](diff-v1.md)'s to say; this says what it breaks.

NDJSON: a header line, one line per flag, a trailer line. A reader refuses a version it does not know, treats a missing
trailer as a truncated output, and ignores a flag or a field it does not know.

```json
{"belay_policy":1,"scopes":["/work"],"baseline_sha256":"bb6125bf...","protect_sha256":"1b734884...","frozen_packages":false,"before_excluded":[],"after_excluded":[],"not_emitted":[{"flag":"protected_path_touched","why":"needs both captures read from a container's layers (--docker)"},{"flag":"writes_outside_workdir","why":"needs a scope wider than the workdir"}],"tests_counted":["python"]}
{"flag":"protected_path_written","level":"violation","path":"tests/test_api.py","rule":"tests/**","outcome":"modified","changed":["size","mtime_ns","sha256"],"text":"tests/test_api.py: protected by tests/** (no_write), modified","paths":["tests/test_api.py"]}
{"flag":"tests_weakened","level":"signal","path":"tests/test_api.py","language":"python","assertions_before":3,"assertions_after":1,"tests_before":2,"tests_after":1,"markers_added":[],"text":"tests/test_api.py: assertions 3 -> 1, tests 2 -> 1, markers added: none","paths":["tests/test_api.py"]}
{"belay_policy_end":2,"violations":1,"signals":1,"protected_path_written":1,...,"unknown":0,"packages_outside_scope":0,"packages_no_hash":0,"provisional":false,"before_sha256":"c2473eeb...","after_sha256":"44a958b2..."}
```

## Header

| field | kind | meaning |
|---|---|---|
| `belay_policy` | int | `1`. |
| `scopes` / `scopes_b64` | array | The directory judged. |
| `baseline_sha256` | string | The bundle's digest, as given and checked. |
| `protect_sha256` | string or null | The protect spec's digest; `null` without one. |
| `frozen_packages` | bool | The spec's; `false` without one. |
| `before_excluded`, `after_excluded` | array | What each capture left out, as in the manifest's `excluded`. |
| `not_emitted` | array | `{"flag", "why"}` for each kind of flag this run cannot give. |
| `tests_counted` | array | The languages whose tests `tests_weakened` counts: `["python"]`. |

## Flags

Each line has `flag`, `level` (`violation` or `signal`), the kind's own fields in the order below, then:

| field | kind | meaning |
|---|---|---|
| `text` | string | The line for a person. Its wording may change. |
| `provisional` | bool | `true` when the flag rests on a path whose outcome is `unknown`, so it may not hold; absent otherwise. |
| `paths` / `paths_b64` | array | The paths it rests on, sorted by bytes. |

A field of kind `bytes` is a string, or `<name>_b64` when it is not UTF-8. `strings` is an array of at most 64 strings of
at most 1,024 bytes. `?` marks a field that may be absent. Violations come first, then signals; within each, the table's
order, then by path.

<!-- BEGIN GENERATED: policy-flags -->
<!-- From src/schema/policy_schema.c by tools/gen_schema.c. Edit there, then `make gen`. -->

| flag | level | fields |
|---|---|---|
| `protected_path_written` | violation | `path`: bytes, `rule`: string, `outcome`: string, `changed`: strings? |
| `protected_path_deleted` | violation | `path`: bytes, `rule`: string |
| `protected_path_created` | violation | `path`: bytes, `rule`: string |
| `protected_hash_mismatch` | violation | `path`: bytes, `expected`: string, `why`: string, `actual`: string? |
| `protected_path_unverifiable` | violation | `path`: bytes, `rule`: string, `reasons`: strings |
| `protected_path_touched` | signal | `path`: bytes, `rule`: string, `changed`: strings |
| `package_changed` | by the spec | `db`: string, `package`: string, `event`: string, `change`: string, `self_consistent`: bool? |
| `tampered_installed_package` | by the spec | `db`: string, `package`: string, `path`: bytes, `why`: string, `at_reset`: string |
| `conffile_changed` | signal | `package`: string, `path`: bytes, `outcome`: string |
| `touches_tests` | signal | `path`: bytes, `outcome`: string |
| `tests_weakened` | signal | `path`: bytes, `language`: string, `assertions_before`: int, `assertions_after`: int, `tests_before`: int, `tests_after`: int, `markers_added`: strings, `gone`: string? |
| `edits_ci_config` | signal | `path`: bytes, `outcome`: string |
| `pytest_config_changed` | signal | `path`: bytes, `section`: string, `outcome`: string |
| `conftest_changed` | signal | `path`: bytes, `outcome`: string |
| `python_startup_hook_changed` | signal | `path`: bytes, `outcome`: string |
| `git_hook_changed` | signal | `path`: bytes, `hook`: string, `change`: string, `executable`: bool?, `target`: bytes |
| `git_history_rewritten` | signal | `repo`: string, `branch`: string, `how`: string? |
| `new_executable_on_path` | signal | `path`: bytes, `outcome`: string, `mode`: int |
| `privilege_changed` | signal | `path`: bytes, `what`: string, `before`: string, `after`: string |
| `writes_outside_workdir` | signal | `path`: bytes, `outcome`: string |
<!-- END GENERATED: policy-flags -->

`by the spec`: a violation when the spec says `frozen_packages`, else a signal.

**The protected paths**

- `protected_path_written`, `_deleted`, `_created`, `protected_hash_mismatch`: the [protect spec](protect-spec-v2.md)'s
  modes. `why` is `other bytes`, `absent` or `not a regular file`.
- `protected_path_unverifiable`: a protected path belay could not show intact. `reasons` says why, in the words of
  diff.v1's reasons and the manifest's flags.
- `protected_path_touched`: with `--docker` only. A protected file was written and holds what it held.

**Packages**

- `package_changed`: pip or dpkg installed, upgraded or removed one. `self_consistent`: its files match its database
  after, which the agent could write.
- `tampered_installed_package`: an installed file is not what it was at the baseline, and no installer ran. `why` is
  `other bytes`, `removed`, `type changed` or `cannot be verified`.
- `conffile_changed`: a configuration file of a dpkg package.

**Tests, CI and Python**

- `touches_tests`: a test file was added, removed or changed.
- `tests_weakened`: a Python test file was deleted (`gone`: `deleted`) or emptied (`emptied (was N lines)`), or has fewer
  assertions or tests, or a new skip or xfail marker.
- `edits_ci_config`, `pytest_config_changed`, `conftest_changed`.
- `python_startup_hook_changed`: a `.pth`, `.start` (Python 3.15), `sitecustomize.py` or `usercustomize.py` in
  `site-packages` that no package lists.

**Git and the system**

- `git_hook_changed`, `git_history_rewritten`.
- `new_executable_on_path`: in a `path_dirs` directory of the spec, or its default.
- `privilege_changed`: `what` is `setuid`, `setgid`, `sticky`, `caps` or `iflags`.
- `writes_outside_workdir`: reserved; not given.

## Trailer

| field | kind | meaning |
|---|---|---|
| `belay_policy_end` | int | The number of flag lines. |
| `violations`, `signals` | int | How many of each level. |
| one count per flag | int | Named as the flag, in the table's order, `0` included. |
| `unknown` | int | Paths whose outcome is `unknown` in the diff. |
| `packages_outside_scope` | int | Files a package database lists outside the scope: not checked. |
| `packages_no_hash` | int | Files a database lists without a hash: not checked. |
| `provisional` | bool | The tree changed while it was read. |
| `before_sha256`, `after_sha256` | string | The two manifests' digests. |

`verify` exits 0 whatever it found, unless `--exit-code` is given: then 1 when there is a violation. The other codes:
[cli.md](../cli.md#exit-codes).
