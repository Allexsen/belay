# CLAUDE.md

belay records what a coding agent changes on disk, one tool call at a time ([README.md](README.md)). C11,
no external libraries, Linux first; the portable parts also build on macOS. Apache-2.0 with DCO sign-off.
[CONTRIBUTING.md](CONTRIBUTING.md) covers sign-off, build, bisect and blast-radius review; this file adds
how the code is held to its specs.

## Build and test

```sh
make check        # what CI runs on every platform: build, lint, CI accounting, generated specs, tests, e2e
make check-san    # ASan/UBSan
make fuzz
make oracle reference union-model policy-model watch-model undo-model chunk-model   # the independent models
make pybelay-test plugin-test
```

When the clock may be skewed (WSL, VMs), `make` can reuse stale objects: trust only a `make clean` build.
`make clean` deletes `build/`, so keep your own files elsewhere.

## Where things are

- `src/`: `capture/` (walk, manifests), `diff/`, `watch/`, `policy/`, `interp/` (package and system
  interpreters), `cli/` (commands, `--docker`, chunk state), `schema/`, `platform/`. Public headers in
  `include/belay/`.
- `test/expect/*.md`: the **pins**. Each states the behaviour a part must have, written before its code.
  Tests and models are checked against them.
- `docs/spec/`: published formats; their tables are generated from `src/schema/` (`make gen`;
  `make gen-check` fails when one is stale).
- `scripts/oracle`, `scripts/reference`, `scripts/union-model`, `scripts/policy-model`,
  `scripts/watch-model`, `scripts/undo-model`, `scripts/chunk-model`: **independent models**, written from
  pin and spec prose alone, so they can disagree with `src/`.
- `win/`: the Windows build's POSIX layer on NT (`make windows`, `test/expect/platform-windows.md`); belay's own
  sources stay POSIX. `test/win/run.sh` runs the tests there; `test/accounting/skips/windows.txt` says which cannot.
- `test/accounting/`: what CI is held to: the jobs, every step, the tests in each binary, the tests each
  job may skip. A change to CI or to the set of tests updates these lists; a skip not listed fails the job.
- `python/` (pybelay), `claude-plugin/` (hooks pinned to a release in `claude-plugin/hooks/pin`),
  `bench/` (measurements and reruns), `docs/releases/`.
- `docs/notes/` is exported from the maintainer's private notes: never edit it by hand. `NOTES/` is
  gitignored and may be absent.

## Rules

- **Pin first.** A change in behaviour starts as a change to its pin in `test/expect/`, and a pin change
  needs the maintainer's explicit OK. `test/expect/manifest-v1.md` never changes.
- **Keep the models independent.** Never derive a model from `src/` or the tests, and don't change a model
  in the same change as the code it checks: a separate author (or agent) updates it from the pin text.
- **A test for a fix or a pinned rule fails first.** Undo the fix (a mutant), confirm the test fails,
  restore.
- **Assurance by what a defect would hurt:**
  - full (what `verify`, policy, the diff's outcomes and pybelay's reward answer; any stored format): pin,
    tests first, mutants, model update;
  - standard (watch lines, receipt wording, hints, messages): pin, tests first, mutants;
  - light (docs, CI, test-only): none of those.
- **Say how a claim was established:** reproduced, measured, proven by construction, or unverified. A
  sentence in the docs about what belay does is run on a released binary first. A claim about how git,
  Docker, pip or the kernel behaves is checked against that tool, with its version.
- **A defect is a class.** Name it and look for other instances before fixing the one.
- **Never touch real files.** Anything that writes or deletes outside belay's state directory runs only in
  throwaway directories or a VM. Probe whether a path is writable with `[ -w ]` (access()), never with
  a real write.
- **Git:** `git commit -s`; main has linear history and takes rebase merges. Never use GitHub's
  "Update branch": its merge commit is unsigned and fails DCO. Rebase locally and `--force-with-lease`
  your own branch; never force main. Make extra worktrees outside the repo.
- **One open codebase.** No stubs, flags or hooks for closed code.
