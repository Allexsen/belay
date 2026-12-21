# Contributing

belay is alpha and changing shape quickly. Open an issue before starting anything substantial.

## Reporting a mismatch

The most useful report right now is a case where belay's output and what really happened disagree:
it missed a change, invented one, or buried the real change in noise. [Open a mismatch
issue](https://github.com/Allexsen/belay/issues/new?template=mismatch.yml) with:

- the `belay --version` output;
- OS, kernel and filesystem;
- the exact commands you ran;
- the receipt or diff;
- what actually happened, and how you know;
- whether it reproduces.

Receipts name paths and can quote file contents. Remove anything private before posting.

## Sign-off is required

Every commit other than a merge needs a Developer Certificate of Origin sign-off:

```sh
git commit -s
```

That adds a `Signed-off-by:` line certifying you wrote the change or have the right to submit it
(see [developercertificate.org](https://developercertificate.org/)). The name and email must match
the commit author. CI rejects commits without it (commits before 2026-10-20 are exempt).

To add sign-off to commits you already made:

```sh
git rebase --signoff <base>
```

There is no CLA. The project is Apache-2.0 and stays Apache-2.0.

## Build and test

```sh
make            # build bin/belay
make test       # build and run the test binaries
make check      # build, lint, CI and generated-doc checks, tests, end to end
make clean
```

Tests live in `test/`, one binary per `test/test_*.c`, using the header-only harness in
`test/belay_test.h`. No external libraries; the tests also need python3. The portable parts must
build on macOS too. CI runs `make check` on every platform, and also sanitizers, fuzzing, the diff
oracle, the package reference, the DCO check and the filesystem jobs.

## Bisecting

Some commits on main fail `make check` at their own position: a pin change (`test/expect/`)
merged ahead of the branch that follows it, and that branch kept every commit. They are listed,
with the reason, in [`scripts/bisect-skip.txt`](scripts/bisect-skip.txt). Skip them, listing them
on main first, since bisect checks out older trees:

```sh
skip=$(scripts/bisect-skip.sh)
git bisect start <bad> <good>
git bisect skip $skip
```

## Releases

A release has a theme, and a [milestone](https://github.com/Allexsen/belay/milestones) that lists what
goes in it. Fixes merge to main when they are ready and wait there for the next release. Without a
theme, small fixes go out together, at most every three to four weeks.

A fix is released alone only when belay loses or misreports a record, leaks something private, or
does not install or run.

- `0.1.0-alpha.N`: formats and output may change.
- `0.1.0-beta.1`: the formats and the JSON output are frozen; a state one beta writes, the next reads.
- `0.1.0`: after the beta has held up in real use.

## Blast-radius review

Some code can damage a contributor's or user's real filesystem. Changes to any of the following get
reviewed line by line, and need tests covering the adversarial cases — symlinks, hard links, `..`
traversal, mount boundaries, whiteouts, and races:

- `commit` and `discard`, or anything else that writes to or deletes from the real filesystem
- bind mounts, passthrough mounts, and masks
- anything that resolves a user-supplied path

Everything else gets a normal review. If you are unsure which side your change falls on, say so in
the PR and assume it's blast-radius.

Never run `commit` or `discard` against your own home directory while developing. Use throwaway
directories or a VM.
