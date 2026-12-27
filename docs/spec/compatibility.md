# Compatibility

It holds from 0.1.0-beta.1 on.

**A state directory.** Every later release reads a state that an earlier one wrote, back to 0.1.0-alpha.10. The other way
round, an older release either reads it and gives the same answers, or refuses it: exit 4, a message that names the release it
needs, and nothing in the state changed. One answer can differ: of a file that a later release counts as credentials there is no
copy, so an older one that would show its content says it is missing. What is inside the directory is belay's own. Read it with
`belay manifest`, `log` and `diff`, not by its files.

**What programs read.**

| | |
|---|---|
| `diff --json` | [diff.v1](diff-v1.md) |
| `manifest` | [manifest version 5](manifest-v5.md) |
| `verify` | [policy.v1](policy-v1.md), the [protect spec version 2](protect-spec-v2.md), the [baseline bundle](baseline-bundle-v1.md) |
| `check`, `mark`, `log` with `--json` | [checkpoint.v3](../../schema/checkpoint.v3.json) |
| `prune`, `baseline export` with `--json` | [docs/cli.md](../cli.md#--json) |
| exit codes | [docs/cli.md](../cli.md#exit-codes) |

In these a field is not removed or renamed, and does not change its meaning. New fields and new kinds of findings, events and
flags may come: ignore those you do not know. A change that would break a reader gets a new version number, and a reader
rejects a version it does not know.

The manifest, the baseline bundle and the protect spec are read strictly: a field the reader does not know is refused. So every
change to the first two is a new version. The protect spec is written by you: a later release may know one more key, and an
earlier one refuses a spec that has it (exit 2).

**Not covered:** the wording of lines written for people, the receipt, `--system` (experimental) and `--docker`.

CI holds each change to this against the last release, both ways (`scripts/compat-test.sh`).
