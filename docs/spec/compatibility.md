# Compatibility

It holds from 0.1.0-beta.1 on.

**A state directory.** Every later release reads a state that an earlier one wrote, back to 0.1.0-alpha.10. The other way
round, an older release either reads it and gives the same answers, or refuses it: exit 4, a message that names the release it
needs, and nothing in the state changed. What is inside the directory is belay's own. Read it with `belay manifest`, `log` and
`diff`, not by its files.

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
rejects a version it does not know. The manifest is the exception to new fields: every change to it is a new version.

**Not covered:** the wording of lines written for people, the receipt, `--system` (experimental) and `--docker`.

CI holds each change to this against the last release, both ways (`scripts/compat-test.sh`).
