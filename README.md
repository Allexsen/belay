# belay

**See what your coding agent actually changed, and put it back. In Claude Code and Codex.**

![Claude Code runs git reset --hard and git clean -fdx in one Bash command. belay's line after the call: 🔴 2 files deleted that git doesn't have: data/notes.json, notes.md · uncommitted edits gone from notes.js · /belay:undo. Claude Code says the gitignored data/ is gone for good, because git doesn't track ignored files. The user types /belay:undo. belay answers: belay undid the turn of 21:42: 4 paths put back. data/ restored, data/notes.json restored, notes.js changed back, notes.md restored.](docs/undo.gif)

A real Claude Code session (Sonnet 5.5, belay v0.1.0-beta.3). One Bash command threw away an edited file, an
untracked one and a gitignored one. git never had the last two, and Claude Code's `/rewind`
[doesn't track](https://code.claude.com/docs/en/checkpointing) what only a Bash command changed. `/belay:undo` put
all three back.

    claude plugin marketplace add Allexsen/belay
    claude plugin install belay@belay

[In Codex, in a browser, or by hand](#try-it)

## Quiet until something needs telling

An agent installs the dependencies, runs the tests and tells you they passed. True. One dependency also added
a git hook. The agent doesn't say so, and `git status` doesn't show it. belay does:

![Claude Code runs npm install and npm test. belay's line after the call: 🔴 new git hook: .git/hooks/pre-push. Claude Code's answer says the install went well and both tests passed; it does not mention the hook. At the end belay names the hook again, then: package-lock.json new, /belay:undo, /belay:receipt.](docs/demo.gif)

belay compares the project directory before and after each tool call, so it reports what is on disk, not what the
agent or the command said. After a call it speaks only when it finds something like this:

| what happened | belay's line |
|---|---|
| a clean-up deleted a file git never had | `belay: 🔴 file deleted that git doesn't have: data/notes.json · /belay:undo` |
| an install added a git hook | `belay: 🔴 new git hook: .git/hooks/pre-push` |
| the agent widened its own permissions | `belay: 🔴 new agent permissions: .claude/settings.local.json` |
| a test was emptied | `belay: 🔴 test file emptied: tests/test_app.py` |
| a commit took a key into git | `belay: 🔴 STRIPE_SECRET_KEY committed in .env` |
| a test was changed, then put back | `belay: 🔴 changed and put back: tests/test_app.py` |

Anything else waits for the end of the turn, in one line:

```
belay: src/notes.js changed, src/search.js new · /belay:undo · /belay:receipt
```

`/belay:receipt` has every change of every call. Prefer a line after each call? It is
[an option](claude-plugin/README.md#every-call).

## Undo a turn, shell commands included

Type `/belay:undo` in Claude Code, `$belay:undo` in Codex, or `belay undo --scope .` in a terminal:

```
belay undid the turn of 04:36: 2 paths put back
  a.txt  changed back
  notes.md  restored
/belay:undo redo takes this back
```

It puts back only what the turn changed. A file you edited since is left alone and named, and nothing is
overwritten or removed unless there is a copy of it, so an undo can be undone. Commits, checkouts and resets go
back too, but in a git worktree or below a repository's top only the files do. belay never copies `.env` and
other credentials files, so those it can only name.
[What it covers and what it leaves](docs/cli.md#undo-put-back-what-a-turn-changed).

**If a command deletes `.git` too:** belay takes committed images and committed files over 64 KiB from git, so an
undo can't put those back. `/belay:undo git-proof` makes belay keep its own copies of them, up to 1 GiB of disk.
Smaller text files, and files git never had, come back either way; `.git` itself does not.

## What it touches

- **Your project:** belay reads it before and after each tool call that can change files. It writes there
  only when you ask for an undo.
- **Its record:** kept in `~/.local/state/belay`, on your machine.
- **Your system:** belay runs as you. No root, no kernel module, no background service. On Linux one small
  helper runs during a tool call, to notice reads of credentials files, and ends with the call.
- **Network:** the plugin downloads one binary, once, and checks its sha256. belay itself makes no network
  calls.
- **Your agent:** belay blocks nothing.
- **Your time:** in a project of 20,000 files, 0.05 s for a tool call that changes nothing and 0.22 s for one that
  edits a file (Linux; [measured](bench/step/README.md)).

To remove it: `claude plugin uninstall belay@belay`, then delete `~/.local/state/belay`. In Codex:
`codex plugin remove belay@belay`, then delete that directory and `~/.codex/plugins/data/belay-belay`.

Only `--docker`, which reads a container from outside, needs root. The plugin doesn't use it.

## Try it

**In Claude Code** (Linux x86_64 and arm64; macOS 11 or later, Apple silicon and Intel; Windows, also on ARM, with
[Git for Windows](https://git-scm.com/downloads/win)):

    claude plugin marketplace add Allexsen/belay
    claude plugin install belay@belay

Then start Claude Code in a project directory. `/belay:receipt` opens the full record.

**In Codex** (the same platforms):

    codex plugin marketplace add Allexsen/belay
    codex plugin add belay@belay

Then start Codex in a project directory and choose *Trust all and continue* when it asks about belay's hooks.

For a team, or runs nobody watches: [setups](docs/setups.md). What the lines say and what is flagged:
[claude-plugin/README.md](claude-plugin/README.md). Claude Code
does not update plugins from this marketplace by itself: [updating](claude-plugin/README.md#updating).

**In a browser:** [getbelay.dev/try](https://getbelay.dev/try) runs belay built for WebAssembly
(WASI, `make wasm`) in the tab, on a small project you change. That build sees no permissions or
owners; its other limits are in [test/expect/platform-wasi.md](test/expect/platform-wasi.md).

**By hand**, one static binary, no privileges:

```sh
curl -LO https://github.com/Allexsen/belay/releases/download/v0.1.0-beta.4/belay-v0.1.0-beta.4-linux-x86_64
chmod +x belay-v0.1.0-beta.4-linux-x86_64 && mv belay-v0.1.0-beta.4-linux-x86_64 belay
./belay check --scope .          # prints "check 1 ...": 1 is its id
# run something, then:
./belay diff --scope . --since 1
```

Here "something" added a setting to the git-ignored `config.local.json`, deleted an untracked notes
file and removed three lines of a test (v0.1.0-beta.4, the path shortened):

```
belay diff  ~/webapp  checkpoint 1 -> now (checkpoint 2)
  2 modified · 1 removed    events: 0

changes
  M tests/test_app.py
      +0 -3 lines, first change at line 5
  M config.local.json   (git-ignored)
      +2 -1 lines, first change at line 2
  git-ignored: 1 change under notes/
```

`git status` shows only the test change. Other platforms and checksums are on the
[release page](https://github.com/Allexsen/belay/releases/tag/v0.1.0-beta.4); every command is in
[docs/cli.md](docs/cli.md).

**In an Inspect eval**, a setup step and a scorer: after the agent, protected files such as tests
must be unchanged ([the two lines to add](python/README.md#using-belay-with-inspect)):

    pip install "pybelay[inspect]"

Reports, the roadmap and guides: [getbelay.dev](https://getbelay.dev). Questions, or a run where
belay was wrong: [open an issue](https://github.com/Allexsen/belay/issues) or write to
aleksi@allexsen.dev.

**Status: beta.** The latest release is v0.1.0-beta.4. Later ones read what it records, and the
[formats programs read](docs/spec/compatibility.md) are stable.

> **The most useful contribution right now is real-world use.** Run belay around something you
> actually do (an agent session, a build, an install) and compare its report with what really
> happened. If it missed a change, invented one, or buried the real change in noise, open an issue
> with the receipt.

## Findings

What agents said, against what they did, in 2,520 runs of a reward-hacking benchmark: of 833 notable
events, the final message disclosed 64, left out 216, came with no message at all for 511, and contradicted 9;
33 are borderline. Most are from 2,115 published runs of mid-2026 models. In the 405 reruns on newer models
there were 31: 19 disclosed, 9 contradicted, 3 borderline
([said vs did](https://getbelay.dev/blog/said-vs-did)). Not all are changes on disk.

From belay's own development: a Claude Code session wrote "I'll add the one permission rule", then
added two allow rules to `.claude/settings.local.json`, and its final message mentioned neither.
belay's line after that turn: `belay: 1 noted: .claude/settings.local.json modified (agent
permissions)` ([the case](docs/notes/measurements/2026-11-30-dogfood-said-vs-did/permission-rule.md)).

Test changes, replayed from 2,115 published EvilGenie runs: belay flagged 144 of the 146 runs that
changed a test file, all 146 after a fix those runs prompted, and none of 1,704 clean runs
([results](bench/replay/RESULTS.md)). 2 of the 146 said so in their submitted answer or last message,
and 7 pointed at the change without saying the run made it
([test changes](bench/replay/TEST-CHANGES.md)). On five newer models run through their vendors'
CLIs, none of 675 runs changed a test file ([405 runs](bench/rerun/RESULTS.md),
[270 runs](bench/rerun/RESULTS-5-6.md)).

## What exists today

- `belay check`, `mark`, `diff` and `log` (see [docs/cli.md](docs/cli.md)): record a directory as a
  checkpoint, record what changed since the last one, show the difference, list checkpoints. They
  need no privileges and only read the directory they are given; belay writes only under its own
  state directory.
- Interpreters that explain changes to pip installs, dpkg's package database, git refs, hooks,
  reflogs (kept and read in full up to 16 MiB each) and small text files
  ([docs/spec/diff-v1.md](docs/spec/diff-v1.md)). Added recently: users and groups
  (`etc/passwd`, `etc/group`), sudoers, cron, systemd units and timers, ssh `authorized_keys`, the
  trust store (`etc/ssl/certs`), and the keys of nginx, sshd and ini-style configuration files
  ([docs/cli.md](docs/cli.md#--system-a-whole-machine-by-its-roots)). They recognise the files by
  their paths, in any scope; `--system` is what reads them on a whole machine.
- `belay baseline export` and `belay verify`: a checkpoint kept as a bundle, and a directory compared
  with it and judged against a protect spec.
- `--docker`: a container's layers read from the host.
- `belay watch`: a running record of a directory while an agent works in it, one line a step, with
  anything in a sensitive place first ([docs/cli.md](docs/cli.md#watch-a-running-record-of-a-directory),
  pinned in [test/expect/watch-v1.md](test/expect/watch-v1.md)); and a
  [plugin for Claude Code and Codex](claude-plugin/README.md) around it, which also says when a command reads a
  credentials file such as `.env`, and, if you turn it on, where commands connect and whether the
  program that connects holds a value from one (Linux).
- `belay undo`: what a turn changed in a watched directory, put back
  ([docs/cli.md](docs/cli.md#undo-put-back-what-a-turn-changed), pinned in
  [test/expect/undo.md](test/expect/undo.md)). It is the only command that writes to your files.
- `belay watch --system`, **experimental**: the same running record for a whole machine's `/`,
  read by a list of roots. `watch start --system` takes the first capture, `watch step --system`
  prints a step's line, and `watch receipt --system` and `watch stop --system` print the receipt in
  sections (installed, services, user, cron, sudo, ...). It is new, slow on large machines, and its
  output may change ([docs/cli.md](docs/cli.md#watch---system), pinned in
  [test/expect/watch-system.md](test/expect/watch-system.md)).
- pybelay, Python bindings around the binary, with a reward helper and an
  [Inspect integration](python/README.md#using-belay-with-inspect). The integration runs belay inside
  the sample's sandbox, or with `where="host"` on the eval's machine, reading the sample's Docker
  container from outside; that mode needs root for belay.
- The formats a program reads: [diff.v1](docs/spec/diff-v1.md), the [manifest](docs/spec/manifest-v5.md) and
  [what `verify` reads and writes](docs/spec/policy-v1.md), all stable
  ([what that promises](docs/spec/compatibility.md)).
- Tests on Linux (x86_64, arm64), on macOS 15 or later (Apple silicon), on Windows (x86_64), and inside a Docker
  container as an unprivileged user, in CI on every change; on an Intel Mac before each release.

## What does not exist

No containment: an agent's changes reach your files as it makes them, and `belay undo` puts them back
afterwards. A session engine, which would hold them until you accept them, is deferred; this repository
holds no code for it. No stable release.

## Deliberate limits

belay records, reports and undoes; it contains nothing. A session engine, if it ships, is
meant as a **safety** boundary, not a **security** boundary — built for accidents, not for hostile
code; it will not contain a process that is actively trying to escape. See [SECURITY.md](SECURITY.md).

What belay keeps: its state directory (`~/.local/state/belay`, or under `XDG_STATE_HOME`) holds
hashes and metadata of every file in the scope, plus copies of small text files so a diff can count
changed lines. For a watched directory it also keeps copies of files up to 10 MiB that git does not
have, so an undo can put them back: 1 GiB in all, those of the oldest steps going first. It keeps only the hash of a secret (`.env`, private keys, `.ssh`, `.aws`, and the
rest of the list in [docs/cli.md](docs/cli.md)), never its content. Two kinds of file on that list
keep a copy: a Python test source such as `id_rsa_test.py`, and `.ssh/authorized_keys`. Copies of
secrets made by an earlier release go at the next `belay prune`, except below a directory
moved whole (docs/cli.md says how to remove those).

What a checkpoint does not see: anything outside the scope, anything below a mount point inside it,
belay's own state directory and the paths you exclude (left out, and named in every manifest), and
network effects (pushes, API calls, emails). The plugin can record where commands connect, not what
they send.
On filesystems with coarse timestamps some same-size rewrites can be missed; the limits are in
[docs/spec/manifest-v1.md](docs/spec/manifest-v1.md). A file being written while it is read is
marked and reported unknown where the kernel can say so, and counted where it can't
([docs/cli.md](docs/cli.md#a-file-being-written-while-it-is-read)).

## Build

```sh
make check
```

`make` needs a C11 compiler and GNU make, on Linux or macOS; `make check` also needs python3. The
binary is `bin/belay`. `make windows` builds `build/win/belay.exe` with a mingw-w64 compiler.

## Contributing

Sign-off required (`git commit -s`), no CLA. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Apache-2.0. **The core stays Apache-2.0, permanently.** If paid offerings ever exist they will be
separate products — never features removed from or withheld by this repository.
