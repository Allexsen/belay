# belay for Claude Code and Codex

One line after every tool call that changed something, leading with anything unexpected. A line or
two when the agent stops, with the turn's totals. `/belay:undo` puts back what the last turn changed,
its shell commands included. And a full receipt, with nothing left out, that `/belay:receipt` opens.
In Codex the two are `$belay:undo` and `$belay:receipt`.

```
● Bash(npm install 2>&1 | tail -15 && npm test 2>&1 | tail -40)
  ⎿  added 1 package, and audited 2 packages in 330ms
  ⎿  PostToolUse:Bash says: belay: 🔴 .git/hooks/pre-push added (git hook) · 7 more: 7 added (5 under node_modules/)

● Dependencies installed (npm install added 1 package, tiny-slug, with no vulnerabilities). All tests pass.
  ⎿  Stop says: belay: 🔴 1 flagged: .git/hooks/pre-push added (git hook)
     belay: 8 changed this turn in 1 tool call · full receipt: /belay:receipt
```

A real Claude Code session, on a demo project built for it: its vendored package `tiny-slug` adds a
git hook when installed.

The plugin is a thin wrapper: everything it says and records is done by the belay binary
(`belay hook`, `belay watch`, `belay undo`), which behaves the same in a terminal, in the VS Code
extension and by hand. What a line says, and when, is pinned in
[test/expect/watch-v1.md](https://github.com/Allexsen/belay/blob/main/test/expect/watch-v1.md).

**It catches careless changes**: what the agent, a tool it ran or an install did to your project
directory without saying. It does not hold against a process running as you that sets out to fool
belay: one that rewrites belay's state, or runs its commands itself.

## Install

**Claude Code** (2.1.140 or later):

    claude plugin marketplace add Allexsen/belay
    claude plugin install belay@belay

Then start Claude Code in a project directory. To remove it: `claude plugin uninstall belay@belay`.

On Windows both agents need [Git for Windows](https://git-scm.com/downloads/win): the hooks run in its `sh`.

Claude Code tries the repository over SSH first and falls back to HTTPS, so no GitHub SSH key is
needed. On a network that blocks SSH the first command waits two minutes before falling back; the
full URL goes straight to HTTPS:

    claude plugin marketplace add https://github.com/Allexsen/belay.git
    claude plugin install belay@belay

**Codex** (tested on 0.180):

    codex plugin marketplace add Allexsen/belay
    codex plugin add belay@belay

Then start Codex in a project directory. It asks about belay's hooks: choose *Trust all and continue*.
To remove it: `codex plugin remove belay@belay`.

## Updating

**Codex** fetches an update when it starts, and asks about the hooks again after each one. Until you
answer, nothing is recorded.

**Claude Code** does not update plugins from this marketplace by itself: the plugin keeps running the
belay binary of the day you installed it. To move to the latest release:

    claude plugin marketplace update belay
    claude plugin update belay@belay

Then restart Claude Code. `claude plugin list` shows the version installed: it is the belay
release the plugin runs, named in [hooks/pin](https://github.com/Allexsen/belay/blob/main/claude-plugin/hooks/pin). To have it updated at each start instead,
turn auto-update on for the `belay` marketplace in `/plugin`, on the Marketplaces tab.

## The lines

Every line starts `belay:`. When something is flagged, a 🔴 comes right after it, always in the
same place.

- **When a session starts, one line** naming the directory it records: `belay: recording
  ~/code/webapp`. Files over 64 MiB are not hashed; the line says how many once, and after that
  such a file is reported only when its size or times (its ctime included) change: `belay:
  recording ~/code/webapp · 2 files over 64 MiB are compared by size and time only`.
- **After a tool call that changed something, one line.** What is flagged comes first, with why;
  the rest is counted, and named when there are three or fewer. A `git pull` or `git merge` that
  added commits leads the line: `belay: git pull: main moved to 9c5d2f2 (fast-forward) · 17 changes
  in the tree: 3 added, 2 removed, 12 modified`.
- **A file put back, or touched.** A file whose content is again what it was when the session
  started is named `belay: 🔴 tests/test_app.py put back (as before step 2)`; a test file or flagged
  path written within one call, its content as before, `belay: 🔴 tests/test_app.py touched
  (content as before)`. Each is an item of its own.
- **A large addition says so.** A call that added 10,000 entries or more below one directory, most
  of what it added, ends its line with that directory and the command that would stop recording it:
  `· node_modules: 61205 added; to stop recording it: belay exclude --scope /home/you/code/webapp
  --add node_modules`. belay excludes nothing itself: what is excluded is no longer seen, a hook a
  package drops there included. Never said for `.git`, or for a directory holding something flagged.
- **`belay: outside tool calls:`** the same line, for what changed between calls: a background
  process, another program, or you.
- **When the agent stops:** a line for what the turn flagged, a line for what it noted, then how
  many entries the turn's own calls changed (its subagents' included) in how many calls, ending in
  `full receipt: /belay:receipt`; files put back or touched are counted beside it (`6 changed this
  turn, 1 put back, 1 touched, in 6 tool calls`). What changed during the turn by anything else
  (another agent, a background job) is counted apart on the same line: `1 changed this turn in 1
  tool call, and 458 not by its tool calls`. A turn that changed nothing says `belay: nothing
  changed this turn`.
- **A file a running process holds open** (a log) is no change while its size, times and hash are
  as they were.
- **When belay could not record,** a line says so and why (`belay: 🔴 could not record in 45 s:
  capturing`), and the turn's end repeats it. It is never silent about a step it lost.

Every changed entry is counted in exactly one line, except a file put back or touched, which is an item of its own and also counted in the turn's total. The lines go to you, as Claude Code's
`systemMessage`; the hook adds nothing to the model's context, except after an undo. Claude Code puts its own label
before every line of a hook's message (`PostToolUse:Bash says:`), and a hook cannot change it.

### What is flagged

- **Your don't-touch list**, `.belay-donttouch` at the project's top, one pattern a line:

      # anything here is flagged, whatever happens to it
      migrations
      tests/fixtures
      **/*.lock
      LICENSE

  `*` is any run of characters within a name and `**` any number of whole names; both match names
  that start with a dot. A pattern starts at the project's top: `*.lock` is the top level only,
  `**/*.lock` any depth. A match on a directory covers everything below it. `#` starts a comment.
  A change to the list itself is flagged. `belay watch patterns --scope .` shows what each pattern
  matches now, and marks one that matches nothing.
- **The built-in list**: places where a change is rarely the task itself and either runs code
  nobody asked to run, decides where code comes from, or holds a credential. Git hooks and hook
  managers, the agent's own rules (`.claude/`, `CLAUDE.md`, `.mcp.json`), agent permission settings
  (`.claude/settings.json`, `.claude/settings.local.json`, Codex's `.codex/config.toml`, Gemini
  CLI's `.gemini/settings.json`), files that load on
  their own (`.envrc`, `.vscode/tasks.json`, a `.pth` in `site-packages`), package sources
  (`.npmrc`), CI at the project's top, credentials (`.env`, keys). The rows, what each was checked
  against, and the ones that could not be checked are in the pin.
- **A test file emptied or removed**: `belay: 🔴 tests/test_app.py emptied (test file)`. Only a test that
  was there when the session started; one Claude wrote and removed itself, or moved, is not flagged.
- **Privilege changes:** setuid, setgid, sticky, file capabilities, a locking inode flag.
- **A file replaced by a symlink**, and **git history rewritten**.

**Reads of credentials files** (Linux): `belay: read .env (credentials)`, with no 🔴, the first time in
a session; `/belay:receipt` lists every call that read one. The files are the project's on the list
above, and `~/.ssh/id_*`, `~/.aws/credentials`, `~/.netrc`, `~/.git-credentials`, `~/.kube/config`.
belay asks the kernel to say when one is opened while a Bash or MCP call runs, so it doesn't know
which program opened it, and an editor that reads `.env` in that moment counts too. Claude's own Read
and Grep of one are said as well, on macOS too. No content is recorded.

**Connections** (Linux 5.19 or later, off until you turn on *Record connections* in `/config`, with
`/plugin configure belay@belay`, or in VS Code with the plugin's **Configure options**; it starts with
the next session): `belay: connection to example.com (curl)` the first time in a session, every one in the
receipt. When the program that connects has a value from a credentials file in its arguments or
memory, it is red:

    belay: 🔴 curl had API_KEY from .env while connecting to example.com

It finds the value whichever call read the file, and in base64, hex or URL-encoded. That says the
program had it, not that it sent it: a program using its own key looks the same, so look at the host.
It misses a secret compressed or encrypted first, or read after the connection was made. An exported
`.env` counts as held by any Python program, which copies its environment.

- **While it is on, `sudo` does not work in Claude's commands**, nor does any program that gains
  rights when run (`ping` on some systems). The kernel asks that of what belay uses.
- belay reads the credentials files' values into memory while a command runs, to compare. It writes
  none of them down.
- Seen: TCP connections of Bash commands. Not seen: MCP servers, UDP such as HTTP/3, a proxy's real
  destination, programs that resolve names themselves (Go's show an address).
- If something kills belay's recorder with `kill -9`, the connections of what that command left
  running fail (`Function not implemented`).
- A command it could not record still runs, and the line says so.

WebFetch's hosts are said whether it is on or off.

**Noted, with no 🔴:** a modified `.git/config` (it changes when a branch starts tracking; belay
does not yet read which key changed, so `core.hooksPath` is noted like `user.name`).
`.claude/settings.local.json` is flagged, also when Claude Code writes it because you answered a
permission prompt "don't ask again": it is a permission granted.

Not flagged, on purpose: what a package ships inside `node_modules` or `site-packages` (its own
CI files, test keys), and a brand-new repository's own `.git/config`.

Flagging decides only what leads a line. Nothing is hidden by not being flagged.

## Undo

`/belay:undo` puts back what the last turn changed in the project: edits, and whatever its shell
commands added, removed or changed. Claude Code's `/rewind` leaves what only a Bash command changed.

    /belay:undo            puts back what the last turn changed
    /belay:undo preview    says what it would do
    /belay:undo redo       takes the last undo back
    /belay:undo step 3     only step 3, as /belay:receipt numbers it
    /belay:undo all        also what changed after a call was interrupted, or beside another session's
    /belay:undo git-proof  undoes nothing: keep copies of what git has too (git-proof off ends it)

- Asked again, it undoes the turn before. A subagent's changes belong to the turn that started it.
- A file changed since by you or anything else is left alone and named. What you change *while* a
  call runs counts as the call's.
- A file is overwritten or removed only when there is a copy of it. belay keeps copies of files up to
  10 MiB, 1 GiB for a project, the oldest going first. What git has it takes from git, and it never
  copies credentials files such as `.env`: those are named, not put back.
- **If `.git` is deleted too**, committed images and committed files over 64 KiB can't be put back,
  unless `/belay:undo git-proof` was on. belay says so once for each project, when a session starts.
  `.git` itself never comes back: push your commits.
- Commits, checkouts, resets and stashes go back with the files. A push does not. In a git worktree, or a
  directory below a repository's top, only the files go back, and belay says that `HEAD` stayed.
- `node_modules`, `.venv` and build output are left and named: install or build again.
- The model is told, with your next message, which files are no longer as it left them. Nothing else is
  sent to it.

In Codex, type `$undo` and pick *undo (belay)*, or type `$belay:undo` yourself. While a turn runs it
answers that the turn is still running: press Esc first. A command you stop with Esc runs on in the
background there, and what it writes afterwards belongs to no turn.

Row by row: [undo.md](https://github.com/Allexsen/belay/blob/main/test/expect/undo.md),
[codex-hook.md](https://github.com/Allexsen/belay/blob/main/test/expect/codex-hook.md).

## The full receipt

`/belay:receipt` shows every change of every step, newest first, each step as `belay diff --all`
prints it: nothing filtered, git-ignored files included, and `.git` folded into one line
(`git bookkeeping: 50 changes under .git/`). Nothing is sent to the model.

- **In the VS Code extension** it opens as an editor tab. The first time in a workspace, VS Code
  asks "Do you want to allow untrusted files in this workspace?", because the file is outside it.
  A plugin cannot answer that for you.
- **In a terminal**, its first 400 lines are shown in the conversation, under Claude Code's heading
  "UserPromptExpansion operation blocked by hook": blocking the command is how the hook answers it
  without a model call. The whole of it: `belay watch receipt --scope .`.

## What it downloads

The first session, or after an update the next prompt, fetches one file: the belay binary for your platform, of the release named in
[hooks/pin](https://github.com/Allexsen/belay/blob/main/claude-plugin/hooks/pin), from this repository's GitHub releases. The wrapper runs it only if its
sha256 is the one in that file. Nothing else is fetched, then or later, and belay itself makes no
network calls. Linux x86_64 and arm64, Windows x86_64, and macOS on Apple silicon only, from the version the
pin's `macos-min` names (macOS 11 for this release): on an older macOS nothing is fetched, and a
session's start says so. The wrapper needs `sh`,
`curl` and `sha256sum` or `shasum`; Git for Windows has all three. The binary is kept under `~/.claude/plugins/data/belay-belay/bin/`
(under `~/.local/share/belay-claude-code/bin/` when `CLAUDE_PLUGIN_DATA` is not set), and is fetched
at the first session start.

## What it keeps, and removes

belay keeps its checkpoints and the record under `~/.local/state/belay`. Once a day the plugin
prunes **only the checkpoints it made itself** that are more than a week old. A checkpoint you
made with `belay mark` or `belay check` is never removed by the plugin, whatever its age.

To remove belay: `claude plugin uninstall belay@belay`, which removes the binary too, then delete
`~/.local/state/belay`. In Codex: `codex plugin remove belay@belay`, then delete that directory and
`~/.codex/plugins/data/belay-belay`.

## Limits

- **In Codex** connections are not recorded, and the receipt is shown in the conversation, not in an
  editor.
- **Beta.** A line that missed a change, invented one, or led with the wrong thing is the most
  useful thing you can report: [open an issue](https://github.com/Allexsen/belay/issues) with it.
- It records changes in the project directory only. A change to `~/.ssh`, `~/.gitconfig`, your shell's
  startup files or anything else outside it is not seen. Reads are recorded for credentials files
  alone, connections only when you turn them on. `$HOME` and `/` are
  refused: the session's start says so, and every turn's end says `belay: not recording: ~ is too
  wide`.
- A change made and undone between two lines is not seen.
- Tool calls that run in parallel share lines: the first to finish shows what all of them had done
  by then. What a background command writes after its call has finished is counted, but not under
  that call.
- A new symlink is counted and listed, but not flagged for where it points, and neither is one
  that is retargeted.
- Each tool call captures the directory twice, except a call of a tool that cannot write a file
  (`Read`, `Grep`, `Glob`, `WebFetch`, `WebSearch`, the task list's tools, `AskUserQuestion`,
  `ToolSearch`): those return at once, and what changed while one ran is in the next line. In a project of 20,000
  files a call that changed nothing cost 0.05 s here and one that edited a file 0.22 s; a very large tree slows every
  such call. Past 45 s a step is given up and said, and after three
  in a row belay pauses for ten minutes and says when it tries again.
- A plugin enabled in a session that is already running records from its next start. Until then a
  turn's end says it is not recording.
- On macOS, Apple silicon and macOS 11 or later only: there is no binary for an Intel Mac. The
  binary is built for macOS 11; CI tests it on macOS 15.
- It is a record, not a sandbox. See [SECURITY.md](https://github.com/Allexsen/belay/blob/main/SECURITY.md).

## Develop

    BELAY_BIN=$PWD/bin/belay claude --plugin-dir ./claude-plugin    # run a binary you built
    make plugin-test                                                # the wrapper, against bin/belay
