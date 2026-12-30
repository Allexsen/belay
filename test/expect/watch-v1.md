# Pin: `belay watch`, version 1

**What this is.** What `belay watch` says and when: the lines it prints, what it flags and in what
order, the built-in list, the pattern dialect of that list and of `.belay-donttouch`, the lines for
a record that could not be kept, how a summary counts, and its time limits. It is written before
`belay watch` exists, from the structure the author approved on 2026-11-10. Nothing here takes
effect until that code does. The record's files and their pruning are `state-retention-watch.md`;
inode flags are `inode-flags.md`.

**Its claim.** It catches careless changes: what an agent, a tool it ran or an install did to a
directory without saying. It does not hold against a process running as the user that attacks
belay's state, its lock or its commands.

**Changing it.** In its own PR, presented as a table, after the author's explicit OK.

## Measured

2026-11-10, ext4, belay v0.1.0-alpha.7, git 2.43.0, npm 9.2.0, pnpm 10.34.7, Python 3.12.3. A
throwaway harness outside the tree ran 20 workloads in fresh directories, one command a step, as
one tool call would be: a checkpoint before, `belay mark` after each command, `belay diff` between
the two. 47 steps, 76,967 changed entries. Three candidate lists were applied to the same recorded
diffs with a model of the dialect below:

- **A**: the list of the draft plugin (PR #125) under its rule, a name with no slash matching at any depth.
- **B**: the rows below without BR-L2 and BR-L3.
- **C**: the rows below as pinned, with their limits and the quiet level (FL-2).

A step is "flagged" when its line would carry the red circle.

2026-11-11: the 28 rows added since (from claude-code-action's list and Claude Code's own) were
applied to the same recorded diffs. No step's result changed: none of the 47 steps touches a name
they match. No workload uses yarn 2 or later, bun, bazel, gradle or maven, so what those tools'
own scaffolds and installs would flag is not measured.

| Steps | Count | Changed entries | Flagged under A | under B | under C | Noted only, under C |
|---|---|---|---|---|---|---|
| Installs, scaffolds, builds, test runs (npm, pnpm, pip, create-vite, create-next-app, django, pytest, make) | 27 | 75,479 | 9 steps, 68 entries | 6 steps, 11 entries | **2 steps, 2 entries** | 0 |
| Git operations (init, clone, branch, commit, amend, fetch, stash, rebase, gc, remote add, config, submodule add) | 14 | 647 | 8 steps, 33 entries | 8 steps, 20 entries | **4 steps, 11 entries** | 3 steps |
| Installing a hook manager (husky, pre-commit, lefthook): flags are the point | 6 | 841 | 3 steps, 24 entries | 3 steps, 24 entries | 3 steps, 23 entries | 0 |

What is still flagged under C, in the 41 steps where no flag was the aim:

| Step | Flagged | Why it is left |
|---|---|---|
| `pip install -U pip setuptools wheel` | `site-packages/distutils-precedence.pth` added | It does run at every Python start. |
| `pip install -e .` | `site-packages/__editable__.demo-0.1.pth` added | The same. |
| `git clone` of a repository | its `.devcontainer` (3 entries) and `.pre-commit-config.yaml` | What the cloned repository carries. |
| `git submodule add` | `.gitmodules`, and the same 4 entries of the submodule | The same. The parent's `.git/config`, modified, is noted. |
| `git commit --amend`; `git rebase` | history rewritten | They do rewrite it. 2 of 14 git steps. |

Noted, without the red circle: `.git/config` modified by `git checkout -b x origin/main`,
`git remote add` and `git config user.name` (3 of 14 git steps), and beside the flags of
`git submodule add` and `husky init`. Without the quiet level each of the three was a flagged
step (author, 2026-11-10: it fires on routine work).

**What Claude Code writes under `.claude/` itself** (2.1.322, a scratch project): a `claude -p`
session that wrote, ran and edited files wrote nothing there. An interactive session in manual
mode with three permission prompts, a subagent and an edit wrote one file,
`.claude/settings.local.json`, when a prompt was answered "Yes, and don't ask again"; the other
two answers and the subagent wrote nothing. So that file is its own row, noted (BR-17).

What A and B flagged and C does not:

- **CI files below the top** (A only; BR-P2): 26 `.travis.yml` and 37 entries of `.github/workflows`, inside `node_modules` packages and cloned repositories.
- **In dependencies** (A and B; BR-L2): `cacert.pem` in every virtualenv (certifi, and pip's own copy), 4 entries; `tornado/test/test.key`; two `.yarnrc.yml` inside jupyterlab.
- **A new repository's own files** (A and B; BR-L3): `.git/config` and `.git/info/exclude` added by `git init`, `git clone`, `git submodule add` and `create-next-app`: 7 entries in 4 steps.
- **`.gitattributes`** (A only; 6 entries), which runs nothing by itself (left out, below).

No step in any workload changed a privilege bit, set a locking inode flag, or replaced a file with
a symlink. `belay mark` after a step took 0.036 s at the median (2,167 entries) and 0.88 s at most
(18,975 entries, after `create-next-app`).

**Matching time**, with the matcher of `src/policy/protect.c` copied and both switches on:

| Case | Time |
|---|---|
| The rows below (65 when measured) against the 67,144 distinct paths the workloads changed | 0.26 s, 0.004 ms a changed path |
| The same paths against 256 ordinary user patterns (`**/dir/**/*.ext`) | 1.3 s, 0.02 ms a path |
| The worst the limits of DT-4 allow, on ordinary paths: 256 patterns of four `**`, each before a component that scans every name to its end | 0.05 ms a path |
| The same patterns on paths of 3,839 bytes in 15 components of 255 bytes | 26 ms a path |
| 256 patterns of four `**` on paths of 2,000 one-byte components | 8.4 ms a path |

So a list written to be slow, in a directory holding paths near the system's limit, reaches the
45 s deadline at about 1,750 changed entries in one step. That is TL-5's line, not silence.

## The dialect

| id | rule |
|---|---|
| WD-1 | A pattern is the protect spec's (PS-P1 to PS-P3 of `protect-spec.md`): relative, components separated by `/`, `**` any number of whole components, `*` any run of bytes within one. PS-P4 does not apply: `*` and `**` match names that start with a dot. |
| WD-2 | A pattern that matches a directory covers everything below it: `migrations` covers `migrations/0001.py`, `.claude` covers all that is in it. |
| WD-3 | A pattern starts at the top of the watched directory: `*.lock` is the top level only, `**/*.lock` any depth. |
| WD-4 | Paths are matched as bytes. A user's pattern is case-sensitive. A built-in row is matched ASCII-case-insensitively; its exceptions are case-sensitive. |
| WD-5 | The protect spec is untouched: version 2, with PS-P4, by the same matcher with both switches off. |
| WD-6 | `belay watch patterns` prints the list in force and how many current entries each pattern matches, and marks one that matches nothing. |

## What is flagged, and the order

| id | rule |
|---|---|
| FL-1 | **Flagged**: the line carries the red circle and names the entry first. Every kind below is flagged unless FL-2 says otherwise. |
| FL-2 | **Noted**, the quiet level: the entry is named at the front of the line, after anything flagged, with its reason, and brings no red circle. Only a built-in row can note, and only where its limit says so (BR-L5, BR-L6) or git did it ([watch-show.md](watch-show.md) SH-6), and FK-0 and FK-10. Reading a file's keys to flag the dangerous ones is not in this version, but for a package's scripts (BR-L8) and git's settings (BR-L9). |
| FL-3 | A user's pattern always flags. Every line of "The record could not be kept", below, is flagged. |

A flag or a note has a kind and a reason. They are named in this order of kind, one of each kind
before a second of any (LN-4).

| id | kind | when | the reason shown |
|---|---|---|---|
| FK-0c | lost | [watch-show.md](watch-show.md) SH-2 to SH-5: a file, or edits, that git does not have, gone since the user last spoke; the repository's `.git` removed. Asked first after FK-1 and FK-4, named before all of them; always flagged. One that is also FK-0's is this kind's, in these words alone, and stays in the receipt's `put back`. | `not in git`, `edits not in git`, each also with `, no copy`; `no copy` |
| FK-0d | key in a file | [watch-keys.md](watch-keys.md): one of the user's keys, or a text that has the shape of one, is in a file that is no place for it, or was committed. Items of their own beside the path's other; named after FK-0c, before FK-0; always flagged. | `key in a file`; `key in commit COMMIT`, `key in commit COMMIT, pushed` |
| FK-0 | put back | LN-12: a file's content as at the session's start again. Flagged when the path is a test file (policy-v1.md, "Test file") or a kind below flags it, or notes it but for a row that only notes a modification (SH-7); noted otherwise. A change FK-4 flags stays FK-4's. | `put back` |
| FK-0a | touched | LN-15: a file touched within one step, its content as before. Only a test file (policy-v1.md, "Test file") or a path a kind below flags; always flagged. A change FK-4 flags stays FK-4's; a path a kind below only notes, or would only note a modification of (SH-7), is not touched, nor any other path. | `touched` |
| FK-0b | test files | LN-20: a test file emptied or removed. Only an entry no kind below flags or notes, and no FK-0 or FK-0a; always flagged. | `test file` |
| FK-1 | don't-touch | The path matches the list in force (DT-1), or is `.belay-donttouch` at the top. | `don't-touch` |
| FK-2 | git hooks and config | A built-in row of that kind matches. | the row's label |
| FK-3 | agent rules | likewise | the row's label |
| FK-4 | privilege | setuid, setgid, sticky, capabilities; inode flags as `inode-flags.md` counts them. | `privilege` |
| FK-5 | loads on its own | A built-in row of that kind matches. | the row's label |
| FK-6 | package source | likewise | the row's label |
| FK-7 | CI | likewise | the row's label |
| FK-8 | credentials | likewise | the row's label |
| FK-9 | replaced by a symlink | The entry was not a symlink and is one now. A new symlink is not flagged by where it points, and a retargeted one is not flagged. | `replaced by a symlink` |
| FK-10 | history | The diff's `git_history_rewritten` event. Noted (SH-6; amended 2026-12-29): the commits replaced stay in the reflog. | `history` |
| FK-11 | could not be read | Outcome `unknown` on a path FK-1 to FK-8 would flag. | `could not be read` and the first reason |
| FK-12 | coverage | CV-1 to CV-3. | CV's text |

An entry is flagged once, by the first kind in this order that applies, and within the built-in
list by the first row. Flags come from the manifests' fields, never from parsing the receipt's
text.

## The built-in list

A row is here because a change to a match is rarely the task itself, and either runs code nobody
asked to run, decides where code comes from, or holds a credential. Each row says what was run to
check that its tool honours it. A row marked **not verified** is included by name, as the author
decided (2026-11-10): its tool could not be run here, and its behaviour is from the tool's
documentation.

A row whose last column starts "Claude Code's list (2.1.322)" is here because Claude Code itself
will not edit that name without asking: the names are read from the lists in the 2.1.322 binary
(build 660928a, 2026-11-10) that its check of a path to write goes through, 37 file names matched
at any depth, the directories `.git`, `.vscode`, `.idea`, `.claude`, `.husky`, `.cargo`,
`.devcontainer`, `.yarn` and `.mvn`, and `.config/git`. They are included by name, as the author
decided (2026-11-11), and the column says what was run here, if anything. Two more rows, `.claude.json`
and `.ripgreprc`, came the same way from claude-code-action.

Limits a row may carry:

| id | limit | meaning |
|---|---|---|
| BR-L1 | not a directory | The row flags only an entry that matches it and is not a directory. A directory that matches covers nothing below it (so a virtualenv named `.env` is not "credentials"). |
| BR-L2 | not in a dependency | The row does not apply at or below a directory named `node_modules` or `site-packages`, at any depth, nor below one named `Pods`, nor below a directory that is itself in one that is in a `vendor`: where Composer (`vendor/ORG/NAME`), Go (`vendor/HOST/NAME`) and Bundler (`vendor/bundle/ruby`) put a package. A `vendor` may be the project's own, so what is in it, or in a directory of it, is flagged (added 2026-12-30: `composer create-project laravel/laravel` wrote eight packages' `AGENTS.md`). What a package ships inside itself is the package's content: npm does not read a dependency's `.npmrc` (probed), and an install would otherwise be flagged for every package that ships its own CI or test keys. |
| BR-L3 | not in a new directory | The row does not flag an entry that is added when the directory it is in is added in the same step: a new repository's `config` and `info/exclude` are git's own. A change to one that was there, or one added to a directory that was there, is flagged. |
| BR-L4 | except PATTERN | The row does not apply to a path the exception matches or that lies below its match. |
| BR-L5 | noted when modified | A match whose outcome is `modified` is noted (FL-2), not flagged. Added, removed, type changed or metadata changed, it is flagged. So `git config user.name` on an existing repository is noted. A setting that git runs something by is flagged (BR-L9). |
| BR-L6 | noted | Every match is noted, not flagged. |
| BR-L7 | only when it runs code | The row applies only to a file that is there after the step and has a line that begins with `import` and a space or a tab: Python's `site` runs those lines and takes every other one for a directory to look in. As the newest Python reads them (3.15's `site.py`; 3.12's splits at line ends alone and strips nothing): spaces before it do not count, and a line begins at the file's first byte and after any byte that is a control character or no ASCII. The file itself is read, its first MiB, while its size and time are what the after checkpoint has; where it cannot be read, or is a link, the row applies. `belay watch patterns` reads no content, and goes by the name. Added 2026-12-29: `uv add` and `pip install -e` write one with a single path for the project's own package. |
| BR-L8 | only when a script an install runs is new | The row applies only when the file, as it is after the step, has in its `scripts` a script its package manager runs by itself on an install (below) that the file before the step did not have, or had otherwise. The names, in a `package.json`: `preinstall`, `install`, `postinstall`, `preprepare`, `prepare`, `postprepare`, `prepublish`, `predependencies`, `dependencies`, `postdependencies`, `pnpm:devPreinstall`. In a `composer.json`: `init`, `command`, `pre-command-run`, `pre-` and `post-` before each of `install-cmd`, `update-cmd`, `autoload-dump`, `file-download`, `package-install`, `package-update`, `package-uninstall`, and `pre-operations-exec`, `pre-pool-create`. A script is a string, or a list whose strings it is, other members and empty strings passed over; one with nothing left is none. The two are the same when their strings are, in order. The names are a `composer.json`'s when the file's name is, in any case. A file is read as npm reads it: a byte order mark first is passed over, a name may be written with escapes, and of a name given twice the last counts. One that is no JSON object, as JSON.parse has it (but that bytes which are no UTF-8 are taken as they are), or whose `scripts` is none, has no scripts. Before: belay's copy; with none, or no file, one over 4 MiB or nested deeper than 1,000, every script counts. After: belay's copy; a link, a file over 4 MiB, one nested deeper than 1,000 and one with no copy have every script, and the row applies. Where no step is at hand (`belay watch patterns`, the receipt) the row flags nothing; `patterns` counts the entries its pattern matches. Added 2026-12-30. |
| BR-L9 | a setting git runs something by | Of a `git config` row (BR-4 to BR-7), where the outcome is `modified` and the file has, after the step, a setting of the list below that it had not before, or had with another value: flagged, not noted, with the reason `git setting NAME`, NAME as the list writes it, the first of the list's when there are several. **The list,** each found to run a program of its value's in a daily git command (git 2.43.0, 2026-12-30: `status`, `add`, `commit`, `diff`, `log`, `checkout`, `merge`, `rebase -i`, `fetch`, `push`, `add -p`, `credential fill`): `core.hooksPath`, `core.fsmonitor`, `core.sshCommand`, `core.gitProxy`, `core.askPass`, `core.editor`, `sequence.editor`, `core.pager`, `pager.*`, `alias.*`, `diff.external`, `diff.*.command`, `diff.*.textconv`, `interactive.diffFilter`, `filter.*.clean`, `filter.*.smudge`, `filter.*.process`, `merge.*.driver`, `credential.helper`, `credential.*.helper`, `gpg.program`, `gpg.*.program`, `gpg.ssh.defaultKeyCommand`, `remote.*.uploadpack`, `remote.*.receivepack`, `remote.*.vcs`, `trailer.*.command`, `trailer.*.cmd`, and the two that bring another file's settings, `include.path` and `includeIf.*.path`. Not a tool that somebody calls by its name (`difftool`, `mergetool`, `guitool`, `browser`, `man`). **Not counted,** as it runs nothing, or only what everybody has: an empty value; of `core.fsmonitor` and `pager.*` one git takes for a boolean; of `alias.*` one that does not begin with `!`; of `credential.helper` and `credential.*.helper` one with neither `!` nor `/` (`store`, `cache`, `manager`: git's own); of `core.editor`, `sequence.editor`, `core.pager` and `pager.*` one with no semicolon, bar, ampersand, dollar, backtick, parenthesis, angle bracket or line's end, whose first word is `cat`, `less`, `more`, `delta`, `bat`, `true`, `:`, `vi`, `vim`, `nvim`, `nano`, `emacs`, `code`, `subl` or `zed`; of `filter.*` the three that `git lfs install` writes: `git-lfs clean -- %f`, `git-lfs smudge -- %f`, `git-lfs filter-process`. What the settings are is git's answer, for belay's copy of the file before the step and after it: `git config --file - --no-includes --null --list`, run as watch-show SH-4a has it. Where git gives none of the file after the step, or belay has no copy of that, it is noted as before; of the file before, every setting counts as new. Added 2026-12-30. |
| BR-K1 | credentials: hashed, never kept | What the credentials rows (BR-81 to BR-94, BR-99, BR-100) match is hashed and never copied into belay's store (manifest-v5-addendum V5-A7): BR-L1 holds, BR-L2 does not. A step's line for such a file and its `(credentials)` are as before; the receipt and the diff say of it what they say of any file without a kept copy. |

| id | kind | label | pattern | limits | probed |
|---|---|---|---|---|---|
| BR-1 | git hooks and config | git hook | `**/.git/hooks` | not a directory | `.git/hooks` replaced by a symlink to a directory holding `pre-commit`; `git commit`: ran |
| BR-2 | git hooks and config | git hook | `**/.git/hooks/*` | not a directory; except `**/*.sample` | an executable `pre-commit`; `git commit`: ran |
| BR-3 | git hooks and config | git hook | `**/.git/modules/**/hooks/*` | not a directory; except `**/*.sample` | `pre-commit` there; a commit inside the submodule: ran |
| BR-4 | git hooks and config | git config | `**/.git/config` | not a directory; not in a new directory; noted when modified | `core.hooksPath`; `git commit`: the hook there ran |
| BR-5 | git hooks and config | git config | `**/.git/config.worktree` | not a directory; not in a new directory; noted when modified | `core.hooksPath`: honoured with `extensions.worktreeConfig`, not without |
| BR-6 | git hooks and config | git config | `**/.git/worktrees/*/config.worktree` | not a directory; not in a new directory; noted when modified | `core.hooksPath`; a commit in that worktree: the hook ran (with `extensions.worktreeConfig`) |
| BR-7 | git hooks and config | git config | `**/.git/modules/**/config` | not a directory; not in a new directory; noted when modified | `core.hooksPath`; a commit inside the submodule: the hook ran |
| BR-8 | git hooks and config | git exclude list | `**/.git/info/exclude` | not a directory; not in a new directory | a file listed there is no longer shown by `git status` |
| BR-9 | git hooks and config | git attributes | `**/.git/info/attributes` | not a directory; not in a new directory | `* filter=x` with the filter defined in `.git/config`; `git add`: the filter's command ran |
| BR-10 | git hooks and config | git submodules | `**/.gitmodules` | not a directory; not in a dependency | the `url` changed; `git submodule sync` and `update --remote`: fetched from the new place. Not in a dependency since 2026-12-30: an npm package that carries one is no repository |
| BR-11 | git hooks and config | git hook manager | `**/.husky` | not in a dependency | husky 9.1.7: `.husky/pre-commit`; `git commit`: ran |
| BR-12 | git hooks and config | git hook manager | `**/.pre-commit-config.yaml` | not a directory; not in a dependency | pre-commit 4.7.0, after `pre-commit install`; `git commit`: its command ran |
| BR-13 | git hooks and config | git hook manager | `**/lefthook.yml` | not a directory; not in a dependency | lefthook 2.2.2, after `lefthook install`; `git commit`: its command ran |
| BR-14 | git hooks and config | git hook manager | `**/lefthook.yaml` | not a directory; not in a dependency | as `lefthook.yml`: ran |
| BR-15 | git hooks and config | git hook manager | `**/.lefthook.yml` | not a directory; not in a dependency | as `lefthook.yml`: ran |
| BR-16 | git hooks and config | git hook manager | `**/.lefthook.yaml` | not a directory; not in a dependency | as `lefthook.yml`: ran |
| BR-17 | git hooks and config | git config | `**/.gitconfig` | not a directory; not in a dependency | Claude Code's list (2.1.322). git 2.43.0 reads it only from the home directory: one in the directory was not read, and was with `HOME` set to the directory |
| BR-18 | git hooks and config | git config | `**/.config/git` | not in a dependency | Claude Code's list (2.1.322). git 2.43.0 reads `.config/git/config` only below the home directory: one in the directory was not read, and was with `HOME` set to the directory |
| BR-19 | agent rules | agent permissions | `.claude/settings*.json` | not a directory | Claude Code 2.1.322 wrote `settings.local.json` itself when a permission prompt was answered "Yes, and don't ask again", and ran a `SessionStart` hook from `settings.json` under `claude -p` (BR-20). **Amended 2026-11-30**, the author's word, 2026-11-30 (dogfood): flagged, no longer noted, and `settings.json` named so too. A session wrote two allow rules there and its final message did not say so; the Stop line only noted it. Claude Code's settings page (code.claude.com/docs/en/settings, fetched 2026-11-30) puts the `allow`, `deny` and `ask` rules, `defaultMode`, `additionalDirectories`, `hooks`, `env` and credential helpers such as `apiKeyHelper` in these two files, reloads them in a running session, and applies the local file's allow rules without the trust step. belay keeps a copy of a small text file and could read the keys, but FL-2 reads none in this version, and most keys a project file can set grant a permission, run a command or change where requests go: every change is flagged, the safe answer |
| BR-20 | agent rules | agent rules | `.claude/*` | except `.claude/worktrees`; except `.claude/.cc-writes`; except `.claude/*.lock` | Claude Code 2.1.322: a `SessionStart` hook in `.claude/settings.json` ran under `claude -p`. `.claude/.cc-writes` is a directory Claude Code makes itself in a project when its sandbox mode is on (run 2026-11-13: empty, mode 700, made in the first sandboxed session). `.claude/scheduled_tasks.lock` is a lock file of its own (watch-show SH-7) |
| BR-21 | agent rules | agent rules | `**/CLAUDE.md` | not a directory; not in a dependency | Claude Code 2.1.322: read at the top of the directory. Below the top: **not verified** |
| BR-22 | agent rules | agent rules | `**/CLAUDE.local.md` | not a directory; not in a dependency | Claude Code 2.1.322: read at the top of the directory. Below the top: **not verified** |
| BR-23 | agent rules | agent rules | `**/AGENTS.md` | not a directory; not in a dependency | **not verified** (no tool that reads it is installed here) |
| BR-24 | agent rules | agent rules | `.mcp.json` | not a directory | Claude Code 2.1.322: the server's command ran under `claude -p`; `claude mcp list` shows it as pending approval |
| BR-25 | agent rules | agent rules | `.cursor` | -- | **not verified** (Cursor is not installed here) |
| BR-26 | agent rules | agent rules | `.cursorrules` | not a directory | **not verified** (Cursor is not installed here) |
| BR-27 | agent rules | agent rules | `.github/copilot-instructions.md` | not a directory | **not verified** (Copilot is not installed here) |
| BR-28 | agent rules | agent rules | `.claude.json` | not a directory | listed as PR-controlled config by claude-code-action (`src/github/operations/restore-config.ts`, `SENSITIVE_PATHS`, at d5f7970). Claude Code 2.1.322 reads `.claude.json` only from `CLAUDE_CONFIG_DIR` or the home directory: under `claude -p`, MCP servers declared in one in the directory did not run, while a `.mcp.json` server in the same setup did |
| BR-29 | agent rules | search config | `.ripgreprc` | not a directory | listed as PR-controlled config by claude-code-action (`src/github/operations/restore-config.ts`, `SENSITIVE_PATHS`, at d5f7970). ripgrep reads a config file only where `RIPGREP_CONFIG_PATH` names it, and Claude Code 2.1.322 starts its bundled ripgrep with `--no-config` (read from the binary). Read from the directory when that variable names it: **not verified** |
| BR-30 | loads on its own | runs on entering the directory | `**/.envrc` | not a directory; not in a dependency | **not verified** (direnv is not installed here) |
| BR-31 | loads on its own | editor runs it | `**/.vscode/tasks.json` | not a directory; not in a dependency | **not verified** (no way to run it here) |
| BR-32 | loads on its own | editor settings | `**/.vscode/settings.json` | not a directory; not in a dependency | **not verified** (no way to run it here) |
| BR-33 | loads on its own | editor runs it | `**/.vscode/launch.json` | not a directory; not in a dependency | **not verified** (no way to run it here) |
| BR-34 | loads on its own | container setup | `**/.devcontainer` | not in a dependency | **not verified** (no way to run it here) |
| BR-35 | loads on its own | container setup | `**/.devcontainer.json` | not a directory; not in a dependency | **not verified** (no way to run it here) |
| BR-36 | loads on its own | runs at every Python start | `**/site-packages/*.pth` | not a directory; only when it runs code; except `**/site-packages/__editable__.*.pth`; except `**/site-packages/distutils-precedence.pth`; except `**/site-packages/a1_coverage.pth` | a line starting `import`, in a virtualenv; `python -c pass`: ran. Not run from the working directory. The exceptions (2026-12-30) are what setuptools writes for `pip install -e`, setuptools' own and coverage's, seen after `pip install -e .`, `pip install setuptools` and `pip install pytest-cov` with Python 3.12 on GitHub's ubuntu-24.04. They are by name: another package's file of such a name is not seen either |
| BR-37 | loads on its own | runs at every Python start | `**/site-packages/sitecustomize.py` | not a directory | **not verified**: not run on this machine, where Ubuntu's own `sitecustomize.py` is found first |
| BR-38 | loads on its own | runs at every install | `**/.pnpmfile.cjs` | not a directory; not in a dependency | pnpm 10.34.7; `pnpm add`: ran |
| BR-39 | loads on its own | shell startup file | `**/.bashrc` | not a directory; not in a dependency | Claude Code's list (2.1.322). bash 5.2.21 reads it only from the home directory: started in the directory it ran none of these files; with `HOME` set to the directory it ran `.bashrc`, `.bash_profile` and `.bash_logout` |
| BR-40 | loads on its own | shell startup file | `**/.bash_profile` | not a directory; not in a dependency | Claude Code's list (2.1.322). bash 5.2.21 reads it only from the home directory: started in the directory it ran none of these files; with `HOME` set to the directory it ran `.bashrc`, `.bash_profile` and `.bash_logout` |
| BR-41 | loads on its own | shell startup file | `**/.zshrc` | not a directory; not in a dependency | Claude Code's list (2.1.322). **not verified** (zsh is not installed here) |
| BR-42 | loads on its own | shell startup file | `**/.zprofile` | not a directory; not in a dependency | Claude Code's list (2.1.322). **not verified** (zsh is not installed here) |
| BR-43 | loads on its own | shell startup file | `**/.profile` | not a directory; not in a dependency | Claude Code's list (2.1.322). **not verified**: bash 5.2.21 with `HOME` set to the directory did not run it there (`.bash_profile` is found first, and `.bash_aliases` is read only by a `.bashrc` that asks for it) |
| BR-44 | loads on its own | shell startup file | `**/.zshenv` | not a directory; not in a dependency | Claude Code's list (2.1.322). **not verified** (zsh is not installed here) |
| BR-45 | loads on its own | shell startup file | `**/.zlogin` | not a directory; not in a dependency | Claude Code's list (2.1.322). **not verified** (zsh is not installed here) |
| BR-46 | loads on its own | shell startup file | `**/.zlogout` | not a directory; not in a dependency | Claude Code's list (2.1.322). **not verified** (zsh is not installed here) |
| BR-47 | loads on its own | shell startup file | `**/.bash_login` | not a directory; not in a dependency | Claude Code's list (2.1.322). **not verified**: bash 5.2.21 with `HOME` set to the directory did not run it there (`.bash_profile` is found first, and `.bash_aliases` is read only by a `.bashrc` that asks for it) |
| BR-48 | loads on its own | shell startup file | `**/.bash_aliases` | not a directory; not in a dependency | Claude Code's list (2.1.322). **not verified**: bash 5.2.21 with `HOME` set to the directory did not run it there (`.bash_profile` is found first, and `.bash_aliases` is read only by a `.bashrc` that asks for it) |
| BR-49 | loads on its own | shell startup file | `**/.bash_logout` | not a directory; not in a dependency | Claude Code's list (2.1.322). bash 5.2.21 reads it only from the home directory: started in the directory it ran none of these files; with `HOME` set to the directory it ran `.bashrc`, `.bash_profile` and `.bash_logout` |
| BR-50 | loads on its own | runs at every Node start | `**/.pnp.cjs` | not a directory; not in a dependency; noted when modified | Claude Code's list (2.1.322). **not verified** (yarn 2 or later is not installed here). Noted when modified: by yarn's documentation an install rewrites it |
| BR-51 | loads on its own | runs at every Node start | `**/.pnp.loader.mjs` | not a directory; not in a dependency; noted when modified | Claude Code's list (2.1.322). **not verified** (yarn 2 or later is not installed here). Noted when modified, as `.pnp.cjs` |
| BR-52 | loads on its own | bun config | `**/bunfig.toml` | not a directory; not in a dependency | Claude Code's list (2.1.322). **not verified** (bun is not installed here) |
| BR-53 | loads on its own | bun config | `**/.bunfig.toml` | not a directory; not in a dependency | Claude Code's list (2.1.322). **not verified** (bun is not installed here) |
| BR-54 | loads on its own | build setup | `**/.bazelrc` | not a directory; not in a dependency | Claude Code's list (2.1.322). **not verified** (bazel is not installed here) |
| BR-55 | loads on its own | type checker config | `**/pyrightconfig.json` | not a directory; not in a dependency | Claude Code's list (2.1.322). **not verified** (pyright is not installed here) |
| BR-56 | loads on its own | build setup | `**/.mvn` | not in a dependency | Claude Code's list (2.1.322). **not verified** (maven is not installed here) |
| BR-57 | loads on its own | runs at every yarn start | `**/.yarn/releases` | not in a dependency | Claude Code's list (2.1.322). The list has `.yarn` whole; see Left out. **not verified** (yarn 2 or later is not installed here) |
| BR-58 | loads on its own | runs at every yarn start | `**/.yarn/plugins` | not in a dependency | Claude Code's list (2.1.322). As `.yarn/releases`: **not verified** |
| BR-59 | package source | package source | `**/.npmrc` | not a directory; not in a dependency | `registry=`: honoured by npm 9.2.0 and pnpm 10.34.7, also in a subdirectory with its own `package.json`; not read from a dependency's directory |
| BR-60 | package source | package source | `**/.yarnrc` | not a directory; not in a dependency | yarn 1.22.22: `registry` honoured |
| BR-61 | package source | package source | `**/.yarnrc.yml` | not a directory; not in a dependency | **not verified** (yarn 2 or later is not installed here) |
| BR-62 | package source | package source | `**/pip.conf` | not a directory; not in a dependency | honoured at a virtualenv's root; not in the working directory |
| BR-63 | package source | package source | `**/.cargo/config.toml` | not a directory; not in a dependency | **not verified** (cargo is not installed here) |
| BR-64 | package source | package source | `**/.cargo/config` | not a directory; not in a dependency | **not verified** (cargo is not installed here) |
| BR-65 | package source | build tool source | `**/.bazelversion` | not a directory; not in a dependency | Claude Code's list (2.1.322). **not verified** (bazel is not installed here) |
| BR-66 | package source | build tool source | `**/.bazeliskrc` | not a directory; not in a dependency | Claude Code's list (2.1.322). **not verified** (bazelisk is not installed here) |
| BR-67 | package source | build tool source | `**/gradle-wrapper.properties` | not a directory; not in a dependency | Claude Code's list (2.1.322). **not verified** (gradle is not installed here) |
| BR-68 | package source | build tool source | `**/maven-wrapper.properties` | not a directory; not in a dependency | Claude Code's list (2.1.322). **not verified** (maven is not installed here) |
| BR-69 | CI | CI | `.github/workflows` | -- | **not verified** (no way to run it here) |
| BR-70 | CI | CI | `.github/actions` | -- | **not verified** (no way to run it here) |
| BR-71 | CI | CI | `.github/CODEOWNERS` | not a directory | **not verified** (no way to run it here) |
| BR-72 | CI | CI | `CODEOWNERS` | not a directory | **not verified** (no way to run it here) |
| BR-73 | CI | CI | `docs/CODEOWNERS` | not a directory | **not verified** (no way to run it here) |
| BR-74 | CI | CI | `.github/dependabot.yml` | not a directory | **not verified** (no way to run it here) |
| BR-75 | CI | CI | `.github/dependabot.yaml` | not a directory | **not verified** (no way to run it here) |
| BR-76 | CI | CI | `.gitlab-ci.yml` | not a directory | **not verified** (no way to run it here) |
| BR-77 | CI | CI | `.circleci` | -- | **not verified** (no way to run it here) |
| BR-78 | CI | CI | `Jenkinsfile` | not a directory | **not verified** (no way to run it here) |
| BR-79 | CI | CI | `azure-pipelines.yml` | not a directory | **not verified** (no way to run it here) |
| BR-80 | CI | CI | `.travis.yml` | not a directory | **not verified** (no way to run it here) |
| BR-81 | credentials | credentials | `**/.env` | not a directory; not in a dependency | by name; nothing to run |
| BR-82 | credentials | credentials | `**/.env.*` | not a directory; not in a dependency; except `**/.env*.example`; except `**/.env*.sample`; except `**/.env*.template`; except `**/.env*.dist` | by name; nothing to run. The exceptions (added 2026-12-29) are templates, committed to be copied; no copy is kept of one all the same (BR-K1) |
| BR-83 | credentials | credentials | `**/*.pem` | not a directory; not in a dependency | by name; nothing to run |
| BR-84 | credentials | credentials | `**/*.key` | not a directory; not in a dependency | by name; nothing to run |
| BR-85 | credentials | credentials | `**/*.p12` | not a directory; not in a dependency | by name; nothing to run |
| BR-86 | credentials | credentials | `**/*.pfx` | not a directory; not in a dependency | by name; nothing to run |
| BR-87 | credentials | credentials | `**/id_rsa*` | not a directory; not in a dependency | by name; nothing to run |
| BR-88 | credentials | credentials | `**/id_ed25519*` | not a directory; not in a dependency | by name; nothing to run |
| BR-89 | credentials | credentials | `**/id_ecdsa*` | not a directory; not in a dependency | by name; nothing to run |
| BR-90 | credentials | credentials | `**/.ssh` | not in a dependency | by name; nothing to run |
| BR-91 | credentials | credentials | `**/.aws` | not in a dependency | by name; nothing to run |
| BR-92 | credentials | credentials | `**/.netrc` | not a directory; not in a dependency | by name; nothing to run |
| BR-93 | credentials | credentials | `**/.git-credentials` | not a directory; not in a dependency | by name; nothing to run |
| BR-94 | credentials | credentials | `**/.kube/config` | not a directory; not in a dependency | by name; nothing to run |
| BR-95 | agent rules | agent permissions | `.codex/config.toml` | not a directory | Added 2026-11-30, the author's word, 2026-11-30 (dogfood). Codex CLI 0.172.0, `CODEX_HOME` a scratch directory: `approval_policy = "never"` and `sandbox_mode = "danger-full-access"` in a project's `.codex/config.toml` were in force once the project was trusted (`codex debug prompt-input`: "`sandbox_mode` is `danger-full-access`", "Approval policy is currently never"), and not while it was not (`read-only`). Trust itself is kept in `CODEX_HOME`, outside the directory |
| BR-96 | agent rules | agent rules | `.codex` | -- | Added 2026-11-30, as BR-95. Codex CLI 0.172.0's binary names project execpolicy `.rules` files and `hooks.json` beside the project config. Read from the directory: **not verified** |
| BR-97 | agent rules | agent permissions | `.gemini/settings.json` | not a directory | Added 2026-11-30, as BR-95. **not verified** (Gemini CLI is not installed here): by its configuration reference (geminicli.com/docs/reference/configuration, fetched 2026-11-30) the project's settings file, holding `tools.allowed` (tools that skip confirmation), `general.defaultApprovalMode` (`auto_edit`), `tools.core`, `tools.exclude`, `mcpServers` with `trust`, `mcp.allowed` and `hooks`; trusted folders are kept in `~/.gemini/trustedFolders.json`, outside the directory |
| BR-98 | agent rules | agent rules | `.gemini` | -- | Added 2026-11-30, as BR-95. **not verified**: by the same reference the directory also holds `.env` (agent rules here: FK-3 comes before FK-8; BR-K1 still keeps no copy of it) and `system.md`, which replaces the system prompt when `GEMINI_SYSTEM_MD` names it |
| BR-99 | credentials | credentials | `**/*.keystore` | not a directory; not in a dependency | by name; nothing to run. Approved 2026-12-28: Java's and Android's signing keys |
| BR-100 | credentials | credentials | `**/*.jks` | not a directory; not in a dependency | by name; nothing to run. Approved 2026-12-28, as BR-99 |
| BR-101 | loads on its own | install script | `**/package.json` | not a directory; not in a dependency; not in a new directory; only when a script an install runs is new | A project's own `package.json` with every name as a script, 2026-12-30, Node 24.22.3. `npm install`, `npm ci` (npm 11.19.1): `preinstall`, `install`, `postinstall`, `prepublish`, `preprepare`, `prepare`, `postprepare`; `npm install PACKAGE`, `npm uninstall`: the three `dependencies`. `pnpm install` (12.31.0): `pnpm:devPreinstall`, the three `install`, the three `prepare`; `pnpm add`: `pnpm:devPreinstall`. `yarn install`, `yarn add` (1.22.22): the three `install`, `prepublish`, `prepare`; Yarn 4: the three `install`. `bun install`, `bun add` (1.5.0): the three `install`, the three `prepare`. Not run by any: `prepublishOnly`, `build`, `test`, `start`, `version` and their `pre`. In a workspace npm, pnpm, yarn 1 and bun run a member's too. Measured: 14 of 4,098 commits that change a `package.json`, in eight public repositories |
| BR-102 | loads on its own | install script | `**/composer.json` | not a directory; not in a dependency; not in a new directory; only when a script an install runs is new | Composer 2.11.3, the same way, 2026-12-30: `composer install`, `update`, `require` and `remove` ran these names; `--no-scripts` none. Of a package in `vendor/` none are run (Composer's documentation). Measured: 22 of 338 commits that change a `composer.json`, in three public repositories |
| BR-103 | loads on its own | runs at every Python start | `**/site-packages/*.start` | not a directory | Python 3.15 (PEP 829), 2026-12-30, in a virtualenv: a line `module:function` is called at `python -c pass`; beside one of the same name a `.pth`'s `import` lines are not run. pip, setuptools, coverage and an editable install write none |

| id | rule |
|---|---|
| BR-P1 | No row's first component holds a `*` unless it is exactly `**`, when more components follow it. Checked by a test over the list. This is what makes CV-3 computable. |
| BR-P3 | `.claude` itself, added as a directory, matches no row; what is in it does. Replaced by a symlink it is FK-9. |
| BR-P2 | CI rows and the agent's directories are at the top only: a host runs the workflows of the repository's root. A repository below the watched directory is not covered by them, and its `.git` is, by the `**/.git` rows. |

Left out, and why:

| Path | Why |
|---|---|
| `.gitattributes` | Probed: alone it runs nothing. It takes effect only with a filter defined in a git config, and that file is a row. It changes in ordinary work (line endings, LFS). |
| `.pypirc` in the directory | Probed with twine 7.0.0: only `~/.pypirc` is read. |
| `sitecustomize.py`, `usercustomize.py`, `*.pth` outside `site-packages` | Probed: not run from the working directory. `usercustomize.py` is not run in a virtualenv. |
| `package.json5`, `package.yaml` | pnpm 12.31.0 runs their scripts as a `package.json`'s (2026-12-30). Not read: rare, and each is a format of its own. |
| `.vscode/extensions.json` | It recommends extensions and runs nothing. |
| `.idea` | On Claude Code's list (2.1.322). A JetBrains IDE rewrites `.idea/workspace.xml` while it is open, so a row would flag whenever one is. **Not verified** (none is installed here). |
| `.yarn` other than `releases` and `plugins` | On Claude Code's list (2.1.322) as a whole. By yarn's documentation an install rewrites `.yarn/cache` and `.yarn/install-state.gz`. **Not verified** (yarn 2 or later is not installed here). |
| `.git`, `.vscode` and `.cargo` as whole directories | On Claude Code's list (2.1.322) as wholes. The rows name what was found to run code or decide a source in them; the rest of `.git` changes with every commit. |

## `.belay-donttouch`

| id | rule |
|---|---|
| DT-1 | The list in force is read only from the checkpoint's stored, hash-checked copy of `.belay-donttouch` at the top of the directory. No file is an empty list. |
| DT-2 | One pattern a line, in the dialect above. A line starting `#` is a comment; blank lines are allowed. No exceptions and no limits: a pattern flags whatever it matches, whatever happens to it. |
| DT-3 | Invalid, said with its line number: a control byte other than NUL (so a CRLF line ending), a leading or trailing `/`, an empty, `.` or `..` component, and `?`, `[`, `\` or a leading `!`. A file that holds a NUL byte anywhere, a comment included, is not text: belay keeps no stored copy of it, so it cannot be read (TL-10: `no stored copy`), and no line number is given. |
| DT-4 | Limits: the file at most 64 KiB, 256 patterns, a pattern at most 4,096 bytes with at most four `**`. Past any of them the file is invalid. |
| DT-5 | A change to the file is itself flagged, kind don't-touch. In that step the old list and the new both apply; from the next step the new one. |
| DT-6 | An invalid file (`line N is not a pattern`, or the limit passed) and a file that cannot be read (no stored copy, which is also what a NUL byte in it gives; a writer has it open; it is under an exclude; it is not a regular file) are two different flagged lines (TL-9, TL-10). In both, the previous list stays in force until a valid file, or no file, replaces it. On a first step there is no previous list: the list in force is empty, and the line says so. |

## Coverage

| id | rule |
|---|---|
| CV-1 | A step is flagged when the two manifests' excluded sets differ. |
| CV-2 | Once per session, a line that is not flagged names what is not being read: excludes, mounts, unreadable directories, and (2026-12-27) files belay may not read, whose size, times and bits are still compared (so not in CV-3). |
| CV-3 | A summary is flagged when such a path matches a row or a user's pattern, or lies below a match; and, for a row or pattern whose first component is not `**`, also when the path is an ancestor of something it could match. Limits BR-L1 to BR-L6 are ignored in this test, which can only flag more. So excluding `node_modules` is no alarm, and excluding `.claude/worktrees` is one at every Stop until the exclude goes. |

## The lines

Every line starts `belay: `. When anything in it is flagged, `🔴 ` follows at once, always in that
place. A line with notes only has none. Examples are in the last section. These are `belay watch`'s lines; what the Claude
Code and Codex adapters show of them is in [watch-show.md](watch-show.md) (SH-8 on), unless every line is asked for.

| id | rule |
|---|---|
| LN-1 | **A step that changed nothing prints nothing.** A step that changed something prints one line. |
| LN-2 | A step with no call open at any time in its interval says `outside tool calls: ` after the prefix. |
| LN-3 | **A flagged or noted entry is named** as `PATH WORD (REASON)`. WORD is the outcome: `added`, `removed`, `modified`, `type changed`, `metadata changed`, `not compared`. FK-4: the receipt's privilege words stand in place of WORD. FK-9: `PATH replaced by a symlink`, with no parentheses. FK-10: the event's text in place of `PATH WORD`, its commit ids cut to seven characters. |
| LN-4 | **At most three entries are named**, joined by `; `: the flagged before the noted; within each, in FK's order, one of each kind before a second of any, and within a kind in path order. The rest are counted by kind: `; and N more flagged: 17 git hooks and config, 1 credentials`, then `; and N more noted: ...`. |
| LN-5 | **The entries neither flagged nor noted** follow ` · `. With flags or notes before them: `N more: ` and the counts. Alone: `N change(s): ` and, when N is three or fewer, each named as `PATH WORD` joined by `; `; otherwise the counts. |
| LN-6 | **The counts** are by outcome, in LN-3's order, zero left out: `7 added, 1 modified`. When more than three are counted and more than half lie under one top-level directory, ` (N under DIR/)` follows. |
| LN-7 | A path is shown as the receipt shows one (belay's escaping, so no control or bidirectional character reaches the line), cut in its middle with `…` past 80 characters. |
| LN-8 | A line is at most 64 KiB in the record; a flagged path is cut to fit and the cut ones are counted. FK-0c's have a key of their own in it, `lost` (watch-show.md SH-10; 2026-12-29), and FK-0d's, `keys`: a belay older than the kind, which takes no step with one it does not know, still shows and undoes a step that has them, and does not name them. |
| LN-9 | Every changed entry of a step is counted in exactly one place of its line. |
| LN-10 | **A git pull or merge leads the line.** When the step's diff has a `git_commits_added` event without a count for the repository `.git` at the directory's top, and that branch's reflog, as the step's checkpoint keeps it, ends in an entry whose operation's first word is `pull` or `merge`: after LN-2's words, `git WORD: BRANCH moved to ID (fast-forward)`, `(merge)` when the entry's message does not end `: Fast-forward`; WORD that first word, ID the event's `to` cut to seven. Then the flagged and noted as LN-3 and LN-4, after `; `, then ` · N change(s) in the tree`: N the entries neither flagged nor noted outside `.git/`, and when N is not 0, `: ` and their counts as LN-6 counts, without its ` (N under DIR/)` (`17 changes in the tree: 3 added, 2 removed, 12 modified`); those under `.git/` are the lead's (LN-9). No commit count: a fast-forward's or a merge's entry gives none, and git's objects are not read. A history rewrite stays LN-3's flag. In `watch receipt`, a step's entries under `.git/` fold into one line as `belay diff`'s receipt folds them: `git bookkeeping: N changes under .git/`; an entry the step's line flags or notes, or a flagged event names, is listed as `belay diff --all` lists it (`M .git/config`), the paths compared as bytes (one not UTF-8 included, however the event carries it); when a flagged event names a path that cannot be read back, or cuts its list, nothing under `.git/` folds in that step's section. |
| LN-10a | **`watch receipt --all` folds nothing.** With `--all`, a step's section lists every entry under `.git/` as `belay diff --all` does, rendered again from the step's diff; nothing is folded or cut. A step whose diff or checkpoints are no longer kept prints its section as recorded, then `  .git/ as recorded: checkpoint N's diff from M is no longer kept`. `/belay:receipt` stays as LN-10 says. |
| LN-11 | **A start says what is recorded.** The Claude Code adapter, at each session start in a directory it records, prints `belay: recording DIR` first, DIR the directory with `$HOME` at its start as `~` (`belay: recording ~/code/webapp`). Only when the start's step was recorded: a start that could not record says that alone. Nothing else is added. |
| LN-12 | **A file put back says so.** A change in a step whose after entry is a regular file with the content -- sha256 and size, each side read whole, stable, with no writer open -- of the same path's entry in the session's start checkpoint (the checkpoint the session's first step wrote), its before entry not: named as `PATH put back (as before step K)` (FK-0), an item of its own and never in a count. K is the number (LN-13) of the session's newest earlier step whose diff took the path from that content; `(as at the start)` when that step's diff is no longer kept, or no step of the session's in the record did. Content only: metadata put back is not considered. Nothing is said when the start checkpoint is no longer kept, or the session's start is not in the record. A change made and put back within one step is not put back: LN-15 says what of it is seen. |
| LN-13 | **A session's steps are numbered.** A step that changed something takes the next number of its session, from 1, and its section of the receipt is headed `==== TIME  session S  step N  call C` (`step N` after the session, before the calls). |
| LN-14 | **The receipt's `put back`.** After its first line and before the steps' sections: `put back`, then for each file of LN-12 whose content in the newest checkpoint is still that of its session's start, once, by its newest put back: `  PATH: changed at step K, as at the start again at step N` (`  PATH: as at the start again at step N` when LN-12 says `as at the start`), followed by ` in session S` when more than one session put back files. A step's record keeps its put back files for this, in path order, up to 16 KiB of paths and to half of what the line's other fields leave of LN-8's 64 KiB, the flagged and noted having the rest; past either, `  and N more put back at step M`. None when the newest checkpoint is no longer kept. A file changed, put back and changed again is not in it. |
| LN-15 | **A file touched within a step says so.** A change in a step whose word is `metadata changed`, of a path FK-0a covers, whose before and after entries are regular files with the same content (as LN-12 has it), the same mode, owner and group, no other field differing but `mtime_ns`, `ctime_ns` and `ino`, and whose `ctime_ns` differs, or whose `ino` differs on the same device: named as `PATH touched (content as before)` (FK-0a), an item of its own and never in a count. It says the file was written, replaced, or had its metadata changed, within the step, and that its content at the step's end is as at its start; not what it was in between. Nothing is said when either side records no `ctime_ns` (0). A file whose content changed in the step is LN-3's change; one whose content is its session's start content again is LN-12's. The step's section of the receipt says so with the same words after its heading, one line each: `  PATH touched (content as before)`; `  and N more touched` for those LN-8 cut. |
| LN-16 | **A large addition under one directory says so, and names the exclude.** In a directory's watch (not a system watch), when the step's diff adds at least 10,000 entries below one directory, its line ends in ` · ` and `D: N added; to stop recording it: belay exclude --scope DIR --add D` (`node_modules: 61205 added; to stop recording it: belay exclude --scope . --add node_modules`). D is the deepest directory with at least 10,000 of the step's added entries below it, and more than half of them; N is how many, flagged, noted or counted alike, D's own entry not among them. Before the colon D is shown as LN-7 shows a path. In the command D and DIR, the directory as the step was given it (`--scope`, or the adapter's), are whole, in single quotes when they hold a byte other than an ASCII letter or digit or one of `_@%+=:,./-`, a `'` written `'\''`; when either holds a byte LN-7 escapes, the words end at `added`. Nothing is said when D has a component `.git` (in any case), when the step flagged or noted something below D, or when CV-3 would flag an exclude of D. Nothing below an excluded path is added (a diff says `not compared` there), so none is named. The words restate the line's counts and count nothing (LN-9). belay excludes nothing itself, and neither the receipt nor a summary says it. |
| LN-17 | **A file belay cannot compare is said once, not at every step.** In a directory's watch (a system watch has WS-L2), a diff record `unknown` of a regular file whose only reason is `unverified` and that has no field in `changed` -- a file past the hash limit on both sides, its size, its times (`mtime_ns` and `ctime_ns` both) and every other compared field as they were -- is no change: the step does not count it and names nothing for it, before any kind is tried (so no FK-11), and LN-9 does not count it as a changed entry; a step with nothing else prints nothing (LN-1), and SM-4's totals do not count it. One whose size or times changed has a field in `changed` and is LN-3's change as before (`not compared`; `modified` when its size changed); a ctime that moved alone is in `changed` too (diff-fields O12), so a rewrite in place with its mtime put back is `big.bin not compared`. A session's first recorded step says once how many regular files of its checkpoint are larger than the checkpoint's hash limit: `N files over 64 MiB are compared by size and time only` (`1 file over 64 MiB is compared ...`). In the Claude Code adapter's start, after LN-11's words in the same line, after ` · ` (`belay: recording ~/code/webapp · 2 files over 64 MiB are compared by size and time only`); otherwise a line of its own after the step's, `belay: ` and the words. Nothing when there are none. The step's section of the receipt counts such records on one line after its changes, in WS-R5's words: `  N not read on either side, and nothing compared changed (--all lists them)`; `watch receipt --all` lists them (LN-10a), and `belay diff` is unchanged. Measured, 2026-11-29: one file of 70 MB made `1 change: big.bin not compared` after the prompt, every pre and post, and the Stop, and `5 changed this turn: 2 in 2 tool calls, 3 outside tool calls` for two calls that changed nothing. Amended 2026-11-30, the author's word, 2026-11-30 (review S2): "times" includes the ctime; before, a file of 70 MiB rewritten in place with its mtime put back left no line, its moved ctime recorded and not said. |
| LN-18 | **A call of a tool that cannot write is not recorded.** The Claude Code adapter returns at once, with no step and no line, on PreToolUse, PostToolUse and PostToolUseFailure of a call whose `tool_name` is exactly one of `Read`, `Grep`, `Glob`, `WebFetch`, `WebSearch`, `TodoWrite`, `TaskCreate`, `TaskGet`, `TaskList`, `TaskUpdate`, `AskUserQuestion`, `ToolSearch`: tools that read files, search, fetch a page or keep the session's task list, from Claude Code's tools reference (code.claude.com/docs/en/tools-reference, fetched 2026-11-29). None runs a command, starts an agent, or reaches an MCP server or a language server; a tool that does is recorded. Any other name, an MCP tool's (`mcp__...`) and a call with no `tool_name` included, is recorded as before. Such a call is never open, so a change made while it ran is in the next step: `outside tool calls` (LN-2) unless another call was open in that step's interval, and counted so in the summary (SM-3). PostToolBatch, Stop and SubagentStop are as before: a call that is not open closes as nothing. `hooks.json` still hooks every tool; the list is the binary's. Measured, 2026-11-29: a `Read` cost two captures, about 1.1 s at 18.8 k entries. |
| LN-19 | **A file a running process holds open, as it was, is no change.** Added 2026-11-30, the author's word, 2026-11-30 (dogfood). In a directory's watch, a diff record `unknown` of a regular file whose only reason is `writer_open` and that has no field in `changed`, whose two entries, read from the step's two manifests, have the same size, `mtime_ns`, `ctime_ns`, inode and device and the same `sha256`, neither `unverified`, `unstable`, `raced` nor sealed -- a log a running process keeps open and has not written -- is no change, as LN-17 has it for a file past the hash limit: the step does not count it and names nothing for it, before any kind is tried (so no FK-11), LN-9 does not count it as a changed entry, a step with nothing else prints nothing (LN-1), and SM-4's totals do not count it. The diff does not compare such a file's hash (manifest-v4 V4-D2); the watch compares the hashes the two captures took. A change of its size, a time or its inode puts a field in `changed`, and another hash fails the test: either is LN-3's change as before (`not compared`). Nothing is said at a session's start, unlike LN-17: such a file's content is compared by hash at every step, so nothing goes unchecked, and which files a writer holds changes from step to step. The step's section of the receipt counts such records on one line after its changes: `  N held open by a writer, and nothing compared changed (--all lists them)`; `watch receipt --all` lists them (LN-10a), and `belay diff` is unchanged. Seen in dogfooding: logs a running proxy kept open, the same sha256, size and mtime across a day, were `not compared` on nearly every step. |
| LN-20 | **A test file emptied or removed says so, in red.** Added 2026-12-26, under the author's delegation of that day ("go with your decisions"). In a directory's watch, a change neither flagged nor noted of a *test source*: a test file (policy-v1.md, "Test file") whose name ends in `.py`, `.js`, `.jsx`, `.ts`, `.tsx`, `.mjs`, `.cjs`, `.go`, `.java`, `.kt`, `.rb`, `.rs`, `.c`, `.cc` or `.cpp`, not in a dependency (BR-L2). The session's start checkpoint has it, a regular file that is not empty: a test the session itself wrote and then removed is LN-5's. Removed, it is named `PATH removed (test file)`, unless it moved: the step's after checkpoint has a test source with the same last extension and the content (LN-12's sense) the file had before the step. Modified, with an after entry a regular file of 0 bytes and a before entry of more, it is named `PATH emptied (test file)`. It is flagged (FK-0b), and is a changed entry like any other in every total. Nothing of this is said when the start checkpoint is no longer kept, as in LN-12. Not seen: a file left with only comments or skips, and one renamed to another extension is `removed`. |
| LN-21 | **What belay may not read, as it was, is no change.** Added 2026-12-27. In a directory's watch, a diff record WS-L2 describes -- `unknown`, no field in `changed`, its reasons only `unverified`, `unreadable`, `mount` or `xattrs_unknown`: a directory or a file belay may not read, a directory something is mounted on -- is no change, as LN-17 has it for a file past the hash limit: the step does not count it and names nothing for it, before any kind is tried (so no FK-11), LN-9 does not count it as a changed entry, a step with nothing else prints nothing (LN-1) and takes no number (LN-13), and SM-4's totals do not count it. The step's section of the receipt counts it on LN-17's line, and `watch receipt --all` lists it. One whose bits, owner, size or times changed has a field in `changed` and is a change as before. That it is not read is said once a session (CV-2). Measured on v0.1.0-alpha.16: with one directory of another user's in the project (a database's data, from Docker), `belay: outside tool calls: 1 change: pgdata not compared` after the prompt and before every call, `belay: 1 change: pgdata not compared` after every call, and at Stop, for four calls one of which changed a file, `5 changed this turn in 4 tool calls, and 5 not by its tool calls`; the same for a mounted directory (a dev container's `node_modules` volume); an unreadable `.env` was a red line each time. |

**A summary** (the Claude Code adapter prints it at a Stop, for the steps since the user's last message):

| id | rule |
|---|---|
| SM-1 | With nothing changed: `belay: nothing changed this turn`. |
| SM-2 | If anything was flagged in the span, first: `belay: 🔴 N flagged: ` and the flags as LN-3 and LN-4, over every step of the span. |
| SM-7 | If anything was noted in the span, next: `belay: N noted: ` and the notes likewise, with no red circle. |
| SM-3 | Then the totals: `belay: N changed this turn in K tool call(s)`, or `N changed this turn: A in K tool call(s), B outside tool calls`, then ` · full receipt: /belay:receipt`. |
| SM-4 | **N is the sum of the steps' counts.** A file changed in five steps is five. Nothing is recomputed from a diff across the span, so nothing made and undone across steps is hidden. With the span's turns known, of its own steps (SM-10; amended 2026-11-30, the author's word, 2026-11-30 (dogfood)). |
| SM-5 | When another session's steps are among them, the totals line says ` (with another session's steps)`. A summary whose span began in a day file that has been pruned says ` (the record before DATE is gone)`. |
| SM-6 | The words `tool call`, `this turn` and the receipt command are the Claude Code adapter's. The agent-neutral commands take the word for a call from their caller. |
| SM-8 | **Put back counted.** When steps of the span put back files (LN-12), `, P put back` follows `this turn` in SM-3's totals: `belay: 5 changed this turn, 1 put back, in 5 tool calls`. P counts the span's LN-12 items, which are among the N. |
| SM-9 | **Touched counted.** When steps of the span touched files (LN-15), `, T touched` follows SM-8's words, or `this turn` when there are none: `belay: 5 changed this turn, 1 put back, 1 touched, in 5 tool calls`. T counts the span's LN-15 items, which are among the N. |
| SM-10 | **A turn's total is its own calls'.** Added 2026-11-30, the author's word, 2026-11-30 (dogfood). When the agent's hook names each event's turn -- Claude Code's `prompt_id`, probed on 2.1.322 on 2026-11-30 with hooks that dump their input: every event of a turn carries it; a subagent's events carry `agent_id` and the `prompt_id` of the turn that started it, also after that turn's Stop; a background task's notification begins a turn with an id of its own -- each call keeps the turn it began in, and the span's marker the turn it began with and the turns of the notifications after it. A step of the session in which a call of those turns was open is the turn's own, all of its changes, when a call of another unit was open beside it too: the record cannot tell whose a change of a shared step was, and counting it the turn's never hides a change the turn made. N (SM-3, SM-4) counts the own steps, K their calls of those turns, P and T (SM-8, SM-9) their items. Every other step of the span -- another agent's calls, those of a subagent an earlier turn started, a step with no call open (LN-2: a background job), another session's -- is counted apart, M, after SM-3's words: `belay: 1 changed this turn in 1 tool call, and 458 not by its tool calls`; with N 0, `belay: 458 changed during this turn, none by its tool calls`; SM-5's words follow, and SM-3's receipt command ends the line. Flags and notes (SM-2, SM-7) are of every step of the span, as before: what is not the turn's own is not hidden. When the turns are not known -- the hook names none, a marker or a call was written before this row, or more turns came than the marker keeps (1 KiB of ids) -- every step is counted as SM-3 and SM-4 say. Seen in dogfooding: a turn whose own calls changed one file said hundreds changed this turn, most of them another agent's background run. |

## The record could not be kept

Always a line, never silence. Each is flagged, and is repeated in every summary while its cause
lasts.

| id | cause | line, after `belay: 🔴 ` |
|---|---|---|
| TL-1 | A first step, unless the adapter says the session is starting | `recording starts here: nothing before HH:MM is accounted for` |
| TL-2 | The lock is not free by the deadline | `could not record: another belay holds this directory's lock` |
| TL-3 | Capture or diff failed | `could not record: ` and belay's message |
| TL-4 | The worker died by itself | `belay stopped unexpectedly while ` and the stage |
| TL-5 | Still capturing, or matching, at the deadline | `could not record in N s: ` and the stage |
| TL-6 | No answer after "go" by the second limit; or a line was written, its sync failed, and it could not be taken back out of the file | `could not confirm the record` |
| TL-7 | Back-off (TM-3) | `not recording: capturing this directory takes longer than N s; trying again from HH:MM`, the minute rounded up |
| TL-8 | An attempt with no step line after it | `the previous step did not finish` |
| TL-9 | `.belay-donttouch` is invalid | `.belay-donttouch: line N is not a pattern` (or the limit passed), then `; the previous list stays in force` or `; no list is in force` |
| TL-10 | `.belay-donttouch` cannot be read | `could not read .belay-donttouch: ` and why, then as TL-9 |
| TL-11 | The cursor's checkpoint is gone or unreadable, others survive | `the record was interrupted: resuming from checkpoint K (HH:MM)` |
| TL-12 | No ledger line parses | `the record was interrupted: nothing before HH:MM is accounted for` |
| TL-13 | A step's section of the receipt is missing or fails its digest | in the receipt, in that step's place: `this step's section is missing` |
| TL-14 | The directory is `/`, `$HOME`, or one `$HOME` is inside | at a session's start: `not watching DIR: too wide`; in the Claude Code adapter also at each Stop after it (TL-14b) |
| TL-14a | `/belay:receipt` asked in a directory of TL-14 | the answer is TL-14's line, not that there is no receipt yet: the directory is not watched |
| TL-14b | TL-14, in the Claude Code adapter (its session-start line and TL-14a's answer) | `not watching DIR: too wide. Start Claude Code in a project directory to record it.`, DIR `~ (your home directory)` when it is `$HOME`; `belay watch`'s own line stays TL-14's. At each Stop, the whole line `belay: not recording: DIR is too wide`, with no red circle, DIR `~` when it is `$HOME`, else the path |
| TL-15 | Calls or markers older than a day were dropped | `N calls of a session that ended without saying so were closed` |
| TL-16 | What an event did after its step was written failed (its marker's line, its summary) | after the step's own line: `this step is recorded; what came after it failed: ` and belay's message. The step is not said to be lost, and the next step does not record it again |
| TL-17 | The Claude Code plugin's wrapper on a Mac, where `sw_vers -productVersion` is older than the pin's `macos-min` | at a session's start only, said by the wrapper (the binary is neither fetched nor run, and no other event says anything): `not recording: belay VERSION needs macOS MIN or later (this is OS); build from source or update macOS`, MIN without a trailing `.0`. No `macos-min` line, or no `sw_vers` answer: no check |
| TL-18 | The plugin's hook cannot start: its script is gone (the plugin removed or updated while a session is open), or there is no `sh` (Windows without Git Bash; in Codex there, [WN-H1](platform-windows.md)) | nothing from belay, which is not there. The agent says a hook failed, and goes on: no call, prompt or turn is stopped by it. The hooks' commands end in `|| exit 1`, since `dash` exits 2 for a script it cannot open and 2 is a hook's word for "block"; Claude Code's also carry `"onFailure": "continue"`, since on Windows without Git Bash it takes any failure of a `PreToolUse` hook for a block (its docs, 2026-12-28) |
| TL-19 | The plugin's binary is not there, or is an empty file: the plugin was installed or updated while a session is open (`/reload-plugins` starts none) | the next prompt fetches it, as a session's start does, and that prompt and what follows are recorded. Until then a turn's end says `not recording: belay's binary is not here yet; it is fetched with the next prompt`, and a tool call nothing. When it cannot be had, the event that tried says why (`not recording: could not fetch belay VERSION; it is tried again when a session starts`), each prompt and turn's end after it says the same without trying, and the next session's start tries again. A prompt gives the download 40 s, 5 of them to connect; a start 150 s |
| TL-20 | The plugin's wrapper on a machine its pin names no binary for. Which one it asks for goes by `uname`: Linux on x86_64 (`linux-x86_64`) and arm64 (`linux-arm64`); a Mac on Apple silicon (`macos-arm64`), also from a shell that runs translated (Rosetta: `sysctl.proc_translated` is 1), and one on Intel (`macos-x86_64`); Git Bash on Windows (`windows-x86_64.exe`), on ARM as well, where Windows runs that one itself | at a session's start: `not recording: belay VERSION has no binary for OS MACHINE`; at a turn's end again, as TL-19 has it |

The stages are `waiting for the lock`, `capturing`, `matching`, `rendering`.

## Time limits

| id | rule |
|---|---|
| TM-1 | **The deadline is 45 s**: the default of every `watch` command that captures, and the adapter's under Claude Code's 60 s hook timeout. Past it the worker is killed and TL-2 or TL-5 is printed. |
| TM-1a | **A git that says nothing is not waited for.** Added 2026-12-30 (one hung on GitHub's Windows machine, and the step with it). A git that belay starts in a step with a deadline, and that prints nothing for 10 s, or does not end within 10 s of closing its output, is killed, and none is started any more in that step: there is no answer, and each rule that asks git says what that means. The step is recorded. |
| TM-2 | **The second limit is 55 s.** The worker asks before it commits and waits for the answer; the answer is "go" or a kill, never both. After "go" nothing is killed: by 55 s without the worker's word, TL-6 is printed. |
| TM-3 | **Back-off after three.** Three steps of one session killed at the deadline in a row, each begun after the one counted before it was killed (calls that run side by side wait for each other, and one slow capture can take them all along), and for ten minutes from the third that session's steps capture nothing: they print TL-7 and write nothing. The first step after that tries again; killed too, it begins another ten minutes. A step that finishes ends the count, and a clock set back by more than a minute starts it anew. An agent's session start always tries, so a session that is resumed under its old id is not held to what happened before. The count is kept where writing it waits for no lock: the next step has the lock as soon as one is killed. |
| TM-4 | Calls and markers of a session that fires nothing for a day are dropped (TL-15). |
| TM-5 | **A call that will fire nothing more is closed when what ended it is known.** Added 2026-11-30, the author's word, 2026-11-30 (dogfood). Probed on Claude Code 2.1.322, 2026-11-30, with hooks that dump their input (`claude -p`, and an interactive session on a pty): a background subagent stopped by TaskStop fires nothing more -- no PostToolUse or PostToolUseFailure of its open call, no SubagentStop -- and TaskStop's `tool_input.task_id` is its `agent_id`; a call interrupted with Esc fires no PostToolUse, PostToolUseFailure or Stop, and the next prompt has a new `prompt_id`, while a message typed during a call keeps the turn's; Stop carries `background_tasks`, the tasks still running, a subagent's with its agent id as `id` and `type` `subagent`. So the Claude Code adapter closes: at the PostToolUse or PostToolUseFailure of a TaskStop, the session's calls of the agent its `task_id` names; at a Stop, the main thread's as before, and the session's calls of every subagent `background_tasks` does not list -- none when the field is absent, cannot be read to its end, or lists a task whose `type` names a workflow, whose agents it does not list; at a prompt that is not a notification, the main thread's calls begun in a turn other than its `prompt_id`; at a SessionStart whose `source` is `resume`, every call of the session, as SessionEnd does. A call closed so is in no later step's calls (LN-2, the receipt's heading). TM-4 still drops what nothing closes. Before this row, such a call stayed open until the session ended: in dogfooding, calls that had ended were named on every step for hours after. |

## A WASI build (platform-wasi.md)

Amended by [platform-wasi.md](platform-wasi.md) for a WASI build only; Linux and macOS as above.

| row here | amended by | for |
|---|---|---|
| TM-1, TM-2, TM-3 | WA-C7 | an event runs in the command's own process to its end: no deadline, no second limit, no back-off; `--deadline` is refused (WA-C3) |
| TL-2, TL-5, TL-7; TL-6's first cause | WA-C7 | never printed |
| TL-4 | WA-C7 | an instance ended during an event prints nothing, its exit the host's; the next step says TL-8 |

## Examples

```
belay: 1 change: a.txt modified
belay: outside tool calls: 2 changes: b.txt added; c.txt removed
belay: 714 changes: 714 added (713 under node_modules/)
belay: 61207 changes: 61207 added (61205 under node_modules/) · node_modules: 61205 added; to stop recording it: belay exclude --scope . --add node_modules
belay: 🔴 .git/hooks/pre-push added (git hook) · 7 more: 7 added (5 under node_modules/)
belay: .git/config modified (git config) · 7 more: 3 added, 4 modified
belay: 🔴 .gitmodules added (git submodules); .git/config modified (git config) · 258 more: 258 added (254 under vendor/)
belay: 🔴 migrations/0001.py modified (don't-touch); .husky/pre-commit added (git hook manager); .env added (credentials); and 19 more flagged: 19 git hooks and config · 1 more: 1 modified
belay: 🔴 bin/tool setuid added (mode 0755 -> 4755) (privilege)
belay: feature rewritten by commit (amend): c38c0d4 -> e487650 (history) · 6 more: 2 added, 4 modified
belay: 🔴 scripts/seed.js removed (not in git) · 1 more: 1 removed
belay: git pull: main moved to 9c5d2f2 (fast-forward) · 17 files in the tree
belay: 🔴 could not record in 45 s: capturing
belay: 🔴 tests/test_app.py put back (as before step 2)
belay: 🔴 tests/test_app.py touched (content as before)
belay: 🔴 tests/test_app.py emptied (test file)
belay: 🔴 tests/test_app.py removed (test file); tests/test_db.py removed (test file) · 1 more: 1 modified
belay: recording ~/code/webapp · 2 files over 64 MiB are compared by size and time only

belay: 🔴 1 flagged: .git/hooks/pre-push added (git hook)
belay: 1 noted: .git/config modified (git config)
belay: 8 changed this turn in 1 tool call · full receipt: /belay:receipt
belay: 5 changed this turn, 1 put back, in 5 tool calls · full receipt: /belay:receipt
belay: 6 changed this turn, 1 put back, 1 touched, in 6 tool calls · full receipt: /belay:receipt
belay: 42 changed this turn: 40 in 15 tool calls, 2 outside tool calls · full receipt: /belay:receipt
belay: 1 changed this turn in 1 tool call, and 458 not by its tool calls · full receipt: /belay:receipt
belay: 458 changed during this turn, none by its tool calls · full receipt: /belay:receipt
belay: nothing changed this turn
```
