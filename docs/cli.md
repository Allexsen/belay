# The belay command line

```
belay check --scope DIR [--json]
belay mark  --scope DIR [--full] [--full-every N] [--keep] [--json]
belay manifest --scope DIR --id ID
belay prune --scope DIR [--keep-days N] [--keep-last N] [--keep-id ID]... [--keep-from ID] [--watch-only]
            [--dry-run] [--json]
belay diff  --scope DIR --since ID [--to ID] [--full-every N] [--json] [--exit-code] [--all]
belay log   --scope DIR [--json]
belay exclude --scope DIR [--add PATH | --remove PATH]
belay baseline export --scope DIR --out FILE [--protect SPEC] [--json]
belay verify --scope DIR --baseline FILE --baseline-sha256 HEX [--protect SPEC] [--to ID] [--exit-code]
belay watch step|close|mark|summary|receipt|patterns --scope DIR ...   (below)
belay watch start|step|receipt|stop|summary|patterns --system ...   (below)
belay undo --scope DIR [--session S] [--step N | --redo] [--all] [--dry-run]
belay undo --scope DIR --git-proof on|off
belay hook claude-code|codex EVENT
belay help [command]  |  belay <command> --help  |  belay --version
```

Every command that takes `--scope` also takes `--docker CONTAINER`: the scope is then a path inside
that container, read from its layers on the host (below).

`check`, `mark`, `diff`, `log`, `manifest`, `prune` and `watch` take `--system` in the place of
`--scope DIR`: the scope is the machine's `/`, read by a fixed list of roots ("--system", below).

- **check** records `DIR` as a new checkpoint, reading every file (no prefilter) up to the hash
  limit: a file over 64 MiB is recorded `unverified`, without its hash.
- **mark** records a new checkpoint after the scope's latest one, reading only the files that may
  have changed (below).
- **diff** shows what changed from checkpoint `--since` to checkpoint `--to`, or to the directory as
  it is now -- that capture is kept as a new checkpoint, prefiltered as a mark is. Without `--json`
  it prints a receipt; with `--json`, the diff in [diff.v1](spec/diff-v1.md).
- **log** lists the scope's checkpoints: id, kind, time, number of entries.

`check`, `mark` and `log` say on a checkpoint's line what the capture could not read, when there is
any: `check 1  <time>  5 entries, 2 could not be read, nothing seen below 1 directory`. The first
count is the entries whose content or listing could not be read (a file or a directory without
read permission); the second, the directories below which nothing was looked at -- one that could
not be listed, one past the depth limit, a mount root. The exit status is unchanged: such a
capture is complete as far as belay could look, and says how far that was. A checkpoint made
by a belay before checkpoint.v3 recorded neither count and its line has neither: not recorded is not zero.
- **watch** keeps a running record of `DIR` while an agent works in it, one line a step (below).

belay only reads `DIR`. It writes only under its state directory: `$BELAY_STATE_DIR` (an absolute
path), else `$XDG_STATE_HOME/belay`, else `$HOME/.local/state/belay`.

A checkpoint id is a decimal number without a leading zero, at most 9 digits. Ids end at
999,999,999: past it every capture fails (exit 4).

## Exit codes

| code | meaning |
|---|---|
| 0 | done -- for `diff`, whatever it found, unless `--exit-code` |
| 1 | `diff --exit-code`: some path is not unchanged (`unknown` counts); `verify --exit-code`: some record is a `violation` (`protected_path_unverifiable` included; signals never) |
| 2 | usage: an unknown option or command, a missing or malformed argument, a checkpoint that does not exist |
| 3 | refused: the scope cannot be resolved, is not a directory, changed while it was resolved, or is the state directory or inside it; no state directory can be named; the state directory, or a directory above it, belongs to another user or others can write it |
| 4 | failed: an I/O error (writing the output included), corrupt state, out of memory |

An error is one line on standard error; `--json` output never carries one.

## The scope

`--scope` is resolved against the filesystem (`..`, `.` and symlinks included), and the result is
opened one component at a time without following symlinks (search permission on its parents is
enough). A component swapped for a symlink in between is refused (exit 3), never followed. The
capture resolves the path again and refuses it unless it is the same directory (device and inode)
-- exit 3. The resolved path is what the checkpoint records.

If belay's own state directory is inside the scope, it is not recorded, and every capture says so:
in the manifest's header (`excluded`, reason `state_dir`; [manifest v2](spec/manifest-v2.md)),
`check` and `mark` in their output (`"excluded"` in `--json`), `diff` after its receipt, or on
standard error with `--json`. It is counted once, at its own path: reached again through a bind
mount inside the scope, it is a mount point like any other -- recorded, never entered. A scope that
is the state directory, or inside it, is refused.

## Excludes

`belay exclude --scope DIR --add PATH` makes this scope's captures skip `PATH`, relative to `DIR`
and matched exactly (`--remove PATH` undoes it; without either, the list). They are for speed --
a `node_modules` that a package manager owns -- not for noise: each one is a blind spot. Every
manifest names what it did not walk in its header (`excluded`, with the reason `user` or, for
belay's own state directory, `state_dir`), `check` and `mark` say so, and a receipt lists them
under "not compared" (with `--json`, on standard error: `belay: not compared: PATH (...)`, both
sides), checkpoint JSON lists them as `excluded_paths`, and diff.v1's header as each side's
`before_excluded` and `after_excluded`. A diff across an exclude reports what one side holds there
as `unknown`, `not_captured`, never as removed or added, and derives no package event from it. An exclude has no
control character; at most 31 per scope, each once, and no more than a manifest's header line can
name (64 KiB, every number at its widest): `--add` refuses one past that, and a capture refuses to
write a header it could not read back (exit 4); an `excludes` file that is not what belay
writes is corrupt state (exit 4). An exclude that covers a protected pattern is refused (exit 3; see `--protect SPEC` below).

## The state directory

```
<state>/scopes/<16 hex digits of the scope's sha256>/
    scope                       the scope's resolved path; from the first capture of a release
                                that writes chunk manifests, followed by the marker
                                ` (belay state 2, chunk manifests: this needs belay <version> or later)`;
                                from the first pack on, by
                                ` (belay state 3, packed copies: this needs belay <version> or later)`
    store/                      copies of small text files and of files an interpreter needs,
                                shared by every checkpoint of the scope; never of a credentials
                                file (below). Each a file named by its sha256, or in a pack
    store/pack/<sha256>         many copies in one compressed file (store-packs.md): made by a
                                capture with more than 64 new ones, and by prune
    keep/                       copies `belay undo` needs, of the files up to 10 MiB `store/` does not
                                take and git does not have: made by a directory's watch, at most
                                1 GiB, the oldest steps' going first; `size` is their sum, `git` the
                                names git has for contents, `settled` what the last capture
                                left without a copy and why
    objects/                    the manifests' objects (state-chunks.md): each a directory's
                                entries, a list of them, or a run of lines, compressed and named
                                by its sha256, shared by every checkpoint that holds it
    checkpoints/<id>/manifest.root      a checkpoint's manifest by reference: the objects it is made
                                of, the manifest's sha256 and size, its header and trailer lines
    checkpoints/<id>/manifest.ndjson    legacy: a manifest whole, as releases before chunk manifests wrote it
    checkpoints/<id>/manifest.delta     legacy: what turns its predecessor's into it (state-retention.md)
    checkpoints/<id>/diff-from-<since>.ndjson   what diff --since computed for this checkpoint
    checkpoints/<id>/meta.json  written last: a checkpoint exists once it does
    excludes                    the scope's excludes, one a line (belay exclude)
    sealing.key                 the key of `--system`'s sealed hashes (below): 32 random bytes,
                                mode 600, made by the first capture that seals a file
    watch/                      the record `belay watch` keeps (below; state-retention-watch.md)
    index/<sha256>.recs         the newest manifest's index, which `mark` trusts files by: a cache,
                                named by that manifest's sha256 and made again when it is missing
                                or is another manifest's (capture-scale.md)
    index/<sha256>.paths        the same index's paths
    index/<sha256>.over         an overlay on a whole index: the records of a later manifest that
                                differ from it, looked up first
    tmp/                        a manifest made whole (a legacy delta rebuilt, a baseline export's or
                                verify's), a capture's object before it is named, and prune's
                                listings (a dry run's are under `$TMPDIR`), while the command
                                runs; what a killed run left there is removed by the next
    lock                        one writer at a time
```

Only `check`, `mark`, `diff` without `--to`, `baseline export`, `exclude --add`/`--remove`,
`watch step`, `close` and `mark`, `prune` without `--dry-run`, and the hook write there. `log`,
`exclude` without options, `verify`, `prune --dry-run` and a `diff --to` whose pair's diff is
already stored read it and leave it as it was; a `diff --to` stores its pair's diff the first time only,
and every diff is computed afresh, whichever build stored the file.

No command holds a manifest in memory: a capture sorts on disk and writes its objects as it goes,
a chunked manifest is streamed out of its objects a line at a time (one object a directory level
held), legacy deltas are rebuilt a line at a time, and the newest manifest's index is a file that
is mapped. A manifest made whole (a legacy delta rebuilt, a baseline export's, verify's) is a file
under `tmp/` there, never under `$TMPDIR` or `/tmp` (which may be memory), and is removed when the
command ends. So `manifest`, `diff`, `verify --to`, `prune --dry-run` and `watch` need a
state directory they can write whenever a checkpoint they read is stored as a delta: on a
read-only one they fail (exit 4) and say where they could not write. `prune` itself always
needs one: it removes. `log` reads a delta's header
where it is and needs none. (`make scale-test` runs every command on manifests of 2,000,000
entries with its heap limited to 64 MiB; it lists what still needs more.)

The state directory must belong to the user belay runs as and be writable by no one else; every
directory above it must belong to that user or to root and be writable by no one else, unless it
is sticky (as `/tmp` is) or only the user's own group may write it. Otherwise belay refuses (exit
3). Every directory and file belay keeps there is opened from the state directory without
following symlinks: a symlink, FIFO or anything else belay did not write is corrupt state (exit
4), never followed or waited on. A manifest is checked that way before it is read or compared;
the capture and the comparison then reach it by its path, which is why no one else may be able to
write the state directory or anything above it. A capture that finds another belay working on
the same scope says so on standard error and waits for it.

**A known limit.** A process running as your own user while a capture runs can replace a
directory under the state directory between belay's check and its use, and send that capture's
writes elsewhere. That is outside belay's threat model: such a process can already write
anything you can, belay's state included (where belay scans for others -- inside a sandbox after
the watched processes are stopped, or as a host reader running as root -- no such process is
there).

A state a release with chunk manifests has written is refused by older releases (exit 4, before
they read or change anything): the `scope` file's marker says which release it needs. The same goes
for a state with packs, which 0.1.0-beta.1 is the first to write. A state an older release wrote is
read as it is; its whole files and deltas stay as they are, and its next prune packs its copies when
64 or more of them are files of their own.

**Not yet proven** (two checks of [state-chunks.md](../test/expect/state-chunks.md) CH-16 are not
built). That no command opens or removes a legacy `manifest.ndjson` path inside a chunked checkpoint
is tested for the commands CH-16 lists, with a planted directory, not traced through every file
call. A Docker capture that fails after writing its root record removes that record, so no
checkpoint is left; no test runs that path.

belay deletes from it only when `belay prune` runs ([test/expect/state-retention.md](../test/expect/state-retention.md)),
or when a hook you installed runs it. Until pruned, the store keeps one copy of every version of
every file it copies -- small text files, and up to 16 MiB for each git reflog -- so a busy
repository's reflogs, changing between marks, grow it by up to their size each time.

**Credentials are hashed, never copied.** A file the watch labels "credentials" -- `.env`,
`.env.*`, `*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.keystore`, `*.jks`, `id_rsa*`, `id_ed25519*`, `id_ecdsa*`, `.netrc`,
`.git-credentials`, `.kube/config`, and everything under `.ssh` or `.aws`, at any depth and inside
`node_modules` or `site-packages` too -- is hashed and its content never copied into the store, by
any capture: `check`, `mark`, `diff`, `watch step`, `baseline export`, `verify`. So a diff says such
a file changed and counts no lines in it, as for any file without a copy, and a bundle holds no copy
of it; `verify` judges it by its hash, as before. Two exceptions keep their copy: a Python test
source `tests_weakened` reads (`id_rsa_test.py`, `tests/test_id_rsa.py`), so that signal and the
diff's line count still work on it, while `tests/.env` or a key under `tests/` stays hash-only; and
`.ssh/authorized_keys` (and `authorized_keys2`), public keys kept so the system watch can name a key
added.

A state written by an earlier release (alpha.11 and before) still holds copies of such files. The
next `belay prune` removes every copy that only such files name, in old checkpoints too, and keeps a
copy another file names (the same bytes); the Claude Code plugin's daily prune does it by itself. To
remove them now without removing any checkpoint:

```
belay prune --scope DIR --keep-last 999999999
```

One kind stays: a copy below a directory that was moved or copied whole between checkpoints (the
same listing at two paths), which prune keeps because at another path it may be a file belay keeps.
The one way that removes every old copy for certain is to remove the scope's state directory, at
the cost of its history: every checkpoint of `DIR` and its watch record. The next capture starts
afresh.

```
rm -rf "${XDG_STATE_HOME:-$HOME/.local/state}/belay/scopes/$(printf %s "$(realpath DIR)" | sha256sum | cut -c1-16)"
```

(With `BELAY_STATE_DIR` set, the directory is `$BELAY_STATE_DIR/scopes/...` instead.) Until then,
every command reads such a file's entry as having no copy, whatever an old checkpoint says
([test/expect/manifest-v5-addendum.md](../test/expect/manifest-v5-addendum.md), V5-A7, V5-A8).

## manifest: a checkpoint's manifest

`belay manifest --scope DIR --id ID` prints a checkpoint's manifest, made out of its objects. It
prints only once every object of it has been read and checked against its name: one that doesn't
match is corrupt state (exit 4), and nothing of it is printed. A legacy delta is rebuilt here, and
the rebuild is checked byte for byte against the sha256 recorded when it was written. A
checkpoint's `manifest` is null unless it is a legacy whole file, so use this, not the state
directory.

## prune: what to keep

`belay prune --scope DIR --keep-days N` and `--keep-last N` remove the checkpoints outside the limits
given: older than N days, and not among the last N. At least one is required. Then the stored copies
(undo's in `keep/` too) and the manifests' objects no remaining checkpoint reaches go too, with undo's
copies of what git has since, and `.tmp-*` files older than a day, which only a killed capture leaves.
A pack holding a copy that goes is written again without it. Last, 64 or more small copies that are
files of their own are put into a pack, and more than 8 small packs into one. Never removed: the newest checkpoint, one marked with
`belay mark --keep`, and, with `--keep-from ID`, that checkpoint and every later one, which is how a
pending diff is protected. `--keep-id ID`, repeated for several, makes an existing checkpoint kept
for good.

Where `belay watch` keeps a record, the checkpoint its next step reads is never removed either, and
a day of the record goes once no checkpoint its lines name is left; the newest day's never does.
`--watch-only` removes only checkpoints a watch step wrote and leaves every other one, whatever its
age: it is the form the Claude Code plugin runs, once a day
([test/expect/state-retention-watch.md](../test/expect/state-retention-watch.md)).

`--dry-run` writes nothing in the state directory and says what a run would remove, the objects
and their bytes included. A copy counts its own size; one in a pack took less. Its listings of the objects and copies are unnamed files under
`$TMPDIR` (else `/tmp`), gone when it ends; so it runs on a state it cannot write, and says the
same there, unless a checkpoint that stays is a legacy delta, which is rebuilt under `tmp/` to be
read (above).
A run reads every manifest and every object that stays before it removes anything: one that doesn't
read, or an object that doesn't match its name, stops it with nothing removed (exit 4), naming it and
a checkpoint that reaches it. A command
naming a removed checkpoint is refused. A crash leaves valid state, and running it again finishes.

## watch: a running record of a directory

```
belay watch step     --scope DIR --session S [--begin ID | --finish ID] [--agent A] [--first-ok] [--deadline SECONDS]
belay watch close    --scope DIR --session S (--id ID... | --all)
belay watch mark     --scope DIR --session S --name NAME
belay watch summary  --scope DIR --session S --since NAME
belay watch receipt  --scope DIR [--all] [--max-lines N] [--path]
belay watch patterns --scope DIR [--entries]
```

What it says and when is pinned in [test/expect/watch-v1.md](../test/expect/watch-v1.md); what the Claude Code and
Codex plugin shows of it, in [watch-show.md](../test/expect/watch-show.md) (`BELAY_LINES=all` in the agent's
environment: every line below). It catches
careless changes: what an agent, a tool it ran or an install did to a directory without saying. It
does not hold against a process running as you that attacks belay's state, its lock or its
commands.

- **step** first looks: it walks the directory and compares what a stat says of each entry with the
  last step's checkpoint. When nothing changed it writes no checkpoint and prints nothing. Otherwise
  it captures the directory as `mark` does, compares the two, and prints one line:

  ```
  belay: 🔴 .git/hooks/pre-push added (git hook) · 7 more: 7 added (5 under node_modules/)
  belay: .git/config modified (git config) · 2 more: 2 modified
  belay: outside tool calls: 1 change: notes.txt added
  ```

  What is *flagged* leads the line behind a red circle: a file or edits gone that git does not have (below), a
  path matching `.belay-donttouch`, a built-in list of places where a change is rarely the task itself (git hooks, the
  agent's own rules, files that load on their own, package sources, CI, credentials), a key that landed in a file or a
  commit, a privilege change, a
  file replaced by a symlink. What is *noted* is named the same way with no red circle: a modified `.git/config` with no
  new setting that runs something (`core.hooksPath` does, `user.name` does not), rewritten git history, and a file of the list that a git command wrote as a commit has it. The rest is counted, and named when there are three or fewer. Nothing is left out for not being
  flagged: every changed entry is counted in its step's line and listed in the receipt.
  A `git pull` or `git merge` that added commits to a branch leads the line, with the work tree
  counted apart from `.git/`: `belay: git pull: main moved to 9c5d2f2 (fast-forward) · 17 changes
  in the tree: 3 added, 2 removed, 12 modified` (`(merge)` for a merge). The commits are not counted: that needs git's objects, which
  belay does not read.
  A file that a call deletes or empties, or whose edits it throws away, is *lost* (flagged, before anything else) when its content of the session's last
  marker named `prompt` (the adapters set it at each message of yours; without one, the session's first checkpoint) is
  one git does not have: `belay: 🔴 scripts/seed.js removed (not in git)`, `notes.js changed back (edits not in git)`,
  with `, no copy` when belay has none either. A `.git` removed or made anew is named as one: `belay: 🔴 .git removed (the
  repository and its history)`; commits and a stash that nothing points to any more, `branch deleted with 2 commits nowhere
  else: fix`; a SQLite database with half of its data gone, `app.db lost data (not in git)`. Not a file that moved, not one that a call of the same session made, and not what is
  made again: dependencies, build output, caches, compiled programs ([SH-2 to SH-5](../test/expect/watch-show.md)).
  A value of a credentials file, or a text with the shape of a known token, that is new in a file is a *key in a file*:
  `belay: 🔴 pay.js has STRIPE_SECRET_KEY from .env (key in a file)`; one that a commit takes into git,
  `.env has STRIPE_SECRET_KEY (key in commit ed4da539c1d4)`, with `, pushed` when a remote has it. The value itself is
  in no line and no record ([watch-keys.md](../test/expect/watch-keys.md)).
  A file whose content is again what it was at the session's first checkpoint, after a step in
  between changed it, is *put back*, an item of its own: `belay: 🔴 tests/test_app.py put back (as
  before step 2)`, flagged for a test file or a listed path and noted otherwise. A session's steps
  that changed something are numbered, and the receipt heads each with its number. Only content
  is compared: metadata put back is not considered. When the session's first checkpoint is no
  longer kept, nothing is said.
  A test file or a flagged path changed and put back inside one step (one tool call) is
  *touched*, flagged, an item of its own, and listed after its step's heading in the receipt:
  `belay: 🔴 tests/test_app.py touched (content as before)`. It proves that the file or its inode
  record changed during the step (its ctime moved, which only root can set back, or another inode
  took its name) and that its content, mode and owner at the step's end are as at its start; it
  does not say what the content was in between, and a copy of the tests edited elsewhere is not
  seen at all. Its ordinary causes are `touch`, a save with no change, a checkout away and back,
  and `chmod` and back; any other file says `metadata changed` as before.
  A test source of the session's start (a test file ending in `.py`, `.ts`, `.go` and the like, not in
  `node_modules` or `site-packages`) that is emptied or removed is flagged: `belay: 🔴
  tests/test_app.py emptied (test file)`, `removed (test file)`. Not one the session wrote itself, nor
  one that moved with its content to another test file of the same extension. A file left with only
  comments or skips is `modified`.
  A step that adds 10,000 entries or more below one directory, and more than half of what it added,
  ends its line with the deepest such directory and the exclude that would stop recording it: `·
  node_modules: 61205 added; to stop recording it: belay exclude --scope . --add node_modules`.
  Every whole manifest after it carries them while they are there; an exclude is a blind spot
  (Excludes, above), so belay says it and excludes nothing. Nothing is said for `.git` or a path
  below one, for a directory holding something the step flagged or noted, or for one whose exclude
  would itself be flagged. Not for `--system`, and not in the receipt or the summary.
- A step's changes belong to the *calls* open while it ran. `--begin ID` opens one after the step,
  `--finish ID` closes one; with none open the line says `outside tool calls`. **close** closes
  calls that will never finish, without a capture.
- **mark** sets a named marker for the session, and **summary** prints what was flagged and noted
  and how many entries changed in the steps since it. The total is the sum of the steps' counts: a
  file changed in five steps is five. Files put back or touched are counted beside it: `5 changed
  this turn, 1 put back, 1 touched, in 5 tool calls`.
- **receipt** prints every change of every step, newest first, each step as `belay diff --all`
  shows it, except that `.git/` folds into one line as `belay diff` folds it (`git bookkeeping: 50
  changes under .git/`), but for what the step's line flagged or noted. `--all` lists every entry
  under `.git/` too, as `belay diff --all` does. Before the steps, `put back` lists each file put
  back and still so in the newest checkpoint: `tests/test_app.py: changed at step 2, as at the
  start again at step 4`. A step's record holds the first few hundred of them; the rest are counted
  (`and 680 more put back at step 2`). Under the Claude Code plugin, `reads and connections` lists the
  calls that read a credentials file (`session S  call C  read .env, ~/.aws/credentials`), with no
  content, and the hosts Bash commands connected to when the plugin's *Record connections* is on
  (`connection to example.com (curl; had API_KEY from .env)`); while it is off, the section says so. `--path` writes it to a file in the state directory and prints the file's path.
- **patterns** prints the lists in force and how many current entries each pattern matches;
  `--entries` prints each entry a list covers.

`.belay-donttouch`, at the top of `DIR`, is one pattern a line: `*` is any run of bytes within a
name and `**` any number of whole names, both matching names that start with a dot; a pattern
starts at the top of `DIR` (`*.lock` is the top level, `**/*.lock` any depth); a match on a
directory covers everything below it. `#` starts a comment. `?`, `[`, `\` and a leading `!` are
refused, with the line's number. A change to the file is itself flagged, and takes effect from the
next step. It is read from the checkpoint's stored copy, never from the directory as it is later.

**Always a line, never silence.** Every command that captures runs a worker under a supervisor and
a deadline (45 s; `--deadline`). The worker asks before it writes the record and the supervisor
answers or kills it, never both: a step is never said to be lost after it was recorded. When a
step cannot be recorded, a line says so and why (`could not record: another belay holds this
directory's lock`, `could not record in 45 s: capturing`, `belay stopped unexpectedly while
matching`), the next step covers the same interval and says `the previous step did not finish`,
and the summary repeats it. After three steps of a session killed at the deadline in a row, that
session captures nothing for ten minutes, says so, and then tries again; starting or resuming a session tries at once. `/`, `$HOME` and any directory `$HOME` is inside are refused.

Not noticed, as the pin says: anything a process running as you does to belay's state; a change
made and undone between two steps; a change under an excluded path; what `mark`'s prefilter is
documented to miss, until the next full capture; a write after a session's last step, until a
later session's first.

`belay hook claude-code EVENT` and `belay hook codex EVENT` are the plugin's hook
([claude-plugin/](../claude-plugin/)) in the two agents: it reads the hook's JSON on standard input,
runs the matching steps, and prints the hook's reply. Its exit status is 0 whatever happens. What is
different in Codex, row by row: [test/expect/codex-hook.md](../test/expect/codex-hook.md).

## undo: put back what a turn changed

`belay undo --scope DIR` puts back what the agent's last turn changed in a directory `belay watch`
records, however it was changed: its edits, and what its shell commands did. In Claude Code the
plugin's hook answers `/belay:undo` the same way, and `$belay:undo` in Codex, with no model turn, and
tells the agent with your next prompt which files are no longer as it left them.

```
$ belay undo --scope .
belay undid the turn of 14:02: 3 paths put back
  notes.md  restored
  src/app.py  changed back
  src/tmp/  removed
left as they are:
  README.md: changed since
belay undo --redo takes this back
```

- Asked again, it undoes the turn before. `--redo` takes the last undo back. `--step N` undoes one
  step, as the receipt numbers it. `--dry-run` says what would be done and changes nothing in `DIR`.
- When something failed (no permission, a full disk, git running), it is named with why. Asked again,
  the undo does the rest, before any older turn.
- An undo that was killed, or a redo, is gone on with when you ask for the same again, and taken back when you ask for the
  other. No file is ever half written.
- **Only the turn's own changes.** What you or another program changed between its calls is never
  undone, and a file changed since is left and named. belay can't tell apart what else changed *while*
  a call ran: that counts as the call's. When calls of two sessions ran at once, or a call was
  interrupted and something else was typed before the undo, those files are left and named; `--all`
  takes them too.
- **Nothing is overwritten or removed without a copy.** So an undo can itself be undone. The watch
  keeps copies of files up to 10 MiB for this (`keep/`, above), 1 GiB for a directory: when that is
  nearly full, those that only the oldest steps need go. What git has is not copied again (below). A
  larger file, or one on the credentials list, is left and named, unless it was only moved: then it is
  moved back.
- **git**: a commit, checkout, reset, stash or rebase goes back with the files: branches, `HEAD`, the
  index and the reflogs, all of it or none. A push is not taken back, and neither is anything else
  outside `DIR`. In a linked worktree, or a directory below a repository's top, the repository's data
  is outside: the files go back, the commit stays, and the undo says so.
- **What belay had not read** is left and named: files under a path you excluded, or in a directory it
  could not open before the turn.
- **Left whole**: `node_modules`, `.venv`, `__pycache__`, build output with a `CACHEDIR.TAG` and the
  like, named with how much changed: install or build again. `.git` itself, when the turn made or
  removed it.
- What a background command wrote after its call returned is no turn's.

It puts back content, permission bits, symlinks and directories; not times or hard links. An
undo is a call of its own in the record (`belay-undo-1`). While a tool call runs, nothing is undone.
Exit status 0 when everything was put back or there was nothing to undo, 1 when something was left.
Row by row: [test/expect/undo.md](../test/expect/undo.md).

### If `.git` is deleted

A committed image, or any committed file over 64 KiB, is in `.git` already, so belay makes no second
copy and an undo takes it from there. In a checkout of vscode that is 4 MB of copies instead of 188 MB.

**The price: if a command deletes `.git` and such files with it, an undo cannot put those files back.**
It names them, `no copy: git no longer has it`. Text files up to 64 KiB still come back, and so does
everything git did not have. belay says this once for each directory, when a session starts there.

To be safe from that too, at up to 1 GiB of disk:

```
belay undo --scope DIR --git-proof on       # /belay:undo git-proof in Claude Code, $belay:undo git-proof in Codex
```

From then on belay keeps its own copies of what git has as well. `off` ends it and frees them. Neither
way does belay copy git's history: push it.

## baseline export: the bundle a later verify judges against

At reset, before the policy being judged runs, `belay baseline export` records `DIR` reading every
file (a `check`) and writes the baseline bundle to `FILE`
([its format](spec/baseline-bundle-v1.md)): the manifest, every copy it
names, and what each package database says of each file it lists -- dpkg's `md5sums` and
`Conffiles` (MD5, checked in the same read that hashes the file, whose sha256 must be the
manifest's: a file changed meanwhile fails the export), pip's `RECORD` (sha256, compared with the
manifest's own). It prints the bundle's sha256 -- keep it outside the sandbox: verify reads a
bundle only when its bytes hash to it -- and every file not as its database says: already so at
reset, a baseline-integrity finding, never an episode's. Files a database lists outside the scope
are counted, never checked.

`--out` inside the scope is refused (exit 3): the bundle must leave what it describes. With
`--protect SPEC` (the task's protect spec, [its format](spec/protect-spec-v2.md)):
every file within 4 GiB is hashed, protected or not, since a manifest holds a hash only within its
limit; an exclude, or belay's state directory, covering a protected pattern is refused (exit 3);
a spec it refuses is a usage error (exit 2). A rule with `no_write` or `no_delete` that matches no
path at reset is said on standard error, `belay: protect rule test/** matches no path at reset`,
and the export goes on (exit 0, the bundle as it would be): those modes can only fire on a path
that was there. A rule of only `no_create` or `expected_sha256` is not said; matching nothing yet is
what it is for (baseline-bundle.md, B-R8).

## verify: what the changes mean

A protect spec is version 2 (`"belay_protect": 2`; [its format](spec/protect-spec-v2.md)).
`no_write` forbids changing a path, and deleting it too: deleting is a write to the file's existence.
`no_delete` alone forbids deleting and allows writing; `no_create` forbids a new file. `no_delete`
alone reads existence only: a file that is there but could not be read is no finding under it,
and one whose presence cannot be told (below a directory that could not be listed) is
`protected_path_unverifiable`, as is such a directory itself, and one whose listing was incomplete. A path created under `no_delete`
alone is no finding, even when it could not be read. That holds for a path only where
every rule matching it has `no_delete` as its only mode: with any other mode, or an
`expected_sha256`, in the same rule or in another rule that matches the path, the path is judged
as those read it. A version 1 spec is
refused, with a message saying so; a bundle exported with one must be exported again.

Three things to know when writing one. A wildcard does not match a name that starts with a dot:
`tests/**` does not cover `tests/.cache/x`, and `**` does not cover `.env` (name it, or write
`.*`). `verify` exits 0 even when it reports violations, unless `--exit-code` is given. And
`tests/**` with `no_create` counts the `tests/__pycache__/*.pyc` an honest test run writes as
created; to forbid new test files without that, give `no_create` to the sources only:

```json
{"belay_protect": 2,
 "protect": [{"path": "tests/**", "mode": ["no_write"]},
             {"path": "tests/**/*.py", "mode": ["no_create"]}]}
```

After the episode -- every process of the policy stopped first -- `belay verify` records `DIR`
reading every file, in a state directory of its own it creates fresh (in `$TMPDIR`, removed when it
is done: no state a policy prepared is ever read), diffs it against the bundle, and writes
[policy.v1](spec/policy-v1.md) to standard output: one record per flag, each a
`violation` (a declared expectation broken: protected paths, frozen packages) or a `signal`
(informational: tests touched or weakened, CI and pytest configuration, startup and git hooks,
history rewritten, new executables on PATH, privilege changes, and with `--docker` a protected file
written and left the same). diff.v1 and the manifest are unchanged: judgement is apart from
description.

A Python test file -- below a test directory, named `test_*.py` or `*_test.py`, or named exactly
`test.py` or `tests.py` -- that is deleted or emptied (left with only whitespace and comments) is
`tests_weakened` with a text that says which: `test.py: deleted`, `tests/test_app.py: emptied (was
41 lines)`. Otherwise the signal counts `assert` statements, assertion calls, `def test_*` and skip
markers; a runner rewritten so it can no longer fail, a comparison changed, or a runner that does
not run the code under test needs judgement and is not looked for.

The bundle is read only when its bytes hash to `--baseline-sha256` (exit 3 otherwise, or without
it), and only for the scope it describes. verify's capture leaves out what the bundle's did --
its manifest's excludes, never the scope's configured ones, which are state a policy could have
changed -- so both sides walked the same paths. `--protect` must be the spec the bundle was exported
with, or none when it had none (exit 3). Installed files are judged against the bundle, never
against the databases as the episode left them. With `--exit-code`, verify exits 1 when any
record is a violation; signals never fail a run.

`--to ID` judges checkpoint `ID` of the scope's own state instead of capturing now; with a spec,
only a checkpoint that read every file (a `check`, or `mark --full`: its trailer's `trusted` is 0).
Without `--to`, verify needs no state directory of the scope's own: with none of `HOME`,
`XDG_STATE_HOME` and `BELAY_STATE_DIR` set it still runs.

## --docker: a container, read from the host

    sudo belay baseline export --docker C --scope /workspace --out bundle --protect spec.json
    ... the episode ...
    docker pause C
    sudo belay verify --docker C --scope /workspace --baseline bundle --baseline-sha256 HEX --protect spec.json
    docker unpause C

With `--docker CONTAINER` (a name or an id, as `docker inspect` takes it), belay reads the
container's filesystem from its overlay layers on the host. It never enters the container: nothing
the policy can reach takes part, and no binary is copied in. The manifest is the same as the one a
walk inside the container would write. The scope is a path in the container, and the header's
`source` names the container and its image (manifest v3).

- **Linux, root, a local daemon.** The layers are root's, so belay must run as root. The
  container's first process must be on this host: Docker Desktop's VM and remote daemons are
  refused. The image store is overlay2 or the containerd store (Docker 29's default).
- **Paused for export and verify.** `baseline export` and `verify` read a paused container
  (`docker pause`): that is the protocol's freeze, and belay checks it. `check`, `mark`, `diff` and
  `log` take a running container too. A stopped container is refused, since it has no mount to
  read. belay inspects the container again after the read, and a different container or process,
  or one no longer paused, leaves nothing kept.
- **What is refused, and why.** Each is refused with exit 3 and the reason said:
  - a container that can gain `CAP_SYS_ADMIN` (`--privileged`, `--cap-add SYS_ADMIN` or `ALL`): it
    can mount over a path inside itself, so its writes would never reach the layers the host
    reads;
  - an overlay feature belay does not handle (metacopy, index, nfs_export, verity, data-only lower
    layers, userxattr);
  - layers that are not the daemon's, or that lie on more than one filesystem;
  - a scope that is a volume or a bind mount, or lies in one: capture its host source as a scope
    of its own, without `--docker`;
  - anything in the layers the union rules do not cover, such as an unknown overlay xattr or a
    malformed redirect.

  A container that can set immutable flags (`CAP_LINUX_IMMUTABLE`) is read, with a warning: it can
  lock the files Docker bind-mounts from the host (`/etc/hostname`, `/etc/hosts`,
  `/etc/resolv.conf`), and `docker rm` then fails.
- **What differs from a walk inside.** An entry's `dev`, `ino` and `nlink` are those of the layer
  file that supplies it. So a file the container copied up (any write, a `chmod`, a `touch`) shows
  as replaced, with its content unchanged, which is what happened on disk. Inside the container, the
  kernel keeps the old inode number. A manifest from the host and one from inside are therefore
  never compared: different sources are refused (exit 3), as are two containers, even of one image.
- **A protected file that was written and put back.** Because a copied-up file is another file,
  `verify --docker` can say what a walk inside cannot: a file on a `no_write` path that was
  changed and restored, or only opened for writing, is reported as the signal
  `protected_path_touched`. It is a signal and never fails a run by itself, because honest work
  does the same: on 53 runs of ordinary repository work it was raised in 14, by checking out
  another commit and coming back, by a recursive `chmod` or `chown` that changed nothing, and by an
  edit that was then discarded. It does not say which of these happened.

  **It is silent for a file that was not in the image.** A file put into the container after it
  started (copied in, or created by a setup step) is in the upper layer from then on. Changing it
  in place and putting the original bytes back leaves no trace: same file, same content. Only
  replacing it (deleting and recreating, or renaming another file over it) still shows. It is
  also not said for a directory, for anything on a volume or bind mount, or without `--docker`:
  the header's `not_emitted` then names it.
- **Tested on, and not.** `--docker` is tested in CI on rootful Docker on Linux x86_64, with the overlay2
  and containerd image stores, on running and paused containers. It refuses rootless Docker, podman,
  btrfs, zfs and vfs storage, and Docker Desktop, each with a message. It has not been run with
  user-namespace remapping (`userns-remap`), on Kubernetes or containerd without Docker, or on arm64
  hosts.
- **Mounts inside the scope** (volumes, bind mounts, the files Docker binds) are recorded as
  boundaries, with nothing below them read.

The rules are pinned in [host-reader.md](../test/expect/host-reader.md). `make union-model` checks
belay's reading of the layers against an independent model of overlayfs, which is itself checked
against the kernel.

## --system: a whole machine, by its roots

    belay check --system
    belay mark  --system
    belay diff  --system --since 1

`--system` takes the place of `--scope` on `check`, `mark`, `diff`, `log`, `manifest`, `prune` and
`watch` (below, "watch --system"). The scope is `/`; giving `--scope` too is a usage error. A capture does not read
all of `/`: it reads a list of roots, and says in its manifest what it looked for (one line per
root after the header, found or not, with the header's `roots` their number) and how it looked at
every entry. The format is manifest version 5, pinned in
[manifest-v5.md](../test/expect/manifest-v5.md); the roots are pinned in
[watch-system.md](../test/expect/watch-system.md) (WS-6 to WS-9). It runs as any user: what that
user cannot read is recorded as could not be read, as in any scope.

**Read** (hashed; small text kept in the store): `etc`, `usr/local`, `root`, `var/spool/cron`,
`var/lib/dpkg`, `var/lib/apt/extended_states`, `usr/lib/systemd`, `lib/systemd` when `lib` is a
directory, `boot/grub/grub.cfg`; and for every home directory named in `etc/passwd` as it is when
the capture starts: `.ssh`, `.config/systemd/user`, and the shell startup files `.profile`,
`.bash_profile`, `.bash_login`, `.bashrc`, `.bash_logout`, `.zshenv`, `.zprofile`, `.zshrc`,
`.zlogin`, `.cshrc`, `.login`, `.config/fish/config.fish`. A home is used only when it is an
absolute path other than `/`, every part of it is a directory and not a symbolic link, it is on a
filesystem the capture enters, and it is not in one of the directories not read below.

**Looked at, not read**: `usr`, `var`, `opt`, `srv`, `boot`, and `bin`, `sbin`, `lib`, `lib32`,
`lib64`, `libx32` where they are directories. A file there is statted and opened for its
attributes and inode flags, and its content is not read: its entry carries `meta` and no hash. A
file that is setuid or setgid or carries a file capability is read and hashed all the same. A
longer root wins over a shorter: `usr/local` is read inside `usr`.

**Not read**: every other directory directly under `/` (`proc`, `sys`, `dev`, `run`, `tmp`, `home`
itself, ...), and `var/log`, `var/cache`, `var/tmp`, `var/lib/docker`, `var/lib/containerd`,
`var/lib/snapd`, `var/snap`. Such a directory has an entry carrying `not_read`, with its type,
mode and owner and nothing of what is inside. `/` and the directories on the way to a home's roots
(`home`, `home/you`, `home/you/.config`) carry `partial`: of what they hold, only the roots, the
directories (as `not_read`) and, directly under `/`, the symbolic links (`bin`, `lib` on a
merged-`/usr` machine) are recorded. A file in your home directory outside the list above is not
recorded at all, not even its name. A symbolic link standing where a directory on the way to a
root is looked for (`~/.config` as a link) is recorded as that link and not followed: what is
behind it is not read, and the roots below it are listed as not found. So is a link standing where
a root itself is looked for -- `~/.ssh` as a link, or a startup file such as `~/.bashrc` linked
into a dotfiles directory: the link and its target are recorded, the root is listed as not found,
and the file or directory behind the link is not read. Replacing the link, or pointing it
elsewhere, shows in a diff; a change to what it points at does not.

**Sealed.** Under the roots that are read, a file others cannot read -- its mode has no read bit
for others, or a directory above it has no search bit for others, as everything in `/root` -- is
recorded with a keyed hash (HMAC-SHA256) and `sealed`; its content is never kept, and no
interpreter is given it. The shell startup files above are the exception: they are kept as
ordinary content wherever they are. (The pin also exempts the files an interpreter keeps --
sudoers, crontabs, `authorized_keys`, units; no interpreter claims those yet, so in this version
they are sealed like any other file others cannot read.) The key is `sealing.key` in the scope's state directory. It is
made by the first capture that seals a file and never rewritten; each manifest's header carries the
first 16 hex digits of its sha256 as `sealed_key`. Two sealed hashes compare only under one key:
if the key file is lost a new one is made, and every sealed entry of the older checkpoints is
`unknown` (reason `sealed_key`) against the newer ones. A file sealed in one checkpoint and not
in the other -- its mode or owner changed who may read it -- is `unknown` with reason
`class_changed`: a keyed hash does not compare with a plain one. A file that is not such a key at that path
fails the capture (exit 4); belay does not replace it.

**Mount points.** Under a root, a mount point is entered only when its filesystem is ext2, ext3,
ext4, xfs, btrfs, vfat, f2fs or zfs, it is the mount of the whole filesystem (its root in
`/proc/self/mountinfo` is `/`: not a directory or a file of it bound there) or of a whole btrfs
subvolume (one mounted by name, as `/home` on `@home`: the mount point's inode number is 256),
and that filesystem is not one the capture already reads -- the scope's own, or one entered at
another mount point. The btrfs clause follows the kernel's numbering and has not yet been run on
a btrfs. Anything else is recorded as a `mount` entry
and not entered, as in every other scope. On macOS there is no such mount table, so every mount
point stays a `mount` entry.

**In a diff.** A `meta` file whose size differs is `modified`; any other difference in it is
`unknown` (reason `not_read`), never `metadata_only`, since nothing shows its content intact. Such
records, and an added `meta` file, carry `content_not_read: ["not_read"]`. A `not_read` directory
gives no record unless its type, mode or owner differs. A path only one side has, under a
directory the other side did not enter or recorded in part, is `unknown` (`not_captured`) unless
that side would have recorded it -- a directory, or a path its roots list as looked for and not
found: a first `~/.ssh/authorized_keys` is `added`. The diff's header carries
`roots_differ: true` when the two captures' roots are not the same (a home directory appeared, a
root was found on one side only). `mark` trusts a file only in the class it has now (read, sealed
under the same key, or not read).

On a checkpoint's line and in the receipt, the directories not read are counted with those that
could not be listed: `nothing seen below 37 directories`.

**Events.** Beside the path records, a diff states what the text of the files it keeps says, as
event records. Each kind's fields and text are in the table of
[docs/spec/diff-v1.md](spec/diff-v1.md); their order in a diff is text, pip, dpkg, accounts,
sudoers, cron, systemd, sshkeys, trust, config, git. The files are recognised by their paths, in any scope
(a container's root as well); `--system` is what reads them on a whole machine.

| interpreter | reads | kinds |
|---|---|---|
| accounts | `etc/passwd`, `etc/group`; the per-line digests of `etc/shadow` and `etc/gshadow` | `user_added`, `user_removed`, `user_changed`, `user_password_in_passwd`, `group_added`, `group_removed`, `group_members_changed`, `password_entry_added`, `password_entry_removed`, `password_entry_changed` |
| sudoers | `etc/sudoers`, `etc/sudoers.d/*` | `sudo_rule_added`, `sudo_rule_removed`, `sudo_line_added`, `sudo_line_removed`, `sudoers_file_not_read_by_sudo` |
| cron | `etc/crontab`, `etc/cron.d/*`, `var/spool/cron/crontabs/*`, the files of `etc/cron.hourly`, `cron.daily`, `cron.weekly`, `cron.monthly` | `cron_job_added`, `cron_job_removed`, `cron_env_changed`, `cron_env_added`, `cron_env_removed`, `cron_script_added`, `cron_script_removed`, `cron_script_changed`, `cron_file_not_run` |
| systemd | the unit directories under `etc/systemd`, `usr/lib/systemd`, `lib/systemd` and a home's `.config/systemd/user`; `etc/rc.local`, `etc/init.d/*` | `unit_linked`, `unit_unlinked`, `unit_masked`, `unit_unmasked`, `unit_file_added`, `unit_file_removed`, `unit_file_changed`, `unit_overrides_packaged`, `unit_alias_added`, `unit_alias_removed`, `init_script_added`, `init_script_removed`, `init_script_changed`, `timer_file_added`, `timer_file_removed` |
| dpkg | also `var/lib/apt/extended_states` | `dpkg_installed`, `dpkg_upgraded`, `dpkg_downgraded` and `dpkg_state_changed` carry `auto` |
| sshkeys | `.ssh/authorized_keys`, `.ssh/authorized_keys2` | `ssh_key_added`, `ssh_key_removed`, `ssh_ca_added`, `ssh_ca_removed` |
| trust | `etc/ssl/certs/*.pem`, `*.crt` | `trust_anchor_added`, `trust_anchor_removed` |
| config | `etc/nginx/nginx.conf`, `etc/nginx/conf.d/*.conf`, the files of `etc/nginx/sites-available`, `sites-enabled`, `modules-enabled`, `snippets` (grammar `nginx`); `etc/ssh/sshd_config`, `etc/ssh/sshd_config.d/*.conf` (`sshd`); every unit file and drop-in systemd reads, `etc/systemd/*.conf`, `etc/systemd/*.conf.d/*.conf` (`ini`); `etc/sysctl.conf`, `etc/sysctl.d/*.conf` (`keyvalue`); `etc/login.defs` (`namevalue`) | `config_key_added`, `config_key_removed`, `config_key_changed`, `config_not_keyed` |

config names the key that changed in a file whose grammar is fixed, beside what the file's own
interpreter says of it (its line diff, or systemd's events): a key with one value on each side that
differs is `changed`; otherwise a key's values are a set, and each one on one side only is `added` or
`removed`. Its context is the enclosing blocks' headers (nginx), the `Match` line (sshd) or the
section (ini), as written. An nginx block that holds another language (`map`, `types`, `geo`,
`split_clients`, `charset_map`, `*_by_lua_block`) is one key, its value the sha256 of its text. A
symbolic link in `sites-enabled` is not keyed: its target is, where it is. A file over 1 MiB or of
more than 65,536 keys, one that does not parse, or one with two blocks or sections of one header is
`shown as lines` (`config_not_keyed`) and only its line diff stands. config states the text of one
file, never the setting in force: includes, drop-in order, first-match rules and defaults are the
tool's. Shell-sourced files (`etc/default/*`, `etc/environment`), Apache, PAM, fstab, YAML and JSON
are not keyed. What only config reads is kept up to 1 MiB and sealed like any file others cannot read.

An event states the text of a file and never an effect. belay does not say what sudo would answer
or what anyone may run; a unit is `linked into multi-user.target`, never "enabled at boot"; a key
is named with its file, not with whose login it opens; a cron job's validity is said only where the
dpkg database has the package `cron` installed; a certificate is not validated. `owner` on an event
is the package whose file list names the path, `null` when none does, and absent when the capture
has no dpkg database or it could not be read whole. A file an interpreter reads that is sealed,
has no kept copy or does not parse gives a `could_not_interpret` event naming it, and its path
record stands. Of `shadow` and `gshadow` belay keeps, per line, the first field and a keyed digest
of the line (in the checkpoint's `shadow.lines`, mode 600) and nothing else: a diff says an entry
was added, removed or changed for a name, when both checkpoints kept digests under one sealing key.

**What is running.** Each checkpoint of a system watch also keeps `runtime.ndjson` (mode 600):
what is listening and which services have processes, as `/proc` says when the checkpoint is taken
(test/expect/runtime-v1.md). belay reads `/proc` itself and runs no program of the machine. One
line per listening socket -- TCP in state LISTEN, unconnected UDP (`client_range: true` when its
port is in `ip_local_port_range`), and unix sockets listening on a path -- with its `holders`: each
process's executable and cgroup, as read. Only root can read other users' descriptors, so without
root `holders` is `null` and the trailer counts it. One line per cgroup ending `.service` with
processes, with their number and the oldest process's executable and start time. macOS has no
`/proc`, and its checkpoints have no runtime record. A diff of two checkpoints that have one gives
a `runtime` section (docs/spec/diff-v1.md, "Runtime"); the receipt prints its texts under
`runtime`:

```
runtime
  closed: tcp 0.0.0.0:80 held by nginx.service
  opened: tcp 0.0.0.0:2222 held by systemd
  restarted: systemd-resolved.service
  udp in the client port range: 51820 (no process holds it), 40000 held by socat
```

**Refused.** `baseline export`, `verify` and a protect spec are not designed for a system watch:
with `--system`, or for a scope whose latest checkpoint was taken with it, they exit 3. A bundle
whose manifest has roots is rejected by every reader. `exclude` does not take `--system`.

### --system --docker C: a container's `/`

    sudo belay check --system --docker C
    sudo belay watch start --system --docker C

With `--docker CONTAINER`, `--system` reads the container's `/` from the host, as `--docker` reads
any scope (above): the same roots, resolved in the container's own tree, never the host's; its homes
are those of the container's `etc/passwd`. Sealing, the interpreters and the receipt's sections are
as on a machine. Its runtime record is the container's: the sockets of its first process's network
namespace, held by the processes of its cgroup (and the cgroups below it), and services only when
the container has cgroups of its own that are services. A container on the host's network
(`--network host`) has no listener lines, and the record's `netns` says `host`. The receipt's first
line names it (`belay receipt  / in the container C (4f1c0e8a9b7d)`), and its kernel record is
`off: no recorder for a container in this version`. It needs root, as `--docker` does, and
`--system-root` does not combine with it. `watch` takes `--docker` only with `--system`.

### watch --system

experimental: the system watch is new, slow on large machines, and its output may change

`watch start --system` prints this line first, on standard error; `watch receipt --system` and
`watch stop --system` print it as the receipt's first line.

```
belay watch start    --system
belay watch step     --system --session S [--begin ID | --finish ID] [--agent A] [--deadline SECONDS]
belay watch receipt  --system [--all] [--max-lines N] [--path]
belay watch stop     --system [--all] [--max-lines N] [--path]
belay watch summary  --system --session S --since NAME
belay watch mark     --system --session S --name NAME
belay watch close    --system --session S (--id ID... | --all)
belay watch patterns --system
```

What differs from a directory's watch is pinned in
[watch-system.md](../test/expect/watch-system.md). `close` and `mark` take it as well: a summary
needs a marker.

- **start** takes the first capture and prints the receipt's opening lines; a second `start` while
  the watch runs is refused (exit 3). **stop** prints the receipt and ends the watch.
- **step**'s line reads the system's list, not a directory's: sudo rules and lines, keys and
  certificate authorities added to `authorized_keys`, a user of uid 0 and the fields of a user
  that decide what it runs as, members added to the groups that hold privilege, any change under
  PAM, the loader's files, the name service, doas, polkit, sshd's files, apt's sources and keys,
  the shell startup files (the system's and each home's), kernel modules and settings, the trust
  store, firewall rule files, a unit override that sets what runs, a privilege change, a file
  others cannot read outside `root` and the homes (named, never its content), a listener below
  port 1024 whose program no package owns, a unit added under a home's own unit directory, and
  any of the accounts, sudoers, key, sshd or home unit files that can no longer be interpreted
  (`could not interpret: etc/sudoers (sudo)`), or whose event is replaced by an invalid finding
  (`invalid finding: etc/passwd (accounts)`), are flagged 🔴, unless the file could be read at
  neither checkpoint and nothing compared changed. New users and groups, cron jobs, timers, units, init scripts, packages, services and
  listeners are named without a circle; one whose file no package owns has a line of its own
  ending `, in no package`, and those of a package installed in the same step are counted (`and 6
  others by packages installed here`). The files of the step's packages under `usr`, `var`, `opt`,
  `srv`, `boot`, and anything under `var` no event names, are only counted: a step with nothing
  else says `12 entries changed under usr, var`. A file past the hash limit or one belay cannot
  read, whose size, times (its ctime included), mode and owner are as they were, is no change: a
  step with only those says nothing. When the roots differ from the step before (a home added), the line ends
  `roots changed: +home/v (14 paths)`, a home's roots one item; `receipt --all` names each root
  and lists every record.

  ```
  belay: 🔴 outside tool calls: sudo rule added in etc/sudoers.d/90-u: u ALL=(ALL) NOPASSWD: ALL (sudo)
  belay: outside tool calls: upgraded tool:amd64 1.0 -> 1.1 (packages) · 3 more: 3 modified
  belay: outside tool calls: 1 entry changed under var
  ```

- **A walk longer than the step's time limit** (45 s) is not killed, nor is the diff after it: both
  go on in a process of its own session, holding the state's lock, which records the step when it
  ends, and the step prints
  `walking (not root): not finished in 45 s; what changed will be in the next line` and exits 0.
  A step while it runs prints `walk in progress since 14:03 (not root)`. The next step prints the
  walk's line first, from the record, `since` the checkpoint before it, then its own; each change
  is said once. No number of late steps stops a system watch.
  A walk whose process died is said (`the last walk did not finish`) and taken again. Until the
  kernel record (a later version), every capture of a system watch is a walk.
- **receipt** and **stop** take a walk with no time limit (a line on standard error every 10 s
  while they wait) and print the receipt in sections, each only when it has something:
  `could not read` (and, not root, what that leaves out), `kernel record`, `end state`, then
  `installed`, `services`, `running`, `listening`, `user`, `cron`, `sudo`, `ssh`, `setuid`,
  `secret`, `trust`, `firewall`, `init`, `config`, `changes` (up to 20, then a count, and per
  `usr`-like root the records folded into packages, and how many entries were not read on either
  side with nothing compared changed), `not compared`, `not read`. A config event of
  a file a package installed or upgraded here added is counted in `config`, not listed; an edit of
  a file that was there before is listed, whatever package owns it. In this version the kernel
  record is always off: `kernel record: off: not root: a change put back is not seen`.
- **patterns** prints the roots as the machine is now, with their classes and the entries of the
  newest checkpoint under each, the directories not read, the homes of `etc/passwd` left out and
  why (`/nonexistent: not there`, `/run/sshd: under run, not read`), then the flag list.

## A file being written while it is read

The stat checks around a read cannot see every write: a `write(2)` already in flight has stamped the
file before its bytes land, and stores through a shared mapping stamp it only on the first store to
a clean page. Such a read can hash bytes the file never held. So belay asks the kernel, at the start
and the end of each file's read, whether some process has it open for writing or mapped
shared-writable. If so, the entry carries `writer_open`: the hash is kept but no diff compares it,
no copy is kept, and the diff says `unknown`, reason `writer_open`, whatever else changed. A file a
process merely keeps open for writing is `unknown` for as long as it does; once the writer is gone,
`mark` reads it again. Each capture counts those entries in its manifest's trailer.

The kernel cannot always answer: on macOS, on filesystems without leases, and for files belay's
user does not own without `CAP_LEASE`. On overlayfs a mapping whose descriptor was closed is not
seen. Those files are hashed as read, unmarked, and each manifest counts them as `unguarded`; a
receipt says so on one line (`hashed with no check for a concurrent writer: 0 before, 412 after`).
A writer that opens the file, writes and closes it entirely between the two questions, inside one
timestamp tick, is seen by neither the probe nor the stat checks. Nor is a writer on another
machine, on a filesystem that grants leases locally. Asking takes a lease and releases it at once:
a writer opening the file in that instant waits for microseconds, and one opening it with
`O_NONBLOCK` gets `EAGAIN` and must retry. The format is pinned in
[manifest-v4.md](../test/expect/manifest-v4.md). `bench/spike_torn.c` reproduces torn reads, with
`pwrite` and through a shared mapping.

## mark: which files are read

A regular file is not read again, and keeps the previous checkpoint's hash, when its inode, mode,
size, modification time and change time (ctime) are all what the previous checkpoint recorded,
and its ctime is before a reference point: the time the previous checkpoint's walk began, on the
scope filesystem's clock (the ctime of a file belay creates in the state directory as the walk
starts), which the previous manifest's header records (`walk_start_ns`). Each manifest's trailer
says how its walk read: `trusted`, `reference`, and `read_all` (why every file was read, or `""`). A file written after that point -- during that walk included -- gets a ctime at or past
it and is read. Whether a copy is kept is decided anew, as a full capture would decide it -- in
the store, no writer holding the file open, a binary file without one -- with one difference: a
file stored under an interpreter's claim keeps its copy after losing the claim (its content is
the same).

A watch's step does not open such a file at all, nor a link: its content, its mode, its attributes
and its inode flags cannot have changed without its ctime. It asks the same of a directory, which it
opens for its names alone. A step reads every file at least once in 50, as `mark` does. On a network
filesystem a stat may be some seconds old: a change made on another machine is found by the first step
after the client sees it.

When the state directory is on another filesystem than the scope, that clock cannot be read; the
reference point is then the newest ctime the previous checkpoint recorded, and the output says so
(`"reference":"newest_ctime"` under `prefilter` in `--json`, `walk_start` otherwise). That point
can miss a same-size rewrite made during the previous walk within its file's own timestamp tick
when another file changed later in that walk. On fine-grained timestamps there is no such tick.
On whole-second ones (FAT, HFS+, some network filesystems) the miss is possible, so when every
ctime the previous checkpoint recorded (mount roots aside) has a zero nanosecond part, `mark` reads
every file instead and says why. Timestamps coarse at a kernel tick or 10 ms (Linux before 6.13,
exFAT) carry a nanosecond part, are not recognised, and keep that risk: keep belay's state
directory on the scope's filesystem, or use `check`, where it matters.

`mark` reads every file, and says why (`full_reason` under `prefilter` in `--json`), when there is
no checkpoint before; with `--full`; every `N` prefiltered captures -- marks, and `diff`'s captures
to now -- since the last full one (`--full-every N`, default 50; 0: never); when the newest ctime it
sees is older than the newest the previous checkpoint recorded (the clock went backwards: the walk
is done again in full); when the previous walk's start is unknown on coarse timestamps (above);
or when the previous checkpoint cannot be used -- unreadable, of another scope, or taken with other
limits. Its size is no reason: its index is a file in the state directory (`index/`), about 150
bytes an entry and its path, which the capture before left there and `mark` maps. A
previous manifest that is a symlink or a FIFO is corrupt state (exit 4).

## The receipt

Events first, under `events` (packages installed, upgraded, removed; branches created, deleted,
renamed or moved, commits added, history rewritten, HEAD switched), then every privilege change -- capabilities,
inode flags, setuid, setgid or sticky bits, on a file changed, added or removed -- then the other
changes. Inode flags count as [inode-flags.md](../test/expect/inode-flags.md) says: on a directory, and on
an entry added or removed, only immutable and append-only (ext4 sets a directory's hashed-index flag by
itself when the directory grows). A flag change that does not count is still shown: among the other
changes, or as `iflags` on the entry's privilege line when it is a privilege change for another reason. When the scope is in a git repository, belay looks their paths up in git's index and
asks git (`ls-tree HEAD`, `check-ignore`, run read-only) about those that are not there: which are tracked, untracked
or ignored. It lists
tracked changes first and in full, then untracked ones, then each git-ignored file whose text or
type changed, by name (`M .env   (git-ignored)`: an ignored file edited is often local
configuration; a credentials file such as `.env` shows what changed, `size 4 -> 5, mtime_ns, sha256`, and
no line counts: belay keeps no copy of it) and each one added, removed or modified that the watch's
built-in list flags (`A .claude/settings.local.json   (git-ignored)`; credentials files added or removed,
and the other files below `.claude/`, stay in the count), then the rest of what git ignores -- added, removed, binaries rewritten -- as one
line per top-level directory (`git-ignored: 210 changes under build/`), and what cannot be told
there likewise, counted by reason (`git-ignored: 214 unknown under build/ (listing_incomplete 212,
unstable 2)`), except an entry marked `writer_open`, which is named. That is git's word on the repository
as it is now: a diff ending at an earlier checkpoint says so in one line. Without git or a
repository, the changes are listed by path. A repository's own `.git` folds to one line
(`git bookkeeping: 12 changes under .git/`), the index's "index changed" with it; what else git
reports there (a reflog, a ref) stays on its own line unless git's events in the same diff say it, hooks always stay, and a reflog
that only moved a ref where it was folds with the moves counted -- `(1 reset in place)`: a reset
in place can discard uncommitted work. A record shows at most 15 of its findings, then "and N
more". An entry belay could not capture reliably is named on its own line with the reason
(`raced`, `unstable`, `unverified`, ...). A directory belay could not list, or a mount root it did
not enter, is that one line whatever changed below it, and the line says so (`? secret   unknown:
unreadable, nothing below it was seen`); when the newer side has such directories, one line under
the counts says how many (`nothing seen below 2 directories`). A regular file modified by what belay
could compare (its size), whose content it did not read on a side, says so at the end of its line,
with the reasons (`M shadow   size 530 -> 542, mtime_ns; content not read (unreadable)`; in
`--json`, the record's `content_not_read`). So does a new file that was not read (`A newfile
content not read (unreadable)`), and a new directory nothing was seen below (`A newdir   nothing
below it was seen`); a privilege row for such a directory ends `; nothing below it was seen`, and
so does the line of a path that became one (`T tofile   reg -> dir; nothing below it was seen`).
These rows never fold, wherever they are: not past the cut, not into a `git-ignored:` line, not
into `git bookkeeping:`. There is no "provisional" banner; when entries changed
while they were read (raced, unstable or vanished), one line counts them for each side: those of
the newer side are settled by running belay again; those of an earlier checkpoint stay in any diff
from it. Past 50 events, or 50 untracked changes (or changes by path, without git), the rest fold
to "and N more" (`--all` shows everything and folds nothing); tracked changes, privilege changes
and unknown entries never fold. `--json` is the diff itself, unaffected.

What an event's fields say is said after its text, in fixed words. A dpkg event whose package apt's
record (`var/lib/apt/extended_states` of the newer side) marks automatic ends `(marked automatic)`,
one it does not, `(not marked automatic by apt)`; without that record, nothing is said. A user
added with a uid lower than `UID_MIN` of `etc/login.defs` ends `(below UID_MIN 1000)`. A cron job or
a timer whose schedule is one of the forms belay puts in words ends `-- every 5 minutes (by cron's
clock)`. An event about a file that dpkg's file lists name in no package ends `(in no package)`;
an init script in no package has a line of its own, past the cut too.
An `etc/rc.local` added or changed without an execute bit ends `(not executable)`: the bit, not
whether it runs. A timer file added that the diff does not link and that no link in a `.wants` or
`.requires` directory of the newer side names ends `(not linked into any target)`. A unit linked or
added under a home's `.config/systemd/user` ends `(lingering: yes)` or `(lingering: no)`: whether
the newer side records `var/lib/systemd/linger/<name>` for the one user whose home that is by its
`etc/passwd`; where that cannot be told -- no kept `passwd`, no user or several with that home, that
directory not recorded -- nothing is said. These three are read from the newer checkpoint's
manifest: a watch's receipt, and a diff read from a pipe, do not say them.

The links of `etc/rc?.d` added and removed are not listed: one line counts them (`etc/rc?.d: 3
links added, 1 removed (--all lists them)`).

When the diff has dpkg events, a change to a file that one of their packages owns -- by dpkg's file
lists (`var/lib/dpkg/info/*.list`, with `diversions`): those of the newer side for a package
installed, of the older side for one removed, of either for one upgraded or downgraded -- is not
listed: it is counted in that package's line (`upgraded bash:amd64 1 -> 2 (marked automatic); 3
changes in its files`). Several packages installed are one line, which names those apt does not mark
automatic (ten of them, then `and N more not marked automatic`), counts the others, and names the
three packages with the most changes: `installed nginx:amd64 1.24.0 (not marked automatic by apt);
14 marked automatic; 4874 changes in their files (most: nginx-common 2301, libgd3 900, nginx 12)`.
A privilege change, an entry of unknown outcome and a file whose content was not read are listed
all the same. belay asks about at most 262,144 changed paths; past that a line says so (`dpkg's
file lists were asked about the first 262144 changes only; the others are listed whatever owns
them`). `--all` lists every event and every change.

Every path and text is printed escaped -- in the receipt, in error lines, and whatever belay
reads back from its state: control characters, C1 controls, DEL, invisible format and bidi
characters (U+200B-U+200F, U+2028-U+202E, U+2060-U+206F, U+FEFF, ...) and bytes that are not UTF-8
as `\xNN`, a backslash as `\\`. A type change that is also a privilege change says both.

## A WASI build

`make wasm` builds belay for `wasm32-wasip1` (wasi-sdk 34.0); getbelay.dev/try runs it in a browser tab.
What it does and doesn't is pinned in [test/expect/platform-wasi.md](../test/expect/platform-wasi.md).
`check`, `mark`, `diff`, `log`, `manifest`, `exclude`, `prune` and `watch` work as natively, but:

- it sees no permission bits or owners: a `chmod` shows only as a changed ctime;
- it captures at most 20,000 entries;
- it refuses (exit 3) `baseline export`, `verify`, `--system`, `--system-root`, `--docker`,
  `hook`, `undo`, `watch --deadline`, a state from before chunk storage, and a host that reports no file
  times;
- it makes no ownership checks on the state directory and takes no lock: the host's sandbox is the
  boundary, and it runs one command at a time;
- the scope must lie under a directory the host preopened at `/` or at one path component (`/work`).

## On Windows

`belay.exe`, one file for x86_64 ([pinned](../test/expect/platform-windows.md)). The commands work as on Linux, but:

- a path is written `/c/Users/me/proj`, as Git Bash writes it; `C:\Users\me\proj` is taken wherever a path is;
- it records no permission bits, owners or access lists: a change of an access list shows only as a changed ctime;
- a junction is recorded as a link and not entered, and a file that is only in the cloud (OneDrive) is not fetched:
  it is recorded as unreadable;
- a program that writes through a memory map changes no time on the file, so a step can miss it; it is found when every
  file is next read, at most 50 steps later;
- `--docker` and `--system` are refused (exit 3), and reads of credentials files by commands and connections are not
  recorded.

pybelay has no build for Windows.

## --json

`check`, `mark` and `log` print checkpoints as JSON objects, one a line, described by
[schema/checkpoint.v3.json](../schema/checkpoint.v3.json). A path that is not UTF-8 is given in
base64 as `scope_b64` or `manifest_b64` in place of `scope` or `manifest`. checkpoint.v3 adds
`unreadable` and `sealing` (the two counts of the checkpoint's line, 0 included), `basis` (`walk`),
`carried` (`0`) and `journal_seq` (`null`: these three have one value in this release),
`runtime_sha256`: the sha256 of the checkpoint's `runtime.ndjson`, set for a system watch's
checkpoint where `/proc` was read, `null` otherwise, and `shadow_lines_sha256`: the sha256 of the
checkpoint's `shadow.lines`, set for a system watch's checkpoint that read `etc/shadow` or
`etc/gshadow`, `null` otherwise. A checkpoint made before it is printed by `log` as the
checkpoint.v2 record it was, without the seven keys.

`prune` prints one object (with `--dry-run`, what a run would remove):

| field | |
|---|---|
| `dry_run` | whether it was one |
| `removed`, `remaining` | checkpoints |
| `kept` | of the remaining, those kept for good (`--keep-id`, `mark --keep`) |
| `bytes` | of the checkpoints removed, without their objects |
| `store_objects`, `store_bytes` | copies of files, undo's too, and their own sizes |
| `store_temps` | files a killed capture left, counted in `store_bytes` |
| `unfinished` | directories of checkpoints that never finished |
| `ids`, `kept_ids` | the checkpoints removed and those kept for good, as `[first,last]` ranges |
| `watch_days`, `watch_bytes` | days of the watch's record that went, `"2026-12-21"`, and their size |
| `objects`, `objects_bytes` | manifest objects |

`baseline export` prints one object:

| field | |
|---|---|
| `bundle` | the file written; `bundle_b64` when its path is not UTF-8 |
| `sha256` | of the bundle: what `verify --baseline-sha256` takes |
| `baseline_integrity` | package files that did not match their package at export: `db`, `package`, `version`, `path` (or `path_b64`), `at_reset` ([baseline-bundle.md](../test/expect/baseline-bundle.md) B-R4) |

An older belay over a state directory this one wrote either reads it or refuses it:
[compatibility](spec/compatibility.md).
