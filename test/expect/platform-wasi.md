# Pin: belay built for WASI (wasm32-wasip1)

**What this is.** What belay does when built for WebAssembly with WASI preview 1 and run by a WASI
host (Node's `node:wasi`, or a page in a browser with a WASI shim and an in-memory file system), so a
playground can show belay's real output on a project the visitor edits. A WASI build is a third
platform beside Linux and macOS: it reads the same tree into the same formats (manifest-v1 to v5,
the chunk state, diff.v1), with the differences below, each of which follows from what WASI preview 1
does not have. Nothing here changes a native build (WA-U1). It amends `capture-scale.md`,
`state-chunks.md` and `state-retention-watch.md` with the rows marked there; everything not listed is
as the other pins say.

**Status.** Approved by the author, 2026-12-10. WA-R1, WA-S1, WA-H1 and WA-C4 amended the same day, with the author's
leave, to what the first build showed.

**Evidence.** "Reproduced" means run on branch `wasi-pin-draft` (from the probe `wasm-probe`, 94d79ba,
itself from ee57066), built with wasi-sdk 34.0 (wasi-libc 2e6fb9d8ee0c) and run under Node v24.22.3's
`node:wasi`, 2026-12-10. "Read" means read in the source named. browser_wasi_shim is
`@bjorn3/browser_wasi_shim` 0.4.2, read in its published `dist/`, not run. Rows marked **owed** state
what a run must show before the code resting on them merges.

**Changing it.** In its own PR, presented as a table, after the author's explicit OK.

## The build

| id | rule | how established | how it will be verified |
|---|---|---|---|
| WA-B1 | `make wasm` builds `build/wasm/belay.wasm` for `wasm32-wasip1` with the wasi-sdk named by `WASI_SDK`, from the same sources as a native build plus `src/platform/fsops_wasi.c` and `wasi/` (WASI's missing calls). No other library. | reproduced: `wasi/build.sh`, 1.38 MB, about 0.5 MB gzipped | CI's `wasm` job builds it (below). |
| WA-B2 | `belay --version` prints the native build's version line with ` (wasi)` appended. | design | A test reads it. Mutant: the suffix dropped. |

## What a WASI build does not have, and what it records instead

WASI preview 1 has no extended attributes, inode flags, mount table, file leases, owners, permission
bits, processes, pipes, `flock`, `dup` or writable shared mappings.

| id | rule | how established | how it will be verified |
|---|---|---|---|
| WA-R1 | **No permission bits, no owners.** An entry's `mode` is its type's bits alone (`32768` a regular file, `16384` a directory, `40960` a link); `uid` and `gid` are `0`. A `chmod` is never seen as one: it moves the entry's `ctime` and nothing else, so a file's record is `metadata_only` with `changed` `["ctime_ns"]` alone, and a directory's is no record, counted in `dir_timestamps_only` as any directory whose times alone moved; nothing (`changed`, before and after, a finding, the receipt) reads or reports a permission bit or an owner. | reproduced: wasi-libc's `st_mode` carries the type only; a `chmod 4755` in `scripts/e2e.sh` run both ways is `~ bin/tool   ctime_ns` under WASI (native: `setuid added`) | A test: a WASI capture's every `mode & 07777` is `0`, every `uid`, `gid` `0`; a `chmod` of a file and of a directory between two captures (host side) gives exactly one record, the file's, `metadata_only` of `ctime_ns`, and `dir_timestamps_only` 1; neither the diff nor the receipt names a mode, a permission or an owner. Mutant: permission bits and an owner reported. |
| WA-R2 | **No inode flags, no extended attributes.** No entry carries `iflags`, `xattrs`, `xattrs_sha256`, `caps` or `xattrs_unknown`: preview 1 has no call that reads either, so a WASI file system has none, as a filesystem without xattrs has none on Linux ("none here", not "could not read"). This holds for every type, links included. | reproduced: no `iflags`; but the probe records `xattrs_unknown: true` on a link (its `xattr_source_open` fails with ENOTSUP where the fd path answers "none"), and `diff` then says `? link   unknown: xattrs_unknown` for an unchanged link. A defect of the probe, fixed by this row | A test: a scope with a regular file, a directory and a link: no entry carries any of the five keys; two captures of it, unchanged: the diff has no record. Mutant: the probe's `wasi_xattr_source_open` (the link is `unknown`). |
| WA-R3 | **No writer probe.** No entry carries `writer_open`; every regular file read and hashed counts in the trailer's `unguarded` (manifest-v4 V4-4: "no lease facility on the platform"). So wherever a side hashed a file, the receipt prints the line `hashed with no check for a concurrent writer: N before, M after` that a native Linux run prints only when its probe could not ask. This is not a new rule: V4-4 already covers it. | reproduced: `2 before, 1 after` after `check`, edit, `diff --since 1`, the only line that differs from native's | A test: `check`, edit, `diff --since 1`: the line is present, with the counts the manifests' trailers give. |
| WA-R4 | **No mount table.** A mount root is decided by `dev` alone, as on macOS: an entry whose `dev` differs from the scope root's is a mount root (`mount`, nothing below it). `mounts` counts them; no line of `/proc` is read. | read: `fsops_wasi.c` (no `stat_mount`, `mount_id`, `mountinfo`) and `manifest_write.c` (`statx_ok` false) | A test under `node:wasi` with a preopen whose subtree holds a second filesystem (a tmpfs in a throwaway directory, CI only): its entry is `mount`. |
| WA-R5 | **Identity is the host's.** `dev`, `ino`, `nlink`, `size` and the three times are what the host's `filestat` reports. A state written under one host is read by that host only; a state moved between hosts, or between a WASI and a native build, is not supported. | read: WASI preview 1 `filestat`; browser_wasi_shim 0.4.2 reports `dev` 0, `nlink` 0 and every time 0 (`Filestat`'s constructor) | WA-H3 decides what belay does with such a host. |
| WA-R6 | Everything else a capture records -- hashes, stored copies, links' targets, `racy`, `walk_start_ns`, exclusions -- and every diff outcome, event and finding follows the native rules from those fields. In particular git's events (diff-events E12) come from the files under `.git/`, as natively. Classifying paths by running `git` (the receipt's tracked/ignored order) does not happen: there is no `git` to run, and the receipt keeps path order, as natively without git. | reproduced: a ref change under `.git/` gives `git   main 1111... -> 2222...`; read: `gitclass.h` ("No git ... the receipt keeps path order") | **Owed:** the e2e corpus of `make check` (the scenarios that need no root, no Docker and no `--system`) run both ways on one tree; outputs equal after masking times, `ino`, `dev` and the scope path, except WA-R1 to WA-R4. |

## The scope and the state

| id | rule | how established | how it will be verified |
|---|---|---|---|
| WA-S1 | **The scope is a guest path.** It lies in a directory the host preopened at `/` or at a guest path of one component (`/work`). Below a preopen of more components (`/a/b`) it is refused (exit 3, `cannot resolve the scope PATH`), nothing written: wasi-libc's `realpath` resolves from `/` one component at a time, and `/a` is in no preopen. It is resolved by `realpath` once, then opened component by component from the preopened directory that holds it (the longest preopen that is a prefix), never following a link -- as a native build walks from `/`. A scope that resolves outside every preopen, `/` included, is refused (exit 3, `cannot resolve the scope PATH`). The manifest's `scopes` and the state's key are of the guest path. | reproduced: `/proj/../proj` is refused (exit 3); read: the probe opens the resolved path in one call, following any link in it. A defect of the probe, fixed by this row; reproduced (wasi-libc 2e6fb9d8ee0c): `realpath` of `/a/b/p` fails (`ENOENT`) with only `/a/b` preopened, and succeeds with `/w` or `/` | A test: a scope reached through a link component, swapped for a directory between `realpath` and the walk (the existing `scope_resolve_hook`): refused, as natively. Mutant: the probe's one-call open. A test: a scope under `/work`, and under `/`, is captured; one under `/a/b` (itself and below it) is refused with that line, the state untouched. Mutant: an unresolvable absolute scope taken as given. |
| WA-S2 | **No ownership checks.** The checks `docs/cli.md` states for the state directory and every directory above it (owner, writable by others) are not made: preview 1 has no owners or permission bits, and `/` does not exist. The host's sandbox is the boundary; `docs/cli.md` says so. | read: the probe's `ancestors_safe`; wasi-libc reports `st_uid` 0 and no permission bits, so the checks could only pass | A test: none (nothing to observe). Stated so the checks' absence is decided, not accidental. |
| WA-S3 | **Durability is the host's.** Every fsync a native build makes is made and is the host's `fd_sync` (an in-memory file system: nothing). The one exception: the store does not sync the directory above a shard (`..` cannot be opened from a directory descriptor in preview 1). DU-1 is as on macOS: fsync of each object, no `syncfs`. | reproduced by the probe (its write-up): `openat(dfd, "..")` refused, `check` failed until skipped | The CH-7 kill-at-each-step test is not run on WASI (no kill between calls in one process): stated, and listed in the accounting skips. |
| WA-S4 | **No lock.** `flock` succeeds and does nothing: preview 1 has none. A WASI host runs one belay command at a time per state directory (WA-H2); belay cannot tell otherwise. CH-11', PR-9 and WR-8 hold only through the host. | read: `wasi/compat.c` | None in belay. The page's test (WA-H2). |
| WA-S5 | **No shared mapping writes through.** Every place a native build writes a file through a shared writable mapping writes it in memory and then with `pwrite`, before anything reads the file again. The index (capture-scale SC-M3a) is so built; its bytes are the native build's for the same manifest, and an entry the manifest names `racy` is distrusted in it (manifest-v5 V5-E7). Every other `mmap` with `MAP_SHARED` in `src/` reads only, or writes memory nothing reads from the file. | read: `previous.c` (patched), `chunk_sweep.c:204` (a listing sorted in memory, not read back: **owed**, to be confirmed by its author) | A test: one manifest, its index built by both builds: `cmp` equal. A test: a racy entry, then a same-stat edit and `mark`: the file is read again. Mutants: no flush before the racy pass; no flush at the end. A lint: every `MAP_SHARED` in `src/` is listed with its WASI answer. |
| WA-S6 | **Heap.** A WASI build holds the index whole in memory (WA-S5), so capture-scale SC-M2 (64 MiB whatever the entries) does not hold. It holds up to 20,000 entries; past that a WASI capture is refused (exit 3, `a WASI build captures at most 20000 entries`) before it writes anything. | measured on the probe build (94d79ba) and again, the same, on this build (f2bc08f), 2026-12-10: peak memory (`memory.buffer.byteLength` at exit, node:wasi) at 20,000 entries is at most 30,736,384 bytes (29.3 MiB), for `mark` after every file of a flat scope of 19,999 files changed; `check` 22,085,632, `diff --since` 23,461,888, `prune` (and `--dry-run`) 16,777,216 (the initial memory) | A test: 20,000 entries captured, 20,001 refused, the state unchanged. Mutant: no cap. The peak is measured again when what holds the index changes. |
| WA-S7 | **Temporary files** are made in the state's `tmp/` as natively; `prune --dry-run`'s listings (PR-7'') in `$TMPDIR`, which must be a preopened directory, else `/tmp` preopened, else the dry run fails (exit 4, `cannot open /tmp for a temporary file`). Names come from `getentropy`. | reproduced: without a `/tmp` preopen exit 4 with that line; with one, exit 0 | A test, both ways. |
| WA-S8 | **Fresh state only.** A WASI build writes and reads chunk state (state-chunks). A state holding a legacy checkpoint, whole or delta (CH-12), is refused by every command (exit 3, `a WASI build reads chunk state only`): rebuilding one needs `dup` of a regular file, which preview 1 has not. | reproduced: `baseline export`, which materializes a manifest the same way, fails (exit 4, `cannot create a temporary manifest`); 47 marks in a row, chunked, succeed | A test: a fixture state with a legacy delta: every command exits 3, the state unchanged. |

## The commands

| id | command | in a WASI build | how established | how it will be verified |
|---|---|---|---|---|
| WA-C1 | `check`, `mark`, `diff` (every option), `log`, `manifest`, `exclude`, `prune` (WA-S7), `help`, `--version` | As natively, with WA-R and WA-S. | reproduced, each | WA-R6's corpus. |
| WA-C2 | `baseline export`, `verify` | Refused, exit 3: `baseline export: not in a WASI build`, `verify: not in a WASI build`. Policy and the bundle stay native. | reproduced today: exit 4, `cannot create a temporary manifest` | A test each. Mutant: the refusal removed (exit 4). |
| WA-C3 | `watch`, every subcommand, `--scope` and `--system` | Refused, exit 3: `watch: not in a WASI build`. A step runs its capture in a child process under a deadline (watch-v1 TM-1); there is none to start. | reproduced today: `watch step` exits 4, `🔴 could not record: Function not implemented`; `watch receipt` runs and finds nothing | A test. Mutant: the refusal removed. |
| WA-C4 | `--system` or `--system-root` on any command | Refused, exit 3: `--system: not in a WASI build`, `--system-root: not in a WASI build`. | reproduced: `--system` exit 3, `the scope / is not a directory` (true, but not why); `check --system-root DIR` captured DIR as a system scope (exit 0) | A test each. Mutant: the refusal removed. |
| WA-C5 | `--docker` on any command | Refused, exit 3, as host-reader H-C1 already says for any platform but Linux. | reproduced: `--docker c1: the host reader is Linux only (host-reader H-C1)` | The existing message, tested under WASI. |
| WA-C6 | `hook claude-code` | Refused, exit 3: `hook: not in a WASI build`. Its rule "always exits 0" is for an agent's session, which a WASI host is not. | read: the hook forks | A test. |

## The host

What a WASI host must give belay. belay checks what it can (WA-H3); the rest is the host's.

| id | rule | how established | how it will be verified |
|---|---|---|---|
| WA-H1 | Preopened directories: the scope's (at `/` or a guest path of one component, WA-S1), the state's (named by `BELAY_STATE_DIR`), and for `prune --dry-run` a temporary one (`TMPDIR`). `HOME` may name the state's. A clock (`clock_time_get`, realtime and monotonic) and `random_get`. | reproduced: `NOTES/probes/run-wasi.mjs` | The page's test. |
| WA-H2 | One belay command at a time per state directory (WA-S4). | design | The page's test: a second command waits for the first. |
| WA-H3 | **A host without a file clock is refused.** When the scope's root reports `ctime` 0, belay refuses the capture (exit 3, `the WASI host reports no file times`): mark's prefilter would trust a same-size edit (capture-scale SC-M4) and no time would move. | read: browser_wasi_shim 0.4.2 reports every time 0, and its `Filestat.write_bytes` writes `atim`, `mtim`, `ctim` at offsets 38, 46, 52, not preview 1's 40, 48, 56 (harmless only while all are 0) | A test: a host stub with times 0: exit 3, nothing written. Mutant: no check (a same-size edit is missed by `mark`). |
| WA-H4 | **belay does not rely on the host's no-follow flag.** Every open belay makes with `O_NOFOLLOW` (the scope's components, the walk's entries, the state's files and objects) is, in a WASI build, made so: the path is `lstat`ed first, a link refused (`ELOOP`, as natively) before anything is opened; then opened; then the descriptor's `dev` and `ino` must be what `lstat` finds at the path now, else it is closed and the open fails `ELOOP`. So a link is never followed where a native build would not follow it, whatever the host does with `path_open`'s lookup flags. | reproduced (wasi-sdk 34.0, Node v24.22.3): node:wasi follows a link at the last component of `path_open` with `O_NOFOLLOW` (no `LOOKUP_SYMLINK_FOLLOW`), for files and directories; with it, an object replaced by a link to its bytes was read (`manifest` exit 0, native exit 4) and a file swapped for a link to its own hard link between the walk's `lstat` and its open was read through the link | A test: an object of `objects/` replaced by a link to a copy of its bytes: `manifest` refused as natively (exit 4, `not a file belay wrote`), the state unchanged. A test: a file swapped by the host for a link to its own hard link at the walk's open (the inode the walk `lstat`ed): recorded as natively, the regular file it was `lstat`ed as, `unreadable` (`ELOOP`) and no hash, never read through the link. Mutant: the check bypassed. |

## Native builds

| id | rule | how established | how it will be verified |
|---|---|---|---|
| WA-U1 | **A native build is byte-for-byte unchanged.** Every change for WASI is in a file a native build does not compile (`src/platform/fsops_wasi.c`, `wasi/`) or under `#ifdef __wasi__`. Every native object file but the version's is the same bytes built from this change's base and from the change. | by construction (the probe's diff) | A CI step on Linux and macOS: build both trees with the same flags, `cmp` every object but the version's. Mutant: one line changed outside the `#ifdef`. |

## Assurance (CLAUDE.md)

| rows | level | what that asks |
|---|---|---|
| WA-R1 to WA-R6, WA-S1, WA-S5, WA-S6, WA-S8, WA-H3, WA-H4, WA-U1 | full: what a manifest records, the state's bytes, diff outcomes | this pin, tests first, mutants, and the independent models run on WASI output by a separate author |
| WA-S7, WA-C1 to WA-C6, WA-B2 | standard: messages and refusals | this pin, tests first, mutants |
| WA-B1, WA-S2, WA-S3, WA-S4, WA-H1, WA-H2; the CI job, the page, `docs/cli.md` | light | none |
