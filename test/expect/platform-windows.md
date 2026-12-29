# Pin: belay built for Windows

**What this is.** What belay does as a native Windows program: a fourth platform beside Linux, macOS and WASI
([platform-wasi.md](platform-wasi.md)). It reads the same tree into the same formats (manifest-v1 to v5, the chunk state,
diff.v1, policy.v1), says the same lines and undoes the same way, with the differences below. Each follows from what NTFS and
Windows do not have, or do another way. Nothing here changes another build (WN-U1). Everything not listed is as the other pins say.

**Status.** Drafted 2026-12-28 under the author's delegation of that day (decision T39), for him to look at. Released from
v0.1.0-beta.2 on.

**Evidence.** "Measured" means run on GitHub's `windows-latest` (10.0.26100, NTFS), 2026-12-28; the probes are kept in the
maintainer's notes. "Read" names what was read.

**Changing it.** In its own PR, presented as a table, after the author's explicit OK.

## The build

| id | rule | how established | how it will be verified |
|---|---|---|---|
| WN-B1 | `make windows` builds `build/win/belay.exe` with a mingw-w64 compiler (`WIN_CC`), on Windows or crossing to it, from the same sources as a native build, with `src/platform/fsops_win.c` for the adapter and `win/`, a POSIX layer over NT. One file, no library beside it, x86-64. | built with gcc 15.2 on Windows and clang 21 from Linux | CI's `windows-x86_64` job builds it and runs the tests, the plugin's, undo on random trees and repositories, and belay killed at random moments. The independent models stay on Linux: they make trees Windows cannot hold (a newline in a name, a FIFO). pybelay is not built for Windows. |
| WN-U1 | A change for Windows leaves every other build's behaviour as it was. | by construction: what is Windows' own is in `win/`, `src/platform/fsops_win.c` and under `_WIN32` | The other jobs of CI. |

## Names

| id | rule | how established | how it will be verified |
|---|---|---|---|
| WN-P1 | **A path is `/c/Users/me/proj`**, the form Git Bash shows: in the manifest's `scope`, the state, the receipt and every line. `C:\Users\me\proj` and `C:/Users/me/proj` are taken wherever a path is, in an argument, a variable or a hook's input, and are the same scope: the state's key is of the resolved path, as elsewhere. `/tmp` is the user's temporary directory, as in Git Bash. | design: every rule that asks whether a path begins with `/` stays true, and no format gains a second form | A test: a scope given in the three forms is one record. Mutant: one form not resolved. |
| WN-P2 | **A name is UTF-8.** NTFS keeps names as UTF-16; one that is not valid UTF-16 is kept as the three bytes of each half (WTF-8), and written as `path_b64`, so any name comes back as it was. | read: NTFS allows any 16-bit unit | A test makes such a name, records it, removes it and has undo bring it back. |
| WN-P3 | **Upper and lower case.** Names are compared as Windows does when a file is opened, and byte for byte in the record: a rename from `Foo` to `foo` is one removed and one added. | as on macOS | A test; undo of such a rename gives the first name again. |
| WN-P4 | **A name with `:` or `\` in it is none.** `a:b` names a stream of the file `a`: belay neither reads nor makes one by accident (`ENOENT`). A change in a file's other streams moves its `ctime` and is `metadata changed`; what is in them is not recorded. | measured | A test. |

## What an entry has

| id | rule | how established | how it will be verified |
|---|---|---|---|
| WN-R1 | **Mode and owner.** A directory's `mode` is 0755, a file's 0644, or 0444 with the read-only attribute; a link's 0777. `uid` and `gid` are 0. Access lists are not recorded: a change of one is `metadata changed`, by its `ctime`. | design, as WASI's WA-R1 | A test. |
| WN-R2 | **No inode flags, no extended attributes, no writer probe:** no entry has `iflags`, `xattrs`, `caps` or `writer_open`, and each hashed file counts as `unguarded`, as in WA-R2 and WA-R3. | read: `fsops_win.c` | As WASI's. |
| WN-R3 | **Identity.** `ino` is NTFS's file id, `dev` the volume's serial number, `nlink` the file's number of names, `ctime` its ChangeTime, each to 100 ns. | measured | A test: each is the same through every name of a file. |
| WN-L1 | **A symbolic link is a link**, its target written with `/`: `../lib`, `/c/Users/me/lib`. | design | A test, and undo of one. |
| WN-L2 | **A junction is a link**, never entered, its target as NTFS has it, `\??\C:\Users\me\lib`; undo makes a junction again. A volume mounted in a directory is one too. | design: package managers make them; entering them would record a tree twice, or one outside the directory | A test with a junction to a directory of the scope and to one outside. |
| WN-L3 | Other reparse points (a file kept in the cloud, a compressed one) are the file they stand for. **What is only in the cloud is not fetched**: a file or directory Windows marks offline, or recalled when read, is recorded as unreadable. | read: `FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS`, `_RECALL_ON_OPEN`, `_OFFLINE` | A test with a real placeholder, made through the cloud files interface, and a file marked offline. Mutant: opened all the same. |

## What a stat proves

| id | rule | how established | how it will be verified |
|---|---|---|---|
| WN-S1 | **Asked by name, never taken from the directory's listing.** The listing misses a write by a program that still has the file open, and one through the file's other hard link. | measured: both | A test for each. Mutant: the listing used. |
| WN-S2 | **A change that moves no time.** A write through a memory map moves neither `mtime` nor `ctime`, and any program can put both back. So "as recorded" (quiet-step QS-3, edit-step ES-4) can miss such a change: the next time every file is read, at most 50 steps later, it is found, and is that step's. | measured: not after 15 s, nor after a flush | A test that writes through a map: said at the step that reads every file. |

## What is on the disk

| id | rule | how established | how it will be verified |
|---|---|---|---|
| WN-D1 | **As on macOS** (manifest-v1, the store's note): a sync hands what was written to the disk, which may still hold it in its own memory, and one flush of the disk orders all before it: the last sync before a manifest takes its name, and each line of the watch's record. A step after an edit then flushes the disk three times, not eighteen. | read: `NtFlushBuffersFileEx`, `FLUSH_FLAGS_NO_SYNC`; measured: a flush is 2 ms on the runner | The killed-at-random test, for order; a power loss is not tried. |

## The commands

| id | rule | how established | how it will be verified |
|---|---|---|---|
| WN-C1 | **The worker is a thread** (watch-v1 TM-1's child process): Windows has no `fork`. A step past its limit is said as elsewhere, and the thread ends with the process, which frees the lock; one that comes to its end first ends alone, so that the process still says it. It is counted for the back-off (TM-3) before the process ends. The record still belongs to the thread then, so it is not written there that the step was stopped: the summary says `the previous step did not finish` in place of the time it took. | design | The tests of the limits, run as the hook runs. |
| WN-C2 | **No lock is waited for in vain:** `flock` is a lock on one byte far past any file's end, freed when the process ends. | design | The tests of two belays at once. |
| WN-C3 | **Not on Windows:** which program connected where, reads of secret files by commands, the system watch, `--docker`, the runtime record. A session's start says the first two in its line, as on macOS; the commands refuse, exit 3. | design: each rests on a facility of Linux's kernel | A test of each refusal. |
| WN-C4 | **Files that are open.** belay reads a file another program has open, unless that program lets no one: then it is unreadable, and said. belay's own files are open to every program, renamed over and removed while open. A step holds a directory open while it reads it, for milliseconds; a program that renames a directory above it in that time is refused by Windows, and tries again. | measured: reading and replacing | A test for reading, replacing and removing. |
| WN-C5 | Lines end in `\n`, on every stream and in every file, also when a program made the input with `\r\n`. | design | A test reads belay's bytes. |

## In the agents

| id | rule | how established | how it will be verified |
|---|---|---|---|
| WN-H1 | **The plugin's hooks run in Git's `sh`.** Claude Code runs a hook in Git Bash itself; without Git for Windows it says so, and that hooks written for `sh` can't run (TL-18). Codex runs one with PowerShell, 7 or the one Windows comes with, or with `cmd.exe`, and Git for Windows as a rule puts only `git` on `PATH`: its hooks have a command for Windows (`commandWindows`) that is the same in all three and runs `hooks/belay-hook.cmd`, which finds the `sh` of the `git` on `PATH`, else the `sh` on `PATH`, else that of a Git where its installer or Scoop puts it. Never one it would find through the current directory. With none, a session's start and a turn's end say `not recording: belay's hooks need Git for Windows, and it is not found`, and every other event says nothing. It exits 0 whatever happens. | measured: Claude Code 2.1.358 and codex 0.180.0 on Windows Server 2025, a scripted model on localhost: with `git` alone on `PATH` every hook of Codex failed before this | The plugin's tests on Windows: with only `git`, with only `sh`, with neither, and from each of the three shells; and both agents for real before a release. |
