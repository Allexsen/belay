# Pin: a watch step that finds nothing changed (QS)

**What this is.** What a step of a directory's watch does when nothing changed since the step before it: it looks, once,
and writes no checkpoint. Until v0.1.0-beta.1 every step captured the whole directory, compared the two captures and kept
the second, whether or not anything had changed. It amends `watch-v1.md`, `state-retention-watch.md`, `state-chunks.md`
and `capture-scale.md` with the rows marked below; everything not listed is as those pins say.

**Status.** 2026-12-28, under the author's delegation of that day ("you are in full charge again. Decide via actually
researching what you wanna do ... especially design and architecture ... At enterprise scale efficiency will be mandatory").

**Why.** Measured with v0.1.0-beta.1 on 2026-12-28 (28 cores, ext4, warm): a step with nothing changed takes 0.12 s at 5,000 files,
0.45 s at 20,000 and 1.44 s at 66,000, 1.2 s of the last in belay itself; a walk that stats each of the 66,000 takes 0.06 s.
A tool call makes two steps. Of 6,767 steps recorded on belay's own repository, 6,214 (92%) had no change.

**Changing it.** In its own PR, presented as a table, after the author's explicit OK.

| id | rule | how it will be verified |
|---|---|---|
| QS-1 | **The look.** A watch step of a directory walks it once, by the capture's own rules (excludes, mounts, what is not entered), and holds each entry to the record of it in the cursor's checkpoint. When every entry is as recorded (QS-3) and none is missing or new, the step is *quiet*: it writes no checkpoint, its line in the record has `from` and `to` both the cursor and no change, calls open and close as in any step, and it prints what a step without a change prints (LN-1: nothing). What a receipt says of its two captures, not of the tree (how many files each hashed with no check for a writer, where there are no leases), is of the two checkpoints it names. | A test: 20 steps of a tree nobody touches leave the checkpoints of the first one, and 20 lines. Mutant: the look answers "nothing changed" for a tree with one byte changed. |
| QS-2 | **When a step does not look, and captures as before:** a session's first step; a system watch, a container's; when the cursor's checkpoint is not the scope's newest, or its index is not there; when the excludes are not those its header names; when 50 steps have passed since every file was last read (Q8: quiet ones count); when the step before did not finish. | A test for each. Mutant: quiet steps not counted. |
| QS-3 | **As recorded.** An entry whose type, mode, owner, links, size, inode, device and both times are its record's, with a `ctime_ns` before the reference point R and no flag in the record that says it was not read as one state, is as recorded: its content (SC-M4; here each name of an inode has its own record, so one with two names is as recorded like any other), its inode flags and its attributes, since a change of any of them moves its ctime (manifest-v1, "ctime_ns"). It is not opened; a directory is, for its names. Any other entry is captured as a capture would, and is as recorded when that gives its record, field for field. `stored` is not asked: the look keeps no copy. | The differential test: random changes of every kind to a random tree, the look's answer against a full capture's and a diff's. A test per filesystem that a change of flags or attributes moves ctime (`fs-scenarios`). Mutants: R ignored; ctime ignored. |
| QS-4 | **What a diff does not compare of a directory** -- its two times, its size, its link count (diff-fields O5, "Fields") -- is no difference here either: a file made and removed again between two steps leaves a quiet one. | A test. |
| QS-5 | **The look decides only "nothing changed".** At the first entry that is not as recorded, or anything it cannot read as recorded, it stops, and the step is an ordinary one: captured, compared and told by it alone. No line, flag, count or outcome comes from a look. | A test: every line of the watch's tests is the same with the look off (`BELAY_TEST_NO_LOOK`, a test build's). |
| QS-6 | **No change is lost.** The cursor stays where it is, so a change made while the look walks, behind it or ahead of it, is found by the next step. It is then that step's: of the calls open during it. | A test with a filesystem that changes the tree at a chosen call of the look: the change is in the next step. |
| QS-7 | **It writes nothing** in the state but the step's lines in the record, and reads nothing but the tree, the cursor's root and its index. What it opens is belay's own reading, no call's (watch-access AC-2). | A test: the state directory before and after, but for `watch/`. |
| QS-9 | **Not while a copy for undo is due.** A capture leaves `keep/settled`: whether git-proof was on, the smallest file left without a copy for want of room (UN-K3), and each repository it asked whose objects are not among what it records, with a sum of their directories' times. A step looks only while all of it holds: the copy that had no room would still have none, nor would room be looked for now (UN-K3a); each repository's objects are as they were; git-proof is as it was; no copy failed to be written. Without the file, or with one it cannot read, a step captures. | Tests: room that comes; an object dropped from a repository above the directory; git-proof switched. A mutant for each. |
| QS-10 | **What a quiet step writes is not waited for.** The line that a step has begun (TL-8's attempt), and the line of a quiet step with nothing to say, are written and not synced; the next line that says something syncs what is before it. After a power loss they may be missing: the cursor is then the same checkpoint, a change made since is the next step's, and an attempt cut short by the power loss itself is not said. A day's first line is synced, whichever it is. | A test in which a sync fails: a quiet step does not notice, a step with a change says it could not record. Mutant: a step with a change not synced. |
| QS-8 | **What it costs.** On Linux a quiet step makes, for a file as recorded, one system call. At 66,000 files in 6,667 directories the whole step is at most three times a bare walk that stats each entry, on the same machine, warm. | `bench/step`, on both; the count of system calls in a test. |

## Rows elsewhere that read differently

| row | is now |
|---|---|
| watch-v1, "a step" | A step captures unless it is quiet (QS-1). |
| state-retention-watch WR-2 | The cursor is the checkpoint the newest readable line names as its end; a quiet step's line names it again. |
| undo UN-K3, UN-K6, UN-K6a | "A later step", "at every step" and "at that step" are of steps that capture; QS-9 says when one must. `keep/git` or a copy damaged by hand is made again by the next of them. |
| state-chunks CH-P1 | A quiet step writes no object, no root and no index. |
| checkpoint-v3 C3 (`belay log`) | A watch's checkpoints are those of steps that changed something, of a session's first step, and of the periodic full read. |
