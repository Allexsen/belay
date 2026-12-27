# Packed copies (PK)

Proposed 2026-12-27, for the author's OK. It adds to [state-chunks.md](state-chunks.md) and
[state-retention.md](state-retention.md); the last table says which of their rows read differently.

`store/` holds a copy of every small text file, each as a file of its own and as it is. On the first checkpoint of
VS Code (20,184 files) that is 227 MB for 189 MB of text. Here most copies are kept together in one compressed file, a
pack: 52 MB for the same copies. Measured with a prototype against v0.1.0-alpha.17, 2026-12-27, first checkpoint, the
whole state directory: VS Code 235 MB to 59 MB, next.js 171 MB to 33 MB, django 44 MB to 12 MB.

No command's output changes: not a manifest, a diff, a finding, a policy result or a bundle.

| id | rule |
|---|---|
| PK-1 | **Where a copy is.** A copy in `store/` is a file of its own (`store/<2 hex>/<62 hex>`, as before) or in a pack (`store/pack/<64 hex>`). Which of the two is nobody's to notice: every reader finds it by its sha256 in either, and says of it what it said before. `keep/` has no packs, and neither has the store `verify` and `baseline export` make for themselves. |
| PK-2 | **What goes in a pack.** The first 64 copies a capture makes are files of their own; from the 65th on, one of 1 to 65,536 bytes goes into a pack. An empty one is always a file, and so is a larger one (a package database, a reflog). So a step that changes a few files makes no pack. |
| PK-3 | **A copy is made once.** Content the store has already, in a file or a pack, is not copied again. A file there of another size than the content is no copy of it, as before. |
| PK-4 | **The file.** Integers little-endian. A header of 32 bytes: `BLYP`, the byte 1, three zero bytes, the number of blocks (u32), of copies (u32), where the tables begin (u64), eight zero bytes. Then the blocks, one after another: each the raw deflate stream of whole copies put end to end, at most 131,072 bytes of them; a capture closes a block once it holds 65,536 or more. Then the tables, to the end of the file: for each block its offset (u64), its compressed length (u32) and its length (u32); for each copy, sorted by sha256, its sha256 (32 bytes), its block (u32), its offset in the block (u32) and its length (u32). The name is the sha256 of the header followed by the tables. A pack holds at most 65,536 copies, and is closed once its blocks take 64 MiB; a capture with more makes another. |
| PK-5 | **Read with care.** A pack is used only when it is a regular file whose header and size agree. Before a block is inflated, its place, its lengths (at most 131,072 bytes inflated) and the copy's place in it are checked against the file. A copy's bytes are hashed each time they are read, as before, and one that is not its sha256 is `damaged`, never used. What a pack that cannot be used held is missing, and the next capture that reads such a file copies it again. |
| PK-6 | **On the disk before it is named.** A pack is written under `store/.tmp-*`, synced, given its name, and `store/pack/` synced, all before the checkpoint that names its copies exists. When a pack cannot be written the capture fails (exit 4) and leaves no checkpoint. A copy that is a file of its own still costs only itself when it fails. |
| PK-7 | **Prune removes the same copies as before**, and counts them the same: those no remaining checkpoint names (PR-6'), and those only credentials files name (PR-6''). A pack that holds one is written again without it, and none of its bytes are left; one that holds nothing else is removed. A block all of whose copies stay is taken over as it is. A copy found damaged in a block that is written again is not taken along: it is missing from then on, and a capture that reads such a file copies it again. A pack that cannot be used (PK-5) is left alone. The new pack is on the disk and has its name before the old one goes. The bytes prune reports are the copies' own sizes, as before; a packed one took less. |
| PK-8 | **Prune gathers.** Under its lock, when 64 or more copies of 1 to 65,536 bytes are files of their own, it puts them into a pack; when more than 8 packs take less than 8 MiB each, it makes them one. So a state of an older release gets small with its first prune, which the plugins run daily. A file whose bytes are not its name's stays as it is. A dry run only counts. |
| PK-9 | **Cut short anywhere**, a prune or a capture leaves every copy a remaining checkpoint names readable. A copy that is then in two places is in one after the next prune, which removes a copy for that only when the other reads right; such a one is not counted as removed. |
| PK-10 | **No reader waits** (CH-11'). One that finds a copy neither in a file nor in the packs it has open looks at `store/pack/` once more before it says the copy is missing. |
| PK-11 | **Older releases refuse.** Before the first checkpoint that names a packed copy exists, and before a prune removes a file for a pack, `scope` is written anew as FM-1 does, with `(belay state 3, packed copies: this needs belay <version> or later)`. A state without a pack keeps its marker, and older releases go on with it. This release and later ones read a state of either marker, and one with none. |
| PK-12 | **What it may cost.** Memory: a reader holds one block inflated, a capture one block and its pack's tables; the limits of `make scale-test` stay. Time, against v0.1.0-alpha.17 on the same machine, median of 5: a first checkpoint at most 1.4 times, a step at most 1.05 times (RC-1's scopes). |

Full assurance: a stored format.

## Rows that read differently

| row | change |
|---|---|
| state-chunks PR-6', PR-6'' | "a store copy" is one in a file or in a pack (PK-7) |
| state-chunks FM-1 | a second marker (PK-11) |
| state-retention PR-7 | the bytes of a copy in a pack are the copy's own size (PK-7) |
| state-chunks PR-8' | after the watch record come the packs: those with a removed copy written again, then the gathering (PK-7, PK-8) |
| state-retention PR-11 | a pack's temporary file is `store/.tmp-*` too |
| undo UN-K1 | "in the same form" is a file for each copy: `keep/` has no packs |
| `docs/cli.md`, the state directory | `store/pack/`, and the marker |

## How each is tested

| rule | test | mutant that must fail it |
|---|---|---|
| PK-1 | A project of 300 files with an edit, a removal and a rename: `diff`, `diff --json`, `manifest`, `log`, `verify` and an exported bundle are, byte for byte, those of the same project captured without packs. Undo of an edit to a packed file, and `belay watch`'s reading of `.belay` files out of the store, the same. | look only among files |
| PK-2, PK-3 | 64 new copies make no pack, 65 make one with one copy; 70 files with one content make one copy; a file of 65,537 bytes that is claimed stays a file; a second capture writes nothing. | the limit off by one; no look into the pack being written |
| PK-4 | An independent reader, written from this page, reads every pack of the corpora and finds every copy the manifests name. | a table left unsorted; a name over the tables only |
| PK-5 | A pack with each field damaged in turn, cut at each length, with one byte flipped in a block: no command crashes (ASan), none prints a wrong byte, and the next capture of a file that has to be read copies it. A fuzz target over the reader. | leave out each check |
| PK-6 | Each write, sync and rename of a pack failing: exit 4, no checkpoint, no temporary left. The order of the calls. | publish before the sync |
| PK-7 | Random prunes compared with the independent model: the copies that stay are exactly those it names, read out of files and packs. A `.env` copy planted in a pack: after a prune its text is in no block. | keep the old pack; take a block over that holds a dead copy |
| PK-8 | A state with 200 files of an older release: one pack after a prune, every checkpoint reads the same bytes; 9 small packs become one; a dry run changes nothing. | drop a copy at the end of a pack |
| PK-9 | A prune and a capture killed at each step: every checkpoint reads; the next prune leaves each copy once. | remove before the new name |
| PK-10 | A reader stopped between opening the packs and reading, while a prune gathers: its output is the same. | no second look |
| PK-11 | v0.1.0-alpha.17 on a state with a pack: exit 4 from every command and nothing changed; on one without: it works. This build on states of alpha.11, alpha.17 and its own. | the marker after the checkpoint |
| PK-12 | `make scale-test`, `make chunk-criteria`, and the three projects above. | |
