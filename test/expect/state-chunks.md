# Pin: chunk manifests, the state directory's checkpoints by reference

**What this is.** How a scope's checkpoints are stored from the release that adds it: each checkpoint's
manifest as a small root record naming immutable, content-addressed objects, so that a step writes only the
directories that changed and every checkpoint is whole by reference. The logical manifest is unchanged: the
same lines, the same bytes, the same sha256 (manifest-v1 to v5, diff.v1, policy.v1 and the bundle are
untouched). It amends `state-retention.md`, `state-retention-watch.md`, `capture-scale.md` and
`checkpoint-v2.md` with the rows marked there; everything not listed is as those pins say. Written by hand
from the structure proposal (revision 2, kept in the project's notes); approved by the author, 2026-11-28.

**Status.** The code follows in steps. Until a row's code has merged, nothing in it is implemented, and
`docs/cli.md` says only what is. Rows marked **owed** state what a run must show before the code resting on
them merges.

**Changing it.** In its own PR, presented as a table, after the author's explicit OK.

The numbers: M = 128 KiB (the largest payload of an object), SPLIT = 32 KiB, K = 256, T = 64 entries,
B = 16 KiB, a root record at most 256 KiB, lists at most 4 levels deep.

| id | rule | replaces | how it will be verified |
|---|---|---|---|
| CH-1 | A scope's checkpoints from this release store their manifest as `checkpoints/<id>/manifest.root` and immutable objects under `objects/<2 hex>/<62 hex>`, each named by the sha256 of its kind byte and uncompressed payload. The format belongs to the state directory: no one outside belay reads it. | ST-1, ST-2, ST-3 (new checkpoints) | An independent Python checker (`-I`) hashes every object after a run of captures. Mutant: name objects by their compressed bytes. |
| CH-2 | An object is a 24-byte header (`BLYO`, version, kind D/L/P, 0, payload length, item count, crc32, compressed length) and a deflate payload. D: a frame of items `E`, `V`, `S` (name, hash), `I` (name, frame) in logical line order, coded from a fresh state; L: hashes; P: verbatim lines. Names are relative and `dev` is relative to the frame's first entry: no object depends on its position, `V` items aside. | | An independent reader written from this pin alone rebuilds every checkpoint of a copy of a real state; its bytes equal `belay manifest`'s. A test renames a directory of 1,000 entries and expects only its ancestors' objects written. Mutant: `S` carrying the logical byte length makes the rename test fail. |
| CH-3 | An entry is encoded structurally only when decode, then `entry_serialize` with its real prefix, gives its line byte for byte; otherwise it is stored verbatim. | | A property test over generated v1-v5 lines, each round-tripped. Mutants: drop the `stored == sha256` bit; disable the `V` fallback (a v3 line fails). |
| CH-4 | IN-1: a directory's frame is inlined in its parent's when its frame counts at most T = 64 (an entry counts 1, an inlined subdirectory what its own frame counts, a subdirectory stored as an object 1; its own line is not counted) and its frame's encoded items are at most B = 16 KiB (16,384 bytes), decided when it closes in the stream, from its subtree alone. | | A test: a 64-entry subtree is inlined, a 65-entry one is an object; a frame whose encoded items are 16,384 bytes is inlined, one of 16,385 is an object (so a subtree of 10 entries with one verbatim line of 20 KiB is an object). A test: adding one file to a 64-entry subtree changes the inlining of no sibling (each sibling's item bytes compared). Mutant: count the parent's files first (revision 1's rule) and the sibling test fails. |
| CH-4a | SP-1: no object's payload exceeds M = 128 KiB. A frame over SPLIT = 32 KiB is cut after an item whose name's crc32 mod K = 256 is below its weight (an entry 1, an inlined subtree its entries) and before any item that would pass M; each segment is a frame from a fresh state; the frame's object is a list of the segments; a list over SPLIT is cut by the same rule, at most 4 levels. P objects (root lines, racy lines) are cut after a line whose crc32 mod K is 0 and before any line that would pass M; they are not held to SPLIT. | | A test: one file added to a 200,000-entry directory writes at most 2 segment or list objects plus its ancestors (prototype: 3 objects, 32 KB). Mutant: fixed-count cuts make it fail. A test writes every object of the scale fixtures and checks every payload is at most M. |
| CH-5 | The root record is three lines, at most 256 KiB: `{"belay_root":1,...}` with the root object, `pre` (root lines, V5-A1) and `post` (racy lines, V5-A2) as P objects or null, the logical sha256, size and line count; then the header line and the trailer line, verbatim. `log` reads the header from it and opens no object. | ST-3 | Fixtures: a v5 `--system` manifest with root lines (a `--system-root` tree with 12 homes), and an events manifest with 65,536 racy lines, each stored and read back byte for byte. A test counts object opens during `log` (0). Mutant: drop `post` and the events fixture fails. |
| CH-6 | `meta.json` gains `manifest_sha256` and `manifest_size`, equal to the root's, and `root_sha256`, the sha256 of `manifest.root`; a difference is corrupt state (exit 4). | | A test edits one digit of each and expects exit 4. A test changes one byte of the root record's trailer line: exit 4 (mutant: skip the `root_sha256` check). |
| CH-7 | Write order: new objects, the durability step (DU-1), the root (fsynced, renamed, its directory fsynced), the read-back (every object checked, and the logical stream's sha256 and size against the root's: the only end-of-stream check), the index overlay, `meta.json`. A failed read-back fails the capture (exit 4) and no checkpoint exists. | ST-5 | A crash test kills the capture at each step through a test hook; after each kill every command reads valid state, and a prune leaves no unreachable object. Mutant: `meta.json` before the root. |
| CH-8' | A capture reads, inflates and compares every object it would reuse with its own bytes. Equal: nothing is written. Missing: written with no replace. Different or unreadable: its own bytes are written over it (rename replacing), under the scope's lock, and the capture says so in one line. | CH-8, Q10 | A test: a capture with no change writes 0 objects. A test flips one byte of a shared object; the next capture replaces it, says so, and every checkpoint reads back. Mutant: reuse on existence alone, and the flipped-byte test fails. |
| CH-9 | Reading streams the logical manifest depth first (4.1); the root record is checked against `root_sha256` first, and each object's hash before any of its items is used; readers compute no end-of-stream hash (Q13). A mismatch is corrupt state (exit 4); diff, verify, baseline export, `manifest`, prune and a watch step produce no output and write nothing from it. | ST-4 (restated) | Mutants: one flipped byte of an object (exit 4 from every command, no stdout, no new file); a decoder that changes the last entry's line is caught by the capture's read-back (CH-7), which fails the capture. A test: a reader's time includes no sha256 of the stream (a hook counts hashed bytes: objects only). |
| CH-9a | A reader refuses an object whose declared payload passes M, or whose compressed length passes deflate's bound for M, before allocating; requires the file to be exactly header plus the declared compressed length; inflates at most the declared length and requires the stream to end there; checks crc32, then sha256. | | Fixtures (as the prototype's): a header declaring 2 GiB, a payload inflating past its declared length, a file one byte long, one flipped byte: each exit 4, under an address-space limit of 64 MiB. |
| CH-10 | `belay manifest` prints a chunked checkpoint only after every object of it has checked. | ST-8 (amended) | The flipped-byte mutant of CH-9 on the last object read: stdout empty. |
| CH-11' | No reader creates or takes a lock for objects. Objects are removed only by prune, under the scope's lock, and only when no remaining root reaches them. A reader that finds an object gone while its checkpoint's `meta.json` is gone too says the checkpoint was removed while read (exit 4). | CH-11 of revision 1; PR-9 unchanged | A test pauses a reader of a staying checkpoint mid-stream (hook) while prune removes others and sweeps: the reader's output is byte-identical. A test pauses a reader of a removed one: exit 4 with that line. A test: no file appears in the state directory during `log`, `verify`, `diff --to`. |
| CH-12 | Checkpoints stored as whole files or deltas stay so, read by today's reader; no delta is written; PR-4 applies to them alone. The newest legacy checkpoint keeps its whole file. | ST-6, PR-4 (amended) | A fixture state written by the previous release: `belay manifest` for every id is byte-identical to the old binary's. |
| CH-13 | Reading and writing hold at most one decompressed object per directory level and per list level: depth x M (16 MiB), within SC-M2's 64 MiB. | SC-M2 (amended) | `make scale-test` at 2,000,000 entries, plus a 200,000-entry directory and a fixture of 127 nested directories each with a 65,536-byte line, under the address-space limit. Mutant: hold the whole root's lines. |
| CH-14 | Only a materialized manifest (baseline export, verify) is a file under `tmp/`; a streamed one, the watch step's cursor included, is none. | SC-M3 (amended) | A test lists `tmp/` during a watch step through a hook: empty. |
| CH-15 | Prune's `ours()` knows `manifest.root` and `manifest.root.tmp.*`. | prune.c `ours()` | A test: prune of a chunked state with a killed capture's leftover root temporary removes it and refuses nothing. Mutant: drop the name, and prune refuses the directory. |
| CH-16 | No command opens, names, or removes `manifest.ndjson` of a chunked checkpoint; `state_manifest()` is gone, and its five callers go through `manifest_acquire` or the sink. | | A test plants a directory named `manifest.ndjson` in every chunked checkpoint, runs `check`, `mark`, `diff`, `log`, `verify`, `baseline export`, `manifest`, `prune`, `watch step`, and a docker capture failing after publish (hook): each succeeds (or fails as designed) and the planted directories are untouched; on Linux the same under `strace -e trace=%file` finds no such path. Mutant: `state_capture` opening `state_manifest`'s path. |
| PL-1 | The release that writes chunked state re-pins the Claude Code plugin's belay binary (its version and sha256) in the same release; a plugin pinned to an older binary is not released with it. | | The release check compares the plugin's pinned version with the release's tag and fails on a mismatch. |
| FM-1 | The first capture that writes a root rewrites `scope` (under the lock, `tmp/` then rename) as `<path> (belay state 2, chunk manifests: this needs belay <version> or later)\n`. Every command accepts that or the legacy `<path>\n`; anything else is refused as today. | state_open's scope check (amended) | A test: after one chunked capture, the previous release's binary (built in CI from the last tag) exits 4 for `check`, `log`, `manifest`, `prune`, `watch step`, and the state's files are unchanged (a listing with sizes and mtimes before and after). |
| IX-1 | A capture writes its index as an overlay on a whole base index (`index/<sha>.over`: the base's sha256, the records that differ, a tombstone per removed path or inode), looked up first; a whole index when the overlay bytes written since the base would pass the whole index's size; a hard link of its predecessor's overlay when it changed no entry. The sweep keeps the newest overlay and its base. | SC-M3a (amended: walks too) | A test: a quiet mark writes no index bytes (`/proc/self/io`), a mark that edits one file writes one overlay record more; prefilter trust over base plus overlay equals trust over a whole index of the same manifest (every record compared). Mutant: drop tombstones, and a removed file's inode reused by a new file is trusted. |
| DU-1 | The durability step of a capture: on Linux 5.8 or later, fsync of each new object and each shard directory written when the step wrote at most 16 objects, else one `syncfs(2)` of the state's filesystem; on older Linux and on macOS, fsync of each. | revision 1's 3.1 step 4 | The crash test of CH-7 (kill after the durability step, power-cut simulation by a dm-flakey or `--sync` test hook where CI allows). A test counts fsync and syncfs calls (hook) for steps of 1, 16, 17 and 500 objects. |
| PR-6' | The sweep marks from every root that stays (each live object decoded once, its hash checked; its children and its `stored` marked) and from every legacy manifest that stays; it removes an object or a store copy that none reaches, and only such. The object and store listings are sorted 32-byte names in a mapped file under the state's `tmp/`, the marks a bitmap: no heap per object. | PR-6 | An independent Python model computes the reachable set and compares it with what prune removed, over random prune runs. Mutant: skip list items in the mark. `make scale-test`: prune of a 2,000,000-entry scope whose files are mostly stored (1.6 M copies) under the 64 MiB limit; mutant: today's 88-byte `struct object` in heap. |
| PR-7' | `--dry-run` also says the objects and bytes a run would remove; `--json` gains `objects` and `objects_bytes` after `watch_bytes`. | PR-7 (amended) | A dry run then a real run: equal counts. |
| PR-8' | Order: legacy rewrites, checkpoints (`meta.json` first), fsync, the store sweep, the object sweep, the watch record. | PR-8, WR-7 (amended) | The kill-at-each-step test of CH-7, applied to prune. |
| WR-15' | "An object no remaining manifest refers to" reads "a store copy or object no remaining root or manifest reaches". | WR-15 (amended) | Covered by PR-6' with `--watch-only`. |
| C2-2' | `manifest` is null for every checkpoint not stored as a whole file. | checkpoint-v2 C2-2 (amended) | The schema test; `check --json` on a new state shows null. |
| DC-2 | docs/cli.md: the state listing gains `objects/`, `manifest.root`, `index/<sha>.over` and the `scope` marker, and marks `manifest.ndjson` and `manifest.delta` legacy; "No command holds a manifest in memory" names streaming; the manifest section loses "Only the newest checkpoint and every 256th are kept whole"; prune "reads every object that stays"; a note that older binaries refuse a chunked state. In the PR that adds the code. | DC-1 (no change), docs/cli.md 93-158, 176 | The doc test compares the listing with the files a fresh capture writes. |
| CH-P1 | Owed, on the C build before merge: bytes written per watch step, `write_bytes` minus `cancelled_write_bytes`, measured as today's was (`proto/iostep.sh`), median, p95, max, at or below Q8's threshold. Today: 44.9 MB a quiet step. | ST-9 | Row 1. Over the threshold stops the merge. |
| CH-P2 | Owed: bytes kept per day of steps, in 4 KiB blocks, at or below Q8's threshold; at 500k entries, at most 2 GB a week (Q8c). | | Rows 2 and 2b. |
| CH-P4 | Owed: a prune of a week of steps within Q8's threshold. | | Row 4. |
| RC-1 | **Release criterion, step time.** A watch step's wall time (median and p95 over a replayed window of steps, warm cache, idle machine), quiet steps and edit steps each, on this scope and on the synthetic 500k-entry scope is at most 1.2x today's release on the same machine, same steps; the ratio is taken over rounds that alternate which build runs first. The trees it is measured on are recorded with the result: for each, the entry count, how it was made (the generator and its parameters, or the commit it was copied from) and its shape (files and directories per directory). | the author, 2026-11-28; trees recorded by the author, 2026-11-29 | `make chunk-criteria` replays both scopes through today's release and the candidate and prints a table; any cell over its bound fails the release. |
| RC-2 | **Release criterion, read time.** Reading any checkpoint (`belay manifest --id N > /dev/null`, the newest and a sampled set) takes under 2 s on the synthetic 500,000-entry scope and on this scope. The comparison with today's release reading the same checkpoint (a whole file or a delta chain) is reported, not bounded. | the author, 2026-11-28; CH-P3; reworded by the author, 2026-11-29 | As RC-1, same target and table. |
| RC-3 | **Release criterion, memory.** A watch step, a capture, `belay manifest`, `diff` and prune on both scopes each pass under a data-segment limit of 64 MiB (`prlimit --data`, as SC-M2's scale test measures). Peak RSS is reported, not bounded: it counts the mapped index. | the author, 2026-11-28; CH-13; reworded by the author, 2026-11-29 | As RC-1, same target and table; peak RSS from `/usr/bin/time -v` or `getrusage`. |

**Q8's thresholds**, which CH-P1, CH-P2 and CH-P4 name (the go/no-go table of the proposal): bytes written
per watch step, median, at most 1 MB on this repository's scope and at most 0.5% of the logical manifest on
the synthetic 500,000-entry scope; bytes kept per day of steps at most 100 MB on this repository's scope,
and per week at 500,000 entries at most 2 GB (the author, Q8c); a prune of a week of steps at most 60 s.

## The byte layout

What CH-2, CH-3 and CH-5 name, byte for byte. It is detail of those rows, not a rule of its own, and it is
the layout of the measured prototype. Everything is little-endian.

- **An object file**: a 24-byte header, then the payload compressed as a raw deflate stream (RFC 1951,
  no zlib wrapper). The header: the 4 bytes `BLYO`; the version, one byte, 1; the kind, one byte (1 D, 2 L,
  3 P); two bytes 0; then four 32-bit fields: the payload's length, its item count, the CRC-32 (IEEE, as
  zlib's) of the payload, and the compressed length. The object's name is the sha256 of the kind byte
  followed by the payload, 64 lowercase hex digits; its file is `objects/<the first 2>/<the other 62>`.
- **Numbers**: a varint is unsigned LEB128 (seven bits a byte, low bits first, at most 10 bytes). A signed
  difference d is written as the varint of 2d when d >= 0 and of -2d-1 when d < 0; differences of two 64-bit
  values may need 65 bits.
- **D, a frame or a segment**: a varint item count (equal to the header's), then the items. Each item: a
  tag byte (0 `E`, 1 `V`, 2 `S`, 3 `I`); its name as a varint k, a varint m and m bytes, the name being the
  first k bytes of the previous item's name in the same frame followed by those m bytes; then its body.
  `E`: an entry (below). `V`: a varint length and the line as it is. `S`: the 32-byte name of the child's
  object (a D, or an L of its segments). `I`: a varint length, then that many bytes holding a frame (a
  varint count and its items). A frame, each segment and each inlined frame start from a fresh state: no
  previous name, no previous entry.
- **An entry**: a varint presence bitmap, bit i standing for the field 11 + i of the schema's order
  (`iflags`, `caps`, `xattrs`, `xattrs_sha256`, `xattrs_unknown`, `sha256`, `unverified`, `unstable`,
  `rdev`, `link_target`, `target_outside_scope`, `stored`, `mount`, `unreadable`, `raced`, `writer_open`,
  `not_read`, `partial`, `meta`, `sealed`); the type, one byte (`reg`, `dir`, `lnk`, `fifo`, `sock`,
  `blk`, `chr` as 0 to 6); a varint "same as" bitmap (1 `mode`, 2 `uid`, 4 `gid`, 8 `nlink` as the
  previous entry's; 16 `dev` as the frame's first entry's; 32 `ctime_ns` equal to `mtime_ns`; 64 `iflags`
  as the last `iflags` in the frame; 128 `stored` equal to `sha256`). Then, in this order: `mode`, `uid`,
  `gid`, `nlink`, `dev`, each a varint unless the bitmap says same; `size`, a varint; `mtime_ns` as the
  difference from the previous entry's (from 0 for the first entry of a frame, and when the previous one's
  is -1); `ctime_ns` as the difference from this entry's `mtime_ns`, unless same; `ino` as the difference
  from the previous entry's (from 0 for the first); `iflags` when present and not same; `rdev` when
  present; `caps`, `xattrs` and `link_target` when present, each a varint length and its bytes (`caps` its
  hex text, `xattrs` the JSON array as the line spells it, brackets included, `link_target` the raw bytes);
  `xattrs_sha256` and `sha256` when present, 32 bytes each; `stored` when present, 32 bytes, unless same.
  The flags are their presence bits alone. A `not_read` directory, which records no `size`, `mtime_ns`,
  `ctime_ns` or `nlink`, carries 0 for each. The line is the serializer's for the path, the frame's prefix
  followed by the item's name, and these fields.
- **L**: a varint count (equal to the header's), then that many 32-byte names.
- **P**: as many lines as the header's count, each a varint length and the line.
- **The root record**: `{"belay_root":1,"object":"<name>","pre":"<name>"|null,"post":"<name>"|null,"sha256":"<64 hex>","size":<bytes>,"lines":<n>,"codec":"deflate"}`,
  keys in that order, no spaces, then the header line and the trailer line, each with its newline. `object`
  is the root frame's object, `pre` the root lines' (V5-A1) and `post` the racy lines' (V5-A2), each a P
  or an L of P objects; `sha256`, `size` and `lines` are the logical manifest's, header and trailer
  included.
- **Cuts** (the writer's alone; a reader needs none of it). The CRC-32 of an entry's item is over its
  name, of a subtree's over its name followed by `/`. A segment is closed before an item when its items'
  bytes plus that item's plus 10 would pass M, and after an item whose CRC-32 mod K is below its weight.
  A list over SPLIT (8 bytes plus 32 a name) is cut after a name whose own CRC-32 mod K is 0, or before
  one that would take a part past M; each part is a list, and the parts' names are listed the same way.
  Root and racy lines are cut as segments are, by the CRC-32 of the line, each line weighing 1; a single
  P object is named directly, several by a list.
