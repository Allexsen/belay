# Pin: what a step that changed something costs (ES)

**What this is.** How a step reads the checkpoints it compares, and what its capture opens, so that a step with one
edited file does not take the time of reading everything twice. What a diff says, what a checkpoint holds and what a
receipt prints are unchanged. It replaces `state-chunks.md` CH-18 and amends the rows marked below; everything not
listed is as those pins say. [quiet-step.md](quiet-step.md) is the step that changed nothing.

**Status.** 2026-12-28, under the author's delegation of that day (quoted in quiet-step.md).

**Why.** Measured on 2026-12-28 (28 cores, ext4, warm), a watch step after an edit of one file of 66,000 takes 1.64 s: 0.86 s
capture, of which 0.46 s is opening files whose times show them unchanged; 0.45 s the diff, nearly all of it decoding the
entries both checkpoints have, twice, by way of their text; 0.45 s finding that one file in the session's first checkpoint
and the newest, by reading both from the start.

On a project with 8,771 checkpoints of 95,000 entries a step that changed nothing took 2.8 s with v0.1.0-beta.1, 0.13 s each of
the two or three times it read every checkpoint's `meta.json`.

**Changing it.** In its own PR, presented as a table, after the author's explicit OK.

| id | rule | how it will be verified |
|---|---|---|
| ES-1 | **Entries, not their text.** A chunked checkpoint is read as entries decoded from its objects: each is the entry a reader of its line gives, field for field, and passes the same checks (the schema's rules, the header's, the order, the trailer's counts). An entry with extended attributes, and a line an object holds verbatim, are read as text as before. The manifest's sha256 is the root record's, which the capture's read-back proved (CH-7); a reader hashes objects only (CH-9). | A property test: over generated trees, roots and sealed files among them, every entry equals the one read from `belay manifest`'s text, compared whole. Mutants: a check left out; a field not decoded. |
| ES-2 | **Equal directories are read once, for both (replaces CH-18).** When a diff's two checkpoints come to the same directory with the same record (an `S` item of equal name or an `I` item of equal bytes, under the same path; the scope's root object), it is read and checked once, and each entry in it is given to the comparison as both sides' entry. Nothing is skipped: every entry is compared, counted and checked as before, and a damaged object is corrupt state as before (CH-9). The diff's bytes are those of a diff that reads each side alone. | The property test of CH-18: random edits, the diff with and without it byte for byte. A test: a diff of two checkpoints that differ in one file opens each object both have once. Mutants: equal by name but not by path; the second side's counts not kept. |
| ES-3 | **One path is looked up, not read up to.** A reader that asks for single paths, in order (a receipt's modes, a step's look at its session's start), passes over every directory the asked path is not below, without opening its object. It makes no claim about what it passes over: no count, no end. | A test: the entry of one path among 100 directories opens the objects on the way to it alone; the answers over random paths are those of reading from the start. Mutant: a directory whose name is a prefix of the asked one's passed over or entered by the name alone. |
| ES-4 | **A capture opens what may have changed.** A watch step's capture of a directory takes from the previous checkpoint's index, unopened, every file and link whose stat is all as recorded there (QS-3's rule, the same one), and of such a directory its inode flags and attributes; the directory is opened for its names. The copy the record names must be in the store at its size, and for a file the store does not take, undo's copy or git's must be there (UN-K1, UN-K6): else the file is captured as any other. Not when `keep/settled` (QS-9) is not of the previous checkpoint or is of another release, whose rules for what is kept may differ; nor when the capture reads every file (Q8). Such a file counts in the trailer's `trusted`. The entries are those of a capture that opens every file, but for one: a file that a process holds open for writing and has not written since the record is as recorded, where opening it would have flagged it `writer_open`; a write would have moved its ctime before its bytes (manifest-v4). Not on tmpfs: there a store through a shared map of a page that was read already moves no time (measured, Linux 6.18), so such a write is found when every file is next read, at most 50 steps later. | The look's differential test: 400 rounds of random changes, the two records entry for entry the same. Tests: the files opened by a step after one edit, counted; another release's `settled`, and a mark in between, open every file once; a copy gone from either store is made again; a file held open. Mutants: `settled` not asked; the copies not asked, in each store; a directory's attributes left out. |
| ES-6 | **A step reads the checkpoints it names.** The cursor's, its session's first, the newest, and no other: what a step costs does not grow with the checkpoints kept. A damaged one among the others is found by what lists or reads it. | A test: the `meta.json` of a checkpoint no step names is damaged, and steps go on. Mutant: a step that lists them. |
| ES-5 | **What it costs.** At 66,000 files in 6,667 directories, warm, a watch step after one edit takes at most 0.5 s on the machine of the measurements above. | `bench/step`. |

## Rows elsewhere that read differently

| row | is now |
|---|---|
| manifest-v2 V2-4, `trusted` | A file taken by ES-4 is one: its hash and its copy come from the previous manifest. |
| capture-scale SC-M4 | The trust rule stands for a file that is opened. ES-4 asks more of a record, every field a stat gives, and gives each name of an inode its own. |
| quiet-step QS-9 | `keep/settled` also names the manifest it was written with and the release that wrote it; a step looks only when they are the cursor's and its own. |
| state-chunks CH-18 | Replaced by ES-2: no stream shares lines, whatever a capture replaced. |
| state-chunks 4.2 | The library's reader takes a source of entries and lines, not a stream of bytes. |
