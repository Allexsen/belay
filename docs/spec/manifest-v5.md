# belay manifest format, version 5

Status: written since v0.1.0-alpha.10, and stable from 0.1.0-beta.1 ([compatibility](compatibility.md)). Pinned in
`test/expect/manifest-v3.md`, `manifest-v4.md`, `manifest-v5.md` and `manifest-v5-addendum.md`.

`belay manifest --scope DIR --id ID` prints one. A version 5 manifest is a [version 2 manifest](manifest-v2.md), and
through it a [version 1 manifest](manifest-v1.md), with exactly the additions below. Versions 3 and 4
are the same with fewer of them ([which](#versions-3-and-4)).

**In a capture of a directory** (`check`, `mark`, `diff`, the plugins) three of the additions carry something:
`source`, `writer_open` and `unguarded`. The rest are there and say nothing: `roots` is `0`, `basis` is `walk`, the
last five trailer counts are `0`, and no entry carries `not_read`, `partial`, `meta` or `sealed`. Those are for `belay
watch --system`, which is experimental.

```
{"belay_manifest":5,"created_ns":1798406497085869107,"scopes":["/home/u/proj"],"hash":"sha256","hash_max_bytes":67108864,"store_max_bytes":65536,"excluded":[],"walk_start_ns":1798406497082691579,"source":null,"roots":0,"basis":"walk"}
{"path":".","type":"dir","mode":16877,"uid":1000,"gid":1000,"size":4096,"mtime_ns":1798406497068327772,"ctime_ns":1798406497068327772,"ino":5277400,"dev":2096,"nlink":2,"iflags":524288}
{"path":"a.txt","type":"reg","mode":33188,"uid":1000,"gid":1000,"size":3,"mtime_ns":1798406497068327772,"ctime_ns":1798406497068327772,"ino":5277401,"dev":2096,"nlink":1,"iflags":524288,"sha256":"98ea6e4f216f2fb4b69fff9b3a44842c38686ca685f3f55dc48c5d3fb1107be4","stored":"98ea6e4f216f2fb4b69fff9b3a44842c38686ca685f3f55dc48c5d3fb1107be4"}
{"belay_manifest_end":2,"vanished":0,"unreadable":0,"unstable":0,"mounts":0,"raced":0,"trusted":0,"reference":"none","read_all":"check","writer_open":0,"unguarded":0,"not_read":0,"meta":0,"sealed":0,"carried":0,"racy":0}
```

Beside version 2's value forms there are three more: `null` and a flat object, for `source`, and `false`, for `found`.

## The header

`"belay_manifest":5`, then version 2's header keys in their order, then these. All are always present except
`sealed_key`:

<!-- BEGIN GENERATED: header-v5 -->
<!-- From src/schema/entry.c by tools/gen_schema.c. Edit there, then `make gen`. -->

| field | kind | meaning |
|---|---|---|
| `source` | object | Where the capture came from: `null` when the scope was walked where belay ran (the walker; in-sandbox mode included), or, for a container read by the host reader, the object below. Two manifests compare only when their sources are equal. |
| `roots` | int | The number of root lines: every root this capture looked for is a line of its own directly after the header, sorted by path bytes, each once; `0` and no such line for a capture of a whole scope. |
| `sealed_key` | string | The first 16 hex digits of the sha256 of the state's sealing key; absent when no entry is `sealed`. Two manifests' `sealed` hashes are compared only when it is equal. |
| `basis` | string | `walk`: every entry was looked at. `events`, some taken from the previous manifest, is defined, and no release writes it. |
<!-- END GENERATED: header-v5 -->

A `source` that is not `null` has these keys, in this order, and no other:

<!-- BEGIN GENERATED: source -->
<!-- From src/schema/entry.c by tools/gen_schema.c. Edit there, then `make gen`. -->

| field | kind | meaning |
|---|---|---|
| `docker` | string | The container's full id, as `docker inspect` gives it: 64 lowercase hex digits. |
| `image` | string | Its image's id, as `docker inspect` gives it: `sha256:` and 64 lowercase hex digits. |
<!-- END GENERATED: source -->

`scopes` is then the path inside the container, never a path on the host.

## Root lines

Between the header and the first entry, one line for each root, as many as the header's `roots` says:

<!-- BEGIN GENERATED: root-line -->
<!-- From src/schema/entry.c by tools/gen_schema.c. Edit there, then `make gen`. -->

| field | kind | meaning |
|---|---|---|
| `root` / `root_b64` | string | Relative to the scope, as entry paths are; `root_b64` when it is not valid UTF-8. |
| `class` | string | `content` or `metadata`. |
| `found` | bool | `false`: looked for and not there. |
<!-- END GENERATED: root-line -->

## Entries

Version 1's keys in their order, then these, each only where it is `true`:

<!-- BEGIN GENERATED: entries-v5 -->
<!-- From src/schema/entry.c by tools/gen_schema.c. Edit there, then `make gen`. -->

| field | kind | meaning |
|---|---|---|
| `writer_open` | bool | Version 4. A writer had the file open, or mapped shared-writable, at the start or end of its read: `sha256` may be of bytes the file never held. Never compared by a diff. |
| `not_read` | bool | Version 5. A directory the capture did not enter, by rule: no listing was taken, and its `size`, `mtime_ns`, `ctime_ns` and `nlink` are not recorded. |
| `partial` | bool | Version 5. A directory on the way to a root: only the children the roots name were looked at; its other directories are recorded with `not_read`, its other files not at all. |
| `meta` | bool | Version 5. A regular file whose content was not read, by its root's class: no hash. |
| `sealed` | bool | Version 5. `sha256` is HMAC-SHA256 of the content under the state's sealing key; the content was not kept. |
<!-- END GENERATED: entries-v5 -->

The rules on entries are version 1's, with three changes: a regular file has exactly one of `sha256`, `unverified` and
`meta`; a directory carries at most one of `unreadable`, `mount` and `not_read`; and no entry lies below a directory
that carries any of these three. And:

<!-- BEGIN GENERATED: rules-v5 -->
<!-- From src/schema/entry.c by tools/gen_schema.c. Edit there, then `make gen`. -->

- `writer_open` appears only on `reg`.
- `writer_open` requires `sha256`.
- `writer_open` excludes `stored`.
- `not_read` and `partial` appear only on `dir`.
- `partial` excludes `not_read`, `unreadable` and `mount`.
- A `not_read` directory carries no `size`, `mtime_ns`, `ctime_ns` or `nlink`; every other entry
  carries all four.
- `meta` and `sealed` appear only on `reg`.
- `meta` excludes `stored`.
- `sealed` requires `sha256`.
- `sealed` excludes `stored`.
<!-- END GENERATED: rules-v5 -->

## Racy lines

Between the last entry and the trailer, as many as the trailer's `racy` says:

<!-- BEGIN GENERATED: racy-line -->
<!-- From src/schema/entry.c by tools/gen_schema.c. Edit there, then `make gen`. -->

| field | kind | meaning |
|---|---|---|
| `racy` / `racy_b64` | string | An entry's path; `racy_b64` when it is not valid UTF-8. |
<!-- END GENERATED: racy-line -->

## The trailer

Version 2's trailer keys in their order, then these, always present:

<!-- BEGIN GENERATED: trailer-v5 -->
<!-- From src/schema/entry.c by tools/gen_schema.c. Edit there, then `make gen`. -->

| field | kind | meaning |
|---|---|---|
| `writer_open` | int | Entries carrying `writer_open`. |
| `unguarded` | int | Regular files read and hashed in this walk with no answer from the writer probe: it could not tell, or the scope is on overlayfs, where a shared mapping whose descriptor was closed is not seen. An entry carrying `writer_open` is not counted, nor a file not read. |
| `not_read` | int | Entries carrying `not_read`. |
| `meta` | int | Entries carrying `meta`. |
| `sealed` | int | Entries carrying `sealed`. |
| `carried` | int | Entries taken from the previous manifest without a stat; `0` for a walk. |
| `racy` | int | The number of racy lines: each path of an entry whose `ctime_ns` was too recent for the next capture to rely on is a line of its own after the last entry, sorted, each once. `0` for a walk. |
<!-- END GENERATED: trailer-v5 -->

A reader checks the counts: `writer_open`, `not_read`, `meta` and `sealed` are the numbers of entries that carry each,
`unguarded` is at most the number of entries, `racy` is the number of racy lines, and `sealed_key` is present exactly
when `sealed` is not `0`.

## Versions 3 and 4

- Version 3 is version 2 with the header's `source`. No release wrote it.
- Version 4 is version 3 with the entry key `writer_open` and the trailer's `writer_open` and `unguarded`.
  v0.1.0-alpha.3 to alpha.9 wrote it.

## Readers

- A reader accepts the versions it knows, each by its own key set, strictly: a missing key, a key of a later version, or
  an unknown key is rejected.
- What an earlier version does not say reads as: `source` `null`, `roots` `0`, `basis` `walk`, no entry flagged, every
  count `0`.
- Two manifests of different versions compare. Two with different sources do not.
- How a diff treats the flags is in [diff-v1.md](diff-v1.md).
