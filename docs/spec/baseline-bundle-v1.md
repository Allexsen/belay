# The baseline bundle, version 1

Status: stable from 0.1.0-beta.1 ([compatibility](compatibility.md)). Pinned in `test/expect/baseline-bundle.md`.

One file that `belay baseline export` writes before an agent runs and `belay verify --baseline` judges against
afterwards. Its digest is the sha256 of its bytes. `export` prints it; keep it where the agent cannot write, since
`verify` reads a bundle only when its bytes hash to the digest it is given.

It is a sequence of members with nothing between them. A member is a header line, one JSON object in the manifest's
encoding, then exactly `size` bytes:

```
{"belay_bundle":1,"size":0,"created_ns":1798406603917723401,"belay_version":"0.1.0-alpha.17","scopes":["/work"],"hash_max_bytes":4294967296,"protect_sha256":"1b734884..."}
{"member":"manifest","size":1772,"sha256":"c2473eeb..."}
<1772 bytes>
{"member":"copy","size":12,"sha256":"3a66aebd..."}
<12 bytes>
{"member":"packages","size":0,"sha256":"e3b0c442...","outside_scope":0}
{"member":"end","size":0,"members":4}
```

| member | content |
|---|---|
| the first line | None. The format's version, when and by which belay it was written, the directory (`scopes`, or `scopes_b64`), the size up to which files were hashed, and the protect spec's digest, or `null`. |
| `manifest` | The baseline's [manifest](manifest-v5.md), from a capture that read every file. |
| `copy` | The bytes of one stored copy: one member for each distinct `stored` key in the manifest, in the keys' order. |
| `packages` | What each package database said of its files, one line each (below). `outside_scope`: files listed outside the directory, not checked. |
| `end` | None. `members`: how many came before it. |

`sha256` is the digest of the member's content.

## Package lines

Sorted by `db`, `package`, then path.

| field | kind | meaning |
|---|---|---|
| `db` | string | `dpkg` or `pip`. |
| `package` | string | dpkg: `<package>:<arch>`. pip: the name in its dist-info directory. |
| `version` | string | As its database gives it. |
| `path` / `path_b64` | string | The file, as the manifest writes paths. |
| `conffile` | bool | dpkg only, and only when `true`. |
| `at_reset` | string | What the database said of the file at the baseline: `match`, `mismatch`, `missing`, `not_a_file`, `unverified` (the manifest has no hash of it) or `no_hash` (the database has none). |

## Reading one

`verify` refuses, in this order: a missing or wrong digest (exit 3); any member, key, order or count that is not as above
(exit 4); a bundle of another directory (exit 3); one whose manifest came from another source, such as another container
(exit 3). A bundle of a `--system` capture is refused.
