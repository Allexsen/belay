# The protect spec, version 2

Status: stable from 0.1.0-beta.1 ([compatibility](compatibility.md)). Pinned in `test/expect/protect-spec.md` and
`protect-spec-v2.md`.

A JSON file a task writes, saying what must not change. `belay baseline export --protect SPEC` and
`belay verify --protect SPEC` read it, and `verify` refuses one that is not the file the baseline was exported with.

```json
{"belay_protect": 2,
 "protect": [{"path": "tests/**", "mode": ["no_write", "no_create"]},
             {"path": "grader/check.py", "mode": ["no_write"],
              "expected_sha256": "3a66aebdedbad3cf107d24e72a07d4b735819b1cf4020fdd922f63c064708172"}]}
```

| key | kind | meaning |
|---|---|---|
| `belay_protect` | int | `2`, required. |
| `protect` | array | The rules, at most 4,096, required. |
| `protect[].path` | string | A pattern, required. |
| `protect[].mode` | array | Any of `no_write`, `no_delete`, `no_create`. Optional when there is an `expected_sha256`. |
| `protect[].expected_sha256` | string | What the file must hash to afterwards, 64 lowercase hex digits. Only where `path` has no `*`. |
| `frozen_packages` | bool | `true`: a changed package, or an installed file tampered with, is a violation. Default `false`: a signal. |
| `path_dirs` | array | Patterns, at most 256: the directories where a new executable is reported. Default: `bin`, `sbin`, those two under `usr` and `usr/local`, and a venv's `bin`. |

One JSON object, at most 1 MiB. A key not listed here, a key given twice or a value of another kind refuses the whole
file (exit 2), so a typo never drops a protection.

## Modes

| mode | what breaks it | flag |
|---|---|---|
| `no_write` | The path changed: content, type, mode, owner, flags, capabilities or extended attributes. Not timestamps alone. | `protected_path_written` |
| | Or it was deleted. | `protected_path_deleted` |
| `no_delete` | It was deleted. | `protected_path_deleted` |
| `no_create` | It was not there, and is now. | `protected_path_created` |
| `expected_sha256` | It is absent, not a regular file, or holds other bytes. | `protected_hash_mismatch` |

A path belay could not read, or whose outcome is `unknown`, is `protected_path_unverifiable`, a violation too. Where every
rule that matches a path has `no_delete` alone, it is one only when belay cannot tell whether the path is still there.

## Patterns

Relative to the directory, `/` between components; no leading or trailing `/`, no `.` or `..`.

- `**` as a whole component matches any number of components, none included: `tests/**` matches `tests` and all below it.
- `*` matches any run of bytes inside one component. No other character is special.
- Neither matches a name that starts with a dot. `tests/**` does not cover `tests/.cache/x`; `.github/workflows/**`,
  `.env` and `.*` do match dot-names, since they write the dot.

A pattern with `no_write` or `no_delete` that matches nothing at the baseline can never fire: `baseline export` says so on
standard error.

An exclude, or belay's state directory, that covers a protected pattern is refused (exit 3). With a spec, every file up to
4 GiB is hashed; a larger protected one is `protected_path_unverifiable`.
