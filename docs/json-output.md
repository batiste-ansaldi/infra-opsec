# JSON output

`--format json` works in the three modes (tree, `--tracked`, `--history`).
The default is `--format text`.

    python3 -m infra_opsec scan PATH --history --format json

Standard output holds exactly one JSON document. Warnings and the summary line
also go to standard error. Exit status is the same as with text output: `0`
clean, `1` findings, `2` error or incomplete scan. **On exit `2`, standard output
is empty** and the error is on standard error, so check the status before
parsing. A missing or unreadable file gives exit `2` unless `--allow-missing`.

## Document

Every key below is always present; a location key that does not apply is `null`.

```json
{
  "schema_version": 1,
  "tool": {"name": "infra-opsec", "version": "0.1.0"},
  "mode": "history",
  "redacted": true,
  "findings": [
    {
      "detector": "private-ip",
      "fingerprint": "ab12cd34",
      "value": null,
      "location": {
        "type": "blob",
        "path": "host_vars/[redacted].yml",
        "line": 3,
        "field": null,
        "commit": "0123456789abcdef0123456789abcdef01234567",
        "blob": "89abcdef0123456789abcdef0123456789abcdef",
        "object": null,
        "ref": null,
        "occurrences": 1
      }
    }
  ],
  "allowed": [],
  "warnings": ["no --denylist given; only the generic detectors run"],
  "summary": {
    "findings": 1, "allowed": 0, "files_scanned": 0, "blobs_scanned": 1,
    "commits_scanned": 1, "skipped_binary": 0, "skipped_large": 0,
    "skipped_other": 0, "tags_scanned": 0, "refs_skipped": 0,
    "submodules_skipped": 0
  }
}
```

| Key | Meaning |
|---|---|
| `mode` | `tree`, `tracked` or `history` |
| `redacted` | `false` only with `--no-redact` |
| `findings[].detector` | `denylist`, `private-ip`, `internal-domain` or `home-path` |
| `findings[].fingerprint` | salted sha256 prefix; comparable between runs only with `--fingerprint-salt` |
| `findings[].value` | the matched value with `--no-redact`, otherwise `null` |
| `allowed` | empty unless `--show-allowed`; `summary.allowed` is counted either way |
| `warnings` | the warnings of the run, as text for people; do not parse them |

An `allowed` item has the keys of a finding, plus `allowed_by`: a list of
`{"entry": number in the allowlist file, "reason": text}`. Values repeated in a
reason are masked unless `--no-redact`.

## Location

| `type` | Modes | Keys filled (besides `occurrences`) |
|---|---|---|
| `file` | tree, tracked | `path`, `line` |
| `filename` | all | `path`; in history also `commit`, or `ref` |
| `blob` | history | `blob`, `line`, `path`, and `commit` or `ref` when known |
| `commit` | history | `object`, `field`, `line` for multi-line fields |
| `tag` | history | `object`, `field`, `line` for multi-line fields |
| `ref` | history | `ref` |

- `path` and `ref` have their matching parts replaced by `[redacted]`, unless
  `--no-redact`. Characters that cannot be printed become `?`, so a path is for
  people to read and may not open the file.
- `commit`, `blob` and `object` are full object ids.
- `occurrences` counts the blob versions, commits or tags that hold the value.

## Summary

`files_scanned` counts files read in the tree and tracked modes, `blobs_scanned`
unique blobs in history; the other one is `0`, as is `commits_scanned` outside
history. `skipped_other` counts files and directories that are missing or
unreadable; it is above `0` only with `--allow-missing`.

`tags_scanned` counts annotated tags and `refs_skipped` the refs left out
without `--all-refs`; both are `0` outside history. `submodules_skipped` counts
submodule paths that were not entered, in the tracked and history modes (the tree
scan reads whatever is on disk, submodules included).

## Versioning

Adding a key keeps `schema_version` at its value: ignore keys you do not know.
Removing or renaming a key, or changing its type or meaning, increases it. New
values of `detector` or `location.type` count as additions.
