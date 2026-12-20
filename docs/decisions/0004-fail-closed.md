# 0004. Fail closed: exit 2 when something cannot be read

Status: accepted.

## Context
A scan that silently skips what it cannot read reports "clean" for content nobody
looked at.

## Decision
Exit `2`, distinct from "findings" (`1`), when the scan cannot be complete: an
unreadable or missing file or directory, a shallow, partial or bare repository for
`--history`, a missing git object, an invalid allowlist or denylist.

The same applies to the refusal of a tracked denylist: if git is missing, fails or
times out, the run exits `2` ("cannot verify that the denylist is not tracked by
git"). A denylist with no `.git` entry in any parent directory is outside any
repository; that is read from the disk, so git is not needed to accept it.

## Consequences
- Hooks and CI must treat every non-zero status as a failure.
- On exit `2`, JSON output is empty.

## Limits
This covers what cannot be read, not everything that is not inspected:
- Binary files and files over 2 MiB are counted and skipped **without** failing
  the run.
- Submodule contents are not entered by `--tracked` and `--history` (warning).
- `--allow-missing` downgrades missing and unreadable files to a warning.
