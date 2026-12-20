# infra-opsec

Detects infrastructure leaks (private IPs, internal domains, personal paths and
your own denylisted values) in a directory before it is published. It
complements secret scanners such as gitleaks. Requires Python 3.11 or later,
standard library only.

    python3 -m infra_opsec scan PATH [--denylist FILE]
    python3 -m infra_opsec scan PATH --tracked [--denylist FILE]
    python3 -m infra_opsec scan PATH --history [--all-refs] [--denylist FILE]

Exit status: `0` clean, `1` findings, `2` configuration or usage error, or a
scan that could not read everything. Matched
values are redacted unless you pass `--no-redact`. In paths and ref names, only the
matching part is masked (`host_vars/[redacted].yml`).

Every mode accepts `--format json`: see [docs/json-output.md](docs/json-output.md).

## What is not reported

- A `.local` name immediately followed by `(`, or in the module path of a Python
  import line (`threading.local()`, `from <package>.local import <name>`).
- Kubernetes cluster DNS: names ending in `cluster.local`.
- A whole RFC 1918 block written with its own prefix (`10.0.0.0/8`,
  `172.16.0.0/12`, `192.168.0.0/16`). The same address bare or with another
  prefix is reported.
- Home directories that name no person, such as `/home/runner` or `/home/linuxbrew`.

A denylist still catches any of these.

## Tracked files

`--tracked` reads the files listed by `git ls-files`, with their content as it is
on disk. Untracked and ignored files are not read. PATH must be the repository
root. It excludes `--history`. An empty index while `HEAD` has files (a
`--no-checkout` clone) exits `2`, even with `--allow-missing`.

- A leak staged and then edited out on disk, but not committed, is **not seen**.
- Submodules are not entered (counted, with a warning: scan each one). The target
  of a symlink is scanned, because git publishes it.

## Missing and unreadable files

A tracked file that is missing or unreadable, or a file or directory that the
tree scan cannot read, is named and the run exits `2`: it cannot confirm that
the repository is clean. This holds even if there are findings (text output still
lists them; JSON output is empty, as for every exit `2`).

`--allow-missing` turns this into a warning, for sparse checkouts and other
expected gaps. The files concerned are **not scanned**; the exit status then
reflects the rest. It does not apply to `--history`.

## File names

File and directory names are scanned with the same detectors, denylist and
allowlist. An internal domain followed by a common extension
(`host_vars/<host>.yml`) is found; after an extension that is not in the list in
`detectors.py`, only a denylist catches it. Conventional `.local` override files
(settings, config, docker-compose...) are not reported.

## History

`--history` scans what has been committed, not the working tree. PATH must be the
repository root.

- **Refs:** branches, `HEAD`, tags, remote-tracking refs and notes. `--all-refs`
  adds the stash (latest entry only) and every other ref; use it before a
  `git push --mirror`.
- **Content:** every reachable blob (read once), file names, commit and tag
  messages, author, committer and tagger names and emails, ref names.
- **Report:** one finding per path, detector and value, at the commit that
  introduced it, with the number of versions holding it.
- **Refused (exit `2`):** not a repository, bare, shallow or partial clone, grafts,
  broken ref, missing object. Replace refs are ignored.
- **Allowlist:** the one in the working tree applies to old paths too. Commit, tag
  and ref names have no path, so only entries without `paths` apply to them. A
  denylist file committed in the past is reported.

**Not scanned:** submodule contents, Git LFS contents, the inside of archives,
refs you have not fetched (pull or merge requests), reflogs and unreachable
objects. Blobs over 2 MiB and binary blobs (UTF-16 included) are counted but
**do not fail the run**. Copying `.git` itself publishes more than this covers.

**Large repositories:** one process, no cache: every run rescans everything, and
memory grows with the number of objects and findings.

## Allowlist

Intended exceptions go in `.infra-opsec-allow.toml` at the root of the scanned
directory. Commit it, so that every exception is reviewed.

```toml
[[allow]]
value = "build.example.test"   # exact value (any case) or CIDR range
paths = ["docs/**", "*.md"]    # optional; without it, every file
reason = "Public sample used in the manual"   # mandatory
```

- **It applies to the generic detectors only. A denylist value can never be
  allowed**, even if it is listed.
- `paths` are relative to the scanned directory. `*` and `?` stay within one
  directory level; `**` crosses levels.
- A missing `reason`, an unknown key or an invalid range is an error (exit `2`).
- Every run reports how many findings were allowed, and warns about entries that
  allowed nothing. An entry without `paths`, or with `"**"` or `"**/*"` among
  them, also gets a warning.
- To audit exceptions before publishing, `--show-allowed` lists each allowed
  finding with its location, detector, fingerprint and the entry's reason.
- The file is published with your repository: **never put a real value in it**.
  Its own `value = ...` lines are not reported (they are counted as allowed).
  Anything else in it, comments and reasons included, is scanned as usual.

### Known limits

- A real host name ending in `.local` and written immediately before `(` is no
  longer reported by the generic detector. A denylist still catches it.
- A range is compared with the address only. A wider CIDR written in a file,
  starting at the same address as an allowed range, is allowed too.
- The allowlist is read from the root of the scanned directory. Scanning a
  subdirectory ignores it, so more findings are reported.
- An allowlist that is not committed yet is honoured all the same.
- Python 3.11 or later is required (the file is read with `tomllib`).
