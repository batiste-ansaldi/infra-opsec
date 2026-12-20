# infra-opsec

Finds infrastructure leaks in a git repository **before it is published**: private
IP addresses, internal domains, personal paths, and the values you list in a
denylist.

Secret scanners such as gitleaks look for credentials. They are not meant to tell
that a repository describes your network: host names, addresses, inventory files,
home directories. infra-opsec complements them; it does not replace them.

Python 3.11 or later, standard library only, plus `git`.

## Install

    pipx install git+https://github.com/batiste-ansaldi/infra-opsec

Or without installing anything, from a clone:

    git clone https://github.com/batiste-ansaldi/infra-opsec
    cd infra-opsec
    python3 -m infra_opsec scan /path/to/repository

The package is installed from git; this project does not publish it on PyPI.

## Quick start

    infra-opsec scan PATH                  # generic detectors, files on disk
    infra-opsec scan PATH --history        # everything that was ever committed
    infra-opsec scan PATH --history --denylist ~/private/denylist.txt

Matched values are redacted unless you pass `--no-redact`. In paths and ref names,
only the matching part is masked (`host_vars/[redacted].yml`).

## 30-second demo

A leak is committed, then removed. The files look clean; the history is not. All
values are invented, and everything happens in a temporary directory.

<!-- demo -->
```sh
demo=$(mktemp -d)
printf '%s\n' 192.0.2.10 db01.example.test > "$demo/denylist.txt"  # outside the repository
git init -q "$demo/repo" && cd "$demo/repo"
save() { git add -A && git -c user.name=Demo -c user.email=demo@example.com commit -qm "$1"; }

printf 'host: db01.example.test\naddress: 192.0.2.10\n' > inventory.yml
save "add inventory"
rm inventory.yml
save "remove inventory"

infra-opsec scan . --denylist ../denylist.txt; echo "exit $?"            # clean
infra-opsec scan . --history --denylist ../denylist.txt; echo "exit $?"  # found
```

The addresses reserved for documentation, such as `192.0.2.10`, are not private,
so only the denylist reports them here.

## The three modes

| Command | Reads | Typical use |
|---|---|---|
| `scan PATH` | every file under PATH, untracked and ignored ones included | before copying or archiving a directory |
| `scan PATH --tracked` | the files git tracks, as they are on disk | checking what the next commits are made of |
| `scan PATH --history` | commits, tags, ref names and every version of every file | before publishing or pushing |

`--history --all-refs` adds the stash and every other ref. The details of each
mode are below.

## Denylist

The generic detectors cannot know your public host names or addresses. A denylist
can. **Keep it outside every repository**: the tool refuses a denylist that git
tracks, and warns if it sits unignored inside a repository. If the denylist is
inside a repository and git cannot answer, the run exits `2`.

    infra-opsec scan PATH --denylist FILE [--denylist-format FORMAT]

`FORMAT` is `auto` (default), `text` (one value per line, `#` comments), `hosts`
(a hosts file), or an Ansible inventory: `ini`, `yaml` or `json` (the output of
`ansible-inventory --list`). Values are matched as whole words, whatever the case.

## JSON output

Every mode accepts `--format json`: see [docs/json-output.md](docs/json-output.md).

## Exit codes

| Status | Meaning |
|---|---|
| `0` | clean |
| `1` | findings |
| `2` | configuration or usage error, or a scan that could not read everything |

Treat every non-zero status as a failure: an unexpected crash exits `1`.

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

## Known limits

- A clean run is not a proof: the generic detectors cover private IPv4 ranges,
  a few internal domain suffixes and home directory paths. Public addresses,
  public domains and IPv6 need a denylist.
- A version string that looks like a private address is reported.
- Binary files and files over 2 MiB are not scanned, and do not fail the run.

- A real host name ending in `.local` and written immediately before `(` is no
  longer reported by the generic detector. A denylist still catches it.
- A range is compared with the address only. A wider CIDR written in a file,
  starting at the same address as an allowed range, is allowed too.
- The allowlist is read from the root of the scanned directory. Scanning a
  subdirectory ignores it, so more findings are reported.
- An allowlist that is not committed yet is honoured all the same.
- Python 3.11 or later is required (the file is read with `tomllib`).

## Measured false positives

Measured by the maintainer on 2026-12-20: 5 public repositories, 2271 files,
`--tracked`, generic detectors only. The fixes for false positives took the findings
from 337 (baseline, commit `2981871`) to 297 (commit `3a1bf7b`), and real node
addresses in one of the repositories were still detected. Method: [docs/false-positives.md](docs/false-positives.md).

## Examples

- [examples/pre-push](examples/pre-push): git hook that refuses a push with a leak.
- [examples/github-actions-step.yml](examples/github-actions-step.yml): steps for
  your own workflow.

## Development

    sh scripts/ci.sh      # tests, then the self-audit of the tree and the history

Design decisions: [docs/decisions/](docs/decisions/).

## How this project is built

Design, review, tests, counter-tests and measurements are done by the maintainer.
The code is written with an AI coding agent under the rules in
[AGENTS.md](AGENTS.md). Since the initial skeleton commit, every change has been
merged through a reviewed pull request on the maintainer's private forge; this public
repository is a mirror and shows the commits, not the pull requests.

## Licence

MIT: see [LICENSE](LICENSE).

## En bref (français)

infra-opsec repère les fuites d'infrastructure (adresses IP privées, domaines
internes, chemins personnels, valeurs de votre liste d'exclusion) dans un dépôt
git et tout son historique, avant sa publication. Il complète les détecteurs de
secrets comme gitleaks. Trois modes : fichiers sur disque, fichiers suivis par git
(`--tracked`), historique (`--history`). Codes de sortie : `0` rien trouvé, `1`
fuites détectées, `2` erreur ou analyse incomplète. Python 3.11 ou plus,
bibliothèque standard uniquement. La liste d'exclusion reste hors du dépôt.
