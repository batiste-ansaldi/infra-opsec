# infra-opsec

Detects infrastructure leaks (private IPs, internal domains, personal paths and
your own denylisted values) in a directory before it is published. It
complements secret scanners such as gitleaks. Requires Python 3.11 or later,
standard library only.

    python3 -m infra_opsec scan PATH [--denylist FILE]

Exit status: `0` clean, `1` findings, `2` configuration or usage error. Matched
values are redacted unless you pass `--no-redact`. Git history is not scanned yet.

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
  allowed nothing.
- The file is published with your repository: **never put a real value in it**.
  Its own `value = ...` lines are not reported (they are counted as allowed).
  Anything else in it, comments and reasons included, is scanned as usual.
