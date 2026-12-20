# 0003. The allowlist can never allow a denylist value

Status: accepted.

## Context
Generic detectors report intended values too (documentation samples, test data),
so exceptions are needed. They live in `.infra-opsec-allow.toml`, which is
committed and published with the repository. A denylist holds the values that
must never be published.

## Decision
The allowlist applies to the generic detectors only. A match whose value is in the
denylist stays a finding, whichever detector caught it, even if it is listed.

## Consequences
- An exception added by mistake, or by a pull request, cannot hide a denylisted
  value from a run that has the denylist.
- A run without the denylist, such as a public CI job, does not have this
  protection.
- To allow a value that is in the denylist, remove it from the denylist.
