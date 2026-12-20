# 0001. Standard library only

Status: accepted.

## Context
The tool reads a repository before it is published, often together with a denylist
of real host names and addresses. Every dependency is code that sees both.

## Decision
Python 3.11 or later and its standard library at run time, plus the `git` command.
`setuptools>=77` is the one third-party dependency, **at build time only**: it
builds the package and is not imported by the tool.

## Consequences
- Running from a clone (`python3 -m infra_opsec`) needs nothing to be installed.
- Installing with pip or pipx downloads setuptools into the build environment. Its
  version has a lower bound and is not pinned by hash.
- YAML inventories are read by a small parser of our own, which accepts a subset
  and rejects the rest.
- A new dependency needs an issue first (`AGENTS.md`).
