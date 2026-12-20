"""Working-tree scan. Git history is out of scope here (see I2)."""
import hashlib
import os
import re
from dataclasses import dataclass, field

from .detectors import find_all

MAX_FILE_BYTES = 2 * 1024 * 1024
# Git's own data: a directory in a normal clone, a "gitdir:" pointer file in a
# worktree or a submodule. Neither is ever part of a commit.
_SKIP_NAMES = frozenset({".git"})


def fingerprint(value, salt):
    """Short salted sha256 prefix: lets a reader tell findings apart without
    exposing the value. The salt stops a reader from brute-forcing private
    IPv4 addresses back out of the prefix."""
    return hashlib.sha256(salt + value.lower().encode()).hexdigest()[:8]


@dataclass(frozen=True)
class Finding:
    path: str
    line: int
    kind: str
    value: str = field(repr=False)  # never leak the value through repr()

    def display(self, redact, salt):
        shown = f"[sha256:{fingerprint(self.value, salt)}]" if redact else self.value
        return f"{self.path}:{self.line}: {self.kind} {shown}"


@dataclass(frozen=True)
class Allowed:
    finding: Finding
    entries: tuple  # the allowlist entries that except it

    def display(self, redact, salt, denylist=None):
        why = "; ".join(
            f"entry {e.number}: {_reason(e, self.finding.value, redact, denylist)}"
            for e in self.entries)
        return f"allowed: {self.finding.display(redact, salt)} {why}"


def _reason(entry, value, redact, denylist):
    """The entry's reason on one line. It is free text, so when redacting, mask
    the values it repeats and anything a detector would report."""
    text = " ".join(entry.reason.split())
    text = "".join(c if c.isprintable() else "?" for c in text)
    if not redact:
        return text
    spans = [(m.start, m.end) for m in find_all(text)]
    if denylist:
        spans += [(s, e) for s, e, _ in denylist.find(text)]
    for known in (value, entry.value):
        spans += [m.span() for m in re.finditer(re.escape(known), text, re.IGNORECASE)]
    merged = []
    for start, end in sorted(spans):
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(end, merged[-1][1])
        else:
            merged.append([start, end])
    for start, end in reversed(merged):
        text = text[:start] + "[redacted]" + text[end:]
    return text


@dataclass
class ScanResult:
    findings: list = field(default_factory=list)
    allowed: list = field(default_factory=list)
    files_scanned: int = 0
    skipped_binary: int = 0
    skipped_large: int = 0


def scan_text(text, path, denylist=None, allowlist=None):
    """Return (findings, generic findings excepted by the allowlist)."""
    findings, allowed = [], []
    for lineno, line in enumerate(text.splitlines(), 1):
        matches = []
        if denylist:
            matches += [("denylist", s, e, v) for s, e, v in denylist.find(line)]
        matches += [tuple(m) for m in find_all(line)]
        taken = []
        for kind, start, end, value in matches:
            if any(start < e and s < end for s, e in taken):
                continue  # already reported (denylist wins over generic)
            taken.append((start, end))
            # A denylisted value stays a finding even when only a generic
            # detector caught it (their token boundaries differ).
            denied = kind == "denylist" or (denylist and value.lower() in denylist.values)
            finding = Finding(path, lineno, kind, value)
            entries = [] if denied or not allowlist else allowlist.allows(path, line, value)
            if entries:
                allowed.append(Allowed(finding, tuple(entries)))
            else:
                findings.append(finding)
    return findings, allowed


def scan_tree(root, denylist=None, skip_paths=(), allowlist=None):
    skip = {os.path.realpath(p) for p in skip_paths}
    result = ScanResult()
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_NAMES)
        for name in sorted(filenames):
            if name in _SKIP_NAMES:
                continue
            full = os.path.join(dirpath, name)
            if os.path.islink(full) or os.path.realpath(full) in skip:
                continue
            try:
                if os.path.getsize(full) > MAX_FILE_BYTES:
                    result.skipped_large += 1
                    continue
                with open(full, "rb") as fh:
                    data = fh.read()
            except OSError:
                continue
            if b"\0" in data[:8192]:
                result.skipped_binary += 1
                continue
            result.files_scanned += 1
            rel = os.path.relpath(full, root)
            findings, allowed = scan_text(
                data.decode("utf-8", errors="replace"), rel, denylist, allowlist)
            result.findings += findings
            result.allowed += allowed
    return result
