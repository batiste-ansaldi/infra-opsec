"""Working-tree scan. Git history is out of scope here (see I2)."""
import hashlib
import os
from dataclasses import dataclass, field

from .detectors import find_all

MAX_FILE_BYTES = 2 * 1024 * 1024
_SKIP_DIRS = frozenset({".git"})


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


@dataclass
class ScanResult:
    findings: list = field(default_factory=list)
    allowed: int = 0
    files_scanned: int = 0
    skipped_binary: int = 0
    skipped_large: int = 0


def scan_text(text, path, denylist=None, allowlist=None):
    """Return (findings, number of generic findings excepted by the allowlist)."""
    findings, allowed = [], 0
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
            if not denied and allowlist and allowlist.allows(path, line, value):
                allowed += 1
                continue
            findings.append(Finding(path, lineno, kind, value))
    return findings, allowed


def scan_tree(root, denylist=None, skip_paths=(), allowlist=None):
    skip = {os.path.realpath(p) for p in skip_paths}
    result = ScanResult()
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
        for name in sorted(filenames):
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
