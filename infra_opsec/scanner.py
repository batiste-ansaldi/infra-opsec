"""Matching and the working-tree scan. See also tracked.py and history.py."""
import hashlib
import os
import re
import stat
from dataclasses import dataclass, field, replace

from .detectors import find_all, find_name_domains

MAX_FILE_BYTES = 2 * 1024 * 1024
# Git's own data: a directory in a normal clone, a "gitdir:" pointer file in a
# worktree or a submodule. Neither is ever part of a commit.
_SKIP_NAMES = frozenset({".git"})


def fingerprint(value, salt):
    """Short salted sha256 prefix: lets a reader tell findings apart without
    exposing the value. The salt stops a reader from brute-forcing private
    IPv4 addresses back out of the prefix."""
    return hashlib.sha256(salt + value.lower().encode("utf-8", "surrogatepass")).hexdigest()[:8]


@dataclass(frozen=True)
class Finding:
    path: str | None  # file path, or ref name when type is "ref"
    line: int | None
    kind: str
    value: str = field(repr=False)  # never leak the value through repr()
    type: str = "file"  # file, filename, blob, commit, tag, ref
    commit: str | None = None
    blob: str | None = None
    object: str | None = None  # the commit or tag holding a metadata finding
    ref: str | None = None
    field: str | None = None  # "message", "author-email", ...
    occurrences: int = 1  # blob versions, commits or tags holding the value

    def display(self, redact, salt, mask=str):
        shown = f"[sha256:{fingerprint(self.value, salt)}]" if redact else self.value
        path = None if self.path is None else mask(self.path)
        line = "" if self.line is None else f":{self.line}"
        if self.type == "ref":
            return f"ref {path}: {self.kind} {shown}"
        if self.type in ("commit", "tag"):
            many = f" ({self.occurrences} occurrences)" if self.occurrences > 1 else ""
            return (f"{self.type} {self.object[:12]}: {self.field}{line}: "
                    f"{self.kind} {shown}{many}")
        where = ["file name"] if self.type == "filename" else []
        if self.commit:
            where.append(f"commit {self.commit[:12]}")
        elif self.ref:
            where.append(f"ref {mask(self.ref)}")
            if self.blob:
                where.append(f"blob {self.blob[:12]}")
        text = ", ".join(where)
        if self.type == "blob" and self.occurrences > 1:
            text += f"; {self.occurrences} versions"
        if path is None:
            path = f"blob {self.blob[:12]}"
        return f"{path}{line}: {self.kind} {shown}" + (f" ({text})" if text else "")


@dataclass(frozen=True)
class Allowed:
    finding: Finding
    entries: tuple  # the allowlist entries that except it

    def display(self, redact, salt, denylist=None, mask=str):
        why = "; ".join(f"entry {number}: {reason}"
                        for number, reason in self.reasons(redact, denylist))
        return f"allowed: {self.finding.display(redact, salt, mask)} {why}"

    def reasons(self, redact, denylist=None):
        """[(entry number, reason as it may be shown)]."""
        return [(e.number, _reason(e, self.finding.value, redact, denylist))
                for e in self.entries]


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
    # What could not be read: (path, "file" or "directory", "missing" or "unreadable")
    unread: list = field(default_factory=list)
    submodules: int = 0
    # history scan only
    commits_scanned: int = 0
    tags_scanned: int = 0
    refs_skipped: int = 0


def _unique(matches, denylist):
    """Drop overlapping matches and flag those that may never be allowed."""
    taken, out = [], []
    for kind, start, end, value in matches:
        if any(start < e and s < end for s, e in taken):
            continue  # already reported (denylist wins over generic)
        taken.append((start, end))
        # A denylisted value stays a finding even when only a generic
        # detector caught it (their token boundaries differ).
        denied = kind == "denylist" or bool(denylist and value.lower() in denylist.values)
        out.append((kind, end, value, denied))
    return out


def _denied_matches(text, denylist):
    return [("denylist", s, e, v) for s, e, v in denylist.find(text)] if denylist else []


def detect(text, denylist=None):
    """Return [(line number, line, matches)] for the lines that match. It does
    not depend on a path, so identical content only needs one call."""
    out = []
    for lineno, line in enumerate(text.splitlines(), 1):
        matches = _denied_matches(line, denylist) + [tuple(m) for m in find_all(line)]
        if matches:
            out.append((lineno, line, _unique(matches, denylist)))
    return out


def detect_name(path, denylist=None):
    """Matches in a file path, as (kind, end offset, value, denied)."""
    matches = _denied_matches(path, denylist)
    matches += [tuple(m) for m in find_all(path) + find_name_domains(path)]
    return _unique(matches, denylist)


def excepting(allowlist, path, line, value, denied):
    """The allowlist entries that except a match (none: it is a finding)."""
    return () if denied or not allowlist else tuple(allowlist.allows(path, line, value))


def scan_text(text, path, denylist=None, allowlist=None):
    """Return (findings, generic findings excepted by the allowlist)."""
    findings, allowed = [], []
    for lineno, line, matches in detect(text, denylist):
        for kind, _, value, denied in matches:
            finding = Finding(path, lineno, kind, value)
            entries = excepting(allowlist, path, line, value, denied)
            if entries:
                allowed.append(Allowed(finding, entries))
            else:
                findings.append(finding)
    return findings, allowed


def name_prefix(path, end):
    """The path up to and including the segment where a match ends."""
    cut = path.find("/", end)
    return path if cut < 0 else path[:cut]


class Grouped:
    """Collects one finding per key and counts the places that hold it."""

    def __init__(self):
        self._items = {}

    def add(self, finding, entries=()):
        # Metadata has no path: group by field. A blob without a path stands alone.
        lone = finding.type == "blob" and finding.path is None
        key = (finding.type, finding.field, finding.path,
               finding.blob if lone else None,
               finding.kind, finding.value.lower(), entries)
        item = self._items.setdefault(key, [finding, entries, set()])
        item[2].add(finding.blob or finding.object)

    def into(self, result):
        for finding, entries, holders in self._items.values():
            finding = replace(finding, occurrences=len(holders))
            if entries:
                result.allowed.append(Allowed(finding, entries))
            else:
                result.findings.append(finding)


def add_name(grouped, path, denylist, allowlist, **where):
    for kind, end, value, denied in detect_name(path, denylist):
        entries = excepting(allowlist, path, "", value, denied)
        grouped.add(Finding(name_prefix(path, end), None, kind, value,
                            type="filename", **where), entries)


def scan_path(result, full, rel, denylist=None, allowlist=None, follow_link_text=False):
    """Scan one file on disk. A link is never followed; with follow_link_text,
    the target it names is scanned, since that is what git publishes."""
    try:
        info = os.lstat(full)
        if stat.S_ISLNK(info.st_mode) and follow_link_text:
            data = os.fsencode(os.readlink(full))
        elif not stat.S_ISREG(info.st_mode):
            result.unread.append((rel, "file", "unreadable"))  # opening a FIFO would hang
            return
        elif info.st_size > MAX_FILE_BYTES:
            result.skipped_large += 1
            return
        else:
            with open(full, "rb") as fh:
                data = fh.read()
    except (FileNotFoundError, NotADirectoryError):
        result.unread.append((rel, "file", "missing"))
        return
    except OSError:
        result.unread.append((rel, "file", "unreadable"))
        return
    if is_binary(data):
        result.skipped_binary += 1
        return
    result.files_scanned += 1
    findings, allowed = scan_text(
        data.decode("utf-8", errors="replace"), rel, denylist, allowlist)
    result.findings += findings
    result.allowed += allowed


def scan_tree(root, denylist=None, skip_paths=(), allowlist=None):
    skip = {os.path.realpath(p) for p in skip_paths}
    result = ScanResult()
    names = Grouped()

    def unlisted(error):  # os.walk would otherwise skip the directory silently
        result.unread.append(
            (os.path.relpath(error.filename, root), "directory", "unreadable"))

    for dirpath, dirnames, filenames in os.walk(root, onerror=unlisted, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_NAMES)
        # A link to a directory is not walked, but its name gets published.
        links = [d for d in dirnames if os.path.islink(os.path.join(dirpath, d))]
        for name in sorted(filenames + links):
            if name in _SKIP_NAMES:
                continue
            full = os.path.join(dirpath, name)
            if not os.path.islink(full) and os.path.realpath(full) in skip:
                continue
            rel = os.path.relpath(full, root)
            add_name(names, rel, denylist, allowlist)
            if not os.path.islink(full):
                scan_path(result, full, rel, denylist, allowlist)
    names.into(result)
    return result


def is_binary(data):
    return b"\0" in data[:8192]
