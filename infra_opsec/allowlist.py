"""Committed exceptions for the generic detectors (.infra-opsec-allow.toml).

    [[allow]]
    value = "..."              # exact value (any case) or CIDR range
    paths = ["docs/**"]        # optional; omitted means every file
    reason = "why it is safe"  # mandatory

Denylist values can never be allowed. Error messages carry entry or line
numbers only, never the values read.
"""
import ipaddress
import os
import re
import tomllib

FILENAME = ".infra-opsec-allow.toml"
MAX_BYTES = 1024 * 1024
_KEYS = frozenset({"value", "paths", "reason"})
_CIDR_LIKE = re.compile(r"[0-9.]+/\d+|[0-9A-Fa-f.]*:[0-9A-Fa-f:.]*/\d+")
_DECLARATION = re.compile(r"\s*value\s*=")


class AllowlistError(Exception):
    pass


def _glob(pattern):
    """'*' and '?' stay within one path segment; '**' crosses segments."""
    tokens = {"**/": "(?:.*/)?", "**": ".*", "*": "[^/]*", "?": "[^/]"}
    parts = re.split(r"(\*\*/|\*\*|\*|\?)", pattern)
    return re.compile("".join(tokens.get(p, re.escape(p)) for p in parts))


def _text(value):
    return isinstance(value, str) and value.strip() != ""


class Entry:
    def __init__(self, number, table):
        where = f"{FILENAME}: entry {number}"
        if not isinstance(table, dict):
            raise AllowlistError(f"{where}: not a table")
        if set(table) - _KEYS:
            # A misspelt 'paths' would silently widen the exception.
            raise AllowlistError(f"{where}: unknown key (expected value, paths, reason)")
        if not _text(table.get("reason")):
            raise AllowlistError(f"{where}: missing 'reason'")
        if not _text(table.get("value")):
            raise AllowlistError(f"{where}: missing 'value'")
        paths = table.get("paths")
        if paths is not None and not (
            isinstance(paths, list) and paths and all(_text(p) for p in paths)
        ):
            raise AllowlistError(f"{where}: 'paths' must be a non-empty list of globs")
        self.number = number
        self.reason = table["reason"].strip()
        self.value = table["value"].strip()
        self.paths = None if paths is None else [_glob(p) for p in paths]
        self.covers_every_file = paths is not None and not {"**", "**/*"}.isdisjoint(paths)
        try:
            self.network = ipaddress.ip_network(self.value)
        except ValueError:
            if _CIDR_LIKE.fullmatch(self.value):
                raise AllowlistError(
                    f"{where}: invalid CIDR range (are host bits set?)") from None
            self.network = None

    def matches_value(self, value):
        if self.network is None:
            return value.lower() == self.value.lower()
        try:
            return ipaddress.ip_address(value) in self.network
        except ValueError:
            return False

    def matches_path(self, path):
        # No path (commit, tag or ref name): only repository-wide entries apply.
        return self.paths is None or (
            path is not None and any(p.fullmatch(path) for p in self.paths))

    def declares(self, value):
        """True if value is what this entry's own 'value' line spells out."""
        written = self.value if self.network is None else str(self.network.network_address)
        return value.lower() == written.lower()


class Allowlist:
    def __init__(self, entries=()):
        self.entries = list(entries)
        self._used = set()

    def allows(self, path, line, value):
        """Entries excepting a generic finding (none: it stands). Never ask for
        denylist values."""
        # The committed allowlist has to spell out its values. Only its own
        # 'value' lines are excepted, and that does not count as using an entry.
        if path == FILENAME and _DECLARATION.match(line):
            declaring = [e for e in self.entries if e.declares(value)]
            if declaring:
                return declaring
        hits = [e for e in self.entries if e.matches_path(path) and e.matches_value(value)]
        self._used.update(e.number for e in hits)
        return hits

    def stale(self):
        """Entries that allowed nothing so far."""
        return [e for e in self.entries if e.number not in self._used]


def load_allowlist(root):
    """Read the allowlist at the root of the scanned tree; empty if there is none."""
    path = os.path.join(root, FILENAME)
    if not os.path.lexists(path):
        return Allowlist()
    if os.path.islink(path) or not os.path.isfile(path):
        raise AllowlistError(f"{FILENAME} must be a regular file")
    try:
        with open(path, "rb") as fh:
            data = fh.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES:
            raise AllowlistError(f"{FILENAME} is too large")
        doc = tomllib.loads(data.decode("utf-8"))
    except OSError as exc:
        raise AllowlistError(f"cannot read {FILENAME}: {exc.strerror}") from None
    except UnicodeDecodeError:
        raise AllowlistError(f"{FILENAME} is not valid UTF-8") from None
    except tomllib.TOMLDecodeError as exc:
        # The parser's message can quote keys from the file; keep the position only.
        where = re.search(r"\(at [^()]*\)$", str(exc))
        raise AllowlistError(
            f"{FILENAME}: invalid TOML {where.group() if where else ''}".rstrip()) from None
    if set(doc) - {"allow"} or not isinstance(doc.get("allow", []), list):
        raise AllowlistError(f"{FILENAME}: only [[allow]] tables are accepted")
    return Allowlist(Entry(n, t) for n, t in enumerate(doc.get("allow", []), 1))
