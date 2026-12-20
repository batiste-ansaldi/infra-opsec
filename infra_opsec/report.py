"""The JSON report (--format json). Schema: docs/json-output.md."""
import json

from . import __version__
from .scanner import fingerprint

SCHEMA_VERSION = 1


def _text(value):
    """A lone surrogate (from an undecodable name) is not valid in JSON."""
    return value.encode("utf-8", errors="replace").decode("utf-8")


def _item(finding, redact, salt, mask):
    path = None if finding.path is None else mask(finding.path)
    ref = None if finding.ref is None else mask(finding.ref)
    if finding.type == "ref":  # Finding.path holds the ref name
        path, ref = None, path
    return {
        "detector": finding.kind,
        "fingerprint": fingerprint(finding.value, salt),
        "value": None if redact else _text(finding.value),
        "location": {
            "type": finding.type, "path": path, "line": finding.line,
            "field": finding.field, "commit": finding.commit, "blob": finding.blob,
            "object": finding.object, "ref": ref, "occurrences": finding.occurrences,
        },
    }


def json_report(result, mode, redact, salt, mask, denylist, show_allowed, warnings):
    allowed = []
    if show_allowed:
        for item in result.allowed:
            entry = _item(item.finding, redact, salt, mask)
            entry["allowed_by"] = [
                {"entry": number, "reason": _text(reason)}
                for number, reason in item.reasons(redact, denylist)]
            allowed.append(entry)
    history = mode == "history"
    return json.dumps({
        "schema_version": SCHEMA_VERSION,
        "tool": {"name": "infra-opsec", "version": __version__},
        "mode": mode,
        "redacted": redact,
        "findings": [_item(f, redact, salt, mask) for f in result.findings],
        "allowed": allowed,
        "warnings": [_text(w) for w in warnings],
        "summary": {
            "findings": len(result.findings),
            "allowed": len(result.allowed),
            "files_scanned": 0 if history else result.files_scanned,
            "blobs_scanned": result.files_scanned if history else 0,
            "commits_scanned": result.commits_scanned,
            "skipped_binary": result.skipped_binary,
            "skipped_large": result.skipped_large,
            "skipped_other": len(result.unread),
            "tags_scanned": result.tags_scanned,
            "refs_skipped": result.refs_skipped,
            "submodules_skipped": result.submodules,
        },
    }, indent=2)
