"""Command line: python3 -m infra_opsec scan PATH [--denylist FILE]."""
import argparse
import os
import secrets
import sys

from . import gitguard
from .allowlist import FILENAME as ALLOWLIST, AllowlistError, load_allowlist
from .denylist import FORMATS, DenylistError, load_denylist
from .history import HistoryError, scan_history
from .masking import Masker, printable
from .scanner import scan_tree

EXIT_CLEAN, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2


def build_parser():
    parser = argparse.ArgumentParser(prog="infra_opsec")
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="scan for infrastructure leaks")
    scan.add_argument("path", help="directory to scan")
    scan.add_argument("--history", action="store_true",
                      help="scan commits, tags and file history instead of the working tree")
    scan.add_argument("--all-refs", action="store_true",
                      help="with --history, include the stash and every other ref")
    scan.add_argument("--denylist", help="denylist file (keep it outside the repository)")
    scan.add_argument("--denylist-format", choices=FORMATS, default="auto")
    scan.add_argument("--no-redact", action="store_true",
                      help="print full matched values (default: sha256 fingerprints)")
    scan.add_argument("--show-allowed", action="store_true",
                      help="list each finding the allowlist excepted, with its reason")
    scan.add_argument("--fingerprint-salt",
                      help="fixed salt so fingerprints are comparable between runs "
                           "(default: random per run)")
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    if args.all_refs and not args.history:
        print("error: --all-refs needs --history", file=sys.stderr)
        return EXIT_ERROR
    if not os.path.isdir(args.path):
        print(f"error: not a directory: {args.path}", file=sys.stderr)
        return EXIT_ERROR
    try:
        allowlist = load_allowlist(args.path)
    except AllowlistError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    for entry in allowlist.entries:
        if entry.paths is None:
            print(f"warning: {ALLOWLIST}: entry {entry.number}: entry applies to the "
                  "whole repository", file=sys.stderr)

    denylist, skip = None, []
    if args.denylist:
        try:
            # Guard first: a tracked denylist is refused before it is even read.
            gitguard.assert_not_tracked(args.denylist, args.path)
            denylist = load_denylist(args.denylist, args.denylist_format)
        except (gitguard.TrackedDenylistError, DenylistError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return EXIT_ERROR
        skip.append(args.denylist)
        if gitguard.is_exposed(args.denylist, args.path):
            print("warning: the denylist is inside a git repository and not ignored; "
                  "move it outside before it gets committed", file=sys.stderr)
    else:
        print("warning: no --denylist given; only the generic detectors run", file=sys.stderr)

    if args.history:
        try:
            result = scan_history(args.path, denylist, allowlist, args.all_refs)
        except HistoryError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return EXIT_ERROR
    else:
        result = scan_tree(args.path, denylist, skip, allowlist)

    redact = not args.no_redact
    salt = (args.fingerprint_salt or "").encode() or secrets.token_bytes(16)
    mask = printable
    if redact:
        matched = result.findings + [a.finding for a in result.allowed]
        mask = Masker(denylist, [f.value for f in matched if f.kind != "denylist"])
    for finding in result.findings:
        print(finding.display(redact, salt, mask))
    if args.show_allowed:
        for allowed in result.allowed:
            print(allowed.display(redact, salt, denylist, mask))

    for entry in allowlist.stale():
        shown = "" if redact else f" ({entry.value})"
        print(f"warning: {ALLOWLIST}: entry {entry.number}{shown} allowed nothing "
              "(stale exception?)", file=sys.stderr)

    counts = f"{len(result.allowed)} allowed by {ALLOWLIST}; "
    skipped = (f"{result.skipped_binary} binary and "
               f"{result.skipped_large} oversized skipped")
    if args.history:
        if result.refs_skipped:
            print(f"warning: {result.refs_skipped} ref(s) not scanned "
                  "(--all-refs includes them)", file=sys.stderr)
        if result.submodules:
            print(f"warning: {result.submodules} submodule path(s) not entered; "
                  "scan each submodule", file=sys.stderr)
        print(f"{len(result.findings)} finding(s); {counts}"
              f"{result.commits_scanned} commit(s), {result.tags_scanned} tag(s), "
              f"{result.files_scanned} blob(s) scanned, {skipped}", file=sys.stderr)
    else:
        files = len({f.path for f in result.findings})
        print(f"{len(result.findings)} finding(s) in {files} file(s); {counts}"
              f"{result.files_scanned} file(s) scanned, {skipped}", file=sys.stderr)
    return EXIT_FINDINGS if result.findings else EXIT_CLEAN
