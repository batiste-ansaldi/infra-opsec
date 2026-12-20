"""Command line: python3 -m infra_opsec scan PATH [--denylist FILE]."""
import argparse
import os
import secrets
import sys

from . import gitguard
from .allowlist import FILENAME as ALLOWLIST, AllowlistError, load_allowlist
from .denylist import FORMATS, DenylistError, load_denylist
from .scanner import scan_tree

EXIT_CLEAN, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2


def build_parser():
    parser = argparse.ArgumentParser(prog="infra_opsec")
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="scan the working tree for infrastructure leaks")
    scan.add_argument("path", help="directory to scan")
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

    result = scan_tree(args.path, denylist, skip, allowlist)
    salt = (args.fingerprint_salt or "").encode() or secrets.token_bytes(16)
    for finding in result.findings:
        print(finding.display(not args.no_redact, salt))
    if args.show_allowed:
        for allowed in result.allowed:
            print(allowed.display(not args.no_redact, salt, denylist))

    for entry in allowlist.stale():
        shown = "" if not args.no_redact else f" ({entry.value})"
        print(f"warning: {ALLOWLIST}: entry {entry.number}{shown} allowed nothing "
              "(stale exception?)", file=sys.stderr)

    files = len({f.path for f in result.findings})
    print(f"{len(result.findings)} finding(s) in {files} file(s); "
          f"{len(result.allowed)} allowed by {ALLOWLIST}; "
          f"{result.files_scanned} file(s) scanned, {result.skipped_binary} binary and "
          f"{result.skipped_large} oversized skipped", file=sys.stderr)
    return EXIT_FINDINGS if result.findings else EXIT_CLEAN
