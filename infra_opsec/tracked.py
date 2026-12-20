"""--tracked scan: the files git lists, with their content as it is on disk."""
import os

from .history import GITLINK, HistoryError, Repo, decode_name
from .scanner import Grouped, ScanResult, add_name, scan_path


def _listed(repo):
    """{path: mode} from the index; a conflicted path appears once."""
    out = repo.run("ls-files", "-z", "--stage").stdout
    entries = {}
    for record in out.split(b"\0"):
        if record:
            meta, path = record.split(b"\t", 1)
            entries[decode_name(path)] = meta.split()[0]
    return entries


def _head_has_files(repo):
    head = repo.run("rev-parse", "--verify", "-q", "HEAD", ok=(0, 1))
    if head.returncode:  # nothing committed yet
        return False
    return bool(repo.run("ls-tree", "--name-only", head.stdout.decode().strip()).stdout)


def scan_tracked(root, denylist=None, skip_paths=(), allowlist=None):
    repo = Repo(root)
    repo.check_root("--tracked")
    real_root = os.path.realpath(root)
    skip = {os.path.realpath(p) for p in skip_paths}
    result = ScanResult()
    names = Grouped()
    listed = _listed(repo)
    if not listed and _head_has_files(repo):
        # A clone made with --no-checkout, for one: nothing would be scanned.
        raise HistoryError("the index is empty but HEAD has files: nothing to scan "
                           "(check out the files, or use --history)")
    for rel, mode in sorted(listed.items()):
        full = os.path.join(root, rel)
        if not os.path.islink(full) and os.path.realpath(full) in skip:
            continue
        add_name(names, rel, denylist, allowlist)
        if mode == GITLINK:
            result.submodules += 1
            continue
        # A parent directory swapped for a link would lead the read elsewhere:
        # for git, the tracked file is then gone.
        parent = os.path.dirname(rel)
        if os.path.realpath(os.path.join(root, parent)) != os.path.normpath(
                os.path.join(real_root, parent)):
            result.unread.append((rel, "file", "missing"))
            continue
        scan_path(result, full, rel, denylist, allowlist, follow_link_text=True)
    names.into(result)
    return result
