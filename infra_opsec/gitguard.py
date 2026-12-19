"""Keep the denylist out of version control."""
import os
import subprocess
from pathlib import Path


class TrackedDenylistError(Exception):
    pass


def _git(cwd, *args):
    try:
        return subprocess.run(
            ["git", "-C", str(cwd), *args],
            capture_output=True, text=True, timeout=30, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None


def _locate(denylist_path, base):
    """Return (toplevel, relative path) if denylist_path lies in base's git repo."""
    r = _git(base, "rev-parse", "--show-toplevel")
    if r is None or r.returncode != 0:
        return None
    top = Path(os.path.realpath(r.stdout.strip()))
    try:
        return top, Path(os.path.realpath(denylist_path)).relative_to(top)
    except ValueError:
        return None


def _bases(denylist_path, scan_root):
    # The scanned repo, and the repo the denylist itself lives in (if any).
    return (scan_root, Path(os.path.realpath(denylist_path)).parent)


def assert_not_tracked(denylist_path, scan_root):
    """Raise TrackedDenylistError if git tracks the denylist file."""
    for base in _bases(denylist_path, scan_root):
        found = _locate(denylist_path, base)
        if not found:
            continue
        top, rel = found
        r = _git(top, "--literal-pathspecs", "ls-files", "--error-unmatch", "--", rel.as_posix())
        if r is not None and r.returncode == 0:
            raise TrackedDenylistError(
                f"refusing to run: the denylist {denylist_path} is tracked by git. "
                "Move it outside the repository and run `git rm --cached` on it."
            )


def is_exposed(denylist_path, scan_root):
    """True if the denylist sits inside a repo and is not ignored by git."""
    for base in _bases(denylist_path, scan_root):
        found = _locate(denylist_path, base)
        if found:
            top, rel = found
            r = _git(top, "check-ignore", "-q", "--", rel.as_posix())
            if r is not None and r.returncode == 1:
                return True
    return False
