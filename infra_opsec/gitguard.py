"""Keep the denylist out of version control."""
import os
import subprocess
from pathlib import Path


class TrackedDenylistError(Exception):
    pass


class UnverifiableDenylistError(Exception):
    pass


# Variables that would point git at another repository than the one asked for
# (git sets several of them when it runs a hook).
_REDIRECTS = (
    "GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY",
    "GIT_COMMON_DIR", "GIT_NAMESPACE", "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_SHALLOW_FILE", "GIT_GRAFT_FILE", "GIT_REPLACE_REF_BASE",
)


def git_env():
    env = {k: v for k, v in os.environ.items() if k not in _REDIRECTS}
    # Read the objects a push would send, never fetch, keep messages in English.
    env.update(GIT_NO_REPLACE_OBJECTS="1", GIT_NO_LAZY_FETCH="1", LC_ALL="C")
    return env


def _git(cwd, *args):
    try:
        return subprocess.run(
            ["git", "-C", str(cwd), *args],
            capture_output=True, text=True, timeout=30, check=False, env=git_env(),
        )
    except (OSError, subprocess.SubprocessError, UnicodeError):
        return None


def _may_be_in_repo(directory):
    """False only if no directory from here up holds a .git entry (git not needed)."""
    real = Path(os.path.realpath(directory))
    for parent in (real, *real.parents):
        try:
            os.lstat(parent / ".git")
        except (FileNotFoundError, NotADirectoryError):
            continue
        except OSError:
            pass  # cannot look: assume there is one
        return True
    return False


def _unverifiable():
    return UnverifiableDenylistError(
        "cannot verify that the denylist is not tracked by git. Check that git runs "
        "in that repository, or move the denylist outside any git repository."
    )


def _locate(denylist_path, base):
    """Return (toplevel, relative path) if denylist_path lies in base's git repo."""
    r = _git(base, "rev-parse", "--show-toplevel")
    if r is None or r.returncode != 0:
        # A failure means "no repository" only where the disk shows none.
        if not (_may_be_in_repo(Path(os.path.realpath(denylist_path)).parent)
                and _may_be_in_repo(base)):
            return None
        # Inside .git (or a bare repository) there is no work tree to track it.
        r = _git(base, "rev-parse", "--is-inside-git-dir")
        if r is not None and r.returncode == 0 and r.stdout.strip() == "true":
            return None
        raise _unverifiable()
    top = Path(os.path.realpath(r.stdout.strip()))
    try:
        return top, Path(os.path.realpath(denylist_path)).relative_to(top)
    except ValueError:
        return None


def _bases(denylist_path, scan_root):
    # The scanned repo, and the repo the denylist itself lives in (if any).
    return (scan_root, Path(os.path.realpath(denylist_path)).parent)


def assert_not_tracked(denylist_path, scan_root):
    """Raise if git tracks the denylist file, or if that cannot be checked."""
    for base in _bases(denylist_path, scan_root):
        found = _locate(denylist_path, base)
        if not found:
            continue
        top, rel = found
        r = _git(top, "--literal-pathspecs", "ls-files", "--error-unmatch", "--", rel.as_posix())
        if r is None or r.returncode not in (0, 1):  # 1: not tracked
            if _may_be_in_repo(Path(os.path.realpath(denylist_path)).parent):
                raise _unverifiable()
        elif r.returncode == 0:
            raise TrackedDenylistError(
                f"refusing to run: the denylist {denylist_path} is tracked by git. "
                "Move it outside the repository and run `git rm --cached` on it."
            )


def is_exposed(denylist_path, scan_root):
    """True if the denylist sits inside a repo and is not ignored by git."""
    for base in _bases(denylist_path, scan_root):
        try:
            found = _locate(denylist_path, base)
        except UnverifiableDenylistError:
            continue  # only a warning depends on this; assert_not_tracked refuses
        if found:
            top, rel = found
            r = _git(top, "check-ignore", "-q", "--", rel.as_posix())
            if r is not None and r.returncode == 1:
                return True
    return False
