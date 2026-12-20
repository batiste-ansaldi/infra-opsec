"""Test helper: throw-away git repositories that ignore the user's git config."""
import os
import subprocess
from pathlib import Path

_ENV = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1",
            GIT_AUTHOR_NAME="Test Author", GIT_AUTHOR_EMAIL="author@example.test",
            GIT_COMMITTER_NAME="Test Committer",
            GIT_COMMITTER_EMAIL="committer@example.test")


def git(cwd, *args, stdin=None, **env):
    return subprocess.run(
        ["git", "-C", str(cwd), *args], check=True, capture_output=True, text=True,
        input=stdin, env=dict(_ENV, **env)).stdout.strip()


def init_repo(path):
    git(path, "init", "-q", "-b", "main")


def commit(repo, files=None, message="change", remove=(), **env):
    """Write files, stage everything, commit; return the commit id."""
    for rel, content in (files or {}).items():
        path = Path(repo) / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content if isinstance(content, bytes) else content.encode())
    for rel in remove:
        (Path(repo) / rel).unlink()
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "--allow-empty", "-m", message, **env)
    return git(repo, "rev-parse", "HEAD")
