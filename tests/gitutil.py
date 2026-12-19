"""Test helper: throw-away git repositories that ignore the user's git config."""
import os
import subprocess

_ENV = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")


def git(cwd, *args):
    subprocess.run(["git", "-C", str(cwd), *args], check=True, capture_output=True, env=_ENV)


def init_repo(path):
    git(path, "init", "-q")
