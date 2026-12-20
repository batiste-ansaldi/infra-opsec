"""The tracked-denylist check must never pass because git could not answer."""
import contextlib
import io
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from gitutil import git, init_repo
from infra_opsec.cli import main
from infra_opsec.gitguard import assert_not_tracked

MESSAGE = "cannot verify that the denylist is not tracked by git"
_RUN = subprocess.run


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


def breaking(command, outcome):
    """subprocess.run where one git command times out or exits with a status."""
    def fake(argv, **kwargs):
        if command not in argv:
            return _RUN(argv, **kwargs)
        if isinstance(outcome, BaseException):
            raise outcome
        return subprocess.CompletedProcess(argv, outcome, "", "fatal: simulated\n")
    return mock.patch("subprocess.run", fake)


TIMEOUT = subprocess.TimeoutExpired("git", 30)


class FailClosedTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        self.repo = base / "repo"
        self.outside = base / "outside"
        self.empty = base / "empty"
        for path in (self.repo, self.outside, self.empty):
            path.mkdir()
        init_repo(self.repo)
        self.deny = self.repo / "hosts.txt"
        self.deny.write_text("db1.example.test\n")
        git(self.repo, "add", "hosts.txt")

    def assert_refused(self, deny=None):
        code, out, err = run("scan", str(self.repo), "--denylist", str(deny or self.deny))
        self.assertEqual(code, 2)
        self.assertIn(MESSAGE, err)
        self.assertEqual(out, "")

    def no_git(self):
        return mock.patch.dict(os.environ, {"PATH": str(self.empty)})

    def test_git_missing_from_path(self):
        with self.no_git():
            self.assert_refused()

    def test_git_failing(self):
        fake = self.empty / "git"
        fake.write_text("#!/bin/sh\nexit 128\n")
        fake.chmod(0o755)
        with self.no_git():
            self.assert_refused()

    def test_rev_parse_timeout(self):
        with breaking("rev-parse", TIMEOUT):
            self.assert_refused()

    def test_ls_files_timeout(self):
        with breaking("ls-files", TIMEOUT):
            self.assert_refused()

    def test_ls_files_failing(self):
        with breaking("ls-files", 128):
            self.assert_refused()

    def test_corrupt_index(self):
        (self.repo / ".git" / "index").write_bytes(b"not an index")
        self.assert_refused()

    def test_corrupt_repository(self):
        (self.repo / ".git" / "HEAD").write_text("garbage\n")
        self.assert_refused()

    def test_undecodable_git_output(self):
        with breaking("rev-parse", UnicodeDecodeError("utf-8", b"\xff", 0, 1, "bad")):
            self.assert_refused()

    def test_symlink_into_a_repository_without_git(self):
        link = self.outside / "link.txt"
        link.symlink_to(self.deny)
        with self.no_git():
            self.assert_refused(link)

    def test_outside_any_repository_is_accepted_without_git(self):
        deny = self.outside / "hosts.txt"
        deny.write_text("db1.example.test\n")
        with self.no_git():
            assert_not_tracked(deny, self.outside)

    def test_outside_any_repository_is_accepted_when_git_times_out(self):
        deny = self.outside / "hosts.txt"
        deny.write_text("db1.example.test\n")
        with breaking("rev-parse", TIMEOUT):
            assert_not_tracked(deny, self.repo)

    def test_denylist_inside_the_git_directory_is_accepted(self):
        deny = self.repo / ".git" / "info" / "denylist.txt"
        deny.write_text("db1.example.test\n")
        assert_not_tracked(deny, self.repo)


if __name__ == "__main__":
    unittest.main()
