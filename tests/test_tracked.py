"""--tracked: the files git tracks, read from disk."""
import contextlib
import io
import os
import tempfile
import unittest
from pathlib import Path

from gitutil import commit, git, init_repo
from infra_opsec.cli import main
from test_cli import run

LEAK = "server = 10.0.0.5\n"


class TrackedCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.repo = self.base / "repo"
        self.repo.mkdir()
        init_repo(self.repo)
        commit(self.repo, {"README.md": "hello\n", ".gitignore": "ignored/\n"}, "base")

    def write(self, rel, content=LEAK):
        path = self.repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content.encode() if isinstance(content, str) else content)
        return path

    def scan(self, *extra):
        return run("scan", str(self.repo), "--tracked", *extra)


class TrackedTests(TrackedCase):
    def test_untracked_and_ignored_leaks_are_not_read(self):
        self.write("untracked.txt")
        self.write("ignored/secret.txt")
        code, out, err = self.scan()
        self.assertEqual((code, out), (0, ""), err)
        self.assertIn("2 file(s) scanned", err)
        self.assertEqual(run("scan", str(self.repo))[0], 1)

    def test_same_leak_tracked_fails(self):
        self.write("conf/app.ini")
        git(self.repo, "add", "conf/app.ini")
        code, out, _ = self.scan()
        self.assertEqual(code, 1)
        self.assertIn("conf/app.ini:1: private-ip [sha256:", out)
        self.assertNotIn("10.0.0.5", out)

    def test_content_comes_from_disk_not_the_index(self):
        self.write("README.md")
        self.assertEqual(self.scan()[0], 1)

    def test_missing_file_is_reported_and_its_name_still_scanned(self):
        commit(self.repo, {"gone.txt": "ok\n", "keys/10.0.0.5.pub": "ok\n"})
        (self.repo / "gone.txt").unlink()
        (self.repo / "keys/10.0.0.5.pub").unlink()
        code, out, err = self.scan()
        self.assertEqual(code, 1)
        self.assertIn("keys/[redacted].pub: private-ip", out)
        self.assertIn("gone.txt: tracked file is missing", err)
        self.assertIn("keys/[redacted].pub: tracked file is missing", err)
        self.assertNotIn("10.0.0.5", out + err)

    @unittest.skipIf(os.geteuid() == 0, "root reads everything")
    def test_unreadable_file_is_reported(self):
        path = self.write("README.md")
        path.chmod(0)
        self.addCleanup(path.chmod, 0o600)
        code, _, err = self.scan()
        self.assertEqual(code, 0, err)
        self.assertIn("README.md: tracked file is unreadable", err)

    def test_fifo_in_place_of_a_file_is_not_opened(self):
        (self.repo / "README.md").unlink()
        os.mkfifo(self.repo / "README.md")
        self.assertIn("README.md: tracked file is unreadable", self.scan()[2])

    def test_symlink_target_is_scanned_and_not_followed(self):
        os.symlink("/home/alice/notes", self.repo / "link")
        git(self.repo, "add", "link")
        code, out, _ = self.scan()
        self.assertEqual(code, 1)
        self.assertIn("link:1: home-path", out)

    def test_parent_directory_replaced_by_a_link_is_not_followed(self):
        commit(self.repo, {"dir/a.txt": "ok\n"})
        outside = self.base / "outside"
        outside.mkdir()
        (outside / "a.txt").write_text(LEAK)
        (self.repo / "dir/a.txt").unlink()
        (self.repo / "dir").rmdir()
        os.symlink(outside, self.repo / "dir")
        code, out, err = self.scan()
        self.assertEqual((code, out), (0, ""), err)
        self.assertIn("dir/a.txt: tracked file is missing", err)

    def test_submodule_is_not_entered(self):
        sub = self.repo / "vendor"
        sub.mkdir()
        init_repo(sub)
        commit(sub, {"a.txt": LEAK})
        git(self.repo, "add", "vendor")
        code, out, err = self.scan()
        self.assertEqual((code, out), (0, ""), err)
        self.assertIn("1 submodule path(s) not entered", err)

    def test_binary_and_oversized_are_skipped(self):
        self.write("bin.dat", b"\0" + LEAK.encode())
        self.write("big.txt", LEAK * 200_000)
        git(self.repo, "add", "-A")
        code, _, err = self.scan()
        self.assertEqual(code, 0, err)
        self.assertIn("1 binary and 1 oversized skipped", err)

    def test_tracked_denylist_is_refused(self):
        self.write("deny.txt", "db1.example.test\n")
        git(self.repo, "add", "deny.txt")
        code, out, err = self.scan("--denylist", str(self.repo / "deny.txt"))
        self.assertEqual((code, out), (2, ""))
        self.assertIn("tracked by git", err)

    def test_not_a_repository(self):
        plain = self.base / "plain"
        plain.mkdir()
        code, out, err = run("scan", str(plain), "--tracked")
        self.assertEqual((code, out), (2, ""))
        self.assertIn("not a git repository", err)

    def test_subdirectory_is_refused(self):
        (self.repo / "sub").mkdir()
        code, _, err = run("scan", str(self.repo / "sub"), "--tracked")
        self.assertEqual(code, 2)
        self.assertIn("repository root", err)

    def test_bare_repository_is_refused(self):
        git(self.repo, "clone", "-q", "--bare", str(self.repo), str(self.base / "bare"))
        self.assertEqual(run("scan", str(self.base / "bare"), "--tracked")[0], 2)

    def test_corrupt_index_is_an_error(self):
        (self.repo / ".git/index").write_bytes(b"garbage")
        code, out, err = self.scan()
        self.assertEqual((code, out), (2, ""), err)

    def test_exclusive_with_history(self):
        with self.assertRaises(SystemExit) as raised, \
                contextlib.redirect_stderr(io.StringIO()) as err:
            main(["scan", str(self.repo), "--tracked", "--history"])
        self.assertEqual(raised.exception.code, 2)
        self.assertIn("not allowed with", err.getvalue())


class TreeUnreadTests(TrackedCase):
    def test_tree_scan_reports_what_it_cannot_read(self):
        os.mkfifo(self.repo / "pipe")
        code, _, err = run("scan", str(self.repo))
        self.assertEqual(code, 0, err)
        self.assertIn("pipe: file is unreadable", err)
