import tempfile
import unittest
from pathlib import Path

from gitutil import git, init_repo
from infra_opsec.gitguard import TrackedDenylistError, assert_not_tracked, is_exposed


class GitGuardTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        self.repo = base / "repo"
        self.outside = base / "outside"
        self.repo.mkdir()
        self.outside.mkdir()
        init_repo(self.repo)

    def test_tracked_denylist_is_refused(self):
        deny = self.repo / "hosts.txt"
        deny.write_text("db1.example.test\n")
        git(self.repo, "add", "hosts.txt")
        with self.assertRaises(TrackedDenylistError):
            assert_not_tracked(deny, self.repo)

    def test_tracked_denylist_is_refused_from_a_subdirectory_scan(self):
        (self.repo / "sub").mkdir()
        deny = self.repo / "hosts.txt"
        deny.write_text("db1.example.test\n")
        git(self.repo, "add", "hosts.txt")
        with self.assertRaises(TrackedDenylistError):
            assert_not_tracked(deny, self.repo / "sub")

    def test_tracked_denylist_is_refused_through_a_symlink(self):
        deny = self.repo / "hosts.txt"
        deny.write_text("db1.example.test\n")
        git(self.repo, "add", "hosts.txt")
        link = self.outside / "link.txt"
        link.symlink_to(deny)
        with self.assertRaises(TrackedDenylistError):
            assert_not_tracked(link, self.repo)

    def test_denylist_tracked_in_its_own_repo_is_refused(self):
        other = self.outside / "other"
        other.mkdir()
        init_repo(other)
        deny = other / "list.txt"
        deny.write_text("db1.example.test\n")
        git(other, "add", "list.txt")
        with self.assertRaises(TrackedDenylistError):
            assert_not_tracked(deny, self.repo)

    def test_untracked_denylist_in_repo_is_accepted_but_exposed(self):
        deny = self.repo / "hosts.txt"
        deny.write_text("db1.example.test\n")
        assert_not_tracked(deny, self.repo)
        self.assertTrue(is_exposed(deny, self.repo))

    def test_ignored_denylist_is_not_exposed(self):
        (self.repo / ".gitignore").write_text("*.denylist\n")
        deny = self.repo / "mine.denylist"
        deny.write_text("db1.example.test\n")
        assert_not_tracked(deny, self.repo)
        self.assertFalse(is_exposed(deny, self.repo))

    def test_denylist_outside_the_repo_is_accepted(self):
        deny = self.outside / "hosts.txt"
        deny.write_text("db1.example.test\n")
        assert_not_tracked(deny, self.repo)
        self.assertFalse(is_exposed(deny, self.repo))

    def test_scan_root_that_is_not_a_repo(self):
        deny = self.outside / "hosts.txt"
        deny.write_text("x\n")
        assert_not_tracked(deny, self.outside)


if __name__ == "__main__":
    unittest.main()
