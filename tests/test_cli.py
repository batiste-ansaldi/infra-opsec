import contextlib
import io
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from gitutil import git, init_repo
from infra_opsec.cli import main

PROJECT = Path(__file__).resolve().parent.parent


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


class CliTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        self.repo = base / "repo"
        self.repo.mkdir()
        self.deny_dir = base / "private"
        self.deny_dir.mkdir()

    def test_leak_fails_the_run_and_is_redacted(self):
        (self.repo / "a.conf").write_text("host = 10.0.0.5\n")
        code, out, err = run("scan", str(self.repo))
        self.assertEqual(code, 1)
        self.assertIn("a.conf:1: private-ip [sha256:", out)
        self.assertNotIn("10.0.0.5", out + err)

    def test_no_redact_prints_the_value(self):
        (self.repo / "a.conf").write_text("host = 10.0.0.5\n")
        code, out, _ = run("scan", str(self.repo), "--no-redact")
        self.assertEqual(code, 1)
        self.assertIn("10.0.0.5", out)

    def test_fixed_salt_gives_comparable_fingerprints(self):
        (self.repo / "a.conf").write_text("host = 10.0.0.5\n")
        first = run("scan", str(self.repo), "--fingerprint-salt", "s")[1]
        second = run("scan", str(self.repo), "--fingerprint-salt", "s")[1]
        self.assertEqual(first, second)
        self.assertNotEqual(first, run("scan", str(self.repo))[1])

    def test_clean_tree_passes(self):
        (self.repo / "a.conf").write_text("host = db1.example.test\n")
        code, out, _ = run("scan", str(self.repo))
        self.assertEqual((code, out), (0, ""))

    def test_missing_denylist_warns_on_stderr(self):
        (self.repo / "a.conf").write_text("ok\n")
        code, _, err = run("scan", str(self.repo))
        self.assertEqual(code, 0)
        self.assertIn("only the generic detectors", err)

    def test_denylist_leak_fails_and_no_warning(self):
        (self.repo / "a.conf").write_text("ssh db1.example.test\n")
        deny = self.deny_dir / "list.txt"
        deny.write_text("db1.example.test\n")
        code, out, err = run("scan", str(self.repo), "--denylist", str(deny))
        self.assertEqual(code, 1)
        self.assertIn("denylist", out)
        self.assertNotIn("db1.example.test", out + err)
        self.assertNotIn("only the generic detectors", err)

    def test_tracked_denylist_is_refused_and_nothing_is_scanned(self):
        init_repo(self.repo)
        deny = self.repo / "list.txt"
        deny.write_text("db1.example.test\n")
        (self.repo / "a.conf").write_text("host = 10.0.0.5\n")
        git(self.repo, "add", "list.txt")
        code, out, err = run("scan", str(self.repo), "--denylist", str(deny))
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("tracked by git", err)
        self.assertNotIn("db1.example.test", err)

    def test_exposed_untracked_denylist_warns(self):
        init_repo(self.repo)
        deny = self.repo / "list.txt"
        deny.write_text("db1.example.test\n")
        code, out, err = run("scan", str(self.repo), "--denylist", str(deny))
        self.assertEqual((code, out), (0, ""))  # the denylist file is not scanned
        self.assertIn("not ignored", err)

    def test_bad_denylist_is_an_error(self):
        deny = self.deny_dir / "bad.yml"
        deny.write_text("a: &x 1\n")
        code, _, err = run("scan", str(self.repo), "--denylist", str(deny))
        self.assertEqual(code, 2)
        self.assertIn("line 1", err)

    def test_missing_directory_is_an_error(self):
        self.assertEqual(run("scan", str(self.repo / "nope"))[0], 2)

    def test_module_entry_point(self):
        (self.repo / "a.conf").write_text("host = 192.168.255.7\n")
        proc = subprocess.run(
            [sys.executable, "-m", "infra_opsec", "scan", str(self.repo)],
            cwd=PROJECT, capture_output=True, text=True,
        )
        self.assertEqual(proc.returncode, 1)
        self.assertNotIn("192.168.255.7", proc.stdout + proc.stderr)


if __name__ == "__main__":
    unittest.main()
