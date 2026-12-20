"""Run what we ship: the README demo, scripts/ci.sh and the pre-push hook."""
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import gitutil

ROOT = Path(__file__).resolve().parent.parent
LEAK = "address: 10.0.0.5\n"


class ScriptCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        # An "infra-opsec" command that runs the sources under test.
        bin_dir = self.tmp / "bin"
        bin_dir.mkdir()
        shim = bin_dir / "infra-opsec"
        shim.write_text(f"#!/bin/sh\nPYTHONPATH={shlex.quote(str(ROOT))} exec "
                        f"{shlex.quote(sys.executable)} -B -m infra_opsec \"$@\"\n")
        shim.chmod(0o755)
        self.env = dict(gitutil._ENV, PATH=f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
                        TMPDIR=str(self.tmp), PYTHON=sys.executable,
                        PYTHONDONTWRITEBYTECODE="1")
        self.env.pop("INFRA_OPSEC_DENYLIST", None)

    def run_in(self, cwd, *command, **env):
        return subprocess.run(command, cwd=cwd, capture_output=True, text=True,
                              env=dict(self.env, **env), check=False)


class ReadmeDemoTest(ScriptCase):
    def test_tree_scan_is_clean_and_history_scan_finds_the_leak(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        demo = re.search(r"<!-- demo -->\n```sh\n(.*?)```", readme, re.DOTALL).group(1)
        proc = self.run_in(self.tmp, "sh", "-c", demo)
        self.assertEqual(re.findall(r"^exit (\d)$", proc.stdout, re.MULTILINE),
                         ["0", "1"], proc.stderr)
        self.assertIn("denylist [sha256:", proc.stdout)
        for value in ("192.0.2.10", "db01.example.test"):
            self.assertNotIn(value, proc.stdout + proc.stderr)


class CiScriptTest(ScriptCase):
    def setUp(self):
        super().setUp()
        self.repo = self.tmp / "repo"
        shutil.copytree(ROOT / "infra_opsec", self.repo / "infra_opsec",
                        ignore=shutil.ignore_patterns("__pycache__"))
        (self.repo / "scripts").mkdir()
        shutil.copy(ROOT / "scripts/ci.sh", self.repo / "scripts/ci.sh")
        gitutil.init_repo(self.repo)
        gitutil.commit(self.repo)

    def audit(self):
        # Started from elsewhere: the script finds its repository by itself.
        return self.run_in(self.tmp, "sh", str(self.repo / "scripts/ci.sh"), "audit")

    def test_clean_repository_passes(self):
        proc = self.audit()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_leak_in_the_tree_fails(self):
        (self.repo / "notes.txt").write_text(LEAK)
        self.assertEqual(self.audit().returncode, 1)

    def test_leak_removed_from_the_tree_still_fails(self):
        gitutil.commit(self.repo, {"notes.txt": LEAK})
        gitutil.commit(self.repo, remove=["notes.txt"])
        proc = self.audit()
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("private-ip", proc.stdout)

    def test_unknown_mode_is_an_error(self):
        proc = self.run_in(self.tmp, "sh", str(self.repo / "scripts/ci.sh"), "nothing")
        self.assertEqual(proc.returncode, 2)


class PrePushTest(ScriptCase):
    def setUp(self):
        super().setUp()
        self.repo, self.remote = self.tmp / "repo", self.tmp / "remote.git"
        self.repo.mkdir()
        gitutil.init_repo(self.repo)
        gitutil.git(self.tmp, "init", "-q", "--bare", str(self.remote))
        hook = self.repo / ".git/hooks/pre-push"
        hook.parent.mkdir(exist_ok=True)
        shutil.copy(ROOT / "examples/pre-push", hook)
        hook.chmod(0o755)

    def push(self, **env):
        return self.run_in(self.repo, "git", "push", str(self.remote), "main", **env)

    def published(self):
        return gitutil.git(self.remote, "for-each-ref")

    def test_clean_push_passes(self):
        gitutil.commit(self.repo, {"notes.txt": "nothing to see\n"})
        proc = self.push()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("refs/heads/main", self.published())

    def test_leak_in_history_is_refused(self):
        gitutil.commit(self.repo, {"notes.txt": LEAK})
        gitutil.commit(self.repo, remove=["notes.txt"])
        self.assertNotEqual(self.push().returncode, 0)
        self.assertEqual(self.published(), "")

    def test_denylist_from_the_environment(self):
        denylist = self.tmp / "names.txt"
        denylist.write_text("db01.example.test\n")
        gitutil.commit(self.repo, {"notes.txt": "db01.example.test\n"})
        self.assertNotEqual(self.push(INFRA_OPSEC_DENYLIST=str(denylist)).returncode, 0)
        self.assertEqual(self.published(), "")

    def test_unreadable_denylist_blocks_the_push(self):
        gitutil.commit(self.repo, {"notes.txt": "nothing to see\n"})
        proc = self.push(INFRA_OPSEC_DENYLIST=str(self.tmp / "absent.txt"))
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(self.published(), "")


if __name__ == "__main__":
    unittest.main()
