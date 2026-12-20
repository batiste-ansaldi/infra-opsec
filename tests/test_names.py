"""File names are scanned, and only the matching part of a path is masked."""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from gitutil import commit, init_repo
from infra_opsec.denylist import Denylist
from infra_opsec.masking import Masker
from infra_opsec.scanner import scan_tree
from test_cli import PROJECT, run


class NameCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        self.repo = base / "repo"
        self.repo.mkdir()
        self.deny = base / "deny.txt"
        self.deny.write_text("db1.example.test\n")

    def write(self, rel, content="ok\n"):
        path = self.repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content.encode() if isinstance(content, str) else content)

    def scan(self, *extra):
        return run("scan", str(self.repo), "--denylist", str(self.deny), *extra)


class TreeNameTests(NameCase):
    def test_denylisted_file_name_fails_and_is_masked(self):
        self.write("host_vars/db1.example.test.yml")
        code, out, err = self.scan()
        self.assertEqual(code, 1)
        self.assertIn("host_vars/[redacted].yml: denylist [sha256:", out)
        self.assertNotIn("db1.example.test", out + err)

    def test_no_redact_shows_the_path(self):
        self.write("host_vars/db1.example.test.yml")
        self.assertIn("host_vars/db1.example.test.yml", self.scan("--no-redact")[1])

    def test_content_finding_in_a_named_file_is_masked_too(self):
        self.write("host_vars/db1.example.test.yml", "ip: 10.0.0.5\n")
        out = self.scan()[1]
        self.assertIn("host_vars/[redacted].yml:1: private-ip", out)
        self.assertNotIn("db1.example.test", out)

    def test_internal_domain_followed_by_an_extension(self):
        self.write("host_vars/host1.lan.yml")
        out = self.scan()[1]
        self.assertIn("host_vars/[redacted].yml: internal-domain", out)

    def test_private_ip_as_a_name(self):
        self.write("keys/10.0.0.5.pub")
        self.assertIn("keys/[redacted].pub: private-ip", self.scan()[1])

    def test_conventional_local_override_names_pass(self):
        for name in ("settings", "config", "docker-compose", "appsettings"):
            self.write(f"{name}.local.json")
        self.assertEqual(self.scan()[:2], (0, ""))

    def test_directory_name_is_reported_once(self):
        for n in range(3):
            self.write(f"inv/db1.example.test/{n}.txt")
        out = self.scan()[1]
        self.assertEqual(len(out.splitlines()), 1, out)
        self.assertIn("inv/[redacted]: denylist", out)

    def test_names_of_binary_files_and_symlinks(self):
        self.write("host1.lan.bin", b"\0")
        (self.repo / "printer.local").symlink_to("nowhere")
        kinds = [f.path for f in scan_tree(self.repo).findings]
        self.assertEqual(sorted(kinds), ["host1.lan.bin", "printer.local"])

    def test_undecodable_name_does_not_crash_without_redaction(self):
        with open(bytes(self.repo) + b"/bad\xff.txt", "w") as fh:
            fh.write("10.0.0.5\n")
        proc = subprocess.run(
            [sys.executable, "-m", "infra_opsec", "scan", str(self.repo), "--no-redact"],
            cwd=PROJECT, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn("bad?.txt:1: private-ip 10.0.0.5", proc.stdout)

    def test_allowlist_paths_apply_to_names(self):
        self.write(".infra-opsec-allow.toml",
                   '[[allow]]\nvalue = "host1.lan"\npaths = ["docs/**"]\nreason = "x"\n')
        self.write("docs/host1.lan.md")
        self.assertEqual(self.scan()[:2], (0, ""))


class HistoryNameTests(NameCase):
    def test_removed_file_name_is_found_with_its_commit(self):
        init_repo(self.repo)
        sha = commit(self.repo, {"host_vars/db1.example.test.yml": "ok\n"})
        commit(self.repo, remove=["host_vars/db1.example.test.yml"])
        code, out, err = self.scan("--history")
        self.assertEqual(code, 1, err)
        self.assertIn("host_vars/[redacted].yml: denylist", out)
        self.assertIn(f"commit {sha[:12]}", out)
        self.assertNotIn("db1.example.test", out + err)


class MaskerTests(unittest.TestCase):
    def test_masks_only_the_matching_part(self):
        masker = Masker(Denylist(["db1"]))
        self.assertEqual(masker("host_vars/db1.yml"), "host_vars/[redacted].yml")
        self.assertEqual(masker("a/b.txt"), "a/b.txt")

    def test_masks_a_value_found_elsewhere(self):
        masker = Masker(None, ["host1.lan"])
        self.assertEqual(masker("x/HOST1.lan_old/y"), "x/[redacted]_old/y")

    def test_unprintable_characters_are_replaced(self):
        self.assertEqual(Masker(None)("a\nb\udcff"), "a?b?")


if __name__ == "__main__":
    unittest.main()
