import tempfile
import unittest
from pathlib import Path

from infra_opsec.denylist import Denylist
from infra_opsec.scanner import Finding, fingerprint, scan_text, scan_tree


class ScanTextTests(unittest.TestCase):
    def test_generic_findings_carry_line_numbers(self):
        found = scan_text("ok\nip 10.0.0.5\n/home/alice\n", "f.txt")[0]
        self.assertEqual([(f.line, f.kind) for f in found],
                         [(2, "private-ip"), (3, "home-path")])

    def test_denylist_wins_over_generic_on_the_same_span(self):
        found = scan_text("host1.lan", "f.txt", Denylist(["host1.lan"]))[0]
        self.assertEqual([f.kind for f in found], ["denylist"])

    def test_denylist_value_is_found(self):
        deny = Denylist(["DB1.example.test"])
        found = scan_text("connect to db1.example.test", "f.txt", deny)[0]
        self.assertEqual([(f.kind, f.value) for f in found], [("denylist", "db1.example.test")])

    def test_nas_vs_nasal(self):
        deny = Denylist(["nas"])
        self.assertEqual(scan_text("nasal congestion", "f", deny)[0], [])
        self.assertEqual(len(scan_text("mount NAS", "f", deny)[0]), 1)

    def test_repr_does_not_leak_the_value(self):
        finding = scan_text("10.0.0.5", "f.txt")[0][0]
        self.assertNotIn("10.0.0.5", repr(finding))


class FingerprintTests(unittest.TestCase):
    def test_redacted_display_shows_a_fingerprint_not_the_value(self):
        finding = Finding("a.txt", 3, "private-ip", "10.0.0.5")
        out = finding.display(True, b"salt")
        self.assertNotIn("10.0.0.5", out)
        self.assertIn("[sha256:", out)
        self.assertIn("a.txt:3: private-ip", out)

    def test_same_value_same_fingerprint_within_a_run(self):
        a = Finding("a", 1, "private-ip", "10.0.0.5").display(True, b"s")
        b = Finding("b", 9, "private-ip", "10.0.0.5").display(True, b"s")
        self.assertEqual(a.split()[-1], b.split()[-1])

    def test_different_values_and_salts_differ(self):
        self.assertNotEqual(fingerprint("10.0.0.5", b"s"), fingerprint("10.0.0.6", b"s"))
        self.assertNotEqual(fingerprint("10.0.0.5", b"s1"), fingerprint("10.0.0.5", b"s2"))

    def test_case_insensitive_fingerprint(self):
        self.assertEqual(fingerprint("DB1", b"s"), fingerprint("db1", b"s"))

    def test_no_redact_shows_the_value(self):
        out = Finding("a.txt", 3, "private-ip", "10.0.0.5").display(False, b"s")
        self.assertTrue(out.endswith("private-ip 10.0.0.5"))


class ScanTreeTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def write(self, rel, content, mode="w"):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content)
        return path

    def test_leak_is_found(self):
        self.write("src/app.conf", "server = 192.168.255.7:8080\n")
        result = scan_tree(self.root)
        self.assertEqual([(f.path, f.line, f.kind) for f in result.findings],
                         [("src/app.conf", 1, "private-ip")])

    def test_clean_tree_has_no_findings(self):
        self.write("README.md", "Use 203.0.113.5 and db1.example.test, version 1.2.3.4\n")
        result = scan_tree(self.root)
        self.assertEqual(result.findings, [])
        self.assertEqual(result.files_scanned, 1)

    def test_git_directory_is_skipped(self):
        self.write(".git/config", "url = host1.lan\n")
        self.assertEqual(scan_tree(self.root).findings, [])

    def test_git_file_is_skipped_at_any_depth(self):
        # In a worktree or a submodule, ".git" is a file pointing to the git dir.
        line = "gitdir: /home/alice/repo/.git/worktrees/x\n"
        self.write(".git", line)
        self.write("vendor/sub/.git", line)
        self.write("notes.txt", line)
        result = scan_tree(self.root)
        self.assertEqual([(f.path, f.line, f.kind) for f in result.findings],
                         [("notes.txt", 1, "home-path")])
        self.assertEqual(result.files_scanned, 1)

    def test_binary_and_oversized_files_are_skipped_and_counted(self):
        self.write("blob.bin", b"\0\0 10.0.0.5")
        self.write("big.txt", "10.0.0.5\n" + "x" * (2 * 1024 * 1024))
        result = scan_tree(self.root)
        self.assertEqual(result.findings, [])
        self.assertEqual((result.skipped_binary, result.skipped_large), (1, 1))

    def test_symlinks_are_not_followed(self):
        target = self.write("real/leak.txt", "10.0.0.5\n")
        (self.root / "link.txt").symlink_to(target)
        self.assertEqual(len(scan_tree(self.root / "real").findings), 1)
        paths = [f.path for f in scan_tree(self.root).findings]
        self.assertEqual(paths, ["real/leak.txt"])

    def test_denylist_file_inside_the_tree_is_skipped(self):
        deny = self.write("deny.txt", "db1.example.test\n")
        self.write("a.txt", "db1.example.test\n")
        result = scan_tree(self.root, Denylist(["db1.example.test"]), [deny])
        self.assertEqual([f.path for f in result.findings], ["a.txt"])

    def test_invalid_utf8_does_not_crash(self):
        self.write("latin.txt", b"caf\xe9 10.0.0.5\n")
        self.assertEqual(len(scan_tree(self.root).findings), 1)


if __name__ == "__main__":
    unittest.main()
