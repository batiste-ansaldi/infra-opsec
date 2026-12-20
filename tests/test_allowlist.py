import tempfile
import unittest
from pathlib import Path

from gitutil import git, init_repo
from infra_opsec.allowlist import FILENAME, Allowlist, Entry, load_allowlist
from test_cli import PROJECT, run


def entry(value, paths=None, reason="test"):
    lines = ["[[allow]]", f'value = "{value}"']
    if paths:
        lines.append("paths = [%s]" % ", ".join(f'"{p}"' for p in paths))
    if reason is not None:
        lines.append(f'reason = "{reason}"')
    return "\n".join(lines) + "\n"


class AllowlistCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        self.repo = base / "repo"
        self.repo.mkdir()
        self.deny = base / "list.txt"

    def write(self, rel, text):
        path = self.repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def scan(self, *extra):
        return run("scan", str(self.repo), *extra)


class BroadPathTests(AllowlistCase):
    WARNING = "entry 1: paths cover every file"

    def test_double_star_is_warned_about(self):
        for paths in (["**"], ["tests/**", "**"], ["**/*"], ["tests/**", "**/*"]):
            with self.subTest(paths=paths):
                self.write(FILENAME, entry("10.0.0.0/24", paths))
                self.write("a.txt", "10.0.0.5\n")
                code, _, err = self.scan()
                self.assertEqual(code, 0, err)
                self.assertIn(self.WARNING, err)

    def test_narrower_paths_are_not(self):
        self.write(FILENAME, entry("10.0.0.0/24", ["tests/**", "**/*.md"]))
        self.write("a.txt", "10.0.0.5\n")
        code, _, err = self.scan()
        self.assertEqual(code, 1)
        self.assertNotIn("cover every file", err)


class AllowTests(AllowlistCase):
    def test_allowed_range_in_an_allowed_path_passes_and_is_counted(self):
        self.write(FILENAME, entry("10.0.0.0/24", ["tests/**"]))
        self.write("tests/deep/a.py", "host = 10.0.0.5\n")
        code, out, err = self.scan()
        self.assertEqual((code, out), (0, ""))
        # the fixture plus the entry's own declaration
        self.assertIn(f"2 allowed by {FILENAME}", err)
        self.assertNotIn("stale", err)

    def test_same_value_elsewhere_fails(self):
        self.write(FILENAME, entry("10.0.0.0/24", ["tests/**"]))
        self.write("tests/a.py", "10.0.0.5\n")
        self.write("src/a.py", "10.0.0.5\n")
        code, out, _ = self.scan()
        self.assertEqual(code, 1)
        self.assertIn("src/a.py:1: private-ip", out)
        self.assertNotIn("tests/a.py", out)

    def test_value_outside_the_range_fails(self):
        self.write(FILENAME, entry("10.0.0.0/24"))
        self.write("a.txt", "192.168.255.7\n")
        self.assertEqual(self.scan()[0], 1)

    def test_exact_value_ignores_case_and_entry_without_paths_is_global(self):
        self.write(FILENAME, entry("host1.lan"))
        self.write("any/where.txt", "HOST1.LAN\n")
        self.assertEqual(self.scan()[0], 0)

    def test_denylist_value_stays_a_finding_even_if_listed(self):
        self.write(FILENAME, entry("host1.lan") + entry("10.0.0.0/24"))
        # "gw-<ip>" is seen by the generic detector only, not the denylist regex.
        self.write("a.txt", "host1.lan\n10.0.0.5\ngw-10.0.0.5\n")
        self.deny.write_text("host1.lan\n10.0.0.5\n")
        code, out, _ = self.scan("--denylist", str(self.deny))
        self.assertEqual(code, 1)
        self.assertIn("a.txt:1: denylist", out)
        self.assertIn("a.txt:2: denylist", out)
        self.assertIn("a.txt:3: private-ip", out)

    def test_denylist_value_in_the_allowlist_file_is_reported(self):
        self.write(FILENAME, entry("host1.lan"))
        self.deny.write_text("host1.lan\n")
        code, out, _ = self.scan("--denylist", str(self.deny))
        self.assertEqual(code, 1)
        self.assertIn(f"{FILENAME}:2: denylist", out)

    def test_only_value_lines_of_the_allowlist_file_are_excepted(self):
        self.write(FILENAME, "# 10.0.0.5\n" + entry("10.0.0.0/24", ["tests/**"], reason="10.0.0.9"))
        code, out, _ = self.scan()
        self.assertEqual(code, 1)
        self.assertIn(f"{FILENAME}:1: private-ip", out)
        self.assertIn(f"{FILENAME}:5: private-ip", out)
        self.assertNotIn(f"{FILENAME}:3:", out)


class StaleTests(AllowlistCase):
    def test_stale_entry_warns_without_printing_the_value(self):
        self.write(FILENAME, entry("host1.lan"))
        code, _, err = self.scan()
        self.assertEqual(code, 0)  # declaring itself does not count as a use
        self.assertIn("entry 1 allowed nothing", err)
        self.assertNotIn("host1.lan", err)
        self.assertIn("(host1.lan)", self.scan("--no-redact")[2])


class UnscopedWarningTests(AllowlistCase):
    def test_entry_without_paths_warns_but_does_not_fail(self):
        self.write(FILENAME, entry("host1.lan", ["docs/**"]) + entry("10.0.0.0/24"))
        self.write("a.txt", "10.0.0.5\n")
        code, _, err = self.scan()
        self.assertEqual(code, 0)
        self.assertIn("entry 2: entry applies to the whole repository", err)
        self.assertNotIn("entry 1: entry applies", err)


class ShowAllowedTests(AllowlistCase):
    def setUp(self):
        super().setUp()
        self.write(FILENAME, entry("10.0.0.0/24", ["tests/**", FILENAME],
                                   reason="lab 10.0.0.5 and nas sample"))
        self.write("tests/a.py", "x\n10.0.0.5\n")

    def test_lists_location_detector_fingerprint_and_reason(self):
        code, out, _ = self.scan("--show-allowed", "--fingerprint-salt", "s")
        self.assertEqual(code, 0)
        self.assertRegex(out, r"allowed: tests/a\.py:2: private-ip \[sha256:[0-9a-f]{8}\] "
                              r"entry 1: lab \[redacted\] and nas sample")
        self.assertIn(f"allowed: {FILENAME}:2: private-ip", out)
        self.assertNotIn("10.0.0.", out)

    def test_nothing_is_listed_without_the_flag(self):
        self.assertEqual(self.scan()[1], "")

    def test_denylist_values_in_a_reason_are_masked(self):
        self.deny.write_text("nas\n")
        out = self.scan("--show-allowed", "--denylist", str(self.deny))[1]
        self.assertIn("and [redacted] sample", out)

    def test_no_redact_prints_value_and_reason_in_full(self):
        out = self.scan("--show-allowed", "--no-redact")[1]
        self.assertIn("private-ip 10.0.0.5 entry 1: lab 10.0.0.5 and nas sample", out)

    def test_a_leak_still_fails_and_is_not_listed_as_allowed(self):
        self.write("src/a.py", "10.0.0.5\n")
        code, out, _ = self.scan("--show-allowed")
        self.assertEqual(code, 1)
        self.assertNotIn("allowed: src/a.py", out)


class ConfigErrorTests(AllowlistCase):
    def assertConfigError(self, content, expected):
        self.write(FILENAME, content)
        code, out, err = self.scan()
        self.assertEqual((code, out), (2, ""))
        self.assertIn(expected, err)
        self.assertNotIn("host1.lan", err)

    def test_missing_or_blank_reason(self):
        for reason in (None, "", "  "):
            with self.subTest(reason=reason):
                self.assertConfigError(entry("host1.lan", reason=reason), "missing 'reason'")

    def test_other_invalid_configurations(self):
        cases = {
            '[[allow]]\nreason = "r"\n': "missing 'value'",
            entry("host1.lan") + 'path = ["a"]\n': "unknown key",
            entry("host1.lan") + "paths = []\n": "'paths'",
            entry("host1.lan") + 'paths = "tests/**"\n': "'paths'",
            entry("10.0.0.5/24"): "invalid CIDR",
            '[other]\nx = 1\n': "only [[allow]]",
            '["host1.lan"]\n["host1.lan"]\n': "invalid TOML (at line 2",
        }
        for content, expected in cases.items():
            with self.subTest(expected=expected):
                self.assertConfigError(content, expected)

    def test_symlinked_allowlist_is_refused(self):
        self.deny.write_text(entry("host1.lan"))
        (self.repo / FILENAME).symlink_to(self.deny)
        self.assertEqual(self.scan()[0], 2)


class GlobTests(unittest.TestCase):
    def test_segments(self):
        cases = [("tests/**", "tests/a/b.py", True), ("tests/**", "src/tests/a.py", False),
                 ("tests/*", "tests/a/b.py", False), ("**/a.py", "a.py", True),
                 ("**/a.py", "x/y/a.py", True), ("AGENTS.md", "docs/AGENTS.md", False),
                 ("a?.txt", "ab.txt", True), ("a.txt", "abtxt", False)]
        for pattern, path, expected in cases:
            with self.subTest(pattern=pattern, path=path):
                e = Entry(1, {"value": "x", "paths": [pattern], "reason": "r"})
                self.assertEqual(e.matches_path(path), expected)

    def test_no_file_means_nothing_is_allowed(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(load_allowlist(tmp).entries, [])
        self.assertFalse(Allowlist().allows("a", "host1.lan", "host1.lan"))


class RepositoryTests(unittest.TestCase):
    def test_allowlist_is_not_ignored_by_git(self):
        with tempfile.TemporaryDirectory() as tmp:
            init_repo(tmp)
            (Path(tmp) / ".gitignore").write_text((PROJECT / ".gitignore").read_text())
            (Path(tmp) / FILENAME).write_text("")
            git(tmp, "add", FILENAME)  # fails if the file is ignored

    def test_self_audit_is_clean(self):
        code, out, err = run("scan", str(PROJECT))
        self.assertEqual((code, out), (0, ""), err)
        self.assertNotIn("stale", err)


if __name__ == "__main__":
    unittest.main()
