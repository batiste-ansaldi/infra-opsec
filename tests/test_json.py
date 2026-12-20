"""--format json: exact schema, redaction, empty stdout on error."""
import json
import os
import tempfile
import unittest
from pathlib import Path

from gitutil import commit, git, init_repo
from test_cli import run

TOP = {"schema_version", "tool", "mode", "redacted", "findings", "allowed",
       "warnings", "summary"}
ITEM = {"detector", "fingerprint", "value", "location"}
LOCATION = {"type", "path", "line", "field", "commit", "blob", "object", "ref",
            "occurrences"}
SUMMARY = {"findings", "allowed", "files_scanned", "blobs_scanned", "commits_scanned",
           "skipped_binary", "skipped_large", "skipped_other", "tags_scanned",
           "refs_skipped", "submodules_skipped"}
MODES = {"tree": (), "tracked": ("--tracked",), "history": ("--history",)}
VALUES = ("10.0.0.5", "db1.example.test", "/home/alice", "host1.lan", "192.168.255.7")

ALLOWLIST = """\
[[allow]]
value = "192.168.255.7"
reason = "sample 192.168.255.7 next to db1.example.test"

[[allow]]
value = "10.0.0.9"
paths = ["nothing"]
reason = "stale"
"""


class JsonCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        self.repo = base / "repo"
        self.repo.mkdir()
        init_repo(self.repo)
        self.deny = base / "deny.txt"
        self.deny.write_text("db1.example.test\n")
        self.sha = commit(self.repo, {
            ".infra-opsec-allow.toml": ALLOWLIST,
            "host_vars/db1.example.test.yml": "ip: 10.0.0.5\nhome: /home/alice\n",
            "sample.txt": "192.168.255.7\n",
        }, "see host1.lan")
        git(self.repo, "branch", "host1.lan")

    def scan(self, mode, *extra, code=1):
        got, out, err = run("scan", str(self.repo), "--format", "json",
                            "--denylist", str(self.deny), *MODES[mode], *extra)
        self.assertEqual(got, code, out + err)
        return json.loads(out), out, err

    def assert_schema(self, doc, mode):
        self.assertEqual(set(doc), TOP)
        self.assertEqual(doc["schema_version"], 1)
        self.assertEqual(set(doc["tool"]), {"name", "version"})
        self.assertEqual(doc["tool"]["name"], "infra-opsec")
        self.assertEqual(doc["mode"], mode)
        self.assertEqual(set(doc["summary"]), SUMMARY)
        for item in doc["findings"]:
            self.assertEqual(set(item), ITEM)
            self.assertEqual(set(item["location"]), LOCATION)
        for item in doc["allowed"]:
            self.assertEqual(set(item), ITEM | {"allowed_by"})
            self.assertEqual(set(item["location"]), LOCATION)
            for entry in item["allowed_by"]:
                self.assertEqual(set(entry), {"entry", "reason"})
        self.assertEqual(doc["summary"]["findings"], len(doc["findings"]))


class JsonTests(JsonCase):
    def test_exact_keys_and_no_full_value_in_any_mode(self):
        for mode in MODES:
            for extra in ((), ("--show-allowed",)):
                with self.subTest(mode=mode, extra=extra):
                    doc, out, err = self.scan(mode, *extra)
                    self.assert_schema(doc, mode)
                    self.assertTrue(doc["redacted"])
                    self.assertTrue(doc["findings"])
                    for item in doc["findings"] + doc["allowed"]:
                        self.assertIsNone(item["value"])
                        self.assertRegex(item["fingerprint"], "^[0-9a-f]{8}$")
                    for value in VALUES:
                        self.assertNotIn(value, out + err)

    def test_allowed_only_with_show_allowed(self):
        doc = self.scan("tree")[0]
        self.assertEqual(doc["allowed"], [])
        self.assertGreater(doc["summary"]["allowed"], 0)
        doc = self.scan("tree", "--show-allowed")[0]
        self.assertEqual(len(doc["allowed"]), doc["summary"]["allowed"])
        entry = doc["allowed"][0]["allowed_by"][0]
        self.assertEqual(entry["entry"], 1)
        self.assertIn("[redacted]", entry["reason"])

    def test_value_only_with_no_redact(self):
        doc = self.scan("tree", "--no-redact")[0]
        self.assertFalse(doc["redacted"])
        self.assertIn("10.0.0.5", [f["value"] for f in doc["findings"]])
        self.assertIn("host_vars/db1.example.test.yml",
                      [f["location"]["path"] for f in doc["findings"]])

    def test_history_locations(self):
        doc = self.scan("history")[0]
        by_type = {}
        for item in doc["findings"]:
            by_type.setdefault(item["location"]["type"], []).append(item["location"])
        self.assertEqual(set(by_type), {"blob", "commit", "filename", "ref"})
        blob = next(b for b in by_type["blob"] if b["path"].startswith("host_vars/"))
        self.assertEqual(blob["path"], "host_vars/[redacted].yml")
        self.assertEqual(blob["commit"], self.sha)
        self.assertEqual(len(blob["blob"]), len(self.sha))
        commit_loc = by_type["commit"][0]
        self.assertEqual((commit_loc["object"], commit_loc["field"], commit_loc["line"]),
                         (self.sha, "message", 1))
        self.assertIsNone(commit_loc["path"])
        ref = by_type["ref"][0]
        self.assertEqual((ref["ref"], ref["path"]), ("refs/heads/[redacted]", None))
        summary = doc["summary"]
        self.assertEqual((summary["files_scanned"], summary["commits_scanned"]), (0, 1))
        self.assertGreater(summary["blobs_scanned"], 0)

    def test_tag_ref_and_submodule_counts(self):
        git(self.repo, "tag", "-a", "v1", "-m", "release")
        git(self.repo, "update-ref", "refs/other/x", "HEAD")
        git(self.repo, "update-index", "--add", "--cacheinfo", f"160000,{self.sha},vendor")
        git(self.repo, "commit", "-q", "-m", "submodule")
        (self.repo / "vendor").mkdir()
        summary = self.scan("history")[0]["summary"]
        self.assertEqual((summary["tags_scanned"], summary["refs_skipped"],
                          summary["submodules_skipped"]), (1, 1, 1))
        summary = self.scan("tracked")[0]["summary"]
        self.assertEqual((summary["tags_scanned"], summary["refs_skipped"],
                          summary["submodules_skipped"]), (0, 0, 1))

    def test_warnings_and_skipped_other(self):
        (self.repo / "sample.txt").unlink()
        doc, _, err = self.scan("tracked", "--allow-missing")
        self.assertEqual(doc["summary"]["skipped_other"], 1)
        self.assertIn("sample.txt: tracked file is missing", doc["warnings"])
        self.assertTrue(any("allowed nothing" in w for w in doc["warnings"]))
        for warning in doc["warnings"]:
            self.assertIn(f"warning: {warning}", err)

    def test_clean_run(self):
        for path in ("host_vars/db1.example.test.yml", "sample.txt",
                     ".infra-opsec-allow.toml"):
            (self.repo / path).unlink()
        doc = self.scan("tree", code=0)[0]
        self.assertEqual(doc["findings"], [])

    def test_undecodable_file_name_gives_valid_json(self):
        with open(os.fsencode(self.repo) + b"/caf\xe9-10.0.0.5.txt", "wb"):
            pass
        for extra in ((), ("--no-redact",)):
            out = self.scan("tree", *extra)[1]
            self.assertNotIn("\\udc", out)

    def test_exit_2_leaves_stdout_empty(self):
        self.deny.unlink()
        for mode in MODES:
            code, out, err = run("scan", str(self.repo), "--format", "json",
                                 "--denylist", str(self.deny), *MODES[mode])
            self.assertEqual((code, out), (2, ""), err)

    def test_text_is_the_default(self):
        args = ("scan", str(self.repo), "--fingerprint-salt", "s")
        self.assertEqual(run(*args)[1], run(*args, "--format", "text")[1])
