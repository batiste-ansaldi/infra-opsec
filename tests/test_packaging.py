"""pyproject.toml, the console script name, and the pins in the CI files."""
import contextlib
import io
import re
import tomllib
import unittest
from pathlib import Path
from unittest import mock

from infra_opsec import cli

ROOT = Path(__file__).resolve().parent.parent


class PyprojectTest(unittest.TestCase):
    def setUp(self):
        with open(ROOT / "pyproject.toml", "rb") as fh:
            self.doc = tomllib.load(fh)

    def test_no_runtime_dependency_and_build_only_setuptools(self):
        self.assertEqual(self.doc["project"]["dependencies"], [])
        self.assertEqual(self.doc["build-system"]["requires"], ["setuptools>=77"])

    def test_console_script_and_python_floor(self):
        project = self.doc["project"]
        self.assertEqual(project["scripts"], {"infra-opsec": "infra_opsec.cli:main"})
        self.assertEqual(project["requires-python"], ">=3.11")

    def test_usage_names_the_command_that_was_run(self):
        for argv0, prog in (("/venv/bin/infra-opsec", "infra-opsec"),
                            ("/src/infra_opsec/__main__.py", "infra_opsec")):
            out = io.StringIO()
            with mock.patch("sys.argv", [argv0]), contextlib.redirect_stdout(out), \
                    self.assertRaises(SystemExit):
                cli.main(["--help"])
            self.assertIn(f"usage: {prog} ", out.getvalue())


class PinTest(unittest.TestCase):
    def test_every_action_is_pinned_by_commit_sha(self):
        for name in (".github/workflows/ci.yml", "examples/github-actions-step.yml"):
            text = (ROOT / name).read_text()
            used = re.findall(r"uses:\s*(\S+)", text)
            self.assertTrue(used, name)
            for action in used:
                self.assertRegex(action, r"^[\w./-]+@[0-9a-f]{40}$", name)

    def test_gitleaks_download_is_checked(self):
        text = (ROOT / ".github/workflows/ci.yml").read_text()
        self.assertRegex(text, r"GITLEAKS_SHA256: [0-9a-f]{64}\n")
        self.assertIn("sha256sum -c", text)


if __name__ == "__main__":
    unittest.main()
