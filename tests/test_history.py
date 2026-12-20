import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from gitutil import commit, git, init_repo
from infra_opsec import history
from test_cli import run

LEAK = "server = 10.0.0.5\n"


class HistoryCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.repo = self.base / "repo"
        self.repo.mkdir()
        init_repo(self.repo)
        self.root = commit(self.repo, {"README.md": "hello\n"}, "base")

    def scan(self, *extra):
        return run("scan", str(self.repo), "--history", *extra)

    def assert_found(self, text, *extra):
        code, out, err = self.scan(*extra)
        self.assertEqual(code, 1, out + err)
        self.assertIn(text, out)
        return out

    def assert_clean(self, *extra):
        code, out, err = self.scan(*extra)
        self.assertEqual((code, out), (0, ""), err)
        return err

    def side_branch(self, files, message="side"):
        git(self.repo, "checkout", "-q", "-b", "side")
        sha = commit(self.repo, files, message)
        git(self.repo, "checkout", "-q", "main")
        return sha


class HistoryBlobTests(HistoryCase):
    def test_leak_removed_from_head_is_found_with_path_and_commit(self):
        sha = commit(self.repo, {"conf/app.ini": LEAK})
        commit(self.repo, remove=["conf/app.ini"])
        self.assertEqual(run("scan", str(self.repo))[0], 0)
        out = self.assert_found("conf/app.ini:1: private-ip [sha256:")
        self.assertIn(f"commit {sha[:12]}", out)
        self.assertNotIn("10.0.0.5", out)

    def test_clean_history_passes(self):
        err = self.assert_clean()
        self.assertIn("1 commit(s)", err)

    def test_other_branch(self):
        self.side_branch({"a.txt": LEAK})
        self.assert_found("a.txt:1: private-ip")

    def test_lightweight_tag(self):
        self.side_branch({"a.txt": LEAK})
        git(self.repo, "tag", "v1", "side")
        git(self.repo, "branch", "-q", "-D", "side")
        self.assert_found("a.txt:1: private-ip")

    def test_remote_tracking_ref(self):
        self.side_branch({"a.txt": LEAK})
        git(self.repo, "update-ref", "refs/remotes/origin/feature", "side")
        git(self.repo, "branch", "-q", "-D", "side")
        self.assert_found("a.txt:1: private-ip")

    def test_detached_head(self):
        git(self.repo, "checkout", "-q", "--detach")
        commit(self.repo, {"a.txt": LEAK})
        self.assert_found("a.txt:1: private-ip")

    def test_note(self):
        git(self.repo, "notes", "add", "-m", "see host1.lan", self.root)
        self.assert_found("internal-domain")

    def test_stash_only_with_all_refs(self):
        (self.repo / "README.md").write_text(LEAK)
        git(self.repo, "stash", "-q")
        err = self.assert_clean()
        self.assertIn("1 ref(s) not scanned", err)
        self.assert_found("README.md:1: private-ip", "--all-refs")

    def test_content_created_in_a_merge_resolution(self):
        self.side_branch({"f": "side\n"})
        commit(self.repo, {"f": "main\n"})
        with self.assertRaises(Exception):
            git(self.repo, "merge", "-q", "side")
        merge = commit(self.repo, {"f": LEAK}, "merge")
        commit(self.repo, {"f": "clean\n"})
        out = self.assert_found("f:1: private-ip")
        self.assertIn(f"commit {merge[:12]}", out)

    def test_tag_pointing_at_a_blob(self):
        blob = git(self.repo, "hash-object", "-w", "--stdin", stdin=LEAK)
        git(self.repo, "tag", "blobtag", blob)
        out = self.assert_found("private-ip")
        self.assertIn("refs/tags/blobtag", out)

    def test_tag_pointing_at_a_tree(self):
        blob = git(self.repo, "hash-object", "-w", "--stdin", stdin=LEAK)
        tree = git(self.repo, "mktree", stdin=f"100644 blob {blob}\tt.conf\n")
        git(self.repo, "tag", "treetag", tree)
        out = self.assert_found("t.conf:1: private-ip")
        self.assertIn("refs/tags/treetag", out)

    def test_symlink_target(self):
        os.symlink("/home/alice/secrets", self.repo / "link")
        commit(self.repo)
        self.assert_found("link:1: home-path")

    def test_same_blob_at_an_allowed_and_a_refused_path(self):
        allow = ('[[allow]]\nvalue = "10.0.0.5"\npaths = ["docs/**"]\n'
                 'reason = "sample"\n')
        commit(self.repo, {".infra-opsec-allow.toml": allow,
                           "docs/a": LEAK, "src/a": LEAK})
        code, out, err = self.scan()
        self.assertEqual(code, 1, err)
        self.assertIn("src/a:1:", out)
        self.assertNotIn("docs/a", out)
        self.assertIn("2 allowed", err)  # docs/a, and the allowlist's own line

    def test_each_unique_blob_is_detected_once(self):
        commit(self.repo, {"a": LEAK, "b": LEAK, "c/d": LEAK})
        commit(self.repo, {"e": LEAK})
        with mock.patch.object(history, "detect", wraps=history.detect) as spy:
            self.scan()
        texts = [c.args[0] for c in spy.call_args_list]
        self.assertEqual(texts.count(LEAK), 1)

    def test_value_kept_across_versions_is_one_finding_at_the_earliest_commit(self):
        first = commit(self.repo, {"a": LEAK})
        for n in range(3):
            commit(self.repo, {"a": f"{LEAK}# {n}\n"})
        code, out, _ = self.scan()
        self.assertEqual(code, 1)
        self.assertEqual(len(out.splitlines()), 1, out)
        self.assertIn(f"commit {first[:12]}; 4 versions", out)

    def test_replace_ref_does_not_hide_a_leak(self):
        sha = commit(self.repo, {"a": LEAK})
        clean = git(self.repo, "commit-tree", f"{self.root}^{{tree}}", "-p", self.root,
                    "-m", "clean")
        git(self.repo, "replace", sha, clean)
        self.assert_found("a:1: private-ip")

    def test_denylist_value_in_history_and_a_past_denylist_file(self):
        deny = self.base / "deny.txt"
        deny.write_text("db1.example.test\n")
        commit(self.repo, {"deny.txt": "db1.example.test\n"})
        commit(self.repo, remove=["deny.txt"])
        out = self.assert_found("deny.txt:1: denylist", "--denylist", str(deny))
        self.assertNotIn("db1.example.test", out)

    def test_binary_and_oversized_blobs_are_counted(self):
        commit(self.repo, {"bin": b"\0 10.0.0.5", "big": "10.0.0.5\n" + "x" * (2 << 20)})
        err = self.assert_clean()
        self.assertIn("1 binary and 1 oversized", err)


class HistoryMetadataTests(HistoryCase):
    def test_commit_message(self):
        sha = commit(self.repo, message="fix\n\ndeployed on host1.lan")
        out = self.assert_found(f"commit {sha[:12]}: message:3: internal-domain")
        self.assertNotIn("host1.lan", out)

    def test_author_email(self):
        commit(self.repo, GIT_AUTHOR_EMAIL="alice@host1.lan")
        self.assert_found("author-email: internal-domain")

    def test_committer_name(self):
        commit(self.repo, GIT_COMMITTER_NAME="root@printer.local")
        self.assert_found("committer-name: internal-domain")

    def test_repeated_author_email_is_one_finding(self):
        for _ in range(3):
            commit(self.repo, GIT_AUTHOR_EMAIL="alice@host1.lan")
        out = self.assert_found("author-email")
        self.assertEqual(len(out.splitlines()), 1, out)
        self.assertIn("3 occurrences", out)

    def test_annotated_tag_message_and_tagger(self):
        git(self.repo, "tag", "-a", "v1", "-m", "built on host1.lan",
            GIT_COMMITTER_EMAIL="ci@printer.local")
        out = self.assert_found("message:1: internal-domain")
        self.assertIn("tagger-email: internal-domain", out)

    def test_tag_text_embedded_in_a_merge_commit(self):
        # git writes this header when merging a signed tag; built by hand here.
        tree = git(self.repo, "rev-parse", f"{self.root}^{{tree}}")
        who = "A <a@example.test> 0 +0000"
        raw = (f"tree {tree}\nparent {self.root}\nauthor {who}\ncommitter {who}\n"
               f"mergetag object {self.root}\n type commit\n tag v1\n tagger {who}\n"
               " \n built on host1.lan\n\nmerge\n")
        sha = git(self.repo, "hash-object", "-t", "commit", "-w", "--stdin", stdin=raw)
        git(self.repo, "update-ref", "refs/heads/main", sha)
        self.assert_found("mergetag-message:1: internal-domain")

    def test_nested_tag(self):
        git(self.repo, "tag", "-a", "inner", "-m", "on host1.lan")
        git(self.repo, "tag", "-a", "outer", "-m", "wrap", "inner")
        git(self.repo, "tag", "-d", "inner")
        self.assert_found("message:1: internal-domain")

    def test_ref_name_is_found_and_masked(self):
        git(self.repo, "branch", "fix/host1.lan")
        out = self.assert_found("ref refs/heads/fix/[redacted]: internal-domain")
        self.assertNotIn("host1.lan", out)


class HistoryRefusalTests(HistoryCase):
    def assert_error(self, path, message, *extra):
        code, out, err = run("scan", str(path), "--history", *extra)
        self.assertEqual((code, out), (2, ""), err)
        self.assertIn(message, err)

    def test_not_a_repository(self):
        plain = self.base / "plain"
        plain.mkdir()
        self.assert_error(plain, "not a git repository")

    def test_subdirectory(self):
        (self.repo / "sub").mkdir()
        self.assert_error(self.repo / "sub", "repository root")

    def test_bare_repository(self):
        bare = self.base / "bare.git"
        git(self.base, "clone", "-q", "--bare", str(self.repo), str(bare))
        self.assert_error(bare, "bare")

    def test_shallow_clone(self):
        commit(self.repo)
        clone = self.base / "shallow"
        git(self.base, "clone", "-q", "--depth", "1", f"file://{self.repo}", str(clone))
        self.assert_error(clone, "shallow")

    def test_partial_clone(self):
        git(self.repo, "config", "remote.origin.promisor", "true")
        self.assert_error(self.repo, "partial clone")

    def test_grafts(self):
        info = self.repo / ".git" / "info"
        info.mkdir(exist_ok=True)
        (info / "grafts").write_text(f"{self.root}\n")
        self.assert_error(self.repo, "grafts")

    def test_missing_object(self):
        commit(self.repo, {"a": "unique\n"})
        blob = git(self.repo, "rev-parse", "HEAD:a")
        (self.repo / ".git" / "objects" / blob[:2] / blob[2:]).unlink()
        self.assert_error(self.repo, "error:")

    def test_broken_ref(self):
        (self.repo / ".git" / "refs" / "heads" / "broken").write_text("nonsense\n")
        self.assert_error(self.repo, "error:")

    def test_all_refs_needs_history(self):
        code, _, err = run("scan", str(self.repo), "--all-refs")
        self.assertEqual(code, 2)
        self.assertIn("--history", err)

    def test_git_dir_in_the_environment_does_not_redirect_the_scan(self):
        other = self.base / "other"
        shutil.copytree(self.repo, other)
        commit(self.repo, {"a": LEAK})
        with mock.patch.dict(os.environ, {"GIT_DIR": str(other / ".git")}):
            self.assert_found("a:1: private-ip")


if __name__ == "__main__":
    unittest.main()
