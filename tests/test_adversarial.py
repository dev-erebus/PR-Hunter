#!/usr/bin/env python3
"""56-scenario adversarial test suite for PR-Hunter v2 scripts.

100% offline, zero external dependencies, using unittest,
tempfile.TemporaryDirectory, and unittest.mock.
"""
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS_DIR = os.path.join(REPO_ROOT, "skills", "pr-hunter", "scripts")
sys.path.insert(0, SCRIPTS_DIR)

import checkpoint
import ci_triage
import context_slice
import cost_ledger
import doctor
import gate0_recon
import host_check
import model_router
import pre_pr_audit

PYTHON = sys.executable


def _init_git_repo(repo_dir):
    subprocess.run(["git", "init", "-b", "main"], cwd=repo_dir, capture_output=True, check=True)
    subprocess.run(
        ["git", "config", "user.email", "adv@example.com"],
        cwd=repo_dir,
        capture_output=True,
        check=True,
    )
    subprocess.run(
        ["git", "config", "user.name", "Adversary"],
        cwd=repo_dir,
        capture_output=True,
        check=True,
    )
    subprocess.run(
        ["git", "config", "core.autocrlf", "false"],
        cwd=repo_dir,
        capture_output=True,
        check=True,
    )


def _commit_files(repo_dir, files_dict, message="clean commit"):
    for rel, content in files_dict.items():
        path = os.path.join(repo_dir, rel)
        parent = os.path.dirname(path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        if isinstance(content, bytes):
            with open(path, "wb") as f:
                f.write(content)
        else:
            with open(path, "w", encoding="utf-8", newline="\n") as f:
                f.write(content)
    subprocess.run(["git", "add", "."], cwd=repo_dir, capture_output=True, check=True)
    subprocess.run(
        ["git", "commit", "-m", message],
        cwd=repo_dir,
        capture_output=True,
        check=True,
    )


def _run_audit_cli(args):
    return subprocess.run(
        [PYTHON, "-B", os.path.join(SCRIPTS_DIR, "pre_pr_audit.py")] + args,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )


class TestPrePrAuditAdversarial(unittest.TestCase):
    """Scenarios 1-12 and 25, 27-32 targeting pre_pr_audit.py."""

    def test_01_explicit_invalid_base_fails_closed(self):
        with tempfile.TemporaryDirectory() as repo:
            _init_git_repo(repo)
            _commit_files(repo, {"app.py": "def ok():\n    return 1\n"})
            res = _run_audit_cli(["--repo", repo, "--base", "nonexistent_ref_xyz", "--json"])
            self.assertEqual(res.returncode, 2)
            data = json.loads(res.stdout)
            self.assertNotEqual(data.get("verdict"), "PASS")
            self.assertFalse(data.get("pass"))

    def test_02_non_git_directory_fails_closed(self):
        with tempfile.TemporaryDirectory() as plain_dir:
            res = _run_audit_cli(["--repo", plain_dir, "--json"])
            self.assertEqual(res.returncode, 2)
            self.assertNotIn("Traceback", res.stderr)
            self.assertNotIn("Traceback", res.stdout)
            data = json.loads(res.stdout)
            self.assertFalse(data.get("pass"))

    def test_03_single_commit_repo_clean_passes(self):
        with tempfile.TemporaryDirectory() as repo:
            _init_git_repo(repo)
            _commit_files(
                repo,
                {
                    "app.py": "def add(a, b):\n    return a + b\n",
                    "test_app.py": "assert 1 + 1 == 2\n",
                },
                message="feat: initial clean implementation",
            )
            res = _run_audit_cli(["--repo", repo, "--json"])
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            data = json.loads(res.stdout)
            self.assertEqual(data["verdict"], "PASS")
            self.assertTrue(data["whitespace_clean"])
            self.assertEqual(data["slop_hits"], 0)
            self.assertEqual(len(data["changed_files"]), 2)

    def test_04_single_commit_trailing_whitespace_fails(self):
        with tempfile.TemporaryDirectory() as repo:
            _init_git_repo(repo)
            _commit_files(repo, {"app.py": "x = 1   \n"})
            res = _run_audit_cli(["--repo", repo, "--json"])
            self.assertEqual(res.returncode, 1)
            data = json.loads(res.stdout)
            self.assertFalse(data["whitespace_clean"])
            self.assertEqual(data["verdict"], "FAIL")

    def test_05_single_commit_todo_slop_fails(self):
        with tempfile.TemporaryDirectory() as repo:
            _init_git_repo(repo)
            _commit_files(repo, {"app.py": "x = 1  # TODO remove later\n"})
            res = _run_audit_cli(["--repo", repo, "--json"])
            self.assertEqual(res.returncode, 1)
            data = json.loads(res.stdout)
            self.assertGreaterEqual(data["slop_hits"], 1)
            self.assertEqual(data["verdict"], "FAIL")

    def test_06_merge_conflict_markers_fail(self):
        with tempfile.TemporaryDirectory() as repo:
            _init_git_repo(repo)
            _commit_files(repo, {"app.py": "x = 1\n"}, message="base")
            subprocess.run(["git", "checkout", "-b", "feat"], cwd=repo, capture_output=True, check=True)
            _commit_files(
                repo,
                {
                    "app.py": (
                        "<<<<<<< HEAD\n"
                        "x = 1\n"
                        "=======\n"
                        "x = 2\n"
                        ">>>>>>> feature\n"
                    )
                },
                message="add conflicted code",
            )
            res = _run_audit_cli(["--repo", repo, "--json"])
            self.assertEqual(res.returncode, 1)
            data = json.loads(res.stdout)
            self.assertFalse(data["whitespace_clean"])

    def test_07_smart_punctuation_code_fails_markdown_passes(self):
        with tempfile.TemporaryDirectory() as repo_code:
            _init_git_repo(repo_code)
            _commit_files(
                repo_code,
                {
                    "a.py": "msg = \u201chello\u201d\n",
                    "b.cpp": "// \u2018note\u2019 \u2014 detail\nint x = 0;\n",
                },
            )
            res = _run_audit_cli(["--repo", repo_code, "--json"])
            self.assertEqual(res.returncode, 1)
            data = json.loads(res.stdout)
            self.assertGreaterEqual(data["slop_hits"], 2)

        with tempfile.TemporaryDirectory() as repo_md:
            _init_git_repo(repo_md)
            _commit_files(
                repo_md,
                {"README.md": "Use \u2018smart\u2019 \u201cquotes\u201d \u2014 fine in docs.\n"},
            )
            res = _run_audit_cli(["--repo", repo_md, "--json"])
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            data = json.loads(res.stdout)
            self.assertEqual(data["verdict"], "PASS")

    def test_08_all_slop_patterns_detected(self):
        with tempfile.TemporaryDirectory() as repo:
            _init_git_repo(repo)
            _commit_files(
                repo,
                {
                    "slop.py": (
                        "# TODO\n"
                        "# FIXME\n"
                        "# XXX\n"
                        "# HACK\n"
                        "breakpoint()\n"
                        "pdb.set_trace()\n"
                    ),
                    "slop.cpp": (
                        "DEBUG_PRINT(\"hi\");\n"
                        "printf(\"%d\", 1);\n"
                        "std::cout << 1;\n"
                        "std::cerr << 2;\n"
                    ),
                    "slop.js": "console.log('dbg');\n",
                },
            )
            res = _run_audit_cli(["--repo", repo, "--json"])
            self.assertEqual(res.returncode, 1)
            data = json.loads(res.stdout)
            found = {item["pattern"] for item in data["slop_scan"]}
            expected = {
                "TODO",
                "FIXME",
                "XXX",
                "HACK",
                "DEBUG_PRINT",
                "printf(",
                "std::cout",
                "std::cerr",
                "console.log(",
                "breakpoint()",
                "pdb.set_trace(",
            }
            self.assertTrue(expected.issubset(found), "Missing: {}".format(expected - found))

    def test_09_wip_slop_commit_messages_fail(self):
        for msg in ("wip: work", "fixup! base", "squash! base", "tmp change", "oops missed"):
            with self.subTest(msg=msg):
                with tempfile.TemporaryDirectory() as repo:
                    _init_git_repo(repo)
                    _commit_files(repo, {"a.py": "x = 1\n"}, message="base")
                    subprocess.run(["git", "checkout", "-b", "feat"], cwd=repo, capture_output=True, check=True)
                    _commit_files(repo, {"b.py": "y = 2\n"}, message=msg)
                    res = _run_audit_cli(["--repo", repo, "--json"])
                    self.assertEqual(res.returncode, 1)
                    data = json.loads(res.stdout)
                    self.assertGreaterEqual(len(data["wip_commits"]), 1)

    def test_10_dirty_working_tree_fails(self):
        with tempfile.TemporaryDirectory() as repo:
            _init_git_repo(repo)
            _commit_files(repo, {"a.py": "x = 1\n"}, message="base")
            untracked = os.path.join(repo, "untracked.py")
            with open(untracked, "w", encoding="utf-8", newline="\n") as f:
                f.write("z = 3\n")
            res1 = _run_audit_cli(["--repo", repo, "--json"])
            self.assertEqual(res1.returncode, 1)
            self.assertFalse(json.loads(res1.stdout)["working_tree_clean"])

            os.remove(untracked)
            with open(os.path.join(repo, "a.py"), "w", encoding="utf-8", newline="\n") as f:
                f.write("x = 2\n")
            res2 = _run_audit_cli(["--repo", repo, "--json"])
            self.assertEqual(res2.returncode, 1)
            self.assertFalse(json.loads(res2.stdout)["working_tree_clean"])

    def test_11_non_utf8_raw_bytes_no_crash(self):
        with tempfile.TemporaryDirectory() as repo:
            _init_git_repo(repo)
            _commit_files(
                repo,
                {"binary_comment.py": b"def ok():\n    # \xff\xfe\x81\x9d\n    return 1\n"},
            )
            res = _run_audit_cli(["--repo", repo, "--json"])
            self.assertIn(res.returncode, (0, 1), res.stderr)
            self.assertNotIn("UnicodeDecodeError", res.stderr)
            data = json.loads(res.stdout)
            self.assertIn("verdict", data)

    def test_12_upstream_clash_remote_branch_and_call_sites(self):
        with tempfile.TemporaryDirectory() as repo:
            _init_git_repo(repo)
            _commit_files(repo, {"src/core.cpp": "int f() { return 0; }\n"})

            def mock_gh_api(endpoint):
                if endpoint.endswith("/pulls?state=open&per_page=30"):
                    return [{"number": 77, "title": "Competing PR"}]
                if endpoint.endswith("/pulls/77/files?per_page=100"):
                    return [{"filename": "src/core.cpp"}]
                if "/git/ref/heads/" in endpoint:
                    return {"object": {"sha": "0" * 40}}
                return {}

            with patch.object(pre_pr_audit, "_gh_api", side_effect=mock_gh_api), patch.object(
                sys,
                "argv",
                [
                    "pre_pr_audit.py",
                    "--repo",
                    repo,
                    "--upstream-repo",
                    "org/proj",
                    "--remote-branch",
                    "feat",
                    "--json",
                ],
            ):
                buf = io.StringIO()
                with redirect_stdout(buf), self.assertRaises(SystemExit) as cm:
                    pre_pr_audit.main()
                self.assertEqual(cm.exception.code, 1)
                data = json.loads(buf.getvalue())
                self.assertTrue(len(data["clashes"]) >= 1)
                self.assertFalse(data["remote_parity"]["matched"])

        sample_diff = (
            "+++ b/mixed.txt\n"
            "+Optimizer::Foo(ctx);\n"
            "+def bar(x, y):\n"
            "+pub fn baz(v: usize) -> bool {\n"
            "+if (ok) { for (int i = 0; i < 3; i++) { while (run) { return helper(); } } }\n"
        )
        targets = pre_pr_audit.extract_call_site_targets(sample_diff)
        self.assertIn("Optimizer::Foo", targets)
        self.assertIn("bar", targets)
        self.assertIn("baz", targets)
        for kw in ("if", "for", "while", "return"):
            self.assertNotIn(kw, targets)

    def test_25_multi_commit_main_zero_ahead_passes(self):
        """25. Multi-commit repo on main with 0 ahead resolves main (never HEAD~1)."""
        with tempfile.TemporaryDirectory() as repo:
            _init_git_repo(repo)
            _commit_files(repo, {"a.py": "x = 1\n"}, message="init")
            # Second commit on main has TODO; if _resolve_base wrongly used HEAD~1 it would fail.
            _commit_files(repo, {"legacy.py": "y = 2  # TODO merged earlier\n"}, message="second")
            res = _run_audit_cli(["--repo", repo, "--json"])
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            data = json.loads(res.stdout)
            self.assertEqual(data["base"], "main")
            self.assertEqual(data["commits_ahead"], [])
            self.assertEqual(data["verdict"], "PASS")

    def test_27_invalid_slugs_rejected_across_scripts(self):
        """27. Path traversal / malformed owner/repo slugs fail closed with exit 2."""
        bad_slugs = ["../etc/passwd", "owner/repo?foo=1", "noslash"]
        with tempfile.TemporaryDirectory() as repo:
            _init_git_repo(repo)
            _commit_files(repo, {"a.py": "x = 1\n"})
            for bad in bad_slugs:
                with self.subTest(script="pre_pr_audit", slug=bad):
                    res = _run_audit_cli(["--repo", repo, "--upstream-repo", bad, "--json"])
                    self.assertEqual(res.returncode, 2)

        for bad in bad_slugs:
            with self.subTest(script="gate0_recon", slug=bad):
                res = subprocess.run(
                    [PYTHON, "-B", os.path.join(SCRIPTS_DIR, "gate0_recon.py"), "--repo", bad, "--json"],
                    capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30,
                )
                self.assertEqual(res.returncode, 2)
            with self.subTest(script="ci_triage", slug=bad):
                res = subprocess.run(
                    [PYTHON, "-B", os.path.join(SCRIPTS_DIR, "ci_triage.py"), "--repo", bad, "--run-id", "1", "--json"],
                    capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30,
                )
                self.assertEqual(res.returncode, 2)

    def test_28_secret_leaks_and_dotenv_handling(self):
        """28. Real secrets & .env hard-fail; .env.example allowed."""
        fake_ghp = "ghp_" + ("A1b2C3d4E5" * 3)
        fake_akia = "AKIA" + ("1234ABCD" * 2)
        fake_pem = "-----BEGIN RSA " + "PRIVATE KEY-----"

        with tempfile.TemporaryDirectory() as repo:
            _init_git_repo(repo)
            _commit_files(
                repo,
                {
                    "secrets.py": (
                        "TOKEN = '{}'\n"
                        "AWS = '{}'\n"
                        "KEY = '{}'\n"
                    ).format(fake_ghp, fake_akia, fake_pem),
                    ".env": "SECRET=123\n",
                },
            )
            res = _run_audit_cli(["--repo", repo, "--json"])
            self.assertEqual(res.returncode, 1)
            data = json.loads(res.stdout)
            patterns = {h["pattern"] for h in data["security_hits"]}
            self.assertIn("github_pat", patterns)
            self.assertIn("aws_access_key", patterns)
            self.assertIn("private_key_block", patterns)
            self.assertIn("dotenv_file", patterns)

        with tempfile.TemporaryDirectory() as repo_ok:
            _init_git_repo(repo_ok)
            _commit_files(repo_ok, {".env.example": "API_KEY=your_key_here\n"})
            res = _run_audit_cli(["--repo", repo_ok, "--json"])
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertEqual(json.loads(res.stdout)["security_hits"], [])

    def test_29_hardcoded_local_paths_fail_home_tilde_md_passes(self):
        """29. Hardcoded user home paths fail in code; ~/.pr-hunter/logs/ passes in .md."""
        win_path = "C:" + "\\Users\\devuser\\secret.txt"
        nix_path = "/home/" + "devuser/foo.py"

        with tempfile.TemporaryDirectory() as repo:
            _init_git_repo(repo)
            _commit_files(
                repo,
                {
                    "cfg.py": "P1 = '{}'\nP2 = r'{}'\n".format(nix_path, win_path),
                },
            )
            res = _run_audit_cli(["--repo", repo, "--json"])
            self.assertEqual(res.returncode, 1)
            data = json.loads(res.stdout)
            patterns = {h["pattern"] for h in data["security_hits"]}
            self.assertIn("hardcoded_linux_home", patterns)
            self.assertIn("hardcoded_windows_home", patterns)

        with tempfile.TemporaryDirectory() as repo_md:
            _init_git_repo(repo_md)
            _commit_files(
                repo_md,
                {"GUIDE.md": "Logs live in `~/.pr-hunter/logs/<owner>-<repo>-<issue>/`.\n"},
            )
            res = _run_audit_cli(["--repo", repo_md, "--json"])
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertEqual(json.loads(res.stdout)["security_hits"], [])

    def test_30_leaked_external_log_inside_repo_fails(self):
        """30. Leaked COMMAND_LOG.md (untracked or committed) hard-fails."""
        with tempfile.TemporaryDirectory() as repo:
            _init_git_repo(repo)
            _commit_files(repo, {"app.py": "x = 1\n"}, message="base")
            # Untracked
            with open(os.path.join(repo, "COMMAND_LOG.md"), "w", encoding="utf-8", newline="\n") as f:
                f.write("# log\n")
            res1 = _run_audit_cli(["--repo", repo, "--json"])
            self.assertEqual(res1.returncode, 1)
            patterns1 = {h["pattern"] for h in json.loads(res1.stdout)["hygiene_hits"]}
            self.assertIn("external_log_leak", patterns1)

            # Committed on branch
            subprocess.run(["git", "checkout", "-b", "feat"], cwd=repo, capture_output=True, check=True)
            subprocess.run(["git", "add", "."], cwd=repo, capture_output=True, check=True)
            subprocess.run(["git", "commit", "-m", "oops log"], cwd=repo, capture_output=True, check=True)
            res2 = _run_audit_cli(["--repo", repo, "--json"])
            self.assertEqual(res2.returncode, 1)
            patterns2 = {h["pattern"] for h in json.loads(res2.stdout)["hygiene_hits"]}
            self.assertIn("external_log_leak", patterns2)

    def test_31_binary_and_obsidian_artifacts_fail(self):
        """31. Binary extensions (.so, .exe) and .obsidian/ artifacts hard-fail."""
        with tempfile.TemporaryDirectory() as repo:
            _init_git_repo(repo)
            _commit_files(
                repo,
                {
                    "libfoo.so": b"\x7fELF\x00\x01",
                    "tool.exe": b"MZ\x90\x00",
                    ".obsidian/app.json": "{}\n",
                },
            )
            res = _run_audit_cli(["--repo", repo, "--json"])
            self.assertEqual(res.returncode, 1)
            data = json.loads(res.stdout)
            patterns = {h["pattern"] for h in data["hygiene_hits"]}
            self.assertIn("binary_artifact", patterns)
            self.assertIn("obsidian_vault_artifact", patterns)

    def test_32_crlf_bom_hard_fail_and_non_blocking_warnings(self):
        """32. CRLF & UTF-8 BOM hard-fail; blast-radius/manifest/narrator emit warnings."""
        with tempfile.TemporaryDirectory() as repo_hyg:
            _init_git_repo(repo_hyg)
            _commit_files(
                repo_hyg,
                {
                    "crlf.py": b"x = 1\r\ny = 2\r\n",
                    "bom.py": b"\xef\xbb\xbfz = 3\n",
                },
            )
            res = _run_audit_cli(["--repo", repo_hyg, "--json"])
            self.assertEqual(res.returncode, 1)
            data = json.loads(res.stdout)
            patterns = {h["pattern"] for h in data["hygiene_hits"]}
            self.assertIn("crlf", patterns)
            self.assertIn("utf8_bom", patterns)

        # Clean commit with >500 lines, manifest edit, and AI narrator comment -> PASS with warnings
        with tempfile.TemporaryDirectory() as repo_warn:
            _init_git_repo(repo_warn)
            big_py = "# Added to fix edge case\n" + "".join(
                "val_{} = {}\n".format(i, i) for i in range(510)
            )
            _commit_files(
                repo_warn,
                {
                    "src/big.py": big_py,
                    "package.json": "{\"name\": \"demo\"}\n",
                },
            )
            res = _run_audit_cli(["--repo", repo_warn, "--json"])
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            data = json.loads(res.stdout)
            self.assertEqual(data["verdict"], "PASS")
            joined = "\n".join(data["warnings"])
            self.assertIn("AI narrator comment", joined)
            self.assertIn("Large blast radius", joined)
            self.assertIn("Dependency/build manifest modified", joined)
            self.assertIn("without corresponding test file", joined)


class TestGate0ReconAdversarial(unittest.TestCase):
    """Scenarios 13-17 targeting gate0_recon.py."""

    def _run_main_with_mock(self, cli_args, mock_run_fn):
        with patch.object(gate0_recon, "_run", side_effect=mock_run_fn), patch.object(
            sys, "argv", ["gate0_recon.py"] + cli_args
        ):
            buf = io.StringIO()
            with redirect_stdout(buf), self.assertRaises(SystemExit) as cm:
                gate0_recon.main()
            return cm.exception.code, json.loads(buf.getvalue())

    def test_13_closed_issue_contested(self):
        def mock_run(cmd):
            ep = cmd[2]
            if "/contents/" in ep:
                return 1, "", "HTTP 404 Not Found"
            if "/issues/10" in ep:
                return 0, json.dumps({"number": 10, "title": "Old", "state": "closed", "labels": []}), ""
            if ep.startswith("search/issues"):
                return 0, json.dumps({"items": []}), ""
            return 1, "", "HTTP 404"

        code, data = self._run_main_with_mock(["org", "proj", "--issue", "10", "--json"], mock_run)
        self.assertEqual(code, 1)
        self.assertTrue(data["contested"])

    def test_14_open_issue_with_open_mentioning_pr_contested(self):
        def mock_run(cmd):
            ep = cmd[2]
            if "/contents/" in ep:
                return 0, json.dumps({"name": "CONTRIBUTING.md"}), ""
            if "/issues/11" in ep:
                return 0, json.dumps({"number": 11, "title": "Bug", "state": "open", "labels": []}), ""
            if ep.startswith("search/issues"):
                return 0, json.dumps({"items": [{"number": 55, "title": "Fix #11", "state": "open"}]}), ""
            return 1, "", "HTTP 404"

        code, data = self._run_main_with_mock(["org", "proj", "--issue", "11", "--json"], mock_run)
        self.assertEqual(code, 1)
        self.assertTrue(data["contested"])

    def test_15_open_issue_only_closed_mentioning_prs_clear(self):
        def mock_run(cmd):
            ep = cmd[2]
            if "/contents/" in ep:
                return 1, "", "404 Not Found"
            if "/issues/12" in ep:
                return 0, json.dumps({"number": 12, "title": "Open", "state": "open", "labels": []}), ""
            if ep.startswith("search/issues"):
                return 0, json.dumps({"items": [{"number": 50, "title": "Stale fix", "state": "closed"}]}), ""
            if "/pulls?state=open" in ep:
                return 0, json.dumps([]), ""
            return 1, "", "404 Not Found"

        code, data = self._run_main_with_mock(
            ["org", "proj", "--issue", "12", "--files", "src/a.py", "--json"], mock_run
        )
        self.assertEqual(code, 0)
        self.assertFalse(data["contested"])

    def test_16_open_issue_file_overlap_contested(self):
        def mock_run(cmd):
            ep = cmd[2]
            if "/contents/" in ep:
                return 1, "", "404 Not Found"
            if "/issues/13" in ep:
                return 0, json.dumps({"number": 13, "title": "Open", "state": "open", "labels": []}), ""
            if ep.startswith("search/issues"):
                return 0, json.dumps({"items": []}), ""
            if "/pulls?state=open" in ep:
                return 0, json.dumps([{"number": 88, "title": "Other PR"}]), ""
            if "/pulls/88/files" in ep:
                return 0, json.dumps([{"filename": "src/target.cpp"}]), ""
            return 1, "", "404 Not Found"

        code, data = self._run_main_with_mock(
            ["org", "proj", "--issue", "13", "--files", "src/target.cpp", "--json"], mock_run
        )
        self.assertEqual(code, 1)
        self.assertTrue(data["contested"])
        self.assertEqual(data["pr_file_overlaps"][0]["pr"], 88)
        self.assertEqual(data["pr_file_overlaps"][0]["overlapping_files"], ["src/target.cpp"])

    def test_17_gh_api_failure_exits_2(self):
        def mock_run(cmd):
            return 1, "", "gh: HTTP 504 Gateway Timeout"

        code, data = self._run_main_with_mock(["org", "proj", "--issue", "14", "--json"], mock_run)
        self.assertEqual(code, 2)
        self.assertIn("error", data)


class TestCiTriageAdversarial(unittest.TestCase):
    """Scenarios 18-21 targeting ci_triage.py."""

    def _run_main_with_mock(self, cli_args, mock_run_fn):
        with patch.object(ci_triage, "_run", side_effect=mock_run_fn), patch.object(
            sys, "argv", ["ci_triage.py"] + cli_args
        ):
            buf = io.StringIO()
            with redirect_stdout(buf), self.assertRaises(SystemExit) as cm:
                ci_triage.main()
            return cm.exception.code, json.loads(buf.getvalue())

    def test_18_multipage_pagination_105_jobs(self):
        page1_jobs = [
            {"id": i, "name": "job-{}".format(i), "status": "completed", "conclusion": "success"}
            for i in range(1, 101)
        ]
        page2_jobs = [
            {"id": i, "name": "job-{}".format(i), "status": "completed", "conclusion": "success"}
            for i in range(101, 106)
        ]

        def mock_run(cmd):
            ep = cmd[2]
            if "per_page=100&page=1" in ep:
                return 0, json.dumps({"total_count": 105, "jobs": page1_jobs}), ""
            if "per_page=100&page=2" in ep:
                return 0, json.dumps({"total_count": 105, "jobs": page2_jobs}), ""
            return 1, "", "unexpected"

        code, data = self._run_main_with_mock(["org", "proj", "--run-id", "42", "--json"], mock_run)
        self.assertEqual(code, 0)
        self.assertEqual(data["counts"]["total"], 105)

    def test_19_all_four_classifications(self):
        jobs = [
            {"id": 1, "name": "build", "status": "completed", "conclusion": "timed_out"},
            {"id": 2, "name": "pytest-runner", "status": "completed", "conclusion": "failure"},
            {"id": 3, "name": "docker-build", "status": "completed", "conclusion": "failure"},
            {"id": 4, "name": "unit-tests", "status": "completed", "conclusion": "failure"},
        ]

        def mock_run(cmd):
            ep = cmd[2]
            if "/jobs?" in ep:
                return 0, json.dumps({"total_count": 4, "jobs": jobs}), ""
            if "/jobs/1/logs" in ep:
                return 0, "The job running on runner exceeded the maximum execution time.", ""
            if "/jobs/2/logs" in ep:
                return 0, "Runner crashed: SIGSEGV (0 failed tests)", ""
            if "/jobs/3/logs" in ep:
                return 0, "Error: docker pull failed due to rate limit", ""
            if "/jobs/4/logs" in ep:
                return 0, "AssertionError: expected 42 got 0", ""
            return 1, "", "404"

        code, data = self._run_main_with_mock(["org", "proj", "--run-id", "99", "--json"], mock_run)
        self.assertEqual(code, 1)
        got = {j["classification"] for j in data["failed_jobs"]}
        self.assertEqual(
            got,
            {
                "RUNNER_TIMEOUT",
                "HARNESS_FAULT (0 failed tests)",
                "FORK_ENV_INFRA",
                "INSPECT_FAILURE",
            },
        )

    def test_20_all_green_with_skipped_and_cancelled(self):
        jobs = [
            {"id": 1, "name": "linux", "status": "completed", "conclusion": "success"},
            {"id": 2, "name": "macos", "status": "completed", "conclusion": "skipped"},
            {"id": 3, "name": "old-run", "status": "completed", "conclusion": "cancelled"},
        ]

        def mock_run(cmd):
            return 0, json.dumps({"total_count": 3, "jobs": jobs}), ""

        code, data = self._run_main_with_mock(["org", "proj", "--run-id", "77", "--json"], mock_run)
        self.assertEqual(code, 0)
        self.assertEqual(data["failed_jobs"], [])

    def test_21_binary_invalid_utf8_and_control_chars_in_logs(self):
        jobs = [{"id": 5, "name": "unit", "status": "completed", "conclusion": "failure"}]

        def mock_run(cmd):
            ep = cmd[2]
            if "/jobs?" in ep:
                return 0, json.dumps({"total_count": 1, "jobs": jobs}), ""
            if "/jobs/5/logs" in ep:
                return 0, "bad\x00\x07\x1bbytes \ufffd\ufffd\nAssertion failed\n", ""
            return 1, "", "404"

        code, data = self._run_main_with_mock(["org", "proj", "--run-id", "88", "--json"], mock_run)
        self.assertEqual(code, 1)
        self.assertEqual(len(data["failed_jobs"]), 1)
        self.assertNotIn("\x00", json.dumps(data))


class TestHostCheckAdversarial(unittest.TestCase):
    """Scenarios 22-24 and 26 targeting host_check.py."""

    def test_22_constrained_hosts_route_to_ci(self):
        cases = [
            (4, 8.0, 4.0, 50.0, 10.0, "stdlib_fallback", "Linux"),
            (8, 16.0, 12.0, 50.0, 85.0, "psutil", "Linux"),
            (2, 8.0, 6.0, 50.0, 10.0, "stdlib_fallback", "Windows"),
        ]
        for args in cases:
            with self.subTest(args=args):
                res = host_check.evaluate_host(*args)
                self.assertEqual(res["route"], "AGENT_SERVER_OR_CI")
                self.assertEqual(res["recommended_workers"], 1)
                self.assertEqual(res["local_scenario_budget"], 15)

    def test_23_strong_host_routes_to_local(self):
        res = host_check.evaluate_host(
            cpus=16,
            total_gb=32.0,
            avail_gb=16.0,
            disk_free_gb=50.0,
            cpu_load=15.0,
            source="psutil",
            os_name="Linux",
        )
        self.assertEqual(res["route"], "LOCAL")
        self.assertEqual(res["recommended_workers"], 4)
        self.assertEqual(res["local_scenario_budget"], 60)

    def test_24_psutil_missing_stdlib_fallback(self):
        cmd_code = (
            "import sys; sys.modules['psutil'] = None; "
            "sys.path.insert(0, {!r}); "
            "import host_check; "
            "sys.argv = ['host_check.py', '--json']; "
            "host_check.main()"
        ).format(SCRIPTS_DIR)
        res = subprocess.run(
            [PYTHON, "-B", "-c", cmd_code],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        data = json.loads(res.stdout)
        self.assertEqual(data["source"], "stdlib_fallback")
        self.assertIn(data["route"], ("LOCAL", "AGENT_SERVER_OR_CI"))

    def test_26_sanitizer_workload_routing(self):
        """26. --workload sanitizer constrains 22-CPU/6.4GiB to CI and passes 16-CPU/16GiB as LOCAL."""
        constrained = host_check.evaluate_host(
            cpus=22,
            total_gb=15.7,
            avail_gb=6.4,
            disk_free_gb=100.0,
            cpu_load=None,
            source="stdlib_fallback",
            os_name="Windows",
            workload="sanitizer",
        )
        self.assertEqual(constrained["workload"], "sanitizer")
        self.assertEqual(constrained["route"], "AGENT_SERVER_OR_CI")
        self.assertEqual(constrained["recommended_workers"], 1)
        self.assertEqual(constrained["local_scenario_budget"], 15)

        strong = host_check.evaluate_host(
            cpus=16,
            total_gb=32.0,
            avail_gb=16.0,
            disk_free_gb=50.0,
            cpu_load=15.0,
            source="psutil",
            os_name="Linux",
            workload="sanitizer",
        )
        self.assertEqual(strong["workload"], "sanitizer")
        self.assertEqual(strong["route"], "LOCAL")
        self.assertEqual(strong["recommended_workers"], 2)
        self.assertEqual(strong["local_scenario_budget"], 25)


class TestModelRouterAdversarial(unittest.TestCase):
    """Scenarios 33-39 targeting model_router.py."""

    def test_33_three_tier_pool_assignment(self):
        res = model_router.route_models(models=["gemini-flash", "sonnet-5.5", "opus-5.5"])
        self.assertFalse(res["single_model_fallback"])
        self.assertEqual(res["roles"]["scout"]["model"], "gemini-flash")
        self.assertEqual(res["roles"]["scout"]["reasoning_effort"], "low")
        self.assertEqual(res["roles"]["builder"]["model"], "sonnet-5.5")
        self.assertEqual(res["roles"]["gatekeeper"]["model"], "sonnet-5.5")
        self.assertEqual(res["roles"]["adversary"]["model"], "opus-5.5")
        self.assertEqual(res["roles"]["adversary"]["reasoning_effort"], "high")

    def test_34_two_tier_pool_profiles(self):
        frugal = model_router.route_models(models=["haiku-5.5", "opus-5.5"], profile="frugal")
        self.assertEqual(frugal["roles"]["builder"]["model"], "haiku-5.5")
        self.assertEqual(frugal["roles"]["gatekeeper"]["model"], "haiku-5.5")
        self.assertEqual(frugal["roles"]["gatekeeper"]["reasoning_effort"], "high")

        balanced = model_router.route_models(models=["haiku-5.5", "opus-5.5"], profile="balanced")
        self.assertEqual(balanced["roles"]["builder"]["model"], "opus-5.5")
        self.assertEqual(balanced["roles"]["builder"]["reasoning_effort"], "low")
        self.assertEqual(balanced["roles"]["gatekeeper"]["model"], "opus-5.5")
        self.assertEqual(balanced["roles"]["gatekeeper"]["reasoning_effort"], "low")

        maxq = model_router.route_models(models=["haiku-5.5", "opus-5.5"], profile="max-quality")
        self.assertEqual(maxq["roles"]["builder"]["model"], "opus-5.5")
        self.assertEqual(maxq["roles"]["builder"]["reasoning_effort"], "medium")
        self.assertEqual(maxq["roles"]["gatekeeper"]["model"], "opus-5.5")
        self.assertEqual(maxq["roles"]["gatekeeper"]["reasoning_effort"], "low")

    def test_35_single_model_effort_scaling_fallback(self):
        res = model_router.route_models(models=["sonnet-5.5"])
        self.assertTrue(res["single_model_fallback"])
        for role in ("scout", "builder", "gatekeeper", "adversary"):
            self.assertEqual(res["roles"][role]["model"], "sonnet-5.5")
        self.assertEqual(res["roles"]["scout"]["reasoning_effort"], "low")
        self.assertEqual(res["roles"]["builder"]["reasoning_effort"], "medium")
        self.assertEqual(res["roles"]["adversary"]["reasoning_effort"], "high")

    def test_36_zero_models_host_delegation_fallback(self):
        with tempfile.TemporaryDirectory() as fake_home, patch.dict(
            os.environ, {"PR_HUNTER_MODELS": ""}, clear=False
        ):
            res = model_router.route_models(home_dir=fake_home, dry_run=True)
            self.assertEqual(res["mode"], "host_delegation")
            self.assertEqual(res["detected_models"], [])
            self.assertFalse(res["single_model_fallback"])
            self.assertIsNone(res["roles"]["scout"]["model"])
            self.assertEqual(res["roles"]["adversary"]["tier"], "T3_FRONTIER")

    def test_37_unknown_model_heuristic_classification(self):
        c1 = model_router.classify_model("my-custom-flash-v9")
        c2 = model_router.classify_model("acme-pro-ultra")
        c3 = model_router.classify_model("mystery-engine-v2")
        self.assertEqual(c1["tier"], "T1_FAST")
        self.assertFalse(c1["known"])
        self.assertEqual(c2["tier"], "T3_FRONTIER")
        self.assertEqual(c3["tier"], "T2_WORKHORSE")

    def test_38_invalid_endpoint_scheme_rejected(self):
        res = subprocess.run(
            [PYTHON, "-B", os.path.join(SCRIPTS_DIR, "model_router.py"), "--endpoint", "file:///etc/passwd", "--json"],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30,
        )
        self.assertEqual(res.returncode, 2)
        self.assertIn("error", json.loads(res.stdout))

    def test_39_non_secret_config_parsing_ignores_keys(self):
        fake_sk = "sk-" + ("Z9" * 14)
        fake_gh = "ghp_" + ("Ab12" * 6)
        with tempfile.TemporaryDirectory() as fake_home:
            os.makedirs(os.path.join(fake_home, ".codex"))
            os.makedirs(os.path.join(fake_home, ".gemini"))
            os.makedirs(os.path.join(fake_home, ".claude"))
            with open(os.path.join(fake_home, ".codex", "config.toml"), "w", encoding="utf-8", newline="\n") as f:
                f.write('model = "gpt-5.6-terra"\napi_key = "{}"\n'.format(fake_sk))
            with open(os.path.join(fake_home, ".gemini", "settings.json"), "w", encoding="utf-8", newline="\n") as f:
                json.dump({"selectedModel": "gemini-flash", "apiKey": fake_gh}, f)
            with open(os.path.join(fake_home, ".claude", "settings.json"), "w", encoding="utf-8", newline="\n") as f:
                json.dump({"model": "opus-5.5", "env": {"ANTHROPIC_API_KEY": fake_sk}}, f)

            with patch.dict(os.environ, {"PR_HUNTER_MODELS": ""}, clear=False):
                res = model_router.route_models(home_dir=fake_home)
            dumped = json.dumps(res)
            self.assertNotIn(fake_sk, dumped)
            self.assertNotIn(fake_gh, dumped)
            ids = {m["id"] for m in res["detected_models"]}
            self.assertEqual(ids, {"gpt-5.6-terra", "gemini-flash", "opus-5.5"})


class TestCostLedgerAdversarial(unittest.TestCase):
    """Scenarios 40-47 targeting cost_ledger.py."""

    def test_40_claude_jsonl_trace_parser(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = os.path.join(tmp, "claude.jsonl")
            lines = [
                {"type": "assistant", "message": {"model": "haiku-5.5", "usage": {"input_tokens": 10000, "output_tokens": 1000, "cache_read_input_tokens": 20000, "cache_creation_input_tokens": 2000}}},
                {"model": "sonnet-5.5", "usage": {"input_tokens": 20000, "output_tokens": 3000, "cache_read_input_tokens": 40000}},
            ]
            with open(p, "w", encoding="utf-8", newline="\n") as f:
                for row in lines:
                    f.write(json.dumps(row) + "\n")
            res = subprocess.run(
                [PYTHON, "-B", os.path.join(SCRIPTS_DIR, "cost_ledger.py"), "--trace", p, "--format", "claude", "--json"],
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            data = json.loads(res.stdout)
            self.assertEqual(data["provenance"], "MEASURED")
            self.assertEqual(data["events_count"], 2)
            self.assertGreater(data["cache_hit_pct"], 50.0)

    def test_41_codex_rollout_jsonl_parser(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = os.path.join(tmp, "rollout.jsonl")
            lines = [
                {"type": "turn_context", "payload": {"model": "gpt-5.6-luna"}},
                {"type": "event_msg", "payload": {"type": "token_count", "info": {"last_token_usage": {"input_tokens": 15000, "cached_input_tokens": 10000, "output_tokens": 800}}}},
            ]
            with open(p, "w", encoding="utf-8", newline="\n") as f:
                for row in lines:
                    f.write(json.dumps(row) + "\n")
            res = subprocess.run(
                [PYTHON, "-B", os.path.join(SCRIPTS_DIR, "cost_ledger.py"), "--trace", p, "--format", "codex", "--json"],
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            data = json.loads(res.stdout)
            self.assertEqual(data["provenance"], "MEASURED")
            self.assertEqual(data["tier_models"]["T1_FAST"], "gpt-5.6-luna")
            self.assertEqual(data["tokens"]["cache_read"], 10000)

    def test_42_gemini_session_json_parser(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = os.path.join(tmp, "gemini.json")
            session = {
                "messages": [
                    {"role": "scout", "model": "gemini-flash", "tokens": {"promptTokenCount": 50000, "candidatesTokenCount": 2000, "cachedContentTokenCount": 30000}},
                ]
            }
            with open(p, "w", encoding="utf-8", newline="\n") as f:
                json.dump(session, f)
            res = subprocess.run(
                [PYTHON, "-B", os.path.join(SCRIPTS_DIR, "cost_ledger.py"), "--trace", p, "--format", "gemini", "--json"],
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            data = json.loads(res.stdout)
            self.assertEqual(data["provenance"], "MEASURED")
            self.assertEqual(data["tier_models"]["T1_FAST"], "gemini-flash")
            self.assertEqual(data["tokens"]["cache_read"], 30000)

    def test_43_generic_gateway_json_parser(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = os.path.join(tmp, "gateway.json")
            payload = {"model": "gpt-5.6-terra", "usage": {"prompt_tokens": 40000, "completion_tokens": 3000, "cached_tokens": 10000}}
            with open(p, "w", encoding="utf-8", newline="\n") as f:
                json.dump(payload, f)
            res = subprocess.run(
                [PYTHON, "-B", os.path.join(SCRIPTS_DIR, "cost_ledger.py"), "--trace", p, "--format", "gateway", "--json"],
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            data = json.loads(res.stdout)
            self.assertEqual(data["provenance"], "MEASURED")
            self.assertEqual(data["tier_models"]["T2_WORKHORSE"], "gpt-5.6-terra")

    def test_44_record_mode_and_estimated_provenance(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger = os.path.join(tmp, "ledger.jsonl")
            res = subprocess.run(
                [
                    PYTHON, "-B", os.path.join(SCRIPTS_DIR, "cost_ledger.py"),
                    "--record", "--role", "builder", "--model", "sonnet-5.5",
                    "--input-tokens", "20000", "--output-tokens", "2000",
                    "--ledger-file", ledger, "--json",
                ],
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            data = json.loads(res.stdout)
            self.assertEqual(data["provenance"], "ESTIMATED")
            self.assertTrue(os.path.isfile(ledger))

    def test_45_honest_retry_accounting_and_cache_discount(self):
        base_ev = [{"role": "builder", "model": "sonnet-5.5", "input_tokens": 50000, "output_tokens": 5000, "cache_read_tokens": 50000, "cache_write_tokens": 0, "retry": False}]
        retry_ev = base_ev + [{"role": "builder", "model": "opus-5.5", "input_tokens": 50000, "output_tokens": 10000, "cache_read_tokens": 0, "cache_write_tokens": 0, "retry": True}]
        r_clean = cost_ledger.compute_ledger(base_ev)
        r_retry = cost_ledger.compute_ledger(retry_ev)
        self.assertEqual(r_retry["retries"], 1)
        self.assertGreater(r_retry["routed_actual_usd"], r_clean["routed_actual_usd"])
        self.assertLess(
            r_retry["baselines"]["opus-5.5"]["pct_saved"],
            r_clean["baselines"]["opus-5.5"]["pct_saved"],
        )

    def test_46_budget_guardrail_warning_and_strict_exit(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = os.path.join(tmp, "t.json")
            with open(p, "w", encoding="utf-8", newline="\n") as f:
                json.dump({"model": "opus-5.5", "usage": {"input_tokens": 200000, "output_tokens": 50000}}, f)
            res_warn = subprocess.run(
                [PYTHON, "-B", os.path.join(SCRIPTS_DIR, "cost_ledger.py"), "--trace", p, "--budget-usd", "0.01", "--json"],
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30,
            )
            self.assertEqual(res_warn.returncode, 0)
            self.assertTrue(json.loads(res_warn.stdout)["budget_exceeded"])

            res_strict = subprocess.run(
                [PYTHON, "-B", os.path.join(SCRIPTS_DIR, "cost_ledger.py"), "--trace", p, "--budget-usd", "0.01", "--strict-budget", "--json"],
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30,
            )
            self.assertEqual(res_strict.returncode, 1)

    def test_47_four_line_receipt_append_and_corrupt_trace_exit_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            trace = os.path.join(tmp, "ok.jsonl")
            cmd_log = os.path.join(tmp, "COMMAND_LOG.md")
            with open(trace, "w", encoding="utf-8", newline="\n") as f:
                f.write(json.dumps({"model": "gemini-flash", "usage": {"input_tokens": 10000, "output_tokens": 1000}}) + "\n")
            res = subprocess.run(
                [PYTHON, "-B", os.path.join(SCRIPTS_DIR, "cost_ledger.py"), "--trace", trace, "--repo-label", "duckdb/duckdb #42", "--append-log", cmd_log],
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            lines = [ln for ln in res.stdout.strip().splitlines() if ln.strip()]
            self.assertEqual(len(lines), 4)
            with open(cmd_log, encoding="utf-8") as cf:
                self.assertIn("PR-HUNTER COST & ROUTING RECEIPT", cf.read())

            bad = os.path.join(tmp, "corrupt.jsonl")
            with open(bad, "w", encoding="utf-8", newline="\n") as f:
                f.write("{not valid json\n")
            res_bad = subprocess.run(
                [PYTHON, "-B", os.path.join(SCRIPTS_DIR, "cost_ledger.py"), "--trace", bad, "--json"],
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30,
            )
            self.assertEqual(res_bad.returncode, 2)


class TestContextSliceAdversarial(unittest.TestCase):
    """Scenarios 48-52 targeting context_slice.py."""

    def test_48_python_ast_list_and_extract_symbol(self):
        with tempfile.TemporaryDirectory() as tmp:
            pyf = os.path.join(tmp, "sample.py")
            with open(pyf, "w", encoding="utf-8", newline="\n") as f:
                f.write(
                    "def alpha(x):\n"
                    "    return x + 1\n\n"
                    "class Box:\n"
                    "    def beta(self):\n"
                    "        return 42\n"
                )
            syms, _ = context_slice.list_symbols(pyf)
            names = {s["qualified_name"] for s in syms}
            self.assertIn("alpha", names)
            self.assertIn("Box.beta", names)
            sliced = context_slice.slice_symbol(pyf, "Box.beta")
            self.assertEqual(sliced["start_line"], 5)
            self.assertEqual(sliced["end_line"], 6)

    def test_49_cpp_brace_depth_symbol_extraction(self):
        with tempfile.TemporaryDirectory() as tmp:
            cppf = os.path.join(tmp, "opt.cpp")
            with open(cppf, "w", encoding="utf-8", newline="\n") as f:
                f.write(
                    "int helper(int a) {\n"
                    "  if (a > 0) {\n"
                    "    return a;\n"
                    "  }\n"
                    "  return 0;\n"
                    "}\n\n"
                    "void apply_fix() {\n"
                    "  helper(1);\n"
                    "}\n"
                )
            syms, _ = context_slice.list_symbols(cppf)
            names = {s["name"] for s in syms}
            self.assertIn("helper", names)
            self.assertIn("apply_fix", names)
            sliced = context_slice.slice_symbol(cppf, "helper")
            self.assertEqual(sliced["start_line"], 1)
            self.assertEqual(sliced["end_line"], 6)

    def test_50_line_range_slicing(self):
        with tempfile.TemporaryDirectory() as tmp:
            tf = os.path.join(tmp, "lines.txt")
            with open(tf, "w", encoding="utf-8", newline="\n") as f:
                f.write("L1\nL2\nL3\nL4\nL5\n")
            lines, total = context_slice.slice_lines(tf, 2, 4)
            self.assertEqual(total, 5)
            self.assertEqual([x["text"] for x in lines], ["L2", "L3", "L4"])

    def test_51_regex_match_slicing(self):
        with tempfile.TemporaryDirectory() as tmp:
            tf = os.path.join(tmp, "m.py")
            with open(tf, "w", encoding="utf-8", newline="\n") as f:
                f.write("a = 1\nb = 2\nTARGET = 3\nd = 4\ne = 5\n")
            res = context_slice.slice_match(tf, r"TARGET\s*=", context=1)
            self.assertEqual(res["match_lines"], [3])
            self.assertEqual([x["line"] for x in res["lines"]], [2, 3, 4])

    def test_52_binary_missing_and_invalid_inputs_exit_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            binf = os.path.join(tmp, "bin.dat")
            with open(binf, "wb") as f:
                f.write(b"\x7fELF\x00\x01\x02")
            r_bin = subprocess.run(
                [PYTHON, "-B", os.path.join(SCRIPTS_DIR, "context_slice.py"), "--file", binf, "--list-symbols", "--json"],
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30,
            )
            self.assertEqual(r_bin.returncode, 2)

            tf = os.path.join(tmp, "small.py")
            with open(tf, "w", encoding="utf-8", newline="\n") as f:
                f.write("x = 1\n")
            r_rng = subprocess.run(
                [PYTHON, "-B", os.path.join(SCRIPTS_DIR, "context_slice.py"), "--file", tf, "--lines", "1:99", "--json"],
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30,
            )
            self.assertEqual(r_rng.returncode, 2)


class TestCheckpointAndHooksAdversarial(unittest.TestCase):
    """Scenarios 53-56 targeting checkpoint.py, --install-hook, and doctor.py."""

    def test_53_atomic_state_write_and_two_fail_escalation(self):
        with tempfile.TemporaryDirectory() as tmp:
            st_path = os.path.join(tmp, "STATE.json")
            s1 = checkpoint.update_state(st_path, repo="duckdb/duckdb", issue=42, active_gate="2", increment_retry=True)
            self.assertEqual(s1["retries"], 1)
            self.assertFalse(s1["escalation_required"])
            s2 = checkpoint.update_state(st_path, increment_retry=True)
            self.assertEqual(s2["retries"], 2)
            self.assertTrue(s2["escalation_required"])
            loaded = checkpoint.read_state(st_path)
            self.assertEqual(loaded["active_gate"], "2")

    def test_54_gate5_lock_enforces_score_gte_5(self):
        with tempfile.TemporaryDirectory() as tmp:
            st_path = os.path.join(tmp, "STATE.json")
            res_fail = subprocess.run(
                [
                    PYTHON, "-B", os.path.join(SCRIPTS_DIR, "checkpoint.py"),
                    "--state-file", st_path, "--gate", "5",
                    "--gate5-status", "PASSED", "--gate5-score", "4", "--json",
                ],
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30,
            )
            self.assertEqual(res_fail.returncode, 2)

            res_ok = subprocess.run(
                [
                    PYTHON, "-B", os.path.join(SCRIPTS_DIR, "checkpoint.py"),
                    "--state-file", st_path, "--gate", "5",
                    "--gate5-status", "PASSED", "--gate5-score", "5", "--json",
                ],
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30,
            )
            self.assertEqual(res_ok.returncode, 0)
            self.assertEqual(json.loads(res_ok.stdout)["gate5_status"], "PASSED")

    def test_55_install_hook_and_force_guard(self):
        with tempfile.TemporaryDirectory() as repo:
            _init_git_repo(repo)
            _commit_files(repo, {"a.py": "x = 1\n"})
            res = _run_audit_cli(["--repo", repo, "--install-hook", "--json"])
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            hook_path = json.loads(res.stdout)["hook_path"]
            self.assertTrue(os.path.isfile(hook_path))
            # Working tree must remain completely clean
            st = subprocess.run(["git", "-C", repo, "status", "--porcelain"], capture_output=True, text=True)
            self.assertEqual(st.stdout.strip(), "")
            if os.name != "nt":
                self.assertTrue(bool(os.stat(hook_path).st_mode & stat.S_IXUSR))

            # Custom pre-push hook without --force must exit 2
            with open(hook_path, "w", encoding="utf-8", newline="\n") as hf:
                hf.write("#!/bin/sh\necho custom\n")
            res_refuse = _run_audit_cli(["--repo", repo, "--install-hook", "--json"])
            self.assertEqual(res_refuse.returncode, 2)

            # With --force succeeds
            res_force = _run_audit_cli(["--repo", repo, "--install-hook", "--force", "--json"])
            self.assertEqual(res_force.returncode, 0)

    def test_56_doctor_json_with_temp_log_root_leaves_zero_files(self):
        with tempfile.TemporaryDirectory() as tmp_log:
            res = subprocess.run(
                [PYTHON, "-B", os.path.join(SCRIPTS_DIR, "doctor.py"), "--log-root", tmp_log, "--json"],
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30,
            )
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            data = json.loads(res.stdout)
            self.assertEqual(data["verdict"], "PASS")
            self.assertEqual(os.listdir(tmp_log), [])


if __name__ == "__main__":
    unittest.main()
