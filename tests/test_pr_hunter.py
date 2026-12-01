#!/usr/bin/env python3
"""Unit tests for PR-Hunter scripts.

Zero-dependency unittest suite testing:
  - host_check.py --json (live subprocess)
  - pre_pr_audit.py --json (ephemeral tempfile.TemporaryDirectory git repo)
  - gate0_recon.py (mocked REST)
  - ci_triage.py (mocked REST)
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

# Paths
REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS_DIR = os.path.join(REPO_ROOT, "skills", "pr-hunter", "scripts")
sys.path.insert(0, SCRIPTS_DIR)

PYTHON = sys.executable


class TestHostCheck(unittest.TestCase):
    """Test host_check.py with --json output and locked schema."""

    LOCKED_KEYS = {
        "source",
        "platform",
        "cpus",
        "total_ram_gb",
        "avail_ram_gb",
        "cpu_load",
        "disk_free_gb",
        "workload",
        "route",
        "recommended_workers",
        "local_scenario_budget",
        "guidance",
    }

    def test_json_output_structure(self):
        result = subprocess.run(
            [PYTHON, "-B", os.path.join(SCRIPTS_DIR, "host_check.py"), "--json"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )
        self.assertEqual(result.returncode, 0, "stderr: " + result.stderr)
        data = json.loads(result.stdout)
        self.assertEqual(set(data.keys()), self.LOCKED_KEYS)
        self.assertIn(data["route"], ["LOCAL", "AGENT_SERVER_OR_CI"])
        self.assertIsInstance(data["cpus"], int)
        self.assertGreater(data["cpus"], 0)
        self.assertIsInstance(data["total_ram_gb"], (int, float))
        self.assertIsInstance(data["avail_ram_gb"], (int, float))
        self.assertEqual(data["workload"], "standard")
        self.assertIsInstance(data["recommended_workers"], int)
        self.assertIsInstance(data["local_scenario_budget"], int)
        self.assertIsInstance(data["guidance"], str)

    def test_human_output_contains_route(self):
        result = subprocess.run(
            [PYTHON, "-B", os.path.join(SCRIPTS_DIR, "host_check.py")],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )
        self.assertEqual(result.returncode, 0)
        self.assertIn("ROUTE:", result.stdout)
        self.assertIn("RECOMMENDED_WORKERS:", result.stdout)
        self.assertIn("LOCAL_SCENARIO_BUDGET:", result.stdout)
        self.assertIn("GUIDANCE:", result.stdout)

    def test_probe_function_directly(self):
        import host_check

        data = host_check.probe()
        self.assertEqual(set(data.keys()), self.LOCKED_KEYS)
        self.assertGreater(data["cpus"], 0)
        self.assertIn(data["route"], ["LOCAL", "AGENT_SERVER_OR_CI"])
        self.assertGreaterEqual(data["recommended_workers"], 1)
        self.assertLessEqual(data["recommended_workers"], 4)
        self.assertGreaterEqual(data["local_scenario_budget"], 15)
        self.assertLessEqual(data["local_scenario_budget"], 60)


class TestPrePrAudit(unittest.TestCase):
    """Test pre_pr_audit.py with an ephemeral git repo."""

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.repo = self.tmpdir.name
        subprocess.run(
            ["git", "init", "-b", "main"], cwd=self.repo, capture_output=True, check=True
        )
        subprocess.run(
            ["git", "config", "user.email", "test@test.com"],
            cwd=self.repo,
            capture_output=True,
        )
        subprocess.run(
            ["git", "config", "user.name", "Test"],
            cwd=self.repo,
            capture_output=True,
        )
        with open(os.path.join(self.repo, "hello.py"), "w", encoding="utf-8", newline="\n") as f:
            f.write("print('hello')\n")
        subprocess.run(
            ["git", "add", "."], cwd=self.repo, capture_output=True
        )
        subprocess.run(
            ["git", "commit", "-m", "init"],
            cwd=self.repo,
            capture_output=True,
        )

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_clean_repo_json(self):
        result = subprocess.run(
            [
                PYTHON,
                "-B",
                os.path.join(SCRIPTS_DIR, "pre_pr_audit.py"),
                self.repo,
                "--json",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )
        self.assertEqual(result.returncode, 0, "stderr: " + result.stderr)
        data = json.loads(result.stdout)
        self.assertTrue(data["working_tree"]["clean"])
        self.assertEqual(len(data["wip_commits"]), 0)
        self.assertEqual(len(data["slop_scan"]), 0)
        self.assertTrue(data["pass"])
        self.assertEqual(data["verdict"], "PASS")

    def test_dirty_repo_detected(self):
        with open(os.path.join(self.repo, "new.txt"), "w", encoding="utf-8", newline="\n") as f:
            f.write("untracked file\n")
        result = subprocess.run(
            [
                PYTHON,
                "-B",
                os.path.join(SCRIPTS_DIR, "pre_pr_audit.py"),
                self.repo,
                "--json",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )
        self.assertEqual(result.returncode, 1)
        data = json.loads(result.stdout)
        self.assertFalse(data["working_tree"]["clean"])
        self.assertGreater(data["working_tree"]["dirty_count"], 0)
        self.assertFalse(data["pass"])

    def test_wip_commit_detected(self):
        subprocess.run(["git", "checkout", "-b", "feat-wip"], cwd=self.repo, capture_output=True)
        with open(os.path.join(self.repo, "wip.txt"), "w", encoding="utf-8", newline="\n") as f:
            f.write("work in progress\n")
        subprocess.run(
            ["git", "add", "."], cwd=self.repo, capture_output=True
        )
        subprocess.run(
            ["git", "commit", "-m", "WIP: half done"],
            cwd=self.repo,
            capture_output=True,
        )
        result = subprocess.run(
            [
                PYTHON,
                "-B",
                os.path.join(SCRIPTS_DIR, "pre_pr_audit.py"),
                self.repo,
                "--json",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )
        self.assertEqual(result.returncode, 1)
        data = json.loads(result.stdout)
        self.assertGreater(len(data["wip_commits"]), 0)
        self.assertFalse(data["pass"])

    def test_slop_detected(self):
        subprocess.run(["git", "checkout", "-b", "feat-slop"], cwd=self.repo, capture_output=True)
        with open(os.path.join(self.repo, "sloppy.py"), "w", encoding="utf-8", newline="\n") as f:
            f.write("x = 1  # TODO fix this\n")
        subprocess.run(
            ["git", "add", "."], cwd=self.repo, capture_output=True
        )
        subprocess.run(
            ["git", "commit", "-m", "add sloppy code"],
            cwd=self.repo,
            capture_output=True,
        )
        result = subprocess.run(
            [
                PYTHON,
                "-B",
                os.path.join(SCRIPTS_DIR, "pre_pr_audit.py"),
                self.repo,
                "--json",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )
        self.assertEqual(result.returncode, 1)
        data = json.loads(result.stdout)
        self.assertGreater(len(data["slop_scan"]), 0)
        self.assertFalse(data["pass"])

    def test_human_output_format(self):
        result = subprocess.run(
            [
                PYTHON,
                "-B",
                os.path.join(SCRIPTS_DIR, "pre_pr_audit.py"),
                self.repo,
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )
        self.assertEqual(result.returncode, 0)
        self.assertIn("Pre-PR Audit:", result.stdout)


class TestGate0Recon(unittest.TestCase):
    """Test gate0_recon.py with mocked REST calls."""

    def test_check_rulebooks_mock(self):
        import gate0_recon

        def mock_get(url):
            if "CONTRIBUTING.md" in url:
                return {"name": "CONTRIBUTING.md"}, 200
            return None, 404

        with patch.object(gate0_recon, "_get", side_effect=mock_get):
            result = gate0_recon.check_rulebooks("test-owner", "test-repo")
            self.assertTrue(result["CONTRIBUTING.md"])
            self.assertFalse(result["AGENTS.md"])

    def test_check_issue_found(self):
        import gate0_recon

        def mock_get(url):
            return {
                "number": 42,
                "title": "Bug: crash on start",
                "state": "open",
                "labels": [{"name": "bug"}],
            }, 200

        with patch.object(gate0_recon, "_get", side_effect=mock_get):
            result = gate0_recon.check_issue("owner", "repo", 42)
            self.assertEqual(result["state"], "open")
            self.assertEqual(result["number"], 42)
            self.assertIn("bug", result["labels"])

    def test_check_issue_not_found(self):
        import gate0_recon

        def mock_get(url):
            return None, 404

        with patch.object(gate0_recon, "_get", side_effect=mock_get):
            result = gate0_recon.check_issue("owner", "repo", 999)
            self.assertEqual(result["state"], "not_found")

    def test_mentioning_prs_mock(self):
        import gate0_recon

        def mock_get(url):
            return {
                "items": [
                    {"number": 100, "title": "Fix #42", "state": "open"},
                    {"number": 101, "title": "Also fixes #42", "state": "open"},
                ]
            }, 200

        with patch.object(gate0_recon, "_get", side_effect=mock_get):
            result = gate0_recon.check_mentioning_prs("owner", "repo", 42)
            self.assertEqual(len(result), 2)
            self.assertEqual(result[0]["number"], 100)

    def test_full_recon_with_issue(self):
        import gate0_recon

        def mock_get(url):
            if "contents" in url:
                return {"name": "file"}, 200
            if "/issues/" in url and "search" not in url:
                return {
                    "number": 1,
                    "title": "test issue",
                    "state": "open",
                    "labels": [],
                }, 200
            if "search" in url:
                return {"items": []}, 200
            return None, 404

        with patch.object(gate0_recon, "_get", side_effect=mock_get):
            result = gate0_recon.recon("owner", "repo", issue_num=1)
            self.assertIn("rulebooks", result)
            self.assertIn("issue", result)
            self.assertIn("mentioning_prs", result)
            self.assertEqual(result["issue"]["state"], "open")
            self.assertFalse(result["contested"])


class TestCiTriage(unittest.TestCase):
    """Test ci_triage.py with mocked REST calls."""

    def test_classify_timed_out_as_timeout(self):
        import ci_triage

        job = {"name": "build", "conclusion": "timed_out"}
        self.assertEqual(ci_triage.classify_failure(job), "RUNNER_TIMEOUT")

    def test_classify_failure_as_inspect(self):
        import ci_triage

        job = {"name": "test-unit", "conclusion": "failure"}
        self.assertEqual(ci_triage.classify_failure(job), "INSPECT_FAILURE")

    def test_classify_segfault_as_harness(self):
        import ci_triage

        job = {"name": "test segfault core dumped", "conclusion": "failure"}
        self.assertEqual(
            ci_triage.classify_failure(job),
            "HARNESS_FAULT (0 failed tests)",
        )

    def test_classify_network_as_infra(self):
        import ci_triage

        job = {"name": "setup download failed", "conclusion": "failure"}
        self.assertEqual(ci_triage.classify_failure(job), "FORK_ENV_INFRA")

    def test_triage_run_mixed_results(self):
        import ci_triage

        def mock_get(url):
            return {
                "total_count": 3,
                "jobs": [
                    {
                        "id": 1,
                        "name": "build",
                        "status": "completed",
                        "conclusion": "success",
                    },
                    {
                        "id": 2,
                        "name": "test",
                        "status": "completed",
                        "conclusion": "failure",
                    },
                    {
                        "id": 3,
                        "name": "lint",
                        "status": "completed",
                        "conclusion": "timed_out",
                    },
                ],
            }, 200

        with patch.object(ci_triage, "_get", side_effect=mock_get), patch.object(
            ci_triage, "_fetch_job_log", return_value=""
        ):
            result = ci_triage.triage_run("owner", "repo", 123)
            self.assertEqual(result["total_jobs"], 3)
            self.assertEqual(len(result["failures"]), 2)
            classifications = [f["classification"] for f in result["failures"]]
            self.assertIn("INSPECT_FAILURE", classifications)
            self.assertIn("RUNNER_TIMEOUT", classifications)

    def test_triage_empty_run(self):
        import ci_triage

        def mock_get(url):
            return {"total_count": 0, "jobs": []}, 200

        with patch.object(ci_triage, "_get", side_effect=mock_get):
            result = ci_triage.triage_run("owner", "repo", 999)
            self.assertEqual(result["total_jobs"], 0)
            self.assertEqual(len(result["failures"]), 0)
            self.assertEqual(result["summary"], {})

    def test_triage_all_success(self):
        import ci_triage

        def mock_get(url):
            return {
                "total_count": 2,
                "jobs": [
                    {
                        "id": 1,
                        "name": "build",
                        "status": "completed",
                        "conclusion": "success",
                    },
                    {
                        "id": 2,
                        "name": "test",
                        "status": "completed",
                        "conclusion": "success",
                    },
                ],
            }, 200

        with patch.object(ci_triage, "_get", side_effect=mock_get):
            result = ci_triage.triage_run("owner", "repo", 456)
            self.assertEqual(result["total_jobs"], 2)
            self.assertEqual(len(result["failures"]), 0)


class TestV2Smoke(unittest.TestCase):
    """Smoke tests for PR-Hunter v2 scripts."""

    def test_model_router_dry_run_json(self):
        res = subprocess.run(
            [PYTHON, "-B", os.path.join(SCRIPTS_DIR, "model_router.py"), "--dry-run", "--json"],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        data = json.loads(res.stdout)
        self.assertEqual(set(data["roles"].keys()), {"scout", "builder", "gatekeeper", "adversary"})

    def test_context_slice_on_host_check(self):
        target = os.path.join(SCRIPTS_DIR, "host_check.py")
        res = subprocess.run(
            [PYTHON, "-B", os.path.join(SCRIPTS_DIR, "context_slice.py"), "--file", target, "--symbol", "evaluate_host", "--json"],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        data = json.loads(res.stdout)
        self.assertEqual(data["symbol"]["name"], "evaluate_host")
        self.assertGreater(len(data["lines"]), 5)


if __name__ == "__main__":
    unittest.main()
