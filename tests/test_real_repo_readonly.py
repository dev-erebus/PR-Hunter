#!/usr/bin/env python3
"""Zero-disturbance read-only adversarial probes on existing git repos on disk.

Discovers existing git repos (always including PR-Hunter itself, plus optional
external local repos if present) and verifies byte-for-byte equality of HEAD,
branch, git status --porcelain, and .git/hooks/* SHA-256 hashes before and
after running real-world read-only probes.
"""
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS_DIR = os.path.join(REPO_ROOT, "skills", "pr-hunter", "scripts")
PYTHON = sys.executable

SECRET_LEAK_RES = (
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{35}"),
    re.compile(r"sk-[A-Za-z0-9]{20,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
)


def _git_out(repo_dir, args):
    r = subprocess.run(
        ["git", "-C", repo_dir] + args,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    return r.returncode, r.stdout, r.stderr


def _discover_repos():
    """Always include PR-Hunter; also include existing sibling/home repos if git work trees."""
    candidates = [REPO_ROOT]
    parent = os.path.dirname(REPO_ROOT)
    home = os.path.expanduser("~")
    for base in (parent, home):
        for name in ("erebus", "duckdb"):
            cand = os.path.join(base, name)
            if cand not in candidates and os.path.isdir(cand):
                candidates.append(cand)

    discovered = []
    for cand in candidates:
        code, out, _ = _git_out(cand, ["rev-parse", "--is-inside-work-tree"])
        if code == 0 and out.strip().lower() == "true":
            discovered.append(cand)
    return discovered


def _snapshot_repo(repo_dir):
    """Capture forensic snapshot of status, HEAD, branch, and .git/hooks/* SHA-256."""
    _, status_out, _ = _git_out(repo_dir, ["status", "--porcelain"])
    h_code, head_out, _ = _git_out(repo_dir, ["rev-parse", "--verify", "--quiet", "HEAD"])
    head_sha = head_out.strip() if h_code == 0 and head_out.strip() else "UNBORN"
    b_code, branch_out, _ = _git_out(repo_dir, ["rev-parse", "--abbrev-ref", "HEAD"])
    branch = branch_out.strip() if b_code == 0 else "UNBORN"

    hook_hashes = {}
    hk_code, hooks_rel, _ = _git_out(repo_dir, ["rev-parse", "--git-path", "hooks"])
    if hk_code == 0 and hooks_rel.strip():
        hooks_dir = hooks_rel.strip()
        if not os.path.isabs(hooks_dir):
            hooks_dir = os.path.join(repo_dir, hooks_dir)
        if os.path.isdir(hooks_dir):
            for root, _dirs, files in os.walk(hooks_dir):
                for fn in sorted(files):
                    fp = os.path.join(root, fn)
                    rel = os.path.relpath(fp, hooks_dir)
                    with open(fp, "rb") as f:
                        hook_hashes[rel] = hashlib.sha256(f.read()).hexdigest()

    return {
        "status": status_out,
        "head": head_sha,
        "branch": branch,
        "hooks": hook_hashes,
    }


def _find_sample_files(repo_dir):
    """Find first multi-symbol .py and optional .cpp/.h file inside repo_dir."""
    py_file = None
    cpp_file = None
    skip = {".git", "__pycache__", ".venv", "venv", "build", "node_modules"}
    for root, dirs, files in os.walk(repo_dir):
        dirs[:] = [d for d in sorted(dirs) if d not in skip]
        for fn in sorted(files):
            fp = os.path.join(root, fn)
            if py_file is None and fn.endswith(".py") and os.path.getsize(fp) > 2000:
                py_file = fp
            if cpp_file is None and fn.endswith((".cpp", ".h", ".hpp")) and os.path.getsize(fp) > 500:
                cpp_file = fp
            if py_file and cpp_file:
                return py_file, cpp_file
    return py_file, cpp_file


class TestRealRepoReadOnly(unittest.TestCase):
    """Strictly read-only probes against real git repositories on disk."""

    def test_zero_disturbance_real_repo_probes(self):
        repos = _discover_repos()
        self.assertIn(REPO_ROOT, repos)

        snapshots_before = {r: _snapshot_repo(r) for r in repos}

        try:
            for repo_dir in repos:
                with self.subTest(repo=repo_dir):
                    # 1. context_slice.py on real .py (and .cpp/.h if present)
                    py_file, cpp_file = _find_sample_files(repo_dir)
                    if py_file:
                        r_ls = subprocess.run(
                            [PYTHON, "-B", os.path.join(SCRIPTS_DIR, "context_slice.py"), "--file", py_file, "--list-symbols", "--json"],
                            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30,
                        )
                        self.assertEqual(r_ls.returncode, 0, r_ls.stderr)
                        syms = json.loads(r_ls.stdout)["symbols"]
                        self.assertGreater(len(syms), 0)
                        smallest = min(syms, key=lambda s: s["end_line"] - s["start_line"])
                        r_sym = subprocess.run(
                            [PYTHON, "-B", os.path.join(SCRIPTS_DIR, "context_slice.py"), "--file", py_file, "--symbol", smallest["qualified_name"], "--json"],
                            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30,
                        )
                        self.assertEqual(r_sym.returncode, 0, r_sym.stderr)
                        sliced = json.loads(r_sym.stdout)
                        with open(py_file, encoding="utf-8", errors="replace") as pf:
                            actual_lines = pf.read().splitlines()
                        for entry in sliced["lines"]:
                            self.assertEqual(entry["text"], actual_lines[entry["line"] - 1])
                        full_bytes = os.path.getsize(py_file)
                        slice_bytes = sum(len(x["text"]) + 1 for x in sliced["lines"])
                        self.assertLess(slice_bytes * 2, full_bytes)

                    if cpp_file:
                        r_cpp = subprocess.run(
                            [PYTHON, "-B", os.path.join(SCRIPTS_DIR, "context_slice.py"), "--file", cpp_file, "--list-symbols", "--json"],
                            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30,
                        )
                        self.assertEqual(r_cpp.returncode, 0, r_cpp.stderr)

                    # 2. pre_pr_audit.py read-only probe (handles committed & unborn HEAD cleanly)
                    r_aud = subprocess.run(
                        [PYTHON, "-B", os.path.join(SCRIPTS_DIR, "pre_pr_audit.py"), "--repo", repo_dir, "--json"],
                        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60,
                    )
                    self.assertIn(r_aud.returncode, (0, 1), r_aud.stderr + r_aud.stdout)
                    audit_data = json.loads(r_aud.stdout)
                    self.assertIn("verdict", audit_data)

            # 3. model_router.py & doctor.py against real host with zero secret leaks
            with tempfile.TemporaryDirectory() as tmp_log:
                r_rt = subprocess.run(
                    [PYTHON, "-B", os.path.join(SCRIPTS_DIR, "model_router.py"), "--dry-run", "--json"],
                    capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30,
                )
                self.assertEqual(r_rt.returncode, 0, r_rt.stderr)
                json.loads(r_rt.stdout)

                r_doc = subprocess.run(
                    [PYTHON, "-B", os.path.join(SCRIPTS_DIR, "doctor.py"), "--log-root", tmp_log, "--json"],
                    capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30,
                )
                self.assertEqual(r_doc.returncode, 0, r_doc.stderr)
                self.assertEqual(json.loads(r_doc.stdout)["verdict"], "PASS")

                combined_io = r_rt.stdout + r_rt.stderr + r_doc.stdout + r_doc.stderr
                for pat in SECRET_LEAK_RES:
                    self.assertIsNone(pat.search(combined_io))

            # 4. cost_ledger.py benchmark simulation in temp file
            with tempfile.TemporaryDirectory() as tmp_trace:
                tpath = os.path.join(tmp_trace, "sim.jsonl")
                events = [
                    {"role": "scout", "model": "gemini-flash", "usage": {"input_tokens": 12000, "output_tokens": 1000, "cache_read_input_tokens": 40000}},
                    {"role": "builder", "model": "sonnet-5.5", "usage": {"input_tokens": 25000, "output_tokens": 3500, "cache_read_input_tokens": 60000}},
                    {"role": "adversary", "model": "opus-5.5", "usage": {"input_tokens": 8000, "output_tokens": 1500, "cache_read_input_tokens": 20000}},
                ]
                with open(tpath, "w", encoding="utf-8", newline="\n") as tf:
                    for ev in events:
                        tf.write(json.dumps(ev) + "\n")
                r_led = subprocess.run(
                    [PYTHON, "-B", os.path.join(SCRIPTS_DIR, "cost_ledger.py"), "--trace", tpath, "--repo-label", "PR-Hunter #v2"],
                    capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30,
                )
                self.assertEqual(r_led.returncode, 0, r_led.stderr)
                receipt_lines = [ln for ln in r_led.stdout.strip().splitlines() if ln.strip()]
                self.assertEqual(len(receipt_lines), 4)
        finally:
            # 5. Forensic zero-disturbance verification across all probed repos
            for repo_dir in repos:
                after = _snapshot_repo(repo_dir)
                self.assertEqual(after, snapshots_before[repo_dir], "Disturbance detected in {}".format(repo_dir))


if __name__ == "__main__":
    unittest.main()
