#!/usr/bin/env python3
"""PR-Hunter CI triage.

Fetches paginated CI job results via `gh api` (per_page=100) and classifies failures:
  RUNNER_TIMEOUT                  -- job exceeded time limit
  HARNESS_FAULT (0 failed tests)  -- test harness/framework crashed without test failures
  FORK_ENV_INFRA                  -- fork environment or CI infrastructure issue
  INSPECT_FAILURE                 -- actual code/test failure to investigate

Exit codes:
  0 = ALL GREEN (no failing jobs; skipped/cancelled jobs are non-failures)
  1 = FAILED CI JOBS present
  2 = Fatal CLI / API / slug validation error

Supports --json for deterministic machine-readable output.
"""
import argparse
import json
import re
import subprocess
import sys

SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")

FAIL_CONCLUSIONS = {"failure", "timed_out", "startup_failure", "action_required"}

TIMEOUT_SIGNALS = (
    "exceeded the maximum",
    "timed out",
    "timeout",
    "time limit exceeded",
    "runner timeout",
)
HARNESS_SIGNALS = (
    "0 failed tests",
    "0 tests failed",
    "no tests failed",
    "segfault",
    "sigsegv",
    "core dumped",
    "framework error",
    "fixture",
    "setup failed",
    "harness fault",
)
INFRA_SIGNALS = (
    "rate limit",
    "apt-get",
    "download failed",
    "network unreachable",
    "network error",
    "docker pull",
    "disk full",
    "no space",
    "could not resolve host",
    "502 bad gateway",
    "503 service unavailable",
    "fork env",
)

CATEGORIES = (
    "RUNNER_TIMEOUT",
    "HARNESS_FAULT (0 failed tests)",
    "FORK_ENV_INFRA",
    "INSPECT_FAILURE",
)

CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


class TriageFatalError(Exception):
    """Raised on fatal CLI, validation, or GitHub API errors (exit code 2)."""


def validate_repo_slug(owner, repo):
    """Strictly validate owner/repo slug against path traversal or query injection."""
    slug = "{}/{}".format(owner or "", repo or "")
    if (
        not owner
        or not repo
        or ".." in slug
        or owner in (".", "..")
        or repo in (".", "..")
        or not SLUG_RE.match(slug)
    ):
        raise TriageFatalError("Invalid owner/repo slug: '{}'".format(slug))
    return owner, repo


def _run(cmd):
    """Execute subprocess safely with UTF-8 replacement and timeout."""
    try:
        r = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            shell=False,
        )
        return r.returncode, r.stdout, r.stderr
    except FileNotFoundError:
        return -1, "", "command not found: {}".format(cmd[0])
    except subprocess.TimeoutExpired:
        return -1, "", "command timed out after 30s"
    except OSError as exc:
        return -1, "", str(exc)


def _get(endpoint):
    """Call GitHub REST API via `gh api` and return (parsed_json, status_code)."""
    path = endpoint.lstrip("/")
    code, out, err = _run(["gh", "api", path])
    if code < 0:
        raise TriageFatalError(err.strip() or "gh command execution failed")
    if code != 0:
        combined = (err + "\n" + out).lower()
        is_http_404 = (
            re.search(r"\bhttp\s+404\b", combined) is not None
            or re.search(r'"status"\s*:\s*"?404"?', combined) is not None
            or "not found (http 404)" in combined
            or re.search(r"(?:^|\s)404\b", combined) is not None
        )
        if is_http_404:
            return None, 404
        msg = err.strip() or out.strip() or "gh api failed with exit {}".format(code)
        raise TriageFatalError(msg)
    if not out.strip():
        return {}, 200
    try:
        return json.loads(out), 200
    except (json.JSONDecodeError, ValueError) as exc:
        raise TriageFatalError("Invalid JSON from gh api {}: {}".format(path, exc))


def _fetch_job_log(owner, repo, job_id):
    """Fetch job log text safely; handles binary/invalid UTF-8 bytes without crashing."""
    if not job_id:
        return ""
    path = "repos/{}/{}/actions/jobs/{}/logs".format(owner, repo, job_id)
    code, out, _err = _run(["gh", "api", path])
    if code != 0 or not out:
        return ""
    return CONTROL_CHARS_RE.sub("", out)


def _compact_tail(log_text, max_lines=15):
    """Extract compact sanitized log tail lines."""
    if not log_text:
        return []
    cleaned = CONTROL_CHARS_RE.sub("", log_text)
    lines = [ln.rstrip()[:200] for ln in cleaned.splitlines() if ln.strip()]
    return lines[-max_lines:]


def classify_failure(job, log_text=""):
    """Classify a failed job into one of the four PR-Hunter triage categories."""
    name = (job.get("name") or "").lower()
    conclusion = (job.get("conclusion") or "").lower()

    if conclusion == "timed_out":
        return "RUNNER_TIMEOUT"

    steps_text = " ".join(
        "{} {}".format(s.get("name", ""), s.get("conclusion", ""))
        for s in (job.get("steps") or [])
        if isinstance(s, dict)
    ).lower()
    inline_log = (job.get("log") or "").lower()
    combined = " ".join([name, conclusion, steps_text, inline_log, log_text.lower()])

    for sig in TIMEOUT_SIGNALS:
        if sig in combined:
            return "RUNNER_TIMEOUT"
    for sig in HARNESS_SIGNALS:
        if sig in combined:
            return "HARNESS_FAULT (0 failed tests)"
    for sig in INFRA_SIGNALS:
        if sig in combined:
            return "FORK_ENV_INFRA"

    return "INSPECT_FAILURE"


def fetch_jobs(owner, repo, run_id, page=1, per_page=100):
    """Fetch paginated jobs for a workflow run."""
    validate_repo_slug(owner, repo)
    url = "repos/{}/{}/actions/runs/{}/jobs?per_page={}&page={}".format(
        owner, repo, run_id, per_page, page
    )
    data, status = _get(url)
    if status == 200 and isinstance(data, dict):
        return data
    raise TriageFatalError(
        "Failed fetching jobs for run #{} (status {})".format(run_id, status)
    )


def triage_run(owner, repo, run_id, fetch_logs=True):
    """Triage all jobs in a workflow run across all pages."""
    validate_repo_slug(owner, repo)
    results = []
    page = 1
    total_fetched = 0
    while True:
        data = fetch_jobs(owner, repo, run_id, page=page, per_page=100)
        jobs = data.get("jobs", [])
        total = data.get("total_count", len(jobs))
        if not jobs:
            break
        for job in jobs:
            conclusion = (job.get("conclusion") or "").lower()
            entry = {
                "id": job.get("id"),
                "name": job.get("name", ""),
                "status": job.get("status", ""),
                "conclusion": conclusion,
            }
            if conclusion in FAIL_CONCLUSIONS:
                log_text = job.get("log") or ""
                if not log_text and fetch_logs:
                    log_text = _fetch_job_log(owner, repo, job.get("id"))
                entry["classification"] = classify_failure(job, log_text=log_text)
                tail = _compact_tail(log_text)
                if tail:
                    entry["error_tail"] = tail
            results.append(entry)
        total_fetched += len(jobs)
        if total_fetched >= total:
            break
        page += 1

    failed_jobs = [r for r in results if "classification" in r]
    summary = {}
    for cat in CATEGORIES:
        count = sum(1 for f in failed_jobs if f["classification"] == cat)
        if count > 0:
            summary[cat] = count

    passed_count = sum(1 for r in results if r["conclusion"] == "success")
    skipped_count = sum(1 for r in results if r["conclusion"] in ("skipped", "cancelled", "neutral"))

    return {
        "owner": owner,
        "repo": repo,
        "run_id": run_id,
        "total_jobs": len(results),
        "counts": {
            "total": len(results),
            "passed": passed_count,
            "skipped": skipped_count,
            "failed": len(failed_jobs),
        },
        "failed_jobs": failed_jobs,
        "failures": failed_jobs,
        "summary": summary,
    }


def main():
    parser = argparse.ArgumentParser(description="PR-Hunter CI triage")
    parser.add_argument("owner", nargs="?", help="Repository owner")
    parser.add_argument("repo", nargs="?", help="Repository name")
    parser.add_argument("--repo", dest="repo_slug", default=None, help="owner/repo slug")
    parser.add_argument("--run-id", type=int, default=None, help="Workflow run ID")
    parser.add_argument("--json", action="store_true", help="JSON output")
    args = parser.parse_args()

    owner, repo = args.owner, args.repo
    if args.repo_slug is not None:
        if "/" not in args.repo_slug:
            msg = "Invalid --repo '{}'; expected owner/repo".format(args.repo_slug)
            if args.json:
                print(json.dumps({"error": msg}, indent=2))
            else:
                print("ERROR: {}".format(msg), file=sys.stderr)
            sys.exit(2)
        owner, repo = args.repo_slug.split("/", 1)
    elif owner and not repo and "/" in owner:
        owner, repo = owner.split("/", 1)

    if not owner or not repo or not args.run_id:
        msg = "Usage: ci_triage.py <owner> <repo> --run-id <ID> [--json]"
        if args.json:
            print(json.dumps({"error": msg}, indent=2))
        else:
            print(msg, file=sys.stderr)
        sys.exit(2)

    try:
        validate_repo_slug(owner, repo)
        result = triage_run(owner, repo, args.run_id)
    except TriageFatalError as exc:
        if args.json:
            print(json.dumps({"error": str(exc)}, indent=2))
        else:
            print("ERROR: {}".format(exc), file=sys.stderr)
        sys.exit(2)
    except Exception as exc:
        if args.json:
            print(json.dumps({"error": str(exc)}, indent=2))
        else:
            print("ERROR: {}".format(exc), file=sys.stderr)
        sys.exit(2)

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print("CI Triage: {}/{} run #{}".format(owner, repo, args.run_id))
        print("  Total jobs: {}".format(result["total_jobs"]))
        print("  Failures:   {}".format(len(result["failed_jobs"])))
        for cat, count in result.get("summary", {}).items():
            print("    {}: {}".format(cat, count))
        for f in result["failed_jobs"]:
            print("  [{}] {} -- {}".format(
                f["classification"], f["name"], f["conclusion"]
            ))

    sys.exit(1 if result["failed_jobs"] else 0)


if __name__ == "__main__":
    main()
