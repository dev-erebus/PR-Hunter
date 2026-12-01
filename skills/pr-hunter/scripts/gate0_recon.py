#!/usr/bin/env python3
"""PR-Hunter Gate 0 reconnaissance.

REST-based checks via `gh api` for target repository:
  - Repo rulebooks (CONTRIBUTING.md, .github/CONTRIBUTING.md, AGENTS.md, .github/PULL_REQUEST_TEMPLATE.md)
  - Issue state
  - Mentioning PRs (open vs closed)
  - Open-PR file overlap

Exit codes:
  0 = CLEAR (uncontested)
  1 = CONTESTED (closed/missing issue, open mentioning PR, or open PR file overlap)
  2 = Fatal CLI / API / slug validation error

Supports --json for deterministic machine-readable output.
"""
import argparse
import json
import re
import subprocess
import sys
import urllib.parse

RULEBOOK_PATHS = (
    "CONTRIBUTING.md",
    ".github/CONTRIBUTING.md",
    "AGENTS.md",
    ".github/PULL_REQUEST_TEMPLATE.md",
)

SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


class ReconFatalError(Exception):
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
        raise ReconFatalError("Invalid owner/repo slug: '{}'".format(slug))
    return owner, repo


def _run(cmd):
    """Execute a subprocess safely with UTF-8 replacement and timeout."""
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
        raise ReconFatalError(err.strip() or "gh command execution failed")
    combined = (err + "\n" + out).lower()
    if code != 0:
        is_http_404 = (
            re.search(r"\bhttp\s+404\b", combined) is not None
            or re.search(r'"status"\s*:\s*"?404"?', combined) is not None
            or "not found (http 404)" in combined
            or re.search(r"(?:^|\s)404\b", combined) is not None
        )
        if is_http_404:
            return None, 404
        msg = err.strip() or out.strip() or "gh api failed with exit {}".format(code)
        raise ReconFatalError(msg)
    if not out.strip():
        return {}, 200
    try:
        return json.loads(out), 200
    except (json.JSONDecodeError, ValueError) as exc:
        raise ReconFatalError("Invalid JSON from gh api {}: {}".format(path, exc))


def check_rulebooks(owner, repo):
    """Check for repo contribution rulebooks and PR templates."""
    validate_repo_slug(owner, repo)
    found = {}
    for fname in RULEBOOK_PATHS:
        url = "repos/{}/{}/contents/{}".format(owner, repo, fname)
        _data, status = _get(url)
        if status == 200:
            found[fname] = True
        elif status == 404:
            found[fname] = False
        else:
            raise ReconFatalError(
                "Failed checking rulebook {} (status {})".format(fname, status)
            )
    return found


def check_issue(owner, repo, issue_num):
    """Get issue state, title, and labels."""
    validate_repo_slug(owner, repo)
    url = "repos/{}/{}/issues/{}".format(owner, repo, issue_num)
    data, status = _get(url)
    if data and status == 200:
        return {
            "number": data.get("number"),
            "title": data.get("title", ""),
            "state": data.get("state", "unknown"),
            "labels": [la.get("name", "") for la in data.get("labels", [])],
        }
    if status == 404:
        return {"number": issue_num, "state": "not_found", "error": 404}
    raise ReconFatalError(
        "Failed fetching issue #{} (status {})".format(issue_num, status)
    )


def check_mentioning_prs(owner, repo, issue_num):
    """Find PRs mentioning the issue (recording open/closed state)."""
    validate_repo_slug(owner, repo)
    query = urllib.parse.quote(
        "repo:{}/{} is:pr {}".format(owner, repo, issue_num),
        safe=":+",
    )
    url = "search/issues?q={}&per_page=30".format(query)
    data, status = _get(url)
    if status == 404:
        return []
    if not (data is not None and status == 200):
        raise ReconFatalError(
            "Failed searching mentioning PRs (status {})".format(status)
        )
    return [
        {
            "number": item["number"],
            "title": item.get("title", ""),
            "state": item.get("state", "open"),
        }
        for item in data.get("items", [])
    ]


def check_open_pr_overlap(owner, repo, target_files):
    """Check if any open PRs touch the same target files."""
    validate_repo_slug(owner, repo)
    url = "repos/{}/{}/pulls?state=open&per_page=30".format(owner, repo)
    data, status = _get(url)
    if status != 200 or not isinstance(data, list):
        raise ReconFatalError(
            "Failed listing open PRs (status {})".format(status)
        )
    overlaps = []
    target_set = set(target_files)
    for pr in data:
        pr_num = pr.get("number")
        if pr_num is None:
            continue
        files_url = "repos/{}/{}/pulls/{}/files?per_page=100".format(
            owner, repo, pr_num
        )
        files_data, fs = _get(files_url)
        if fs == 404:
            continue
        if fs != 200 or not isinstance(files_data, list):
            raise ReconFatalError(
                "Failed listing files for PR #{} (status {})".format(pr_num, fs)
            )
        pr_files = {f.get("filename", "") for f in files_data if f.get("filename")}
        common = sorted(target_set & pr_files)
        if common:
            overlaps.append({
                "pr": pr_num,
                "title": pr.get("title", ""),
                "overlapping_files": common,
            })
    return overlaps


def recon(owner, repo, issue_num=None, target_files=None):
    """Run full Gate 0 recon and determine contested status."""
    validate_repo_slug(owner, repo)
    result = {"owner": owner, "repo": repo}
    result["rulebooks"] = check_rulebooks(owner, repo)

    reasons = []
    if issue_num is not None:
        issue = check_issue(owner, repo, issue_num)
        result["issue"] = issue
        if issue.get("state") != "open":
            reasons.append("Issue #{} is {}".format(issue_num, issue.get("state")))

        mentioning = check_mentioning_prs(owner, repo, issue_num)
        result["mentioning_prs"] = mentioning
        open_prs = [p for p in mentioning if p.get("state", "open") == "open"]
        result["open_mentioning_prs"] = open_prs
        if open_prs:
            reasons.append("{} open PR(s) mention issue #{}".format(len(open_prs), issue_num))

    if target_files:
        overlaps = check_open_pr_overlap(owner, repo, target_files)
        result["pr_file_overlaps"] = overlaps
        if overlaps:
            reasons.append("{} open PR(s) overlap target files".format(len(overlaps)))
    else:
        result["pr_file_overlaps"] = []

    result["contested"] = len(reasons) > 0
    result["contest_reasons"] = reasons
    return result


def main():
    parser = argparse.ArgumentParser(description="PR-Hunter Gate 0 reconnaissance")
    parser.add_argument("owner", nargs="?", help="Repository owner")
    parser.add_argument("repo", nargs="?", help="Repository name")
    parser.add_argument("--repo", dest="repo_slug", default=None, help="owner/repo slug")
    parser.add_argument("--issue", type=int, default=None, help="Issue number")
    parser.add_argument("--files", nargs="*", default=None, help="Target files")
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

    if not owner or not repo:
        msg = "Usage: gate0_recon.py <owner> <repo> [--issue N] [--files f1 f2] [--json]"
        if args.json:
            print(json.dumps({"error": msg}, indent=2))
        else:
            print(msg, file=sys.stderr)
        sys.exit(2)

    try:
        validate_repo_slug(owner, repo)
        result = recon(owner, repo, args.issue, args.files)
    except ReconFatalError as exc:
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
        status_label = "CONTESTED" if result["contested"] else "CLEAR"
        print("Gate 0 Recon: {}/{} [{}]".format(owner, repo, status_label))
        for name, exists in result["rulebooks"].items():
            print("  {}: {}".format(name, "FOUND" if exists else "MISSING"))
        if "issue" in result:
            iss = result["issue"]
            print("  Issue #{}: {} -- {}".format(
                iss.get("number"), iss.get("state"), iss.get("title", "")
            ))
        if "mentioning_prs" in result:
            prs = result["mentioning_prs"]
            open_cnt = len(result.get("open_mentioning_prs", []))
            print("  Mentioning PRs: {} ({} open)".format(len(prs), open_cnt))
            for p in prs:
                print("    PR #{} [{}]: {}".format(p["number"], p.get("state", "open"), p["title"]))
        ovs = result.get("pr_file_overlaps", [])
        if args.files or ovs:
            print("  File overlaps with open PRs: {}".format(len(ovs)))
            for o in ovs:
                print("    PR #{}: {}".format(o["pr"], ", ".join(o["overlapping_files"])))

    sys.exit(1 if result["contested"] else 0)


if __name__ == "__main__":
    main()
