#!/usr/bin/env python3
"""PR-Hunter pre-PR audit.

Checks before submitting a PR:
  - Git repository & explicit --base verification (fail-closed, exit 2 on error)
  - Deterministic base detection (upstream/main, origin/main, main/master, HEAD~1, or portable empty tree)
  - Working tree cleanliness (untracked and modified files)
  - Origin parity (ahead/behind) and optional --remote-branch SHA verification
  - WIP/slop commit message check
  - git diff --check (whitespace & conflict markers, fail-closed on exit 128)
  - Diff-based slop, debug, and smart-punctuation scan
  - Security scan (.env files, real secret tokens, hardcoded user home paths)
  - Hygiene scan (external log isolation, binary/vault artifacts, CRLF, UTF-8 BOM)
  - Non-blocking warnings (missing tests, blast radius, manifest edits, code emojis, AI narrator comments)
  - Multi-language call-site grep target extraction
  - Optional live upstream PR file-clash check via --upstream-repo

Exit codes:
  0 = PASS
  1 = FAIL (hard audit violations detected)
  2 = Fatal CLI / Git / API / validation error

Supports --json for deterministic machine-readable output.
"""
import argparse
import json
import os
import re
import subprocess
import sys

SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")

SLOP_PATTERNS = [
    ("TODO", re.compile(r"\bTODO\b")),
    ("FIXME", re.compile(r"\bFIXME\b")),
    ("XXX", re.compile(r"\bXXX\b")),
    ("HACK", re.compile(r"\bHACK\b")),
    ("DEBUG_PRINT", re.compile(r"\bDEBUG_PRINT\b")),
    ("printf(", re.compile(r"\bprintf\s*\(")),
    ("std::cout", re.compile(r"\bstd::cout\b")),
    ("std::cerr", re.compile(r"\bstd::cerr\b")),
    ("console.log(", re.compile(r"\bconsole\.log\s*\(")),
    ("breakpoint()", re.compile(r"\bbreakpoint\s*\(")),
    ("pdb.set_trace(", re.compile(r"\bpdb\.set_trace\s*\(")),
    ("debugger", re.compile(r"\bdebugger\b")),
    ("Binding.pry", re.compile(r"\bBinding\.pry\b")),
    ("byebug", re.compile(r"\bbyebug\b")),
]

SECRET_PATTERNS = [
    ("github_pat", re.compile(r"\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("sk_secret_key", re.compile(r"\bsk-[A-Za-z0-9]{20,}\b")),
    ("private_key_block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
]

LOCAL_PATH_PATTERNS = [
    ("hardcoded_linux_home", re.compile(r"/home/[A-Za-z0-9._-]+/")),
    ("hardcoded_macos_home", re.compile(r"/Users/[A-Za-z0-9._-]+/")),
    ("hardcoded_windows_home", re.compile(r"[A-Za-z]:\\Users\\[A-Za-z0-9._-]+\\")),
]

ALLOWED_ENV_TEMPLATES = {".env.example", ".env.sample", ".env.template"}
EXTERNAL_LOG_FILES = {"COMMAND_LOG.md", "TIMELINE.md", "ERROR_LOG.md"}
BINARY_EXTS = {
    ".o", ".obj", ".so", ".dll", ".dylib", ".exe",
    ".a", ".lib", ".pyc", ".db", ".sqlite",
}

MANIFEST_FILES = {
    "package.json",
    "package-lock.json",
    "Cargo.toml",
    "Cargo.lock",
    "pyproject.toml",
    "CMakeLists.txt",
}
REQUIREMENTS_RE = re.compile(r"^requirements.*\.txt$")

SMART_PUNCT = (
    "\u2018",  # left single quotation mark
    "\u2019",  # right single quotation mark
    "\u201c",  # left double quotation mark
    "\u201d",  # right double quotation mark
    "\u2013",  # en dash
    "\u2014",  # em dash
)

DOC_EXTS = {".md", ".markdown", ".rst", ".adoc", ".txt"}
SOURCE_CODE_EXTS = {
    ".py", ".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx",
    ".rs", ".go", ".js", ".jsx", ".ts", ".tsx", ".java", ".cs", ".rb",
    ".swift", ".kt", ".scala", ".php", ".sh",
}

EMOJI_RE = re.compile(r"[\U0001F300-\U0001FAFF\u2600-\u27BF]")
NARRATOR_COMMENT_RE = re.compile(
    r"(?://|#)\s*(?:Added to fix|Here we\s|Now we\s|This ensures|This change\s|Note that we\s)",
    re.IGNORECASE,
)

CONFLICT_RE = re.compile(r"^(?:<{7}(?:\s|$)|={7}$|>{7}(?:\s|$))")
WIP_RE = re.compile(
    r"(?:^|\s)(?:fixup!|squash!)|\b(?:wip|tmp|temp|oops)\b",
    re.IGNORECASE,
)

CALL_KEYWORDS = {
    "if", "else", "elif", "for", "while", "switch", "case", "return",
    "sizeof", "typeof", "alignof", "decltype", "catch", "throw", "new",
    "delete", "print", "println", "len", "str", "int", "float", "bool",
    "list", "dict", "set", "tuple", "def", "fn", "func", "pub", "async",
    "await", "class", "struct", "enum", "match", "loop", "assert",
    "static_cast", "dynamic_cast", "const_cast", "reinterpret_cast",
    "defined", "include", "not", "and", "or", "in", "is", "lambda",
    "with", "yield", "import", "from", "super", "self", "this",
}
CPP_QUALIFIED_RE = re.compile(r"\b([A-Za-z_]\w*(?:::[A-Za-z_]\w*)+)\s*\(")
PY_DEF_RE = re.compile(r"\b(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(")
RUST_FN_RE = re.compile(r"\b(?:pub\s+)?(?:async\s+)?fn\s+([A-Za-z_]\w*)\s*[<(]")
GENERIC_CALL_RE = re.compile(r"\b([A-Za-z_]\w*)\s*\(")


class AuditFatalError(Exception):
    """Raised on fatal CLI, git, validation, or API errors (exit code 2)."""


def validate_repo_slug(slug):
    """Strictly validate owner/repo slug against traversal or query injection."""
    if not slug or "/" not in slug or ".." in slug or not SLUG_RE.match(slug):
        raise AuditFatalError("Invalid owner/repo slug: '{}'".format(slug))
    owner, repo = slug.split("/", 1)
    if owner in (".", "..") or repo in (".", ".."):
        raise AuditFatalError("Invalid owner/repo slug: '{}'".format(slug))
    return owner, repo


def _run(cmd, cwd=None, input_bytes=None):
    """Execute subprocess capturing raw bytes (preserving CRLF) with UTF-8 replacement."""
    try:
        r = subprocess.run(
            cmd,
            input=input_bytes,
            capture_output=True,
            text=False,
            cwd=cwd,
            timeout=30,
            shell=False,
        )
        out = r.stdout.decode("utf-8", errors="replace") if r.stdout else ""
        err = r.stderr.decode("utf-8", errors="replace") if r.stderr else ""
        return r.returncode, out, err
    except FileNotFoundError:
        return -1, "", "command not found: {}".format(cmd[0])
    except subprocess.TimeoutExpired:
        return -1, "", "command timed out after 30s"
    except OSError as exc:
        return -1, "", str(exc)


def _gh_api(endpoint):
    """Call GitHub REST API via gh cli and return parsed JSON."""
    code, out, err = _run(["gh", "api", endpoint.lstrip("/")])
    if code != 0:
        msg = err.strip() or out.strip() or "gh api failed with exit {}".format(code)
        raise AuditFatalError(msg)
    try:
        return json.loads(out)
    except (json.JSONDecodeError, ValueError) as exc:
        raise AuditFatalError("Invalid JSON from gh api {}: {}".format(endpoint, exc))


def _verify_git_repo(repo_dir):
    """Ensure repo_dir is a valid git work tree; returns (head_sha_or_UNBORN, is_unborn)."""
    if not repo_dir or not os.path.isdir(repo_dir):
        raise AuditFatalError("Repository path does not exist: {}".format(repo_dir))
    code, out, err = _run(["git", "-C", repo_dir, "rev-parse", "--is-inside-work-tree"])
    if code != 0 or out.strip().lower() != "true":
        detail = err.strip() or out.strip() or "not a git repository"
        raise AuditFatalError("Not a valid git repository ({}): {}".format(repo_dir, detail))
    code, head_sha, _err = _run(["git", "-C", repo_dir, "rev-parse", "--verify", "--quiet", "HEAD"])
    if code != 0 or not head_sha.strip():
        return "UNBORN", True
    return head_sha.strip(), False


def install_pre_push_hook(repo_dir, force=False):
    """Install local .git/hooks/pre-push hook invoking pre_pr_audit.py without touching work tree."""
    _verify_git_repo(repo_dir)
    code, hook_rel, err = _run(["git", "-C", repo_dir, "rev-parse", "--git-path", "hooks/pre-push"])
    if code != 0 or not hook_rel.strip():
        raise AuditFatalError("Failed resolving hooks path: {}".format(err.strip()))
    hook_path = hook_rel.strip()
    if not os.path.isabs(hook_path):
        hook_path = os.path.abspath(os.path.join(repo_dir, hook_path))

    if os.path.exists(hook_path):
        try:
            with open(hook_path, encoding="utf-8", errors="replace") as hf:
                existing = hf.read()
        except OSError as exc:
            raise AuditFatalError("Unable to inspect existing pre-push hook {}: {}".format(hook_path, exc))
        if "# PR-Hunter pre-push hook" not in existing and not force:
            raise AuditFatalError(
                "Refusing to overwrite existing custom pre-push hook at {}; pass --force to replace".format(
                    hook_path
                )
            )

    os.makedirs(os.path.dirname(hook_path), exist_ok=True)
    script_posix = os.path.abspath(__file__).replace("\\", "/")
    hook_body = (
        "#!/usr/bin/env sh\n"
        "# PR-Hunter pre-push hook\n"
        "TOP=\"$(git rev-parse --show-toplevel)\" || exit 2\n"
        "exec python3 -B \"{}\" --repo \"$TOP\"\n"
    ).format(script_posix)

    with open(hook_path, "w", encoding="utf-8", newline="\n") as hf:
        hf.write(hook_body)
    os.chmod(hook_path, 0o755)

    return {
        "installed": True,
        "hook_path": hook_path,
        "repo_dir": repo_dir,
        "forced": bool(force),
    }


def _resolve_base(repo_dir, explicit_base=None):
    """Resolve base ref using strict deterministic precedence.

    1. Explicit --base: verify or fail closed (exit 2).
    2. Remote bases: upstream/main, then origin/main.
    3. Multi-commit repo (HEAD~1 exists): main, then master (even if == HEAD), else HEAD~1.
    4. Single-commit root repo (HEAD~1 does not exist): portable empty tree via --stdin.
    """
    if explicit_base is not None:
        code, out, err = _run(
            ["git", "-C", repo_dir, "rev-parse", "--verify", "--quiet", explicit_base]
        )
        if code != 0 or not out.strip():
            detail = err.strip() or "unknown revision"
            raise AuditFatalError(
                "Invalid --base reference '{}': {}".format(explicit_base, detail)
            )
        return explicit_base, False

    for remote_base in ("upstream/main", "origin/main"):
        code, out, _err = _run(
            ["git", "-C", repo_dir, "rev-parse", "--verify", "--quiet", remote_base]
        )
        if code == 0 and out.strip():
            return remote_base, False

    has_parent_code, _parent_out, _parent_err = _run(
        ["git", "-C", repo_dir, "rev-parse", "--verify", "--quiet", "HEAD~1"]
    )
    if has_parent_code == 0:
        for local_base in ("main", "master"):
            code, out, _err = _run(
                ["git", "-C", repo_dir, "rev-parse", "--verify", "--quiet", local_base]
            )
            if code == 0 and out.strip():
                return local_base, False
        return "HEAD~1", False

    code, out, err = _run(
        ["git", "-C", repo_dir, "hash-object", "-t", "tree", "--stdin"],
        input_bytes=b"",
    )
    empty_tree = out.strip()
    if code != 0 or not empty_tree:
        raise AuditFatalError(
            "Failed to resolve empty tree SHA: {}".format(err.strip() or "unknown error")
        )
    return empty_tree, True


def _parse_status_paths(porcelain_out):
    """Extract relative paths from `git status --porcelain -uall` output."""
    paths = []
    for line in porcelain_out.split("\n"):
        if not line.strip():
            continue
        raw = line[3:].rstrip("\r")
        if " -> " in raw:
            raw = raw.split(" -> ", 1)[1]
        if raw.startswith('"') and raw.endswith('"') and len(raw) >= 2:
            raw = raw[1:-1]
        if raw:
            paths.append(raw)
    return paths


def check_working_tree(repo_dir):
    code, out, err = _run(["git", "-C", repo_dir, "status", "--porcelain", "-uall"])
    if code != 0:
        raise AuditFatalError("git status failed: {}".format(err.strip()))
    dirty_lines = [line.rstrip("\r") for line in out.split("\n") if line.strip()]
    status_files = _parse_status_paths(out)
    return {
        "clean": len(dirty_lines) == 0,
        "dirty_count": len(dirty_lines),
        "files": status_files[:100],
    }


def check_origin_parity(repo_dir):
    code, out, _err = _run(
        ["git", "-C", repo_dir, "rev-list", "--left-right", "--count", "HEAD...@{upstream}"]
    )
    if code != 0:
        return {"status": "no_upstream"}
    parts = out.strip().split()
    if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():
        ahead, behind = int(parts[0]), int(parts[1])
        return {
            "ahead": ahead,
            "behind": behind,
            "in_sync": ahead == 0 and behind == 0,
        }
    return {"status": "unknown"}


def check_remote_branch(repo_dir, remote_branch, upstream_repo=None):
    """Verify local HEAD SHA matches remote branch SHA."""
    code, local_out, err = _run(["git", "-C", repo_dir, "rev-parse", "HEAD"])
    if code != 0 or not local_out.strip():
        raise AuditFatalError("Failed to read local HEAD SHA: {}".format(err.strip()))
    local_sha = local_out.strip()

    remote_sha = None
    if upstream_repo:
        owner, repo = validate_repo_slug(upstream_repo)
        branch_name = remote_branch.split("/", 1)[-1] if "/" in remote_branch else remote_branch
        data = _gh_api("repos/{}/{}/git/ref/heads/{}".format(owner, repo, branch_name))
        if isinstance(data, dict):
            obj = data.get("object") or {}
            remote_sha = obj.get("sha")
    else:
        code, ls_out, ls_err = _run(["git", "-C", repo_dir, "ls-remote", "origin", remote_branch])
        if code == 0 and ls_out.strip():
            remote_sha = ls_out.strip().split()[0]
        else:
            code2, ref_out, ref_err = _run(
                ["git", "-C", repo_dir, "rev-parse", "--verify", "--quiet", remote_branch]
            )
            if code2 == 0 and ref_out.strip():
                remote_sha = ref_out.strip()
            else:
                detail = ls_err.strip() or ref_err.strip() or "unable to resolve remote branch"
                raise AuditFatalError(
                    "Remote branch '{}' check failed: {}".format(remote_branch, detail)
                )

    if not remote_sha:
        raise AuditFatalError("Remote SHA missing for branch '{}'".format(remote_branch))

    return {
        "branch": remote_branch,
        "local_sha": local_sha,
        "remote_sha": remote_sha,
        "matched": local_sha == remote_sha,
    }


def check_commits(repo_dir, base_ref, is_empty_tree):
    """Return (commits_ahead, wip_commits)."""
    cmd = ["git", "-C", repo_dir, "log", "--format=%h %s"]
    cmd.append("HEAD" if is_empty_tree else "{}..HEAD".format(base_ref))
    code, out, err = _run(cmd)
    if code != 0:
        raise AuditFatalError("git log failed: {}".format(err.strip()))
    commits_ahead = [line.strip() for line in out.split("\n") if line.strip()]
    wip_commits = [line for line in commits_ahead if WIP_RE.search(line)]
    return commits_ahead, wip_commits


def check_diff_check(repo_dir, base_ref):
    """Run git diff --check with strict fail-closed error handling."""
    code, out, err = _run(["git", "-C", repo_dir, "diff", "--check", base_ref, "HEAD"])
    issues = [line.rstrip("\r") for line in out.split("\n") if line.strip()]
    if code == 0:
        return {"clean": True, "issues": []}
    if code in (1, 2) and issues:
        return {"clean": False, "issues": issues[:50]}
    err_msg = err.strip() or out.strip() or "git diff --check failed with exit code {}".format(code)
    return {"clean": False, "issues": [err_msg]}


def _is_doc_file(relpath):
    norm = relpath.replace("\\", "/").lower()
    base = os.path.basename(norm)
    _, ext = os.path.splitext(base)
    return ext in DOC_EXTS or base in {"readme", "license", "changelog", "contributing", "authors"}


def _is_test_file(relpath):
    norm = relpath.replace("\\", "/").lower()
    parts = [p for p in norm.split("/") if p]
    base = parts[-1] if parts else ""
    if any(seg in {"test", "tests", "spec", "specs", "__tests__"} for seg in parts[:-1]):
        return True
    if base.startswith("test_"):
        return True
    return any(
        base.endswith(suf)
        for suf in (
            "_test.py", "_test.cpp", "_test.cc", "_test.c", "_test.go", "_test.rs",
            ".test.js", ".test.ts", ".test.jsx", ".test.tsx", ".spec.js", ".spec.ts",
        )
    )


def _is_source_code_file(relpath):
    if _is_doc_file(relpath) or _is_test_file(relpath):
        return False
    _, ext = os.path.splitext(relpath.lower())
    return ext in SOURCE_CODE_EXTS


def extract_call_site_targets(diff_text):
    """Extract function/method call-site grep targets across C++, Python, Rust, etc."""
    targets = []
    seen = set()

    def _add(sym):
        if sym and sym not in CALL_KEYWORDS and sym not in seen:
            seen.add(sym)
            targets.append(sym)

    for raw_line in diff_text.split("\n"):
        line = raw_line.rstrip("\r")
        if not line.startswith("+") or line.startswith("+++"):
            continue
        code_line = line[1:]
        for match in CPP_QUALIFIED_RE.finditer(code_line):
            _add(match.group(1))
        for match in PY_DEF_RE.finditer(code_line):
            _add(match.group(1))
        for match in RUST_FN_RE.finditer(code_line):
            _add(match.group(1))
        for match in GENERIC_CALL_RE.finditer(code_line):
            _add(match.group(1))
    return targets


def scan_file_artifacts(all_files):
    """Check changed and untracked files for .env secrets, external logs, binaries, and .obsidian/."""
    security_hits = []
    hygiene_hits = []

    for rel in all_files:
        norm = rel.replace("\\", "/").strip("/")
        if not norm:
            continue
        parts = norm.split("/")
        base = parts[-1]
        _, ext = os.path.splitext(base.lower())

        if (base == ".env" or base.startswith(".env.")) and base not in ALLOWED_ENV_TEMPLATES:
            security_hits.append({
                "file": norm,
                "line": 0,
                "pattern": "dotenv_file",
                "text": "Forbidden .env file: {}".format(norm),
            })

        if base in EXTERNAL_LOG_FILES:
            hygiene_hits.append({
                "file": norm,
                "line": 0,
                "pattern": "external_log_leak",
                "text": "External PR-Hunter log leaked inside target repo: {}".format(norm),
            })

        if ".obsidian" in parts:
            hygiene_hits.append({
                "file": norm,
                "line": 0,
                "pattern": "obsidian_vault_artifact",
                "text": "Vault artifact inside target repo: {}".format(norm),
            })

        if ext in BINARY_EXTS:
            hygiene_hits.append({
                "file": norm,
                "line": 0,
                "pattern": "binary_artifact",
                "text": "Binary/build artifact in repo: {}".format(norm),
            })

    return security_hits, hygiene_hits


def scan_diff(diff_text):
    """Scan added diff lines for slop, conflicts, secrets, local paths, hygiene, and warnings."""
    slop_hits = []
    conflict_hits = []
    security_hits = []
    hygiene_hits = []
    warnings = []
    seen_warnings = set()
    added_line_count = 0

    current_file = ""
    current_line = 0

    def _warn(msg):
        if msg not in seen_warnings:
            seen_warnings.add(msg)
            warnings.append(msg)

    for raw_line in diff_text.split("\n"):
        if raw_line.startswith("+++ "):
            target = raw_line[4:].rstrip("\r").strip()
            current_file = target[2:] if target.startswith("b/") else ""
            continue
        if raw_line.startswith("@@ "):
            m = re.search(r"\+(\d+)", raw_line)
            current_line = int(m.group(1)) if m else 0
            continue
        if not raw_line.startswith("+") or raw_line.startswith("+++"):
            continue

        added_line_count += 1
        has_cr = raw_line.endswith("\r")
        content = raw_line[1:].rstrip("\r")
        line_no = current_line
        current_line += 1

        if not current_file:
            continue

        _, ext = os.path.splitext(current_file.lower())
        is_binary = ext in BINARY_EXTS
        is_doc = _is_doc_file(current_file)
        is_test = _is_test_file(current_file)

        if not is_binary:
            if has_cr:
                hygiene_hits.append({
                    "file": current_file,
                    "line": line_no,
                    "pattern": "crlf",
                    "text": "CRLF line ending detected",
                })
            if "\ufeff" in content:
                hygiene_hits.append({
                    "file": current_file,
                    "line": line_no,
                    "pattern": "utf8_bom",
                    "text": "UTF-8 BOM detected",
                })

        if CONFLICT_RE.match(content):
            conflict_hits.append({
                "file": current_file,
                "line": line_no,
                "pattern": "conflict_marker",
                "text": content.rstrip()[:120],
            })

        for label, pat in SECRET_PATTERNS:
            if pat.search(content):
                security_hits.append({
                    "file": current_file,
                    "line": line_no,
                    "pattern": label,
                    "text": "[REDACTED SECRET MATCH: {}]".format(label),
                })

        if not is_doc and not is_test:
            for label, pat in LOCAL_PATH_PATTERNS:
                if pat.search(content):
                    security_hits.append({
                        "file": current_file,
                        "line": line_no,
                        "pattern": label,
                        "text": content.rstrip()[:120],
                    })

        if is_doc:
            continue

        for label, pat in SLOP_PATTERNS:
            if pat.search(content):
                slop_hits.append({
                    "file": current_file,
                    "line": line_no,
                    "pattern": label,
                    "text": content.rstrip()[:120],
                })

        for sp in SMART_PUNCT:
            if sp in content:
                slop_hits.append({
                    "file": current_file,
                    "line": line_no,
                    "pattern": "smart_punct",
                    "text": content.rstrip()[:120],
                })
                break

        if EMOJI_RE.search(content):
            _warn("Code emoji in {}:{}".format(current_file, line_no))

        if NARRATOR_COMMENT_RE.search(content):
            _warn("AI narrator comment in {}:{}".format(current_file, line_no))

    return {
        "slop_hits": slop_hits[:100],
        "conflict_hits": conflict_hits[:50],
        "security_hits": security_hits[:50],
        "hygiene_hits": hygiene_hits[:50],
        "warnings": warnings[:50],
        "added_line_count": added_line_count,
    }


def collect_structural_warnings(changed_files, added_line_count):
    """Generate non-blocking structural/hygiene warnings for changed files."""
    warnings = []
    if not changed_files:
        return warnings

    has_source = any(_is_source_code_file(f) for f in changed_files)
    has_test = any(_is_test_file(f) for f in changed_files)
    if has_source and not has_test:
        warnings.append("Source files changed without corresponding test file changes")

    if added_line_count > 500 or len(changed_files) > 15:
        warnings.append(
            "Large blast radius: {} added line(s) across {} changed file(s)".format(
                added_line_count, len(changed_files)
            )
        )

    for rel in changed_files:
        base = os.path.basename(rel)
        if base in MANIFEST_FILES or REQUIREMENTS_RE.match(base):
            warnings.append("Dependency/build manifest modified: {}".format(rel))

    return warnings


def check_upstream_clashes(upstream_repo, changed_files):
    """Check open PRs in upstream_repo for overlapping changed files."""
    owner, repo = validate_repo_slug(upstream_repo)
    if not changed_files:
        return []
    pulls = _gh_api("repos/{}/{}/pulls?state=open&per_page=30".format(owner, repo))
    clashes = []
    changed_set = set(changed_files)
    if isinstance(pulls, list):
        for pr in pulls:
            pr_num = pr.get("number")
            if pr_num is None:
                continue
            pr_files = _gh_api(
                "repos/{}/{}/pulls/{}/files?per_page=100".format(owner, repo, pr_num)
            )
            if isinstance(pr_files, list):
                names = {f.get("filename", "") for f in pr_files if f.get("filename")}
                common = sorted(changed_set & names)
                if common:
                    clashes.append({
                        "pr": pr_num,
                        "title": pr.get("title", ""),
                        "overlapping_files": common,
                    })
    return clashes


def audit(
    repo_dir,
    base=None,
    upstream_repo=None,
    remote_branch=None,
    check_upstream=False,
):
    """Run full pre-PR audit on repo_dir and return structured result dict."""
    if upstream_repo is not None:
        validate_repo_slug(upstream_repo)

    head_sha, is_unborn = _verify_git_repo(repo_dir)
    if is_unborn:
        if base is not None:
            _resolve_base(repo_dir, explicit_base=base)
        code_et, out_et, err_et = _run(
            ["git", "-C", repo_dir, "hash-object", "-t", "tree", "--stdin"],
            input_bytes=b"",
        )
        base_ref = out_et.strip()
        if code_et != 0 or not base_ref:
            raise AuditFatalError("Failed to resolve empty tree SHA: {}".format(err_et.strip()))
        working_tree = check_working_tree(repo_dir)
        origin_parity = {"status": "unborn_head"}
        commits_ahead = []
        wip_commits = []
        code_dc, out_dc, err_dc = _run(["git", "-C", repo_dir, "diff", "--cached", "--check", base_ref])
        if code_dc == 0:
            diff_check = {"clean": True, "issues": []}
        elif code_dc in (1, 2) and out_dc.strip():
            diff_check = {"clean": False, "issues": [ln.rstrip("\r") for ln in out_dc.split("\n") if ln.strip()]}
        else:
            diff_check = {"clean": False, "issues": [err_dc.strip() or "git diff --cached --check failed"]}
        code_u0, diff_u0, err_u0 = _run(["git", "-C", repo_dir, "diff", "--cached", "-U0", base_ref])
        if code_u0 != 0:
            raise AuditFatalError("git diff --cached -U0 failed: {}".format(err_u0.strip()))
        code_stat, diff_stat, err_stat = _run(["git", "-C", repo_dir, "diff", "--cached", "--stat", base_ref])
        if code_stat != 0:
            raise AuditFatalError("git diff --cached --stat failed: {}".format(err_stat.strip()))
        code_names, names_out, err_names = _run(["git", "-C", repo_dir, "diff", "--cached", "--name-only", base_ref])
        if code_names != 0:
            raise AuditFatalError("git diff --cached --name-only failed: {}".format(err_names.strip()))
    else:
        base_ref, is_empty_tree = _resolve_base(repo_dir, explicit_base=base)

        working_tree = check_working_tree(repo_dir)
        origin_parity = check_origin_parity(repo_dir)
        commits_ahead, wip_commits = check_commits(repo_dir, base_ref, is_empty_tree)
        diff_check = check_diff_check(repo_dir, base_ref)

        code_u0, diff_u0, err_u0 = _run(
            ["git", "-C", repo_dir, "diff", "-U0", base_ref, "HEAD"]
        )
        if code_u0 != 0:
            raise AuditFatalError("git diff -U0 failed: {}".format(err_u0.strip()))

        code_stat, diff_stat, err_stat = _run(
            ["git", "-C", repo_dir, "diff", "--stat", base_ref, "HEAD"]
        )
        if code_stat != 0:
            raise AuditFatalError("git diff --stat failed: {}".format(err_stat.strip()))

        code_names, names_out, err_names = _run(
            ["git", "-C", repo_dir, "diff", "--name-only", base_ref, "HEAD"]
        )
        if code_names != 0:
            raise AuditFatalError("git diff --name-only failed: {}".format(err_names.strip()))

    changed_files = [
        line.rstrip("\r").strip() for line in names_out.split("\n") if line.strip()
    ]
    all_touched = sorted(set(changed_files) | set(working_tree["files"]))

    file_sec_hits, file_hyg_hits = scan_file_artifacts(all_touched)
    diff_findings = scan_diff(diff_u0)
    call_site_targets = extract_call_site_targets(diff_u0)

    slop_scan = diff_findings["slop_hits"]
    conflict_hits = diff_findings["conflict_hits"]
    security_hits = file_sec_hits + diff_findings["security_hits"]
    hygiene_hits = file_hyg_hits + diff_findings["hygiene_hits"]

    warnings = (
        collect_structural_warnings(changed_files, diff_findings["added_line_count"])
        + diff_findings["warnings"]
    )

    whitespace_clean = diff_check["clean"] and len(conflict_hits) == 0
    if conflict_hits:
        diff_check["clean"] = False
        for ch in conflict_hits:
            diff_check["issues"].append(
                "{}:{}: leftover conflict marker".format(ch["file"], ch["line"])
            )

    clashes = []
    if upstream_repo:
        clashes = check_upstream_clashes(upstream_repo, changed_files)

    remote_parity = None
    if remote_branch:
        remote_parity = check_remote_branch(repo_dir, remote_branch, upstream_repo=upstream_repo)

    failures = []
    if not working_tree["clean"]:
        failures.append("Working tree is dirty ({} file(s))".format(working_tree["dirty_count"]))
    if not whitespace_clean:
        failures.extend(diff_check["issues"] or ["Whitespace or diff-check error"])
    if wip_commits:
        failures.append("Found {} WIP/slop commit(s)".format(len(wip_commits)))
    if slop_scan:
        failures.append("Found {} slop/smart-punctuation hit(s)".format(len(slop_scan)))
    if security_hits:
        failures.append("Found {} security/secret/path leak hit(s)".format(len(security_hits)))
    if hygiene_hits:
        failures.append("Found {} hygiene/artifact/line-ending hit(s)".format(len(hygiene_hits)))
    if clashes:
        failures.append("Found {} upstream PR file clash(es)".format(len(clashes)))
    if remote_parity is not None and not remote_parity["matched"]:
        failures.append(
            "Remote branch '{}' SHA mismatch (local={} != remote={})".format(
                remote_parity["branch"], remote_parity["local_sha"], remote_parity["remote_sha"]
            )
        )

    passed = len(failures) == 0
    verdict = "PASS" if passed else "FAIL"

    return {
        "repo_dir": repo_dir,
        "base": base_ref,
        "head_sha": head_sha,
        "verdict": verdict,
        "pass": passed,
        "commits_ahead": commits_ahead,
        "working_tree_clean": working_tree["clean"],
        "working_tree": working_tree,
        "origin_parity": origin_parity,
        "remote_parity": remote_parity,
        "wip_commits": wip_commits,
        "whitespace_clean": whitespace_clean,
        "diff_check": diff_check,
        "diff_stat": diff_stat.strip(),
        "changed_files": changed_files,
        "slop_hits": len(slop_scan),
        "slop_scan": slop_scan,
        "security_hits": security_hits,
        "hygiene_hits": hygiene_hits,
        "warnings": warnings,
        "call_site_targets": call_site_targets,
        "clashes": clashes,
        "failures": failures,
    }


def main():
    parser = argparse.ArgumentParser(description="PR-Hunter pre-PR audit")
    parser.add_argument("repo_dir", nargs="?", default=None, help="Path to git repo")
    parser.add_argument("--repo", dest="repo_opt", default=None, help="Path to git repo")
    parser.add_argument("--base", default=None, help="Explicit base git ref")
    parser.add_argument("--upstream-repo", default=None, help="Upstream owner/repo for clash check")
    parser.add_argument("--remote-branch", default=None, help="Remote branch for SHA parity check")
    parser.add_argument("--upstream", action="store_true", help="Check upstream drift")
    parser.add_argument("--install-hook", action="store_true", help="Install local git pre-push hook")
    parser.add_argument("--force", action="store_true", help="Overwrite existing non-PR-Hunter pre-push hook")
    parser.add_argument("--json", action="store_true", help="JSON output")
    args = parser.parse_args()

    repo_dir = args.repo_opt if args.repo_opt is not None else (args.repo_dir or ".")

    if args.install_hook:
        try:
            hook_res = install_pre_push_hook(repo_dir, force=args.force)
        except AuditFatalError as exc:
            if args.json:
                print(json.dumps({"installed": False, "error": str(exc)}, indent=2))
            else:
                print("ERROR: {}".format(exc), file=sys.stderr)
            sys.exit(2)
        except Exception as exc:
            if args.json:
                print(json.dumps({"installed": False, "error": str(exc)}, indent=2))
            else:
                print("ERROR: {}".format(exc), file=sys.stderr)
            sys.exit(2)
        if args.json:
            print(json.dumps(hook_res, indent=2))
        else:
            print("Installed PR-Hunter pre-push hook: {}".format(hook_res["hook_path"]))
        sys.exit(0)

    try:
        result = audit(
            repo_dir,
            base=args.base,
            upstream_repo=args.upstream_repo,
            remote_branch=args.remote_branch,
            check_upstream=args.upstream,
        )
    except AuditFatalError as exc:
        if args.json:
            print(json.dumps({"verdict": "ERROR", "pass": False, "error": str(exc)}, indent=2))
        else:
            print("ERROR: {}".format(exc), file=sys.stderr)
        sys.exit(2)
    except Exception as exc:
        if args.json:
            print(json.dumps({"verdict": "ERROR", "pass": False, "error": str(exc)}, indent=2))
        else:
            print("ERROR: {}".format(exc), file=sys.stderr)
        sys.exit(2)

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print("Pre-PR Audit: {} (base={})".format(result["verdict"], result["base"]))
        wt = result["working_tree"]
        print("  Working tree: {}".format(
            "clean" if wt["clean"] else "DIRTY ({} files)".format(wt["dirty_count"])
        ))
        op = result["origin_parity"]
        if "ahead" in op:
            print("  Origin parity: ahead={} behind={}".format(op["ahead"], op["behind"]))
        else:
            print("  Origin parity: {}".format(op.get("status", "unknown")))
        print("  WIP commits:   {}".format(len(result["wip_commits"])))
        print("  Whitespace:    {}".format(
            "clean" if result["whitespace_clean"] else "ISSUES ({})".format(len(result["diff_check"]["issues"]))
        ))
        print("  Slop hits:     {}".format(result["slop_hits"]))
        print("  Security hits: {}".format(len(result["security_hits"])))
        print("  Hygiene hits:  {}".format(len(result["hygiene_hits"])))
        if result["call_site_targets"]:
            print("  Call-site targets: {}".format(", ".join(result["call_site_targets"][:15])))
        if result["warnings"]:
            print("  WARNINGS:")
            for w in result["warnings"]:
                print("    - {}".format(w))
        for f in result["failures"]:
            print("  FAILURE: {}".format(f))

    sys.exit(0 if result["pass"] else 1)


if __name__ == "__main__":
    main()
