#!/usr/bin/env python3
"""Validate PR-Hunter v2 repository structure, cleanliness, and publishability.

Checks:
  - Zero .obsidian/, Welcome.md, assets/, PNG/JPG/SVG/GIF/WEBP images, or __pycache__/pyc
  - Strict text hygiene across ALL repo files: LF only (no CRLF), no UTF-8 BOM,
    no trailing whitespace, and final trailing newline required
  - .gitignore entries (__pycache__/, *.py[cod], .venv/, .DS_Store, .obsidian/, .pytest_cache/)
  - CI workflow structure
  - Test files existence (test_pr_hunter.py, test_adversarial.py, test_real_repo_readonly.py)
  - Claude plugin manifests (JSON validity, kebab-case name, source)
  - models_catalog.json schema, all 3 tiers, and positive numeric pricing
  - SKILL.md frontmatter, <= 150 lines, <SKILL_DIR>/scripts/ usage, ~/.pr-hunter/logs/,
    prompt-injection rule, and all 7 reference files linked
  - All 7 reference files exist
  - All 9 scripts exist, declare --json, contain no /dev/null or shell=True
  - All 5 thin adapters point to AGENTS.md and remain <= 40 lines
  - All native subagents (.codex/agents/*.toml, .gemini/agents/*.md,
    .claude/agents/*.md, .github/agents/pr-hunter.agent.md) exist and parse cleanly
  - py_compile on every .py file into a temporary directory (leaves zero bytecode)
"""
import json
import os
import py_compile
import re
import sys
import tempfile

try:
    import tomllib  # Python 3.11+
except ImportError:
    tomllib = None

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

PASS_COUNT = 0
FAIL_COUNT = 0
ERRORS = []

ALL_SCRIPTS = (
    "gate0_recon.py",
    "pre_pr_audit.py",
    "host_check.py",
    "ci_triage.py",
    "model_router.py",
    "cost_ledger.py",
    "context_slice.py",
    "checkpoint.py",
    "doctor.py",
)

ALL_REFERENCES = (
    "gemini-tuning.md",
    "gates-checklist.md",
    "adversarial-testing.md",
    "comprehension-gate.md",
    "ci-triage-patterns.md",
    "codex-tuning.md",
    "routing-and-ledger.md",
)

SUBAGENT_ROLES = ("pr-scout", "pr-builder", "pr-adversary", "pr-gatekeeper")
ALLOWLISTED_IMAGES = {".github/banner.jpg"}
MAX_BANNER_BYTES = 500 * 1024


def check(name, condition, detail=""):
    global PASS_COUNT, FAIL_COUNT
    if condition:
        PASS_COUNT += 1
        print("  PASS  {}".format(name))
    else:
        FAIL_COUNT += 1
        msg = "  FAIL  {}".format(name)
        if detail:
            msg += " -- {}".format(detail)
        print(msg)
        ERRORS.append(msg)


def _read_text(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def validate_cleanliness_and_hygiene():
    print("\n[Cleanliness & Text Hygiene]")
    forbidden_dirs = []
    image_files = []
    bytecode_files = []
    welcome_files = []
    crlf_files = []
    bom_files = []
    trailing_ws_files = []
    no_final_nl_files = []

    image_exts = (".png", ".jpg", ".jpeg", ".svg", ".gif", ".webp")

    for root, dirs, files in os.walk(REPO_ROOT):
        if ".git" in dirs:
            dirs.remove(".git")
        for d in list(dirs):
            low = d.lower()
            if low in ("assets", ".obsidian", "__pycache__"):
                forbidden_dirs.append(os.path.relpath(os.path.join(root, d), REPO_ROOT))
        for fname in sorted(files):
            fpath = os.path.join(root, fname)
            rel = os.path.relpath(fpath, REPO_ROOT)
            rel_posix = rel.replace("\\", "/")
            low = fname.lower()
            if low == "welcome.md":
                welcome_files.append(rel)
            if low.endswith(image_exts):
                if rel_posix not in ALLOWLISTED_IMAGES:
                    image_files.append(rel)
                continue
            if low.endswith((".pyc", ".pyo")):
                bytecode_files.append(rel)
                continue

            with open(fpath, "rb") as f:
                raw = f.read()
            if raw.startswith(b"\xef\xbb\xbf"):
                bom_files.append(rel)
            if b"\r\n" in raw:
                crlf_files.append(rel)
            if raw and not raw.endswith(b"\n"):
                no_final_nl_files.append(rel)
            text = raw.decode("utf-8", errors="replace")
            for lineno, line in enumerate(text.split("\n"), 1):
                stripped = line.rstrip(" \t\r")
                if stripped != line:
                    trailing_ws_files.append("{}:{}".format(rel, lineno))
                    break

    banner_path = os.path.join(REPO_ROOT, ".github", "banner.jpg")
    banner_ok = os.path.isfile(banner_path) and os.path.getsize(banner_path) <= MAX_BANNER_BYTES
    banner_detail = (
        "{} bytes".format(os.path.getsize(banner_path))
        if os.path.isfile(banner_path)
        else "missing"
    )
    check("allowlisted .github/banner.jpg exists and <= 500 KB ({})".format(banner_detail), banner_ok)
    check("no assets/, .obsidian/, or __pycache__/ dirs", len(forbidden_dirs) == 0, str(forbidden_dirs))
    check("no Welcome.md file", len(welcome_files) == 0, str(welcome_files))
    check("no unapproved PNG/JPG/SVG/GIF/WEBP image files", len(image_files) == 0, str(image_files))
    check("no .pyc/.pyo bytecode files", len(bytecode_files) == 0, str(bytecode_files))
    check("no UTF-8 BOM in any repo file", len(bom_files) == 0, str(bom_files))
    check("no CRLF line endings in any repo file", len(crlf_files) == 0, str(crlf_files))
    check("no trailing whitespace in any repo file", len(trailing_ws_files) == 0, str(trailing_ws_files))
    check("all repo files end with final newline", len(no_final_nl_files) == 0, str(no_final_nl_files))


def validate_gitignore():
    print("\n[.gitignore & .gitattributes]")
    path = os.path.join(REPO_ROOT, ".gitignore")
    check(".gitignore exists", os.path.isfile(path))
    if os.path.isfile(path):
        content = _read_text(path)
        for entry in ("__pycache__/", "*.py[cod]", ".venv/", ".DS_Store", ".obsidian/", ".pytest_cache/"):
            check("contains '{}'".format(entry), entry in content)

    attr_path = os.path.join(REPO_ROOT, ".gitattributes")
    check(".gitattributes exists", os.path.isfile(attr_path))
    if os.path.isfile(attr_path):
        attr_content = _read_text(attr_path)
        check(".gitattributes contains 'eol=lf'", "eol=lf" in attr_content)


def validate_ci():
    print("\n[CI Workflow]")
    path = os.path.join(REPO_ROOT, ".github", "workflows", "ci.yml")
    check("ci.yml exists", os.path.isfile(path))
    if os.path.isfile(path):
        content = _read_text(path)
        check("references validate_repo.py", "validate_repo.py" in content)
        check("references unittest", "unittest" in content)
        check(
            "references python 3.10, 3.11, 3.12, and 3.13",
            all(v in content for v in ('"3.10"', '"3.11"', '"3.12"', '"3.13"')),
        )


def validate_tests():
    print("\n[Tests]")
    for fname in (
        "test_pr_hunter.py",
        "test_adversarial.py",
        "test_real_repo_readonly.py",
        "test_limits_and_structure.py",
    ):
        path = os.path.join(REPO_ROOT, "tests", fname)
        check("{} exists".format(fname), os.path.isfile(path))


def validate_claude_manifests():
    print("\n[Claude Plugin Manifests]")
    for fname in ("plugin.json", "marketplace.json"):
        path = os.path.join(REPO_ROOT, ".claude-plugin", fname)
        check("{} exists".format(fname), os.path.isfile(path))
        if os.path.isfile(path):
            try:
                data = json.loads(_read_text(path))
                check("{} valid JSON".format(fname), True)
                check("{} name is 'pr-hunter'".format(fname), data.get("name") == "pr-hunter")
                check("{} source is './'".format(fname), data.get("source") == "./")
                check("{} version is '2.0.0'".format(fname), data.get("version") == "2.0.0")
            except (json.JSONDecodeError, ValueError) as e:
                check("{} valid JSON".format(fname), False, str(e))


def validate_models_catalog():
    print("\n[Models Catalog]")
    path = os.path.join(REPO_ROOT, "skills", "pr-hunter", "data", "models_catalog.json")
    check("models_catalog.json exists", os.path.isfile(path))
    if os.path.isfile(path):
        try:
            data = json.loads(_read_text(path))
            check("models_catalog.json valid JSON", True)
            check("schema_version == '1.0'", data.get("schema_version") == "1.0")
            models = data.get("models", [])
            check("models list non-empty ({})".format(len(models)), isinstance(models, list) and len(models) >= 10)
            tiers = {m.get("tier") for m in models if isinstance(m, dict)}
            check(
                "all 3 tiers present in models",
                {"T1_FAST", "T2_WORKHORSE", "T3_FRONTIER"}.issubset(tiers),
            )
            pricing_ok = True
            for m in models:
                p = m.get("pricing_per_mtok", {})
                for k in ("input", "output", "cache_read", "cache_write"):
                    val = p.get(k)
                    if not isinstance(val, (int, float)) or val <= 0:
                        pricing_ok = False
            fb = data.get("fallback_pricing", {})
            for t in ("T1_FAST", "T2_WORKHORSE", "T3_FRONTIER"):
                tp = fb.get(t, {})
                for k in ("input", "output", "cache_read", "cache_write"):
                    val = tp.get(k)
                    if not isinstance(val, (int, float)) or val <= 0:
                        pricing_ok = False
            check("all models & fallback tiers have positive numeric pricing", pricing_ok)
        except (json.JSONDecodeError, ValueError) as e:
            check("models_catalog.json valid JSON", False, str(e))


def validate_skill_md():
    print("\n[SKILL.md]")
    path = os.path.join(REPO_ROOT, "skills", "pr-hunter", "SKILL.md")
    check("SKILL.md exists", os.path.isfile(path))
    if os.path.isfile(path):
        content = _read_text(path)
        lines = content.splitlines()
        check("has YAML frontmatter (starts with ---)", content.startswith("---"))
        fm_match = re.match(r"^---\s*\n(.*?)\n---", content, re.DOTALL)
        fm = fm_match.group(1) if fm_match else ""
        check("name: pr-hunter in frontmatter", "name: pr-hunter" in fm)
        desc_match = re.search(r"^description:\s*(.+)$", fm, re.MULTILINE)
        desc = desc_match.group(1).strip().strip("\"'") if desc_match else ""
        check(
            "frontmatter description 10..1024 chars ({} chars)".format(len(desc)),
            10 <= len(desc) <= 1024,
        )
        check("<= 150 lines ({} lines)".format(len(lines)), len(lines) <= 150)
        check("references <SKILL_DIR>/scripts/", "<SKILL_DIR>/scripts/" in content)
        check(
            "zero CWD-relative 'scripts/' invocations",
            re.search(r"(?:^|[^A-Za-z0-9_>/])scripts/[A-Za-z0-9_]+\.py", content) is None,
        )
        check("references ~/.pr-hunter/logs/", "~/.pr-hunter/logs/" in content)
        check("documents --json", "--json" in content)
        check("documents untrusted-data prompt-injection rule", "untrusted data" in content.lower())
        for ref_name in ALL_REFERENCES:
            check("SKILL.md references {}".format(ref_name), ref_name in content)
        for s_name in ALL_SCRIPTS:
            check("SKILL.md mentions {}".format(s_name), s_name in content)


def validate_references():
    print("\n[Skill References]")
    ref_dir = os.path.join(REPO_ROOT, "skills", "pr-hunter", "references")
    for fname in ALL_REFERENCES:
        path = os.path.join(ref_dir, fname)
        check("{} exists".format(fname), os.path.isfile(path))

    gc_path = os.path.join(ref_dir, "gates-checklist.md")
    if os.path.isfile(gc_path):
        gc = _read_text(gc_path).lower()
        check("gates-checklist includes test theater", "test theater" in gc)
        check("gates-checklist includes speculative abstractions", "speculative abstractions" in gc)


def validate_scripts():
    print("\n[Skill Scripts]")
    script_dir = os.path.join(REPO_ROOT, "skills", "pr-hunter", "scripts")
    for fname in ALL_SCRIPTS:
        path = os.path.join(script_dir, fname)
        check("{} exists".format(fname), os.path.isfile(path))
        if os.path.isfile(path):
            content = _read_text(path)
            check("{} has no /dev/null".format(fname), "/dev/null" not in content)
            check(
                "{} has no shell=True".format(fname),
                re.search(r"shell\s*=\s*True", content) is None,
            )
            check(
                "{} defines --json CLI option".format(fname),
                '"--json"' in content or "'--json'" in content,
            )
            if fname in ("gate0_recon.py", "pre_pr_audit.py", "ci_triage.py"):
                check(
                    "{} defines strict slug validation".format(fname),
                    "validate_repo_slug" in content and "SLUG_RE" in content,
                )
            if fname == "host_check.py":
                check(
                    "host_check.py defines --workload CLI option",
                    '"--workload"' in content or "'--workload'" in content,
                )
            if fname == "pre_pr_audit.py":
                check(
                    "pre_pr_audit.py defines --install-hook CLI option",
                    '"--install-hook"' in content or "'--install-hook'" in content,
                )


def validate_thin_adapters():
    print("\n[Thin Adapters]")
    adapters = [
        ("GEMINI.md", os.path.join(REPO_ROOT, "GEMINI.md")),
        ("CLAUDE.md", os.path.join(REPO_ROOT, "CLAUDE.md")),
        ("CODEX.md", os.path.join(REPO_ROOT, "CODEX.md")),
        ("pr-hunter.mdc", os.path.join(REPO_ROOT, ".cursor", "rules", "pr-hunter.mdc")),
        ("copilot-instructions.md", os.path.join(REPO_ROOT, ".github", "copilot-instructions.md")),
    ]
    for label, path in adapters:
        check("{} exists".format(label), os.path.isfile(path))
        if os.path.isfile(path):
            content = _read_text(path)
            lines = content.splitlines()
            check("{} references AGENTS.md".format(label), "AGENTS.md" in content)
            check("{} <= 40 lines ({} lines)".format(label, len(lines)), len(lines) <= 40)
            if label == "GEMINI.md":
                for token in ("~/.pr-hunter/logs/", "Notebook", "activate_skill", ".agents/skills/", "<SKILL_DIR>", ".gemini/agents/"):
                    check("GEMINI.md mentions {}".format(token), token in content)


def validate_native_subagents():
    print("\n[Native Subagents]")
    for role in SUBAGENT_ROLES:
        toml_path = os.path.join(REPO_ROOT, ".codex", "agents", role + ".toml")
        check("codex {}.toml exists".format(role), os.path.isfile(toml_path))
        if os.path.isfile(toml_path):
            content = _read_text(toml_path)
            if tomllib is not None:
                try:
                    parsed = tomllib.loads(content)
                    keys_ok = all(
                        k in parsed
                        for k in ("name", "description", "developer_instructions", "model", "reasoning_effort", "sandbox_mode")
                    )
                    check("codex {}.toml valid TOML & required keys".format(role), keys_ok)
                except Exception as exc:
                    check("codex {}.toml valid TOML".format(role), False, str(exc))
            else:
                keys_ok = all(
                    k in content
                    for k in ("name", "description", "developer_instructions", "model", "reasoning_effort", "sandbox_mode")
                )
                check("codex {}.toml required keys".format(role), keys_ok)

        gem_path = os.path.join(REPO_ROOT, ".gemini", "agents", role + ".md")
        check("gemini {}.md exists".format(role), os.path.isfile(gem_path))
        if os.path.isfile(gem_path):
            fm_m = re.match(r"^---\s*\n(.*?)\n---", _read_text(gem_path), re.DOTALL)
            fm = fm_m.group(1) if fm_m else ""
            check(
                "gemini {}.md valid frontmatter".format(role),
                all(k in fm for k in ("name:", "description:", "model:", "max_turns:", "tools:")),
            )

        cla_path = os.path.join(REPO_ROOT, ".claude", "agents", role + ".md")
        check("claude {}.md exists".format(role), os.path.isfile(cla_path))
        if os.path.isfile(cla_path):
            fm_m = re.match(r"^---\s*\n(.*?)\n---", _read_text(cla_path), re.DOTALL)
            fm = fm_m.group(1) if fm_m else ""
            check(
                "claude {}.md valid frontmatter".format(role),
                all(k in fm for k in ("name:", "description:", "model:", "maxTurns:", "tools:")),
            )

    cop_path = os.path.join(REPO_ROOT, ".github", "agents", "pr-hunter.agent.md")
    check("copilot pr-hunter.agent.md exists", os.path.isfile(cop_path))
    if os.path.isfile(cop_path):
        fm_m = re.match(r"^---\s*\n(.*?)\n---", _read_text(cop_path), re.DOTALL)
        fm = fm_m.group(1) if fm_m else ""
        check(
            "copilot pr-hunter.agent.md valid frontmatter",
            all(k in fm for k in ("name:", "description:", "tools:")),
        )


def validate_core_docs():
    print("\n[Core Docs & README]")
    for fname in ("LICENSE", "AGENTS.md", "README.md", "EXAMPLES.md"):
        path = os.path.join(REPO_ROOT, fname)
        check("{} exists".format(fname), os.path.isfile(path))

    agents_path = os.path.join(REPO_ROOT, "AGENTS.md")
    if os.path.isfile(agents_path):
        agents = _read_text(agents_path)
        check("AGENTS.md has untrusted-data prompt-injection rule", "untrusted data" in agents.lower())
        for token in (
            "<SKILL_DIR>/scripts/",
            "~/.pr-hunter/logs/",
            "Gate 0A",
            "Gate 5",
            "--workload",
            "Workforce Orchestration",
            "context_slice.py",
            "checkpoint.py",
            "cost_ledger.py",
            "git worktree",
        ):
            check("AGENTS.md contains {}".format(token), token in agents)

    readme_path = os.path.join(REPO_ROOT, "README.md")
    if os.path.isfile(readme_path):
        readme = _read_text(readme_path)
        check(
            "README has 'A Sanity Check for Users, A Relief for Maintainers'",
            "A Sanity Check for Users, A Relief for Maintainers" in readme,
        )
        check(
            "README references .github/banner.jpg",
            ".github/banner.jpg" in readme,
        )
        for token in (
            "Quickstart",
            "Installation",
            "Architecture",
            "Workforce Orchestration",
            "PR-HUNTER COST & ROUTING RECEIPT",
            "Claude Code",
            "Gemini CLI",
            "Antigravity",
            "Codex CLI",
            "Cursor",
            "Copilot",
            "OpenCode",
            "npx skills add",
            "gemini skills install",
            "curl",
            "$SKILL_DIR/scripts/",
            "--json",
            "~/.pr-hunter/logs/",
            "--workload sanitizer",
        ):
            check("README contains {}".format(token), token in readme)

        md_imgs = re.findall(r"!\[[^\]]*\]\(([^)\s]+)", readme)
        html_imgs = re.findall(r'<img\b[^>]*\bsrc=["\']([^"\']+)["\']', readme, re.IGNORECASE)
        bad_imgs = []
        for src in md_imgs + html_imgs:
            norm = src[2:] if src.startswith("./") else src
            if norm in ALLOWLISTED_IMAGES:
                continue
            if src.startswith(("https://img.shields.io/", "https://github.com/dev-erebus/PR-Hunter/actions/")):
                continue
            bad_imgs.append(src)
        check(
            "README contains no unapproved or extra local image links",
            len(bad_imgs) == 0,
            str(bad_imgs),
        )


def validate_py_compile():
    print("\n[py_compile All .py Files (Temp Output)]")
    skip = {"__pycache__", ".git", ".venv", "venv"}
    with tempfile.TemporaryDirectory() as tmp_pyc:
        for root, dirs, files in os.walk(REPO_ROOT):
            dirs[:] = [d for d in dirs if d not in skip]
            for fname in sorted(files):
                if fname.endswith(".py"):
                    fpath = os.path.join(root, fname)
                    rel = os.path.relpath(fpath, REPO_ROOT)
                    cfile = os.path.join(tmp_pyc, rel.replace(os.sep, "_") + "c")
                    try:
                        py_compile.compile(fpath, cfile=cfile, doraise=True)
                        check("compile {}".format(rel), True)
                    except py_compile.PyCompileError as e:
                        check("compile {}".format(rel), False, str(e))


def main():
    print("PR-Hunter Repository Validation")
    print("Root: {}".format(REPO_ROOT))

    validate_cleanliness_and_hygiene()
    validate_gitignore()
    validate_ci()
    validate_tests()
    validate_claude_manifests()
    validate_models_catalog()
    validate_skill_md()
    validate_references()
    validate_scripts()
    validate_thin_adapters()
    validate_native_subagents()
    validate_core_docs()
    validate_py_compile()

    print("\n" + "=" * 50)
    print("Results: {} passed, {} failed".format(PASS_COUNT, FAIL_COUNT))
    if FAIL_COUNT > 0:
        print("\nFAILURES:")
        for e in ERRORS:
            print(e)
        sys.exit(1)
    else:
        print("ALL CHECKS PASSED")
        sys.exit(0)


if __name__ == "__main__":
    main()
