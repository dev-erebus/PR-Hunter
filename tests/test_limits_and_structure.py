#!/usr/bin/env python3
"""32-attack stress-test suite targeting Python compatibility, headless CI,
structural sabotage, parser limits, security boundaries, ledger math,
and CWD-independent execution across PR-Hunter v2.
"""
import ast
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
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

LOCAL_MODULES = {
    "gate0_recon",
    "pre_pr_audit",
    "host_check",
    "ci_triage",
    "model_router",
    "cost_ledger",
    "context_slice",
    "checkpoint",
    "doctor",
    "validate_repo",
    "test_pr_hunter",
    "test_adversarial",
    "test_real_repo_readonly",
    "test_limits_and_structure",
}

PEP594_REMOVED = {
    "distutils",
    "cgi",
    "pipes",
    "imp",
    "imghdr",
    "sndhdr",
    "aifc",
    "audioop",
    "telnetlib",
    "uu",
    "xdrlib",
}


def _iter_repo_py_files():
    out = []
    for sub in ("scripts", os.path.join("skills", "pr-hunter", "scripts"), "tests"):
        base = os.path.join(REPO_ROOT, sub)
        if not os.path.isdir(base):
            continue
        for fn in sorted(os.listdir(base)):
            if fn.endswith(".py"):
                out.append(os.path.join(base, fn))
    return out


def _annotate_parents(tree):
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            child._parent = node


def _inside_try(node):
    cur = getattr(node, "_parent", None)
    while cur is not None:
        if isinstance(cur, ast.Try):
            return True
        cur = getattr(cur, "_parent", None)
    return False


def _has_future_annotations(tree):
    for node in tree.body:
        if isinstance(node, ast.ImportFrom) and node.module == "__future__":
            if any(a.name == "annotations" for a in node.names):
                return True
    return False


def _run_py(args, cwd=None, env=None):
    run_env = (env or os.environ).copy()
    run_env["PYTHONDONTWRITEBYTECODE"] = "1"
    return subprocess.run(
        [PYTHON, "-B"] + args,
        cwd=cwd,
        env=run_env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
    )


def _copy_repo_clean(dst_dir):
    for root, dirs, files in os.walk(REPO_ROOT):
        dirs[:] = [d for d in dirs if d not in (".git", "__pycache__")]
        rel_root = os.path.relpath(root, REPO_ROOT)
        target_root = dst_dir if rel_root == "." else os.path.join(dst_dir, rel_root)
        os.makedirs(target_root, exist_ok=True)
        for fn in files:
            if fn.endswith((".pyc", ".pyo")):
                continue
            shutil.copy2(os.path.join(root, fn), os.path.join(target_root, fn))


class TestPythonCompatibilityLimits(unittest.TestCase):
    """Tests 1-5: Python 3.8+ compatibility, stdlib purity, and CI matrix."""

    def test_01_unguarded_tomllib_and_runtime_fallback(self):
        for path in _iter_repo_py_files():
            with open(path, encoding="utf-8") as f:
                tree = ast.parse(f.read(), filename=path)
            _annotate_parents(tree)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name.split(".")[0] == "tomllib":
                            self.assertTrue(
                                _inside_try(node),
                                "Unguarded import tomllib in {}".format(path),
                            )
                elif isinstance(node, ast.ImportFrom) and node.module:
                    if node.module.split(".")[0] == "tomllib":
                        self.assertTrue(
                            _inside_try(node),
                            "Unguarded from tomllib import in {}".format(path),
                        )

        with tempfile.TemporaryDirectory() as fake_home:
            os.makedirs(os.path.join(fake_home, ".codex"))
            with open(os.path.join(fake_home, ".codex", "config.toml"), "w", encoding="utf-8", newline="\n") as tf:
                tf.write('model = "gpt-5.6-terra"\n')

            env = os.environ.copy()
            env["HOME"] = fake_home
            env["USERPROFILE"] = fake_home
            env["PR_HUNTER_MODELS"] = ""

            code_router = (
                "import sys; sys.modules['tomllib'] = None; "
                "sys.path.insert(0, {!r}); "
                "import model_router; "
                "sys.argv = ['model_router.py', '--dry-run', '--json']; "
                "model_router.main()"
            ).format(SCRIPTS_DIR)
            r1 = _run_py(["-c", code_router], env=env)
            self.assertEqual(r1.returncode, 0, r1.stderr + r1.stdout)
            data = json.loads(r1.stdout)
            ids = [m["id"] for m in data["detected_models"]]
            self.assertIn("gpt-5.6-terra", ids)

            with tempfile.TemporaryDirectory() as tmp_copy_parent:
                tmp_repo = os.path.join(tmp_copy_parent, "repo")
                shutil.copytree(
                    REPO_ROOT,
                    tmp_repo,
                    ignore=shutil.ignore_patterns(".git", "__pycache__", "*.pyc", "*.pyo"),
                )
                code_val = (
                    "import sys; sys.modules['tomllib'] = None; "
                    "sys.path.insert(0, {!r}); "
                    "import validate_repo; "
                    "validate_repo.main()"
                ).format(os.path.join(tmp_repo, "scripts"))
                r2 = _run_py(["-c", code_val], env=env)
                self.assertEqual(r2.returncode, 0, r2.stderr + r2.stdout)

    def test_02_pep604_and_syntax_trap_ast_scan(self):
        pep585_bases = {"list", "dict", "set", "tuple", "frozenset", "type"}
        for path in _iter_repo_py_files():
            with open(path, encoding="utf-8") as f:
                tree = ast.parse(f.read(), filename=path)
            has_future = _has_future_annotations(tree)
            for node in ast.walk(tree):
                self.assertNotEqual(type(node).__name__, "Match", "ast.Match in {}".format(path))
                self.assertNotEqual(type(node).__name__, "TryStar", "ast.TryStar in {}".format(path))
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                    if node.func.id in ("isinstance", "issubclass") and len(node.args) >= 2:
                        for sub in ast.walk(node.args[1]):
                            if isinstance(sub, ast.BinOp) and isinstance(sub.op, ast.BitOr):
                                self.fail("Runtime PEP 604 BitOr inside {}() in {}".format(node.func.id, path))
                if not has_future and isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.AnnAssign)):
                    ann_nodes = []
                    if isinstance(node, ast.AnnAssign):
                        ann_nodes.append(node.annotation)
                    else:
                        if node.returns:
                            ann_nodes.append(node.returns)
                        for arg in node.args.args + node.args.kwonlyargs:
                            if arg.annotation:
                                ann_nodes.append(arg.annotation)
                    for ann in ann_nodes:
                        for sub in ast.walk(ann):
                            if isinstance(sub, ast.BinOp) and isinstance(sub.op, ast.BitOr):
                                self.fail("PEP 604 annotation without future import in {}".format(path))
                            if isinstance(sub, ast.Subscript) and isinstance(sub.value, ast.Name):
                                if sub.value.id in pep585_bases:
                                    self.fail("PEP 585 annotation without future import in {}".format(path))

    def test_03_stdlib_311_plus_and_pep594_removed_modules(self):
        for path in _iter_repo_py_files():
            with open(path, encoding="utf-8") as f:
                tree = ast.parse(f.read(), filename=path)
            for node in ast.walk(tree):
                if isinstance(node, ast.Attribute):
                    if node.attr in ("removeprefix", "removesuffix"):
                        self.fail("3.9+ str.{} in {}".format(node.attr, path))
                    if node.attr == "UTC" and isinstance(node.value, ast.Name) and node.value.id == "datetime":
                        self.fail("3.11+ datetime.UTC in {}".format(path))
                    if node.attr == "batched" and isinstance(node.value, ast.Name) and node.value.id == "itertools":
                        self.fail("3.12+ itertools.batched in {}".format(path))
                    if node.attr == "walk" and isinstance(node.value, ast.Call):
                        if isinstance(node.value.func, ast.Name) and node.value.func.id == "Path":
                            self.fail("3.12+ Path.walk in {}".format(path))
                elif isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertNotIn(top, PEP594_REMOVED, "PEP 594 module {} in {}".format(top, path))
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    self.assertNotIn(top, PEP594_REMOVED, "PEP 594 module {} in {}".format(top, path))
                    if top == "datetime" and any(a.name == "UTC" for a in node.names):
                        self.fail("3.11+ from datetime import UTC in {}".format(path))

    def test_04_zero_mandatory_third_party_dependencies(self):
        stdlib_names = set(getattr(sys, "stdlib_module_names", set())) | set(sys.builtin_module_names)
        optional_allowed = {"psutil", "tomllib"}
        for path in _iter_repo_py_files():
            with open(path, encoding="utf-8") as f:
                tree = ast.parse(f.read(), filename=path)
            _annotate_parents(tree)
            for node in ast.walk(tree):
                mods = []
                if isinstance(node, ast.Import):
                    mods = [a.name.split(".")[0] for a in node.names]
                elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                    mods = [node.module.split(".")[0]]
                for top in mods:
                    if top in stdlib_names or top in LOCAL_MODULES:
                        continue
                    if top in optional_allowed and _inside_try(node):
                        continue
                    self.fail("Unexpected non-stdlib import '{}' in {}".format(top, path))

    def test_05_ci_matrix_alignment(self):
        ci_path = os.path.join(REPO_ROOT, ".github", "workflows", "ci.yml")
        with open(ci_path, encoding="utf-8") as f:
            ci = f.read()
        self.assertIn("validate_repo.py", ci)
        self.assertIn("unittest discover", ci)
        for ver in ('"3.10"', '"3.11"', '"3.12"', '"3.13"'):
            self.assertIn(ver, ci, "Missing Python {} in ci.yml matrix".format(ver))


class TestHeadlessCIAndMissingToolLimits(unittest.TestCase):
    """Tests 6-9: Headless CI, unauthenticated/missing tools, unwritable paths."""

    def test_06_unauthenticated_gh_in_doctor_exits_0(self):
        with tempfile.TemporaryDirectory() as tmp_cfg, tempfile.TemporaryDirectory() as tmp_log:
            env = os.environ.copy()
            env["GH_TOKEN"] = ""
            env["GITHUB_TOKEN"] = ""
            env["GH_CONFIG_DIR"] = tmp_cfg
            r = _run_py(
                [os.path.join(SCRIPTS_DIR, "doctor.py"), "--log-root", tmp_log, "--json"],
                env=env,
            )
            self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
            data = json.loads(r.stdout)
            self.assertEqual(data["verdict"], "PASS")
            self.assertIn(data["checks"]["gh"]["status"], ("WARN", "PASS"))

    def test_07_missing_gh_and_git_binaries(self):
        with tempfile.TemporaryDirectory() as tmp_log:
            orig_which = shutil.which

            def no_gh_which(name, *a, **kw):
                return None if name == "gh" else orig_which(name, *a, **kw)

            with patch.object(shutil, "which", side_effect=no_gh_which):
                doc_res = doctor.run_doctor(log_root=tmp_log)
            self.assertEqual(doc_res["verdict"], "PASS")
            self.assertEqual(doc_res["checks"]["gh"]["status"], "WARN")
            self.assertEqual(doc_res["checks"]["gh"]["auth_status"], "missing")

            with patch.object(doctor, "_run_quick", return_value=(-1, "", "command not found: git")):
                doc_nogit = doctor.run_doctor(log_root=tmp_log)
            self.assertEqual(doc_nogit["verdict"], "FAIL")
            self.assertEqual(doc_nogit["checks"]["git"]["status"], "FAIL")

        for mod, argv in (
            (gate0_recon, ["gate0_recon.py", "duckdb/duckdb", "--issue", "1", "--json"]),
            (ci_triage, ["ci_triage.py", "duckdb/duckdb", "--run-id", "1", "--json"]),
        ):
            with patch.object(mod, "_run", return_value=(-1, "", "command not found: gh")), patch.object(
                sys, "argv", argv
            ):
                from io import StringIO
                from contextlib import redirect_stdout
                buf = StringIO()
                with redirect_stdout(buf), self.assertRaises(SystemExit) as cm:
                    mod.main()
                self.assertEqual(cm.exception.code, 2)
                self.assertIn("error", json.loads(buf.getvalue()))

        with tempfile.TemporaryDirectory() as repo:
            subprocess.run(["git", "init", "-b", "main"], cwd=repo, capture_output=True, check=True)
            subprocess.run(["git", "config", "user.email", "t@t.com"], cwd=repo, capture_output=True)
            subprocess.run(["git", "config", "user.name", "T"], cwd=repo, capture_output=True)
            with open(os.path.join(repo, "a.py"), "w", encoding="utf-8", newline="\n") as f:
                f.write("x = 1\n")
            subprocess.run(["git", "add", "."], cwd=repo, capture_output=True)
            subprocess.run(["git", "commit", "-m", "init"], cwd=repo, capture_output=True)

            orig_run = pre_pr_audit._run

            def mock_audit_run(cmd, **kw):
                if cmd and cmd[0] == "gh":
                    return -1, "", "command not found: gh"
                return orig_run(cmd, **kw)

            with patch.object(pre_pr_audit, "_run", side_effect=mock_audit_run), patch.object(
                sys, "argv", ["pre_pr_audit.py", "--repo", repo, "--upstream-repo", "duckdb/duckdb", "--json"]
            ):
                from io import StringIO
                from contextlib import redirect_stdout
                buf = StringIO()
                with redirect_stdout(buf), self.assertRaises(SystemExit) as cm:
                    pre_pr_audit.main()
                self.assertEqual(cm.exception.code, 2)
                self.assertIn("error", json.loads(buf.getvalue()))

    def test_08_zero_clis_empty_config_model_router(self):
        with tempfile.TemporaryDirectory() as empty_home:
            env = os.environ.copy()
            env["HOME"] = empty_home
            env["USERPROFILE"] = empty_home
            env["PR_HUNTER_MODELS"] = ""
            env["PATH"] = ""
            r = _run_py([os.path.join(SCRIPTS_DIR, "model_router.py"), "--dry-run", "--json"], env=env)
            self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
            data = json.loads(r.stdout)
            self.assertEqual(data["detected_clis"], [])
            self.assertEqual(data["detected_models"], [])
            self.assertEqual(data["roles"]["scout"]["tier"], "T1_FAST")
            self.assertEqual(data["roles"]["adversary"]["tier"], "T3_FRONTIER")

    def test_09_unwritable_log_and_state_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            blocker = os.path.join(tmp, "blocker")
            with open(blocker, "w", encoding="utf-8", newline="\n") as f:
                f.write("not a dir\n")
            r_doc = _run_py(
                [os.path.join(SCRIPTS_DIR, "doctor.py"), "--log-root", os.path.join(blocker, "sub"), "--json"]
            )
            self.assertIn(r_doc.returncode, (1, 2))
            self.assertNotIn("Traceback", r_doc.stderr)
            self.assertEqual(json.loads(r_doc.stdout)["verdict"], "FAIL")

            r_cp = _run_py(
                [os.path.join(SCRIPTS_DIR, "checkpoint.py"), "--state-file", os.path.join(blocker, "STATE.json"), "--init", "--json"]
            )
            self.assertIn(r_cp.returncode, (1, 2))
            self.assertNotIn("Traceback", r_cp.stderr)
            self.assertIn("error", json.loads(r_cp.stdout))


class TestStructuralSabotageAgainstValidator(unittest.TestCase):
    """Tests 10-18: Sabotage isolated temp copies and verify validate_repo.py catches every defect."""

    def _run_sabotage(self, mutate_fn):
        with tempfile.TemporaryDirectory() as tmp_repo:
            _copy_repo_clean(tmp_repo)
            mutate_fn(tmp_repo)
            res = _run_py([os.path.join(tmp_repo, "scripts", "validate_repo.py")])
            self.assertEqual(
                res.returncode,
                1,
                "Expected validate_repo.py to fail, got {}:\n{}".format(res.returncode, res.stdout),
            )
            return res.stdout

    def test_10_sabotage_adapter_bloat(self):
        def mut(root):
            p = os.path.join(root, "CODEX.md")
            with open(p, "a", encoding="utf-8", newline="\n") as f:
                f.write("extra line\n" * 35)
        out = self._run_sabotage(mut)
        self.assertIn("FAIL", out)

    def test_11_sabotage_broken_sot_reference(self):
        def mut(root):
            p = os.path.join(root, ".github", "copilot-instructions.md")
            with open(p, encoding="utf-8") as f:
                txt = f.read().replace("AGENTS.md", "OTHER.md")
            with open(p, "w", encoding="utf-8", newline="\n") as f:
                f.write(txt)
        out = self._run_sabotage(mut)
        self.assertIn("FAIL", out)

    def test_12_sabotage_cwd_relative_script_regression(self):
        def mut(root):
            p = os.path.join(root, "skills", "pr-hunter", "SKILL.md")
            with open(p, encoding="utf-8") as f:
                txt = f.read().replace("<SKILL_DIR>/scripts/gate0_recon.py", "scripts/gate0_recon.py")
            with open(p, "w", encoding="utf-8", newline="\n") as f:
                f.write(txt)
        out = self._run_sabotage(mut)
        self.assertIn("FAIL", out)

    def test_13_sabotage_dangling_reference(self):
        def mut(root):
            os.remove(os.path.join(root, "skills", "pr-hunter", "references", "codex-tuning.md"))
        out = self._run_sabotage(mut)
        self.assertIn("FAIL", out)

    def test_14_sabotage_bloat_vault_bytecode(self):
        def mut_asset(root):
            os.makedirs(os.path.join(root, "assets"), exist_ok=True)
            with open(os.path.join(root, "assets", "banner.png"), "wb") as f:
                f.write(b"\x89PNG\r\n\x1a\n")

        def mut_obs(root):
            os.makedirs(os.path.join(root, ".obsidian"), exist_ok=True)
            with open(os.path.join(root, ".obsidian", "app.json"), "w", encoding="utf-8", newline="\n") as f:
                f.write("{}\n")

        def mut_pyc(root):
            pc = os.path.join(root, "skills", "pr-hunter", "scripts", "__pycache__")
            os.makedirs(pc, exist_ok=True)
            with open(os.path.join(pc, "x.pyc"), "wb") as f:
                f.write(b"\x00\x00\x00\x00")

        def mut_extra_img(root):
            with open(os.path.join(root, ".github", "extra_chart.png"), "wb") as f:
                f.write(b"\x89PNG\r\n\x1a\n")

        for mut in (mut_asset, mut_obs, mut_pyc, mut_extra_img):
            with self.subTest(mut=mut.__name__):
                self._run_sabotage(mut)

    def test_15_sabotage_corrupt_subagent_schemas(self):
        def mut_toml(root):
            p = os.path.join(root, ".codex", "agents", "pr-scout.toml")
            with open(p, "w", encoding="utf-8", newline="\n") as f:
                f.write('name = "pr-scout"\nmodel = [unterminated\n')

        def mut_claude(root):
            p = os.path.join(root, ".claude", "agents", "pr-adversary.md")
            with open(p, "w", encoding="utf-8", newline="\n") as f:
                f.write("# No frontmatter here\n")

        def mut_gemini(root):
            p = os.path.join(root, ".gemini", "agents", "pr-scout.md")
            with open(p, "w", encoding="utf-8", newline="\n") as f:
                f.write("# Missing frontmatter\n")

        for mut in (mut_toml, mut_claude, mut_gemini):
            with self.subTest(mut=mut.__name__):
                self._run_sabotage(mut)

    def test_16_sabotage_corrupt_models_catalog(self):
        def mut_neg(root):
            p = os.path.join(root, "skills", "pr-hunter", "data", "models_catalog.json")
            with open(p, encoding="utf-8") as f:
                cat = json.load(f)
            cat["models"][0]["pricing_per_mtok"]["input"] = -1.0
            with open(p, "w", encoding="utf-8", newline="\n") as f:
                json.dump(cat, f, indent=2)
                f.write("\n")

        def mut_not3(root):
            p = os.path.join(root, "skills", "pr-hunter", "data", "models_catalog.json")
            with open(p, encoding="utf-8") as f:
                cat = json.load(f)
            cat["models"] = [m for m in cat["models"] if m["tier"] != "T3_FRONTIER"]
            with open(p, "w", encoding="utf-8", newline="\n") as f:
                json.dump(cat, f, indent=2)
                f.write("\n")

        for mut in (mut_neg, mut_not3):
            with self.subTest(mut=mut.__name__):
                self._run_sabotage(mut)

    def test_17_sabotage_line_ending_bom_whitespace_newline(self):
        def mut_crlf(root):
            p = os.path.join(root, "AGENTS.md")
            with open(p, "rb") as f:
                raw = f.read().replace(b"\n", b"\r\n")
            with open(p, "wb") as f:
                f.write(raw)

        def mut_bom(root):
            p = os.path.join(root, "AGENTS.md")
            with open(p, "rb") as f:
                raw = b"\xef\xbb\xbf" + f.read()
            with open(p, "wb") as f:
                f.write(raw)

        def mut_ws(root):
            p = os.path.join(root, "AGENTS.md")
            with open(p, "a", encoding="utf-8", newline="\n") as f:
                f.write("trailing   \n")

        def mut_nonl(root):
            p = os.path.join(root, "AGENTS.md")
            with open(p, "rb") as f:
                raw = f.read().rstrip(b"\n")
            with open(p, "wb") as f:
                f.write(raw)

        for mut in (mut_crlf, mut_bom, mut_ws, mut_nonl):
            with self.subTest(mut=mut.__name__):
                self._run_sabotage(mut)

    def test_18_sabotage_unsafe_subprocess_patterns(self):
        def mut_shell(root):
            p = os.path.join(root, "skills", "pr-hunter", "scripts", "doctor.py")
            with open(p, "a", encoding="utf-8", newline="\n") as f:
                f.write("# shell=True\n")

        def mut_devnull(root):
            p = os.path.join(root, "skills", "pr-hunter", "scripts", "doctor.py")
            with open(p, "a", encoding="utf-8", newline="\n") as f:
                f.write("# /dev/null\n")

        for mut in (mut_shell, mut_devnull):
            with self.subTest(mut=mut.__name__):
                self._run_sabotage(mut)


class TestContextSliceParserLimits(unittest.TestCase):
    """Tests 19-22: Hostile C++, broken Python, boundary inputs, performance."""

    def test_19_hostile_cpp_parser_stress(self):
        cpp_src = (
            '#include <unordered_map>\n'
            '#include <vector>\n'
            '#include <string>\n\n'
            '// comment with { fake open brace\n'
            '/* block { fake } comment */\n'
            'const char *RAW = R"delim({ fake raw "quoted" brace })delim";\n\n'
            'namespace duckdb {\n\n'
            'void Optimizer::Run(int x) {\n'
            '  std::unordered_map<std::string, std::vector<int>> tbl;\n'
            '  if (x > 0) {\n'
            '    tbl["a"].push_back(x);\n'
            '  }\n'
            '}\n\n'
            '#ifdef DEBUG\n'
            'void debug_only() {\n'
            '  int k = 0;\n'
            '}\n'
            '#endif\n'
            '} // namespace duckdb\n'
        )
        with tempfile.TemporaryDirectory() as tmp:
            cpp_path = os.path.join(tmp, "opt.cpp")
            with open(cpp_path, "w", encoding="utf-8", newline="\n") as f:
                f.write(cpp_src)
            r_ls = _run_py([os.path.join(SCRIPTS_DIR, "context_slice.py"), "--file", cpp_path, "--list-symbols", "--json"])
            self.assertEqual(r_ls.returncode, 0, r_ls.stderr)
            syms = json.loads(r_ls.stdout)["symbols"]
            names = [s["name"] for s in syms]
            self.assertTrue(any("Optimizer::Run" in n for n in names), names)
            self.assertIn("debug_only", names)

            r_run = _run_py([os.path.join(SCRIPTS_DIR, "context_slice.py"), "--file", cpp_path, "--symbol", "Run", "--json"])
            self.assertEqual(r_run.returncode, 0, r_run.stderr + r_run.stdout)
            sliced = json.loads(r_run.stdout)
            self.assertEqual(sliced["start_line"], 11)
            self.assertEqual(sliced["end_line"], 16)

    def test_20_broken_python_syntax_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = os.path.join(tmp, "broken.py")
            with open(p, "w", encoding="utf-8", newline="\n") as f:
                f.write("def broken(:\n    pass\n")
            res = _run_py([os.path.join(SCRIPTS_DIR, "context_slice.py"), "--file", p, "--list-symbols", "--json"])
            self.assertEqual(res.returncode, 2)
            self.assertNotIn("Traceback", res.stderr)
            self.assertIn("error", json.loads(res.stdout))

    def test_21_pathological_file_and_cli_boundaries(self):
        with tempfile.TemporaryDirectory() as tmp:
            empty = os.path.join(tmp, "empty.py")
            with open(empty, "w", encoding="utf-8", newline="\n") as f:
                f.write("")
            r_empty_ls = _run_py([os.path.join(SCRIPTS_DIR, "context_slice.py"), "--file", empty, "--list-symbols", "--json"])
            self.assertEqual(r_empty_ls.returncode, 0)
            self.assertEqual(json.loads(r_empty_ls.stdout)["symbols"], [])

            long_line = os.path.join(tmp, "min.js")
            with open(long_line, "w", encoding="utf-8", newline="\n") as f:
                f.write("var a = '" + ("x" * 50000) + "';\n")
            r_long = _run_py([os.path.join(SCRIPTS_DIR, "context_slice.py"), "--file", long_line, "--lines", "1:1", "--json"])
            self.assertEqual(r_long.returncode, 0)
            self.assertEqual(len(json.loads(r_long.stdout)["lines"][0]["text"]), 50011)

            bin_f = os.path.join(tmp, "bin.so")
            with open(bin_f, "wb") as f:
                f.write(b"\x00\xff\xfe\x01")
            r_bin = _run_py([os.path.join(SCRIPTS_DIR, "context_slice.py"), "--file", bin_f, "--lines", "1:1", "--json"])
            self.assertEqual(r_bin.returncode, 2)

            small = os.path.join(tmp, "small.py")
            with open(small, "w", encoding="utf-8", newline="\n") as f:
                f.write("a = 1\nb = 2\n")
            for bad_flag in (
                ["--lines", "50:10"],
                ["--lines", "0:5"],
                ["--lines", "-1:5"],
                ["--lines", "9999:10050"],
                ["--match", "[unclosed"],
            ):
                with self.subTest(bad=bad_flag):
                    r_bad = _run_py([os.path.join(SCRIPTS_DIR, "context_slice.py"), "--file", small] + bad_flag + ["--json"])
                    self.assertIn(r_bad.returncode, (1, 2))
                    self.assertNotIn("Traceback", r_bad.stderr)
                    self.assertIn("error", json.loads(r_bad.stdout))

    def test_22_large_file_performance_and_compression(self):
        lines = []
        for idx in range(40):
            lines.append("int target_fn_{}(int v) {{".format(idx))
            for step in range(28):
                lines.append("  v += {};".format(step))
            lines.append("  return v;")
            lines.append("}")
        content = "\n".join(lines) + "\n"
        self.assertGreaterEqual(len(lines), 1200)

        with tempfile.TemporaryDirectory() as tmp:
            big_cpp = os.path.join(tmp, "big.cpp")
            with open(big_cpp, "w", encoding="utf-8", newline="\n") as f:
                f.write(content)
            t0 = time.monotonic()
            res = _run_py([os.path.join(SCRIPTS_DIR, "context_slice.py"), "--file", big_cpp, "--symbol", "target_fn_25", "--json"])
            dt = time.monotonic() - t0
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertLess(dt, 1.0)
            sliced = json.loads(res.stdout)
            slice_bytes = sum(len(x["text"]) + 1 for x in sliced["lines"])
            self.assertLess(slice_bytes, os.path.getsize(big_cpp) * 0.10)


class TestSecurityInjectionAndGate5Bypass(unittest.TestCase):
    """Tests 23-26: Secret firewalls, SSRF endpoints, tricky paths, Gate 5 lock."""

    def test_23_secret_leakage_firewall(self):
        sec_claude = "sk-ant-TESTSECRET987654321098765432"
        sec_gemini = "AIzaSyTestSecretKey98765432109876543210"
        sec_gh = "ghp_TestSecretToken9876543210987654"
        with tempfile.TemporaryDirectory() as fake_home, tempfile.TemporaryDirectory() as tmp_log:
            os.makedirs(os.path.join(fake_home, ".claude"))
            os.makedirs(os.path.join(fake_home, ".gemini"))
            os.makedirs(os.path.join(fake_home, ".codex"))
            with open(os.path.join(fake_home, ".claude", "settings.json"), "w", encoding="utf-8", newline="\n") as f:
                json.dump({"model": "sonnet-5.5", "apiKey": sec_claude, "env": {"ANTHROPIC_API_KEY": sec_claude}}, f)
            with open(os.path.join(fake_home, ".gemini", "settings.json"), "w", encoding="utf-8", newline="\n") as f:
                json.dump({"selectedModel": "gemini-flash", "apiKey": sec_gemini}, f)
            with open(os.path.join(fake_home, ".codex", "config.toml"), "w", encoding="utf-8", newline="\n") as f:
                f.write('model = "gpt-5.6-terra"\nopenai_api_key = "{}"\n'.format(sec_gh))

            env = os.environ.copy()
            env["HOME"] = fake_home
            env["USERPROFILE"] = fake_home
            env["PR_HUNTER_MODELS"] = ""
            env["ANTHROPIC_API_KEY"] = sec_claude
            env["GEMINI_API_KEY"] = sec_gemini
            env["GITHUB_TOKEN"] = sec_gh

            r_rt = _run_py([os.path.join(SCRIPTS_DIR, "model_router.py"), "--dry-run", "--json"], env=env)
            r_doc = _run_py([os.path.join(SCRIPTS_DIR, "doctor.py"), "--log-root", tmp_log, "--json"], env=env)
            self.assertEqual(r_rt.returncode, 0, r_rt.stderr)
            self.assertEqual(r_doc.returncode, 0, r_doc.stderr)
            combined = r_rt.stdout + r_rt.stderr + r_doc.stdout + r_doc.stderr
            for secret in (sec_claude, sec_gemini, sec_gh):
                self.assertNotIn(secret, combined)

    def test_24_ssrf_and_hostile_endpoint(self):
        for ep in (
            "file:///etc/passwd",
            "ftp://example.com/v1/models",
            "javascript:alert(1)",
            "http://127.0.0.1:1/v1/models",
        ):
            with self.subTest(endpoint=ep):
                res = _run_py([os.path.join(SCRIPTS_DIR, "model_router.py"), "--endpoint", ep, "--json"])
                self.assertEqual(res.returncode, 2)
                self.assertNotIn("Traceback", res.stderr)
                self.assertIn("error", json.loads(res.stdout))

    def test_25_tricky_filenames_nested_env_and_slug_injection(self):
        with tempfile.TemporaryDirectory() as repo:
            subprocess.run(["git", "init", "-b", "main"], cwd=repo, capture_output=True, check=True)
            subprocess.run(["git", "config", "user.email", "t@t.com"], cwd=repo, capture_output=True)
            subprocess.run(["git", "config", "user.name", "T"], cwd=repo, capture_output=True)
            subprocess.run(["git", "config", "core.autocrlf", "false"], cwd=repo, capture_output=True)
            os.makedirs(os.path.join(repo, "src"), exist_ok=True)
            tricky = os.path.join(repo, "src", "edge case (v2).py")
            with open(tricky, "w", encoding="utf-8", newline="\n") as f:
                f.write("def ok():\n    return 1\n")
            subprocess.run(["git", "add", "."], cwd=repo, capture_output=True, check=True)
            subprocess.run(["git", "commit", "-m", "clean tricky filename"], cwd=repo, capture_output=True, check=True)

            r_ok = _run_py([os.path.join(SCRIPTS_DIR, "pre_pr_audit.py"), "--repo", repo, "--json"])
            self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)
            d_ok = json.loads(r_ok.stdout)
            self.assertEqual(d_ok["verdict"], "PASS")
            self.assertIn("src/edge case (v2).py", d_ok["changed_files"])

            for bad_slug in ("duckdb/duckdb/../../evil", "owner/repo#frag", "owner/repo\nfoo"):
                with self.subTest(slug=bad_slug):
                    r_slug = _run_py([os.path.join(SCRIPTS_DIR, "pre_pr_audit.py"), "--repo", repo, "--upstream-repo", bad_slug, "--json"])
                    self.assertEqual(r_slug.returncode, 2)

            subprocess.run(["git", "checkout", "-b", "leak"], cwd=repo, capture_output=True, check=True)
            os.makedirs(os.path.join(repo, "deploy"), exist_ok=True)
            with open(os.path.join(repo, "deploy", ".env.production"), "w", encoding="utf-8", newline="\n") as f:
                f.write("DB_PASS=secret\n")
            fake_pat = "github_pat_" + ("AbCd1234_" * 3)
            with open(os.path.join(repo, "src", "tok.py"), "w", encoding="utf-8", newline="\n") as f:
                f.write("TOK = '{}'\n".format(fake_pat))
            subprocess.run(["git", "add", "."], cwd=repo, capture_output=True, check=True)
            subprocess.run(["git", "commit", "-m", "leak secret"], cwd=repo, capture_output=True, check=True)

            r_sec = _run_py([os.path.join(SCRIPTS_DIR, "pre_pr_audit.py"), "--repo", repo, "--json"])
            self.assertEqual(r_sec.returncode, 1)
            pats = {h["pattern"] for h in json.loads(r_sec.stdout)["security_hits"]}
            self.assertIn("dotenv_file", pats)
            self.assertIn("github_pat", pats)

    def test_26_gate5_bypass_and_corrupt_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            st = os.path.join(tmp, "STATE.json")
            r1 = _run_py([os.path.join(SCRIPTS_DIR, "checkpoint.py"), "--state-file", st, "--gate5-status", "PASSED", "--gate5-score", "4", "--json"])
            self.assertEqual(r1.returncode, 2)
            self.assertFalse(os.path.exists(st))

            r2 = _run_py([os.path.join(SCRIPTS_DIR, "checkpoint.py"), "--state-file", st, "--gate5-status", "PASSED", "--json"])
            self.assertEqual(r2.returncode, 2)
            self.assertFalse(os.path.exists(st))

            r3 = _run_py([os.path.join(SCRIPTS_DIR, "checkpoint.py"), "--state-file", st, "--gate", "FAKE_GATE", "--json"])
            self.assertEqual(r3.returncode, 2)

            with open(st, "w", encoding="utf-8", newline="\n") as f:
                f.write("{corrupt truncated")
            r4 = _run_py([os.path.join(SCRIPTS_DIR, "checkpoint.py"), "--state-file", st, "--show", "--json"])
            self.assertEqual(r4.returncode, 2)
            self.assertNotIn("Traceback", r4.stderr)
            self.assertIn("error", json.loads(r4.stdout))


class TestCostLedgerAdversarialMath(unittest.TestCase):
    """Tests 27-30: Ledger token validation, negative savings, multi-format math, log append."""

    def test_27_zero_and_negative_tokens(self):
        for bad_args in (["--input-tokens", "-100"], ["--output-tokens", "-1"]):
            with self.subTest(bad_args=bad_args):
                res = _run_py([os.path.join(SCRIPTS_DIR, "cost_ledger.py"), "--record", "--model", "sonnet-5.5"] + bad_args + ["--json"])
                self.assertEqual(res.returncode, 2)
                self.assertIn("error", json.loads(res.stdout))

        with tempfile.TemporaryDirectory() as tmp:
            ztrace = os.path.join(tmp, "zero.json")
            with open(ztrace, "w", encoding="utf-8", newline="\n") as f:
                json.dump({"model": "sonnet-5.5", "usage": {"input_tokens": 0, "output_tokens": 0}}, f)
            r_zero = _run_py([os.path.join(SCRIPTS_DIR, "cost_ledger.py"), "--trace", ztrace, "--json"])
            self.assertEqual(r_zero.returncode, 0, r_zero.stderr)
            d = json.loads(r_zero.stdout)
            self.assertEqual(d["routed_actual_usd"], 0.0)
            self.assertEqual(d["baselines"]["opus-5.5"]["pct_saved"], 0.0)

    def test_28_honest_negative_savings_retry_blowout(self):
        events = [
            {"role": "scout", "model": "gemini-flash", "input_tokens": 10000, "output_tokens": 500, "cache_read_tokens": 0, "cache_write_tokens": 0, "retry": False}
        ]
        for _ in range(20):
            events.append({
                "role": "builder",
                "model": "fable-5.2",
                "input_tokens": 50000,
                "output_tokens": 10000,
                "cache_read_tokens": 0,
                "cache_write_tokens": 0,
                "retry": True,
            })
        res = cost_ledger.compute_ledger(events)
        self.assertEqual(res["retries"], 20)
        self.assertLess(res["baselines"]["opus-5.5"]["net_saved_usd"], 0.0)
        self.assertLess(res["baselines"]["opus-5.5"]["pct_saved"], 0.0)

    def test_29_combined_4_formats_plus_unknown_model(self):
        with tempfile.TemporaryDirectory() as tmp:
            p_claude = os.path.join(tmp, "c.jsonl")
            p_codex = os.path.join(tmp, "x.jsonl")
            p_gem = os.path.join(tmp, "g.json")
            p_gw = os.path.join(tmp, "gw.json")
            p_unk = os.path.join(tmp, "u.jsonl")

            with open(p_claude, "w", encoding="utf-8", newline="\n") as f:
                f.write(json.dumps({"model": "haiku-5.5", "usage": {"input_tokens": 1000000, "output_tokens": 0, "cache_read_input_tokens": 0, "cache_creation_input_tokens": 0}}) + "\n")
            with open(p_codex, "w", encoding="utf-8", newline="\n") as f:
                f.write(json.dumps({"type": "turn_context", "payload": {"model": "gpt-5.6-luna"}}) + "\n")
                f.write(json.dumps({"type": "event_msg", "payload": {"type": "token_count", "info": {"last_token_usage": {"input_tokens": 1000000, "cached_input_tokens": 0, "output_tokens": 0}}}}) + "\n")
            with open(p_gem, "w", encoding="utf-8", newline="\n") as f:
                json.dump({"messages": [{"model": "gemini-flash", "tokens": {"promptTokenCount": 1000000, "candidatesTokenCount": 0, "cachedContentTokenCount": 0}}]}, f)
            with open(p_gw, "w", encoding="utf-8", newline="\n") as f:
                json.dump({"model": "sonnet-5.5", "usage": {"prompt_tokens": 1000000, "completion_tokens": 0}}, f)
            with open(p_unk, "w", encoding="utf-8", newline="\n") as f:
                # acme-mini-v9 classifies to T1_FAST fallback input=$0.40/M
                f.write(json.dumps({"model": "acme-mini-v9", "usage": {"input_tokens": 1000000, "output_tokens": 0}}) + "\n")

            res = _run_py([
                os.path.join(SCRIPTS_DIR, "cost_ledger.py"),
                "--trace", p_claude,
                "--trace", p_codex,
                "--trace", p_gem,
                "--trace", p_gw,
                "--trace", p_unk,
                "--repo-label", "org/repo #99",
                "--json",
            ])
            self.assertEqual(res.returncode, 0, res.stderr)
            data = json.loads(res.stdout)
            self.assertEqual(data["provenance"], "MEASURED")
            # 0.80 + 0.40 + 0.15 + 3.00 + 0.40 = 4.75
            self.assertAlmostEqual(data["routed_actual_usd"], 4.75, places=6)
            self.assertEqual(len(data["receipt_lines"]), 4)

    def test_30_non_destructive_append_log(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_p = os.path.join(tmp, "COMMAND_LOG.md")
            trace_p = os.path.join(tmp, "t.jsonl")
            initial = "# Existing Header\n$ git status\nclean\n"
            with open(log_p, "w", encoding="utf-8", newline="\n") as f:
                f.write(initial)
            with open(trace_p, "w", encoding="utf-8", newline="\n") as f:
                f.write(json.dumps({"model": "gemini-flash", "usage": {"input_tokens": 5000, "output_tokens": 500}}) + "\n")

            for _ in range(2):
                r = _run_py([os.path.join(SCRIPTS_DIR, "cost_ledger.py"), "--trace", trace_p, "--append-log", log_p])
                self.assertEqual(r.returncode, 0, r.stderr)

            with open(log_p, "rb") as f:
                raw = f.read()
            self.assertNotIn(b"\r\n", raw)
            text = raw.decode("utf-8")
            self.assertTrue(text.startswith(initial))
            self.assertEqual(text.count("PR-HUNTER COST & ROUTING RECEIPT"), 2)


class TestGlobalInstallAndRoutingInvariants(unittest.TestCase):
    """Tests 31-32: CWD independence and 2-tier gatekeeper/profile invariants."""

    def test_31_cwd_independent_global_install_execution(self):
        with tempfile.TemporaryDirectory() as unrelated_cwd, tempfile.TemporaryDirectory() as tmp_log:
            invocations = [
                ["gate0_recon.py", "--help"],
                ["pre_pr_audit.py", "--help"],
                ["host_check.py", "--json"],
                ["ci_triage.py", "--help"],
                ["model_router.py", "--dry-run", "--json"],
                ["cost_ledger.py", "--help"],
                ["context_slice.py", "--help"],
                ["checkpoint.py", "--help"],
                ["doctor.py", "--log-root", tmp_log, "--json"],
            ]
            for inv in invocations:
                with self.subTest(script=inv[0]):
                    res = _run_py([os.path.join(SCRIPTS_DIR, inv[0])] + inv[1:], cwd=unrelated_cwd)
                    self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
                    self.assertNotIn("FileNotFoundError", res.stderr)
                    self.assertNotIn("ModuleNotFoundError", res.stderr)

    def test_32_two_tier_gatekeeper_quality_and_profile_monotonicity(self):
        frugal = model_router.route_models(models=["haiku-5.5", "gpt-6.1-sol"], profile="frugal")
        balanced = model_router.route_models(models=["haiku-5.5", "gpt-6.1-sol"], profile="balanced")
        maxq = model_router.route_models(models=["haiku-5.5", "gpt-6.1-sol"], profile="max-quality")

        for res in (frugal, balanced, maxq):
            self.assertEqual(res["roles"]["scout"]["tier"], "T1_FAST")
            self.assertEqual(res["roles"]["scout"]["reasoning_effort"], "low")
            self.assertEqual(res["roles"]["adversary"]["tier"], "T3_FRONTIER")
            self.assertEqual(res["roles"]["adversary"]["reasoning_effort"], "high")

        self.assertEqual(frugal["roles"]["gatekeeper"]["tier"], "T1_FAST")
        self.assertEqual(frugal["roles"]["gatekeeper"]["reasoning_effort"], "high")

        self.assertEqual(balanced["roles"]["gatekeeper"]["tier"], "T3_FRONTIER")
        self.assertEqual(balanced["roles"]["gatekeeper"]["reasoning_effort"], "low")

        self.assertEqual(maxq["roles"]["gatekeeper"]["tier"], "T3_FRONTIER")


if __name__ == "__main__":
    unittest.main()
