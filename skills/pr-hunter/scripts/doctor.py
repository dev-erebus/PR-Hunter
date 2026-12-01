#!/usr/bin/env python3
"""PR-Hunter one-command environment health check (<2s).

Checks without reading or printing any API keys/secrets/tokens:
  - Python >= 3.8
  - git availability
  - gh CLI presence & auth status (non-secret exit code check only)
  - Detected coding CLIs on PATH
  - models_catalog.json integrity
  - model_router.py resolved host-delegation plan
  - host_check.py verdicts for standard & sanitizer workloads
  - External log root writability (cleans probe file immediately)

Exit codes:
  0 = All required checks green
  1 = One or more required checks failed
  2 = Fatal execution error

Supports --json and --log-root <path>.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile

SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

import host_check
import model_router


def _run_quick(cmd, timeout=5):
    try:
        r = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            shell=False,
        )
        return r.returncode, r.stdout.strip(), r.stderr.strip()
    except FileNotFoundError:
        return -1, "", "command not found: {}".format(cmd[0])
    except subprocess.TimeoutExpired:
        return -1, "", "timeout after {}s".format(timeout)
    except OSError as exc:
        return -1, "", str(exc)


def _check_log_root_writable(log_root):
    """Test writability via temp probe file and immediately unlink it."""
    created_root = False
    try:
        if not os.path.exists(log_root):
            os.makedirs(log_root, exist_ok=True)
            created_root = True
        fd, probe_path = tempfile.mkstemp(prefix=".doctor_probe_", dir=log_root)
        os.close(fd)
        os.remove(probe_path)
        return True, "writable"
    except OSError as exc:
        return False, str(exc)
    finally:
        if created_root:
            try:
                if os.path.isdir(log_root) and not os.listdir(log_root):
                    os.rmdir(log_root)
            except OSError:
                pass


def run_doctor(log_root=None, catalog_path=None, explicit_catalog=False):
    """Run all PR-Hunter environment checks and return structured status dict."""
    target_log_root = log_root or os.path.join(os.path.expanduser("~"), ".pr-hunter", "logs")

    py_ok = sys.version_info >= (3, 8)
    py_ver = "{}.{}.{}".format(sys.version_info.major, sys.version_info.minor, sys.version_info.micro)

    git_code, git_out, git_err = _run_quick(["git", "--version"], timeout=5)
    git_ok = git_code == 0

    gh_path = shutil.which("gh")
    if gh_path:
        gh_code, _gh_out, _gh_err = _run_quick(["gh", "auth", "status"], timeout=5)
        gh_status = "authenticated" if gh_code == 0 else "unauthenticated"
    else:
        gh_status = "missing"

    # Let RouterFatalError propagate on explicit missing path or corrupt existing catalog (exit 2)
    cat, catalog_source = model_router.load_catalog_with_meta(
        catalog_path=catalog_path,
        explicit=explicit_catalog,
    )
    catalog_count = len(cat.get("models", []))
    catalog_ok = True
    if catalog_source == "file":
        catalog_status = "PASS"
        catalog_detail = "valid"
    else:
        catalog_status = "WARN"
        catalog_detail = "default models_catalog.json missing; using builtin_fallback"

    router_plan = model_router.route_models(dry_run=True, catalog=cat, catalog_source=catalog_source)
    host_std = host_check.probe(workload="standard")
    host_san = host_check.probe(workload="sanitizer")
    log_writable, log_detail = _check_log_root_writable(target_log_root)

    checks = {
        "python": {"status": "PASS" if py_ok else "FAIL", "version": py_ver},
        "git": {"status": "PASS" if git_ok else "FAIL", "detail": git_out if git_ok else git_err},
        "gh": {"status": "PASS" if gh_status == "authenticated" else "WARN", "auth_status": gh_status},
        "models_catalog": {
            "status": catalog_status,
            "source": catalog_source,
            "models_count": catalog_count,
            "detail": catalog_detail,
        },
        "log_root": {
            "status": "PASS" if log_writable else "FAIL",
            "path": target_log_root,
            "detail": log_detail,
        },
    }

    required_ok = py_ok and git_ok and catalog_ok and log_writable
    verdict = "PASS" if required_ok else "FAIL"

    return {
        "verdict": verdict,
        "catalog_source": catalog_source,
        "checks": checks,
        "detected_clis": router_plan["detected_clis"],
        "model_router": router_plan,
        "host_check": {
            "standard": host_std,
            "sanitizer": host_san,
        },
    }


def main():
    parser = argparse.ArgumentParser(description="PR-Hunter environment health check")
    parser.add_argument("--log-root", default=None, help="Override external log directory")
    parser.add_argument("--catalog", default=None, help="Explicit path to models_catalog.json")
    parser.add_argument("--json", action="store_true", help="JSON output")
    args = parser.parse_args()

    try:
        result = run_doctor(
            log_root=args.log_root,
            catalog_path=args.catalog,
            explicit_catalog=(args.catalog is not None),
        )
    except Exception as exc:
        if args.json:
            print(json.dumps({"verdict": "ERROR", "error": str(exc)}, indent=2))
        else:
            print("ERROR: {}".format(exc), file=sys.stderr)
        sys.exit(2)

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print("PR-Hunter Doctor: {}".format(result["verdict"]))
        c = result["checks"]
        print("  [{}] Python:         {}".format(c["python"]["status"], c["python"]["version"]))
        print("  [{}] git:            {}".format(c["git"]["status"], c["git"]["detail"]))
        print("  [{}] gh CLI:         {}".format(c["gh"]["status"], c["gh"]["auth_status"]))
        print("  [{}] Catalog:        {} models ({})".format(
            c["models_catalog"]["status"], c["models_catalog"]["models_count"], c["models_catalog"]["detail"]
        ))
        print("  [{}] Log root:       {} ({})".format(
            c["log_root"]["status"], c["log_root"]["path"], c["log_root"]["detail"]
        ))
        print("  [INFO] Detected CLIs: {}".format(", ".join(result["detected_clis"]) or "none"))
        print("  [INFO] Router mode:   {} (models={})".format(
            result["model_router"]["mode"], len(result["model_router"]["detected_models"])
        ))
        print("  [INFO] Host standard: {} (workers={}, budget={})".format(
            result["host_check"]["standard"]["route"],
            result["host_check"]["standard"]["recommended_workers"],
            result["host_check"]["standard"]["local_scenario_budget"],
        ))
        print("  [INFO] Host sanitizer:{} (workers={}, budget={})".format(
            result["host_check"]["sanitizer"]["route"],
            result["host_check"]["sanitizer"]["recommended_workers"],
            result["host_check"]["sanitizer"]["local_scenario_budget"],
        ))

    sys.exit(0 if result["verdict"] == "PASS" else 1)


if __name__ == "__main__":
    main()
