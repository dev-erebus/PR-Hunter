#!/usr/bin/env python3
"""PR-Hunter compaction-resilient STATE.json checkpoint manager.

Stores compact workflow state under ~/.pr-hunter/logs/<slug>/STATE.json
(or --state-file <path>) using atomic write + os.replace().
Automatically sets escalation_required = true when retries >= 2, and
enforces Gate 5 comprehension lock (gate5_status=PASSED requires gate5_score >= 5).

Exit codes:
  0 = Checkpoint read/written cleanly
  2 = Fatal error (missing state on --show, invalid gate/status, Gate 5 score violation)

Supports --json for machine-readable output.
"""
import argparse
import datetime
import json
import os
import re
import sys
import tempfile

VALID_GATES = ("0A", "0B", "1A", "1B", "2", "3", "4A", "4B", "5", "DONE")
VALID_GATE5 = ("LOCKED", "IN_PROGRESS", "PASSED")
SAFE_SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]+$")


class CheckpointFatalError(Exception):
    """Raised on invalid state transition, missing state, or Gate 5 lock violation (exit 2)."""


def default_state_path(slug):
    """Resolve ~/.pr-hunter/logs/<slug>/STATE.json safely."""
    clean = (slug or "default").replace("/", "-").strip()
    if not clean or ".." in clean or not SAFE_SLUG_RE.match(clean):
        raise CheckpointFatalError("Invalid state slug: '{}'".format(slug))
    return os.path.join(os.path.expanduser("~"), ".pr-hunter", "logs", clean, "STATE.json")


def _utc_now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def read_state(state_path):
    """Read existing STATE.json or raise CheckpointFatalError."""
    if not os.path.isfile(state_path):
        raise CheckpointFatalError("State file does not exist: {}".format(state_path))
    try:
        with open(state_path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        raise CheckpointFatalError("Corrupt state file {}: {}".format(state_path, exc))
    if not isinstance(data, dict):
        raise CheckpointFatalError("Invalid state JSON structure in {}".format(state_path))
    return data


def atomic_write_state(state_path, state):
    """Atomically write STATE.json via temp file in same directory + os.replace()."""
    parent = os.path.dirname(os.path.abspath(state_path))
    os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".state_", suffix=".tmp", dir=parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as tf:
            tf.write(json.dumps(state, indent=2) + "\n")
            tf.flush()
            os.fsync(tf.fileno())
        os.replace(tmp_path, state_path)
    except Exception:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass
        raise


def update_state(
    state_path,
    repo=None,
    issue=None,
    active_gate=None,
    model_route=None,
    retries=None,
    increment_retry=False,
    gate5_status=None,
    gate5_score=None,
):
    """Create or update STATE.json atomically with Gate 5 and escalation invariants."""
    if os.path.isfile(state_path):
        state = read_state(state_path)
    else:
        state = {
            "schema_version": "2.0",
            "repo": repo or "",
            "issue": issue,
            "active_gate": "0A",
            "model_route": {},
            "retries": 0,
            "escalation_required": False,
            "gate5_status": "LOCKED",
            "gate5_score": 0,
            "updated_utc": _utc_now(),
        }

    if repo is not None:
        state["repo"] = repo
    if issue is not None:
        state["issue"] = issue
    if active_gate is not None:
        if active_gate not in VALID_GATES:
            raise CheckpointFatalError("Invalid active_gate '{}'".format(active_gate))
        state["active_gate"] = active_gate
    if model_route is not None:
        try:
            state["model_route"] = json.loads(model_route)
        except (json.JSONDecodeError, ValueError):
            state["model_route"] = model_route

    new_retries = int(state.get("retries", 0))
    if retries is not None:
        if retries < 0:
            raise CheckpointFatalError("retries cannot be negative")
        new_retries = retries
    if increment_retry:
        new_retries += 1
    state["retries"] = new_retries
    state["escalation_required"] = new_retries >= 2

    new_score = int(state.get("gate5_score", 0)) if gate5_score is None else int(gate5_score)
    if new_score < 0:
        raise CheckpointFatalError("gate5_score cannot be negative")

    new_g5 = state.get("gate5_status", "LOCKED") if gate5_status is None else gate5_status
    if new_g5 not in VALID_GATE5:
        raise CheckpointFatalError("Invalid gate5_status '{}'".format(new_g5))

    if new_g5 == "PASSED" and new_score < 5:
        raise CheckpointFatalError(
            "Cannot set gate5_status=PASSED with gate5_score={} (minimum required: 5)".format(new_score)
        )

    state["gate5_score"] = new_score
    state["gate5_status"] = new_g5
    state["schema_version"] = "2.0"
    state["updated_utc"] = _utc_now()

    atomic_write_state(state_path, state)
    return state


def main():
    parser = argparse.ArgumentParser(description="PR-Hunter compaction-resilient STATE.json manager")
    parser.add_argument("--state-file", default=None, help="Explicit STATE.json path")
    parser.add_argument("--slug", default="default", help="Log directory slug under ~/.pr-hunter/logs/")
    parser.add_argument("--show", action="store_true", help="Read existing STATE.json without modifying")
    parser.add_argument("--init", action="store_true", help="Initialize STATE.json if absent")
    parser.add_argument("--repo", default=None, help="Target repo owner/repo")
    parser.add_argument("--issue", type=int, default=None, help="Target issue number")
    parser.add_argument("--gate", choices=VALID_GATES, default=None, help="Active gate")
    parser.add_argument("--model-route", default=None, help="Model route name or JSON string")
    parser.add_argument("--retries", type=int, default=None, help="Explicit retry counter")
    parser.add_argument("--increment-retry", action="store_true", help="Increment retry counter by 1")
    parser.add_argument("--gate5-status", choices=VALID_GATE5, default=None, help="Gate 5 status")
    parser.add_argument("--gate5-score", type=int, default=None, help="Gate 5 comprehension score (0..5)")
    parser.add_argument("--json", action="store_true", help="JSON output")
    args = parser.parse_args()

    try:
        state_path = args.state_file or default_state_path(args.slug)
        mutating = any([
            args.init,
            args.repo is not None,
            args.issue is not None,
            args.gate is not None,
            args.model_route is not None,
            args.retries is not None,
            args.increment_retry,
            args.gate5_status is not None,
            args.gate5_score is not None,
        ])

        if args.show and not mutating:
            state = read_state(state_path)
        elif mutating:
            state = update_state(
                state_path,
                repo=args.repo,
                issue=args.issue,
                active_gate=args.gate,
                model_route=args.model_route,
                retries=args.retries,
                increment_retry=args.increment_retry,
                gate5_status=args.gate5_status,
                gate5_score=args.gate5_score,
            )
        else:
            state = read_state(state_path)
    except CheckpointFatalError as exc:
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
        print(json.dumps(state, indent=2))
    else:
        print("PR-Hunter Checkpoint ({})".format(state_path))
        print("  Repo / Issue:  {} #{}".format(state.get("repo") or "-", state.get("issue") or "-"))
        print("  Active Gate:   {}".format(state.get("active_gate")))
        print("  Retries:       {} (escalation_required={})".format(
            state.get("retries"), state.get("escalation_required")
        ))
        print("  Gate 5:        {} (score={})".format(
            state.get("gate5_status"), state.get("gate5_score")
        ))
        print("  Updated UTC:   {}".format(state.get("updated_utc")))

    sys.exit(0)


if __name__ == "__main__":
    main()
