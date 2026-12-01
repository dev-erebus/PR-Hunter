#!/usr/bin/env python3
"""PR-Hunter dynamic model detection & tier-shifting router.

Zero-key host delegation default:
  - Inspects local coding CLIs via PATH (claude, gemini, codex, cursor, code, opencode, ollama)
  - Reads ONLY non-secret model keys from local CLI settings (~/.codex/config.toml,
    ~/.gemini/settings.json, ~/.claude/settings.json) and optional PR_HUNTER_MODELS env var
  - Supports opt-in --endpoint (http/https OpenAI-compatible /v1/models, timeout=5)
  - Classifies unknown models heuristically and assigns 4 workforce roles
    (scout, builder, adversary, gatekeeper) with graceful 3/2/1/0-tier shifting

Exit codes:
  0 = Routing resolved cleanly
  1 = Non-fatal routing warning
  2 = Fatal CLI / endpoint / catalog error
"""
import argparse
import copy
import json
import os
import re
import shutil
import sys
import urllib.error
import urllib.parse
import urllib.request

try:
    import tomllib  # Python 3.11+
except ImportError:
    tomllib = None

CATALOG_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "data",
    "models_catalog.json",
)

HOST_CLIS = ("claude", "gemini", "codex", "cursor", "code", "opencode", "ollama")

TIER_ORDER = {"T1_FAST": 1, "T2_WORKHORSE": 2, "T3_FRONTIER": 3}

T1_RE = re.compile(r"(?:^|[-_.:/])(flash|mini|haiku|luna|nano|8b|7b|small)(?:$|[-_.:/0-9])", re.IGNORECASE)
T3_RE = re.compile(r"(?:^|[-_.:/])(opus|fable|argon|sol|pro|max|r1|reasoning|ultra)(?:$|[-_.:/0-9])", re.IGNORECASE)
T2_RE = re.compile(r"(?:^|[-_.:/])(sonnet|hydrogen|terra|coder|medium|32b|70b)(?:$|[-_.:/0-9])", re.IGNORECASE)

SAFE_MODEL_KEYS = ("model", "defaultModel", "selectedModel", "preferredModel")


BUILTIN_FALLBACK_CATALOG = {
    "schema_version": "1.0",
    "updated": "2026-12-01",
    "currency": "USD",
    "unit": "per_1m_tokens",
    "fallback_pricing": {
        "T1_FAST": {"input": 0.40, "output": 1.60, "cache_read": 0.08, "cache_write": 0.50},
        "T2_WORKHORSE": {"input": 2.50, "output": 10.00, "cache_read": 0.50, "cache_write": 3.13},
        "T3_FRONTIER": {"input": 15.00, "output": 75.00, "cache_read": 1.50, "cache_write": 18.75},
    },
    "models": [
        {
            "id": "haiku-5.5",
            "aliases": ["claude-haiku-5.5", "claude-haiku-4-5", "haiku"],
            "vendor": "anthropic",
            "tier": "T1_FAST",
            "power_score": 58,
            "supports_effort": True,
            "pricing_per_mtok": {"input": 0.80, "output": 4.00, "cache_read": 0.08, "cache_write": 1.00},
        },
        {
            "id": "sonnet-5.5",
            "aliases": ["claude-sonnet-5.5", "claude-sonnet-4-5", "sonnet"],
            "vendor": "anthropic",
            "tier": "T2_WORKHORSE",
            "power_score": 82,
            "supports_effort": True,
            "pricing_per_mtok": {"input": 3.00, "output": 15.00, "cache_read": 0.30, "cache_write": 3.75},
        },
        {
            "id": "opus-5.5",
            "aliases": ["claude-opus-5.5", "claude-opus-4-6", "opus"],
            "vendor": "anthropic",
            "tier": "T3_FRONTIER",
            "power_score": 96,
            "supports_effort": True,
            "pricing_per_mtok": {"input": 15.00, "output": 75.00, "cache_read": 1.50, "cache_write": 18.75},
        },
        {
            "id": "fable-5.2",
            "aliases": ["claude-fable-5.2", "fable"],
            "vendor": "anthropic",
            "tier": "T3_FRONTIER",
            "power_score": 98,
            "supports_effort": True,
            "pricing_per_mtok": {"input": 20.00, "output": 80.00, "cache_read": 2.00, "cache_write": 25.00},
        },
        {
            "id": "gemini-flash",
            "aliases": ["gemini-2.5-flash", "gemini-3-flash", "gemini-flash-lite"],
            "vendor": "google",
            "tier": "T1_FAST",
            "power_score": 60,
            "supports_effort": True,
            "pricing_per_mtok": {"input": 0.15, "output": 0.60, "cache_read": 0.04, "cache_write": 0.20},
        },
        {
            "id": "gemini-4-hydrogen",
            "aliases": ["gemini-hydrogen", "gemini-2.5-pro-lite"],
            "vendor": "google",
            "tier": "T2_WORKHORSE",
            "power_score": 84,
            "supports_effort": True,
            "pricing_per_mtok": {"input": 1.25, "output": 5.00, "cache_read": 0.31, "cache_write": 1.56},
        },
        {
            "id": "gemini-4-argon",
            "aliases": ["gemini-argon", "gemini-pro", "gemini-2.5-pro", "gemini-3-pro"],
            "vendor": "google",
            "tier": "T3_FRONTIER",
            "power_score": 95,
            "supports_effort": True,
            "pricing_per_mtok": {"input": 2.50, "output": 10.00, "cache_read": 0.63, "cache_write": 3.13},
        },
        {
            "id": "gpt-5.6-luna",
            "aliases": ["gpt-5-mini", "gpt-4.1-mini", "o4-mini"],
            "vendor": "openai",
            "tier": "T1_FAST",
            "power_score": 62,
            "supports_effort": True,
            "pricing_per_mtok": {"input": 0.40, "output": 1.60, "cache_read": 0.10, "cache_write": 0.50},
        },
        {
            "id": "gpt-5.6-terra",
            "aliases": ["gpt-5.3-codex", "gpt-5.4", "codex-terra"],
            "vendor": "openai",
            "tier": "T2_WORKHORSE",
            "power_score": 85,
            "supports_effort": True,
            "pricing_per_mtok": {"input": 2.50, "output": 10.00, "cache_read": 0.63, "cache_write": 3.13},
        },
        {
            "id": "gpt-5.6-sol",
            "aliases": ["o3", "o3-pro", "o4-pro", "gpt-5.4-pro"],
            "vendor": "openai",
            "tier": "T3_FRONTIER",
            "power_score": 97,
            "supports_effort": True,
            "pricing_per_mtok": {"input": 10.00, "output": 40.00, "cache_read": 2.50, "cache_write": 12.50},
        },
    ],
}


class RouterFatalError(Exception):
    """Raised on invalid CLI arguments, endpoints, or catalog errors (exit code 2)."""


def _is_pos_num(val):
    return isinstance(val, (int, float)) and not isinstance(val, bool) and val > 0


def _validate_catalog_schema(data):
    """Validate models_catalog.json structure strictly; raise RouterFatalError on corruption."""
    if not isinstance(data, dict) or data.get("schema_version") != "1.0":
        raise RouterFatalError("Invalid models_catalog.json structure: schema_version '1.0' required")
    models = data.get("models")
    if not isinstance(models, list) or not models:
        raise RouterFatalError("Invalid models_catalog.json structure: non-empty models list required")
    fb = data.get("fallback_pricing")
    if not isinstance(fb, dict):
        raise RouterFatalError("Invalid models_catalog.json structure: fallback_pricing dict required")
    for tier_name in TIER_ORDER:
        tp = fb.get(tier_name)
        if not isinstance(tp, dict) or not all(
            _is_pos_num(tp.get(k)) for k in ("input", "output", "cache_read", "cache_write")
        ):
            raise RouterFatalError("Invalid models_catalog.json fallback_pricing for {}".format(tier_name))

    tiers_seen = set()
    for entry in models:
        if not isinstance(entry, dict) or not entry.get("id") or entry.get("tier") not in TIER_ORDER:
            raise RouterFatalError("Invalid models_catalog.json model entry")
        tiers_seen.add(entry["tier"])
        pm = entry.get("pricing_per_mtok")
        if pm is not None:
            if not isinstance(pm, dict) or not all(
                _is_pos_num(pm.get(k)) for k in ("input", "output", "cache_read", "cache_write")
            ):
                raise RouterFatalError("Invalid pricing_per_mtok for model {}".format(entry.get("id")))
    if not set(TIER_ORDER.keys()).issubset(tiers_seen):
        raise RouterFatalError("Invalid models_catalog.json structure: all 3 tiers required")


def load_catalog_with_meta(catalog_path=None, explicit=False):
    """Load catalog enforcing fail-closed behavior on explicit paths and corrupt files.

    Contract:
      1. Explicit custom path missing/corrupt -> RouterFatalError (exit 2).
      2. Default CATALOG_PATH exists and corrupt/invalid -> RouterFatalError (exit 2).
      3. Default CATALOG_PATH missing -> BUILTIN_FALLBACK_CATALOG ('builtin_fallback').
    """
    target = CATALOG_PATH if catalog_path is None else catalog_path
    try:
        same_as_default = os.path.abspath(target) == os.path.abspath(CATALOG_PATH)
    except (TypeError, ValueError, OSError):
        same_as_default = False
    is_explicit = bool(explicit) or (catalog_path is not None and not same_as_default)

    if not os.path.exists(target):
        if is_explicit:
            raise RouterFatalError("Explicit catalog file not found: {}".format(target))
        return copy.deepcopy(BUILTIN_FALLBACK_CATALOG), "builtin_fallback"

    try:
        with open(target, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        raise RouterFatalError("Failed loading models_catalog.json: {}".format(exc))
    _validate_catalog_schema(data)
    return data, "file"


def load_catalog(catalog_path=None, explicit=False):
    """Load models_catalog.json (or built-in fallback if default path is absent)."""
    data, _source = load_catalog_with_meta(catalog_path=catalog_path, explicit=explicit)
    return data


def _build_lookup(catalog):
    """Build case-insensitive lookup table from model IDs and aliases."""
    lookup = {}
    for entry in catalog.get("models", []):
        mid = entry.get("id", "")
        if mid:
            lookup[mid.lower()] = entry
        for alias in entry.get("aliases", []):
            if alias:
                lookup[alias.lower()] = entry
    return lookup


def classify_model(model_id, catalog=None):
    """Classify a known or unseen model ID into T1_FAST / T2_WORKHORSE / T3_FRONTIER."""
    if catalog is None:
        catalog = load_catalog()
    lookup = _build_lookup(catalog)
    key = model_id.strip().lower()
    if key in lookup:
        entry = lookup[key]
        return {
            "id": entry["id"],
            "requested_id": model_id,
            "vendor": entry.get("vendor", "unknown"),
            "tier": entry["tier"],
            "power_score": entry.get("power_score", 70),
            "supports_effort": bool(entry.get("supports_effort", True)),
            "known": True,
        }

    # Heuristic fallback for unseen model IDs
    if T1_RE.search(key):
        tier, score = "T1_FAST", 55
    elif T3_RE.search(key):
        tier, score = "T3_FRONTIER", 92
    elif T2_RE.search(key):
        tier, score = "T2_WORKHORSE", 80
    else:
        tier, score = "T2_WORKHORSE", 75

    return {
        "id": model_id.strip(),
        "requested_id": model_id.strip(),
        "vendor": "heuristic",
        "tier": tier,
        "power_score": score,
        "supports_effort": True,
        "known": False,
    }


def detect_host_clis():
    """Return sorted list of detected local coding CLIs on PATH."""
    return [cli for cli in HOST_CLIS if shutil.which(cli) is not None]


def _extract_models_from_toml(path):
    """Read ONLY model keys from a TOML file without reading or storing secrets."""
    models = []
    if not os.path.isfile(path):
        return models
    try:
        with open(path, "rb") as f:
            raw = f.read()
        if tomllib is not None:
            parsed = tomllib.loads(raw.decode("utf-8", errors="replace"))
            if isinstance(parsed.get("model"), str) and parsed["model"].strip():
                models.append(parsed["model"].strip())
            profiles = parsed.get("profiles")
            if isinstance(profiles, dict):
                for prof in profiles.values():
                    if isinstance(prof, dict) and isinstance(prof.get("model"), str):
                        val = prof["model"].strip()
                        if val:
                            models.append(val)
        else:
            text = raw.decode("utf-8", errors="replace")
            for line in text.splitlines():
                m = re.match(r'^\s*model\s*=\s*["\']([^"\']+)["\']', line)
                if m:
                    models.append(m.group(1).strip())
    except Exception:
        return []
    return models


def _extract_models_from_json(path):
    """Read ONLY allowlisted non-secret model fields from a JSON settings file."""
    models = []
    if not os.path.isfile(path):
        return models
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            data = json.load(f)
    except Exception:
        return []
    if not isinstance(data, dict):
        return models
    for key in SAFE_MODEL_KEYS:
        val = data.get(key)
        if isinstance(val, str) and val.strip():
            models.append(val.strip())
        elif isinstance(val, dict) and isinstance(val.get("name"), str) and val["name"].strip():
            models.append(val["name"].strip())
    available = data.get("availableModels")
    if isinstance(available, list):
        for item in available:
            if isinstance(item, str) and item.strip():
                models.append(item.strip())
    return models


def discover_local_models(home_dir=None):
    """Discover non-secret configured model IDs from PR_HUNTER_MODELS and local CLI configs."""
    found = []
    seen = set()

    def _add(m):
        val = (m or "").strip()
        if val and val.lower() not in seen:
            seen.add(val.lower())
            found.append(val)

    env_models = os.environ.get("PR_HUNTER_MODELS", "")
    if env_models.strip():
        for part in env_models.split(","):
            _add(part)

    home = home_dir or os.path.expanduser("~")
    for m in _extract_models_from_toml(os.path.join(home, ".codex", "config.toml")):
        _add(m)
    for m in _extract_models_from_json(os.path.join(home, ".gemini", "settings.json")):
        _add(m)
    for m in _extract_models_from_json(os.path.join(home, ".claude", "settings.json")):
        _add(m)

    return found


def fetch_endpoint_models(endpoint_url):
    """Fetch model IDs from an opt-in http/https OpenAI-compatible /v1/models endpoint."""
    parsed = urllib.parse.urlparse((endpoint_url or "").strip())
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        raise RouterFatalError(
            "Invalid --endpoint '{}': only http:// or https:// URLs with a host are allowed".format(
                endpoint_url
            )
        )
    base = endpoint_url.strip().rstrip("/")
    target = base if base.endswith("/v1/models") else base + "/v1/models"
    req = urllib.request.Request(
        target,
        headers={"Accept": "application/json", "User-Agent": "pr-hunter-router"},
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            payload = json.loads(resp.read().decode("utf-8", errors="replace"))
    except (urllib.error.URLError, urllib.error.HTTPError, OSError, ValueError) as exc:
        raise RouterFatalError("Endpoint query failed ({}): {}".format(target, exc))

    ids = []
    items = payload.get("data", []) if isinstance(payload, dict) else []
    for item in items:
        if isinstance(item, dict) and isinstance(item.get("id"), str) and item["id"].strip():
            ids.append(item["id"].strip())
    return ids


def route_models(
    models=None,
    profile="balanced",
    endpoint=None,
    dry_run=False,
    home_dir=None,
    catalog=None,
    catalog_path=None,
    explicit_catalog=False,
    catalog_source=None,
):
    """Resolve workforce routing across scout, builder, adversary, and gatekeeper."""
    if profile not in ("frugal", "balanced", "max-quality"):
        raise RouterFatalError("Invalid --profile '{}'".format(profile))

    if catalog is None:
        catalog, resolved_source = load_catalog_with_meta(
            catalog_path=catalog_path,
            explicit=explicit_catalog,
        )
    else:
        resolved_source = catalog_source or "provided"

    detected_clis = detect_host_clis()
    mode = "host_delegation"
    raw_models = []

    if models is not None:
        raw_models = [m.strip() for m in models if m and m.strip()]
    elif endpoint is not None:
        mode = "endpoint"
        raw_models = fetch_endpoint_models(endpoint)
    else:
        raw_models = discover_local_models(home_dir=home_dir)

    # Deduplicate preserving order
    deduped = []
    seen_ids = set()
    for mid in raw_models:
        if mid.lower() not in seen_ids:
            seen_ids.add(mid.lower())
            deduped.append(mid)

    classified = [classify_model(m, catalog=catalog) for m in deduped]
    by_tier = {"T1_FAST": [], "T2_WORKHORSE": [], "T3_FRONTIER": []}
    for entry in classified:
        by_tier[entry["tier"]].append(entry)
    for tier_list in by_tier.values():
        tier_list.sort(key=lambda e: (-e["power_score"], e["id"]))

    tiers_present = [t for t in ("T1_FAST", "T2_WORKHORSE", "T3_FRONTIER") if by_tier[t]]
    single_model_fallback = False

    def _pick(tier):
        candidates = by_tier[tier]
        if profile == "frugal" and len(candidates) > 1:
            return candidates[-1]
        return candidates[0]

    if len(classified) == 0:
        roles = {
            "scout": {"tier": "T1_FAST", "model": None, "reasoning_effort": "low", "sandbox": "read-only"},
            "builder": {"tier": "T2_WORKHORSE", "model": None, "reasoning_effort": "medium", "sandbox": "workspace-write"},
            "gatekeeper": {"tier": "T2_WORKHORSE", "model": None, "reasoning_effort": "medium", "sandbox": "read-only"},
            "adversary": {"tier": "T3_FRONTIER", "model": None, "reasoning_effort": "high", "sandbox": "read-only"},
        }
        guidance = (
            "No explicit model IDs configured; delegating to authenticated host CLI ({}) "
            "using abstract tier targets (T1_FAST -> T2_WORKHORSE -> T3_FRONTIER)."
        ).format(", ".join(detected_clis) if detected_clis else "host agent")
    elif len(classified) == 1:
        only = classified[0]
        single_model_fallback = True
        roles = {
            "scout": {"tier": only["tier"], "model": only["id"], "reasoning_effort": "low", "sandbox": "read-only"},
            "builder": {"tier": only["tier"], "model": only["id"], "reasoning_effort": "medium", "sandbox": "workspace-write"},
            "gatekeeper": {"tier": only["tier"], "model": only["id"], "reasoning_effort": "medium", "sandbox": "read-only"},
            "adversary": {"tier": only["tier"], "model": only["id"], "reasoning_effort": "high", "sandbox": "read-only"},
        }
        guidance = (
            "Single model available ({}): scaling savings via reasoning_effort "
            "(low/medium/high) and isolated subagent context windows."
        ).format(only["id"])
    elif len(tiers_present) == 1:
        pool = sorted(classified, key=lambda e: (e["power_score"], e["id"]))
        low_m, high_m = pool[0], pool[-1]
        mid_m = pool[len(pool) // 2]
        roles = {
            "scout": {"tier": low_m["tier"], "model": low_m["id"], "reasoning_effort": "low", "sandbox": "read-only"},
            "builder": {"tier": mid_m["tier"], "model": mid_m["id"], "reasoning_effort": "medium", "sandbox": "workspace-write"},
            "gatekeeper": {"tier": mid_m["tier"], "model": mid_m["id"], "reasoning_effort": "medium", "sandbox": "read-only"},
            "adversary": {"tier": high_m["tier"], "model": high_m["id"], "reasoning_effort": "high", "sandbox": "read-only"},
        }
        guidance = "All models share tier {}; differentiating by power_score and reasoning_effort.".format(
            tiers_present[0]
        )
    elif len(tiers_present) == 2:
        low_m = _pick(tiers_present[0])
        high_m = _pick(tiers_present[1])
        if profile == "frugal":
            builder_role = {"tier": low_m["tier"], "model": low_m["id"], "reasoning_effort": "medium", "sandbox": "workspace-write"}
            gatekeeper_role = {"tier": low_m["tier"], "model": low_m["id"], "reasoning_effort": "high", "sandbox": "read-only"}
        elif profile == "max-quality":
            builder_role = {"tier": high_m["tier"], "model": high_m["id"], "reasoning_effort": "medium", "sandbox": "workspace-write"}
            gatekeeper_role = {"tier": high_m["tier"], "model": high_m["id"], "reasoning_effort": "low", "sandbox": "read-only"}
        else:
            builder_role = {"tier": high_m["tier"], "model": high_m["id"], "reasoning_effort": "low", "sandbox": "workspace-write"}
            gatekeeper_role = {"tier": high_m["tier"], "model": high_m["id"], "reasoning_effort": "low", "sandbox": "read-only"}
        roles = {
            "scout": {"tier": low_m["tier"], "model": low_m["id"], "reasoning_effort": "low", "sandbox": "read-only"},
            "builder": builder_role,
            "gatekeeper": gatekeeper_role,
            "adversary": {"tier": high_m["tier"], "model": high_m["id"], "reasoning_effort": "high", "sandbox": "read-only"},
        }
        guidance = (
            "2-tier pool ({}, {}): shifted builder/gatekeeper via '{}' profile "
            "using reasoning_effort modulation."
        ).format(tiers_present[0], tiers_present[1], profile)
    else:
        m_t1 = _pick("T1_FAST")
        m_t2 = _pick("T2_WORKHORSE")
        m_t3 = _pick("T3_FRONTIER")
        roles = {
            "scout": {"tier": "T1_FAST", "model": m_t1["id"], "reasoning_effort": "low", "sandbox": "read-only"},
            "builder": {"tier": "T2_WORKHORSE", "model": m_t2["id"], "reasoning_effort": "medium", "sandbox": "workspace-write"},
            "gatekeeper": {"tier": "T2_WORKHORSE", "model": m_t2["id"], "reasoning_effort": "medium", "sandbox": "read-only"},
            "adversary": {"tier": "T3_FRONTIER", "model": m_t3["id"], "reasoning_effort": "high", "sandbox": "read-only"},
        }
        guidance = "Full 3-tier pool active: T1 scout -> T2 builder/gatekeeper -> T3 adversary."

    return {
        "mode": mode,
        "dry_run": dry_run,
        "profile": profile,
        "catalog_source": resolved_source,
        "detected_clis": detected_clis,
        "detected_models": classified,
        "tiers_available": tiers_present,
        "single_model_fallback": single_model_fallback,
        "roles": roles,
        "guidance": guidance,
    }


def main():
    parser = argparse.ArgumentParser(description="PR-Hunter dynamic model router")
    parser.add_argument(
        "--profile",
        choices=("frugal", "balanced", "max-quality"),
        default="balanced",
        help="Tier-shifting profile (default: balanced)",
    )
    parser.add_argument("--models", default=None, help="Comma-separated model IDs override")
    parser.add_argument("--endpoint", default=None, help="Opt-in http/https /v1/models endpoint")
    parser.add_argument("--catalog", default=None, help="Explicit path to models_catalog.json")
    parser.add_argument("--dry-run", action="store_true", help="Report planned routing without execution")
    parser.add_argument("--json", action="store_true", help="JSON output")
    args = parser.parse_args()

    model_list = None
    if args.models is not None:
        model_list = [m.strip() for m in args.models.split(",") if m.strip()]

    try:
        result = route_models(
            models=model_list,
            profile=args.profile,
            endpoint=args.endpoint,
            dry_run=args.dry_run,
            catalog_path=args.catalog,
            explicit_catalog=(args.catalog is not None),
        )
    except RouterFatalError as exc:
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
        print("PR-Hunter Model Router ({}, profile={})".format(result["mode"], result["profile"]))
        print("  Detected CLIs: {}".format(", ".join(result["detected_clis"]) or "none"))
        print("  Models found:  {}".format(len(result["detected_models"])))
        for role_name in ("scout", "builder", "gatekeeper", "adversary"):
            r = result["roles"][role_name]
            print("  {:10s} -> {} ({}, effort={}, sandbox={})".format(
                role_name, r["model"] or "<host-delegated>", r["tier"], r["reasoning_effort"], r["sandbox"]
            ))
        print("  Guidance: {}".format(result["guidance"]))

    sys.exit(0)


if __name__ == "__main__":
    main()
