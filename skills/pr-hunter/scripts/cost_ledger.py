#!/usr/bin/env python3
"""PR-Hunter Live Cost & Routing Ledger.

Uses skills/pr-hunter/data/models_catalog.json as single pricing source.
Supports two input modes:
  - --trace <path> (repeatable, --format claude|codex|gemini|gateway|auto) -> [MEASURED]
  - --record (--role, --model, --input-tokens, --output-tokens, ...)       -> [ESTIMATED] or [MEASURED]

Honest accounting:
  - Counts ALL retry tokens against PR-Hunter Routed Actual
  - Computes apples-to-apples Unrouted Baseline on flat frontier models
    (Opus 5.5 and Fable 5.2) with zero compression/cache discount
  - Enforces optional --budget-usd guardrail (--strict-budget exits 1)
  - Renders 4-line CTO receipt and optionally appends to COMMAND_LOG.md

Exit codes:
  0 = Receipt generated within budget
  1 = Budget exceeded when --strict-budget is passed
  2 = Fatal CLI / trace / JSON / catalog error
"""
import argparse
import datetime
import json
import os
import sys

SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

import model_router

DEFAULT_CATALOG = model_router.CATALOG_PATH


class LedgerFatalError(Exception):
    """Raised on missing trace, corrupt JSON, or invalid args (exit code 2)."""


def _load_pricing_context(catalog_path=DEFAULT_CATALOG, explicit_catalog=False):
    try:
        catalog, catalog_source = model_router.load_catalog_with_meta(
            catalog_path=catalog_path,
            explicit=explicit_catalog,
        )
    except model_router.RouterFatalError as exc:
        raise LedgerFatalError(str(exc))
    by_id = {}
    for entry in catalog.get("models", []):
        by_id[entry["id"].lower()] = entry
        for alias in entry.get("aliases", []):
            by_id[alias.lower()] = entry
    return catalog, by_id, catalog_source


def resolve_model_pricing(model_id, catalog, by_id):
    """Resolve (canonical_id, tier, pricing_dict) for any known or unseen model."""
    mid = (model_id or "").strip()
    if mid.lower() in by_id:
        entry = by_id[mid.lower()]
        return entry["id"], entry["tier"], entry["pricing_per_mtok"]

    info = model_router.classify_model(mid or "unknown-model", catalog=catalog)
    tier = info["tier"]
    fallback = catalog.get("fallback_pricing", {}).get(tier)
    if not fallback:
        raise LedgerFatalError("Missing fallback pricing for tier {}".format(tier))
    return info["id"], tier, fallback


def _detect_and_parse_trace(path, fmt="auto"):
    """Parse trace file into normalized list of usage event dicts."""
    if not os.path.isfile(path):
        raise LedgerFatalError("Trace file not found: {}".format(path))
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            raw = f.read()
    except OSError as exc:
        raise LedgerFatalError("Failed reading trace {}: {}".format(path, exc))

    stripped = raw.strip()
    if not stripped:
        raise LedgerFatalError("Trace file is empty: {}".format(path))

    events = []
    # Try single JSON document first if starts with { or [
    if stripped[0] in "{[":
        try:
            obj = json.loads(stripped)
            if isinstance(obj, dict):
                events.extend(_extract_from_json_doc(obj, fmt))
                if events:
                    return events
            elif isinstance(obj, list):
                for item in obj:
                    if isinstance(item, dict):
                        events.extend(_extract_from_json_doc(item, fmt))
                if events:
                    return events
        except (json.JSONDecodeError, ValueError):
            # Fall through to JSONL parsing
            pass

    # JSONL parsing
    current_model = None
    for idx, line in enumerate(stripped.splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except (json.JSONDecodeError, ValueError) as exc:
            raise LedgerFatalError("Corrupt JSONL in {}:{} -- {}".format(path, idx, exc))
        if not isinstance(rec, dict):
            raise LedgerFatalError("Expected JSON object in {}:{}".format(path, idx))

        # Track Codex turn_context model updates across lines
        if rec.get("type") == "turn_context" and isinstance(rec.get("payload"), dict):
            m = rec["payload"].get("model")
            if isinstance(m, str) and m.strip():
                current_model = m.strip()
            continue

        extracted = _extract_from_json_doc(rec, fmt, default_model=current_model)
        for ev in extracted:
            if ev.get("model"):
                current_model = ev["model"]
            events.append(ev)

    if not events:
        raise LedgerFatalError("No recognizable token usage events found in {}".format(path))
    return events


def _extract_from_json_doc(doc, fmt="auto", default_model=None):
    """Extract normalized usage event dicts from a parsed JSON object."""
    out = []

    # Gemini CLI session JSON with messages[]
    if fmt in ("auto", "gemini") and isinstance(doc.get("messages"), list):
        for msg in doc["messages"]:
            if not isinstance(msg, dict):
                continue
            tokens = msg.get("tokens") or msg.get("usageMetadata")
            if isinstance(tokens, dict) and (
                "promptTokenCount" in tokens or "input" in tokens or "candidatesTokenCount" in tokens
            ):
                model = msg.get("model") or doc.get("model") or default_model or "gemini-4-hydrogen"
                prompt_tot = int(tokens.get("promptTokenCount", tokens.get("input", 0)) or 0)
                cand_tok = int(tokens.get("candidatesTokenCount", tokens.get("output", 0)) or 0)
                cached_tok = int(tokens.get("cachedContentTokenCount", tokens.get("cached", 0)) or 0)
                non_cached = max(0, prompt_tot - cached_tok)
                out.append({
                    "role": msg.get("role", "builder"),
                    "model": model,
                    "input_tokens": non_cached,
                    "output_tokens": cand_tok,
                    "cache_read_tokens": cached_tok,
                    "cache_write_tokens": 0,
                    "retry": bool(msg.get("retry", False)),
                })
        if out:
            return out

    # Gemini usageMetadata top-level
    if fmt in ("auto", "gemini") and isinstance(doc.get("usageMetadata"), dict):
        um = doc["usageMetadata"]
        prompt_tot = int(um.get("promptTokenCount", 0) or 0)
        cand_tok = int(um.get("candidatesTokenCount", 0) or 0)
        cached_tok = int(um.get("cachedContentTokenCount", 0) or 0)
        out.append({
            "role": doc.get("role", "builder"),
            "model": doc.get("model") or default_model or "gemini-4-hydrogen",
            "input_tokens": max(0, prompt_tot - cached_tok),
            "output_tokens": cand_tok,
            "cache_read_tokens": cached_tok,
            "cache_write_tokens": 0,
            "retry": bool(doc.get("retry", False)),
        })
        return out

    # Codex rollout event_msg token_count
    if fmt in ("auto", "codex") and doc.get("type") == "event_msg" and isinstance(doc.get("payload"), dict):
        payload = doc["payload"]
        if payload.get("type") == "token_count":
            info = payload.get("info") or {}
            lu = info.get("last_token_usage") or info.get("total_token_usage") or {}
            if lu:
                tot_in = int(lu.get("input_tokens", 0) or 0)
                cached = int(lu.get("cached_input_tokens", 0) or 0)
                out_tok = int(lu.get("output_tokens", 0) or 0)
                out.append({
                    "role": doc.get("role", "builder"),
                    "model": payload.get("model") or doc.get("model") or default_model or "gpt-5.6-terra",
                    "input_tokens": max(0, tot_in - cached),
                    "output_tokens": out_tok,
                    "cache_read_tokens": cached,
                    "cache_write_tokens": 0,
                    "retry": bool(doc.get("retry", False)),
                })
                return out

    # Nested Claude Code transcript {"message": {"model": ..., "usage": ...}}
    msg_obj = doc.get("message") if isinstance(doc.get("message"), dict) else None
    usage = None
    model = doc.get("model") or default_model
    if msg_obj is not None:
        if isinstance(msg_obj.get("usage"), dict):
            usage = msg_obj["usage"]
        if msg_obj.get("model"):
            model = msg_obj["model"]
    elif isinstance(doc.get("usage"), dict):
        usage = doc["usage"]

    if usage is not None:
        # OpenAI-compatible gateway (prompt_tokens / completion_tokens)
        if fmt in ("auto", "gateway") and ("prompt_tokens" in usage or "completion_tokens" in usage):
            prompt_tok = int(usage.get("prompt_tokens", 0) or 0)
            comp_tok = int(usage.get("completion_tokens", 0) or 0)
            details = usage.get("prompt_tokens_details") or {}
            cached = int(usage.get("cached_tokens", details.get("cached_tokens", 0)) or 0)
            out.append({
                "role": doc.get("role", "builder"),
                "model": model or "gpt-5.6-terra",
                "input_tokens": max(0, prompt_tok - cached),
                "output_tokens": comp_tok,
                "cache_read_tokens": cached,
                "cache_write_tokens": 0,
                "retry": bool(doc.get("retry", False)),
            })
            return out

        # Claude Code or Codex usage (input_tokens / output_tokens)
        if fmt in ("auto", "claude", "codex") and ("input_tokens" in usage or "output_tokens" in usage):
            in_tok = int(usage.get("input_tokens", 0) or 0)
            out_tok = int(usage.get("output_tokens", 0) or 0)
            cache_read = int(
                usage.get("cache_read_input_tokens", usage.get("cached_input_tokens", 0)) or 0
            )
            cache_write = int(usage.get("cache_creation_input_tokens", 0) or 0)
            # In Codex, input_tokens may include cached_input_tokens
            if "cached_input_tokens" in usage and "cache_read_input_tokens" not in usage:
                in_tok = max(0, in_tok - cache_read)
            out.append({
                "role": doc.get("role", "builder"),
                "model": model or ("gpt-5.6-terra" if fmt == "codex" else "sonnet-5.5"),
                "input_tokens": in_tok,
                "output_tokens": out_tok,
                "cache_read_tokens": cache_read,
                "cache_write_tokens": cache_write,
                "retry": bool(doc.get("retry", False)),
            })
            return out

    # Flat ledger record
    if "input_tokens" in doc and "output_tokens" in doc:
        out.append({
            "role": doc.get("role", "builder"),
            "model": model or "sonnet-5.5",
            "input_tokens": int(doc.get("input_tokens", 0) or 0),
            "output_tokens": int(doc.get("output_tokens", 0) or 0),
            "cache_read_tokens": int(doc.get("cache_read_tokens", 0) or 0),
            "cache_write_tokens": int(doc.get("cache_write_tokens", 0) or 0),
            "retry": bool(doc.get("retry", False)),
        })

    return out


def compute_ledger(
    events,
    provenance="MEASURED",
    repo_label="owner/repo",
    budget_usd=None,
    baseline_models=("opus-5.5", "fable-5.2"),
    catalog_path=DEFAULT_CATALOG,
    explicit_catalog=False,
):
    """Aggregate usage events into honest routed cost vs unrouted frontier baselines."""
    catalog, by_id, catalog_source = _load_pricing_context(
        catalog_path=catalog_path,
        explicit_catalog=explicit_catalog,
    )

    tier_tokens = {"T1_FAST": 0, "T2_WORKHORSE": 0, "T3_FRONTIER": 0}
    tier_top_model = {"T1_FAST": {}, "T2_WORKHORSE": {}, "T3_FRONTIER": {}}
    total_raw_input = 0
    total_output = 0
    total_cache_read = 0
    total_cache_write = 0
    routed_actual_usd = 0.0
    retries = 0

    if budget_usd is not None and float(budget_usd) < 0:
        raise LedgerFatalError("--budget-usd cannot be negative")

    for ev in events:
        in_tok = int(ev.get("input_tokens", 0))
        out_tok = int(ev.get("output_tokens", 0))
        cr_tok = int(ev.get("cache_read_tokens", 0))
        cw_tok = int(ev.get("cache_write_tokens", 0))
        if min(in_tok, out_tok, cr_tok, cw_tok) < 0:
            raise LedgerFatalError("Token counts cannot be negative")
        if ev.get("retry"):
            retries += 1

        canon_id, tier, pricing = resolve_model_pricing(ev.get("model", ""), catalog, by_id)
        cost = (
            (in_tok * pricing["input"])
            + (out_tok * pricing["output"])
            + (cr_tok * pricing["cache_read"])
            + (cw_tok * pricing["cache_write"])
        ) / 1_000_000.0
        routed_actual_usd += cost

        raw_in = in_tok + cr_tok + cw_tok
        total_raw_input += raw_in
        total_output += out_tok
        total_cache_read += cr_tok
        total_cache_write += cw_tok

        tot_ev_tok = raw_in + out_tok
        tier_tokens[tier] += tot_ev_tok
        tier_top_model[tier][canon_id] = tier_top_model[tier].get(canon_id, 0) + tot_ev_tok

    total_all_tokens = sum(tier_tokens.values())
    tier_share_pct = {}
    tier_models = {}
    for t in ("T1_FAST", "T2_WORKHORSE", "T3_FRONTIER"):
        tier_share_pct[t] = round((tier_tokens[t] / total_all_tokens) * 100.0, 1) if total_all_tokens else 0.0
        if tier_top_model[t]:
            tier_models[t] = max(tier_top_model[t].items(), key=lambda kv: kv[1])[0]
        else:
            tier_models[t] = "none"

    cache_hit_pct = round((total_cache_read / total_raw_input) * 100.0, 1) if total_raw_input else 0.0

    baselines = {}
    for b_id in baseline_models:
        b_canon, _tier, b_price = resolve_model_pricing(b_id, catalog, by_id)
        # Unrouted baseline pays full input price for ALL raw input tokens (no cache/compression discount)
        b_cost = ((total_raw_input * b_price["input"]) + (total_output * b_price["output"])) / 1_000_000.0
        saved = b_cost - routed_actual_usd
        pct = ((saved / b_cost) * 100.0) if b_cost > 0 else 0.0
        baselines[b_canon] = {
            "baseline_usd": round(b_cost, 4),
            "net_saved_usd": round(saved, 4),
            "pct_saved": round(pct, 1),
        }

    b1 = list(baselines.keys())[0]
    b2 = list(baselines.keys())[1] if len(baselines) > 1 else b1

    budget_exceeded = budget_usd is not None and routed_actual_usd > float(budget_usd)
    warnings = []
    if budget_exceeded:
        warnings.append(
            "Budget exceeded: actual ${:.4f} > limit ${:.4f}".format(routed_actual_usd, float(budget_usd))
        )

    receipt_lines = [
        "--- PR-HUNTER COST & ROUTING RECEIPT [{} | {}] ---".format(provenance, repo_label),
        "Unrouted Baseline:  ${:.2f} (flat Opus 5.5, no compression/cache) | ${:.2f} (flat Fable 5.2)".format(
            baselines[b1]["baseline_usd"], baselines[b2]["baseline_usd"]
        ),
        "PR-Hunter Routed:   ${:.2f} (T1 {:.0f}% {} | T2 {:.0f}% {} | T3 {:.0f}% {} | Cache {:.0f}%)".format(
            routed_actual_usd,
            tier_share_pct["T1_FAST"], tier_models["T1_FAST"],
            tier_share_pct["T2_WORKHORSE"], tier_models["T2_WORKHORSE"],
            tier_share_pct["T3_FRONTIER"], tier_models["T3_FRONTIER"],
            cache_hit_pct,
        ),
        "Net Saved This PR:  ${:.2f} ({:.1f}% vs Opus 5.5) | ${:.2f} ({:.1f}% vs Fable 5.2) | Retries: {}".format(
            baselines[b1]["net_saved_usd"], baselines[b1]["pct_saved"],
            baselines[b2]["net_saved_usd"], baselines[b2]["pct_saved"],
            retries,
        ),
    ]

    return {
        "provenance": provenance,
        "catalog_source": catalog_source,
        "repo_label": repo_label,
        "events_count": len(events),
        "retries": retries,
        "tokens": {
            "input": total_raw_input - total_cache_read - total_cache_write,
            "cache_read": total_cache_read,
            "cache_write": total_cache_write,
            "raw_input": total_raw_input,
            "output": total_output,
            "total": total_all_tokens,
        },
        "tier_share_pct": tier_share_pct,
        "tier_models": tier_models,
        "cache_hit_pct": cache_hit_pct,
        "routed_actual_usd": round(routed_actual_usd, 4),
        "baselines": baselines,
        "budget_usd": budget_usd,
        "budget_exceeded": budget_exceeded,
        "warnings": warnings,
        "receipt_lines": receipt_lines,
        "receipt_text": "\n".join(receipt_lines),
    }


def main():
    parser = argparse.ArgumentParser(description="PR-Hunter Live Cost & Routing Ledger")
    parser.add_argument("--trace", action="append", default=None, help="Path to CLI trace file (repeatable)")
    parser.add_argument(
        "--format",
        choices=("auto", "claude", "codex", "gemini", "gateway"),
        default="auto",
        help="Trace format (default: auto)",
    )
    parser.add_argument("--record", action="store_true", help="Record a manual step into --ledger-file")
    parser.add_argument("--ledger-file", default=None, help="JSONL ledger file path for --record")
    parser.add_argument("--role", default="builder", help="Role for --record")
    parser.add_argument("--model", default="sonnet-5.5", help="Model ID for --record")
    parser.add_argument("--input-tokens", type=int, default=0, help="Non-cached input tokens")
    parser.add_argument("--output-tokens", type=int, default=0, help="Output tokens")
    parser.add_argument("--cache-read-tokens", type=int, default=0, help="Cache read tokens")
    parser.add_argument("--cache-write-tokens", type=int, default=0, help="Cache write tokens")
    parser.add_argument("--retry", action="store_true", help="Mark recorded step as a retry")
    parser.add_argument("--measured", action="store_true", help="Tag --record provenance as MEASURED")
    parser.add_argument("--budget-usd", type=float, default=None, help="Optional USD budget guardrail")
    parser.add_argument("--strict-budget", action="store_true", help="Exit 1 when budget is exceeded")
    parser.add_argument("--repo-label", default="owner/repo", help="Repo label for receipt header")
    parser.add_argument("--catalog", default=None, help="Explicit path to models_catalog.json")
    parser.add_argument("--append-log", default=None, help="Optional COMMAND_LOG.md path to append receipt")
    parser.add_argument("--json", action="store_true", help="JSON output")
    args = parser.parse_args()

    try:
        events = []
        provenance = "MEASURED"

        if args.budget_usd is not None and args.budget_usd < 0:
            raise LedgerFatalError("--budget-usd cannot be negative")
        if min(args.input_tokens, args.output_tokens, args.cache_read_tokens, args.cache_write_tokens) < 0:
            raise LedgerFatalError("Token counts cannot be negative")

        if args.trace:
            for tp in args.trace:
                events.extend(_detect_and_parse_trace(tp, fmt=args.format))
            provenance = "MEASURED"
        elif args.record:
            provenance = "MEASURED" if args.measured else "ESTIMATED"
            entry = {
                "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "role": args.role,
                "model": args.model,
                "input_tokens": args.input_tokens,
                "output_tokens": args.output_tokens,
                "cache_read_tokens": args.cache_read_tokens,
                "cache_write_tokens": args.cache_write_tokens,
                "retry": args.retry,
                "provenance": provenance,
            }
            if args.ledger_file:
                parent = os.path.dirname(os.path.abspath(args.ledger_file))
                if parent:
                    os.makedirs(parent, exist_ok=True)
                with open(args.ledger_file, "a", encoding="utf-8", newline="\n") as f:
                    f.write(json.dumps(entry) + "\n")
                events = _detect_and_parse_trace(args.ledger_file, fmt="auto")
                if all(e.get("provenance") == "MEASURED" for e in events) and args.measured:
                    provenance = "MEASURED"
                else:
                    provenance = "MEASURED" if args.measured else "ESTIMATED"
            else:
                events = [entry]
        elif args.ledger_file:
            events = _detect_and_parse_trace(args.ledger_file, fmt="auto")
            provenance = "ESTIMATED"
        else:
            raise LedgerFatalError("Specify --trace <path>, --record, or --ledger-file <path>")

        result = compute_ledger(
            events=events,
            provenance=provenance,
            repo_label=args.repo_label,
            budget_usd=args.budget_usd,
            catalog_path=args.catalog if args.catalog is not None else DEFAULT_CATALOG,
            explicit_catalog=(args.catalog is not None),
        )

        if args.append_log:
            log_parent = os.path.dirname(os.path.abspath(args.append_log))
            if log_parent:
                os.makedirs(log_parent, exist_ok=True)
            with open(args.append_log, "a", encoding="utf-8", newline="\n") as lf:
                lf.write("\n" + result["receipt_text"] + "\n")
    except LedgerFatalError as exc:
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
        print(result["receipt_text"])
        for w in result["warnings"]:
            print("WARNING: {}".format(w), file=sys.stderr)

    if result["budget_exceeded"] and args.strict_budget:
        sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":
    main()
