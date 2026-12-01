# Workforce Routing & Cost Ledger — PR-Hunter v2

## Dynamic Tier-Shifting Matrix

`model_router.py` assigns four workforce roles (`scout`, `builder`, `gatekeeper`,
`adversary`) using zero-key host delegation by default:

| Available Tiers | `scout` | `builder` | `gatekeeper` | `adversary` |
|---|---|---|---|---|
| **3+ tiers** | `T1_FAST` (`low`) | `T2_WORKHORSE` (`medium`) | `T2_WORKHORSE` (`medium`) | `T3_FRONTIER` (`high`) |
| **2 tiers (`frugal`)** | Lower (`low`) | Lower (`medium`) | Lower (`high`) | Upper (`high`) |
| **2 tiers (`balanced`)** | Lower (`low`) | Upper (`low`) | Upper (`low`) | Upper (`high`) |
| **2 tiers (`max-quality`)** | Lower (`low`) | Upper (`medium`) | Upper (`low`) | Upper (`high`) |
| **1 model (`single_model_fallback`)** | Same (`low`) | Same (`medium`) | Same (`medium`) | Same (`high`) |
| **0 models (abstract plan)** | `T1_FAST` (`low`) | `T2_WORKHORSE` (`medium`) | `T2_WORKHORSE` (`medium`) | `T3_FRONTIER` (`high`) |

Unknown model IDs are classified heuristically (`flash|mini|haiku|luna|nano|8b|7b|small` ->
`T1_FAST`; `opus|fable|argon|sol|pro|max|r1|reasoning|ultra` -> `T3_FRONTIER`;
`sonnet|hydrogen|terra|coder|medium|32b|70b` -> `T2_WORKHORSE`).

## Context Diet & Prompt-Cache Prefix Hygiene

1. **Slice first:** Run `context_slice.py --list-symbols` then `--symbol` or `--lines`
   instead of reading entire multi-hundred-line files.
2. **Diff-only adversary:** Feed `pr-adversary` only the unified diff plus sliced
   symbols rather than full repo dumps.
3. **Cache-friendly prefix:** Keep static instructions (`AGENTS.md`, tool schemas,
   catalog) invariant at the start of prompts; append dynamic diffs, grep output,
   and test logs strictly at the tail to maximize prompt-cache hits.

## 2-Fail Escalation & `STATE.json` Compaction Recovery

- Persist progress in `~/.pr-hunter/logs/<slug>/STATE.json` via `checkpoint.py`.
- After any 2 consecutive failed fix/test attempts (`retries >= 2`),
  `checkpoint.py` automatically sets `escalation_required = true`: stop retrying
  the same patch, re-slice the root cause, and escalate tier/effort.
- Enforce `maxTurns` / `max_turns` bounds on every subagent definition.
- `checkpoint.py` enforces Gate 5's hard lock: `gate5_status=PASSED` is rejected
  unless `gate5_score >= 5`.

## Live Cost & Routing Receipt

`cost_ledger.py` uses `skills/pr-hunter/data/models_catalog.json` as the single
pricing source, counts all retry tokens honestly against `PR-Hunter Routed`,
and compares against flat frontier baselines (`Opus 5.5` and `Fable 5.2`) with
zero cache/compression discounts:

```text
--- PR-HUNTER COST & ROUTING RECEIPT [MEASURED | owner/repo #id] ---
Unrouted Baseline:  $X.XX (flat Opus 5.5, no compression/cache) | $Y.YY (flat Fable 5.2)
PR-Hunter Routed:   $Z.ZZ (T1 A% <model> | T2 B% <model> | T3 C% <model> | Cache D%)
Net Saved This PR:  $S.SS (P.P% vs Opus 5.5) | $S2.SS (P2.P% vs Fable 5.2) | Retries: R
```

Use `--budget-usd <limit>` (and `--strict-budget` to exit `1` on breach).
