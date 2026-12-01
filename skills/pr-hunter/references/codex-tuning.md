# Codex CLI Tuning — PR-Hunter

Notes for running PR-Hunter inside OpenAI Codex CLI.

## Native Subagents

Codex CLI discovers project role definitions under `.codex/agents/`:
- `pr-scout.toml` (`T1_FAST`, `reasoning_effort = "low"`, `sandbox_mode = "read-only"`)
- `pr-builder.toml` (`T2_WORKHORSE`, `reasoning_effort = "medium"`, `sandbox_mode = "workspace-write"`)
- `pr-adversary.toml` (`T3_FRONTIER`, `reasoning_effort = "high"`, `sandbox_mode = "read-only"`)
- `pr-gatekeeper.toml` (`T2_WORKHORSE`, `reasoning_effort = "medium"`, `sandbox_mode = "read-only"`)

## Non-Secret Model Discovery

`model_router.py` inspects ONLY the `model` key in `~/.codex/config.toml` (and
`[profiles.*]` `model` entries) along with `codex` on `PATH`—never API keys
or credential files.

```bash
python3 -B <SKILL_DIR>/scripts/model_router.py --profile balanced --dry-run --json
```

## Rollout Cost Tracking

Parse Codex CLI rollout JSONL logs (automatically tracking `turn_context` model
updates and `token_count` events, including `cached_input_tokens`) via:

```bash
python3 -B <SKILL_DIR>/scripts/cost_ledger.py --trace ~/.codex/sessions/rollout.jsonl --format codex --repo-label owner/repo
```

## Script Paths & External Logs

- Always invoke scripts via `<SKILL_DIR>/scripts/*.py`, never CWD-relative.
- Store `COMMAND_LOG.md`, `TIMELINE.md`, `ERROR_LOG.md`, and `STATE.json` under
  `~/.pr-hunter/logs/<owner>-<repo>-<issue>/`.
