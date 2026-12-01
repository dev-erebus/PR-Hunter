# PR-Hunter — Codex Adapter

> **Single source of truth -> [`AGENTS.md`](./AGENTS.md)**
> This file is a thin pointer. All gate definitions, workflows, and rules live in `AGENTS.md`.

## Codex CLI Notes

- Read `AGENTS.md` and `skills/pr-hunter/references/codex-tuning.md` before executing any gate.
- Native subagent definitions live in `.codex/agents/pr-{scout,builder,adversary,gatekeeper}.toml`.
- Resolve models and effort tiers with `<SKILL_DIR>/scripts/model_router.py --json`.
- Track compaction state with `checkpoint.py` and usage receipts with `cost_ledger.py` (`--trace` or `--record`).
- Store all logs externally under `~/.pr-hunter/logs/<owner>-<repo>-<issue>/` — never inside target repos.
