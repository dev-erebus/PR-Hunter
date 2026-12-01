# PR-Hunter — Gemini Adapter

> **Single source of truth → [`AGENTS.md`](./AGENTS.md)**
> This file is a thin pointer. All gate definitions, workflows, and rules live in `AGENTS.md`.

## Gemini Chat / CLI Notes

- **Dual logging:** All command output is logged to both the Gemini Notebook source *and* `~/.pr-hunter/logs/<owner>-<repo>-<issue>/`.
- **Native subagents & routing:** `.gemini/agents/pr-{scout,builder,adversary,gatekeeper}.md`, `<SKILL_DIR>/scripts/model_router.py`, and `<SKILL_DIR>/scripts/cost_ledger.py`.
- **Skill activation:** Use `activate_skill` or place this repo under `.agents/skills/` for automatic discovery (`.agents/skills/` overrides global skills).
- **`<SKILL_DIR>` resolution:** Always invoke scripts as `<SKILL_DIR>/scripts/*.py`, never bare CWD-relative `python3 scripts/`.
- **Script invocations:** All nine scripts support `--json` for machine-readable output.
