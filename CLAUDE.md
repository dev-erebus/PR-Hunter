# PR-Hunter — Claude Adapter

> **Single source of truth → [`AGENTS.md`](./AGENTS.md)**
> This file is a thin pointer. All gate definitions, workflows, and rules live in `AGENTS.md`.

## Claude Code Notes

- Read `AGENTS.md` before starting any PR-Hunter workflow.
- Native subagents live in `.claude/agents/pr-{scout,builder,adversary,gatekeeper}.md`.
- Invoke scripts via `<SKILL_DIR>/scripts/*.py` (`doctor.py`, `model_router.py`, `context_slice.py`, `cost_ledger.py`, `checkpoint.py`), never CWD-relative.
- External logs and `STATE.json` live under `~/.pr-hunter/logs/<owner>-<repo>-<issue>/`.
- See `.claude-plugin/plugin.json` (v2.0.0) for plugin manifest details.
