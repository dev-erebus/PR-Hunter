# PR-Hunter — GitHub Copilot Adapter

> **Single source of truth -> [`AGENTS.md`](./AGENTS.md)**
> This file is a thin pointer. All gate definitions, workflows, and rules live in `AGENTS.md`.

## Copilot / VS Code Notes

- Read `AGENTS.md` before starting any contribution workflow.
- Custom agent profile lives at `.github/agents/pr-hunter.agent.md`.
- Invoke scripts via `<SKILL_DIR>/scripts/*.py` (`doctor.py`, `gate0_recon.py`, `model_router.py`, `context_slice.py`, `pre_pr_audit.py`, `host_check.py`, `ci_triage.py`, `checkpoint.py`, `cost_ledger.py`).
- Record manual usage steps with `cost_ledger.py --record --ledger-file ~/.pr-hunter/logs/<slug>/ledger.jsonl`.
- Keep all logs outside target git repositories under `~/.pr-hunter/logs/<owner>-<repo>-<issue>/`.
