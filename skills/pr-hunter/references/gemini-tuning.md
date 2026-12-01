# Gemini Tuning — PR-Hunter

Notes for optimal PR-Hunter usage with Gemini Chat and Gemini CLI.

## Skill Activation

```
activate_skill pr-hunter
```

Or place the skill under `.agents/skills/pr-hunter/` for automatic discovery.

## Precedence

- `.agents/skills/` entries override global skills of the same name.
- `<SKILL_DIR>` resolves to the directory containing `SKILL.md`.

## Dual Logging

All command output is logged to:
1. Gemini Notebook source (for inline review).
2. `~/.pr-hunter/logs/<owner>-<repo>-<issue>/` (for persistent records).

Ensure both destinations are writable before starting a workflow.

## Script Invocation

Always use `<SKILL_DIR>/scripts/` prefix:

```
python3 <SKILL_DIR>/scripts/gate0_recon.py owner repo --issue 42 --json
python3 <SKILL_DIR>/scripts/host_check.py --json
```

Never invoke scripts with bare `python3 scripts/` — this breaks when
the working directory differs from the skill directory.

## Context Window Tips

- Use `--json` output and pipe through `jq` for large repos.
- Gate 1A (`git grep`) output can be large — summarize before pasting.
- Gate 5 questions should reference specific line numbers, not full code blocks.
