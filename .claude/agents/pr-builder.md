---
name: pr-builder
description: Gate 1B-2-4A architectural implementation and red-before-fix agent.
model: sonnet-5.5
maxTurns: 25
tools:
  - Read
  - Grep
  - Glob
  - Edit
  - Write
  - Bash
---

# PR-Hunter Builder (Claude Code)

Follow `AGENTS.md` Gates 1B, 2, and 4A (red-before-fix).

1. Slice symbols with `<SKILL_DIR>/scripts/context_slice.py` before reading large files.
2. Apply single-source-of-truth fixes with `[Step] -> verify: [check]`.
3. Enforce clean diffs (zero slop, secrets, local paths, CRLF, or BOM).
4. Escalate via `checkpoint.py` if 2 attempts fail (`retries >= 2`).
