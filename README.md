<div align="center">

<a href="#no-cli--app-users-drag--drop"><img src=".github/banner.jpg" alt="PR-Hunter — Zero-Slop Agentic PR Solution" width="100%" /></a>

<h1 id="pr-hunter">PR-Hunter</h1>

**Zero-Slop Agentic PR Engineering & Multi-Model Workforce Orchestration**

<p>
  <a href="https://github.com/dev-erebus/PR-Hunter/actions/workflows/ci.yml"><img src="https://github.com/dev-erebus/PR-Hunter/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href=".github/workflows/ci.yml"><img src="https://img.shields.io/badge/Python-3.8%2B%20%7C%203.10--3.13%20CI-10B981?style=flat-square&labelColor=0D1117" alt="Python 3.8+ | 3.10-3.13 CI" /></a>
  <a href="skills/pr-hunter/scripts/"><img src="https://img.shields.io/badge/Dependencies-Zero%20(stdlib%20only)-059669?style=flat-square&labelColor=0D1117" alt="Zero Dependencies (stdlib only)" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-047857?style=flat-square&labelColor=0D1117" alt="MIT License" /></a>
</p>

<p>
  <a href="scripts/validate_repo.py"><img src="https://img.shields.io/badge/Validation-216%20Checks-10B981?style=flat-square&labelColor=0D1117" alt="Validation 216 Checks" /></a>
  <a href="tests/"><img src="https://img.shields.io/badge/Test%20Suite-111%2F111%20Passing-10B981?style=flat-square&labelColor=0D1117" alt="Test Suite 111/111 Passing" /></a>
  <a href="#installation"><img src="https://img.shields.io/badge/Harnesses-Claude%20%C2%B7%20Gemini%20%C2%B7%20Codex%20%C2%B7%20Copilot%20%C2%B7%20Cursor-059669?style=flat-square&labelColor=0D1117" alt="Harnesses" /></a>
  <a href="#live-cost--routing-ledger"><img src="https://img.shields.io/badge/Token%20Savings-60--90%25%20Routed-10B981?style=flat-square&labelColor=0D1117" alt="Token Savings 60-90% Routed" /></a>
</p>

<p>
  <a href="#no-cli--app-users-drag--drop">No-CLI Apps</a> ·
  <a href="#quickstart">Quickstart</a> ·
  <a href="#installation">Install</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#the-6-gate-pipeline">6-Gate Pipeline</a> ·
  <a href="#a-sanity-check-for-users-a-relief-for-maintainers">Gate 5</a> ·
  <a href="#workforce-orchestration">Workforce Routing</a> ·
  <a href="#live-cost--routing-ledger">Cost Ledger</a> ·
  <a href="#script-reference--external-logs">Scripts</a> ·
  <a href="#verification--security-guarantees">Security</a> ·
  <a href="#repository-structure--examples">Examples</a>
</p>

</div>

---

## Overview

Distilled from shipping real core C++ fixes in `duckdb` and `llama.cpp`, PR-Hunter enforces maintainer-grade engineering discipline across every pull request before a single commit is unlocked. By pairing a 6-gate verification pipeline with symbol-level context slicing and zero-key multi-tier routing, it cuts coding-agent token burn by **60–90%** while guaranteeing zero runtime dependencies beyond Python 3.8+ stdlib.

| Dimension | Unrouted Single-Model Agent | PR-Hunter v2 |
|---|---|---|
| **Context Hygiene** | Dumps entire multi-thousand-line files into prompt context | `context_slice.py` AST/brace slicing + invariant prompt-cache prefix |
| **Model Spend** | Runs frontier reasoning models on every grep, edit, and lint step | `model_router.py` routes `T1_FAST` -> `T2_WORKHORSE` -> `T3_FRONTIER` |
| **Competing-PR Detection** | Clones, edits, and opens duplicate PRs against active work | `gate0_recon.py` inspects issue state, rulebooks, and open-PR file overlap pre-clone |
| **Review Bias** | Authoring agent approves its own patch with superficial checks | Diff-only `pr-adversary` + fail-closed `pre_pr_audit.py` + `ci_triage.py` |
| **Local Host Safety** | Launches heavy sanitizer builds unconditionally, thrashing RAM/CPU | `host_check.py` gates `--workload standard\|sanitizer` to `LOCAL` vs CI |
| **Human Comprehension** | Lets contributors submit AI-authored diffs they cannot explain | **Gate 5 hard lock** (`gate5_score >= 5` in `STATE.json`) before commit/push/PR |

---

## Architecture

```mermaid
flowchart LR
    A["Host & CLI Discovery (doctor.py + model_router.py)"] --> B["Gate 0A/0B Recon (gate0_recon.py)"]
    B --> C["Gate 1A/1B Scope & Context Diet (context_slice.py)"]
    C --> D["Gate 2 Build & Checkpoint (checkpoint.py)"]
    D --> E["Gate 3/4A/4B Audit & Self-Break (pre_pr_audit.py + host_check.py + ci_triage.py)"]
    E --> F["Gate 5 Comprehension Lock (5/5 Quiz)"]
    F --> G["External Logs & 4-Line Cost Receipt (cost_ledger.py)"]
```

- **Single Source of Truth:** [`AGENTS.md`](./AGENTS.md) holds all canonical rules for Gates `0A`–`5`; harness files (`CLAUDE.md`, `GEMINI.md`, `CODEX.md`, `.cursor/rules/pr-hunter.mdc`, `.github/copilot-instructions.md`) stay thin (`<= 40` lines).
- **Clean Target Repositories:** All session logs (`COMMAND_LOG.md`, `TIMELINE.md`, `ERROR_LOG.md`) and compaction checkpoints (`STATE.json`) are written exclusively to `~/.pr-hunter/logs/<owner>-<repo>-<issue>/`.

---

## No-CLI / App Users (Drag & Drop)

**[Download pr-hunter-skill.zip (Ready to Upload)](https://github.com/dev-erebus/PR-Hunter/releases/latest/download/pr-hunter-skill.zip)**

- **19-File Zip Manifest:** `SKILL.md` + `AGENTS.md` at archive root, 7 `references/*.md` gate/quiz guides, 9 `scripts/*.py` tools, and `data/models_catalog.json` — zero internal tests or CI clutter.

| AI App / GUI | Upload / Setup Flow |
|---|---|
| **Gemini Web (Skills)** | Unzip `pr-hunter-skill.zip` -> **Skills -> Upload skill** -> select the extracted folder (`SKILL.md` is at level 1) |
| **Claude.ai & Claude Desktop (Skills / Projects)** | **Settings -> Capabilities -> Skills** -> upload `pr-hunter-skill.zip` directly (or drop `AGENTS.md` + `references/*.md` into a Claude Project) |
| **ChatGPT (Projects & Custom GPTs)** | Unzip -> upload `AGENTS.md`, `SKILL.md`, `references/*.md` (and `scripts/*.py` when Code Interpreter is enabled) into Project Files or GPT Knowledge |
| **Antigravity / Cursor / Windsurf / VS Code (GUI)** | Unzip -> load folder in Skills/Rules panel (or drop `AGENTS.md` into project root) |
| **Perplexity Spaces / NotebookLM / Open WebUI / Other AI Apps** | Unzip -> attach `AGENTS.md` + `references/*.md` as knowledge files |

> **Used GitHub's Code -> Download ZIP instead?** Unzip the archive and upload ONLY the `skills/pr-hunter/` subfolder (not the repository root).

- **Starter Prompt:** `Use PR-Hunter to help me fix issue #<number> in <owner>/<repo>. Start at Gate 0, guide me step by step, and lock the final PR behind the 5-question Gate 5 check.`
- **App Mode vs. Local Agent Mode:** Web apps enforce the 6-gate workflow, anti-slop review, and Gate 5 comprehension lock immediately in chat; CLI and local coding agents also run `git`/`gh` commands automatically.

---

## Quickstart

Run these four `$SKILL_DIR/scripts/` commands in under 30 seconds before touching target repository code:

> **Set `SKILL_DIR`:** **macOS/Linux/WSL:** `export SKILL_DIR="$HOME/.agents/skills/pr-hunter"` · **Windows PowerShell:** `$SKILL_DIR = "$HOME\.agents\skills\pr-hunter"`<br />
> **Windows Python:** Use `python` or `py -3` if `python3` points to the Microsoft Store stub.

1. **Verify host tools, CLIs, catalog, and writable log root:**
   ```bash
   python3 -B $SKILL_DIR/scripts/doctor.py --json
   ```
2. **Auto-detect available models and inspect tier-shifted role assignments:**
   ```bash
   python3 -B $SKILL_DIR/scripts/model_router.py --dry-run --json
   ```
3. **Run Gate 0A uncontested target, rulebook, and file-overlap recon:**
   ```bash
   python3 -B $SKILL_DIR/scripts/gate0_recon.py owner/repo --issue 123 --json
   ```
4. **Audit the finished diff fail-closed and print the 4-line cost receipt:**
   ```bash
   python3 -B $SKILL_DIR/scripts/pre_pr_audit.py --repo . --json
   python3 -B $SKILL_DIR/scripts/cost_ledger.py --trace /path/to/trace.jsonl --repo-label owner/repo
   ```

---

## Installation

> **Primary 1-Command Install (Windows / macOS / Linux):** `npx skills add dev-erebus/PR-Hunter`

| Harness / Target | Adapter & Native Agents | Primary Install Path |
|---|---|---|
| **No-CLI Apps (Gemini Web, Claude.ai/Desktop, ChatGPT, Perplexity, NotebookLM, GUI IDEs)** | `pr-hunter-skill.zip` (`SKILL.md` + `AGENTS.md`) | [Download `pr-hunter-skill.zip`](https://github.com/dev-erebus/PR-Hunter/releases/latest/download/pr-hunter-skill.zip) · [Drag & Drop Guide](#no-cli--app-users-drag--drop) |
| **Universal (Skills CLI · Primary)** | `skills/pr-hunter/SKILL.md` | **`npx skills add dev-erebus/PR-Hunter`** *(Windows / macOS / Linux 1-command install)* |
| **Gemini CLI / Antigravity** | `GEMINI.md` + `.gemini/agents/*.md` | `gemini skills install https://github.com/dev-erebus/PR-Hunter.git --path skills/pr-hunter` |
| **Claude Code** | `CLAUDE.md` + `.claude/agents/*.md` + `.claude-plugin/` | `/plugin marketplace add dev-erebus/PR-Hunter` |
| **Codex CLI** | `CODEX.md` + `.codex/agents/*.toml` | Copy `.codex/`, `CODEX.md`, `AGENTS.md` |
| **VS Code / GitHub Copilot** | `.github/copilot-instructions.md` + `.github/agents/pr-hunter.agent.md` | Copy `.github/copilot-instructions.md` + `.github/agents/` |
| **Cursor** | `.cursor/rules/pr-hunter.mdc` | `curl` rule into `.cursor/rules/` |
| **OpenCode / Windsurf / Cline / Drop-In** | `AGENTS.md` | `curl -fsSLO` / `Invoke-WebRequest` `AGENTS.md` into repo root |

<details>
<summary>Universal — Skills CLI (Claude Code, Gemini CLI, Antigravity, Codex CLI, Cursor, Copilot, Windsurf, OpenCode, Cline)</summary>

```bash
npx skills add dev-erebus/PR-Hunter
```

</details>

<details>
<summary>Gemini CLI &amp; Antigravity</summary>

```bash
gemini skills install https://github.com/dev-erebus/PR-Hunter.git --path skills/pr-hunter
```

Activate via `activate_skill pr-hunter` or place under `.agents/skills/` for workspace precedence. Native read-only/write subagents live in `.gemini/agents/pr-{scout,builder,adversary,gatekeeper}.md`.

</details>

<details>
<summary>Claude Code Plugin</summary>

```text
/plugin marketplace add dev-erebus/PR-Hunter
/plugin install pr-hunter@pr-hunter-marketplace
```

Native scoped subagents live in `.claude/agents/pr-{scout,builder,adversary,gatekeeper}.md` with manifest version `2.0.0` in `.claude-plugin/plugin.json`.

</details>

<details>
<summary>Codex CLI</summary>

```bash
cp -r PR-Hunter/.codex PR-Hunter/CODEX.md PR-Hunter/AGENTS.md /path/to/repo/
```

Codex discovers `.codex/agents/pr-{scout,builder,adversary,gatekeeper}.toml` with explicit `model`, `reasoning_effort`, and `sandbox_mode` (`read-only` vs `workspace-write`).

</details>

<details>
<summary>VS Code / GitHub Copilot</summary>

```bash
mkdir -p /path/to/repo/.github
cp -r PR-Hunter/.github/copilot-instructions.md PR-Hunter/.github/agents /path/to/repo/.github/
```

Enables `.github/copilot-instructions.md` and the custom `.github/agents/pr-hunter.agent.md` orchestrator.

</details>

<details>
<summary>Cursor</summary>

```bash
mkdir -p .cursor/rules && curl -fsSL https://raw.githubusercontent.com/dev-erebus/PR-Hunter/main/.cursor/rules/pr-hunter.mdc -o .cursor/rules/pr-hunter.mdc
```

</details>

<details>
<summary>Per-Project Drop-In (OpenCode / Raw AGENTS.md)</summary>

**macOS / Linux / WSL / Git Bash:**
```bash
curl -fsSLO https://raw.githubusercontent.com/dev-erebus/PR-Hunter/main/AGENTS.md
```

**Windows PowerShell:**
```powershell
Invoke-WebRequest -Uri https://raw.githubusercontent.com/dev-erebus/PR-Hunter/main/AGENTS.md -OutFile AGENTS.md
```

</details>

---

## The 6-Gate Pipeline

| Gate | Objective | Enforced Mechanism | Script / Reference |
|---|---|---|---|
| **0A** | Scope Discovery | Read `CONTRIBUTING.md` / `.github/CONTRIBUTING.md` / `AGENTS.md`, optional `git worktree` isolation, untrusted-data prompt-injection firewall | `<SKILL_DIR>/scripts/gate0_recon.py` |
| **0B** | Target Recommendation | Diff competing PRs (`gh pr diff`), check open-PR file overlap, apply equal-or-higher impact pivot law | `<SKILL_DIR>/scripts/gate0_recon.py --files` |
| **1A** | Call-Site Audit | Whole-repo `git grep` on every touched symbol and symbol-level line slicing | `<SKILL_DIR>/scripts/context_slice.py` |
| **1B** | Consistency Sweep | Cross-module pattern uniformity and error-handling symmetry verification | `references/gates-checklist.md` |
| **2** | Architectural Fix | Single-source-of-truth fix + `[Step] -> verify:` loop + `STATE.json` checkpoint (`2-fail -> escalate`) | `<SKILL_DIR>/scripts/checkpoint.py` |
| **3** | Dual Audit | Hostile diff review + fail-closed checks for slop, secrets, `.env`, local paths, BOM/CRLF, artifacts, test theater, speculative abstractions | `<SKILL_DIR>/scripts/pre_pr_audit.py` |
| **4A** | Red-Before-Fix & CI Triage | Pre-fix failure reproduction + paginated GitHub Actions failure triage (`RUNNER_TIMEOUT`, `HARNESS_FAULT (0 failed tests)`, `FORK_ENV_INFRA`, `INSPECT_FAILURE`) | `<SKILL_DIR>/scripts/ci_triage.py`, `references/ci-triage-patterns.md` |
| **4B** | Adversarial Testing | 15–100 self-break scenarios hardware-routed via `--workload standard` or `--workload sanitizer` | `<SKILL_DIR>/scripts/host_check.py`, `references/adversarial-testing.md` |
| **5** | Comprehension Gate | Explain changes, pass 5 in-depth PR questions (`gate5_score >= 5`), unlock commit/push/PR, emit 4-line cost receipt | `<SKILL_DIR>/scripts/cost_ledger.py`, `references/comprehension-gate.md` |

---

## A Sanity Check for Users, A Relief for Maintainers

Gate 5 enforces a hard comprehension firewall before `git commit`, `git push`, PR creation, or final solution delivery is unlocked. State is persisted atomically in `STATE.json` via `checkpoint.py`, which rejects `gate5_status=PASSED` unless `gate5_score >= 5`.

| Outcome | Protocol Action | Checkpoint State |
|---|---|---|
| **Pass (`5 / 5`)** | Unlock commit, push, PR creation, and emit final cost receipt | `gate5_status = PASSED`, `gate5_score = 5` |
| **Help Request or 1st Miss** | Explain the correct answer thoroughly and rotate to **3 new questions** in the same scope | `gate5_status = IN_PROGRESS` |
| **2nd Miss** | Generate a visual **Mermaid diagram + ASCII flowchart** walkthrough before re-testing with fresh questions | `gate5_status = LOCKED` until `score >= 5` |

---

## Workforce Orchestration

PR-Hunter defaults to **Zero-Key Host Delegation**: `model_router.py` inspects local CLIs on `PATH` and non-secret model keys only (never API keys or tokens; `--endpoint` is strictly opt-in) and distributes work across four bounded roles:

| Role | Gate Scope | Target Tier | Default Effort | Sandbox / Tools | Escalation Rule |
|---|---|---|---|---|---|
| `pr-scout` | Gate 0A, 0B, 1A | `T1_FAST` | `low` | `read-only` (read/grep/glob) | `maxTurns=15`; escalate if ambiguous |
| `pr-builder` | Gate 1B, 2, 4A | `T2_WORKHORSE` | `medium` | `workspace-write` (edit/write/exec) | `maxTurns=25`; `2-fail -> escalate` (`retries >= 2`) |
| `pr-adversary` | Gate 3, 4B | `T3_FRONTIER` | `high` | `read-only` (diff-only + symbol slices) | `maxTurns=20`; zero self-approval |
| `pr-gatekeeper` | Gate 3, 5 | `T2_WORKHORSE` | `medium` | `read-only` | `maxTurns=15`; enforces `gate5_score >= 5` |

### Automatic Tier Collapse

| Available Pool | `scout` | `builder` | `gatekeeper` | `adversary` |
|---|---|---|---|---|
| **3+ Tiers** | `T1_FAST` (`low`) | `T2_WORKHORSE` (`medium`) | `T2_WORKHORSE` (`medium`) | `T3_FRONTIER` (`high`) |
| **2 Tiers** (`--profile`) | Lower (`low`) | `frugal`: Lower (`medium`) / `balanced`: Upper (`low`) / `max-quality`: Upper (`medium`) | `frugal`: Lower (`high`) / `balanced` &amp; `max-quality`: Upper (`low`) | Upper (`high`) |
| **1 Model** (`single_model_fallback`) | Same (`low`) | Same (`medium`) | Same (`medium`) | Same (`high`, isolated context) |

---

## Live Cost & Routing Ledger

`cost_ledger.py` uses [`skills/pr-hunter/data/models_catalog.json`](./skills/pr-hunter/data/models_catalog.json) as its single pricing source, counts **every retry token honestly** against `PR-Hunter Routed`, and benchmarks against uncached flat frontier baselines:

```text
--- PR-HUNTER COST & ROUTING RECEIPT [MEASURED | duckdb/duckdb #27726] ---
Unrouted Baseline:  $4.80 (flat Opus 5.5, no compression/cache) | $6.00 (flat Fable 5.2)
PR-Hunter Routed:   $1.12 (T1 35% gemini-flash | T2 45% sonnet-5.5 | T3 20% opus-5.5 | Cache 62%)
Net Saved This PR:  $3.68 (76.7% vs Opus 5.5) | $4.88 (81.3% vs Fable 5.2) | Retries: 1
```

- **Auto-Detected Trace Formats (`[MEASURED]`):** Claude Code JSONL (`usage` + cache read/write tokens), Codex rollout JSONL (`turn_context` + `token_count`), Gemini CLI session JSON (`promptTokenCount` / `candidatesTokenCount` / `cachedContentTokenCount`), and OpenAI-compatible gateway JSON.
- **Universal Manual Logging (`[ESTIMATED]`):** `--record --role <role> --model <id> --input-tokens <n> --output-tokens <n> --ledger-file <path>` works across Cursor, Copilot, Chat, or any harness.
- **Budget Guardrail:** `--budget-usd <limit>` flags `budget_exceeded = true` (and exits `1` when `--strict-budget` is passed).

---

## Script Reference & External Logs

All 9 scripts accept `--json` and follow a strict exit-code contract (`0` = pass/clear/all green, `1` = fail/contested/budget exceeded, `2` = fatal CLI/git/API/validation error):

| Script | Purpose | Key Flags |
|---|---|---|
| `doctor.py` | `<2s` host, CLI, catalog, and writable-log health probe | `--log-root`, `--json` |
| `gate0_recon.py` | REST recon (`gh api`) for rulebooks, issue state, mentioning PRs, file overlap | `--issue`, `--files`, `--repo`, `--json` |
| `model_router.py` | Zero-key CLI/model discovery, heuristic classification, 4-role routing | `--profile`, `--models`, `--endpoint`, `--dry-run`, `--json` |
| `context_slice.py` | AST/brace-depth symbol index, line slicing, regex context extraction | `--file`, `--list-symbols`, `--symbol`, `--lines`, `--match`, `--json` |
| `checkpoint.py` | Atomic `STATE.json` checkpointing, `retries >= 2` escalation, Gate 5 score lock | `--state-file`, `--slug`, `--gate`, `--increment-retry`, `--gate5-score`, `--json` |
| `pre_pr_audit.py` | Fail-closed diff/worktree/slop/security/hygiene audit and git hook installer | `--repo`, `--base`, `--upstream-repo`, `--remote-branch`, `--install-hook`, `--json` |
| `host_check.py` | CPU/RAM/load/disk routing probe (`LOCAL` vs `AGENT_SERVER_OR_CI`) | `--workload standard\|sanitizer`, `--json` |
| `ci_triage.py` | Paginated GitHub Actions job & log failure classifier | `--run-id`, `--repo`, `--json` |
| `cost_ledger.py` | Multi-format trace & `--record` ledger emitting 4-line CTO receipts | `--trace`, `--format`, `--record`, `--budget-usd`, `--strict-budget`, `--append-log`, `--json` |

External audit artifacts live strictly outside target git repositories:

```text
~/.pr-hunter/logs/<owner>-<repo>-<issue>/
├── COMMAND_LOG.md    # Timestamped commands + appended 4-line cost receipts
├── TIMELINE.md       # Gate progression history
├── ERROR_LOG.md      # Errors and resolutions
└── STATE.json        # Atomic compaction-recovery checkpoint
```

---

## Verification & Security Guarantees

| Guarantee | Enforcement Mechanism |
|---|---|
| **Fail-Closed Git Audit** | Invalid `--base`, non-git `--repo`, or `git diff --check` exit `128` fails closed (`exit 2` / `FAIL`) |
| **Secrets & Local-Path Guard** | Blocks `.env*` (allowing `.env.example`/`.sample`/`.template`), PATs/keys (`ghp_`, `github_pat_`, `AKIA`, `AIza`, `sk-`, PEM blocks), and hardcoded `/home/...`, `/Users/...`, `C:\Users\...` paths |
| **Artifact & Text Hygiene** | Hard-fails binary artifacts, `.obsidian/`, leaked `COMMAND_LOG.md`/`TIMELINE.md`/`ERROR_LOG.md`, CRLF, and UTF-8 BOM |
| **Prompt-Injection & SSRF** | Treats all remote issues/PRs/logs as untrusted data; rejects non-`http(s)` `--endpoint` schemes and path-traversal slugs |
| **Zero-Secret Config Reads** | `model_router.py` and `doctor.py` read only allowlisted model keys—never API keys or token env vars |
| **Continuous Verification** | `212+` validator checks and `111` automated tests verified on Python `3.10`, `3.11`, `3.12`, and `3.13` CI |

Run local verification without generating `__pycache__` bytecode:

```bash
python3 -B scripts/validate_repo.py
python3 -B -m unittest discover -s tests -v
```

---

## Repository Structure & Examples

- End-to-end before/after C++ systems walkthroughs (`duckdb` and `llama.cpp`): [EXAMPLES.md](./EXAMPLES.md)

<details>
<summary>View 51-File Repository Layout</summary>

```text
PR-Hunter/
├── .claude/agents/
│   ├── pr-adversary.md
│   ├── pr-builder.md
│   ├── pr-gatekeeper.md
│   └── pr-scout.md
├── .claude-plugin/
│   ├── marketplace.json
│   └── plugin.json
├── .codex/agents/
│   ├── pr-adversary.toml
│   ├── pr-builder.toml
│   ├── pr-gatekeeper.toml
│   └── pr-scout.toml
├── .cursor/rules/
│   └── pr-hunter.mdc
├── .gemini/agents/
│   ├── pr-adversary.md
│   ├── pr-builder.md
│   ├── pr-gatekeeper.md
│   └── pr-scout.md
├── .github/
│   ├── agents/
│   │   └── pr-hunter.agent.md
│   ├── workflows/
│   │   └── ci.yml
│   ├── banner.jpg
│   └── copilot-instructions.md
├── .gitattributes
├── .gitignore
├── AGENTS.md
├── CLAUDE.md
├── CODEX.md
├── EXAMPLES.md
├── GEMINI.md
├── LICENSE
├── README.md
├── scripts/
│   └── validate_repo.py
├── skills/pr-hunter/
│   ├── SKILL.md
│   ├── data/
│   │   └── models_catalog.json
│   ├── references/
│   │   ├── adversarial-testing.md
│   │   ├── ci-triage-patterns.md
│   │   ├── codex-tuning.md
│   │   ├── comprehension-gate.md
│   │   ├── gates-checklist.md
│   │   ├── gemini-tuning.md
│   │   └── routing-and-ledger.md
│   └── scripts/
│       ├── checkpoint.py
│       ├── ci_triage.py
│       ├── context_slice.py
│       ├── cost_ledger.py
│       ├── doctor.py
│       ├── gate0_recon.py
│       ├── host_check.py
│       ├── model_router.py
│       └── pre_pr_audit.py
└── tests/
    ├── test_adversarial.py
    ├── test_limits_and_structure.py
    ├── test_pr_hunter.py
    └── test_real_repo_readonly.py
```

</details>

---

<div align="center">

MIT License · Copyright (c) 2026 Ayushmann Dubey (dev-erebus)

<p>
  <a href="./AGENTS.md">AGENTS.md</a> ·
  <a href="./skills/pr-hunter/SKILL.md">SKILL.md</a> ·
  <a href="./EXAMPLES.md">EXAMPLES.md</a> ·
  <a href="./LICENSE">LICENSE</a> ·
  <a href="#pr-hunter">Back to Top</a>
</p>

</div>
