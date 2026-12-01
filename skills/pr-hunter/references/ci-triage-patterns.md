# CI Triage Patterns — PR-Hunter (Gate 4A)

## Failure Classifications

PR-Hunter's `ci_triage.py` classifies CI failures into four categories:

### RUNNER_TIMEOUT

The CI runner exceeded its time limit or was cancelled.

**Signals:**
- Job conclusion: `cancelled`
- Log contains: "timed out", "timeout", "exceeded the maximum"
- Job ran for >90% of the allowed time

**Action:** Not your fault. Re-run the job or request a longer timeout
from the maintainer.

### HARNESS_FAULT (0 failed tests)

The test harness or framework itself failed with zero failed tests — not the code under test.

**Signals:**
- Log contains: "segfault", "SIGSEGV", "core dumped" (in test runner)
- Log contains: "framework error", "fixture setup failed"
- Failure in test infrastructure, not in test assertions

**Action:** Not your fault. Report the harness issue separately.

### FORK_ENV_INFRA

The failure is caused by the fork environment or CI infrastructure.

**Signals:**
- Log contains: "rate limit", "apt-get failed", "download failed"
- Log contains: "network unreachable", "docker pull failed"
- Log contains: "disk full", "no space left on device"
- Failure only on fork, not on upstream CI

**Action:** Not your fault. Fix fork CI config or wait for infra recovery.

### INSPECT_FAILURE

An actual test failure that needs investigation.

**Signals:**
- None of the above patterns match
- Assertion failure in a test case
- Compilation error in changed code

**Action:** This is likely your fault. Inspect the failure, trace it to your
changes, and fix it before proceeding.

## Triage Script Usage

```bash
python3 <SKILL_DIR>/scripts/ci_triage.py <owner> <repo> --run-id <ID> --json
```

Output includes:
- `total_jobs`: number of jobs in the run
- `failures`: list of failed jobs with classifications
- `summary`: count per classification category

## Decision Tree

```
CI job failed
├── conclusion == timed_out or log matches timeout? → RUNNER_TIMEOUT
├── log matches harness signals? → HARNESS_FAULT (0 failed tests)
├── log matches infra signals? → FORK_ENV_INFRA
└── else → INSPECT_FAILURE
```
