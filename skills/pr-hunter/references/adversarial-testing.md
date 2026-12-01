# Adversarial Testing — PR-Hunter (Gate 4B)

## Overview

Gate 4B generates 15–100 adversarial self-break scenarios targeting the fix,
its aliases, and sibling functions. The scenario budget is determined by
`host_check.py` based on available hardware resources and selected workload.

## Routing

```bash
python3 <SKILL_DIR>/scripts/host_check.py --json
python3 <SKILL_DIR>/scripts/host_check.py --workload sanitizer --json
```

Locked JSON fields:
- `source`, `platform`, `cpus`, `total_ram_gb`, `avail_ram_gb`, `cpu_load`, `disk_free_gb`, `workload`
- `route`: `"LOCAL"` or `"AGENT_SERVER_OR_CI"`
- `recommended_workers`: worker cap based on CPUs and available RAM
- `local_scenario_budget`: scenario cap (15–60 depending on RAM and `--workload`)
- `guidance`: human-readable routing recommendation

## Scenario Categories

### 1. Direct Fix Targeting
- Edge cases on the exact function/method patched
- Off-by-one errors in loop bounds
- NULL / empty / zero-length inputs
- Maximum / overflow inputs
- Type confusion (if applicable)

### 2. Alias & Sibling Targeting
- Functions with similar names or signatures
- Wrapper functions that call the patched code
- Template instantiations or generic specializations

### 3. Cross-Module Interactions
- Callers from other modules or translation units
- Interactions with caching layers
- Concurrency: race conditions on the patched path
- Serialization round-trips through the patched code

### 4. Environmental Stress
- Low memory conditions
- Disk full during I/O operations
- Interrupted system calls
- Locale-sensitive string handling

## Scenario Template

```
Scenario: <descriptive name>
Target: <function or symbol>
Category: <direct|alias|cross-module|environmental>
Input: <concrete input description>
Expected: <expected behavior post-fix>
Adversarial angle: <why this might break the fix>
```

## Workload & Budget Guidelines

| Workload | Min CPUs | Min Avail RAM | Min Disk | Budget (LOCAL) | Budget (CI) |
|----------|----------|---------------|----------|----------------|-------------|
| `standard` | 4 | 6.0 GiB | 5.0 GiB | 30 (60 if >= 12 GiB) | 15 |
| `sanitizer` | 4 | 12.0 GiB | 10.0 GiB | 25 (40 if >= 24 GiB) | 15 |
