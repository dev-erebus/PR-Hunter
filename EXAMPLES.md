# PR-Hunter Examples

Before/after examples demonstrating PR-Hunter gates on real C++ systems codebases.

---

## Example 1: DuckDB — Incorrect NULL Handling in Aggregate Function

### Before (No Gates)

```
1. See issue: "SUM returns wrong result with NULLs"
2. Find aggregate_function.cpp
3. Add a NULL check in the hot loop
4. Push PR
5. Maintainer rejects: "This duplicates the existing ValidityMask check
   in AggregateExecute and breaks the SIMD path."
```

**Problems:** No call-site audit, no consistency check, no comprehension.

### After (With PR-Hunter Gates)

```
Gate 0A: gate0_recon.py duckdb/duckdb --issue 9876 --json
  → CONTRIBUTING.md: FOUND, AGENTS.md: MISSING
  → Issue #9876: open, label=bug
  → Mentioning PRs: 0 (uncontested)

Gate 0B: No competing PRs — proceed.

Gate 1A: git grep "AggregateExecute\|ValidityMask\|aggregate_function"
  → 14 call sites across 6 files
  → Existing ValidityMask check in src/execution/aggregate_hashtable.cpp:L342
  → SIMD path in src/common/vector_operations/aggregate.cpp

Gate 1B: Consistency sweep reveals:
  → ValidityMask pattern used in 3 sibling aggregate functions
  → Error handling: all siblings propagate NULL via SetInvalid()
  → Fix must follow same pattern — NOT a hot-loop NULL check

Gate 2: [Step] Use SetInvalid() in AggregateCombine for SUM
        verify: Compile + existing test_aggregate.test passes

Gate 3: pre_pr_audit.py --json
  → Working tree: clean
  → Slop scan: 0 hits
  → WIP commits: 0

Gate 4A: Red-before-fix: test_sum_with_nulls FAILS before fix, PASSES after
Gate 4B: host_check.py → ROUTE=LOCAL, budget=48 scenarios
  → 48 adversarial scenarios (NaN, INF, empty groups, single-row, overflow)
  → All pass

Gate 5: User answers 5 questions about ValidityMask, SetInvalid(),
        and why the SIMD path must not be touched.
  → PASS → PR unlocked
```

---

## Example 2: llama.cpp — Tokenizer Crash on Empty Input

### Before (No Gates)

```
1. See issue: "Segfault when tokenizing empty string"
2. Find llama_tokenize() in llama.cpp
3. Add `if (text.empty()) return {};` at the top
4. Push PR
5. Maintainer: "This silently swallows empty input — the server endpoint
   now returns 200 OK with empty tokens instead of 400 Bad Request.
   Also, three other tokenize paths exist and you only patched one."
```

### After (With PR-Hunter Gates)

```
Gate 0A: gate0_recon.py ggml-org/llama.cpp --issue 4567 --json
  → CONTRIBUTING.md: FOUND
  → Issue #4567: open, label=bug
  → Mentioning PRs: 1 (PR #4580 — draft, different approach)

Gate 0B: PR #4580 is a draft touching different files — proceed,
  but document the overlap in the PR description.

Gate 1A: git grep "llama_tokenize\|tokenize\|vocab"
  → 4 tokenize entry points:
    1. llama_tokenize() in llama.cpp
    2. llama_model_tokenize() in llama-model.cpp
    3. server_tokenize() in server.cpp
    4. common_tokenize() in common/common.cpp
  → All must be patched consistently

Gate 1B: Consistency sweep:
  → common_tokenize() already returns error code -1 on failure
  → server_tokenize() maps error codes to HTTP status
  → Fix: return -1 (not empty vector) so server maps to 400

Gate 2: [Step] Return -1 from all 4 tokenize paths on empty input
        verify: Compile + test_tokenize passes
        [Step] Server maps -1 to 400 Bad Request
        verify: curl test returns 400 on empty POST body

Gate 3: pre_pr_audit.py --json
  → Working tree: clean
  → Slop: 0, WIP: 0

Gate 4A: Red-before-fix: empty-input test segfaults before, returns -1 after
Gate 4B: host_check.py → ROUTE=LOCAL, budget=32
  → 32 scenarios (empty, whitespace-only, null byte, BOM-only, >2GB input)
  → All pass

Gate 5: User answers 5 questions about the 4 tokenize paths,
        error code vs. empty return semantics, and HTTP status mapping.
  → Miss on Q3 → explain + rotate 3 new questions
  → PASS → PR unlocked
```

---

## Key Takeaways

1. **Gate 1A (call-site audit) catches the most common rejection reason:** patching one site while siblings exist.
2. **Gate 1B (consistency sweep) enforces pattern uniformity** — maintainers notice asymmetry instantly.
3. **Gate 5 (comprehension) prevents "copy-paste PRs"** where the author cannot explain their own changes.
4. **External logs** (`~/.pr-hunter/logs/`) keep the target repo's working tree pristine.
