# Comprehension Gate — PR-Hunter (Gate 5)

> **"A Sanity Check for Users, A Relief for Maintainers"**

## Purpose

Gate 5 ensures that every PR author genuinely understands their changes.
Commit, push, PR creation, and final solution code are **locked** until
the user passes this gate.

## Flow

### Step 1: Explain

Before asking any questions, the agent provides a thorough explanation:
- What was changed and why
- How the fix interacts with surrounding code
- What alternative approaches were considered and rejected
- What the fix does NOT change (and why)

### Step 2: Ask 5 Questions

Questions must be **in-depth** — not trivia. Good questions:
- "Why does this fix use `SetInvalid()` instead of returning an empty vector?"
- "What happens to the SIMD path in `AggregateExecute` if this check is removed?"
- "Name two callers of this function that would break if the error code changed."

Bad questions (too trivial):
- "What file did you edit?"
- "What language is this code in?"

### Step 3: Handle Misses

**On help request or 1st miss:**
1. Explain the correct answer thoroughly.
2. Rotate to **3 new questions** in the same scope (not repeats).

**On 2nd miss:**
1. Generate a **Mermaid diagram** showing the change's data/control flow.
2. Generate an **ASCII flowchart** as an alternative visualization.
3. Walk through both diagrams with the user.
4. Re-test with **3 new questions**.

### Step 4: Pass → Unlock

Once the user passes (5/5 or passes after rotation), unlock:
- `git commit`
- `git push`
- PR creation
- Final solution code

## Question Generation Guidelines

1. **Cover breadth:** At least one question per changed file/function.
2. **Cover depth:** At least one question about cross-module interactions.
3. **Cover reasoning:** At least one "why not X?" question.
4. **Be specific:** Reference line numbers, function names, error codes.
5. **Be answerable:** The user should be able to answer from the diff + context.

## Mermaid Diagram Template

```mermaid
flowchart TD
    A["Input"] --> B{"Validation"}
    B -->|valid| C["Process"]
    B -->|invalid| D["Error path"]
    C --> E["Output"]
    D --> F["Error code"]
```
