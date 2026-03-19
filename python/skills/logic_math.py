"""
MoveSec Skill — Logic & Math

Focused Claude audit for arithmetic correctness, precision loss,
overflow paths, invariant violations, and business-logic flaws.

Triggers on any function touching numeric values, balances, rates, or
swap/pool logic. Provides a rich structured prompt that asks Claude to
trace value flows end-to-end, not just flag surface patterns.
"""
from __future__ import annotations

import re
from typing import Any


# ─── Trigger keywords ─────────────────────────────────────────────────────────

_TRIGGERS = re.compile(
    r"\b("
    r"balance|amount|fee|price|rate|reward|supply|reserve|"
    r"split|swap|pool|liquidity|borrow|repay|redeem|deposit|withdraw|"
    r"mul|div|mod|calculate|compute|ratio|weight|"
    r"proportion|allocation|emission|vesting|stake|unstake|"
    r"epoch|timestamp|duration|elapsed|interest|yield"
    r")\b",
    re.I,
)

_MATH_OPS = re.compile(r"[*/]|\bassert!\s*\(|\bu128\b|\bu64\b")


class LogicMathSkill:
    name        = "logic_math"
    display     = "Logic & Math Auditor"
    description = (
        "Deep arithmetic + business-logic analysis: overflow/underflow, "
        "precision loss, AMM invariants, fee ordering, integer rounding, "
        "and value-flow accounting."
    )
    enabled_by_default = True

    # ── Trigger ───────────────────────────────────────────────────────────────
    def should_run(self, content: str) -> bool:
        return bool(_TRIGGERS.search(content)) or bool(_MATH_OPS.search(content))

    # ── Static rules (injected into move_security.py run) ────────────────────
    def get_rules(self) -> list[dict[str, Any]]:
        return [
            {
                "id":          "MATH-001",
                "pattern":     r"(\w[\w.:]*)\s*/\s*(\w[\w.:]*)\s*\*",
                "message":     "Division before multiplication causes precision loss. Multiply first, divide last.",
                "severity":    "high",
                "category":    "math_precision",
            },
            {
                "id":          "MATH-002",
                "pattern":     r"\blet\b.*\b(\w+)\s*\*\s*(\w+)\b(?!.*\bu128\b)",
                "message":     "u64 multiplication without u128 intermediate risks overflow. Use (a as u128) * (b as u128).",
                "severity":    "high",
                "category":    "math_overflow",
            },
            {
                "id":          "MATH-003",
                "pattern":     r"\(\s*(\w[\w.]*)\s*-\s*(\w[\w.]*)\s*\)\s*(>|>=|<|<=|==|!=)\s*0",
                "message":     "Subtract-then-compare-to-zero panics on underflow before comparison is reached.",
                "severity":    "high",
                "category":    "math_logic",
            },
            {
                "id":          "MATH-004",
                "pattern":     r"(\w[\w.:]+)\s*\*\s*(\w[\w.:]+)\s*/\s*(100|1_000|10_000|1000|10000)\b",
                "message":     "Percentage math with small denominator loses precision on small amounts. Use basis points (×10000) and enforce a minimum.",
                "severity":    "medium",
                "category":    "math_precision",
            },
            {
                "id":          "MATH-005",
                "pattern":     r"/\s*(?!/)(\b(?!\d)\w[\w.:]*)\b",
                "message":     "Division by variable — assert denominator > 0 to prevent DoS-by-zero-division abort.",
                "severity":    "medium",
                "category":    "math_zerodiv",
            },
            {
                "id":          "MATH-006",
                "pattern":     r"\(\s*(\w[\w.]*)\s*as\s+u64\s*\)",
                "message":     "Unchecked cast to u64. Assert value <= U64_MAX before casting.",
                "severity":    "medium",
                "category":    "math_overflow",
            },
            {
                "id":          "MATH-007",
                "pattern":     r"\bfun\b\s+\w*(swap|liquidity|pool)\w*",
                "message":     "Swap/liquidity function detected — verify x·y=k invariant is checked after every state change.",
                "severity":    "info",
                "category":    "math_invariant",
            },
            {
                "id":          "MATH-008",
                "pattern":     r"(withdraw|redeem|claim)\b.*\(\s*(\w+)\s*\+\s*(\w+)\s*-\s*1\s*\)\s*/",
                "message":     "Ceiling division on withdrawal rounds UP — favours user, not protocol. Use floor division.",
                "severity":    "high",
                "category":    "math_rounding",
            },
        ]

    # ── Claude prompt ─────────────────────────────────────────────────────────
    def get_prompt(self, content: str, language: str) -> str:
        lang_note = (
            "Sui Move uses u64/u128 with abort-on-overflow semantics."
            if language == "sui_move"
            else "Aptos Move uses u64/u128 with abort-on-overflow semantics."
        )

        return f"""
## LOGIC & ARITHMETIC SECURITY AUDIT

{lang_note}

Perform an exhaustive arithmetic and business-logic audit of this contract.
For each issue found, produce a JSON vulnerability object with:
  severity, type, description, line, code_snippet, recommendation, cwe_id.

### 1 — Integer Overflow / Underflow
- Every u64 multiplication: is the result bounded? Would two large amounts overflow?
- Every u64 subtraction: is there a prior assert!(a >= b)?
- Every u64 addition: can the sum exceed 2^64−1?
- Locate all intermediate calculations that should use u128.
- Flag any `(value as u64)` casts without a preceding bounds assert.

### 2 — Precision Loss
- Find every division operation.
- Is the division done BEFORE multiplication? (x/y)*z loses precision vs x*z/y.
- For all percentage / fee calculations: what happens when amount < denominator?
  Can fee round to zero, effectively making the feature free?
- Are basis points (10000) used instead of percent (100) where precision matters?
- Is rounding direction correct? (floor on withdrawals = protocol-favourable)

### 3 — Invariant Violations
- For every swap/AMM function: is the x·y=k invariant checked AFTER the swap?
- For every liquidity add/remove: are share calculations protected against inflation attacks
  (first depositor minting 1 share to manipulate ratio)?
- For lending protocols: is the borrow cap enforced after each borrow?

### 4 — Business Logic
- Fee deduction order: are fees deducted BEFORE value is transferred out?
- Are there any re-entrancy paths via callbacks that could skip fee deduction?
- State machine completeness: are all valid state transitions enumerated?
  Can a user reach an invalid state by combining transactions?
- Vesting / time-lock: is elapsed time calculated correctly vs block timestamps?
  Can elapsed time overflow u64?

### 5 — Value Accounting
- Does every function that deducts from a balance credit the value somewhere?
- Trace the full lifecycle of every Coin/Balance object: mint → transfer → burn.
- Are there any paths where value is silently dropped (destroyed without intent)?
- For multi-step flows: is the total supply preserved at every intermediate step?

### 6 — Numeric Edge Cases
- What happens when amount = 0? Is it rejected or does it create empty objects?
- What happens at maximum values (U64_MAX)?
- What happens when price or rate = 0? Is there a guard?
- Can an attacker craft inputs that cause integer operations to produce unexpected results?

Return ONLY security vulnerabilities in the structured JSON format.
For each vulnerability include a concrete coded fix in Move syntax.
"""
