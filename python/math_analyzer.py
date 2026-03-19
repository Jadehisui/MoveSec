"""
MoveSec — Math & Logic vulnerability analyzer.

Goes beyond regex pattern matching to reason about:
  - Arithmetic expression structure (division order, overflow paths)
  - Invariant presence/absence (assert! before arithmetic)
  - Fee / accounting correctness (deduct-before-transfer, rounding direction)
  - AMM / DeFi invariant checks
  - State machine completeness

This runs BEFORE Claude and injects structured "math_issues" into the
AI prompt so Claude can do deeper reasoning on pre-identified hotspots.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any


@dataclass
class MathIssue:
    severity:       str
    category:       str        # "precision", "overflow", "logic", "invariant", "accounting"
    description:    str
    line:           int | None
    code_snippet:   str
    recommendation: str
    confidence:     str        # "high" | "medium" | "low"


# ─── helpers ──────────────────────────────────────────────────────────────────

def _lines(content: str) -> list[tuple[int, str]]:
    """Return (1-based line number, line text) pairs."""
    return [(i + 1, ln) for i, ln in enumerate(content.splitlines())]


def _window(all_lines: list[tuple[int, str]], center: int, radius: int = 3) -> str:
    """Return a short code window around a line number."""
    lo = max(0, center - radius - 1)
    hi = min(len(all_lines), center + radius)
    return "\n".join(f"  {n:4d}│ {t}" for n, t in all_lines[lo:hi])


def _has_assert_nearby(all_lines: list[tuple[int, str]], line_no: int, radius: int = 6) -> bool:
    lo = max(0, line_no - radius - 1)
    hi = min(len(all_lines), line_no + radius)
    joined = " ".join(t for _, t in all_lines[lo:hi])
    return bool(re.search(r"\bassert!\s*\(", joined))


def _has_checked_op_nearby(all_lines: list[tuple[int, str]], line_no: int, radius: int = 4) -> bool:
    lo = max(0, line_no - radius - 1)
    hi = min(len(all_lines), line_no + radius)
    joined = " ".join(t for _, t in all_lines[lo:hi])
    return bool(re.search(
        r"checked_add|checked_sub|checked_mul|safe_math|overflow_add|MAX_U64|U64_MAX|u128",
        joined, re.I
    ))


# ─── individual checks ────────────────────────────────────────────────────────

class MathAnalyzer:

    def analyze(self, content: str, language: str) -> list[MathIssue]:
        issues: list[MathIssue] = []
        all_lines = _lines(content)

        issues += self._check_division_before_multiplication(content, all_lines)
        issues += self._check_unguarded_subtraction(content, all_lines)
        issues += self._check_unguarded_multiplication(content, all_lines)
        issues += self._check_percentage_precision(content, all_lines)
        issues += self._check_fee_after_transfer(content, all_lines)
        issues += self._check_missing_amm_invariant(content, all_lines)
        issues += self._check_rounding_direction(content, all_lines)
        issues += self._check_unguarded_cast(content, all_lines)
        issues += self._check_balance_accounting(content, all_lines)
        issues += self._check_zero_division(content, all_lines)
        issues += self._check_comparison_with_zero_after_sub(content, all_lines)
        if language == "libra_move":
            issues += self._check_aptos_coin_split(content, all_lines)
        return issues

    # ── 1. Division before multiplication ─────────────────────────────────────
    def _check_division_before_multiplication(
        self, content: str, all_lines: list[tuple[int, str]]
    ) -> list[MathIssue]:
        """
        Catches: (a / b) * c  which loses precision vs  a * c / b
        Pattern: an expression where `/` appears before `*` on the same line
        or in closely-coupled lines.
        """
        issues = []
        # Single-line: (expr / denom) * factor
        pat = re.compile(
            r"(?P<lhs>\w[\w.:]*)\s*/\s*(?P<denom>\w[\w.:]*)\s*\*",
        )
        for lineno, text in all_lines:
            if "//" in text[:text.find("/")] if "/" in text else False:
                continue  # skip comments
            for m in pat.finditer(text):
                # Ignore if part of a comment
                pre = text[:m.start()]
                if "//" in pre:
                    continue
                issues.append(MathIssue(
                    severity       = "high",
                    category       = "precision",
                    description    = (
                        f"Division before multiplication: `{m.group().strip()}` on line {lineno}. "
                        "Integer division truncates before the multiplication, causing systematic "
                        "precision loss. This can drain value from users or the protocol."
                    ),
                    line           = lineno,
                    code_snippet   = _window(all_lines, lineno),
                    recommendation = (
                        "Reorder to multiply first, divide last: `(lhs * factor) / denominator`. "
                        "Use u128 for intermediate values to prevent overflow:\n"
                        "  let result = ((lhs as u128) * (factor as u128) / (denom as u128)) as u64;"
                    ),
                    confidence     = "high",
                ))
        return issues

    # ── 2. Unguarded subtraction (underflow) ──────────────────────────────────
    def _check_unguarded_subtraction(
        self, content: str, all_lines: list[tuple[int, str]]
    ) -> list[MathIssue]:
        """
        u64 subtraction without a prior >= assert or checked_sub.
        Move aborts on underflow but the abort may be catchable in PTBs.
        """
        issues = []
        pat = re.compile(r"(\w[\w.:]*)\s*-\s*(\w[\w.:]*)(?!\s*>)")
        for lineno, text in all_lines:
            if re.search(r"//.*$", text[:text.find("-")] if "-" in text else ""):
                continue
            for m in pat.finditer(text):
                # Skip decrement operators and comments
                pre = text[:m.start()]
                if "//" in pre or "==" in text or "!=" in text:
                    continue
                if _has_assert_nearby(all_lines, lineno) or _has_checked_op_nearby(all_lines, lineno):
                    continue
                issues.append(MathIssue(
                    severity       = "medium",
                    category       = "overflow",
                    description    = (
                        f"Unguarded subtraction `{m.group().strip()}` at line {lineno} with no "
                        "nearby `assert!(a >= b)` guard. Move aborts on u64 underflow — if this "
                        "is reachable through a PTB, it can be exploited to cause denial of service "
                        "or bypass value checks."
                    ),
                    line           = lineno,
                    code_snippet   = _window(all_lines, lineno),
                    recommendation = (
                        "Add an explicit guard before subtracting:\n"
                        "  assert!(balance >= amount, EInsufficientBalance);\n"
                        "  let new_balance = balance - amount;"
                    ),
                    confidence     = "medium",
                ))
        return issues[:6]  # cap noisy results

    # ── 3. Unguarded large multiplication (overflow) ──────────────────────────
    def _check_unguarded_multiplication(
        self, content: str, all_lines: list[tuple[int, str]]
    ) -> list[MathIssue]:
        """
        u64 * u64 without u128 cast — overflows at ~1.8e19.
        Common in reward calculations: amount * rate * elapsed.
        """
        issues = []
        # Match: word * word  where neither side is obviously a constant ≤ 100
        pat = re.compile(r"(\blet\b.*)(\w+)\s*\*\s*(\w+)")
        for lineno, text in all_lines:
            m = pat.search(text)
            if not m:
                continue
            pre = text[:m.start(2)]
            if "//" in pre:
                continue
            lhs, rhs = m.group(2), m.group(3)
            # Skip obvious small constants
            if lhs.isdigit() and int(lhs) < 1000:
                continue
            if rhs.isdigit() and int(rhs) < 1000:
                continue
            if "u128" in text or _has_checked_op_nearby(all_lines, lineno):
                continue
            issues.append(MathIssue(
                severity       = "high",
                category       = "overflow",
                description    = (
                    f"Potential u64 overflow in `{lhs} * {rhs}` at line {lineno}. "
                    "Multiplying two u64 values (e.g. amount × rate) can silently wrap "
                    "if the result exceeds 2^64−1 (~18.4e18). In reward/fee math this "
                    "can mint unbounded tokens or cause zero payouts."
                ),
                line           = lineno,
                code_snippet   = _window(all_lines, lineno),
                recommendation = (
                    "Cast operands to u128 before multiplying, then cast back:\n"
                    "  let result = (((lhs as u128) * (rhs as u128)) / SCALE) as u64;\n"
                    "Assert the result fits u64 if needed:\n"
                    "  assert!(result <= (U64_MAX as u128), EOverflow);"
                ),
                confidence     = "medium",
            ))
        return issues[:6]

    # ── 4. Percentage / basis-point precision ─────────────────────────────────
    def _check_percentage_precision(
        self, content: str, all_lines: list[tuple[int, str]]
    ) -> list[MathIssue]:
        """
        Detect fee/percent math with small denominators (100, 1000, 10000)
        that lose precision on small amounts — common in fee calculations.
        """
        issues = []
        pat = re.compile(r"(\w+)\s*\*\s*(\w+)\s*/\s*(100|1_000|10_000|1000|10000)\b")
        for lineno, text in all_lines:
            m = pat.search(text)
            if not m:
                continue
            pre = text[:m.start()]
            if "//" in pre:
                continue
            denom = m.group(3)
            issues.append(MathIssue(
                severity       = "medium",
                category       = "precision",
                description    = (
                    f"Percentage calculation `{m.group().strip()}` at line {lineno} divides by "
                    f"{denom}. For small amounts this rounds to zero, meaning fees are never "
                    "collected and the protocol loses revenue. An attacker can split transactions "
                    "into dust to avoid fees entirely."
                ),
                line           = lineno,
                code_snippet   = _window(all_lines, lineno),
                recommendation = (
                    f"Use basis points (×10000) for precision, or enforce a minimum fee:\n"
                    f"  let fee = max(MIN_FEE, amount * fee_bps / 10_000);\n"
                    f"Alternatively enforce a minimum transaction amount:\n"
                    f"  assert!(amount >= MIN_AMOUNT, EAmountTooSmall);"
                ),
                confidence     = "high",
            ))
        return issues

    # ── 5. Fee/deduction after transfer ───────────────────────────────────────
    def _check_fee_after_transfer(
        self, content: str, all_lines: list[tuple[int, str]]
    ) -> list[MathIssue]:
        """
        Find functions where transfer/pay appears before fee deduction.
        Pattern: transfer/coin::split on line N, fee calc on line N+k.
        """
        issues = []
        transfer_lines: list[int] = []
        fee_lines: list[int] = []

        for lineno, text in all_lines:
            if re.search(r"transfer::|coin::split|coin::take|pay::", text):
                transfer_lines.append(lineno)
            if re.search(r"fee|deduct|commission|cut|royalt", text, re.I):
                fee_lines.append(lineno)

        for tl in transfer_lines:
            close_fees = [fl for fl in fee_lines if 0 < fl - tl < 10]
            if close_fees:
                lineno = close_fees[0]
                issues.append(MathIssue(
                    severity       = "high",
                    category       = "accounting",
                    description    = (
                        f"Fee deduction appears AFTER transfer at line ~{tl} "
                        f"(fee calc at line ~{lineno}). If the transfer fails or the "
                        "function is re-entered, fees may be skipped entirely."
                    ),
                    line           = tl,
                    code_snippet   = _window(all_lines, tl, radius=5),
                    recommendation = (
                        "Always deduct fees BEFORE transferring funds:\n"
                        "  1. Compute fee amount\n"
                        "  2. Split fee from coin\n"
                        "  3. Transfer net amount to recipient\n"
                        "  4. Transfer fee to protocol treasury"
                    ),
                    confidence     = "medium",
                ))
        return issues[:3]

    # ── 6. Missing AMM invariant check ────────────────────────────────────────
    def _check_missing_amm_invariant(
        self, content: str, all_lines: list[tuple[int, str]]
    ) -> list[MathIssue]:
        """
        If a function contains swap/pool logic but no k-invariant check.
        """
        issues = []
        swap_fns: list[tuple[int, str]] = []
        for lineno, text in all_lines:
            if re.search(r"\bfun\b.*\bswap\b|\bfun\b.*\badd_liquidity\b|\bfun\b.*\bremove_liquidity\b", text, re.I):
                swap_fns.append((lineno, text))

        for fn_line, fn_text in swap_fns:
            # Grab the function body (next 40 lines)
            body_start = fn_line
            body_end   = min(len(all_lines), fn_line + 40)
            body       = " ".join(t for _, t in all_lines[body_start:body_end])

            has_invariant = bool(re.search(
                r"reserve_x\s*\*\s*reserve_y|k\s*==|k_after|invariant|assert.*\*.*==",
                body, re.I
            ))
            if not has_invariant:
                issues.append(MathIssue(
                    severity       = "critical",
                    category       = "invariant",
                    description    = (
                        f"Swap/liquidity function at line {fn_line} appears to have no "
                        "constant-product invariant check (x·y = k). Without verifying the "
                        "invariant post-swap, an attacker can drain the pool via manipulated "
                        "amounts, bypassing slippage protection."
                    ),
                    line           = fn_line,
                    code_snippet   = _window(all_lines, fn_line),
                    recommendation = (
                        "Add an invariant assertion after every swap:\n"
                        "  let k_before = (reserve_x as u128) * (reserve_y as u128);\n"
                        "  // ... perform swap ...\n"
                        "  let k_after  = (new_reserve_x as u128) * (new_reserve_y as u128);\n"
                        "  assert!(k_after >= k_before, EInvariantViolation);"
                    ),
                    confidence     = "high",
                ))
        return issues

    # ── 7. Rounding in wrong direction ────────────────────────────────────────
    def _check_rounding_direction(
        self, content: str, all_lines: list[tuple[int, str]]
    ) -> list[MathIssue]:
        """
        Detects withdraw/redeem math that rounds UP (favours attacker)
        vs deposit math that rounds DOWN (correct: protocol keeps dust).
        """
        issues = []
        # Look for withdraw/redeem with ceiling-division pattern
        ceiling_pat = re.compile(
            r"(withdraw|redeem|borrow|claim).*\(\s*(\w+)\s*\+\s*(\w+)\s*-\s*1\s*\)\s*/\s*\w+",
            re.I
        )
        for lineno, text in all_lines:
            m = ceiling_pat.search(text)
            if m:
                issues.append(MathIssue(
                    severity       = "high",
                    category       = "precision",
                    description    = (
                        f"Ceiling division (round-up) in `{m.group(1)}` at line {lineno}. "
                        "Rounding up on withdrawals/borrows favours the user over the protocol "
                        "and can be accumulated across many small transactions to extract value."
                    ),
                    line           = lineno,
                    code_snippet   = _window(all_lines, lineno),
                    recommendation = (
                        "Use floor division (integer truncation) for withdrawals to favour the "
                        "protocol:\n"
                        "  let shares = amount / price_per_share;  // truncates = rounds down\n"
                        "Use ceiling division only on DEPOSIT share calculations (user gets fewer shares)."
                    ),
                    confidence     = "medium",
                ))
        return issues

    # ── 8. Unsafe integer casts ───────────────────────────────────────────────
    def _check_unguarded_cast(
        self, content: str, all_lines: list[tuple[int, str]]
    ) -> list[MathIssue]:
        """
        (u128_value as u64) without a bounds check — truncates silently.
        """
        issues = []
        pat = re.compile(r"\(\s*(\w[\w.]*)\s*as\s+u64\s*\)")
        for lineno, text in all_lines:
            for m in pat.finditer(text):
                pre = text[:m.start()]
                if "//" in pre:
                    continue
                if _has_assert_nearby(all_lines, lineno, radius=5):
                    continue
                issues.append(MathIssue(
                    severity       = "medium",
                    category       = "overflow",
                    description    = (
                        f"Unchecked cast `{m.group().strip()}` to u64 at line {lineno}. "
                        "If the value exceeds 2^64−1, Move will abort — but there is no "
                        "explicit assert guarding the valid range, making the abort path "
                        "hard to reason about and test."
                    ),
                    line           = lineno,
                    code_snippet   = _window(all_lines, lineno),
                    recommendation = (
                        "Assert the value fits before casting:\n"
                        "  assert!(value <= (U64_MAX as u128), ECastOverflow);\n"
                        "  let safe_val = value as u64;"
                    ),
                    confidence     = "medium",
                ))
        return issues[:5]

    # ── 9. Balance accounting completeness ────────────────────────────────────
    def _check_balance_accounting(
        self, content: str, all_lines: list[tuple[int, str]]
    ) -> list[MathIssue]:
        """
        Check that every function that debits a balance also credits somewhere.
        Simple heuristic: function has a '-=' or subtraction but no '+=' or addition.
        """
        issues = []
        fn_blocks = _extract_fn_blocks(content)
        for fn_name, fn_body, fn_line in fn_blocks:
            has_debit  = bool(re.search(r"-=|\bbalance\b.*-\b|\bwithdraw\b|\bdeduct\b", fn_body, re.I))
            has_credit = bool(re.search(r"\+=|\bdeposit\b|\btransfer\b|\bemit\b|\bbalance\b.*\+", fn_body, re.I))
            if has_debit and not has_credit:
                issues.append(MathIssue(
                    severity       = "high",
                    category       = "accounting",
                    description    = (
                        f"Function `{fn_name}` (line {fn_line}) debits a balance but has no "
                        "matching credit or transfer. Value may be silently destroyed (burned "
                        "unintentionally) or the function is incomplete."
                    ),
                    line           = fn_line,
                    code_snippet   = _window(all_lines, fn_line),
                    recommendation = (
                        "Ensure every debit has a corresponding credit:\n"
                        "  - If burning: emit a Burned event and verify it's intentional\n"
                        "  - If transferring: add transfer::transfer / coin::put\n"
                        "  - Add a test that verifies total supply is conserved"
                    ),
                    confidence     = "low",   # heuristic, needs human review
                ))
        return issues[:4]

    # ── 10. Division by zero ──────────────────────────────────────────────────
    def _check_zero_division(
        self, content: str, all_lines: list[tuple[int, str]]
    ) -> list[MathIssue]:
        """
        Division where the denominator is a variable with no non-zero assert.
        """
        issues = []
        pat = re.compile(r"/\s*(\b(?!0\b)\w[\w.:]*\b)")
        for lineno, text in all_lines:
            for m in pat.finditer(text):
                pre = text[:m.start()]
                if "//" in pre or "/*" in pre:
                    continue
                denom = m.group(1)
                if denom.isdigit():
                    continue  # literal — only dangerous if 0
                if _has_assert_nearby(all_lines, lineno):
                    continue
                issues.append(MathIssue(
                    severity       = "medium",
                    category       = "logic",
                    description    = (
                        f"Division by variable `{denom}` at line {lineno} with no "
                        "assert!({denom} > 0) nearby. A zero denominator causes an "
                        "unrecoverable abort that can be triggered by an attacker to "
                        "DoS the function."
                    ),
                    line           = lineno,
                    code_snippet   = _window(all_lines, lineno),
                    recommendation = (
                        f"Add a zero-check before dividing:\n"
                        f"  assert!({denom} > 0, EZeroDenominator);\n"
                        f"  let result = numerator / {denom};"
                    ),
                    confidence     = "medium",
                ))
        return issues[:5]

    # ── 11. Subtraction result compared to zero (should be >=) ───────────────
    def _check_comparison_with_zero_after_sub(
        self, content: str, all_lines: list[tuple[int, str]]
    ) -> list[MathIssue]:
        """
        Detects: (a - b) > 0  which aborts before the comparison if a < b.
        Should be: a > b.
        """
        issues = []
        pat = re.compile(r"\((\w+)\s*-\s*(\w+)\)\s*(>|>=|==|!=|<|<=)\s*0")
        for lineno, text in all_lines:
            m = pat.search(text)
            if m:
                issues.append(MathIssue(
                    severity       = "high",
                    category       = "logic",
                    description    = (
                        f"Comparison `{m.group().strip()}` at line {lineno}: subtracting "
                        f"before comparing to zero. If `{m.group(1)} < {m.group(2)}`, "
                        "Move aborts on the subtraction — the comparison is never reached. "
                        "This is a logic error that causes DoS instead of returning false."
                    ),
                    line           = lineno,
                    code_snippet   = _window(all_lines, lineno),
                    recommendation = (
                        f"Compare directly without subtracting:\n"
                        f"  if ({m.group(1)} {m.group(3)} {m.group(2)}) {{ ... }}\n"
                        f"Or guard the subtraction:\n"
                        f"  assert!({m.group(1)} >= {m.group(2)}, EUnderflow);"
                    ),
                    confidence     = "high",
                ))
        return issues

    # ── 12. Aptos: coin::extract without value check ─────────────────────────
    def _check_aptos_coin_split(
        self, content: str, all_lines: list[tuple[int, str]]
    ) -> list[MathIssue]:
        issues = []
        pat = re.compile(r"coin::extract\s*\(")
        for lineno, text in all_lines:
            if pat.search(text):
                if not _has_assert_nearby(all_lines, lineno):
                    issues.append(MathIssue(
                        severity       = "high",
                        category       = "overflow",
                        description    = (
                            f"`coin::extract` at line {lineno} without a prior balance check. "
                            "coin::extract aborts if amount > coin value — no assert means "
                            "an attacker can trigger a DoS by passing amount = coin.value + 1."
                        ),
                        line           = lineno,
                        code_snippet   = _window(all_lines, lineno),
                        recommendation = (
                            "Check balance before extracting:\n"
                            "  assert!(coin::value(&coin) >= amount, EInsufficientBalance);\n"
                            "  let extracted = coin::extract(&mut coin, amount);"
                        ),
                        confidence     = "high",
                    ))
        return issues


# ─── Function block extractor ─────────────────────────────────────────────────

def _extract_fn_blocks(content: str) -> list[tuple[str, str, int]]:
    """
    Very simple brace-counting extractor.
    Returns [(fn_name, fn_body, start_line), ...].
    """
    results = []
    lines   = content.splitlines()
    fn_pat  = re.compile(r"\bfun\b\s+(\w+)")
    i = 0
    while i < len(lines):
        m = fn_pat.search(lines[i])
        if m:
            fn_name   = m.group(1)
            fn_start  = i + 1  # 1-based
            depth     = 0
            body_lines: list[str] = []
            found_open = False
            j = i
            while j < min(i + 120, len(lines)):
                line = lines[j]
                depth += line.count("{") - line.count("}")
                body_lines.append(line)
                if "{" in line:
                    found_open = True
                if found_open and depth <= 0:
                    break
                j += 1
            if body_lines:
                results.append((fn_name, "\n".join(body_lines), fn_start))
            i = j + 1
        else:
            i += 1
    return results


# ─── Convert issues to shared Vulnerability dicts ────────────────────────────

def math_issues_to_vulns(issues: list[MathIssue]) -> list[dict[str, Any]]:
    return [
        {
            "severity":       issue.severity,
            "type":           f"Math/Logic — {issue.category.title()}",
            "description":    issue.description,
            "line":           issue.line,
            "column":         None,
            "code_snippet":   issue.code_snippet,
            "recommendation": issue.recommendation,
            "cwe_id":         _category_cwe(issue.category),
            "source":         "math",
            "confidence":     issue.confidence,
        }
        for issue in issues
    ]


def _category_cwe(category: str) -> str:
    return {
        "precision":  "CWE-190",   # Integer overflow / precision loss
        "overflow":   "CWE-190",
        "logic":      "CWE-682",   # Incorrect calculation
        "invariant":  "CWE-682",
        "accounting": "CWE-840",   # Business logic errors
    }.get(category, "CWE-682")


# ─── Prompt section for Claude ────────────────────────────────────────────────

def build_math_prompt_section(issues: list[MathIssue]) -> str:
    if not issues:
        return ""
    lines = [
        "\n=== PRE-IDENTIFIED MATH & LOGIC HOTSPOTS ===",
        "The following arithmetic / logic patterns were flagged by static analysis.",
        "For EACH item: verify the finding, assess actual exploitability, and provide",
        "a concrete coded fix. Also check for related patterns not listed here.\n",
    ]
    for i, issue in enumerate(issues, 1):
        lines.append(
            f"{i}. [{issue.severity.upper()}] {issue.category.upper()} — line {issue.line}: "
            f"{issue.description[:200]}"
        )
    lines += [
        "",
        "Additionally perform a FULL arithmetic audit:",
        "• Trace all token flows: every mint is balanced by a burn or transfer",
        "• Verify every division cannot produce zero when the result is used as a denominator",
        "• Check all u64 multiplications use u128 intermediates for large values",
        "• Verify AMM invariants are checked post-swap, not just pre-swap",
        "• Check that fees/commissions are deducted BEFORE value is transferred out",
        "• Verify rounding always favours the protocol (floor on withdrawals, ceiling on deposits)",
        "• Check state machines: every state transition is valid and complete",
    ]
    return "\n".join(lines)
