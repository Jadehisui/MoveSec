"""
Skill: Flash Loan & Price Manipulation
Detects flash-loan attack vectors, price oracle manipulation,
and unprotected same-transaction value equality checks.
"""
from __future__ import annotations

import re
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from move_security import Rule
from skills.base import BaseSkill

_TRIGGERS = [
    "flash_loan", "flashloan", "borrow_and_repay",
    "coin::value", "price", "oracle", "swap", "pool",
    "balance_before", "balance_after", "repay",
]


class FlashLoanSkill(BaseSkill):
    name = "Flash Loan & Price Manipulation"
    description = "Detects flash-loan attack vectors and price oracle manipulation"

    def should_run(self, content: str) -> bool:
        lc = content.lower()
        return any(t in lc for t in _TRIGGERS)

    def get_prompt(self, content: str, language: str) -> str:
        return """
=== SKILL: Flash Loan & Price Manipulation Audit ===
Perform a dedicated flash-loan and price-manipulation audit.

Check for ALL of the following:

1. FLASH LOAN VECTORS
   - Is there a borrow/repay pattern within a single transaction?
   - Are pre/post balance checks present and correct (balance_before == balance_after + fee)?
   - Can an attacker borrow, manipulate state, repay in the same TX?
   - Are flash loans properly locked against reentrancy?

2. PRICE ORACLE MANIPULATION
   - Are spot prices (from AMM pool ratios) used directly for security decisions?
   - Should TWAP (time-weighted average price) be used instead of spot price?
   - Can an attacker sandwich-attack a price read?
   - Are multiple oracles aggregated, or is there a single point of failure?

3. AMM / POOL ARITHMETIC
   - Constant-product formula (x*y=k): are there precision loss risks?
   - Are minimum output amounts (slippage protection) enforced?
   - Can liquidity be drained through rounding errors in small trades?
   - Is there protection against zero-liquidity pools?

4. SAME-TRANSACTION MANIPULATION
   - Can a user change state, call this contract, then restore state — all in one TX?
   - Are any storage values read-then-written in an exploitable order?

For each finding include: exact line, attack scenario description, PoC attack flow, fix.
"""

    def get_rules(self) -> list[Rule]:
        return [
            Rule(
                "FL-001",
                "Flash Loan: No Pre/Post Balance Assertion",
                r"(?:flash_loan|borrow_and_repay|loan_with_callback)[\s\S]{0,500}"
                r"(?!assert![\s\S]{0,100}(?:balance|value|amount))",
                "critical",
                "Flash loan pattern found without a visible pre/post balance equality assertion",
                "CWE-841",
            ),
            Rule(
                "FL-002",
                "Spot Price Used for Security Decision",
                r"(?:get_price|spot_price|current_price|pool_ratio)\s*\([^)]*\)\s*;"
                r"[\s\S]{0,200}(?:assert!|if\s*\()",
                "critical",
                "Spot price from AMM used directly in a security check — vulnerable to price manipulation",
                "CWE-330",
            ),
            Rule(
                "FL-003",
                "Missing Minimum Output (Slippage) Check",
                r"(?:swap|exchange|trade)\w*\s*\([^)]*\)(?![\s\S]{0,100}min_out)",
                "high",
                "Swap/exchange call with no visible minimum output amount — user funds can be sandwich-attacked",
                "CWE-20",
            ),
            Rule(
                "FL-004",
                "Pool Reserve Read Before State Change",
                r"(?:get_reserves|get_amounts|pool_balance)\s*\([^)]*\)[\s\S]{0,300}"
                r"(?:coin::join|transfer|merge)",
                "high",
                "Pool reserve read before a state-changing operation — ordering may allow manipulation",
                "CWE-362",
            ),
            Rule(
                "FL-005",
                "Zero Division Risk in AMM Formula",
                r"(?:reserve_a|reserve_b|pool_x|pool_y)\s*/\s*(?:reserve|pool)",
                "high",
                "Division of pool reserves without zero-check — empty pool causes division by zero abort",
                "CWE-369",
            ),
        ]
