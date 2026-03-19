"""
Skill: Token & Coin Economics Audit
Detects vulnerabilities in minting, burning, supply caps,
decimal precision, fee calculation rounding, and inflation vectors.
"""
from __future__ import annotations

import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from move_security import Rule
from skills.base import BaseSkill

_TRIGGERS = [
    "coin::", "token::", "Coin<", "Token<", "TreasuryCap",
    "mint", "burn", "supply", "balance", "decimals",
    "fee", "reward", "emission", "treasury",
]


class TokenEconomicsSkill(BaseSkill):
    name = "Token & Coin Economics Audit"
    description = "Audits minting, burning, supply caps, fee math, and economic invariants"

    def should_run(self, content: str) -> bool:
        return any(t in content for t in _TRIGGERS)

    def get_prompt(self, content: str, language: str) -> str:
        return """
=== SKILL: Token & Coin Economics Deep Audit ===
Perform a dedicated tokenomics and coin-safety audit.

1. SUPPLY & MINTING INTEGRITY
   - Is minting gated by TreasuryCap / MintCap held by a trusted address only?
   - Is there a supply cap enforced on-chain, or can the supply inflate unboundedly?
   - Can an attacker mint tokens by calling mint() directly?
   - Are mint/burn events always emitted (for off-chain indexers)?

2. BURNING & DESTRUCTION
   - Is coin::burn called correctly (TreasuryCap required)?
   - Can users burn other users' tokens (missing ownership check)?
   - Are burned tokens permanently destroyed, or can they be recovered?

3. FEE CALCULATION CORRECTNESS
   - Integer truncation in fee math: does (amount * fee_bps) / 10000 lose precision?
   - Can fees be set to 100% (fee_bps = 10000) draining all user funds?
   - Is there a maximum fee cap enforced?
   - Fee-on-transfer tokens: are balance checks done pre/post transfer?

4. DECIMAL PRECISION & OVERFLOW
   - Are all coin operations checked for u64/u128 overflow?
   - Is multiplication done before division to preserve precision?
   - Can amounts be so small that fee rounds to 0 (fee bypass)?

5. TREASURY & RESERVE MANAGEMENT
   - Is the treasury drained-able by the admin without timelock?
   - Can the treasury be accessed during an emergency without multi-sig?
   - Are reserve ratios maintained and validated on every operation?

6. INFLATION / DEFLATION VECTORS
   - In staking/reward contracts: can rewards be claimed multiple times?
   - Is the reward-per-token calculation subject to precision loss over time?
   - Can an attacker inflate their share by depositing before reward snapshots?

For each issue: exact line, economic attack scenario, numerical example, fix.
"""

    def get_rules(self) -> list[Rule]:
        return [
            Rule(
                "TOK-001",
                "Unbounded Mint (No Supply Cap)",
                r"coin::mint\s*\([^)]*\)(?![\s\S]{0,300}(?:supply_cap|max_supply|assert!))",
                "critical",
                "coin::mint called with no visible supply cap enforcement — unlimited inflation possible",
                "CWE-190",
            ),
            Rule(
                "TOK-002",
                "Fee Percentage Not Capped",
                r"(?:fee_bps|fee_rate|fee_percent)\s*=\s*\w+(?![\s\S]{0,100}assert![\s\S]{0,50}(?:<=|<)\s*(?:10000|100))",
                "high",
                "Fee parameter set without a max-value assertion — admin could set fee to 100% and drain users",
                "CWE-20",
            ),
            Rule(
                "TOK-003",
                "Division Before Multiplication (Precision Loss)",
                r"\w+\s*/\s*(?:10000|100|decimals)\s*\*\s*\w+",
                "medium",
                "Division performed before multiplication — truncation causes systematic precision loss in fee/reward math",
                "CWE-682",
            ),
            Rule(
                "TOK-004",
                "TreasuryCap Transferred to Shared Object",
                r"transfer::share_object\s*\(\s*\w*[Tt]reasury\w*",
                "critical",
                "TreasuryCap shared publicly — any account can mint unlimited tokens",
                "CWE-285",
            ),
            Rule(
                "TOK-005",
                "Reward Claim Without Nullification",
                r"fun\s+claim_reward\s*[\s\S]{0,300}coin::mint(?![\s\S]{0,200}reward\s*=\s*0)",
                "critical",
                "Reward claim mints tokens but may not zero out the claimable amount — double-claim possible",
                "CWE-841",
            ),
            Rule(
                "TOK-006",
                "coin::split Without Recipient Check",
                r"coin::split\s*\([^)]*\)\s*;(?![\s\S]{0,50}transfer)",
                "high",
                "Coin split result not immediately transferred — the split coin may be dropped (burned) or lost",
                "CWE-401",
            ),
            Rule(
                "TOK-007",
                "u64 Multiplication Overflow Risk",
                r"\bu64\b[\s\S]{0,50}\*[\s\S]{0,50}\bu64\b",
                "medium",
                "Multiplication of two u64 values without u128 cast — will abort on overflow above 2^64",
                "CWE-190",
            ),
        ]
