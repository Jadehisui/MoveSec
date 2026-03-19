"""
Skill: DeFi Protocol Patterns Audit
Covers liquidity pools, staking, lending/borrowing,
yield farming, and NFT marketplace security patterns.
"""
from __future__ import annotations

import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from move_security import Rule
from skills.base import BaseSkill

_TRIGGERS = [
    "liquidity", "staking", "stake", "unstake", "lend", "borrow",
    "collateral", "liquidat", "yield", "farm", "vault", "pool",
    "nft", "NFT", "marketplace", "listing", "bid", "auction",
    "AMM", "amm", "dex", "DEX",
]


class DeFiPatternsSkill(BaseSkill):
    name = "DeFi Protocol Patterns Audit"
    description = "Audits AMM, staking, lending, NFT marketplace, and yield-farming security"

    def should_run(self, content: str) -> bool:
        lc = content.lower()
        return any(t.lower() in lc for t in _TRIGGERS)

    def get_prompt(self, content: str, language: str) -> str:
        return """
=== SKILL: DeFi Protocol Deep Audit ===
Perform a focused DeFi security audit covering all relevant sub-domains detected.

1. LIQUIDITY POOL / AMM
   - First-deposit inflation attack: can a dust deposit seed the pool at an extreme ratio?
   - Are LP tokens minted proportionally using safe math?
   - Can LP tokens be minted with zero liquidity added?
   - Is total_supply checked before minting (division by zero on first deposit)?

2. STAKING & YIELD FARMING
   - Reward double-claiming: is claimable_reward zeroed before transfer?
   - Snapshot manipulation: can a user stake just before reward snapshot and immediately unstake?
   - Emergency withdrawal: can admin drain stakers' deposits?
   - Is the lock period enforced even in emergency scenarios?

3. LENDING & BORROWING
   - Collateral ratio: is it checked AFTER price updates, not before?
   - Liquidation threshold: is partial liquidation handled without leaving dust?
   - Interest accrual: is it applied before every borrow/repay operation?
   - Bad debt socialisation: what happens if collateral value drops below debt?

4. NFT MARKETPLACE
   - Bid front-running: can a seller immediately accept a low bid before a higher one lands?
   - Royalty enforcement: can royalties be bypassed by direct transfers?
   - Listing cancellation: can a seller cancel after a valid bid is submitted?
   - Price integer overflow: can a bid of (2^64 - 1) overflow price accounting?

5. VAULT PATTERNS
   - Is the vault share price manipulable via direct token transfer (inflation attack)?
   - Are deposits and withdrawals atomic (no partial state)?
   - Is the vault pausable, and is the pause guarded by capability?

For each issue: line, attack scenario with numbers, severity, PoC description, fix.
"""

    def get_rules(self) -> list[Rule]:
        return [
            Rule(
                "DEFI-001",
                "First-Deposit LP Inflation Attack",
                r"(?:mint_lp|mint_shares|add_liquidity)[\s\S]{0,400}"
                r"(?!total_supply\s*==\s*0|if\s*\(\s*total_supply)",
                "critical",
                "LP/share minting without handling the zero-supply first-deposit case — inflation attack possible",
                "CWE-190",
            ),
            Rule(
                "DEFI-002",
                "Staking Reward Not Zeroed Before Transfer",
                r"(?:claim_reward|harvest|collect_reward)[\s\S]{0,300}transfer"
                r"(?![\s\S]{0,200}reward\s*=\s*0)",
                "critical",
                "Reward transferred without zeroing the pending amount first — double-claim / drain attack",
                "CWE-841",
            ),
            Rule(
                "DEFI-003",
                "Collateral Check Before Oracle Update",
                r"(?:is_healthy|check_collateral|can_borrow)[\s\S]{0,100}"
                r"(?![\s\S]{0,200}update_price|refresh_oracle)",
                "high",
                "Collateral health check may use stale oracle price — liquidation threshold bypass possible",
                "CWE-330",
            ),
            Rule(
                "DEFI-004",
                "NFT Listing Allows Price = 0",
                r"(?:list|create_listing|list_nft)\s*\([^)]*price[^)]*\)"
                r"(?![\s\S]{0,100}assert![\s\S]{0,50}price\s*>\s*0)",
                "high",
                "NFT listing accepts zero price — attacker can buy any listed NFT for free",
                "CWE-20",
            ),
            Rule(
                "DEFI-005",
                "Interest Not Accrued Before Borrow/Repay",
                r"public\s+(?:entry\s+)?fun\s+(?:borrow|repay)\s*\([^)]*\)"
                r"(?![\s\S]{0,200}accrue_interest)",
                "high",
                "Borrow/repay function does not call accrue_interest first — interest calculation will be stale",
                "CWE-682",
            ),
            Rule(
                "DEFI-006",
                "Vault Share Price Manipulable via Direct Transfer",
                r"(?:total_assets|vault_balance)\s*\(\s*\)(?![\s\S]{0,200}virtual_shares)",
                "high",
                "Vault price-per-share based on raw balance — an attacker can donate tokens to inflate the price",
                "CWE-190",
            ),
            Rule(
                "DEFI-007",
                "Unbounded Liquidation Loop",
                r"(?:liquidate|force_close)[\s\S]{0,200}loop\s*\{",
                "high",
                "Liquidation function contains an unbounded loop — may cause gas exhaustion (DoS)",
                "CWE-400",
            ),
        ]
