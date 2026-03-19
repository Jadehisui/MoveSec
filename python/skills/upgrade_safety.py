"""
Skill: Upgrade Safety & Migration Audit
Detects unsafe upgrade patterns, storage layout breaks,
missing migration guards, and version compatibility issues.
"""
from __future__ import annotations

import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from move_security import Rule
from skills.base import BaseSkill

_TRIGGERS = [
    "upgrade", "migrate", "migration", "UpgradeCap", "version",
    "package::upgrade", "sui::package", "aptos_framework::code",
    "publish_package", "set_code", "VERSION",
]


class UpgradeSafetySkill(BaseSkill):
    name = "Upgrade Safety & Migration Audit"
    description = "Audits upgrade capability usage, storage layout safety, and migration paths"

    def should_run(self, content: str) -> bool:
        return any(t in content for t in _TRIGGERS)

    def get_prompt(self, content: str, language: str) -> str:
        return """
=== SKILL: Upgrade Safety & Migration Deep Audit ===
Perform a dedicated upgrade-safety and migration audit.

1. UPGRADE CAPABILITY CONTROL
   - Is UpgradeCap held by a safe multi-sig or timelock, not a single EOA?
   - Can the UpgradeCap be transferred to an attacker?
   - Is there an upgrade freeze mechanism, and is it tested?
   - Is the upgrade policy (compatible / additive / immutable) set correctly?

2. STORAGE LAYOUT SAFETY
   - Are new fields added only at the END of structs?
   - Are any existing field types changed (breaks deserialization of stored objects)?
   - Are any fields removed (missing fields cause abort on deserialization)?
   - For Sui: are dynamic fields used correctly to allow extensible storage?

3. VERSION GATING
   - Is there a VERSION constant, and is it bumped on every upgrade?
   - Are entry functions gated by assert!(version == CURRENT_VERSION)?
   - Can an attacker call old logic against new storage layout if version check is missing?

4. MIGRATION LOGIC
   - Is there a one-shot migration function that can only run once?
   - Is the migration guarded by AdminCap + version check?
   - Can the migration be called multiple times (re-entrancy / double-migration)?
   - Is there a rollback plan if migration fails mid-way?

5. TIMELOCK & GOVERNANCE
   - Is there a minimum delay between upgrade proposal and execution?
   - Can an emergency upgrade bypass the timelock? If so, is it multi-sig gated?
   - Are upgrade events emitted for off-chain monitoring?

For each issue: exact line, attack scenario, worst-case impact, fix recommendation.
"""

    def get_rules(self) -> list[Rule]:
        return [
            Rule(
                "UPG-001",
                "UpgradeCap Transferred to Non-Multisig Address",
                r"transfer::transfer\s*\(\s*\w*[Uu]pgrade[Cc]ap\w*",
                "critical",
                "UpgradeCap transferred to a single address — one compromised key allows arbitrary contract upgrade",
                "CWE-284",
            ),
            Rule(
                "UPG-002",
                "Missing VERSION Check in Entry Function",
                r"public\s+entry\s+fun\s+\w+[\s\S]{0,500}(?<!VERSION)(?<!version)(?<!assert_version)",
                "high",
                "Entry function does not assert the current version — stale logic may run against new storage layout",
                "CWE-284",
            ),
            Rule(
                "UPG-003",
                "Migration Function Callable Multiple Times",
                r"fun\s+migrate\w*\s*\([^)]*\)\s*\{(?![\s\S]{0,200}assert![\s\S]{0,100}version)",
                "critical",
                "Migration function lacks a version guard — can be invoked multiple times, corrupting storage",
                "CWE-841",
            ),
            Rule(
                "UPG-004",
                "Upgrade With No Timelock",
                r"(?:authorize_upgrade|commit_upgrade)\s*\([^)]*\)(?![\s\S]{0,500}timelock)",
                "high",
                "Upgrade committed without evidence of a timelock — instant upgrades allow malicious changes",
                "CWE-284",
            ),
            Rule(
                "UPG-005",
                "UpgradeCap Stored in Shared Object",
                r"transfer::share_object\s*\(\s*\w*[Uu]pgrade",
                "critical",
                "UpgradeCap is shared — any address can upgrade the package",
                "CWE-285",
            ),
        ]
