"""
Skill: Access Control & Capability Audit
Deep inspection of capability patterns, admin functions,
multi-sig requirements, role-based access control, and ownership transfers.
"""
from __future__ import annotations

import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from move_security import Rule
from skills.base import BaseSkill

_TRIGGERS = [
    "AdminCap", "OwnerCap", "cap", "Cap", "admin", "owner",
    "governance", "multisig", "role", "permission", "authority",
    "signer", "transfer_ownership", "set_admin",
]


class AccessControlSkill(BaseSkill):
    name = "Access Control & Capability Audit"
    description = "Audits capability patterns, admin gates, ownership, and privilege escalation"

    def should_run(self, content: str) -> bool:
        return any(t in content for t in _TRIGGERS)

    def get_prompt(self, content: str, language: str) -> str:
        return """
=== SKILL: Access Control & Capability Deep Audit ===
Perform an exhaustive access control audit.

1. CAPABILITY PATTERN INTEGRITY
   - Is AdminCap / OwnerCap only ever created once (single mint in init())?
   - Can the capability be copied, cloned, or forged?
   - Are store + key + copy abilities on a capability object (copy is dangerous)?
   - Is the capability passed by value or by reference where reference is safer?

2. FUNCTION-LEVEL GUARD COMPLETENESS
   - Every state-changing public/entry function: does it require a capability or signer check?
   - Are there any functions that change critical state (fees, admins, pauses) with NO guard?
   - Are there internal (friend) functions that bypass guards?
   - Can a regular user call admin logic through an indirect code path?

3. OWNERSHIP TRANSFER SAFETY
   - Is two-step ownership transfer enforced (propose + accept)?
   - Can ownership be transferred to address(0) / a dead address?
   - Is there an ownership renounce mechanism and is it intentional?

4. PRIVILEGE ESCALATION
   - Can an unprivileged user obtain a capability through any code path?
   - Are there any functions that return capabilities to callers who shouldn't have them?
   - Are capabilities stored in a shared/public object accessible to anyone?

5. MULTI-SIG / TIMELOCK
   - For upgrades and parameter changes: is a timelock enforced?
   - Are critical operations (fee changes, pauses) protected by multi-sig?

For each finding include: exact line, privilege escalation scenario, severity, fix.
"""

    def get_rules(self) -> list[Rule]:
        return [
            Rule(
                "AC-001",
                "AdminCap with copy Ability",
                r"struct\s+\w*(?:Admin|Owner|Gov)\w*Cap\w*\s+has\s+[^{]*\bcopy\b",
                "critical",
                "Capability struct has 'copy' ability — anyone can duplicate it and gain admin access",
                "CWE-284",
            ),
            Rule(
                "AC-002",
                "Capability Stored in Shared Object",
                r"transfer::share_object\s*\(\s*\w*[Cc]ap\w*",
                "critical",
                "A capability is being shared — any account can access it without restriction",
                "CWE-285",
            ),
            Rule(
                "AC-003",
                "Single-Step Ownership Transfer",
                r"fun\s+transfer_ownership\s*\([^)]*\)\s*\{(?![\s\S]{0,500}pending_owner)",
                "high",
                "Ownership transferred in one step — a typo in destination address loses the contract forever",
                "CWE-284",
            ),
            Rule(
                "AC-004",
                "Public Function Returns Capability",
                r"public\s+fun\s+\w+\s*\([^)]*\)\s*:\s*\w*[Cc]ap\w*",
                "critical",
                "Public function returns a capability object — any caller obtains elevated privileges",
                "CWE-285",
            ),
            Rule(
                "AC-005",
                "init() Creates Multiple Capability Instances",
                r"fun\s+init\s*\([^)]*\)\s*\{[\s\S]{0,200}\w*[Cc]ap\w*\s*\{[\s\S]{0,200}\w*[Cc]ap\w*\s*\{",
                "high",
                "init() may instantiate more than one capability — there should only be exactly one AdminCap",
                "CWE-284",
            ),
            Rule(
                "AC-006",
                "Missing Guard on Pause/Unpause",
                r"public\s+(?:entry\s+)?fun\s+(?:pause|unpause|emergency_stop)\s*\([^)]*\)(?![^)]*[Cc]ap)",
                "critical",
                "Pause/unpause function has no capability guard — any user can halt the protocol",
                "CWE-284",
            ),
            Rule(
                "AC-007",
                "Friend Module Bypasses Access Control",
                r"friend\s+[\w:]+;",
                "medium",
                "Friend declaration grants another module internal access — verify this trust is intentional",
                "CWE-284",
            ),
        ]
