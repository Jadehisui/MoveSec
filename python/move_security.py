"""
MoveSec — Static pattern-matching analyzer for Sui Move and Libra/Aptos Move.
Provides fast, offline detection of known anti-patterns before the Claude AI pass.
"""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from typing import Any

log = logging.getLogger("movesec.static")


@dataclass
class Rule:
    rule_id:     str
    name:        str
    pattern:     str
    severity:    str          # critical | high | medium | low | info
    description: str
    cwe:         str | None = field(default=None)
    flags:       int         = field(default=re.MULTILINE | re.DOTALL)


# ── Sui Move rules ────────────────────────────────────────────────────────────
_SUI_RULES: list[Rule] = [
    Rule(
        "SUI-001",
        "Public Entry Function Without Capability Guard",
        r"public\s+entry\s+fun\s+\w+\s*\([^)]*\)\s*\{",
        "high",
        "public entry function has no visible AdminCap / capability parameter — verify access control",
        "CWE-284",
    ),
    Rule(
        "SUI-002",
        "Missing TxContext in Entry Function",
        r"public\s+entry\s+fun\s+\w+\s*\((?![^)]*TxContext)[^)]*\)",
        "medium",
        "Entry function lacks a TxContext parameter; sender identity cannot be verified",
        "CWE-306",
    ),
    Rule(
        "SUI-003",
        "Unguarded Admin / Privileged Function Name",
        r"public\s+(?:entry\s+)?fun\s+(admin_\w+|set_\w+|update_\w+|withdraw_\w+|drain_\w+|upgrade_\w+)\s*\(",
        "high",
        "Privileged function name suggests admin action; ensure it is guarded by a capability",
        "CWE-285",
    ),
    Rule(
        "SUI-004",
        "Integer Division Without Zero-Check",
        r"\b\w+\s*/\s*\w+\b",
        "medium",
        "Division with no visible denominator != 0 guard; will abort at runtime if denominator is zero",
        "CWE-369",
    ),
    Rule(
        "SUI-005",
        "State-Changing Entry Function Missing Event Emission",
        r"public\s+entry\s+fun\s+(transfer|mint|burn|withdraw|deposit|swap)\w*\s*\([^{]*\)\s*\{(?:(?!event::emit).)*?\}",
        "low",
        "State-changing function does not emit an event, hindering off-chain monitoring",
        "CWE-778",
    ),
    Rule(
        "SUI-006",
        "Shared Object — Verify Intent",
        r"transfer::share_object\s*\(",
        "info",
        "An object is being shared; verify this is intentional (shared objects allow concurrent writes)",
        None,
    ),
    Rule(
        "SUI-007",
        "Frozen Object Mutability Attempted",
        r"transfer::freeze_object\s*\(.*&mut",
        "high",
        "Attempting to freeze a mutable reference; behaviour is undefined and likely a logic error",
        "CWE-662",
    ),
    Rule(
        "SUI-008",
        "Coin Arithmetic Without Safe-Math",
        r"coin::value\s*\(\s*\w+\s*\)\s*[+\-\*]",
        "medium",
        "Raw arithmetic on coin values without visible overflow protection",
        "CWE-190",
    ),
    Rule(
        "SUI-009",
        "Hardcoded Object Address",
        r"@0x[0-9a-fA-F]{4,}",
        "low",
        "Hardcoded on-chain address; prefer configurable or genesis-time parameters",
        "CWE-798",
    ),
    Rule(
        "SUI-010",
        "Unbounded Loop",
        r"\bloop\s*\{",
        "medium",
        "Unbounded loop may cause gas exhaustion (DoS) if loop count depends on external input",
        "CWE-400",
    ),
    Rule(
        "SUI-011",
        "assert! With Literal Boolean (No Error Code)",
        r"assert!\s*\(\s*(?:true|false)\s*[,)]",
        "low",
        "assert! with a literal boolean is always true/false — use a condition and a named error constant",
        "CWE-697",
    ),
    Rule(
        "SUI-012",
        "Object Deleted Without Verification",
        r"object::delete\s*\(",
        "medium",
        "Object deletion detected; ensure ownership is verified before deletion",
        "CWE-284",
    ),
]

# ── Libra / Aptos Move rules ──────────────────────────────────────────────────
_LIBRA_RULES: list[Rule] = [
    Rule(
        "LIBRA-001",
        "Missing Signer Address Validation",
        r"public\s+(?:entry\s+)?fun\s+\w+\s*\(\s*\w+\s*:\s*&signer[^)]*\)(?![^{]*signer::address_of)",
        "high",
        "Function accepts &signer but may not validate the signer's address against an expected value",
        "CWE-284",
    ),
    Rule(
        "LIBRA-002",
        "borrow_global Without exists() Guard",
        r"borrow_global(?:_mut)?\s*<[^>]+>\s*\([^)]+\)(?![\s\S]{0,200}exists\s*<)",
        "high",
        "borrow_global called without verifying the resource exists; will abort if resource is absent",
        "CWE-476",
    ),
    Rule(
        "LIBRA-003",
        "Resource Stored Without Destruction Path",
        r"\bmove_to\s*\(",
        "info",
        "Resource placed in global storage — verify a corresponding move_from / destroy path exists",
        "CWE-401",
    ),
    Rule(
        "LIBRA-004",
        "Timestamp Dependency for Security Logic",
        r"timestamp::now_(?:seconds|microseconds)\s*\(",
        "medium",
        "Security logic depends on network timestamp, which validators can influence within bounds",
        "CWE-330",
    ),
    Rule(
        "LIBRA-005",
        "Coin Merge Without Amount Check",
        r"coin::merge\s*\(",
        "low",
        "Coin merge — confirm amounts and denomination are correct before merging",
        "CWE-20",
    ),
    Rule(
        "LIBRA-006",
        "Publicly Exposed Capability Getter",
        r"public\s+fun\s+get\w*[Cc]ap\w*\s*\(",
        "high",
        "Public function returns a capability object; any caller can obtain elevated privileges",
        "CWE-285",
    ),
    Rule(
        "LIBRA-007",
        "Unbounded Table / Vector Growth",
        r"(?:vector::push_back|table::add)\s*\(",
        "low",
        "Unbounded collection growth can lead to storage exhaustion or gas DoS",
        "CWE-400",
    ),
    Rule(
        "LIBRA-008",
        "Direct Global Storage Access From Public Function",
        r"public\s+fun\s+\w+\s*\([^)]*\)[^{]*\{[^}]*borrow_global",
        "medium",
        "Public function accesses global storage directly; verify caller cannot trigger unexpected state changes",
        "CWE-284",
    ),
    Rule(
        "LIBRA-009",
        "Missing abort / error Code Constants",
        r"\bassert!\s*\([^,)]+,\s*\d+\s*\)",
        "low",
        "assert! uses a raw integer error code; prefer named constants (const E_SOMETHING: u64 = …)",
        "CWE-710",
    ),
]

# ── Rules common to both dialects ─────────────────────────────────────────────
_COMMON_RULES: list[Rule] = [
    Rule(
        "CMN-001",
        "FIXME / TODO Security Comment",
        r"//\s*(?:TODO|FIXME|HACK|XXX)\b.*(?:security|auth|check|verify|permission)",
        "info",
        "Source comment flags an unresolved security concern",
        None,
    ),
    Rule(
        "CMN-002",
        "Debug Print Statement",
        r"(?:std::debug|debug)::print\s*\(",
        "info",
        "Debug print statement found; remove before deployment to avoid information leakage",
        "CWE-489",
    ),
    Rule(
        "CMN-003",
        "Commented-Out Code Block",
        r"//\s*(?:public|entry|fun|struct|module|use)\b",
        "info",
        "Commented-out code may contain disabled security checks or dead logic",
        None,
    ),
    Rule(
        "CMN-004",
        "Empty Catch / Abort Handler",
        r"\|\s*_\s*\|[^{]*\{\s*\}",
        "low",
        "Empty error handler silently swallows failures — explicit handling is required",
        "CWE-390",
    ),
]


class MoveStaticAnalyzer:
    """Fast regex-based static analysis for Move source files."""

    def analyze(self, content: str, language: str, extra_rules: list[Rule] | None = None) -> dict[str, Any]:
        rules = list(_COMMON_RULES)
        rules += _SUI_RULES if language == "sui_move" else _LIBRA_RULES
        if extra_rules:
            rules += extra_rules

        lines = content.splitlines()
        vulnerabilities: list[dict[str, Any]] = []

        for rule in rules:
            try:
                compiled = re.compile(rule.pattern, rule.flags)
            except re.error as exc:
                log.warning("Invalid regex in rule %s: %s", rule.rule_id, exc)
                continue

            for match in compiled.finditer(content):
                line_no = content[: match.start()].count("\n") + 1
                col_no  = match.start() - content.rfind("\n", 0, match.start())

                start = max(0, line_no - 2)
                end   = min(len(lines), line_no + 3)
                snippet = "\n".join(lines[start:end])

                vulnerabilities.append(
                    {
                        "severity":       rule.severity,
                        "type":           rule.name,
                        "description":    rule.description,
                        "line":           line_no,
                        "column":         col_no,
                        "code_snippet":   snippet,
                        "recommendation": f"Review and remediate: {rule.description}",
                        "cwe_id":         rule.cwe,
                        "rule_id":        rule.rule_id,
                    }
                )

        return {
            "vulnerabilities": vulnerabilities,
            "summary": f"Static analysis: {len(vulnerabilities)} pattern match(es) found.",
        }
