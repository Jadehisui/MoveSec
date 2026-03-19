"""
MoveSec — Anthropic Claude API client.
Sends Move source code to Claude for deep security analysis and returns
a structured dict of vulnerabilities.
"""
from __future__ import annotations

import json
import logging
import os
import re
from typing import Any

import anthropic
from sui_docs import SuiDocsProvider

_docs_provider = SuiDocsProvider()

log = logging.getLogger("movesec.claude")

# ─── System prompts ───────────────────────────────────────────────────────────
_SUI_SYSTEM = """\
You are a senior smart-contract security auditor with deep expertise in the Sui Move language
and the Sui blockchain object model.

Your task: perform a comprehensive, line-by-line security audit of the provided Move source file.

Focus areas (non-exhaustive):
1.  Object ownership & capability violations (missing AdminCap / WitnessCap checks)
2.  Unprotected entry functions (public entry fun without signer / capability guard)
3.  Object ID confusion and unsafe type-casting
4.  Integer overflow / underflow (custom arithmetic around coin values)
5.  Reentrancy through dynamic-dispatch or callback patterns
6.  transfer::transfer / share_object / freeze_object misuse
7.  Flash-loan vulnerabilities (value equality pre/post checks)
8.  Missing abort codes (assert! with literal bool instead of error constant)
9.  Resource or coin leakage (objects created but never transferred/destroyed)
10. Front-running / MEV exposure in price-sensitive operations
11. Incorrect event emission (missing or emitting wrong data)
12. Generic type-parameter constraints that can be bypassed
13. Witness-pattern misuse (phantom types used incorrectly)
14. Epoch / clock timestamp dependency
15. Arithmetic precision loss: division before multiplication; u64 * u64 overflow;
    percentage/basis-point math that rounds to zero on small amounts
16. Integer underflow: subtraction without prior assert!(a >= b)
17. Unchecked casts: (u128 as u64) without bounds assertion
18. AMM / pool invariant violations: x·y=k not checked post-swap
19. Fee deduction ordering: fees taken AFTER transfer instead of BEFORE
20. Rounding direction: ceiling on withdrawals (user-favourable) vs floor (protocol-favourable)
21. Business-logic completeness: every debit has a matching credit; total supply conserved

Output ONLY a single valid JSON object (no markdown, no explanation outside JSON):
{
  "vulnerabilities": [
    {
      "severity": "critical|high|medium|low|info",
      "type": "<short vulnerability class>",
      "description": "<clear explanation of the issue>",
      "line": <1-based integer or null>,
      "column": <1-based integer or null>,
      "code_snippet": "<relevant code lines>",
      "recommendation": "<specific fix advice>",
      "cwe_id": "<CWE-XXX or null>"
    }
  ],
  "summary": "<2-4 sentence executive summary>",
  "detailed_analysis": "<in-depth prose covering architecture, trust model, and key risks>"
}
"""

_LIBRA_SYSTEM = """\
You are a senior smart-contract security auditor with deep expertise in the Aptos / Libra
Move language and the Move VM resource model.

Your task: perform a comprehensive, line-by-line security audit of the provided Move module.

Focus areas (non-exhaustive):
1.  Missing signer validation (accepting &signer without checking its address)
2.  Capability-based access-control bypass
3.  borrow_global / borrow_global_mut without prior exists<T>() check
4.  Resource storage leaks (move_to without corresponding move_from / destruction path)
5.  Arithmetic overflow / underflow in coin or token math
6.  Timestamp dependency (timestamp::now_seconds used for security decisions)
7.  Event-handle misuse or missing event emission
8.  Table / vector index-out-of-bounds or unbounded growth
9.  Module-level friend declarations granting excessive trust
10. Entry function parameter confusion (wrong order, wrong types)
11. Cross-module reentrancy through callbacks
12. Coin merge / split losing fractions
13. Script interoperability risk
14. Inadequate abort codes / error constants
15. Arithmetic precision loss: division before multiplication; u64 overflow in reward/fee math
16. Integer underflow: subtraction without prior assert
17. Unchecked casts: (u128 as u64) without bounds check
18. Percentage math that rounds to zero on small amounts (fee bypass)
19. Missing invariant checks in pool/AMM functions
20. Fee deduction ordering: fees should be deducted BEFORE transfer
21. Business-logic gaps: state machine completeness, debit/credit balance

Output ONLY a single valid JSON object (no markdown, no explanation outside JSON):
{
  "vulnerabilities": [
    {
      "severity": "critical|high|medium|low|info",
      "type": "<short vulnerability class>",
      "description": "<clear explanation of the issue>",
      "line": <1-based integer or null>,
      "column": <1-based integer or null>,
      "code_snippet": "<relevant code lines>",
      "recommendation": "<specific fix advice>",
      "cwe_id": "<CWE-XXX or null>"
    }
  ],
  "summary": "<2-4 sentence executive summary>",
  "detailed_analysis": "<in-depth prose covering architecture, trust model, and key risks>"
}
"""

_EMPTY_RESULT: dict[str, Any] = {
    "vulnerabilities":   [],
    "summary":           "",
    "detailed_analysis": "",
}


class ClaudeClient:
    def __init__(self) -> None:
        api_key = os.environ.get("ANTHROPIC_API_KEY", "")
        if not api_key:
            raise EnvironmentError("ANTHROPIC_API_KEY environment variable is not set.")
        self._client = anthropic.Anthropic(api_key=api_key)

    # ─── Public API ───────────────────────────────────────────────────────────
    def analyze_security(
        self,
        content:       str,
        file_path:     str,
        language:      str,
        model:         str,
        static_hints:  dict[str, Any] | None = None,
        skill_prompts: list[str] | None = None,
        active_skills: list[str] | None = None,
        lsp_errors:    list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        base_system = _SUI_SYSTEM if language == "sui_move" else _LIBRA_SYSTEM
        skill_section = "\n".join(skill_prompts) if skill_prompts else ""
        # Inject relevant official doc references into the system prompt
        doc_section = _docs_provider.build_prompt_section(content, language)
        system_prompt = base_system + (
            ("\n\n" + skill_section if skill_section else "") +
            ("\n\n" + doc_section if doc_section else "")
        )

        user_message  = self._build_user_message(content, file_path, language, static_hints, active_skills, lsp_errors)

        try:
            response = self._client.messages.create(
                model=model,
                max_tokens=4096,
                system=system_prompt,
                messages=[{"role": "user", "content": user_message}],
            )
            raw = response.content[0].text
            return self._parse(raw)

        except anthropic.RateLimitError:
            log.warning("Claude API rate limit reached")
            return {**_EMPTY_RESULT, "summary": "Rate limit reached — please wait and retry."}
        except anthropic.AuthenticationError:
            log.error("Claude API authentication failed")
            return {**_EMPTY_RESULT, "summary": "Authentication failed — check your API key."}
        except anthropic.APIError as exc:
            log.error("Claude API error: %s", exc)
            return {**_EMPTY_RESULT, "summary": f"API error: {exc}"}
        except Exception as exc:
            log.exception("Unexpected error calling Claude API")
            return {**_EMPTY_RESULT, "summary": f"Unexpected error: {exc}"}

    # ─── Helpers ──────────────────────────────────────────────────────────────
    @staticmethod
    def _build_user_message(
        content:       str,
        file_path:     str,
        language:      str,
        static_hints:  dict[str, Any] | None,
        active_skills: list[str] | None = None,
        lsp_errors:    list[dict[str, Any]] | None = None,
    ) -> str:
        dialect = "Sui Move" if language == "sui_move" else "Aptos / Libra Move"
        hint_section = ""
        if static_hints and static_hints.get("vulnerabilities"):
            hint_section = (
                "\n\nStatic pre-scan found the following potential patterns "
                "(verify and provide deeper analysis):\n"
                + json.dumps(static_hints["vulnerabilities"], indent=2)
            )
        skills_section = ""
        if active_skills:
            skills_section = (
                f"\n\nActive audit skills for this file: {', '.join(active_skills)}. "
                "Apply each skill's specialized analysis in addition to the general audit."
            )
        lsp_section = ""
        if lsp_errors:
            lsp_section = (
                "\n\nMove Analyzer compiler errors / warnings (include fix recommendations for these too):\n"
                + json.dumps(lsp_errors, indent=2)
            )

        return (
            f"Audit the following {dialect} smart contract.\n"
            f"File: {file_path}\n\n"
            f"```move\n{content}\n```"
            f"{hint_section}"
            f"{skills_section}"
            f"{lsp_section}\n\n"
            "Return ONLY the JSON object described in the system prompt."
        )

    @staticmethod
    def _parse(text: str) -> dict[str, Any]:
        """Extract and parse the JSON object from Claude's response."""
        text = text.strip()

        # Best case: entire response is valid JSON
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            pass

        # Try extracting JSON from a ```json ... ``` block
        block = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.DOTALL)
        if block:
            try:
                return json.loads(block.group(1))
            except json.JSONDecodeError:
                pass

        # Fall back: find the outermost { ... }
        brace = re.search(r"\{.*\}", text, re.DOTALL)
        if brace:
            try:
                return json.loads(brace.group(0))
            except json.JSONDecodeError:
                pass

        log.warning("Could not parse Claude response as JSON; returning raw text as analysis")
        return {**_EMPTY_RESULT, "detailed_analysis": text}
