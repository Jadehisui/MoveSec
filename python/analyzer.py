"""
MoveSec — Analysis orchestrator.
Combines static pattern matching, skill modules, and Claude AI deep analysis.
"""
from __future__ import annotations

import logging
import sys
import os
sys.path.insert(0, os.path.dirname(__file__))

from typing import Any

from claude_client import ClaudeClient
from move_security import MoveStaticAnalyzer
from math_analyzer import MathAnalyzer, math_issues_to_vulns, build_math_prompt_section
from skills import ALL_SKILLS, get_active_skills

log = logging.getLogger("movesec.analyzer")

_SUI_MARKERS   = {"sui::", "tx_context::TxContext", "object::UID", "transfer::transfer", "sui_framework"}
_LIBRA_MARKERS = {"aptos_framework::", "aptos_std::", "diem_framework::", "0x1::"}


class MoveSecAnalyzer:
    def __init__(self) -> None:
        self._claude  = ClaudeClient()
        self._static  = MoveStaticAnalyzer()
        self._math    = MathAnalyzer()

    # ─── Public API ───────────────────────────────────────────────────────────
    def analyze(
        self,
        content: str,
        file_path: str,
        language: str = "auto",
        model: str = "claude-opus-4-5",
        lsp_errors: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        if language == "auto":
            language = self._detect_language(content)

        # Pass 1: static rules — respects disabled list + custom skills
        active_skills = get_active_skills(content)
        skill_rules   = [r for s in active_skills for r in s.get_rules()]
        log.info("Active skills: %s", [s.name for s in active_skills])

        static_result = self._static.analyze(content, language, extra_rules=skill_rules)

        # Pass 1b: math / logic expression analyzer
        math_issues   = self._math.analyze(content, language)
        math_vulns    = math_issues_to_vulns(math_issues)
        math_prompt   = build_math_prompt_section(math_issues)
        log.info("Math analyzer found %d issues", len(math_issues))

        # Merge math findings into static_result so they appear in the report
        static_result.setdefault("vulnerabilities", []).extend(math_vulns)

        # Pass 2: Claude AI with skill prompt injections + LSP diagnostics + math hints
        skill_prompts = [s.get_prompt(content, language) for s in active_skills]
        if math_prompt:
            skill_prompts.append(math_prompt)
        ai_result = self._claude.analyze_security(
            content, file_path, language, model, static_result,
            skill_prompts=skill_prompts,
            active_skills=[s.name for s in active_skills],
            lsp_errors=lsp_errors or [],
        )

        return self._merge(static_result, ai_result, file_path, language,
                           active_skills=[s.name for s in active_skills],
                           lsp_errors=lsp_errors or [])

    # ─── Helpers ──────────────────────────────────────────────────────────────
    @staticmethod
    def _detect_language(content: str) -> str:
        for marker in _SUI_MARKERS:
            if marker in content:
                return "sui_move"
        for marker in _LIBRA_MARKERS:
            if marker in content:
                return "libra_move"
        return "sui_move"  # safe default

    def _merge(
        self,
        static: dict[str, Any],
        ai:     dict[str, Any],
        file_path: str,
        language: str,
        active_skills: list[str] | None = None,
        lsp_errors: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        _SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

        all_vulns: list[dict[str, Any]] = []

        for v in static.get("vulnerabilities", []):
            v["source"] = "static"
            all_vulns.append(v)

        for v in ai.get("vulnerabilities", []):
            v["source"] = "ai"
            all_vulns.append(v)

        all_vulns.sort(key=lambda x: _SEV_ORDER.get(str(x.get("severity", "info")).lower(), 5))

        stats = {
            "total":    len(all_vulns),
            "critical": sum(1 for v in all_vulns if str(v.get("severity", "")).lower() == "critical"),
            "high":     sum(1 for v in all_vulns if str(v.get("severity", "")).lower() == "high"),
            "medium":   sum(1 for v in all_vulns if str(v.get("severity", "")).lower() == "medium"),
            "low":      sum(1 for v in all_vulns if str(v.get("severity", "")).lower() == "low"),
            "info":     sum(1 for v in all_vulns if str(v.get("severity", "")).lower() == "info"),
        }

        return {
            "file_path":         file_path,
            "language":          language,
            "vulnerabilities":   all_vulns,
            "summary":           ai.get("summary") or static.get("summary", "Analysis complete."),
            "detailed_analysis": ai.get("detailed_analysis", ""),
            "risk_score":        self._risk_score(all_vulns),
            "statistics":        stats,
            "active_skills":     active_skills or [],
            "lsp_errors":        lsp_errors or [],
        }

    @staticmethod
    def _risk_score(vulns: list[dict[str, Any]]) -> float:
        _WEIGHTS = {"critical": 10, "high": 7, "medium": 4, "low": 2, "info": 0.5}
        total = sum(_WEIGHTS.get(str(v.get("severity", "info")).lower(), 0) for v in vulns)
        return round(min(total / 5.0, 10.0), 1)
