"""
MoveSec Skills registry.
Each skill is a focused audit module for one vulnerability domain.
Skills fire based on keyword matching, respecting the user's enable/disable config.
"""
from __future__ import annotations

from .flash_loan      import FlashLoanSkill
from .access_control  import AccessControlSkill
from .token_economics import TokenEconomicsSkill
from .upgrade_safety  import UpgradeSafetySkill
from .defi_patterns   import DeFiPatternsSkill
from .logic_math      import LogicMathSkill

_BUILTIN_SKILLS = [
    FlashLoanSkill(),
    AccessControlSkill(),
    TokenEconomicsSkill(),
    UpgradeSafetySkill(),
    DeFiPatternsSkill(),
    LogicMathSkill(),
]

# Kept for backward-compatibility
ALL_SKILLS = _BUILTIN_SKILLS


def get_active_skills(content: str) -> list:
    """
    Return skill objects that should run against *content*, respecting:
    - The user's disabled list (from ~/.movesec/skills_config.json)
    - Custom skills defined by the user
    - Each skill's own should_run() keyword check
    """
    from custom_skills import _skills_config  # deferred to avoid import cycle

    disabled = set(_skills_config.get_disabled())
    custom   = _skills_config.load_custom_skills()
    all_s    = list(_BUILTIN_SKILLS) + custom
    return [s for s in all_s if s.name not in disabled and s.should_run(content)]


def get_all_skills_info() -> list[dict]:
    """
    Return metadata for ALL skills (built-in + custom) for the Skills Manager UI.
    Includes enabled state, description, keywords (custom only), and prompt (custom only).
    """
    from custom_skills import _skills_config

    disabled = set(_skills_config.get_disabled())
    custom   = _skills_config.load_custom_skills()

    result: list[dict] = []

    for s in _BUILTIN_SKILLS:
        result.append({
            "name":        s.name,
            "description": s.description,
            "enabled":     s.name not in disabled,
            "is_custom":   False,
            "keywords":    [],
            "prompt":      "",
            "rules":       [],
        })

    for s in custom:
        result.append({
            "name":        s.name,
            "description": s.description,
            "enabled":     s.name not in disabled,
            "is_custom":   True,
            "keywords":    s._keywords,
            "prompt":      s._prompt,
            "rules":       s._rules_data,
        })

    return result


__all__ = ["ALL_SKILLS", "get_active_skills", "get_all_skills_info"]
