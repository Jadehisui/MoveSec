"""
MoveSec Skill base class.
Every skill exposes:
  - should_run(content) → bool   (fast relevance check, no API)
  - get_prompt(content, language) → str  (injected into Claude system prompt)
  - get_rules() → list[Rule]   (static patterns for this domain)
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from move_security import Rule


class BaseSkill(ABC):
    name: str = ""
    description: str = ""

    @abstractmethod
    def should_run(self, content: str) -> bool:
        """Return True if this skill is relevant to the given source file."""

    @abstractmethod
    def get_prompt(self, content: str, language: str) -> str:
        """Return a focused system-prompt section for this skill's domain."""

    @abstractmethod
    def get_rules(self) -> list:
        """Return domain-specific static Rule objects."""
