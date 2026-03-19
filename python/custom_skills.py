"""
MoveSec — Custom skill storage and per-skill enable/disable config.

Config file: ~/.movesec/skills_config.json
{
  "disabled": ["Flash Loan & Price Manipulation"],
  "custom": [
    {
      "name": "My Skill",
      "description": "...",
      "keywords": ["keyword1", "keyword2"],
      "prompt": "Also check for...",
      "rules": [
        {"id": "MY-001", "severity": "high", "pattern": "unsafe_fn\\(", "message": "...", "recommendation": "..."}
      ]
    }
  ]
}
"""
from __future__ import annotations

import json
import logging
import sys
import os

sys.path.insert(0, os.path.dirname(__file__))

from pathlib import Path
from typing import Any

log = logging.getLogger("movesec.skills")

CONFIG_PATH = Path.home() / ".movesec" / "skills_config.json"
_DEFAULT: dict[str, Any] = {"disabled": [], "custom": []}


# ── Config I/O ──────────────────────────────────────────────────────────────

def _load() -> dict[str, Any]:
    if CONFIG_PATH.exists():
        try:
            return json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        except Exception as exc:
            log.warning("Could not read skills config: %s", exc)
    return {"disabled": [], "custom": []}


def _save(cfg: dict[str, Any]) -> None:
    CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
    CONFIG_PATH.write_text(json.dumps(cfg, indent=2, ensure_ascii=False), encoding="utf-8")


# ── Custom skill (duck-typed, no base-class import to avoid circular) ────────

class CustomSkill:
    """A user-defined audit skill loaded from the JSON config."""

    def __init__(self, data: dict[str, Any]) -> None:
        self.name         = str(data.get("name", "Custom Skill"))
        self.description  = str(data.get("description", ""))
        self._keywords    = [k.strip().lower() for k in data.get("keywords", []) if k.strip()]
        self._prompt      = str(data.get("prompt", ""))
        self._rules_data  = list(data.get("rules", []))
        # Store original data so the UI can round-trip it
        self._raw: dict[str, Any] = dict(data)

    def should_run(self, content: str) -> bool:
        lc = content.lower()
        return any(kw in lc for kw in self._keywords)

    def get_prompt(self, content: str, language: str) -> str:
        if not self._prompt:
            return ""
        return f"\n=== {self.name.upper()} (Custom Skill) ===\n{self._prompt}\n"

    def get_rules(self) -> list:
        from move_security import Rule  # local import avoids startup cycle
        rules = []
        for r in self._rules_data:
            try:
                rules.append(Rule(
                    id             = str(r["id"]),
                    severity       = str(r.get("severity", "medium")),
                    pattern        = str(r["pattern"]),
                    message        = str(r["message"]),
                    recommendation = str(r.get("recommendation", "")),
                ))
            except (KeyError, TypeError):
                pass
        return rules


# ── Config manager ───────────────────────────────────────────────────────────

class SkillsConfig:
    """Thread-safe read/write wrapper around the JSON config file."""

    # ── read API ──────────────────────────────────────────────────────────────

    def get_disabled(self) -> list[str]:
        return list(_load().get("disabled", []))

    def get_custom_raw(self) -> list[dict[str, Any]]:
        return list(_load().get("custom", []))

    def load_custom_skills(self) -> list[CustomSkill]:
        return [CustomSkill(d) for d in self.get_custom_raw()]

    # ── write API ─────────────────────────────────────────────────────────────

    def set_enabled(self, name: str, enabled: bool) -> None:
        cfg = _load()
        disabled: list[str] = cfg.get("disabled", [])
        if enabled:
            disabled = [n for n in disabled if n != name]
        else:
            if name not in disabled:
                disabled.append(name)
        cfg["disabled"] = disabled
        _save(cfg)

    def add_or_update_custom(self, skill_data: dict[str, Any]) -> None:
        name = skill_data.get("name", "").strip()
        if not name:
            raise ValueError("Skill name is required")
        cfg = _load()
        customs: list[dict] = cfg.get("custom", [])
        # Replace existing entry with the same name, or append
        customs = [c for c in customs if c.get("name") != name]
        customs.append(skill_data)
        cfg["custom"] = customs
        _save(cfg)

    def remove_custom(self, name: str) -> None:
        cfg = _load()
        cfg["custom"] = [c for c in cfg.get("custom", []) if c.get("name") != name]
        _save(cfg)


# Singleton used by the rest of the server
_skills_config = SkillsConfig()
