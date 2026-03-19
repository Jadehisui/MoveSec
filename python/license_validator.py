"""
MoveSec — License validation.
$4/month flat plan. License keys are validated against the MoveSec license server.
Falls back to offline grace period (7 days) so users aren't blocked by downtime.

License key format:  MVSEC-XXXX-XXXX-XXXX-XXXX
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import time
import urllib.request
import urllib.error
from pathlib import Path
from typing import Any

log = logging.getLogger("movesec.license")

# ── Config ────────────────────────────────────────────────────────────────────
# Replace with your actual license server URL when you launch
LICENSE_SERVER_URL = os.environ.get(
    "MOVESEC_LICENSE_SERVER", "https://api.movesec.dev/v1/license/verify"
)
CACHE_TTL_SECONDS  = 86_400       # re-validate once per day
GRACE_PERIOD_DAYS  = 7            # allow offline use for 7 days
CACHE_FILE         = Path.home() / ".movesec" / "license_cache.json"

_STATUS_VALID   = "valid"
_STATUS_EXPIRED = "expired"
_STATUS_INVALID = "invalid"
_STATUS_OFFLINE = "offline_grace"


class LicenseValidator:

    def validate(self, license_key: str) -> dict[str, Any]:
        """
        Returns a dict:
          { "status": "valid"|"expired"|"invalid"|"offline_grace",
            "plan": "pro",
            "message": str,
            "expires_at": iso-datetime or None }
        """
        key = license_key.strip()
        if not self._looks_valid(key):
            return self._result(_STATUS_INVALID, "License key format is invalid.")

        cached = self._load_cache(key)
        if cached and self._cache_fresh(cached):
            log.debug("License: using cached result")
            return cached["result"]

        try:
            result = self._remote_verify(key)
            self._save_cache(key, result)
            return result
        except (urllib.error.URLError, OSError) as exc:
            log.warning("License server unreachable: %s", exc)
            if cached and self._within_grace(cached):
                return {**cached["result"],
                        "status": _STATUS_OFFLINE,
                        "message": "License server unreachable — offline grace period active."}
            return self._result(
                _STATUS_INVALID,
                "Cannot reach license server and no valid cached license. Please check your connection."
            )

    # ─── Remote call ──────────────────────────────────────────────────────────
    @staticmethod
    def _remote_verify(key: str) -> dict[str, Any]:
        payload = json.dumps({"license_key": key}).encode()
        req = urllib.request.Request(
            LICENSE_SERVER_URL,
            data=payload,
            headers={"Content-Type": "application/json", "User-Agent": "MoveSec/0.1"},
            method="POST",
        )
        # 10-second timeout — never block the UI for long
        with urllib.request.urlopen(req, timeout=10) as resp:  # noqa: S310
            body: dict = json.loads(resp.read())

        status = body.get("status", _STATUS_INVALID)
        return {
            "status":     status,
            "plan":       body.get("plan", "pro"),
            "message":    body.get("message", ""),
            "expires_at": body.get("expires_at"),
        }

    # ─── Cache helpers ────────────────────────────────────────────────────────
    @staticmethod
    def _key_hash(key: str) -> str:
        return hashlib.sha256(key.encode()).hexdigest()[:16]

    def _load_cache(self, key: str) -> dict[str, Any] | None:
        try:
            if not CACHE_FILE.exists():
                return None
            data = json.loads(CACHE_FILE.read_text())
            return data.get(self._key_hash(key))
        except Exception:
            return None

    def _save_cache(self, key: str, result: dict[str, Any]) -> None:
        try:
            CACHE_FILE.parent.mkdir(parents=True, exist_ok=True)
            data: dict = {}
            if CACHE_FILE.exists():
                try:
                    data = json.loads(CACHE_FILE.read_text())
                except Exception:
                    data = {}
            data[self._key_hash(key)] = {
                "result":     result,
                "cached_at":  time.time(),
            }
            CACHE_FILE.write_text(json.dumps(data, indent=2))
        except Exception as exc:
            log.warning("Could not save license cache: %s", exc)

    @staticmethod
    def _cache_fresh(cached: dict[str, Any]) -> bool:
        return (time.time() - cached.get("cached_at", 0)) < CACHE_TTL_SECONDS

    @staticmethod
    def _within_grace(cached: dict[str, Any]) -> bool:
        grace_secs = GRACE_PERIOD_DAYS * 86_400
        return (time.time() - cached.get("cached_at", 0)) < grace_secs

    @staticmethod
    def _looks_valid(key: str) -> bool:
        parts = key.upper().split("-")
        # MVSEC-XXXX-XXXX-XXXX-XXXX
        return (
            len(parts) == 5
            and parts[0] == "MVSEC"
            and all(len(p) == 4 for p in parts[1:])
        )

    @staticmethod
    def _result(status: str, message: str) -> dict[str, Any]:
        return {"status": status, "plan": None, "message": message, "expires_at": None}
