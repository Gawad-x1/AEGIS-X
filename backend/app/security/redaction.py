"""Log and audit payload redaction helpers (AX-902 / AX-008)."""

from __future__ import annotations

from typing import Any

from ai_engine.fusion.schemas import PROHIBITED_ATTRIBUTE_KEYS

_EXTRA_SECRET_KEYS: frozenset[str] = frozenset(
    {
        "authorization",
        "bearer",
        "cookie",
        "set-cookie",
        "audio_base64",
        "audio_b64",
        "raw_url_query_secret",
    }
)

REDACTED_KEYS: frozenset[str] = PROHIBITED_ATTRIBUTE_KEYS | _EXTRA_SECRET_KEYS


def redact_sensitive_dict(data: dict[str, Any]) -> dict[str, Any]:
    """Recursively redact sensitive or biometric keys before logging or auditing."""
    sanitized: dict[str, Any] = {}
    for key, value in data.items():
        if key.strip().lower() in REDACTED_KEYS:
            sanitized[key] = "[REDACTED]"
        elif isinstance(value, dict):
            sanitized[key] = redact_sensitive_dict(value)
        else:
            sanitized[key] = value
    return sanitized
