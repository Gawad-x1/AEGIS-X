"""Log and audit payload redaction helpers (AX-902 / AX-008)."""

from __future__ import annotations

import re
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
        "auth-key",
        "auth_key",
        "urlhaus_auth_key",
    }
)

REDACTED_KEYS: frozenset[str] = PROHIBITED_ATTRIBUTE_KEYS | _EXTRA_SECRET_KEYS

_TEXT_REDACTION_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"), "[REDACTED_PRIVATE_KEY]"),
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-=+/]+"), "Bearer [REDACTED]"),
    (re.compile(r"(https?://[^:\s/@]+:)([^@\s/]+)(@)"), r"\1[REDACTED]\3"),
    (
        re.compile(
            r"(?i)\b(api[_-]?key|auth[_-]?key|urlhaus_auth_key|secret|password|passwd|passcode|client_secret|"
            r"signing_secret|auth_signing_secret|access_token|refresh_token)\s*([:=])\s*([^\s,;'\"]+)"
        ),
        r"\1\2[REDACTED]",
    ),
)


def redact_sensitive_text(text: str) -> str:
    """Redact credentials, bearer tokens, private keys, and URL passwords from log/error text."""
    sanitized = text
    for pattern, repl in _TEXT_REDACTION_PATTERNS:
        sanitized = pattern.sub(repl, sanitized)
    return sanitized


def redact_sensitive_dict(data: dict[str, Any]) -> dict[str, Any]:
    """Recursively redact sensitive or biometric keys before logging or auditing."""
    sanitized: dict[str, Any] = {}
    for key, value in data.items():
        if key.strip().lower() in REDACTED_KEYS:
            sanitized[key] = "[REDACTED]"
        elif isinstance(value, dict):
            sanitized[key] = redact_sensitive_dict(value)
        elif isinstance(value, str):
            sanitized[key] = redact_sensitive_text(value)
        else:
            sanitized[key] = value
    return sanitized
