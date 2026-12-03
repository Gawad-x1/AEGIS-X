"""Security tests verifying secret scanning, runtime env fail-safe, and log redaction."""

from __future__ import annotations

import logging
from pathlib import Path

import pytest

from backend.app.core.config import get_settings
from backend.app.main import _RedactingLogFilter
from backend.app.security.redaction import redact_sensitive_dict, redact_sensitive_text
from scripts.scan_secrets import scan_text, scan_tracked_and_workspace


@pytest.mark.security
def test_redact_sensitive_text_and_log_filter() -> None:
    sample = (
        "Authorization: Bearer super_secret_token_999999 "
        "url=https://alice:hunter2@internal.example.local/api "
        "api_key=sk_live_demo_secret_value_1234 "
        "-----BEGIN PRIVATE KEY-----\nMIIBVwIBADANBgkqhki\n-----END PRIVATE KEY-----"
    )
    redacted = redact_sensitive_text(sample)
    assert "super_secret_token_999999" not in redacted
    assert "hunter2" not in redacted
    assert "sk_live_demo_secret_value_1234" not in redacted
    assert "MIIBVwIBADANBgkqhki" not in redacted
    assert "Bearer [REDACTED]" in redacted
    assert "[REDACTED_PRIVATE_KEY]" in redacted

    payload = redact_sensitive_dict(
        {
            "authorization": "Bearer abcdef123456",
            "note": "https://bob:secretpass@host.test/x",
            "nested": {"password": "rawpassword"},
        }
    )
    assert payload["authorization"] == "[REDACTED]"
    assert "secretpass" not in str(payload["note"])
    assert payload["nested"]["password"] == "[REDACTED]"

    flt = _RedactingLogFilter()
    rec = logging.LogRecord(
        name="aegis_x",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="Failed login for token=%s",
        args=("Bearer xyz_secret_abc_123456",),
        exc_info=None,
    )
    assert flt.filter(rec) is True
    assert "xyz_secret_abc_123456" not in str(rec.args)


@pytest.mark.security
def test_production_mode_fails_safely_when_auth_secret_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    get_settings.cache_clear()
    monkeypatch.setenv("AEGIS_X_ENV", "production")
    monkeypatch.delenv("AEGIS_X_AUTH_SECRET", raising=False)
    try:
        with pytest.raises(RuntimeError, match="AEGIS_X_AUTH_SECRET"):
            get_settings()
    finally:
        get_settings.cache_clear()


@pytest.mark.security
def test_secret_scanner_detects_synthetic_leaks_and_passes_clean_repo() -> None:
    leaked = "\n".join(
        [
            'client_secret = "abcdef1234567890_secret"',
            "url = 'https://ops:topsecret99@db.local:5432/aegis'",
            "AWS_KEY = 'AKIA1234567890ABCDEF'",
            "-----BEGIN RSA PRIVATE KEY-----",
        ]
    )
    hits = scan_text("backend/app/leaked_example.py", leaked)
    kinds = {h.kind for h in hits}
    assert "HARDCODED_SECRET_ASSIGN" in kinds
    assert "CREDENTIAL_IN_URL" in kinds
    assert "PROVIDER_TOKEN_PREFIX" in kinds
    assert "PRIVATE_KEY_HEADER" in kinds

    # Example templates with <REPLACE_...> placeholders must not trigger false positives
    clean_example = scan_text(".env.example", Path(".env.example").read_text(encoding="utf-8"))
    assert clean_example == []

    # Clean repository check
    scanned_count, repo_findings = scan_tracked_and_workspace()
    assert scanned_count > 100
    assert repo_findings == [], f"Unexpected secret findings: {repo_findings}"
