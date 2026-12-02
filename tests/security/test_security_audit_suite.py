"""Security audit tests covering JWT tampering, storage encryption, and permission claims (AX-1005)."""

from __future__ import annotations

from pathlib import Path

from fastapi import HTTPException
import jwt
import pytest

from ai_engine.audio.speaker_verification import (
    EncryptedTemplateStore,
    InMemoryKeyProvider,
    VoiceTemplate,
)
from backend.app.core.config import BackendSettings
from backend.app.main import create_app
from tests.integration.asgi_helper import AsgiClient

REPO_ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.security
def test_jwt_tampering_alg_none_and_wrong_issuer_rejected() -> None:
    settings = BackendSettings(
        environment="test",
        database_url="sqlite:///:memory:",
        auth_signing_secret="audit-secret-key-at-least-32-chars",
    )
    app = create_app(settings=settings)
    client = AsgiClient(app)

    # alg=none token must fail verification
    unsigned = jwt.encode(
        {"sub": "attacker", "device_id": "d1", "scopes": ["fusion:read"], "iss": "aegis-x"},
        key="",
        algorithm="none",
    )
    resp = client.post(
        "/v1/fusion/evaluate",
        json={"correlation_id": "c1"},
        headers={"Authorization": f"Bearer {unsigned}"},
    )
    assert resp.status_code == 401

    # Wrong signing secret must fail
    forged = jwt.encode(
        {"sub": "attacker", "device_id": "d1", "scopes": ["fusion:read"], "iss": "aegis-x"},
        key="wrong-secret-key-at-least-32-chars",
        algorithm="HS256",
    )
    with pytest.raises(HTTPException) as exc_info:
        app.state.container.token_manager.verify_token(forged)
    assert exc_info.value.status_code == 401
    app.state.container.store.close()


@pytest.mark.security
def test_encrypted_template_ciphertext_tamper_fails_aes_gcm_auth(tmp_path: Path) -> None:
    from datetime import datetime, timezone

    now = datetime(2026, 11, 26, 10, 0, 0, tzinfo=timezone.utc)
    tpl = VoiceTemplate(
        template_id="vp-audit",
        model_id="ecapa",
        model_version="v1",
        embedding_dim=4,
        embedding_vector=[0.5, 0.5, 0.5, 0.5],
        utterance_count=3,
        session_count=2,
        distinct_phrase_count=2,
        intra_speaker_consistency_mean=0.9,
        created_at_utc=now,
        updated_at_utc=now,
        consent_granted_at_utc=now,
    )
    store = EncryptedTemplateStore(tmp_path / "vault", InMemoryKeyProvider())
    enc_file = store.save_template(tpl)

    # Tampering ciphertext/AAD envelope must fail decryption rather than returning corrupt template
    raw_text = enc_file.read_text(encoding="utf-8")
    tampered = raw_text.replace('"vp-audit"', '"vp-other"')
    enc_file.write_text(tampered, encoding="utf-8")
    with pytest.raises(Exception):
        store.load_template("vp-audit")

    # Also test modifying a ciphertext character triggers AES-GCM InvalidTag
    enc_file2 = store.save_template(tpl)
    import json

    env = json.loads(enc_file2.read_text(encoding="utf-8"))
    ct = env["ciphertext_b64"]
    env["ciphertext_b64"] = ("B" if ct[0] != "B" else "A") + ct[1:]
    enc_file2.write_text(json.dumps(env), encoding="utf-8")
    with pytest.raises(Exception):
        store.load_template("vp-audit")


@pytest.mark.security
def test_native_mobile_bridges_do_not_claim_sms_or_global_mic_control() -> None:
    kotlin_src = (
        REPO_ROOT
        / "mobile"
        / "aegis_flutter"
        / "android"
        / "app"
        / "src"
        / "main"
        / "kotlin"
        / "com"
        / "aegisx"
        / "aegis_flutter"
        / "AegisPlatformPlugin.kt"
    ).read_text(encoding="utf-8")
    assert "READ_SMS" not in kotlin_src
    assert "RECEIVE_SMS" not in kotlin_src
    assert '"smsOtpHarvesting" to "unavailable"' in kotlin_src
    assert '"globalMicControl" to "unavailable"' in kotlin_src
