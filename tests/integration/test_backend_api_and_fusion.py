"""Integration tests for FastAPI backend, cross-modal fusion, persistence, and offline mode (AX-901..AX-908)."""

from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import io
from pathlib import Path
import wave

import numpy as np
import pytest
import torch

from ai_engine.audio.anti_spoofing import AASISTModel, AasistSpoofDetector, AntiSpoofProvenance
from ai_engine.audio.liveness import CallableAsrAdapter, ChallengeLivenessService
from ai_engine.audio.preprocessing import AudioDecoderAdapter, CanonicalAudioPreprocessor
from ai_engine.audio.speaker_verification import (
    ECAPATDNN,
    EcapaSpeakerVerifier,
    EcapaTdnnEmbedder,
    EncryptedTemplateStore,
    EnrollmentPolicy,
    EnrollmentSampleInput,
    InMemoryKeyProvider,
    ModelProvenanceRecord,
    VoiceEnrollmentWorkflow,
    compute_file_sha256,
)
from backend.app.core.config import BackendSettings
from backend.app.main import create_app
from backend.app.services.offline_fallback import OfflineFirstCoordinator
from tests.integration.asgi_helper import AsgiClient


def _wav_bytes(freq_hz: float = 240.0, duration_s: float = 1.2) -> bytes:
    sr = 16000
    t = np.linspace(0.0, duration_s, int(sr * duration_s), endpoint=False)
    sig = 0.3 * np.sin(2 * np.pi * freq_hz * t)
    pcm = (np.clip(sig, -0.95, 0.95) * 32767.0).astype("<i2")
    buf = io.BytesIO()
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sr)
        wf.writeframes(pcm.tobytes())
    return buf.getvalue()


def _make_settings() -> BackendSettings:
    return BackendSettings(
        environment="test",
        database_url="sqlite:///:memory:",
        auth_signing_secret="test-signing-secret-must-be-32-chars",
    )


@pytest.mark.integration
def test_health_openapi_and_cross_modal_fusion_across_arrival_orders() -> None:
    app = create_app(settings=_make_settings())
    client = AsgiClient(app)
    token = app.state.container.token_manager.issue_token(
        subject_id="user-1", device_id="dev-1"
    )
    headers = {"Authorization": f"Bearer {token}"}

    # Health & OpenAPI schema
    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["status"] == "degraded"
    assert health.json()["models"]["ecapa_tdnn"] == "MODEL_UNAVAILABLE"

    openapi = app.openapi()
    assert "/v1/events" in openapi["paths"]
    assert "/v1/fusion/evaluate" in openapi["paths"]
    assert "/v1/voice/verify" in openapi["paths"]
    assert "/v1/url/inspect" in openapi["paths"]

    t0 = datetime(2026, 11, 26, 10, 0, 0, tzinfo=timezone.utc)
    voice_event = {
        "event_id": "evt-api-spoof",
        "schema_version": "1.0.0",
        "event_type": "AUDIO_ANTI_SPOOF",
        "source_module": "aasist",
        "event_time_utc": t0.isoformat(),
        "ingest_time_utc": (t0 + timedelta(seconds=1)).isoformat(),
        "confidence": 0.92,
        "risk_score": 0.92,
        "model_version": "aasist-v1",
        "status": "SPOOF_SUSPECTED",
        "quality_status": "OK",
        "evidence_reference": "spoof-api-1",
        "privacy_classification": "PSEUDONYMIZED_RISK",
        "correlation_id": "corr-api-1",
    }
    url_event = {
        "event_id": "evt-api-url",
        "schema_version": "1.0.0",
        "event_type": "URL_INSPECTION",
        "source_module": "smart_url_inspector",
        "event_time_utc": (t0 + timedelta(seconds=5)).isoformat(),
        "ingest_time_utc": (t0 + timedelta(seconds=6)).isoformat(),
        "confidence": 0.90,
        "risk_score": 0.90,
        "model_version": "url-lex-v1",
        "status": "MALICIOUS",
        "quality_status": "NOT_APPLICABLE",
        "evidence_reference": "url-api-1",
        "privacy_classification": "PSEUDONYMIZED_RISK",
        "correlation_id": "corr-api-1",
    }

    # Order A: Voice before URL
    assert client.post("/v1/events", json=voice_event, headers=headers).status_code == 202
    assert client.post("/v1/events", json=url_event, headers=headers).status_code == 202
    eval_a = client.post(
        "/v1/fusion/evaluate",
        json={"correlation_id": "corr-api-1", "reference_time_utc": (t0 + timedelta(seconds=10)).isoformat()},
        headers=headers,
    )
    assert eval_a.status_code == 200
    dec_a = eval_a.json()["decision"]

    # Order B on fresh app: URL before Voice -> identical risk score & classification
    app_b = create_app(settings=_make_settings())
    client_b = AsgiClient(app_b)
    token_b = app_b.state.container.token_manager.issue_token(
        subject_id="user-1", device_id="dev-1"
    )
    headers_b = {"Authorization": f"Bearer {token_b}"}
    assert client_b.post("/v1/events", json=url_event, headers=headers_b).status_code == 202
    assert client_b.post("/v1/events", json=voice_event, headers=headers_b).status_code == 202
    eval_b = client_b.post(
        "/v1/fusion/evaluate",
        json={"correlation_id": "corr-api-1", "reference_time_utc": (t0 + timedelta(seconds=10)).isoformat()},
        headers=headers_b,
    )
    dec_b = eval_b.json()["decision"]
    assert dec_a["risk_level"] == dec_b["risk_level"] == "CRITICAL"
    assert dec_a["aggregated_risk_score"] == dec_b["aggregated_risk_score"]
    app.state.container.store.close()
    app_b.state.container.store.close()


@pytest.mark.integration
def test_voice_url_profile_deletion_and_retention() -> None:
    app = create_app(settings=_make_settings())
    client = AsgiClient(app)
    token = app.state.container.token_manager.issue_token(
        subject_id="user-del", device_id="dev-1"
    )
    headers = {"Authorization": f"Bearer {token}"}
    b64_wav = base64.b64encode(_wav_bytes()).decode("ascii")

    # 1. Missing consent -> 403
    no_consent = client.post(
        "/v1/voice/verify",
        json={
            "consent_granted": False,
            "audio_base64": b64_wav,
            "enrolled_template_id": "user-del",
        },
        headers=headers,
    )
    assert no_consent.status_code == 403

    # 2. Consented voice verification with unbundled models -> honest MODEL_UNAVAILABLE / UNCERTAIN
    ok_voice = client.post(
        "/v1/voice/verify",
        json={
            "consent_granted": True,
            "audio_base64": b64_wav,
            "enrolled_template_id": "user-del",
            "correlation_id": "corr-v1",
            "financial_action": True,
        },
        headers=headers,
    )
    assert ok_voice.status_code == 200
    vjson = ok_voice.json()
    assert vjson["speaker_status"] == "MODEL_UNAVAILABLE"
    assert vjson["spoof_status"] == "MODEL_UNAVAILABLE"
    assert vjson["combined_decision"] == "UNCERTAIN"
    assert vjson["step_up_required"] is True

    # 3. URL inspection blocks SSRF server-side
    ssrf_resp = client.post(
        "/v1/url/inspect",
        json={"url": "http://169.254.169.254/latest/meta-data/", "correlation_id": "corr-v1"},
        headers=headers,
    )
    assert ssrf_resp.status_code == 200
    assert ssrf_resp.json()["status"] == "BLOCKED"
    assert ssrf_resp.json()["auto_open_permitted"] is False

    # 4. Profile deletion removes user data & preferences
    app.state.container.store.set_preferences(
        subject_id="user-del",
        voice_consent_granted=True,
        cloud_analysis_consent=False,
        retention_days=7,
    )
    del_resp = client.delete("/v1/profile", headers=headers)
    assert del_resp.status_code == 200
    assert del_resp.json()["deleted"] is True
    assert del_resp.json()["deleted_events"] >= 1
    assert app.state.container.store.list_events(subject_id="user-del") == []

    # 5. Retention pruning
    old_t = datetime.now(timezone.utc) - timedelta(days=45)
    from ai_engine.fusion import EventIngestor

    old_ev = EventIngestor().ingest(
        {
            "event_id": "evt-old-retain",
            "schema_version": "1.0.0",
            "event_type": "URL_INSPECTION",
            "source_module": "smart_url_inspector",
            "event_time_utc": old_t,
            "ingest_time_utc": old_t,
            "confidence": 0.9,
            "risk_score": 0.1,
            "model_version": "v1",
            "status": "BENIGN",
            "quality_status": "NOT_APPLICABLE",
            "evidence_reference": "ref-old",
            "privacy_classification": "PSEUDONYMIZED_RISK",
        }
    )
    app.state.container.store.save_event_metadata(subject_id="user-prune", event=old_ev)
    pruned = app.state.container.store.prune_expired_events(retention_days=30)
    assert pruned == 1
    app.state.container.store.close()


@pytest.mark.integration
def test_offline_first_coordinator_runs_without_network(tmp_path: Path) -> None:
    torch.manual_seed(21)
    ecapa_ckpt = tmp_path / "ecapa.pt"
    torch.save(ECAPATDNN(in_mels=80, channels=128, embedding_dim=192).state_dict(), ecapa_ckpt)
    ecapa_sha = compute_file_sha256(ecapa_ckpt)
    embedder = EcapaTdnnEmbedder(
        checkpoint_path=ecapa_ckpt,
        provenance=ModelProvenanceRecord(model_version="ecapa-off-v1", expected_sha256=ecapa_sha),
        channels=128,
    )

    aasist_kwargs = {"sinc_channels": 16, "encoder_channels": (8, 16, 16), "graph_dim": 16}
    aasist_ckpt = tmp_path / "aasist.pt"
    torch.save(AASISTModel(**aasist_kwargs).state_dict(), aasist_ckpt)
    aasist_sha = compute_file_sha256(aasist_ckpt)
    spoof_det = AasistSpoofDetector(
        checkpoint_path=aasist_ckpt,
        provenance=AntiSpoofProvenance(model_version="aasist-off-v1", expected_sha256=aasist_sha),
        model_kwargs=aasist_kwargs,
    )

    store = EncryptedTemplateStore(tmp_path / "vault", InMemoryKeyProvider())
    now = datetime(2026, 11, 26, 10, 0, 0, tzinfo=timezone.utc)
    wav_bytes = _wav_bytes()
    enr = VoiceEnrollmentWorkflow(
        embedder=embedder,
        policy=EnrollmentPolicy(min_utterances=2, min_sessions=2, min_distinct_phrases=2),
    ).enroll(
        template_id="vp-offline",
        consent_granted=True,
        consent_granted_at_utc=now,
        samples=[
            EnrollmentSampleInput("s1", wav_bytes, "sess1", "p1"),
            EnrollmentSampleInput("s2", _wav_bytes(250.0), "sess2", "p2"),
        ],
        now_utc=now,
    )
    assert enr.template is not None
    store.save_template(enr.template)

    liveness = ChallengeLivenessService(
        asr_engine=CallableAsrAdapter(
            transcribe_fn=lambda wav, lang: (chg.phrase, 0.95),
            model_version="offline-asr-v1",
        )
    )
    chg = liveness.challenges.issue("sess-off", language="en", now_utc=now)

    coord = OfflineFirstCoordinator(
        speaker_verifier=EcapaSpeakerVerifier(embedder=embedder, template_store=store),
        spoof_detector=spoof_det,
        liveness_service=liveness,
    )

    canonical = CanonicalAudioPreprocessor().preprocess(AudioDecoderAdapter().decode_bytes(wav_bytes))
    voice_dec, risk_dec = coord.evaluate_voice_locally(
        canonical_audio=canonical,
        enrolled_template_id="vp-offline",
        challenge_id=chg.challenge_id,
        correlation_id="corr-offline",
    )
    assert voice_dec.speaker_result.model_version == "ecapa-off-v1"
    assert len(risk_dec.event_ids_used) == 3

    offline_url = coord.inspect_url_offline(
        "https://p\u0430ypal-login.example/app.apk",
        correlation_id="corr-offline",
    )
    assert offline_url.offline_mode is True
    assert offline_url.result.status.value == "MALICIOUS"
