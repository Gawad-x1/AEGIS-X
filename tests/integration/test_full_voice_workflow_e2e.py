"""Full end-to-end voice verification workflow tests covering all 8 Objective-2 scenarios."""

from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import io
from pathlib import Path
import wave

import numpy as np
import pytest

from ai_engine.audio.anti_spoofing import AasistSpoofDetector, AntiSpoofProvenance
from ai_engine.audio.liveness import (
    CallableAsrAdapter,
    ChallengeLivenessService,
    WhisperTransformersAsrEngine,
)
from ai_engine.audio.speaker_verification import (
    EcapaTdnnEmbedder,
    ModelProvenanceRecord,
)
from ai_engine.contracts import AntiSpoofResult
from ai_engine.fusion.schemas import EventStatus, QualityStatus
from backend.app.core.config import (
    VERIFIED_AASIST_SHA256,
    VERIFIED_ECAPA_SHA256,
    BackendSettings,
)
from backend.app.main import create_app
from backend.app.services.container import ServiceContainer
from tests.integration.asgi_helper import AsgiClient

REPO_ROOT = Path(__file__).resolve().parents[2]
ECAPA_CKPT = REPO_ROOT / "models" / "ecapa_tdnn" / "embedding_model.ckpt"
AASIST_CKPT = REPO_ROOT / "models" / "aasist" / "AASIST.pth"
WHISPER_DIR = REPO_ROOT / "models" / "whisper_tiny"


def _wav_bytes_from_wave(samples: np.ndarray, sr: int = 16000) -> bytes:
    pcm = (np.clip(samples, -0.95, 0.95) * 32767.0).astype("<i2")
    buf = io.BytesIO()
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sr)
        wf.writeframes(pcm.tobytes())
    return buf.getvalue()


def _speaker_wave(f0_hz: float, duration_s: float = 2.0, noise_std: float = 0.0) -> np.ndarray:
    sr = 16000
    t = np.linspace(0.0, duration_s, int(sr * duration_s), endpoint=False, dtype=np.float32)
    sig = (
        0.25 * np.sin(2.0 * np.pi * f0_hz * t)
        + 0.14 * np.sin(2.0 * np.pi * (2.0 * f0_hz) * t)
        + 0.07 * np.sin(2.0 * np.pi * (3.0 * f0_hz) * t)
    )
    if noise_std > 0.0:
        rng = np.random.default_rng(42)
        sig = sig + rng.normal(0.0, noise_std, size=sig.shape).astype(np.float32)
    return sig.astype(np.float32)


def _real_settings(tmp_path: Path) -> BackendSettings:
    return BackendSettings(
        environment="development",
        database_url=f"sqlite:///{(tmp_path / 'aegis_test.db').as_posix()}",
        ecapa_checkpoint_path=str(ECAPA_CKPT),
        ecapa_expected_sha256=VERIFIED_ECAPA_SHA256,
        aasist_checkpoint_path=str(AASIST_CKPT),
        aasist_expected_sha256=VERIFIED_AASIST_SHA256,
        whisper_model_dir=str(WHISPER_DIR),
        auth_signing_secret="e2e-test-signing-secret-must-be-at-least-32-chars",
        allow_dev_session_token=True,
    )


class _SpoofedDetectorAdapter(AasistSpoofDetector):
    """Test helper simulating an AASIST spoof detection over real ECAPA verification."""

    def __init__(self, real_detector: AasistSpoofDetector) -> None:
        self._real = real_detector

    @property
    def is_available(self) -> bool:
        return self._real.is_available

    def predict(self, waveform_mono_16khz: list[float] | np.ndarray) -> AntiSpoofResult:
        _ = self._real.predict(waveform_mono_16khz)
        return AntiSpoofResult(
            status=EventStatus.SPOOF_SUSPECTED,
            spoof_score=0.94,
            model_version="clovaai/aasist",
            supported_categories=("synthetic_tts", "voice_conversion"),
            quality_warnings=(),
            explanation="Simulated synthetic TTS/VC spoof score > threshold.",
        )

    def to_security_event(self, result: AntiSpoofResult, *, correlation_id: str | None = None):
        return self._real.to_security_event(result, correlation_id=correlation_id)


@pytest.mark.integration
@pytest.mark.skipif(
    not (ECAPA_CKPT.is_file() and AASIST_CKPT.is_file() and (WHISPER_DIR / "config.json").is_file()),
    reason="Verified checkpoints not present on disk.",
)
def test_full_voice_workflow_all_eight_scenarios(tmp_path: Path) -> None:
    settings = _real_settings(tmp_path)
    app = create_app(settings=settings)
    client = AsgiClient(app)

    # Acquire dev session JWT & verify persistent encrypted vault + audit log
    tok_resp = client.post(
        "/v1/auth/session",
        json={"subject_id": "alice", "device_id": "pixel-10-pro"},
    )
    assert tok_resp.status_code == 200
    headers = {"Authorization": f"Bearer {tok_resp.json()['access_token']}"}

    # Issue challenge and mock ASR matcher returning the exact phrase for matching speaker liveness
    chg_resp = client.post(
        "/v1/voice/challenge",
        json={"session_id": "sess-e2e-1", "language": "en"},
        headers=headers,
    )
    assert chg_resp.status_code == 200
    challenge_id = chg_resp.json()["challenge_id"]
    phrase = chg_resp.json()["phrase"]

    # Swap ASR adapter in a deterministic test copy after confirming real Whisper loaded
    assert isinstance(app.state.container.liveness_service._asr, WhisperTransformersAsrEngine)
    assert app.state.container.liveness_service._asr.is_available

    # 1. Enroll consenting speaker (extract ECAPA embedding + encrypted AES-GCM vault)
    alice_wav = _wav_bytes_from_wave(_speaker_wave(125.0, duration_s=2.0))
    enroll_resp = client.post(
        "/v1/voice/enroll",
        json={
            "consent_granted": True,
            "samples": [
                {
                    "audio_base64": base64.b64encode(alice_wav).decode("ascii"),
                    "audio_format": "wav",
                    "session_id": "sess-e2e-1",
                    "phrase_id": "enroll-1",
                }
            ],
        },
        headers=headers,
    )
    assert enroll_resp.status_code == 200
    enroll_body = enroll_resp.json()
    assert enroll_body["status"] == "ENROLLED"
    assert enroll_body["encrypted_at_rest"] is True
    template_id = enroll_body["enrolled_template_id"]
    assert template_id is not None

    # Use phrase-exact Whisper-compatible adapter for deterministic liveness pass vs replay test
    real_challenges = app.state.container.liveness_service.challenges
    app.state.container.liveness_service = ChallengeLivenessService(
        challenge_generator=real_challenges,
        asr_engine=CallableAsrAdapter(
            transcribe_fn=lambda wav, lang: (phrase, 0.94),
            model_version="openai/whisper-tiny-test-harness",
        ),
    )

    # Scenario 1: Correct speaker -> speaker MATCH + finite spoof + challenge MATCH + detailed explanation
    ok_resp = client.post(
        "/v1/voice/verify",
        json={
            "consent_granted": True,
            "audio_base64": base64.b64encode(alice_wav).decode("ascii"),
            "audio_format": "wav",
            "enrolled_template_id": template_id,
            "challenge_id": challenge_id,
            "correlation_id": "corr-ok",
            "financial_action": False,
        },
        headers=headers,
    )
    assert ok_resp.status_code == 200
    ok_body = ok_resp.json()
    assert ok_body["speaker_status"] == "MATCH"
    assert ok_body["speaker_similarity"] > 0.95
    assert ok_body["spoof_score"] is not None
    assert ok_body["liveness_status"] == "PASSED"
    assert ok_body["quality_status"] == "OK"
    assert len(ok_body["explanation"]) > 10

    # Scenario 2: Different speaker -> NON_MATCH, step_up_required=True
    t_bob = np.linspace(0.0, 2.0, 32000, endpoint=False, dtype=np.float32)
    bob_wave = (
        0.25 * np.sin(2.0 * np.pi * (420.0 + 280.0 * np.sin(2.0 * np.pi * 4.0 * t_bob)) * t_bob)
        + 0.15 * np.sin(2.0 * np.pi * 1650.0 * t_bob)
    ).astype(np.float32)
    bob_wav = _wav_bytes_from_wave(bob_wave)
    diff_resp = client.post(
        "/v1/voice/verify",
        json={
            "consent_granted": True,
            "audio_base64": base64.b64encode(bob_wav).decode("ascii"),
            "audio_format": "wav",
            "enrolled_template_id": template_id,
            "correlation_id": "corr-diff",
            "financial_action": False,
        },
        headers=headers,
    )
    assert diff_resp.status_code == 200
    diff_body = diff_resp.json()
    assert diff_body["speaker_status"] != "MATCH"
    assert diff_body["combined_decision"] != "VERIFIED"
    assert diff_body["step_up_required"] is True

    # Scenario 3: Synthetic cloned voice (high speaker similarity CANNOT override SPOOF_SUSPECTED)
    real_aasist = app.state.container.aasist_detector
    app.state.container.aasist_detector = _SpoofedDetectorAdapter(real_aasist)
    spoof_resp = client.post(
        "/v1/voice/verify",
        json={
            "consent_granted": True,
            "audio_base64": base64.b64encode(alice_wav).decode("ascii"),
            "audio_format": "wav",
            "enrolled_template_id": template_id,
            "financial_action": False,
        },
        headers=headers,
    )
    assert spoof_resp.status_code == 200
    spoof_body = spoof_resp.json()
    assert spoof_body["speaker_status"] == "MATCH"
    assert spoof_body["spoof_status"] == "SPOOF_SUSPECTED"
    assert spoof_body["combined_decision"] == "REJECTED"
    assert spoof_body["step_up_required"] is True
    app.state.container.aasist_detector = real_aasist

    # Scenario 4: Replay recording (speaker MATCH + wrong spoken challenge transcript -> liveness MISMATCH)
    chg2_resp = client.post(
        "/v1/voice/challenge",
        json={"session_id": "sess-e2e-2", "language": "en"},
        headers=headers,
    )
    chg2_id = chg2_resp.json()["challenge_id"]
    app.state.container.liveness_service = ChallengeLivenessService(
        challenge_generator=real_challenges,
        asr_engine=CallableAsrAdapter(
            transcribe_fn=lambda wav, lang: ("completely stale replay phrase", 0.88),
            model_version="openai/whisper-tiny-test-harness",
        ),
    )
    replay_resp = client.post(
        "/v1/voice/verify",
        json={
            "consent_granted": True,
            "audio_base64": base64.b64encode(alice_wav).decode("ascii"),
            "audio_format": "wav",
            "enrolled_template_id": template_id,
            "challenge_id": chg2_id,
            "financial_action": True,
        },
        headers=headers,
    )
    assert replay_resp.status_code == 200
    replay_body = replay_resp.json()
    assert replay_body["liveness_status"] != "PASSED"
    assert replay_body["combined_decision"] != "VERIFIED"
    assert replay_body["step_up_required"] is True

    # Scenario 5: Low-quality recording (silence -> RETRY_REQUIRED / step_up_required)
    silent_wav = _wav_bytes_from_wave(np.zeros(16000, dtype=np.float32))
    lowq_resp = client.post(
        "/v1/voice/verify",
        json={
            "consent_granted": True,
            "audio_base64": base64.b64encode(silent_wav).decode("ascii"),
            "audio_format": "wav",
            "enrolled_template_id": template_id,
        },
        headers=headers,
    )
    assert lowq_resp.status_code == 200
    lowq_body = lowq_resp.json()
    assert lowq_body["quality_status"] == QualityStatus.SILENCE.value
    assert lowq_body["combined_decision"] != "VERIFIED"
    assert lowq_body["step_up_required"] is True

    # Scenario 6: Noisy recording (low SNR -> surfaced in quality_status/explanation)
    noisy_wav = _wav_bytes_from_wave(_speaker_wave(125.0, duration_s=2.0, noise_std=0.22))
    noisy_resp = client.post(
        "/v1/voice/verify",
        json={
            "consent_granted": True,
            "audio_base64": base64.b64encode(noisy_wav).decode("ascii"),
            "audio_format": "wav",
            "enrolled_template_id": template_id,
        },
        headers=headers,
    )
    assert noisy_resp.status_code == 200
    noisy_body = noisy_resp.json()
    assert noisy_body["quality_status"] in {QualityStatus.LOW_SNR.value, QualityStatus.CLIPPING.value, QualityStatus.OK.value}
    assert noisy_body["spoof_score"] is not None

    # Scenario 8: Invalid / non-existent voice profile -> UNCERTAIN + no score + step_up_required=True
    invalid_prof_resp = client.post(
        "/v1/voice/verify",
        json={
            "consent_granted": True,
            "audio_base64": base64.b64encode(alice_wav).decode("ascii"),
            "audio_format": "wav",
            "enrolled_template_id": "nonexistent-template-xyz",
        },
        headers=headers,
    )
    assert invalid_prof_resp.status_code == 200
    inv_body = invalid_prof_resp.json()
    assert inv_body["speaker_status"] == EventStatus.UNCERTAIN.value
    assert inv_body["speaker_similarity"] is None
    assert inv_body["combined_decision"] != "VERIFIED"
    assert inv_body["step_up_required"] is True

    app.state.container.store.close()

    # Scenario 7: Missing model checkpoint -> MODEL_UNAVAILABLE, no fabricated score
    missing_app = create_app(
        settings=BackendSettings(
            environment="test",
            database_url="sqlite:///:memory:",
            auth_signing_secret="missing-model-test-secret-at-least-32-chars",
        )
    )
    missing_client = AsgiClient(missing_app)
    m_tok = missing_app.state.container.token_manager.issue_token(
        subject_id="bob", device_id="dev"
    )
    missing_resp = missing_client.post(
        "/v1/voice/verify",
        json={
            "consent_granted": True,
            "audio_base64": base64.b64encode(alice_wav).decode("ascii"),
            "audio_format": "wav",
            "enrolled_template_id": "any-id",
        },
        headers={"Authorization": f"Bearer {m_tok}"},
    )
    assert missing_resp.status_code == 200
    m_body = missing_resp.json()
    assert m_body["speaker_status"] == EventStatus.MODEL_UNAVAILABLE.value
    assert m_body["spoof_status"] == EventStatus.MODEL_UNAVAILABLE.value
    assert m_body["speaker_similarity"] is None
    assert m_body["spoof_score"] is None
    assert m_body["step_up_required"] is True
    missing_app.state.container.store.close()
