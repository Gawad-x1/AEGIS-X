"""Integration tests for verified real upstream checkpoints (ECAPA-TDNN, AASIST, Whisper)."""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pytest

from ai_engine.audio.anti_spoofing import AasistSpoofDetector, AntiSpoofProvenance
from ai_engine.audio.liveness import WhisperTransformersAsrEngine
from ai_engine.audio.speaker_verification import (
    EcapaTdnnEmbedder,
    ModelProvenanceRecord,
    cosine_similarity,
)
from ai_engine.fusion.schemas import EventStatus
from backend.app.core.config import (
    VERIFIED_AASIST_SHA256,
    VERIFIED_ECAPA_SHA256,
    get_settings,
)
from backend.app.main import create_app
from tests.integration.asgi_helper import AsgiClient

REPO_ROOT = Path(__file__).resolve().parents[2]
ECAPA_CKPT = REPO_ROOT / "models" / "ecapa_tdnn" / "embedding_model.ckpt"
AASIST_CKPT = REPO_ROOT / "models" / "aasist" / "AASIST.pth"
WHISPER_DIR = REPO_ROOT / "models" / "whisper_tiny"


def _harmonic_speech_like_signal(f0_hz: float, duration_s: float = 2.0) -> np.ndarray:
    sr = 16000
    t = np.linspace(0.0, duration_s, int(sr * duration_s), endpoint=False, dtype=np.float32)
    env = (0.6 + 0.4 * np.sin(2.0 * np.pi * 3.0 * t)).astype(np.float32)
    sig = (
        0.25 * np.sin(2.0 * np.pi * f0_hz * t)
        + 0.12 * np.sin(2.0 * np.pi * (2.0 * f0_hz) * t)
        + 0.06 * np.sin(2.0 * np.pi * (3.0 * f0_hz) * t)
    )
    return (sig * env).astype(np.float32)


@pytest.mark.integration
@pytest.mark.skipif(not ECAPA_CKPT.is_file(), reason="Real ECAPA checkpoint not present on disk.")
def test_real_speechbrain_ecapa_checkpoint_loads_and_verifies_sha256() -> None:
    embedder = EcapaTdnnEmbedder(
        checkpoint_path=ECAPA_CKPT,
        provenance=ModelProvenanceRecord(
            model_id="speechbrain-spkrec-ecapa-voxceleb",
            model_version="speechbrain/spkrec-ecapa-voxceleb",
            architecture="SpeechBrain ECAPA-TDNN (C=1024, D=192)",
            expected_sha256=VERIFIED_ECAPA_SHA256,
            is_production_pretrained=True,
        ),
    )
    assert embedder.is_available
    assert embedder.loaded_sha256 == VERIFIED_ECAPA_SHA256

    wav_a = _harmonic_speech_like_signal(130.0)
    wav_b = _harmonic_speech_like_signal(240.0)
    out_a1 = embedder.extract_embedding(wav_a)
    out_a2 = embedder.extract_embedding(wav_a)
    out_b = embedder.extract_embedding(wav_b)

    assert out_a1.available and out_a1.embedding is not None
    assert out_a1.embedding.shape == (192,)
    assert out_a1.embedding.dtype == np.float32
    assert np.isclose(np.linalg.norm(out_a1.embedding), 1.0, atol=1e-4)
    assert out_a2.embedding is not None and out_b.embedding is not None
    assert cosine_similarity(out_a1.embedding, out_a2.embedding) > 0.9999
    assert cosine_similarity(out_a1.embedding, out_b.embedding) < 0.999

    # Tampered/wrong hash must refuse to load
    bad_embedder = EcapaTdnnEmbedder(
        checkpoint_path=ECAPA_CKPT,
        provenance=ModelProvenanceRecord(expected_sha256="0" * 64),
    )
    assert not bad_embedder.is_available
    assert bad_embedder.extract_embedding(wav_a).available is False


@pytest.mark.integration
@pytest.mark.skipif(not AASIST_CKPT.is_file(), reason="Real AASIST checkpoint not present on disk.")
def test_real_upstream_aasist_checkpoint_loads_and_scores_bounded() -> None:
    detector = AasistSpoofDetector(
        checkpoint_path=AASIST_CKPT,
        provenance=AntiSpoofProvenance(
            model_id="clovaai-aasist-asvspoof2019",
            model_version="clovaai/aasist",
            architecture="aasist_upstream",
            expected_sha256=VERIFIED_AASIST_SHA256,
        ),
    )
    assert detector.is_available
    assert detector.loaded_sha256 == VERIFIED_AASIST_SHA256

    res = detector.predict(_harmonic_speech_like_signal(180.0, duration_s=4.1))
    assert res.status in {
        EventStatus.GENUINE,
        EventStatus.UNCERTAIN,
        EventStatus.SPOOF_SUSPECTED,
    }
    assert res.spoof_score is not None
    assert 0.0 <= res.spoof_score <= 1.0
    assert res.model_version == "clovaai/aasist"

    bad_det = AasistSpoofDetector(
        checkpoint_path=AASIST_CKPT,
        provenance=AntiSpoofProvenance(
            architecture="aasist_upstream",
            expected_sha256="f" * 64,
        ),
    )
    assert not bad_det.is_available
    assert bad_det.predict(_harmonic_speech_like_signal(180.0)).status == EventStatus.MODEL_UNAVAILABLE


@pytest.mark.integration
@pytest.mark.skipif(not (WHISPER_DIR / "config.json").is_file(), reason="Real Whisper model not present on disk.")
def test_real_whisper_tiny_offline_asr_en_and_ar() -> None:
    asr = WhisperTransformersAsrEngine(model_dir=WHISPER_DIR, model_version="openai/whisper-tiny")
    assert asr.is_available

    wav = _harmonic_speech_like_signal(160.0, duration_s=1.5)
    en_res = asr.transcribe(wav, expected_language="en")
    ar_res = asr.transcribe(wav, expected_language="ar")
    assert en_res.status == EventStatus.AVAILABLE
    assert ar_res.status == EventStatus.AVAILABLE
    assert en_res.text is not None and ar_res.text is not None
    assert en_res.confidence is not None and 0.0 <= en_res.confidence <= 1.0
    assert ar_res.confidence is not None and 0.0 <= ar_res.confidence <= 1.0


@pytest.mark.integration
@pytest.mark.skipif(
    not (ECAPA_CKPT.is_file() and AASIST_CKPT.is_file() and (WHISPER_DIR / "config.json").is_file()),
    reason="Real models directory not present.",
)
def test_backend_default_app_loads_all_real_models_available() -> None:
    get_settings.cache_clear()
    app = create_app()
    client = AsgiClient(app)
    resp = client.get("/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["models"] == {
        "ecapa_tdnn": "AVAILABLE",
        "aasist": "AVAILABLE",
        "asr": "AVAILABLE",
    }
    app.state.container.store.close()
    get_settings.cache_clear()
