"""Phase 3.2 comprehensive automated audio security validation tests (Python / host ONNX)."""

from __future__ import annotations

from datetime import datetime, timezone
from itertools import permutations
from pathlib import Path

import numpy as np
import pytest

from ai_engine.audio.liveness import ChallengeGenerator, ChallengeLivenessService
from ai_engine.audio.onnx_runtime import OnnxAntiSpoofDetector, OnnxSpeakerEmbedder
from ai_engine.audio.preprocessing import AudioContractError, AudioDecoderAdapter
from ai_engine.audio.speaker_verification import (
    EcapaTdnnEmbedder,
    EncryptedTemplateStore,
    EnrollmentPolicy,
    EnrollmentSampleInput,
    EnrollmentStatus,
    InMemoryKeyProvider,
    VoiceEnrollmentWorkflow,
    VoiceProfileManager,
)
from ai_engine.audio.speaker_verification.ecapa_tdnn import EmbeddingExtractionOutput
from ai_engine.fusion import (
    AegisEventBus,
    AlertManager,
    BaselineFusionEngine,
    EventType,
    PrivacyClassification,
    QualityStatus,
    RiskLevel,
    SecurityEvent,
)
from ai_engine.fusion.schemas import EventStatus
from research.evaluation.phase3_2_automated_suite import (
    check_dataset_availability,
    run_arabic_scam_matrix,
    run_software_replay_harness,
    synth_wave,
    wav_bytes_from_float,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
ECAPA_ONNX = REPO_ROOT / "models" / "ecapa_tdnn" / "ecapa_tdnn.onnx"
AASIST_ONNX = REPO_ROOT / "models" / "aasist" / "aasist.onnx"


class _OnnxToEcapaAdapter(EcapaTdnnEmbedder):
    """Bridges OnnxSpeakerEmbedder into VoiceEnrollmentWorkflow using real ONNX artifact."""

    def __init__(self, onnx_embedder: OnnxSpeakerEmbedder) -> None:
        super().__init__(checkpoint_path=ECAPA_ONNX)
        self._onnx = onnx_embedder

    @property
    def is_available(self) -> bool:
        return self._onnx.is_available

    def extract_embedding(self, waveform_mono_16khz):  # type: ignore[override]
        arr = (
            waveform_mono_16khz.detach().cpu().numpy().astype(np.float32)
            if hasattr(waveform_mono_16khz, "detach")
            else np.asarray(waveform_mono_16khz, dtype=np.float32)
        )
        out = self._onnx.extract_embedding(arr)
        if not out.available or out.embedding is None:
            return EmbeddingExtractionOutput(
                available=False,
                embedding=None,
                model_version="unavailable",
                failure_reason=out.failure_reason,
            )
        return EmbeddingExtractionOutput(
            available=True,
            embedding=out.embedding.astype(np.float32),
            model_version=out.model_version,
        )


def test_p32_synthetic_enrollment_lifecycle_restart_replace_delete(tmp_path: Path) -> None:
    """Section 4: Valid, invalid, missing, repeated, replacement, restart restoration, and deletion."""
    vault_dir = tmp_path / "p32_test_vault"
    key_provider = InMemoryKeyProvider()
    onnx_embedder = OnnxSpeakerEmbedder(ECAPA_ONNX)
    adapter = _OnnxToEcapaAdapter(onnx_embedder)
    now = datetime(2026, 12, 3, 21, 0, 0, tzinfo=timezone.utc)

    wf = VoiceEnrollmentWorkflow(
        embedder=adapter,
        policy=EnrollmentPolicy(
            min_utterances=2,
            min_sessions=2,
            min_distinct_phrases=2,
        ),
    )
    store1 = EncryptedTemplateStore(vault_dir, key_provider)
    mgr1 = VoiceProfileManager(store1)
    user_id = "p32-synthetic-user"

    # Reject missing consent cleanly
    consent_fail = wf.enroll(
        template_id=user_id,
        consent_granted=False,
        consent_granted_at_utc=None,
        samples=[
            EnrollmentSampleInput("c1", wav_bytes_from_float(synth_wave(freq_hz=185.0)), "s1", "p1"),
            EnrollmentSampleInput("c2", wav_bytes_from_float(synth_wave(freq_hz=190.0)), "s2", "p2"),
        ],
    )
    assert consent_fail.status == EnrollmentStatus.CONSENT_REQUIRED

    # Reject poor quality samples (silence, short)
    bad_samples = wf.enroll(
        template_id=user_id,
        consent_granted=True,
        consent_granted_at_utc=now,
        samples=[
            EnrollmentSampleInput("q1", wav_bytes_from_float(np.zeros(32000, dtype=np.float32)), "s1", "p1"),
            EnrollmentSampleInput("q2", wav_bytes_from_float(synth_wave(duration_sec=0.4)), "s2", "p2"),
        ],
    )
    assert bad_samples.status == EnrollmentStatus.INSUFFICIENT_QUALITY_SAMPLES

    # Corrupt WAV raises explicit contract error rather than silent coercion
    with pytest.raises(AudioContractError):
        AudioDecoderAdapter().decode_bytes(b"NOT_A_RIFF_WAVE_PAYLOAD")

    # Stereo 48kHz 16-bit resamples cleanly during valid enrollment
    s1 = wav_bytes_from_float(synth_wave(sr=48000, duration_sec=1.6, freq_hz=185.0), sr=48000, channels=2)
    s2 = wav_bytes_from_float(synth_wave(sr=16000, duration_sec=1.6, freq_hz=190.0), sr=16000, channels=1)
    ok_res = wf.enroll(
        template_id=user_id,
        consent_granted=True,
        consent_granted_at_utc=now,
        samples=[
            EnrollmentSampleInput("v1", s1, "s1", "p1"),
            EnrollmentSampleInput("v2", s2, "s2", "p2"),
        ],
        now_utc=now,
    )
    assert ok_res.status == EnrollmentStatus.ENROLLED
    assert ok_res.template is not None
    mgr1.save_or_replace(ok_res.template)

    # Simulated process restart using fresh EncryptedTemplateStore pointing at same test vault
    store2 = EncryptedTemplateStore(vault_dir, key_provider)
    restored = store2.load_template(user_id)
    assert restored is not None
    assert len(restored.embedding_vector) == 192
    assert all(np.isfinite(restored.embedding_vector))

    # Replace enrollment
    rep_res = wf.enroll(
        template_id=user_id,
        consent_granted=True,
        consent_granted_at_utc=now,
        samples=[
            EnrollmentSampleInput("r1", wav_bytes_from_float(synth_wave(freq_hz=310.0)), "s3", "p3"),
            EnrollmentSampleInput("r2", wav_bytes_from_float(synth_wave(freq_hz=315.0)), "s4", "p4"),
        ],
        now_utc=now,
    )
    assert rep_res.status == EnrollmentStatus.ENROLLED and rep_res.template is not None
    VoiceProfileManager(store2).save_or_replace(rep_res.template)
    replaced = store2.load_template(user_id)
    assert replaced is not None and replaced.embedding_vector != restored.embedding_vector

    # Delete enrollment -> missing state
    deleted = store2.delete_template(user_id)
    assert deleted is True
    assert store2.load_template(user_id) is None
    onnx_embedder.release()


def test_p32_ecapa_aasist_edge_isolation_and_software_replay_harness(tmp_path: Path) -> None:
    """Sections 5, 6, 8: ONNX ECAPA/AASIST edge robustness, error isolation & synthetic transforms."""
    e = OnnxSpeakerEmbedder(ECAPA_ONNX)
    a = OnnxAntiSpoofDetector(AASIST_ONNX)

    w1 = synth_wave(freq_hz=185.0)
    w2 = synth_wave(freq_hz=350.0)
    out1 = e.extract_embedding(w1)
    out1b = e.extract_embedding(w1)
    out2 = e.extract_embedding(w2)
    assert out1.available and out1b.available and out2.available
    assert out1.embedding is not None and out1b.embedding is not None and out2.embedding is not None
    assert float(np.dot(out1.embedding, out1b.embedding)) > 0.99999
    assert float(np.dot(out1.embedding, out2.embedding)) < 0.80

    # Empty and NaN inputs fail cleanly without crashing
    assert not e.extract_embedding(np.array([], dtype=np.float32)).available
    assert not e.extract_embedding(np.array([np.nan] * 4000, dtype=np.float32)).available
    assert a.predict(np.array([], dtype=np.float32)).status == EventStatus.INSUFFICIENT_AUDIO

    # Missing / corrupt models return MODEL_UNAVAILABLE independently
    bad_onnx = tmp_path / "corrupt.onnx"
    bad_onnx.write_bytes(b"BROKEN_ONNX_HEADER")
    assert not OnnxSpeakerEmbedder(bad_onnx).extract_embedding(w1).available
    assert OnnxAntiSpoofDetector(bad_onnx).predict(w1).status == EventStatus.MODEL_UNAVAILABLE
    assert OnnxAntiSpoofDetector(tmp_path / "missing.onnx").predict(w1).status == EventStatus.MODEL_UNAVAILABLE

    e.release()
    a.release()

    # Software replay transforms check
    sw = run_software_replay_harness(REPO_ROOT)
    assert sw["label"] == "SYNTHETIC_SOFTWARE_WAVEFORM_TRANSFORM_NOT_PHYSICAL_REPLAY"
    assert sw["cases"]["repeated_identical"]["ecapa_cosine_vs_original"] >= 0.9999


def test_p32_dataset_audit_whisper_unavailable_arabic_and_fusion_invariance() -> None:
    """Sections 7, 10, 11, 12: Dataset availability, Arabic scam matrix, Whisper UNAVAILABLE & 6-permutation fusion."""
    ds = check_dataset_availability(REPO_ROOT)
    assert ds["status"] in ("BLOCKED_DATASET_UNAVAILABLE", "AVAILABLE")

    matrix = run_arabic_scam_matrix()
    assert matrix["total_cases"] >= 10
    assert matrix["false_positives"] == 0, f"Unexpected FPs: {matrix}"

    # Whisper unavailable when backend/transformers engine absent -> returns UNAVAILABLE safely
    gen = ChallengeGenerator()
    liveness = ChallengeLivenessService(challenge_generator=gen, asr_engine=None)
    ch = gen.issue("p32-sess", language="ar-eg")
    lres = liveness.evaluate(challenge_id=ch.challenge_id, waveform_mono_16khz=synth_wave())
    assert lres.status == EventStatus.UNAVAILABLE

    # 6-permutation order invariance across Audio, URL, and Platform/Overlay modalities + leak audit
    bus = AegisEventBus()
    alerts = AlertManager()
    bus.subscribe("alerts", lambda n: alerts.process_event(n.event))

    base_time = datetime(2026, 12, 3, 21, 0, 0, tzinfo=timezone.utc)
    audio_ev = SecurityEvent(
        event_id="p32-audio-1",
        event_type=EventType.AUDIO_ANTI_SPOOF,
        source_module="aasist_onnx",
        event_time_utc=base_time,
        ingest_time_utc=base_time,
        confidence=0.92,
        risk_score=0.91,
        model_version="aasist-onnx-v1",
        status=EventStatus.SPOOF_SUSPECTED,
        quality_status=QualityStatus.OK,
        evidence_reference="aasist-check",
        privacy_classification=PrivacyClassification.PUBLIC,
        correlation_id="p32-corr",
    )
    url_ev = SecurityEvent(
        event_id="p32-url-1",
        event_type=EventType.URL_INSPECTION,
        source_module="url_logreg",
        event_time_utc=base_time,
        ingest_time_utc=base_time,
        confidence=0.95,
        risk_score=0.88,
        model_version="aegis-url-logreg-v1",
        status=EventStatus.MALICIOUS,
        quality_status=QualityStatus.OK,
        evidence_reference="https://phishing.test.aegisx.invalid",
        privacy_classification=PrivacyClassification.PUBLIC,
        correlation_id="p32-corr",
    )
    overlay_ev = SecurityEvent(
        event_id="p32-overlay-1",
        event_type=EventType.PLATFORM_SECURITY,
        source_module="android_overlay_probe",
        event_time_utc=base_time,
        ingest_time_utc=base_time,
        confidence=0.85,
        risk_score=0.79,
        model_version="overlay-v1",
        status=EventStatus.SUSPICIOUS,
        quality_status=QualityStatus.OK,
        evidence_reference="obscured-touch",
        privacy_classification=PrivacyClassification.PUBLIC,
        correlation_id="p32-corr",
    )

    decisions = []
    for perm in permutations([audio_ev, url_ev, overlay_ev]):
        eng = BaselineFusionEngine()
        for ev in perm:
            eng.ingest(ev)
        dec = eng.evaluate("p32-corr")
        decisions.append((dec.risk_level, round(dec.aggregated_risk_score or 0.0, 6), dec.recommended_action))

    assert len(set(decisions)) == 1
    assert decisions[0][0] == RiskLevel.CRITICAL

    bus.publish(audio_ev)
    assert alerts.get_alert("p32-corr") is not None
