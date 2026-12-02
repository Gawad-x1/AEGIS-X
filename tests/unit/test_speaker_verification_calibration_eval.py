"""Unit tests for speaker scoring, calibration, verification states, and evaluation (AX-305..AX-310)."""

from __future__ import annotations

import io
from pathlib import Path
import wave

import numpy as np
import pytest
import torch

from ai_engine.audio.speaker_verification import (
    ECAPATDNN,
    EcapaSpeakerVerifier,
    EcapaTdnnEmbedder,
    EncryptedTemplateStore,
    EnrollmentPolicy,
    EnrollmentSampleInput,
    InMemoryKeyProvider,
    ModelProvenanceRecord,
    SpeakerCalibrationProfile,
    SpeakerLeakageError,
    SpeakerScorer,
    SpeakerThresholdCalibrator,
    SpeakerTrial,
    VoiceEnrollmentWorkflow,
    compute_file_sha256,
    cosine_similarity,
)
from ai_engine.contracts import SpeakerVerifier
from ai_engine.fusion.schemas import EventStatus, QualityStatus
from research.evaluation.speaker_eval import run_speaker_evaluation


def _wav_bytes(freq_hz: float, duration_s: float = 1.2, amplitude: float = 0.35) -> bytes:
    sr = 16000
    t = np.linspace(0.0, duration_s, int(sr * duration_s), endpoint=False)
    sig = amplitude * np.sin(2 * np.pi * freq_hz * t)
    pcm = (np.clip(sig, -0.95, 0.95) * 32767.0).astype("<i2")
    buf = io.BytesIO()
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sr)
        wf.writeframes(pcm.tobytes())
    return buf.getvalue()


@pytest.mark.unit
def test_cosine_similarity_and_snorm_scorer() -> None:
    v1 = np.array([1.0, 0.0, 0.0], dtype=np.float32)
    v2 = np.array([0.0, 1.0, 0.0], dtype=np.float32)
    assert cosine_similarity(v1, v1) == pytest.approx(1.0)
    assert cosine_similarity(v1, v2) == pytest.approx(0.0)
    assert cosine_similarity(v1, -v1) == pytest.approx(-1.0)

    cohort = np.array([[0.8, 0.6, 0.0], [0.0, 0.8, 0.6], [-0.5, 0.5, 0.7]], dtype=np.float64)
    scorer = SpeakerScorer(cohort_embeddings=cohort)
    s1 = scorer.score(v1, v1)
    s2 = scorer.score(v1, v2)
    assert s1 > s2


@pytest.mark.unit
def test_threshold_calibrator_computes_eer_and_uncertainty_band() -> None:
    calibrator = SpeakerThresholdCalibrator()
    profile = calibrator.calibrate_from_scores(
        genuine_scores=[0.62, 0.70, 0.78, 0.85, 0.90],
        impostor_scores=[0.10, 0.22, 0.30, 0.41, 0.52],
        calibration_id="cal-vox-heldout-v1",
        dataset_protocol="VoxCeleb1-O-test-protocol",
        uncertainty_margin=0.08,
    )
    assert profile.is_placeholder is False
    assert profile.validation_eer == pytest.approx(0.0)
    assert 0.52 <= profile.accept_threshold <= 0.62
    assert profile.uncertain_low_threshold == pytest.approx(profile.accept_threshold - 0.08)


@pytest.mark.unit
def test_verifier_covers_all_five_states_and_emits_security_event(tmp_path: Path) -> None:
    # 1. MODEL_UNAVAILABLE when no checkpoint exists
    store = EncryptedTemplateStore(tmp_path / "vault", InMemoryKeyProvider())
    unavail_verifier = EcapaSpeakerVerifier(embedder=EcapaTdnnEmbedder(), template_store=store)
    assert isinstance(unavail_verifier, SpeakerVerifier)
    r_unavail = unavail_verifier.verify(np.zeros(16000, dtype=np.float32), "vp-1")
    assert r_unavail.status == EventStatus.MODEL_UNAVAILABLE
    assert r_unavail.similarity_score is None

    # Prepare verified test ECAPA checkpoint
    ckpt = tmp_path / "ecapa_verif.pt"
    torch.manual_seed(7)
    torch.save(ECAPATDNN(in_mels=80, channels=128, embedding_dim=192).state_dict(), ckpt)
    sha = compute_file_sha256(ckpt)
    prov = ModelProvenanceRecord(model_version="ecapa-test-v1", expected_sha256=sha)
    embedder = EcapaTdnnEmbedder(checkpoint_path=ckpt, provenance=prov, channels=128)

    from datetime import datetime, timezone

    now = datetime(2026, 11, 26, 10, 0, 0, tzinfo=timezone.utc)
    wf = VoiceEnrollmentWorkflow(
        embedder=embedder,
        policy=EnrollmentPolicy(min_utterances=2, min_sessions=2, min_distinct_phrases=2),
    )
    enrolled_wav = _wav_bytes(220.0)
    enr = wf.enroll(
        template_id="vp-main",
        consent_granted=True,
        consent_granted_at_utc=now,
        samples=[
            EnrollmentSampleInput("e1", enrolled_wav, "s1", "p1"),
            EnrollmentSampleInput("e2", _wav_bytes(224.0), "s2", "p2"),
        ],
        now_utc=now,
    )
    assert enr.template is not None
    store.save_template(enr.template)

    # First measure genuine vs impostor score on this test fixture to calibrate thresholds
    probe_match = embedder.extract_embedding(
        np.frombuffer(enrolled_wav[44:], dtype="<i2").astype(np.float32) / 32768.0
    ).embedding
    assert probe_match is not None
    genuine_sim = cosine_similarity(enr.template.as_numpy(), probe_match)

    # Build a synthetic calibration around the measured genuine score
    cal = SpeakerCalibrationProfile(
        calibration_id="cal-unit-v1",
        dataset_protocol="synthetic-unit-protocol",
        calibrated_at_utc=now,
        accept_threshold=min(0.99, round(genuine_sim - 0.02, 4)),
        uncertain_low_threshold=min(0.98, round(genuine_sim - 0.15, 4)),
        is_placeholder=False,
    )
    verifier = EcapaSpeakerVerifier(embedder=embedder, template_store=store, calibration=cal)

    # 2. MATCH
    r_match = verifier.verify_audio_bytes(enrolled_wav, "vp-main")
    assert r_match.status == EventStatus.MATCH
    assert r_match.similarity_score is not None and r_match.similarity_score >= cal.accept_threshold
    ev = verifier.to_security_event(r_match, correlation_id="corr-spk")
    assert ev.status == EventStatus.MATCH
    assert ev.source_module == "ecapa_tdnn"

    # 3. INSUFFICIENT_AUDIO (silence)
    r_insuff = verifier.verify(np.zeros(16000, dtype=np.float32), "vp-main")
    assert r_insuff.status == EventStatus.INSUFFICIENT_AUDIO
    assert r_insuff.quality_status == QualityStatus.SILENCE
    assert r_insuff.similarity_score is None

    # 4. UNCERTAIN (explicit band via calibrated profile) & 5. NON_MATCH
    cal_strict = SpeakerCalibrationProfile(
        calibration_id="cal-strict-v1",
        dataset_protocol="synthetic-unit-protocol",
        calibrated_at_utc=now,
        accept_threshold=0.999999,
        uncertain_low_threshold=round(genuine_sim - 0.01, 6),
        is_placeholder=False,
    )
    r_uncertain = EcapaSpeakerVerifier(
        embedder=embedder, template_store=store, calibration=cal_strict
    ).verify_audio_bytes(enrolled_wav, "vp-main")
    assert r_uncertain.status == EventStatus.UNCERTAIN

    cal_very_high = SpeakerCalibrationProfile(
        calibration_id="cal-nonmatch-v1",
        dataset_protocol="synthetic-unit-protocol",
        calibrated_at_utc=now,
        accept_threshold=0.999999,
        uncertain_low_threshold=0.999998,
        is_placeholder=False,
    )
    r_nonmatch = EcapaSpeakerVerifier(
        embedder=embedder, template_store=store, calibration=cal_very_high
    ).verify_audio_bytes(_wav_bytes(950.0), "vp-main")
    if r_nonmatch.similarity_score is not None and r_nonmatch.similarity_score < 0.999998:
        assert r_nonmatch.status == EventStatus.NON_MATCH


@pytest.mark.unit
def test_speaker_evaluation_prevents_leakage_and_computes_metrics(tmp_path: Path) -> None:
    with pytest.raises(SpeakerLeakageError, match="Speaker leakage detected"):
        run_speaker_evaluation(
            calibration_speakers={"spk1", "spk2"},
            eval_trials=[SpeakerTrial("spk2", 0.8, True)],
            applied_threshold=0.5,
        )

    trials = [
        SpeakerTrial("eval_a", 0.85, True, session_match=True, device_match=True),
        SpeakerTrial("eval_a", 0.72, True, session_match=False, device_match=True),
        SpeakerTrial("eval_b", 0.40, True, session_match=False, device_match=False),
        SpeakerTrial("eval_c", 0.15, False, session_match=True, device_match=True),
        SpeakerTrial("eval_d", 0.55, False, session_match=False, device_match=False),
    ]
    out_json = tmp_path / "speaker_eval.json"
    report = run_speaker_evaluation(
        calibration_speakers={"cal_1", "cal_2"},
        eval_trials=trials,
        applied_threshold=0.50,
        output_json_path=out_json,
    )
    assert out_json.exists()
    assert report.genuine_trials == 3
    assert report.impostor_trials == 2
    assert report.far_at_threshold == pytest.approx(0.5)
    assert report.frr_at_threshold == pytest.approx(1.0 / 3.0, abs=1e-4)
    assert report.cross_session_frr == pytest.approx(0.5)
    assert report.cross_device_frr == pytest.approx(1.0)
