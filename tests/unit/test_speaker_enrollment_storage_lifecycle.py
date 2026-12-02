"""Unit tests for voice enrollment, encrypted storage, and profile lifecycle (AX-302 / AX-304 / AX-308 / AX-309)."""

from __future__ import annotations

from datetime import datetime, timezone
import io
from pathlib import Path
import wave

import numpy as np
import pytest
import torch

from ai_engine.audio.speaker_verification import (
    ECAPATDNN,
    EcapaTdnnEmbedder,
    EncryptedTemplateStore,
    EnrollmentPolicy,
    EnrollmentSampleInput,
    EnrollmentStatus,
    InMemoryKeyProvider,
    ModelProvenanceRecord,
    VoiceEnrollmentWorkflow,
    VoiceProfileManager,
    compute_file_sha256,
)


def _wav_bytes(freq_hz: float, duration_s: float = 1.2, amplitude: float = 0.35) -> bytes:
    sr = 16000
    t = np.linspace(0.0, duration_s, int(sr * duration_s), endpoint=False)
    sig = amplitude * (
        np.sin(2 * np.pi * freq_hz * t) + 0.25 * np.sin(2 * np.pi * (2 * freq_hz) * t)
    )
    pcm = (np.clip(sig, -0.95, 0.95) * 32767.0).astype("<i2")
    buf = io.BytesIO()
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sr)
        wf.writeframes(pcm.tobytes())
    return buf.getvalue()


def _make_embedder(tmp_path: Path) -> EcapaTdnnEmbedder:
    ckpt = tmp_path / "ecapa_enroll.pt"
    torch.manual_seed(99)
    model = ECAPATDNN(in_mels=80, channels=128, embedding_dim=192)
    torch.save(model.state_dict(), ckpt)
    sha = compute_file_sha256(ckpt)
    prov = ModelProvenanceRecord(
        model_id="aegis-ecapa-test",
        model_version="test-v1",
        expected_sha256=sha,
    )
    return EcapaTdnnEmbedder(checkpoint_path=ckpt, provenance=prov, channels=128)


@pytest.mark.unit
def test_enrollment_enforces_consent_quality_and_session_diversity(tmp_path: Path) -> None:
    embedder = _make_embedder(tmp_path)
    workflow = VoiceEnrollmentWorkflow(
        embedder=embedder,
        policy=EnrollmentPolicy(min_utterances=3, min_sessions=2, min_distinct_phrases=2),
    )
    now = datetime(2026, 11, 26, 10, 0, 0, tzinfo=timezone.utc)

    # 1. No consent
    no_consent = workflow.enroll(
        template_id="vp-user-1",
        consent_granted=False,
        consent_granted_at_utc=None,
        samples=[],
    )
    assert no_consent.status == EnrollmentStatus.CONSENT_REQUIRED

    # 2. Model unavailable blocks enrollment
    unavail_wf = VoiceEnrollmentWorkflow(embedder=EcapaTdnnEmbedder())
    unavail_res = unavail_wf.enroll(
        template_id="vp-user-1",
        consent_granted=True,
        consent_granted_at_utc=now,
        samples=[],
    )
    assert unavail_res.status == EnrollmentStatus.MODEL_UNAVAILABLE

    # 3. Low-quality samples rejected, leaving insufficient valid count
    silent_bytes = _wav_bytes(220.0, duration_s=1.2, amplitude=0.0)
    short_bytes = _wav_bytes(220.0, duration_s=0.6, amplitude=0.35)
    valid_bytes = _wav_bytes(220.0, duration_s=1.2, amplitude=0.35)

    partial = workflow.enroll(
        template_id="vp-user-1",
        consent_granted=True,
        consent_granted_at_utc=now,
        samples=[
            EnrollmentSampleInput("s1", silent_bytes, "sess-1", "p1"),
            EnrollmentSampleInput("s2", short_bytes, "sess-1", "p2"),
            EnrollmentSampleInput("s3", valid_bytes, "sess-2", "p3"),
        ],
    )
    assert partial.status == EnrollmentStatus.INSUFFICIENT_QUALITY_SAMPLES
    assert partial.accepted_sample_ids == ("s3",)
    assert len(partial.rejected_samples) == 2

    # 4. Single-session utterances fail session diversity requirement
    single_sess = workflow.enroll(
        template_id="vp-user-1",
        consent_granted=True,
        consent_granted_at_utc=now,
        samples=[
            EnrollmentSampleInput("v1", valid_bytes, "sess-1", "p1"),
            EnrollmentSampleInput("v2", _wav_bytes(240.0), "sess-1", "p2"),
            EnrollmentSampleInput("v3", _wav_bytes(260.0), "sess-1", "p3"),
        ],
    )
    assert single_sess.status == EnrollmentStatus.SESSION_DIVERSITY_REQUIRED

    # 5. Full valid multi-session enrollment succeeds
    enrolled = workflow.enroll(
        template_id="vp-user-1",
        consent_granted=True,
        consent_granted_at_utc=now,
        samples=[
            EnrollmentSampleInput("v1", valid_bytes, "sess-1", "p1"),
            EnrollmentSampleInput("v2", _wav_bytes(240.0), "sess-2", "p2"),
            EnrollmentSampleInput("v3", _wav_bytes(260.0), "sess-2", "p3"),
        ],
        now_utc=now,
    )
    assert enrolled.status == EnrollmentStatus.ENROLLED
    assert enrolled.template is not None
    assert enrolled.template.utterance_count == 3
    assert enrolled.template.session_count == 2
    assert enrolled.template.distinct_phrase_count == 3


@pytest.mark.unit
@pytest.mark.security
def test_encrypted_template_storage_re_enrollment_and_deletion(tmp_path: Path) -> None:
    embedder = _make_embedder(tmp_path)
    workflow = VoiceEnrollmentWorkflow(
        embedder=embedder,
        policy=EnrollmentPolicy(min_utterances=2, min_sessions=2, min_distinct_phrases=2),
    )
    now = datetime(2026, 11, 26, 10, 0, 0, tzinfo=timezone.utc)
    outcome = workflow.enroll(
        template_id="vp-user-sec",
        consent_granted=True,
        consent_granted_at_utc=now,
        samples=[
            EnrollmentSampleInput("a1", _wav_bytes(210.0), "s1", "p1"),
            EnrollmentSampleInput("a2", _wav_bytes(225.0), "s2", "p2"),
        ],
        now_utc=now,
    )
    assert outcome.template is not None

    key_provider = InMemoryKeyProvider()
    store = EncryptedTemplateStore(tmp_path / "vault", key_provider)
    manager = VoiceProfileManager(store)

    meta = manager.save_or_replace(outcome.template)
    assert meta.encrypted_at_rest is True

    enc_path = tmp_path / "vault" / "vp-user-sec.aegis_tpl.enc"
    raw_disk = enc_path.read_text(encoding="utf-8")
    assert "AES-256-GCM" in raw_disk
    assert "embedding_vector" not in raw_disk
    assert "utterance_count" not in raw_disk

    loaded = store.load_template("vp-user-sec")
    assert loaded == outcome.template

    # Re-enrollment replaces template atomically
    outcome2 = workflow.enroll(
        template_id="vp-user-sec",
        consent_granted=True,
        consent_granted_at_utc=now,
        samples=[
            EnrollmentSampleInput("b1", _wav_bytes(310.0), "s3", "p1"),
            EnrollmentSampleInput("b2", _wav_bytes(330.0), "s4", "p2"),
        ],
        now_utc=now,
    )
    assert outcome2.template is not None
    manager.save_or_replace(outcome2.template)
    reloaded = store.load_template("vp-user-sec")
    assert reloaded is not None and reloaded.embedding_vector != outcome.template.embedding_vector

    # Deletion wipes encrypted template AND encryption key
    assert manager.delete_profile("vp-user-sec") is True
    assert store.exists("vp-user-sec") is False
    assert key_provider.get_key("tplkey-vp-user-sec") is None
    assert manager.get_metadata("vp-user-sec") is None
