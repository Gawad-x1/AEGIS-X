"""Cross-modal end-to-end scenario tests (AX-1003): voice-first, URL-first, and incomplete attacks."""

from __future__ import annotations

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
from ai_engine.fusion import BaselineFusionEngine, RiskLevel, SlidingWindowStore
from ai_engine.url import LocalThreatFeedAdapter, CompositeThreatIntel, SmartURLInspector


def _wav_bytes(freq_hz: float = 220.0) -> bytes:
    sr = 16000
    t = np.linspace(0.0, 1.2, int(sr * 1.2), endpoint=False)
    sig = 0.3 * np.sin(2 * np.pi * freq_hz * t)
    pcm = (np.clip(sig, -0.95, 0.95) * 32767.0).astype("<i2")
    buf = io.BytesIO()
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sr)
        wf.writeframes(pcm.tobytes())
    return buf.getvalue()


@pytest.mark.integration
def test_e2e_cross_modal_voice_first_url_first_and_incomplete_scenarios(tmp_path: Path) -> None:
    torch.manual_seed(77)
    ecapa_ckpt = tmp_path / "ecapa.pt"
    torch.save(ECAPATDNN(in_mels=80, channels=128, embedding_dim=192).state_dict(), ecapa_ckpt)
    ecapa_sha = compute_file_sha256(ecapa_ckpt)
    embedder = EcapaTdnnEmbedder(
        checkpoint_path=ecapa_ckpt,
        provenance=ModelProvenanceRecord(model_version="ecapa-qa-v1", expected_sha256=ecapa_sha),
        channels=128,
    )

    aasist_kwargs = {"sinc_channels": 16, "encoder_channels": (8, 16, 16), "graph_dim": 16}
    aasist_ckpt = tmp_path / "aasist.pt"
    torch.save(AASISTModel(**aasist_kwargs).state_dict(), aasist_ckpt)
    aasist_sha = compute_file_sha256(aasist_ckpt)
    spoof_det = AasistSpoofDetector(
        checkpoint_path=aasist_ckpt,
        provenance=AntiSpoofProvenance(model_version="aasist-qa-v1", expected_sha256=aasist_sha),
        model_kwargs=aasist_kwargs,
    )

    store = EncryptedTemplateStore(tmp_path / "vault", InMemoryKeyProvider())
    now = datetime(2026, 11, 26, 10, 0, 0, tzinfo=timezone.utc)
    wav_bytes = _wav_bytes()
    enr = VoiceEnrollmentWorkflow(
        embedder=embedder,
        policy=EnrollmentPolicy(min_utterances=2, min_sessions=2, min_distinct_phrases=2),
    ).enroll(
        template_id="vp-qa",
        consent_granted=True,
        consent_granted_at_utc=now,
        samples=[
            EnrollmentSampleInput("e1", wav_bytes, "s1", "p1"),
            EnrollmentSampleInput("e2", _wav_bytes(230.0), "s2", "p2"),
        ],
        now_utc=now,
    )
    assert enr.template is not None
    store.save_template(enr.template)

    verifier = EcapaSpeakerVerifier(embedder=embedder, template_store=store)
    liveness = ChallengeLivenessService(
        asr_engine=CallableAsrAdapter(
            transcribe_fn=lambda wav, lang: ("wrong words here", 0.90),
            model_version="qa-asr-v1",
        )
    )
    chg = liveness.challenges.issue("sess-qa", language="en", now_utc=now)

    canonical = CanonicalAudioPreprocessor().preprocess(AudioDecoderAdapter().decode_bytes(wav_bytes))
    arr = canonical.waveform.squeeze(0).detach().cpu().numpy()

    spk_ev = verifier.to_security_event(
        verifier.verify(arr, "vp-qa"),
        correlation_id="corr-qa",
        event_time_utc=now,
    )
    spoof_ev = spoof_det.to_security_event(
        spoof_det.predict(arr),
        correlation_id="corr-qa",
        event_time_utc=now + timedelta(seconds=2),
    )
    live_ev = liveness.to_security_event(
        liveness.evaluate(challenge_id=chg.challenge_id, waveform_mono_16khz=arr, now_utc=now + timedelta(seconds=4)),
        correlation_id="corr-qa",
        event_time_utc=now + timedelta(seconds=4),
    )

    url_inspector = SmartURLInspector(
        threat_intel=CompositeThreatIntel(
            [LocalThreatFeedAdapter(source_name="qa_feed", malicious_domains={"phish-qa.example"})]
        )
    )
    url_ev = url_inspector.to_security_event(
        url_inspector.inspect("https://phish-qa.example/login.apk"),
        correlation_id="corr-qa",
        event_time_utc=now + timedelta(seconds=10),
    )

    # Order 1: Voice -> Liveness -> URL
    eng_voice_first = BaselineFusionEngine(window_store=SlidingWindowStore(window_seconds=300.0))
    for ev in (spk_ev, spoof_ev, live_ev, url_ev):
        eng_voice_first.ingest(ev)
    dec_vf = eng_voice_first.evaluate("corr-qa", reference_time_utc=now + timedelta(seconds=10))

    # Order 2: URL -> Liveness -> Voice
    eng_url_first = BaselineFusionEngine(window_store=SlidingWindowStore(window_seconds=300.0))
    for ev in (url_ev, live_ev, spoof_ev, spk_ev):
        eng_url_first.ingest(ev)
    dec_uf = eng_url_first.evaluate("corr-qa", reference_time_utc=now + timedelta(seconds=10))

    assert dec_vf.risk_level == dec_uf.risk_level
    assert dec_vf.aggregated_risk_score == dec_uf.aggregated_risk_score

    # Incomplete modality scenario (only URL present)
    eng_incomplete = BaselineFusionEngine()
    eng_incomplete.ingest(url_ev)
    dec_inc = eng_incomplete.evaluate("corr-qa", reference_time_utc=now + timedelta(seconds=10))
    assert dec_inc.risk_level in {RiskLevel.HIGH, RiskLevel.CRITICAL}
    assert any("MISSING_MODALITY:AUDIO_ANTI_SPOOF" in u for u in dec_inc.uncertainties)
