"""Comprehensive Phase 3 unit, ONNX, Arabic, and EventBus integration tests (Python)."""

from __future__ import annotations

from datetime import datetime, timezone
import io
from pathlib import Path
import struct
import wave

import numpy as np
import pytest
import torch

from ai_engine.audio.anti_spoofing.aasist import AASISTModel
from ai_engine.audio.anti_spoofing.detector import AasistSpoofDetector, AntiSpoofProvenance
from ai_engine.audio.anti_spoofing.replay_adapter import ExperimentalReplayAnalyzer
from ai_engine.audio.arabic import ArabicScamIndicatorAnalyzer, ScamIndicatorSeverity
from ai_engine.audio.liveness import (
    CallableAsrAdapter,
    ChallengeGenerator,
    ChallengeLivenessService,
    ChallengeMatcher,
)
from ai_engine.audio.onnx_runtime import OnnxAntiSpoofDetector, OnnxSpeakerEmbedder
from ai_engine.audio.preprocessing import (
    AudioContractError,
    AudioDecoderAdapter,
    AudioQualityAnalyzer,
    CanonicalAudioPreprocessor,
)
from ai_engine.audio.speaker_verification import (
    ECAPATDNN,
    EcapaSpeakerVerifier,
    EcapaTdnnEmbedder,
    EncryptedTemplateStore,
    EnrollmentPolicy,
    EnrollmentSampleInput,
    EnrollmentStatus,
    InMemoryKeyProvider,
    ModelProvenanceRecord,
    VoiceEnrollmentWorkflow,
    compute_file_sha256,
)
from ai_engine.audio.voice_security_engine import (
    VoiceImpersonationCategory,
    VoiceSecurityEngine,
)
from ai_engine.fusion import (
    AegisEventBus,
    AlertManager,
    AlertSeverity,
    BaselineFusionEngine,
    EventType,
    RiskLevel,
)
from ai_engine.fusion.schemas import EventStatus, QualityStatus


def _wav_bytes(
    *,
    sr: int = 16000,
    channels: int = 1,
    duration_sec: float = 1.6,
    freq_hz: float = 220.0,
    amp: float = 0.25,
    noise_std: float = 0.0,
    seed: int = 7,
) -> bytes:
    rng = np.random.default_rng(seed)
    n = int(sr * duration_sec)
    t = np.linspace(0.0, duration_sec, n, endpoint=False)
    sig = amp * np.sin(2.0 * np.pi * freq_hz * t)
    if noise_std > 0.0:
        sig = sig + rng.normal(0.0, noise_std, size=n)
    sig = np.clip(sig, -1.0, 1.0)
    pcm = (sig * 32767.0).astype("<i2")
    if channels == 2:
        pcm = np.column_stack([pcm, pcm]).reshape(-1)
    buf = io.BytesIO()
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(channels)
        wf.setsampwidth(2)
        wf.setframerate(sr)
        wf.writeframes(pcm.tobytes())
    return buf.getvalue()


def test_preprocessing_and_quality_edge_cases() -> None:
    decoder = AudioDecoderAdapter()
    pre = CanonicalAudioPreprocessor()
    qual = AudioQualityAnalyzer()

    # Valid stereo 44.1kHz -> downmixed & resampled to 16kHz mono float32
    stereo_44k = _wav_bytes(sr=44100, channels=2, duration_sec=2.0, amp=0.3)
    canon = pre.preprocess(decoder.decode_bytes(stereo_44k))
    assert canon.sample_rate_hz == 16000
    assert canon.channels == 1
    assert canon.waveform.dtype == torch.float32
    rep = qual.analyze(canon)
    assert rep.quality_status == QualityStatus.OK
    assert rep.silence_ratio < 0.05
    q_ev = qual.to_security_event(rep, correlation_id="corr-q1")
    assert q_ev.event_type == EventType.AUDIO_QUALITY
    assert q_ev.status == EventStatus.AVAILABLE

    # Empty, corrupt, and unsupported format bytes raise AudioContractError safely
    for bad in (b"", b"NOT_A_WAV_HEADER", b"\xff\xfb\x90\x00" * 16):
        with pytest.raises(AudioContractError):
            decoder.decode_bytes(bad)

    # Silence, clipping, and too-short quality reporting
    silent = pre.preprocess(decoder.decode_bytes(_wav_bytes(amp=0.0)))
    rep_sil = qual.analyze(silent)
    assert rep_sil.quality_status == QualityStatus.SILENCE
    assert rep_sil.silence_ratio >= 0.99

    clipped = pre.preprocess(decoder.decode_bytes(_wav_bytes(amp=1.0)))
    assert qual.analyze(clipped).quality_status == QualityStatus.CLIPPING

    short = pre.preprocess(decoder.decode_bytes(_wav_bytes(duration_sec=0.4), enforce_duration_bounds=False))
    rep_short = qual.analyze(short)
    assert rep_short.quality_status == QualityStatus.TOO_SHORT
    assert rep_short.insufficient_quality_reasons


def test_speaker_states_antispoof_invalid_output_and_onnx_models(tmp_path: Path) -> None:
    torch.manual_seed(11)
    ecapa_ckpt = tmp_path / "ecapa.pt"
    torch.save(ECAPATDNN(in_mels=80, channels=128, embedding_dim=192).state_dict(), ecapa_ckpt)
    embedder = EcapaTdnnEmbedder(
        checkpoint_path=ecapa_ckpt,
        provenance=ModelProvenanceRecord(
            model_version="ecapa-p3-v1",
            expected_sha256=compute_file_sha256(ecapa_ckpt),
        ),
        channels=128,
    )
    store = EncryptedTemplateStore(tmp_path / "vault", InMemoryKeyProvider())
    verifier = EcapaSpeakerVerifier(embedder=embedder, template_store=store)

    # Missing enrollment -> UNCERTAIN + ENROLLMENT_REQUIRED
    w_ok = _wav_bytes(duration_sec=2.0)
    res_unrec = verifier.verify_audio_bytes(w_ok, "nonexistent-tpl")
    assert res_unrec.speaker_state == "ENROLLMENT_REQUIRED"
    assert verifier.to_security_event(res_unrec).attributes["speaker_state"] == "ENROLLMENT_REQUIRED"

    # Model unavailable
    unavail_verifier = EcapaSpeakerVerifier(embedder=EcapaTdnnEmbedder(), template_store=store)
    assert unavail_verifier.verify_audio_bytes(w_ok, "nonexistent-tpl").speaker_state == "MODEL_UNAVAILABLE"

    # Consent-denied enrollment rejected
    wf = VoiceEnrollmentWorkflow(
        embedder=embedder,
        policy=EnrollmentPolicy(min_utterances=1, min_sessions=1, min_distinct_phrases=1),
    )
    denied = wf.enroll(
        template_id="vp-p3",
        consent_granted=False,
        consent_granted_at_utc=None,
        samples=[EnrollmentSampleInput("s1", w_ok, "sess1", "p1")],
    )
    assert denied.status == EnrollmentStatus.CONSENT_REQUIRED

    # Invalid AASIST model output (NaN logits) -> graceful UNCERTAIN
    aasist_kwargs = {"sinc_channels": 16, "encoder_channels": (8, 16, 16), "graph_dim": 16}
    aasist_ckpt = tmp_path / "aasist.pt"
    torch.save(AASISTModel(**aasist_kwargs).state_dict(), aasist_ckpt)
    det = AasistSpoofDetector(
        checkpoint_path=aasist_ckpt,
        provenance=AntiSpoofProvenance(expected_sha256=compute_file_sha256(aasist_ckpt)),
        model_kwargs=aasist_kwargs,
    )
    assert det._model is not None

    class _NanModel(torch.nn.Module):
        def forward(self, x: torch.Tensor) -> torch.Tensor:
            return torch.full((x.shape[0], 2), float("nan"))

    det._model = _NanModel()  # type: ignore[assignment]
    nan_res = det.predict_audio_bytes(w_ok)
    assert nan_res.status == EventStatus.UNCERTAIN
    assert "INVALID_MODEL_OUTPUT" in nan_res.quality_warnings

    # Experimental replay telemetry stays strictly UNVALIDATED_EXPERIMENTAL
    replay_res = ExperimentalReplayAnalyzer().analyze(
        np.sin(2 * np.pi * 220 * np.linspace(0, 1.5, 24000)).astype(np.float32)
    )
    assert replay_res.status == EventStatus.UNCERTAIN
    assert replay_res.validation_status == "UNVALIDATED_EXPERIMENTAL"

    # Real exported ONNX Runtime audio models on disk (skip cleanly only if absent)
    root = Path(__file__).resolve().parents[2]
    ecapa_onnx = root / "models" / "ecapa_tdnn" / "ecapa_tdnn.onnx"
    aasist_onnx = root / "models" / "aasist" / "aasist.onnx"
    if ecapa_onnx.exists() and aasist_onnx.exists():
        sample = np.sin(2 * np.pi * 220 * np.linspace(0, 2.0, 32000)).astype(np.float32) * 0.25
        emb_out = OnnxSpeakerEmbedder(ecapa_onnx).extract_embedding(sample)
        assert emb_out.available and emb_out.embedding is not None and emb_out.embedding.shape[0] == 192
        spoof_out = OnnxAntiSpoofDetector(aasist_onnx).predict(sample)
        assert spoof_out.spoof_score is not None and 0.0 <= spoof_out.spoof_score <= 1.0


def test_egyptian_arabic_challenges_scam_indicators_and_privacy() -> None:
    gen = ChallengeGenerator()
    chg = gen.issue("sess-eg", language="ar-eg")
    assert chg.language == "ar-eg"
    assert len(chg.phrase.split()) >= 3

    matcher = ChallengeMatcher()
    # Egyptian spoken consonant shift (ث->ت, ذ->د, digits) still passes phrase matching
    m_res = matcher.match(
        expected_phrase="ثلاثة ذهب قمر أمان",
        observed_transcript="تلاته دهب قمر امان",
        asr_confidence=0.88,
    )
    assert m_res.status == EventStatus.PASSED

    scam = ArabicScamIndicatorAnalyzer()
    # Ordinary mentions MUST NOT false-positive as fraud
    for safe_txt in (
        "أنا رايح البنك أسحب فلوس النهارده",
        "محتاج أفهم يعني إيه OTP لحماية حسابي",
        "I went to the bank earlier",
    ):
        r_safe = scam.analyze(safe_txt)
        assert r_safe.severity == ScamIndicatorSeverity.NONE
        assert r_safe.risk_score == 0.0

    # Context-aware Egyptian Arabic + mixed scam text triggers HIGH_INDICATOR and redacts numbers
    r_scam = scam.analyze(
        "معاك خدمة عملاء البنك حسابك هيتقفل ابعتلي كود التفعيل 482910 وحول فلوس انستاباي حالا ونزل AnyDesk"
    )
    assert r_scam.severity == ScamIndicatorSeverity.HIGH_INDICATOR
    assert r_scam.status == EventStatus.SUSPICIOUS
    assert r_scam.risk_score >= 0.65
    ev = scam.to_security_event(r_scam, correlation_id="corr-scam-eg")
    assert ev.attributes["sub_event"] == "SCAM_LANGUAGE_INDICATOR"
    assert "482910" not in ev.evidence_reference
    assert "482910" not in str(ev.attributes)


def test_voice_security_engine_eventbus_isolation_and_sequence_independent_fusion(tmp_path: Path) -> None:
    torch.manual_seed(99)
    ecapa_ckpt = tmp_path / "ecapa.pt"
    torch.save(ECAPATDNN(in_mels=80, channels=128, embedding_dim=192).state_dict(), ecapa_ckpt)
    embedder = EcapaTdnnEmbedder(
        checkpoint_path=ecapa_ckpt,
        provenance=ModelProvenanceRecord(
            model_version="ecapa-p3-v1",
            expected_sha256=compute_file_sha256(ecapa_ckpt),
        ),
        channels=128,
    )
    store = EncryptedTemplateStore(tmp_path / "vault", InMemoryKeyProvider())
    wf = VoiceEnrollmentWorkflow(
        embedder=embedder,
        policy=EnrollmentPolicy(min_utterances=1, min_sessions=1, min_distinct_phrases=1),
    )
    wav_ok = _wav_bytes(duration_sec=2.0, freq_hz=220.0)
    bus = AegisEventBus()
    alerts = AlertManager()
    fusion = BaselineFusionEngine()

    bus.subscribe("fusion", lambda n: fusion.ingest(n.event))
    bus.subscribe("alerts", lambda n: alerts.process_event(n.event))
    bus.subscribe("broken", lambda _n: (_ for _ in ()).throw(RuntimeError("Isolated bus error")))

    verifier = EcapaSpeakerVerifier(embedder=embedder, template_store=store)
    # Intentionally keep AASIST unavailable (no checkpoint) -> ECAPA + Scam STILL work!
    spoof_unavail = AasistSpoofDetector()
    liveness = ChallengeLivenessService(
        asr_engine=CallableAsrAdapter(
            transcribe_fn=lambda _w, _lang: (
                "حسابك هيتقفل ابعتلي كود التفعيل فورا ونزل برنامج AnyDesk",
                0.91,
            ),
            model_version="mock-asr-ar-eg",
            supported_languages=("en", "ar", "ar-eg"),
        )
    )
    engine = VoiceSecurityEngine(
        speaker_verifier=verifier,
        spoof_detector=spoof_unavail,
        event_bus=bus,
        liveness_service=liveness,
    )

    # Consented enrollment publishes VOICE_ENROLLMENT
    enr_out, enr_pub = engine.enroll_and_publish(
        workflow=wf,
        template_id="vp-p3-user",
        consent_granted=True,
        consent_granted_at_utc=datetime.now(timezone.utc),
        samples=[EnrollmentSampleInput("e1", wav_ok, "s1", "p1")],
    )
    assert enr_out.status == EnrollmentStatus.ENROLLED and enr_out.template is not None
    store.save_template(enr_out.template)
    assert enr_pub is not None and enr_pub.accepted and enr_pub.had_subscriber_failure

    # Assess audio -> AASIST unavailable NEVER blocks ECAPA or Arabic Scam Alert
    assessment = engine.analyze_audio_bytes(
        wav_ok,
        enrolled_template_id="vp-p3-user",
        expected_language="ar-eg",
        financial_action=True,
        correlation_id="corr-p3-voice-url",
    )
    assert assessment.speaker_result.status == EventStatus.MATCH
    assert assessment.spoof_result.status == EventStatus.MODEL_UNAVAILABLE
    assert assessment.assessment_category == VoiceImpersonationCategory.SUSPICIOUS_CONVERSATIONAL_LANGUAGE
    assert len(assessment.published_events) == 4  # AUDIO_QUALITY, SPEAKER, SPOOF, SCAM_LANG
    assert alerts.get_alert("corr-p3-voice-url") is not None
    assert AlertSeverity.from_risk_level(alerts.get_alert("corr-p3-voice-url").risk_level) in {
        AlertSeverity.MEDIUM,
        AlertSeverity.HIGH,
    }

    # Sequence independence: URL arrives AFTER Audio in same correlationId
    from ai_engine.fusion.schemas import PrivacyClassification, SecurityEvent

    url_ev = SecurityEvent(
        event_id="url-after-audio",
        event_type=EventType.URL_INSPECTION,
        source_module="mobile_url_classifier",
        event_time_utc=datetime.now(timezone.utc),
        ingest_time_utc=datetime.now(timezone.utc),
        confidence=0.95,
        risk_score=0.95,
        model_version="url-1",
        status=EventStatus.MALICIOUS,
        quality_status=QualityStatus.NOT_APPLICABLE,
        evidence_reference="https://phishing.example.invalid/login",
        privacy_classification=PrivacyClassification.PSEUDONYMIZED_RISK,
        correlation_id="corr-p3-voice-url",
    )
    bus.publish(url_ev)
    dec_audio_first = fusion.evaluate("corr-p3-voice-url")
    assert dec_audio_first.risk_level in {RiskLevel.MEDIUM, RiskLevel.HIGH, RiskLevel.CRITICAL}
    assert alerts.get_alert("corr-p3-voice-url").risk_level == RiskLevel.CRITICAL

    # Verify reverse arrival order (URL -> Audio) yields identical decision_id & score
    rev_fusion = BaselineFusionEngine()
    rev_fusion.ingest(url_ev)
    for ev in assessment.published_events:
        rev_fusion.ingest(ev)
    dec_url_first = rev_fusion.evaluate("corr-p3-voice-url")
    assert dec_url_first.decision_id == dec_audio_first.decision_id
    assert dec_url_first.aggregated_risk_score == dec_audio_first.aggregated_risk_score
