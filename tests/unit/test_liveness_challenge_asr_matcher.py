"""Unit tests for challenge generator, ASR adapter, bilingual matcher, and liveness service (AX-501..AX-504)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import numpy as np
import pytest

from ai_engine.audio.liveness import (
    LIVENESS_LIMITATIONS_NOTE,
    CallableAsrAdapter,
    ChallengeGenerator,
    ChallengeLivenessService,
    ChallengeMatchConfig,
    ChallengeMatcher,
    ChallengePolicy,
    ChallengeStatus,
    UnavailableAsrEngine,
    normalize_challenge_text,
)
from ai_engine.fusion.schemas import EventStatus, EventType


def _clean_tone(duration_s: float = 1.2) -> np.ndarray:
    sr = 16000
    t = np.linspace(0.0, duration_s, int(sr * duration_s), endpoint=False)
    return (0.3 * np.sin(2 * np.pi * 240 * t)).astype(np.float32)


@pytest.mark.unit
def test_challenge_generator_prevents_reuse_enforces_expiry_and_attempts() -> None:
    gen = ChallengeGenerator(ChallengePolicy(word_count=4, ttl_seconds=30.0, max_attempts=2))
    t0 = datetime(2026, 11, 26, 10, 0, 0, tzinfo=timezone.utc)

    issued_phrases = set()
    for i in range(25):
        rec = gen.issue("sess-1", language="en", now_utc=t0 + timedelta(seconds=i))
        assert rec.phrase not in issued_phrases
        issued_phrases.add(rec.phrase)

    ar_rec = gen.issue("sess-ar", language="ar", now_utc=t0)
    assert len(ar_rec.phrase.split()) == 4

    # Exhaustion after max_attempts failed attempts
    r1 = gen.record_attempt(ar_rec.challenge_id, passed=False, now_utc=t0 + timedelta(seconds=5))
    assert r1.status == ChallengeStatus.ACTIVE
    r2 = gen.record_attempt(ar_rec.challenge_id, passed=False, now_utc=t0 + timedelta(seconds=10))
    assert r2.status == ChallengeStatus.EXHAUSTED

    # Expiry after TTL
    exp_rec = gen.issue("sess-exp", language="en", now_utc=t0)
    fetched = gen.get(exp_rec.challenge_id, now_utc=t0 + timedelta(seconds=31))
    assert fetched is not None and fetched.status == ChallengeStatus.EXPIRED


@pytest.mark.unit
def test_bilingual_challenge_matcher_normalization_and_edge_cases() -> None:
    # Arabic diacritics, alef forms, alef maksura, teh marbuta, and Arabic-Indic digits
    assert normalize_challenge_text("أَمانُ المَرْسَى الهادِئَة ١٢٣") == normalize_challenge_text(
        "امان المرسي الهادئه 123"
    )

    matcher = ChallengeMatcher(
        ChallengeMatchConfig(
            pass_similarity_threshold=0.85,
            uncertain_similarity_threshold=0.50,
            min_asr_confidence=0.60,
        )
    )

    # Exact match with sufficient confidence
    exact = matcher.match(
        expected_phrase="amber bridge canyon delta",
        observed_transcript="Amber, bridge canyon delta!",
        asr_confidence=0.92,
    )
    assert exact.status == EventStatus.PASSED
    assert exact.token_similarity == pytest.approx(1.0)

    # Partial match -> UNCERTAIN
    partial = matcher.match(
        expected_phrase="amber bridge canyon delta",
        observed_transcript="amber bridge mountain delta",
        asr_confidence=0.88,
    )
    assert partial.status == EventStatus.UNCERTAIN

    # Mismatch -> FAILED
    mismatch = matcher.match(
        expected_phrase="amber bridge canyon delta",
        observed_transcript="zebra rocket ocean forest",
        asr_confidence=0.90,
    )
    assert mismatch.status == EventStatus.FAILED

    # Low ASR confidence -> UNCERTAIN even if text matches
    low_conf = matcher.match(
        expected_phrase="amber bridge canyon delta",
        observed_transcript="amber bridge canyon delta",
        asr_confidence=0.35,
    )
    assert low_conf.status == EventStatus.UNCERTAIN


@pytest.mark.unit
def test_liveness_service_gates_quality_and_asr_availability() -> None:
    t0 = datetime(2026, 11, 26, 10, 0, 0, tzinfo=timezone.utc)
    tone = _clean_tone()

    # 1. Unavailable ASR never returns PASSED
    svc_unavail = ChallengeLivenessService(asr_engine=UnavailableAsrEngine())
    chg1 = svc_unavail.challenges.issue("s1", language="en", now_utc=t0)
    res_unavail = svc_unavail.evaluate(
        challenge_id=chg1.challenge_id, waveform_mono_16khz=tone, now_utc=t0
    )
    assert res_unavail.status == EventStatus.UNAVAILABLE
    assert res_unavail.limitations_note == LIVENESS_LIMITATIONS_NOTE

    # 2. Bad audio quality (silence) never returns PASSED even if ASR is wired
    asr = CallableAsrAdapter(
        transcribe_fn=lambda wav, lang: (chg2_phrase, 0.95),
        model_version="whisper-test-v1",
    )
    svc = ChallengeLivenessService(asr_engine=asr)
    chg2 = svc.challenges.issue("s2", language="en", now_utc=t0)
    chg2_phrase = chg2.phrase

    res_silence = svc.evaluate(
        challenge_id=chg2.challenge_id,
        waveform_mono_16khz=np.zeros(16000, dtype=np.float32),
        now_utc=t0,
    )
    assert res_silence.status == EventStatus.UNCERTAIN

    # 3. Clean speech + matching phrase -> PASSED, then single-use blocks replay
    res_pass = svc.evaluate(
        challenge_id=chg2.challenge_id,
        waveform_mono_16khz=tone,
        now_utc=t0 + timedelta(seconds=2),
    )
    assert res_pass.status == EventStatus.PASSED
    ev = svc.to_security_event(res_pass, correlation_id="corr-live")
    assert ev.event_type == EventType.CHALLENGE_LIVENESS
    assert chg2_phrase not in ev.evidence_reference

    res_replay = svc.evaluate(
        challenge_id=chg2.challenge_id,
        waveform_mono_16khz=tone,
        now_utc=t0 + timedelta(seconds=3),
    )
    assert res_replay.status == EventStatus.FAILED
