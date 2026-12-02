"""Regression tests for canonical preprocessing and quality analysis (AX-203 / AX-204 / AX-206)."""

from __future__ import annotations

import hashlib
import io
from pathlib import Path
import wave

import numpy as np
import pytest
import torch

from ai_engine.audio.preprocessing import (
    AudioDecoderAdapter,
    AudioInputContract,
    AudioQualityAnalyzer,
    CanonicalAudioPreprocessor,
    PreprocessingConfig,
    QualityThresholds,
)
from ai_engine.contracts import AudioQualityReport
from ai_engine.fusion.schemas import QualityStatus

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "audio"


@pytest.mark.unit
def test_canonical_preprocessing_reproducibility_and_metadata_preservation() -> None:
    decoder = AudioDecoderAdapter()
    preprocessor = CanonicalAudioPreprocessor(
        PreprocessingConfig(target_sample_rate_hz=16000, target_channels=1)
    )

    decoded_stereo = decoder.decode_file(FIXTURES / "stereo_48k_24bit.wav")
    canon_a = preprocessor.preprocess(decoded_stereo)
    canon_b = preprocessor.preprocess(decoded_stereo)

    assert canon_a.waveform.dtype == torch.float32
    assert canon_a.sample_rate_hz == 16000
    assert canon_a.channels == 1
    assert canon_a.waveform.shape == (1, 19200)
    assert canon_a.original_metadata["original_sample_rate_hz"] == 48000
    assert canon_a.original_metadata["original_channels"] == 2
    assert canon_a.original_metadata["silent_padding_applied"] is False
    assert "downmixed_2ch_to_mono_mean" in canon_a.operations_applied
    assert "resampled_48000_to_16000_scipy_polyphase" in canon_a.operations_applied

    hash_a = hashlib.sha256(canon_a.waveform.numpy().tobytes()).hexdigest()
    hash_b = hashlib.sha256(canon_b.waveform.numpy().tobytes()).hexdigest()
    assert hash_a == hash_b


@pytest.mark.unit
def test_preprocessing_no_op_when_already_canonical_and_torchaudio_sinc_option() -> None:
    decoder = AudioDecoderAdapter()
    decoded_mono = decoder.decode_file(FIXTURES / "clean_16k_mono_s16.wav")

    noop_pre = CanonicalAudioPreprocessor(
        PreprocessingConfig(
            target_sample_rate_hz=16000,
            target_channels=1,
            dc_offset_removal=False,
        )
    )
    canon_noop = noop_pre.preprocess(decoded_mono)
    assert canon_noop.operations_applied == ("no_op_already_canonical",)
    assert canon_noop.num_frames == 24000  # zero silent padding

    sinc_pre = CanonicalAudioPreprocessor(
        PreprocessingConfig(
            target_sample_rate_hz=16000,
            target_channels=1,
            resampler="torchaudio_sinc",
        )
    )
    decoded_stereo = decoder.decode_file(FIXTURES / "stereo_48k_24bit.wav")
    canon_sinc = sinc_pre.preprocess(decoded_stereo)
    assert canon_sinc.waveform.shape[0] == 1
    assert "resampled_48000_to_16000_torchaudio_sinc" in canon_sinc.operations_applied


@pytest.mark.unit
def test_quality_analyzer_detects_ok_silence_clipping_too_short_and_low_snr() -> None:
    decoder = AudioDecoderAdapter(AudioInputContract(min_duration_seconds=0.5))
    preprocessor = CanonicalAudioPreprocessor()
    analyzer = AudioQualityAnalyzer(QualityThresholds(min_duration_seconds=1.0, min_snr_db=10.0))

    # 1. Clean OK fixture
    clean_report = analyzer.analyze(
        preprocessor.preprocess(decoder.decode_file(FIXTURES / "clean_16k_mono_s16.wav"))
    )
    assert isinstance(clean_report, AudioQualityReport)
    assert clean_report.quality_status == QualityStatus.OK
    assert clean_report.warnings == ()

    # 2. Silence fixture
    silent_report = analyzer.analyze(
        preprocessor.preprocess(decoder.decode_file(FIXTURES / "silent_16k_mono.wav"))
    )
    assert silent_report.quality_status == QualityStatus.SILENCE
    assert silent_report.snr_db is None

    # 3. Clipping fixture
    clipped_report = analyzer.analyze(
        preprocessor.preprocess(decoder.decode_file(FIXTURES / "clipped_16k_mono.wav"))
    )
    assert clipped_report.quality_status == QualityStatus.CLIPPING
    assert clipped_report.clipping_ratio > 0.01

    # 4. Too-short recording (0.6s < 1.0s threshold)
    short_buf = io.BytesIO()
    sr = 16000
    t = np.linspace(0, 0.6, int(sr * 0.6), endpoint=False)
    with wave.open(short_buf, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sr)
        wf.writeframes((0.3 * np.sin(2 * np.pi * 220 * t) * 32767).astype("<i2").tobytes())
    short_report = analyzer.analyze(preprocessor.preprocess(decoder.decode_bytes(short_buf.getvalue())))
    assert short_report.quality_status == QualityStatus.TOO_SHORT

    # 5. Low SNR (continuous broadband white noise burying weak tone)
    rng = np.random.default_rng(7)
    noisy = (0.05 * rng.normal(0.0, 1.0, size=sr * 2)).astype(np.float32)
    noisy_buf = io.BytesIO()
    with wave.open(noisy_buf, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sr)
        wf.writeframes((np.clip(noisy, -0.9, 0.9) * 32767).astype("<i2").tobytes())
    noisy_report = analyzer.analyze(preprocessor.preprocess(decoder.decode_bytes(noisy_buf.getvalue())))
    assert noisy_report.quality_status == QualityStatus.LOW_SNR
    assert noisy_report.snr_db is not None and noisy_report.snr_db < 10.0

    # Ensure AudioQualityReport does not fabricate identity or spoof scores
    assert not hasattr(clean_report, "similarity_score")
    assert not hasattr(clean_report, "spoof_score")
