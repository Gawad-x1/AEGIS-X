"""Unit tests for audio input contract and decoder adapter (AX-201 / AX-202)."""

from __future__ import annotations

import io
from pathlib import Path
import wave

import numpy as np
import pytest
from scipy.io import wavfile

from ai_engine.audio.preprocessing import (
    AudioContractError,
    AudioDecoderAdapter,
    AudioErrorCode,
    AudioFormat,
    AudioInputContract,
)

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "audio"


@pytest.mark.unit
def test_decode_wav_fixtures_16bit_24bit_and_float32() -> None:
    decoder = AudioDecoderAdapter()

    d16 = decoder.decode_file(FIXTURES / "clean_16k_mono_s16.wav")
    assert d16.original_format == AudioFormat.WAV
    assert d16.original_sample_rate_hz == 16000
    assert d16.original_channels == 1
    assert d16.sample_width_bytes == 2
    assert d16.decoder_backend == "stdlib_wave_pcm"
    assert d16.samples.dtype == np.float32
    assert d16.samples.shape == (1, 24000)

    d24 = decoder.decode_file(FIXTURES / "stereo_48k_24bit.wav")
    assert d24.original_sample_rate_hz == 48000
    assert d24.original_channels == 2
    assert d24.sample_width_bytes == 3
    assert d24.samples.shape == (2, 57600)

    df32 = decoder.decode_file(FIXTURES / "float32_16k_mono.wav")
    assert df32.original_sample_rate_hz == 16000
    assert df32.original_channels == 1
    assert df32.decoder_backend == "scipy_wavfile_float"
    assert df32.samples.shape == (1, 19200)


@pytest.mark.unit
def test_decode_8bit_32bit_and_raw_pcm_formats() -> None:
    decoder = AudioDecoderAdapter()
    sr = 16000
    t = np.linspace(0, 1.0, sr, endpoint=False)
    tone = 0.25 * np.sin(2 * np.pi * 300 * t)

    # 8-bit unsigned WAV
    buf8 = io.BytesIO()
    with wave.open(buf8, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(1)
        wf.setframerate(sr)
        wf.writeframes(np.clip((tone * 127.0) + 128.0, 0, 255).astype(np.uint8).tobytes())
    dec8 = decoder.decode_bytes(buf8.getvalue())
    assert dec8.sample_width_bytes == 1
    assert dec8.samples.shape == (1, sr)

    # Raw PCM s16le & f32le
    raw_s16 = (tone * 32767.0).astype("<i2").tobytes()
    dec_s16 = decoder.decode_bytes(
        raw_s16, audio_format=AudioFormat.PCM_S16LE, pcm_sample_rate_hz=sr, pcm_channels=1
    )
    assert dec_s16.decoder_backend == "raw_pcm_adapter"
    assert dec_s16.samples.shape == (1, sr)

    raw_f32 = tone.astype("<f4").tobytes()
    dec_f32 = decoder.decode_bytes(
        raw_f32, audio_format=AudioFormat.PCM_F32LE, pcm_sample_rate_hz=sr, pcm_channels=1
    )
    assert dec_f32.samples.shape == (1, sr)


@pytest.mark.unit
def test_contract_and_decoder_reject_invalid_inputs_explicitly() -> None:
    contract = AudioInputContract(max_payload_bytes=200_000, min_duration_seconds=0.5)
    decoder = AudioDecoderAdapter(contract)

    # Empty recording
    with pytest.raises(AudioContractError) as exc_empty:
        decoder.decode_bytes(b"")
    assert exc_empty.value.error_code == AudioErrorCode.EMPTY_RECORDING

    # Oversized payload
    with pytest.raises(AudioContractError) as exc_big:
        decoder.decode_bytes(b"\x00" * 250_000, audio_format=AudioFormat.WAV)
    assert exc_big.value.error_code == AudioErrorCode.PAYLOAD_TOO_LARGE

    # Corrupt header
    with pytest.raises(AudioContractError) as exc_corrupt:
        decoder.decode_file(FIXTURES / "corrupt_header.wav")
    assert exc_corrupt.value.error_code == AudioErrorCode.MALFORMED_AUDIO

    # Unsupported format (OGG not in default accepted_formats)
    with pytest.raises(AudioContractError) as exc_fmt:
        decoder.decode_bytes(b"OggS" + b"\x00" * 64)
    assert exc_fmt.value.error_code == AudioErrorCode.UNSUPPORTED_FORMAT

    # Unsupported sample rate (4000 Hz)
    low_sr_buf = io.BytesIO()
    with wave.open(low_sr_buf, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(4000)
        wf.writeframes(b"\x00\x00" * 4000)
    with pytest.raises(AudioContractError) as exc_sr:
        decoder.decode_bytes(low_sr_buf.getvalue())
    assert exc_sr.value.error_code == AudioErrorCode.INVALID_SAMPLE_RATE

    # Non-finite float32 WAV (NaN)
    nan_buf = io.BytesIO()
    nan_arr = np.full(16000, np.nan, dtype=np.float32)
    wavfile.write(nan_buf, 16000, nan_arr)
    with pytest.raises(AudioContractError) as exc_nan:
        decoder.decode_bytes(nan_buf.getvalue())
    assert exc_nan.value.error_code == AudioErrorCode.NON_FINITE_SAMPLES
