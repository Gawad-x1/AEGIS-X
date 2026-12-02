"""Robust audio decoder adapter with documented fallbacks (AX-202)."""

from __future__ import annotations

from dataclasses import dataclass
import io
from pathlib import Path
import wave

import numpy as np
from scipy.io import wavfile

from ai_engine.audio.preprocessing.contract import (
    AudioContractError,
    AudioErrorCode,
    AudioFormat,
    AudioInputContract,
)


@dataclass(frozen=True)
class DecodedAudio:
    """Decoded float32 waveform preserving original stream metadata."""

    samples: np.ndarray  # shape: (channels, num_frames), dtype: float32 in [-1.0, 1.0]
    original_sample_rate_hz: int
    original_channels: int
    original_num_frames: int
    original_duration_seconds: float
    original_format: AudioFormat
    sample_width_bytes: int | None
    decoder_backend: str
    was_clipped_in_source: bool


class AudioDecoderAdapter:
    """Decodes WAV, raw PCM, and optional container formats with explicit errors."""

    def __init__(self, contract: AudioInputContract | None = None) -> None:
        self._contract = contract or AudioInputContract()

    @property
    def contract(self) -> AudioInputContract:
        return self._contract

    def decode_file(
        self,
        path: str | Path,
        *,
        declared_format: AudioFormat | None = None,
        pcm_sample_rate_hz: int | None = None,
        pcm_channels: int | None = None,
        enforce_duration_bounds: bool = True,
    ) -> DecodedAudio:
        """Read and decode an audio file from disk."""
        file_path = Path(path)
        if not file_path.exists() or not file_path.is_file():
            raise AudioContractError(
                AudioErrorCode.MALFORMED_AUDIO,
                f"Audio file does not exist: {file_path}",
            )
        raw_bytes = file_path.read_bytes()
        inferred_format = declared_format or self._infer_format_from_suffix(file_path)
        return self.decode_bytes(
            raw_bytes,
            audio_format=inferred_format,
            pcm_sample_rate_hz=pcm_sample_rate_hz,
            pcm_channels=pcm_channels,
            enforce_duration_bounds=enforce_duration_bounds,
        )

    def decode_bytes(
        self,
        raw_bytes: bytes,
        *,
        audio_format: AudioFormat | None = None,
        pcm_sample_rate_hz: int | None = None,
        pcm_channels: int | None = None,
        enforce_duration_bounds: bool = True,
    ) -> DecodedAudio:
        """Decode raw audio bytes using deterministic primary decoders and documented fallbacks."""
        self._contract.validate_payload_size(len(raw_bytes))

        detected_format = audio_format or self._sniff_container_format(raw_bytes)
        if detected_format is None:
            raise AudioContractError(
                AudioErrorCode.UNSUPPORTED_FORMAT,
                "Unable to identify audio format from header bytes and no format was declared.",
            )
        self._contract.validate_format(detected_format)

        if detected_format == AudioFormat.WAV:
            return self._decode_wav(raw_bytes, enforce_duration_bounds=enforce_duration_bounds)
        if detected_format in {AudioFormat.PCM_S16LE, AudioFormat.PCM_F32LE}:
            if pcm_sample_rate_hz is None or pcm_channels is None:
                raise AudioContractError(
                    AudioErrorCode.MALFORMED_AUDIO,
                    "Raw PCM decoding requires explicit pcm_sample_rate_hz and pcm_channels.",
                )
            return self._decode_raw_pcm(
                raw_bytes,
                audio_format=detected_format,
                sample_rate_hz=pcm_sample_rate_hz,
                channels=pcm_channels,
                enforce_duration_bounds=enforce_duration_bounds,
            )

        return self._decode_with_torchaudio_fallback(
            raw_bytes,
            audio_format=detected_format,
            enforce_duration_bounds=enforce_duration_bounds,
        )

    def _decode_wav(
        self, raw_bytes: bytes, *, enforce_duration_bounds: bool
    ) -> DecodedAudio:
        if len(raw_bytes) < 12 or raw_bytes[:4] != b"RIFF" or raw_bytes[8:12] != b"WAVE":
            raise AudioContractError(
                AudioErrorCode.MALFORMED_AUDIO,
                "Invalid WAV header: missing RIFF/WAVE magic bytes.",
            )

        # Primary: stdlib wave handles uncompressed PCM (8, 16, 24, 32-bit integer)
        try:
            with wave.open(io.BytesIO(raw_bytes), "rb") as wf:
                channels = wf.getnchannels()
                sample_rate = wf.getframerate()
                sample_width = wf.getsampwidth()
                num_frames = wf.getnframes()
                comptype = wf.getcomptype()
                if comptype != "NONE":
                    raise AudioContractError(
                        AudioErrorCode.UNSUPPORTED_FORMAT,
                        f"Compressed WAV comptype '{comptype}' is not supported by stdlib wave.",
                    )
                frames = wf.readframes(num_frames)
            samples, clipped = self._pcm_bytes_to_float32(
                frames, sample_width=sample_width, channels=channels
            )
            backend = "stdlib_wave_pcm"
        except wave.Error:
            # Fallback: scipy.io.wavfile supports IEEE float32/float64 WAV (format tag 3)
            try:
                sample_rate, data = wavfile.read(io.BytesIO(raw_bytes))
            except Exception as exc:  # pragma: no cover - defensive wrap
                raise AudioContractError(
                    AudioErrorCode.MALFORMED_AUDIO,
                    f"Malformed WAV container: {exc}",
                ) from exc

            arr = np.asarray(data)
            if arr.ndim == 1:
                arr = arr[np.newaxis, :]
            elif arr.ndim == 2:
                arr = arr.T
            else:
                raise AudioContractError(
                    AudioErrorCode.MALFORMED_AUDIO,
                    f"Unexpected WAV array dimensions: {arr.ndim}",
                )

            if np.issubdtype(arr.dtype, np.floating):
                samples = arr.astype(np.float32, copy=False)
                sample_width = arr.dtype.itemsize
                clipped = bool(np.any(np.abs(samples) >= 0.9999))
                backend = "scipy_wavfile_float"
            elif np.issubdtype(arr.dtype, np.integer):
                info = np.iinfo(arr.dtype)
                scale = float(max(abs(info.min), abs(info.max)))
                samples = (arr.astype(np.float64) / scale).astype(np.float32)
                sample_width = arr.dtype.itemsize
                clipped = bool(np.any((arr == info.max) | (arr == info.min)))
                backend = "scipy_wavfile_int"
            else:
                raise AudioContractError(
                    AudioErrorCode.UNSUPPORTED_FORMAT,
                    f"Unsupported WAV sample dtype: {arr.dtype}",
                )
            channels = samples.shape[0]
            num_frames = samples.shape[1]

        self._assert_finite(samples)
        duration = self._contract.validate_stream_properties(
            sample_rate_hz=sample_rate,
            channels=channels,
            num_frames=num_frames,
            enforce_duration_bounds=enforce_duration_bounds,
        )
        return DecodedAudio(
            samples=np.ascontiguousarray(samples, dtype=np.float32),
            original_sample_rate_hz=sample_rate,
            original_channels=channels,
            original_num_frames=num_frames,
            original_duration_seconds=duration,
            original_format=AudioFormat.WAV,
            sample_width_bytes=sample_width,
            decoder_backend=backend,
            was_clipped_in_source=clipped,
        )

    def _decode_raw_pcm(
        self,
        raw_bytes: bytes,
        *,
        audio_format: AudioFormat,
        sample_rate_hz: int,
        channels: int,
        enforce_duration_bounds: bool,
    ) -> DecodedAudio:
        if channels not in self._contract.accepted_channels:
            raise AudioContractError(
                AudioErrorCode.UNSUPPORTED_CHANNELS,
                f"Channel count {channels} not in accepted {self._contract.accepted_channels}.",
            )
        sample_width = 2 if audio_format == AudioFormat.PCM_S16LE else 4
        frame_stride = sample_width * channels
        if len(raw_bytes) % frame_stride != 0:
            raise AudioContractError(
                AudioErrorCode.MALFORMED_AUDIO,
                f"Raw PCM byte length {len(raw_bytes)} is not a multiple of frame size {frame_stride}.",
            )

        if audio_format == AudioFormat.PCM_S16LE:
            samples, clipped = self._pcm_bytes_to_float32(
                raw_bytes, sample_width=2, channels=channels
            )
        else:
            arr = np.frombuffer(raw_bytes, dtype="<f4").reshape(-1, channels).T.copy()
            samples = arr.astype(np.float32, copy=False)
            clipped = bool(np.any(np.abs(samples) >= 0.9999))

        self._assert_finite(samples)
        num_frames = samples.shape[1]
        duration = self._contract.validate_stream_properties(
            sample_rate_hz=sample_rate_hz,
            channels=channels,
            num_frames=num_frames,
            enforce_duration_bounds=enforce_duration_bounds,
        )
        return DecodedAudio(
            samples=np.ascontiguousarray(samples, dtype=np.float32),
            original_sample_rate_hz=sample_rate_hz,
            original_channels=channels,
            original_num_frames=num_frames,
            original_duration_seconds=duration,
            original_format=audio_format,
            sample_width_bytes=sample_width,
            decoder_backend="raw_pcm_adapter",
            was_clipped_in_source=clipped,
        )

    def _decode_with_torchaudio_fallback(
        self,
        raw_bytes: bytes,
        *,
        audio_format: AudioFormat,
        enforce_duration_bounds: bool,
    ) -> DecodedAudio:
        try:
            import torchaudio

            waveform, sample_rate = torchaudio.load(
                io.BytesIO(raw_bytes), format=audio_format.value
            )
        except Exception as exc:
            raise AudioContractError(
                AudioErrorCode.UNSUPPORTED_FORMAT,
                f"Fallback decoder unavailable or failed for '{audio_format.value}': {exc}",
            ) from exc

        samples = waveform.detach().cpu().numpy().astype(np.float32, copy=False)
        self._assert_finite(samples)
        channels, num_frames = samples.shape
        duration = self._contract.validate_stream_properties(
            sample_rate_hz=int(sample_rate),
            channels=int(channels),
            num_frames=int(num_frames),
            enforce_duration_bounds=enforce_duration_bounds,
        )
        return DecodedAudio(
            samples=np.ascontiguousarray(samples, dtype=np.float32),
            original_sample_rate_hz=int(sample_rate),
            original_channels=int(channels),
            original_num_frames=int(num_frames),
            original_duration_seconds=duration,
            original_format=audio_format,
            sample_width_bytes=None,
            decoder_backend="torchaudio_fallback",
            was_clipped_in_source=bool(np.any(np.abs(samples) >= 0.9999)),
        )

    @staticmethod
    def _pcm_bytes_to_float32(
        frames: bytes, *, sample_width: int, channels: int
    ) -> tuple[np.ndarray, bool]:
        if sample_width not in {1, 2, 3, 4}:
            raise AudioContractError(
                AudioErrorCode.UNSUPPORTED_FORMAT,
                f"Unsupported PCM sample width: {sample_width} bytes.",
            )
        if not frames:
            raise AudioContractError(
                AudioErrorCode.EMPTY_RECORDING,
                "WAV audio contains 0 sample frames.",
            )

        if sample_width == 1:
            raw_u8 = np.frombuffer(frames, dtype=np.uint8)
            clipped = bool(np.any((raw_u8 == 0) | (raw_u8 == 255)))
            signed = (raw_u8.astype(np.float32) - 128.0) / 128.0
        elif sample_width == 2:
            raw_i16 = np.frombuffer(frames, dtype="<i2")
            clipped = bool(np.any((raw_i16 == 32767) | (raw_i16 == -32768)))
            signed = (raw_i16.astype(np.float64) / 32768.0).astype(np.float32)
        elif sample_width == 3:
            raw_bytes = np.frombuffer(frames, dtype=np.uint8)
            if len(raw_bytes) % 3 != 0:
                raise AudioContractError(
                    AudioErrorCode.MALFORMED_AUDIO,
                    "Truncated 24-bit PCM sample buffer.",
                )
            triplets = raw_bytes.reshape(-1, 3)
            padded = np.zeros((triplets.shape[0], 4), dtype=np.uint8)
            padded[:, :3] = triplets
            # Sign-extend bit 23 into byte 3
            sign_mask = (triplets[:, 2] & 0x80) != 0
            padded[sign_mask, 3] = 0xFF
            raw_i24 = padded.view("<i4").reshape(-1)
            clipped = bool(np.any((raw_i24 >= 8388607) | (raw_i24 <= -8388608)))
            signed = (raw_i24.astype(np.float64) / 8388608.0).astype(np.float32)
        else:
            raw_i32 = np.frombuffer(frames, dtype="<i4")
            clipped = bool(np.any((raw_i32 == 2147483647) | (raw_i32 == -2147483648)))
            signed = (raw_i32.astype(np.float64) / 2147483648.0).astype(np.float32)

        if signed.size % channels != 0:
            raise AudioContractError(
                AudioErrorCode.MALFORMED_AUDIO,
                "Interleaved sample buffer is not aligned to channel count.",
            )
        reshaped = signed.reshape(-1, channels).T.copy()
        return reshaped, clipped

    @staticmethod
    def _assert_finite(samples: np.ndarray) -> None:
        if not np.all(np.isfinite(samples)):
            raise AudioContractError(
                AudioErrorCode.NON_FINITE_SAMPLES,
                "Decoded audio contains NaN or Inf values.",
            )

    @staticmethod
    def _infer_format_from_suffix(path: Path) -> AudioFormat | None:
        ext = path.suffix.lower().lstrip(".")
        for fmt in AudioFormat:
            if fmt.value == ext:
                return fmt
        return None

    @staticmethod
    def _sniff_container_format(raw_bytes: bytes) -> AudioFormat | None:
        if len(raw_bytes) >= 12 and raw_bytes[:4] == b"RIFF" and raw_bytes[8:12] == b"WAVE":
            return AudioFormat.WAV
        if len(raw_bytes) >= 4 and raw_bytes[:4] == b"fLaC":
            return AudioFormat.FLAC
        if len(raw_bytes) >= 4 and raw_bytes[:4] == b"OggS":
            return AudioFormat.OGG
        if len(raw_bytes) >= 12 and raw_bytes[4:8] == b"ftyp":
            return AudioFormat.M4A
        return None
