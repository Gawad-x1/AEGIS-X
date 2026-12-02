"""Audio input contract and validation errors (AX-201)."""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, model_validator


class AudioFormat(StrEnum):
    WAV = "wav"
    FLAC = "flac"
    OGG = "ogg"
    M4A = "m4a"
    PCM_S16LE = "pcm_s16le"
    PCM_F32LE = "pcm_f32le"


class AudioErrorCode(StrEnum):
    UNSUPPORTED_FORMAT = "UNSUPPORTED_FORMAT"
    MALFORMED_AUDIO = "MALFORMED_AUDIO"
    EMPTY_RECORDING = "EMPTY_RECORDING"
    INVALID_SAMPLE_RATE = "INVALID_SAMPLE_RATE"
    UNSUPPORTED_CHANNELS = "UNSUPPORTED_CHANNELS"
    DURATION_OUT_OF_RANGE = "DURATION_OUT_OF_RANGE"
    PAYLOAD_TOO_LARGE = "PAYLOAD_TOO_LARGE"
    NON_FINITE_SAMPLES = "NON_FINITE_SAMPLES"


class AudioContractError(ValueError):
    """Typed error raised when audio violates the AX-201 input contract."""

    def __init__(self, error_code: AudioErrorCode, message: str) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message


class AudioInputContract(BaseModel):
    """Defines accepted audio formats, sample rates, channel layouts, and duration limits."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    accepted_formats: tuple[AudioFormat, ...] = (
        AudioFormat.WAV,
        AudioFormat.PCM_S16LE,
        AudioFormat.PCM_F32LE,
        AudioFormat.FLAC,
    )
    min_sample_rate_hz: int = Field(default=8000, ge=4000)
    max_sample_rate_hz: int = Field(default=96000, le=192000)
    accepted_channels: tuple[int, ...] = (1, 2)
    min_duration_seconds: float = Field(default=0.5, gt=0.0)
    max_duration_seconds: float = Field(default=60.0, gt=0.0)
    max_payload_bytes: int = Field(default=20 * 1024 * 1024, gt=0)

    canonical_sample_rate_hz: int = Field(default=16000, ge=8000)
    canonical_channels: int = Field(default=1, ge=1, le=2)
    canonical_dtype: str = Field(default="float32")

    @model_validator(mode="after")
    def _validate_bounds(self) -> AudioInputContract:
        if self.min_sample_rate_hz > self.max_sample_rate_hz:
            raise ValueError("min_sample_rate_hz cannot exceed max_sample_rate_hz.")
        if self.min_duration_seconds >= self.max_duration_seconds:
            raise ValueError("min_duration_seconds must be less than max_duration_seconds.")
        if not self.accepted_formats:
            raise ValueError("accepted_formats cannot be empty.")
        if not self.accepted_channels:
            raise ValueError("accepted_channels cannot be empty.")
        return self

    def validate_payload_size(self, num_bytes: int) -> None:
        if num_bytes <= 0:
            raise AudioContractError(
                AudioErrorCode.EMPTY_RECORDING,
                "Audio payload is empty (0 bytes).",
            )
        if num_bytes > self.max_payload_bytes:
            raise AudioContractError(
                AudioErrorCode.PAYLOAD_TOO_LARGE,
                f"Audio payload size {num_bytes} bytes exceeds limit {self.max_payload_bytes}.",
            )

    def validate_format(self, audio_format: AudioFormat) -> None:
        if audio_format not in self.accepted_formats:
            allowed = ", ".join(fmt.value for fmt in self.accepted_formats)
            raise AudioContractError(
                AudioErrorCode.UNSUPPORTED_FORMAT,
                f"Format '{audio_format.value}' is not accepted. Supported: {allowed}.",
            )

    def validate_stream_properties(
        self,
        *,
        sample_rate_hz: int,
        channels: int,
        num_frames: int,
        enforce_duration_bounds: bool = True,
    ) -> float:
        if sample_rate_hz < self.min_sample_rate_hz or sample_rate_hz > self.max_sample_rate_hz:
            raise AudioContractError(
                AudioErrorCode.INVALID_SAMPLE_RATE,
                f"Sample rate {sample_rate_hz} Hz outside allowed "
                f"[{self.min_sample_rate_hz}, {self.max_sample_rate_hz}] Hz.",
            )
        if channels not in self.accepted_channels:
            raise AudioContractError(
                AudioErrorCode.UNSUPPORTED_CHANNELS,
                f"Channel count {channels} not in accepted {self.accepted_channels}.",
            )
        if num_frames <= 0:
            raise AudioContractError(
                AudioErrorCode.EMPTY_RECORDING,
                "Decoded audio contains 0 frames.",
            )
        duration = num_frames / float(sample_rate_hz)
        if enforce_duration_bounds and (
            duration < self.min_duration_seconds or duration > self.max_duration_seconds
        ):
            raise AudioContractError(
                AudioErrorCode.DURATION_OUT_OF_RANGE,
                f"Duration {duration:.3f}s outside contract bounds "
                f"[{self.min_duration_seconds}, {self.max_duration_seconds}]s.",
            )
        return duration
