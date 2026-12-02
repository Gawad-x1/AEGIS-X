"""Interactive foreground-only audio chunking and session buffer policy (AX-205)."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

import numpy as np
from pydantic import BaseModel, ConfigDict, Field, model_validator


class RecordingSessionState(StrEnum):
    IDLE = "IDLE"
    RECORDING = "RECORDING"
    STOPPED = "STOPPED"
    ABORTED = "ABORTED"


class RecordingPolicyError(RuntimeError):
    """Raised when capture violates foreground, user-action, or consent rules."""


class InteractiveRecordingPolicy(BaseModel):
    """Enforces user-visible, consent-gated, bounded interactive audio capture."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    requires_explicit_user_action: bool = True
    allow_background_capture: bool = False
    sample_rate_hz: int = Field(default=16000, ge=8000, le=48000)
    channels: int = Field(default=1, ge=1, le=2)
    chunk_duration_ms: int = Field(default=200, ge=20, le=2000)
    max_session_duration_seconds: float = Field(default=30.0, gt=0.0, le=120.0)
    min_session_duration_seconds: float = Field(default=1.0, gt=0.0)

    @model_validator(mode="after")
    def _enforce_no_background_recording(self) -> InteractiveRecordingPolicy:
        if self.allow_background_capture:
            raise ValueError(
                "Policy violation: background or covert microphone recording is prohibited."
            )
        if not self.requires_explicit_user_action:
            raise ValueError("Policy violation: explicit user action is mandatory.")
        if self.min_session_duration_seconds >= self.max_session_duration_seconds:
            raise ValueError("min_session_duration_seconds must be < max_session_duration_seconds.")
        return self

    @property
    def expected_chunk_frames(self) -> int:
        return int(self.sample_rate_hz * self.chunk_duration_ms / 1000)

    @property
    def max_frames(self) -> int:
        return int(self.sample_rate_hz * self.max_session_duration_seconds)


@dataclass(frozen=True)
class SessionRecordingResult:
    """Output returned when an interactive recording session stops."""

    waveform: np.ndarray  # shape: (channels, num_frames), float32
    sample_rate_hz: int
    channels: int
    duration_seconds: float
    reached_max_duration: bool
    meets_min_duration: bool
    chunks_accepted: int


class InteractiveAudioSessionBuffer:
    """Bounded in-memory session buffer with strict foreground & consent checks."""

    def __init__(self, policy: InteractiveRecordingPolicy | None = None) -> None:
        self._policy = policy or InteractiveRecordingPolicy()
        self._state = RecordingSessionState.IDLE
        self._chunks: list[np.ndarray] = []
        self._total_frames = 0
        self._reached_max_duration = False

    @property
    def state(self) -> RecordingSessionState:
        return self._state

    @property
    def policy(self) -> InteractiveRecordingPolicy:
        return self._policy

    def start(
        self,
        *,
        user_initiated: bool,
        consent_granted: bool,
        foreground_visible: bool,
    ) -> None:
        """Start capture only if user-initiated, consented, and foreground-visible."""
        if not consent_granted:
            raise RecordingPolicyError("Explicit user voice consent is required before capture.")
        if not user_initiated:
            raise RecordingPolicyError("Recording requires an explicit user tap/action.")
        if not foreground_visible:
            raise RecordingPolicyError(
                "Background recording is prohibited; UI capture screen must be visible."
            )
        if self._state == RecordingSessionState.RECORDING:
            raise RecordingPolicyError("Recording session is already active.")

        self._chunks.clear()
        self._total_frames = 0
        self._reached_max_duration = False
        self._state = RecordingSessionState.RECORDING

    def push_chunk(self, chunk: np.ndarray, *, foreground_still_visible: bool = True) -> bool:
        """Append an audio chunk. Returns False if session auto-stopped at max duration."""
        if self._state != RecordingSessionState.RECORDING:
            raise RecordingPolicyError(
                f"Cannot push chunk while session is in state '{self._state.value}'."
            )
        if not foreground_still_visible:
            self.abort()
            raise RecordingPolicyError(
                "Foreground visibility lost during capture; recording aborted safely."
            )

        arr = np.asarray(chunk, dtype=np.float32)
        if arr.ndim == 1 and self._policy.channels == 1:
            arr = arr[np.newaxis, :]
        if arr.ndim != 2 or arr.shape[0] != self._policy.channels:
            raise ValueError(
                f"Chunk shape {arr.shape} incompatible with channels={self._policy.channels}."
            )
        if arr.shape[1] == 0:
            return True
        if not np.all(np.isfinite(arr)):
            raise ValueError("Audio chunk contains NaN or Inf values.")

        remaining = self._policy.max_frames - self._total_frames
        if remaining <= 0:
            self._reached_max_duration = True
            self._state = RecordingSessionState.STOPPED
            return False

        if arr.shape[1] >= remaining:
            self._chunks.append(np.ascontiguousarray(arr[:, :remaining], dtype=np.float32))
            self._total_frames += remaining
            self._reached_max_duration = True
            self._state = RecordingSessionState.STOPPED
            return False

        self._chunks.append(np.ascontiguousarray(arr, dtype=np.float32))
        self._total_frames += int(arr.shape[1])
        return True

    def stop(self) -> SessionRecordingResult:
        """Stop capture and return contiguous buffer without silent padding."""
        if self._state not in {RecordingSessionState.RECORDING, RecordingSessionState.STOPPED}:
            raise RecordingPolicyError(
                f"Cannot stop session from state '{self._state.value}'."
            )

        self._state = RecordingSessionState.STOPPED
        if not self._chunks:
            waveform = np.zeros((self._policy.channels, 0), dtype=np.float32)
        else:
            waveform = np.concatenate(self._chunks, axis=1)

        duration = self._total_frames / float(self._policy.sample_rate_hz)
        return SessionRecordingResult(
            waveform=waveform,
            sample_rate_hz=self._policy.sample_rate_hz,
            channels=self._policy.channels,
            duration_seconds=duration,
            reached_max_duration=self._reached_max_duration,
            meets_min_duration=duration >= self._policy.min_session_duration_seconds,
            chunks_accepted=len(self._chunks),
        )

    def abort(self) -> None:
        """Abort capture and zero/discard any buffered audio samples."""
        self.clear()
        self._state = RecordingSessionState.ABORTED

    def clear(self) -> None:
        """Zero out buffered chunks in memory and reset frame counters."""
        for chunk in self._chunks:
            chunk.fill(0.0)
        self._chunks.clear()
        self._total_frames = 0
