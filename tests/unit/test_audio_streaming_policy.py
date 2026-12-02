"""Unit tests for interactive foreground-only audio streaming policy (AX-205)."""

from __future__ import annotations

import numpy as np
import pytest

from ai_engine.audio.preprocessing import (
    InteractiveAudioSessionBuffer,
    InteractiveRecordingPolicy,
    RecordingPolicyError,
    RecordingSessionState,
)


@pytest.mark.unit
def test_policy_forbids_background_or_non_user_recording() -> None:
    with pytest.raises(ValueError, match="background"):
        InteractiveRecordingPolicy(allow_background_capture=True)

    with pytest.raises(ValueError, match="explicit user action"):
        InteractiveRecordingPolicy(requires_explicit_user_action=False)

    buf = InteractiveAudioSessionBuffer()
    with pytest.raises(RecordingPolicyError, match="consent"):
        buf.start(user_initiated=True, consent_granted=False, foreground_visible=True)

    with pytest.raises(RecordingPolicyError, match="user tap"):
        buf.start(user_initiated=False, consent_granted=True, foreground_visible=True)

    with pytest.raises(RecordingPolicyError, match="Background recording is prohibited"):
        buf.start(user_initiated=True, consent_granted=True, foreground_visible=False)


@pytest.mark.unit
def test_streaming_buffer_lifecycle_max_duration_and_abort_zeroing() -> None:
    policy = InteractiveRecordingPolicy(
        sample_rate_hz=16000,
        channels=1,
        chunk_duration_ms=250,
        min_session_duration_seconds=0.5,
        max_session_duration_seconds=1.0,
    )
    buf = InteractiveAudioSessionBuffer(policy)
    assert buf.state == RecordingSessionState.IDLE

    buf.start(user_initiated=True, consent_granted=True, foreground_visible=True)
    assert buf.state == RecordingSessionState.RECORDING

    chunk = np.full((1, policy.expected_chunk_frames), 0.2, dtype=np.float32)  # 0.25s = 4000 frames
    assert buf.push_chunk(chunk) is True
    assert buf.push_chunk(chunk) is True
    assert buf.push_chunk(chunk) is True
    # 4th chunk reaches 1.0s max duration and transitions cleanly to STOPPED
    assert buf.push_chunk(chunk) is False
    assert buf.state == RecordingSessionState.STOPPED

    result = buf.stop()
    assert result.duration_seconds == pytest.approx(1.0)
    assert result.reached_max_duration is True
    assert result.meets_min_duration is True
    assert result.waveform.shape == (1, 16000)

    # Losing foreground visibility mid-session aborts & clears buffered samples
    buf.start(user_initiated=True, consent_granted=True, foreground_visible=True)
    assert buf.push_chunk(chunk) is True
    with pytest.raises(RecordingPolicyError, match="Foreground visibility lost"):
        buf.push_chunk(chunk, foreground_still_visible=False)
    assert buf.state == RecordingSessionState.ABORTED
