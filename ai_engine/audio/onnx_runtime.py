"""Lazy, thread-safe ONNX Runtime inference adapters for ECAPA-TDNN and AASIST (Phase 3)."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import threading
import time

import numpy as np

from ai_engine.audio.preprocessing import AudioQualityAnalyzer, CanonicalAudio
from ai_engine.contracts import AntiSpoofResult
from ai_engine.fusion.schemas import EventStatus, QualityStatus
import torch


@dataclass(frozen=True)
class OnnxEmbeddingOutput:
    available: bool
    embedding: np.ndarray | None
    model_version: str
    latency_ms: float
    failure_reason: str | None = None


def compute_htk_log_mel_80(
    mono_16k: np.ndarray,
    *,
    sample_rate: int = 16000,
    n_fft: int = 400,
    hop_length: int = 160,
    n_mels: int = 80,
) -> np.ndarray:
    """80-bin HTK log-mel spectrogram + CMVN matching AegisOnnxEngine.kt & SpeechBrain."""
    arr = np.asarray(mono_16k, dtype=np.float64).reshape(-1)
    if arr.size < n_fft:
        arr = np.pad(arr, (0, n_fft - arr.size))
    window = np.hanning(n_fft + 1)[:-1]
    num_frames = max(1, 1 + (arr.size - n_fft) // hop_length)
    frames = np.lib.stride_tricks.sliding_window_view(arr, n_fft)[::hop_length][:num_frames]
    spec = np.square(np.abs(np.fft.rfft(frames * window, axis=1)))

    # Build HTK triangular filterbank
    low_mel = 0.0
    high_mel = 2595.0 * np.log10(1.0 + (sample_rate / 2.0) / 700.0)
    mel_pts = np.linspace(low_mel, high_mel, n_mels + 2)
    hz_pts = 700.0 * (10.0 ** (mel_pts / 2595.0) - 1.0)
    bins = np.floor((n_fft + 1) * hz_pts / sample_rate).astype(int)
    fb = np.zeros((n_mels, n_fft // 2 + 1), dtype=np.float64)
    for m in range(1, n_mels + 1):
        f_l, f_c, f_r = bins[m - 1], bins[m], bins[m + 1]
        for k in range(f_l, f_c):
            if f_c > f_l:
                fb[m - 1, k] = (k - f_l) / (f_c - f_l)
        for k in range(f_c, f_r):
            if f_r > f_c:
                fb[m - 1, k] = (f_r - k) / (f_r - f_c)

    mel_energy = np.maximum(spec @ fb.T, 1e-10)
    log_mel = np.log(mel_energy)
    # Per-utterance mean normalization (matching SpeechBrain Fbank + AegisOnnxEngine.kt)
    log_mel = log_mel - np.mean(log_mel, axis=0, keepdims=True)
    return log_mel.astype(np.float32)[np.newaxis, :, :]  # (1, T, 80)


class LazyOnnxSessionHolder:
    """Thread-safe lazy ONNX Runtime session holder with explicit memory cleanup."""

    def __init__(self, model_path: str | Path, *, intra_threads: int = 2) -> None:
        self._path = Path(model_path)
        self._intra_threads = intra_threads
        self._lock = threading.Lock()
        self._session: object | None = None
        self._load_error: str | None = None

    @property
    def model_path(self) -> Path:
        return self._path

    @property
    def load_error(self) -> str | None:
        return self._load_error

    @property
    def is_loaded(self) -> bool:
        return self._session is not None

    def get_session(self) -> tuple[object | None, float]:
        with self._lock:
            if self._session is not None:
                return self._session, 0.0
            if not self._path.exists() or not self._path.is_file():
                self._load_error = f"ONNX file missing: {self._path}"
                return None, 0.0
            t0 = time.perf_counter()
            try:
                import onnxruntime as ort

                opts = ort.SessionOptions()
                opts.intra_op_num_threads = self._intra_threads
                opts.inter_op_num_threads = 1
                self._session = ort.InferenceSession(
                    str(self._path),
                    sess_options=opts,
                    providers=["CPUExecutionProvider"],
                )
                self._load_error = None
                return self._session, (time.perf_counter() - t0) * 1000.0
            except Exception as exc:
                self._session = None
                self._load_error = f"Failed creating ORT session for {self._path}: {exc}"
                return None, 0.0

    def release(self) -> None:
        with self._lock:
            self._session = None


class OnnxSpeakerEmbedder:
    """Lazy ONNX Runtime wrapper for exported ECAPA-TDNN speaker embeddings."""

    def __init__(
        self,
        onnx_path: str | Path,
        *,
        model_version: str = "ecapa-tdnn-onnx-v1",
    ) -> None:
        self._holder = LazyOnnxSessionHolder(onnx_path)
        self._model_version = model_version

    @property
    def is_available(self) -> bool:
        return self._holder.model_path.exists() and self._holder.model_path.is_file()

    def release(self) -> None:
        self._holder.release()

    def extract_embedding(self, mono_16khz: np.ndarray) -> OnnxEmbeddingOutput:
        sess, _ = self._holder.get_session()
        if sess is None:
            return OnnxEmbeddingOutput(
                available=False,
                embedding=None,
                model_version="unavailable",
                latency_ms=0.0,
                failure_reason=self._holder.load_error or "ONNX ECAPA unavailable.",
            )
        arr = np.asarray(mono_16khz, dtype=np.float32).reshape(-1)
        if arr.size == 0 or not bool(np.all(np.isfinite(arr))):
            return OnnxEmbeddingOutput(
                available=False,
                embedding=None,
                model_version=self._model_version,
                latency_ms=0.0,
                failure_reason="Invalid or non-finite audio array.",
            )
        feats = compute_htk_log_mel_80(arr)  # (1, T, 80)
        t0 = time.perf_counter()
        inp_meta = sess.get_inputs()[0]  # type: ignore[attr-defined]
        input_name = inp_meta.name
        inp_shape = getattr(inp_meta, "shape", None) or []
        if len(inp_shape) >= 2 and inp_shape[1] == 80:
            feats = np.transpose(feats, (0, 2, 1)).copy()  # (1, 80, T)
        out = sess.run(None, {input_name: feats})[0]  # type: ignore[attr-defined]
        lat_ms = (time.perf_counter() - t0) * 1000.0
        emb = np.asarray(out, dtype=np.float32).reshape(-1)
        norm = float(np.linalg.norm(emb))
        if norm > 0.0:
            emb = emb / norm
        return OnnxEmbeddingOutput(
            available=True,
            embedding=emb,
            model_version=self._model_version,
            latency_ms=round(lat_ms, 3),
        )


class OnnxAntiSpoofDetector:
    """Lazy ONNX Runtime wrapper for exported AASIST anti-spoofing."""

    def __init__(
        self,
        onnx_path: str | Path,
        *,
        model_version: str = "aasist-onnx-v1",
        target_samples: int = 64600,
        spoof_threshold: float = 0.50,
        uncertain_margin: float = 0.10,
    ) -> None:
        self._holder = LazyOnnxSessionHolder(onnx_path)
        self._model_version = model_version
        self._target_samples = target_samples
        self._threshold = spoof_threshold
        self._margin = uncertain_margin
        self._quality = AudioQualityAnalyzer()

    @property
    def is_available(self) -> bool:
        return self._holder.model_path.exists() and self._holder.model_path.is_file()

    def release(self) -> None:
        self._holder.release()

    def predict(self, mono_16khz: np.ndarray | list[float]) -> AntiSpoofResult:
        sess, _ = self._holder.get_session()
        if sess is None:
            return AntiSpoofResult(
                status=EventStatus.MODEL_UNAVAILABLE,
                spoof_score=None,
                model_version="unavailable",
                supported_categories=("synthetic_tts", "voice_conversion"),
                quality_warnings=(),
                explanation=self._holder.load_error or "ONNX AASIST unavailable.",
            )
        arr = np.asarray(mono_16khz, dtype=np.float32).reshape(-1)
        if arr.size == 0 or not bool(np.all(np.isfinite(arr))):
            return AntiSpoofResult(
                status=EventStatus.INSUFFICIENT_AUDIO,
                spoof_score=None,
                model_version=self._model_version,
                supported_categories=("synthetic_tts", "voice_conversion"),
                quality_warnings=("INVALID_WAVEFORM",),
                explanation="Invalid or empty waveform.",
            )
        canon = CanonicalAudio(
            waveform=torch.from_numpy(arr[np.newaxis, :]),
            sample_rate_hz=16000,
            channels=1,
            num_frames=int(arr.size),
            duration_seconds=arr.size / 16000.0,
            original_metadata={"was_clipped_in_source": False},
            operations_applied=("direct_16k_mono_input",),
            resampling_clipping_detected=False,
        )
        qual = self._quality.analyze(canon)
        if qual.quality_status in {QualityStatus.TOO_SHORT, QualityStatus.SILENCE}:
            return AntiSpoofResult(
                status=EventStatus.INSUFFICIENT_AUDIO,
                spoof_score=None,
                model_version=self._model_version,
                supported_categories=("synthetic_tts", "voice_conversion"),
                quality_warnings=qual.warnings,
                explanation=f"Audio unusable for anti-spoofing ({qual.quality_status.value}).",
            )
        # Deterministic pad/crop to AASIST fixed input length (matching AntiSpoofPreprocessor)
        if arr.size < self._target_samples:
            reps = (self._target_samples // arr.size) + 1
            framed = np.tile(arr, reps)[: self._target_samples]
        else:
            framed = arr[: self._target_samples]
        inp = framed.astype(np.float32)[np.newaxis, :]
        inp_meta = sess.get_inputs()[0]  # type: ignore[attr-defined]
        input_name = inp_meta.name
        inp_shape = getattr(inp_meta, "shape", None) or []
        if len(inp_shape) == 3:
            if inp_shape[1] == 1:
                inp = inp[:, np.newaxis, :]
            else:
                inp = inp[:, :, np.newaxis]
        logits = np.asarray(sess.run(None, {input_name: inp})[0], dtype=np.float64).reshape(-1)  # type: ignore[attr-defined]
        if logits.size < 2 or not bool(np.all(np.isfinite(logits))):
            return AntiSpoofResult(
                status=EventStatus.UNCERTAIN,
                spoof_score=None,
                model_version=self._model_version,
                supported_categories=("synthetic_tts", "voice_conversion"),
                quality_warnings=("INVALID_MODEL_OUTPUT",),
                explanation="ONNX AASIST emitted invalid logits; returning UNCERTAIN.",
            )
        exps = np.exp(logits - np.max(logits))
        probs = exps / np.sum(exps)
        spoof_score = float(np.clip(probs[1], 0.0, 1.0))
        eff_margin = self._margin + (0.05 if qual.quality_status != QualityStatus.OK else 0.0)
        if spoof_score >= self._threshold + eff_margin:
            status = EventStatus.SPOOF_SUSPECTED
        elif spoof_score <= max(0.0, self._threshold - eff_margin):
            status = EventStatus.GENUINE
        else:
            status = EventStatus.UNCERTAIN
        return AntiSpoofResult(
            status=status,
            spoof_score=round(spoof_score, 6),
            model_version=self._model_version,
            supported_categories=("synthetic_tts", "voice_conversion"),
            quality_warnings=qual.warnings,
            explanation=f"ONNX AASIST score={spoof_score:.4f} thr={self._threshold:.2f}.",
            calibrated_confidence=round(float(max(spoof_score, 1.0 - spoof_score)), 6),
        )
