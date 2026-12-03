"""Typed Speech Transcription (ASR) adapter interface (AX-502)."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Protocol, runtime_checkable

import numpy as np
import torch

from ai_engine.fusion.schemas import EventStatus


@dataclass(frozen=True)
class AsrTranscription:
    """Output of a speech transcription adapter exposing confidence & limits."""

    status: EventStatus
    text: str | None
    language: str
    confidence: float | None
    model_version: str
    limitations: tuple[str, ...]
    failure_reason: str | None = None
    detected_language: str | None = None
    timestamps: tuple[dict[str, object], ...] = ()


@runtime_checkable
class AsrEngine(Protocol):
    """Protocol for local or consent-gated ASR engines."""

    def transcribe(
        self,
        waveform_mono_16khz: np.ndarray,
        *,
        expected_language: str = "en",
    ) -> AsrTranscription:
        """Transcribe mono 16 kHz audio into text with confidence."""


class UnavailableAsrEngine:
    """Default safe ASR adapter when no ASR model/checkpoint is installed."""

    def __init__(self, *, reason: str = "No local ASR model checkpoint installed.") -> None:
        self._reason = reason

    def transcribe(
        self,
        waveform_mono_16khz: np.ndarray,
        *,
        expected_language: str = "en",
    ) -> AsrTranscription:
        del waveform_mono_16khz
        return AsrTranscription(
            status=EventStatus.MODEL_UNAVAILABLE,
            text=None,
            language=expected_language,
            confidence=None,
            model_version="unavailable",
            limitations=(
                "ASR model unavailable; challenge-response cannot be verified.",
                "Arabic dialect variance and background noise degrade ASR accuracy.",
            ),
            failure_reason=self._reason,
        )


class CallableAsrAdapter:
    """Wraps an external ASR inference callable behind the typed AsrEngine contract."""

    def __init__(
        self,
        *,
        transcribe_fn: Callable[[np.ndarray, str], tuple[str, float]],
        model_version: str,
        supported_languages: tuple[str, ...] = ("en", "ar"),
    ) -> None:
        self._fn = transcribe_fn
        self._model_version = model_version
        self._supported_languages = supported_languages

    def transcribe(
        self,
        waveform_mono_16khz: np.ndarray,
        *,
        expected_language: str = "en",
    ) -> AsrTranscription:
        if expected_language not in self._supported_languages:
            return AsrTranscription(
                status=EventStatus.UNAVAILABLE,
                text=None,
                language=expected_language,
                confidence=None,
                model_version=self._model_version,
                limitations=(f"Language '{expected_language}' not supported by {self._model_version}.",),
                failure_reason=f"Unsupported language '{expected_language}'.",
            )

        text, conf = self._fn(waveform_mono_16khz, expected_language)
        bounded_conf = max(0.0, min(1.0, float(conf)))
        return AsrTranscription(
            status=EventStatus.AVAILABLE,
            text=text,
            language=expected_language,
            confidence=bounded_conf,
            model_version=self._model_version,
            limitations=(
                "ASR confidence reflects acoustic transcription certainty, not speaker liveness.",
                "Cross-dialect Arabic or noisy environments may increase word error rate.",
            ),
            failure_reason=None,
        )


class WhisperTransformersAsrEngine:
    """Local offline Whisper ASR engine backed by `transformers` (MIT License) (AX-502)."""

    def __init__(
        self,
        *,
        model_dir: str | Path,
        model_version: str = "openai/whisper-tiny",
        device: str = "cpu",
    ) -> None:
        self._model_dir = Path(model_dir)
        self._model_version = model_version
        self._device = torch.device(device)
        self._processor = None
        self._model = None
        self._load_error: str | None = None
        self._load()

    @property
    def is_available(self) -> bool:
        return self._model is not None and self._processor is not None

    def _load(self) -> None:
        if not self._model_dir.exists():
            self._load_error = f"Whisper model directory not found: {self._model_dir}"
            return
        try:
            from transformers import AutoModelForSpeechSeq2Seq, AutoProcessor

            self._processor = AutoProcessor.from_pretrained(
                str(self._model_dir), local_files_only=True
            )
            self._model = AutoModelForSpeechSeq2Seq.from_pretrained(
                str(self._model_dir), local_files_only=True
            ).to(self._device)
            self._model.eval()
        except Exception as exc:
            self._processor = None
            self._model = None
            self._load_error = f"Failed to load local Whisper model: {exc}"

    def transcribe(
        self,
        waveform_mono_16khz: np.ndarray,
        *,
        expected_language: str = "en",
    ) -> AsrTranscription:
        if not self.is_available:
            return AsrTranscription(
                status=EventStatus.MODEL_UNAVAILABLE,
                text=None,
                language=expected_language,
                confidence=None,
                model_version="unavailable",
                limitations=("Local Whisper ASR directory missing or failed to load.",),
                failure_reason=self._load_error,
            )

        lang_map = {"en": "english", "ar": "arabic", "ar-eg": "arabic"}
        whisper_lang = None if expected_language == "auto" else lang_map.get(expected_language, expected_language)
        arr = np.asarray(waveform_mono_16khz, dtype=np.float32).reshape(-1)
        assert self._processor is not None and self._model is not None

        inputs = self._processor(arr, sampling_rate=16000, return_tensors="pt")
        input_features = inputs.input_features.to(self._device)
        gen_kwargs: dict[str, object] = {
            "task": "transcribe",
            "return_dict_in_generate": True,
            "output_scores": True,
        }
        if whisper_lang is not None:
            gen_kwargs["language"] = whisper_lang
        with torch.inference_mode():
            outputs = self._model.generate(
                input_features,
                **gen_kwargs,
            )
            text = self._processor.batch_decode(
                outputs.sequences, skip_special_tokens=True
            )[0].strip()

            # Compute mean sequence token probability as bounded acoustic confidence
            if outputs.scores:
                probs = [
                    float(torch.softmax(step_logits[0], dim=-1).max().item())
                    for step_logits in outputs.scores
                ]
                conf = round(max(0.0, min(1.0, sum(probs) / len(probs))), 4)
            else:
                conf = 0.5

        return AsrTranscription(
            status=EventStatus.AVAILABLE,
            text=text,
            language=expected_language,
            confidence=conf,
            model_version=self._model_version,
            limitations=(
                "Whisper-tiny confidence is token softmax probability, not proof of speaker liveness.",
                "Arabic dialectal speech and background noise can increase transcription errors.",
            ),
            failure_reason=None,
            detected_language="ar" if whisper_lang == "arabic" else ("en" if whisper_lang == "english" else "auto"),
        )
