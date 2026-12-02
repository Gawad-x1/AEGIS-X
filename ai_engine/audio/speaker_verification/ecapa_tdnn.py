"""PyTorch ECAPA-TDNN architecture and embedding extractor (AX-303).

Implements Desplanques et al. (2020) ECAPA-TDNN with Res2Net blocks,
Squeeze-and-Excitation channel attention, multi-layer feature aggregation,
and attentive statistics pooling producing L2-normalized 192-D embeddings.

Missing or unverified checkpoints refuse inference and report MODEL_UNAVAILABLE.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F
import torchaudio.transforms as T

from ai_engine.audio.speaker_verification.provenance import (
    ModelProvenanceRecord,
    verify_checkpoint_integrity,
)
from ai_engine.audio.speaker_verification.speechbrain_ecapa import (
    SpeechBrainECAPATDNN,
    extract_speechbrain_fbank,
)


class _Conv1dReluBn(nn.Module):
    def __init__(
        self,
        in_channels: int,
        out_channels: int,
        kernel_size: int,
        dilation: int = 1,
    ) -> None:
        super().__init__()
        padding = ((kernel_size - 1) * dilation) // 2
        self.conv = nn.Conv1d(
            in_channels,
            out_channels,
            kernel_size=kernel_size,
            dilation=dilation,
            padding=padding,
        )
        self.bn = nn.BatchNorm1d(out_channels)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.bn(F.relu(self.conv(x)))


class _SEBlock(nn.Module):
    """Squeeze-and-Excitation channel attention block."""

    def __init__(self, channels: int, bottleneck: int = 128) -> None:
        super().__init__()
        self.fc1 = nn.Conv1d(channels, bottleneck, kernel_size=1)
        self.fc2 = nn.Conv1d(bottleneck, channels, kernel_size=1)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        scale = x.mean(dim=2, keepdim=True)
        scale = F.relu(self.fc1(scale))
        scale = torch.sigmoid(self.fc2(scale))
        return x * scale


class _SERes2Block(nn.Module):
    """ECAPA-TDNN Squeeze-Excitation Res2Net block."""

    def __init__(
        self,
        channels: int,
        kernel_size: int,
        dilation: int,
        scale: int = 8,
    ) -> None:
        super().__init__()
        if channels % scale != 0:
            raise ValueError("channels must be divisible by Res2Net scale.")
        self.scale = scale
        self.width = channels // scale
        self.tdnn1 = _Conv1dReluBn(channels, channels, kernel_size=1)
        self.convs = nn.ModuleList(
            [
                _Conv1dReluBn(
                    self.width, self.width, kernel_size=kernel_size, dilation=dilation
                )
                for _ in range(scale - 1)
            ]
        )
        self.tdnn2 = _Conv1dReluBn(channels, channels, kernel_size=1)
        self.se = _SEBlock(channels)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        residual = x
        out = self.tdnn1(x)
        splits = torch.split(out, self.width, dim=1)
        ys: list[torch.Tensor] = [splits[0]]
        for idx, conv in enumerate(self.convs):
            inp = splits[idx + 1] if idx == 0 else splits[idx + 1] + ys[-1]
            ys.append(conv(inp))
        out = torch.cat(ys, dim=1)
        out = self.tdnn2(out)
        out = self.se(out)
        return out + residual


class _AttentiveStatisticsPooling(nn.Module):
    """Attentive weighted mean and standard deviation pooling over time."""

    def __init__(self, channels: int, attention_channels: int = 128) -> None:
        super().__init__()
        self.tdnn = _Conv1dReluBn(channels * 3, attention_channels, kernel_size=1)
        self.attention = nn.Conv1d(attention_channels, channels, kernel_size=1)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        # Global context concatenation (mean + std across time)
        mean = x.mean(dim=2, keepdim=True)
        std = torch.sqrt(torch.var(x, dim=2, unbiased=False, keepdim=True).clamp(min=1e-9))
        global_x = torch.cat(
            [x, mean.expand_as(x), std.expand_as(x)],
            dim=1,
        )
        attn = torch.tanh(self.tdnn(global_x))
        attn_weights = F.softmax(self.attention(attn), dim=2)
        weighted_mean = torch.sum(x * attn_weights, dim=2)
        weighted_var = torch.sum(((x - weighted_mean.unsqueeze(2)) ** 2) * attn_weights, dim=2)
        weighted_std = torch.sqrt(weighted_var.clamp(min=1e-9))
        return torch.cat([weighted_mean, weighted_std], dim=1)


class ECAPATDNN(nn.Module):
    """PyTorch ECAPA-TDNN speaker embedding backbone."""

    def __init__(
        self,
        *,
        in_mels: int = 80,
        channels: int = 512,
        embedding_dim: int = 192,
    ) -> None:
        super().__init__()
        self.in_mels = in_mels
        self.channels = channels
        self.embedding_dim = embedding_dim

        self.layer1 = _Conv1dReluBn(in_mels, channels, kernel_size=5, dilation=1)
        self.layer2 = _SERes2Block(channels, kernel_size=3, dilation=2, scale=8)
        self.layer3 = _SERes2Block(channels, kernel_size=3, dilation=3, scale=8)
        self.layer4 = _SERes2Block(channels, kernel_size=3, dilation=4, scale=8)

        self.mfa = _Conv1dReluBn(channels * 3, channels * 3, kernel_size=1)
        self.asp = _AttentiveStatisticsPooling(channels * 3)
        self.asp_bn = nn.BatchNorm1d(channels * 6)
        self.fc = nn.Linear(channels * 6, embedding_dim)
        self.fc_bn = nn.BatchNorm1d(embedding_dim)

    def forward(self, mel_features: torch.Tensor) -> torch.Tensor:
        """Forward pass: (batch, in_mels, frames) -> (batch, embedding_dim) L2-normalized."""
        x1 = self.layer1(mel_features)
        x2 = self.layer2(x1)
        x3 = self.layer3(x2)
        x4 = self.layer4(x3)

        mfa_in = torch.cat([x2, x3, x4], dim=1)
        mfa_out = self.mfa(mfa_in)
        pooled = self.asp_bn(self.asp(mfa_out))
        emb = self.fc_bn(self.fc(pooled))
        return F.normalize(emb, p=2, dim=1)


@dataclass(frozen=True)
class EmbeddingExtractionOutput:
    """Result of embedding extraction including availability status."""

    available: bool
    embedding: np.ndarray | None  # shape: (embedding_dim,), float32, unit L2 norm
    model_version: str
    failure_reason: str | None = None


class EcapaTdnnEmbedder:
    """Loads verified ECAPA-TDNN checkpoints and extracts speaker embeddings."""

    def __init__(
        self,
        *,
        checkpoint_path: str | Path | None = None,
        provenance: ModelProvenanceRecord | None = None,
        device: str = "cpu",
        channels: int = 512,
    ) -> None:
        self._provenance = provenance or ModelProvenanceRecord()
        self._device = torch.device(device)
        self._channels = channels
        self._model: nn.Module | None = None
        self._uses_speechbrain_fbank = False
        self._mel = T.MelSpectrogram(
            sample_rate=self._provenance.input_sample_rate_hz,
            n_fft=400,
            win_length=400,
            hop_length=160,
            n_mels=80,
            f_min=20.0,
            f_max=7600.0,
        ).to(self._device)
        self._mel_sb = T.MelSpectrogram(
            sample_rate=self._provenance.input_sample_rate_hz,
            n_fft=400,
            win_length=400,
            hop_length=160,
            n_mels=80,
            f_min=0.0,
            f_max=8000.0,
        ).to(self._device)
        self._load_error: str | None = None
        self._loaded_sha256: str | None = None

        if checkpoint_path is not None:
            self.load_checkpoint(checkpoint_path)
        else:
            self._load_error = "No ECAPA-TDNN checkpoint provided."

    @property
    def is_available(self) -> bool:
        return self._model is not None

    @property
    def provenance(self) -> ModelProvenanceRecord:
        return self._provenance

    @property
    def load_error(self) -> str | None:
        return self._load_error

    @property
    def loaded_sha256(self) -> str | None:
        return self._loaded_sha256

    def load_checkpoint(self, checkpoint_path: str | Path) -> bool:
        """Verify checkpoint hash and load ECAPATDNN weights safely."""
        verification = verify_checkpoint_integrity(checkpoint_path, self._provenance)
        if not verification.is_valid or verification.checkpoint_path is None:
            self._model = None
            self._load_error = verification.failure_reason
            self._loaded_sha256 = None
            return False

        try:
            payload = torch.load(
                verification.checkpoint_path,
                map_location=self._device,
                weights_only=True,
            )
            state_dict = (
                payload["state_dict"]
                if isinstance(payload, dict) and "state_dict" in payload
                else payload
            )
            is_speechbrain = isinstance(state_dict, dict) and "blocks.0.conv.conv.weight" in state_dict
            if is_speechbrain:
                model: nn.Module = SpeechBrainECAPATDNN(
                    input_size=80,
                    lin_neurons=self._provenance.embedding_dim,
                ).to(self._device)
            else:
                model = ECAPATDNN(
                    in_mels=80,
                    channels=self._channels,
                    embedding_dim=self._provenance.embedding_dim,
                ).to(self._device)
            model.load_state_dict(state_dict, strict=True)
            model.eval()
        except Exception as exc:
            self._model = None
            self._uses_speechbrain_fbank = False
            self._load_error = f"Failed to load ECAPA-TDNN checkpoint: {exc}"
            self._loaded_sha256 = None
            return False

        self._model = model
        self._uses_speechbrain_fbank = is_speechbrain
        self._load_error = None
        self._loaded_sha256 = verification.actual_sha256
        return True

    def extract_embedding(self, waveform_mono_16khz: torch.Tensor | np.ndarray) -> EmbeddingExtractionOutput:
        """Extract a finite, L2-normalized float32 speaker embedding."""
        if self._model is None:
            return EmbeddingExtractionOutput(
                available=False,
                embedding=None,
                model_version="unavailable",
                failure_reason=self._load_error or "ECAPA-TDNN model unavailable.",
            )

        tensor = (
            waveform_mono_16khz
            if isinstance(waveform_mono_16khz, torch.Tensor)
            else torch.as_tensor(waveform_mono_16khz, dtype=torch.float32)
        )
        if tensor.ndim == 1:
            tensor = tensor.unsqueeze(0)
        if tensor.ndim != 2 or tensor.shape[0] != 1:
            raise ValueError(f"Expected mono waveform shape (1, N); got {tuple(tensor.shape)}.")
        if tensor.shape[1] < 400:
            raise ValueError("Waveform too short (<400 samples) for STFT/Mel extraction.")

        with torch.inference_mode():
            wav = tensor.to(self._device, dtype=torch.float32)
            if self._uses_speechbrain_fbank:
                norm_mel = extract_speechbrain_fbank(wav, mel_transform=self._mel_sb)
            else:
                mel = self._mel(wav)
                log_mel = torch.log(mel.clamp(min=1e-6))
                # Per-utterance Cepstral Mean and Variance Normalization (CMVN)
                mean = log_mel.mean(dim=-1, keepdim=True)
                std = log_mel.std(dim=-1, unbiased=False, keepdim=True).clamp(min=1e-6)
                norm_mel = (log_mel - mean) / std
            emb_tensor = self._model(norm_mel)
            emb = emb_tensor.squeeze(0).detach().cpu().numpy().astype(np.float32, copy=False)

        if emb.shape != (self._provenance.embedding_dim,) or not np.all(np.isfinite(emb)):
            raise RuntimeError("ECAPA-TDNN produced invalid or non-finite embedding.")

        return EmbeddingExtractionOutput(
            available=True,
            embedding=emb,
            model_version=self._provenance.model_version,
            failure_reason=None,
        )
