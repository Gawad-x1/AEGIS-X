"""Exact SpeechBrain-compatible ECAPA-TDNN weight loader (Apache-2.0) (AX-301 / AX-303).

Loads `speechbrain/spkrec-ecapa-voxceleb` `embedding_model.ckpt` with
`strict=True` and computes SpeechBrain-compatible 80-bin log10-Mel features
with sentence-level mean subtraction.
"""

from __future__ import annotations

import torch
import torch.nn as nn
import torch.nn.functional as F
import torchaudio.transforms as T


class _SBConv1d(nn.Module):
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
            padding_mode="reflect",
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.conv(x)


class _SBBatchNorm1d(nn.Module):
    def __init__(self, num_features: int) -> None:
        super().__init__()
        self.norm = nn.BatchNorm1d(num_features)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.norm(x)


class _SBTDNNBlock(nn.Module):
    def __init__(
        self,
        in_channels: int,
        out_channels: int,
        kernel_size: int,
        dilation: int = 1,
    ) -> None:
        super().__init__()
        self.conv = _SBConv1d(in_channels, out_channels, kernel_size, dilation=dilation)
        self.activation = nn.ReLU()
        self.norm = _SBBatchNorm1d(out_channels)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.norm(self.activation(self.conv(x)))


class _SBRes2NetBlock(nn.Module):
    def __init__(
        self,
        in_channels: int,
        out_channels: int,
        scale: int = 8,
        kernel_size: int = 3,
        dilation: int = 1,
    ) -> None:
        super().__init__()
        width = in_channels // scale
        self.scale = scale
        self.blocks = nn.ModuleList(
            [
                _SBTDNNBlock(width, width, kernel_size=kernel_size, dilation=dilation)
                for _ in range(scale - 1)
            ]
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        y: list[torch.Tensor] = []
        for idx, x_slice in enumerate(torch.chunk(x, self.scale, dim=1)):
            if idx == 0:
                y.append(x_slice)
            elif idx == 1:
                y.append(self.blocks[idx - 1](x_slice))
            else:
                y.append(self.blocks[idx - 1](x_slice + y[-1]))
        return torch.cat(y, dim=1)


class _SBSEBlock(nn.Module):
    def __init__(self, in_channels: int, se_channels: int, out_channels: int) -> None:
        super().__init__()
        self.conv1 = _SBConv1d(in_channels, se_channels, kernel_size=1)
        self.relu = nn.ReLU(inplace=True)
        self.conv2 = _SBConv1d(se_channels, out_channels, kernel_size=1)
        self.sigmoid = nn.Sigmoid()

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        s = x.mean(dim=2, keepdim=True)
        s = self.relu(self.conv1(s))
        s = self.sigmoid(self.conv2(s))
        return s * x


class _SBSERes2NetBlock(nn.Module):
    def __init__(
        self,
        in_channels: int,
        out_channels: int,
        res2net_scale: int = 8,
        se_channels: int = 128,
        kernel_size: int = 3,
        dilation: int = 1,
    ) -> None:
        super().__init__()
        self.tdnn1 = _SBTDNNBlock(in_channels, out_channels, kernel_size=1, dilation=1)
        self.res2net_block = _SBRes2NetBlock(
            out_channels, out_channels, scale=res2net_scale, kernel_size=kernel_size, dilation=dilation
        )
        self.tdnn2 = _SBTDNNBlock(out_channels, out_channels, kernel_size=1, dilation=1)
        self.se_block = _SBSEBlock(out_channels, se_channels, out_channels)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        residual = x
        x = self.tdnn1(x)
        x = self.res2net_block(x)
        x = self.tdnn2(x)
        x = self.se_block(x)
        return x + residual


class _SBAttentiveStatisticsPooling(nn.Module):
    def __init__(self, channels: int, attention_channels: int = 128) -> None:
        super().__init__()
        self.tdnn = _SBTDNNBlock(channels * 3, attention_channels, kernel_size=1, dilation=1)
        self.conv = _SBConv1d(attention_channels, channels, kernel_size=1, dilation=1)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        mean = x.mean(dim=2, keepdim=True)
        std = torch.sqrt(torch.var(x, dim=2, unbiased=False, keepdim=True).clamp(min=1e-12))
        attn = torch.cat([x, mean.expand_as(x), std.expand_as(x)], dim=1)
        attn = self.conv(torch.tanh(self.tdnn(attn)))
        attn = F.softmax(attn, dim=2)
        mean_w = torch.sum(attn * x, dim=2)
        var_w = torch.sum(attn * ((x - mean_w.unsqueeze(2)) ** 2), dim=2)
        std_w = torch.sqrt(var_w.clamp(min=1e-12))
        return torch.cat([mean_w, std_w], dim=1).unsqueeze(2)


class SpeechBrainECAPATDNN(nn.Module):
    """Exact state-dict match for `speechbrain/spkrec-ecapa-voxceleb`."""

    def __init__(
        self,
        *,
        input_size: int = 80,
        lin_neurons: int = 192,
        channels: tuple[int, ...] = (1024, 1024, 1024, 1024, 3072),
        kernel_sizes: tuple[int, ...] = (5, 3, 3, 3, 1),
        dilations: tuple[int, ...] = (1, 2, 3, 4, 1),
        attention_channels: int = 128,
        res2net_scale: int = 8,
        se_channels: int = 128,
    ) -> None:
        super().__init__()
        self.blocks = nn.ModuleList(
            [
                _SBTDNNBlock(
                    input_size,
                    channels[0],
                    kernel_size=kernel_sizes[0],
                    dilation=dilations[0],
                )
            ]
        )
        for idx in range(1, len(channels) - 1):
            self.blocks.append(
                _SBSERes2NetBlock(
                    channels[idx - 1],
                    channels[idx],
                    res2net_scale=res2net_scale,
                    se_channels=se_channels,
                    kernel_size=kernel_sizes[idx],
                    dilation=dilations[idx],
                )
            )
        self.mfa = _SBTDNNBlock(
            channels[-1], channels[-1], kernel_size=kernel_sizes[-1], dilation=dilations[-1]
        )
        self.asp = _SBAttentiveStatisticsPooling(channels[-1], attention_channels=attention_channels)
        self.asp_bn = _SBBatchNorm1d(channels[-1] * 2)
        self.fc = _SBConv1d(channels[-1] * 2, lin_neurons, kernel_size=1)

    def forward(self, x_feats: torch.Tensor) -> torch.Tensor:
        """Forward pass: (batch, n_mels, frames) -> (batch, 192) L2-normalized embedding."""
        hidden_outputs: list[torch.Tensor] = []
        h = x_feats
        for layer in self.blocks:
            h = layer(h)
            hidden_outputs.append(h)

        # SpeechBrain concatenates block 1, 2, 3 outputs (skipping block 0)
        cat = torch.cat(hidden_outputs[1:], dim=1)
        mfa_out = self.mfa(cat)
        pooled = self.asp_bn(self.asp(mfa_out))
        emb = self.fc(pooled).squeeze(2)
        return F.normalize(emb, p=2, dim=1)


def extract_speechbrain_fbank(
    waveform_mono_16khz: torch.Tensor, *, mel_transform: T.MelSpectrogram
) -> torch.Tensor:
    """Compute SpeechBrain-compatible 80-bin log10-Mel features with sentence mean norm."""
    mel = mel_transform(waveform_mono_16khz)
    log10_mel = 10.0 * torch.log10(mel.clamp(min=1e-10))
    return log10_mel - log10_mel.mean(dim=-1, keepdim=True)
