"""PyTorch RawNet2 comparative anti-spoofing baseline (AX-405).

Implements Tak et al. (ICASSP 2021) RawNet2 (`SincConv1d` -> 6x 1D FMS ResBlocks
-> GRU -> FC -> [bonafide, spoof] logits) for direct comparison with AASIST
on identical dataset splits and evaluation protocols.
"""

from __future__ import annotations

import torch
import torch.nn as nn
import torch.nn.functional as F

from ai_engine.audio.anti_spoofing.sinc_conv import SincConv1d


class _ResidualBlockFMS1d(nn.Module):
    """1D ResBlock with Feature Map Scaling (FMS) attention."""

    def __init__(self, in_ch: int, out_ch: int, *, first: bool = False) -> None:
        super().__init__()
        self.first = first
        self.bn1 = nn.BatchNorm1d(in_ch) if not first else nn.Identity()
        self.lrelu = nn.LeakyReLU(0.3)
        self.conv1 = nn.Conv1d(in_ch, out_ch, kernel_size=3, padding=1)
        self.bn2 = nn.BatchNorm1d(out_ch)
        self.conv2 = nn.Conv1d(out_ch, out_ch, kernel_size=3, padding=1)
        self.downsample = (
            nn.Conv1d(in_ch, out_ch, kernel_size=1, bias=False) if in_ch != out_ch else None
        )
        self.mp = nn.MaxPool1d(3)
        self.fms_fc = nn.Linear(out_ch, out_ch)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        identity = x
        out = x if self.first else self.lrelu(self.bn1(x))
        out = self.conv1(out)
        out = self.lrelu(self.bn2(out))
        out = self.conv2(out)

        if self.downsample is not None:
            identity = self.downsample(identity)
        out = self.mp(out + identity)

        # Feature Map Scaling (channel attention)
        scale = torch.sigmoid(self.fms_fc(out.mean(dim=-1))).unsqueeze(-1)
        return out * scale + scale


class RawNet2Model(nn.Module):
    """RawNet2 baseline classifier emitting [bonafide, spoof] logits."""

    def __init__(
        self,
        *,
        sinc_channels: int = 70,
        sinc_kernel_size: int = 129,
        sample_rate_hz: int = 16000,
        block_channels: tuple[int, ...] = (128, 128, 256, 256, 256, 256),
        gru_hidden: int = 256,
        fc_dim: int = 256,
    ) -> None:
        super().__init__()
        self.sinc = SincConv1d(
            out_channels=sinc_channels,
            kernel_size=sinc_kernel_size,
            sample_rate_hz=sample_rate_hz,
        )
        self.first_bn = nn.BatchNorm1d(sinc_channels)
        self.lrelu = nn.LeakyReLU(0.3)

        blocks: list[nn.Module] = []
        in_c = sinc_channels
        for idx, out_c in enumerate(block_channels):
            blocks.append(_ResidualBlockFMS1d(in_c, out_c, first=(idx == 0)))
            in_c = out_c
        self.res_blocks = nn.Sequential(*blocks)

        self.bn_before_gru = nn.BatchNorm1d(in_c)
        self.gru = nn.GRU(
            input_size=in_c,
            hidden_size=gru_hidden,
            num_layers=2,
            batch_first=True,
        )
        self.fc1 = nn.Linear(gru_hidden, fc_dim)
        self.fc_out = nn.Linear(fc_dim, 2)

    def forward(self, waveforms: torch.Tensor) -> torch.Tensor:
        """Forward pass: (batch, 1, samples) or (batch, samples) -> (batch, 2) logits."""
        if waveforms.ndim == 2:
            waveforms = waveforms.unsqueeze(1)
        if waveforms.ndim != 3 or waveforms.shape[1] != 1:
            raise ValueError(f"Expected waveform shape (B, 1, T); got {tuple(waveforms.shape)}.")

        x = torch.abs(self.sinc(waveforms))
        x = F.max_pool1d(x, kernel_size=3, stride=3)
        x = self.lrelu(self.first_bn(x))
        x = self.res_blocks(x)
        x = self.lrelu(self.bn_before_gru(x))

        seq = x.transpose(1, 2)  # (B, T', C)
        if hasattr(self.gru, "flatten_parameters"):
            self.gru.flatten_parameters()
        gru_out, _ = self.gru(seq)
        last_hidden = gru_out[:, -1, :]
        hidden = self.lrelu(self.fc1(last_hidden))
        return self.fc_out(hidden)
