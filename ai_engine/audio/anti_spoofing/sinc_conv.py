"""Shared SincConv1d raw-waveform filterbank frontend for AASIST and RawNet2."""

from __future__ import annotations

import math

import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F


class SincConv1d(nn.Module):
    """Learnable Mel-spaced bandpass Sinc filterbank (Ravanelli & Bengio, 2018)."""

    def __init__(
        self,
        out_channels: int = 70,
        kernel_size: int = 129,
        sample_rate_hz: int = 16000,
        min_low_hz: float = 50.0,
        min_band_hz: float = 50.0,
    ) -> None:
        super().__init__()
        if kernel_size % 2 == 0:
            kernel_size += 1
        self.out_channels = out_channels
        self.kernel_size = kernel_size
        self.sample_rate_hz = sample_rate_hz
        self.min_low_hz = min_low_hz
        self.min_band_hz = min_band_hz

        low_hz = 30.0
        high_hz = sample_rate_hz / 2.0 - (min_low_hz + min_band_hz)
        mel = np.linspace(
            2595.0 * np.log10(1.0 + low_hz / 700.0),
            2595.0 * np.log10(1.0 + high_hz / 700.0),
            out_channels + 1,
        )
        hz = 700.0 * (10.0 ** (mel / 2595.0) - 1.0)

        self.low_hz_ = nn.Parameter(torch.tensor(hz[:-1], dtype=torch.float32).view(-1, 1))
        self.band_hz_ = nn.Parameter(
            torch.tensor(np.diff(hz), dtype=torch.float32).view(-1, 1)
        )

        n_lin = torch.linspace(0, (kernel_size / 2) - 1, steps=kernel_size // 2)
        window = 0.54 - 0.46 * torch.cos(2.0 * math.pi * n_lin / kernel_size)
        n = 2.0 * math.pi * torch.arange(-(kernel_size // 2), 0.0).view(1, -1) / sample_rate_hz

        self.register_buffer("window_", window.view(1, -1))
        self.register_buffer("n_", n)

    def forward(self, waveforms: torch.Tensor) -> torch.Tensor:
        """Apply Sinc bandpass filters to shape (batch, 1, samples)."""
        low = self.min_low_hz + torch.abs(self.low_hz_)
        high = torch.clamp(
            low + self.min_band_hz + torch.abs(self.band_hz_),
            self.min_low_hz,
            self.sample_rate_hz / 2.0,
        )
        band = (high - low)[:, 0]

        f_times_t_low = torch.matmul(low, self.n_)
        f_times_t_high = torch.matmul(high, self.n_)

        band_pass_left = (
            (torch.sin(f_times_t_high) - torch.sin(f_times_t_low)) / (self.n_ / 2.0)
        ) * self.window_
        band_pass_center = 2.0 * band.view(-1, 1)
        band_pass_right = torch.flip(band_pass_left, dims=[1])

        filters = torch.cat([band_pass_left, band_pass_center, band_pass_right], dim=1)
        filters = filters / (2.0 * band[:, None])
        filters = filters.view(self.out_channels, 1, self.kernel_size)

        return F.conv1d(waveforms, filters, stride=1, padding=self.kernel_size // 2)
