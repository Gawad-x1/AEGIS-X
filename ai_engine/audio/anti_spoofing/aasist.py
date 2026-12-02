"""PyTorch AASIST model for audio anti-spoofing (AX-403).

Implements Jung et al. (ICASSP 2022) Integrated Spectro-Temporal Graph
Attention Network (`SincConv1d` -> 2D Residual Encoder -> Spectral & Temporal
Graph Attention -> Heterogeneous Stack GAL -> [bonafide, spoof] logits).
"""

from __future__ import annotations

import torch
import torch.nn as nn
import torch.nn.functional as F

from ai_engine.audio.anti_spoofing.sinc_conv import SincConv1d


class _ResidualBlock2d(nn.Module):
    """2D pre-activation residual block for spectro-temporal feature extraction."""

    def __init__(self, in_ch: int, out_ch: int, *, first: bool = False) -> None:
        super().__init__()
        self.first = first
        self.bn1 = nn.BatchNorm2d(in_ch) if not first else nn.Identity()
        self.lrelu = nn.LeakyReLU(0.3)
        self.conv1 = nn.Conv2d(in_ch, out_ch, kernel_size=(2, 3), padding=(1, 1))
        self.bn2 = nn.BatchNorm2d(out_ch)
        self.conv2 = nn.Conv2d(out_ch, out_ch, kernel_size=(2, 3), padding=(0, 1))
        self.downsample = (
            nn.Conv2d(in_ch, out_ch, kernel_size=1, bias=False) if in_ch != out_ch else None
        )
        self.mp = nn.MaxPool2d((1, 3))

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        identity = x
        out = x if self.first else self.lrelu(self.bn1(x))
        out = self.conv1(out)
        out = self.lrelu(self.bn2(out))
        out = self.conv2(out)

        if self.downsample is not None:
            identity = self.downsample(identity)

        # Align spatial dimensions if odd height occurred during conv
        if identity.shape[2:] != out.shape[2:]:
            out = F.interpolate(out, size=identity.shape[2:], mode="nearest")

        out = out + identity
        return self.mp(out)


class _GraphAttentionLayer(nn.Module):
    """Homogeneous Graph Attention Layer (GAL) for spectral or temporal graphs."""

    def __init__(self, in_dim: int, out_dim: int, *, temperature: float = 1.0) -> None:
        super().__init__()
        self.proj = nn.Linear(in_dim, out_dim)
        self.att_proj = nn.Linear(out_dim, out_dim)
        self.att_vec = nn.Parameter(torch.randn(out_dim, 1) * 0.1)
        self.bn = nn.BatchNorm1d(out_dim)
        self.lrelu = nn.LeakyReLU(0.3)
        self.temperature = temperature
        self.skip = nn.Linear(in_dim, out_dim) if in_dim != out_dim else nn.Identity()

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        # x: (B, N, in_dim)
        h = self.proj(x)
        # Pairwise additive attention over graph nodes
        hi = h.unsqueeze(2)
        hj = h.unsqueeze(1)
        pair = torch.tanh(self.att_proj(hi * hj))
        scores = torch.matmul(pair, self.att_vec).squeeze(-1) / self.temperature
        attn = F.softmax(scores, dim=-1)
        agg = torch.matmul(attn, h) + self.skip(x)
        agg = self.lrelu(self.bn(agg.transpose(1, 2)).transpose(1, 2))
        return agg


class _GraphPool(nn.Module):
    """Top-k graph pooling layer selecting salient spectral/temporal nodes."""

    def __init__(self, k_ratio: float, in_dim: int) -> None:
        super().__init__()
        self.k_ratio = k_ratio
        self.proj = nn.Linear(in_dim, 1)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        # x: (B, N, D)
        scores = self.proj(x).squeeze(-1)
        k = max(1, int(round(x.shape[1] * self.k_ratio)))
        topk_scores, topk_idx = torch.topk(scores, k=k, dim=1)
        gates = torch.sigmoid(topk_scores).unsqueeze(-1)
        gathered = torch.gather(x, dim=1, index=topk_idx.unsqueeze(-1).expand(-1, -1, x.shape[-1]))
        return gathered * gates


class _HeteroStackGAL(nn.Module):
    """Heterogeneous Stack Graph Attention Layer fusing spectral, temporal, and master nodes."""

    def __init__(self, dim: int) -> None:
        super().__init__()
        self.gal = _GraphAttentionLayer(dim, dim)
        self.master_gate = nn.Linear(dim * 2, dim)

    def forward(
        self,
        spec_nodes: torch.Tensor,
        temp_nodes: torch.Tensor,
        master: torch.Tensor,
    ) -> tuple[torch.Tensor, torch.Tensor, torch.Tensor]:
        n_spec = spec_nodes.shape[1]
        n_temp = temp_nodes.shape[1]
        combined = torch.cat([spec_nodes, temp_nodes, master.unsqueeze(1)], dim=1)
        updated = self.gal(combined)
        u_spec = updated[:, :n_spec, :]
        u_temp = updated[:, n_spec : n_spec + n_temp, :]
        u_master_raw = updated[:, -1, :]
        master_summary = torch.cat([u_spec.mean(dim=1) + u_temp.mean(dim=1), u_master_raw], dim=-1)
        u_master = torch.tanh(self.master_gate(master_summary))
        return u_spec, u_temp, u_master


class AASISTModel(nn.Module):
    """AASIST audio anti-spoofing classifier emitting [bonafide, spoof] logits."""

    def __init__(
        self,
        *,
        sinc_channels: int = 70,
        sinc_kernel_size: int = 129,
        sample_rate_hz: int = 16000,
        encoder_channels: tuple[int, ...] = (32, 32, 64, 64, 64, 64),
        graph_dim: int = 32,
        dropout: float = 0.2,
    ) -> None:
        super().__init__()
        self.sinc = SincConv1d(
            out_channels=sinc_channels,
            kernel_size=sinc_kernel_size,
            sample_rate_hz=sample_rate_hz,
        )
        self.first_bn = nn.BatchNorm2d(1)
        self.lrelu = nn.LeakyReLU(0.3)

        blocks: list[nn.Module] = []
        in_c = 1
        for idx, out_c in enumerate(encoder_channels):
            blocks.append(_ResidualBlock2d(in_c, out_c, first=(idx == 0)))
            in_c = out_c
        self.encoder = nn.Sequential(*blocks)

        self.spec_gal = _GraphAttentionLayer(in_c, graph_dim)
        self.spec_pool = _GraphPool(0.5, graph_dim)
        self.temp_gal = _GraphAttentionLayer(in_c, graph_dim)
        self.temp_pool = _GraphPool(0.5, graph_dim)

        self.master_param = nn.Parameter(torch.randn(1, graph_dim) * 0.05)
        self.hsgal_1 = _HeteroStackGAL(graph_dim)
        self.hsgal_2 = _HeteroStackGAL(graph_dim)

        self.drop = nn.Dropout(p=dropout)
        # Concatenate mean+max over spectral, temporal, and master representations -> 5 * graph_dim
        self.out_layer = nn.Linear(graph_dim * 5, 2)

    def forward(self, waveforms: torch.Tensor) -> torch.Tensor:
        """Forward pass: (batch, 1, samples) or (batch, samples) -> (batch, 2) logits."""
        if waveforms.ndim == 2:
            waveforms = waveforms.unsqueeze(1)
        if waveforms.ndim != 3 or waveforms.shape[1] != 1:
            raise ValueError(f"Expected waveform shape (B, 1, T); got {tuple(waveforms.shape)}.")

        x = torch.abs(self.sinc(waveforms))
        x = F.max_pool1d(x, kernel_size=3, stride=3)
        x = x.unsqueeze(1)  # (B, 1, F, T')
        x = self.lrelu(self.first_bn(x))
        feat = self.encoder(x)  # (B, C, F', T'')

        # Spectral graph nodes (collapse time via abs-max)
        spec_raw = torch.amax(torch.abs(feat), dim=3).transpose(1, 2)  # (B, F', C)
        # Temporal graph nodes (collapse frequency via abs-max)
        temp_raw = torch.amax(torch.abs(feat), dim=2).transpose(1, 2)  # (B, T'', C)

        spec_nodes = self.spec_pool(self.spec_gal(spec_raw))
        temp_nodes = self.temp_pool(self.temp_gal(temp_raw))

        master = self.master_param.expand(waveforms.shape[0], -1)
        spec_nodes, temp_nodes, master = self.hsgal_1(spec_nodes, temp_nodes, master)
        spec_nodes, temp_nodes, master = self.hsgal_2(spec_nodes, temp_nodes, master)

        readout = torch.cat(
            [
                spec_nodes.mean(dim=1),
                spec_nodes.amax(dim=1),
                temp_nodes.mean(dim=1),
                temp_nodes.amax(dim=1),
                master,
            ],
            dim=-1,
        )
        return self.out_layer(self.drop(readout))
