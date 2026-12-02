"""Official ClovaAI AASIST architecture adapter (MIT License) (AX-403 / AX-406).

Matches `clovaai/aasist/models/weights/AASIST.pth` state_dict with `strict=True`.
"""

from __future__ import annotations

import math

import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F


class _UpstreamSincConv(nn.Module):
    def __init__(self, out_channels: int = 70, kernel_size: int = 128, sample_rate: int = 16000) -> None:
        super().__init__()
        if kernel_size % 2 == 0:
            kernel_size += 1
        self.out_channels = out_channels
        self.kernel_size = kernel_size
        self.sample_rate = sample_rate

        nfft = 512
        f = (sample_rate / 2.0) * np.linspace(0, 1, int(nfft / 2) + 1)
        fmel = 2595.0 * np.log10(1.0 + f / 700.0)
        mel_grid = np.linspace(np.min(fmel), np.max(fmel), out_channels + 1)
        hz = 700.0 * (10.0 ** (mel_grid / 2595.0) - 1.0)

        hsupp = np.arange(-(kernel_size - 1) / 2, (kernel_size - 1) / 2 + 1)
        window = torch.as_tensor(np.hamming(kernel_size), dtype=torch.float32)
        band_pass = torch.zeros(out_channels, kernel_size, dtype=torch.float32)
        for idx in range(len(hz) - 1):
            fmin, fmax = hz[idx], hz[idx + 1]
            h_high = (2.0 * fmax / sample_rate) * np.sinc(2.0 * fmax * hsupp / sample_rate)
            h_low = (2.0 * fmin / sample_rate) * np.sinc(2.0 * fmin * hsupp / sample_rate)
            band_pass[idx, :] = window * torch.as_tensor(h_high - h_low, dtype=torch.float32)
        self.register_buffer("band_pass", band_pass, persistent=False)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        filters = self.band_pass.to(device=x.device, dtype=x.dtype).view(
            self.out_channels, 1, self.kernel_size
        )
        return F.conv1d(x, filters, stride=1, padding=0, dilation=1, bias=None, groups=1)


class _UpstreamResidualBlock(nn.Module):
    def __init__(self, nb_filts: list[int], first: bool = False) -> None:
        super().__init__()
        self.first = first
        if not self.first:
            self.bn1 = nn.BatchNorm2d(num_features=nb_filts[0])
        self.conv1 = nn.Conv2d(nb_filts[0], nb_filts[1], kernel_size=(2, 3), padding=(1, 1))
        self.selu = nn.SELU(inplace=True)
        self.bn2 = nn.BatchNorm2d(num_features=nb_filts[1])
        self.conv2 = nn.Conv2d(nb_filts[1], nb_filts[1], kernel_size=(2, 3), padding=(0, 1))
        self.downsample = nb_filts[0] != nb_filts[1]
        if self.downsample:
            self.conv_downsample = nn.Conv2d(
                nb_filts[0], nb_filts[1], padding=(0, 1), kernel_size=(1, 3)
            )
        self.mp = nn.MaxPool2d((1, 3))

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        identity = x
        out = self.conv1(x)
        out = self.selu(self.bn2(out))
        out = self.conv2(out)
        if self.downsample:
            identity = self.conv_downsample(identity)
        out = out + identity
        return self.mp(out)


class _UpstreamGAL(nn.Module):
    def __init__(self, in_dim: int, out_dim: int, temperature: float) -> None:
        super().__init__()
        self.att_proj = nn.Linear(in_dim, out_dim)
        self.att_weight = nn.Parameter(torch.empty(out_dim, 1))
        self.proj_with_att = nn.Linear(in_dim, out_dim)
        self.proj_without_att = nn.Linear(in_dim, out_dim)
        self.bn = nn.BatchNorm1d(out_dim)
        self.input_drop = nn.Dropout(p=0.2)
        self.act = nn.SELU(inplace=True)
        self.temp = temperature

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        x = self.input_drop(x)
        nb = x.size(1)
        x_exp = x.unsqueeze(2).expand(-1, -1, nb, -1)
        pair = x_exp * x_exp.transpose(1, 2)
        att_map = torch.matmul(torch.tanh(self.att_proj(pair)), self.att_weight) / self.temp
        att_map = F.softmax(att_map, dim=-2)
        out = self.proj_with_att(torch.matmul(att_map.squeeze(-1), x)) + self.proj_without_att(x)
        org = out.size()
        out = self.bn(out.view(-1, org[-1])).view(org)
        return self.act(out)


class _UpstreamHtrgGAL(nn.Module):
    def __init__(self, in_dim: int, out_dim: int, temperature: float) -> None:
        super().__init__()
        self.proj_type1 = nn.Linear(in_dim, in_dim)
        self.proj_type2 = nn.Linear(in_dim, in_dim)
        self.att_proj = nn.Linear(in_dim, out_dim)
        self.att_projM = nn.Linear(in_dim, out_dim)
        self.att_weight11 = nn.Parameter(torch.empty(out_dim, 1))
        self.att_weight22 = nn.Parameter(torch.empty(out_dim, 1))
        self.att_weight12 = nn.Parameter(torch.empty(out_dim, 1))
        self.att_weightM = nn.Parameter(torch.empty(out_dim, 1))
        self.proj_with_att = nn.Linear(in_dim, out_dim)
        self.proj_without_att = nn.Linear(in_dim, out_dim)
        self.proj_with_attM = nn.Linear(in_dim, out_dim)
        self.proj_without_attM = nn.Linear(in_dim, out_dim)
        self.bn = nn.BatchNorm1d(out_dim)
        self.input_drop = nn.Dropout(p=0.2)
        self.act = nn.SELU(inplace=True)
        self.temp = temperature

    def forward(
        self, x1: torch.Tensor, x2: torch.Tensor, master: torch.Tensor
    ) -> tuple[torch.Tensor, torch.Tensor, torch.Tensor]:
        n1, n2 = x1.size(1), x2.size(1)
        x = self.input_drop(torch.cat([self.proj_type1(x1), self.proj_type2(x2)], dim=1))
        nb = x.size(1)
        pair = torch.tanh(self.att_proj(x.unsqueeze(2).expand(-1, -1, nb, -1) * x.unsqueeze(1)))
        att_board = torch.zeros_like(pair[:, :, :, 0]).unsqueeze(-1)
        att_board[:, :n1, :n1, :] = torch.matmul(pair[:, :n1, :n1, :], self.att_weight11)
        att_board[:, n1:, n1:, :] = torch.matmul(pair[:, n1:, n1:, :], self.att_weight22)
        att_board[:, :n1, n1:, :] = torch.matmul(pair[:, :n1, n1:, :], self.att_weight12)
        att_board[:, n1:, :n1, :] = torch.matmul(pair[:, n1:, :n1, :], self.att_weight12)
        att_map = F.softmax(att_board / self.temp, dim=-2)

        att_m = F.softmax(
            torch.matmul(torch.tanh(self.att_projM(x * master)), self.att_weightM) / self.temp,
            dim=-2,
        )
        master_out = self.proj_with_attM(
            torch.matmul(att_m.squeeze(-1).unsqueeze(1), x)
        ) + self.proj_without_attM(master)

        out = self.proj_with_att(torch.matmul(att_map.squeeze(-1), x)) + self.proj_without_att(x)
        org = out.size()
        out = self.act(self.bn(out.view(-1, org[-1])).view(org))
        return out.narrow(1, 0, n1), out.narrow(1, n1, n2), master_out


class _UpstreamGraphPool(nn.Module):
    def __init__(self, k: float, in_dim: int, p: float) -> None:
        super().__init__()
        self.k = k
        self.sigmoid = nn.Sigmoid()
        self.proj = nn.Linear(in_dim, 1)
        self.drop = nn.Dropout(p=p) if p > 0 else nn.Identity()

    def forward(self, h: torch.Tensor) -> torch.Tensor:
        scores = self.sigmoid(self.proj(self.drop(h)))
        n_nodes = max(int(h.size(1) * self.k), 1)
        _, idx = torch.topk(scores, n_nodes, dim=1)
        return torch.gather(h * scores, 1, idx.expand(-1, -1, h.size(2)))


class UpstreamAASISTModel(nn.Module):
    """Exact state-dict match for `clovaai/aasist` `AASIST.pth`."""

    def __init__(self) -> None:
        super().__init__()
        filts = [70, [1, 32], [32, 32], [32, 64], [64, 64]]
        gat_dims = [64, 32]
        pool_ratios = [0.5, 0.7, 0.5, 0.5]
        temperatures = [2.0, 2.0, 100.0, 100.0]

        self.conv_time = _UpstreamSincConv(out_channels=70, kernel_size=128)
        self.first_bn = nn.BatchNorm2d(num_features=1)
        self.drop = nn.Dropout(0.5, inplace=True)
        self.drop_way = nn.Dropout(0.2, inplace=True)
        self.selu = nn.SELU(inplace=True)

        self.encoder = nn.Sequential(
            nn.Sequential(_UpstreamResidualBlock(filts[1], first=True)),
            nn.Sequential(_UpstreamResidualBlock(filts[2])),
            nn.Sequential(_UpstreamResidualBlock(filts[3])),
            nn.Sequential(_UpstreamResidualBlock(filts[4])),
            nn.Sequential(_UpstreamResidualBlock(filts[4])),
            nn.Sequential(_UpstreamResidualBlock(filts[4])),
        )
        self.pos_S = nn.Parameter(torch.empty(1, 23, 64))
        self.master1 = nn.Parameter(torch.empty(1, 1, gat_dims[0]))
        self.master2 = nn.Parameter(torch.empty(1, 1, gat_dims[0]))

        self.GAT_layer_S = _UpstreamGAL(64, gat_dims[0], temperatures[0])
        self.GAT_layer_T = _UpstreamGAL(64, gat_dims[0], temperatures[1])
        self.HtrgGAT_layer_ST11 = _UpstreamHtrgGAL(gat_dims[0], gat_dims[1], temperatures[2])
        self.HtrgGAT_layer_ST12 = _UpstreamHtrgGAL(gat_dims[1], gat_dims[1], temperatures[2])
        self.HtrgGAT_layer_ST21 = _UpstreamHtrgGAL(gat_dims[0], gat_dims[1], temperatures[2])
        self.HtrgGAT_layer_ST22 = _UpstreamHtrgGAL(gat_dims[1], gat_dims[1], temperatures[2])

        self.pool_S = _UpstreamGraphPool(pool_ratios[0], gat_dims[0], 0.3)
        self.pool_T = _UpstreamGraphPool(pool_ratios[1], gat_dims[0], 0.3)
        self.pool_hS1 = _UpstreamGraphPool(pool_ratios[2], gat_dims[1], 0.3)
        self.pool_hT1 = _UpstreamGraphPool(pool_ratios[2], gat_dims[1], 0.3)
        self.pool_hS2 = _UpstreamGraphPool(pool_ratios[2], gat_dims[1], 0.3)
        self.pool_hT2 = _UpstreamGraphPool(pool_ratios[2], gat_dims[1], 0.3)

        self.out_layer = nn.Linear(5 * gat_dims[1], 2)

    def forward(self, waveforms: torch.Tensor) -> torch.Tensor:
        """Forward pass: (B, 1, 64600) or (B, 64600) -> (B, 2) [spoof, bonafide] logits.

        Note: ClovaAI AASIST outputs class 0=spoof, class 1=bonafide!
        We reorder logits to AEGIS-X canonical [bonafide, spoof] so index 1 is always spoof!
        """
        if waveforms.ndim == 3:
            waveforms = waveforms.squeeze(1)
        x = self.conv_time(waveforms.unsqueeze(1)).unsqueeze(1)
        x = self.selu(self.first_bn(F.max_pool2d(torch.abs(x), (3, 3))))
        e = self.encoder(x)

        e_s, _ = torch.max(torch.abs(e), dim=3)
        e_s = e_s.transpose(1, 2) + self.pos_S
        out_s = self.pool_S(self.GAT_layer_S(e_s))

        e_t, _ = torch.max(torch.abs(e), dim=2)
        out_t = self.pool_T(self.GAT_layer_T(e_t.transpose(1, 2)))

        out_t1, out_s1, m1 = self.HtrgGAT_layer_ST11(out_t, out_s, self.master1)
        out_s1, out_t1 = self.pool_hS1(out_s1), self.pool_hT1(out_t1)
        dt1, ds1, dm1 = self.HtrgGAT_layer_ST12(out_t1, out_s1, m1)
        out_t1, out_s1, m1 = out_t1 + dt1, out_s1 + ds1, m1 + dm1

        out_t2, out_s2, m2 = self.HtrgGAT_layer_ST21(out_t, out_s, self.master2)
        out_s2, out_t2 = self.pool_hS2(out_s2), self.pool_hT2(out_t2)
        dt2, ds2, dm2 = self.HtrgGAT_layer_ST22(out_t2, out_s2, m2)
        out_t2, out_s2, m2 = out_t2 + dt2, out_s2 + ds2, m2 + dm2

        out_t = torch.max(self.drop_way(out_t1), self.drop_way(out_t2))
        out_s = torch.max(self.drop_way(out_s1), self.drop_way(out_s2))
        master = torch.max(self.drop_way(m1), self.drop_way(m2))

        t_max, _ = torch.max(torch.abs(out_t), dim=1)
        s_max, _ = torch.max(torch.abs(out_s), dim=1)
        last_hidden = torch.cat(
            [t_max, out_t.mean(dim=1), s_max, out_s.mean(dim=1), master.squeeze(1)], dim=1
        )
        upstream_logits = self.out_layer(self.drop(last_hidden))
        # ClovaAI AASIST protocol: index 0 = spoof, index 1 = bonafide -> swap to [bonafide, spoof]
        return torch.stack([upstream_logits[:, 1], upstream_logits[:, 0]], dim=1)
