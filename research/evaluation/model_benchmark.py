"""Model optimization, dynamic quantization, size, and latency trade-off benchmark (AX-410)."""

from __future__ import annotations

from dataclasses import asdict, dataclass
import io
import json
from pathlib import Path
import time

import torch
import torch.nn as nn


@dataclass(frozen=True)
class ModelOptimizationReport:
    """Measured FP32 vs dynamic INT8 size, latency, and logit parity report."""

    model_name: str
    parameter_count: int
    fp32_size_mb: float
    int8_size_mb: float
    size_reduction_ratio: float
    fp32_mean_latency_ms: float
    int8_mean_latency_ms: float
    max_logit_diff: float
    device: str


def _serialized_size_mb(model: nn.Module) -> float:
    buf = io.BytesIO()
    torch.save(model.state_dict(), buf)
    return buf.tell() / (1024.0 * 1024.0)


def _measure_mean_latency_ms(
    model: nn.Module, sample_input: torch.Tensor, *, warmup: int = 2, runs: int = 5
) -> float:
    model.eval()
    with torch.inference_mode():
        for _ in range(warmup):
            _ = model(sample_input)
        start = time.perf_counter()
        for _ in range(runs):
            _ = model(sample_input)
        elapsed_ms = (time.perf_counter() - start) * 1000.0
    return elapsed_ms / max(1, runs)


def benchmark_model_quantization(
    *,
    model: nn.Module,
    sample_input: torch.Tensor,
    model_name: str,
    runs: int = 5,
    output_json_path: str | Path | None = None,
) -> ModelOptimizationReport:
    """Evaluate dynamic INT8 quantization impact on size, latency, and output parity."""
    model.eval()
    param_count = sum(p.numel() for p in model.parameters())
    fp32_mb = _serialized_size_mb(model)
    fp32_ms = _measure_mean_latency_ms(model, sample_input, warmup=1, runs=runs)

    with torch.inference_mode():
        fp32_out = model(sample_input)

    quantized = torch.ao.quantization.quantize_dynamic(
        model,
        {nn.Linear, nn.GRU},
        dtype=torch.qint8,
    )
    int8_mb = _serialized_size_mb(quantized)
    int8_ms = _measure_mean_latency_ms(quantized, sample_input, warmup=1, runs=runs)

    with torch.inference_mode():
        int8_out = quantized(sample_input)

    max_diff = float(torch.max(torch.abs(fp32_out - int8_out)).item())
    reduction = (fp32_mb - int8_mb) / fp32_mb if fp32_mb > 0 else 0.0

    report = ModelOptimizationReport(
        model_name=model_name,
        parameter_count=param_count,
        fp32_size_mb=round(fp32_mb, 4),
        int8_size_mb=round(int8_mb, 4),
        size_reduction_ratio=round(reduction, 4),
        fp32_mean_latency_ms=round(fp32_ms, 3),
        int8_mean_latency_ms=round(int8_ms, 3),
        max_logit_diff=round(max_diff, 6),
        device="cpu",
    )

    if output_json_path is not None:
        out_path = Path(output_json_path)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(asdict(report), indent=2, sort_keys=True), encoding="utf-8")

    return report
