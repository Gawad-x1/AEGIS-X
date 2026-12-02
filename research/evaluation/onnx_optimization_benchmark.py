"""Evaluate ONNX model optimization (Dynamic INT8 & FP16 vs FP32 baseline)
for ECAPA-TDNN and AASIST (TASK 5 / AX-802).

Measures exact file size, SHA-256, ORT loadability, numerical parity vs PyTorch/FP32,
CPU inference latency (mean & p95 ms), and process RSS (MB).
Preserves FP32 as verified fallback; never fabricates metrics.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import sys
import time
from typing import Any

import numpy as np
import onnx
import onnxruntime as ort
from onnxruntime.quantization import QuantType, quantize_dynamic
import psutil
import torch

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT))

from ai_engine.audio.anti_spoofing.detector import AasistSpoofDetector, AntiSpoofProvenance
from ai_engine.audio.speaker_verification.ecapa_tdnn import EcapaTdnnEmbedder
from ai_engine.audio.speaker_verification.provenance import ModelProvenanceRecord
from ai_engine.audio.speaker_verification.speechbrain_ecapa import extract_speechbrain_fbank
from backend.app.core.config import VERIFIED_AASIST_SHA256, VERIFIED_ECAPA_SHA256

OUT_DIR = REPO_ROOT / "research" / "evaluation" / "onnx_reports"
OPT_DIR = OUT_DIR / "optimized_candidates"
OPT_DIR.mkdir(parents=True, exist_ok=True)


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _benchmark_ort(
    model_path: Path,
    input_name: str,
    input_data: np.ndarray,
    output_name: str,
    runs: int = 10,
) -> tuple[np.ndarray, float, float, float]:
    sess = ort.InferenceSession(str(model_path), providers=["CPUExecutionProvider"])
    # Warmup
    out0 = sess.run([output_name], {input_name: input_data})[0]
    latencies_ms: list[float] = []
    for _ in range(runs):
        t0 = time.perf_counter()
        sess.run([output_name], {input_name: input_data})
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)
    rss_mb = psutil.Process(os.getpid()).memory_info().rss / (1024.0 * 1024.0)
    mean_ms = float(np.mean(latencies_ms))
    p95_ms = float(np.percentile(latencies_ms, 95))
    return out0, round(mean_ms, 3), round(p95_ms, 3), round(rss_mb, 2)


def _eval_variants(
    *,
    name: str,
    fp32_path: Path,
    input_name: str,
    output_name: str,
    sample_np: np.ndarray,
    ref_out: np.ndarray,
    is_embedding: bool,
) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []

    # 1. FP32 baseline
    fp32_out, fp32_mean, fp32_p95, fp32_rss = _benchmark_ort(
        fp32_path, input_name, sample_np, output_name
    )
    fp32_diff = float(np.abs(ref_out - fp32_out).max())
    fp32_cos = (
        float(np.dot(ref_out[0], fp32_out[0]) / (np.linalg.norm(ref_out[0]) * np.linalg.norm(fp32_out[0]) + 1e-12))
        if is_embedding
        else None
    )
    results.append(
        {
            "model": name,
            "precision": "FP32",
            "path": str(fp32_path),
            "size_bytes": fp32_path.stat().st_size,
            "sha256": _sha256(fp32_path),
            "status": "VERIFIED",
            "mean_latency_ms": fp32_mean,
            "p95_latency_ms": fp32_p95,
            "rss_mb": fp32_rss,
            "max_abs_diff_vs_pytorch": round(fp32_diff, 8),
            "cosine_sim_vs_pytorch": round(fp32_cos, 8) if fp32_cos is not None else None,
        }
    )

    # 2. Dynamic INT8 quantization (QUInt8 weights) via ASCII temp directory to avoid non-ASCII path bugs in C++ shape inference
    int8_path = OPT_DIR / f"{fp32_path.stem}_int8_dynamic.onnx"
    try:
        import shutil
        import tempfile

        with tempfile.TemporaryDirectory(prefix="aegis_ort_q_") as tmpdir:
            tmp_in = Path(tmpdir) / fp32_path.name
            tmp_out = Path(tmpdir) / int8_path.name
            shutil.copy2(fp32_path, tmp_in)
            quantize_dynamic(
                model_input=str(tmp_in),
                model_output=str(tmp_out),
                weight_type=QuantType.QUInt8,
                extra_options={"EnableSubgraph": False},
            )
            shutil.copy2(tmp_out, int8_path)
        onnx.checker.check_model(onnx.load(str(int8_path)))
        int8_out, int8_mean, int8_p95, int8_rss = _benchmark_ort(
            int8_path, input_name, sample_np, output_name
        )
        int8_diff = float(np.abs(ref_out - int8_out).max())
        int8_cos = (
            float(np.dot(ref_out[0], int8_out[0]) / (np.linalg.norm(ref_out[0]) * np.linalg.norm(int8_out[0]) + 1e-12))
            if is_embedding
            else None
        )
        results.append(
            {
                "model": name,
                "precision": "INT8_DYNAMIC",
                "path": str(int8_path),
                "size_bytes": int8_path.stat().st_size,
                "sha256": _sha256(int8_path),
                "status": "VERIFIED",
                "mean_latency_ms": int8_mean,
                "p95_latency_ms": int8_p95,
                "rss_mb": int8_rss,
                "max_abs_diff_vs_pytorch": round(int8_diff, 8),
                "cosine_sim_vs_pytorch": round(int8_cos, 8) if int8_cos is not None else None,
            }
        )
    except Exception as exc:
        results.append(
            {
                "model": name,
                "precision": "INT8_DYNAMIC",
                "path": str(int8_path),
                "status": "UNSUPPORTED_OR_FAILED",
                "error": str(exc),
            }
        )

    # 3. FP16 conversion check via onnxruntime.transformers.float16
    fp16_path = OPT_DIR / f"{fp32_path.stem}_fp16.onnx"
    try:
        from onnxruntime.transformers.float16 import convert_float_to_float16  # type: ignore

        m_fp32 = onnx.load(str(fp32_path))
        m_fp16 = convert_float_to_float16(m_fp32, keep_io_types=True, disable_shape_infer=True)
        onnx.save(m_fp16, str(fp16_path))
        onnx.checker.check_model(onnx.load(str(fp16_path)))
        fp16_out, fp16_mean, fp16_p95, fp16_rss = _benchmark_ort(
            fp16_path, input_name, sample_np, output_name
        )
        fp16_diff = float(np.abs(ref_out - fp16_out).max())
        fp16_cos = (
            float(np.dot(ref_out[0], fp16_out[0]) / (np.linalg.norm(ref_out[0]) * np.linalg.norm(fp16_out[0]) + 1e-12))
            if is_embedding
            else None
        )
        results.append(
            {
                "model": name,
                "precision": "FP16",
                "path": str(fp16_path),
                "size_bytes": fp16_path.stat().st_size,
                "sha256": _sha256(fp16_path),
                "status": "VERIFIED",
                "mean_latency_ms": fp16_mean,
                "p95_latency_ms": fp16_p95,
                "rss_mb": fp16_rss,
                "max_abs_diff_vs_pytorch": round(fp16_diff, 8),
                "cosine_sim_vs_pytorch": round(fp16_cos, 8) if fp16_cos is not None else None,
            }
        )
    except Exception as exc:
        results.append(
            {
                "model": name,
                "precision": "FP16",
                "path": str(fp16_path),
                "status": "UNSUPPORTED_OR_FAILED",
                "error": str(exc),
            }
        )

    return results


def main() -> None:
    ecapa_onnx = REPO_ROOT / "models" / "ecapa_tdnn" / "ecapa_tdnn.onnx"
    aasist_onnx = REPO_ROOT / "models" / "aasist" / "aasist.onnx"

    # ECAPA-TDNN PyTorch reference on 19-harmonic speech-like waveform
    prov_e = ModelProvenanceRecord(
        model_id="speechbrain-spkrec-ecapa-voxceleb",
        model_version="speechbrain/spkrec-ecapa-voxceleb",
        architecture="SpeechBrain ECAPA-TDNN (C=1024, D=192)",
        expected_sha256=VERIFIED_ECAPA_SHA256,
        is_production_pretrained=True,
    )
    emb_m = EcapaTdnnEmbedder(
        checkpoint_path=REPO_ROOT / "models" / "ecapa_tdnn" / "embedding_model.ckpt",
        provenance=prov_e,
    )
    t64 = np.arange(32000, dtype=np.float64) / 16000.0
    wav_rich = sum((0.25 / h) * np.sin(2.0 * np.pi * 135.0 * h * t64) for h in range(1, 20)).astype(np.float32)
    with torch.inference_mode():
        fb_pt = extract_speechbrain_fbank(torch.from_numpy(wav_rich).unsqueeze(0), mel_transform=emb_m._mel_sb)
        ecapa_ref = emb_m._model(fb_pt).detach().cpu().numpy()

    ecapa_results = _eval_variants(
        name="ECAPA-TDNN",
        fp32_path=ecapa_onnx,
        input_name="fbank",
        output_name="embedding",
        sample_np=fb_pt.numpy(),
        ref_out=ecapa_ref,
        is_embedding=True,
    )

    # AASIST PyTorch reference
    prov_a = AntiSpoofProvenance(
        model_id="clovaai-aasist-asvspoof2019",
        model_version="clovaai/aasist",
        architecture="aasist_upstream",
        expected_sha256=VERIFIED_AASIST_SHA256,
    )
    det = AasistSpoofDetector(
        checkpoint_path=REPO_ROOT / "models" / "aasist" / "AASIST.pth",
        provenance=prov_a,
    )
    t2 = np.arange(64600, dtype=np.float64) / 16000.0
    wav_aas = (0.25 * np.sin(2.0 * np.pi * 210.0 * t2)).astype(np.float32).reshape(1, 1, 64600)
    with torch.inference_mode():
        aasist_ref = det._model(torch.from_numpy(wav_aas)).detach().cpu().numpy()

    aasist_results = _eval_variants(
        name="AASIST",
        fp32_path=aasist_onnx,
        input_name="waveform",
        output_name="logits",
        sample_np=wav_aas,
        ref_out=aasist_ref,
        is_embedding=False,
    )

    report = {"ecapa_tdnn": ecapa_results, "aasist": aasist_results}
    out_file = OUT_DIR / "onnx_optimization_report.json"
    out_file.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
