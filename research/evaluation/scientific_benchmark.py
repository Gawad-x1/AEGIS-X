"""Scientific system & reproducibility benchmark runner for AEGIS-X (AX-410 / AX-1102..1106).

Measures ONLY actual observed system latency (ms), CPU utilization (%), and RSS RAM (MB)
on loaded verified checkpoints. Refuses to fabricate real-world biometric EER/FAR/FRR/APCER
metrics when external labeled dataset manifests (VoxCeleb / ASVspoof / URLhaus) are absent.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import json
import os
from pathlib import Path
import sys
import time

import numpy as np
import psutil

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from ai_engine.audio.anti_spoofing import AasistSpoofDetector, AntiSpoofProvenance
from ai_engine.audio.liveness import WhisperTransformersAsrEngine
from ai_engine.audio.speaker_verification import (
    EcapaTdnnEmbedder,
    ModelProvenanceRecord,
)
from backend.app.core.config import VERIFIED_AASIST_SHA256, VERIFIED_ECAPA_SHA256

REPO_ROOT = Path(__file__).resolve().parents[2]


@dataclass(frozen=True)
class InferenceResourceMetrics:
    module_name: str
    model_version: str
    checkpoint_sha256: str | None
    runs: int
    mean_latency_ms: float
    p95_latency_ms: float
    cpu_time_delta_s: float
    rss_before_mb: float
    rss_after_mb: float
    note: str


def _benchmark_callable(
    *,
    module_name: str,
    model_version: str,
    checkpoint_sha256: str | None,
    fn,
    runs: int,
    note: str,
) -> InferenceResourceMetrics:
    proc = psutil.Process(os.getpid())
    # Warmup once (not counted toward steady-state p95)
    fn()
    rss_before = proc.memory_info().rss / (1024.0 * 1024.0)
    cpu_before = proc.cpu_times()
    latencies_ms: list[float] = []
    for _ in range(runs):
        t0 = time.perf_counter()
        fn()
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)
    cpu_after = proc.cpu_times()
    rss_after = proc.memory_info().rss / (1024.0 * 1024.0)

    cpu_delta = (cpu_after.user - cpu_before.user) + (cpu_after.system - cpu_before.system)
    arr = np.asarray(latencies_ms, dtype=np.float64)
    return InferenceResourceMetrics(
        module_name=module_name,
        model_version=model_version,
        checkpoint_sha256=checkpoint_sha256,
        runs=runs,
        mean_latency_ms=round(float(np.mean(arr)), 3),
        p95_latency_ms=round(float(np.percentile(arr, 95)), 3),
        cpu_time_delta_s=round(float(cpu_delta), 4),
        rss_before_mb=round(rss_before, 2),
        rss_after_mb=round(rss_after, 2),
        note=note,
    )


def run_system_resource_benchmark(*, runs: int = 10, output_json: str | Path | None = None) -> dict:
    """Measure real runtime latency, CPU seconds, and RSS memory on loaded checkpoints."""
    rng = np.random.default_rng(7)
    wav_2s = (0.2 * np.sin(2.0 * np.pi * 160.0 * np.linspace(0.0, 2.0, 32000, endpoint=False))).astype(
        np.float32
    ) + rng.normal(0.0, 0.005, size=32000).astype(np.float32)
    wav_4s = np.concatenate([wav_2s, wav_2s])[:64600]

    ecapa_path = REPO_ROOT / "models" / "ecapa_tdnn" / "embedding_model.ckpt"
    aasist_path = REPO_ROOT / "models" / "aasist" / "AASIST.pth"
    whisper_dir = REPO_ROOT / "models" / "whisper_tiny"

    results: list[dict] = []

    if ecapa_path.is_file():
        ecapa = EcapaTdnnEmbedder(
            checkpoint_path=ecapa_path,
            provenance=ModelProvenanceRecord(
                model_id="speechbrain-spkrec-ecapa-voxceleb",
                model_version="speechbrain/spkrec-ecapa-voxceleb",
                expected_sha256=VERIFIED_ECAPA_SHA256,
                is_production_pretrained=True,
            ),
        )
        m = _benchmark_callable(
            module_name="ecapa_tdnn",
            model_version="speechbrain/spkrec-ecapa-voxceleb",
            checkpoint_sha256=ecapa.loaded_sha256,
            fn=lambda: ecapa.extract_embedding(wav_2s),
            runs=runs,
            note="2.0s 16kHz mono waveform -> 192-D float32 embedding (CPU).",
        )
        results.append(asdict(m))

    if aasist_path.is_file():
        aasist = AasistSpoofDetector(
            checkpoint_path=aasist_path,
            provenance=AntiSpoofProvenance(
                model_id="clovaai-aasist-asvspoof2019",
                model_version="clovaai/aasist",
                architecture="aasist_upstream",
                expected_sha256=VERIFIED_AASIST_SHA256,
            ),
        )
        m = _benchmark_callable(
            module_name="aasist",
            model_version="clovaai/aasist",
            checkpoint_sha256=aasist.loaded_sha256,
            fn=lambda: aasist.predict(wav_4s),
            runs=runs,
            note="64,600-sample (~4.04s) 16kHz mono waveform -> anti-spoof score (CPU).",
        )
        results.append(asdict(m))

    if (whisper_dir / "config.json").is_file():
        asr = WhisperTransformersAsrEngine(model_dir=whisper_dir, model_version="openai/whisper-tiny")
        m = _benchmark_callable(
            module_name="whisper_tiny_asr",
            model_version="openai/whisper-tiny",
            checkpoint_sha256=None,
            fn=lambda: asr.transcribe(wav_2s, expected_language="en"),
            runs=max(3, min(runs, 5)),
            note="2.0s 16kHz mono waveform offline English transcription (CPU).",
        )
        results.append(asdict(m))

    report = {
        "system_resource_metrics": results,
        "dataset_biometric_metrics": {
            "status": "TBD_EXTERNAL_DATASETS_REQUIRED",
            "eer": None,
            "far": None,
            "frr": None,
            "apcer": None,
            "bpcer": None,
            "acer": None,
            "note": (
                "Speaker-disjoint VoxCeleb/ASVspoof/URLhaus corpora are not bundled on disk; "
                "real-world EER/FAR/FRR/APCER/BPCER/ACER metrics remain TBD and are never fabricated."
            ),
        },
    }

    if output_json is not None:
        out = Path(output_json)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(report, indent=2), encoding="utf-8")

    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="AEGIS-X Scientific System Resource Benchmark")
    parser.add_argument("--runs", type=int, default=10)
    parser.add_argument("--output-json", default=None)
    args = parser.parse_args()
    rep = run_system_resource_benchmark(runs=args.runs, output_json=args.output_json)
    print(json.dumps(rep, indent=2))


if __name__ == "__main__":
    main()
