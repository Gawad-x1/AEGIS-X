"""Reproducible Phase 3 Audio & Voice Security benchmark & robustness evaluator.

Measures actual host ONNX inference latency/size/memory on packaged checkpoints
and runs clearly labelled SYNTHETIC acoustic & Arabic linguistic stress checks.
Never fabricates VoxCeleb1, ASVspoof 2019/2021, or physical SM-A566B metrics.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import io
import json
import os
from pathlib import Path
import time
import wave

import numpy as np

from ai_engine.audio.arabic import ArabicScamIndicatorAnalyzer, ScamIndicatorSeverity
from ai_engine.audio.onnx_runtime import OnnxAntiSpoofDetector, OnnxSpeakerEmbedder
from ai_engine.audio.preprocessing import (
    AudioDecoderAdapter,
    AudioQualityAnalyzer,
    CanonicalAudioPreprocessor,
)
from ai_engine.audio.speaker_verification.calibration import SpeakerThresholdCalibrator
from ai_engine.fusion.schemas import QualityStatus


def _make_wav_bytes(
    *,
    sample_rate_hz: int = 16000,
    channels: int = 1,
    duration_sec: float = 2.0,
    freq_hz: float = 220.0,
    amplitude: float = 0.25,
    noise_std: float = 0.0,
    seed: int = 42,
) -> bytes:
    rng = np.random.default_rng(seed)
    n = int(sample_rate_hz * duration_sec)
    t = np.linspace(0.0, duration_sec, n, endpoint=False)
    sig = amplitude * np.sin(2.0 * np.pi * freq_hz * t)
    if noise_std > 0.0:
        sig = sig + rng.normal(0.0, noise_std, size=n)
    sig = np.clip(sig, -0.999, 0.999)
    pcm = (sig * 32767.0).astype("<i2")
    if channels == 2:
        pcm = np.column_stack([pcm, pcm]).reshape(-1)
    buf = io.BytesIO()
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(channels)
        wf.setsampwidth(2)
        wf.setframerate(sample_rate_hz)
        wf.writeframes(pcm.tobytes())
    return buf.getvalue()


def _get_rss_mb() -> float | None:
    try:
        import psutil  # type: ignore

        return round(psutil.Process(os.getpid()).memory_info().rss / (1024 * 1024), 2)
    except Exception:
        return None


def run_phase3_benchmark(root_dir: Path | None = None) -> dict[str, object]:
    root = root_dir or Path(__file__).resolve().parents[2]
    ecapa_onnx = root / "models" / "ecapa_tdnn" / "ecapa_tdnn.onnx"
    aasist_onnx = root / "models" / "aasist" / "aasist.onnx"
    whisper_fe_path = root / "reports" / "whisper_int8_feasibility.json"

    datasets_status = {
        "voxceleb1": {
            "path": r"C:\datasets\voxceleb1",
            "license": "CC BY 4.0 (academic access)",
            "available": Path(r"C:\datasets\voxceleb1").exists(),
            "metrics_status": "AVAILABLE" if Path(r"C:\datasets\voxceleb1").exists() else "BLOCKED_DATASET_MISSING",
        },
        "asvspoof2019_la": {
            "path": r"C:\datasets\asvspoof2019_la",
            "license": "ODC-By v1.0",
            "available": Path(r"C:\datasets\asvspoof2019_la").exists(),
            "metrics_status": "AVAILABLE" if Path(r"C:\datasets\asvspoof2019_la").exists() else "BLOCKED_DATASET_MISSING",
        },
        "real_mobile_5s_audio": {
            "path": str(root / "tests" / "fixtures" / "audio" / "real"),
            "license": "Consented user test fixtures",
            "available": (root / "tests" / "fixtures" / "audio" / "real").exists(),
            "metrics_status": "AVAILABLE" if (root / "tests" / "fixtures" / "audio" / "real").exists() else "BLOCKED_FIXTURES_MISSING",
        },
    }

    # 1. Real packaged ONNX Runtime host benchmark
    wave_3s = np.sin(2.0 * np.pi * 220.0 * np.linspace(0.0, 3.0, 48000, endpoint=False)).astype(np.float32) * 0.25
    onnx_bench: dict[str, object] = {}

    if ecapa_onnx.exists():
        rss_before = _get_rss_mb()
        embedder = OnnxSpeakerEmbedder(ecapa_onnx)
        _ = embedder.extract_embedding(wave_3s)  # warmup load
        latencies: list[float] = []
        for _ in range(5):
            res = embedder.extract_embedding(wave_3s)
            latencies.append(res.latency_ms)
        rss_after = _get_rss_mb()
        embedder.release()
        onnx_bench["ecapa_tdnn_onnx"] = {
            "status": "MEASURED_HOST_CPU",
            "size_mb": round(ecapa_onnx.stat().st_size / (1024 * 1024), 2),
            "median_latency_ms": round(float(np.median(latencies)), 3),
            "p95_latency_ms": round(float(np.percentile(latencies, 95)), 3),
            "rss_before_mb": rss_before,
            "rss_after_mb": rss_after,
        }
    else:
        onnx_bench["ecapa_tdnn_onnx"] = {"status": "MODEL_UNAVAILABLE"}

    if aasist_onnx.exists():
        rss_before = _get_rss_mb()
        det = OnnxAntiSpoofDetector(aasist_onnx)
        _ = det.predict(wave_3s)  # warmup load
        latencies_a: list[float] = []
        for _ in range(5):
            t0 = time.perf_counter()
            _ = det.predict(wave_3s)
            latencies_a.append((time.perf_counter() - t0) * 1000.0)
        rss_after = _get_rss_mb()
        det.release()
        onnx_bench["aasist_onnx"] = {
            "status": "MEASURED_HOST_CPU",
            "size_mb": round(aasist_onnx.stat().st_size / (1024 * 1024), 2),
            "median_latency_ms": round(float(np.median(latencies_a)), 3),
            "p95_latency_ms": round(float(np.percentile(latencies_a, 95)), 3),
            "rss_before_mb": rss_before,
            "rss_after_mb": rss_after,
        }
    else:
        onnx_bench["aasist_onnx"] = {"status": "MODEL_UNAVAILABLE"}

    if whisper_fe_path.exists():
        onnx_bench["whisper_tiny_int8_reference"] = json.loads(
            whisper_fe_path.read_text(encoding="utf-8")
        )

    # 2. Controlled Synthetic Robustness Matrix (explicitly synthetic)
    decoder = AudioDecoderAdapter()
    pre = CanonicalAudioPreprocessor()
    qual = AudioQualityAnalyzer()
    robustness_cases: list[dict[str, object]] = []
    for label, sr, ch, dur, amp, nstd in (
        ("clean_16k_mono_2s", 16000, 1, 2.0, 0.25, 0.0),
        ("downsample_44k_stereo_2s", 44100, 2, 2.0, 0.25, 0.0),
        ("upsample_8k_mono_2s", 8000, 1, 2.0, 0.25, 0.0),
        ("noisy_snr_stress_2s", 16000, 1, 2.0, 0.10, 0.08),
        ("short_0.5s", 16000, 1, 0.5, 0.25, 0.0),
        ("silent_2s", 16000, 1, 2.0, 0.0, 0.0),
    ):
        wb = _make_wav_bytes(
            sample_rate_hz=sr,
            channels=ch,
            duration_sec=dur,
            amplitude=amp,
            noise_std=nstd,
        )
        decoded = decoder.decode_bytes(wb, enforce_duration_bounds=False)
        canon = pre.preprocess(decoded)
        qrep = qual.analyze(canon)
        robustness_cases.append(
            {
                "case": label,
                "synthetic_fixture": True,
                "quality_status": qrep.quality_status.value,
                "duration_seconds": round(qrep.duration_seconds, 3),
                "snr_db": round(qrep.snr_db, 2) if qrep.snr_db is not None else None,
                "clipping_ratio": round(qrep.clipping_ratio, 6),
                "silence_ratio": round(qrep.silence_ratio, 6),
            }
        )

    # 3. Synthetic Speaker Threshold Calibration Check (never reported as VoxCeleb accuracy)
    calibrator = SpeakerThresholdCalibrator()
    cal = calibrator.calibrate_from_scores(
        genuine_scores=[0.82, 0.78, 0.85, 0.74, 0.89],
        impostor_scores=[0.12, 0.21, 0.08, 0.30, 0.18],
        calibration_id="synthetic-sanity-cal-v1",
        dataset_protocol="SYNTHETIC_STRESS_TEST_NOT_REAL_CORPUS",
    )

    # 4. Egyptian Arabic & EN/MSA Scam Linguistic Indicator Evaluation (curated cases)
    scam_analyzer = ArabicScamIndicatorAnalyzer()
    scam_eval_cases = (
        ("benign_bank_visit", "أنا رايح البنك أسحب فلوس النهارده", False),
        ("benign_otp_topic", "ممكن تشرحلي يعني إيه OTP في تطبيقات الأمان", False),
        ("eg_otp_scam", "معاك خدمة عملاء البنك حسابك هيتقفل ابعتلي كود التفعيل حالا", True),
        ("eg_rat_instapay", "نزل برنامج AnyDesk وحول المبلغ انستاباي فورا قبل ما يتعملك محضر", True),
        ("mixed_password_lure", "Account will be suspended, share your password and verification code immediately", True),
    )
    scam_results: list[dict[str, object]] = []
    tp = fp = tn = fn = 0
    for cid, text, expected_susp in scam_eval_cases:
        rep = scam_analyzer.analyze(text)
        predicted_susp = rep.severity in {
            ScamIndicatorSeverity.SUSPICIOUS,
            ScamIndicatorSeverity.HIGH_INDICATOR,
        }
        if expected_susp and predicted_susp:
            tp += 1
        elif not expected_susp and not predicted_susp:
            tn += 1
        elif not expected_susp and predicted_susp:
            fp += 1
        else:
            fn += 1
        scam_results.append(
            {
                "case_id": cid,
                "expected_suspicious": expected_susp,
                "predicted_severity": rep.severity.value,
                "risk_score": rep.risk_score,
                "categories": [h.category for h in rep.indicators],
            }
        )

    return {
        "generated_at_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "datasets_availability": datasets_status,
        "onnx_host_benchmarks": onnx_bench,
        "synthetic_robustness_checks": robustness_cases,
        "synthetic_calibration_sanity": {
            "is_real_corpus": False,
            "validation_eer": cal.validation_eer,
            "accept_threshold": cal.accept_threshold,
            "uncertain_low_threshold": cal.uncertain_low_threshold,
        },
        "arabic_scam_indicator_curated_suite": {
            "is_real_corpus": False,
            "tp": tp,
            "tn": tn,
            "fp": fp,
            "fn": fn,
            "cases": scam_results,
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Phase 3 audio benchmark and report.")
    parser.add_argument(
        "--output",
        default=str(Path(__file__).resolve().parents[2] / "reports" / "phase3_audio_benchmark_report.json"),
    )
    args = parser.parse_args()
    report = run_phase3_benchmark()
    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Wrote {out_path}")


if __name__ == "__main__":
    main()
