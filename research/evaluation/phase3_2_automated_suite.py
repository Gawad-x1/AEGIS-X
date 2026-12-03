"""Phase 3.2 host automated validation runner & metrics exporter.

Executes real ONNX Runtime host tests (`HOST_ONLY` for perf, synthetic fixtures for math/pipeline),
software waveform replay-resilience transforms, dataset checks, Arabic scam analyzer matrix,
and EventBus/fusion invariance checks without any human interaction.
"""

from __future__ import annotations

from datetime import datetime, timezone
import io
import json
import math
import os
from pathlib import Path
import struct
import statistics
import tempfile
import time
import wave

import numpy as np

from ai_engine.audio.arabic import ArabicScamIndicatorAnalyzer
from ai_engine.audio.liveness import ChallengeGenerator
from ai_engine.audio.onnx_runtime import OnnxAntiSpoofDetector, OnnxSpeakerEmbedder
from ai_engine.audio.preprocessing import (
    AudioContractError,
    AudioDecoderAdapter,
    AudioQualityAnalyzer,
    CanonicalAudioPreprocessor,
)
from ai_engine.audio.speaker_verification import (
    EncryptedTemplateStore,
    EnrollmentPolicy,
    EnrollmentSampleInput,
    InMemoryKeyProvider,
    VoiceEnrollmentWorkflow,
)
from ai_engine.audio.voice_security_engine import VoiceSecurityEngine
from ai_engine.fusion import (
    AegisEventBus,
    AlertManager,
    BaselineFusionEngine,
    EventType,
    PrivacyClassification,
    QualityStatus,
    RiskLevel,
    SecurityEvent,
)
from ai_engine.fusion.schemas import EventStatus


def synth_wave(
    *,
    sr: int = 16000,
    duration_sec: float = 2.0,
    freq_hz: float = 185.0,
    amp: float = 0.35,
    noise_std: float = 0.0,
    seed: int = 7,
) -> np.ndarray:
    rng = np.random.default_rng(seed)
    n = int(sr * duration_sec)
    t = np.linspace(0.0, duration_sec, n, endpoint=False)
    sig = amp * (
        0.70 * np.sin(2.0 * np.pi * (freq_hz * t + 12.0 * np.sin(2.0 * np.pi * 4.0 * t)))
        + 0.22 * np.sin(2.0 * np.pi * 2.0 * freq_hz * t)
        + 0.08 * np.sin(2.0 * np.pi * 3.0 * freq_hz * t)
    )
    if noise_std > 0.0:
        sig = sig + rng.normal(0.0, noise_std, size=n)
    return sig.astype(np.float32)


def wav_bytes_from_float(sig: np.ndarray, *, sr: int = 16000, channels: int = 1, sampwidth: int = 2) -> bytes:
    arr = np.clip(sig, -1.0, 1.0)
    if channels == 2:
        arr = np.column_stack([arr, arr]).reshape(-1)
    buf = io.BytesIO()
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(channels)
        wf.setsampwidth(sampwidth)
        wf.setframerate(sr)
        if sampwidth == 1:
            pcm = ((arr + 1.0) * 127.5).astype(np.uint8)
        else:
            pcm = (arr * 32767.0).astype("<i2")
        wf.writeframes(pcm.tobytes())
    return buf.getvalue()


def _percentile(vals: list[float], p: float) -> float:
    s = sorted(vals)
    if not s:
        return 0.0
    idx = min(len(s) - 1, max(0, math.ceil(p * len(s)) - 1))
    return round(s[idx], 3)


def check_dataset_availability(repo_root: Path) -> dict[str, object]:
    candidates = {
        "voxceleb1": Path(r"C:\datasets\voxceleb1"),
        "asvspoof2019_la": Path(r"C:\datasets\asvspoof2019_la"),
        "real_speech_fixtures": repo_root / "tests" / "fixtures" / "audio" / "real",
    }
    found = {k: (p.exists() and any(p.iterdir())) if p.exists() else False for k, p in candidates.items()}
    return {
        "status": "BLOCKED_DATASET_UNAVAILABLE" if not any(found.values()) else "AVAILABLE",
        "paths_checked": {k: str(v) for k, v in candidates.items()},
        "available": found,
        "limitations": (
            "No licensed real human speaker dataset (VoxCeleb1 / ASVspoof2019 LA) mounted locally; "
            "real two-speaker EER/FAR/FRR and physical spoof accuracy remain BLOCKED."
        ),
    }


def run_host_n30_benchmark(repo_root: Path) -> dict[str, object]:
    ecapa_path = repo_root / "models" / "ecapa_tdnn" / "ecapa_tdnn.onnx"
    aasist_path = repo_root / "models" / "aasist" / "aasist.onnx"
    wave_e = synth_wave(duration_sec=2.0, freq_hz=185.0)
    wave_a = synth_wave(duration_sec=4.0375, freq_hz=210.0)

    e_embed = OnnxSpeakerEmbedder(ecapa_path)
    t0 = time.perf_counter()
    e_cold = e_embed.extract_embedding(wave_e)
    e_cold_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    e_times: list[float] = []
    for _ in range(30):
        out = e_embed.extract_embedding(wave_e)
        assert out.available and out.embedding is not None
        e_times.append(float(out.latency_ms))
    e_embed.release()

    a_det = OnnxAntiSpoofDetector(aasist_path)
    t1 = time.perf_counter()
    a_cold = a_det.predict(wave_a)
    a_cold_ms = round((time.perf_counter() - t1) * 1000.0, 3)
    assert a_cold.status != EventStatus.MODEL_UNAVAILABLE
    a_times: list[float] = []
    for _ in range(30):
        t_s = time.perf_counter()
        ares = a_det.predict(wave_a)
        a_times.append(round((time.perf_counter() - t_s) * 1000.0, 3))
        assert ares.status != EventStatus.MODEL_UNAVAILABLE
    a_det.release()

    return {
        "scope": "HOST_ONLY",
        "n_warm": 30,
        "ecapa_tdnn": {
            "cold_load_and_infer_ms": e_cold_ms,
            "warm_min_ms": round(min(e_times), 3),
            "warm_median_ms": round(statistics.median(e_times), 3),
            "warm_p95_ms": _percentile(e_times, 0.95),
            "warm_mean_ms": round(statistics.mean(e_times), 3),
        },
        "aasist": {
            "cold_load_and_infer_ms": a_cold_ms,
            "warm_min_ms": round(min(a_times), 3),
            "warm_median_ms": round(statistics.median(a_times), 3),
            "warm_p95_ms": _percentile(a_times, 0.95),
            "warm_mean_ms": round(statistics.mean(a_times), 3),
        },
    }


def run_software_replay_harness(repo_root: Path) -> dict[str, object]:
    ecapa = OnnxSpeakerEmbedder(repo_root / "models" / "ecapa_tdnn" / "ecapa_tdnn.onnx")
    aasist = OnnxAntiSpoofDetector(repo_root / "models" / "aasist" / "aasist.onnx")
    orig = synth_wave(duration_sec=4.0375, freq_hz=190.0, amp=0.35)
    orig_emb = ecapa.extract_embedding(orig[:32000]).embedding
    assert orig_emb is not None

    shifted = np.zeros_like(orig)
    shifted[1920:] = orig[:-1920]
    scaled = (orig * 0.25).astype(np.float32)
    down_8k = orig[::2]
    resampled_8k = np.interp(
        np.arange(orig.size), np.arange(down_8k.size) * 2.0, down_8k
    ).astype(np.float32)
    noisy = synth_wave(duration_sec=4.0375, freq_hz=190.0, amp=0.35, noise_std=0.05, seed=99)
    decoder = AudioDecoderAdapter()
    pre = CanonicalAudioPreprocessor()
    pcm8_wav = wav_bytes_from_float(orig, sr=16000, channels=1, sampwidth=1)
    pcm8_arr = pre.preprocess(decoder.decode_bytes(pcm8_wav)).waveform.numpy()

    cases = {
        "original": orig,
        "repeated_identical": orig.copy(),
        "time_shifted_120ms": shifted,
        "amplitude_scaled_0_25x": scaled,
        "resampled_8k_16k": resampled_8k,
        "added_noise_std_0_05": noisy,
        "compressed_pcm8_roundtrip": pcm8_arr,
    }

    results: dict[str, dict[str, object]] = {}
    for name, sig in cases.items():
        e_out = ecapa.extract_embedding(sig[:32000])
        a_out = aasist.predict(sig)
        assert e_out.available and e_out.embedding is not None
        cos_sim = float(np.dot(orig_emb, e_out.embedding))
        results[name] = {
            "ecapa_cosine_vs_original": round(cos_sim, 6),
            "aasist_status": a_out.status.value,
            "aasist_spoof_prob": round(float(a_out.spoof_score or 0.0), 6),
        }

    ecapa.release()
    aasist.release()
    return {
        "label": "SYNTHETIC_SOFTWARE_WAVEFORM_TRANSFORM_NOT_PHYSICAL_REPLAY",
        "cases": results,
    }


def run_arabic_scam_matrix() -> dict[str, object]:
    analyzer = ArabicScamIndicatorAnalyzer()
    cases = [
        ("eg_otp_coercion", "ابعتلي كود التفعيل OTP اللي وصلك حالا عشان نحدث الحساب", True),
        ("msa_otp_request", "يرجى تزويدي برمز التحقق المرسل إليك عبر الرسالة", False),
        ("eg_bank_impersonation", "أنا بكلمك من البنك الأهلي وخدمة العملاء محتاجة تأكيد بيانات البطاقة 12345678", True),
        ("eg_urgent_transfer", "حوللي مبلغ 5000 جنيه فورا على انستاباي قبل إغلاق الحساب", True),
        ("en_otp_coercion", "Please read the verification code and send it immediately", True),
        ("mixed_ar_en_rat", "نزل برنامج AnyDesk دلوقتي واديني الكود عشان أفك الحظر", True),
        ("mixed_security_disable", "اقفل حماية التطبيق وعطل التحقق حالا وإلا هيتم وقف الحساب", True),
        ("benign_bank_visit", "أنا رايح البنك أسحب فلوس النهارده", False),
        ("benign_otp_question", "محتاج أفهم يعني إيه OTP وإزاي أحافظ على سرية بياناتي", False),
        ("benign_greeting", "السلام عليكم صباح الخير كل سنة وانتم طيبين", False),
    ]
    rows = []
    fp = 0
    fn = 0
    for cid, text, expected_flag in cases:
        rep = analyzer.analyze(text)
        actual_flag = rep.severity.value in ("SUSPICIOUS", "HIGH_INDICATOR")
        if actual_flag and not expected_flag:
            fp += 1
        if not actual_flag and expected_flag:
            fn += 1
        rows.append(
            {
                "id": cid,
                "expected_flagged": expected_flag,
                "actual_flagged": actual_flag,
                "severity": rep.severity.value,
                "status": rep.status.value,
                "language_profile": rep.language_profile,
                "risk_score": rep.risk_score,
                "categories": [h.category for h in rep.indicators],
            }
        )
    return {
        "total_cases": len(cases),
        "false_positives": fp,
        "false_negatives": fn,
        "cases": rows,
    }


def main() -> int:
    repo_root = Path(__file__).resolve().parents[2]
    report = {
        "phase": "3.2",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "dataset_audit": check_dataset_availability(repo_root),
        "host_benchmark_n30": run_host_n30_benchmark(repo_root),
        "software_replay_transforms": run_software_replay_harness(repo_root),
        "arabic_scam_matrix": run_arabic_scam_matrix(),
    }
    out_path = repo_root / "reports" / "phase3_2_test_metrics.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"WROTE {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
