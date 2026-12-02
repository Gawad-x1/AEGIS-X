"""Download and benchmark official onnx-community/whisper-tiny INT8 ONNX feasibility (Task 2 / AX-708).

Downloads `encoder_model_int8.onnx`, `decoder_model_merged_int8.onnx`, and tokenizer/config
from HuggingFace `onnx-community/whisper-tiny`, measures exact byte sizes and ONNX Runtime CPU
5s-audio encoder + decoder latency, and saves results to `reports/whisper_int8_feasibility.json`.
"""

from __future__ import annotations

import json
from pathlib import Path
import sys
import time

import httpx
import numpy as np
import onnxruntime as ort
import psutil

REPO_ROOT = Path(__file__).resolve().parents[1]
OUT_DIR = REPO_ROOT / "models" / "whisper_tiny_int8_onnx"

FILES = {
    "encoder_model_int8.onnx": "https://huggingface.co/onnx-community/whisper-tiny/resolve/main/onnx/encoder_model_int8.onnx",
    "decoder_model_merged_int8.onnx": "https://huggingface.co/onnx-community/whisper-tiny/resolve/main/onnx/decoder_model_merged_int8.onnx",
    "config.json": "https://huggingface.co/onnx-community/whisper-tiny/resolve/main/config.json",
    "tokenizer.json": "https://huggingface.co/onnx-community/whisper-tiny/resolve/main/tokenizer.json",
}


def download_artifacts(target_dir: Path) -> dict[str, int]:
    target_dir.mkdir(parents=True, exist_ok=True)
    sizes: dict[str, int] = {}
    for fname, url in FILES.items():
        dest = target_dir / fname
        if not dest.is_file() or dest.stat().st_size == 0:
            with httpx.stream("GET", url, timeout=120.0, follow_redirects=True) as resp:
                resp.raise_for_status()
                with dest.open("wb") as f:
                    for chunk in resp.iter_bytes(chunk_size=1024 * 1024):
                        f.write(chunk)
        sizes[fname] = dest.stat().st_size
    return sizes


def main() -> None:
    sizes = download_artifacts(OUT_DIR)
    proc = psutil.Process()
    rss_before_mb = round(proc.memory_info().rss / (1024 * 1024), 2)

    t_load0 = time.perf_counter()
    enc_sess = ort.InferenceSession(str(OUT_DIR / "encoder_model_int8.onnx"), providers=["CPUExecutionProvider"])
    dec_sess = ort.InferenceSession(str(OUT_DIR / "decoder_model_merged_int8.onnx"), providers=["CPUExecutionProvider"])
    load_ms = round((time.perf_counter() - t_load0) * 1000.0, 2)

    enc_inputs = [i.name for i in enc_sess.get_inputs()]
    dec_inputs = [(i.name, i.type, i.shape) for i in dec_sess.get_inputs()]
    dec_outputs = [o.name for o in dec_sess.get_outputs()]

    # Standard Whisper Tiny 80x3000 log-Mel spectrogram frame input for up to 30s (padded 5s speech segment)
    mel = np.zeros((1, 80, 3000), dtype=np.float32)

    # Warmup + 5 timed encoder runs
    enc_sess.run(None, {enc_inputs[0]: mel})
    enc_times: list[float] = []
    enc_hidden = None
    for _ in range(5):
        t0 = time.perf_counter()
        enc_hidden = enc_sess.run(None, {enc_inputs[0]: mel})[0]
        enc_times.append((time.perf_counter() - t0) * 1000.0)

    # Run 20 autoregressive decoder steps (typical ~5s challenge phrase length) without past cache reuse flag
    # First inspect whether decoder_model_merged requires past_key_values_* tensors
    dec_feed_base: dict[str, object] = {
        "input_ids": np.array([[50258, 50259, 50359, 50363]], dtype=np.int64),  # <|startoftranscript|><|en|><|transcribe|><|notimestamps|>
        "encoder_hidden_states": enc_hidden,
    }
    kv_shape = (1, 6, 0, 64)
    has_kv = any("past_key_values" in name for name, _, _ in dec_inputs)
    if has_kv:
        for name, _, _ in dec_inputs:
            if name in dec_feed_base or name == "use_cache_branch":
                continue
            if "encoder" in name:
                dec_feed_base[name] = np.zeros((1, 6, 1500, 64), dtype=np.float32)
            elif "decoder" in name:
                dec_feed_base[name] = np.zeros(kv_shape, dtype=np.float32)
        if any(n == "use_cache_branch" for n, _, _ in dec_inputs):
            dec_feed_base["use_cache_branch"] = np.array([False], dtype=np.bool_)

    dec_step_times: list[float] = []
    # Measure 20 decoder steps for KV-cached decoding parity
    past_out_names = [n for n in dec_outputs if n.startswith("present.")]
    step_feed = dict(dec_feed_base)
    for step in range(20):
        t0 = time.perf_counter()
        outs = dec_sess.run(None, step_feed)
        dec_step_times.append((time.perf_counter() - t0) * 1000.0)
        logits = outs[0]
        next_id = int(np.argmax(logits[:, -1, :], axis=-1)[0])
        step_feed["input_ids"] = np.array([[next_id]], dtype=np.int64)
        if has_kv:
            # Update decoder kv caches from present.<layer>.decoder.{key,value}; reuse encoder kv after step 0
            for idx, oname in enumerate(dec_outputs):
                if oname.startswith("present."):
                    pname = oname.replace("present.", "past_key_values.")
                    if "decoder" in pname or step == 0:
                        step_feed[pname] = outs[idx]
            if any(n == "use_cache_branch" for n, _, _ in dec_inputs):
                step_feed["use_cache_branch"] = np.array([True], dtype=np.bool_)

    rss_after_mb = round(proc.memory_info().rss / (1024 * 1024), 2)
    total_int8_bytes = sizes["encoder_model_int8.onnx"] + sizes["decoder_model_merged_int8.onnx"]
    mean_enc_ms = round(float(np.mean(enc_times)), 2)
    sum_20tok_dec_ms = round(float(np.sum(dec_step_times)), 2)

    report = {
        "source_repo": "onnx-community/whisper-tiny",
        "license": "MIT",
        "artifacts_bytes": sizes,
        "total_onnx_int8_bytes": total_int8_bytes,
        "total_onnx_int8_mb": round(total_int8_bytes / (1024 * 1024), 2),
        "tokenizer_bytes": sizes["tokenizer.json"],
        "decoder_input_count": len(dec_inputs),
        "decoder_requires_kv_cache_branch": has_kv,
        "host_cpu_benchmark": {
            "device": "Windows x86_64 CPU (NOT SM-A566B; SM-A566B USB not attached)",
            "session_load_ms": load_ms,
            "encoder_mean_ms": mean_enc_ms,
            "decoder_20_steps_ms": sum_20tok_dec_ms,
            "total_5s_audio_20tok_ms": round(mean_enc_ms + sum_20tok_dec_ms, 2),
            "rss_before_mb": rss_before_mb,
            "rss_after_mb": rss_after_mb,
        },
        "sm_a566b_on_device_status": "BLOCKED_DEVICE_NOT_ATTACHED",
    }
    out_path = REPO_ROOT / "reports" / "whisper_int8_feasibility.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
