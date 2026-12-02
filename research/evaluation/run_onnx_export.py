"""Run ONNX export, checker validation, and numerical parity verification
for ECAPA-TDNN and AASIST using verified pretrained checkpoints (AX-801 / AX-802).

Execute from AEGIS-X repo root:
    python research/evaluation/run_onnx_export.py

Writes ONNX files to models/ecapa_tdnn/ecapa_tdnn.onnx and models/aasist/aasist.onnx
and parity reports to research/evaluation/onnx_reports/.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any

import numpy as np
import torch

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT))

from ai_engine.audio.anti_spoofing.detector import AasistSpoofDetector, AntiSpoofProvenance
from ai_engine.audio.speaker_verification.ecapa_tdnn import EcapaTdnnEmbedder
from ai_engine.audio.speaker_verification.provenance import ModelProvenanceRecord
from ai_engine.audio.speaker_verification.speechbrain_ecapa import extract_speechbrain_fbank
from backend.app.core.config import VERIFIED_AASIST_SHA256, VERIFIED_ECAPA_SHA256
from research.evaluation.onnx_feasibility import inspect_model_operator_risks

ECAPA_CKPT = REPO_ROOT / "models" / "ecapa_tdnn" / "embedding_model.ckpt"
AASIST_CKPT = REPO_ROOT / "models" / "aasist" / "AASIST.pth"
REPORT_DIR = REPO_ROOT / "research" / "evaluation" / "onnx_reports"
REPORT_DIR.mkdir(parents=True, exist_ok=True)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _export_and_verify_model(
    *,
    model: torch.nn.Module,
    sample_input: torch.Tensor,
    model_name: str,
    export_path: Path,
    checkpoint_path: Path,
    checkpoint_sha256: str,
    input_name: str = "input",
    output_name: str = "output",
    dynamic_axes: dict[str, dict[int, str]] | None = None,
    dynamic_shapes: Any = None,
    opset_version: int = 18,
    parity_atol: float = 1e-4,
) -> dict[str, Any]:
    import onnx
    import onnxruntime as ort

    model.eval()
    export_path.parent.mkdir(parents=True, exist_ok=True)
    op_notes = list(inspect_model_operator_risks(model))

    with torch.inference_mode():
        pt_out = model(sample_input).detach().cpu().numpy()

    exporter_mode = "dynamo=True"
    export_error: str | None = None
    try:
        export_kwargs: dict[str, Any] = {
            "opset_version": opset_version,
            "input_names": [input_name],
            "output_names": [output_name],
            "dynamo": True,
            "external_data": False,
        }
        if dynamic_shapes is not None:
            export_kwargs["dynamic_shapes"] = dynamic_shapes
        else:
            export_kwargs["dynamic_axes"] = dynamic_axes or {
                input_name: {0: "batch"},
                output_name: {0: "batch"},
            }
        torch.onnx.export(model, (sample_input,), str(export_path), **export_kwargs)
    except Exception as exc_dynamo:
        exporter_mode = "dynamo=False"
        try:
            torch.onnx.export(
                model,
                (sample_input,),
                str(export_path),
                opset_version=opset_version,
                input_names=[input_name],
                output_names=[output_name],
                dynamic_axes={input_name: {0: "batch"}, output_name: {0: "batch"}},
                dynamo=False,
            )
        except Exception as exc_legacy:
            export_error = f"dynamo=True failed ({exc_dynamo}); dynamo=False failed ({exc_legacy})"

    if export_error is not None:
        return {
            "model_name": model_name,
            "status": "EXPORT_FAILED",
            "exporter_mode": exporter_mode,
            "checkpoint_path": str(checkpoint_path),
            "checkpoint_sha256": checkpoint_sha256,
            "export_path": str(export_path),
            "error": export_error,
            "operator_risk_notes": op_notes,
        }

    # Verify ONNX graph with onnx.checker
    onnx_model = onnx.load(str(export_path))
    onnx.checker.check_model(onnx_model)

    # Run ONNX Runtime CPU inference
    session = ort.InferenceSession(str(export_path), providers=["CPUExecutionProvider"])
    ort_inputs = {input_name: sample_input.detach().cpu().numpy()}
    ort_out = session.run([output_name], ort_inputs)[0]

    abs_diff = np.abs(pt_out - ort_out)
    max_abs_err = float(abs_diff.max())
    denom = np.maximum(np.abs(pt_out), 1e-8)
    max_rel_err = float((abs_diff / denom).max())
    cosine_sim: float | None = None
    if pt_out.ndim == 2 and pt_out.shape[0] == 1 and pt_out.shape[1] > 2:
        p = pt_out[0]
        q = ort_out[0]
        cosine_sim = float(np.dot(p, q) / (np.linalg.norm(p) * np.linalg.norm(q) + 1e-12))

    within_tol = bool(max_abs_err <= parity_atol)
    onnx_sha = _sha256_file(export_path)

    return {
        "model_name": model_name,
        "status": "PARITY_VERIFIED" if within_tol else "PARITY_FAILED",
        "exporter_mode": exporter_mode,
        "opset_version": opset_version,
        "checkpoint_path": str(checkpoint_path),
        "checkpoint_sha256": checkpoint_sha256,
        "export_path": str(export_path),
        "onnx_sha256": onnx_sha,
        "onnx_size_bytes": export_path.stat().st_size,
        "input_shape": list(sample_input.shape),
        "pytorch_output_shape": list(pt_out.shape),
        "onnx_output_shape": list(ort_out.shape),
        "max_abs_error": round(max_abs_err, 9),
        "max_rel_error": round(max_rel_err, 9),
        "cosine_similarity": round(cosine_sim, 9) if cosine_sim is not None else None,
        "within_parity_tolerance": within_tol,
        "parity_atol": parity_atol,
        "onnx_checker_passed": True,
        "operator_risk_notes": op_notes,
    }


def _export_ecapa() -> dict[str, Any]:
    print("\n=== ECAPA-TDNN (SpeechBrain) ONNX Export ===")
    prov = ModelProvenanceRecord(
        model_id="speechbrain-spkrec-ecapa-voxceleb",
        model_version="speechbrain/spkrec-ecapa-voxceleb",
        architecture="SpeechBrain ECAPA-TDNN (C=1024, D=192)",
        expected_sha256=VERIFIED_ECAPA_SHA256,
        is_production_pretrained=True,
    )
    embedder = EcapaTdnnEmbedder(checkpoint_path=ECAPA_CKPT, provenance=prov)
    if not embedder.is_available or embedder._model is None:
        raise RuntimeError(f"ECAPA-TDNN unavailable: {embedder.load_error}")

    # Deterministic 2-second 16kHz test waveform -> 80-bin SpeechBrain fbank (1, 80, 201)
    t = torch.linspace(0.0, 2.0, 32000, dtype=torch.float32)
    wav = (0.25 * torch.sin(2.0 * np.pi * 180.0 * t)).unsqueeze(0)
    with torch.inference_mode():
        fbank = extract_speechbrain_fbank(wav, mel_transform=embedder._mel_sb)

    out_path = REPO_ROOT / "models" / "ecapa_tdnn" / "ecapa_tdnn.onnx"
    frames_dim = torch.export.Dim("frames", min=25, max=2000)
    report = _export_and_verify_model(
        model=embedder._model,
        sample_input=fbank,
        model_name="ECAPA-TDNN (SpeechBrain)",
        export_path=out_path,
        checkpoint_path=ECAPA_CKPT,
        checkpoint_sha256=embedder.loaded_sha256 or VERIFIED_ECAPA_SHA256,
        input_name="fbank",
        output_name="embedding",
        dynamic_axes={"fbank": {0: "batch", 2: "frames"}, "embedding": {0: "batch"}},
        dynamic_shapes={"x_feats": {2: frames_dim}},
    )
    # Verify variable-length frame inputs (e.g., 8.0s AudioRecord = 801 frames)
    import onnxruntime as ort

    sess = ort.InferenceSession(str(out_path), providers=["CPUExecutionProvider"])
    t8 = torch.linspace(0.0, 8.0, 128000, dtype=torch.float32)
    w8 = (0.25 * torch.sin(2.0 * np.pi * 180.0 * t8)).unsqueeze(0)
    with torch.inference_mode():
        fb8 = extract_speechbrain_fbank(w8, mel_transform=embedder._mel_sb)
        pt8 = embedder._model(fb8).detach().cpu().numpy()
    ort8 = sess.run(["embedding"], {"fbank": fb8.numpy()})[0]
    dyn_max_diff = float(np.abs(pt8 - ort8).max())
    report["dynamic_8s_frames"] = int(fb8.shape[2])
    report["dynamic_8s_max_abs_error"] = round(dyn_max_diff, 9)
    if dyn_max_diff > 1e-4:
        report["status"] = "PARITY_FAILED"
    (REPORT_DIR / "ecapa_tdnn_onnx_report.json").write_text(
        json.dumps(report, indent=2, sort_keys=True), encoding="utf-8"
    )
    print(json.dumps(report, indent=2))
    return report


def _export_aasist(
    *,
    aasist_ckpt: Path | None = None,
    export_path: Path | None = None,
    allow_custom_sha256: bool = False,
) -> dict[str, Any]:
    print("\n=== AASIST (ClovaAI Upstream) ONNX Export ===")
    ckpt = aasist_ckpt or AASIST_CKPT
    expected_sha = None if allow_custom_sha256 else VERIFIED_AASIST_SHA256
    prov = AntiSpoofProvenance(
        model_id="clovaai-aasist-asvspoof2019",
        model_version="clovaai/aasist",
        architecture="aasist_upstream",
        expected_sha256=expected_sha,
    )
    detector = AasistSpoofDetector(checkpoint_path=ckpt, provenance=prov)
    if not detector.is_available or detector._model is None:
        raise RuntimeError(f"AASIST unavailable: {detector.load_error}")

    # Deterministic 64600-sample (~4.0375s) 16kHz waveform (1, 1, 64600)
    t = torch.linspace(0.0, 64600 / 16000.0, 64600, dtype=torch.float32)
    wav = (0.25 * torch.sin(2.0 * np.pi * 210.0 * t)).unsqueeze(0).unsqueeze(0)

    out_path = export_path or (REPO_ROOT / "models" / "aasist" / "aasist.onnx")
    report = _export_and_verify_model(
        model=detector._model,
        sample_input=wav,
        model_name="AASIST (ClovaAI)",
        export_path=out_path,
        checkpoint_path=ckpt,
        checkpoint_sha256=detector.loaded_sha256 or VERIFIED_AASIST_SHA256,
        input_name="waveform",
        output_name="logits",
        dynamic_axes={"waveform": {0: "batch"}, "logits": {0: "batch"}},
    )
    (REPORT_DIR / "aasist_onnx_report.json").write_text(
        json.dumps(report, indent=2, sort_keys=True), encoding="utf-8"
    )
    print(json.dumps(report, indent=2))
    return report


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Export ECAPA-TDNN and AASIST checkpoints to ONNX with parity checks.")
    parser.add_argument("--aasist-ckpt", default=None, help="Optional trained AASIST checkpoint path.")
    parser.add_argument("--aasist-out", default=None, help="Optional ONNX output path for AASIST.")
    parser.add_argument("--skip-ecapa", action="store_true", help="Export/verify AASIST only.")
    args = parser.parse_args()

    ecapa_ok = True
    if not args.skip_ecapa:
        ecapa_report = _export_ecapa()
        ecapa_ok = ecapa_report.get("status") == "PARITY_VERIFIED"

    aasist_ckpt_path = Path(args.aasist_ckpt) if args.aasist_ckpt else None
    aasist_out_path = Path(args.aasist_out) if args.aasist_out else None
    aasist_report = _export_aasist(
        aasist_ckpt=aasist_ckpt_path,
        export_path=aasist_out_path,
        allow_custom_sha256=aasist_ckpt_path is not None,
    )
    if not ecapa_ok or aasist_report.get("status") != "PARITY_VERIFIED":
        sys.exit(1)
    print("\nAll ONNX exports verified successfully.")
