"""ONNX export feasibility and numerical parity verification (AX-801 / AX-802).

Inspects ECAPA-TDNN, AASIST, and RawNet2 PyTorch modules for ONNX Mobile
operator compatibility and performs export + ONNX Runtime numerical parity
checks when `onnx` and `onnxruntime` are installed. If those tools are absent,
returns an explicit UNAVAILABLE feasibility report without fabricating parity.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import importlib.util
import json
from pathlib import Path

import torch
import torch.nn as nn


@dataclass(frozen=True)
class OnnxFeasibilityReport:
    """Operator & runtime feasibility report prior to mobile ONNX packaging."""

    model_name: str
    onnx_package_available: bool
    onnxruntime_available: bool
    export_attempted: bool
    export_succeeded: bool
    max_abs_diff_vs_pytorch: float | None
    within_parity_tolerance: bool | None
    operator_risk_notes: tuple[str, ...]
    status: str


def check_onnx_tooling() -> tuple[bool, bool]:
    """Check whether `onnx` and `onnxruntime` are installed."""
    has_onnx = importlib.util.find_spec("onnx") is not None
    has_ort = importlib.util.find_spec("onnxruntime") is not None
    return has_onnx, has_ort


def inspect_model_operator_risks(model: nn.Module) -> tuple[str, ...]:
    """Identify PyTorch modules requiring ORT Mobile operator verification."""
    notes: list[str] = []
    for name, module in model.named_modules():
        cls_name = type(module).__name__
        if cls_name == "SincConv1d":
            notes.append(
                f"{name}: SincConv1d computes dynamic trig/window filters; export as static Conv1d weights or verify Sin/Cos/Flip ops in ORT Mobile."
            )
        elif cls_name == "GRU":
            notes.append(
                f"{name}: GRU requires ONNX GRU op (opset >= 14) and CoreML/NNAPI fallback testing on mobile."
            )
        elif cls_name == "_SERes2Block":
            notes.append(
                f"{name} (_SERes2Block): Res2Net Split+Concat loop produces branched 1D convs; verify latency on ORT Mobile."
            )
    return tuple(notes)


def evaluate_onnx_export_and_parity(
    *,
    model: nn.Module,
    sample_input: torch.Tensor,
    model_name: str,
    export_path: str | Path,
    parity_atol: float = 1e-4,
    output_json_path: str | Path | None = None,
) -> OnnxFeasibilityReport:
    """Export model to ONNX and verify numerical parity against PyTorch if tooling exists."""
    model.eval()
    has_onnx, has_ort = check_onnx_tooling()
    op_notes = inspect_model_operator_risks(model)

    if not has_onnx or not has_ort:
        report = OnnxFeasibilityReport(
            model_name=model_name,
            onnx_package_available=has_onnx,
            onnxruntime_available=has_ort,
            export_attempted=False,
            export_succeeded=False,
            max_abs_diff_vs_pytorch=None,
            within_parity_tolerance=None,
            operator_risk_notes=op_notes,
            status="TOOLING_UNAVAILABLE",
        )
    else:
        import onnxruntime as ort  # type: ignore[import-not-found]

        out_onnx = Path(export_path)
        out_onnx.parent.mkdir(parents=True, exist_ok=True)
        with torch.inference_mode():
            pt_out = model(sample_input).detach().cpu().numpy()

        torch.onnx.export(
            model,
            (sample_input,),
            str(out_onnx),
            opset_version=17,
            input_names=["input"],
            output_names=["output"],
            dynamic_axes={"input": {0: "batch"}, "output": {0: "batch"}},
        )
        session = ort.InferenceSession(str(out_onnx), providers=["CPUExecutionProvider"])
        ort_out = session.run(["output"], {"input": sample_input.detach().cpu().numpy()})[0]
        max_diff = float(abs(pt_out - ort_out).max())
        within_tol = max_diff <= parity_atol
        report = OnnxFeasibilityReport(
            model_name=model_name,
            onnx_package_available=True,
            onnxruntime_available=True,
            export_attempted=True,
            export_succeeded=True,
            max_abs_diff_vs_pytorch=round(max_diff, 8),
            within_parity_tolerance=within_tol,
            operator_risk_notes=op_notes,
            status="PARITY_VERIFIED" if within_tol else "PARITY_FAILED",
        )

    if output_json_path is not None:
        out_json = Path(output_json_path)
        out_json.parent.mkdir(parents=True, exist_ok=True)
        out_json.write_text(json.dumps(asdict(report), indent=2, sort_keys=True), encoding="utf-8")

    return report
