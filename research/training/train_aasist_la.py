"""ASVspoof 2019 LA AASIST training, dev selection, frozen eval, and DF cross-domain runner (Step 2).

Strict split discipline:
- Trains ONLY on ASVspoof2019_LA_train (`ASVspoof2019.LA.cm.train.trn.txt`).
- Model checkpoint & decision threshold selected ONLY on ASVspoof2019_LA_dev (`ASVspoof2019.LA.cm.dev.trl.txt`).
- Runs ASVspoof2019_LA_eval (`ASVspoof2019.LA.cm.eval.trl.txt`) at most ONCE with frozen checkpoint & threshold.
- Optional ASVspoof2021_DF cross-domain evaluation with the exact same frozen checkpoint & threshold.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict
from datetime import datetime, timezone
import json
from pathlib import Path
import random
import sys
import time
from typing import Iterable

import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F
from torch.utils.data import DataLoader, Dataset

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from ai_engine.audio.anti_spoofing.aasist import AASISTModel
from ai_engine.audio.anti_spoofing.aasist_upstream import UpstreamAASISTModel
from ai_engine.audio.anti_spoofing.evaluation import AntiSpoofTrial, compute_antispoof_metrics
from ai_engine.audio.preprocessing import AudioDecoderAdapter, CanonicalAudioPreprocessor
from ai_engine.audio.speaker_verification.provenance import compute_file_sha256
from research.datasets.prepare_manifests import _resolve_asvspoof19_layout, compute_roc_auc

TARGET_NUM_SAMPLES = 64600


def set_all_seeds(seed: int) -> None:
    """Fix Python, NumPy, and PyTorch CPU/CUDA PRNG seeds deterministically."""
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)


def init_upstream_aasist_weights(model: nn.Module) -> None:
    """Safely initialize any uninitialized torch.empty() parameters in UpstreamAASISTModel."""
    for module in model.modules():
        if isinstance(module, (nn.Conv1d, nn.Conv2d, nn.Linear)):
            nn.init.kaiming_normal_(module.weight, nonlinearity="linear")
            if module.bias is not None:
                nn.init.zeros_(module.bias)
        elif isinstance(module, (nn.BatchNorm1d, nn.BatchNorm2d)):
            nn.init.ones_(module.weight)
            nn.init.zeros_(module.bias)
    for name, param in model.named_parameters():
        if any(tok in name for tok in ("att_weight", "pos_S", "master1", "master2")):
            if param.ndim >= 2:
                nn.init.xavier_uniform_(param)
            else:
                nn.init.normal_(param, mean=0.0, std=0.02)


def crop_or_pad_waveform(
    samples: np.ndarray,
    *,
    target_len: int = TARGET_NUM_SAMPLES,
    is_train: bool = False,
    rng: np.random.Generator | None = None,
) -> np.ndarray:
    """Produce an exact 64,600-sample float32 crop/tile deterministically (or seeded in train)."""
    arr = np.asarray(samples, dtype=np.float32).reshape(-1)
    if arr.size == 0:
        raise ValueError("Cannot crop/pad empty audio array.")
    if arr.size == target_len:
        return arr
    if arr.size > target_len:
        if is_train and rng is not None:
            start = int(rng.integers(0, arr.size - target_len + 1))
        else:
            start = 0
        return arr[start : start + target_len]
    reps = int(np.ceil(target_len / float(arr.size)))
    return np.tile(arr, reps)[:target_len].astype(np.float32)


def compute_min_tdcf(
    bonafide_scores: Iterable[float],
    spoof_scores: Iterable[float],
    *,
    asv_p_miss: float = 0.01,
    asv_p_fa: float = 0.01,
    asv_p_fa_spoof: float = 0.5,
    pi_tar: float = 0.9405,
    pi_non: float = 0.0095,
    pi_spoof: float = 0.05,
    c_miss_asv: float = 1.0,
    c_fa_asv: float = 10.0,
    c_miss_cm: float = 1.0,
    c_fa_cm: float = 10.0,
) -> float:
    """Compute normalized ASVspoof 2019 LA t-DCF over CM bonafide vs spoof scores.

    Accepts continuous spoof probability scores in [0, 1] where higher = spoof.
    Uses standard ASVspoof 2019 LA priors and cost constants (`Todisco et al., 2019`).
    Note: when paired official `ASVspoof2019_LA_asv_scores` are absent, fixed canonical
    ASV operating point surrogates are applied and disclosed in output metadata.
    """
    bona = np.asarray(list(bonafide_scores), dtype=np.float64)
    spoof = np.asarray(list(spoof_scores), dtype=np.float64)
    if bona.size == 0 or spoof.size == 0:
        raise ValueError("Need both bonafide and spoof scores to compute min t-DCF.")

    # Sweeping CM threshold theta on spoof_score: accept as bonafide if score < theta
    thresholds = np.unique(np.concatenate([bona, spoof]))
    p_miss_cm = np.array([float(np.mean(bona >= t)) for t in thresholds], dtype=np.float64)
    p_fa_cm = np.array([float(np.mean(spoof < t)) for t in thresholds], dtype=np.float64)

    c0 = pi_tar * c_miss_asv * asv_p_miss + pi_non * c_fa_asv * asv_p_fa
    c1 = pi_tar * c_miss_cm - (pi_tar * c_miss_cm - pi_tar * c_miss_asv) * asv_p_miss - pi_non * c_fa_asv * asv_p_fa
    c2 = pi_spoof * c_fa_cm * asv_p_fa_spoof

    tdcf = c0 + c1 * p_miss_cm + c2 * p_fa_cm
    tdcf_default = c0 + min(abs(c1), abs(c2))
    if tdcf_default <= 0:
        return 0.0
    return round(float(np.min(tdcf) / tdcf_default), 6)


def compute_eer_by_attack(trials: list[AntiSpoofTrial]) -> dict[str, float]:
    """Compute per-attack EER (e.g., A07-A19) against shared bonafide evaluation trials."""
    bonafide = [t for t in trials if not t.is_spoof]
    if not bonafide:
        return {}
    by_attack: dict[str, list[AntiSpoofTrial]] = {}
    for t in trials:
        if t.is_spoof:
            by_attack.setdefault(t.attack_id, []).append(t)
    out: dict[str, float] = {}
    for atk, spoof_list in sorted(by_attack.items()):
        rep = compute_antispoof_metrics(bonafide + spoof_list, applied_threshold=0.5)
        out[atk] = rep.eer
    return out


class AsvspoofAudioDataset(Dataset):
    """Protocol-backed 16kHz mono dataset yielding (64600-float32, label, utt_id, spk_id, attack_id)."""

    def __init__(
        self,
        *,
        records: list[tuple[Path, int, str, str, str]],
        is_train: bool,
        seed: int = 42,
    ) -> None:
        self._records = records
        self._is_train = is_train
        self._rng = np.random.default_rng(seed)
        self._decoder = AudioDecoderAdapter()
        self._pre = CanonicalAudioPreprocessor()

    def __len__(self) -> int:
        return len(self._records)

    def __getitem__(self, idx: int) -> tuple[torch.Tensor, torch.Tensor, str, str, str]:
        audio_path, label, utt_id, spk_id, attack_id = self._records[idx]
        decoded = self._decoder.decode_file(audio_path)
        mono = self._pre.preprocess(decoded).waveform.squeeze(0).numpy().astype(np.float32)
        cropped = crop_or_pad_waveform(mono, is_train=self._is_train, rng=self._rng)
        return (
            torch.from_numpy(cropped),
            torch.tensor(label, dtype=torch.long),
            utt_id,
            spk_id,
            attack_id,
        )


def parse_asvspoof_la_protocol(
    *,
    audio_dir: Path,
    protocol_file: Path,
    max_samples: int | None = None,
) -> list[tuple[Path, int, str, str, str]]:
    """Load (audio_path, label[0=bonafide,1=spoof], utt_id, spk_id, attack_id) tuples."""
    records: list[tuple[Path, int, str, str, str]] = []
    for raw in protocol_file.read_text(encoding="utf-8", errors="ignore").splitlines():
        parts = raw.strip().split()
        if len(parts) < 5:
            continue
        spk_id, utt_id, _, attack_id, label_str = parts[0], parts[1], parts[2], parts[3], parts[4].lower()
        audio_path = next(
            (p for ext in (".flac", ".wav") if (p := audio_dir / f"{utt_id}{ext}").is_file()),
            None,
        )
        if audio_path is None:
            continue
        is_spoof = 1 if label_str == "spoof" else 0
        atk = attack_id if is_spoof else "bonafide"
        records.append((audio_path, is_spoof, utt_id, spk_id, atk))
        if max_samples is not None and len(records) >= max_samples:
            break
    return records


def _evaluate_loader(
    model: nn.Module,
    loader: DataLoader,
    device: torch.device,
    criterion: nn.Module,
    domain: str,
    threshold: float = 0.5,
) -> tuple[float, list[AntiSpoofTrial]]:
    model.eval()
    loss_sum = 0.0
    total = 0
    trials: list[AntiSpoofTrial] = []
    with torch.inference_mode():
        for wavs, labels, utt_ids, spk_ids, attack_ids in loader:
            wavs = wavs.to(device)
            labels = labels.to(device)
            logits = model(wavs)
            loss = criterion(logits, labels)
            probs = F.softmax(logits, dim=-1)[:, 1].detach().cpu().tolist()
            lbls = labels.detach().cpu().tolist()
            bs = int(wavs.shape[0])
            loss_sum += float(loss.item()) * bs
            total += bs
            for i in range(bs):
                trials.append(
                    AntiSpoofTrial(
                        utterance_id=str(utt_ids[i]),
                        speaker_id=str(spk_ids[i]),
                        spoof_score=float(probs[i]),
                        is_spoof=bool(lbls[i] == 1),
                        attack_id=str(attack_ids[i]),
                        domain=domain,
                        codec="raw_flac",
                    )
                )
    return loss_sum / max(1, total), trials


def train_and_evaluate_la(
    *,
    la_root: Path,
    output_dir: Path,
    df_root: Path | None = None,
    arch: str = "upstream",
    max_epochs: int = 10,
    batch_size: int = 16,
    lr: float = 1e-4,
    seed: int = 42,
    device_str: str = "auto",
    resume: bool = False,
    smoke: bool = False,
    run_eval_once: bool = True,
) -> dict[str, object]:
    """Train on LA train only, select on LA dev only, evaluate LA eval (+ DF) once frozen."""
    if not la_root.exists():
        return {"status": "BLOCKED", "reason": f"ASVspoof 2019 LA root missing: {la_root}"}

    splits, protocols = _resolve_asvspoof19_layout(la_root)
    for req in ("train", "dev", "eval"):
        if splits[req] is None or protocols[req] is None:
            return {"status": "BLOCKED", "reason": f"Missing LA {req} directory or protocol file under {la_root}"}

    cap = 16 if smoke else None
    epochs = min(max_epochs, 2) if smoke else max_epochs

    train_recs = parse_asvspoof_la_protocol(audio_dir=splits["train"], protocol_file=protocols["train"], max_samples=cap)  # type: ignore[arg-type]
    dev_recs = parse_asvspoof_la_protocol(audio_dir=splits["dev"], protocol_file=protocols["dev"], max_samples=cap)  # type: ignore[arg-type]
    eval_recs = parse_asvspoof_la_protocol(audio_dir=splits["eval"], protocol_file=protocols["eval"], max_samples=cap)  # type: ignore[arg-type]

    if not train_recs or not dev_recs or not eval_recs:
        return {
            "status": "BLOCKED",
            "reason": f"Insufficient audio files matched protocols (train={len(train_recs)}, dev={len(dev_recs)}, eval={len(eval_recs)}).",
        }

    set_all_seeds(seed)
    device = torch.device("cuda" if device_str == "auto" and torch.cuda.is_available() else ("cpu" if device_str == "auto" else device_str))

    output_dir.mkdir(parents=True, exist_ok=True)
    if arch == "upstream":
        model: nn.Module = UpstreamAASISTModel().to(device)
        init_upstream_aasist_weights(model)
    else:
        model = AASISTModel().to(device)

    optimizer = torch.optim.AdamW(model.parameters(), lr=lr, weight_decay=1e-4)
    criterion = nn.CrossEntropyLoss()

    last_ckpt = output_dir / "last_checkpoint.pt"
    best_ckpt = output_dir / "best_dev_aasist.pt"
    start_epoch = 1
    best_dev_eer = float("inf")
    best_dev_threshold = 0.5
    history: list[dict[str, float | int]] = []

    if resume and last_ckpt.is_file():
        state = torch.load(last_ckpt, map_location=device, weights_only=False)
        model.load_state_dict(state["model_state_dict"])
        optimizer.load_state_dict(state["optimizer_state_dict"])
        start_epoch = int(state["epoch"]) + 1
        best_dev_eer = float(state["best_dev_eer"])
        best_dev_threshold = float(state["best_dev_threshold"])
        history = list(state.get("history", []))

    train_loader = DataLoader(AsvspoofAudioDataset(records=train_recs, is_train=True, seed=seed), batch_size=batch_size, shuffle=True)
    dev_loader = DataLoader(AsvspoofAudioDataset(records=dev_recs, is_train=False, seed=seed), batch_size=batch_size, shuffle=False)

    t0 = time.perf_counter()
    for epoch in range(start_epoch, epochs + 1):
        model.train()
        tr_loss = 0.0
        tr_count = 0
        for wavs, labels, _, _, _ in train_loader:
            wavs, labels = wavs.to(device), labels.to(device)
            optimizer.zero_grad(set_to_none=True)
            logits = model(wavs)
            loss = criterion(logits, labels)
            loss.backward()
            optimizer.step()
            bs = int(wavs.shape[0])
            tr_loss += float(loss.item()) * bs
            tr_count += bs

        mean_tr_loss = tr_loss / max(1, tr_count)
        dev_loss, dev_trials = _evaluate_loader(model, dev_loader, device, criterion, domain="asvspoof2019_la_dev")
        dev_rep = compute_antispoof_metrics(dev_trials, applied_threshold=0.5)
        history.append(
            {
                "epoch": epoch,
                "train_loss": round(mean_tr_loss, 6),
                "dev_loss": round(dev_loss, 6),
                "dev_eer": dev_rep.eer,
                "dev_eer_threshold": dev_rep.eer_threshold,
            }
        )
        if dev_rep.eer < best_dev_eer:
            best_dev_eer = dev_rep.eer
            best_dev_threshold = dev_rep.eer_threshold
            torch.save(model.state_dict(), best_ckpt)

        torch.save(
            {
                "epoch": epoch,
                "model_state_dict": model.state_dict(),
                "optimizer_state_dict": optimizer.state_dict(),
                "best_dev_eer": best_dev_eer,
                "best_dev_threshold": best_dev_threshold,
                "history": history,
            },
            last_ckpt,
        )

    elapsed_s = round(time.perf_counter() - t0, 3)
    best_sha = compute_file_sha256(best_ckpt) if best_ckpt.is_file() else None
    result: dict[str, object] = {
        "status": "SMOKE_COMPLETED" if smoke else "TRAINED",
        "smoke": smoke,
        "architecture": arch,
        "seed": seed,
        "device": str(device),
        "epochs_completed": len(history),
        "elapsed_seconds": elapsed_s,
        "best_dev_checkpoint": str(best_ckpt),
        "best_dev_checkpoint_sha256": best_sha,
        "best_dev_eer": best_dev_eer,
        "frozen_dev_threshold": best_dev_threshold,
        "history": history,
        "completed_at_utc": datetime.now(timezone.utc).isoformat(),
    }

    if run_eval_once and best_ckpt.is_file():
        frozen_state = torch.load(best_ckpt, map_location=device, weights_only=True)
        model.load_state_dict(frozen_state, strict=True)
        eval_loader = DataLoader(
            AsvspoofAudioDataset(records=eval_recs, is_train=False, seed=seed),
            batch_size=batch_size,
            shuffle=False,
        )
        _, eval_trials = _evaluate_loader(
            model, eval_loader, device, criterion, domain="asvspoof2019_la_eval", threshold=best_dev_threshold
        )
        la_metrics = compute_antispoof_metrics(eval_trials, applied_threshold=best_dev_threshold)
        bona_s = [t.spoof_score for t in eval_trials if not t.is_spoof]
        spoof_s = [t.spoof_score for t in eval_trials if t.is_spoof]
        result["la_eval"] = {
            **asdict(la_metrics),
            "roc_auc": compute_roc_auc([t.spoof_score for t in eval_trials], [t.is_spoof for t in eval_trials]),
            "min_tdcf": compute_min_tdcf(bona_s, spoof_s),
            "tdcf_mode": "cm_only_priors_surrogate",
            "eer_by_attack": compute_eer_by_attack(eval_trials),
        }

        if df_root is not None and df_root.exists():
            df_protos = list(df_root.rglob("*trial_metadata.txt")) + list(df_root.rglob("ASVspoof2021.DF.*.txt"))
            df_audio = _find_first(df_root, [df_root / "ASVspoof2021_DF_eval" / "flac", df_root / "flac", df_root])
            if df_protos and df_audio is not None:
                df_recs = parse_asvspoof_la_protocol(audio_dir=df_audio, protocol_file=df_protos[0], max_samples=cap)
                if df_recs:
                    df_loader = DataLoader(AsvspoofAudioDataset(records=df_recs, is_train=False, seed=seed), batch_size=batch_size, shuffle=False)
                    _, df_trials = _evaluate_loader(model, df_loader, device, criterion, domain="asvspoof2021_df", threshold=best_dev_threshold)
                    df_metrics = compute_antispoof_metrics(df_trials, applied_threshold=best_dev_threshold)
                    result["df_cross_domain"] = {
                        **asdict(df_metrics),
                        "roc_auc": compute_roc_auc([t.spoof_score for t in df_trials], [t.is_spoof for t in df_trials]),
                        "eer_gap_vs_la_eval": round(df_metrics.eer - la_metrics.eer, 6),
                    }
        else:
            result["df_cross_domain"] = {"status": "TBD", "reason": "ASVspoof 2021 DF path not available"}

    report_path = output_dir / "aasist_la_training_report.json"
    report_path.write_text(json.dumps(result, indent=2), encoding="utf-8")
    return result


def _find_first(root: Path, candidates: list[Path]) -> Path | None:
    for c in candidates:
        if c.exists():
            return c
    return None


def main() -> None:
    parser = argparse.ArgumentParser(description="AEGIS-X Step 2: ASVspoof 2019 LA AASIST Training & Frozen Eval")
    parser.add_argument("--la-root", default=r"C:\datasets\asvspoof2019_la")
    parser.add_argument("--df-root", default="NOT AVAILABLE")
    parser.add_argument("--output-dir", default=str(REPO_ROOT / "checkpoints" / "aasist_la"))
    parser.add_argument("--arch", choices=("upstream", "compact"), default="upstream")
    parser.add_argument("--max-epochs", type=int, default=10)
    parser.add_argument("--batch-size", type=int, default=16)
    parser.add_argument("--lr", type=float, default=1e-4)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--device", default="auto")
    parser.add_argument("--resume", action="store_true")
    parser.add_argument("--smoke", action="store_true")
    parser.add_argument("--skip-eval", action="store_true")
    args = parser.parse_args()

    df_path = None if args.df_root.upper() == "NOT AVAILABLE" else Path(args.df_root)
    report = train_and_evaluate_la(
        la_root=Path(args.la_root),
        output_dir=Path(args.output_dir),
        df_root=df_path,
        arch=args.arch,
        max_epochs=args.max_epochs,
        batch_size=args.batch_size,
        lr=args.lr,
        seed=args.seed,
        device_str=args.device,
        resume=args.resume,
        smoke=args.smoke,
        run_eval_once=not args.skip_eval,
    )
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
