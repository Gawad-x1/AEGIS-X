"""Licensed audio dataset audit, manifest builder, and official evaluation runner (Phase 12).

Supports official directory layouts for:
- VoxCeleb1 / VoxCeleb2 (official trial lists: VeriTest / -cleaned / -E / -H;
  EER, minDCF p_target=0.01 & 0.05, FAR/FRR at EER threshold, ROC-AUC)
- ASVspoof 2019 LA (train / dev / eval splits + CM protocols)
- ASVspoof 2021 DF (compressed codec & cross-domain robustness)

Strictly refuses to fabricate metrics when datasets are absent locally; reports
real filesystem status (AVAILABLE / PARTIAL / BLOCKED), file counts, MD5 audit,
license metadata, and official academic citations.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys
from typing import Iterable

import numpy as np

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from ai_engine.audio.anti_spoofing import AasistSpoofDetector, AntiSpoofProvenance
from ai_engine.audio.anti_spoofing.evaluation import (
    AntiSpoofTrial,
    compute_antispoof_metrics,
    evaluate_cross_domain,
)
from ai_engine.audio.preprocessing import AudioDecoderAdapter, CanonicalAudioPreprocessor
from ai_engine.audio.speaker_verification import (
    EcapaTdnnEmbedder,
    ModelProvenanceRecord,
    cosine_similarity,
)
from ai_engine.audio.speaker_verification.evaluation import (
    SpeakerTrial,
    assert_speaker_disjoint,
    compute_speaker_metrics,
)
from backend.app.core.config import VERIFIED_AASIST_SHA256, VERIFIED_ECAPA_SHA256
from research.datasets.manifest import (
    DatasetManifest,
    DatasetSplitSummary,
    compute_protocol_sha256,
    save_dataset_manifest,
)

DATASET_METADATA: dict[str, dict[str, object]] = {
    "voxceleb1": {
        "name": "VoxCeleb1",
        "license": "Creative Commons Attribution 4.0 International (CC BY 4.0)",
        "citations": [
            "A. Nagrani, J. S. Chung, and A. Zisserman, 'VoxCeleb: A Large-Scale Speaker Identification Dataset,' Proc. Interspeech, pp. 2616-2620, 2017.",
            "J. S. Chung, A. Nagrani, and A. Zisserman, 'VoxCeleb2: Deep Speaker Recognition,' Proc. Interspeech, pp. 1086-1090, 2018.",
            "A. Nagrani, J. S. Chung, W. Xie, and A. Zisserman, 'VoxCeleb: Large-scale speaker verification in the wild,' Computer Speech & Language, vol. 60, 101027, 2020.",
        ],
        "acquisition_instructions": (
            "Request academic access via https://www.robots.ox.ac.uk/~vgg/data/voxceleb/vox1.html "
            "(accept CC BY 4.0 terms). Extract wav/ and official trial lists (veri_test.txt, "
            "veri_test2.txt, list_test_all2.txt, list_test_hard2.txt) under C:\\datasets\\voxceleb1\\."
        ),
    },
    "asvspoof2019_la": {
        "name": "ASVspoof 2019 Logical Access (LA)",
        "license": "Open Data Commons Attribution License (ODC-By v1.0)",
        "citations": [
            "M. Todisco, X. Wang, V. Vestman, M. Sahidullah, H. Delgado, A. Nautsch, J. Yamagishi, N. Evans, T. Kinnunen, and K. A. Lee, 'ASVspoof 2019: Future Horizons in Spoofed and Fake Audio Detection,' Proc. Interspeech, pp. 1008-1012, 2019.",
            "X. Wang, J. Yamagishi, M. Todisco, H. Delgado, A. Nautsch, N. Evans, M. Sahidullah, V. Vestman, T. Kinnunen, K. A. Lee, et al., 'ASVspoof 2019: A large-scale public database of synthesized, converted and replayed speech,' Computer Speech & Language, vol. 64, 101114, 2020.",
        ],
        "acquisition_instructions": (
            "Download ASVspoof 2019 LA from Edinburgh DataShare "
            "(https://datashare.ed.ac.uk/handle/10283/3336, ODC-By). Extract LA.zip so "
            "ASVspoof2019_LA_train, ASVspoof2019_LA_dev, ASVspoof2019_LA_eval, and "
            "ASVspoof2019_LA_cm_protocols reside under C:\\datasets\\asvspoof2019_la\\."
        ),
    },
    "asvspoof2021_df": {
        "name": "ASVspoof 2021 DeepFake (DF)",
        "license": "Open Data Commons Attribution License (ODC-By v1.0)",
        "citations": [
            "J. Yamagishi, X. Wang, M. Todisco, M. Sahidullah, J. Patino, A. Nautsch, X. Liu, K. A. Lee, T. Kinnunen, N. Evans, and H. Delgado, 'ASVspoof 2021: accelerating progress in spoofed and deepfake speech detection,' Proc. ASVspoof 2021 Workshop, pp. 47-54, 2021.",
        ],
        "acquisition_instructions": (
            "Download ASVspoof 2021 DF evaluation audio and trial metadata from Zenodo "
            "(https://zenodo.org/records/4835108, ODC-By)."
        ),
    },
}

DOWNLOAD_INSTRUCTIONS = {
    "voxceleb1_2": str(DATASET_METADATA["voxceleb1"]["acquisition_instructions"]),
    "asvspoof2019_la": str(DATASET_METADATA["asvspoof2019_la"]["acquisition_instructions"]),
    "asvspoof2021_df": str(DATASET_METADATA["asvspoof2021_df"]["acquisition_instructions"]),
}

OFFICIAL_VOXCELEB1_TRIAL_FILES: tuple[tuple[str, str], ...] = (
    ("VoxCeleb1-O", "veri_test.txt"),
    ("VoxCeleb1-O-cleaned", "veri_test2.txt"),
    ("VoxCeleb1-E", "list_test_all.txt"),
    ("VoxCeleb1-E-cleaned", "list_test_all2.txt"),
    ("VoxCeleb1-H", "list_test_hard.txt"),
    ("VoxCeleb1-H-cleaned", "list_test_hard2.txt"),
)


def compute_roc_auc(scores: Iterable[float], labels: Iterable[bool]) -> float:
    """Compute exact trapezoidal ROC-AUC from binary ground-truth labels and continuous scores."""
    arr_s = np.asarray(list(scores), dtype=np.float64)
    arr_y = np.asarray(list(labels), dtype=np.int64)
    pos = arr_s[arr_y == 1]
    neg = arr_s[arr_y == 0]
    if pos.size == 0 or neg.size == 0:
        raise ValueError("Need both positive and negative samples to compute ROC-AUC.")
    if pos.size * neg.size <= 5_000_000:
        gt = (pos[:, None] > neg[None, :]).sum()
        eq = (pos[:, None] == neg[None, :]).sum()
        return round(float((gt + 0.5 * eq) / (pos.size * neg.size)), 6)
    # O(N log N) rank-sum exact Mann-Whitney U for large official trial lists (e.g., VoxCeleb1-E/H 580k trials)
    order = np.argsort(arr_s, kind="mergesort")
    sorted_s = arr_s[order]
    sorted_y = arr_y[order]
    n = sorted_s.size
    ranks = np.empty(n, dtype=np.float64)
    i = 0
    while i < n:
        j = i + 1
        while j < n and sorted_s[j] == sorted_s[i]:
            j += 1
        avg_rank = 0.5 * ((i + 1) + j)
        ranks[i:j] = avg_rank
        i = j
    n_pos = float(pos.size)
    n_neg = float(neg.size)
    auc = (float(ranks[sorted_y == 1].sum()) - 0.5 * n_pos * (n_pos + 1.0)) / (n_pos * n_neg)
    return round(float(auc), 6)


def compute_min_dcf(
    scores: Iterable[float],
    labels: Iterable[bool],
    *,
    p_target: float = 0.01,
    c_miss: float = 1.0,
    c_fa: float = 1.0,
) -> float:
    """Compute NIST SRE / VoxCeleb normalized minimum Detection Cost Function (minDCF)."""
    arr_s = np.asarray(list(scores), dtype=np.float64)
    arr_y = np.asarray(list(labels), dtype=np.bool_)
    n_pos = int(arr_y.sum())
    n_neg = int((~arr_y).sum())
    if n_pos == 0 or n_neg == 0:
        raise ValueError("Need both target and non-target trials to compute minDCF.")

    # Sort scores descending: threshold sweeps from high to low
    order = np.argsort(-arr_s, kind="mergesort")
    sorted_s = arr_s[order]
    sorted_y = arr_y[order].astype(np.float64)

    # P_miss(t) = fn / n_pos, P_fa(t) = fp / n_neg after including ties at threshold s
    cum_tp = np.cumsum(sorted_y)
    cum_fp = np.cumsum(1.0 - sorted_y)
    # Only evaluate at unique score boundaries (last occurrence of each score)
    distinct = np.r_[np.nonzero(np.diff(sorted_s))[0], sorted_s.size - 1]
    fnr = np.r_[1.0, 1.0 - cum_tp[distinct] / float(n_pos)]
    fpr = np.r_[0.0, cum_fp[distinct] / float(n_neg)]

    dcf = c_miss * p_target * fnr + c_fa * (1.0 - p_target) * fpr
    c_default = min(c_miss * p_target, c_fa * (1.0 - p_target))
    return round(float(np.min(dcf) / c_default), 6)


def _compute_file_md5(path: Path) -> str:
    h = hashlib.md5()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_md5_manifest(root_dir: Path) -> dict[str, object]:
    """Verify published MD5 checksum files inside root_dir if present."""
    if not root_dir.exists():
        return {"status": "NO_DIRECTORY", "checked": 0, "matched": 0, "mismatched": []}

    md5_files = [
        p
        for p in sorted(root_dir.glob("*"))
        if p.is_file() and ("md5" in p.name.lower() or "checksum" in p.name.lower())
    ]
    if not md5_files:
        return {"status": "NO_CHECKSUM_FILE_FOUND", "checked": 0, "matched": 0, "mismatched": []}

    checked = 0
    matched = 0
    mismatched: list[str] = []
    missing: list[str] = []
    for mf in md5_files:
        for raw_line in mf.read_text(encoding="utf-8", errors="ignore").splitlines():
            parts = raw_line.strip().split()
            if len(parts) < 2:
                continue
            expected_md5, rel_name = parts[0].lower(), parts[-1].lstrip("*")
            if len(expected_md5) != 32:
                continue
            target = root_dir / rel_name
            checked += 1
            if not target.is_file():
                missing.append(rel_name)
                continue
            actual = _compute_file_md5(target)
            if actual == expected_md5:
                matched += 1
            else:
                mismatched.append(rel_name)

    status = "VERIFIED" if checked > 0 and not mismatched and not missing else ("NO_CHECKSUM_ENTRIES" if checked == 0 else "MISMATCH")
    return {
        "status": status,
        "checksum_files": [p.name for p in md5_files],
        "checked": checked,
        "matched": matched,
        "mismatched": mismatched,
        "missing": missing,
    }


def _load_mono_16k(audio_path: Path, decoder: AudioDecoderAdapter, pre: CanonicalAudioPreprocessor) -> np.ndarray:
    decoded = decoder.decode_file(audio_path)
    return pre.preprocess(decoded).waveform.squeeze(0).numpy().astype(np.float32)


def _find_first(root: Path, candidates: list[Path]) -> Path | None:
    for c in candidates:
        if c.exists():
            return c
    return None


def audit_voxceleb1(root_dir: Path | None) -> dict[str, object]:
    """Audit VoxCeleb1 wav directory, official trial lists, and MD5 checksums on disk."""
    meta = DATASET_METADATA["voxceleb1"]
    base = {
        "dataset_id": "voxceleb1",
        "name": meta["name"],
        "path": str(root_dir) if root_dir is not None else None,
        "license": meta["license"],
        "citations": meta["citations"],
        "acquisition_instructions": meta["acquisition_instructions"],
    }
    if root_dir is None or not root_dir.exists() or not root_dir.is_dir():
        return {
            **base,
            "status": "BLOCKED",
            "reason": f"Directory does not exist on disk: {root_dir}",
            "file_counts": {"wav": 0, "trial_lists": 0},
            "trial_lists": {},
            "md5_verification": {"status": "NO_DIRECTORY", "checked": 0, "matched": 0},
        }

    wav_dir = _find_first(root_dir, [root_dir / "wav", root_dir / "dev" / "wav", root_dir / "test" / "wav"])
    wav_count = sum(1 for _ in wav_dir.rglob("*.wav")) if wav_dir else 0

    trial_reports: dict[str, dict[str, object]] = {}
    for label, filename in OFFICIAL_VOXCELEB1_TRIAL_FILES:
        matches = list(root_dir.rglob(filename))
        if not matches:
            continue
        tfile = matches[0]
        lines = [ln.strip() for ln in tfile.read_text(encoding="utf-8", errors="ignore").splitlines() if ln.strip()]
        referenced: set[str] = set()
        for ln in lines:
            parts = ln.split()
            if len(parts) == 3:
                referenced.add(parts[1])
                referenced.add(parts[2])
        present = 0
        missing = 0
        if wav_dir is not None:
            for rel in referenced:
                if (wav_dir / rel).is_file():
                    present += 1
                else:
                    missing += 1
        else:
            missing = len(referenced)
        trial_reports[label] = {
            "file": str(tfile),
            "trial_count": len(lines),
            "unique_utterances": len(referenced),
            "matched_on_disk": present,
            "missing_on_disk": missing,
        }

    md5_info = verify_md5_manifest(root_dir)
    if wav_count == 0 and not trial_reports:
        status = "BLOCKED"
        reason = "VoxCeleb1 root exists but contains no wav/ audio files and no official trial lists."
    elif wav_count > 0 and trial_reports and all(v["missing_on_disk"] == 0 for v in trial_reports.values()):
        status = "AVAILABLE"
        reason = "VoxCeleb1 wav files and official trial lists verified on disk."
    else:
        status = "PARTIAL"
        reason = "Some VoxCeleb1 splits or referenced trial audio files are missing on disk."

    return {
        **base,
        "status": status,
        "reason": reason,
        "wav_dir": str(wav_dir) if wav_dir else None,
        "file_counts": {"wav": wav_count, "trial_lists": len(trial_reports)},
        "trial_lists": trial_reports,
        "md5_verification": md5_info,
    }


def _resolve_asvspoof19_layout(root_dir: Path) -> tuple[dict[str, Path | None], dict[str, Path | None]]:
    splits = {
        "train": _find_first(root_dir, [root_dir / "ASVspoof2019_LA_train" / "flac", root_dir / "LA" / "ASVspoof2019_LA_train" / "flac", root_dir / "ASVspoof2019_LA_train" / "wav", root_dir / "train" / "flac", root_dir / "train"]),
        "dev": _find_first(root_dir, [root_dir / "ASVspoof2019_LA_dev" / "flac", root_dir / "LA" / "ASVspoof2019_LA_dev" / "flac", root_dir / "ASVspoof2019_LA_dev" / "wav", root_dir / "dev" / "flac", root_dir / "dev"]),
        "eval": _find_first(root_dir, [root_dir / "ASVspoof2019_LA_eval" / "flac", root_dir / "LA" / "ASVspoof2019_LA_eval" / "flac", root_dir / "ASVspoof2019_LA_eval" / "wav", root_dir / "eval" / "flac", root_dir / "eval"]),
    }
    proto_dir = _find_first(
        root_dir,
        [
            root_dir / "ASVspoof2019_LA_cm_protocols",
            root_dir / "LA" / "ASVspoof2019_LA_cm_protocols",
            root_dir,
        ],
    )
    proto_names = {
        "train": "ASVspoof2019.LA.cm.train.trn.txt",
        "dev": "ASVspoof2019.LA.cm.dev.trl.txt",
        "eval": "ASVspoof2019.LA.cm.eval.trl.txt",
    }
    protocols: dict[str, Path | None] = {}
    for s, fname in proto_names.items():
        if proto_dir is not None and (proto_dir / fname).is_file():
            protocols[s] = proto_dir / fname
        else:
            found = list(root_dir.rglob(fname))
            protocols[s] = found[0] if found else None
    return splits, protocols


def audit_asvspoof2019_la(root_dir: Path | None) -> dict[str, object]:
    """Audit ASVspoof 2019 LA train/dev/eval audio files, CM protocols, and MD5 checksums."""
    meta = DATASET_METADATA["asvspoof2019_la"]
    base = {
        "dataset_id": "asvspoof2019_la",
        "name": meta["name"],
        "path": str(root_dir) if root_dir is not None else None,
        "license": meta["license"],
        "citations": meta["citations"],
        "acquisition_instructions": meta["acquisition_instructions"],
    }
    if root_dir is None or not root_dir.exists() or not root_dir.is_dir():
        return {
            **base,
            "status": "BLOCKED",
            "reason": f"Directory does not exist on disk: {root_dir}",
            "file_counts": {"train": 0, "dev": 0, "eval": 0},
            "splits": {},
            "md5_verification": {"status": "NO_DIRECTORY", "checked": 0, "matched": 0},
        }

    splits, protocols = _resolve_asvspoof19_layout(root_dir)
    split_reports: dict[str, dict[str, object]] = {}
    file_counts: dict[str, int] = {}

    for split_name in ("train", "dev", "eval"):
        audio_dir = splits[split_name]
        proto_file = protocols[split_name]
        disk_ids: set[str] = set()
        if audio_dir is not None and audio_dir.is_dir():
            for ext in ("*.flac", "*.wav"):
                for p in audio_dir.glob(ext):
                    disk_ids.add(p.stem)
        file_counts[split_name] = len(disk_ids)

        proto_count = 0
        matched = 0
        missing = 0
        bonafide = 0
        spoof = 0
        if proto_file is not None and proto_file.is_file():
            for raw in proto_file.read_text(encoding="utf-8", errors="ignore").splitlines():
                parts = raw.strip().split()
                if len(parts) < 5:
                    continue
                proto_count += 1
                utt_id, label_str = parts[1], parts[4].lower()
                if label_str == "bonafide":
                    bonafide += 1
                else:
                    spoof += 1
                if utt_id in disk_ids:
                    matched += 1
                else:
                    missing += 1

        split_reports[split_name] = {
            "audio_dir": str(audio_dir) if audio_dir else None,
            "protocol_file": str(proto_file) if proto_file else None,
            "audio_files_on_disk": len(disk_ids),
            "protocol_rows": proto_count,
            "bonafide_rows": bonafide,
            "spoof_rows": spoof,
            "matched_on_disk": matched,
            "missing_on_disk": missing,
        }

    md5_info = verify_md5_manifest(root_dir)
    all_ready = all(
        split_reports[s]["audio_files_on_disk"] > 0
        and split_reports[s]["protocol_rows"] > 0
        and split_reports[s]["missing_on_disk"] == 0
        for s in ("train", "dev", "eval")
    )
    any_present = any(split_reports[s]["audio_files_on_disk"] > 0 or split_reports[s]["protocol_rows"] > 0 for s in ("train", "dev", "eval"))
    if all_ready:
        status = "AVAILABLE"
        reason = "All ASVspoof 2019 LA train/dev/eval audio files and CM protocols verified on disk."
    elif any_present:
        status = "PARTIAL"
        reason = "Some ASVspoof 2019 LA splits or protocol-referenced utterances are missing on disk."
    else:
        status = "BLOCKED"
        reason = "ASVspoof 2019 LA directory exists but contains no train/dev/eval splits or protocols."

    return {
        **base,
        "status": status,
        "reason": reason,
        "file_counts": file_counts,
        "splits": split_reports,
        "md5_verification": md5_info,
    }


def audit_asvspoof2021_df(root_dir: Path | None) -> dict[str, object]:
    """Audit ASVspoof 2021 DeepFake dataset if provided on disk."""
    meta = DATASET_METADATA["asvspoof2021_df"]
    base = {
        "dataset_id": "asvspoof2021_df",
        "name": meta["name"],
        "path": str(root_dir) if root_dir is not None else "NOT AVAILABLE",
        "license": meta["license"],
        "citations": meta["citations"],
        "acquisition_instructions": meta["acquisition_instructions"],
    }
    if root_dir is None or str(root_dir).upper() == "NOT AVAILABLE" or not root_dir.exists() or not root_dir.is_dir():
        return {
            **base,
            "status": "BLOCKED",
            "reason": "ASVspoof 2021 DF not supplied or directory does not exist on disk.",
            "file_counts": {"eval": 0},
            "md5_verification": {"status": "NO_DIRECTORY", "checked": 0, "matched": 0},
        }

    audio_count = sum(1 for _ in root_dir.rglob("*.flac")) + sum(1 for _ in root_dir.rglob("*.wav"))
    meta_files = list(root_dir.rglob("*trial_metadata.txt")) + list(root_dir.rglob("ASVspoof2021.DF.*.txt"))
    md5_info = verify_md5_manifest(root_dir)
    if audio_count > 0 and meta_files:
        status = "AVAILABLE"
        reason = "ASVspoof 2021 DF audio and metadata files found."
    elif audio_count > 0 or meta_files:
        status = "PARTIAL"
        reason = "Partial ASVspoof 2021 DF files found on disk."
    else:
        status = "BLOCKED"
        reason = "ASVspoof 2021 DF directory is empty."
    return {
        **base,
        "status": status,
        "reason": reason,
        "file_counts": {"eval": audio_count},
        "metadata_files": [str(p) for p in meta_files[:5]],
        "md5_verification": md5_info,
    }


def run_step0_audit(
    *,
    voxceleb1_root: Path | None,
    asvspoof2019_la_root: Path | None,
    asvspoof2021_df_root: Path | None = None,
    output_json: Path | None = None,
) -> dict[str, object]:
    """Execute Step 0 audit across licensed corpora and optionally save dataset_availability_report.json."""
    report = {
        "audited_at_utc": datetime.now(timezone.utc).isoformat(),
        "datasets": {
            "voxceleb1": audit_voxceleb1(voxceleb1_root),
            "asvspoof2019_la": audit_asvspoof2019_la(asvspoof2019_la_root),
            "asvspoof2021_df": audit_asvspoof2021_df(asvspoof2021_df_root),
        },
    }
    if output_json is not None:
        output_json.parent.mkdir(parents=True, exist_ok=True)
        output_json.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


def evaluate_voxceleb1_official_lists(
    *,
    voxceleb1_root: Path,
    max_trials: int | None = None,
    checkpoint_path: Path | None = None,
    expected_sha256: str | None = VERIFIED_ECAPA_SHA256,
) -> dict[str, object]:
    """Step 1: Evaluate frozen ECAPA-TDNN on official VoxCeleb1 trial lists only (no retraining)."""
    audit = audit_voxceleb1(voxceleb1_root)
    if audit["status"] == "BLOCKED" or not audit.get("trial_lists"):
        return {
            "status": "BLOCKED",
            "reason": audit["reason"],
            "training_overlap_disclosure": (
                "Pretrained speechbrain/spkrec-ecapa-voxceleb was trained on VoxCeleb1+2 dev; "
                "scoring uses official VoxCeleb1 test identities only without retraining."
            ),
            "results": {},
        }

    ckpt = checkpoint_path or (REPO_ROOT / "models" / "ecapa_tdnn" / "embedding_model.ckpt")
    embedder = EcapaTdnnEmbedder(
        checkpoint_path=ckpt,
        provenance=ModelProvenanceRecord(
            model_id="speechbrain-spkrec-ecapa-voxceleb",
            model_version="speechbrain/spkrec-ecapa-voxceleb",
            expected_sha256=expected_sha256,
            is_production_pretrained=True,
        ),
    )
    if not embedder.is_available:
        return {"status": "MODEL_UNAVAILABLE", "error": embedder.load_error, "results": {}}

    wav_dir = Path(str(audit["wav_dir"]))
    decoder = AudioDecoderAdapter()
    pre = CanonicalAudioPreprocessor()
    emb_cache: dict[str, np.ndarray] = {}
    list_results: dict[str, dict[str, object]] = {}

    for label, meta in audit["trial_lists"].items():  # type: ignore[union-attr]
        tfile = Path(str(meta["file"]))
        scores: list[float] = []
        labels: list[bool] = []
        proto_lines: list[str] = []
        trials: list[SpeakerTrial] = []

        for raw in tfile.read_text(encoding="utf-8", errors="ignore").splitlines():
            parts = raw.strip().split()
            if len(parts) != 3:
                continue
            label_str, rel_a, rel_b = parts
            path_a, path_b = wav_dir / rel_a, wav_dir / rel_b
            if not (path_a.is_file() and path_b.is_file()):
                continue
            for rel, fpath in ((rel_a, path_a), (rel_b, path_b)):
                if rel not in emb_cache:
                    wav = _load_mono_16k(fpath, decoder, pre)
                    out = embedder.extract_embedding(wav)
                    if out.embedding is None:
                        raise RuntimeError(f"ECAPA extraction failed on {fpath}: {out.explanation}")
                    emb_cache[rel] = out.embedding
            sim = float(cosine_similarity(emb_cache[rel_a], emb_cache[rel_b]))
            is_target = label_str == "1"
            scores.append(sim)
            labels.append(is_target)
            proto_lines.append(raw.strip())
            trials.append(
                SpeakerTrial(
                    speaker_id=rel_a.split("/")[0],
                    score=sim,
                    is_target=is_target,
                    session_match=rel_a.split("/")[:2] == rel_b.split("/")[:2],
                )
            )
            if max_trials is not None and len(trials) >= max_trials:
                break

        if not trials:
            list_results[label] = {"status": "NO_MATCHED_TRIALS"}
            continue

        # Score FAR/FRR at EER threshold specifically as required in Step 1
        prelim = compute_speaker_metrics(trials, applied_threshold=0.0)
        at_eer = compute_speaker_metrics(trials, applied_threshold=prelim.eer_threshold)
        list_results[label] = {
            "status": "EVALUATED",
            "protocol_sha256": compute_protocol_sha256(proto_lines[:20000]),
            "total_trials": at_eer.total_trials,
            "genuine_trials": at_eer.genuine_trials,
            "impostor_trials": at_eer.impostor_trials,
            "eer": at_eer.eer,
            "eer_threshold": at_eer.eer_threshold,
            "far_at_eer_threshold": at_eer.far_at_threshold,
            "frr_at_eer_threshold": at_eer.frr_at_threshold,
            "min_dcf_p01": compute_min_dcf(scores, labels, p_target=0.01),
            "min_dcf_p05": compute_min_dcf(scores, labels, p_target=0.05),
            "roc_auc": compute_roc_auc(scores, labels),
            "brier_score": at_eer.brier_score,
        }

    return {
        "status": "EVALUATED" if any(v.get("status") == "EVALUATED" for v in list_results.values()) else "PARTIAL",
        "model_version": "speechbrain/spkrec-ecapa-voxceleb",
        "checkpoint_sha256": embedder.loaded_sha256,
        "retrained": False,
        "training_overlap_disclosure": (
            "Pretrained speechbrain/spkrec-ecapa-voxceleb was trained on VoxCeleb1+2 dev; "
            "evaluated without retraining on official VoxCeleb1 trial lists only."
        ),
        "results": list_results,
    }


def run_voxceleb_eval(
    *,
    voxceleb_root: Path,
    pairs_file: Path,
    calibration_speakers: set[str],
    threshold: float = 0.35,
    max_trials: int | None = None,
) -> dict:
    """Evaluate ECAPA-TDNN on speaker-disjoint verification pairs."""
    embedder = EcapaTdnnEmbedder(
        checkpoint_path=REPO_ROOT / "models" / "ecapa_tdnn" / "embedding_model.ckpt",
        provenance=ModelProvenanceRecord(
            model_id="speechbrain-spkrec-ecapa-voxceleb",
            model_version="speechbrain/spkrec-ecapa-voxceleb",
            expected_sha256=VERIFIED_ECAPA_SHA256,
            is_production_pretrained=True,
        ),
    )
    if not embedder.is_available:
        return {"status": "MODEL_UNAVAILABLE", "error": embedder.load_error}

    decoder = AudioDecoderAdapter()
    pre = CanonicalAudioPreprocessor()
    emb_cache: dict[str, np.ndarray] = {}
    trials: list[SpeakerTrial] = []
    eval_speakers: set[str] = set()
    proto_lines: list[str] = []

    for line in pairs_file.read_text(encoding="utf-8").splitlines():
        parts = line.strip().split()
        if len(parts) != 3:
            continue
        label_str, rel_a, rel_b = parts
        is_target = label_str == "1"
        spk_a = rel_a.split("/")[0]
        spk_b = rel_b.split("/")[0]
        eval_speakers.update((spk_a, spk_b))
        proto_lines.append(line.strip())

        for rel in (rel_a, rel_b):
            if rel not in emb_cache:
                wav = _load_mono_16k(voxceleb_root / rel, decoder, pre)
                out = embedder.extract_embedding(wav)
                assert out.embedding is not None
                emb_cache[rel] = out.embedding

        sim = cosine_similarity(emb_cache[rel_a], emb_cache[rel_b])
        sess_match = rel_a.split("/")[:2] == rel_b.split("/")[:2]
        trials.append(SpeakerTrial(speaker_id=spk_a, score=float(sim), is_target=is_target, session_match=sess_match))
        if max_trials and len(trials) >= max_trials:
            break

    assert_speaker_disjoint(calibration_speakers, eval_speakers)
    report = compute_speaker_metrics(trials, applied_threshold=threshold)
    scores = [t.score for t in trials]
    labels = [t.is_target for t in trials]
    return {
        "status": "EVALUATED",
        "protocol_sha256": compute_protocol_sha256(proto_lines),
        "roc_auc": compute_roc_auc(scores, labels),
        "min_dcf_p01": compute_min_dcf(scores, labels, p_target=0.01),
        "min_dcf_p05": compute_min_dcf(scores, labels, p_target=0.05),
        **asdict(report),
    }


def run_asvspoof_eval(
    *,
    audio_dir: Path,
    protocol_file: Path,
    dataset_label: str,
    threshold: float = 0.5,
    max_trials: int | None = None,
) -> dict:
    """Evaluate ClovaAI AASIST on ASVspoof 2019 LA or ASVspoof 2021 DF trials."""
    detector = AasistSpoofDetector(
        checkpoint_path=REPO_ROOT / "models" / "aasist" / "AASIST.pth",
        provenance=AntiSpoofProvenance(
            model_id="clovaai-aasist-asvspoof2019",
            model_version="clovaai/aasist",
            architecture="aasist_upstream",
            expected_sha256=VERIFIED_AASIST_SHA256,
        ),
    )
    if not detector.is_available:
        return {"status": "MODEL_UNAVAILABLE", "error": detector.load_error}

    decoder = AudioDecoderAdapter()
    pre = CanonicalAudioPreprocessor()
    trials: list[AntiSpoofTrial] = []
    proto_lines: list[str] = []

    for line in protocol_file.read_text(encoding="utf-8").splitlines():
        parts = line.strip().split()
        if len(parts) < 5:
            continue
        spk_id, utt_id, _, attack_id, label_str = parts[0], parts[1], parts[2], parts[3], parts[4]
        is_spoof = label_str.lower() == "spoof"
        proto_lines.append(line.strip())

        wav_path = next(
            (p for ext in (".flac", ".wav") if (p := audio_dir / f"{utt_id}{ext}").is_file()),
            None,
        )
        if wav_path is None:
            continue
        wav = _load_mono_16k(wav_path, decoder, pre)
        res = detector.predict(wav)
        if res.spoof_score is None:
            continue
        trials.append(
            AntiSpoofTrial(
                utterance_id=utt_id,
                speaker_id=spk_id,
                spoof_score=float(res.spoof_score),
                is_spoof=is_spoof,
                attack_id=attack_id if is_spoof else "bonafide",
                domain=dataset_label,
                codec=parts[5] if len(parts) > 5 else "raw_flac",
            )
        )
        if max_trials and len(trials) >= max_trials:
            break

    cm_report = compute_antispoof_metrics(trials, applied_threshold=threshold)
    domain_report = evaluate_cross_domain(trials, baseline_domain=dataset_label, applied_threshold=threshold)
    roc_auc = compute_roc_auc([t.spoof_score for t in trials], [t.is_spoof for t in trials])
    return {
        "status": "EVALUATED",
        "protocol_sha256": compute_protocol_sha256(proto_lines),
        "roc_auc": roc_auc,
        "metrics": asdict(cm_report),
        "cross_domain": asdict(domain_report),
    }


def inspect_local_dataset_availability(data_root: Path) -> dict:
    """Audit default data_root path and generate manifests when present (compat helper)."""
    status: dict[str, dict] = {}
    targets = {
        "voxceleb1_2": data_root / "voxceleb" / "veri_test2.txt",
        "asvspoof2019_la": data_root / "asvspoof2019_la" / "ASVspoof2019.LA.cm.eval.trl.txt",
        "asvspoof2021_df": data_root / "asvspoof2021_df" / "ASVspoof2021.DF.cm.eval.trl.txt",
    }
    for key, proto_path in targets.items():
        if proto_path.is_file():
            lines = proto_path.read_text(encoding="utf-8", errors="ignore").splitlines()
            manifest = DatasetManifest(
                dataset_id=key,
                version="local-verified",
                source_url=DOWNLOAD_INSTRUCTIONS[key],
                license_name="academic-licensed",
                permitted_use_verified=True,
                access_terms_notes="Provided locally by investigator under dataset license.",
                recorded_at_utc=datetime.now(timezone.utc),
                preprocessing_config_version="canonical-16khz-mono-f32-v1",
                splits=(
                    DatasetSplitSummary(
                        split_name="eval",
                        utterance_count=len(lines),
                        bonafide_count=0,
                        spoof_count=0,
                        protocol_sha256=compute_protocol_sha256(lines[:1000]),
                    ),
                ),
            )
            save_dataset_manifest(manifest, REPO_ROOT / "research" / "datasets" / f"{key}_manifest.json")
            status[key] = {"available": True, "protocol_file": str(proto_path), "line_count": len(lines)}
        else:
            status[key] = {
                "available": False,
                "status": "BLOCKED_PENDING_LICENSED_DATASET",
                "expected_protocol_file": str(proto_path),
                "acquisition_instructions": DOWNLOAD_INSTRUCTIONS[key],
                "eer": None,
                "far": None,
                "frr": None,
                "apcer": None,
                "bpcer": None,
                "acer": None,
            }
    return status


def main() -> None:
    parser = argparse.ArgumentParser(description="AEGIS-X Licensed Audio Dataset Audit & Step 1 Eval")
    parser.add_argument("--voxceleb1-root", default=r"C:\datasets\voxceleb1")
    parser.add_argument("--asvspoof2019-la-root", default=r"C:\datasets\asvspoof2019_la")
    parser.add_argument("--asvspoof2021-df-root", default="NOT AVAILABLE")
    parser.add_argument(
        "--output-json",
        default=str(REPO_ROOT / "research" / "datasets" / "dataset_availability_report.json"),
    )
    parser.add_argument("--eval-voxceleb1", action="store_true", help="Run Step 1 ECAPA-TDNN eval on VoxCeleb1")
    parser.add_argument(
        "--voxceleb1-eval-json",
        default=str(REPO_ROOT / "research" / "evaluation" / "voxceleb1_ecapa_report.json"),
    )
    parser.add_argument("--max-trials", type=int, default=None)
    args = parser.parse_args()

    df_root = None if args.asvspoof2021_df_root.upper() == "NOT AVAILABLE" else Path(args.asvspoof2021_df_root)
    report = run_step0_audit(
        voxceleb1_root=Path(args.voxceleb1_root),
        asvspoof2019_la_root=Path(args.asvspoof2019_la_root),
        asvspoof2021_df_root=df_root,
        output_json=Path(args.output_json),
    )
    print(json.dumps(report, indent=2))

    if args.eval_voxceleb1:
        step1 = evaluate_voxceleb1_official_lists(
            voxceleb1_root=Path(args.voxceleb1_root),
            max_trials=args.max_trials,
        )
        out_v = Path(args.voxceleb1_eval_json)
        out_v.parent.mkdir(parents=True, exist_ok=True)
        out_v.write_text(json.dumps(step1, indent=2), encoding="utf-8")
        print(json.dumps(step1, indent=2))


if __name__ == "__main__":
    main()
