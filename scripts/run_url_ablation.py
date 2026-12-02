"""Domain-disjoint ablation comparing current 15-feature `aegis-url-logreg-v1`
vs path-derived-removed (13 host/scheme-only features) on the exact same split (Task 1 / Item 2).
"""

from __future__ import annotations

import csv
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
from urllib.parse import urlparse

import numpy as np

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from research.datasets.prepare_manifests import compute_roc_auc
from scripts.train_url_model import (
    FEATURE_NAMES,
    compute_classification_metrics,
    compute_ece,
    extract_lexical_vector,
    fetch_benign_deep_urls,
    fit_l2_logistic_regression,
)

PATH_DERIVED_INDICES = (
    FEATURE_NAMES.index("suspicious_token_norm"),
    FEATURE_NAMES.index("has_executable_ext"),
)
HOST_SCHEME_MASK = [i for i in range(len(FEATURE_NAMES)) if i not in PATH_DERIVED_INDICES]
HOST_SCHEME_NAMES = [FEATURE_NAMES[i] for i in HOST_SCHEME_MASK]


def _eval_variant(
    *,
    name: str,
    feature_indices: list[int],
    X_tr: np.ndarray,
    y_tr: np.ndarray,
    X_va: np.ndarray,
    y_va: np.ndarray,
    X_te: np.ndarray,
    y_te: np.ndarray,
    deep_vecs: np.ndarray | None,
) -> dict[str, object]:
    X_tr_v = X_tr[:, feature_indices]
    X_va_v = X_va[:, feature_indices]
    X_te_v = X_te[:, feature_indices]

    mean = X_tr_v.mean(axis=0)
    scale = X_tr_v.std(axis=0)
    scale = np.where(scale < 1e-8, 1.0, scale)

    w, bias = fit_l2_logistic_regression((X_tr_v - mean) / scale, y_tr, c_reg=0.25)

    def _probs(X_raw: np.ndarray) -> np.ndarray:
        Xs = (X_raw[:, feature_indices] - mean) / scale
        return 1.0 / (1.0 + np.exp(-np.clip(Xs @ w + bias, -30.0, 30.0)))

    probs_va = _probs(X_va)
    best_thr = 0.50
    best_f1 = -1.0
    for thr in np.linspace(0.30, 0.85, 23):
        m = compute_classification_metrics(probs_va, y_va, float(thr))
        if float(m["fpr"]) <= 0.03 and float(m["f1"]) > best_f1:
            best_f1 = float(m["f1"])
            best_thr = float(thr)

    probs_te = _probs(X_te)
    deep_fpr = None
    if deep_vecs is not None and len(deep_vecs) > 0:
        deep_fpr = round(float(np.mean(_probs(deep_vecs) >= best_thr)), 6)

    return {
        "variant": name,
        "feature_count": len(feature_indices),
        "features": [FEATURE_NAMES[i] for i in feature_indices],
        "validation_selected_threshold": round(best_thr, 4),
        "test_metrics_at_val_threshold": compute_classification_metrics(probs_te, y_te, best_thr),
        "test_metrics_at_0_50": compute_classification_metrics(probs_te, y_te, 0.50),
        "test_roc_auc": compute_roc_auc(probs_te.tolist(), [bool(y == 1) for y in y_te]),
        "test_ece": compute_ece(probs_te, y_te),
        "held_out_deep_benign_fpr": deep_fpr,
    }


def main() -> None:
    seed = 42
    max_per_class = 12000
    data_dir = REPO_ROOT / "data" / "url"
    pt_path = data_dir / "phishtank_online_valid.csv"
    op_path = data_dir / "openphish_feed.txt"
    tr_path = data_dir / "tranco_top10k.csv"
    deep_path = data_dir / "benign_deep_urls.txt"

    benign_deep = fetch_benign_deep_urls(deep_path, force_refresh=False)

    mal_urls: list[str] = []
    with pt_path.open("r", encoding="utf-8", errors="ignore", newline="") as f:
        for row in csv.DictReader(f):
            u = (row.get("url") or "").strip()
            if u:
                mal_urls.append(u)
    if op_path.is_file():
        mal_urls.extend([ln.strip() for ln in op_path.read_text(encoding="utf-8", errors="ignore").splitlines() if ln.strip()])

    benign_urls: list[str] = list(benign_deep)
    with tr_path.open("r", encoding="utf-8", errors="ignore") as f:
        for ln in f:
            if "," in ln:
                dom = ln.split(",", 1)[1].strip()
                if dom:
                    benign_urls.append(f"https://{dom}/")

    mal_by_dom: dict[str, list[tuple[str, np.ndarray]]] = {}
    for u in mal_urls:
        parsed = extract_lexical_vector(u)
        if parsed is None:
            continue
        _, rdom, vec = parsed
        mal_by_dom.setdefault(rdom, []).append((u, vec))

    ben_by_dom: dict[str, list[tuple[str, np.ndarray]]] = {}
    for u in benign_urls:
        parsed = extract_lexical_vector(u)
        if parsed is None:
            continue
        _, rdom, vec = parsed
        if rdom in mal_by_dom:
            continue
        ben_by_dom.setdefault(rdom, []).append((u, vec))

    rng = np.random.default_rng(seed)

    def _sample(by_dom: dict[str, list[tuple[str, np.ndarray]]]) -> tuple[list[tuple[str, str, np.ndarray]], list[tuple[str, str, np.ndarray]], list[tuple[str, str, np.ndarray]]]:
        doms = sorted(by_dom.keys())
        rng.shuffle(doms)
        rows_by_dom: dict[str, list[tuple[str, np.ndarray]]] = {}
        total_kept = 0
        for d in doms:
            entries = by_dom[d]
            if len(entries) > 3:
                idxs = rng.choice(len(entries), size=3, replace=False)
                chosen = [entries[int(i)] for i in idxs]
            else:
                chosen = list(entries)
            rows_by_dom[d] = chosen
            total_kept += len(chosen)
            if total_kept >= max_per_class:
                break
        kept = list(rows_by_dom.keys())
        n_dom = len(kept)
        n_tr = int(0.70 * n_dom)
        n_va = int(0.15 * n_dom)

        def _flat(ds: list[str]) -> list[tuple[str, str, np.ndarray]]:
            return [(u, d, v) for d in ds for (u, v) in rows_by_dom[d]]

        return _flat(kept[:n_tr]), _flat(kept[n_tr : n_tr + n_va]), _flat(kept[n_tr + n_va :])

    mal_tr, mal_va, mal_te = _sample(mal_by_dom)
    ben_tr, ben_va, ben_te = _sample(ben_by_dom)
    train_items = [(u, d, v, 1) for u, d, v in mal_tr] + [(u, d, v, 0) for u, d, v in ben_tr]
    val_items = [(u, d, v, 1) for u, d, v in mal_va] + [(u, d, v, 0) for u, d, v in ben_va]
    test_items = [(u, d, v, 1) for u, d, v in mal_te] + [(u, d, v, 0) for u, d, v in ben_te]

    assert {d for _, d, _, _ in train_items}.isdisjoint({d for _, d, _, _ in val_items})
    assert {d for _, d, _, _ in train_items}.isdisjoint({d for _, d, _, _ in test_items})
    assert {d for _, d, _, _ in val_items}.isdisjoint({d for _, d, _, _ in test_items})

    X_tr = np.vstack([v for _, _, v, _ in train_items])
    y_tr = np.array([y for _, _, _, y in train_items], dtype=np.float64)
    X_va = np.vstack([v for _, _, v, _ in val_items])
    y_va = np.array([y for _, _, _, y in val_items], dtype=np.float64)
    X_te = np.vstack([v for _, _, v, _ in test_items])
    y_te = np.array([y for _, _, _, y in test_items], dtype=np.float64)

    deep_rows = [v for u, _, v, y in test_items if y == 0 and urlparse(u).path not in ("", "/")]
    deep_vecs = np.vstack(deep_rows) if deep_rows else None

    full_15 = _eval_variant(
        name="current_15f_with_token_and_exec_ext",
        feature_indices=list(range(len(FEATURE_NAMES))),
        X_tr=X_tr,
        y_tr=y_tr,
        X_va=X_va,
        y_va=y_va,
        X_te=X_te,
        y_te=y_te,
        deep_vecs=deep_vecs,
    )
    ablated_13 = _eval_variant(
        name="ablated_13f_path_derived_removed_host_scheme_only",
        feature_indices=HOST_SCHEME_MASK,
        X_tr=X_tr,
        y_tr=y_tr,
        X_va=X_va,
        y_va=y_va,
        X_te=X_te,
        y_te=y_te,
        deep_vecs=deep_vecs,
    )

    out = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "seed": seed,
        "split_counts": {
            "train": len(train_items),
            "val": len(val_items),
            "test": len(test_items),
            "held_out_deep_benign_count": len(deep_rows),
            "domain_disjoint_verified": True,
        },
        "removed_path_derived_features": [FEATURE_NAMES[i] for i in PATH_DERIVED_INDICES],
        "current_model": full_15,
        "path_ablated_model": ablated_13,
    }
    out_path = REPO_ROOT / "reports" / "url_ablation.json"
    out_path.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
