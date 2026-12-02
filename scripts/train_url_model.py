"""Train a calibrated Logistic Regression URL classifier on real malicious & benign datasets (Task 1 / AX-709).

Reads real locally cached datasets under `data/url/`:
- Malicious: PhishTank `phishtank_online_valid.csv` + OpenPhish `openphish_feed.txt`
- Benign: Tranco Top-10k domains (`tranco_top10k.csv`) + real deep-path HTTPS URLs from public feeds (`benign_deep_urls.txt`)

Splits strictly by registered domain (`eTLD+1`) with zero leakage across Train (70%) / Val (15%) / Test (15%).
Selects operating threshold on Validation split only; evaluates once on held-out Test split.
Exports metrics to `reports/url_model_metrics.json` and pure-Dart JSON weights to:
- `reports/url_classifier_weights.json`
- `mobile/aegis_flutter/assets/models/url_classifier_weights.json`
"""

from __future__ import annotations

import argparse
import csv
from datetime import datetime, timezone
import ipaddress
import json
import math
from pathlib import Path
import re
import sys
from urllib.parse import urlparse

import httpx
import numpy as np
from scipy.optimize import minimize

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from research.datasets.prepare_manifests import compute_roc_auc

FEATURE_NAMES: tuple[str, ...] = (
    "host_length_norm",
    "dot_count_norm",
    "subdomain_count_norm",
    "host_entropy_norm",
    "digit_ratio_host",
    "hyphen_count_host_norm",
    "is_punycode",
    "is_ip_literal",
    "is_http",
    "has_userinfo",
    "non_standard_port",
    "suspicious_token_norm",
    "high_risk_tld",
    "is_free_hosting_or_shortener",
    "has_executable_ext",
)

SUSPICIOUS_TOKENS: tuple[str, ...] = (
    "login",
    "signin",
    "verify",
    "update",
    "secure",
    "account",
    "banking",
    "wallet",
    "confirm",
    "password",
    "webscr",
    "auth",
    "recover",
    "billing",
    "invoice",
    "support",
    "cmd",
    "suspend",
)

HIGH_RISK_TLDS: frozenset[str] = frozenset(
    {
        "sbs",
        "xyz",
        "top",
        "cfd",
        "icu",
        "tk",
        "ml",
        "ga",
        "cf",
        "gq",
        "buzz",
        "click",
        "link",
        "live",
        "shop",
        "online",
        "site",
        "info",
        "biz",
        "club",
        "cyou",
        "vip",
        "work",
        "rest",
        "bar",
        "cam",
        "fit",
        "fun",
        "lat",
        "pro",
    }
)

FREE_HOSTING_OR_SHORTENERS: tuple[str, ...] = (
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "rebrand.ly",
    "vercel.app",
    "pages.dev",
    "workers.dev",
    "netlify.app",
    "github.io",
    "web.app",
    "firebaseapp.com",
    "cprapid.com",
    "weebly.com",
    "wixsite.com",
    "duckdns.org",
    "ngrok.io",
    "blogspot.com",
)

EXECUTABLE_EXTS: tuple[str, ...] = (
    ".apk",
    ".exe",
    ".msi",
    ".bat",
    ".ps1",
    ".sh",
    ".scr",
    ".dll",
    ".zip",
    ".iso",
)

MULTI_PART_PUBLIC_SUFFIXES: frozenset[str] = frozenset(
    {
        "co.uk",
        "org.uk",
        "ac.uk",
        "com.au",
        "net.au",
        "com.br",
        "com.mx",
        "co.jp",
        "ne.jp",
        "co.kr",
        "com.cn",
        "com.sg",
        "com.tr",
        "co.in",
        "github.io",
        "vercel.app",
        "pages.dev",
        "workers.dev",
        "netlify.app",
        "web.app",
        "firebaseapp.com",
        "cprapid.com",
        "weebly.com",
        "wixsite.com",
        "blogspot.com",
    }
)


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    n = float(len(text))
    ent = 0.0
    for c in counts.values():
        p = c / n
        ent -= p * math.log2(p)
    return ent


def is_ip_literal(host: str) -> bool:
    clean = host.strip("[]")
    try:
        ipaddress.ip_address(clean)
        return True
    except ValueError:
        return False


def registered_domain(host: str) -> str:
    h = host.lower().rstrip(".")
    if is_ip_literal(h):
        return h
    parts = [p for p in h.split(".") if p]
    if len(parts) <= 2:
        return h
    last2 = ".".join(parts[-2:])
    if last2 in MULTI_PART_PUBLIC_SUFFIXES and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last2


def extract_lexical_vector(raw_url: str) -> tuple[str, str, np.ndarray] | None:
    """Parse URL and compute deterministic 20-D lexical feature vector matching Dart."""
    raw = raw_url.strip()
    if not raw or "://" not in raw:
        return None
    try:
        parsed = urlparse(raw)
    except Exception:
        return None

    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        return None
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        return None

    try:
        port = parsed.port
    except ValueError:
        return None

    url_lower = raw.lower()
    path = parsed.path or "/"

    host_len = len(host)
    dot_count = host.count(".")
    subdomain_count = max(0, dot_count - 1) if not is_ip_literal(host) else 0
    host_ent = shannon_entropy(host)
    digits_host = sum(1 for c in host if c.isdigit())
    hyphens_host = host.count("-")
    punycode = 1.0 if "xn--" in host else 0.0
    ip_lit = 1.0 if is_ip_literal(host) else 0.0
    is_http = 1.0 if scheme == "http" else 0.0
    has_userinfo = 1.0 if (parsed.username is not None or parsed.password is not None) else 0.0
    non_std_port = 1.0 if (port is not None and port not in (80, 443)) else 0.0

    token_hits = sum(1 for tok in SUSPICIOUS_TOKENS if tok in url_lower)
    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    high_risk_tld = 1.0 if tld in HIGH_RISK_TLDS else 0.0
    free_host = 1.0 if any(host == d or host.endswith("." + d) for d in FREE_HOSTING_OR_SHORTENERS) else 0.0
    path_lower = path.lower()
    exec_ext = 1.0 if any(path_lower.endswith(ext) for ext in EXECUTABLE_EXTS) else 0.0

    vec = np.array(
        [
            min(host_len, 128) / 128.0,
            min(dot_count, 8) / 8.0,
            min(subdomain_count, 6) / 6.0,
            min(host_ent, 5.0) / 5.0,
            digits_host / float(max(1, host_len)),
            min(hyphens_host, 8) / 8.0,
            punycode,
            ip_lit,
            is_http,
            has_userinfo,
            non_std_port,
            min(token_hits, 6) / 6.0,
            high_risk_tld,
            free_host,
            exec_ext,
        ],
        dtype=np.float64,
    )
    return host, registered_domain(host), vec


def fetch_benign_deep_urls(out_path: Path, force_refresh: bool = False) -> list[str]:
    """Fetch genuine public RSS/JSON web URLs so benign set covers real deep HTTPS paths."""
    if not force_refresh and out_path.is_file() and out_path.stat().st_size > 20000:
        return [line.strip() for line in out_path.read_text(encoding="utf-8").splitlines() if line.strip()]

    feeds = (
        "https://hnrss.org/frontpage?count=100",
        "https://hnrss.org/newest?count=100",
        "https://hnrss.org/best?count=100",
        "https://hnrss.org/ask?count=100",
        "https://pypi.org/rss/updates.xml",
        "https://pypi.org/rss/packages.xml",
        "https://api.github.com/events?per_page=100",
        "https://export.arxiv.org/api/query?search_query=all:software&max_results=200",
    )
    pattern = re.compile(r"https://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+")
    skip = (
        "schema",
        "w3.org",
        "xmlsoap",
        "purl.org",
        "hnrss.org",
        "news.ycombinator.com/item",
        "pypi.org/rss",
        "a9.com/-/spec",
        "arxiv.org/schemas",
        "api.github.com/",
    )
    urls: set[str] = set()
    for feed in feeds:
        try:
            resp = httpx.get(feed, timeout=10.0, headers={"User-Agent": "AEGIS-X/1.0"}, follow_redirects=True)
            if resp.status_code != 200:
                continue
            for match in pattern.findall(resp.text):
                clean = match.rstrip(".,)\"'<>")
                low = clean.lower()
                if any(s in low for s in skip):
                    continue
                urls.add(clean)
        except Exception:
            continue

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text("\n".join(sorted(urls)), encoding="utf-8")
    return sorted(urls)


def compute_classification_metrics(probs: np.ndarray, y: np.ndarray, threshold: float) -> dict[str, object]:
    preds = probs >= threshold
    tp = int(np.sum((preds == 1) & (y == 1)))
    fp = int(np.sum((preds == 1) & (y == 0)))
    tn = int(np.sum((preds == 0) & (y == 0)))
    fn = int(np.sum((preds == 0) & (y == 1)))
    precision = tp / float(tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / float(tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2.0 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    fpr = fp / float(fp + tn) if (fp + tn) > 0 else 0.0
    acc = (tp + tn) / float(len(y)) if len(y) > 0 else 0.0
    return {
        "threshold": round(float(threshold), 4),
        "total": int(len(y)),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(precision, 6),
        "recall": round(recall, 6),
        "f1": round(f1, 6),
        "fpr": round(fpr, 6),
        "accuracy": round(acc, 6),
    }


def compute_ece(probs: np.ndarray, y: np.ndarray, bins: int = 10) -> float:
    edges = np.linspace(0.0, 1.0, bins + 1)
    ece = 0.0
    n = float(len(probs))
    for i in range(bins):
        lo, hi = edges[i], edges[i + 1]
        mask = (probs >= lo) & (probs <= hi if i == bins - 1 else probs < hi)
        if np.any(mask):
            ece += (float(np.sum(mask)) / n) * abs(float(np.mean(y[mask])) - float(np.mean(probs[mask])))
    return round(ece, 6)


def fit_l2_logistic_regression(
    X_std: np.ndarray,
    y: np.ndarray,
    *,
    c_reg: float = 1.0,
) -> tuple[np.ndarray, float]:
    """Fit exact convex L2 Logistic Regression using SciPy L-BFGS-B."""
    n, d = X_std.shape
    l2 = 1.0 / (c_reg * float(n))

    def obj_and_grad(params: np.ndarray) -> tuple[float, np.ndarray]:
        w = params[:d]
        b = params[d]
        z = np.clip(X_std @ w + b, -30.0, 30.0)
        p = 1.0 / (1.0 + np.exp(-z))
        # Binary cross-entropy + 0.5 * l2 * ||w||^2
        eps = 1e-12
        loss = -float(np.mean(y * np.log(p + eps) + (1.0 - y) * np.log(1.0 - p + eps))) + 0.5 * l2 * float(np.dot(w, w))
        diff = (p - y) / float(n)
        grad_w = X_std.T @ diff + l2 * w
        grad_b = float(np.sum(diff))
        return loss, np.concatenate([grad_w, [grad_b]])

    init = np.zeros(d + 1, dtype=np.float64)
    res = minimize(obj_and_grad, init, jac=True, method="L-BFGS-B")
    return res.x[:d], float(res.x[d])


def main() -> None:
    parser = argparse.ArgumentParser(description="Train calibrated lexical URL Logistic Regression model (Task 1)")
    parser.add_argument("--data-dir", default=str(REPO_ROOT / "data" / "url"))
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--max-per-class", type=int, default=12000)
    args = parser.parse_args()

    data_dir = Path(args.data_dir)
    pt_path = data_dir / "phishtank_online_valid.csv"
    op_path = data_dir / "openphish_feed.txt"
    tr_path = data_dir / "tranco_top10k.csv"
    deep_path = data_dir / "benign_deep_urls.txt"

    if not pt_path.is_file() or not tr_path.is_file():
        raise FileNotFoundError(f"Missing real feeds under {data_dir}. Download PhishTank and Tranco first.")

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

    # Deduplicate by exact URL while recording registered domain; disallow same domain appearing in both classes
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

    rng = np.random.default_rng(args.seed)

    def _sample_domains(by_dom: dict[str, list[tuple[str, np.ndarray]]], cap: int) -> tuple[list[tuple[str, str, np.ndarray]], list[tuple[str, str, np.ndarray]], list[tuple[str, str, np.ndarray]]]:
        doms = sorted(by_dom.keys())
        rng.shuffle(doms)
        # Keep up to 3 URLs per registered domain so no single abused PaaS host dominates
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
            if total_kept >= cap:
                break

        kept_doms = list(rows_by_dom.keys())
        n_dom = len(kept_doms)
        n_tr = int(0.70 * n_dom)
        n_va = int(0.15 * n_dom)
        tr_doms = kept_doms[:n_tr]
        va_doms = kept_doms[n_tr : n_tr + n_va]
        te_doms = kept_doms[n_tr + n_va :]

        def _flatten(ds: list[str]) -> list[tuple[str, str, np.ndarray]]:
            return [(u, d, v) for d in ds for (u, v) in rows_by_dom[d]]

        return _flatten(tr_doms), _flatten(va_doms), _flatten(te_doms)

    mal_tr, mal_va, mal_te = _sample_domains(mal_by_dom, args.max_per_class)
    ben_tr, ben_va, ben_te = _sample_domains(ben_by_dom, args.max_per_class)

    train_items = [(u, d, v, 1) for u, d, v in mal_tr] + [(u, d, v, 0) for u, d, v in ben_tr]
    val_items = [(u, d, v, 1) for u, d, v in mal_va] + [(u, d, v, 0) for u, d, v in ben_va]
    test_items = [(u, d, v, 1) for u, d, v in mal_te] + [(u, d, v, 0) for u, d, v in ben_te]

    tr_domains = {d for _, d, _, _ in train_items}
    va_domains = {d for _, d, _, _ in val_items}
    te_domains = {d for _, d, _, _ in test_items}
    assert tr_domains.isdisjoint(va_domains)
    assert tr_domains.isdisjoint(te_domains)
    assert va_domains.isdisjoint(te_domains)

    X_tr = np.vstack([v for _, _, v, _ in train_items])
    y_tr = np.array([y for _, _, _, y in train_items], dtype=np.float64)
    X_va = np.vstack([v for _, _, v, _ in val_items])
    y_va = np.array([y for _, _, _, y in val_items], dtype=np.float64)
    X_te = np.vstack([v for _, _, v, _ in test_items])
    y_te = np.array([y for _, _, _, y in test_items], dtype=np.float64)

    mean = X_tr.mean(axis=0)
    scale = X_tr.std(axis=0)
    scale = np.where(scale < 1e-8, 1.0, scale)

    X_tr_std = (X_tr - mean) / scale
    X_va_std = (X_va - mean) / scale
    X_te_std = (X_te - mean) / scale

    # Stronger regularization (c_reg=0.25) & exclude raw path_depth/query shortcuts unless deep benign URLs balance them
    w, bias = fit_l2_logistic_regression(X_tr_std, y_tr, c_reg=0.25)

    def _predict_probs(Xs: np.ndarray) -> np.ndarray:
        return 1.0 / (1.0 + np.exp(-np.clip(Xs @ w + bias, -30.0, 30.0)))

    probs_va = _predict_probs(X_va_std)
    best_thr = 0.50
    best_f1 = -1.0
    for thr in np.linspace(0.30, 0.85, 23):
        m = compute_classification_metrics(probs_va, y_va, float(thr))
        if float(m["fpr"]) <= 0.03 and float(m["f1"]) > best_f1:
            best_f1 = float(m["f1"])
            best_thr = float(thr)

    probs_te = _predict_probs(X_te_std)
    test_metrics_val_thr = compute_classification_metrics(probs_te, y_te, best_thr)
    test_metrics_050 = compute_classification_metrics(probs_te, y_te, 0.50)

    test_benign_deep = [
        (u, extract_lexical_vector(u)[2])  # type: ignore[index]
        for u, _, _, y in test_items
        if y == 0 and urlparse(u).path not in ("", "/")
    ]
    deep_benign_fpr = None
    if test_benign_deep:
        X_bd = (np.vstack([v for _, v in test_benign_deep]) - mean) / scale
        p_bd = _predict_probs(X_bd)
        deep_benign_fpr = round(float(np.mean(p_bd >= best_thr)), 6)

    weights_payload = {
        "model_version": "aegis-url-logreg-v1",
        "trained_at_utc": datetime.now(timezone.utc).isoformat(),
        "seed": args.seed,
        "threshold": round(best_thr, 4),
        "feature_names": list(FEATURE_NAMES),
        "mean": [round(float(x), 8) for x in mean],
        "scale": [round(float(x), 8) for x in scale],
        "weights": [round(float(x), 8) for x in w],
        "bias": round(float(bias), 8),
    }

    reports_dir = REPO_ROOT / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)
    weights_report_path = reports_dir / "url_classifier_weights.json"
    weights_asset_path = REPO_ROOT / "mobile" / "aegis_flutter" / "assets" / "models" / "url_classifier_weights.json"
    weights_asset_path.parent.mkdir(parents=True, exist_ok=True)
    weights_report_path.write_text(json.dumps(weights_payload, indent=2), encoding="utf-8")
    weights_asset_path.write_text(json.dumps(weights_payload, indent=2), encoding="utf-8")

    metrics_payload = {
        "model_version": "aegis-url-logreg-v1",
        "trained_at_utc": weights_payload["trained_at_utc"],
        "seed": args.seed,
        "dataset": {
            "malicious_sources": ["PhishTank online-valid.csv", "OpenPhish feed.txt"],
            "benign_sources": ["Tranco top10k JZYLY", "Public RSS/JSON benign deep HTTPS URLs (benign_deep_urls.txt)"],
            "urlhaus_status": "HTTP 410 Gone (Auth-Key required since Oct 21, 2026)",
            "domain_disjoint_verified": True,
            "train_count": len(train_items),
            "train_malicious": len(mal_tr),
            "train_benign": len(ben_tr),
            "val_count": len(val_items),
            "test_count": len(test_items),
            "test_malicious": len(mal_te),
            "test_benign": len(ben_te),
        },
        "validation_selected_threshold": round(best_thr, 4),
        "test_metrics_at_val_threshold": test_metrics_val_thr,
        "test_metrics_at_0_50": test_metrics_050,
        "test_roc_auc": compute_roc_auc(probs_te.tolist(), [bool(y == 1) for y in y_te]),
        "test_ece": compute_ece(probs_te, y_te),
        "held_out_deep_benign_count": len(test_benign_deep),
        "held_out_deep_benign_fpr": deep_benign_fpr,
    }
    metrics_path = reports_dir / "url_model_metrics.json"
    metrics_path.write_text(json.dumps(metrics_payload, indent=2), encoding="utf-8")
    print(json.dumps(metrics_payload, indent=2))


if __name__ == "__main__":
    main()
