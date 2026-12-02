"""Run 10 held-out real URLs (5 benign, 5 PhishTank) in EN and AR on SM-A566B via deep-link Intent.

Auto-targets physical Samsung SM-A566B by transport_id from `adb devices -l` (never emulator-5554).
Captures `[AEGIS_URL]` and `[AEGIS_FUSION]` logcat lines to `reports/device_run_url_fusion.log`,
verifies EN vs AR verdict parity, and attempts screenshots to `reports/i18n/`.
"""

from __future__ import annotations

import csv
import json
from pathlib import Path
import re
import subprocess
import sys
import time

import numpy as np

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.train_url_model import extract_lexical_vector, fetch_benign_deep_urls

ADB = r"C:\Users\Ahmad\AppData\Local\Android\Sdk\platform-tools\adb.exe"


def find_sm_a566b_target() -> tuple[list[str], str]:
    """Return adb target args (e.g. ['-t', '5'] or ['-s', serial]) and descriptor strictly for SM_A566B."""
    out = subprocess.check_output([ADB, "devices", "-l"], text=True, stderr=subprocess.STDOUT)
    for line in out.splitlines():
        if "model:SM_A566B" in line and "device " in line:
            parts = line.split()
            serial = parts[0]
            m = re.search(r"transport_id:(\d+)", line)
            if m:
                tid = m.group(1)
                return ["-t", tid], f"SM_A566B (serial={serial}, transport_id={tid})"
            return ["-s", serial], f"SM_A566B (serial={serial})"
    raise RuntimeError(f"Physical SM_A566B not found in `adb devices -l` output:\n{out}")


def select_10_heldout_urls(seed: int = 42) -> list[dict[str, str]]:
    """Select 5 benign + 5 PhishTank URLs strictly from the seed=42 domain-disjoint test split."""
    d = REPO_ROOT / "data" / "url"
    deep_set = set(fetch_benign_deep_urls(d / "benign_deep_urls.txt", force_refresh=False))
    mal = [
        r["url"].strip()
        for r in csv.DictReader((d / "phishtank_online_valid.csv").open(encoding="utf-8", errors="ignore"))
        if r.get("url")
    ]
    ben = list(deep_set) + [
        f"https://{ln.split(',', 1)[1].strip()}/"
        for ln in (d / "tranco_top10k.csv").open(encoding="utf-8", errors="ignore")
        if "," in ln
    ]

    mal_by_dom: dict[str, list[str]] = {}
    for u in mal:
        p = extract_lexical_vector(u)
        if p is not None:
            mal_by_dom.setdefault(p[1], []).append(u)

    ben_by_dom: dict[str, list[str]] = {}
    for u in ben:
        p = extract_lexical_vector(u)
        if p is not None and p[1] not in mal_by_dom:
            ben_by_dom.setdefault(p[1], []).append(u)

    rng = np.random.default_rng(seed)

    def _test_urls(bd: dict[str, list[str]]) -> list[str]:
        doms = sorted(bd.keys())
        rng.shuffle(doms)
        rows: dict[str, list[str]] = {}
        tot = 0
        for k in doms:
            entries = bd[k]
            chosen = (
                [entries[int(i)] for i in rng.choice(len(entries), size=3, replace=False)]
                if len(entries) > 3
                else list(entries)
            )
            rows[k] = chosen
            tot += len(chosen)
            if tot >= 12000:
                break
        ks = list(rows.keys())
        te_doms = ks[int(0.85 * len(ks)) :]
        return [u for dk in te_doms for u in rows[dk]]

    ben_te = [u for u in _test_urls(ben_by_dom) if all(c not in u for c in ("&", "?", " ", "'", '"')) and len(u) < 75]
    mal_te = [u for u in _test_urls(mal_by_dom) if all(c not in u for c in ("&", "?", " ", "'", '"')) and len(u) < 75]

    selected: list[dict[str, str]] = []
    deep_ben = [u for u in ben_te if u in deep_set]
    root_ben = [u for u in ben_te if u not in deep_set]
    for u in (deep_ben[:2] + root_ben)[:5]:
        src = "Public RSS/JSON benign_deep_urls.txt (held-out test split)" if u in deep_set else "Tranco top10k JZYLY (held-out test split)"
        selected.append({"label": "benign", "source": src, "url": u})
    for u in mal_te[:5]:
        selected.append({"label": "malicious", "source": "PhishTank online-valid.csv (held-out test split)", "url": u})
    return selected


def _adb(target: list[str], *args: str) -> str:
    return subprocess.check_output([ADB, *target, *args], text=True, stderr=subprocess.STDOUT)


def _adb_bytes(target: list[str], *args: str) -> bytes:
    return subprocess.check_output([ADB, *target, *args], stderr=subprocess.STDOUT)


def _run_batch(target: list[str], urls: list[dict[str, str]], locale_code: str) -> list[dict[str, object]]:
    blocks: list[dict[str, object]] = []
    for idx, item in enumerate(urls, start=1):
        _adb(target, "logcat", "-c")
        _adb(
            target,
            "shell",
            "am",
            "start",
            "-W",
            "-n",
            "com.aegisx.aegis_flutter/.MainActivity",
            "--es",
            "aegis_qa_url",
            item["url"],
            "--es",
            "aegis_qa_locale",
            locale_code,
            "--ei",
            "aegis_qa_tab",
            "2",
        )
        # Poll logcat up to 4s until both AEGIS_URL complete and AEGIS_FUSION updated appear
        matched_lines: list[str] = []
        for _ in range(16):
            time.sleep(0.25)
            raw = _adb(target, "logcat", "-d", "-s", "AEGIS_URL", "AEGIS_FUSION", "flutter")
            lines = [
                ln
                for ln in raw.splitlines()
                if "[AEGIS_URL]" in ln or "I AEGIS_URL" in ln or "[AEGIS_FUSION]" in ln or "I AEGIS_FUSION" in ln
            ]
            has_url = any("inspectUrlLocally complete" in ln for ln in lines)
            has_fus = any("inspectUrlLocally fusion updated" in ln for ln in lines)
            matched_lines = lines
            if has_url and has_fus:
                break

        verdict = None
        for ln in matched_lines:
            m = re.search(r"inspectUrlLocally complete status=([A-Z_]+)(?:\s+tier=[A-Z_]+)?\s+risk=([0-9.]+)", ln)
            if m:
                verdict = f"{m.group(1)} (risk={m.group(2)})"
        blocks.append(
            {
                "index": idx,
                "locale": locale_code,
                "label": item["label"],
                "source": item["source"],
                "url": item["url"],
                "verdict": verdict,
                "lines": matched_lines,
            }
        )
    return blocks


def main() -> None:
    target, desc = find_sm_a566b_target()
    prop_serial = _adb(target, "shell", "getprop", "ro.serialno").strip()
    prop_model = _adb(target, "shell", "getprop", "ro.product.model").strip()
    prop_abi = _adb(target, "shell", "getprop", "ro.product.cpu.abi").strip()
    print(f"Targeted device: {desc} | ro.serialno={prop_serial} | ro.product.model={prop_model} | abi={prop_abi}")
    if "ranchu" in prop_model.lower() or "x86_64" in prop_abi.lower() or "emulator" in prop_model.lower():
        raise RuntimeError(f"Refusing non-physical target: {prop_model} / {prop_abi}")

    apk_path = REPO_ROOT / "mobile" / "aegis_flutter" / "build" / "app" / "outputs" / "flutter-apk" / "app-arm64-v8a-release.apk"
    print("Installing APK:", apk_path)
    print(_adb(target, "install", "-r", str(apk_path)).strip())

    # Fresh cold launch first
    _adb(target, "shell", "am", "force-stop", "com.aegisx.aegis_flutter")
    time.sleep(0.5)
    _adb(target, "shell", "am", "start", "-W", "-n", "com.aegisx.aegis_flutter/.MainActivity")
    time.sleep(2.5)

    urls = select_10_heldout_urls(seed=42)
    en_blocks = _run_batch(target, urls, "en")
    ar_blocks = _run_batch(target, urls, "ar")

    # Verify EN vs AR verdict parity across all 10 URLs
    parity_ok = True
    for eb, ab in zip(en_blocks, ar_blocks):
        if eb["verdict"] != ab["verdict"] or eb["verdict"] is None:
            parity_ok = False
            print(f"PARITY MISMATCH #{eb['index']}: EN={eb['verdict']} vs AR={ab['verdict']}")

    all_url_lines = sum(
        1 for b in (en_blocks + ar_blocks) for ln in b["lines"] if "AEGIS_URL" in ln  # type: ignore[attr-defined]
    )
    all_fusion_lines = sum(
        1 for b in (en_blocks + ar_blocks) for ln in b["lines"] if "AEGIS_FUSION" in ln  # type: ignore[attr-defined]
    )

    log_lines: list[str] = [
        f"# Physical Device: {desc} | ro.serialno={prop_serial} | ro.product.model={prop_model} | abi={prop_abi}",
        f"# APK: {apk_path}",
        f"# EN_AR_Verdict_Parity: {parity_ok} | Total_AEGIS_URL_lines: {all_url_lines} | Total_AEGIS_FUSION_lines: {all_fusion_lines}",
        "",
    ]
    for b in en_blocks + ar_blocks:
        log_lines.append(f"=== [{b['locale'].upper()} #{b['index']}/10] ({b['label']}) {b['url']} | source: {b['source']} | verdict={b['verdict']} ===")
        for ln in b["lines"]:  # type: ignore[attr-defined]
            log_lines.append(ln)
        log_lines.append("")

    out_log = REPO_ROOT / "reports" / "device_run_url_fusion.log"
    out_log.parent.mkdir(parents=True, exist_ok=True)
    out_log.write_text("\n".join(log_lines), encoding="utf-8")

    # Attempt EN and AR screenshots (URL Scanner malicious screen + Fusion Timeline screen)
    win_dump = _adb(target, "shell", "dumpsys", "window")
    keyguard_locked = "isKeyguardLocked=true" in win_dump or "mShowingLockscreen=true" in win_dump
    i18n_dir = REPO_ROOT / "reports" / "i18n"
    i18n_dir.mkdir(parents=True, exist_ok=True)
    shots = {}
    if not keyguard_locked:
        mal_sample = urls[-1]["url"]
        for loc in ("en", "ar"):
            _adb(
                target,
                "shell",
                "am",
                "start",
                "-W",
                "-n",
                "com.aegisx.aegis_flutter/.MainActivity",
                "--es",
                "aegis_qa_url",
                mal_sample,
                "--es",
                "aegis_qa_locale",
                loc,
                "--ei",
                "aegis_qa_tab",
                "2",
            )
            time.sleep(1.5)
            p_url = i18n_dir / f"url_scanner_{loc}.png"
            p_url.write_bytes(_adb_bytes(target, "exec-out", "screencap", "-p"))

            _adb(
                target,
                "shell",
                "am",
                "start",
                "-W",
                "-n",
                "com.aegisx.aegis_flutter/.MainActivity",
                "--es",
                "aegis_qa_locale",
                loc,
                "--ei",
                "aegis_qa_tab",
                "3",
            )
            time.sleep(1.2)
            p_fus = i18n_dir / f"fusion_timeline_{loc}.png"
            p_fus.write_bytes(_adb_bytes(target, "exec-out", "screencap", "-p"))
            shots[loc] = [str(p_url), str(p_fus)]

    summary = {
        "device_serial": prop_serial,
        "device_model": prop_model,
        "abi": prop_abi,
        "en_ar_verdict_parity": parity_ok,
        "aegis_url_log_lines": all_url_lines,
        "aegis_fusion_log_lines": all_fusion_lines,
        "keyguard_locked_during_screenshots": keyguard_locked,
        "screenshots": shots,
        "log_file": str(out_log),
    }
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
