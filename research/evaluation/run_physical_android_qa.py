"""Repeatable physical Android handset validation runner over ADB (Phase 12 / AX-1004 / AX-1006).

Refuses to mislabel emulator runs as physical handset results: requires a real
non-emulator USB/Wi-Fi ADB device unless `--allow-emulator-baseline` is explicitly passed.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess
import time

REPO_ROOT = Path(__file__).resolve().parents[2]


def _default_adb() -> str:
    local = os.environ.get("LOCALAPPDATA", "")
    cand = Path(local) / "Android" / "Sdk" / "platform-tools" / "adb.exe"
    return str(cand) if cand.is_file() else "adb"


def _adb(adb_bin: str, serial: str | None, *args: str) -> str:
    cmd = [adb_bin]
    if serial:
        cmd.extend(["-s", serial])
    cmd.extend(args)
    return subprocess.check_output(cmd, text=True, stderr=subprocess.STDOUT)


def main() -> None:
    parser = argparse.ArgumentParser(description="AEGIS-X Physical Android QA & Telemetry Runner")
    parser.add_argument("--serial", default=None, help="Physical Android ADB device serial")
    parser.add_argument("--apk", default=str(REPO_ROOT / "mobile" / "aegis_flutter" / "build" / "app" / "outputs" / "flutter-apk" / "app-arm64-v8a-release.apk"))
    parser.add_argument("--allow-emulator-baseline", action="store_true")
    parser.add_argument("--output-json", default=str(REPO_ROOT / "research" / "evaluation" / "physical_android_report.json"))
    args = parser.parse_args()

    adb_bin = _default_adb()
    devices_raw = _adb(adb_bin, None, "devices", "-l").splitlines()[1:]
    attached = [line.strip() for line in devices_raw if line.strip() and "\tdevice" in line or " device " in line]

    serial = args.serial
    if not serial and attached:
        serial = attached[0].split()[0]

    if not serial:
        out = {
            "status": "BLOCKED_NO_DEVICE_ATTACHED",
            "is_physical_device": False,
            "checked_at_utc": datetime.now(timezone.utc).isoformat(),
            "message": "Attach a physical ARM64 Android handset with USB debugging enabled and re-run.",
        }
        Path(args.output_json).write_text(json.dumps(out, indent=2), encoding="utf-8")
        print(json.dumps(out, indent=2))
        return

    is_emu = serial.startswith("emulator-")
    if is_emu and not args.allow_emulator_baseline:
        out = {
            "status": "REJECTED_EMULATOR_NOT_PHYSICAL",
            "serial": serial,
            "is_physical_device": False,
            "checked_at_utc": datetime.now(timezone.utc).isoformat(),
            "message": "Detected Android Emulator; pass --allow-emulator-baseline only for explicit emulator baseline checks.",
        }
        Path(args.output_json).write_text(json.dumps(out, indent=2), encoding="utf-8")
        print(json.dumps(out, indent=2))
        return

    model_prop = _adb(adb_bin, serial, "shell", "getprop", "ro.product.model").strip()
    abi_prop = _adb(adb_bin, serial, "shell", "getprop", "ro.product.cpu.abi").strip()
    sdk_prop = _adb(adb_bin, serial, "shell", "getprop", "ro.build.version.sdk").strip()

    _adb(adb_bin, serial, "shell", "dumpsys", "batterystats", "--reset")
    install_out = _adb(adb_bin, serial, "install", "-r", args.apk).strip()
    _adb(adb_bin, serial, "shell", "pm", "grant", "com.aegisx.aegis_flutter", "android.permission.RECORD_AUDIO")
    launch_out = _adb(adb_bin, serial, "shell", "am", "start", "-W", "-n", "com.aegisx.aegis_flutter/.MainActivity").strip()
    time.sleep(3.0)

    mem_out = _adb(adb_bin, serial, "shell", "dumpsys", "meminfo", "com.aegisx.aegis_flutter")
    thermal_out = _adb(adb_bin, serial, "shell", "dumpsys", "thermalservice")
    cpu_out = _adb(adb_bin, serial, "shell", "dumpsys", "cpuinfo")
    batt_out = _adb(adb_bin, serial, "shell", "dumpsys", "batterystats", "com.aegisx.aegis_flutter")
    onnx_logs = _adb(adb_bin, serial, "logcat", "-d", "-s", "AEGIS_ONNX:I")

    report = {
        "status": "COLLECTED",
        "is_physical_device": not is_emu,
        "serial": serial,
        "device_model": model_prop,
        "cpu_abi": abi_prop,
        "android_sdk": sdk_prop,
        "checked_at_utc": datetime.now(timezone.utc).isoformat(),
        "apk_path": args.apk,
        "install_output": install_out,
        "launch_output": launch_out,
        "meminfo_summary": [l.strip() for l in mem_out.splitlines() if any(k in l for k in ("TOTAL PSS", "Native Heap", "Dalvik Heap"))],
        "thermal_summary": [l.strip() for l in thermal_out.splitlines() if "Status:" in l or "Temperature" in l][:10],
        "cpu_summary": [l.strip() for l in cpu_out.splitlines() if "aegis" in l.lower()][:10],
        "battery_summary": [l.strip() for l in batt_out.splitlines() if "Estimated power" in l or "Uid u" in l][:10],
        "onnx_inference_logs": onnx_logs.splitlines(),
    }
    Path(args.output_json).write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
