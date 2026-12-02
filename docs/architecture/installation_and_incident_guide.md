# AX-1009 — Installation, Troubleshooting, Privacy & Model Update Guide

## 1. Installation & Running Locally

### Python AI Engine & Backend
```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e ".[dev,backend,ai]"
pytest --cov=ai_engine --cov=backend
```
Start the optional FastAPI backend (development; auto-loads verified checkpoints under `models/`):
```powershell
$env:AEGIS_X_AUTH_SECRET="replace-with-random-32-plus-char-secret"
$env:AEGIS_X_DATABASE_URL="sqlite:///./aegis_dev.db"
uvicorn backend.app.main:app --host 127.0.0.1 --port 8000
```
Production deployment (TLS & persistent DB mandatory):
```powershell
$env:AEGIS_X_ENV="production"
$env:AEGIS_X_AUTH_SECRET="<at-least-32-char-random-secret>"
$env:AEGIS_X_DATABASE_URL="sqlite:///./aegis_prod.db"
docker compose -f docker/docker-compose.yml up --build
```

### Flutter Mobile (Android) & Web App (`mobile/aegis_flutter/`)
> **Windows path note:** On paths containing non-ASCII characters (e.g. Arabic `المستندات`), map a virtual drive before running Gradle: `subst X: "<repo-path>"` and build from `X:\mobile\aegis_flutter`.

1. Run Flutter analyzer, unit tests, Web (Chrome), and Android Debug/Release builds:
   ```powershell
   subst X: "C:\path\to\AEGIS-X"
   cd X:\mobile\aegis_flutter
   flutter pub get
   flutter analyze
   flutter test
   flutter run -d chrome --web-hostname 127.0.0.1 --web-port 8088
   flutter build apk --debug
   flutter build apk --release
   ```
2. On Android emulator/device with live local backend:
   ```powershell
   adb reverse tcp:8000 tcp:8000
   adb install -r build\app\outputs\flutter-apk\app-arm64-v8a-release.apk
   ```
3. **Android Link Interception & Local VPN Setup:**
   - **Share / Open-With Interception:** AEGIS-X registers `ACTION_SEND` (`text/plain`) and conservative chooser-only `ACTION_VIEW` (`http`/`https`) without forcing default browser ownership.
   - **Local VPN Permission:** Opening **URL Scanner -> System-Wide URL Protection -> Start Protection** presents the privacy & HTTPS limitation notice before invoking Android's `VpnService.prepare()` consent dialog. Only one Android `VpnService` can be active per user at a time; Private DNS (`DNS-over-TLS`) or browser `DoH` may bypass UDP/53 DNS observation (see `docs/SYSTEM_WIDE_URL_PROTECTION_LIMITATIONS.md`).
> iOS builds require macOS with Xcode and are explicitly excluded on Windows hosts.

## 2. Incident & Privacy Operations

- **User Data & Voice Profile Deletion:** Trigger `DELETE /v1/profile` on the backend or `AegisAppState.deleteAllLocalData()` on mobile to delete encrypted templates, AES keys (`AndroidKeyStore` / `Keychain`), and local event history.
- **Model Availability Degradation:** If ECAPA-TDNN, AASIST, or ASR weights are missing or fail SHA-256 verification, AEGIS-X returns `MODEL_UNAVAILABLE` (`UNCERTAIN` + `step_up_required=True`). Never override or bypass `MODEL_UNAVAILABLE` with fallback static scores.
- **Model Update Procedure:**
  1. Verify license and dataset/split provenance (`docs/model_cards/`).
  2. Run calibration and evaluation (`research/evaluation/speaker_eval.py`, `antispoof_eval.py`).
  3. Compute the new SHA-256 digest and update `ModelProvenanceRecord` / `AntiSpoofProvenance`.
  4. Verify ONNX export and numerical parity (`research/evaluation/onnx_feasibility.py`) before packaging mobile `.onnx` assets.
