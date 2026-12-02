# AX-006 — Development Environment & Setup Guide

## 1. Required Tooling

| Tool | Minimum / Target Version | Purpose | Platform Notes |
|---|---|---|---|
| Python | 3.11+ (tested locally on 3.14.10) | `ai_engine`, `backend`, `research`, `pytest` | Cross-platform |
| Flutter SDK | 3.41+ (tested locally: 3.41.7 stable) | Cross-platform mobile app (`mobile/aegis_flutter/`) | Android on Windows/Linux/macOS; iOS requires macOS |
| Dart SDK | 3.11+ (bundled with Flutter; tested: 3.11.5) | Domain contract analysis & unit tests | Works standalone offline for pure Dart domain tests |
| Android SDK | API 34+ compile/target, minSdk 26+, NDK & build-tools | Android native bridge (`BiometricPrompt`, `FLAG_SECURE`, mic) | Verified at `%LOCALAPPDATA%\Android\Sdk` |
| Java (JBR/JDK) | JDK 17+ | Android Gradle builds | Android Studio JBR at `C:\Program Files\Android\Android Studio\jbr` |
| Xcode & CocoaPods | Xcode 15+ / iOS 15+ deployment target | iOS Swift bridge & IPA builds | **macOS only** (not available on Windows hosts) |
| Docker Engine | 24+ | Isolated backend & URL inspection sandbox | Required for Phase 6/9 containerized testing |
| Git | 2.40+ | Feature branches and reproducible commits | Verified `2.56.0.windows.4` |

## 2. Clean Machine Setup Steps

### A. Python Environment (`ai_engine` + `backend` + `tests`)

```powershell
# From repository root
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -e ".[dev,backend]"
```

Run tests and checks:
```powershell
pytest
ruff check ai_engine backend tests
mypy ai_engine backend
```

### B. Dart Contract Verification (Offline-Capable)

```powershell
# Using Dart bundled with Flutter
C:\dev\flutter\bin\cache\dart-sdk\bin\dart.exe format --output=none --set-exit-if-changed mobile/aegis_flutter/lib mobile/aegis_flutter/test
C:\dev\flutter\bin\cache\dart-sdk\bin\dart.exe analyze --fatal-infos mobile/aegis_flutter
C:\dev\flutter\bin\cache\dart-sdk\bin\dart.exe run mobile/aegis_flutter/test/contracts/event_contract_test.dart
```

### C. Full Flutter Build Environment (Phase 7+)

1. Ensure `JAVA_HOME` points to JDK 17+ (e.g., Android Studio JBR) and `ANDROID_HOME` points to your Android SDK.
2. Run `flutter doctor -v` in a network-enabled terminal and accept Android SDK licenses (`flutter doctor --android-licenses`).
3. On macOS for iOS targets, install Xcode command-line tools and CocoaPods (`sudo gem install cocoapods` or Homebrew).

## 3. Known Host Limitations (Current Audit)

- On Windows hosts, iOS builds (`flutter build ios`) cannot run locally; use a macOS CI runner or local Mac for Phase 7/8/10 iOS verification.
- In restricted/sandboxed shells without network access, `flutter.bat` may stall checking analytics or package caches; invoke `dart.exe` directly for pure-Dart contract checks and run `flutter pub get` in a normal developer shell.
