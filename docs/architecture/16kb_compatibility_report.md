# AEGIS-X — Android 16 KB Page-Size Compatibility Report

**Date:** 2026-11-28  
**Target Devices:** Android 15/16/17 16 KB page-size runtime (`sdk_gphone16k_x86_64`, `Pixel_10_Pro` AVD)  
**Toolchain:** Android NDK `28.2.13676358` (`llvm-readelf.exe`), Android Build-Tools `37.0.0` (`zipalign.exe`), `com.microsoft.onnxruntime:onnxruntime-android:1.32.0`

## 1. Root Cause Identified on Previous Release (`1.20.0`)

On `sdk_gphone16k_x86_64`, the prior release (`onnxruntime-android:1.20.0`) displayed the Android OS *"This app isn't 16 KB compatible"* compatibility fallback dialog at cold launch. Inspecting ELF `LOAD` program headers directly from inside `app-release.apk` with `llvm-readelf -l` isolated the exact cause:

| Native Library | ORT `1.20.0` `LOAD` `p_align` | ORT `1.32.0` + `useLegacyPackaging=false` `LOAD` `p_align` | Zip Compress Type | 16 KB Status |
|---|---|---|---|---|
| `lib/arm64-v8a/libapp.so` | `0x10000` (64 KB) | `0x10000` (64 KB) | `0` (STORED) | Pass |
| `lib/arm64-v8a/libflutter.so` | `0x10000` (64 KB) | `0x10000` (64 KB) | `0` (STORED) | Pass |
| `lib/arm64-v8a/libonnxruntime.so` | `0x4000` (16 KB) | `0x4000` (16 KB) | `0` (STORED) | Pass |
| `lib/arm64-v8a/libonnxruntime4j_jni.so` | **`0x1000` (4 KB)** | **`0x4000` (16 KB)** | `0` (STORED) | **Fixed** |
| `lib/x86_64/libapp.so` | `0x10000` (64 KB) | `0x10000` (64 KB) | `0` (STORED) | Pass |
| `lib/x86_64/libflutter.so` | `0x10000` (64 KB) | `0x10000` (64 KB) | `0` (STORED) | Pass |
| `lib/x86_64/libonnxruntime.so` | `0x4000` (16 KB) | `0x4000` (16 KB) | `0` (STORED) | Pass |
| `lib/x86_64/libonnxruntime4j_jni.so` | **`0x1000` (4 KB)** | **`0x4000` (16 KB)** | `0` (STORED) | **Fixed** |

## 2. Packaging & Zip Alignment Verification

- Set `packaging { jniLibs { useLegacyPackaging = false } }` in `mobile/aegis_flutter/android/app/build.gradle.kts` (`compress_type=0`, uncompressed page-aligned storage).
- Verified `zipalign -c -P 16 4 app-release.apk` → exit code `0`.

## 3. Emulator Runtime Verification (`sdk_gphone16k_x86_64`)

- Clean-installed rebuilt `app-release.apk` (`238,155,625` bytes) on 16-KB page-size AVD `Pixel_10_Pro` (`emulator-5554`).
- Observed `HAS_16KB_COMPAT_DIALOG: False` via `uiautomator dump` on cold start (`TotalTime: 1830 ms`).
- Executed full offline `AudioRecord` → ECAPA (`427.4 ms` / `501.8 ms`) and AASIST (`287.8 ms`) inference cleanly in release mode without compatibility shim prompts.

## 4. Physical Device Caveat

- Verification above covers `arm64-v8a` ELF `p_align` inspection statically + live `x86_64` 16-KB emulator execution. Execution on a physical 16-KB ARM64 handset (`AX-1004`) remains pending an attached physical device.
