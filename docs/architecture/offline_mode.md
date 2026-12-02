# AX-908 — Local-First & Offline Mode Architecture

## 1. Design Guarantee

AEGIS-X operates **local-first by default**. Network connectivity and the FastAPI backend are optional enhancements requiring explicit user consent.

| Capability | Online (With Consent) | Offline / Network Unavailable |
|---|---|---|
| Voice quality & preprocessing | Local (`ai_engine/audio/preprocessing/`) | Full local execution |
| ECAPA-TDNN speaker verification | Local ONNX / optional remote | Full local execution when checkpoint installed; `MODEL_UNAVAILABLE` otherwise |
| AASIST anti-spoofing | Local ONNX / optional remote | Full local execution when checkpoint installed; `MODEL_UNAVAILABLE` otherwise |
| Cross-modal risk fusion & alerts | Local + backend sync | Full local `BaselineFusionEngine` + `AlertManager` (`OfflineFirstCoordinator`) |
| URL inspection | Static + SSRF-safe redirect expansion + threat feeds | Static canonicalization + SSRF literal/hostname block + lexical classifier (`OFFLINE_NO_REMOTE_INTEL` note; never marks `UNKNOWN` as safe) |
