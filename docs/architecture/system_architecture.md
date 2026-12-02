# AX-002 — System Architecture

## 1. High-Level Overview

AEGIS-X follows a **local-first, privacy-preserving, order-agnostic** defense architecture. Audio capture, biometric template storage, and baseline event fusion can execute locally on-device when models are installed, while optional remote URL sandbox inspection and optional cloud inference require explicit user consent and run inside an isolated backend boundary.

```mermaid
flowchart TB
    subgraph Mobile["Mobile Client (Flutter / Dart — Android & iOS)"]
        UI["Presentation Layer (Riverpod + GoRouter, RTL/LTR)"]
        App["Application / Use-Case Layer"]
        Domain["Domain Layer (Typed Models, Repository Interfaces, Local Baseline Fusion)"]
        Data["Data Layer (Drift/SQLite, Secure Storage, API Client)"]
        Platform["Platform Channels (Pigeon / Typed Channels)"]
        UI --> App --> Domain
        App --> Data
        Data --> Platform
    end

    subgraph Native["Native Bridges (Supported OS APIs Only)"]
        Android["Android Kotlin Bridge: AudioRecord/FGS Mic, FLAG_SECURE, filterTouchesWhenObscured, BiometricPrompt, Keystore"]
        iOS["iOS Swift Bridge: AVAudioSession, Privacy Overlay, LocalAuthentication, Keychain"]
        OnDeviceRT["On-Device Inference Runtime (ONNX Runtime Mobile — Phase 8)"]
    end

    subgraph AIEngine["Python AI & Risk Engine (ai_engine/)"]
        Pre["Audio Preprocessing (16kHz mono float32 + Quality Gate)"]
        ECAPA["ECAPA-TDNN Speaker Verification"]
        AASIST["AASIST Anti-Spoofing (RawNet2 research baseline)"]
        Live["Challenge-Response Liveness"]
        URLMod["SmartURLInspector (Lexical + Reputation)"]
        Fusion["Order-Agnostic Baseline Risk Engine + Explainer + Alert Lifecycle"]
        Pre --> ECAPA
        Pre --> AASIST
        Pre --> Live
        ECAPA --> Fusion
        AASIST --> Fusion
        Live --> Fusion
        URLMod --> Fusion
    end

    subgraph Backend["Optional Consent-Based Backend (FastAPI + Docker)"]
        API["FastAPI Gateway (Auth, Rate Limit, Redaction)"]
        URLSandbox["Isolated URL Inspection Worker (SSRF Guard + Bounded Redirects)"]
        DB["Minimal Metadata Store (PostgreSQL — No Raw Audio / No OTPs)"]
        API --> URLSandbox
        API --> DB
    end

    Platform --> Android
    Platform --> iOS
    Platform --> OnDeviceRT
    Data -. "HTTPS + Explicit Consent Only" .-> API
    API --> Fusion
```

## 2. Trust Boundaries

1. **Untrusted Input Boundary (Audio & URLs):**
   - Incoming audio files/streams and user-submitted URLs are treated as untrusted input.
   - Untrusted URLs are **never** fetched or executed on the mobile device; they are routed to the backend `SmartURLInspector` behind strict SSRF and redirect bounds.
2. **Mobile OS Boundary (Flutter ↔ Kotlin/Swift):**
   - Typed platform contracts separate shared Dart logic from OS-enforced security APIs.
   - Native bridges never claim capabilities disallowed by Android/iOS (no global mic muting, no cross-app call recording, no SMS/OTP harvesting, no arbitrary overlay removal).
3. **Biometric Secret Boundary:**
   - Voice templates (derived embeddings only, never raw audio by default) are encrypted using keys held in Android Keystore / iOS Keychain and excluded from event logs.
4. **Network & Remote Analysis Boundary:**
   - Local-first by default. Any outbound audio or URL submission requires explicit user consent, TLS in transit, device/user authentication, and log redaction.

## 3. Component Responsibilities

| Component | Path | Responsibility |
|---|---|---|
| Shared Contracts | `contracts/` | Versioned JSON Schemas, OpenAPI 3.1 API specs, and parity fixtures |
| Domain Models & Interfaces | `mobile/aegis_flutter/lib/domain/` | Platform-independent Dart models and repository contracts |
| Risk Fusion Engine | `ai_engine/fusion/` | Event ingestion, UTC normalization, sliding window, late-event & duplicate handling, order-agnostic baseline fusion, calibration, alert lifecycle |
| Explanation Engine | `ai_engine/explainability/` | Human-readable evidence breakdown, uncertainty reporting, secret redaction |
| Audio & Voice Modules (Phases 2–5) | `ai_engine/audio/` | Canonical preprocessing, quality detection, ECAPA-TDNN, AASIST, challenge-response |
| URL Intelligence (Phase 6) | `ai_engine/url/` | URL canonicalization, lexical features, SSRF-safe redirect expansion, threat intel adapters |
| Backend Service (Phase 9) | `backend/app/` | FastAPI endpoints, authentication, rate limiting, isolated URL sandbox |
| Research & Reproducibility (Phase 11) | `research/` | Dataset manifests, training configs, EER/APCER/BPCER/F1/permutation evaluations |

## 4. Order-Agnostic Correlation Sequence

```mermaid
sequenceDiagram
    participant Voice as Voice / Anti-Spoof Module
    participant URL as SmartURLInspector
    participant Ingest as EventIngestor + Normalizer
    participant Window as SlidingWindow + Deduplicator
    participant Fusion as BaselineFusionEngine
    participant Alert as AlertManager

    Note over Voice,URL: Signals may arrive in ANY order (Voice->URL or URL->Voice)
    URL->>Ingest: SecurityEvent(URL_INSPECTION, event_time_utc=t1)
    Ingest->>Window: Normalized + Privacy-Checked Event
    Voice->>Ingest: SecurityEvent(AUDIO_ANTI_SPOOF, event_time_utc=t2)
    Ingest->>Window: Normalized + Privacy-Checked Event (supports late arrivals)
    Window->>Fusion: Deduplicated active window events (sorted canonically)
    Fusion->>Alert: FusionDecision(risk_level, contributions, uncertainties, calibration_version)
    Alert-->>Mobile: Deduplicated / Cooldown-managed Alert + Explanation
```
