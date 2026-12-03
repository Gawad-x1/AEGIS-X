# AEGIS-X — Event-Driven & Sequence-Independent Security Architecture

## 1. Core Event-Driven Invariants

1. **Immediate Independent Protection (Zero Modal Blocking)**:
   - Every modality detector (**Audio/Voice**, **URL/Link/VPN**, **QR**, **Overlay/Accessibility**, **Scam Text**) emits an immutable `SecurityEvent` (`schema_version = "1.0.0"`) and immediately triggers an immediate local protection response (e.g., `UrlConfirmationScreen`, `OverlayAlertBanner`, `ScamWarningCard`, `StepUpPrompt`) without waiting for any other modality to arrive.
2. **Asynchronous Sliding-Window Correlation**:
   - After independent reaction, every event enters the local/backend **Event Bus -> Normalizer -> Deduplicator -> `SlidingWindowStore` (`300s` window, `60s` late grace) -> Sequence-Independent Risk Fusion Engine**.
3. **Arrival-Order Invariance Guarantee**:
   - Events are keyed by `event_time_utc` and ordered canonically (`event_time_utc`, `event_type`, `source_module`, `event_id`), NEVER by wall-clock arrival order (`ingest_time_utc`).
   - Supported arbitrary arrival sequences include: `Audio -> URL`, `URL -> Audio`, `Overlay -> Audio -> URL`, `URL -> Overlay -> Audio`, `QR -> ScamText -> Audio`, single-modality streams, and late-arriving / out-of-order replays.

---

## 2. Architecture Topology

```mermaid
flowchart TB
    subgraph Sensors["Independent Signal Producers (Immediate Protection Layer)"]
        Aud["Audio & Biometric Engine\n(ECAPA-TDNN, AASIST, Whisper/ASR)"]
        Url["URL, Share Sheet & VPN Guard\n(ACTION_SEND/VIEW, Local VpnService)"]
        Qr["QR Security Scanner\n(Phase 7 — Safe Preview)"]
        Ovr["Overlay & Accessibility Profiler\n(Phase 5 — Contextual App Risk)"]
        Nlp["Scam Conversation Analyzer\n(Phase 7 — EN / MSA / Egyptian AR)"]
    end

    subgraph Immediate["Immediate Local UX Gates"]
        WarnUrl["UrlConfirmationScreen (CONFIRM)"]
        WarnApp["App Risk / Scam / Step-Up Alert"]
    end

    subgraph Core["Sequence-Independent Correlation Bus"]
        Bus["AegisEventBus (Async Broadcast)"]
        Norm["EventNormalizer + Secret Redactor"]
        Dedup["EventDeduplicator (ID + Semantic Fingerprint)"]
        Win["SlidingWindowStore (300s + 60s Late Grace)"]
        Fuse["Weighted + Safety-Floor Fusion + Fraud Engine"]
        Camp["Campaign Correlator (Infra/Pattern Clustering)"]
        Alert["Unified AlertManager (Cooldown + Anti-Fatigue)"]
        Audit["Tamper-Evident Local Encrypted Store"]
    end

    Url --> WarnUrl
    Ovr --> WarnApp
    Nlp --> WarnApp
    Aud --> Bus
    Url --> Bus
    Qr --> Bus
    Ovr --> Bus
    Nlp --> Bus

    Bus --> Norm --> Dedup --> Win --> Fuse
    Fuse --> Alert
    Fuse --> Camp
    Fuse --> Audit
```

---

## 3. Canonical Event Contract Extensions & Phase 2 Implementation

Retaining `schema_version = "1.0.0"` forward compatibility (`contracts/schemas/security_event.schema.json`):
- Required core fields: `event_id`, `event_time_utc`, `ingest_time_utc`, `event_type`, `source_module`, `modality`, `confidence` (`0..1 | null`), `risk_score` (`0..1 | null`), `status` (`EventStatus`), `quality_status`, `evidence_reference`, `privacy_classification`, `correlation_id`.
- **Implemented Phase 2 Event-Driven Core**:
  - **Dart (`mobile/aegis_flutter/lib/`)**:
    - `core/events/aegis_clock.dart`: `AegisClock`, `SystemAegisClock`, `ManualAegisClock` (deterministic testing).
    - `core/events/aegis_event_bus.dart`: `AegisEventBus` with `subscribe`/`publish`, canonical schema validation, bounded dedupe (`_seenIds` + FNV-1a semantic evidence fingerprint), and per-subscriber `try/catch` error isolation (`EventPublishResult`).
    - `data/repositories/sliding_window_store.dart`: `SlidingWindowStore` (`300s` window, `60s` late grace, `30s` future-skew rejection, bounded bucket eviction).
    - `data/repositories/local_risk_fusion_repository.dart`: `LocalRiskFusionRepository` matching Python `BaselineFusionEngine` canonical channel collapse, 24-permutation invariance, `+0.15` cross-modal boost, `0.75` spoof safety floor, deterministic `dec-<hash>` `decisionId`, and `_calibrateEventRisk`.
    - `core/events/aegis_alert_manager.dart`: `AegisAlertManager` & `AlertSeverity` (`INFORMATIONAL`..`CRITICAL`) with immediate `processEvent`, `processDecision`, grouping, cooldown suppression, dismissal tracking, and severity-escalation override.
    - `domain/models/security_event.dart`: `EventModality` getter (`audio`, `url`, `platform`, `user`, `system`), secret-regex & length guards, and `SecurityEvent.safeEvidenceRef`.
    - `application/aegis_app_state.dart`: wired `eventBus` (`fusion_correlator` + `alert_manager` isolated subscribers), `alertManager`, and single-sink native diagnostic logging (`main.dart`).
  - **Python (`ai_engine/fusion/`)**:
    - `ai_engine/fusion/event_bus.py`: `AegisEventBus` & `EventPublishResult` with `EventIngestor`, `EventNormalizer`, `EventDeduplicator`, and per-subscriber error isolation.
    - `ai_engine/fusion/alerts.py`: `AlertSeverity` & `AlertManager.process_event` for immediate non-blocking single-event alert transitions.
    - `ai_engine/fusion/engine.py`: `BaselineFusionEngine._calibrate_event_risk`.
- **Implemented `UNKNOWN` URL Risk Inflation Fix (Task 4)**:
  - `inspectUrlLocally` (`aegis_app_state.dart`) calibrates `EventStatus.unknown` scores from normalized threshold margin: unverified URLs with zero structural indicators map to `[0.0, 0.297]` (`LOW`, `confidence: null`); indicator-bearing `UNKNOWN` URLs (e.g., `DOMAIN_ONLY_INSPECTION`) map to `[0.35, 0.54]` (`MEDIUM`, `confidence: 0.50`), while preserving `rawProbability` in `reasonParams` and `SecurityEvent.attributes['raw_probability']`.
  - Defense-in-depth inside both Python `BaselineFusionEngine._calibrate_event_risk` and Dart `LocalRiskFusionRepository._calibrateEventRisk` caps unverified `UNKNOWN` `URL_INSPECTION` signals at `0.30` (`LOW`) without structural anomalies or `0.59` (`MEDIUM`) with anomalies, emitting `UNKNOWN_URL_RISK_CAPPED`.
