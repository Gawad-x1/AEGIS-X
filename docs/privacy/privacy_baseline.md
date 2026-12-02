# AX-008 — Privacy & Data Classification Baseline

## 1. Core Privacy Principles

1. **Local-First by Default:** Voice capture, quality checks, speaker comparison, and baseline risk fusion execute locally when compatible models are installed.
2. **Explicit Consent Gates:** No microphone capture, voice enrollment, or remote backend transmission occurs without an explicit, revocable user consent record.
3. **Zero OTP / SMS Harvesting:** AEGIS-X never requests `READ_SMS`, `RECEIVE_SMS`, or notification-listener access to read banking OTPs.
4. **No Background / Covert Recording:** Recording occurs strictly during visible user-initiated enrollment, verification, or challenge sessions.
5. **Strict Log & Event Redaction:** Raw audio, raw embeddings, OTP values, passwords, and full query secrets must never appear in `SecurityEvent` payloads, `FusionDecision` explanations, or application logs.

## 2. Data Classification & Retention Matrix

| Data Asset | Classification | Storage Location | Encryption at Rest | Default Retention | User Deletion |
|---|---|---|---|---|---|
| Raw enrollment audio | Sensitive Biometric Source | Ephemeral in-memory buffer only | N/A (not persisted by default) | Discarded immediately after embedding extraction | Automatic / immediate |
| Raw verification audio | Sensitive Biometric Source | Ephemeral in-memory buffer (or short-lived TLS request if cloud consented) | N/A (not persisted) | Discarded immediately after inference | Automatic / immediate |
| Speaker biometric template (aggregated embedding) | `SENSITIVE_REDACTED` (Biometric Template) | Local Drift/SQLite encrypted blob or secure file; separate from account ID | AES-GCM / SQLCipher key stored in Android Keystore / iOS Keychain | Until user deletes profile or re-enrolls | One-tap delete & re-enroll (`AX-309`, `AX-711`) |
| Challenge phrase & ASR transcript | `INTERNAL_METADATA` | Ephemeral session memory | TLS in transit if remote | Session lifetime (<= 5 min) | Automatic expiry |
| Submitted URLs & redirect chains | `PSEUDONYMIZED_RISK` | Local history (optional) / isolated backend cache (short TTL) | OS storage encryption + TLS | Configurable (default 7 days local; <= 24h backend cache) | Clear history control |
| Normalized `SecurityEvent` metadata | `PSEUDONYMIZED_RISK` | Sliding window memory + optional local audit log | OS storage encryption | Sliding window (default 300s active) + 30 days max local timeline | Clear all local data |
| Banking OTPs, SMS, Passwords, Call Audio | **PROHIBITED** | Never collected, transmitted, or stored | N/A | 0 seconds (blocked at schema & permission layer) | N/A |

## 3. Technical Enforcement in Code

- `contracts/schemas/security_event.schema.json` and `ai_engine/fusion/schemas.py` reject prohibited keys (`raw_audio`, `audio_bytes`, `pcm`, `embedding`, `voice_template`, `otp`, `sms_code`, `password`, `pin`, `secret`, `token`, `private_key`) in `attributes` and pattern-check `evidence_reference` for secret leakage.
- `ai_engine/explainability/explainer.py` sanitizes output summaries and prevents raw biometric vectors from entering explanation text.
- `docs/TASK_TRACKER.md` gates Phase 3 (`AX-308`) and Phase 9 (`AX-907`) on these retention and encryption guarantees.

## 4. Local VpnService & Link Interception Privacy Guarantees
1. **Explicit OS Consent Only (`VpnService.prepare`)**: AEGIS-X never starts `AegisVpnService` silently and uses `START_NOT_STICKY` so OS revocation or reboot never silently resumes VPN capture.
2. **Pre-Activation Disclosure**: Before requesting VPN consent, the UI discloses why permission is needed, observable metadata (IP/port, UDP/53 DNS queries, unencrypted TLS SNI), HTTPS encryption boundaries, local-first inspection, and optional backend status.
3. **Zero TLS MITM / Zero Root CA**: Encrypted HTTPS URL paths, query strings, cookies, and page contents are never decrypted or inspected at the VPN layer; VPN observations are explicitly labeled `DOMAIN_ONLY`.
4. **No Full Browsing History Upload & Sensitive Query Redaction**: Full browsing history is never transmitted to the backend. `AegisUrlNormalizer.redactSensitiveUri` masks query keys (`token`, `otp`, `password`, `pin`, `secret`, `auth`, `key`) to `[REDACTED]` before UI display, protection logs, or fusion events.
5. **No Accessibility Scraping**: AEGIS-X never requests `BIND_ACCESSIBILITY_SERVICE` or root privileges.
