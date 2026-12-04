# AX-003 — Threat Model

## 1. Protected Assets

| Asset ID | Asset | Confidentiality | Integrity | Availability |
|---|---|---|---|---|
| A-01 | Enrolled Voice Biometric Templates | Critical (encrypted at rest; never logged) | High | Medium |
| A-02 | Keystore / Keychain Encryption Keys | Critical (hardware-backed where available) | Critical | High |
| A-03 | Risk Events & Fusion Decisions | High (pseudonymized metadata only) | Critical | High |
| A-04 | Challenge Phrases & Liveness State | Medium (ephemeral, single-use) | High | High |
| A-05 | Backend Infrastructure & Internal Network | Critical | Critical | High |
| A-06 | User Transaction / Financial Approval Flow | Critical | Critical | High |

## 2. Threat Actors

- **T1 — Remote Social-Engineering / Vishing Attacker:** Uses TTS voice cloning, voice conversion, or prerecorded replay plus phishing links in arbitrary sequence (voice-before-URL or URL-before-voice).
- **T2 — Malicious Link / SSRF Adversary:** Submits crafted URLs, IDN homographs, open redirects, or DNS-rebinding hosts targeting backend inspection workers or mobile browsers.
- **T3 — On-Device Opportunistic Attacker / Malicious Overlay App:** Attempts tapjacking (`obscured touches`) or screen capture of sensitive AEGIS-X screens.
- **T4 — Telemetry / Log-Scraping Adversary:** Attempts to recover raw audio, biometric templates, OTPs, or PII from logs or API errors.

## 3. Threats, Abuse Cases, and Mitigations

| Threat ID | Category | Attack Vector / Abuse Case | Mitigation | Verification Method |
|---|---|---|---|---|
| TM-01 | Voice Cloning / TTS | Attacker plays synthetic speech matching enrolled speaker timbre (`ECAPA-TDNN` high similarity) | Separate `ECAPA-TDNN` identity and `AASIST` spoof signals; fusion rule forbids high speaker score from overriding high spoof risk; missing models return `MODEL_UNAVAILABLE` | Unit & fusion invariant tests (`tests/security/`, Phase 4–5 tests) |
| TM-02 | Replay Attack | Attacker replays a recorded genuine utterance | Separate `CHALLENGE_LIVENESS` fresh random phrase with expiry; document that challenge-response alone does not defeat real-time conversion | Phase 5 challenge tests |
| TM-03 | Phishing & Homographs | Attacker sends lookalike IDN/punycode or multi-hop shortened URLs | `SmartURLInspector` canonicalization, IDN indicators, bounded redirect capture, user confirmation before link opening | Phase 6 URL parser & UI tests |
| TM-04 | SSRF & DNS Rebinding | Attacker submits `http://127.0.0.1`, `169.254.169.254`, private CIDRs, `file://`, or redirects to internal IPs | Block loopback/private/link-local/multicast/reserved IPs; revalidate DNS at every redirect hop; disable unsafe schemes; run dynamic inspection in isolated Docker worker | Phase 6 SSRF security tests |
| TM-05 | Malicious Binary Delivery | Attacker link serves `.apk` / `.exe` payload | Never execute downloaded binaries on mobile or backend; inspect metadata/MIME/size/hash only in isolated worker | Phase 6 sandbox policy & tests |
| TM-06 | Biometric / Secret Leakage | Raw audio, embeddings, OTPs, or passwords written to event payloads or logs | Schema privacy guard rejects forbidden keys (`raw_audio`, `embedding`, `otp`, `password`, etc.); templates stored encrypted and separate from identity metadata; raw audio discarded after enrollment | Phase 1 privacy guard tests + Phase 3 storage tests |
| TM-07 | Event Order / Replay Manipulation | Signals arrive out of order (`URL -> Voice` vs `Voice -> URL`) or retries flood the engine to inflate score | Sliding window keyed by `event_time_utc`, deterministic deduplication by `event_id` and evidence fingerprint, arrival-order-invariant baseline aggregation, alert cooldown | Phase 1 permutation & deduplication tests (`AX-104`, `AX-105`, `AX-109`, `AX-110`) |
| TM-08 | High-Value Financial Fraud | Attacker tricks system with partial voice match during financial action | Policy rule: voice alone never approves high-risk financial actions; step-up OS biometric (`BiometricPrompt` / `LocalAuthentication`) or bank confirmation required | Phase 5 & Phase 8 step-up tests |
| TM-09 | Tapjacking / Screen Leakage | Malicious app draws overlay over AEGIS-X or captures sensitive screen | Android `FLAG_SECURE` + `filterTouchesWhenObscured` on AEGIS-X views; iOS privacy screen / screen-capture notice | Phase 8 native security checks |
| TM-10 | Offline Blindness / Fail-Open Safety Confusion | Attacker exploits offline mode, provider outage, timeout, or redirect loop to trick classifier into labelling unverified URLs `SAFE` | Official Hybrid URL Decision Engine enforces `UNKNOWN != SAFE`, separates confidence from decision state, preserves strong local `MALICIOUS`/`SUSPICIOUS` signals across online failures/conflicts, and renders non-green `UNKNOWN` UI warning | Hybrid contract tests (`url_hybrid_decision_fixtures.json`, Python/Flutter parity & UI tests) |

## 4. Explicit Platform & Research Non-Claims

AEGIS-X explicitly does **not** claim:
- Global control over other applications' microphones or recording of cellular/VoIP calls.
- Removal of system overlays belonging to other apps or termination of arbitrary third-party apps.
- Collection, reading, or blocking of banking SMS/OTP messages.
- Acoustic/ultrasonic adversarial noise injection into microphones.
- Cryptographic proof of human liveness from challenge phrases alone.
- Universal detection of unseen future voice-cloning architectures outside evaluated domains.
