# AEGIS-X — System-Wide URL Protection Architecture

## 1. End-to-End Protection Pipeline

AEGIS-X implements two complementary Android URL protection mechanisms wired into a single local-first inspection and risk-fusion core without duplicating the URL ML classifier:

```text
[Shared Link: ACTION_SEND / ACTION_VIEW]        [Local DNS UDP/53 (VPN) or TLS SNI]
                  |                                              |
      AndroidIntentUrlExtractor                       AegisVpnService + AegisPacketInspector
                  \                                              /
                   v                                            v
           MethodChannel / EventChannel (com.aegisx.security/platform & /vpn_events)
                                      |
                                      v
                AegisAppState.inspectUrlLocally(rawUrl, source, domainOnly)
                   |-> 1. AegisUrlNormalizer (Extract, RFC/SSRF Guard, IDN Homograph, Query Redaction)
                   |-> 2. Bounded Safe Redirect Check (HEAD, max 5 hops, DNS SSRF rebind guard) [optional]
                   |-> 3. LocalDomainIntelligence (OpenPhish + PhishTank + controlled QA domain)
                   |-> 4. PureDartUrlClassifier (aegis-url-logreg-v1, 15 lexical features)
                   |-> 5. Optional Consent-Gated FastAPI /v1/url/inspect (fallback to local on offline)
                   |-> 6. LocalRiskFusionRepository (300s sliding window, cross-modal boost)
                                      |
                                      v
           UrlConfirmationScreen (CONFIRM policy: Default = Go Back / Block)
                   |                                              |
        [Go Back / Block]                             [Continue Anyway (Explicit Tap)]
         Blocked, logged                              openUrlInExternalBrowser() excluding
       (never auto-opens)                             AEGIS-X package (no self-loop)
```

---

## 2. Modular Component Map

| Layer | Component / File | Responsibility |
|---|---|---|
| **Android Link Interception** | `AndroidIntentUrlExtractor.kt`, `MainActivity.kt`, `AndroidManifest.xml` | Captures `ACTION_SEND` (`text/plain`) from Share Sheet and conservative `ACTION_VIEW` (`http`/`https` chooser-only without `autoVerify` / default-browser hijacking). |
| **Android Local `VpnService`** | `AegisVpnService.kt`, `AegisVpnState.kt`, `AegisPacketInspector.kt`, `DomainBlocklistMatcher.kt` | Requires explicit `VpnService.prepare()` OS consent; never starts silently (`START_NOT_STICKY`). Inspects routed UDP/53 DNS queries against local blocklist and replies `NXDOMAIN` (`RCODE=3`) on hits while relaying unknown/normal DNS via `protect()`-ed UDP sockets. Includes bounds-checked TLS ClientHello SNI parsing (`extractTlsClientHelloSni`) and excludes own package via `addDisallowedApplication`. |
| **Platform Bridge** | `AegisPlatformPlugin.kt`, `aegis_platform_bridge.dart`, `main.dart` | Typed `MethodChannel` & `EventChannel` (`com.aegisx.security/platform`, `/vpn_events`), VPN consent result handling (`ActivityResultListener`), blocklist sync (`updateVpnBlocklist`), and safe external browser handoff excluding AEGIS-X package. |
| **URL Normalization & Redirects** | `lib/data/url_normalizer.dart`, `lib/data/url_redirect_resolver*.dart` | Rejects malformed URLs & unsafe schemes (`javascript:`, `file:`, `intent:`); detects obfuscated IPv4, mixed-script IDN homographs, RFC1918/loopback/CGNAT/metadata SSRF; redacts `token`/`otp`/`password` query values; SSRF-safe HEAD redirect inspection. |
| **Single Shared Classifier & Intel** | `lib/data/url_classifier.dart`, `lib/data/domain_intel.dart` | Reuses existing `aegis-url-logreg-v1` logistic regression classifier (`threshold=0.675`) alongside `url_domain_blocklist.json` (`2,000` OpenPhish/PhishTank hosts + controlled `.invalid` test domain). |
| **Risk Tier & Local Fusion** | `lib/application/aegis_app_state.dart`, `lib/data/repositories/local_risk_fusion_repository.dart`, `lib/domain/repositories/aegis_repositories.dart` | Maps outputs to `SAFE`, `SUSPICIOUS`, `HIGH_RISK`, `UNKNOWN`, `ERROR` alongside `EventStatus`, preserves `analysisScope` (`FULL_URL` vs `DOMAIN_ONLY`), updates bounded deduplicated history, and feeds `LocalRiskFusionRepository`. |
| **Confirmation UX & L10n** | `lib/features/aegis_screens.dart`, `lib/core/l10n/app_localizations.dart` | Dedicated `UrlConfirmationScreen` (default `Go Back / Block`), `UrlProtectionSection` + Pre-VPN Consent & HTTPS Disclosure modal, full EN (LTR) / AR (RTL) parity with `\u2066...\u2069` bidi isolation. |

---

## 3. Lifecycle, Privacy, and Safety Invariants

1. **Zero Silent VPN Start**: `AegisVpnService` verifies `VpnService.prepare(this) == null` on every `onStartCommand` and uses `START_NOT_STICKY` so Android never silently restarts VPN after revocation, force-stop, or device reboot.
2. **Loop-Free Routing**: Own app UID is excluded via `builder.addDisallowedApplication(packageName)`, and upstream DNS sockets use `protect(socket)`.
3. **Bounded Queues & Caches**: DNS handler pool uses `ThreadPoolExecutor(2, 4, ..., ArrayBlockingQueue(64), DiscardOldestPolicy())`; deduplication uses bounded 512-entry LRU (`3s` cooldown); UI history caps at 50 events.
## 4. Official Hybrid URL Intelligence Architecture (Local Instant + Online Deep Inspection + Risk Decision Engine)

AEGIS-X adopts a deterministic hybrid URL inspection pipeline enforcing **four mandatory decision states** (`SAFE`, `SUSPICIOUS`, `MALICIOUS`, `UNKNOWN`) and explicit online lifecycle states (`not_checked`, `checked`, `inconclusive`, `unavailable`):

1. **Local Instant Inspection (`< 2 ms`, offline-capable):** Executes canonicalization, SSRF & scheme blocking, Unicode/RFC 3492 Punycode homoglyph analysis, 6-mechanism brand typosquatting parity (`url_brand_typosquat.dart`), local blocklists/allowlists, and `aegis-url-logreg-v1`. Surfaces a preliminary `UrlDecisionState` immediately to UI and EventBus (`inspection_stage = LOCAL_INSTANT`) without waiting on network calls.
2. **Online Deep Inspection (consent- & connectivity-gated, non-blocking):** Dispatches bounded redirect expansion (`SafeRedirectResolver`, max 5 hops, per-hop DNS/SSRF rebinding guard, loop detection), configured threat-intelligence adapters (`UrlHausFeedAdapter`, `OpenPhishFeedAdapter`, recording `checked` / `inconclusive` / `unavailable` per provider), and isolated read-only HTTP metadata/DOM inspection (`BoundedHttpSandbox`, never executing scripts/binaries), with bounded SHA-256 TTL caching (`UrlInspectionCache`) and per-subject rate limiting.
3. **Hybrid Risk Decision Engine (`HybridUrlRiskDecisionEngine` in `ai_engine/url/decision.py` & `lib/data/url_hybrid_decision.dart`):**
   - **No Silent Downgrade:** Strong local `MALICIOUS` or `SUSPICIOUS` evidence is never erased by `UNKNOWN`, `unavailable`, `inconclusive`, or even clean online responses.
   - **Strict `UNKNOWN != SAFE` Invariant:** Network timeouts, provider failures (`LOOKUP_FAILED`), empty threat reputation (absence of hits), unsupported schemes, incomplete redirects, or missing allowlist/clean evidence never produce `SAFE`.
   - **Confidence Separation:** Confidence is tracked independently from state and never promotes `UNKNOWN -> SAFE`.
   - **Flutter UX Disclosure:** Displays local completion, online progress/completion/unavailability/inconclusiveness, incomplete-inspection warnings, separate confidence, and neutral non-green styling with explicit `"UNKNOWN != SAFE"` disclosure when unverified.
