# AEGIS-X — System-Wide URL Protection Technical Limitations

This document records technical boundaries enforced by Android OS security architecture, modern transport encryption, and AEGIS-X's privacy-by-design commitments.

## 1. HTTPS Inspection Limitations (VpnService Layer)
- **No TLS Interception / No Root CA**: AEGIS-X never installs a user/system root CA certificate and never terminates TLS connections.
- **Full URL Paths and Query Strings Are Encrypted**: Inside `AegisVpnService`, HTTPS URL paths (`/login/auth`), query parameters, POST bodies, HTTP headers, and cookies remain end-to-end encrypted inside TLS and **cannot be inspected** by a non-MITM VPN.
- **Domain-Level Evidence Only**: When an event originates from local VPN DNS (`LOCAL_VPN_DNS`) or TLS ClientHello SNI (`LOCAL_VPN_SNI`), AEGIS-X explicitly labels `analysisScope = DOMAIN_ONLY` and warns the user that encrypted paths were not inspected.

## 2. DNS-over-HTTPS (DoH) & Private DNS (`DNS-over-TLS`)
- Android's **Private DNS** (`DNS-over-TLS` on TCP/853) and browser-embedded **DNS-over-HTTPS (DoH)** bypass standard unencrypted UDP/53 system DNS resolution routed via `addDnsServer(...)`.
- When Private DNS or browser DoH is active on a device, `AegisVpnService` cannot observe those encrypted DNS lookups unless the user disables Private DNS / DoH; `AegisPacketInspector` handles plain UDP/53 DNS and unencrypted TLS ClientHello SNI (which is itself omitted when Encrypted ClientHello / ECH is used).

## 3. Link Interception Scope on Android
- **No Silent Interception of All App Clicks**: Modern Android sandboxing prevents third-party apps from intercepting arbitrary clicks inside Chrome, WhatsApp, Telegram, or banking apps unless the user shares the link to AEGIS-X (`ACTION_SEND`), selects AEGIS-X in an App Chooser (`ACTION_VIEW`), or configures verified App Links for domains they own.
- **No Accessibility Abuse / No Default-Browser Hijacking**: AEGIS-X deliberately does NOT request `BIND_ACCESSIBILITY_SERVICE` to scrape screen links and does NOT add `autoVerify` or attempt to hijack default browser ownership.

## 4. VPN Coexistence Constraint on Android
- Android permits only **one** active `VpnService` session at a time per user profile.
- If another VPN application is active, `AegisVpnService` detects `NET_CAPABILITY_NOT_VPN == false` (`TRANSPORT_VPN`), discloses `otherVpnActive`, and if the user consents and starts AEGIS-X's VPN, Android revokes the other VPN (or vice versa via `onRevoked()`, which transitions AEGIS-X cleanly to `REVOKED`).

## 5. Offline & Redirect Limitations
- Offline classification relies on the packaged logistic regression classifier (`aegis-url-logreg-v1`), local domain intelligence (`url_domain_blocklist.json`), structural/SSRF checks, and normalization. False positives (`0.025535` test FPR; small-sample `n=11` deep-benign subset `0.4545`) and false negatives remain possible.
- When offline or when a remote server blocks `HEAD` / times out, shortened-URL redirect expansion stays incomplete (`redirectAnalysisComplete = false`) and is treated conservatively as uncertain/suspicious rather than safe.
