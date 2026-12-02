# AX-807 — Android & iOS Platform Capability Matrix

| Capability | Android (Kotlin Bridge) | iOS (Swift Bridge) | Notes / Honest OS Limits |
|---|---|---|---|
| In-App Screen Capture Protection | **Available** (`WindowManager.LayoutParams.FLAG_SECURE`) | **Limited** (App-switcher blur on `willResignActive` + capture observation) | Protects AEGIS-X screens only; iOS cannot block system screenshots programmatically |
| Tapjacking / Obscured Touch Protection | **Available** (`filterTouchesWhenObscured = true`) | **Available** (iOS isolates third-party app overlays natively) | Applies to AEGIS-X app views only; cannot remove overlays owned by other apps |
| Foreground User-Visible Mic Capture | **Available / Limited** (Requires `RECORD_AUDIO` runtime permission & foreground policy) | **Available / Limited** (Requires `AVAudioSession` permission & visible recording indicator) | No covert or unrestricted background recording |
| OS Biometric Step-Up (`AX-809`) | **Available** (`BiometricPrompt` + device credential) | **Available** (`LocalAuthentication` `LAContext`) | Handles user cancel, lockout, and unavailable hardware |
| Hardware-Backed Secret Key Storage (`AX-808`) | **Available** (`AndroidKeyStore` AES-GCM wrapping) | **Available** (`Keychain` `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`) | Keys never stored as plaintext preferences |
| Global Mic Muting / Call Recording | **Unavailable** | **Unavailable** | Disallowed by Android/iOS security model |
| Arbitrary App Termination / Overlay Removal | **Unavailable** | **Unavailable** | Disallowed by Android/iOS sandboxing |
| SMS / Banking OTP Harvesting | **Unavailable** | **Unavailable** | Explicitly excluded by AEGIS-X privacy & app-store policy |
