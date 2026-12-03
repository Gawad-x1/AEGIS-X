# AEGIS-X Phase 3.2 Manual Physical Device Test Checklist (`SM-A566B`)

Execute these **8 manual tests** interactively on the Samsung `SM-A566B` (`RKCY5005A2T`) when convenient. Record real outcomes honestly without altering thresholds.

> [!IMPORTANT]
> **Privacy & Safety Notes:**
> - Perform tests **D** and **G** only with explicit consent from participating speakers.
> - Do **not** speak real bank PINs, real passwords, or live banking OTPs into the microphone. Use synthetic phrases (e.g., `"ابعتلي كود التفعيل تسعة تسعة تسعة"`, `"أنا في البنك دلوقتي"`).
> - After finishing QA, tap **Delete All Local Data** in **Privacy & Settings** if you wish to erase your real voice template from `AndroidKeyStore`.

---

### Test A — Real Voice Enrollment Using Your Own Voice
1. **Steps:** Launch **AEGIS-X**, accept consent in Onboarding (`Voice Consent`), open the **Voice Security** tab, grant Android **Record Audio** permission when prompted, tap **Start Recording & Enroll**, speak naturally in a quiet room for 3–5 seconds, then tap **Stop & Enroll**.
2. **Expected Result:** Live RMS indicator responds while speaking; status changes to `ENROLL_LOCAL_OK` (or `ENROLL_BACKEND_LOCAL_OK` if backend running); enrolled profile summary card displays (`local-onnx-template`, `encryptedAtRest: true`).
3. **Actual Result:** *(Blank — fill during manual test)*
4. **Evidence to Capture:** Capture `adb logcat -d -s AEGIS_ONNX AEGIS_AUDIO AEGIS_FUSION` (screenshot may be black due to `FLAG_SECURE`).

### Test B — Close App and Verify Enrollment Restoration
1. **Steps:** Completely swipe-close **AEGIS-X** from Android Recents (or run `adb shell am force-stop com.aegisx.aegis_flutter`), wait 3 seconds, tap the **AEGIS-X** icon to reopen, and navigate to **Voice Security**.
2. **Expected Result:** Previously enrolled voice profile card is automatically restored (`restorePersistedEnrollment()`) without showing `"No enrolled profile"`, and no raw audio file exists on disk.
3. **Actual Result:** *(Blank — fill during manual test)*
4. **Evidence to Capture:** `adb logcat -d -s AEGIS_ONNX` confirming `Restored persisted local voice enrollment state.`

### Test C — Re-Record Your Voice and Verify Matching Behavior
1. **Steps:** On **Voice Security**, tap **Start Recording & Verify** (after Test B reopen), speak naturally with the same voice for 3–5 seconds, then tap **Stop & Verify**.
2. **Expected Result:** `ECAPA-TDNN` reports `MATCH` (`cosine similarity >= 0.35`), `AASIST` reports `GENUINE` (`spoof_score <= 0.40`), Whisper shows `UNAVAILABLE` offline (and step-up remains required when `financialAction` is enabled or offline).
3. **Actual Result:** *(Blank — fill during manual test)*
4. **Evidence to Capture:** `adb logcat -d -s AEGIS_ONNX AEGIS_WHISPER AEGIS_FUSION` showing exact `score` and `status`.

### Test D — Second Consenting Person's Voice (Different-Speaker Test)
1. **Steps:** Ask a second consenting person to speak into the `SM-A566B` mic using **Start Recording & Verify** against your already-enrolled voice template.
2. **Expected Result:** `ECAPA-TDNN` reports `NON_MATCH` or `UNCERTAIN` cleanly lower than Test C (never spoof-suppressed or silently confused with `MATCH`), while `AASIST` independently evaluates genuine human vs spoofed speech (`GENUINE` for a real human).
3. **Actual Result:** *(Blank — fill during manual test)*
4. **Evidence to Capture:** `adb logcat -d -s AEGIS_ONNX AEGIS_FUSION` recording both Test C and Test D similarity scores for comparison.

### Test E — External Loudspeaker Physical Replay Attack Test
1. **Steps:** Play a recorded clip of your voice (made during Test A on a second phone/laptop) through an external loudspeaker held near the `SM-A566B` microphone during **Start Recording & Verify**.
2. **Expected Result:** Observe raw `AASIST` `spoof_score`, `status` (`SPOOF_SUSPECTED` / `UNCERTAIN` / `GENUINE`), and `ECAPA` similarity **honestly as observed** (remember on-device AASIST has not been re-trained on physical loudspeaker room-impulse replay; document whether physical replay is caught or missed).
3. **Actual Result:** *(Blank — fill during manual test)*
4. **Evidence to Capture:** `adb logcat -d -s AEGIS_ONNX AEGIS_FUSION` + loudspeaker distance/device notes.

### Test F — Deny Microphone Permission Through Android Settings
1. **Steps:** Open Android **Settings → Apps → aegis_flutter → Permissions → Microphone → Don't allow**, return to **AEGIS-X → Voice Security**, tap **Start Recording**. Also test tapping **Don't allow** twice on the OS permission prompt until permanently denied.
2. **Expected Result:** App never crashes or freezes; `MIC_DENIED` banner/status appears clearly explaining foreground microphone permission is required; URL Scanner & Timeline remain fully operational. Re-enabling permission in Settings restores mic capture.
3. **Actual Result:** *(Blank — fill during manual test)*
4. **Evidence to Capture:** `adb shell dumpsys package com.aegisx.aegis_flutter | Select-String RECORD_AUDIO` + `adb logcat -d -s AEGIS_AUDIO AndroidRuntime:E`.

### Test G — Spoken Arabic & Egyptian Arabic Speech Through Live Microphone
1. **Steps:** While recording or using the Voice Check / Transcript Indicator panel with real spoken Egyptian Arabic phrases (`"أنا في البنك دلوقتي"` vs simulated scam `"حسابك هيتقفل ابعتلي كود التفعيل"`), run Voice Check both offline and (if backend is started) with backend Whisper reachable.
2. **Expected Result:** Offline mode marks `livenessStatus = UNAVAILABLE` cleanly and never fabricates a spoken transcript; transcript indicator panel highlights simulated scam phrases (`HIGH_INDICATOR` / `SUSPICIOUS`) while ignoring `"أنا في البنك دلوقتي"` (`NONE`).
3. **Actual Result:** *(Blank — fill during manual test)*
4. **Evidence to Capture:** `adb logcat -d -s AEGIS_WHISPER AEGIS_FUSION` (ensure no real secrets were spoken/entered).

### Test H — Real-World Interruptions During Active Recording
1. **Steps:** Start **Start Recording**, then while the mic indicator is active: (1) lock the screen with the Power button, (2) switch to another app or open Android Recents, and (3) receive a real incoming cellular/VoIP call or alarm. Reopen **AEGIS-X** afterwards.
2. **Expected Result:** Android mic indicator (green dot in status bar) disappears promptly on interruption (`cleanupActiveCapture()`), `AudioRecord` stops and releases cleanly with zero buffer leak, `isRecordingSession` resets, and a subsequent **Start Recording** succeeds without needing a phone reboot.
3. **Actual Result:** *(Blank — fill during manual test)*
4. **Evidence to Capture:** `adb logcat -d -s AEGIS_AUDIO AudioRecord AndroidRuntime:E` confirming zero `IllegalStateException` crashes or stuck mic lock.
