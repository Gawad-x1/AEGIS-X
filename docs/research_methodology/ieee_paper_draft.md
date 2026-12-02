# AX-1109 — IEEE Research Paper Draft (Working Scaffold)

**Title:** AEGIS-X: An Order-Agnostic Cross-Modal Zero-Trust Framework for Speaker Identity Verification, Audio Anti-Spoofing, and SSRF-Safe URL Intelligence

> [!IMPORTANT]
> Per strict scientific integrity rules, **no numeric benchmark results are fabricated or estimated**. Every real-dataset metric and physical-device measurement below is marked `TBD` until executed on authorized corpora and hardware.

## I. Introduction & Problem Statement

Modern social-engineering attacks combine synthetic voice cloning/conversion with phishing URLs delivered in arbitrary sequence (voice-before-URL or URL-before-voice). Rigid single-modality or fixed-sequence pipelines fail when attackers invert delivery order or when high speaker timbre similarity masks synthetic speech artifacts.

## II. Threat Model & Mobile Platform Constraints

- Summarizes [threat_model.md](../threat_model/threat_model.md) (`AX-003`) and [platform_capability_matrix.md](../architecture/platform_capability_matrix.md) (`AX-807`).
- Explicitly bounds mobile capabilities: no global microphone muting, no cross-app overlay removal, and zero SMS/OTP harvesting.

## III. Methodology

1. **Audio Preprocessing & Quality Gate (`AX-201`–`AX-206`):** 16 kHz mono `float32` canonical pipeline with frame-energy + spectral noise-floor SNR, clipping, and silence detection.
2. **Speaker Verification (`AX-301`–`AX-310`):** PyTorch ECAPA-TDNN (`192-D` L2-normalized embedding), AES-256-GCM encrypted template storage, and EER/FAR-calibrated uncertainty bands.
3. **Audio Anti-Spoofing (`AX-401`–`AX-410`):** PyTorch AASIST primary detector compared against RawNet2 baseline under shared protocol framing (`64,600` samples), with experimental replay analysis strictly separated.
4. **Challenge-Response & Step-Up (`AX-501`–`AX-507`):** CSPRNG bilingual English/Arabic challenges plus OS biometric step-up enforcement for sensitive financial actions. Whisper Tiny ASR liveness runs **only on the Python backend** (`NOT_IMPLEMENTED_ON_MOBILE`); host-CPU INT8 ONNX feasibility (`onnx-community/whisper-tiny`, `38.95 MB`, `642.12 ms` for 20 decoder steps, `+282.49 MB` RSS) is recorded in `reports/whisper_int8_feasibility.json`, while SM-A566B latency/WER measurement awaits device attachment.
5. **URL Intelligence (`AX-601`–`AX-609`):** Canonicalization, IDN/homograph indicators, SSRF guard (`SsrfGuard` with per-hop DNS rebinding checks), bounded redirect capture, and interpretable lexical/intel classification on backend; on mobile (`AX-709`), a pure-Dart 15-feature calibrated Logistic Regression classifier (`aegis-url-logreg-v1`, trained via `scripts/train_url_model.py` on PhishTank + OpenPhish vs Tranco Top-10k + public deep HTTPS links) is packaged in `assets/models/url_classifier_weights.json`, wired into `inspectUrlLocally` (Layer 2) + `LocalRiskFusionRepository`, and verified in `flutter test` (`SM-A566B` live device run pending USB attachment). Not wired to post-recording audio flow.
6. **Order-Agnostic Baseline Risk Fusion (`AX-101`–`AX-110`):** Sliding-window `BaselineFusionEngine` (Python) and `LocalRiskFusionRepository` (Dart, running on all voice paths—including AASIST `MODEL_UNAVAILABLE`/null and backend responses—plus URL scans; verified in `flutter test` and startup on `SM-A566B`, live post-recording/URL `SM-A566B` run pending). Learned DTH-GAT remains `NOT_IMPLEMENTED_ON_MOBILE` (`AX-1108`).

## IV. Datasets & Provenance (`AX-1101`)

| Modality | Candidate Corpus | License Verified | Split & Leakage Policy | Status |
|---|---|---|---|---|
| Speaker Verification | VoxCeleb1/2 [1]–[3] | CC BY 4.0 (not present at `C:\datasets\voxceleb1\`) | Official trial lists (`O`/`O-cleaned`/`E`/`H`); pretrained model saw VoxCeleb1+2 dev in training | `BLOCKED` (path absent) |
| Audio Anti-Spoofing | ASVspoof 2019 LA [4], [5]; ASVspoof 2021 DF [6] | ODC-By v1.0 (not present at `C:\datasets\asvspoof2019_la\`) | Disjoint train / dev (model & threshold selection) / eval (once frozen) + DF cross-domain | `BLOCKED` (path absent) |
| Malicious URLs | URLhaus, PhishTank, OpenPhish + Tranco | OpenPhish & Tranco `947L2` snapshotted; URLhaus `HTTP 410` | Time-aware & domain-disjoint (`AX-606`, `394/197/198`) | Partial (OpenPhish+Tranco) |

## V. Experimental Results (`TBD` Preserved Where Corpora/Hardware Are Absent)

| Component / Benchmark | Metric & Scope | Measured Result | Notes / Evidence |
|---|---|---|---|
| Speaker Verification (ECAPA-TDNN) | VoxCeleb1 O / O-cleaned / E / H: EER, minDCF (`0.01`, `0.05`), FAR/FRR, ROC-AUC | `TBD` | Blocked (`C:\datasets\voxceleb1\` does not exist on disk); evaluator ready in `research/datasets/prepare_manifests.py` |
| Anti-Spoofing (AASIST on ASVspoof 2019 LA & 2021 DF) | LA eval EER, min t-DCF, APCER/BPCER/ACER, ROC-AUC, A07–A19 EER; DF EER gap | `TBD` | Blocked (`C:\datasets\asvspoof2019_la\` does not exist on disk; host has `cuda=False`, 16 CPU cores); trainer ready in `research/training/train_aasist_la.py` |
| URL Classifier (Mobile Pure-Dart `aegis-url-logreg-v1`, 15f) | Domain-disjoint PhishTank (`42,119`) + OpenPhish (`300`) vs Tranco Top-10k + deep HTTPS RSS (`15,211` train / `3,218` val / `3,242` test) | Val thr `0.675`: `ROC-AUC=0.955344`, `ECE=0.02054`, `P=0.976328`, `R=0.851088`, `F1=0.909416`, `FPR=0.025535`; deep-benign `FPR=0.4545` (`5/11`, `n=11`) | Exported to `assets/models/url_classifier_weights.json`; metrics in `reports/url_model_metrics.json`; `flutter test` passed; `SM-A566B` live UI scan blocked by lockscreen |
| URL Classifier Ablation (13f Host/Scheme Only) | Exact same `15,211` / `3,218` / `3,242` split with only 2 path-related features (`suspicious_token_norm`, `has_executable_ext`) removed | Val thr `0.675`: `ROC-AUC=0.951834`, `ECE=0.022187`, `P=0.973667`, `R=0.845510`, `F1=0.905075`, `FPR=0.028295`; deep-benign `FPR=0.5455` (`6/11`, `n=11`) | Recorded in `reports/url_ablation.json`; removing those 2 path-related features shifted overall test F1 only `-0.0043` (`0.9094` -> `0.9051`) |
| URL Classifier (Backend Heuristic + Logistic Calibration) | Domain-disjoint OpenPhish (289) + Tranco `947L2` deep-path benign (500), 198 test URLs (`is_placeholder=True`) | Heuristic `ROC-AUC=0.811452` (`F1=0.025`); Calibrated `ROC-AUC=0.979836` (`F1=0.950355`, `FPR=0.008`) | Evaluated in `research/evaluation/url_live_eval.py` (`url_live_eval_report.json`); legacy URLhaus `HTTP 410` |
| Cross-Modal Fusion (Synthetic Ablation) | `SYNTHETIC_CONTROLLED_SCENARIO` across 24 orderings | Full order-agnostic Macro-F1 `1.0`, latency `0.2642 ms`, agreement `1.0`; speaker-only Macro-F1 `0.733333` | Measured via `research/experiments/fusion_ablation.py`; real field telemetry `TBD` |
| Server CPU Inference (`scientific_benchmark.py`) | ECAPA (2.0s), AASIST (4.04s), Whisper Tiny (2.0s) | ECAPA `141.328 ms` (p95 `157.147 ms`, RSS `442.27 MB`); AASIST `202.747 ms` (p95 `222.386 ms`, RSS `710.79 MB`); Whisper `217.441 ms` (p95 `248.616 ms`) | Real PyTorch checkpoints on CPU (`system_resource_benchmark.json`) |
| Android ORT `1.32.0` Emulator Baseline | `emulator-5554` (`Pixel_10_Pro` AVD; **not** physical hardware) | ECAPA `cos=0.99999450` vs PyTorch, AASIST prob diff `2.47e-8`; Post-inference Total PSS `137,625 KB` (`-72.9%` vs `507,055 KB`), ECAPA `427.4/501.8 ms`, AASIST `287.8 ms` | `ecapa_tdnn.onnx` `83,743,255 B`, `aasist.onnx` `2,180,062 B`, `app-arm64-v8a-release.apk` `135,217,917 B` |
| Physical Handset Profiling (Android / iOS) | Mic SNR, battery mAh, thermal throttling | `TBD` | Runner `run_physical_android_qa.py` rejects emulators (`REJECTED_EMULATOR_NOT_PHYSICAL`); iOS out of scope |

## VI. Limitations, Ethical Considerations & Publication Readiness Gate

1. **Missing Licensed Speech Corpora**: VoxCeleb1/2, ASVspoof 2019 LA, and ASVspoof 2021 DF are not bundled locally; biometric EER/FAR/FRR/APCER/BPCER/ACER claims cannot be made until an investigator acquires the corpora and executes `research/datasets/prepare_manifests.py`.
2. **Physical Device Gap**: All Android timing and memory figures above originate from the x86\_64 emulator (`Pixel_10_Pro` AVD) and cannot substitute for physical ARM64 handset microphone, thermal, and battery measurements (`AX-1004`, `AX-1006`, `AX-1107`).
3. **URL Feed & Source/Distribution Bias Risk**: `UrlClassifierConfig.is_placeholder=True` remains active on the backend Python heuristics, and unauthenticated `urlhaus.abuse.ch` exports returned `HTTP 410 Gone` (requiring an `Auth-Key`). For the pure-Dart classifier, pairing PhishTank/OpenPhish full phishing URLs against Tranco Top-10k bare domain roots creates structural source bias: benign Tranco rows lack paths, subdomains, and query parameters (`path_depth=0`), whereas phishing URLs frequently target PaaS subdomains (`vercel.app`, `github.io`), hyphenated hosts, or HTTP schemes. Including raw path-depth/query-count features caused a `100%` (`11/11`, `n=11`) false-positive rate on held-out deep-path benign RSS URLs (`url_classifier_weights` v0); omitting path-depth/query-count features leaves a 15-feature lexical model (`ROC-AUC=0.9553`, deep-benign `FPR=0.4545`, `5/11`), and removing the remaining 2 path-related features (`suspicious_token_norm`, `has_executable_ext`) in our 13-feature ablation (`reports/url_ablation.json`) reduces held-out `ROC-AUC` slightly to `0.9518` (`F1=0.9094` -> `0.9051`, deep-benign `FPR=0.5455`, `6/11`), showing that host/scheme signals account for most discriminative power on this split. Because the held-out deep-benign evaluation subset is very small (`n=11`), these deep-path FPR estimates have wide variance and primarily serve as a sanity diagnostic demonstrating that large-scale benign deep-path URLs must be collected alongside Tranco before claiming deployment-grade FPR.
4. **Mobile Feature Scope (`SM-A566B` Release APK Audit)**: Release APK packages `ecapa_tdnn.onnx`, `aasist.onnx`, and pure-Dart URL weights `assets/models/url_classifier_weights.json`. On-device Whisper ASR remains `NOT_IMPLEMENTED_ON_MOBILE` (`onnx-community/whisper-tiny` INT8 weighs `38.95 MB` + `2.37 MB` tokenizer, uses a 19-input KV-cache decoder loop, and consumed `+282.49 MB` RSS / `642.12 ms` on host x86\_64 CPU; SM-A566B device latency & WER blocked while USB device is detached). Pure-Dart URL ML (`aegis-url-logreg-v1`) and `LocalRiskFusionRepository` (covering AASIST-null, backend, offline fallback, and URL scan) pass `flutter analyze` + `flutter test` and are packaged in `app-arm64-v8a-release.apk`, pending live SM-A566B ADB execution. Learned DTH-GAT fusion remains `NOT_IMPLEMENTED_ON_MOBILE` (`AX-1108`).
5. **Biometric & Spoofing Caveats**: Voice biometrics and challenge phrases are not cryptographic proof of human liveness; out-of-domain neural vocoders and heavy telephony codecs degrade anti-spoofing accuracy; DTH-GAT remains gated behind dataset sufficiency criteria (`AX-1108`).
6. **Publication Status**: **Not publication-ready.** Sections V (`TBD` rows) and VI must be resolved with real licensed human dataset experiments and physical handset telemetry prior to journal or conference submission.

## VII. References

1. A. Nagrani, J. S. Chung, and A. Zisserman, "VoxCeleb: A Large-Scale Speaker Identification Dataset," in *Proc. Interspeech*, 2017, pp. 2616–2620.
2. J. S. Chung, A. Nagrani, and A. Zisserman, "VoxCeleb2: Deep Speaker Recognition," in *Proc. Interspeech*, 2018, pp. 1086–1090.
3. A. Nagrani, J. S. Chung, W. Xie, and A. Zisserman, "VoxCeleb: Large-scale speaker verification in the wild," *Computer Speech & Language*, vol. 60, 101027, 2020.
4. M. Todisco, X. Wang, V. Vestman, M. Sahidullah, H. Delgado, A. Nautsch, J. Yamagishi, N. Evans, T. Kinnunen, and K. A. Lee, "ASVspoof 2019: Future Horizons in Spoofed and Fake Audio Detection," in *Proc. Interspeech*, 2019, pp. 1008–1012.
5. X. Wang, J. Yamagishi, M. Todisco, H. Delgado, A. Nautsch, N. Evans, M. Sahidullah, V. Vestman, T. Kinnunen, K. A. Lee, *et al.*, "ASVspoof 2019: A large-scale public database of synthesized, converted and replayed speech," *Computer Speech & Language*, vol. 64, 101114, 2020.
6. J. Yamagishi, X. Wang, M. Todisco, M. Sahidullah, J. Patino, A. Nautsch, X. Liu, K. A. Lee, T. Kinnunen, N. Evans, and H. Delgado, "ASVspoof 2021: accelerating progress in spoofed and deepfake speech detection," in *Proc. ASVspoof 2021 Workshop*, 2021, pp. 47–54.
