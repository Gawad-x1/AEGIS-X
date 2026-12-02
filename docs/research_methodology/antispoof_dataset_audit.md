# AX-401 — Anti-Spoofing Dataset Audit & Permitted-Use Policy

## 1. Candidate Datasets & License Verification

| Dataset | Upstream Source | Typical License / Access Terms | Label Taxonomy | Leakage & Split Constraints |
|---|---|---|---|---|
| ASVspoof 2019 (LA & PA) | University of Edinburgh / DataShare | Attribution (`CC-BY-4.0` on DataShare; verify current terms prior to download) | `bonafide`, `spoof` + attack IDs (`A01`–`A19` LA; `AA`–`CC` PA) | Disjoint speakers and disjoint attack algorithms between `train`, `dev`, and `eval` |
| ASVspoof 2021 (LA & DF) | Zenodo / ASVspoof Consortium | Research-permitted evaluation terms (verify per-release terms) | `bonafide`, `spoof` across telephony codecs & deepfake compression | Strictly evaluation / cross-domain generalization (`AX-408`); do not leak into training |
| ASVspoof 5 | ASVspoof 5 Organizers | Registration & competition/research license agreement | `bonafide`, `spoof` across crowdsourced codecs & modern neural TTS/VC | Follow official train/dev/eval partition boundaries |
| In-the-Wild / WaveFake | Public academic releases | Verify individual dataset license (`CC-BY` / research-only) before inclusion | Cross-corpus synthetic speech vs bona fide | Use strictly for out-of-domain stress testing (`AX-408`) |

## 2. Mandatory Manifest & Leakage Rules (`research/datasets/manifest.py`)

1. **No Unverified Downloads:** Datasets are never fetched silently; each corpus requires an explicit manifest entry recording `source_url`, `license_name`, `permitted_use`, `download_date_utc`, `split_hashes`, and `speaker_disjoint_verified`.
2. **Speaker & Generator Disjointness:** Training, validation/calibration, and evaluation splits must enforce zero speaker overlap and track seen vs unseen attack generators (`A01`–`A06` vs `A07`–`A19`).
3. **Label Integrity:** Bona fide (`0`) vs spoof (`1`) labels and attack categories (`TTS`, `VC`, `REPLAY`) must remain traceable to official protocol files.
4. **Research Honesty:** Real-world benchmark tables remain `TBD` until executed on authorized datasets; synthetic smoke tests in unit suites are explicitly tagged `synthetic_test_only`.
