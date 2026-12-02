# AEGIS-X Real Datasets Registry

**Recorded:** 2026-12-02 UTC  
**Policy:** Raw feeds are downloaded locally to `data/` (`.gitignore` excluded). Zero synthetic datasets or fabricated labels.

## 1. URL Classification Datasets (Task 1 / `AX-709`)

| Dataset | Role | Download Date (UTC) | Source URL | License / Terms | Notes / Verification |
|---|---|---|---|---|---|
| **PhishTank (`online-valid.csv`)** | Malicious URLs | `2026-12-02` | `https://data.phishtank.com/data/online-valid.csv` | Free community feed for anti-phishing research/operations ([PhishTank Terms](https://phishtank.org/what_is_phishtank.php)) | `8,115,522` bytes; `42,119` verified active phishing URLs (`phishtank_online_valid.csv`). |
| **OpenPhish Community Feed** | Malicious URLs | `2026-12-02` | `https://openphish.com/feed.txt` | Free OpenPhish Community Feed (non-commercial / research attribution) | `300` active phishing URLs (`openphish_feed.txt`). |
| **abuse.ch URLhaus Exports** | Malicious URLs (Attempted) | `2026-12-02` | `https://urlhaus.abuse.ch/downloads/csv_online/` (`text_online/`, `csv_recent/`) | CC0 (since Oct 21, 2026 requires free `Auth-Key` from `https://auth.abuse.ch/`) | **Blocked (`HTTP 410 Gone`)** without Auth-Key; fallback to verified PhishTank + OpenPhish feeds recorded above. |
| **Tranco Top-10k Domains** | Benign Domains | `2026-12-02` | `https://tranco-list.eu/download/JZYLY/10000` | Public research ranking ([Le Pochat et al., NDSS 2019](https://tranco-list.eu/)) | List ID `JZYLY`, `10,000` top benign registered domains (`tranco_top10k.csv`). |
| **Public RSS / JSON Web Links (HN RSS, PyPI, Reddit)** | Benign Deep HTTPS URLs | `2026-12-02` | `https://hnrss.org/`, `https://pypi.org/rss/updates.xml` | Public syndication links | Real deep-path & query-string benign HTTPS URLs across independent domains (`benign_deep_urls.txt`) paired with Tranco roots to avoid path-length shortcut bias. |

## 2. Speech & Anti-Spoofing Datasets (Phase 12 Status)

| Dataset | License | Local Availability | Notes |
|---|---|---|---|
| **VoxCeleb1 / VoxCeleb2** | CC BY 4.0 | `BLOCKED` (`C:\datasets\voxceleb1\` absent) | Awaits local extraction (`prepare_manifests.py`). |
| **ASVspoof 2019 LA** | ODC-By v1.0 | `BLOCKED` (`C:\datasets\asvspoof2019_la\` absent) | Awaits local extraction (`train_aasist_la.py`). |
| **ASVspoof 2021 DF** | ODC-By v1.0 | `BLOCKED` (`NOT AVAILABLE`) | Awaits local extraction. |

## 3. On-Device ASR Candidate Model (Task 2 / `AX-708`)

| Artifact | Download Date (UTC) | Source URL | License | Notes |
|---|---|---|---|---|
| **Whisper Tiny INT8 ONNX (`onnx-community/whisper-tiny`)** | `2026-12-02` | `https://huggingface.co/onnx-community/whisper-tiny/tree/main/onnx` | MIT | Evaluated size & local latency feasibility (`encoder_model_int8.onnx` `10,124,977` B + `decoder_model_merged_int8.onnx` `30,719,241` B). |
