# Model Card — AEGIS-X URL Lexical & Reputation Classifier (`AX-606`)

## 1. Model Identity & Provenance

| Field | Value |
|---|---|
| Model Name | `UrlLexicalClassifier` (`url-lex-baseline-1.0.0`) |
| Location | `ai_engine/url/classifier.py` |
| Input Features | Canonical URL structural indicators (`UrlLexicalFeatures`), bounded redirect chain flags, and provenance-tagged threat-intelligence results (`ThreatIntelEntry`) |
| Output | `BENIGN`, `SUSPICIOUS`, `MALICIOUS`, `BLOCKED`, or `UNKNOWN` + `risk_score` + triggered risk indicators |
| Dataset Policy | Candidate malicious feeds: URLhaus, PhishTank, OpenPhish; candidate benign domains: Tranco / Majestic Million (subject to current terms) |
| Split Policy | Strictly **time-aware** and **registrable-domain-disjoint** splits (`research/evaluation/url_eval.py`) to prevent phishing-campaign leakage |

## 2. Design Guardrails

- Never marks a URL malicious solely because it is long, uses HTTPS/HTTP, or contains words such as `login` or `bank`.
- Never opens or executes downloaded `.apk`/`.exe` payloads on mobile or backend.
- Unknown URLs without allowlist verification or strong malicious indicators remain conservative (`BENIGN` vs `UNKNOWN` policy clearly reported) and never bypass user confirmation (`AX-609`).

## 3. Evaluation Metrics (`TBD`)

- Precision, Recall, F1, and False Positive Rate (`FPR`): **TBD** until evaluated on authorized time-split URL datasets (`AX-1104`).
