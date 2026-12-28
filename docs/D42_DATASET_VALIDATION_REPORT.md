# CyberSentinel Edge — D4.2 Real-World Data Acquisition & Validation Report

**Status:** `INFRASTRUCTURE COMPLETE — DATA BLOCKED`  
**Milestone:** D4.2 (builds on merged D4.1 PR #16 @ `4b23f1a`)  
**Production Approval Allowed:** **NO**

## 1. Audited Candidate Dataset Suitability Matrix

| Dataset | Source Type | Temporal Continuity | Timestamp Quality | Escalation Ground Truth | Recommended Use |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `TON_IoT` | Public research | Moderate | Epoch / mixed | **Not directly suitable** | Flow detection (D1) & parser checks only |
| `UNSW-NB15` | Public research | Limited | Epoch seconds | **Not directly suitable** | Flow classification benchmarking (D1) |
| `CICIDS2017 (Cleaned)` | Public research | Day-level lab | Local slash time (`dayfirst=True`, `America/Moncton`) | **Not directly suitable** | Flow classification & timestamp tests |
| `CTU-13` | Public research | Hours-long | Good (Zeek/PCAP) | Requires independent adjudication | Candidate experimental testing only |
| **Authorised Organisational Zeek/Suricata** | Authorised pilot | **High** | **High (UTC)** | **Valid when human-adjudicated** | Primary D4.2/D4.3 training & holdout source |

## 2. Reproducible Acquisition Framework
Implemented in [dataset_acquisition.py](file:///c:/Users/Admin/Desktop/CyberSentinel/backend/app/ml/dataset_acquisition.py):
- `cybersentinel_dataset_manifest_v1` schema enforcing dataset version, licence, `collection_permission_ref`, acquisition timestamp, source timezone, and SHA-256 checksums.
- Bounded 1 MiB streaming SHA-256 verification (safe for low-RAM edge hosts).
- Strict path-traversal rejection (`../`, absolute paths, NUL bytes).
- Offline-first: never downloads restricted datasets automatically or uploads sensitive telemetry.
- Validation runner enforces `>= 90m` embargo, episode/entity isolation, right-censoring exclusion, baseline comparisons (`BaseRateBaseline`, `PersistenceBaseline`, `SmoothedMarkovBaseline`), and fails closed with `INSUFFICIENT_TRAINING_DATA` whenever minimum thresholds are not met.

## 3. Exact Remaining Blockers
1. `data/` contains only `.gitkeep` (0 authorised longitudinal captures).
2. Zero independently adjudicated `escalation_annotations` (`observed_escalation` / `no_observed_escalation`).
3. No real-world accuracy, Brier, ECE, or calibration claims can be made until authorised telemetry and human adjudication are supplied.
