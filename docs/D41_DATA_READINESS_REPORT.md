# CyberSentinel Edge — D4.1 Data Readiness Report

**Status:** `INFRASTRUCTURE COMPLETE — DATA BLOCKED`  
**Schema Contract:** `escalation_v1`  
**Forecast Gate Status:** `INSUFFICIENT_TRAINING_DATA`  
**Production Approval Allowed:** **NO**

## 1. Repository & Data Inventory Findings

A direct inspection of `C:\Users\Admin\Desktop\CyberSentinel\data\` found:

- Only `data/.gitkeep` (`0` bytes).
- **0** authorised longitudinal Zeek captures.
- **0** Suricata EVE logs.
- **0** multi-stage attack PCAP/PCAPNG captures.
- **0** independently adjudicated escalation labels (`observed_escalation` / `no_observed_escalation`).

## 2. Dataset Policy Compliance

- `TON_IoT`, `UNSW-NB15`, and `CICIDS2017` are **not** assumed to provide valid escalation ground truth without verified temporal continuity, entity identity, censoring windows, and independent adjudication.
- `unknown_insufficient_evidence` and right-censored episodes are **never** silently labeled negative.
- Synthetic fixtures in `backend/tests/test_d41_predictive_escalation.py` exist strictly for deterministic software verification (causality, math, monotonicity, serialization, RBAC, and tenant isolation) and **must never** be cited as real-world predictive accuracy.

## 3. Minimum Thresholds Required Before Model Approval

| Requirement | Threshold | Current |
| :--- | :---: | :---: |
| Labeled episodes (excluding `unknown`) | ≥ 100 | 0 |
| `observed_escalation` episodes | ≥ 25 | 0 |
| `no_observed_escalation` episodes | ≥ 25 | 0 |
| Distinct annotated entities | ≥ 20 | 0 |
| Observation coverage per negative | ≥ 60 min | N/A |
| Temporal split embargo (60m horizon) | ≥ 90 min | Enforced |

## 4. What Is Complete vs Blocked

- **Complete:** `escalation_v1` feature contract (32 features), strictly causal feature extractor, baselines (base-rate, persistence, smoothed Markov), pure-NumPy L2 discrete-time logistic hazard model (`P15 ≤ P30 ≤ P60`), JSON+SHA-256 artifact verification, OOD checks, evaluation metrics (Brier, BSS, ECE, reliability diagram, ROC-AUC, PR-AUC, FPR@80% recall), Alembic migration `0011` (`29` tables), immutable provenance, authenticated tenant-scoped APIs, and honest SOC UI integration.
- **Blocked:** Real-world model training, holdout calibration, empirical uncertainty intervals, and production model approval — pending authorised longitudinal telemetry and human-adjudicated labels.
