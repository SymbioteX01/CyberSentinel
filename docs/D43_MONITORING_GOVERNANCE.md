# CyberSentinel Edge — D4.3 Predictive Monitoring & Governance

**Status:** `MONITORING INFRASTRUCTURE COMPLETE` / `INSUFFICIENT REAL-WORLD EVIDENCE`

## 1. Honest Monitoring Guarantee
D4.3 **never** reports `HEALTHY` when independently adjudicated outcomes are absent. When sample counts fall below configured minimums (`min_eval_samples=25`, `min_drift_samples=20`), every endpoint explicitly returns `INSUFFICIENT_EVIDENCE`.

## 2. Implemented Capabilities
- **Calibration Monitoring (`GET /monitoring/calibration`):** Horizon-separated (`15m`, `30m`, `60m`) Brier score, Brier Skill Score, ECE, and reliability diagram using only adjudicated `observed_escalation` / `no_observed_escalation` outcomes with sufficient follow-up (`unknown` & right-censored excluded).
- **Feature & Missingness Drift (`GET /monitoring/drift`):** Lightweight PSI, bounded Jensen-Shannon divergence, and missingness-rate delta across `escalation_v1` features. Separates `input_drift` and `missingness_drift` from model performance degradation.
- **Coverage Monitoring (`GET /monitoring/coverage`):** Explicit denominators across `eligible_episodes`, `forecasts_requested`, `forecasts_available`, and all withheld/failed `ForecastStatus` values.
- **Model Version Comparison (`GET /monitoring/models/compare`):** Verifies schema/dataset/embargo comparability and compares Brier, BSS, ECE, PR-AUC, and FPR@80% recall (never crowning a winner on ROC-AUC alone).
- **Historical Reproducibility (`GET /{forecast_id}/reproducibility`):** Verifies stored `feature_hash` and replays deterministic model artifact SHA-256 checksums without mutating historical records.
- **Immutable Monitoring & Governance Tables (`0012`):** `model_monitoring_runs` (#30) and `model_governance_events` (#31) with PostgreSQL `REVOKE UPDATE, DELETE` for `cs_app`.
