# CyberSentinel Edge — ML Evaluation, Calibration & Escalation Strategy (v2.0)

**Document Version:** v2.0 (Lean, Secure, Edge-First Architecture)  
**Last Updated:** 2026-12-22

---

## 1. Core Scientific Principles

1. **Zero Fabricated Metrics:** Every metric shown in the UI (`Models, Threat Intelligence and Audit`) must originate from a reproducible local JSON/Parquet run manifest synced to PostgreSQL `model_evaluations`.
2. **No PyTorch / MLflow Server / DVC in MVP:** Keep experiments fast, CPU-only (`n_jobs=2` on 8 GB `lean`, `n_jobs=4` on 16 GB `standard`), and traceable via `ml/experiments/runs/<run_id>/{metrics.json, model_card.json, confusion_matrix.json}`.
3. **Strict Anti-Leakage Discipline:**
   - **Temporal & Capture-Aware Splits:** Train on earlier windows/captures, calibrate on a held-out calibration window, test strictly on future captures.
   - **Embargo Gaps:** Insert a **15–30 minute embargo gap** between train/calib/test timestamp splits so long-running scans or DoS bursts cannot straddle split boundaries.
   - **Causal Windowing:** Compute `entity_window_states` (`[t - W, t]`) strictly *after* splitting so future attack bursts never leak backward into training windows.
   - **Pipeline Fit Isolation:** All scalers, imputers, encoders, class weights, and calibrators fit exclusively inside training (or dedicated calibration) folds.
   - **Feature Shortcut Audit:** Exclude `src_ip`, `dst_ip`, raw timestamps, `sttl`/`dttl`, and static lab ports from cross-dataset models.

---

## 2. MVP Model Tracks

### Track 1: Supervised Classification (`cnes_v1_minimal`, `cnes_v1_unidir`, `cnes_v1_rich_pcap`)
1. **Logistic Regression** (L2, `class_weight="balanced"`, standardized) — interpretable linear baseline.
2. **Random Forest** (`class_weight="balanced_subsample"`, depth-bounded for edge latency).
3. **XGBoost** (`scale_pos_weight`, **exported as JSON artifact** to avoid unsafe pickle deserialization).

*Imbalance Handling:* Cost-sensitive weights + Precision-Recall threshold selection first (target low FPR, e.g., `FPR <= 0.1%`–`0.5%` depending on episode budget). Avoid blind oversampling outside CV folds.

### Track 2: Unsupervised Anomaly Detection
- **Isolation Forest** trained strictly on verified `BENIGN` baseline flows.
- Emits **`ANOMALY_REQUIRES_INVESTIGATION`** — anomalies are **never** automatically labeled attacks.

### Track 3: Calibration & Out-of-Distribution (OOD) Abstention
- **3-Way Split:** `Train` → `Calibration` (Platt / Isotonic, strictly separate from tree training & early stopping) → `Test`.
- **OOD Gate:** Training-support feature range bounds + Isolation Forest / quantile distance check. Inputs exceeding the threshold emit **`OUT_OF_DISTRIBUTION`** (rejected or marked uncertain).

### Track 4: Short-Horizon Behavioral Escalation (No Deep Neural Nets in MVP)
- **Honest Framing:** Public datasets (`TON_IoT`, `UNSW-NB15`, `CICIDS2017`) contain researcher-scheduled isolated attacks, **not** multi-day APT campaigns. MVP implements an interpretable **Markov transition matrix / calibrated logistic hazard baseline** over causal `5m`–`60m` `entity_window_states` estimating **short-horizon behavioral escalation scores** (`15m`/`30m`/`60m`), never claimed as guaranteed future attack predictions.
- Every `escalation_scores` output (`evidence_tier = 'PROBABILISTIC_FORECAST'`) includes uncertainty bounds (`[lower, upper]`), `supporting_episode_ids`, and explicit `known_limitations`.

---

## 3. Mandatory Evaluation Metrics & Episode-Level Reality Check

| Category | Metrics Logged per Run Manifest | Purpose |
| :--- | :--- | :--- |
| **Classification Quality** | Macro-F1, Weighted-F1, Per-Class Precision/Recall/F1, Confusion Matrix | Exposes minority-class failure hidden by raw accuracy. |
| **Imbalance & False-Positive Control** | **PR-AUC**, ROC-AUC, **FPR @ fixed recall (90% / 95%)**, **Alerts per 10k flows (raw vs episode-correlated)** | Proves false-positive rate is manageable for small IT teams. |
| **Calibration & Honesty** | **ECE**, Brier Score, Reliability Curve bins | Ensures confidence values reflect empirical precision. |
| **Cross-Dataset Generalization** | In-domain vs Cross-dataset (`TON_IoT` ↔ `UNSW-NB15` ↔ cleaned `CICIDS2017` on `cnes_v1_minimal`) | Explicitly measures domain shift; no unsupported generalization claims. |
| **Edge Efficiency** | Single-flow p50/p95 CPU latency (ms), Batch throughput (EPS), Peak RAM (MB), Async SHAP latency (ms) | Validates `lean` (8 GB) and `standard` (16 GB) viability. |
| **Escalation Baseline** | Brier Score, Top-$k$ next-stage accuracy vs naive persistence baseline | Verifies escalation scorer adds real conditional signal. |

---

## 4. Async Explainability (SHAP) Verification

- Uses `shap.TreeExplainer` (RF/XGBoost) and `shap.LinearExplainer` (Logistic Regression) **asynchronously inside `worker`**, never synchronously in high-rate API requests.
- Enforces additivity check ($\text{base\_value} + \sum \phi_i \approx \text{margin}$ within `1e-5`), strict per-job timeouts, bounded top-$K$ flow explanations per episode, and explicit **Missing Evidence Disclosures** (e.g., `unidirectional capture`, `TLS SNI absent`).

---

## 5. Model Promotion Gate

A model bundle may be marked `is_active = true` in `ml_models` only if:
1. Run manifest contains complete `split_type`, `embargo_minutes`, `PR-AUC`, `FPR`, `ECE`, and CPU latency.
2. Artifact SHA-256 matches `ml_models.artifact_sha256` (XGBoost JSON preferred).
3. `known_limitations` and `feature_profile` (`cnes_v1_minimal` / `cnes_v1_unidir` / `cnes_v1_rich_pcap`) are explicitly documented.


---

## Issue D1 Implementation Notes (`backend/app/ml/`)

### Implemented Baseline Stack & Artifacts
- **Supervised Models:** Logistic Regression (`logistic_regression`) and Random Forest (`random_forest`), CPU-only with configurable `n_jobs` capped at `2` by default for 2C/4T 8 GB hosts. Probabilities are calibrated on the isolated `calib` split without touching `test`.
- **Unsupervised Model:** Isolation Forest (`isolation_forest`), fitted strictly on benign training flows and tagged exclusively as `ANOMALY_REQUIRES_INVESTIGATION` (never merged directly with classifier probabilities or treated as confirmed attacks).
- **XGBoost Status:** Excluded from mandatory D1 runtime dependencies because `xgboost` / `skl2onnx` / `skops` are not installed in the lean baseline environment.
- **Safe Artifact Format (`cs_ml_json_v1`):** Models export deterministically to non-executable JSON (`model_artifact.json` + `model_card.json`) executed by `PureNumpyModelRuntime` (`backend/app/ml/models_runtime.py`). Loading refuses path traversal, missing artifacts, unapproved database states (`approval_status != 'approved'` or `is_active == False`), database SHA-256 mismatches, metadata mismatches, and feature schema/profile mismatches.

### Reproducible Offline Training & Evaluation CLI
```bash
# Run offline training & evaluation outside FastAPI startup (never executes inside API startup):
python -m app.ml.trainer \
  --dataset-key ton_iot \
  --sources path/to/ton_iot.csv \
  --profile cnes_v1_minimal \
  --split-strategy temporal_group \
  --embargo-minutes 15 \
  --version 1.0.0
```
Each run emits machine-readable JSON evaluation reports (precision, recall, F1, macro/weighted F1, PR-AUC, ROC-AUC, Brier, ECE, FPR, FPR@90%/95% recall, confusion matrix, per-family support, latency/throughput/RSS peak) and human-readable Markdown summaries, while distinguishing `experimental`, `validated`, and `approved` states.

### Scope Boundaries
- **D1:** Feature contracts, dataset prep, leakage-resistant splits, CPU baselines, safe artifact verification, real Parquet inference, and authenticated `/api/v1/detections` + `/api/v1/models` APIs.
- **D2:** Deterministic pure-NumPy/Python Linear SHAP & Lundberg Algorithm 1 TreeSHAP over `cs_ml_json_v1` artifacts, versioned `xai_v1` persistence (`0007_xai_explanations_d2`), explicit OOD & calibration space disclosures, and authenticated `/api/v1/explanations/*` APIs.
- **D3:** Deterministic multi-factor episode correlation & same-event deduplication (`backend/app/ml/correlation.py`, `0008_episode_correlation_d3`), lifecycle state machine (`open` -> `active` -> `quiescent` -> `closed`), epistemic separation between detection confidence and structural `correlation_strength`, idempotent incident promotion, and authenticated `/api/v1/episodes/*` APIs. Correlation groups related telemetry heuristically; it does **not** prove malicious intent or benchmark real-world precision/recall from synthetic fixtures.
- **Deferred:** **D4** `PROBABILISTIC_FORECAST` short-horizon escalation (`escalation_scores`).

### D1.1 Post-Merge Reliability Audit Findings & Hardening (`fix/d1-reliability-audit`)
- **Governance State Transition Enforcement:** `approve_model()` now restricts promotion strictly to `validated` models (rejecting `experimental`, `deprecated`, and `revoked` models) and uses PostgreSQL `FOR UPDATE` locking to serialize active-model replacement. Models trained on synthetic test fixtures must remain `experimental`.
- **Mid-Inference Governance Check:** `run_inference_for_job()` re-verifies `approval_status == 'approved'`, `is_active == True`, and matching `artifact_sha256` with `FOR UPDATE` immediately prior to transaction commit, aborting with `409 model_state_changed_during_inference` and zero persisted detections if a model changes state mid-run.
- **Artifact & Schema Hardening:** `resolve_safe_artifact_path()` rejects symlinks on `models_root` and parent `<model_name>` directories (`resolve_safe_artifact_path`); `verify_and_load_model_runtime()` requires non-empty top-level `feature_schema_version`, `feature_profile`, and `feature_names` matching the DB row and preprocessor; `FittedPreprocessor` asserts `clf.classes_ == [0, 1]`, checks finite values, and parses string booleans consistently.
- **Adapter & Taxonomy Fixes:** `normalize_attack_label()` explicitly handles `"0.0"` (`BENIGN`), `"1.0"` (`OTHER_ATTACK`), and `"backdoors"` while returning `None` on unrecognized label tokens; `cicids2017_clean` flag counts normalize accurately even when count `== 1`.
