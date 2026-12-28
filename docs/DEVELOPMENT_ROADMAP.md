# CyberSentinel Edge — Development Roadmap & GitHub Issue Breakdown (v2.0)

**Document Version:** v2.0 (Lean, Secure, Edge-First Architecture)  
**Last Updated:** 2026-12-22

---

## 1. Streamlined 8-Phase Implementation Roadmap

### Phase 1: Repository Isolation, Foundation & Security Skeleton
- **Scope:** Verify CWD (`C:\Users\Admin\Desktop\CyberSentinel`) and `git rev-parse --show-toplevel`, run isolated `git init`, create strict `.gitignore` & `.env.example`, scaffold `packages/cybersentinel_core`, FastAPI core (`backend/`), React+TS+Vite 5-screen shell (`frontend/`), PostgreSQL 16 + Alembic 21-table migration (no partitioning), least-privilege DB roles (`cs_migrator`, `cs_app`), auth/RBAC/advisory-locked hash-chained `audit_logs`, Compose `lean`/`standard` profiles, CI gates (`Ruff`, `Pytest`, `Vitest`, `Gitleaks`, `Semgrep`).
- **Acceptance Criteria:**
  - `git rev-parse --show-toplevel` returns `C:/Users/Admin/Desktop/CyberSentinel` (isolated from `C:/Users/Admin`).
  - `alembic upgrade head` creates all 21 FK-verified tables cleanly with zero partitioning errors.
  - Auth/RBAC tests pass; concurrent `audit_logs` writes preserve an unbroken SHA-256 chain.

### Phase 2: Safe Ingestion & Static Packet Sandbox
- **Scope:** Upload endpoint (magic-byte/MIME, size caps, decompressed-byte & line-length limits, SHA-256 dedup, UUID quarantine), PostgreSQL `SKIP LOCKED` worker, streaming parsers (CSV, Zeek JSON, Suricata `eve.json`), atomic Parquet writer + DuckDB query helper, and static sibling `packet-sandbox` container (`network_mode: none`, `read_only: true`, `cap_drop: ALL`, non-root, `:ro` in / `:rw` out spool, `timeout`, NO `docker.sock`).
- **Acceptance Criteria:**
  - Path traversal, zip bomb, oversized JSONL, and invalid magic-byte tests pass.
  - `packet-sandbox` processes a sample PCAP into Zeek/Suricata logs with zero network access and read-only rootfs.

### Phase 3: Verified Feature Contracts (`cybersentinel_core`) & Dataset Adapters
- **Scope:** Download/inspect actual headers of `TON_IoT`, `UNSW-NB15`, and cleaned `CICIDS2017`; verify and freeze `cnes_v1_minimal`, `cnes_v1_unidir`, and `cnes_v1_rich_pcap` (zero silent zero-filling); build chunked Parquet adapters + SHA-256 `manifest.json`.
- **Acceptance Criteria:**
  - Header-verification report documents exact column mapping and missingness per dataset.
  - Feature parity test confirms `< 1e-6` diff between training pipeline and worker inference.

### Phase 4: Baseline Detection, Calibration, OOD & Episode Correlation
- **Scope:** Train CPU-only Logistic Regression, Random Forest, XGBoost (JSON artifact), and benign-only Isolation Forest with 3-way split + 15–30m embargo; run cross-dataset evaluation on `cnes_v1_minimal`; build OOD gate and **host-window episode correlator** + alert budget & allowlist controls.
- **Acceptance Criteria:**
  - Local JSON run manifests synced to `model_evaluations` with PR-AUC, FPR, ECE, p95 CPU latency, and raw-vs-episode alert counts.
  - `evidence_tier` strictly distinguishes rule matches, ML classifications, anomalies, and OOD traffic.

### Phase 5: Async SHAP Explainability & Offline Threat Intelligence
- **Scope:** Async bounded `SHAP` (`TreeExplainer`/`LinearExplainer`) in `worker` with additivity test and missing-evidence disclosures; compact offline MITRE ATT&CK STIX + Suricata rule metadata loader (`< 50 MB`) with `corroboration_status` (`corroborated` vs `context_only`).
- **Acceptance Criteria:**
  - Zero synchronous SHAP blocking in FastAPI API routes; missing-evidence list populated accurately.
  - Offline MITRE/Suricata enrichment functions with network disabled.

### Phase 6: Short-Horizon Behavioral Escalation Baseline
- **Scope:** Strictly causal (`[t - W, t]`) `entity_window_states` builder (`1m`, `5m`, `15m`, `60m`) and interpretable **Markov transition / calibrated logistic hazard baseline** scoring `15m`/`30m`/`60m` escalation with uncertainty bounds & `known_limitations`.
- **Acceptance Criteria:**
  - Beats naive persistence baseline on Brier score / top-$k$ stage transition accuracy on time-split validation.

### Phase 7: Consolidated 5-Screen Frontend & Incident Dossier Workflows
- **Scope:** Wire all 5 MVP screens (`Overview & Ingestion`, `Detection & Evidence Triage`, `Traffic & Short-Horizon Escalation`, `Incidents & Decisions`, `Models, Threat Intel & Audit`) to live APIs with Empty/Loading/Error/Offline states, human-approval gate, and **XSS/CSV-injection-safe JSON + printable HTML/Markdown dossier export**.
- **Acceptance Criteria:**
  - Playwright E2E test covers upload → sandbox/parse → detection → episode alert → async SHAP inspection → incident escalation → human approval → safe dossier export.

### Phase 8: Security Hardening, Hardware Profiling & SIH 2027 Packaging
- **Scope:** Full `Semgrep` + `Trivy` + `Gitleaks` scan, `lean` (8 GB) & `standard` (16 GB) memory profiling, isolated lab PCAP replay validation, offline cold-start demo bundle, and SIH 2027 mapping freeze.
- **Acceptance Criteria:**
  - Zero critical/high unresolved security findings; cold-start offline demo executes cleanly within target RAM budget.

---

## 2. Initial GitHub Issue Breakdown (v2.0)

| Issue | Phase | Title | Priority | Depends On |
| :--- | :--- | :--- | :--- | :--- |
| **#1** | P1 | Isolate Git repo in `CyberSentinel/`, `.gitignore`, `.env.example`, and CI (`Ruff`, `Gitleaks`, `Semgrep`) | P0 | None |
| **#2** | P1 | Create `infrastructure/docker/` Compose profiles (`lean`, `standard`, on-demand `sandbox`) + `.wslconfig` guide | P0 | #1 |
| **#3** | P1 | Scaffold `packages/cybersentinel_core` shared package & sanitizer helpers (XSS / CSV formula escape) | P0 | #1 |
| **#4** | P1 | Build FastAPI core (`backend/`), SQLAlchemy 2.0 models (21 tables), Alembic init & least-privilege DB roles | P0 | #2, #3 |
| **#5** | P1 | Implement Auth (bcrypt/Argon2id, JWT + rotated cookies), RBAC & `pg_advisory_xact_lock` hash-chained `audit_logs` | P0 | #4 |
| **#6** | P1 | Scaffold React + Vite + TS + Tailwind dark SOC 5-screen shell with Zod API client & health check | P0 | #1 |
| **#7** | P2 | Build quarantined upload endpoint (magic-byte, size/decompression/line caps, SHA-256 dedup) | P1 | #4, #5 |
| **#8** | P2 | Build `SKIP LOCKED` worker, streaming CSV/Zeek/Suricata parsers, atomic Parquet writer & DuckDB reader | P1 | #3, #7 |
| **#9** | P2 | Build static sibling `packet-sandbox` (`network_mode: none`, RO rootfs, `cap_drop: ALL`, non-root, Zeek+Suricata) | P1 | #2, #8 |
| **#10** | P3 | Verify actual dataset headers (`TON_IoT`, `UNSW-NB15`, cleaned `CICIDS2017`) & finalize `cnes_v1_*` adapters | P1 | #3 |
| **#11** | P4 | Train calibrated LR/RF/XGB (JSON) + Isolation Forest + OOD gate with temporal embargo & cross-dataset eval | P1 | #10 |
| **#12** | P4 | Implement host-window episode correlator, institutional allowlist & hourly alert-budget controls | P1 | #4, #11 |
| **#13** | P5 | Add async bounded SHAP worker service & compact offline MITRE ATT&CK / Suricata metadata bundle | P2 | #11, #12 |
| **#14** | P6 | Implement causal sliding-window state builder & Markov/logistic short-horizon escalation scorer | P2 | #10, #12 |
| **#15** | P7 | Complete 5 MVP SOC screens, human-approval workflow & sanitized JSON/HTML/Markdown dossier exports | P2 | #6, #13, #14 |
| **#16** | P8 | Run Semgrep/Trivy/Gitleaks audits, RAM profiling (`lean` vs `standard`) & offline SIH 2027 demo verification | P2 | #9, #15 |

---

## 3. Issue D1 Implementation Status & Stage Boundaries

**Implemented in Issue D1 (`feat/ml-detection-foundation`):**
- Versioned CNES v1 feature contracts (`cnes_v1_minimal`, `cnes_v1_unidir`, `cnes_v1_rich_pcap`), explicit missing-data handling (no silent zero-fill), and schema/profile compatibility enforcement in `packages/cybersentinel_core`.
- Reproducible dataset preparation (`ton_iot`, `unsw_nb15`, `cicids2017_clean`, `cnes_parquet`), leakage-resistant temporal/embargo and group-aware 4-way splits (`train` / `val` / `calib` / `test`), and automated leakage audits (`backend/app/ml/dataset_prep.py`, `backend/app/ml/splitting.py`).
- CPU-first baseline models (`logistic_regression`, `random_forest`, and benign-only `isolation_forest`, `n_jobs <= 2`), pure-NumPy runtime inference serialized in SHA-256-verified `cs_ml_json_v1` JSON artifacts (`backend/app/ml/models_runtime.py`, `backend/app/ml/serialization.py`, zero `pickle`/`joblib`), reproducible CLI trainer (`python -m app.ml.trainer`), and evaluation reports (`backend/app/ml/evaluation.py`).
- Transactional Parquet inference service with DB idempotency (`uq_detections_event_model`, `uq_flagged_events_ingestion_ref`), model governance lifecycle (`experimental` -> `validated` -> `approved` + rollback), authenticated `/api/v1/detections` and `/api/v1/models` endpoints, and Alembic migration `0006_ml_detection_foundation`.

**Implemented in Issue D2 (`feat/d2-explainable-ai`):**
- Pure-NumPy / Python exact Linear SHAP (`shap_linear` in `raw_log_odds`) for Logistic Regression and Lundberg et al. Algorithm 1 path-dependent TreeSHAP (`shap_tree` in `raw_probability`) for Random Forest (`backend/app/ml/explainer.py`) directly on SHA-256-verified `cs_ml_json_v1` artifacts without `pickle`, `joblib`, or `shap`/`numba` dependencies.
- Backward-compatible `cs_ml_json_v1` additions (`training_background_mean` for LR; `weighted_n_node_samples` for RF trees) with explicit approximation disclosures when explaining legacy D1 artifacts.
- Versioned explanation schema (`xai_v1`) persisted in `xai_explanations` via Alembic migration `0007_xai_explanations_d2`, pre-validated directly from `FlaggedEvent.feature_summary` (zero full-Parquet reload), with `/api/v1/explanations/*` endpoints, RBAC/ownership guards, idempotent concurrency, and OOD warning status.

**Implemented in Issue D3 (`feat/d3-episode-correlation`):**
- Deterministic bounded episode correlation engine (`backend/app/ml/correlation.py`, `d3_corr_v1`) consuming existing `Detection` + `FlaggedEvent` rows (`batch_limit <= 500`, zero Redis/Kafka) with strict tenant isolation (`owner_id`), SHA-256 `correlation_key` over `(owner_id, src_ip, dst_ip, protocol, dst_port_or_wildcard, category_key)`, missing-IP non-merge safety, and explicit `window_seconds` / `max_gap_seconds` boundary splits.
- Same-event alert deduplication (`is_duplicate_event`), lifecycle state machine (`open -> active -> quiescent -> closed`) with `quiescent` auto-reopen and admin-only `closed -> open` audit reason, separation of `max_detection_confidence` / `correlation_strength` / `severity` / `incident_confirmed`, PostgreSQL concurrency (`pg_advisory_xact_lock`, `FOR UPDATE`, `uq_episode_detections_detection_id`), and idempotent human-initiated incident promotion via Alembic migration `0008_episode_correlation_d3`.
- Authenticated `/api/v1/episodes` REST endpoints (`POST /correlate`, `GET`, `GET /{id}`, `GET /{id}/detections`, `GET /{id}/timeline`, `POST /{id}/status`, `POST /{id}/promote-incident`) with strict RBAC (`auditor` read-only, `analyst` owner-scoped) and zero autonomous containment actions.

**Deferred / Gated Milestones (Interfaces Preserved):**
- **D4 (Feasibility Audited — `NOT READY — MORE TEMPORAL DATA REQUIRED`):** See [`docs/D4_PREDICTIVE_FEASIBILITY_ASSESSMENT.md`](./D4_PREDICTIVE_FEASIBILITY_ASSESSMENT.md). Short-horizon causal window escalation forecasting (`PROBABILISTIC_FORECAST`) in `escalation_scores` is deferred pending population of causal `entity_window_states` and accumulation of verified longitudinal telemetry / multi-stage episode outcomes.
- **G1–G5 (Merged on `main`):** Critical security hardening (PR #22), DB & worker reliability (PR #23), performance & resource optimisation (PR #24), deployment & offline operations (PR #25), supply chain & release integrity (PR #26).
- **G6 (Pilot Readiness Verification — `CONDITIONAL GO`):** G6.1 PG `16.16` backup/restore verification (PR #43 merged), G6.2 technical verification reports (PR #44 merged), G6.3 pilot governance docs (`docs/G6_PILOT_*.md`), and G6.4 final readiness report ([`docs/G6_FINAL_PILOT_READINESS_REPORT.md`](./G6_FINAL_PILOT_READINESS_REPORT.md)).
