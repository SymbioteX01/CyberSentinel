# CyberSentinel Edge (v2.0)

Offline-first, AI-assisted, explainable cybersecurity intelligence platform designed for resource-constrained institutions, SMEs, government offices, and isolated environments.

**Core Pipeline:** `DETECT → ANALYSE → ESCALATE → EXPLAIN → INVESTIGATE → RESPOND`

## Architecture v2.0 (Lean, Secure, Edge-First)

- **Backend:** FastAPI, Pydantic v2, SQLAlchemy 2.0, Alembic, PostgreSQL 16 (21 normalized tables, no partitioning), DuckDB + Apache Parquet.
- **Ingestion & Sandbox:** Streaming CSV / Zeek JSON / Suricata `eve.json`, plus static sibling `packet-sandbox` (`network_mode: none`, `read_only: true`, `cap_drop: ALL`, non-root, zero `docker.sock`).
- **ML & Explainability (CPU-Only):** Scikit-learn, XGBoost (JSON artifacts), Isolation Forest, calibrated probabilities, OOD abstention, asynchronous bounded SHAP, and Markov/logistic short-horizon behavioral escalation scoring.
- **Frontend:** React, TypeScript, Vite, Tailwind CSS, TanStack Query, Zod — 5 consolidated MVP screens.
- **Threat Intelligence & Reporting:** Compact offline MITRE ATT&CK STIX + Suricata rule metadata; JSON + sanitized printable HTML/Markdown dossiers.

## Five Epistemic Evidence Tiers

1. `CONFIRMED_RULE_MATCH` — Deterministic Suricata/Zeek signature match.
2. `ML_SUSPICIOUS_CLASSIFICATION` — Calibrated supervised model prediction + SHAP + missing-evidence disclosure.
3. `ANOMALY_REQUIRES_INVESTIGATION` — Unsupervised deviation (never auto-labeled an attack).
4. `PROBABILISTIC_FORECAST` — Short-horizon behavioral escalation score with uncertainty bounds.
5. `OUT_OF_DISTRIBUTION` — Input outside training support (rejected or marked uncertain).

## Foundation Documentation

- [Product Requirements](docs/PRODUCT_REQUIREMENTS.md)
- [System Architecture](docs/SYSTEM_ARCHITECTURE.md)
- [Database Design](docs/DATABASE_DESIGN.md)
- [Security Threat Model](docs/SECURITY_THREAT_MODEL.md)
- [Dataset Research](docs/DATASET_RESEARCH.md)
- [ML Evaluation Strategy](docs/ML_EVALUATION_STRATEGY.md)
- [Development Roadmap](docs/DEVELOPMENT_ROADMAP.md)
- [SIH Problem Mapping](docs/SIH_PROBLEM_MAPPING.md)

## Verified Local Dev Baseline

- **OS / CPU / RAM:** Windows 10 Pro, Intel i3-5005U (2C/4T), `7.91 GB` RAM, Intel HD 5500 (CPU-only, no CUDA), `43.94 GB` free SSD.
- Default resource profile is `CS_PROFILE=lean`. Do not run Docker, frontend builds, backend tests, and ML training concurrently on 8 GB hosts.

## Issue #8 Processing Pipeline (Implemented)

`UPLOAD → QUARANTINE → QUEUE → CLAIM → VALIDATE → PARSE → NORMALISE → PARQUET → DUCKDB → API → SOC UI`

- **Worker:** `python -m app.worker` (single lean worker default; `FOR UPDATE SKIP LOCKED` on PostgreSQL, atomic conditional update on SQLite, lease recovery, SHA-256 quarantine integrity check, crash-after-rename reconciliation).
- **Ingestion APIs:** `POST /api/v1/ingestion/uploads`, `POST /api/v1/ingestion/uploads/{job_id}/queue`, `GET /api/v1/ingestion/uploads`, `GET /api/v1/ingestion/uploads/{job_id}`, `GET /api/v1/ingestion/uploads/{job_id}/status`.
- **Analytics APIs (read-only DuckDB):** `GET /api/v1/analytics/{job_id}/{summary|protocols|endpoints|time-windows|candidates}`.
- **Storage layout:** `data/{incoming,quarantine,validated,processed}` and `data/parquet/{staging,events}/<ingestion_id>/<profile>/`.
- **Pending verification / deferred:** Live PostgreSQL 16 migrations (`0001`–`0004`) & native `SKIP LOCKED` concurrency tests, and live Docker `packet-sandbox` image build / `docker inspect` runtime isolation verification (Docker Desktop kept stopped on 7.91 GB RAM).

## Issue #9 Packet Sandbox (Implemented — Live Container Verification Pending)

- **Capture Validator:** `backend/app/services/pcap_validator.py` (bounded-memory PCAP/PCAPNG header, linktype, snaplen, block-length, and SHA-256 validation).
- **Sandbox Protocol:** `backend/app/services/sandbox_protocol.py` (`EngineMode`: `ZEEK` / `SURICATA` / sequential `BOTH`, strict untrusted output validation, fail-closed `UnavailableSandboxClient`).
- **Hardened Runtime:** `network/sandbox/{Dockerfile,supervisor.py,entrypoint.sh,README.md}`, `network/zeek/offline.zeek`, `network/suricata/{suricata-offline.yaml,rules/local-mvp.rules}`.
- **Migration:** `backend/alembic/versions/0004_packet_sandbox_metadata.py` (nullable sandbox provenance columns on `ingestion_jobs`).

## Issue D1 — ML Detection Foundation (Implemented)

- **Versioned CNES Feature Contracts (`packages/cybersentinel_core`):** `ModelFeatureContract`, `get_profile_feature_contract()`, `validate_contract_compatibility()`, `extract_model_feature_row()`, `normalize_attack_label()`, `AttackTaxonomy`, and `ModelApprovalStatus` across `cnes_v1_minimal`, `cnes_v1_unidir`, and `cnes_v1_rich_pcap` (missing required features fail explicitly; optional features preserve missingness indicators; zero silent zero-fill).
- **Dataset Prep & Leakage Prevention (`backend/app/ml/{dataset_prep,splitting}.py`):** Supports `ton_iot`, `unsw_nb15`, `cicids2017_clean`, and `cnes_parquet` CSV/Parquet sources with source SHA-256 manifests, duplicate/malformed row rejection reporting, 4-way (`train` / `val` / `calib` / `test`) temporal+embargo and capture-group splits, and automated leakage checks.
- **CPU-First Training & Safe Artifacts (`backend/app/ml/{models_runtime,serialization,evaluation,trainer}.py`):** Standalone offline CLI (`python -m app.ml.trainer`) training Logistic Regression, Random Forest (`n_jobs <= 2`), and benign-only Isolation Forest exported to SHA-256-verified pure-NumPy JSON format `cs_ml_json_v1` (zero `pickle`/`joblib` deserialization; `xgboost` omitted as optional/not installed). Only DB-`approved` active models with matching SHA-256 and feature contract load for inference.
- **Real Parquet Inference & APIs (`backend/app/ml/inference.py`, `backend/app/api/{detections,models}.py`):** Transactional, idempotent inference over verified `events.parquet` with `ML_SUSPICIOUS_CLASSIFICATION`, `ANOMALY_REQUIRES_INVESTIGATION`, `OUT_OF_DISTRIBUTION`, and existing `CONFIRMED_RULE_MATCH` evidence tiers (never `PROBABILISTIC_FORECAST` in D1), RBAC + object-level authorization, audit logging, model approval/rollback (`POST /api/v1/models/{model_id}/approve|rollback`), and Alembic migration `0006_ml_detection_foundation`.
- **Dataset & Scope Honesty:** Public benchmark datasets (`TON_IoT`, `UNSW-NB15`, cleaned `CICIDS2017`) are not bundled or auto-downloaded in the repo, so full benchmark evaluation runs remain pending local dataset provisioning.

## Issue D2 — Explainable AI / SHAP (Implemented)

- **Pure-NumPy / Python SHAP Engine (`backend/app/ml/explainer.py`):** Operates directly on SHA-256-verified `cs_ml_json_v1` artifacts (`zero pickle/joblib`, zero external cloud APIs, zero heavyweight `shap`/`numba` dependencies):
  - **Logistic Regression (`shap_linear`):** Exact Interventional Linear SHAP in `raw_log_odds` space (`exact_interventional_linear_shap` using stored `training_background_mean`, or explicitly disclosed `zero_reference_linear_shap_approx` on legacy artifacts missing training means).
  - **Random Forest (`shap_tree`):** Exact Lundberg et al. Algorithm 1 path-dependent TreeSHAP in `raw_probability` space using exported `weighted_n_node_samples` (`exact_tree_path_dependent_shap`, or explicitly disclosed `unweighted_cover_tree_path_dependent_shap_approx` on legacy artifacts).
  - **Unsupported & OOD Handling:** Unsupervised `isolation_forest` and `CONFIRMED_RULE_MATCH` detections fail closed (`422`); out-of-distribution (`is_ood=True`) classifier detections emit `completed_with_ood_warning` with explicit extrapolation warnings.
- **Versioned XAI Data Model & Migration (`0007_xai_explanations_d2`):** Extends `xai_explanations` (preserving 22 tables) with `explanation_schema_version = 'xai_v1'`, `explanation_method`, `explanation_version`, `output_space`, `model_output`, `model_artifact_sha256`, `feature_schema_version`, `feature_profile`, `feature_values_json`, `limitations_json`, `provenance_json`, and `explanation_status` without reading full Parquet files on demand (`FlaggedEvent.feature_summary` re-validated through `extract_model_feature_row`).
- **Authenticated XAI APIs (`backend/app/api/explanations.py`):** `POST /api/v1/explanations/run/{detection_id}`, `GET /api/v1/explanations`, `GET /api/v1/explanations/by-detection/{detection_id}`, and `GET /api/v1/explanations/{explanation_id}` with RBAC, analyst job-ownership checks, pre-commit model lock re-verification, idempotent concurrency, and IP-free audit logging.
- **Future Milestones:** Episode correlation/deduplication (**D3**) and short-horizon escalation forecasting (`PROBABILISTIC_FORECAST`, **D4**) remain deferred.

## Issue D3 — Episode Correlation & Alert Deduplication (Implemented)

- **Deterministic Multi-Factor Engine (`backend/app/ml/correlation.py`, `d3_corr_v1`):** Transforms raw individual `Detection` rows into explainable `Episode` groups strictly keyed on `(owner_id, src_ip, dst_ip, protocol, dst_port_or_wildcard, category_key)` with bounded sliding `window_seconds` (`60..86400`, default `900`) and `max_gap_seconds` (`30..3600`, default `300`) — never merging on `src_ip` alone or missing-IP sentinels (`0.0.0.0`), and isolating tenants across `owner_id`.
- **Alert Deduplication & Epistemic Separation:** Multi-model detections flagging the same `FlaggedEvent` increment `detection_count` and `duplicate_event_count` (`is_duplicate_event=True`) without inflating unique `flow_count`. Keeps `max_detection_confidence`, structural `correlation_strength`, deterministic `severity`, and `incident_confirmed` strictly separate.
- **Explicit Lifecycle & Governance (`0008_episode_correlation_d3`):** Implements `open -> active -> quiescent -> closed` (preserving the 22-table invariant), automatic reopening `quiescent -> active` on newly correlated evidence within window, `closed` immunity from auto-correlation, admin-only `closed -> open` reopening with mandatory reason, PostgreSQL per-key advisory locking (`pg_advisory_xact_lock`) + `FOR UPDATE` + `uq_episode_detections_detection_id`, and idempotent human-initiated incident promotion (`POST /api/v1/episodes/{episode_id}/promote-incident`).
- **Authenticated Episode APIs (`backend/app/api/episodes.py`):** `POST /api/v1/episodes/correlate`, `GET /api/v1/episodes`, `GET /api/v1/episodes/{episode_id}`, `GET /api/v1/episodes/{episode_id}/detections`, `GET /api/v1/episodes/{episode_id}/timeline`, `POST /api/v1/episodes/{episode_id}/status`, and `POST /api/v1/episodes/{episode_id}/promote-incident` with RBAC and analyst job-ownership isolation.
- **Future Milestone:** Short-horizon probabilistic escalation forecasting (`PROBABILISTIC_FORECAST`, **D4**) remains deferred.

## Security Notice

- Never commit `.env`, credentials, raw PCAPs, or sensitive logs.
- All response recommendations require explicit human approval.
- Network testing must occur solely in authorized, isolated lab environments.
