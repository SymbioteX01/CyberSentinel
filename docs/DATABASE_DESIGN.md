# CyberSentinel Edge — Database & Storage Design (v2.0)

**Document Version:** v2.0 (Lean, Secure, Edge-First Architecture)  
**Target Engine:** PostgreSQL 16 (Standard Indexed Tables — **NO Partitioning in MVP**) + Apache Parquet / DuckDB  
**Last Updated:** 2026-12-22

---

## 1. Storage Architecture & v2.0 Corrections

- **PostgreSQL Partitioning Removed:** v1.0 had a PostgreSQL FK defect (`detections.event_id` referencing a range-partitioned `normalized_events(id)` without including the partition key). v2.0 uses standard UUID primary keys and clean foreign-key integrity across **21 normalized tables**.
- **No Dual-Write Split-Brain:** Bulk flow telemetry lives **exclusively in atomic Apache Parquet partitions** queried read-only by DuckDB. PostgreSQL stores only `flagged_events` (alerted, episode-referenced, or explicitly sampled records), eliminating `JSONB` bloat and dual-write inconsistencies.
- **Retention Pruning:** Configurable retention cleanup job (`DELETE` in bounded batches) removes expired `flagged_events`, `entity_window_states`, and `escalation_scores` while preserving `incidents` and `audit_logs`.

### Local Filesystem Store Layout
- `data/quarantine/<uuid4>.bin` — Uploaded files stored by UUID (`chmod 0400`, never executable).
- `data/spool/in/` (mounted `:ro` into `packet-sandbox`) & `data/spool/out/` (mounted `:rw` into `packet-sandbox`).
- `data/parquet/events/<ingestion_id>/part-*.parquet` — Atomic `cnes_v1_*` feature partitions + `_manifest.json`.
- `ml/models/<model_id>/<version>/` — SHA-256-verified XGBoost JSON / joblib artifacts + `model_card.json`.
- `data/intel/` — Compact offline MITRE ATT&CK STIX/JSON + Suricata rule metadata bundle (`< 50 MB`).

---

## 2. Entity-Relationship Overview

```text
users ──< refresh_tokens
  │
  ├──< audit_logs (advisory-locked hash chain; low-volume security events only)
  │
  ├──< ingestion_jobs ──< flagged_events ──< detections ──< xai_explanations (1:1)
  │                                              │
  │                                              ├──< episode_detections >── episodes ──< alerts
  │                                              │                                         │
  │                                              └──< threat_intel_matches >── threat_intel_entries
  │
  ├──< datasets ──< ml_models ──< model_evaluations
  │                     └──< escalation_scores (linked to supporting episode IDs)
  │
  └──< incidents ──< incident_alerts >── alerts
           ├──< incident_notes
           └──< response_recommendations (human-approval gate)
```

---

## 3. Core PostgreSQL 16 Schema (21 Tables)

### 3.1 Identity, Auth & Security Audit (3 Tables)

| Table | Key Columns & Constraints | Purpose |
| :--- | :--- | :--- |
| `users` | `id (UUID PK)`, `username (UNIQUE)`, `email (UNIQUE)`, `password_hash`, `role (admin\|analyst\|auditor)`, `is_active`, `failed_login_count`, `locked_until`, `created_at` | Least-privilege RBAC; bcrypt/Argon2id hash; lockout protection. |
| `refresh_tokens` | `id (UUID PK)`, `user_id (FK users.id ON DELETE CASCADE)`, `token_hash (UNIQUE)`, `expires_at`, `revoked_at`, `client_ip`, `user_agent` | Rotated hashed refresh sessions with revocation support. |
| `audit_logs` | `id (BIGSERIAL PK)`, `actor_user_id (FK users.id NULL)`, `action`, `resource_type`, `resource_id`, `outcome (success\|denied\|error)`, `details_json (JSONB)`, `prev_hash`, `entry_hash`, `created_at` | **Low-volume security/admin/approval events only.** Writes acquire `pg_advisory_xact_lock` inside transaction to prevent hash-chain forks. App DB role (`cs_app`) lacks `UPDATE`/`DELETE` privileges. |

### 3.2 Ingestion, Datasets & Operational Events (4 Tables)

| Table | Key Columns & Constraints | Purpose |
| :--- | :--- | :--- |
| `ingestion_jobs` | `id (UUID PK)`, `uploaded_by (FK users.id)`, `original_filename_sanitized`, `source_format (pcap\|zeek_json\|suricata_eve\|csv\|api_json)`, `extractor_tool`, `file_sha256 (INDEX)`, `file_size_bytes`, `storage_uri`, `parquet_uri`, `status`, `total_records`, `parsed_records`, `malformed_records`, `error_summary (JSONB)`, `started_at`, `completed_at`, `created_at` | SHA-256 deduplication, job state machine (`SKIP LOCKED` worker claim), provenance anchor. |
| `datasets` | `id (UUID PK)`, `name (UNIQUE)`, `source_name`, `license_type`, `extractor_tool`, `manifest_sha256`, `row_count`, `feature_profile`, `split_policy`, `embargo_minutes`, `limitations_md`, `created_at` | Registry for `TON_IoT`, `UNSW-NB15`, cleaned `CICIDS2017` manifests (no DVC required). |
| `flagged_events` | `id (UUID PK)`, `ingestion_id (FK ingestion_jobs.id ON DELETE CASCADE)`, `source_record_ref`, `ts_start_utc (INDEX)`, `ts_end_utc`, `src_ip (INET INDEX)`, `dst_ip (INET INDEX)`, `src_port`, `dst_port`, `protocol`, `direction`, `is_unidirectional (BOOL)`, `feature_profile (cnes_v1_minimal\|cnes_v1_unidir\|cnes_v1_rich_pcap)`, `missing_features (JSONB)`, `feature_summary (JSONB)`, `protocol_meta (JSONB)`, `retention_expires_at (INDEX)` | Stores **only** alerted, episode-referenced, or sampled flows for fast FK-backed investigation. Bulk flows remain in Parquet. |
| `entity_window_states` | `id (UUID PK)`, `ingestion_id (FK ingestion_jobs.id ON DELETE CASCADE)`, `entity_ip (INET INDEX)`, `window_start_utc (INDEX)`, `window_seconds (60\|300\|900\|3600)`, `flow_count`, `unique_dst_ips`, `unique_dst_ports`, `bytes_out`, `anomaly_count`, `state_vector (JSONB)` | Strictly causal (`[t - W, t]`) sliding-window summaries feeding Markov/hazard escalation scoring. |

### 3.3 AI Models, Evaluations, Detections, XAI, Episodes & Escalation (7 Tables)

| Table | Key Columns & Constraints | Purpose |
| :--- | :--- | :--- |
| `ml_models` | `id (UUID PK)`, `name`, `task_type (classifier\|anomaly\|escalation)`, `algorithm`, `version`, `feature_profile (cnes_v1_minimal\|cnes_v1_unidir\|cnes_v1_rich_pcap)`, `artifact_uri`, `artifact_sha256`, `calibration_method`, `ood_threshold`, `is_active (BOOL)`, `training_dataset_id (FK datasets.id)`, `known_limitations`, `UNIQUE(name, version)`, `created_at` | Local model registry synced from SHA-256-verified JSON manifests. |
| `model_evaluations` | `id (UUID PK)`, `model_id (FK ml_models.id ON DELETE CASCADE)`, `eval_dataset_id (FK datasets.id)`, `split_type (temporal\|capture\|cross_dataset)`, `embargo_minutes`, `precision`, `recall`, `macro_f1`, `fpr`, `roc_auc`, `pr_auc`, `ece`, `brier_score`, `confusion_matrix (JSONB)`, `latency_p95_ms`, `throughput_eps`, `run_manifest_uri`, `evaluated_at` | Ground-truth benchmark table powering Screen 5 (`Models, Threat Intel & Audit`). |
| `detections` | `id (UUID PK)`, `event_id (FK flagged_events.id ON DELETE CASCADE)`, `model_id (FK ml_models.id NULL)`, `rule_id (TEXT NULL)`, `evidence_tier (CONFIRMED_RULE_MATCH\|ML_SUSPICIOUS_CLASSIFICATION\|ANOMALY_REQUIRES_INVESTIGATION\|OUT_OF_DISTRIBUTION)`, `predicted_label`, `raw_score`, `calibrated_confidence`, `is_ood (BOOL)`, `ood_score`, `created_at (INDEX)` | Every detection carries an explicit epistemic `evidence_tier`. |
| `xai_explanations` | `id (UUID PK)`, `detection_id (FK detections.id ON DELETE CASCADE UNIQUE)`, `explainer_type (shap_tree\|shap_linear\|rule_trace)`, `base_value`, `top_features (JSONB)`, `missing_evidence (JSONB)`, `calibration_notes`, `computed_at` | Deterministic asynchronous SHAP attributions + absent-evidence disclosure. |
| `episodes` | `id (UUID PK)`, `owner_id (FK users.id SET NULL INDEX)`, `correlation_key (VARCHAR(64) INDEX)`, `entity_ip (INET INDEX)`, `dst_ip (INET NULL)`, `dst_port (INT NULL)`, `protocol (VARCHAR(16))`, `window_start_utc (INDEX)`, `window_end_utc`, `attack_family`, `evidence_tier`, `status (open\|active\|quiescent\|closed)`, `severity (critical\|high\|medium\|low\|info)`, `max_confidence`, `correlation_strength`, `flow_count`, `detection_count`, `duplicate_event_count`, `reopen_count`, `incident_id (FK incidents.id SET NULL)`, `is_allowlisted (BOOL)`, `suppressed_reason (TEXT NULL)`, `correlation_summary_json (JSONB)`, `timeline_json (JSONB)`, `created_at`, `updated_at`, `closed_at` | **D3 deterministic multi-factor episode correlation** deduplicating per-event multi-model alerts without losing raw detection provenance (`ix_episodes_key_status_window`). |
| `episode_detections` | `episode_id (FK episodes.id ON DELETE CASCADE)`, `detection_id (FK detections.id ON DELETE CASCADE UNIQUE)`, `correlation_reason`, `matched_criteria_json (JSONB)`, `is_duplicate_event (BOOL)`, `linked_at`, `PRIMARY KEY (episode_id, detection_id)` | Strict 1-to-many attribution link (`uq_episode_detections_detection_id`) storing exact grouping criteria & duplicate-event marker. |
| `escalation_scores` | `id (UUID PK)`, `entity_ip (INET INDEX)`, `model_id (FK ml_models.id)`, `evidence_tier (CHECK = 'PROBABILISTIC_FORECAST')`, `generated_at_utc (INDEX)`, `horizon_minutes (15\|30\|60)`, `current_stage`, `next_stage_candidate`, `probability`, `uncertainty_lower`, `uncertainty_upper`, `supporting_episode_ids (JSONB)`, `known_limitations` | Short-horizon behavioral escalation scores (Markov/logistic hazard baseline). |

### 3.4 Offline Threat Intelligence (2 Tables)

| Table | Key Columns & Constraints | Purpose |
| :--- | :--- | :--- |
| `threat_intel_entries` | `id (UUID PK)`, `source_type (mitre_attack\|suricata_rule\|local_ioc)`, `external_id (UNIQUE with source_type)`, `title`, `description`, `severity`, `metadata (JSONB)`, `source_attribution`, `bundle_timestamp`, `imported_at` | Compact offline MITRE ATT&CK STIX & Suricata rule metadata (`< 50 MB`). |
| `threat_intel_matches` | `id (UUID PK)`, `detection_id (FK detections.id ON DELETE CASCADE)`, `intel_entry_id (FK threat_intel_entries.id)`, `match_basis`, `corroboration_status (corroborated\|context_only)`, `matched_at` | Prevents single-IOC auto-condemnation. |

### 3.5 Alerts, Incidents & Human-Approval Gate (5 Tables)

| Table | Key Columns & Constraints | Purpose |
| :--- | :--- | :--- |
| `alerts` | `id (UUID PK)`, `episode_id (FK episodes.id ON DELETE CASCADE)`, `title`, `severity (critical\|high\|medium\|low\|info)`, `evidence_tier`, `confidence`, `status (new\|triaging\|escalated\|dismissed_fp\|resolved)`, `assigned_to (FK users.id NULL)`, `budget_bucket_hour (TIMESTAMPTZ INDEX)`, `created_at`, `updated_at` | Triage queue item linked to **episode** (never raw single flow storm). |
| `incidents` | `id (UUID PK)`, `case_number (UNIQUE)`, `title`, `summary`, `severity`, `confidence`, `status (open\|investigating\|contained\|closed)`, `lead_analyst_id (FK users.id)`, `created_at`, `closed_at` | Multi-alert investigation container. |
| `incident_alerts` | `incident_id (FK incidents.id ON DELETE CASCADE)`, `alert_id (FK alerts.id ON DELETE CASCADE)`, `linked_at`, `PRIMARY KEY (incident_id, alert_id)` | M:N mapping. |
| `incident_notes` | `id (UUID PK)`, `incident_id (FK incidents.id ON DELETE CASCADE)`, `author_id (FK users.id)`, `note_markdown`, `created_at` | Append-only analyst notes (sanitized on render/export). |
| `response_recommendations` | `id (UUID PK)`, `incident_id (FK incidents.id ON DELETE CASCADE)`, `action_type (firewall_rule_draft\|host_isolation_advisory\|suricata_rule_draft\|ioc_watchlist)`, `target_ref`, `rationale`, `status (proposed\|approved\|rejected\|exported)`, `approved_by (FK users.id NULL)`, `approved_at`, `approval_comment` | Mandatory human-approval gate; zero autonomous execution. |

---

## 4. Database Roles & Indexing Discipline

- **Least-Privilege Roles:** `cs_migrator` (Alembic DDL only) vs `cs_app` (DML only; **no `UPDATE`/`DELETE`** on `audit_logs` and `incident_notes`; no `DROP`/`ALTER`).
- **Key Indexes:** B-tree on `ingestion_jobs(file_sha256)`, `flagged_events(ts_start_utc)`, `alerts(status, severity, budget_bucket_hour)`, `episodes(entity_ip, window_start_utc)`; PostgreSQL `INET` indexing on IP columns; selective GIN only on `threat_intel_entries(metadata)`.

---

## 5. Alembic Migration Sequence & Operational Notes

### Migration Chain (`0001 → 0013`)
| Revision | Down Revision | Responsibility |
| :--- | :--- | :--- |
| `0001_initial_schema` | `<base>` | Frozen explicit DDL creating the original **21 tables**, PKs, FKs, indexes, and PostgreSQL `REVOKE UPDATE, DELETE` grants on `audit_logs` / `incident_notes` for `cs_app`. `ingestion_jobs` has only its initial 17 columns (non-unique `ix_ingestion_jobs_file_sha256`). Does **not** call `Base.metadata.create_all()`. |
| `0002_unique_ingestion_sha256` | `0001_initial_schema` | Adds database-level `UNIQUE` constraint `uq_ingestion_jobs_file_sha256` on `ingestion_jobs(file_sha256)`. |
| `0003_ingestion_job_queue` | `0002_unique_ingestion_sha256` | Adds 8 job-queue/Parquet columns (`parquet_sha256`, `feature_profile`, `worker_id`, `lease_expires_at`, `attempt_count`, `max_attempts`, `next_attempt_at`, `last_error`), 3 queue indexes, and PostgreSQL check constraint `ck_ingestion_jobs_status`. |
| `0004_packet_sandbox_metadata` | `0003_ingestion_job_queue` | Adds 13 packet-sandbox provenance columns (`capture_format`, `processing_engine`, `engine_version`, `engine_configuration_version`, `ruleset_version`, `sandbox_job_id`, `sandbox_started_at`, `sandbox_completed_at`, `sandbox_exit_code`, `sandbox_failure_reason`, `output_manifest_sha256`, `zeek_output_sha256`, `suricata_output_sha256`) and `ix_ingestion_jobs_sandbox_job_id`. |
| `0005_incident_management` | `0004_packet_sandbox_metadata` | Adds `incident_evidence_links` (table #22, FK `ingestion_jobs.id ON DELETE RESTRICT`, `UNIQUE(incident_id, ingestion_job_id)`), adds `created_by`/`created_at`/`expires_at` to `response_recommendations`, extends `ck_response_rec_status` with `cancelled`/`expired`, adds `ck_incidents_status` and `ck_incidents_severity`, and reaffirms `REVOKE UPDATE, DELETE` on `audit_logs` and `incident_notes` for `cs_app`. |
| `0006_ml_detection_foundation` | `0005_incident_management` | Preserves all **22 tables** while adding ML contract, approval, and provenance columns/constraints for D1: `uq_flagged_events_ingestion_ref` on `flagged_events(ingestion_id, source_record_ref)`; `ml_models` columns (`feature_schema_version`, `feature_names_json`, `preprocessing_config_json`, `approval_status`, `approved_by`, `approved_at`) + `ck_ml_models_approval_status` + `ix_ml_models_active_profile`; and `detections` columns (`ingestion_id`, `model_version`, `feature_profile`, `anomaly_score`, `processing_status`, `provenance_json`) + `uq_detections_event_model` + `ck_detections_processing_status`. |
| `0007_xai_explanations_d2` | `0006_ml_detection_foundation` | Extends `xai_explanations` (preserving all **22 tables**) with versioned D2 SHAP fields (`ingestion_id`, `model_id`, `model_version`, `model_artifact_sha256`, `feature_schema_version`, `feature_profile`, `explanation_schema_version`, `explanation_method`, `explanation_version`, `output_space`, `model_output`, `feature_values_json`, `limitations_json`, `provenance_json`, `explanation_status`), indexes (`ix_xai_explanations_ingestion_id`, `ix_xai_explanations_computed_at`), and PostgreSQL check constraints (`ck_xai_explainer_type`, `ck_xai_explanation_status`, `ck_xai_output_space`). |
| `0008_episode_correlation_d3` | `0007_xai_explanations_d2` | Extends `episodes` and `episode_detections` (preserving all **22 tables**) for D3 correlation: adds tenant/ownership (`owner_id` FK), SHA-256 `correlation_key`, endpoint tuple (`dst_ip`, `dst_port`, `protocol`), lifecycle (`status`, `severity`, `correlation_strength`, `detection_count`, `duplicate_event_count`, `reopen_count`, `incident_id` FK, `correlation_summary_json`, `timeline_json`, `updated_at`, `closed_at`), `ck_episodes_status`, `ck_episodes_severity`, `ix_episodes_key_status_window`, and `episode_detections` provenance (`correlation_reason`, `matched_criteria_json`, `is_duplicate_event`, `linked_at`, `uq_episode_detections_detection_id`). |
| `0009_temporal_intelligence_d35` | `0008_episode_correlation_d3` | Extends `entity_window_states` with tenant-isolated entity identity (`owner_id`, `entity_scope`, `entity_key`, `distinct_event_count`, `detection_count`, `first_event_at_utc`, `last_event_at_utc`) and adds `temporal_annotations` & `temporal_annotation_revisions` (tables #23–#24) for human-adjudicated ground-truth labels. |
| `0010_temporal_event_receipts_d35` | `0009_temporal_intelligence_d35` | Adds `temporal_event_receipts` (table #25) with `uq_temporal_event_receipt`, `ck_temporal_event_receipt_window_seconds`, and PostgreSQL `REVOKE UPDATE, DELETE` for `cs_app`, replacing the 2,000-hash in-JSON deduplication cap with durable transactional event receipts. |
| `0011_predictive_escalation_d41` | `0010_temporal_event_receipts_d35` | Adds D4.1 predictive escalation tables #26–#29 (`escalation_forecasts`, `escalation_forecast_features`, `escalation_forecast_explanations`, `escalation_model_evaluations`) with monotonicity CHECK constraint (`p_15m <= p_30m <= p_60m`), `embargo_minutes >= 90` CHECK, `idempotency_key` uniqueness, and PostgreSQL `REVOKE UPDATE, DELETE` on forecast provenance tables for `cs_app`. |
| `0012_predictive_monitoring_d43` | `0011_predictive_escalation_d41` | Adds D4.3 tables #30–#31 (`model_monitoring_runs`, `model_governance_events`) with status/action CHECK constraints and PostgreSQL `REVOKE UPDATE, DELETE` for `cs_app`. |
| `0013_threat_intel_packages_f` | `0012_predictive_monitoring_d43` | Adds `threat_intel_packages` (table #32) for Milestone F offline threat intelligence package provenance and SHA-256 integrity tracking, reusing existing `threat_intel_entries` and `threat_intel_matches`. |

### Standard Commands
- **Upgrade fresh DB:** `alembic upgrade head` (using `DATABASE_MIGRATOR_URL` as `cs_migrator`).
- **Downgrade all app tables:** `alembic downgrade base` (drops all 21 application tables cleanly in reverse FK order).
- **Check state:** `alembic current` and `alembic history`.
- **Application startup:** `create_app()` never executes DDL outside Alembic.

### Legacy Database Recovery (Pre-Repair `0001`)
> **WARNING:** `alembic stamp head` is **not** a schema migration — it only writes the revision identifier into `alembic_version`. A successful `alembic stamp head` does **not** prove schema compatibility and must **never** be applied blindly to an existing database created with `Base.metadata.create_all()`.

Earlier revisions of `0001_initial_schema.py` called `Base.metadata.create_all()`. In particular, a `create_all()` database can differ from the Alembic `0001 → 0004` head schema (for example, having only a unique index `ix_ingestion_jobs_file_sha256` instead of the named constraint `uq_ingestion_jobs_file_sha256`, omitting PostgreSQL `server_default` clauses, or — if created outside the old `0001` migration — retaining `UPDATE`/`DELETE` privileges for `cs_app`).

Before running `alembic stamp head`, operators **must** verify against revision `0004_packet_sandbox_metadata` that:

1. The named unique constraint `uq_ingestion_jobs_file_sha256` exists on `ingestion_jobs(file_sha256)` (not merely a unique index).
2. Expected PostgreSQL `server_default` values match the migration-head definitions.
3. The `cs_app` role has **only** `INSERT` and `SELECT` privileges on `audit_logs` and `incident_notes`, with `UPDATE` and `DELETE` revoked.
4. All expected 21 tables, primary keys, foreign keys (including `ON DELETE` rules), `UNIQUE` constraints, `CHECK` constraints, indexes, and other migration-head schema objects exist.

If any difference is found, take a full database backup and perform a controlled schema reconciliation (or rebuild cleanly for disposable environments) **before** stamping:

```bash
alembic stamp head
```

### Verification Status
- **PostgreSQL 19.0 (native Windows disposable cluster):** Verified `history`, `current`, `upgrade head` (`0001 → 0004`), `downgrade base` (`0` remaining app tables), re-upgrade schema parity, idempotent app startup, legacy `stamp head`, concurrent `UNIQUE` contention (`file_sha256`), `FOR UPDATE SKIP LOCKED`, `pg_advisory_xact_lock` audit chain serialization, and `cs_app` immutability (`DELETE`/`UPDATE` denied on `audit_logs` and `incident_notes`).
- **PostgreSQL 16 (target deployment version):** Pending external verification (not installed on the local development host). Do not treat PostgreSQL 19.0 results as PostgreSQL 16 verification.
