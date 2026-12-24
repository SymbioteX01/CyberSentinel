# CyberSentinel Edge — Product Requirements Document (PRD)

**Document Version:** v2.0 (Lean, Secure, Edge-First Architecture)  
**Target Programme:** Smart India Hackathon (SIH) 2027 & Real-World Offline/Edge SOC Deployment  
**Last Updated:** 2026-12-22

---

## 1. Executive Summary & Mission

**CyberSentinel Edge** is an offline-first, AI-powered, explainable, and resource-efficient cybersecurity intelligence platform tailored for educational institutions, SMEs, government offices, and isolated/air-gapped operational environments that lack enterprise SOC teams or uninterrupted cloud connectivity.

Core operational pipeline:

`DETECT → ANALYSE → ESCALATE → EXPLAIN → INVESTIGATE → RESPOND`

### Non-Negotiable Epistemic Standard
CyberSentinel Edge must **never** represent probabilistic inference as ground-truth certainty. Every system output must explicitly carry one of five mutually exclusive evidence tiers:

1. **`CONFIRMED_RULE_MATCH`** — Deterministic match against a verified Suricata/Zeek signature or explicit indicator rule with preserved log/packet reference.
2. **`ML_SUSPICIOUS_CLASSIFICATION`** — Supervised model classification accompanied by calibrated confidence, SHAP feature attributions, missing-evidence disclosure, and model version.
3. **`ANOMALY_REQUIRES_INVESTIGATION`** — Unsupervised outlier/novelty detection without a known attack-family label. Anomalies are **never** automatically labeled attacks.
4. **`PROBABILISTIC_FORECAST`** — Short-horizon **behavioral escalation score** over a bounded window with uncertainty bounds, supporting observations, and known limitations. Never presented as a guaranteed future attack prediction.
5. **`OUT_OF_DISTRIBUTION`** — Traffic whose feature profile falls outside the trained model's support; the system rejects or flags it as uncertain rather than emitting silent high-confidence predictions.

---

## 2. MVP Technology Decisions (v2.0 Scope)

| Retained in MVP | Removed / Deferred from MVP |
| :--- | :--- |
| Zeek, Suricata, DuckDB, Apache Parquet (`pyarrow`) | PyTorch LSTM & Temporal Transformers |
| PostgreSQL 16, SQLAlchemy 2.0, Alembic | PyShark & Scapy (production ingestion pipeline) |
| FastAPI, Pydantic v2 | DVC & MLflow tracking server |
| React, TypeScript, Vite, Tailwind, Recharts, TanStack Query, Zod | ReportLab PDF generation (replaced by JSON + sanitized printable HTML/Markdown dossier) |
| Scikit-learn, XGBoost, SHAP | Full NVD mirror sync (replaced by compact offline MITRE ATT&CK + Suricata rule metadata bundle) |
| Local JSON/Parquet ML experiment manifests | PostgreSQL table partitioning & Redis |

---

## 3. Target Users & Personas

| Persona | Environment | Primary Needs | Access Level |
| :--- | :--- | :--- | :--- |
| **SOC Analyst / IT Admin** | University campus, SME, district office | Triage episode alerts, inspect SHAP & raw Zeek/Suricata evidence, manage incidents, export JSON/HTML dossiers | `analyst` (Read/Write Investigations, Approve Response Proposals) |
| **Security Engineer / ML Lead** | Lab / Central security team | Upload captures/logs, review model evaluations & OOD rates, manage offline MITRE/Suricata bundles | `admin` (Model, Bundle & Policy Management) |
| **Auditor / Compliance Officer** | Government / Institutional oversight | Review hash-chained audit logs, approval records, incident timelines, evidence provenance | `auditor` (Read-Only) |

*(MVP user accounts are seeded via CLI/environment variables; full user-management CRUD UI is deferred post-MVP.)*

---

## 4. Functional Requirements by Module

### Module A: Data Ingestion (`ING`)
- **ING-01:** Support offline upload and asynchronous parsing of:
  - Packet captures (`.pcap`, `.pcapng`) processed solely by the isolated sibling `packet-sandbox` running **Zeek + Suricata**.
  - Zeek JSON logs (`conn.log`, `dns.log`, `ssl.log`, `http.log`, `notice.log`).
  - Suricata `eve.json` alerts and flow records.
  - CSV network-flow datasets (`TON_IoT`, `UNSW-NB15`, cleaned `CICIDS2017`, or canonical format).
  - Standardized JSON event batches via authenticated API.
- **ING-02:** Enforce magic-byte + MIME validation, configurable max file size, decompressed-byte caps (for compressed logs), streaming JSON line-length limits, filename sanitization, and UUID-keyed quarantine storage.
- **ING-03:** Compute SHA-256 content hashes on upload to prevent duplicate processing unless explicitly forced by `admin` with audit logging.
- **ING-04:** Track asynchronous job lifecycle (`QUEUED`, `VALIDATING`, `PARSING`, `NORMALIZING`, `COMPLETED`, `PARTIAL_WITH_ERRORS`, `FAILED`) with malformed-row counters and quarantined error previews.
- **ING-05:** Never execute uploaded files. Treat all parsed log/telemetry strings (DNS queries, HTTP URIs, User-Agents) as untrusted input.

### Module B: Feature Engineering & Episode Context (`FEA`)
- **FEA-01:** Normalize heterogeneous inputs into versioned, validated schemas via the shared `cybersentinel_core` package:
  - `cnes_v1_minimal` (verified cross-source intersection).
  - `cnes_v1_unidir` (unidirectional flow subset; no backward counters).
  - `cnes_v1_rich_pcap` (extended packet/IAT/TCP-flag features present only when raw packet/CICFlowMeter telemetry exists).
- **FEA-02:** **Never silently zero-fill unavailable features.** Preserve explicit missingness flags and track feature provenance per source format.
- **FEA-03:** Store bulk normalized flow features exclusively in atomic **Apache Parquet** partitions queried by **DuckDB**. Store only flagged/episode-referenced/sampled records in PostgreSQL `flagged_events`.
- **FEA-04:** Privacy minimization: avoid storing raw packet payloads in operational databases.

### Module C: AI Detection Engine & Episode Correlation (`DET`)
- **DET-01:** Baseline-first CPU-only models:
  - **Supervised Classification:** Calibrated Logistic Regression, Random Forest, XGBoost.
  - **Unsupervised Anomaly Detection:** Isolation Forest trained on verified benign baselines only.
- **DET-02:** Apply held-out calibration (Platt/Isotonic) and OOD abstention checks before emitting `calibrated_confidence`.
- **DET-03:** **Host-Window Episode Correlation:** Group raw flow detections into `(entity_ip, window, attack_family)` episodes before creating analyst `alerts`. Apply configurable per-hour alert budgets and institutional allowlists to curb false-positive fatigue.
- **DET-04:** Log reproducible metrics (Precision, Recall, Macro-F1, FPR, Confusion Matrix, ROC-AUC, PR-AUC, ECE, p50/p95 CPU latency, throughput) in local JSON/Parquet manifests synced to PostgreSQL `model_evaluations`.

### Module D: Short-Horizon Behavioral Escalation (`ESC`)
- **ESC-01:** Compute strictly causal (`[t - W, t]`) sliding-window entity states (`1m`, `5m`, `15m`, `60m`).
- **ESC-02:** Implement an interpretable **Markov transition / calibrated logistic hazard baseline** estimating conditional likelihood of near-term escalation (e.g., scanning → service targeting) over `15m`/`30m`/`60m` horizons.
- **ESC-03:** Output structured `PROBABILISTIC_FORECAST` records containing: `horizon_minutes`, `current_stage`, `next_stage_candidate`, `probability`, `uncertainty_lower`, `uncertainty_upper`, `supporting_episode_ids`, `model_version`, and explicit `known_limitations`.

### Module E: Explainable AI (`XAI`)
- **XAI-01:** Generate deterministic **SHAP** attributions (`TreeExplainer` / `LinearExplainer`) asynchronously with strict per-job timeouts and bounded sample limits.
- **XAI-02:** Report top contributing features, calibrated probability, **missing evidence disclosures** (e.g., `TLS SNI unavailable`, `unidirectional capture`), and direct links to original Zeek/Suricata provenance.
- **XAI-03:** Prohibit LLM-invented or fabricated rationales.

### Module F: Offline Threat Intelligence (`TI`)
- **TI-01:** Bundle compact, offline-accessible **MITRE ATT&CK STIX/JSON** and **Suricata rule metadata** (`< 50 MB` MVP bundle). Full NVD mirror sync is deferred post-MVP.
- **TI-02:** Preserve source attribution, confidence level, and bundle timestamp on every match.
- **TI-03:** Enforce corroboration: a single external indicator match surfaces as `context_only` and must **not** auto-classify traffic as a confirmed compromise.

### Module G: Incident Management & Response (`INC`)
- **INC-01:** Alert triage lifecycle (`new`, `triaging`, `escalated`, `dismissed_fp`, `resolved`) operating at the **episode** level.
- **INC-02:** Incident case management linking alerts, evidence, analyst notes, chronological timeline, severity, confidence, and audit history.
- **INC-03:** Require **explicit human approval** for all response recommendations (`firewall_rule_draft`, `host_isolation_advisory`, `suricata_rule_draft`, `ioc_watchlist`). Zero autonomous blocking.
- **INC-04:** Export incident dossiers as **JSON** and **sanitized printable HTML/Markdown** (escaped against XSS and CSV formula injection).

### Module H: Consolidated Operations UI (`UI`)
- **UI-01:** Five consolidated, fully functional MVP screens (routed cleanly for future expansion):
  1. **Overview and Ingestion Status**
  2. **Detection and Evidence Triage**
  3. **Traffic and Short-Horizon Escalation**
  4. **Incidents and Decisions**
  5. **Models, Threat Intelligence and Audit**
- **UI-02:** Explicit **Empty**, **Loading**, **Error**, and **Offline/Degraded** states with zero fabricated telemetry.
- **UI-03:** Dark professional SOC theme (deep charcoal surfaces; restrained emerald, cyan, and amber accents; accessible contrast; responsive layout).

---

## 5. Non-Functional Requirements

- **Offline Operation:** 100% of core ingestion, detection, escalation scoring, SHAP explanation, MITRE/Suricata lookup, and dossier export execute with zero internet egress.
- **Security:** Short-lived JWT + rotated HttpOnly refresh tokens (with local TLS/dev-cookie guidance), bcrypt/Argon2id hashing, RBAC, rate limiting, `pg_advisory_xact_lock`-serialized hash-chained `audit_logs`, non-root read-only `packet-sandbox` with zero Docker socket access.
- **Hardware Profiles:** Verified current local host is **Windows 10 Pro, 7.91 GB RAM, Intel i3-5005U (2C/4T), no GPU/CUDA, 43.94 GB free SSD**. Docker/ML defaults must run comfortably under the `lean` profile (`<= 2.5 GB` stack RAM) and scale smoothly via the `standard` profile on 16 GB RAM / Windows 11 machines.
