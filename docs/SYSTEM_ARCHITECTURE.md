# CyberSentinel Edge — System Architecture (v2.0)

**Document Version:** v2.0 (Lean, Secure, Edge-First Architecture)  
**Last Updated:** 2026-12-22

---

## 1. Architectural Overview

CyberSentinel Edge v2.0 eliminates unnecessary infrastructure (PyTorch, DVC, MLflow server, PyShark/Scapy, ReportLab, Redis, PostgreSQL partitioning) and corrects two v1.0 flaws: (1) container-spawning via `docker.sock` is replaced by a **static sibling `packet-sandbox` container**, and (2) dual-write split-brain between PostgreSQL and Parquet is eliminated by making **Apache Parquet + DuckDB** the single bulk flow store and **PostgreSQL 16** the transactional system of record.

```text
┌─────────────────────────────────────────────────────────────────────────┐
│             Browser (Analyst / Admin / Auditor — 5 MVP Views)           │
│         React + TypeScript + Vite + Tailwind + TanStack Query + Zod     │
└────────────────────────────────────┬────────────────────────────────────┘
                                     │ HTTPS / localhost REST
                                     ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                  FastAPI Control Plane (backend-api)                    │
│  Auth/RBAC │ Upload Quarantine │ Episode Triage │ Cases │ Dossier Export│
└──────┬─────────────────────────────┬──────────────────────────┬─────────┘
       │                             │                          │
       ▼                             ▼                          ▼
┌───────────────────┐   ┌──────────────────────────┐   ┌──────────────────┐
│ PostgreSQL 16     │   │ Python Worker (worker)   │   │ Local Store      │
│ - Standard PK/FK  │   │ - PG SKIP LOCKED queue   │   │ - quarantine/    │
│ - NO partitions   │   │ - CSV/Zeek/EVE streaming │   │ - parquet/events/│
│ - Advisory-locked │   │ - cybersentinel_core     │   │   (DuckDB query) │
│   audit_logs      │   │ - Calibrated XGB/RF/LR/IF│   │ - models/ (SHA)  │
│ - flagged_events  │   │ - OOD + Async SHAP       │   │ - intel/ (MITRE) │
│ - episodes/alerts │   │ - Episode correlator     │   │ - runs/ (JSON)   │
└───────────────────┘   │ - Markov hazard scorer   │   └──────────────────┘
                        └────────────┬─────────────┘
                                     │ Shared spool volumes (NO docker.sock!)
                                     ▼
                        ┌──────────────────────────┐
                        │ Packet Sandbox           │
                        │ (Static sibling service, │
                        │  --profile sandbox,      │
                        │  network_mode: none,     │
                        │  read_only: true,        │
                        │  cap_drop: ALL,          │
                        │  non-root, Zeek+Suricata)│
                        └──────────────────────────┘
```

---

## 2. Verified Hardware Profiles & Resource Budgets

### Actual Audited Local Machine (Verified 2026-12-22)
- **OS:** Microsoft Windows 10 Pro (`10.0.19045`, Build `19045`)
- **CPU:** Intel Core i3-5005U @ 2.00 GHz (2 physical cores / 4 logical processors)
- **RAM:** `7.91 GB` (`2 × 4 GB` DDR3 @ 1600 MHz; ~`1.09 GB` free at audit time)
- **GPU:** Intel HD Graphics 5500 (integrated; **NO NVIDIA GPU, NO CUDA**)
- **Disk:** `C:` `237.83 GB` total, `43.94 GB` free
- **WSL2 `.wslconfig`:** Not present

### Intended Target Workstation (Unverified Until Present)
- Reported baseline: Windows 11, 16 GB RAM, 512 GB SSD, optional NVIDIA GPU.
- **Policy:** Never assume GPU/CUDA availability inside containers until verified via `nvidia-smi` and NVIDIA Container Toolkit. All MVP training and inference are **CPU-only**.

### Docker Compose & Runtime Resource Profiles

| Service / Parameter | `lean` Profile (Current 8 GB Host) | `standard` Profile (16 GB Host) |
| :--- | :--- | :--- |
| `postgres` memory limit | `256M` | `512M` |
| `backend-api` memory limit | `384M` | `768M` |
| `worker` memory limit | `768M` | `2048M` |
| `packet-sandbox` (on-demand `--profile sandbox`) | `768M` (run sequentially, not with training) | `1536M` |
| DuckDB `memory_limit` | `512MB` | `1GB` |
| ML `n_jobs` | `2` | `4` |
| Recommended `.wslconfig` | `memory=3GB`, `swap=2GB` | `memory=6GB`, `swap=2GB` |

---

## 3. Safe Packet Sandbox Design (`network/`)

- **Static Sibling Container:** `packet-sandbox` runs as an explicitly invoked, non-privileged sibling service (`--profile sandbox`). Neither `backend-api` nor `worker` mounts `/var/run/docker.sock`.
- **Hardening Controls:**
  - `network_mode: none` (zero inbound or outbound network access).
  - `read_only: true` root filesystem.
  - `cap_drop: [ALL]`, `security_opt: [no-new-privileges:true]`.
  - Non-root UID/GID (`10001:10001`).
  - `pids_limit: 128`, strict `mem_limit` and `cpus` limits.
  - **Input/Output Separation:**
    - `/spool/in` mounted **read-only (`:ro`)** with `noexec,nosuid,nodev` — receives UUID-named `.pcap`/`.pcapng` files from `worker`.
    - `/spool/out` mounted **read-write (`:rw`)** on a separate tmpfs/volume with `noexec,nosuid,nodev` — receives Zeek (`conn.log`, `dns.log`, `ssl.log`, `http.log`, `notice.log`) and Suricata (`eve.json`) outputs only.
    - `/tmp` mounted as size-bounded `tmpfs` (e.g., `size=128M,noexec,nosuid`).
  - **Parser Timeouts:** Every Zeek and Suricata CLI invocation runs under `timeout --kill-after=10s 120s` (configurable). Output directory size capped before ingestion.
- **Dissectors Retained:** **Zeek** (protocol/flow telemetry) + **Suricata** (deterministic IDS signatures). **PyShark and Scapy are excluded** from the production ingestion pipeline.

---

## 4. Two-Tier Canonical Feature Contract (`cybersentinel_core`)

To eliminate cross-dataset silent-zero corruption identified in the v1.0 review, feature extraction lives in a single installable shared package (`packages/cybersentinel_core` or `ml/preprocessing/cnes/`) imported identically by both training scripts and the `worker` service.

### 4.1 Schema Layers & Verified Cross-Dataset Compatibility

| Schema Profile | Feature Set | Data Sources Guaranteed | Missingness Rule |
| :--- | :--- | :--- | :--- |
| **`cnes_v1_minimal`** (14 features) | `duration_ms`, `fwd_pkts`, `bwd_pkts`, `fwd_bytes`, `bwd_bytes`, `pkt_rate`, `byte_rate`, `fwd_mean_pkt_len`, `bwd_mean_pkt_len`, `fwd_bwd_pkt_ratio`, `fwd_bwd_byte_ratio`, `protocol`, `conn_state_group`, `is_unidirectional` | Zeek `conn.log`, Suricata `flow`, `TON_IoT`, `UNSW-NB15`, cleaned `CICIDS2017` | Every feature must be verified against actual dataset headers before freezing schema v1. Missing optional fields are marked `NaN`/missingness flag—**never silently zero-filled**. |
| **`cnes_v1_unidir`** (9 features) | `duration_ms`, `fwd_pkts`, `fwd_bytes`, `pkt_rate`, `byte_rate`, `fwd_mean_pkt_len`, `protocol`, `fwd_conn_state_group`, `is_unidirectional` (`= 1`) | All above sources when reverse direction is absent or masked | Explicitly omits backward-flow fields so models cannot confuse absent return paths with zero-byte anomalies. |
| **`cnes_v1_rich_pcap`** (extended) | Adds `iat_mean_ms`, `iat_std_ms`, `iat_max_ms`, `fwd_pkt_len_std`, `bwd_pkt_len_std`, `syn_flag_ratio`, `ack_flag_ratio`, `rst_flag_ratio`, `fin_flag_ratio`, `psh_flag_ratio` | **ONLY** raw PCAPs (custom Zeek script/flow extractor) or CICFlowMeter CSVs (`CICIDS2017`) | **Never evaluated on `TON_IoT`/`UNSW-NB15` CSVs without explicit missingness gating.** Refuses to score inputs lacking required packet-level fields. |

### 4.2 Explicitly Excluded from Baseline ML Features (Anti-Leakage)
- `src_ip`, `dst_ip`, `Flow ID`, raw timestamps (`stime`/`ltime`), ephemeral `src_port`.
- Testbed infrastructure shortcuts such as raw `sttl`/`dttl` and static lab destination ports (tracked as metadata/context only, never blindly fed into cross-dataset classifiers).

### 4.3 Extraction-Tool Drift Disclosure
CICFlowMeter, Argus, and Zeek apply different TCP termination rules and active/idle flow timeouts. Every dataset manifest and model card records the exact `extractor_tool` (`zeek`, `argus`, `cicflowmeter`) and documents distribution-shift caveats.

---

## 5. Hybrid Data & Query Architecture (No Dual-Write Split-Brain)

1. **Atomic Parquet Write First:** `worker` streams input rows in `100k`-row chunks (`float32`/`int32` downcasting), writes Parquet partitions to a temporary staging directory, computes SHA-256, and atomically renames into `data/parquet/events/<ingestion_id>/`.
2. **DuckDB On-Demand Analytics:** `backend-api` queries Parquet partitions via DuckDB (`memory_limit` bounded by profile, read-only) for Traffic Explorer pagination, aggregations, and feature distribution audits.
3. **PostgreSQL 16 Operational Record:** Only job provenance, **flagged/episode-referenced/sampled flows** (`flagged_events`), detections, episodes, alerts, incidents, threat intelligence, models, and security audit logs enter PostgreSQL.

---

## 6. Detection, Episode Correlation & Epistemic Pipeline

1. **Deterministic Signature Gate:** Suricata `eve.json` alerts → `CONFIRMED_RULE_MATCH` (preserving SID, message, timestamp).
2. **Feature Profile Selection & Missingness Audit:** Auto-select `cnes_v1_unidir` when `is_unidirectional == 1`; select `cnes_v1_rich_pcap` *only* when all required packet-level columns are genuinely present; otherwise use `cnes_v1_minimal`.
3. **OOD Gate:** Check feature range bounds + Isolation Forest / reference quantile distance against training support. If exceeded → emit `OUT_OF_DISTRIBUTION` (reject or mark uncertain; suppress high-confidence classification).
4. **Calibrated Detection Models:**
   - Supervised classifier (Logistic Regression / Random Forest / XGBoost JSON artifact) → `ML_SUSPICIOUS_CLASSIFICATION` with calibrated probability.
   - Unsupervised Isolation Forest (benign-only baseline) → `ANOMALY_REQUIRES_INVESTIGATION` (never labeled a confirmed attack).
5. **Deterministic Episode Correlation & Alert Deduplication (D3 Implemented):**
   - `backend/app/ml/correlation.py` (`d3_corr_v1`) consumes bounded batches (`<= 500` rows, excluding `ood_abstained`/`rejected_incompatible`) of uncorrelated `Detection` rows and groups them via SHA-256 `correlation_key` over `(owner_id, src_ip, dst_ip, protocol, dst_port_or_wildcard, category_key)` within configurable `window_seconds` and `max_gap_seconds`.
   - Deduplicates multi-model predictions on the same `FlaggedEvent` (`is_duplicate_event=True`, incrementing `detection_count`/`duplicate_event_count` without inflating `flow_count`).
   - Enforces lifecycle `open -> active -> quiescent -> closed` (auto-reopen from `quiescent -> active`; admin-only `closed -> open` with mandatory reason), keeps `max_detection_confidence`, `correlation_strength`, `severity`, and `incident_confirmed` strictly separate, and exposes authenticated `/api/v1/episodes/*` APIs (`POST /correlate`, `GET`, `GET /{id}`, `GET /{id}/detections`, `GET /{id}/timeline`, `POST /{id}/status`, `POST /{id}/promote-incident`).
   - **False-Merge & False-Split Disclosure:** Missing IPs (`0.0.0.0` sentinel) isolate per event (`missing_src:<event_id>`); protocol/endpoint/tenant mismatches never merge; slow attacks spaced beyond `max_gap_seconds` or `window_seconds`, or rotating ephemeral destination ports under `match_dst_port=True`, split across episodes. No Redis/Kafka/autonomous containment is added; institutional allowlists/alert-budget throttling remain future hardening.
6. **Asynchronous Bounded SHAP:** Runs `TreeExplainer`/`LinearExplainer` on flagged episodes / top-$K$ representative flows only, with strict timeout and **Missing Evidence Disclosure**.
7. **Short-Horizon Behavioral Escalation:** Causal (`[t - W, t]`) sliding-window Markov / logistic hazard baseline emits `PROBABILISTIC_FORECAST` escalation scores (`15m`/`30m`/`60m`) with uncertainty intervals and `known_limitations`.
8. **Offline Threat Intelligence Enrichment:** Correlates SIDs, tactics, and observed behavior with local MITRE ATT&CK STIX & Suricata rule metadata (`corroborated` vs `context_only`).

---

## 7. Consolidated 5-Screen Frontend Architecture

| # | MVP Screen | Consolidated Responsibilities | Extensibility Hook |
| :--- | :--- | :--- | :--- |
| **1** | **Overview and Ingestion Status** | System health, active profile, file upload dropzone, job status & provenance, episode summary counts | Dedicated `/ingestion` sub-route later |
| **2** | **Detection and Evidence Triage** | Episode alert queue, evidence-tier filter, inline SHAP attribution drawer, missing-evidence warnings, raw Zeek/Suricata record | Dedicated `/alerts/:id` & `/evidence` views later |
| **3** | **Traffic and Short-Horizon Escalation** | DuckDB-backed Parquet flow explorer, entity window metrics, Markov escalation scores with uncertainty bounds | Dedicated `/traffic` & `/forecasts` views later |
| **4** | **Incidents and Decisions** | Case creation, linked episodes, analyst notes, human-approval response gate, JSON & sanitized HTML/Markdown dossier export | Future report templates / team workflows |
| **5** | **Models, Threat Intelligence and Audit** | Model cards & `model_evaluations` metrics, OOD drift summary, offline MITRE/Suricata lookup, hash-chained `audit_logs` | Separate `/models`, `/datasets`, `/settings` later |

---

## 8. Monorepo Layout (v2.0)

```text
CyberSentinel/
├── .github/                   # CI: Ruff, Pytest, Vitest, Semgrep, Gitleaks, Trivy
├── packages/
│   └── cybersentinel_core/    # Shared versioned CNES v1 feature contracts & sanitizers
├── backend/
│   ├── alembic/               # Standard SQLAlchemy/Alembic migrations (no partitions)
│   ├── app/
│   │   ├── api/               # FastAPI /api/v1 routers (Auth, Ingestion, Analytics, Incidents, Detections, Explanations, Episodes, Models)
│   │   ├── core/              # Config, security, rate-limit, advisory-locked audit logger, DuckDB helper
│   │   ├── ml/                # D1/D2/D3 dataset prep, splitting, CPU training, cs_ml_json_v1 runtime, inference, SHAP & correlation
│   │   ├── models/            # SQLAlchemy 2.0 ORM models (22 normalized tables; Alembic 0001..0008)
│   │   ├── schemas/           # Pydantic v2 DTOs
│   │   ├── worker/            # PG SKIP LOCKED async job consumer & packet-sandbox spool client
│   │   └── services/          # Normalizer, Parquet writer, DuckDB analytics, audit, response actions (D4 future)
│   └── tests/
├── frontend/
│   ├── src/                   # React + TS + Tailwind + TanStack Query + Zod (5 MVP views)
│   └── tests/                 # Vitest + Playwright
├── ml/
│   ├── datasets/              # SHA-256 manifests & prepared artifacts (.gitignored raw/prepared outputs)
│   └── models/                # SHA-256-verified cs_ml_json_v1 artifacts + model cards (non-executable JSON; binaries .gitignored)
├── network/
│   ├── zeek/                  # Zeek offline policy scripts
│   ├── suricata/              # Suricata offline config & local rule bundle
│   └── sandbox/               # Non-root, read-only, network_mode:none entrypoint & timeout wrapper
├── infrastructure/
│   ├── docker/                # Dockerfiles & Compose profiles (lean, standard, sandbox)
│   └── scripts/               # Hardware check, DB seed, offline bundle builder
├── docs/                      # 8 v2.0 foundation documents
├── .env.example
├── .gitignore
└── README.md
```
