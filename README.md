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

## Security Notice

- Never commit `.env`, credentials, raw PCAPs, or sensitive logs.
- All response recommendations require explicit human approval.
- Network testing must occur solely in authorized, isolated lab environments.
