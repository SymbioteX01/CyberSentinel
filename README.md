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

## Security Notice

- Never commit `.env`, credentials, raw PCAPs, or sensitive logs.
- All response recommendations require explicit human approval.
- Network testing must occur solely in authorized, isolated lab environments.
