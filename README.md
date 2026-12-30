<div align="center">

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:0f2027,50:2c5364,100:00e5ff&height=220&section=header&text=CyberSentinel%20Edge&fontSize=58&fontColor=ffffff&fontAlignY=36&desc=Offline-first%20%E2%80%A2%20Explainable%20%E2%80%A2%20AI-assisted%20Cyber%20Defence&descAlignY=58&descSize=18" width="100%" alt="CyberSentinel Edge">

<a href="https://github.com/SymbioteX01/CyberSentinel/actions/workflows/ci.yml"><img src="https://github.com/SymbioteX01/CyberSentinel/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
<a href="https://github.com/SymbioteX01/CyberSentinel/actions/workflows/supply-chain.yml"><img src="https://github.com/SymbioteX01/CyberSentinel/actions/workflows/supply-chain.yml/badge.svg" alt="Supply chain"></a>
<a href="https://github.com/SymbioteX01/CyberSentinel/actions/workflows/sandbox-runtime-verification.yml"><img src="https://github.com/SymbioteX01/CyberSentinel/actions/workflows/sandbox-runtime-verification.yml/badge.svg" alt="Sandbox verification"></a>
<img src="https://img.shields.io/badge/Status-2.0_alpha-orange?style=for-the-badge" alt="Status">

<img src="https://img.shields.io/badge/Python_3.12-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.12">
<img src="https://img.shields.io/badge/FastAPI-009688?style=for-the-badge&logo=fastapi&logoColor=white" alt="FastAPI">
<img src="https://img.shields.io/badge/PostgreSQL_16-4169E1?style=for-the-badge&logo=postgresql&logoColor=white" alt="PostgreSQL 16">
<img src="https://img.shields.io/badge/DuckDB-FFF000?style=for-the-badge&logo=duckdb&logoColor=black" alt="DuckDB">
<img src="https://img.shields.io/badge/scikit--learn-F7931E?style=for-the-badge&logo=scikitlearn&logoColor=white" alt="scikit--learn">
<img src="https://img.shields.io/badge/React-20232A?style=for-the-badge&logo=react&logoColor=61DAFB" alt="React">
<img src="https://img.shields.io/badge/TypeScript-3178C6?style=for-the-badge&logo=typescript&logoColor=white" alt="TypeScript">
<img src="https://img.shields.io/badge/Vite-646CFF?style=for-the-badge&logo=vite&logoColor=white" alt="Vite">
<img src="https://img.shields.io/badge/Tailwind_CSS-06B6D4?style=for-the-badge&logo=tailwindcss&logoColor=white" alt="Tailwind CSS">
<img src="https://img.shields.io/badge/Docker-2496ED?style=for-the-badge&logo=docker&logoColor=white" alt="Docker">

[🎯 Overview](#-overview) • [✨ Features](#-features) • [🔄 Pipeline](#-how-it-works) • [🚀 Quick Start](#-quick-start) • [🔐 Security](#-security) • [📚 Docs](#-documentation) • [👤 Author](#-author)

</div>

---

## 🎯 Overview

**CyberSentinel Edge** is a cybersecurity intelligence platform for resource-constrained institutions, SMEs, government offices and isolated environments. It runs on CPU only and is designed for an 8 GB machine.

> `DETECT → ANALYSE → ESCALATE → EXPLAIN → INVESTIGATE → RESPOND`

## ✨ Features

| | Feature | Details |
|:-:|---|---|
| 📥 | **Safe ingestion** | Streaming CSV, Zeek JSON and Suricata `eve.json`, with quarantine and SHA-256 integrity checks |
| 📦 | **Packet sandbox** | PCAP/PCAPNG analysis with Zeek and Suricata in a network-less, read-only container |
| 🤖 | **ML detection** | Logistic Regression, Random Forest and Isolation Forest, with out-of-distribution flags |
| 🔍 | **Explainable AI** | SHAP explanations for supervised model detections |
| 🧩 | **Episode correlation** | Deduplicates related alerts into explainable episodes |
| 📈 | **Escalation forecasting** | Short-horizon behavioural escalation scoring with uncertainty |
| 🧠 | **Offline threat intel** | MITRE ATT&CK STIX and Suricata rule metadata |
| 🚨 | **Incident workflow** | Triage, investigation and reports, with human approval for responses |
| 🧾 | **Access & audit** | Role-based access control and verifiable audit logs |

### 🏷️ Evidence Tiers

Every finding says how much you can trust it.

| Tier | Meaning |
|---|---|
| 🔴 `CONFIRMED_RULE_MATCH` | Deterministic Suricata/Zeek signature match |
| 🟠 `ML_SUSPICIOUS_CLASSIFICATION` | Supervised model prediction, explainable with SHAP |
| 🟡 `ANOMALY_REQUIRES_INVESTIGATION` | Unusual behaviour, never auto-labelled an attack |
| 🔵 `PROBABILISTIC_FORECAST` | Short-horizon escalation estimate with uncertainty |
| ⚪ `OUT_OF_DISTRIBUTION` | Input outside what the model was trained on |

## 🔄 How It Works

```mermaid
flowchart LR
    A[📤 Upload] --> B[🔒 Quarantine] --> C[⚙️ Worker]
    C --> D[✅ Validate and normalise]
    D --> E[(Parquet and DuckDB)]
    E --> F[🤖 Detect] --> G[🔍 Explain] --> H[🚨 Investigate]
    H --> I[🖥️ SOC dashboard]
```

## 📂 Project Structure

```text
CyberSentinel/
├── backend/          FastAPI app, worker, ML, Alembic migrations, tests
├── frontend/         React + TypeScript SOC dashboard
├── packages/         cybersentinel_core shared library
├── network/          Packet sandbox, Zeek and Suricata configs
├── infrastructure/   Docker Compose files
├── scripts/          Verification, benchmark and release tools
├── samples/          Demo Zeek connection log
└── docs/             Design, security and operations documents
```

## 🚀 Quick Start

**You need:** Python 3.12, Node.js 22 and Git. Commands are for Bash (Linux, macOS or Git Bash on Windows).

```bash
git clone https://github.com/SymbioteX01/CyberSentinel.git
cd CyberSentinel
```

**1️⃣ Backend** (uses a local SQLite database for development)

```bash
python -m venv .venv
source .venv/bin/activate        # Git Bash: source .venv/Scripts/activate
pip install -e ./packages/cybersentinel_core
pip install -r backend/requirements.txt

cd backend
mkdir -p data
export COOKIE_SECURE=false       # local http only
alembic upgrade head
uvicorn app.main:app --reload
```

API docs: `http://localhost:8000/api/docs`

**2️⃣ Worker** (second terminal, from `backend/` with the virtual environment active)

```bash
python -m app.worker
```

**3️⃣ Frontend** (third terminal, from the project root)

```bash
cd frontend
npm ci
npm run dev
```

Dashboard: `http://localhost:5173`

> ℹ️ There is no public sign-up or bundled admin seed script, so the first user has to be added to the database manually.

<details>
<summary><b>🐘 Use PostgreSQL 16 with Docker</b></summary>
<br>

Copy the environment file, replace every `CHANGE_ME` value, then start the database:

```bash
cp .env.example .env
docker compose --env-file .env -f infrastructure/docker/docker-compose.yml up -d postgres
```

</details>

<details>
<summary><b>🧪 Run the tests</b></summary>
<br>

From the project root:

```bash
pip install pytest ruff
pytest packages/cybersentinel_core/tests -v
PYTHONPATH=backend pytest backend/tests -v
cd frontend && npm run typecheck && npm test -- --run
```

</details>

## 🔐 Security

- 🚫 The packet sandbox has no network, no Docker socket and no Linux capabilities
- 👤 It runs as a non-root user on a read-only filesystem
- 🔑 Argon2id password hashing and short-lived access tokens
- ✋ All response recommendations need explicit human approval
- ⚠️ Never commit `.env`, credentials, raw captures or sensitive logs
- 🧪 Test only in authorised, isolated lab environments

## 📌 Project Status

This is an **alpha** release. Public benchmark datasets are not bundled, so full model benchmark results are still pending. Absence of an alert does **not** prove traffic is safe.

## 📚 Documentation

| | Document |
|:-:|---|
| 📋 | [Product Requirements](docs/PRODUCT_REQUIREMENTS.md) |
| 🏗️ | [System Architecture](docs/SYSTEM_ARCHITECTURE.md) |
| 🗄️ | [Database Design](docs/DATABASE_DESIGN.md) |
| 🛡️ | [Security Threat Model](docs/SECURITY_THREAT_MODEL.md) |
| 🧪 | [ML Evaluation Strategy](docs/ML_EVALUATION_STRATEGY.md) |
| 📚 | [Dataset Research](docs/DATASET_RESEARCH.md) |
| 🗺️ | [Development Roadmap](docs/DEVELOPMENT_ROADMAP.md) |
| 🎯 | [SIH Problem Mapping](docs/SIH_PROBLEM_MAPPING.md) |
| 🧠 | [Threat Intelligence](docs/MILESTONE_F_THREAT_INTEL.md) |
| 📦 | [Offline Installation](docs/deployment/OFFLINE_INSTALLATION.md) |
| 🚢 | [Deployment Architecture](docs/deployment/DEPLOYMENT_ARCHITECTURE.md) |
| 📟 | [Operations Runbook](docs/deployment/OPERATIONS_RUNBOOK.md) |

## 👤 Author

<div align="center">

**Ayush Amol Navale**

<a href="https://github.com/SymbioteX01"><img src="https://img.shields.io/badge/GitHub-181717?style=for-the-badge&logo=github&logoColor=white" alt="GitHub"></a>
<a href="https://symbiotex01.github.io/ayushverse_part-2/"><img src="https://img.shields.io/badge/Portfolio-ff2e63?style=for-the-badge&logo=githubpages&logoColor=white" alt="Portfolio"></a>
<a href="mailto:ayushnavale210@gmail.com"><img src="https://img.shields.io/badge/Email-EA4335?style=for-the-badge&logo=gmail&logoColor=white" alt="Email"></a>

⭐ **Star this repository if you find it useful** ⭐

[⬆️ Back to top](#-overview)

</div>
