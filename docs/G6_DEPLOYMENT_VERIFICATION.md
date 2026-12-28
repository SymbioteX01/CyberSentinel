# CyberSentinel Edge — G6.2 Deployment Verification Report

**Baseline:** `origin/main` @ `6c2ea3a7856149da6535ec3610ffe7c4069032a1` (PR #43 G6.1 merged)  
**Branch:** `feat/g62-technical-verification`  
**Local host note:** Docker Desktop and WSL were **not** started locally (`7.91 GB` RAM Windows 10 host). All container/Compose validations cite GitHub Actions runs only.

## Evidence Summary Matrix

| Requirement | Implementation | Test / CI Evidence | Classification | Limitation |
| :--- | :--- | :--- | :--- | :--- |
| Lean, Standard & Offline Compose config rendering | `infrastructure/docker/docker-compose.yml`, `.standard.yml`, `.offline.yml` | `Deployment & Offline Bundle Validation` run `52286756791` (PR #25) | `VERIFIED_BY_CI` | Config rendering only; not a full multi-service pilot host soak |
| Zero non-comment `docker.sock` mounts | `infrastructure/docker/*.yml` | Run `52286756791` + local GNU `grep 3.0` (`0` hits) | `VERIFIED_BY_CI` | Static pattern check |
| Container `HEALTHCHECK` & graceful shutdown (`stop_grace_period`) | `backend/Dockerfile`, `infrastructure/docker/docker-compose.yml` (`20s` API, `30s` worker) | `docker compose config` run `52286756791` | `VERIFIED_BY_CODE_INSPECTION` | Live Compose restart/drain under load not yet timed |
| Liveness & readiness APIs (`/api/v1/health/live`, `/api/v1/health/ready`) | `backend/app/services/readiness.py`, `backend/app/main.py` | `backend/tests/test_readiness_health.py` (`CI` run `52298865151`) | `VERIFIED_BY_CI` | `_check_storage()` checks `exists()` + `is_dir()`, **not** writability |
| Offline bundle integrity (`cybersentinel_offline_bundle_v1`) | `scripts/offline_bundle.py` | `backend/tests/test_offline_bundle.py`, run `52286756791` | `VERIFIED_BY_CI` | SHA-256 verifies **integrity only**, not cryptographic publisher authenticity |
| Declarative offline mode & image pull block | `backend/app/core/config.py` (`CS_OFFLINE_MODE`), `docker-compose.offline.yml` (`pull_policy: never`) | Code inspection + run `52286756791` | `VERIFIED_BY_CODE_INSPECTION` | `CS_OFFLINE_MODE` does not block outbound Python sockets |
| Internal network isolation (`cs_internal`, `network_mode: none`) | `infrastructure/docker/docker-compose.yml` | `Sandbox Live Runtime Verification` run `52286756790` | `VERIFIED_BY_CI` | Physical air-gapped host installation **not** yet tested |
| Physical air-gapped deployment | `docs/deployment/OFFLINE_INSTALLATION.md` | None | `NOT_VERIFIED` | Requires dedicated disconnected pilot host |
| Full production customer deployment | N/A | None | `NOT_VERIFIED` | Out of scope until pilot authorization |

## Key Findings & Distinctions
- **Offline mode distinction:**
  - *Declarative config flag:* `CS_OFFLINE_MODE=true` is surfaced in health/readiness JSON.
  - *Registry pull prevention:* `pull_policy: never` in `docker-compose.offline.yml`.
  - *Network isolation:* `cs_internal` (`internal: true`) and `packet-sandbox` `network_mode: none`.
  - *Physical air-gap:* **NOT_VERIFIED** — no disconnected physical machine install has been executed yet.
- **Storage readiness limitation:** `_check_storage()` checks existence and directory type rather than writability because `backend-api` runs `read_only: true` with `/data/quarantine:rw` and `/data/parquet:ro`.
