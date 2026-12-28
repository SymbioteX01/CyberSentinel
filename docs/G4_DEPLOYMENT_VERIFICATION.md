# CyberSentinel Edge — G4 Deployment Verification Summary

## Scope Completed Locally
- **Compose Profiles:** Base lean (`docker-compose.yml`), standard pilot override (`docker-compose.standard.yml`), and disconnected offline override (`docker-compose.offline.yml` with `pull_policy: never`).
- **Container Hardening:** Added `HEALTHCHECK` to `backend/Dockerfile`, Compose `healthcheck` to `backend-api`, and `stop_grace_period` to `backend-api` (`20s`) and `worker` (`30s`). All G1/G2/G3 invariants preserved (`network_mode: none` sandbox, `cap_drop: [ALL]`, `no-new-privileges`, zero `docker.sock`).
- **Configuration:** Added `CS_OFFLINE_MODE=true` to `Settings` and `.env.example`, preserving all G1 fail-closed production validators.
- **Offline Bundle Integrity Tool:** Added `scripts/offline_bundle.py` (`cybersentinel_offline_bundle_v1`) with strict SHA-256, path-traversal, symlink, and extra-file rejection tests (`backend/tests/test_offline_bundle.py`).
- **Health & Readiness:** Added `backend/app/services/readiness.py`, `GET /api/v1/health/live`, and `GET /api/v1/health/ready` with tests (`backend/tests/test_readiness_health.py`).
- **CI Workflow:** Added `.github/workflows/deployment-validation.yml` to validate all three Compose configurations and smoke-test `offline_bundle.py` on hosted Ubuntu runners.

## Known Limitations & Unverified Locally
- **No local Docker / WSL execution:** Due to the host RAM constraint (`7.91 GB` Windows 10), Docker Compose rendering, container image builds, and live container startups were **not** executed locally. Verification relies on GitHub Actions hosted runners (`.github/workflows/deployment-validation.yml`, `backend-pg16-e2e.yml`, `sandbox-runtime-verification.yml`).
- **No cryptographic bundle signing:** `cybersentinel_offline_bundle_v1` provides SHA-256 integrity checking only — not publisher authenticity signing (GPG / Sigstore).
- **No fully air-gapped physical test:** Disconnected operation is enforced by `pull_policy: never` and `CS_OFFLINE_MODE=true`, not yet certified on a physically air-gapped customer host.
