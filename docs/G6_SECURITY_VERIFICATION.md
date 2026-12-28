# CyberSentinel Edge — G6.2 Security Verification Report

**Baseline:** `origin/main` @ `6c2ea3a7856149da6535ec3610ffe7c4069032a1` (PR #43 G6.1 merged)  
**Branch:** `feat/g62-technical-verification`  
**Scope:** Evidence-based security verification (not a live penetration test).

## Evidence Summary Matrix

| Requirement | Implementation | Test / CI Evidence | Classification | Limitation |
| :--- | :--- | :--- | :--- | :--- |
| Argon2id auth, JWT rotation & reuse detection, lockout | `backend/app/api/auth.py`, `backend/app/core/config.py` | `backend/tests/test_auth_and_audit.py` (`CI` run `52298865151`) | `VERIFIED_BY_CI` | No external IdP / SSO / MFA |
| Fail-closed production config (`JWT_SECRET_KEY`, `CS_DEBUG`, `COOKIE_SECURE`, CORS, no SQLite) | `backend/app/core/config.py` (`_enforce_production_fail_closed`) | `backend/tests/test_g1_security_hardening.py` (`CI` run `52298865151`) | `VERIFIED_BY_CI` | Config-time check; operator must still supply strong secrets |
| RBAC & tenant isolation on APIs | `backend/app/api/deps.py`, `incidents.py`, `detections.py`, `threat_intel.py` | `test_auth_and_audit.py`, `test_incident_management.py`, `test_milestone_f_threat_intel.py` | `VERIFIED_BY_CI` | Global reference catalog (`mitre_attack`) has no tenant column |
| Pure ASGI body-size limit (chunked + Content-Length), rate limit, security headers | `backend/app/core/middleware.py`, `backend/app/main.py` | `backend/tests/test_g1_security_hardening.py` (`CI` run `52298865151`) | `VERIFIED_BY_CI` | Rate limiter is in-memory per API process |
| Secret scanning & SAST | `.gitleaks.toml`, `.github/workflows/ci.yml` | Gitleaks & Semgrep (`CI` run `52298865151`) | `VERIFIED_BY_CI` | Static checks only; not a dynamic pen-test |
| Packet sandbox isolation (`network_mode: none`, UID `10001`, `read_only`, `cap_drop: ALL`, `no-new-privileges`, no `docker.sock`) | `infrastructure/docker/docker-compose.yml`, `network/sandbox/Dockerfile`, `network/sandbox/supervisor.py` | `Sandbox Live Runtime Verification` run `52286756790` (PR #25) | `VERIFIED_BY_CI` | Shared writable `/spool/out` across jobs (see risk below) |
| Hardlink/symlink rejection & output validation | `network/sandbox/supervisor.py`, `backend/app/services/static_spool_bridge.py` | `test_pcap_and_sandbox.py`, `test_g1_security_hardening.py`, run `52286756708` | `VERIFIED_BY_CI` | Constrains worker ingestion, **not** inter-job parser OS isolation |
| Append-only hash-chained audit logs & tamper detection | `backend/app/services/audit.py` (`write_audit_event`, `verify_audit_chain`), migration `0001_initial_schema.py` | `test_auth_and_audit.py`, PG16 run `52298253118` (`audit_chain_valid: true`, `tampered_audit_detected: true`) | `VERIFIED_BY_CI` | DB superuser can still bypass role revocations |
| Supply-chain SBOM & manifest verification | `scripts/release_manifest.py`, `.github/workflows/supply-chain.yml`, `.github/workflows/release.yml` | `test_release_manifest.py`, `Supply Chain & SBOM Verification` run `52288809750` (PR #26) | `VERIFIED_BY_CI` | Python requirements range-pinned; base images tag-pinned; no live tag attestation yet |
| Third-party penetration test / DAST | None | None | `NOT_VERIFIED` | Must be scoped before production exposure |

## Key Security Findings & Residual Risks
- **Medium — Shared writable `/spool/out` (`cs_spool_out`):** Inside `packet-sandbox`, all parser executions run as UID `10001` sharing one writable output volume. Hardlink/symlink checks and SHA-256 manifest validation constrain what the worker accepts, **but do not provide per-job OS-level isolation between parser runs** if a parser is compromised.
- **Medium — Declarative `CS_OFFLINE_MODE`:** Exposed via `/api/v1/health` and `/api/v1/health/ready`, not enforced at the Python socket layer. Network isolation relies on Compose `cs_internal` (`internal: true`) and sandbox `network_mode: none`.
- **Medium — Supply-chain gaps:** `backend/requirements.txt` uses version ranges (no hash-pinned compiled lockfile); container base images (`postgres:16-alpine`, `python:3.12-slim`, `debian:bookworm-slim`) use mutable tags rather than immutable `sha256:` digests; third-party GitHub Actions use major-version tags rather than commit SHAs.
- **Medium — Unexecuted live release attestation:** `.github/workflows/release.yml` has not been executed on a real SemVer tag yet.
