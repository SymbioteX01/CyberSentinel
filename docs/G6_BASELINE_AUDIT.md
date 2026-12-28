# CyberSentinel Edge — G6 Phase 0 Baseline Audit

**Audit Date:** 2026-12-28  
**Repository:** `C:\Users\Admin\Desktop\CyberSentinel`  
**Audit Type:** Read-only pre-flight baseline audit (no application code modified)

## 1. Verified Repository Baseline
- **Current local branch:** `feat/g5-supply-chain-release-integrity` @ `b5fd294e8b8f140c8495229eb5aa2265f87a059e` (clean working tree)
- **`origin/main`:** `48005e886f2ff440657483e3d2f65a62d8b14192` — **PR #26 (G5) `MERGED`** with `5/5` green checks (`Gitleaks`, `Semgrep`, `Python Lint & Tests`, `Frontend Lint/Typecheck/Tests`, `Supply Chain & SBOM Verification`)
- **Merged milestone chain on `origin/main`:**
  - G1 (PR #22): `816d7a8d578b1763a1d84273971cae787a531f2d`
  - G2 (PR #23): `2ec66245bf6ea2489727d75b852163fe3433fb5e`
  - G3 (PR #24): `0d58c4426260b558d104bdc01b0aa67872874bf5`
  - G4 (PR #25): `e6f233a222bf905b5fabb11a470a89d7d0a77462`
  - G5 (PR #26): `48005e886f2ff440657483e3d2f65a62d8b14192`
- **Database migrations:** 13 Alembic revisions (`0001_initial_schema.py` through `0013_threat_intel_packages_f.py`) covering 32 transactional tables.
- **API routers (12):** `auth`, `ingestion`, `analytics`, `incidents`, `detections`, `explanations`, `episodes`, `models`, `temporal`, `forecasts`, `threat_intel`, plus system health/readiness (`/api/v1/health`, `/api/v1/health/live`, `/api/v1/health/ready`).
- **Frontend screens (5 lazy-loaded):** `OverviewPage`, `TriagePage`, `EscalationPage`, `IncidentsPage`, `ModelsIntelAuditPage`.
- **Test suite inventory:** 25 backend test files + 1 core test file (`142/142` pytest passed on G5) + 3 frontend Vitest files (`11/11` passed on G4).
- **CI workflows (7):** `ci.yml`, `backend-pg16-e2e.yml`, `sandbox-runtime-verification.yml`, `e2e-spool-bridge.yml`, `deployment-validation.yml`, `supply-chain.yml`, `release.yml`.

## 2. Existing Capabilities vs. Missing Evidence

| G6 Dimension | Current Status | Key Evidence | Gaps / Missing Evidence |
| :--- | :--- | :--- | :--- |
| **A. Security Readiness** | Partial PASS | G1 ASGI body-size/rate limits, fail-closed prod config, `verify_audit_chain()`, `network_mode: none` sandbox | Shared writable `/spool/out` volume across jobs (UID `10001`); `CS_OFFLINE_MODE` is declarative only; no live pentest |
| **B. Installation & Deployment** | Partial PASS | Lean/Standard/Offline Compose profiles, `deployment-validation.yml` CI passed, `scripts/offline_bundle.py` | No physical air-gapped install test; base images use mutable tags; no publisher signing on offline bundles |
| **C. Database & Worker Reliability** | Strong (CI) | `backend-pg16-e2e.yml` & `e2e-spool-bridge.yml` passed on PG16; `recover_expired_leases()`, `reconcile_job_artifact()` | Need explicit G6 verification report tying crash/retry/tenant-boundary tests together |
| **D. End-to-End SOC Workflows** | Partial PASS | 5 connected screens, Zod validation, offline/empty states, human approval policy | No live browser E2E against a running Compose stack yet |
| **E. Backup & Disaster Recovery** | **NOT VERIFIED** | `docs/G2_BACKUP_AND_RECOVERY.md` documents commands | **No automated CI backup→restore→audit-chain→artifact-reconcile test executed yet** |
| **F. Performance & Resources** | Partial PASS | Synthetic G3 benchmark (`2,000` Zeek rows), `-38.8%` frontend bundle split, DuckDB `512MB` spill cap | Synthetic only; no PG16 `EXPLAIN ANALYZE` or container cgroup RSS measurements |
| **G. Pilot Governance** | **MISSING** | Technical docs only | No `G6_PILOT_OPERATIONS_RUNBOOK.md` or `G6_PILOT_SECURITY_AND_DATA_HANDLING.md` yet |

## 3. Security Findings (Prioritised)
- **Medium — Shared writable sandbox output spool (`cs_spool_out`):** A compromised parser running as UID `10001` inside `packet-sandbox` could potentially tamper with other jobs' output files inside `/spool/out` before the worker consumes them. Output validation and hardlink/symlink checks constrain the worker's ingestion path, but **do not** provide per-job OS-level isolation between sandbox jobs.
- **Medium — Declarative `CS_OFFLINE_MODE`:** Exposed via `/api/v1/health` and `/api/v1/health/ready`, not enforced at the Python socket layer. Network isolation relies on Compose `cs_internal` (`internal: true`) and sandbox `network_mode: none`.
- **Medium — Mutable base image tags & unpinned Python lockfile:** `postgres:16-alpine`, `python:3.12-slim`, and `debian:bookworm-slim` are tag-pinned, not `sha256:` digest-pinned. `backend/requirements.txt` uses version ranges rather than a hash-pinned compiled lockfile.
- **Medium — Untested release attestation & unsigned offline bundles:** `release.yml` has not yet been executed on a SemVer tag. `cybersentinel_offline_bundle_v1` verifies SHA-256 integrity only, not cryptographic publisher authenticity.
- **Low — Storage readiness scope:** `_check_storage()` in `backend/app/services/readiness.py` checks directory existence and `is_dir()`, not writability.

## 4. Reliability Findings
- Lease expiry, `expected_attempt` fencing, `SKIP LOCKED` claiming, and `reconcile_job_artifact()` are implemented and tested (unit + PG16 CI).
- **Primary missing reliability evidence:** Automated end-to-end **backup → restore → `verify_audit_chain()` → `reconcile_job_artifact()`** verification on disposable PostgreSQL 16 in CI.

## 5. Recommended G6 Implementation Priorities
1. **High:** Create a disposable PG16 **backup & restore verification script/CI check** (validating schema, row counts, `verify_audit_chain()`, and artifact checksum reconciliation after restore).
2. **High:** Author the remaining evidence-backed G6 verification reports (`G6_SECURITY_VERIFICATION.md`, `G6_DEPLOYMENT_VERIFICATION.md`, `G6_DATABASE_WORKER_VERIFICATION.md`, `G6_SOC_WORKFLOW_VERIFICATION.md`, `G6_BACKUP_RESTORE_VERIFICATION.md`, `G6_PERFORMANCE_VERIFICATION.md`).
3. **High:** Author pilot governance documents (`G6_PILOT_OPERATIONS_RUNBOOK.md`, `G6_PILOT_SECURITY_AND_DATA_HANDLING.md`) covering written authorisation, named roles, scope, retention, escalation, emergency shutdown, and mandatory human approval.
4. **Medium:** Produce conservative, evidence-based `G6_FINAL_PILOT_READINESS_REPORT.md` (likely **`CONDITIONAL GO`** until live pilot authorisation, physical air-gap test, and automated restore verification are complete).
5. **Low (optional hardening):** Update `docs/DEVELOPMENT_ROADMAP.md` and triage open Dependabot branches separately (do **not** mix blind dependency upgrades into G6 verification).

## 6. Proposed G6 PR Breakdown (Focused, Single Branch or Sequential)
- **PR #27 — `docs(g6):` + `ci(backup):` G6 Pilot Readiness Verification**
  - Commit 1: `ci(ops): add disposable PG16 backup and restore verification workflow` (plus lightweight restore-check script if needed)
  - Commit 2: `docs(g6): add security, deployment, DB/worker, SOC, and performance verification reports`
  - Commit 3: `docs(pilot): add pilot operations runbook and data-handling governance`
  - Commit 4: `docs(g6): add final pilot readiness report and update roadmap`
