# CyberSentinel Edge — G2 Crash Recovery & Backup/Restore Runbook

## 1. Crash-Recovery Paths (Implemented)
| Scenario | Recovery Mechanism |
| :--- | :--- |
| Crash before / during parsing | Lease expires; `recover_expired_leases()` requeues with `attempt_count < max_attempts` or transitions to `FAILED`. |
| Stale worker wakes up after lease expiry | `_get_owned_job()` rejects expired leases AND mismatched `expected_attempt` fencing tokens (`JobOwnershipError`). |
| Concurrent recovery sweeps | PostgreSQL uses `SELECT ... FOR UPDATE SKIP LOCKED` inside `recover_expired_leases()`. |
| Missing/invalid Parquet checksum on completion | `complete_job()` validates 64-hex `parquet_sha256` and non-empty `parquet_uri` before setting `COMPLETED`. |
| Crash after rename / corrupt artifact | `reconcile_job_artifact()` verifies published Parquet exists inside `data_dir` and matches DB `parquet_sha256` without deleting evidence. |

## 2. Logical Backup & Restore (PostgreSQL 16)
- **What `pg_dump` includes:** All 32 transactional tables (`users`, `audit_logs`, `ingestion_jobs`, `detections`, `incidents`, `escalation_forecasts`, `threat_intel_packages`, etc.).
- **What `pg_dump` does NOT include (must be backed up alongside DB snapshot):**
  - `data/quarantine/` (uploaded raw captures)
  - `data/parquet/` (published Parquet datasets)
  - `ml/models/` (JSON + SHA-256 model artifacts)
  - Offline threat intelligence source bundles
- **Backup command (disposable/operator environment):**
  ```bash
  pg_dump --format=custom --no-owner --file=cybersentinel_$(date -u +%Y%m%dT%H%M%SZ).dump "$DATABASE_MIGRATOR_URL"
  sha256sum cybersentinel_*.dump > cybersentinel.dump.sha256
  ```
- **Restore & verify:**
  ```bash
  sha256sum -c cybersentinel.dump.sha256
  pg_restore --clean --if-exists --no-owner --dbname="$DATABASE_MIGRATOR_URL" cybersentinel_*.dump
  alembic current
  ```
- After restore, run `reconcile_job_artifact()` across `COMPLETED` jobs and `verify_audit_chain()` before reopening analyst traffic.
