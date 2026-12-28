# CyberSentinel Edge — G6.3 Pilot Operations Runbook

## 1. Pre-Start & Daily Checks
1. Verify `.env` uses strong unique secrets and `CS_ENV=production` (never dev defaults).
2. For offline pilots, verify the bundle before loading:
   ```bash
   python scripts/offline_bundle.py verify /path/to/bundle
   ```
3. Check liveness and readiness:
   - `GET /api/v1/health/live` → HTTP `200` (`alive`)
   - `GET /api/v1/health/ready` → HTTP `200` (`ready`; required `database` and `storage` both `ok`)
4. Review failed/stuck ingestion jobs and audit-chain integrity (`verify_audit_chain()`).

## 2. Coordinated Backup Procedure
Back up **both** PostgreSQL and external artifact storage together (PostgreSQL dumps alone do **not** include Parquet/quarantine/model/intel files):
1. Logical DB backup: `pg_dump --format=custom --no-owner` (using PostgreSQL **16.16** client to match server!).
2. Companion archive of `data/quarantine/`, `data/parquet/`, `ml/models/`, and offline threat-intel packages.
3. Record SHA-256 checksums for every archive and store encrypted off-host.
4. Periodically test restore into an isolated database and run `verify_audit_chain()` + `reconcile_job_artifact()`.

See [G2_BACKUP_AND_RECOVERY.md](G2_BACKUP_AND_RECOVERY.md) and [G6_BACKUP_RESTORE_VERIFICATION.md](G6_BACKUP_RESTORE_VERIFICATION.md).

## 3. Emergency Shutdown Procedure
1. Revoke analyst traffic / stop `backend-api` first (`docker compose stop backend-api`).
2. Stop `worker` cleanly (`stop_grace_period: 30s`) so in-flight jobs lease cleanly.
3. Stop `packet-sandbox` (`docker compose stop packet-sandbox`).
4. Leave `postgres` running until final `pg_dump` completes if safe, then stop `postgres`.
5. Preserve all volumes and logs as evidence until Pilot Sponsor authorises restart or disposal.
