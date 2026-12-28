# CyberSentinel Edge — G6.2 Database & Worker Verification Report

**Baseline:** `origin/main` @ `6c2ea3a7856149da6535ec3610ffe7c4069032a1` (PR #43 G6.1 merged)  
**Branch:** `feat/g62-technical-verification`

## Evidence Summary Matrix

| Requirement | Implementation | Test / CI Evidence | Classification | Limitation |
| :--- | :--- | :--- | :--- | :--- |
| 13 Alembic migrations (`0001`–`0013`, 32 tables) on PostgreSQL 16 | `backend/alembic/versions/` | `pg16-backup-restore.yml` run `52298253118` (`alembic upgrade head` + `alembic current == heads`) | `VERIFIED_BY_CI` | Production DBs created via `create_all()` require manual schema verification before stamping |
| Least-privilege roles (`cs_migrator`, `cs_app`) & append-only `audit_logs` | `backend/alembic/versions/0001_initial_schema.py`, `.github/workflows/backend-pg16-e2e.yml` | PG16 run `52298253118` (role provisioning + `0001` `REVOKE UPDATE, DELETE`) | `VERIFIED_BY_CI` | Superuser credentials must remain locked down in operations |
| Atomic job claiming (`SKIP LOCKED`), lease expiry, `expected_attempt` fencing | `backend/app/services/job_queue.py` | `test_job_queue.py`, `test_g2_reliability.py`, `e2e-spool-bridge.yml` run `52286756708` | `VERIFIED_BY_CI` | Single-worker local dev; multi-worker contention tested in PG16 CI |
| Crash-after-rename reconciliation & SHA-256 verification | `backend/app/services/job_queue.py` (`reconcile_job_artifact`) | `test_g2_reliability.py`, PG16 run `52298253118` (`VERIFIED`, `MISSING_ARTIFACT`, `SHA256_MISMATCH`) | `VERIFIED_BY_CI` | External files require separate backup (see below) |
| Strict event-time parsing, temporal receipts & deduplication | `backend/app/services/temporal_intelligence.py`, `0009`–`0010` migrations | `test_d35_temporal_intelligence.py`, `test_d35_hardening.py` (`CI` run `52298865151`) | `VERIFIED_BY_CI` | Synthetic/fixture datasets only |
| PG 16.16 backup & restore (`pg_dump --format=custom` → `pg_restore`) | `scripts/ci_verify_backup_restore.py`, `.github/workflows/pg16-backup-restore.yml` | Run `52298253118`: `pg_dump 16.16`, `pg_restore 16.16`, `server_version: 16.16`, `toc_entries: 283`, `status: passed` | `VERIFIED_BY_CI` | Does **not** include external Parquet/quarantine/ML/intel files |
| Audit-chain integrity & tamper detection across restore | `backend/app/services/audit.py` | Run `52298253118`: `audit_chain_valid: true` (3 rows pre/post), `tampered_audit_detected: true` | `VERIFIED_BY_CI` | Negative tamper check runs inside a rolled-back transaction |
| Full coordinated DB + external-volume disaster recovery | `docs/G2_BACKUP_AND_RECOVERY.md` | None (DB-only verified in G6.1) | `NOT_VERIFIED` | Requires coordinated volume snapshot + encryption + off-host replication |

## Worker State Machine (Code-Verified)
`QUARANTINED → QUEUED → VALIDATING → PROCESSING → COMPLETED`  
Terminal states: `REJECTED`, `FAILED`.  
Expired leases transition back to `QUEUED` via `recover_expired_leases()` while `attempt_count < max_attempts`, or to `FAILED` once retries are exhausted. Stale workers presenting an expired lease or mismatched `expected_attempt` are rejected (`JobOwnershipError`).

## Backup Scope Distinction (G6.1)
PostgreSQL backup (`pg_dump --format=custom`) restores **transactional state and provenance only**. Omitting external `data/parquet/` files causes `reconcile_job_artifact()` to report `MISSING_ARTIFACT` (proven in run `52298253118`).
