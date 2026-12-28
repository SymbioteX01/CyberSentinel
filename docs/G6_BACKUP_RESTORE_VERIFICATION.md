# CyberSentinel Edge — G6.1 Backup, Restore & Integrity Verification

## 1. Scope & Explicit Distinction
This G6.1 deliverable implements **automated disposable PostgreSQL 16 backup and restore verification**. It explicitly distinguishes:
- **A. Database backup verification:** `pg_dump --format=custom` → `pg_restore --list` → `pg_restore` into a separate empty PostgreSQL 16 database → `alembic current` matches head → `verify_audit_chain()` passes.
- **B. External artifact backup verification:** PostgreSQL dumps do **not** include external files (`data/parquet/`, `data/quarantine/`, `ml/models/`, offline threat-intel bundles). The verifier explicitly proves that omitting external files causes `reconcile_job_artifact()` to report `MISSING_ARTIFACT`, and modifying file bytes causes `SHA256_MISMATCH`.
- **C. Full application disaster recovery:** **NOT** proven solely by a PostgreSQL-only dump test; requires coordinated backup/restore of both PostgreSQL and external artifact volumes plus configuration/secrets recovery (see [G2_BACKUP_AND_RECOVERY.md](G2_BACKUP_AND_RECOVERY.md)).

## 2. Implemented Components
- **`scripts/ci_verify_backup_restore.py`** — Reuses production `write_audit_event()`, `verify_audit_chain()`, and `reconcile_job_artifact()`. Never prints credentials/DSNs, never uses `create_all()` or `alembic stamp` to hide missing migrations.
- **`.github/workflows/pg16-backup-restore.yml`** — Disposable `postgres:16.16-alpine` service container with separate `cs_src` and `cs_restore` databases, `permissions: contents: read`, masked ephemeral credentials, real `alembic upgrade head`, and `alembic current` parity assertion on the restored DB.
- **`backend/tests/test_backup_restore_verification.py`** — Local unit and failure-path tests covering missing/empty backup files, valid audit chain + artifact reconciliation, `MISSING_ARTIFACT`, `SHA256_MISMATCH`, wrong expected audit count, and deliberate audit row tampering.

## 3. Known Limitations
- **Not yet executed live on PostgreSQL 16:** Because this branch has **not** been pushed yet and Docker/WSL are disabled locally, `.github/workflows/pg16-backup-restore.yml` has **not** yet run on GitHub Actions. Do not treat PostgreSQL 16 restore verification as passed until the hosted workflow runs green.
- **Coordinated filesystem snapshot/encryption:** Backup encryption at rest and automated off-host replication of Parquet/quarantine volumes are outside G6.1 scope.
- **Superuser role in CI:** The workflow creates `cs_restore` and restores as `postgres` inside a disposable CI container; production restore procedures must preserve least-privilege `cs_migrator` / `cs_app` role grants and append-only revocations documented in `docs/DATABASE_DESIGN.md`.
