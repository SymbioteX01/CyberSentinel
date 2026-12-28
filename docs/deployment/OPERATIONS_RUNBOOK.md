# CyberSentinel Edge — Operations, Health & Upgrade Runbook

## Health & Readiness Endpoints

| Endpoint | Purpose | Failure Behavior |
| :--- | :--- | :--- |
| `GET /api/v1/health/live` | Lightweight process liveness (no DB/disk I/O) | Non-200 / unreachable triggers container restart |
| `GET /api/v1/health/ready` | Dependency readiness (`database`, `storage`, optional `sandbox`, `models`, `threat_intel`) | HTTP `503` if required `database` or `storage` fails; optional empty catalogs return `200` |
| `GET /api/v1/health` | Legacy summary check (backwards compatible) | Returns `status: "degraded"` if DB unavailable |

None of these endpoints expose credentials, DSNs, stack traces, or absolute filesystem paths.

## Backup & Restore

Backup and restore procedures are maintained in [../G2_BACKUP_AND_RECOVERY.md](../G2_BACKUP_AND_RECOVERY.md) (PostgreSQL custom-format logical dump + companion filesystem backup for `data/quarantine/`, `data/parquet/`, `ml/models/`, and offline threat-intel bundles).

## Conservative Upgrade & Rollback Procedure

1. Record the current image tags and `alembic current` revision.
2. Take and checksum-verify a PostgreSQL backup (`pg_dump --format=custom`) and snapshot artifact directories.
3. Verify the new offline bundle with `python scripts/offline_bundle.py verify <bundle_dir>`.
4. Load new images (`docker load`) and apply forward Alembic migrations using `cs_migrator` (`alembic upgrade head`).
5. Restart `backend-api`, `worker`, and (if enabled) `packet-sandbox`.
6. Verify `GET /api/v1/health/ready` returns HTTP `200` with `status: "ready"`.
7. **Rollback rule:** Never run destructive `alembic downgrade` automatically on production data. If a deployment fails, roll back application images when schema-compatible, write a forward fix migration, or restore from the verified pre-upgrade backup.

## Graceful Shutdown

- `backend-api`: `stop_grace_period: 20s`
- `worker`: `stop_grace_period: 30s` (allows in-flight lease completion; interrupted jobs are safely recovered via G2 `recover_expired_leases()`).
