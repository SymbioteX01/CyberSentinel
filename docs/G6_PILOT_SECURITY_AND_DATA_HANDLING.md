# CyberSentinel Edge — G6.3 Pilot Security & Data Handling

## 1. Data Classification & Minimisation
- Ingest only authorised network telemetry (`zeek_json`, `suricata_eve`, `csv_flows`, or authorised `pcap`/`pcapng` captures).
- Prefer flow/metadata logs over full packet captures whenever possible to minimise sensitive payload exposure.
- Never commit `.env`, database dumps, raw captures, or customer telemetry to Git.

## 2. Retention & Disposal
- Default flagged-event retention target: `RETENTION_DAYS_FLAGGED_EVENTS=30` (adjustable per signed pilot agreement).
- Retain `audit_logs` and incident decision records for the duration of the pilot plus agreed audit window.
- At pilot end, securely archive authorised evidence or purge data volumes (`cs_pgdata`, `cs_quarantine`, `cs_parquet`) per written sponsor direction.

## 3. Secrets, Encryption & Tenant Isolation
- Production startup enforces fail-closed checks (`CS_ENV=production`, strong `JWT_SECRET_KEY >= 32` chars, `COOKIE_SECURE=true`, `CS_DEBUG=false`, explicit CORS origins, PostgreSQL 16 only).
- Enable host-level full-disk encryption (BitLocker / LUKS) for backup media and data volumes (backup file encryption is not built into the platform).
- Maintain strict role separation: `cs_migrator` for DDL only, `cs_app` for runtime DML with `UPDATE`/`DELETE` revoked on `audit_logs` and `incident_notes`.
- Analysts can access only tenant-scoped jobs/detections/incidents; cross-tenant access is rejected at API boundaries.
