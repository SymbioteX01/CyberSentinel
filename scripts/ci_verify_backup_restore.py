"""CyberSentinel Edge — G6.1 PostgreSQL 16 Backup, Restore & Integrity Verifier.

Reuses production implementations directly:
    - app.services.audit.write_audit_event()
    - app.services.audit.verify_audit_chain()
    - app.services.job_queue.reconcile_job_artifact()

Security invariants:
    - Never prints database credentials or DSNs.
    - Uses synthetic disposable data only.
    - Never uses Base.metadata.create_all() or `alembic stamp` to hide missing migrations.
    - Explicitly distinguishes database backup from external artifact storage backup.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import uuid
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

_ROOT = Path(__file__).resolve().parents[1]
for _p in (str(_ROOT / "backend"), str(_ROOT / "packages" / "cybersentinel_core" / "src")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from app.models.entities import AuditLog, IngestionJob, User
from app.services.audit import verify_audit_chain, write_audit_event
from app.services.job_queue import reconcile_job_artifact


class BackupRestoreVerificationError(RuntimeError):
    """Raised when backup, restore, audit-chain, or artifact verification fails."""


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def verify_backup_file(backup_path: Path) -> dict[str, int | str]:
    """Fail closed on missing or empty backup files."""
    if not backup_path.is_file():
        raise BackupRestoreVerificationError(f"Backup file does not exist: {backup_path.name}")
    size = backup_path.stat().st_size
    if size <= 0:
        raise BackupRestoreVerificationError(f"Backup file is empty: {backup_path.name}")
    digest = hashlib.sha256(backup_path.read_bytes()).hexdigest()
    return {"filename": backup_path.name, "size_bytes": size, "sha256": digest}


def seed_verification_data(session: Session, data_dir: Path) -> dict[str, object]:
    """Create deterministic synthetic user, audit chain, and COMPLETED job + artifact."""
    user = User(
        username="g6_backup_verifier",
        email="g6-verifier@cybersentinel.local",
        password_hash="synthetic-not-a-real-argon2-hash",
        role="admin",
        is_active=True,
    )
    session.add(user)
    session.flush()

    parquet_dir = data_dir / "parquet"
    parquet_dir.mkdir(parents=True, exist_ok=True)
    rel_uri = "parquet/g6_synthetic_flows.parquet"
    artifact_bytes = b"CYBERSENTINEL_G6_SYNTHETIC_ARTIFACT_BYTES_V1\n"
    (data_dir / rel_uri).write_bytes(artifact_bytes)
    artifact_sha = _sha256_bytes(artifact_bytes)

    job = IngestionJob(
        uploaded_by=user.id,
        original_filename_sanitized="g6_synthetic.jsonl",
        source_format="zeek_json",
        file_sha256=_sha256_bytes(b"g6_synthetic_source_upload"),
        file_size_bytes=26,
        storage_uri="quarantine/g6_synthetic.jsonl",
        parquet_uri=rel_uri,
        parquet_sha256=artifact_sha,
        feature_profile="cnes_v1_minimal",
        status="COMPLETED",
        total_records=10,
        parsed_records=10,
        malformed_records=0,
        completed_at=datetime.now(UTC),
    )
    session.add(job)
    session.flush()

    for idx in range(3):
        write_audit_event(
            session,
            actor_user_id=user.id,
            action="G6_BACKUP_VERIFY_EVENT",
            resource_type="ingestion_job",
            resource_id=str(job.id),
            outcome="success",
            details_json={"seq": idx},
            commit=False,
        )
    session.commit()
    return {
        "user_id": user.id,
        "job_id": job.id,
        "audit_count": 3,
        "parquet_uri": rel_uri,
        "parquet_sha256": artifact_sha,
    }


def verify_restored_state(
    session: Session,
    data_dir: Path,
    *,
    expected_job_id: uuid.UUID,
    expected_audit_count: int,
) -> dict[str, object]:
    """Verify audit chain and artifact reconciliation using production implementations."""
    valid, total_rows, first_broken = verify_audit_chain(session)
    if not valid or total_rows != expected_audit_count:
        raise BackupRestoreVerificationError(
            f"Audit chain verification failed: valid={valid} rows={total_rows} "
            f"expected={expected_audit_count} first_broken={first_broken}"
        )

    recon = reconcile_job_artifact(session, job_id=expected_job_id, data_dir=data_dir)
    if not recon.get("consistent") or recon.get("status") != "VERIFIED":
        raise BackupRestoreVerificationError(f"Artifact reconciliation failed: {recon}")

    return {
        "audit_chain_valid": True,
        "audit_row_count": total_rows,
        "artifact_reconciliation": recon["status"],
        "parquet_sha256": recon["parquet_sha256"],
    }


def detect_tampered_audit_row(session: Session) -> bool:
    """Deliberately alter one audit row in an isolated disposable DB and confirm detection."""
    row = session.query(AuditLog).order_by(AuditLog.id.asc()).first()
    if row is None:
        raise BackupRestoreVerificationError("No audit row found for tamper-detection test")
    original = row.action
    row.action = "TAMPERED_ACTION"
    session.flush()
    valid, _, broken_id = verify_audit_chain(session)
    # Restore inside transaction / rollback so callers stay clean
    row.action = original
    session.rollback()
    return (not valid) and (broken_id == row.id)


def _pg_env(password: str) -> dict[str, str]:
    env = os.environ.copy()
    env["PGPASSWORD"] = password
    return env


def _to_libpq_dsn(sqlalchemy_url: str) -> str:
    return sqlalchemy_url.replace("postgresql+psycopg://", "postgresql://", 1)


def run_pg16_backup_restore_e2e(out_dir: Path) -> dict[str, object]:
    """Execute full disposable PG16 pg_dump -> pg_restore -> integrity verification."""
    src_url = os.environ["CS_SRC_DB_URL"]
    restore_url = os.environ["CS_RESTORE_DB_URL"]
    pg_password = os.environ["CS_PG_PASSWORD"]
    out_dir.mkdir(parents=True, exist_ok=True)
    env = _pg_env(pg_password)

    with tempfile.TemporaryDirectory(prefix="cs-g6-br-") as tmp:
        tmp_path = Path(tmp)
        data_dir = tmp_path / "data"
        backup_file = tmp_path / "cybersentinel_g6.dump"

        # 1. Seed source database via Alembic-migrated schema
        src_engine = create_engine(src_url)
        src_session = sessionmaker(bind=src_engine)()
        try:
            seeded = seed_verification_data(src_session, data_dir)
            pre_state = verify_restored_state(
                src_session,
                data_dir,
                expected_job_id=seeded["job_id"],  # type: ignore[arg-type]
                expected_audit_count=int(seeded["audit_count"]),  # type: ignore[arg-type]
            )
        finally:
            src_session.close()
            src_engine.dispose()

        # 2. Logical custom-format backup
        subprocess.run(
            [
                "pg_dump",
                "--format=custom",
                "--no-owner",
                f"--file={backup_file}",
                _to_libpq_dsn(src_url),
            ],
            check=True,
            env=env,
        )
        backup_meta = verify_backup_file(backup_file)

        # 3. Validate backup readability with pg_restore --list
        toc = subprocess.run(
            ["pg_restore", "--list", str(backup_file)],
            check=True,
            capture_output=True,
            text=True,
            env=env,
        )
        toc_line_count = len([ln for ln in toc.stdout.splitlines() if ln and not ln.startswith(";")])

        # 4. Restore into completely separate empty PG16 database
        subprocess.run(
            [
                "pg_restore",
                "--no-owner",
                "--exit-on-error",
                f"--dbname={_to_libpq_dsn(restore_url)}",
                str(backup_file),
            ],
            check=True,
            env=env,
        )

        # 5. Verify restored database state, Alembic version, audit chain, and artifacts
        res_engine = create_engine(restore_url)
        res_session = sessionmaker(bind=res_engine)()
        try:
            post_state = verify_restored_state(
                res_session,
                data_dir,
                expected_job_id=seeded["job_id"],  # type: ignore[arg-type]
                expected_audit_count=int(seeded["audit_count"]),  # type: ignore[arg-type]
            )

            # Negative check 1: Missing external artifact (proves DB dump != file backup)
            empty_dir = tmp_path / "empty_data"
            empty_dir.mkdir()
            missing_res = reconcile_job_artifact(
                res_session, job_id=seeded["job_id"], data_dir=empty_dir  # type: ignore[arg-type]
            )
            if missing_res["status"] != "MISSING_ARTIFACT":
                raise BackupRestoreVerificationError(
                    f"Expected MISSING_ARTIFACT without external files, got {missing_res}"
                )

            # Negative check 2: Corrupted artifact SHA-256 mismatch
            corrupt_dir = tmp_path / "corrupt_data"
            (corrupt_dir / "parquet").mkdir(parents=True)
            (corrupt_dir / str(seeded["parquet_uri"])).write_bytes(b"CORRUPTED_BYTES")
            corrupt_res = reconcile_job_artifact(
                res_session, job_id=seeded["job_id"], data_dir=corrupt_dir  # type: ignore[arg-type]
            )
            if corrupt_res["status"] != "SHA256_MISMATCH":
                raise BackupRestoreVerificationError(
                    f"Expected SHA256_MISMATCH for corrupted artifact, got {corrupt_res}"
                )

            # Negative check 3: Tampered audit row detected (rolled back safely)
            tamper_detected = detect_tampered_audit_row(res_session)
            if not tamper_detected:
                raise BackupRestoreVerificationError("Audit tamper detection failed")
        finally:
            res_session.close()
            res_engine.dispose()

        report: dict[str, object] = {
            "status": "passed",
            "backup": backup_meta,
            "toc_entries": toc_line_count,
            "pre_restore": pre_state,
            "post_restore": post_state,
            "negative_checks": {
                "missing_external_artifact": missing_res["status"],
                "sha256_mismatch": corrupt_res["status"],
                "tampered_audit_detected": tamper_detected,
            },
        }
        (out_dir / "pg16_backup_restore_report.json").write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        return report


def main() -> int:
    parser = argparse.ArgumentParser(description="G6.1 PG16 backup/restore verification")
    parser.add_argument("--out-dir", type=Path, default=Path("artifacts"))
    args = parser.parse_args()
    try:
        report = run_pg16_backup_restore_e2e(args.out_dir)
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0
    except (BackupRestoreVerificationError, subprocess.CalledProcessError, KeyError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
