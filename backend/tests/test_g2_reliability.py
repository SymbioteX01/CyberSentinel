"""G2 reliability tests: lease expiry fencing, attempt tokens, and artifact reconciliation."""

from __future__ import annotations

import hashlib
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import app.models  # noqa: F401
from app.core.db import Base
from app.models.entities import IngestionJob, User
from app.services.job_queue import (
    JobOwnershipError,
    claim_next_job,
    complete_job,
    enqueue_job,
    mark_processing,
    reconcile_job_artifact,
    recover_expired_leases,
)


def _sqlite_session(tmp_path: Path):
    engine = create_engine(f"sqlite:///{tmp_path / 'g2.db'}", future=True)
    Base.metadata.create_all(engine)
    return engine, sessionmaker(bind=engine, expire_on_commit=False)


def _seed_job(db) -> IngestionJob:
    u = User(username=f"u_{uuid.uuid4().hex[:6]}", email=f"{uuid.uuid4().hex[:6]}@g2.local", password_hash="x", role="analyst")
    db.add(u)
    db.flush()
    job = IngestionJob(
        uploaded_by=u.id,
        original_filename_sanitized="g2.log",
        source_format="zeek_json",
        file_sha256=uuid.uuid4().hex * 2,
        file_size_bytes=100,
        storage_uri=f"quarantine/{uuid.uuid4()}.bin",
        status="QUARANTINED",
    )
    db.add(job)
    db.commit()
    return job


def test_expired_lease_and_stale_attempt_fencing(tmp_path: Path):
    engine, Session = _sqlite_session(tmp_path)
    with Session() as db:
        job = _seed_job(db)
        enqueue_job(db, job.id, max_attempts=3)
        c1 = claim_next_job(db, worker_id="worker-a", lease_seconds=60)
        assert c1 is not None and c1.attempt_count == 1
        mark_processing(db, c1.id, "worker-a", expected_attempt=1)

        # Simulate lease expiry BEFORE recovery sweep runs -> stale worker MUST be fenced
        c1.lease_expires_at = datetime.now(UTC) - timedelta(seconds=5)
        db.commit()
        with pytest.raises(JobOwnershipError, match="expired"):
            complete_job(
                db,
                c1.id,
                "worker-a",
                parquet_uri="parquet/a.parquet",
                parquet_sha256="a" * 64,
                feature_profile="cnes_v1_minimal",
                total_records=1,
                parsed_records=1,
                malformed_records=0,
                expected_attempt=1,
            )

        # Recovery requeues job; same worker_id restarts and claims attempt #2
        requeued, failed = recover_expired_leases(db)
        assert requeued == 1 and failed == 0
        c2 = claim_next_job(db, worker_id="worker-a", lease_seconds=60)
        assert c2 is not None and c2.attempt_count == 2

        # Old attempt #1 token MUST be rejected even though worker_id string matches!
        with pytest.raises(JobOwnershipError, match="Stale attempt fencing token"):
            complete_job(
                db,
                c2.id,
                "worker-a",
                parquet_uri="parquet/old.parquet",
                parquet_sha256="b" * 64,
                feature_profile="cnes_v1_minimal",
                total_records=1,
                parsed_records=1,
                malformed_records=0,
                expected_attempt=1,
            )

        # Invalid SHA-256 rejected before completing
        with pytest.raises(ValueError, match="parquet_sha256"):
            complete_job(
                db,
                c2.id,
                "worker-a",
                parquet_uri="parquet/ok.parquet",
                parquet_sha256="not-a-sha",
                feature_profile="cnes_v1_minimal",
                total_records=1,
                parsed_records=1,
                malformed_records=0,
                expected_attempt=2,
            )
    engine.dispose()


def test_reconcile_job_artifact_detects_missing_corrupt_and_escape(tmp_path: Path):
    engine, Session = _sqlite_session(tmp_path)
    data_dir = tmp_path / "data"
    pq_dir = data_dir / "parquet"
    pq_dir.mkdir(parents=True)
    pq_file = pq_dir / "ok.parquet"
    content = b"PARQUET_BYTES_FOR_VERIFY"
    pq_file.write_bytes(content)
    good_sha = hashlib.sha256(content).hexdigest()

    with Session() as db:
        job = _seed_job(db)
        enqueue_job(db, job.id)
        c = claim_next_job(db, worker_id="w1")
        assert c is not None
        complete_job(
            db,
            c.id,
            "w1",
            parquet_uri="parquet/ok.parquet",
            parquet_sha256=good_sha,
            feature_profile="cnes_v1_minimal",
            total_records=1,
            parsed_records=1,
            malformed_records=0,
            expected_attempt=c.attempt_count,
        )

        # 1. Exact match -> VERIFIED
        ok = reconcile_job_artifact(db, job_id=c.id, data_dir=data_dir)
        assert ok["status"] == "VERIFIED" and ok["consistent"] is True

        # 2. Tampered file -> SHA256_MISMATCH
        pq_file.write_bytes(b"CORRUPTED")
        bad = reconcile_job_artifact(db, job_id=c.id, data_dir=data_dir)
        assert bad["status"] == "SHA256_MISMATCH" and bad["consistent"] is False

        # 3. Missing file -> MISSING_ARTIFACT
        pq_file.unlink()
        miss = reconcile_job_artifact(db, job_id=c.id, data_dir=data_dir)
        assert miss["status"] == "MISSING_ARTIFACT" and miss["consistent"] is False

        # 4. Path escape -> PATH_ESCAPE
        c.parquet_uri = "../outside.parquet"
        db.commit()
        esc = reconcile_job_artifact(db, job_id=c.id, data_dir=data_dir)
        assert esc["status"] == "PATH_ESCAPE" and esc["consistent"] is False
    engine.dispose()
