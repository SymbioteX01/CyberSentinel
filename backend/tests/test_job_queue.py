"""Unit and concurrency tests for the PostgreSQL-backed ingestion job queue."""

from __future__ import annotations

import concurrent.futures
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker

import app.models  # noqa: F401
from app.core.db import Base
from app.models.entities import IngestionJob, User
from app.services.job_queue import (
    JobOwnershipError,
    claim_next_job,
    complete_job,
    enqueue_job,
    fail_job,
    mark_processing,
    recover_expired_leases,
    reject_job,
    renew_lease,
)


def _make_file_db(tmp_path: Path):
    db_file = tmp_path / "queue_test.db"
    engine = create_engine(
        f"sqlite:///{db_file}",
        connect_args={"check_same_thread": False, "timeout": 30},
        future=True,
    )

    @event.listens_for(engine, "connect")
    def _fk(conn, _rec):
        cur = conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(bind=engine)
    Session = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    with Session() as db:
        u = User(username="u1", email="u1@local.test", password_hash="x", role="analyst")
        db.add(u)
        db.commit()
        user_id = u.id
    return engine, Session, user_id


def _create_quarantined(Session, user_id: uuid.UUID, tag: str) -> uuid.UUID:
    with Session() as db:
        job = IngestionJob(
            uploaded_by=user_id,
            original_filename_sanitized=f"{tag}.log",
            source_format="zeek_json",
            file_sha256=(tag.ljust(64, "0"))[:64],
            file_size_bytes=123,
            storage_uri=f"quarantine/{uuid.uuid4()}.bin",
            status="QUARANTINED",
        )
        db.add(job)
        db.commit()
        return job.id


def test_full_job_lifecycle_and_ownership_enforcement(tmp_path: Path):
    engine, Session, user_id = _make_file_db(tmp_path)
    job_id = _create_quarantined(Session, user_id, "a")

    with Session() as db:
        j = enqueue_job(db, job_id)
        assert j.status == "QUEUED"
        # Idempotent enqueue
        assert enqueue_job(db, job_id).status == "QUEUED"

        claimed = claim_next_job(db, worker_id="w-1", lease_seconds=60)
        assert claimed is not None and claimed.id == job_id
        assert claimed.status == "VALIDATING"
        assert claimed.attempt_count == 1

        # Wrong worker cannot mutate
        with pytest.raises(JobOwnershipError):
            mark_processing(db, job_id, "w-other")

        proc = mark_processing(db, job_id, "w-1")
        assert proc.status == "PROCESSING"

        renewed = renew_lease(db, job_id, "w-1", lease_seconds=120)
        assert renewed.lease_expires_at is not None

        done = complete_job(
            db,
            job_id,
            "w-1",
            parquet_uri=f"processed/{job_id}/events.parquet",
            parquet_sha256="f" * 64,
            feature_profile="cnes_v1_minimal",
            total_records=10,
            parsed_records=10,
            malformed_records=0,
        )
        assert done.status == "COMPLETED"
        assert done.worker_id is None
        assert done.parquet_sha256 == "f" * 64

        # Cannot re-enqueue completed job
        with pytest.raises(ValueError, match="COMPLETED"):
            enqueue_job(db, job_id)
    engine.dispose()


def test_concurrent_workers_never_claim_same_job(tmp_path: Path):
    engine, Session, user_id = _make_file_db(tmp_path)
    created = {_create_quarantined(Session, user_id, f"j{i}") for i in range(4)}
    with Session() as db:
        for jid in created:
            enqueue_job(db, jid)

    def _claim(worker_idx: int):
        with Session() as db:
            job = claim_next_job(db, worker_id=f"worker-{worker_idx}")
            return job.id if job else None

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        claimed_ids = [jid for jid in pool.map(_claim, range(6)) if jid is not None]

    assert len(claimed_ids) == 4
    assert set(claimed_ids) == created
    engine.dispose()


def test_retry_exponential_backoff_and_permanent_failure(tmp_path: Path):
    engine, Session, user_id = _make_file_db(tmp_path)
    job_id = _create_quarantined(Session, user_id, "r")
    with Session() as db:
        enqueue_job(db, job_id, max_attempts=2)

        c1 = claim_next_job(db, worker_id="w-1")
        assert c1 is not None and c1.attempt_count == 1
        failed_1 = fail_job(db, job_id, "w-1", error_message="transient io", backoff_base_seconds=10)
        assert failed_1.status == "QUEUED"
        assert failed_1.next_attempt_at is not None

        # Not immediately claimable during backoff window
        assert claim_next_job(db, worker_id="w-2") is None

        # Fast-forward backoff window
        failed_1.next_attempt_at = datetime.now(UTC) - timedelta(seconds=1)
        db.commit()

        c2 = claim_next_job(db, worker_id="w-2")
        assert c2 is not None and c2.attempt_count == 2
        failed_2 = fail_job(db, job_id, "w-2", error_message="fatal io")
        assert failed_2.status == "FAILED"
        assert failed_2.completed_at is not None
    engine.dispose()


def test_recover_expired_leases_requeues_or_fails(tmp_path: Path):
    engine, Session, user_id = _make_file_db(tmp_path)
    j_requeue = _create_quarantined(Session, user_id, "q1")
    j_exhaust = _create_quarantined(Session, user_id, "q2")

    with Session() as db:
        enqueue_job(db, j_requeue, max_attempts=3)
        enqueue_job(db, j_exhaust, max_attempts=1)
        claim_next_job(db, worker_id="dead-1")
        claim_next_job(db, worker_id="dead-2")

        # Expire both leases
        past = datetime.now(UTC) - timedelta(minutes=5)
        for jid in (j_requeue, j_exhaust):
            row = db.get(IngestionJob, jid)
            assert row is not None
            row.lease_expires_at = past
        db.commit()

        requeued, failed = recover_expired_leases(db)
        assert requeued == 1
        assert failed == 1
        assert db.get(IngestionJob, j_requeue).status == "QUEUED"
        assert db.get(IngestionJob, j_exhaust).status == "FAILED"
    engine.dispose()


def test_reject_job_is_terminal(tmp_path: Path):
    engine, Session, user_id = _make_file_db(tmp_path)
    job_id = _create_quarantined(Session, user_id, "bad")
    with Session() as db:
        enqueue_job(db, job_id)
        claim_next_job(db, worker_id="w-1")
        rej = reject_job(db, job_id, "w-1", reason="unsupported schema")
        assert rej.status == "REJECTED"
        assert rej.last_error == "unsupported schema"
        with pytest.raises(ValueError, match="REJECTED"):
            enqueue_job(db, job_id)
    engine.dispose()
