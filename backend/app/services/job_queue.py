"""PostgreSQL-backed ingestion job queue using FOR UPDATE SKIP LOCKED.

State machine:
    QUARANTINED -> QUEUED -> VALIDATING -> PROCESSING -> COMPLETED
                                  |            |
                                  +--(bad)-----+--> REJECTED (terminal)
                                  +--(retry)---+--> QUEUED (exponential backoff)
                                               +--> FAILED (terminal when attempts exhausted)

On PostgreSQL, claiming uses `SELECT ... FOR UPDATE SKIP LOCKED`.
On SQLite (unit tests), claiming uses an atomic conditional UPDATE inside the
transaction so multi-threaded tests guarantee at-most-one worker per job.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import and_, or_, select, update
from sqlalchemy.orm import Session

from app.models.entities import IngestionJob

TERMINAL_STATUSES = frozenset({"COMPLETED", "REJECTED", "FAILED"})
ACTIVE_STATUSES = frozenset({"VALIDATING", "PROCESSING"})
DEFAULT_LEASE_SECONDS = 120
DEFAULT_BACKOFF_BASE_SECONDS = 5
MAX_BACKOFF_SECONDS = 300


class JobOwnershipError(RuntimeError):
    """Raised when a worker attempts to mutate a job it does not currently own."""


def _now() -> datetime:
    return datetime.now(UTC)


def enqueue_job(db: Session, job_id: uuid.UUID, *, max_attempts: int | None = None) -> IngestionJob:
    """Transition a QUARANTINED (or explicitly retried FAILED) job to QUEUED."""
    job = db.get(IngestionJob, job_id)
    if job is None:
        raise ValueError(f"Ingestion job {job_id} not found")
    if job.status == "QUEUED":
        return job
    if job.status in {"COMPLETED", "VALIDATING", "PROCESSING", "REJECTED"}:
        raise ValueError(f"Cannot enqueue job in status '{job.status}'")

    now = _now()
    job.status = "QUEUED"
    job.worker_id = None
    job.lease_expires_at = None
    job.next_attempt_at = now
    if max_attempts is not None:
        job.max_attempts = max(1, max_attempts)
    if job.attempt_count >= job.max_attempts:
        job.attempt_count = 0
    db.commit()
    db.refresh(job)
    return job


def claim_next_job(
    db: Session,
    *,
    worker_id: str,
    lease_seconds: int = DEFAULT_LEASE_SECONDS,
) -> IngestionJob | None:
    """Atomically claim one eligible QUEUED job for `worker_id`."""
    now = _now()
    lease_until = now + timedelta(seconds=lease_seconds)
    dialect = db.get_bind().dialect.name

    due_filter = and_(
        IngestionJob.status == "QUEUED",
        or_(IngestionJob.next_attempt_at.is_(None), IngestionJob.next_attempt_at <= now),
    )

    if dialect == "postgresql":
        stmt = (
            select(IngestionJob)
            .where(due_filter)
            .order_by(IngestionJob.created_at.asc())
            .limit(1)
            .with_for_update(skip_locked=True)
        )
        job = db.execute(stmt).scalar_one_or_none()
        if job is None:
            return None
        job.status = "VALIDATING"
        job.worker_id = worker_id
        job.lease_expires_at = lease_until
        job.attempt_count += 1
        if job.started_at is None:
            job.started_at = now
        db.commit()
        db.refresh(job)
        return job

    # SQLite-safe atomic optimistic claim (retry if another thread won candidate)
    for _ in range(5):
        candidate_id = db.execute(
            select(IngestionJob.id)
            .where(due_filter)
            .order_by(IngestionJob.created_at.asc())
            .limit(1)
        ).scalar_one_or_none()
        if candidate_id is None:
            return None
        result = db.execute(
            update(IngestionJob)
            .where(
                and_(
                    IngestionJob.id == candidate_id,
                    IngestionJob.status == "QUEUED",
                )
            )
            .values(
                status="VALIDATING",
                worker_id=worker_id,
                lease_expires_at=lease_until,
                attempt_count=IngestionJob.attempt_count + 1,
                started_at=now,
            )
        )
        db.commit()
        if result.rowcount == 1:
            return db.get(IngestionJob, candidate_id)
    return None


def _get_owned_job(db: Session, job_id: uuid.UUID, worker_id: str) -> IngestionJob:
    job = db.get(IngestionJob, job_id)
    if job is None:
        raise ValueError(f"Ingestion job {job_id} not found")
    if job.worker_id != worker_id or job.status not in ACTIVE_STATUSES:
        raise JobOwnershipError(
            f"Worker '{worker_id}' does not hold active lease on job {job_id}"
        )
    return job


def mark_processing(db: Session, job_id: uuid.UUID, worker_id: str) -> IngestionJob:
    job = _get_owned_job(db, job_id, worker_id)
    job.status = "PROCESSING"
    db.commit()
    db.refresh(job)
    return job


def renew_lease(
    db: Session,
    job_id: uuid.UUID,
    worker_id: str,
    *,
    lease_seconds: int = DEFAULT_LEASE_SECONDS,
) -> IngestionJob:
    job = _get_owned_job(db, job_id, worker_id)
    job.lease_expires_at = _now() + timedelta(seconds=lease_seconds)
    db.commit()
    db.refresh(job)
    return job


def complete_job(
    db: Session,
    job_id: uuid.UUID,
    worker_id: str,
    *,
    parquet_uri: str,
    parquet_sha256: str,
    feature_profile: str,
    total_records: int,
    parsed_records: int,
    malformed_records: int,
    error_summary: dict | None = None,
) -> IngestionJob:
    job = _get_owned_job(db, job_id, worker_id)
    job.status = "COMPLETED"
    job.parquet_uri = parquet_uri
    job.parquet_sha256 = parquet_sha256
    job.feature_profile = feature_profile
    job.total_records = total_records
    job.parsed_records = parsed_records
    job.malformed_records = malformed_records
    job.error_summary = error_summary or job.error_summary
    job.worker_id = None
    job.lease_expires_at = None
    job.next_attempt_at = None
    job.last_error = None
    job.completed_at = _now()
    db.commit()
    db.refresh(job)
    return job


def reject_job(
    db: Session,
    job_id: uuid.UUID,
    worker_id: str,
    *,
    reason: str,
    error_summary: dict | None = None,
) -> IngestionJob:
    job = _get_owned_job(db, job_id, worker_id)
    job.status = "REJECTED"
    job.last_error = reason[:2000]
    if error_summary is not None:
        job.error_summary = error_summary
    job.worker_id = None
    job.lease_expires_at = None
    job.next_attempt_at = None
    job.completed_at = _now()
    db.commit()
    db.refresh(job)
    return job


def fail_job(
    db: Session,
    job_id: uuid.UUID,
    worker_id: str,
    *,
    error_message: str,
    backoff_base_seconds: int = DEFAULT_BACKOFF_BASE_SECONDS,
) -> IngestionJob:
    """Retry with exponential backoff or transition permanently to FAILED."""
    job = _get_owned_job(db, job_id, worker_id)
    now = _now()
    job.last_error = error_message[:2000]
    job.worker_id = None
    job.lease_expires_at = None

    if job.attempt_count < job.max_attempts:
        delay = min(backoff_base_seconds * (2 ** max(0, job.attempt_count - 1)), MAX_BACKOFF_SECONDS)
        job.status = "QUEUED"
        job.next_attempt_at = now + timedelta(seconds=delay)
    else:
        job.status = "FAILED"
        job.next_attempt_at = None
        job.completed_at = now

    db.commit()
    db.refresh(job)
    return job


def recover_expired_leases(db: Session) -> tuple[int, int]:
    """Recover jobs abandoned by crashed workers. Returns (requeued_count, failed_count)."""
    now = _now()
    expired = (
        db.execute(
            select(IngestionJob).where(
                and_(
                    IngestionJob.status.in_(ACTIVE_STATUSES),
                    IngestionJob.lease_expires_at.is_not(None),
                    IngestionJob.lease_expires_at < now,
                )
            )
        )
        .scalars()
        .all()
    )

    requeued = 0
    failed = 0
    for job in expired:
        job.worker_id = None
        job.lease_expires_at = None
        job.last_error = "Worker lease expired; recovered automatically"
        if job.attempt_count < job.max_attempts:
            job.status = "QUEUED"
            job.next_attempt_at = now
            requeued += 1
        else:
            job.status = "FAILED"
            job.next_attempt_at = None
            job.completed_at = now
            failed += 1

    if expired:
        db.commit()
    return requeued, failed
