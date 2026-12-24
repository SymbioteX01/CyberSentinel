"""Quarantined telemetry upload and ingestion-metadata API endpoints."""

from __future__ import annotations

import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, File, HTTPException, Query, Response, UploadFile, status
from pydantic import BaseModel
from sqlalchemy import desc, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.deps import require_admin_or_analyst, require_any_role
from app.core.config import get_settings
from app.core.db import get_db
from app.models.entities import IngestionJob, User
from app.services.audit import write_audit_event
from app.services.job_queue import enqueue_job
from app.services.quarantine import (
    UploadValidationError,
    ensure_quarantine_dirs,
    promote_to_quarantine,
    remove_safely,
    stream_to_incoming,
    validate_staged_upload,
)
from app.services.sandbox_protocol import EngineMode

router = APIRouter(prefix="/api/v1/ingestion", tags=["ingestion"])


class QueueUploadRequest(BaseModel):
    engine_mode: EngineMode | None = None


class IngestionJobResponse(BaseModel):
    id: str
    uploaded_by: str
    original_filename_sanitized: str
    source_format: str
    extractor_tool: str | None
    file_sha256: str
    file_size_bytes: int
    storage_uri: str
    dataset_ready: bool = False
    parquet_sha256: str | None = None
    feature_profile: str | None = None
    capture_format: str | None = None
    processing_engine: str | None = None
    engine_version: str | None = None
    ruleset_version: str | None = None
    sandbox_job_id: str | None = None
    sandbox_started_at: datetime | None = None
    sandbox_completed_at: datetime | None = None
    sandbox_exit_code: int | None = None
    sandbox_failure_reason: str | None = None
    output_manifest_sha256: str | None = None
    zeek_output_sha256: str | None = None
    suricata_output_sha256: str | None = None
    status: str
    attempt_count: int = 0
    max_attempts: int = 3
    last_error: str | None = None
    total_records: int
    parsed_records: int
    malformed_records: int
    error_summary: dict
    started_at: datetime | None
    completed_at: datetime | None
    created_at: datetime
    duplicate: bool = False


class IngestionStatusResponse(BaseModel):
    id: str
    status: str
    source_format: str
    dataset_ready: bool = False
    feature_profile: str | None = None
    capture_format: str | None = None
    processing_engine: str | None = None
    engine_version: str | None = None
    sandbox_exit_code: int | None = None
    sandbox_failure_reason: str | None = None
    attempt_count: int = 0
    max_attempts: int = 3
    last_error: str | None = None
    total_records: int
    parsed_records: int
    malformed_records: int
    error_summary: dict
    started_at: datetime | None
    completed_at: datetime | None


def _to_response(job: IngestionJob, *, duplicate: bool = False) -> IngestionJobResponse:
    return IngestionJobResponse(
        id=str(job.id),
        uploaded_by=str(job.uploaded_by),
        original_filename_sanitized=job.original_filename_sanitized,
        source_format=job.source_format,
        extractor_tool=job.extractor_tool,
        file_sha256=job.file_sha256,
        file_size_bytes=job.file_size_bytes,
        storage_uri=job.storage_uri,
        dataset_ready=(job.status == "COMPLETED" and bool(job.parquet_uri) and bool(job.feature_profile)),
        parquet_sha256=job.parquet_sha256,
        feature_profile=job.feature_profile,
        capture_format=job.capture_format,
        processing_engine=job.processing_engine,
        engine_version=job.engine_version,
        ruleset_version=job.ruleset_version,
        sandbox_job_id=str(job.sandbox_job_id) if job.sandbox_job_id else None,
        sandbox_started_at=job.sandbox_started_at,
        sandbox_completed_at=job.sandbox_completed_at,
        sandbox_exit_code=job.sandbox_exit_code,
        sandbox_failure_reason=job.sandbox_failure_reason,
        output_manifest_sha256=job.output_manifest_sha256,
        zeek_output_sha256=job.zeek_output_sha256,
        suricata_output_sha256=job.suricata_output_sha256,
        status=job.status,
        attempt_count=job.attempt_count,
        max_attempts=job.max_attempts,
        last_error=job.last_error,
        total_records=job.total_records,
        parsed_records=job.parsed_records,
        malformed_records=job.malformed_records,
        error_summary=job.error_summary,
        started_at=job.started_at,
        completed_at=job.completed_at,
        created_at=job.created_at,
        duplicate=duplicate,
    )


@router.post(
    "/uploads",
    response_model=IngestionJobResponse,
    status_code=status.HTTP_201_CREATED,
)
async def upload_telemetry(
    response: Response,
    file: UploadFile = File(...),
    user: User = Depends(require_admin_or_analyst),
    db: Session = Depends(get_db),
) -> IngestionJobResponse:
    settings = get_settings()
    dirs = ensure_quarantine_dirs(settings.cs_data_dir)
    staged = None

    try:
        staged = await stream_to_incoming(
            upload_stream=file,
            dirs=dirs,
            raw_filename=file.filename,
            max_upload_bytes=settings.cs_max_upload_bytes,
        )

        # Deduplicate by SHA-256 before storing duplicate binary
        existing = db.execute(
            select(IngestionJob).where(IngestionJob.file_sha256 == staged.sha256)
        ).scalar_one_or_none()
        if existing is not None:
            remove_safely(staged.temp_path, dirs.incoming)
            response.status_code = status.HTTP_200_OK
            return _to_response(existing, duplicate=True)

        report = validate_staged_upload(
            staged,
            max_uncompressed_bytes=settings.cs_max_uncompressed_bytes,
            max_line_bytes=settings.cs_max_line_bytes,
            max_records_per_batch=settings.cs_max_records_per_batch,
        )

        job_id = uuid.uuid4()
        sanitized_name = staged.sanitized_filename
        file_sha256 = staged.sha256
        file_size_bytes = staged.size_bytes
        storage_uri = promote_to_quarantine(staged, dirs, job_id)
        staged = None  # Moved atomically to quarantine; no longer in incoming/

        job = IngestionJob(
            id=job_id,
            uploaded_by=user.id,
            original_filename_sanitized=sanitized_name,
            source_format=report.source_format.value,
            extractor_tool=report.extractor_tool,
            file_sha256=file_sha256,
            file_size_bytes=file_size_bytes,
            storage_uri=storage_uri,
            status="QUARANTINED",
            total_records=report.total_records,
            parsed_records=0,
            malformed_records=report.malformed_records,
            error_summary={"validation": report.to_dict()},
        )
        try:
            db.add(job)
            db.commit()
            db.refresh(job)
        except IntegrityError:
            db.rollback()
            # Concurrent upload won the unique file_sha256 race: delete our orphan file
            remove_safely(dirs.root / storage_uri, dirs.quarantine)
            existing = db.execute(
                select(IngestionJob).where(IngestionJob.file_sha256 == file_sha256)
            ).scalar_one_or_none()
            if existing is not None:
                response.status_code = status.HTTP_200_OK
                return _to_response(existing, duplicate=True)
            raise
        except Exception:
            db.rollback()
            remove_safely(dirs.root / storage_uri, dirs.quarantine)
            raise

        write_audit_event(
            db,
            actor_user_id=user.id,
            action="ingestion_upload_quarantined",
            resource_type="ingestion_job",
            resource_id=str(job.id),
            outcome="success",
            details_json={
                "source_format": job.source_format,
                "file_sha256": job.file_sha256,
                "file_size_bytes": job.file_size_bytes,
            },
        )
        return _to_response(job, duplicate=False)

    except UploadValidationError as exc:
        if staged is not None:
            remove_safely(staged.temp_path, dirs.incoming)
        write_audit_event(
            db,
            actor_user_id=user.id,
            action="ingestion_upload_rejected",
            resource_type="upload",
            resource_id=None,
            outcome="denied",
            details_json={"reason_code": exc.code, "status_code": exc.status_code},
        )
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
    finally:
        await file.close()


@router.post(
    "/uploads/{job_id}/queue",
    response_model=IngestionStatusResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
def queue_upload(
    job_id: uuid.UUID,
    payload: QueueUploadRequest | None = None,
    user: User = Depends(require_admin_or_analyst),
    db: Session = Depends(get_db),
) -> IngestionStatusResponse:
    try:
        job = enqueue_job(db, job_id)
    except ValueError as exc:
        msg = str(exc)
        code = status.HTTP_404_NOT_FOUND if "not found" in msg.lower() else status.HTTP_409_CONFLICT
        raise HTTPException(status_code=code, detail=msg) from exc

    if payload is not None and payload.engine_mode is not None:
        if job.source_format != "pcap":
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="engine_mode is only valid for PCAP/PCAPNG uploads",
            )
        job.processing_engine = payload.engine_mode.value
        db.commit()
        db.refresh(job)

    write_audit_event(
        db,
        actor_user_id=user.id,
        action="ingestion_job_queued",
        resource_type="ingestion_job",
        resource_id=str(job.id),
        outcome="success",
        details_json={
            "source_format": job.source_format,
            "processing_engine": job.processing_engine,
        },
    )
    return IngestionStatusResponse(
        id=str(job.id),
        status=job.status,
        source_format=job.source_format,
        dataset_ready=(job.status == "COMPLETED" and bool(job.parquet_uri) and bool(job.feature_profile)),
        feature_profile=job.feature_profile,
        capture_format=job.capture_format,
        processing_engine=job.processing_engine,
        engine_version=job.engine_version,
        sandbox_exit_code=job.sandbox_exit_code,
        sandbox_failure_reason=job.sandbox_failure_reason,
        attempt_count=job.attempt_count,
        max_attempts=job.max_attempts,
        last_error=job.last_error,
        total_records=job.total_records,
        parsed_records=job.parsed_records,
        malformed_records=job.malformed_records,
        error_summary=job.error_summary,
        started_at=job.started_at,
        completed_at=job.completed_at,
    )


@router.get("/uploads", response_model=list[IngestionJobResponse])
def list_uploads(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    job_status: str | None = Query(default=None, alias="status", max_length=32),
    created_after: datetime | None = Query(default=None),
    created_before: datetime | None = Query(default=None),
    _user: User = Depends(require_any_role),
    db: Session = Depends(get_db),
) -> list[IngestionJobResponse]:
    stmt = select(IngestionJob).order_by(desc(IngestionJob.created_at)).offset(offset).limit(limit)
    if job_status:
        stmt = stmt.where(IngestionJob.status == job_status.upper())
    if created_after is not None:
        stmt = stmt.where(IngestionJob.created_at >= created_after)
    if created_before is not None:
        stmt = stmt.where(IngestionJob.created_at <= created_before)
    rows = db.execute(stmt).scalars().all()
    return [_to_response(r) for r in rows]


@router.get("/uploads/{job_id}", response_model=IngestionJobResponse)
def get_upload(
    job_id: uuid.UUID,
    _user: User = Depends(require_any_role),
    db: Session = Depends(get_db),
) -> IngestionJobResponse:
    job = db.get(IngestionJob, job_id)
    if job is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Ingestion job not found")
    return _to_response(job)


@router.get("/uploads/{job_id}/status", response_model=IngestionStatusResponse)
def get_upload_status(
    job_id: uuid.UUID,
    _user: User = Depends(require_any_role),
    db: Session = Depends(get_db),
) -> IngestionStatusResponse:
    job = db.get(IngestionJob, job_id)
    if job is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Ingestion job not found")
    return IngestionStatusResponse(
        id=str(job.id),
        status=job.status,
        source_format=job.source_format,
        dataset_ready=(job.status == "COMPLETED" and bool(job.parquet_uri) and bool(job.feature_profile)),
        feature_profile=job.feature_profile,
        attempt_count=job.attempt_count,
        max_attempts=job.max_attempts,
        last_error=job.last_error,
        total_records=job.total_records,
        parsed_records=job.parsed_records,
        malformed_records=job.malformed_records,
        error_summary=job.error_summary,
        started_at=job.started_at,
        completed_at=job.completed_at,
    )
