"""Controlled read-only DuckDB analytics API endpoints (zero arbitrary SQL or paths)."""

from __future__ import annotations

import uuid
from typing import Any, Literal

from cybersentinel_core import FeatureProfile
from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api.deps import require_any_role
from app.core.config import get_settings
from app.core.db import get_db
from app.models.entities import IngestionJob, User
from app.services.duckdb_analytics import (
    DatasetNotFoundError,
    InvalidAnalyticsParameterError,
    find_flow_candidates,
    get_flow_summary,
    get_protocol_distribution,
    get_time_window_counts,
    get_top_endpoints,
)

router = APIRouter(prefix="/api/v1/analytics", tags=["analytics"])


class AnalyticsEnvelope(BaseModel):
    provenance: dict[str, Any]
    data: Any


def _resolve_completed_job(db: Session, job_id: uuid.UUID) -> tuple[IngestionJob, FeatureProfile]:
    job = db.get(IngestionJob, job_id)
    if job is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Ingestion job not found")
    if job.status != "COMPLETED" or not job.feature_profile or not job.parquet_uri:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Dataset analytics unavailable while job status is '{job.status}'",
        )
    try:
        profile = FeatureProfile(job.feature_profile)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Recorded feature_profile is invalid",
        ) from exc
    return job, profile


def _run_query(fn, *args, **kwargs) -> AnalyticsEnvelope:
    try:
        result = fn(*args, **kwargs)
    except DatasetNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except InvalidAnalyticsParameterError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)
        ) from exc
    return AnalyticsEnvelope(provenance=result.provenance, data=result.data)


@router.get("/{job_id}/summary", response_model=AnalyticsEnvelope)
def analytics_summary(
    job_id: uuid.UUID,
    _user: User = Depends(require_any_role),
    db: Session = Depends(get_db),
) -> AnalyticsEnvelope:
    settings = get_settings()
    job, profile = _resolve_completed_job(db, job_id)
    return _run_query(
        get_flow_summary,
        settings.cs_data_dir,
        job.id,
        profile,
        memory_limit=settings.duckdb_memory_limit,
    )


@router.get("/{job_id}/protocols", response_model=AnalyticsEnvelope)
def analytics_protocols(
    job_id: uuid.UUID,
    limit: int = Query(default=20, ge=1, le=100),
    _user: User = Depends(require_any_role),
    db: Session = Depends(get_db),
) -> AnalyticsEnvelope:
    settings = get_settings()
    job, profile = _resolve_completed_job(db, job_id)
    return _run_query(
        get_protocol_distribution,
        settings.cs_data_dir,
        job.id,
        profile,
        limit=limit,
        memory_limit=settings.duckdb_memory_limit,
    )


@router.get("/{job_id}/endpoints", response_model=AnalyticsEnvelope)
def analytics_endpoints(
    job_id: uuid.UUID,
    direction: Literal["src", "dst"] = Query(default="src"),
    limit: int = Query(default=10, ge=1, le=100),
    _user: User = Depends(require_any_role),
    db: Session = Depends(get_db),
) -> AnalyticsEnvelope:
    settings = get_settings()
    job, profile = _resolve_completed_job(db, job_id)
    return _run_query(
        get_top_endpoints,
        settings.cs_data_dir,
        job.id,
        profile,
        direction=direction,
        limit=limit,
        memory_limit=settings.duckdb_memory_limit,
    )


@router.get("/{job_id}/time-windows", response_model=AnalyticsEnvelope)
def analytics_time_windows(
    job_id: uuid.UUID,
    bucket_minutes: int = Query(default=5),
    limit: int = Query(default=100, ge=1, le=500),
    _user: User = Depends(require_any_role),
    db: Session = Depends(get_db),
) -> AnalyticsEnvelope:
    settings = get_settings()
    job, profile = _resolve_completed_job(db, job_id)
    return _run_query(
        get_time_window_counts,
        settings.cs_data_dir,
        job.id,
        profile,
        bucket_minutes=bucket_minutes,
        limit=limit,
        memory_limit=settings.duckdb_memory_limit,
    )


@router.get("/{job_id}/candidates", response_model=AnalyticsEnvelope)
def analytics_candidates(
    job_id: uuid.UUID,
    min_pkt_rate: float | None = Query(default=None, ge=0),
    min_fwd_bytes: float | None = Query(default=None, ge=0),
    protocol: str | None = Query(default=None, max_length=16),
    limit: int = Query(default=50, ge=1, le=200),
    _user: User = Depends(require_any_role),
    db: Session = Depends(get_db),
) -> AnalyticsEnvelope:
    settings = get_settings()
    job, profile = _resolve_completed_job(db, job_id)
    return _run_query(
        find_flow_candidates,
        settings.cs_data_dir,
        job.id,
        profile,
        min_pkt_rate=min_pkt_rate,
        min_fwd_bytes=min_fwd_bytes,
        protocol=protocol,
        limit=limit,
        memory_limit=settings.duckdb_memory_limit,
    )
