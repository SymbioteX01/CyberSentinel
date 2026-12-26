"""Authenticated D3 Episode Correlation, Lifecycle & Incident Promotion APIs (`/api/v1/episodes`).

Security & governance invariants:
- Authentication + RBAC + object-level authorization (`analyst` scoped to episodes owned by
  their uploaded ingestion jobs; `admin` and `auditor` permitted read access across all episodes;
  `auditor` forbidden from mutating correlation, status, or incident promotion).
- Reopening a `closed` episode is strictly `admin`-only with a mandatory reason.
- Incident promotion is idempotent (`FOR UPDATE` locked) and creates zero response actions.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import asc, desc, select
from sqlalchemy.orm import Session

from app.api.deps import require_admin_or_analyst, require_any_role
from app.core.db import get_db
from app.ml.correlation import (
    CorrelationConfig,
    CorrelationError,
    correlate_detections,
    promote_episode_to_incident,
    transition_episode_status,
)
from app.models.entities import (
    Detection,
    Episode,
    EpisodeDetection,
    FlaggedEvent,
    User,
    XAIExplanation,
)
from app.services.audit import write_audit_event

router = APIRouter(prefix="/api/v1/episodes", tags=["episodes"])

EpisodeStatusFilter = Literal["open", "active", "quiescent", "closed"]
SeverityFilter = Literal["critical", "high", "medium", "low", "info"]


class CorrelationRunRequest(BaseModel):
    job_id: uuid.UUID | None = None
    window_seconds: int = Field(default=900, ge=60, le=86_400)
    max_gap_seconds: int = Field(default=300, ge=30, le=3_600)
    match_dst_port: bool = True
    limit: int = Field(default=200, ge=1, le=500)


class EpisodeStatusChangeRequest(BaseModel):
    status: EpisodeStatusFilter
    reason: str = Field(default="", max_length=1000)


class EpisodePromoteRequest(BaseModel):
    title: str | None = Field(default=None, min_length=3, max_length=256)
    summary: str = Field(default="", max_length=10_000)


def _as_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def _authorize_episode_read(db: Session, episode_id: uuid.UUID, user: User) -> Episode:
    ep = db.get(Episode, episode_id)
    if ep is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Episode not found")
    if user.role == "analyst" and ep.owner_id != user.id:
        write_audit_event(
            db,
            actor_user_id=user.id,
            action="episode_read_denied",
            resource_type="episode",
            resource_id=str(episode_id),
            outcome="denied",
            details_json={"reason": "object_ownership_required"},
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Analysts may only access episodes owned by their ingestion jobs",
        )
    return ep


def _serialize_episode(ep: Episode) -> dict:
    return {
        "id": str(ep.id),
        "owner_id": str(ep.owner_id) if ep.owner_id else None,
        "correlation_key": ep.correlation_key,
        "entity_ip": str(ep.entity_ip),
        "dst_ip": str(ep.dst_ip) if ep.dst_ip else None,
        "dst_port": ep.dst_port,
        "protocol": ep.protocol,
        "window_start_utc": _as_utc(ep.window_start_utc).isoformat() if ep.window_start_utc else None,
        "window_end_utc": _as_utc(ep.window_end_utc).isoformat() if ep.window_end_utc else None,
        "attack_family": ep.attack_family,
        "evidence_tier": ep.evidence_tier,
        "status": ep.status,
        "severity": ep.severity,
        "max_detection_confidence": ep.max_confidence,
        "correlation_strength": ep.correlation_strength,
        "incident_confirmed": ep.incident_id is not None,
        "incident_id": str(ep.incident_id) if ep.incident_id else None,
        "flow_count": ep.flow_count,
        "detection_count": ep.detection_count,
        "duplicate_event_count": ep.duplicate_event_count,
        "reopen_count": ep.reopen_count,
        "is_allowlisted": ep.is_allowlisted,
        "suppressed_reason": ep.suppressed_reason,
        "correlation_summary": ep.correlation_summary_json,
        "created_at": _as_utc(ep.created_at).isoformat() if ep.created_at else None,
        "updated_at": _as_utc(ep.updated_at).isoformat() if ep.updated_at else None,
        "closed_at": _as_utc(ep.closed_at).isoformat() if ep.closed_at else None,
    }


@router.post("/correlate")
def run_episode_correlation(
    payload: CorrelationRunRequest | None = None,
    user: User = Depends(require_admin_or_analyst),
    db: Session = Depends(get_db),
) -> dict:
    """Trigger deterministic, bounded episode correlation over existing detections."""
    req = payload or CorrelationRunRequest()
    try:
        summary = correlate_detections(
            db,
            actor_user_id=user.id,
            actor_role=user.role,
            config=CorrelationConfig(
                window_seconds=req.window_seconds,
                max_gap_seconds=req.max_gap_seconds,
                match_dst_port=req.match_dst_port,
                batch_limit=req.limit,
            ),
            job_id=req.job_id,
        )
    except CorrelationError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.code) from exc

    return {
        "detections_scanned": summary.detections_scanned,
        "detections_correlated": summary.detections_correlated,
        "detections_skipped_already_correlated": summary.detections_skipped_already_correlated,
        "duplicate_events_deduplicated": summary.duplicate_events_deduplicated,
        "episodes_created": summary.episodes_created,
        "episodes_updated": summary.episodes_updated,
        "episodes_reopened": summary.episodes_reopened,
        "episode_ids": summary.episode_ids,
        "config": summary.config,
    }


@router.get("")
def list_episodes(
    status_filter: EpisodeStatusFilter | None = Query(default=None, alias="status"),
    severity: SeverityFilter | None = Query(default=None),
    evidence_tier: str | None = Query(default=None, max_length=40),
    attack_family: str | None = Query(default=None, max_length=64),
    protocol: str | None = Query(default=None, max_length=16),
    incident_id: uuid.UUID | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    user: User = Depends(require_any_role),
    db: Session = Depends(get_db),
) -> dict:
    """List correlated episodes with RBAC ownership scoping, filtering, and pagination."""
    stmt = select(Episode)
    if user.role == "analyst":
        stmt = stmt.where(Episode.owner_id == user.id)
    if status_filter is not None:
        stmt = stmt.where(Episode.status == status_filter)
    if severity is not None:
        stmt = stmt.where(Episode.severity == severity)
    if evidence_tier is not None:
        stmt = stmt.where(Episode.evidence_tier == evidence_tier)
    if attack_family is not None:
        stmt = stmt.where(Episode.attack_family == attack_family)
    if protocol is not None:
        stmt = stmt.where(Episode.protocol == protocol)
    if incident_id is not None:
        stmt = stmt.where(Episode.incident_id == incident_id)

    rows = (
        db.execute(stmt.order_by(desc(Episode.window_end_utc), desc(Episode.created_at)).offset(offset).limit(limit))
        .scalars()
        .all()
    )
    return {"limit": limit, "offset": offset, "items": [_serialize_episode(ep) for ep in rows]}


@router.get("/{episode_id}")
def get_episode(
    episode_id: uuid.UUID,
    user: User = Depends(require_any_role),
    db: Session = Depends(get_db),
) -> dict:
    """Retrieve a single episode with correlation summary and lifecycle metadata."""
    ep = _authorize_episode_read(db, episode_id, user)
    return _serialize_episode(ep)


@router.get("/{episode_id}/detections")
def list_episode_detections(
    episode_id: uuid.UUID,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    user: User = Depends(require_any_role),
    db: Session = Depends(get_db),
) -> dict:
    """Retrieve linked detections, FlaggedEvent context, XAI status, and correlation reasons."""
    ep = _authorize_episode_read(db, episode_id, user)
    rows = db.execute(
        select(EpisodeDetection, Detection, FlaggedEvent)
        .join(Detection, EpisodeDetection.detection_id == Detection.id)
        .join(FlaggedEvent, Detection.event_id == FlaggedEvent.id)
        .where(EpisodeDetection.episode_id == ep.id)
        .order_by(asc(FlaggedEvent.ts_start_utc), asc(EpisodeDetection.linked_at))
        .offset(offset)
        .limit(limit)
    ).all()

    det_ids = [det.id for _link, det, _fe in rows]
    xai_by_det: dict[uuid.UUID, XAIExplanation] = {}
    if det_ids:
        for exp in db.execute(select(XAIExplanation).where(XAIExplanation.detection_id.in_(det_ids))).scalars().all():
            xai_by_det[exp.detection_id] = exp

    items = []
    for link, det, fe in rows:
        xai = xai_by_det.get(det.id)
        items.append(
            {
                "detection_id": str(det.id),
                "ingestion_job_id": str(det.ingestion_id) if det.ingestion_id else None,
                "event_id": str(fe.id),
                "source_record_ref": fe.source_record_ref,
                "ts_start_utc": _as_utc(fe.ts_start_utc).isoformat() if fe.ts_start_utc else None,
                "src_ip": str(fe.src_ip),
                "dst_ip": str(fe.dst_ip),
                "dst_port": fe.dst_port,
                "protocol": fe.protocol,
                "evidence_tier": det.evidence_tier,
                "predicted_label": det.predicted_label,
                "calibrated_confidence": det.calibrated_confidence,
                "anomaly_score": det.anomaly_score,
                "is_ood": det.is_ood,
                "correlation_reason": link.correlation_reason,
                "matched_criteria": link.matched_criteria_json,
                "is_duplicate_event": link.is_duplicate_event,
                "linked_at": _as_utc(link.linked_at).isoformat() if link.linked_at else None,
                "explanation": (
                    {
                        "id": str(xai.id),
                        "explainer_type": xai.explainer_type,
                        "explanation_status": xai.explanation_status,
                    }
                    if xai
                    else None
                ),
            }
        )

    return {"episode_id": str(ep.id), "limit": limit, "offset": offset, "items": items}


@router.get("/{episode_id}/timeline")
def get_episode_timeline(
    episode_id: uuid.UUID,
    user: User = Depends(require_any_role),
    db: Session = Depends(get_db),
) -> dict:
    """Retrieve correlation explanations, summary factors, and ordered episode timeline."""
    ep = _authorize_episode_read(db, episode_id, user)
    return {
        "episode_id": str(ep.id),
        "status": ep.status,
        "severity": ep.severity,
        "max_detection_confidence": ep.max_confidence,
        "correlation_strength": ep.correlation_strength,
        "correlation_summary": ep.correlation_summary_json,
        "timeline": ep.timeline_json,
    }


@router.post("/{episode_id}/status")
def change_episode_status(
    episode_id: uuid.UUID,
    payload: EpisodeStatusChangeRequest,
    user: User = Depends(require_admin_or_analyst),
    db: Session = Depends(get_db),
) -> dict:
    """Update Episode lifecycle status cleanly with governance and audit logging."""
    try:
        ep = transition_episode_status(
            db,
            episode_id=episode_id,
            target_status=payload.status,
            actor_user=user,
            reason=payload.reason,
        )
    except CorrelationError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.code) from exc
    return _serialize_episode(ep)


@router.post("/{episode_id}/promote-incident")
def promote_episode_endpoint(
    episode_id: uuid.UUID,
    payload: EpisodePromoteRequest | None = None,
    user: User = Depends(require_admin_or_analyst),
    db: Session = Depends(get_db),
) -> dict:
    """Idempotently promote a correlated episode into a human-investigated Incident."""
    req = payload or EpisodePromoteRequest()
    try:
        inc, replay = promote_episode_to_incident(
            db,
            episode_id=episode_id,
            actor_user=user,
            title=req.title,
            summary=req.summary,
        )
    except CorrelationError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.code) from exc
    return {
        "incident_id": str(inc.id),
        "case_number": inc.case_number,
        "title": inc.title,
        "severity": inc.severity,
        "confidence": inc.confidence,
        "status": inc.status,
        "episode_id": str(episode_id),
        "idempotent_replay": replay,
    }
