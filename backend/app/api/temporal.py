"""Authenticated D3.5 temporal window state & ground-truth escalation annotation APIs."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Literal

from cybersentinel_core import TemporalIdentityError, validate_entity_ip
from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.api.deps import require_admin_or_analyst, require_any_role
from app.core.db import get_db
from app.models.entities import (
    EntityWindowState,
    Episode,
    EscalationAnnotation,
    EscalationAnnotationRevision,
    Incident,
    IngestionJob,
    User,
)
from app.services.audit import write_audit_event
from app.services.temporal_windows import build_window_states_from_ingestion

router = APIRouter(prefix="/api/v1/temporal", tags=["temporal"])

AnnotationLabel = Literal[
    "observed_escalation",
    "no_observed_escalation",
    "unknown_insufficient_evidence",
]
EntityScopeLiteral = Literal["src_host", "dst_host", "host_pair"]
HorizonLiteral = Literal[15, 30, 60]


class AnnotationCreateRequest(BaseModel):
    entity_ip: str = Field(min_length=3, max_length=64)
    label: AnnotationLabel
    event_time_utc: datetime
    observation_cutoff_utc: datetime
    outcome_horizon_minutes: HorizonLiteral = 30
    episode_id: uuid.UUID | None = None
    incident_id: uuid.UUID | None = None
    supporting_evidence_json: dict = Field(default_factory=dict)
    rationale: str = Field(min_length=5, max_length=4000)


class AnnotationReviseRequest(BaseModel):
    label: AnnotationLabel
    supporting_evidence_json: dict | None = None
    rationale: str = Field(min_length=5, max_length=4000)


def _as_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def _serialize_window(w: EntityWindowState) -> dict:
    return {
        "id": str(w.id),
        "ingestion_id": str(w.ingestion_id),
        "owner_id": str(w.owner_id) if w.owner_id else None,
        "entity_scope": w.entity_scope,
        "entity_key": w.entity_key,
        "entity_ip": w.entity_ip,
        "temporal_schema_version": w.temporal_schema_version,
        "window_start_utc": _as_utc(w.window_start_utc).isoformat(),  # type: ignore[union-attr]
        "window_seconds": w.window_seconds,
        "flow_count": w.flow_count,
        "distinct_event_count": w.distinct_event_count,
        "detection_count": w.detection_count,
        "unique_dst_ips": w.unique_dst_ips,
        "unique_dst_ports": w.unique_dst_ports,
        "bytes_out": w.bytes_out,
        "anomaly_count": w.anomaly_count,
        "first_event_at_utc": _as_utc(w.first_event_at_utc).isoformat()
        if w.first_event_at_utc
        else None,
        "last_event_at_utc": _as_utc(w.last_event_at_utc).isoformat()
        if w.last_event_at_utc
        else None,
        "state_vector": w.state_vector,
    }


def _serialize_annotation(a: EscalationAnnotation) -> dict:
    return {
        "id": str(a.id),
        "owner_id": str(a.owner_id),
        "episode_id": str(a.episode_id) if a.episode_id else None,
        "incident_id": str(a.incident_id) if a.incident_id else None,
        "entity_ip": a.entity_ip,
        "label": a.label,
        "event_time_utc": _as_utc(a.event_time_utc).isoformat(),  # type: ignore[union-attr]
        "observation_cutoff_utc": _as_utc(a.observation_cutoff_utc).isoformat(),  # type: ignore[union-attr]
        "outcome_horizon_minutes": a.outcome_horizon_minutes,
        "supporting_evidence_json": a.supporting_evidence_json,
        "rationale": a.rationale,
        "adjudicated_by": str(a.adjudicated_by),
        "revision_number": a.revision_number,
        "created_at": _as_utc(a.created_at).isoformat(),  # type: ignore[union-attr]
        "updated_at": _as_utc(a.updated_at).isoformat(),  # type: ignore[union-attr]
    }


@router.post("/windows/compute/{ingestion_id}")
def compute_windows(
    ingestion_id: uuid.UUID,
    user: User = Depends(require_admin_or_analyst),
    db: Session = Depends(get_db),
) -> dict:
    job = db.get(IngestionJob, ingestion_id)
    if job is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Ingestion job not found")
    if user.role == "analyst" and job.uploaded_by != user.id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not authorized")
    res = build_window_states_from_ingestion(
        db, ingestion_id=ingestion_id, owner_id=job.uploaded_by
    )
    write_audit_event(
        db,
        actor_user_id=user.id,
        action="temporal_windows_computed",
        resource_type="ingestion_job",
        resource_id=str(ingestion_id),
        outcome="success",
        details_json={
            "events_seen": res.events_seen,
            "events_aggregated": res.events_aggregated,
            "events_skipped_duplicate": res.events_skipped_duplicate,
            "windows_created": res.windows_created,
        },
    )
    return {
        "ingestion_id": str(res.ingestion_id),
        "events_seen": res.events_seen,
        "events_aggregated": res.events_aggregated,
        "events_skipped_duplicate": res.events_skipped_duplicate,
        "events_skipped_invalid_identity": res.events_skipped_invalid_identity,
        "windows_created": res.windows_created,
        "windows_updated": res.windows_updated,
    }


@router.get("/windows")
def list_windows(
    ingestion_id: uuid.UUID | None = Query(default=None),
    entity_ip: str | None = Query(default=None, max_length=64),
    entity_scope: EntityScopeLiteral | None = Query(default=None),
    window_seconds: int | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    user: User = Depends(require_any_role),
    db: Session = Depends(get_db),
) -> dict:
    stmt = select(EntityWindowState)
    if user.role == "analyst":
        stmt = stmt.where(EntityWindowState.owner_id == user.id)
    if ingestion_id is not None:
        stmt = stmt.where(EntityWindowState.ingestion_id == ingestion_id)
    if entity_ip is not None:
        stmt = stmt.where(EntityWindowState.entity_ip == entity_ip)
    if entity_scope is not None:
        stmt = stmt.where(EntityWindowState.entity_scope == entity_scope)
    if window_seconds is not None:
        stmt = stmt.where(EntityWindowState.window_seconds == window_seconds)
    rows = (
        db.execute(stmt.order_by(desc(EntityWindowState.window_start_utc)).offset(offset).limit(limit))
        .scalars()
        .all()
    )
    return {"limit": limit, "offset": offset, "items": [_serialize_window(w) for w in rows]}


@router.post("/annotations", status_code=status.HTTP_201_CREATED)
def create_annotation(
    payload: AnnotationCreateRequest,
    user: User = Depends(require_admin_or_analyst),
    db: Session = Depends(get_db),
) -> dict:
    try:
        canon_ip = validate_entity_ip(payload.entity_ip)
    except TemporalIdentityError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    if payload.event_time_utc.tzinfo is None or payload.observation_cutoff_utc.tzinfo is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="event_time_utc and observation_cutoff_utc must include explicit timezone",
        )
    if payload.episode_id is not None and db.get(Episode, payload.episode_id) is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Episode not found")
    if payload.incident_id is not None and db.get(Incident, payload.incident_id) is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")

    now = datetime.now(UTC)
    ann = EscalationAnnotation(
        owner_id=user.id,
        episode_id=payload.episode_id,
        incident_id=payload.incident_id,
        entity_ip=canon_ip,
        label=payload.label,
        event_time_utc=_as_utc(payload.event_time_utc),
        observation_cutoff_utc=_as_utc(payload.observation_cutoff_utc),
        outcome_horizon_minutes=payload.outcome_horizon_minutes,
        supporting_evidence_json=payload.supporting_evidence_json,
        rationale=payload.rationale.strip(),
        adjudicated_by=user.id,
        revision_number=1,
        created_at=now,
        updated_at=now,
    )
    db.add(ann)
    db.flush()
    db.add(
        EscalationAnnotationRevision(
            annotation_id=ann.id,
            revision_number=1,
            previous_label=None,
            new_label=ann.label,
            rationale=ann.rationale,
            supporting_evidence_json=ann.supporting_evidence_json,
            adjudicated_by=user.id,
            created_at=now,
        )
    )
    db.commit()
    db.refresh(ann)

    write_audit_event(
        db,
        actor_user_id=user.id,
        action="escalation_annotation_created",
        resource_type="escalation_annotation",
        resource_id=str(ann.id),
        outcome="success",
        details_json={"label": ann.label, "horizon_minutes": ann.outcome_horizon_minutes},
    )
    return _serialize_annotation(ann)


@router.patch("/annotations/{annotation_id}")
def revise_annotation(
    annotation_id: uuid.UUID,
    payload: AnnotationReviseRequest,
    user: User = Depends(require_admin_or_analyst),
    db: Session = Depends(get_db),
) -> dict:
    ann = db.get(EscalationAnnotation, annotation_id)
    if ann is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Annotation not found")
    if user.role == "analyst" and ann.owner_id != user.id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not authorized")

    prev_label = ann.label
    now = datetime.now(UTC)
    ann.label = payload.label
    ann.rationale = payload.rationale.strip()
    if payload.supporting_evidence_json is not None:
        ann.supporting_evidence_json = payload.supporting_evidence_json
    ann.adjudicated_by = user.id
    ann.revision_number += 1
    ann.updated_at = now

    db.add(
        EscalationAnnotationRevision(
            annotation_id=ann.id,
            revision_number=ann.revision_number,
            previous_label=prev_label,
            new_label=ann.label,
            rationale=ann.rationale,
            supporting_evidence_json=ann.supporting_evidence_json,
            adjudicated_by=user.id,
            created_at=now,
        )
    )
    db.commit()
    db.refresh(ann)

    write_audit_event(
        db,
        actor_user_id=user.id,
        action="escalation_annotation_revised",
        resource_type="escalation_annotation",
        resource_id=str(ann.id),
        outcome="success",
        details_json={
            "previous_label": prev_label,
            "new_label": ann.label,
            "revision_number": ann.revision_number,
        },
    )
    return _serialize_annotation(ann)


@router.get("/annotations")
def list_annotations(
    label: AnnotationLabel | None = Query(default=None),
    episode_id: uuid.UUID | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    user: User = Depends(require_any_role),
    db: Session = Depends(get_db),
) -> dict:
    stmt = select(EscalationAnnotation)
    if user.role == "analyst":
        stmt = stmt.where(EscalationAnnotation.owner_id == user.id)
    if label is not None:
        stmt = stmt.where(EscalationAnnotation.label == label)
    if episode_id is not None:
        stmt = stmt.where(EscalationAnnotation.episode_id == episode_id)
    rows = (
        db.execute(stmt.order_by(desc(EscalationAnnotation.created_at)).offset(offset).limit(limit))
        .scalars()
        .all()
    )
    return {"limit": limit, "offset": offset, "items": [_serialize_annotation(a) for a in rows]}


@router.get("/annotations/{annotation_id}/revisions")
def list_annotation_revisions(
    annotation_id: uuid.UUID,
    user: User = Depends(require_any_role),
    db: Session = Depends(get_db),
) -> dict:
    ann = db.get(EscalationAnnotation, annotation_id)
    if ann is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Annotation not found")
    if user.role == "analyst" and ann.owner_id != user.id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not authorized")
    rows = (
        db.execute(
            select(EscalationAnnotationRevision)
            .where(EscalationAnnotationRevision.annotation_id == ann.id)
            .order_by(EscalationAnnotationRevision.revision_number)
        )
        .scalars()
        .all()
    )
    return {
        "annotation_id": str(ann.id),
        "revisions": [
            {
                "revision_number": r.revision_number,
                "previous_label": r.previous_label,
                "new_label": r.new_label,
                "rationale": r.rationale,
                "supporting_evidence_json": r.supporting_evidence_json,
                "adjudicated_by": str(r.adjudicated_by),
                "created_at": _as_utc(r.created_at).isoformat(),  # type: ignore[union-attr]
            }
            for r in rows
        ],
    }
