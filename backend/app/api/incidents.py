"""Incident management, evidence linking, append-only notes, timeline, and human-approval APIs.

Security invariants:
- Authentication + RBAC + object-level authorization on every endpoint.
- Explicit server-side state transitions for incidents and recommendations.
- Concurrency-safe approval via row-level `FOR UPDATE` locking.
- Append-only notes (POST + GET only; zero UPDATE/DELETE endpoints).
- Zero automatic/destructive response execution; zero arbitrary filesystem paths.
- Every mutating action writes a hash-chained event via `write_audit_event`.
"""

from __future__ import annotations

import secrets
import uuid
from datetime import UTC, datetime, timedelta
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import desc, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.deps import require_admin_or_analyst, require_admin_or_auditor, require_any_role
from app.core.db import get_db
from app.models.entities import (
    AuditLog,
    Incident,
    IncidentEvidenceLink,
    IncidentNote,
    IngestionJob,
    ResponseRecommendation,
    User,
)
from app.services.audit import verify_audit_chain, write_audit_event

router = APIRouter(prefix="/api/v1/incidents", tags=["incidents"])

IncidentStatus = Literal["open", "investigating", "contained", "resolved", "closed"]
Severity = Literal["critical", "high", "medium", "low", "info"]
ActionType = Literal[
    "investigate_host",
    "review_connections",
    "verify_reputation",
    "firewall_rule_draft",
    "host_isolation_advisory",
    "suricata_rule_draft",
    "ioc_watchlist",
]
DecisionAction = Literal["approve", "reject", "cancel"]

_ALLOWED_INCIDENT_TRANSITIONS: dict[str, frozenset[str]] = {
    "open": frozenset({"investigating", "contained", "resolved", "closed"}),
    "investigating": frozenset({"contained", "resolved", "closed"}),
    "contained": frozenset({"investigating", "resolved", "closed"}),
    "resolved": frozenset({"closed", "investigating"}),
    "closed": frozenset({"open"}),  # Reopen: strictly admin-only + mandatory reason
}


class IncidentCreateRequest(BaseModel):
    title: str = Field(min_length=3, max_length=256)
    summary: str = Field(default="", max_length=10_000)
    severity: Severity = "medium"
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)


class IncidentUpdateRequest(BaseModel):
    title: str | None = Field(default=None, min_length=3, max_length=256)
    summary: str | None = Field(default=None, max_length=10_000)
    severity: Severity | None = None
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    reason: str = Field(default="", max_length=1000)


class AssignRequest(BaseModel):
    lead_analyst_id: uuid.UUID
    reason: str = Field(default="", max_length=1000)


class StatusChangeRequest(BaseModel):
    status: IncidentStatus
    reason: str = Field(default="", max_length=1000)


class EvidenceLinkRequest(BaseModel):
    ingestion_job_id: uuid.UUID
    description: str = Field(default="", max_length=512)


class NoteCreateRequest(BaseModel):
    note_markdown: str = Field(min_length=1, max_length=10_000)


class RecommendationCreateRequest(BaseModel):
    action_type: ActionType
    target_ref: str = Field(min_length=1, max_length=256)
    rationale: str = Field(min_length=5, max_length=4000)
    expires_in_hours: int = Field(default=72, ge=1, le=720)


class RecommendationDecisionRequest(BaseModel):
    decision: DecisionAction
    comment: str = Field(default="", max_length=2000)


def _as_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def _get_authorized_incident(
    db: Session,
    incident_id: uuid.UUID,
    user: User,
    *,
    write: bool = False,
) -> Incident:
    inc = db.get(Incident, incident_id)
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    if write and user.role == "auditor":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="Auditors have read-only access"
        )
    if user.role == "analyst" and inc.lead_analyst_id != user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Not authorized for this incident",
        )
    return inc


def _serialize_incident(inc: Incident) -> dict:
    return {
        "id": str(inc.id),
        "case_number": inc.case_number,
        "title": inc.title,
        "summary": inc.summary,
        "severity": inc.severity,
        "confidence": inc.confidence,
        "status": inc.status,
        "lead_analyst_id": str(inc.lead_analyst_id),
        "created_at": _as_utc(inc.created_at).isoformat(),  # type: ignore[union-attr]
        "closed_at": _as_utc(inc.closed_at).isoformat() if inc.closed_at else None,
    }


def _serialize_note(n: IncidentNote) -> dict:
    return {
        "id": str(n.id),
        "incident_id": str(n.incident_id),
        "author_id": str(n.author_id),
        "note_markdown": n.note_markdown,
        "created_at": _as_utc(n.created_at).isoformat(),  # type: ignore[union-attr]
    }


def _serialize_evidence(e: IncidentEvidenceLink) -> dict:
    return {
        "id": str(e.id),
        "incident_id": str(e.incident_id),
        "ingestion_job_id": str(e.ingestion_job_id),
        "evidence_sha256": e.evidence_sha256,
        "description": e.description,
        "linked_by": str(e.linked_by),
        "linked_at": _as_utc(e.linked_at).isoformat(),  # type: ignore[union-attr]
    }


def _serialize_rec(r: ResponseRecommendation) -> dict:
    return {
        "id": str(r.id),
        "incident_id": str(r.incident_id),
        "action_type": r.action_type,
        "target_ref": r.target_ref,
        "rationale": r.rationale,
        "status": r.status,
        "created_by": str(r.created_by) if r.created_by else None,
        "created_at": _as_utc(r.created_at).isoformat() if r.created_at else None,
        "expires_at": _as_utc(r.expires_at).isoformat() if r.expires_at else None,
        "approved_by": str(r.approved_by) if r.approved_by else None,
        "approved_at": _as_utc(r.approved_at).isoformat() if r.approved_at else None,
        "approval_comment": r.approval_comment,
    }


@router.post("", status_code=status.HTTP_201_CREATED)
def create_incident(
    payload: IncidentCreateRequest,
    user: User = Depends(require_admin_or_analyst),
    db: Session = Depends(get_db),
) -> dict:
    case_number = f"CS-{datetime.now(UTC).strftime('%Y%m%d')}-{secrets.token_hex(4).upper()}"
    inc = Incident(
        case_number=case_number,
        title=payload.title.strip(),
        summary=payload.summary.strip(),
        severity=payload.severity,
        confidence=payload.confidence,
        status="open",
        lead_analyst_id=user.id,
        created_at=datetime.now(UTC),
    )
    db.add(inc)
    db.commit()
    db.refresh(inc)

    write_audit_event(
        db,
        actor_user_id=user.id,
        action="incident_created",
        resource_type="incident",
        resource_id=str(inc.id),
        outcome="success",
        details_json={"case_number": inc.case_number, "severity": inc.severity},
    )
    return _serialize_incident(inc)


@router.get("")
def list_incidents(
    status_filter: IncidentStatus | None = Query(default=None, alias="status"),
    severity: Severity | None = Query(default=None),
    lead_analyst_id: uuid.UUID | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    user: User = Depends(require_any_role),
    db: Session = Depends(get_db),
) -> dict:
    stmt = select(Incident)
    if user.role == "analyst":
        stmt = stmt.where(Incident.lead_analyst_id == user.id)
    elif lead_analyst_id is not None:
        stmt = stmt.where(Incident.lead_analyst_id == lead_analyst_id)
    if status_filter is not None:
        stmt = stmt.where(Incident.status == status_filter)
    if severity is not None:
        stmt = stmt.where(Incident.severity == severity)

    rows = (
        db.execute(stmt.order_by(desc(Incident.created_at)).offset(offset).limit(limit))
        .scalars()
        .all()
    )
    return {"limit": limit, "offset": offset, "items": [_serialize_incident(i) for i in rows]}


@router.get("/{incident_id}")
def get_incident(
    incident_id: uuid.UUID,
    user: User = Depends(require_any_role),
    db: Session = Depends(get_db),
) -> dict:
    inc = _get_authorized_incident(db, incident_id, user, write=False)
    return _serialize_incident(inc)


@router.patch("/{incident_id}")
def update_incident(
    incident_id: uuid.UUID,
    payload: IncidentUpdateRequest,
    user: User = Depends(require_admin_or_analyst),
    db: Session = Depends(get_db),
) -> dict:
    inc = _get_authorized_incident(db, incident_id, user, write=True)
    changes: dict[str, dict[str, object]] = {}

    if payload.title is not None and payload.title.strip() != inc.title:
        changes["title"] = {"from": inc.title, "to": payload.title.strip()}
        inc.title = payload.title.strip()
    if payload.summary is not None and payload.summary.strip() != inc.summary:
        changes["summary"] = {"updated": True}
        inc.summary = payload.summary.strip()
    if payload.severity is not None and payload.severity != inc.severity:
        changes["severity"] = {"from": inc.severity, "to": payload.severity}
        inc.severity = payload.severity
    if payload.confidence is not None and payload.confidence != inc.confidence:
        changes["confidence"] = {"from": inc.confidence, "to": payload.confidence}
        inc.confidence = payload.confidence

    if changes:
        db.commit()
        db.refresh(inc)
        write_audit_event(
            db,
            actor_user_id=user.id,
            action="incident_updated",
            resource_type="incident",
            resource_id=str(inc.id),
            outcome="success",
            details_json={"changes": changes, "reason": payload.reason.strip()[:500]},
        )
    return _serialize_incident(inc)


@router.post("/{incident_id}/assign")
def assign_incident(
    incident_id: uuid.UUID,
    payload: AssignRequest,
    user: User = Depends(require_any_role),
    db: Session = Depends(get_db),
) -> dict:
    if user.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only administrators can reassign incidents",
        )
    inc = _get_authorized_incident(db, incident_id, user, write=True)
    target = db.get(User, payload.lead_analyst_id)
    if target is None or not target.is_active or target.role not in {"admin", "analyst"}:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Target assignee must be an active admin or analyst",
        )
    prev = str(inc.lead_analyst_id)
    inc.lead_analyst_id = target.id
    db.commit()
    db.refresh(inc)

    write_audit_event(
        db,
        actor_user_id=user.id,
        action="incident_assigned",
        resource_type="incident",
        resource_id=str(inc.id),
        outcome="success",
        details_json={"from_user": prev, "to_user": str(target.id), "reason": payload.reason[:500]},
    )
    return _serialize_incident(inc)


@router.post("/{incident_id}/status")
def change_incident_status(
    incident_id: uuid.UUID,
    payload: StatusChangeRequest,
    user: User = Depends(require_admin_or_analyst),
    db: Session = Depends(get_db),
) -> dict:
    inc = _get_authorized_incident(db, incident_id, user, write=True)
    current = inc.status
    target = payload.status
    if target == current:
        return _serialize_incident(inc)

    allowed = _ALLOWED_INCIDENT_TRANSITIONS.get(current, frozenset())
    if target not in allowed:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Invalid status transition: {current} -> {target}",
        )

    is_reopen = current == "closed" and target == "open"
    if is_reopen and user.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only administrators can reopen a closed incident",
        )
    if (target == "closed" or is_reopen) and not payload.reason.strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="A reason is required to close or reopen an incident",
        )

    now = datetime.now(UTC)
    inc.status = target
    inc.closed_at = now if target == "closed" else None
    db.commit()
    db.refresh(inc)

    write_audit_event(
        db,
        actor_user_id=user.id,
        action="incident_reopened" if is_reopen else "incident_status_changed",
        resource_type="incident",
        resource_id=str(inc.id),
        outcome="success",
        details_json={"from": current, "to": target, "reason": payload.reason.strip()[:500]},
    )
    return _serialize_incident(inc)


@router.post("/{incident_id}/evidence", status_code=status.HTTP_201_CREATED)
def link_evidence(
    incident_id: uuid.UUID,
    payload: EvidenceLinkRequest,
    user: User = Depends(require_admin_or_analyst),
    db: Session = Depends(get_db),
) -> dict:
    inc = _get_authorized_incident(db, incident_id, user, write=True)
    job = db.get(IngestionJob, payload.ingestion_job_id)
    if job is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Referenced ingestion job not found",
        )
    link = IncidentEvidenceLink(
        incident_id=inc.id,
        ingestion_job_id=job.id,
        evidence_sha256=job.file_sha256,
        description=payload.description.strip(),
        linked_by=user.id,
        linked_at=datetime.now(UTC),
    )
    db.add(link)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Evidence job is already linked to this incident",
        ) from exc
    db.refresh(link)

    write_audit_event(
        db,
        actor_user_id=user.id,
        action="incident_evidence_linked",
        resource_type="incident",
        resource_id=str(inc.id),
        outcome="success",
        details_json={"ingestion_job_id": str(job.id), "evidence_sha256": job.file_sha256},
    )
    return _serialize_evidence(link)


@router.get("/{incident_id}/evidence")
def list_evidence(
    incident_id: uuid.UUID,
    user: User = Depends(require_any_role),
    db: Session = Depends(get_db),
) -> dict:
    inc = _get_authorized_incident(db, incident_id, user, write=False)
    rows = (
        db.execute(
            select(IncidentEvidenceLink)
            .where(IncidentEvidenceLink.incident_id == inc.id)
            .order_by(IncidentEvidenceLink.linked_at)
        )
        .scalars()
        .all()
    )
    return {"items": [_serialize_evidence(r) for r in rows]}


@router.post("/{incident_id}/notes", status_code=status.HTTP_201_CREATED)
def add_note(
    incident_id: uuid.UUID,
    payload: NoteCreateRequest,
    user: User = Depends(require_admin_or_analyst),
    db: Session = Depends(get_db),
) -> dict:
    inc = _get_authorized_incident(db, incident_id, user, write=True)
    note = IncidentNote(
        incident_id=inc.id,
        author_id=user.id,
        note_markdown=payload.note_markdown.strip(),
        created_at=datetime.now(UTC),
    )
    db.add(note)
    db.commit()
    db.refresh(note)

    write_audit_event(
        db,
        actor_user_id=user.id,
        action="incident_note_added",
        resource_type="incident",
        resource_id=str(inc.id),
        outcome="success",
        details_json={"note_id": str(note.id)},
    )
    return _serialize_note(note)


@router.get("/{incident_id}/notes")
def list_notes(
    incident_id: uuid.UUID,
    limit: int = Query(default=100, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    user: User = Depends(require_any_role),
    db: Session = Depends(get_db),
) -> dict:
    inc = _get_authorized_incident(db, incident_id, user, write=False)
    rows = (
        db.execute(
            select(IncidentNote)
            .where(IncidentNote.incident_id == inc.id)
            .order_by(IncidentNote.created_at)
            .offset(offset)
            .limit(limit)
        )
        .scalars()
        .all()
    )
    return {"items": [_serialize_note(n) for n in rows]}


@router.post("/{incident_id}/recommendations", status_code=status.HTTP_201_CREATED)
def create_recommendation(
    incident_id: uuid.UUID,
    payload: RecommendationCreateRequest,
    user: User = Depends(require_admin_or_analyst),
    db: Session = Depends(get_db),
) -> dict:
    inc = _get_authorized_incident(db, incident_id, user, write=True)
    now = datetime.now(UTC)
    rec = ResponseRecommendation(
        incident_id=inc.id,
        action_type=payload.action_type,
        target_ref=payload.target_ref.strip(),
        rationale=payload.rationale.strip(),
        status="proposed",
        created_by=user.id,
        created_at=now,
        expires_at=now + timedelta(hours=payload.expires_in_hours),
    )
    db.add(rec)
    db.commit()
    db.refresh(rec)

    write_audit_event(
        db,
        actor_user_id=user.id,
        action="response_recommendation_created",
        resource_type="incident",
        resource_id=str(inc.id),
        outcome="success",
        details_json={"recommendation_id": str(rec.id), "action_type": rec.action_type},
    )
    return _serialize_rec(rec)


@router.get("/{incident_id}/recommendations")
def list_recommendations(
    incident_id: uuid.UUID,
    user: User = Depends(require_any_role),
    db: Session = Depends(get_db),
) -> dict:
    inc = _get_authorized_incident(db, incident_id, user, write=False)
    rows = (
        db.execute(
            select(ResponseRecommendation)
            .where(ResponseRecommendation.incident_id == inc.id)
            .order_by(desc(ResponseRecommendation.created_at))
        )
        .scalars()
        .all()
    )
    return {"items": [_serialize_rec(r) for r in rows]}


@router.post("/{incident_id}/recommendations/{rec_id}/decision")
def decide_recommendation(
    incident_id: uuid.UUID,
    rec_id: uuid.UUID,
    payload: RecommendationDecisionRequest,
    user: User = Depends(require_admin_or_analyst),
    db: Session = Depends(get_db),
) -> dict:
    inc = _get_authorized_incident(db, incident_id, user, write=True)
    if payload.decision in {"approve", "reject"} and user.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Human approval/rejection requires administrator role",
        )
    if payload.decision in {"reject", "cancel"} and not payload.comment.strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="A comment/reason is required to reject or cancel a recommendation",
        )

    # Row-level lock prevents concurrent duplicate approval on PostgreSQL 16
    rec = db.execute(
        select(ResponseRecommendation)
        .where(
            ResponseRecommendation.id == rec_id,
            ResponseRecommendation.incident_id == inc.id,
        )
        .with_for_update()
    ).scalar_one_or_none()
    if rec is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Recommendation not found"
        )
    if payload.decision == "cancel" and user.role == "analyst" and rec.created_by != user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Analysts may only cancel their own recommendations",
        )
    if rec.status != "proposed":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Recommendation is already {rec.status}; cannot apply {payload.decision}",
        )

    now = datetime.now(UTC)
    if rec.expires_at is not None and _as_utc(rec.expires_at) <= now:  # type: ignore[operator]
        rec.status = "expired"
        db.commit()
        write_audit_event(
            db,
            actor_user_id=user.id,
            action="response_recommendation_expired",
            resource_type="incident",
            resource_id=str(inc.id),
            outcome="denied",
            details_json={"recommendation_id": str(rec.id)},
        )
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Recommendation has expired and cannot be decided",
        )

    status_map = {"approve": "approved", "reject": "rejected", "cancel": "cancelled"}
    rec.status = status_map[payload.decision]
    rec.approved_by = user.id
    rec.approved_at = now
    rec.approval_comment = payload.comment.strip()
    db.commit()
    db.refresh(rec)

    write_audit_event(
        db,
        actor_user_id=user.id,
        action=f"response_recommendation_{rec.status}",
        resource_type="incident",
        resource_id=str(inc.id),
        outcome="success",
        details_json={"recommendation_id": str(rec.id), "action_type": rec.action_type},
    )
    return _serialize_rec(rec)


@router.get("/{incident_id}/timeline")
def get_incident_timeline(
    incident_id: uuid.UUID,
    user: User = Depends(require_any_role),
    db: Session = Depends(get_db),
) -> dict:
    inc = _get_authorized_incident(db, incident_id, user, write=False)
    events: list[dict] = [
        {
            "type": "incident_created",
            "timestamp": _as_utc(inc.created_at).isoformat(),  # type: ignore[union-attr]
            "actor_id": str(inc.lead_analyst_id),
            "summary": f"Incident {inc.case_number} created ({inc.severity})",
        }
    ]
    for n in db.execute(select(IncidentNote).where(IncidentNote.incident_id == inc.id)).scalars():
        events.append(
            {
                "type": "note_added",
                "timestamp": _as_utc(n.created_at).isoformat(),  # type: ignore[union-attr]
                "actor_id": str(n.author_id),
                "summary": n.note_markdown[:240],
                "ref_id": str(n.id),
            }
        )
    for e in db.execute(
        select(IncidentEvidenceLink).where(IncidentEvidenceLink.incident_id == inc.id)
    ).scalars():
        events.append(
            {
                "type": "evidence_linked",
                "timestamp": _as_utc(e.linked_at).isoformat(),  # type: ignore[union-attr]
                "actor_id": str(e.linked_by),
                "summary": f"Linked ingestion job {e.ingestion_job_id}",
                "ref_id": str(e.id),
            }
        )
    for r in db.execute(
        select(ResponseRecommendation).where(ResponseRecommendation.incident_id == inc.id)
    ).scalars():
        if r.created_at:
            events.append(
                {
                    "type": "recommendation_created",
                    "timestamp": _as_utc(r.created_at).isoformat(),  # type: ignore[union-attr]
                    "actor_id": str(r.created_by) if r.created_by else None,
                    "summary": f"Proposed {r.action_type} on {r.target_ref}",
                    "ref_id": str(r.id),
                }
            )
        if r.approved_at and r.status != "proposed":
            events.append(
                {
                    "type": f"recommendation_{r.status}",
                    "timestamp": _as_utc(r.approved_at).isoformat(),  # type: ignore[union-attr]
                    "actor_id": str(r.approved_by) if r.approved_by else None,
                    "summary": f"Recommendation {r.status}: {r.approval_comment or ''}".strip(),
                    "ref_id": str(r.id),
                }
            )
    events.sort(key=lambda item: item["timestamp"])
    return {"incident_id": str(inc.id), "events": events}


@router.get("/{incident_id}/audit")
def get_incident_audit(
    incident_id: uuid.UUID,
    limit: int = Query(default=100, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    _user: User = Depends(require_admin_or_auditor),
    db: Session = Depends(get_db),
) -> dict:
    inc = db.get(Incident, incident_id)
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    chain_valid, total_entries, broken_at_id = verify_audit_chain(db)
    rows = (
        db.execute(
            select(AuditLog)
            .where(AuditLog.resource_type == "incident", AuditLog.resource_id == str(inc.id))
            .order_by(desc(AuditLog.id))
            .offset(offset)
            .limit(limit)
        )
        .scalars()
        .all()
    )
    return {
        "incident_id": str(inc.id),
        "chain_valid": chain_valid,
        "total_chain_entries": total_entries,
        "first_broken_id": broken_at_id,
        "items": [
            {
                "id": r.id,
                "actor_user_id": str(r.actor_user_id) if r.actor_user_id else None,
                "action": r.action,
                "outcome": r.outcome,
                "details_json": r.details_json,
                "prev_hash": r.prev_hash,
                "entry_hash": r.entry_hash,
                "created_at": _as_utc(r.created_at).isoformat(),  # type: ignore[union-attr]
            }
            for r in rows
        ],
    }
