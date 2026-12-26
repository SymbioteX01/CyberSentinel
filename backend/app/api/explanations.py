"""Authenticated Explainable AI (SHAP) APIs (`/api/v1/explanations`).

Security & governance invariants:
- Authentication + RBAC + object-level authorization (`analyst` scoped to jobs they
  uploaded; `admin` and `auditor` permitted across all jobs; `auditor` cannot trigger generation).
- Zero arbitrary file paths or raw client-supplied feature vectors accepted.
- Sensitive network identifiers (`src_ip`, `dst_ip`) excluded from explanation payloads & audit logs.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Literal

from cybersentinel_core import ExplainerType, ExplanationStatus
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.api.deps import require_admin_or_analyst, require_any_role
from app.core.config import get_settings
from app.core.db import get_db
from app.ml.explainer import ExplanationPreconditionError, explain_detection
from app.models.entities import Detection, FlaggedEvent, IngestionJob, User, XAIExplanation
from app.services.audit import write_audit_event

router = APIRouter(prefix="/api/v1/explanations", tags=["explanations"])

ExplainerTypeFilter = Literal["shap_linear", "shap_tree", "rule_trace"]
ExplanationStatusFilter = Literal["completed", "completed_with_ood_warning"]


def _as_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def _serialize_explanation(exp: XAIExplanation, *, idempotent_replay: bool | None = None) -> dict:
    computed = _as_utc(exp.computed_at)
    payload = {
        "id": str(exp.id),
        "detection_id": str(exp.detection_id),
        "ingestion_job_id": str(exp.ingestion_id) if exp.ingestion_id else None,
        "model_id": str(exp.model_id) if exp.model_id else None,
        "model_version": exp.model_version,
        "model_artifact_sha256": exp.model_artifact_sha256,
        "feature_schema_version": exp.feature_schema_version,
        "feature_profile": exp.feature_profile,
        "explanation_schema_version": exp.explanation_schema_version,
        "explainer_type": exp.explainer_type,
        "explanation_method": exp.explanation_method,
        "explanation_version": exp.explanation_version,
        "output_space": exp.output_space,
        "base_value": exp.base_value,
        "model_output": exp.model_output,
        "contributions": exp.top_features,
        "feature_values": exp.feature_values_json,
        "missing_evidence": exp.missing_evidence,
        "calibration_notes": exp.calibration_notes,
        "limitations": exp.limitations_json,
        "provenance": exp.provenance_json,
        "explanation_status": exp.explanation_status,
        "computed_at": computed.isoformat() if computed else None,
    }
    if idempotent_replay is not None:
        payload["idempotent_replay"] = idempotent_replay
    return payload


def _authorize_detection_for_xai(
    db: Session,
    detection_id: uuid.UUID,
    user: User,
    *,
    action: str,
) -> Detection:
    det = db.get(Detection, detection_id)
    if det is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Detection not found")

    fe = db.get(FlaggedEvent, det.event_id)
    target_job_id = det.ingestion_id or (fe.ingestion_id if fe else None)
    job = db.get(IngestionJob, target_job_id) if target_job_id else None
    if user.role == "analyst" and (job is None or job.uploaded_by != user.id):
        write_audit_event(
            db,
            actor_user_id=user.id,
            action=action,
            resource_type="detection",
            resource_id=str(detection_id),
            outcome="denied",
            details_json={"reason": "object_ownership_required"},
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Analysts may only access explanations for their own ingestion jobs",
        )
    return det


def _authorize_explanation_read(
    db: Session,
    exp: XAIExplanation,
    user: User,
) -> XAIExplanation:
    target_job_id = exp.ingestion_id
    if target_job_id is None:
        det = db.get(Detection, exp.detection_id)
        if det is not None:
            fe = db.get(FlaggedEvent, det.event_id)
            target_job_id = det.ingestion_id or (fe.ingestion_id if fe else None)
    job = db.get(IngestionJob, target_job_id) if target_job_id else None
    if user.role == "analyst" and (job is None or job.uploaded_by != user.id):
        write_audit_event(
            db,
            actor_user_id=user.id,
            action="xai_explanation_read_denied",
            resource_type="xai_explanation",
            resource_id=str(exp.id),
            outcome="denied",
            details_json={"reason": "object_ownership_required"},
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Analysts may only access explanations for their own ingestion jobs",
        )
    return exp


@router.post("/run/{detection_id}")
def generate_detection_explanation(
    detection_id: uuid.UUID,
    user: User = Depends(require_admin_or_analyst),
    db: Session = Depends(get_db),
) -> dict:
    """Compute or replay a deterministic SHAP explanation for an ML detection."""
    _authorize_detection_for_xai(db, detection_id, user, action="xai_explanation_run_denied")
    settings = get_settings()
    try:
        res = explain_detection(
            db,
            detection_id=detection_id,
            actor_user_id=user.id,
            models_root=settings.cs_models_dir,
        )
    except ExplanationPreconditionError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.code) from exc

    return _serialize_explanation(res.explanation, idempotent_replay=res.idempotent_replay)


@router.get("")
def list_explanations(
    detection_id: uuid.UUID | None = Query(default=None),
    job_id: uuid.UUID | None = Query(default=None),
    model_id: uuid.UUID | None = Query(default=None),
    explainer_type: ExplainerTypeFilter | None = Query(default=None),
    explanation_status: ExplanationStatusFilter | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    user: User = Depends(require_any_role),
    db: Session = Depends(get_db),
) -> dict:
    """List persisted SHAP explanations with RBAC object scoping and pagination."""
    _ = (ExplainerType, ExplanationStatus)
    stmt = select(XAIExplanation)
    if user.role == "analyst":
        stmt = stmt.join(
            IngestionJob, XAIExplanation.ingestion_id == IngestionJob.id
        ).where(IngestionJob.uploaded_by == user.id)
    if detection_id is not None:
        stmt = stmt.where(XAIExplanation.detection_id == detection_id)
    if job_id is not None:
        stmt = stmt.where(XAIExplanation.ingestion_id == job_id)
    if model_id is not None:
        stmt = stmt.where(XAIExplanation.model_id == model_id)
    if explainer_type is not None:
        stmt = stmt.where(XAIExplanation.explainer_type == explainer_type)
    if explanation_status is not None:
        stmt = stmt.where(XAIExplanation.explanation_status == explanation_status)

    rows = (
        db.execute(stmt.order_by(desc(XAIExplanation.computed_at)).offset(offset).limit(limit))
        .scalars()
        .all()
    )
    return {"limit": limit, "offset": offset, "items": [_serialize_explanation(r) for r in rows]}


@router.get("/by-detection/{detection_id}")
def get_explanation_by_detection(
    detection_id: uuid.UUID,
    user: User = Depends(require_any_role),
    db: Session = Depends(get_db),
) -> dict:
    """Retrieve the persisted explanation for a specific detection ID."""
    _authorize_detection_for_xai(db, detection_id, user, action="xai_explanation_read_denied")
    exp = db.execute(
        select(XAIExplanation).where(XAIExplanation.detection_id == detection_id)
    ).scalar_one_or_none()
    if exp is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Explanation not found")
    return _serialize_explanation(exp)


@router.get("/{explanation_id}")
def get_explanation(
    explanation_id: uuid.UUID,
    user: User = Depends(require_any_role),
    db: Session = Depends(get_db),
) -> dict:
    """Retrieve one persisted explanation by explanation ID."""
    exp = db.get(XAIExplanation, explanation_id)
    if exp is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Explanation not found")
    _authorize_explanation_read(db, exp, user)
    return _serialize_explanation(exp)
