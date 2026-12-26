"""Authenticated ML Model Governance, Metadata, Status & Approval APIs (`/api/v1/models`).

Security invariants:
- Never exposes local filesystem paths (`artifact_uri`, server paths stay internal).
- Analysts see approved models only; admins & auditors may inspect unapproved/revoked models.
- Only `admin` may approve or roll back active inference models (audited via `write_audit_event`).
- Approval requires recorded evaluation metrics + SHA-256 artifact verification.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from cybersentinel_core import ModelApprovalStatus
from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.api.deps import require_any_role, require_roles
from app.core.config import get_settings
from app.core.db import get_db
from app.ml.serialization import check_model_artifact_status
from app.ml.trainer import approve_model, rollback_model
from app.models.entities import Dataset, MLModel, ModelEvaluation, User
from app.services.audit import write_audit_event

router = APIRouter(prefix="/api/v1/models", tags=["models"])
require_admin = require_roles("admin")


class ModelApprovalRequest(BaseModel):
    activate: bool = True


class ModelRollbackRequest(BaseModel):
    reason: str = Field(min_length=3, max_length=500)


def _as_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def _serialize_model(
    m: MLModel,
    *,
    dataset: Dataset | None = None,
    latest_eval: ModelEvaluation | None = None,
) -> dict:
    return {
        "id": str(m.id),
        "name": m.name,
        "version": m.version,
        "task_type": m.task_type,
        "algorithm": m.algorithm,
        "feature_profile": m.feature_profile,
        "feature_schema_version": m.feature_schema_version,
        "feature_names": m.feature_names_json,
        "preprocessing_config": m.preprocessing_config_json,
        "artifact_sha256": m.artifact_sha256,
        "calibration_method": m.calibration_method,
        "ood_threshold": m.ood_threshold,
        "approval_status": m.approval_status,
        "is_active": m.is_active,
        "approved_by": str(m.approved_by) if m.approved_by else None,
        "approved_at": _as_utc(m.approved_at).isoformat() if m.approved_at else None,
        "known_limitations": m.known_limitations,
        "created_at": _as_utc(m.created_at).isoformat() if m.created_at else None,
        "training_dataset": (
            {
                "id": str(dataset.id),
                "name": dataset.name,
                "source_name": dataset.source_name,
                "extractor_tool": dataset.extractor_tool,
                "row_count": dataset.row_count,
                "split_policy": dataset.split_policy,
                "embargo_minutes": dataset.embargo_minutes,
            }
            if dataset
            else {"id": str(m.training_dataset_id)}
        ),
        "latest_evaluation": (
            {
                "id": str(latest_eval.id),
                "split_type": latest_eval.split_type,
                "embargo_minutes": latest_eval.embargo_minutes,
                "precision": latest_eval.precision,
                "recall": latest_eval.recall,
                "macro_f1": latest_eval.macro_f1,
                "fpr": latest_eval.fpr,
                "pr_auc": latest_eval.pr_auc,
                "roc_auc": latest_eval.roc_auc,
                "ece": latest_eval.ece,
                "brier_score": latest_eval.brier_score,
                "confusion_matrix": latest_eval.confusion_matrix,
                "latency_p95_ms": latest_eval.latency_p95_ms,
                "throughput_eps": latest_eval.throughput_eps,
                "evaluated_at": _as_utc(latest_eval.evaluated_at).isoformat()
                if latest_eval.evaluated_at
                else None,
            }
            if latest_eval
            else None
        ),
    }


def _authorize_model_read(db: Session, model_id: uuid.UUID, user: User) -> MLModel:
    m = db.get(MLModel, model_id)
    if m is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Model not found")
    if (
        user.role == "analyst"
        and m.approval_status != ModelApprovalStatus.APPROVED.value
    ):
        write_audit_event(
            db,
            actor_user_id=user.id,
            action="ml_model_read_denied",
            resource_type="ml_model",
            resource_id=str(model_id),
            outcome="denied",
            details_json={"approval_status": m.approval_status},
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Analysts may only view approved models",
        )
    return m


@router.get("")
def list_models(
    include_unapproved: bool = Query(default=False),
    task_type: str | None = Query(default=None, max_length=32),
    feature_profile: str | None = Query(default=None, max_length=32),
    active_only: bool = Query(default=False),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    user: User = Depends(require_any_role),
    db: Session = Depends(get_db),
) -> dict:
    """List approved models (and unapproved models for admins/auditors when requested)."""
    if include_unapproved and user.role == "analyst":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only administrators and auditors may list unapproved models",
        )

    stmt = select(MLModel)
    if not include_unapproved:
        stmt = stmt.where(MLModel.approval_status == ModelApprovalStatus.APPROVED.value)
    if active_only:
        stmt = stmt.where(MLModel.is_active.is_(True))
    if task_type is not None:
        stmt = stmt.where(MLModel.task_type == task_type)
    if feature_profile is not None:
        stmt = stmt.where(MLModel.feature_profile == feature_profile)

    rows = (
        db.execute(stmt.order_by(desc(MLModel.created_at)).offset(offset).limit(limit))
        .scalars()
        .all()
    )
    items = []
    for m in rows:
        ds = db.get(Dataset, m.training_dataset_id)
        ev = (
            db.execute(
                select(ModelEvaluation)
                .where(ModelEvaluation.model_id == m.id)
                .order_by(desc(ModelEvaluation.evaluated_at))
                .limit(1)
            )
            .scalars()
            .first()
        )
        items.append(_serialize_model(m, dataset=ds, latest_eval=ev))
    return {"limit": limit, "offset": offset, "items": items}


@router.get("/{model_id}")
def get_model(
    model_id: uuid.UUID,
    user: User = Depends(require_any_role),
    db: Session = Depends(get_db),
) -> dict:
    m = _authorize_model_read(db, model_id, user)
    ds = db.get(Dataset, m.training_dataset_id)
    ev = (
        db.execute(
            select(ModelEvaluation)
            .where(ModelEvaluation.model_id == m.id)
            .order_by(desc(ModelEvaluation.evaluated_at))
            .limit(1)
        )
        .scalars()
        .first()
    )
    return _serialize_model(m, dataset=ds, latest_eval=ev)


@router.get("/{model_id}/status")
def get_model_status(
    model_id: uuid.UUID,
    user: User = Depends(require_any_role),
    db: Session = Depends(get_db),
) -> dict:
    """Check model artifact integrity, SHA-256 verification, approval state, and schema fit."""
    m = _authorize_model_read(db, model_id, user)
    settings = get_settings()
    status_info = check_model_artifact_status(settings.cs_models_dir, m)
    return {
        "id": str(m.id),
        "name": m.name,
        "version": m.version,
        "task_type": m.task_type,
        "algorithm": m.algorithm,
        "feature_profile": m.feature_profile,
        "feature_schema_version": m.feature_schema_version,
        "approval_status": m.approval_status,
        "is_active": m.is_active,
        **status_info,
    }


@router.post("/{model_id}/approve")
def approve_model_endpoint(
    model_id: uuid.UUID,
    payload: ModelApprovalRequest | None = None,
    user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict:
    """Admin-only promotion of a validated, SHA-256-verified model into active inference."""
    settings = get_settings()
    req = payload or ModelApprovalRequest()
    try:
        m = approve_model(
            db,
            model_id=model_id,
            models_root=settings.cs_models_dir,
            approver_user_id=user.id,
            activate=req.activate,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    return _serialize_model(m, dataset=db.get(Dataset, m.training_dataset_id))


@router.post("/{model_id}/rollback")
def rollback_model_endpoint(
    model_id: uuid.UUID,
    payload: ModelRollbackRequest,
    user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict:
    """Admin-only rollback to a previously approved model version."""
    try:
        m = rollback_model(
            db,
            model_id=model_id,
            actor_user_id=user.id,
            reason=payload.reason,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    return _serialize_model(m, dataset=db.get(Dataset, m.training_dataset_id))
