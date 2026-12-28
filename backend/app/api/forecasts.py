"""Authenticated, tenant-scoped D4.1 predictive escalation forecast APIs."""

from __future__ import annotations

import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.api.deps import require_admin_or_analyst, require_any_role
from app.core.db import get_db
from app.ml.dataset_acquisition import (
    ManifestValidationError,
    get_dataset_suitability_catalog,
    validate_manifest_dict,
)
from app.ml.escalation_readiness import assess_escalation_data_readiness
from app.models.entities import (
    EscalationForecast,
    EscalationForecastExplanation,
    EscalationForecastFeature,
    EscalationModelEvaluation,
    MLModel,
    User,
)
from app.services.forecast_service import ForecastError, generate_episode_forecast

router = APIRouter(prefix="/api/v1/forecasts", tags=["forecasts"])


class GenerateForecastRequest(BaseModel):
    observation_cutoff_utc: datetime | None = None
    model_id: uuid.UUID | None = None
    min_completeness: float = Field(default=0.6, ge=0.0, le=1.0)
    min_history_minutes: float = Field(default=0.0, ge=0.0)


def _serialize_forecast(f: EscalationForecast) -> dict:
    return {
        "id": str(f.id),
        "owner_id": str(f.owner_id),
        "episode_id": str(f.episode_id),
        "model_id": str(f.model_id) if f.model_id else None,
        "model_version": f.model_version,
        "feature_schema_version": f.feature_schema_version,
        "observation_cutoff_utc": f.observation_cutoff_utc.isoformat(),
        "status": f.status,
        "p_15m": f.p_15m,
        "p_30m": f.p_30m,
        "p_60m": f.p_60m,
        "uncertainty": f.uncertainty_json,
        "ood_status": f.ood_status,
        "ood_score": f.ood_score,
        "data_completeness": f.data_completeness,
        "evidence_refs": f.evidence_refs_json,
        "provenance": f.provenance_json,
        "created_at": f.created_at.isoformat(),
    }


@router.get("/readiness")
def get_readiness(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_any_role),
) -> dict:
    return assess_escalation_data_readiness(
        db,
        owner_id=current_user.id,
        is_admin=current_user.role in {"admin", "auditor"},
    )


@router.get("/datasets/catalog")
def get_datasets_catalog(
    _current_user: User = Depends(require_any_role),
) -> dict:
    return {"items": get_dataset_suitability_catalog()}


@router.post("/datasets/validate-manifest")
def validate_dataset_manifest(
    body: dict,
    _current_user: User = Depends(require_admin_or_analyst),
) -> dict:
    try:
        manifest = validate_manifest_dict(body)
    except ManifestValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"{exc.code}: {exc.message}",
        ) from exc
    return {
        "valid": True,
        "dataset_name": manifest.dataset_name,
        "dataset_version": manifest.dataset_version,
        "file_count": len(manifest.files),
        "has_independent_escalation_labels": manifest.has_independent_escalation_labels,
        "manifest_sha256": manifest.manifest_sha256(),
    }


@router.get("/models")
def list_forecast_models(
    db: Session = Depends(get_db),
    _current_user: User = Depends(require_any_role),
) -> dict:
    rows = (
        db.execute(
            select(MLModel)
            .where(MLModel.task_type == "escalation")
            .order_by(desc(MLModel.created_at))
        )
        .scalars()
        .all()
    )
    return {
        "items": [
            {
                "id": str(m.id),
                "name": m.name,
                "version": m.version,
                "algorithm": m.algorithm,
                "feature_schema_version": m.feature_schema_version,
                "approval_status": m.approval_status,
                "is_active": m.is_active,
                "artifact_sha256": m.artifact_sha256,
                "known_limitations": m.known_limitations,
                "created_at": m.created_at.isoformat(),
            }
            for m in rows
        ]
    }


@router.get("/evaluations")
def list_forecast_evaluations(
    model_id: uuid.UUID | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
    _current_user: User = Depends(require_any_role),
) -> dict:
    stmt = select(EscalationModelEvaluation).order_by(
        desc(EscalationModelEvaluation.evaluated_at)
    )
    if model_id is not None:
        stmt = stmt.where(EscalationModelEvaluation.model_id == model_id)
    rows = db.execute(stmt.limit(limit)).scalars().all()
    return {
        "items": [
            {
                "id": str(r.id),
                "model_id": str(r.model_id),
                "dataset_version": r.dataset_version,
                "feature_schema_version": r.feature_schema_version,
                "embargo_minutes": r.embargo_minutes,
                "horizon_minutes": r.horizon_minutes,
                "sample_count": r.sample_count,
                "positive_count": r.positive_count,
                "brier_score": r.brier_score,
                "brier_skill_score": r.brier_skill_score,
                "ece": r.ece,
                "roc_auc": r.roc_auc,
                "pr_auc": r.pr_auc,
                "precision": r.precision,
                "recall": r.recall,
                "f1": r.f1,
                "fpr_at_80_recall": r.fpr_at_80_recall,
                "baseline_comparison": r.baseline_comparison_json,
                "reliability_diagram": r.reliability_diagram_json,
                "split_manifest": r.split_manifest_json,
                "evaluated_at": r.evaluated_at.isoformat(),
            }
            for r in rows
        ]
    }


@router.post("/episodes/{episode_id}", status_code=status.HTTP_201_CREATED)
def create_episode_forecast(
    episode_id: uuid.UUID,
    body: GenerateForecastRequest | None = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin_or_analyst),
) -> dict:
    req = body or GenerateForecastRequest()
    try:
        forecast, replay = generate_episode_forecast(
            db,
            episode_id=episode_id,
            actor_user=current_user,
            observation_cutoff_utc=req.observation_cutoff_utc,
            model_id=req.model_id,
            min_completeness=req.min_completeness,
            min_history_minutes=req.min_history_minutes,
        )
    except ForecastError as exc:
        raise HTTPException(status_code=exc.http_status, detail={"code": exc.code, "message": exc.message}) from exc
    out = _serialize_forecast(forecast)
    out["idempotent_replay"] = replay
    return out


@router.get("")
def list_forecasts(
    episode_id: uuid.UUID | None = Query(default=None),
    forecast_status: str | None = Query(default=None, alias="status"),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_any_role),
) -> dict:
    stmt = select(EscalationForecast).order_by(desc(EscalationForecast.created_at))
    if current_user.role not in {"admin", "auditor"}:
        stmt = stmt.where(EscalationForecast.owner_id == current_user.id)
    if episode_id is not None:
        stmt = stmt.where(EscalationForecast.episode_id == episode_id)
    if forecast_status is not None:
        stmt = stmt.where(EscalationForecast.status == forecast_status)
    rows = db.execute(stmt.offset(offset).limit(limit)).scalars().all()
    return {"items": [_serialize_forecast(r) for r in rows], "limit": limit, "offset": offset}


@router.get("/{forecast_id}")
def get_forecast(
    forecast_id: uuid.UUID,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_any_role),
) -> dict:
    f = db.get(EscalationForecast, forecast_id)
    if f is None:
        raise HTTPException(status_code=404, detail="Forecast not found")
    if current_user.role not in {"admin", "auditor"} and f.owner_id != current_user.id:
        raise HTTPException(status_code=403, detail="Access denied")
    feat = db.execute(
        select(EscalationForecastFeature).where(
            EscalationForecastFeature.forecast_id == f.id
        )
    ).scalar_one_or_none()
    out = _serialize_forecast(f)
    out["features"] = (
        {
            "feature_schema_version": feat.feature_schema_version,
            "values": feat.feature_values_json,
            "missingness": feat.missingness_json,
            "feature_hash": feat.feature_hash,
        }
        if feat is not None
        else None
    )
    return out


@router.get("/{forecast_id}/explanation")
def get_forecast_explanation(
    forecast_id: uuid.UUID,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_any_role),
) -> dict:
    f = db.get(EscalationForecast, forecast_id)
    if f is None:
        raise HTTPException(status_code=404, detail="Forecast not found")
    if current_user.role not in {"admin", "auditor"} and f.owner_id != current_user.id:
        raise HTTPException(status_code=403, detail="Access denied")
    expl = db.execute(
        select(EscalationForecastExplanation).where(
            EscalationForecastExplanation.forecast_id == f.id
        )
    ).scalar_one_or_none()
    if expl is None:
        raise HTTPException(status_code=404, detail="Forecast explanation not found")
    return {
        "forecast_id": str(f.id),
        "explanation_method": expl.explanation_method,
        "explanation_status": expl.explanation_status,
        "output_space": expl.output_space,
        "contributions": expl.contributions_json,
        "limitations": expl.limitations_json,
        "provenance": expl.provenance_json,
        "created_at": expl.created_at.isoformat(),
    }
