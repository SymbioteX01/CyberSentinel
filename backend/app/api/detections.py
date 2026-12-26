"""Authenticated ML Detection & Evidence APIs (`/api/v1/detections`).

Security invariants:
- Authentication + RBAC + object-level authorization (`analyst` scoped to jobs they
  uploaded; `admin` and `auditor` allowed across all jobs).
- Zero arbitrary filesystem paths (resolves only IngestionJob UUIDs & published Parquet).
- Sensitive run actions logged via hash-chained `write_audit_event`.
- Never fabricates SHAP explanations (D2) or escalation forecasts (D4), and never
  auto-creates incidents or automated response actions.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.api.deps import require_admin_or_analyst, require_any_role
from app.core.config import get_settings
from app.core.db import get_db
from app.ml.inference import InferencePreconditionError, run_inference_for_job
from app.models.entities import (
    Detection,
    FlaggedEvent,
    IncidentEvidenceLink,
    IngestionJob,
    MLModel,
    ModelEvaluation,
    User,
)
from app.services.audit import write_audit_event

router = APIRouter(prefix="/api/v1/detections", tags=["detections"])

EvidenceTierFilter = Literal[
    "CONFIRMED_RULE_MATCH",
    "ML_SUSPICIOUS_CLASSIFICATION",
    "ANOMALY_REQUIRES_INVESTIGATION",
    "OUT_OF_DISTRIBUTION",
]


class DetectionRunRequest(BaseModel):
    model_id: uuid.UUID | None = None
    batch_size: int = Field(default=500, ge=50, le=5000)


def _as_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def _authorize_job_access(
    db: Session,
    job_id: uuid.UUID,
    user: User,
    *,
    action: str,
) -> IngestionJob:
    job = db.get(IngestionJob, job_id)
    if job is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Ingestion job not found")
    if user.role == "analyst" and job.uploaded_by != user.id:
        write_audit_event(
            db,
            actor_user_id=user.id,
            action=action,
            resource_type="ingestion_job",
            resource_id=str(job_id),
            outcome="denied",
            details_json={"reason": "object_ownership_required"},
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Analysts may only access detections for their own ingestion jobs",
        )
    return job


def _serialize_detection(
    det: Detection,
    *,
    model: MLModel | None = None,
    latest_eval: ModelEvaluation | None = None,
) -> dict:
    created = _as_utc(det.created_at)
    return {
        "id": str(det.id),
        "ingestion_job_id": str(det.ingestion_id) if det.ingestion_id else None,
        "event_id": str(det.event_id),
        "model_id": str(det.model_id) if det.model_id else None,
        "model_name": model.name if model else None,
        "model_version": det.model_version or (model.version if model else None),
        "algorithm": model.algorithm if model else None,
        "feature_profile": det.feature_profile,
        "rule_id": det.rule_id,
        "evidence_tier": det.evidence_tier,
        "predicted_label": det.predicted_label,
        "raw_score": det.raw_score,
        "calibrated_confidence": det.calibrated_confidence,
        "anomaly_score": det.anomaly_score,
        "is_ood": det.is_ood,
        "ood_score": det.ood_score,
        "processing_status": det.processing_status,
        "model_evaluation_status": (
            {
                "approval_status": model.approval_status,
                "is_active": model.is_active,
                "eval_macro_f1": latest_eval.macro_f1 if latest_eval else None,
                "eval_pr_auc": latest_eval.pr_auc if latest_eval else None,
                "eval_fpr": latest_eval.fpr if latest_eval else None,
            }
            if model
            else None
        ),
        "provenance": det.provenance_json,
        "created_at": created.isoformat() if created else None,
    }


@router.post("/run/{job_id}")
def trigger_detection_inference(
    job_id: uuid.UUID,
    payload: DetectionRunRequest | None = None,
    user: User = Depends(require_admin_or_analyst),
    db: Session = Depends(get_db),
) -> dict:
    """Trigger bounded ML inference on a completed, compatible ingestion job."""
    _authorize_job_access(db, job_id, user, action="detection_run_denied")
    settings = get_settings()
    req = payload or DetectionRunRequest()
    try:
        summary = run_inference_for_job(
            db,
            job_id=job_id,
            actor_user_id=user.id,
            data_dir=settings.cs_data_dir,
            models_root=settings.cs_models_dir,
            model_id=req.model_id,
            batch_size=req.batch_size,
        )
    except InferencePreconditionError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.code) from exc

    return {
        "job_id": str(summary.job_id),
        "dataset_profile": summary.dataset_profile,
        "dataset_sha256": summary.dataset_sha256,
        "models_used": summary.models_used,
        "flows_evaluated": summary.flows_evaluated,
        "compatible_flows": summary.compatible_flows,
        "incompatible_flows": summary.incompatible_flows,
        "benign_flows": summary.benign_flows,
        "detections_created": summary.detections_created,
        "evidence_tier_counts": summary.evidence_tier_counts,
        "rejection_reasons": summary.rejection_reasons,
        "idempotent_replay": summary.idempotent_replay,
        "detection_ids": summary.detection_ids,
    }


@router.get("")
def list_detections(
    job_id: uuid.UUID | None = Query(default=None),
    model_id: uuid.UUID | None = Query(default=None),
    evidence_tier: EvidenceTierFilter | None = Query(default=None),
    predicted_label: str | None = Query(default=None, max_length=64),
    is_ood: bool | None = Query(default=None),
    min_confidence: float | None = Query(default=None, ge=0.0, le=1.0),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    user: User = Depends(require_any_role),
    db: Session = Depends(get_db),
) -> dict:
    """List detections with RBAC object scoping, pagination, and filters."""
    stmt = select(Detection)
    if user.role == "analyst":
        stmt = stmt.join(IngestionJob, Detection.ingestion_id == IngestionJob.id).where(
            IngestionJob.uploaded_by == user.id
        )
    if job_id is not None:
        stmt = stmt.where(Detection.ingestion_id == job_id)
    if model_id is not None:
        stmt = stmt.where(Detection.model_id == model_id)
    if evidence_tier is not None:
        stmt = stmt.where(Detection.evidence_tier == evidence_tier)
    if predicted_label is not None:
        stmt = stmt.where(Detection.predicted_label == predicted_label)
    if is_ood is not None:
        stmt = stmt.where(Detection.is_ood.is_(is_ood))
    if min_confidence is not None:
        stmt = stmt.where(Detection.calibrated_confidence >= min_confidence)

    rows = (
        db.execute(stmt.order_by(desc(Detection.created_at)).offset(offset).limit(limit))
        .scalars()
        .all()
    )
    model_ids = {r.model_id for r in rows if r.model_id is not None}
    models_by_id: dict[uuid.UUID, MLModel] = {}
    evals_by_model: dict[uuid.UUID, ModelEvaluation] = {}
    if model_ids:
        for m in db.execute(select(MLModel).where(MLModel.id.in_(model_ids))).scalars().all():
            models_by_id[m.id] = m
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
            if ev is not None:
                evals_by_model[m.id] = ev

    items = [
        _serialize_detection(
            r,
            model=models_by_id.get(r.model_id) if r.model_id else None,
            latest_eval=evals_by_model.get(r.model_id) if r.model_id else None,
        )
        for r in rows
    ]
    return {"limit": limit, "offset": offset, "items": items}


def _get_authorized_detection(
    db: Session,
    detection_id: uuid.UUID,
    user: User,
) -> tuple[Detection, FlaggedEvent | None, IngestionJob | None]:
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
            action="detection_read_denied",
            resource_type="detection",
            resource_id=str(detection_id),
            outcome="denied",
            details_json={"reason": "object_ownership_required"},
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Analysts may only access detections for their own ingestion jobs",
        )
    return det, fe, job


@router.get("/{detection_id}")
def get_detection(
    detection_id: uuid.UUID,
    user: User = Depends(require_any_role),
    db: Session = Depends(get_db),
) -> dict:
    """Retrieve a single detection with model and evaluation summary."""
    det, _fe, _job = _get_authorized_detection(db, detection_id, user)
    model = db.get(MLModel, det.model_id) if det.model_id else None
    latest_eval = (
        db.execute(
            select(ModelEvaluation)
            .where(ModelEvaluation.model_id == model.id)
            .order_by(desc(ModelEvaluation.evaluated_at))
            .limit(1)
        )
        .scalars()
        .first()
        if model
        else None
    )
    return _serialize_detection(det, model=model, latest_eval=latest_eval)


@router.get("/{detection_id}/evidence")
def get_detection_evidence(
    detection_id: uuid.UUID,
    user: User = Depends(require_any_role),
    db: Session = Depends(get_db),
) -> dict:
    """Retrieve normalized flow features, missingness disclosures, and ingestion/incident links."""
    det, fe, job = _get_authorized_detection(db, detection_id, user)
    incident_links: list[dict] = []
    if job is not None:
        links = (
            db.execute(
                select(IncidentEvidenceLink).where(IncidentEvidenceLink.ingestion_job_id == job.id)
            )
            .scalars()
            .all()
        )
        incident_links = [
            {
                "id": str(link.id),
                "incident_id": str(link.incident_id),
                "evidence_sha256": link.evidence_sha256,
                "description": link.description,
                "linked_at": _as_utc(link.linked_at).isoformat() if link.linked_at else None,
            }
            for link in links
        ]

    return {
        "detection_id": str(det.id),
        "evidence_tier": det.evidence_tier,
        "predicted_label": det.predicted_label,
        "provenance": det.provenance_json,
        "flagged_event": (
            {
                "id": str(fe.id),
                "source_record_ref": fe.source_record_ref,
                "ts_start_utc": _as_utc(fe.ts_start_utc).isoformat() if fe.ts_start_utc else None,
                "src_ip": fe.src_ip,
                "dst_ip": fe.dst_ip,
                "src_port": fe.src_port,
                "dst_port": fe.dst_port,
                "protocol": fe.protocol,
                "direction": fe.direction,
                "is_unidirectional": fe.is_unidirectional,
                "feature_profile": fe.feature_profile,
                "missing_features": fe.missing_features,
                "feature_summary": fe.feature_summary,
                "protocol_meta": fe.protocol_meta,
            }
            if fe
            else None
        ),
        "ingestion_provenance": (
            {
                "ingestion_job_id": str(job.id),
                "source_format": job.source_format,
                "extractor_tool": job.extractor_tool,
                "file_sha256": job.file_sha256,
                "parquet_sha256": job.parquet_sha256,
                "feature_profile": job.feature_profile,
            }
            if job
            else None
        ),
        "linked_incidents": incident_links,
    }
