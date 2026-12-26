"""Bounded CPU ML inference engine over verified published CNES v1 Parquet datasets.

Security & transactional invariants:
- Accepts ONLY an `IngestionJob` UUID (never caller-supplied filesystem paths).
- Verifies Parquet provenance (`manifest.json` + SHA-256) before scoring.
- Refuses unapproved, inactive, missing, SHA-mismatched, or schema-incompatible models.
- Never silently zero-fills missing/incompatible features (`extract_model_feature_row`).
- Executes inside a single DB transaction with row lock + unique constraints
  `(event_id, model_id)` so repeated/concurrent runs never duplicate detections.
- Persists `flagged_events` + `detections` for suspicious/anomalous/OOD findings only,
  preserving `feature_summary` and `provenance_json` for future D2 SHAP explainability.
"""

from __future__ import annotations

import ipaddress
import json
import uuid
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pyarrow.parquet as pq
from cybersentinel_core import (
    EvidenceTier,
    FeatureProfile,
    ModelApprovalStatus,
    extract_model_feature_row,
    truncate_untrusted_telemetry,
)
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.ml.models_runtime import PureNumpyModelRuntime
from app.ml.serialization import (
    ArtifactSecurityError,
    sha256_file,
    verify_and_load_model_runtime,
)
from app.models.entities import Detection, FlaggedEvent, IngestionJob, MLModel
from app.services.audit import write_audit_event
from app.services.parquet_writer import ParquetWriteError, parquet_dataset_paths


class InferencePreconditionError(ValueError):
    """Raised when an ingestion job or model state precludes safe inference."""

    def __init__(self, status_code: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code


@dataclass(frozen=True)
class InferenceRunSummary:
    job_id: uuid.UUID
    dataset_profile: str
    dataset_sha256: str
    models_used: list[dict[str, str]]
    flows_evaluated: int
    compatible_flows: int
    incompatible_flows: int
    benign_flows: int
    detections_created: int
    evidence_tier_counts: dict[str, int]
    rejection_reasons: dict[str, int]
    idempotent_replay: bool = False
    detection_ids: list[str] = field(default_factory=list)


def _safe_ip(raw: Any) -> tuple[str, bool]:
    if raw is None or str(raw).strip() == "":
        return "0.0.0.0", False
    try:
        return str(ipaddress.ip_address(str(raw).strip())), True
    except ValueError:
        return "0.0.0.0", False


def _parse_ts(raw: Any) -> tuple[datetime, bool]:
    if raw:
        try:
            dt = datetime.fromisoformat(str(raw))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=UTC)
            return dt, True
        except ValueError:
            pass
    return datetime.now(UTC), False


def _resolve_verified_job_parquet(
    data_dir: str | Path,
    job: IngestionJob,
) -> tuple[Path, FeatureProfile, dict[str, Any]]:
    if job.status != "COMPLETED" or not job.feature_profile or not job.parquet_uri:
        raise InferencePreconditionError(
            409,
            "job_not_completed",
            f"Inference requires a COMPLETED ingestion job (current status: '{job.status}')",
        )
    try:
        profile = FeatureProfile(job.feature_profile)
    except ValueError as exc:
        raise InferencePreconditionError(
            500, "invalid_job_profile", "Ingestion job has invalid feature_profile"
        ) from exc

    try:
        _staging, pub_dir, pq_path = parquet_dataset_paths(data_dir, job.id, profile)
    except ParquetWriteError as exc:
        raise InferencePreconditionError(500, "unsafe_parquet_path", str(exc)) from exc

    manifest_path = pub_dir / "manifest.json"
    if manifest_path.is_symlink() or not manifest_path.is_file() or not pq_path.is_file():
        raise InferencePreconditionError(
            404, "parquet_dataset_missing", "Published Parquet dataset or manifest is missing"
        )

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    expected_sha = job.parquet_sha256 or manifest.get("sha256")
    actual_sha = sha256_file(pq_path)
    if not expected_sha or actual_sha != expected_sha or actual_sha != manifest.get("sha256"):
        raise InferencePreconditionError(
            422,
            "parquet_sha256_mismatch",
            "Published Parquet dataset failed SHA-256 verification",
        )
    return pq_path, profile, manifest


def _resolve_approved_models(
    db: Session,
    *,
    models_root: str | Path,
    job_profile: FeatureProfile,
    model_id: uuid.UUID | None = None,
) -> list[tuple[MLModel, PureNumpyModelRuntime]]:
    if model_id is not None:
        m = db.get(MLModel, model_id)
        if m is None:
            raise InferencePreconditionError(404, "model_not_found", "Requested ML model not found")
        if m.approval_status != ModelApprovalStatus.APPROVED.value or not m.is_active:
            raise InferencePreconditionError(
                409,
                "model_not_approved",
                f"Model {m.name}:{m.version} is not an active approved inference model",
            )
        if m.feature_profile != job_profile.value:
            raise InferencePreconditionError(
                422,
                "feature_profile_mismatch",
                f"Model profile '{m.feature_profile}' is incompatible with dataset profile "
                f"'{job_profile.value}'",
            )
        candidates = [m]
    else:
        candidates = (
            db.execute(
                select(MLModel)
                .where(
                    MLModel.approval_status == ModelApprovalStatus.APPROVED.value,
                    MLModel.is_active.is_(True),
                    MLModel.feature_profile == job_profile.value,
                    MLModel.task_type.in_(("classifier", "anomaly")),
                )
                .order_by(MLModel.task_type.asc(), MLModel.created_at.desc())
            )
            .scalars()
            .all()
        )
        if not candidates:
            raise InferencePreconditionError(
                409,
                "no_approved_models",
                f"No active approved classifier/anomaly model exists for profile '{job_profile.value}'",
            )

    loaded: list[tuple[MLModel, PureNumpyModelRuntime]] = []
    for record in candidates:
        try:
            rt = verify_and_load_model_runtime(
                models_root=models_root,
                model_record=record,
                require_approved=True,
            )
        except ArtifactSecurityError as exc:
            raise InferencePreconditionError(422, exc.code, str(exc)) from exc
        loaded.append((record, rt))
    return loaded


def _upsert_flagged_event(
    db: Session,
    *,
    job: IngestionJob,
    profile: FeatureProfile,
    raw_row: dict[str, Any],
    features: dict[str, Any],
    missing_list: list[str],
    cache: dict[str, FlaggedEvent],
) -> FlaggedEvent:
    ref = truncate_untrusted_telemetry(str(raw_row.get("source_record_ref") or uuid.uuid4()), 256)
    if ref in cache:
        return cache[ref]

    existing = db.execute(
        select(FlaggedEvent).where(
            FlaggedEvent.ingestion_id == job.id,
            FlaggedEvent.source_record_ref == ref,
        )
    ).scalar_one_or_none()
    if existing is not None:
        cache[ref] = existing
        return existing

    src_ip, src_ip_ok = _safe_ip(raw_row.get("src_ip"))
    dst_ip, dst_ip_ok = _safe_ip(raw_row.get("dst_ip"))
    ts_val, ts_ok = _parse_ts(raw_row.get("ts_start_utc"))

    fe = FlaggedEvent(
        ingestion_id=job.id,
        source_record_ref=ref,
        ts_start_utc=ts_val,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=int(raw_row["src_port"]) if raw_row.get("src_port") is not None else None,
        dst_port=int(raw_row["dst_port"]) if raw_row.get("dst_port") is not None else None,
        protocol=truncate_untrusted_telemetry(str(features.get("protocol") or "unknown"), 16),
        direction=truncate_untrusted_telemetry(str(raw_row.get("direction") or "unknown"), 24),
        is_unidirectional=bool(features.get("is_unidirectional", False)),
        feature_profile=profile.value,
        missing_features=missing_list,
        feature_summary=features,
        protocol_meta={
            "extractor_tool": raw_row.get("extractor_tool"),
            "src_ip_present": src_ip_ok,
            "dst_ip_present": dst_ip_ok,
            "timestamp_present": ts_ok,
        },
    )
    db.add(fe)
    db.flush()
    cache[ref] = fe
    return fe


def run_inference_for_job(
    db: Session,
    *,
    job_id: uuid.UUID,
    actor_user_id: uuid.UUID,
    data_dir: str | Path,
    models_root: str | Path,
    model_id: uuid.UUID | None = None,
    batch_size: int = 500,
) -> InferenceRunSummary:
    """Run bounded ML inference transactionally over a verified completed IngestionJob."""
    stmt = select(IngestionJob).where(IngestionJob.id == job_id)
    if db.get_bind().dialect.name == "postgresql":
        stmt = stmt.with_for_update()
    job = db.execute(stmt).scalar_one_or_none()
    if job is None:
        raise InferencePreconditionError(404, "job_not_found", "Ingestion job not found")

    pq_path, profile, manifest = _resolve_verified_job_parquet(data_dir, job)
    loaded_models = _resolve_approved_models(
        db, models_root=models_root, job_profile=profile, model_id=model_id
    )
    model_ids = [rec.id for rec, _ in loaded_models]

    # Check idempotency per requested model: never duplicate detections for an already-scored model
    prior_detections = (
        db.execute(
            select(Detection).where(
                Detection.ingestion_id == job.id,
                Detection.model_id.in_(model_ids),
            )
        )
        .scalars()
        .all()
    )
    already_scored_model_ids = {d.model_id for d in prior_detections if d.model_id is not None}
    pending_models = [
        (rec, rt) for rec, rt in loaded_models if rec.id not in already_scored_model_ids
    ]
    if not pending_models:
        tier_counts = Counter(d.evidence_tier for d in prior_detections)
        return InferenceRunSummary(
            job_id=job.id,
            dataset_profile=profile.value,
            dataset_sha256=str(manifest["sha256"]),
            models_used=[
                {"id": str(rec.id), "name": rec.name, "version": rec.version, "algorithm": rec.algorithm}
                for rec, _ in loaded_models
            ],
            flows_evaluated=int(manifest.get("row_count", 0)),
            compatible_flows=int(manifest.get("row_count", 0)),
            incompatible_flows=0,
            benign_flows=0,
            detections_created=0,
            evidence_tier_counts=dict(tier_counts),
            rejection_reasons={},
            idempotent_replay=True,
            detection_ids=[str(d.id) for d in prior_detections],
        )

    flows_evaluated = 0
    compatible_flows = 0
    incompatible_flows = 0
    benign_flows = 0
    rejection_reasons: Counter[str] = Counter()
    tier_counts: Counter[str] = Counter()
    created_detection_ids: list[str] = []
    fe_cache: dict[str, FlaggedEvent] = {}

    pf = pq.ParquetFile(pq_path)
    primary_contract = pending_models[0][1].contract

    try:
        for batch in pf.iter_batches(batch_size=batch_size):
            raw_rows = batch.to_pylist()
            valid_raw: list[dict[str, Any]] = []
            valid_feats: list[dict[str, Any]] = []
            valid_missing: list[list[str]] = []

            for r in raw_rows:
                flows_evaluated += 1
                if not bool(r.get("is_eligible", False)):
                    incompatible_flows += 1
                    rejection_reasons["ineligible_cnes_row"] += 1
                    continue

                extracted, reason, meta = extract_model_feature_row(
                    r, primary_contract, allow_context_columns=True
                )
                if reason is not None or extracted is None:
                    incompatible_flows += 1
                    rejection_reasons[reason or "incompatible_features"] += 1
                    continue

                compatible_flows += 1
                valid_raw.append(r)
                valid_feats.append(extracted)
                valid_missing.append(list(meta.get("missing_optional", [])))

            if not valid_feats:
                continue

            # Score valid batch across each pending approved model
            per_model_preds = [
                (rec, rt, rt.predict_batch(valid_feats)) for rec, rt in pending_models
            ]

            for idx in range(len(valid_feats)):
                raw_r = valid_raw[idx]
                feats = valid_feats[idx]
                miss = valid_missing[idx]
                any_flagged = False

                for rec, rt, preds in per_model_preds:
                    pred = preds[idx]
                    if pred.is_ood:
                        tier = EvidenceTier.OUT_OF_DISTRIBUTION.value
                        proc_status = "ood_abstained"
                        label = "OUT_OF_DISTRIBUTION"
                    elif rec.task_type == "anomaly" and pred.is_anomalous:
                        tier = EvidenceTier.ANOMALY_REQUIRES_INVESTIGATION.value
                        proc_status = "completed"
                        label = "ANOMALY"
                    elif rec.task_type == "classifier" and pred.is_suspicious:
                        tier = EvidenceTier.ML_SUSPICIOUS_CLASSIFICATION.value
                        proc_status = "completed"
                        label = pred.predicted_label
                    else:
                        continue

                    any_flagged = True
                    fe = _upsert_flagged_event(
                        db,
                        job=job,
                        profile=profile,
                        raw_row=raw_r,
                        features=feats,
                        missing_list=miss,
                        cache=fe_cache,
                    )

                    det = Detection(
                        ingestion_id=job.id,
                        event_id=fe.id,
                        model_id=rec.id,
                        model_version=rec.version,
                        feature_profile=profile.value,
                        evidence_tier=tier,
                        predicted_label=label,
                        raw_score=pred.raw_score,
                        calibrated_confidence=pred.calibrated_confidence,
                        anomaly_score=pred.anomaly_score,
                        is_ood=pred.is_ood,
                        ood_score=pred.ood_score,
                        processing_status=proc_status,
                        provenance_json={
                            "ingestion_job_id": str(job.id),
                            "parquet_sha256": str(manifest["sha256"]),
                            "source_record_ref": fe.source_record_ref,
                            "model_name": rec.name,
                            "model_version": rec.version,
                            "algorithm": rec.algorithm,
                            "artifact_sha256": rec.artifact_sha256,
                            "feature_schema_version": rt.schema_version,
                            "feature_profile": profile.value,
                            "preprocessing_config": rec.preprocessing_config_json,
                        },
                    )
                    db.add(det)
                    db.flush()
                    tier_counts[tier] += 1
                    created_detection_ids.append(str(det.id))

                if not any_flagged:
                    benign_flows += 1

        # Re-verify model governance state immediately before commit so concurrent
        # deactivation/revocation/rollback aborts cleanly with zero partial writes.
        pending_ids = [rec.id for rec, _ in pending_models]
        expected_sha_by_id = {rec.id: rec.artifact_sha256 for rec, _ in pending_models}
        verify_stmt = (
            select(MLModel)
            .where(MLModel.id.in_(pending_ids))
            .execution_options(populate_existing=True)
        )
        if db.get_bind().dialect.name == "postgresql":
            verify_stmt = verify_stmt.with_for_update()
        fresh_models = {m.id: m for m in db.execute(verify_stmt).scalars().all()}
        for pid, exp_sha in expected_sha_by_id.items():
            fresh = fresh_models.get(pid)
            if (
                fresh is None
                or fresh.approval_status != ModelApprovalStatus.APPROVED.value
                or not fresh.is_active
                or fresh.artifact_sha256 != exp_sha
            ):
                raise InferencePreconditionError(
                    409,
                    "model_state_changed_during_inference",
                    "A model used for inference was deactivated, revoked, or modified mid-run; "
                    "transaction rolled back with zero persisted detections",
                )

        db.commit()
    except Exception:
        db.rollback()
        raise

    models_summary = [
        {"id": str(rec.id), "name": rec.name, "version": rec.version, "algorithm": rec.algorithm}
        for rec, _ in loaded_models
    ]

    write_audit_event(
        db,
        actor_user_id=actor_user_id,
        action="ml_inference_run",
        resource_type="ingestion_job",
        resource_id=str(job.id),
        outcome="success",
        details_json={
            "feature_profile": profile.value,
            "dataset_sha256": str(manifest["sha256"]),
            "models": models_summary,
            "flows_evaluated": flows_evaluated,
            "detections_created": len(created_detection_ids),
            "incompatible_flows": incompatible_flows,
        },
    )

    return InferenceRunSummary(
        job_id=job.id,
        dataset_profile=profile.value,
        dataset_sha256=str(manifest["sha256"]),
        models_used=models_summary,
        flows_evaluated=flows_evaluated,
        compatible_flows=compatible_flows,
        incompatible_flows=incompatible_flows,
        benign_flows=benign_flows,
        detections_created=len(created_detection_ids),
        evidence_tier_counts=dict(tier_counts),
        rejection_reasons=dict(rejection_reasons),
        idempotent_replay=False,
        detection_ids=created_detection_ids,
    )
