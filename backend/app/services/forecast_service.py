"""Advisory-only predictive escalation forecast service (D4.1).

Design invariants:
- NEVER fabricates probabilities when no approved escalation model or sufficient data exists.
- Strictly causal feature extraction up to observation_cutoff_utc.
- Validates model approval state & artifact SHA-256 checksum before scoring.
- Idempotent per (episode_id, observation_cutoff_utc, model_version, feature_schema_version).
- Zero automatic response execution; emits hash-chained audit events.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cybersentinel_core import (
    ESCALATION_DEFAULT_MIN_COMPLETENESS,
    ESCALATION_SCHEMA_VERSION,
    ForecastStatus,
)
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.ml.escalation_features import extract_escalation_features
from app.ml.escalation_models import DiscreteTimeLogisticHazardModel
from app.ml.escalation_readiness import assess_escalation_data_readiness
from app.models.entities import (
    Episode,
    EscalationForecast,
    EscalationForecastExplanation,
    EscalationForecastFeature,
    MLModel,
    User,
)
from app.services.audit import write_audit_event


class ForecastError(RuntimeError):
    def __init__(self, code: str, message: str, http_status: int = 400) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.http_status = http_status


def _as_utc(dt: datetime | None) -> datetime:
    if dt is None:
        return datetime.now(UTC)
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def _compute_idempotency_key(
    episode_id: uuid.UUID,
    cutoff_utc: datetime,
    model_version: str | None,
    schema_version: str = ESCALATION_SCHEMA_VERSION,
) -> str:
    raw = f"{episode_id}|{cutoff_utc.astimezone(UTC).isoformat()}|{model_version or 'none'}|{schema_version}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _load_verified_artifact(model: MLModel, models_root: Path) -> DiscreteTimeLogisticHazardModel:
    art_path = (models_root / model.artifact_uri).resolve()
    root_resolved = models_root.resolve()
    if root_resolved not in art_path.parents:
        raise ForecastError("invalid_model_path", "Model artifact path escapes models_root", 500)
    if not art_path.is_file():
        raise ForecastError(
            "model_artifact_missing",
            f"Escalation model artifact missing: {model.artifact_uri}",
            503,
        )
    data = json.loads(art_path.read_text(encoding="utf-8"))
    try:
        return DiscreteTimeLogisticHazardModel.from_artifact_dict(
            data, expected_sha256=model.artifact_sha256
        )
    except ValueError as exc:
        raise ForecastError("model_artifact_tampered", str(exc), 409) from exc


def generate_episode_forecast(
    db: Session,
    *,
    episode_id: uuid.UUID,
    actor_user: User,
    observation_cutoff_utc: datetime | None = None,
    model_id: uuid.UUID | None = None,
    models_root: Path | None = None,
    min_completeness: float = ESCALATION_DEFAULT_MIN_COMPLETENESS,
    min_history_minutes: float = 0.0,
) -> tuple[EscalationForecast, bool]:
    """Generate (or idempotently replay) a D4.1 escalation forecast for an Episode.

    Returns ``(forecast_row, is_idempotent_replay)``.
    """
    episode = db.get(Episode, episode_id)
    if episode is None:
        raise ForecastError("episode_not_found", f"Episode {episode_id} not found", 404)

    is_admin = actor_user.role == "admin"
    if not is_admin and episode.owner_id != actor_user.id:
        raise ForecastError("forbidden", "Access denied to another tenant's episode", 403)

    cutoff = _as_utc(observation_cutoff_utc)
    owner_id = episode.owner_id or actor_user.id

    selected_model: MLModel | None = None
    if model_id is not None:
        selected_model = db.get(MLModel, model_id)
        if selected_model is None:
            status_val = ForecastStatus.MODEL_VERSION_UNAVAILABLE.value
        elif selected_model.task_type != "escalation":
            raise ForecastError("invalid_model_task", "Selected model is not an escalation model", 400)
        elif selected_model.approval_status != "approved" or not selected_model.is_active:
            status_val = ForecastStatus.MODEL_NOT_APPROVED.value
        else:
            status_val = ForecastStatus.FORECAST_AVAILABLE.value
    else:
        selected_model = db.execute(
            select(MLModel)
            .where(
                MLModel.task_type == "escalation",
                MLModel.approval_status == "approved",
                MLModel.is_active.is_(True),
            )
            .order_by(MLModel.created_at.desc())
            .limit(1)
        ).scalar_one_or_none()
        status_val = (
            ForecastStatus.FORECAST_AVAILABLE.value
            if selected_model is not None
            else ForecastStatus.INSUFFICIENT_TRAINING_DATA.value
        )

    model_ver = selected_model.version if selected_model is not None else None
    idem_key = _compute_idempotency_key(episode.id, cutoff, model_ver)

    existing = db.execute(
        select(EscalationForecast).where(EscalationForecast.idempotency_key == idem_key)
    ).scalar_one_or_none()
    if existing is not None:
        return existing, True

    bundle = extract_escalation_features(db, episode=episode, observation_cutoff_utc=cutoff)

    p15: float | None = None
    p30: float | None = None
    p60: float | None = None
    ood_status = "not_evaluated"
    ood_score: float | None = None
    uncertainty: dict[str, Any] = {"available": False, "reason": "no_approved_calibrated_model"}
    expl_method = "unavailable"
    expl_status = "unsupported"
    contribs: list[dict[str, Any]] = []
    limitations: list[str] = [
        "Forecasts are probabilistic advisory signals, not confirmed attacks.",
        "Feature attributions show correlation with model log-odds, not causation.",
    ]
    provenance: dict[str, Any] = {
        "feature_hash": bundle.feature_hash,
        "feature_schema_version": bundle.feature_schema_version,
        "observation_cutoff_utc": cutoff.isoformat(),
    }

    if status_val == ForecastStatus.INSUFFICIENT_TRAINING_DATA.value:
        readiness = assess_escalation_data_readiness(db, owner_id=owner_id, is_admin=is_admin)
        provenance["readiness_blockers"] = readiness["blockers"]
        limitations.append("No approved escalation model is available due to insufficient training data.")
    elif status_val == ForecastStatus.FORECAST_AVAILABLE.value and selected_model is not None:
        if bundle.observation_history_minutes < min_history_minutes:
            status_val = ForecastStatus.INSUFFICIENT_OBSERVATION_HISTORY.value
            limitations.append(
                f"Observation history {bundle.observation_history_minutes:.1f}m < required {min_history_minutes:.1f}m."
            )
        elif bundle.completeness_ratio < min_completeness:
            status_val = ForecastStatus.INSUFFICIENT_FEATURE_COMPLETENESS.value
            limitations.append(
                f"Feature completeness {bundle.completeness_ratio:.2f} < required {min_completeness:.2f}."
            )
        elif selected_model.feature_schema_version != ESCALATION_SCHEMA_VERSION:
            status_val = ForecastStatus.MODEL_VERSION_UNAVAILABLE.value
            limitations.append(
                f"Model feature_schema_version {selected_model.feature_schema_version!r} is incompatible."
            )
        else:
            root = models_root or Path("ml/models")
            runtime = _load_verified_artifact(selected_model, root)
            is_ood, max_z, ood_reasons = runtime.check_ood(bundle.features)
            ood_score = max_z
            if is_ood:
                status_val = ForecastStatus.OUT_OF_DISTRIBUTION.value
                ood_status = "out_of_distribution"
                provenance["ood_reasons"] = ood_reasons
                limitations.append("Episode features are outside the model's supported distribution.")
            else:
                ood_status = "in_distribution"
                hazards, probs = runtime.predict_hazards_and_probs(bundle.features)
                # Re-validate model approval state right before persisting
                db.refresh(selected_model)
                if selected_model.approval_status != "approved" or not selected_model.is_active:
                    status_val = ForecastStatus.MODEL_NOT_APPROVED.value
                    limitations.append("Model approval state changed during inference; forecast withheld.")
                else:
                    p15 = probs["p_15m"]
                    p30 = probs["p_30m"]
                    p60 = probs["p_60m"]
                    provenance["interval_hazards"] = list(hazards)
                    provenance["artifact_sha256"] = selected_model.artifact_sha256
                    uncertainty = {
                        "available": False,
                        "reason": "empirical_calibration_intervals_require_holdout_evaluation",
                    }
                    expl_method = "logistic_hazard_log_odds_linear"
                    expl_status = "completed"
                    contribs = runtime.explain_additive_contributions(bundle.features)

    forecast = EscalationForecast(
        owner_id=owner_id,
        episode_id=episode.id,
        model_id=selected_model.id if selected_model is not None else None,
        model_version=model_ver,
        feature_schema_version=bundle.feature_schema_version,
        observation_cutoff_utc=cutoff,
        status=status_val,
        p_15m=p15,
        p_30m=p30,
        p_60m=p60,
        uncertainty_json=uncertainty,
        ood_status=ood_status,
        ood_score=ood_score,
        data_completeness=bundle.completeness_ratio,
        evidence_refs_json=bundle.evidence_refs,
        provenance_json=provenance,
        idempotency_key=idem_key,
    )
    db.add(forecast)
    db.flush()

    db.add(
        EscalationForecastFeature(
            forecast_id=forecast.id,
            feature_schema_version=bundle.feature_schema_version,
            feature_values_json=bundle.features,
            missingness_json=bundle.missingness,
            observation_cutoff_utc=cutoff,
            feature_hash=bundle.feature_hash,
        )
    )
    db.add(
        EscalationForecastExplanation(
            forecast_id=forecast.id,
            explanation_method=expl_method,
            explanation_status=expl_status,
            output_space="log_odds",
            contributions_json=contribs,
            limitations_json=limitations,
            provenance_json={"feature_hash": bundle.feature_hash, "model_version": model_ver},
        )
    )
    write_audit_event(
        db,
        actor_user_id=actor_user.id,
        action="forecast.generate",
        resource_type="escalation_forecast",
        resource_id=str(forecast.id),
        outcome="success",
        details_json={"episode_id": str(episode.id), "status": status_val, "model_version": model_ver},
    )
    db.refresh(forecast)
    return forecast, False
