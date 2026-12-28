"""D4.3 predictive intelligence monitoring, drift, calibration, coverage & reproducibility.

Design invariants:
- NEVER report HEALTHY when adjudicated outcomes are missing; return INSUFFICIENT_EVIDENCE.
- Statistical input drift is reported separately from concept drift and performance degradation.
- All computations are pure-NumPy, CPU-only, bounded-memory, and strictly tenant-scoped.
- Historical forecasts are NEVER silently mutated; reproducibility verifies stored hashes.
"""

from __future__ import annotations

import json
import math
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import numpy as np
from cybersentinel_core import (
    ESCALATION_HORIZONS_MINUTES,
    ESCALATION_SCHEMA_VERSION,
    ESCALATION_V1_FEATURE_NAMES,
    ForecastStatus,
)
from sqlalchemy import desc, func, select
from sqlalchemy.orm import Session

from app.ml.escalation_evaluation import (
    brier_score,
    brier_skill_score,
    expected_calibration_error,
    pr_auc_score_binary,
    precision_recall_f1,
    reliability_diagram,
)
from app.ml.escalation_features import compute_feature_hash
from app.ml.escalation_models import DiscreteTimeLogisticHazardModel
from app.models.entities import (
    Episode,
    EscalationAnnotation,
    EscalationForecast,
    EscalationForecastFeature,
    EscalationModelEvaluation,
    MLModel,
)

STATUS_HEALTHY = "HEALTHY"
STATUS_WARNING = "WARNING"
STATUS_DEGRADED = "DEGRADED"
STATUS_CRITICAL = "CRITICAL"
STATUS_INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
STATUS_MONITORING_UNAVAILABLE = "MONITORING_UNAVAILABLE"

DEFAULT_MIN_EVAL_SAMPLES = 25
DEFAULT_MIN_DRIFT_SAMPLES = 20


def _as_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def compute_psi(
    reference: list[float],
    current: list[float],
    *,
    n_bins: int = 10,
) -> float | None:
    """Population Stability Index using reference quantile bin edges."""
    if len(reference) < 2 or len(current) < 2:
        return None
    ref = np.asarray(reference, dtype=np.float64)
    cur = np.asarray(current, dtype=np.float64)
    edges = np.quantile(ref, np.linspace(0.0, 1.0, n_bins + 1))
    edges = np.unique(edges)
    if edges.size < 2:
        return 0.0
    edges[0] = -np.inf
    edges[-1] = np.inf
    ref_hist, _ = np.histogram(ref, bins=edges)
    cur_hist, _ = np.histogram(cur, bins=edges)
    eps = 1e-6
    ref_p = (ref_hist / max(1, ref_hist.sum())) + eps
    cur_p = (cur_hist / max(1, cur_hist.sum())) + eps
    ref_p /= ref_p.sum()
    cur_p /= cur_p.sum()
    psi = float(np.sum((cur_p - ref_p) * np.log(cur_p / ref_p)))
    return round(max(0.0, psi), 6)


def compute_js_divergence(
    reference: list[float],
    current: list[float],
    *,
    n_bins: int = 10,
) -> float | None:
    """Bounded Jensen-Shannon divergence in [0, 1] (base-2 log)."""
    if len(reference) < 2 or len(current) < 2:
        return None
    ref = np.asarray(reference, dtype=np.float64)
    cur = np.asarray(current, dtype=np.float64)
    lo = float(min(ref.min(), cur.min()))
    hi = float(max(ref.max(), cur.max()))
    if math.isclose(lo, hi):
        return 0.0
    edges = np.linspace(lo, hi, n_bins + 1)
    ref_hist, _ = np.histogram(ref, bins=edges)
    cur_hist, _ = np.histogram(cur, bins=edges)
    eps = 1e-9
    p = (ref_hist / max(1, ref_hist.sum())) + eps
    q = (cur_hist / max(1, cur_hist.sum())) + eps
    p /= p.sum()
    q /= q.sum()
    m = 0.5 * (p + q)
    kl_pm = float(np.sum(p * np.log2(p / m)))
    kl_qm = float(np.sum(q * np.log2(q / m)))
    return round(min(max(0.5 * (kl_pm + kl_qm), 0.0), 1.0), 6)


def compute_feature_drift_report(
    reference_vectors: list[dict[str, float | None]],
    current_vectors: list[dict[str, float | None]],
    *,
    feature_names: tuple[str, ...] = ESCALATION_V1_FEATURE_NAMES,
    min_samples: int = DEFAULT_MIN_DRIFT_SAMPLES,
    psi_warn: float = 0.1,
    psi_significant: float = 0.25,
    missing_delta_warn: float = 0.15,
) -> dict[str, Any]:
    """Compare reference vs current escalation_v1 feature distributions & missingness."""
    if len(reference_vectors) < min_samples or len(current_vectors) < min_samples:
        return {
            "status": STATUS_INSUFFICIENT_EVIDENCE,
            "drift_category": "insufficient_evidence",
            "reference_count": len(reference_vectors),
            "current_count": len(current_vectors),
            "min_samples_required": min_samples,
            "features": {},
            "note": "Statistical input drift requires sufficient reference and current samples; input drift is not proof of model degradation.",
        }

    per_feature: dict[str, Any] = {}
    any_warn = False
    any_sig = False
    missingness_drift_features: list[str] = []

    for name in feature_names:
        ref_vals = [float(v[name]) for v in reference_vectors if v.get(name) is not None]
        cur_vals = [float(v[name]) for v in current_vectors if v.get(name) is not None]
        ref_miss = 1.0 - (len(ref_vals) / len(reference_vectors))
        cur_miss = 1.0 - (len(cur_vals) / len(current_vectors))
        miss_delta = round(cur_miss - ref_miss, 6)

        psi = compute_psi(ref_vals, cur_vals)
        jsd = compute_js_divergence(ref_vals, cur_vals)

        f_status = STATUS_HEALTHY
        if psi is not None and psi >= psi_significant:
            f_status = STATUS_DEGRADED
            any_sig = True
        elif psi is not None and psi >= psi_warn:
            f_status = STATUS_WARNING
            any_warn = True
        if abs(miss_delta) >= missing_delta_warn:
            missingness_drift_features.append(name)
            if f_status == STATUS_HEALTHY:
                f_status = STATUS_WARNING
                any_warn = True

        per_feature[name] = {
            "status": f_status,
            "psi": psi,
            "js_divergence": jsd,
            "reference_missing_rate": round(ref_miss, 6),
            "current_missing_rate": round(cur_miss, 6),
            "missingness_delta": miss_delta,
        }

    overall = (
        STATUS_DEGRADED
        if any_sig
        else (STATUS_WARNING if any_warn else STATUS_HEALTHY)
    )
    drift_cat = "input_drift" if (any_sig or any_warn) else "stable_inputs"
    if missingness_drift_features and not any_sig:
        drift_cat = "missingness_drift"

    return {
        "status": overall,
        "drift_category": drift_cat,
        "reference_count": len(reference_vectors),
        "current_count": len(current_vectors),
        "missingness_drift_features": missingness_drift_features,
        "features": per_feature,
        "note": "Input distribution drift does not automatically prove concept drift or model performance degradation.",
    }


def compute_calibration_snapshot(
    db: Session,
    *,
    owner_id: uuid.UUID,
    is_admin: bool = False,
    min_samples: int = DEFAULT_MIN_EVAL_SAMPLES,
    limit: int = 500,
) -> dict[str, Any]:
    """Compute horizon-separated calibration using ONLY adjudicated outcomes."""
    fc_stmt = (
        select(EscalationForecast)
        .where(EscalationForecast.status == ForecastStatus.FORECAST_AVAILABLE.value)
        .order_by(desc(EscalationForecast.created_at))
        .limit(limit)
    )
    if not is_admin:
        fc_stmt = fc_stmt.where(EscalationForecast.owner_id == owner_id)
    forecasts = db.execute(fc_stmt).scalars().all()

    ep_ids = list({f.episode_id for f in forecasts})
    ann_by_ep: dict[uuid.UUID, EscalationAnnotation] = {}
    if ep_ids:
        ann_stmt = select(EscalationAnnotation).where(EscalationAnnotation.episode_id.in_(ep_ids))
        if not is_admin:
            ann_stmt = ann_stmt.where(EscalationAnnotation.owner_id == owner_id)
        for ann in db.execute(ann_stmt).scalars().all():
            if ann.episode_id is not None:
                prev = ann_by_ep.get(ann.episode_id)
                if prev is None or ann.revision_number > prev.revision_number:
                    ann_by_ep[ann.episode_id] = ann

    horizons: dict[str, Any] = {}
    overall_enough = False
    for h in ESCALATION_HORIZONS_MINUTES:
        y_true: list[int] = []
        y_prob: list[float] = []
        for f in forecasts:
            prob = getattr(f, f"p_{h}m", None)
            ann = ann_by_ep.get(f.episode_id)
            if prob is None or ann is None:
                continue
            if ann.label not in {"observed_escalation", "no_observed_escalation"}:
                # Never treat unknown_insufficient_evidence as negative!
                continue
            if ann.outcome_horizon_minutes < h:
                # Right-censored relative to horizon h
                continue
            y_true.append(1 if ann.label == "observed_escalation" else 0)
            y_prob.append(float(prob))

        n = len(y_true)
        if n < min_samples:
            horizons[f"{h}m"] = {
                "status": STATUS_INSUFFICIENT_EVIDENCE,
                "sample_count": n,
                "min_samples_required": min_samples,
                "positive_count": int(sum(y_true)),
                "negative_count": n - int(sum(y_true)),
                "brier_score": None,
                "brier_skill_score": None,
                "ece": None,
                "reliability_diagram": [],
            }
        else:
            overall_enough = True
            base_rate = float(sum(y_true)) / float(n)
            bs = brier_score(y_true, y_prob)
            bss = brier_skill_score(y_true, y_prob, [base_rate] * n)
            ece = expected_calibration_error(y_true, y_prob)
            h_status = STATUS_HEALTHY if ece <= 0.10 else (STATUS_WARNING if ece <= 0.20 else STATUS_DEGRADED)
            horizons[f"{h}m"] = {
                "status": h_status,
                "sample_count": n,
                "min_samples_required": min_samples,
                "positive_count": int(sum(y_true)),
                "negative_count": n - int(sum(y_true)),
                "brier_score": bs,
                "brier_skill_score": bss,
                "ece": ece,
                "reliability_diagram": reliability_diagram(y_true, y_prob),
            }

    return {
        "status": STATUS_HEALTHY if overall_enough else STATUS_INSUFFICIENT_EVIDENCE,
        "forecasts_evaluated_pool": len(forecasts),
        "min_samples_required": min_samples,
        "horizons": horizons,
    }


def compute_forecast_coverage(
    db: Session,
    *,
    owner_id: uuid.UUID,
    is_admin: bool = False,
) -> dict[str, Any]:
    """Compute forecast coverage with explicit denominators across every ForecastStatus."""
    ep_q = select(func.count(Episode.id))
    fc_q = select(EscalationForecast.status, func.count(EscalationForecast.id)).group_by(
        EscalationForecast.status
    )
    if not is_admin:
        ep_q = ep_q.where(Episode.owner_id == owner_id)
        fc_q = fc_q.where(EscalationForecast.owner_id == owner_id)

    eligible_episodes = int(db.execute(ep_q).scalar_one() or 0)
    raw_counts = {str(st): int(cnt) for st, cnt in db.execute(fc_q).all()}

    counts_by_status = {s.value: raw_counts.get(s.value, 0) for s in ForecastStatus}
    requested_total = sum(counts_by_status.values())
    available_total = counts_by_status[ForecastStatus.FORECAST_AVAILABLE.value]
    withheld_total = requested_total - available_total

    availability_rate = (
        round(available_total / float(requested_total), 6) if requested_total > 0 else None
    )
    episode_coverage = (
        round(available_total / float(eligible_episodes), 6) if eligible_episodes > 0 else None
    )

    if requested_total == 0:
        status = STATUS_INSUFFICIENT_EVIDENCE
    elif availability_rate is not None and availability_rate >= 0.7:
        status = STATUS_HEALTHY
    elif availability_rate is not None and availability_rate >= 0.3:
        status = STATUS_WARNING
    else:
        status = STATUS_DEGRADED

    return {
        "status": status,
        "eligible_episodes": eligible_episodes,
        "forecasts_requested": requested_total,
        "forecasts_available": available_total,
        "forecasts_withheld_or_failed": withheld_total,
        "availability_rate": availability_rate,
        "eligible_episode_coverage": episode_coverage,
        "counts_by_status": counts_by_status,
    }


def evaluate_performance_degradation(
    y_true: list[int],
    y_prob: list[float],
    *,
    min_samples: int = DEFAULT_MIN_EVAL_SAMPLES,
    brier_warn: float = 0.22,
    brier_degraded: float = 0.30,
    ece_warn: float = 0.12,
    ece_critical: float = 0.25,
) -> dict[str, Any]:
    """Assess predictive performance degradation without false-healthy states."""
    n = len(y_true)
    if n < min_samples:
        return {
            "status": STATUS_INSUFFICIENT_EVIDENCE,
            "sample_count": n,
            "min_samples_required": min_samples,
            "brier_score": None,
            "ece": None,
            "pr_auc": None,
            "precision": None,
            "recall": None,
            "f1": None,
            "reason": "Insufficient independently adjudicated outcomes for degradation monitoring.",
        }

    bs = brier_score(y_true, y_prob)
    ece = expected_calibration_error(y_true, y_prob)
    pr_auc = pr_auc_score_binary(y_true, y_prob)
    prf = precision_recall_f1(y_true, y_prob)

    if ece >= ece_critical or bs >= 0.38:
        status = STATUS_CRITICAL
    elif bs >= brier_degraded:
        status = STATUS_DEGRADED
    elif bs >= brier_warn or ece >= ece_warn:
        status = STATUS_WARNING
    else:
        status = STATUS_HEALTHY

    return {
        "status": status,
        "sample_count": n,
        "min_samples_required": min_samples,
        "brier_score": bs,
        "ece": ece,
        "pr_auc": pr_auc,
        "precision": prf["precision"],
        "recall": prf["recall"],
        "f1": prf["f1"],
    }


def compare_model_versions(
    db: Session,
    *,
    model_a_id: uuid.UUID,
    model_b_id: uuid.UUID,
    horizon_minutes: int = 30,
) -> dict[str, Any]:
    """Compare two escalation model versions fairly (explicitly checks comparability)."""
    ev_a = db.execute(
        select(EscalationModelEvaluation)
        .where(
            EscalationModelEvaluation.model_id == model_a_id,
            EscalationModelEvaluation.horizon_minutes == horizon_minutes,
        )
        .order_by(desc(EscalationModelEvaluation.evaluated_at))
        .limit(1)
    ).scalar_one_or_none()
    ev_b = db.execute(
        select(EscalationModelEvaluation)
        .where(
            EscalationModelEvaluation.model_id == model_b_id,
            EscalationModelEvaluation.horizon_minutes == horizon_minutes,
        )
        .order_by(desc(EscalationModelEvaluation.evaluated_at))
        .limit(1)
    ).scalar_one_or_none()

    if ev_a is None or ev_b is None:
        return {
            "status": STATUS_INSUFFICIENT_EVIDENCE,
            "horizon_minutes": horizon_minutes,
            "comparable": False,
            "reason": "One or both models lack recorded evaluations for this horizon.",
            "model_a": str(model_a_id),
            "model_b": str(model_b_id),
        }

    comparable = (
        ev_a.feature_schema_version == ev_b.feature_schema_version
        and ev_a.dataset_version == ev_b.dataset_version
        and ev_a.embargo_minutes == ev_b.embargo_minutes
    )
    return {
        "status": "COMPARABLE" if comparable else "LIMITED_COMPARABILITY",
        "horizon_minutes": horizon_minutes,
        "comparable": comparable,
        "caveat": (
            "Exact schema/dataset/embargo match."
            if comparable
            else "Dataset version, feature schema, or embargo differs; interpret deltas cautiously."
        ),
        "model_a": {
            "id": str(model_a_id),
            "dataset_version": ev_a.dataset_version,
            "feature_schema_version": ev_a.feature_schema_version,
            "brier_score": ev_a.brier_score,
            "brier_skill_score": ev_a.brier_skill_score,
            "ece": ev_a.ece,
            "pr_auc": ev_a.pr_auc,
            "fpr_at_80_recall": ev_a.fpr_at_80_recall,
        },
        "model_b": {
            "id": str(model_b_id),
            "dataset_version": ev_b.dataset_version,
            "feature_schema_version": ev_b.feature_schema_version,
            "brier_score": ev_b.brier_score,
            "brier_skill_score": ev_b.brier_skill_score,
            "ece": ev_b.ece,
            "pr_auc": ev_b.pr_auc,
            "fpr_at_80_recall": ev_b.fpr_at_80_recall,
        },
        "note": "Model superiority is evaluated primarily via calibration (Brier/BSS/ECE), PR-AUC, and FPR — never ROC-AUC alone.",
    }


def verify_forecast_reproducibility(
    db: Session,
    *,
    forecast: EscalationForecast,
    models_root: Path | None = None,
) -> dict[str, Any]:
    """Verify historical forecast integrity without modifying the stored record."""
    feat = db.execute(
        select(EscalationForecastFeature).where(
            EscalationForecastFeature.forecast_id == forecast.id
        )
    ).scalar_one_or_none()
    if feat is None:
        return {
            "forecast_id": str(forecast.id),
            "reproducible": False,
            "reason": "missing_feature_snapshot",
        }

    cutoff = _as_utc(feat.observation_cutoff_utc)
    assert cutoff is not None
    recomputed_hash = compute_feature_hash(feat.feature_values_json, cutoff)
    feature_hash_match = recomputed_hash == feat.feature_hash

    if forecast.status != ForecastStatus.FORECAST_AVAILABLE.value or forecast.model_id is None:
        return {
            "forecast_id": str(forecast.id),
            "reproducible": feature_hash_match,
            "feature_hash_match": feature_hash_match,
            "model_replayed": False,
            "status": forecast.status,
            "reason": "non_scored_forecast_snapshot_verified" if feature_hash_match else "feature_hash_mismatch",
        }

    model = db.get(MLModel, forecast.model_id)
    if model is None:
        return {
            "forecast_id": str(forecast.id),
            "reproducible": False,
            "feature_hash_match": feature_hash_match,
            "reason": "model_record_missing",
        }

    root = (models_root or Path("ml/models")).resolve()
    art_path = (root / model.artifact_uri).resolve()
    if root not in art_path.parents or not art_path.is_file():
        return {
            "forecast_id": str(forecast.id),
            "reproducible": False,
            "feature_hash_match": feature_hash_match,
            "reason": "model_artifact_unavailable",
        }

    try:
        raw = json.loads(art_path.read_text(encoding="utf-8"))
        runtime = DiscreteTimeLogisticHazardModel.from_artifact_dict(
            raw, expected_sha256=model.artifact_sha256
        )
    except ValueError as exc:
        return {
            "forecast_id": str(forecast.id),
            "reproducible": False,
            "feature_hash_match": feature_hash_match,
            "reason": f"artifact_verification_failed:{exc}",
        }

    _hazards, probs = runtime.predict_hazards_and_probs(feat.feature_values_json)
    probs_match = (
        probs["p_15m"] == forecast.p_15m
        and probs["p_30m"] == forecast.p_30m
        and probs["p_60m"] == forecast.p_60m
    )
    return {
        "forecast_id": str(forecast.id),
        "reproducible": bool(feature_hash_match and probs_match),
        "feature_hash_match": feature_hash_match,
        "model_replayed": True,
        "probabilities_match": probs_match,
        "model_version": model.version,
        "feature_schema_version": ESCALATION_SCHEMA_VERSION,
    }
