"""CPU-friendly, deterministic SHAP explainability engine for CyberSentinel Edge (D2).

Design & epistemic invariants:
- Pure-NumPy / pure-Python implementation operating directly on SHA-256-verified
  `cs_ml_json_v1` JSON weights and decision trees (zero `pickle`/`joblib`, zero cloud calls,
  zero heavyweight `shap`/`numba` dependencies).
- Logistic Regression: Exact Interventional Linear SHAP in `raw_log_odds` space
  (`phi_i = w_i * (z_i - mu_i)`), grouped strictly onto canonical CNES features.
- Random Forest: Exact Lundberg et al. (2020) path-dependent TreeSHAP (Algorithm 1) in
  `raw_probability` space using exported `weighted_n_node_samples`. Legacy D1 artifacts
  lacking `weighted_n_node_samples` or `training_background_mean` are NEVER silently
  misrepresented as exact: their approximation & assumptions are disclosed explicitly.
- Unsupported models (e.g. `isolation_forest`, `CONFIRMED_RULE_MATCH`) are explicitly
  refused rather than approximated silently.
- SHAP explains model behaviour only; it never proves attack intent.
"""

from __future__ import annotations

import json
import math
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import numpy as np
from cybersentinel_core import (
    EvidenceTier,
    ExplainerType,
    ExplanationStatus,
    FeatureCompatibilityError,
    ModelApprovalStatus,
    extract_model_feature_row,
    validate_contract_compatibility,
)
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.ml.models_runtime import (
    BENIGN_LABEL,
    BINARY_SUSPICIOUS_LABEL,
    PureNumpyModelRuntime,
)
from app.ml.serialization import ArtifactSecurityError, verify_and_load_model_runtime
from app.models.entities import Detection, FlaggedEvent, IngestionJob, MLModel, XAIExplanation
from app.services.audit import write_audit_event

EXPLANATION_SCHEMA_VERSION = "xai_v1"
EXPLANATION_VERSION = "1.0.0"
MAX_EXPLANATION_FEATURES = 64
MAX_TREE_SHAP_TREES = 500
MAX_EXPLANATION_PAYLOAD_BYTES = 65_536
ADDITIVITY_TOLERANCE = 1e-6


class ExplanationPreconditionError(ValueError):
    """Raised when detection, model governance, artifact, or schema prevents SHAP."""

    def __init__(self, status_code: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code


@dataclass(frozen=True)
class ShapComputationResult:
    explainer_type: ExplainerType
    explanation_method: str
    explanation_version: str
    output_space: str
    base_value: float
    model_output: float
    contributions: list[dict[str, Any]]
    background_reference: str
    additivity_delta: float
    is_exact: bool
    runtime_ms: float
    limitations: list[str] = field(default_factory=list)
    calibration_notes: str = ""


@dataclass(frozen=True)
class ExplanationRunResult:
    explanation: XAIExplanation
    idempotent_replay: bool


def _verify_binary_class_ordering(runtime: PureNumpyModelRuntime) -> None:
    classes = runtime.artifact.get("classes")
    if classes != [BENIGN_LABEL, BINARY_SUSPICIOUS_LABEL]:
        raise ExplanationPreconditionError(
            422,
            "invalid_class_ordering",
            f"Model classes {classes!r} do not match expected {[BENIGN_LABEL, BINARY_SUSPICIOUS_LABEL]}",
        )


def _format_contributions(
    groups: list[tuple[str, tuple[int, ...]]],
    phi_transformed: np.ndarray,
    raw_features: dict[str, Any],
    *,
    platt_sign: float = 1.0,
) -> list[dict[str, Any]]:
    grouped: list[tuple[str, float]] = []
    for canonical_name, col_indices in groups:
        val = float(sum(float(phi_transformed[idx]) for idx in col_indices))
        grouped.append((canonical_name, val))

    total_abs = sum(abs(v) for _, v in grouped)
    items: list[dict[str, Any]] = []
    for fname, val in grouped:
        abs_v = abs(val)
        signed_eff = val * platt_sign
        if abs_v <= 1e-12:
            direction = "neutral"
        elif signed_eff > 0.0:
            direction = "increases_suspicion"
        else:
            direction = "decreases_suspicion"
        rel = (abs_v / total_abs) if total_abs > 0.0 else 0.0
        items.append(
            {
                "feature": fname,
                "contribution": round(val, 10),
                "abs_contribution": round(abs_v, 10),
                "relative_importance": round(rel, 8),
                "direction": direction,
                "raw_value": raw_features.get(fname),
            }
        )

    items.sort(key=lambda r: (-float(r["abs_contribution"]), str(r["feature"])))
    return items


def _calibration_explanation_note(
    runtime: PureNumpyModelRuntime,
    *,
    model_output: float,
    raw_prob: float,
    calibrated_prob: float | None,
    output_space: str,
) -> str:
    cal_method = runtime.artifact.get("calibration_method") or "none"
    cal = runtime.artifact.get("calibrator") or {}
    if cal_method == "platt" and isinstance(cal, dict):
        coef = float(cal.get("coef", 1.0))
        intercept = float(cal.get("intercept", 0.0))
        mono = "monotonically increasing" if coef > 0 else "non-positive slope (check signs)"
        return (
            f"SHAP attributions are exact and additive in {output_space} "
            f"(model_output={model_output:.6f}, raw_prob={raw_prob:.6f}). "
            f"Final calibrated probability ({calibrated_prob:.6f}) applies held-out Platt sigmoid "
            f"scaling (coef={coef:.4f}, intercept={intercept:.4f}; {mono}). "
            f"Individual Shapley values do not sum linearly to the post-sigmoid probability."
        )
    return (
        f"SHAP attributions are exact and additive in {output_space} "
        f"(model_output={model_output:.6f}, raw_prob={raw_prob:.6f}). Calibration={cal_method}."
    )


def explain_linear_shap(
    runtime: PureNumpyModelRuntime,
    features: dict[str, Any],
    *,
    timeout_seconds: float = 5.0,
) -> ShapComputationResult:
    """Compute exact interventional Linear SHAP for Logistic Regression in raw log-odds space."""
    t0 = time.perf_counter()
    if runtime.algorithm != "logistic_regression":
        raise ExplanationPreconditionError(
            422, "unsupported_model_for_shap", f"Expected logistic_regression, got {runtime.algorithm}"
        )
    _verify_binary_class_ordering(runtime)

    if len(runtime.feature_names) > MAX_EXPLANATION_FEATURES:
        raise ExplanationPreconditionError(
            422, "explanation_feature_limit_exceeded", "Feature count exceeds bounded explanation cap"
        )

    X = runtime.preprocessor.transform_rows([features])
    x_vec = X[0].astype(np.float64)
    w = np.asarray(runtime.artifact["weights"]["coef"], dtype=np.float64)
    b = float(runtime.artifact["weights"]["intercept"])
    if x_vec.shape[0] != w.shape[0]:
        raise ExplanationPreconditionError(
            422, "model_weight_dimension_mismatch", "Model coefficients do not match transformed features"
        )

    bg_raw = runtime.artifact.get("training_background_mean")
    limitations: list[str] = []
    if isinstance(bg_raw, list) and len(bg_raw) == w.shape[0]:
        mu = np.asarray(bg_raw, dtype=np.float64)
        method = "exact_interventional_linear_shap"
        bg_ref = "empirical_training_mean"
        is_exact = True
    else:
        mu = np.zeros_like(w, dtype=np.float64)
        method = "zero_reference_linear_shap_approx"
        bg_ref = "standardized_zero_reference"
        is_exact = False
        limitations.append(
            "Model artifact omits stored training_background_mean; categorical/boolean baselines "
            "defaulted to zero reference rather than empirical training proportions."
        )

    phi = w * (x_vec - mu)
    base_value = float(b + float(np.dot(w, mu)))
    model_output = float(runtime.predict_logreg_logits(X)[0])
    delta = abs((base_value + float(np.sum(phi))) - model_output)
    if not math.isfinite(base_value) or not math.isfinite(model_output) or delta > ADDITIVITY_TOLERANCE:
        raise ExplanationPreconditionError(
            500,
            "shap_additivity_verification_failed",
            f"Linear SHAP local accuracy violation: delta={delta}",
        )

    if (time.perf_counter() - t0) > timeout_seconds:
        raise ExplanationPreconditionError(504, "explanation_timeout", "Linear SHAP exceeded execution cap")

    preds = runtime.predict_batch([features])[0]
    cal = runtime.artifact.get("calibrator") or {}
    platt_sign = -1.0 if (cal.get("type") == "platt" and float(cal.get("coef", 1.0)) < 0.0) else 1.0
    if platt_sign < 0.0:
        limitations.append("Calibrator slope is negative; suspicion direction reflects post-calibration sign.")

    groups = runtime.preprocessor.canonical_feature_column_groups
    contribs = _format_contributions(groups, phi, features, platt_sign=platt_sign)
    notes = _calibration_explanation_note(
        runtime,
        model_output=model_output,
        raw_prob=float(preds.raw_score),
        calibrated_prob=preds.calibrated_confidence,
        output_space="raw_log_odds",
    )
    limitations.append(
        "Linear SHAP assumes additive log-odds feature independence; interactions are not captured. "
        "SHAP explains model behaviour only and does not prove malicious intent."
    )

    return ShapComputationResult(
        explainer_type=ExplainerType.SHAP_LINEAR,
        explanation_method=method,
        explanation_version=EXPLANATION_VERSION,
        output_space="raw_log_odds",
        base_value=base_value,
        model_output=model_output,
        contributions=contribs,
        background_reference=bg_ref,
        additivity_delta=float(delta),
        is_exact=is_exact,
        runtime_ms=round((time.perf_counter() - t0) * 1000.0, 4),
        limitations=limitations,
        calibration_notes=notes,
    )


def _tree_extend(
    path: list[list[Any]],
    u: int,
    p_z: float,
    p_o: float,
    p_i: int,
) -> list[list[Any]]:
    out = [row[:] for row in path]
    out.append([p_i, p_z, p_o, 1.0 if u == 0 else 0.0])
    for i in range(u - 1, -1, -1):
        out[i + 1][3] += p_o * out[i][3] * (i + 1) / (u + 1)
        out[i][3] = p_z * out[i][3] * (u - i) / (u + 1)
    return out


def _tree_unwind(path: list[list[Any]], u: int, idx: int) -> list[list[Any]]:
    out = [row[:] for row in path]
    n_w = out[u][3]
    pz = out[idx][1]
    po = out[idx][2]
    for j in range(u - 1, -1, -1):
        if po != 0.0:
            tmp = out[j][3]
            out[j][3] = n_w * (u + 1) / ((j + 1) * po)
            n_w = tmp - out[j][3] * pz * (u - j) / (u + 1)
        else:
            out[j][3] = (out[j][3] * (u + 1)) / (pz * (u - j))
    for j in range(idx, u):
        out[j][0] = out[j + 1][0]
        out[j][1] = out[j + 1][1]
        out[j][2] = out[j + 1][2]
    out.pop()
    return out


def _tree_unwound_sum(path: list[list[Any]], u: int, idx: int) -> float:
    n_w = path[u][3]
    pz = path[idx][1]
    po = path[idx][2]
    total = 0.0
    for j in range(u - 1, -1, -1):
        if po != 0.0:
            tmp = n_w * (u + 1) / ((j + 1) * po)
            total += tmp
            n_w = path[j][3] - tmp * pz * (u - j) / (u + 1)
        else:
            total += (path[j][3] * (u + 1)) / (pz * (u - j))
    return total


def _tree_conditional_expectation(
    left: list[int],
    right: list[int],
    cov: list[float],
    p1_vals: list[float],
    node: int,
) -> float:
    if left[node] == -1:
        return p1_vals[node]
    cl, cr = left[node], right[node]
    r_p = max(cov[node], 1e-12)
    return (
        cov[cl] * _tree_conditional_expectation(left, right, cov, p1_vals, cl)
        + cov[cr] * _tree_conditional_expectation(left, right, cov, p1_vals, cr)
    ) / r_p


def _compute_single_tree_shap(
    *,
    left: list[int],
    right: list[int],
    feat: list[int],
    thresh: list[float],
    cov: list[float],
    p1_vals: list[float],
    x_row: np.ndarray,
    phi_tree: np.ndarray,
) -> None:
    """Execute Lundberg et al. Algorithm 1 path-dependent recursion for a single tree."""

    def _recurse(
        j: int,
        u: int,
        m: list[list[Any]],
        p_z: float,
        p_o: float,
        p_i: int,
    ) -> None:
        m_new = _tree_extend(m, u, p_z, p_o, p_i)
        if left[j] == -1:
            leaf_v = p1_vals[j]
            for i in range(1, u + 1):
                w = _tree_unwound_sum(m_new, u, i)
                phi_tree[int(m_new[i][0])] += w * (m_new[i][2] - m_new[i][1]) * leaf_v
            return

        f_idx = int(feat[j])
        cl, cr = int(left[j]), int(right[j])
        a, b = (cl, cr) if float(x_row[f_idx]) <= float(thresh[j]) else (cr, cl)
        i_z, i_o = 1.0, 1.0
        m_cur, u_cur = m_new, u + 1
        for k in range(1, u + 1):
            if m_new[k][0] == f_idx:
                i_z = float(m_new[k][1])
                i_o = float(m_new[k][2])
                m_cur = _tree_unwind(m_new, u, k)
                u_cur = u
                break
        r_node = max(cov[j], 1e-12)
        _recurse(a, u_cur, m_cur, i_z * (cov[a] / r_node), i_o, f_idx)
        _recurse(b, u_cur, m_cur, i_z * (cov[b] / r_node), 0.0, f_idx)

    _recurse(0, 0, [], 1.0, 1.0, -1)


def explain_tree_shap(
    runtime: PureNumpyModelRuntime,
    features: dict[str, Any],
    *,
    timeout_seconds: float = 5.0,
) -> ShapComputationResult:
    """Compute Lundberg et al. Algorithm 1 path-dependent TreeSHAP for Random Forest."""
    t0 = time.perf_counter()
    if runtime.algorithm != "random_forest":
        raise ExplanationPreconditionError(
            422, "unsupported_model_for_shap", f"Expected random_forest, got {runtime.algorithm}"
        )
    _verify_binary_class_ordering(runtime)

    if len(runtime.feature_names) > MAX_EXPLANATION_FEATURES:
        raise ExplanationPreconditionError(
            422, "explanation_feature_limit_exceeded", "Feature count exceeds bounded explanation cap"
        )
    trees = runtime.artifact.get("trees", [])
    if not trees or len(trees) > MAX_TREE_SHAP_TREES:
        raise ExplanationPreconditionError(
            422, "unsupported_forest_size", f"Invalid Random Forest tree count: {len(trees)}"
        )

    X32 = runtime.preprocessor.transform_rows([features]).astype(np.float32)
    x_row = X32[0]
    n_trans = len(x_row)
    phi_total = np.zeros(n_trans, dtype=np.float64)
    phi0_total = 0.0
    used_exact_weighted_cover = True

    for tree in trees:
        if (time.perf_counter() - t0) > timeout_seconds:
            raise ExplanationPreconditionError(
                504, "explanation_timeout", "TreeSHAP exceeded execution time limit"
            )
        left: list[int] = tree["children_left"]
        right: list[int] = tree["children_right"]
        feat: list[int] = tree["feature"]
        thresh: list[float] = tree["threshold"]
        vals = tree["value"]
        p1_vals = [float(v[1]) / max(float(v[0]) + float(v[1]), 1e-12) for v in vals]

        if "weighted_n_node_samples" in tree and len(tree["weighted_n_node_samples"]) == len(left):
            cov = [float(x) for x in tree["weighted_n_node_samples"]]
            phi0_total += p1_vals[0]
        else:
            used_exact_weighted_cover = False
            cov = [float(x) for x in tree["n_node_samples"]]
            phi0_total += _tree_conditional_expectation(left, right, cov, p1_vals, 0)

        phi_tree = np.zeros(n_trans, dtype=np.float64)
        _compute_single_tree_shap(
            left=left,
            right=right,
            feat=feat,
            thresh=thresh,
            cov=cov,
            p1_vals=p1_vals,
            x_row=x_row,
            phi_tree=phi_tree,
        )
        phi_total += phi_tree

    n_trees = float(len(trees))
    phi_forest = phi_total / n_trees
    base_value = float(phi0_total / n_trees)
    model_output = float(runtime._predict_rf_raw(X32)[0])
    delta = abs((base_value + float(np.sum(phi_forest))) - model_output)
    if not math.isfinite(base_value) or not math.isfinite(model_output) or delta > ADDITIVITY_TOLERANCE:
        raise ExplanationPreconditionError(
            500,
            "shap_additivity_verification_failed",
            f"TreeSHAP local accuracy violation: delta={delta}",
        )

    preds = runtime.predict_batch([features])[0]
    cal = runtime.artifact.get("calibrator") or {}
    platt_sign = -1.0 if (cal.get("type") == "platt" and float(cal.get("coef", 1.0)) < 0.0) else 1.0

    limitations: list[str] = []
    if used_exact_weighted_cover:
        method = "exact_tree_path_dependent_shap"
        bg_ref = "tree_weighted_training_cover"
    else:
        method = "unweighted_cover_tree_path_dependent_shap_approx"
        bg_ref = "unweighted_n_node_samples_fallback"
        limitations.append(
            "Legacy model artifact omitted weighted_n_node_samples; TreeSHAP used unweighted "
            "n_node_samples cover approximation (local accuracy preserved via conditional root baseline)."
        )

    limitations.append(
        "Path-dependent TreeSHAP attributes probability shifts relative to conditional training node covers "
        "in raw forest probability space. SHAP explains model behaviour only and does not prove attack intent."
    )
    if platt_sign < 0.0:
        limitations.append("Calibrator slope is negative; suspicion direction reflects post-calibration sign.")

    groups = runtime.preprocessor.canonical_feature_column_groups
    contribs = _format_contributions(groups, phi_forest, features, platt_sign=platt_sign)
    notes = _calibration_explanation_note(
        runtime,
        model_output=model_output,
        raw_prob=float(preds.raw_score),
        calibrated_prob=preds.calibrated_confidence,
        output_space="raw_probability",
    )

    return ShapComputationResult(
        explainer_type=ExplainerType.SHAP_TREE,
        explanation_method=method,
        explanation_version=EXPLANATION_VERSION,
        output_space="raw_probability",
        base_value=base_value,
        model_output=model_output,
        contributions=contribs,
        background_reference=bg_ref,
        additivity_delta=float(delta),
        is_exact=used_exact_weighted_cover,
        runtime_ms=round((time.perf_counter() - t0) * 1000.0, 4),
        limitations=limitations,
        calibration_notes=notes,
    )


def explain_detection(
    db: Session,
    *,
    detection_id: uuid.UUID,
    actor_user_id: uuid.UUID,
    models_root: str | Path,
    timeout_seconds: float = 5.0,
) -> ExplanationRunResult:
    """Validate detection/model/features and generate or replay a bounded SHAP explanation."""
    det_stmt = select(Detection).where(Detection.id == detection_id)
    if db.get_bind().dialect.name == "postgresql":
        det_stmt = det_stmt.with_for_update()
    detection = db.execute(det_stmt).scalar_one_or_none()
    if detection is None:
        raise ExplanationPreconditionError(404, "detection_not_found", "Detection record not found")

    if (
        detection.evidence_tier == EvidenceTier.CONFIRMED_RULE_MATCH.value
        or detection.model_id is None
    ):
        raise ExplanationPreconditionError(
            422,
            "no_ml_model_for_detection",
            "Rule-based or model-less detections do not have an ML model for SHAP explanation",
        )

    model = db.get(MLModel, detection.model_id)
    if model is None:
        raise ExplanationPreconditionError(404, "model_not_found", "Associated ML model not found")

    if model.task_type != "classifier" or model.algorithm not in {
        "logistic_regression",
        "random_forest",
    }:
        raise ExplanationPreconditionError(
            422,
            "unsupported_model_for_shap",
            f"SHAP is supported only for supervised classifiers ('logistic_regression', 'random_forest'); "
            f"got task='{model.task_type}', algorithm='{model.algorithm}'",
        )

    try:
        runtime = verify_and_load_model_runtime(
            models_root=models_root, model_record=model, require_approved=True
        )
    except ArtifactSecurityError as exc:
        status_code = 409 if exc.code in {"model_not_approved", "model_not_active"} else 422
        raise ExplanationPreconditionError(status_code, exc.code, str(exc)) from exc

    # Verify detection provenance aligns with the loaded MLModel
    if detection.model_version and detection.model_version != model.version:
        raise ExplanationPreconditionError(
            409,
            "detection_model_version_mismatch",
            f"Detection model_version '{detection.model_version}' mismatches model '{model.version}'",
        )
    if detection.feature_profile and detection.feature_profile != model.feature_profile:
        raise ExplanationPreconditionError(
            409,
            "detection_feature_profile_mismatch",
            f"Detection feature_profile '{detection.feature_profile}' mismatches model '{model.feature_profile}'",
        )
    det_prov = detection.provenance_json or {}
    det_sha = det_prov.get("artifact_sha256")
    if det_sha and det_sha != model.artifact_sha256:
        raise ExplanationPreconditionError(
            409,
            "detection_artifact_sha256_mismatch",
            "Detection provenance artifact SHA-256 mismatches current DB model SHA-256",
        )

    # Check idempotency: reuse verified existing explanation for same detection & artifact SHA
    existing = db.execute(
        select(XAIExplanation).where(XAIExplanation.detection_id == detection.id)
    ).scalar_one_or_none()
    if existing is not None:
        if (
            existing.model_artifact_sha256
            and existing.model_artifact_sha256 != model.artifact_sha256
        ):
            raise ExplanationPreconditionError(
                409,
                "existing_explanation_sha_conflict",
                "Existing explanation references a different model artifact SHA-256",
            )
        return ExplanationRunResult(explanation=existing, idempotent_replay=True)

    fe = db.get(FlaggedEvent, detection.event_id)
    if fe is None:
        raise ExplanationPreconditionError(404, "flagged_event_not_found", "Flagged event not found")
    if fe.feature_profile != model.feature_profile:
        raise ExplanationPreconditionError(
            422,
            "flagged_event_profile_mismatch",
            f"Flagged event profile '{fe.feature_profile}' mismatches model '{model.feature_profile}'",
        )

    try:
        validate_contract_compatibility(
            expected_schema_version=model.feature_schema_version,
            expected_profile=runtime.profile,
            expected_feature_names=runtime.feature_names,
            actual_profile=fe.feature_profile,
        )
    except FeatureCompatibilityError as exc:
        raise ExplanationPreconditionError(422, exc.reason, str(exc)) from exc

    raw_features = fe.feature_summary if isinstance(fe.feature_summary, dict) else {}
    extracted, reason, _meta = extract_model_feature_row(
        raw_features, runtime.contract, allow_context_columns=False
    )
    if reason is not None or extracted is None:
        raise ExplanationPreconditionError(
            422,
            reason or "incompatible_features_for_shap",
            f"Flagged event features cannot be explained cleanly: {reason}",
        )

    if model.algorithm == "logistic_regression":
        shap_res = explain_linear_shap(runtime, extracted, timeout_seconds=timeout_seconds)
    else:
        shap_res = explain_tree_shap(runtime, extracted, timeout_seconds=timeout_seconds)

    # Disclose missing context or optional evidence without exposing IPs
    missing_evidence = list(fe.missing_features or [])
    pmeta = fe.protocol_meta if isinstance(fe.protocol_meta, dict) else {}
    for flag, label in (
        ("src_ip_present", "src_ip_missing"),
        ("dst_ip_present", "dst_ip_missing"),
        ("timestamp_present", "ts_start_utc_missing"),
    ):
        if flag in pmeta and not bool(pmeta[flag]) and label not in missing_evidence:
            missing_evidence.append(label)

    limitations = list(shap_res.limitations)
    if model.known_limitations:
        limitations.append(model.known_limitations)
    if detection.is_ood or detection.evidence_tier == EvidenceTier.OUT_OF_DISTRIBUTION.value:
        exp_status = ExplanationStatus.COMPLETED_WITH_OOD_WARNING.value
        limitations.insert(
            0,
            f"OUT-OF-DISTRIBUTION WARNING: Flow exceeded model training support "
            f"(ood_score={detection.ood_score}, ood_threshold={model.ood_threshold}). "
            f"SHAP reflects extrapolated boundary behavior and must not be treated as reliable classification proof.",
        )
    else:
        exp_status = ExplanationStatus.COMPLETED.value

    provenance_payload = {
        "explanation_schema_version": EXPLANATION_SCHEMA_VERSION,
        "detection_id": str(detection.id),
        "ingestion_job_id": str(detection.ingestion_id) if detection.ingestion_id else None,
        "parquet_sha256": det_prov.get("parquet_sha256"),
        "source_record_ref": fe.source_record_ref,
        "model_id": str(model.id),
        "model_name": model.name,
        "model_version": model.version,
        "model_artifact_sha256": model.artifact_sha256,
        "background_reference": shap_res.background_reference,
        "is_exact": shap_res.is_exact,
        "additivity_verified": shap_res.additivity_delta <= ADDITIVITY_TOLERANCE,
        "local_accuracy_delta": shap_res.additivity_delta,
        "runtime_ms": shap_res.runtime_ms,
        "calibrated_confidence": detection.calibrated_confidence,
        "raw_score": detection.raw_score,
        "is_ood": detection.is_ood,
    }

    # Bounded serialized payload guard
    serialized_bytes = len(
        json.dumps(
            {
                "top_features": shap_res.contributions,
                "feature_values_json": extracted,
                "limitations_json": limitations,
                "provenance_json": provenance_payload,
            },
            default=str,
        ).encode("utf-8")
    )
    if serialized_bytes > MAX_EXPLANATION_PAYLOAD_BYTES:
        raise ExplanationPreconditionError(
            422, "explanation_payload_too_large", "Explanation artifact exceeds bounded payload cap"
        )

    explanation = XAIExplanation(
        detection_id=detection.id,
        ingestion_id=detection.ingestion_id or fe.ingestion_id,
        model_id=model.id,
        model_version=model.version,
        model_artifact_sha256=model.artifact_sha256,
        feature_schema_version=runtime.schema_version,
        feature_profile=runtime.profile.value,
        explanation_schema_version=EXPLANATION_SCHEMA_VERSION,
        explainer_type=shap_res.explainer_type.value,
        explanation_method=shap_res.explanation_method,
        explanation_version=shap_res.explanation_version,
        output_space=shap_res.output_space,
        base_value=shap_res.base_value,
        model_output=shap_res.model_output,
        top_features=shap_res.contributions,
        feature_values_json=extracted,
        missing_evidence=missing_evidence,
        calibration_notes=shap_res.calibration_notes,
        limitations_json=limitations,
        provenance_json=provenance_payload,
        explanation_status=exp_status,
    )

    try:
        db.add(explanation)
        db.flush()

        # Re-verify model governance state immediately prior to commit
        verify_stmt = (
            select(MLModel)
            .where(MLModel.id == model.id)
            .execution_options(populate_existing=True)
        )
        if db.get_bind().dialect.name == "postgresql":
            verify_stmt = verify_stmt.with_for_update()
        fresh_model = db.execute(verify_stmt).scalar_one_or_none()
        if (
            fresh_model is None
            or fresh_model.approval_status != ModelApprovalStatus.APPROVED.value
            or not fresh_model.is_active
            or fresh_model.artifact_sha256 != model.artifact_sha256
        ):
            raise ExplanationPreconditionError(
                409,
                "model_state_changed_during_explanation",
                "Model governance state changed mid-explanation; rolled back with zero persisted records",
            )

        # Ensure linked job still exists cleanly if referenced
        if explanation.ingestion_id is not None:
            job_exists = db.get(IngestionJob, explanation.ingestion_id)
            if job_exists is None:
                raise ExplanationPreconditionError(404, "job_not_found", "Associated job missing")

        db.commit()
    except IntegrityError:
        db.rollback()
        race_existing = db.execute(
            select(XAIExplanation).where(XAIExplanation.detection_id == detection.id)
        ).scalar_one_or_none()
        if race_existing is not None:
            return ExplanationRunResult(explanation=race_existing, idempotent_replay=True)
        raise
    except Exception:
        db.rollback()
        raise

    db.refresh(explanation)

    write_audit_event(
        db,
        actor_user_id=actor_user_id,
        action="xai_explanation_generated",
        resource_type="xai_explanation",
        resource_id=str(explanation.id),
        outcome="success",
        details_json={
            "detection_id": str(detection.id),
            "model_id": str(model.id),
            "model_version": model.version,
            "explainer_type": explanation.explainer_type,
            "explanation_method": explanation.explanation_method,
            "explanation_status": explanation.explanation_status,
        },
    )

    return ExplanationRunResult(explanation=explanation, idempotent_replay=False)
