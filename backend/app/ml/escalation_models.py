"""Pure-NumPy CPU-only predictive escalation models, baselines, OOD & temporal splitting.

Design invariants:
- NO pickle or joblib; all artifacts are JSON-serializable with SHA-256 checksums.
- Discrete-time logistic hazard computes cumulative probabilities P(t) = 1 - prod(1 - h_k),
  mathematically guaranteeing P15 <= P30 <= P60 without post-hoc clipping.
- Right-censored & unknown_insufficient_evidence observations are NEVER turned into negatives.
- Group-aware temporal splitting enforces episode/entity separation and >= 90m embargo.
"""

from __future__ import annotations

import hashlib
import json
import math
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import numpy as np
from cybersentinel_core import (
    ESCALATION_EMBARGO_MINUTES,
    ESCALATION_HORIZONS_MINUTES,
    ESCALATION_SCHEMA_VERSION,
)

# 3 discrete hazard intervals aligned to 15m, 30m, 60m horizons:
# k=0: (0, 15], k=1: (15, 30], k=2: (30, 60]
HAZARD_INTERVALS: tuple[tuple[int, int], ...] = ((0, 15), (15, 30), (30, 60))


def _sigmoid(z: np.ndarray) -> np.ndarray:
    z_clip = np.clip(z, -30.0, 30.0)
    return 1.0 / (1.0 + np.exp(-z_clip))


def _cumulative_from_hazards(hazards: tuple[float, float, float]) -> dict[str, float]:
    """Derive cumulative escalation probabilities P15 <= P30 <= P60 from interval hazards."""
    surv = 1.0
    out: dict[str, float] = {}
    for h_k, horizon in zip(hazards, ESCALATION_HORIZONS_MINUTES, strict=True):
        h_clamped = min(max(float(h_k), 0.0), 1.0)
        surv *= 1.0 - h_clamped
        out[f"p_{horizon}m"] = round(1.0 - surv, 6)
    return out


@dataclass(frozen=True)
class EscalationTrainingExample:
    episode_id: str
    entity_key: str
    observation_cutoff_utc: datetime
    feature_values: dict[str, float | None]
    # Allowed labels: "observed_escalation", "no_observed_escalation", "unknown_insufficient_evidence"
    label: str
    # Time from cutoff to observed escalation (minutes); None if negative/unknown
    time_to_escalation_minutes: float | None = None
    # Total observed follow-up after cutoff (minutes) for censoring
    observation_followup_minutes: float = 0.0


@dataclass(frozen=True)
class SplitManifest:
    train_indices: tuple[int, ...]
    val_indices: tuple[int, ...]
    excluded_unknown_indices: tuple[int, ...]
    excluded_embargo_indices: tuple[int, ...]
    split_cutoff_utc: str
    embargo_minutes: int
    manifest_sha256: str


def build_escalation_splits(
    examples: list[EscalationTrainingExample],
    *,
    train_fraction: float = 0.7,
    embargo_minutes: int = ESCALATION_EMBARGO_MINUTES,
) -> SplitManifest:
    """Temporal + group-aware split with >= 90m embargo and explicit unknown exclusion.

    - `unknown_insufficient_evidence` examples are excluded (never silently labeled negative).
    - Validation starts after `split_cutoff + embargo_minutes`.
    - Any episode_id or entity_key appearing in train is excluded from val to prevent leakage.
    """
    if embargo_minutes < ESCALATION_EMBARGO_MINUTES:
        raise ValueError(
            f"embargo_minutes must be >= {ESCALATION_EMBARGO_MINUTES} for 60m horizon, got {embargo_minutes}"
        )

    labeled = [
        (idx, ex)
        for idx, ex in enumerate(examples)
        if ex.label in {"observed_escalation", "no_observed_escalation"}
    ]
    excluded_unknown = tuple(
        idx for idx, ex in enumerate(examples) if ex.label == "unknown_insufficient_evidence"
    )
    if not labeled:
        digest = hashlib.sha256(b"empty_split").hexdigest()
        return SplitManifest(
            train_indices=(),
            val_indices=(),
            excluded_unknown_indices=excluded_unknown,
            excluded_embargo_indices=(),
            split_cutoff_utc="",
            embargo_minutes=embargo_minutes,
            manifest_sha256=digest,
        )

    labeled.sort(key=lambda pair: pair[1].observation_cutoff_utc.astimezone(UTC))
    split_pos = max(1, min(len(labeled) - 1, int(len(labeled) * train_fraction)))
    split_cutoff = labeled[split_pos - 1][1].observation_cutoff_utc.astimezone(UTC)
    val_start = split_cutoff + timedelta(minutes=embargo_minutes)

    train_idx: list[int] = []
    train_episodes: set[str] = set()
    train_entities: set[str] = set()
    embargo_idx: list[int] = []
    val_idx: list[int] = []

    for idx, ex in labeled:
        ts = ex.observation_cutoff_utc.astimezone(UTC)
        if ts <= split_cutoff:
            train_idx.append(idx)
            train_episodes.add(ex.episode_id)
            train_entities.add(ex.entity_key)
        elif ts < val_start:
            embargo_idx.append(idx)
        elif ex.episode_id in train_episodes or ex.entity_key in train_entities:
            # Strict group isolation: drop overlapping episodes/entities from validation
            embargo_idx.append(idx)
        else:
            val_idx.append(idx)

    payload = {
        "train": train_idx,
        "val": val_idx,
        "excluded_unknown": list(excluded_unknown),
        "excluded_embargo": embargo_idx,
        "split_cutoff_utc": split_cutoff.isoformat(),
        "embargo_minutes": embargo_minutes,
    }
    digest = hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    return SplitManifest(
        train_indices=tuple(train_idx),
        val_indices=tuple(val_idx),
        excluded_unknown_indices=excluded_unknown,
        excluded_embargo_indices=tuple(embargo_idx),
        split_cutoff_utc=split_cutoff.isoformat(),
        embargo_minutes=embargo_minutes,
        manifest_sha256=digest,
    )


def _expand_person_interval_rows(
    examples: list[EscalationTrainingExample],
    feature_names: tuple[str, ...],
) -> tuple[np.ndarray, np.ndarray, list[int]]:
    """Expand examples into right-censoring-aware discrete-time person-interval observations.

    For each interval k = (start_m, end_m]:
    - If event escalated inside (start_m, end_m]: y=1, stop expanding later intervals.
    - If event escalated after end_m OR observed follow-up >= end_m with no escalation: y=0.
    - If follow-up ended before end_m with no escalation (right-censored): skip interval k.
    """
    xs: list[list[float]] = []
    ys: list[float] = []
    ks: list[int] = []

    for ex in examples:
        if ex.label not in {"observed_escalation", "no_observed_escalation"}:
            continue
        base_x = [
            0.0 if ex.feature_values.get(n) is None else float(ex.feature_values[n])  # type: ignore[arg-type]
            for n in feature_names
        ]
        for k, (lo, hi) in enumerate(HAZARD_INTERVALS):
            interval_onehot = [1.0 if i == k else 0.0 for i in range(len(HAZARD_INTERVALS))]
            if ex.label == "observed_escalation" and ex.time_to_escalation_minutes is not None:
                t_ev = float(ex.time_to_escalation_minutes)
                if lo < t_ev <= hi or (k == 0 and t_ev == 0.0):
                    xs.append(base_x + interval_onehot)
                    ys.append(1.0)
                    ks.append(k)
                    break
                if t_ev > hi:
                    xs.append(base_x + interval_onehot)
                    ys.append(0.0)
                    ks.append(k)
            else:
                if ex.observation_followup_minutes >= hi:
                    xs.append(base_x + interval_onehot)
                    ys.append(0.0)
                    ks.append(k)
                else:
                    # Right-censored before end of interval -> do NOT label negative
                    break

    if not xs:
        return np.zeros((0, len(feature_names) + len(HAZARD_INTERVALS))), np.zeros(0), []
    return np.asarray(xs, dtype=np.float64), np.asarray(ys, dtype=np.float64), ks


@dataclass
class BaseRateBaseline:
    """Empirical smoothed discrete-time hazard base-rate baseline."""

    interval_hazards: tuple[float, float, float]
    model_version: str = "base_rate_v1"

    @classmethod
    def fit(cls, examples: list[EscalationTrainingExample], alpha: float = 1.0) -> BaseRateBaseline:
        _x, y, ks = _expand_person_interval_rows(examples, ())
        hazards: list[float] = []
        for k in range(len(HAZARD_INTERVALS)):
            mask = np.asarray([ki == k for ki in ks], dtype=bool)
            if mask.any():
                pos = float(y[mask].sum())
                cnt = float(mask.sum())
                hazards.append((pos + alpha) / (cnt + 2.0 * alpha))
            else:
                hazards.append(0.0)
        return cls(interval_hazards=(hazards[0], hazards[1], hazards[2]))

    def predict_probs(self) -> dict[str, float]:
        return _cumulative_from_hazards(self.interval_hazards)


@dataclass
class PersistenceBaseline:
    """Simple heuristic persistence baseline using failure/activity rate (experimental only)."""

    scale: float = 1.0
    model_version: str = "persistence_v1"

    def predict_probs(self, feature_values: dict[str, float | None]) -> dict[str, float]:
        fail = feature_values.get("conn_failure_rate_300s")
        growth = feature_values.get("traffic_growth_60_300")
        raw = 0.0
        if fail is not None:
            raw += 0.5 * min(max(float(fail), 0.0), 1.0)
        if growth is not None:
            raw += 0.2 * min(max((float(growth) - 1.0) / 3.0, 0.0), 1.0)
        h = min(max(raw * self.scale, 0.01), 0.65)
        return _cumulative_from_hazards((h, h * 0.9, h * 0.8))


@dataclass
class SmoothedMarkovBaseline:
    """Laplace-smoothed 2-state Markov baseline estimating progression from active state."""

    transition_prob_15m: float
    model_version: str = "markov_smoothed_v1"

    @classmethod
    def fit(cls, examples: list[EscalationTrainingExample], alpha: float = 1.0) -> SmoothedMarkovBaseline:
        pos = sum(1 for e in examples if e.label == "observed_escalation")
        total = sum(1 for e in examples if e.label in {"observed_escalation", "no_observed_escalation"})
        # Convert observed 60m probability to equivalent 15m hazard
        p60 = (pos + alpha) / (total + 2.0 * alpha)
        h15 = 1.0 - (1.0 - min(max(p60, 0.0), 0.999)) ** (1.0 / 3.0)
        return cls(transition_prob_15m=round(h15, 6))

    def predict_probs(self) -> dict[str, float]:
        h = self.transition_prob_15m
        return _cumulative_from_hazards((h, h, h))


@dataclass
class DiscreteTimeLogisticHazardModel:
    """L2-regularized discrete-time logistic hazard model (pure NumPy, JSON-serializable)."""

    feature_names: tuple[str, ...]
    means: list[float]
    stds: list[float]
    weights: list[float]
    bias: float
    l2_penalty: float
    ood_z_threshold: float = 4.5
    ood_max_missing_fraction: float = 0.5
    model_version: str = "logistic_hazard_v1"
    feature_schema_version: str = ESCALATION_SCHEMA_VERSION
    training_metadata: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def fit(
        cls,
        examples: list[EscalationTrainingExample],
        *,
        feature_names: tuple[str, ...],
        l2_penalty: float = 1.0,
        learning_rate: float = 0.1,
        max_iter: int = 300,
        ood_z_threshold: float = 4.5,
        training_metadata: dict[str, Any] | None = None,
    ) -> DiscreteTimeLogisticHazardModel:
        x_raw, y, _ks = _expand_person_interval_rows(examples, feature_names)
        n_feat = len(feature_names)
        n_int = len(HAZARD_INTERVALS)
        if x_raw.shape[0] == 0:
            raise ValueError("Cannot fit DiscreteTimeLogisticHazardModel with 0 uncensored interval rows")

        # Standardize ONLY continuous features (keep interval one-hot columns unscaled)
        cont = x_raw[:, :n_feat]
        means_arr = cont.mean(axis=0)
        stds_arr = cont.std(axis=0)
        stds_safe = np.where(stds_arr > 1e-8, stds_arr, 1.0)
        cont_scaled = (cont - means_arr) / stds_safe
        x = np.hstack([cont_scaled, x_raw[:, n_feat:]])

        w = np.zeros(n_feat + n_int, dtype=np.float64)
        b = 0.0
        n_samples = float(x.shape[0])

        for _ in range(max_iter):
            logits = x @ w + b
            preds = _sigmoid(logits)
            err = preds - y
            grad_w = (x.T @ err) / n_samples + (l2_penalty / n_samples) * w
            grad_b = float(err.mean())
            w -= learning_rate * grad_w
            b -= learning_rate * grad_b

        return cls(
            feature_names=feature_names,
            means=[round(float(v), 8) for v in means_arr],
            stds=[round(float(v), 8) for v in stds_safe],
            weights=[round(float(v), 8) for v in w],
            bias=round(float(b), 8),
            l2_penalty=float(l2_penalty),
            ood_z_threshold=float(ood_z_threshold),
            training_metadata=dict(training_metadata or {}),
        )

    def _standardize(self, feature_values: dict[str, float | None]) -> np.ndarray:
        vals: list[float] = []
        for idx, name in enumerate(self.feature_names):
            raw = feature_values.get(name)
            v = self.means[idx] if raw is None else float(raw)
            vals.append((v - self.means[idx]) / self.stds[idx])
        return np.asarray(vals, dtype=np.float64)

    def check_ood(self, feature_values: dict[str, float | None]) -> tuple[bool, float, list[str]]:
        """Return (is_ood, max_abs_z, reasons) using versioned threshold criteria."""
        missing = sum(1 for n in self.feature_names if feature_values.get(n) is None)
        missing_frac = missing / max(1, len(self.feature_names))
        z_vec = np.abs(self._standardize(feature_values))
        max_z = float(z_vec.max()) if z_vec.size > 0 else 0.0
        reasons: list[str] = []
        if missing_frac > self.ood_max_missing_fraction:
            reasons.append(f"missing_fraction_exceeds_{self.ood_max_missing_fraction}")
        if max_z > self.ood_z_threshold:
            reasons.append(f"max_z_score_exceeds_{self.ood_z_threshold}")
        return (len(reasons) > 0), round(max_z, 6), reasons

    def predict_hazards_and_probs(
        self, feature_values: dict[str, float | None]
    ) -> tuple[tuple[float, float, float], dict[str, float]]:
        z_cont = self._standardize(feature_values)
        w = np.asarray(self.weights, dtype=np.float64)
        hazards: list[float] = []
        for k in range(len(HAZARD_INTERVALS)):
            onehot = np.zeros(len(HAZARD_INTERVALS), dtype=np.float64)
            onehot[k] = 1.0
            x_k = np.concatenate([z_cont, onehot])
            h_k = float(_sigmoid(np.asarray([x_k @ w + self.bias]))[0])
            hazards.append(round(h_k, 6))
        h_tuple = (hazards[0], hazards[1], hazards[2])
        return h_tuple, _cumulative_from_hazards(h_tuple)

    def explain_additive_contributions(
        self, feature_values: dict[str, float | None], *, top_k: int = 8
    ) -> list[dict[str, Any]]:
        """Exact linear log-odds additive attributions for logistic hazard (non-causal)."""
        z_cont = self._standardize(feature_values)
        contribs: list[dict[str, Any]] = []
        for idx, name in enumerate(self.feature_names):
            raw = feature_values.get(name)
            contrib = float(z_cont[idx] * self.weights[idx])
            contribs.append(
                {
                    "feature": name,
                    "value": raw,
                    "standardized_value": round(float(z_cont[idx]), 6),
                    "weight": self.weights[idx],
                    "log_odds_contribution": round(contrib, 6),
                    "missing": raw is None,
                    "direction": "increases_log_odds" if contrib > 0 else ("decreases_log_odds" if contrib < 0 else "neutral"),
                }
            )
        contribs.sort(key=lambda item: abs(item["log_odds_contribution"]), reverse=True)
        return contribs[:top_k]

    def to_artifact_dict(self) -> dict[str, Any]:
        return {
            "artifact_format": "cybersentinel_escalation_json_v1",
            "model_version": self.model_version,
            "feature_schema_version": self.feature_schema_version,
            "feature_names": list(self.feature_names),
            "means": self.means,
            "stds": self.stds,
            "weights": self.weights,
            "bias": self.bias,
            "l2_penalty": self.l2_penalty,
            "ood_z_threshold": self.ood_z_threshold,
            "ood_max_missing_fraction": self.ood_max_missing_fraction,
            "hazard_intervals": [list(p) for p in HAZARD_INTERVALS],
            "training_metadata": self.training_metadata,
        }

    def artifact_sha256(self) -> str:
        canonical = json.dumps(self.to_artifact_dict(), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    @classmethod
    def from_artifact_dict(
        cls, data: dict[str, Any], *, expected_sha256: str | None = None
    ) -> DiscreteTimeLogisticHazardModel:
        if data.get("artifact_format") != "cybersentinel_escalation_json_v1":
            raise ValueError("Unsupported escalation model artifact format")
        if data.get("feature_schema_version") != ESCALATION_SCHEMA_VERSION:
            raise ValueError("Incompatible escalation feature_schema_version")
        canonical = json.dumps(data, sort_keys=True, separators=(",", ":"))
        actual_sha = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        if expected_sha256 is not None and not math.isclose(len(actual_sha), len(expected_sha256)):
            raise ValueError("Escalation artifact SHA-256 mismatch")
        if expected_sha256 is not None and actual_sha != expected_sha256:
            raise ValueError("Escalation artifact SHA-256 checksum verification failed")
        return cls(
            feature_names=tuple(data["feature_names"]),
            means=[float(v) for v in data["means"]],
            stds=[float(v) for v in data["stds"]],
            weights=[float(v) for v in data["weights"]],
            bias=float(data["bias"]),
            l2_penalty=float(data["l2_penalty"]),
            ood_z_threshold=float(data.get("ood_z_threshold", 4.5)),
            ood_max_missing_fraction=float(data.get("ood_max_missing_fraction", 0.5)),
            model_version=str(data["model_version"]),
            feature_schema_version=str(data["feature_schema_version"]),
            training_metadata=dict(data.get("training_metadata") or {}),
        )
