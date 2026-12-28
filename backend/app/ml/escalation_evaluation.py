"""Evaluation metrics for D4.1 predictive escalation models (calibration, discrimination, baselines)."""

from __future__ import annotations

from typing import Any

import numpy as np


def brier_score(y_true: list[int] | np.ndarray, y_prob: list[float] | np.ndarray) -> float:
    yt = np.asarray(y_true, dtype=np.float64)
    yp = np.asarray(y_prob, dtype=np.float64)
    if yt.size == 0:
        raise ValueError("Empty input for brier_score")
    return round(float(np.mean((yp - yt) ** 2)), 6)


def brier_skill_score(
    y_true: list[int] | np.ndarray,
    model_prob: list[float] | np.ndarray,
    baseline_prob: list[float] | np.ndarray,
) -> float:
    bs_model = brier_score(y_true, model_prob)
    bs_base = brier_score(y_true, baseline_prob)
    if bs_base <= 1e-12:
        return 0.0
    return round(1.0 - (bs_model / bs_base), 6)


def expected_calibration_error(
    y_true: list[int] | np.ndarray,
    y_prob: list[float] | np.ndarray,
    *,
    n_bins: int = 10,
) -> float:
    yt = np.asarray(y_true, dtype=np.float64)
    yp = np.asarray(y_prob, dtype=np.float64)
    if yt.size == 0:
        raise ValueError("Empty input for expected_calibration_error")
    edges = np.linspace(0.0, 1.0, n_bins + 1)
    ece = 0.0
    for i in range(n_bins):
        lo, hi = edges[i], edges[i + 1]
        if i == n_bins - 1:
            mask = (yp >= lo) & (yp <= hi)
        else:
            mask = (yp >= lo) & (yp < hi)
        if mask.any():
            acc = float(yt[mask].mean())
            conf = float(yp[mask].mean())
            ece += (float(mask.sum()) / float(yt.size)) * abs(acc - conf)
    return round(ece, 6)


def reliability_diagram(
    y_true: list[int] | np.ndarray,
    y_prob: list[float] | np.ndarray,
    *,
    n_bins: int = 5,
) -> list[dict[str, Any]]:
    yt = np.asarray(y_true, dtype=np.float64)
    yp = np.asarray(y_prob, dtype=np.float64)
    edges = np.linspace(0.0, 1.0, n_bins + 1)
    bins: list[dict[str, Any]] = []
    for i in range(n_bins):
        lo, hi = float(edges[i]), float(edges[i + 1])
        mask = (yp >= lo) & (yp <= hi) if i == n_bins - 1 else (yp >= lo) & (yp < hi)
        cnt = int(mask.sum())
        bins.append(
            {
                "bin_low": round(lo, 3),
                "bin_high": round(hi, 3),
                "count": cnt,
                "mean_predicted": round(float(yp[mask].mean()), 6) if cnt else None,
                "observed_rate": round(float(yt[mask].mean()), 6) if cnt else None,
            }
        )
    return bins


def roc_auc_score_binary(
    y_true: list[int] | np.ndarray, y_prob: list[float] | np.ndarray
) -> float | None:
    """Rank-based ROC-AUC; returns None if only one class is present."""
    yt = np.asarray(y_true, dtype=np.int64)
    yp = np.asarray(y_prob, dtype=np.float64)
    pos = yp[yt == 1]
    neg = yp[yt == 0]
    if pos.size == 0 or neg.size == 0:
        return None
    wins = 0.0
    for p in pos:
        wins += float(np.sum(p > neg)) + 0.5 * float(np.sum(p == neg))
    return round(wins / float(pos.size * neg.size), 6)


def pr_auc_score_binary(
    y_true: list[int] | np.ndarray, y_prob: list[float] | np.ndarray
) -> float | None:
    """Average-precision PR-AUC; returns None if no positives exist."""
    yt = np.asarray(y_true, dtype=np.int64)
    yp = np.asarray(y_prob, dtype=np.float64)
    total_pos = int(yt.sum())
    if total_pos == 0:
        return None
    order = np.argsort(-yp, kind="mergesort")
    yt_s = yt[order]
    tp = 0
    prec_sum = 0.0
    for idx, label in enumerate(yt_s, start=1):
        if label == 1:
            tp += 1
            prec_sum += tp / float(idx)
    return round(prec_sum / float(total_pos), 6)


def precision_recall_f1(
    y_true: list[int] | np.ndarray,
    y_prob: list[float] | np.ndarray,
    *,
    threshold: float = 0.5,
) -> dict[str, float]:
    yt = np.asarray(y_true, dtype=np.int64)
    pred = (np.asarray(y_prob, dtype=np.float64) >= threshold).astype(np.int64)
    tp = int(np.sum((yt == 1) & (pred == 1)))
    fp = int(np.sum((yt == 0) & (pred == 1)))
    fn = int(np.sum((yt == 1) & (pred == 0)))
    prec = tp / float(tp + fp) if (tp + fp) > 0 else 0.0
    rec = tp / float(tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2.0 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0
    return {"precision": round(prec, 6), "recall": round(rec, 6), "f1": round(f1, 6)}


def fpr_at_fixed_recall(
    y_true: list[int] | np.ndarray,
    y_prob: list[float] | np.ndarray,
    *,
    target_recall: float = 0.8,
) -> float | None:
    yt = np.asarray(y_true, dtype=np.int64)
    yp = np.asarray(y_prob, dtype=np.float64)
    total_pos = int(np.sum(yt == 1))
    total_neg = int(np.sum(yt == 0))
    if total_pos == 0 or total_neg == 0:
        return None
    thresholds = sorted(set(yp.tolist()), reverse=True)
    for thr in thresholds:
        pred = yp >= thr
        rec = float(np.sum((yt == 1) & pred)) / float(total_pos)
        if rec >= target_recall:
            fp = float(np.sum((yt == 0) & pred))
            return round(fp / float(total_neg), 6)
    return 1.0


def verify_horizon_monotonicity(p_15m: float, p_30m: float, p_60m: float) -> bool:
    return (0.0 <= p_15m <= p_30m <= p_60m <= 1.0)


def evaluate_escalation_predictions(
    y_true: list[int],
    model_prob: list[float],
    base_rate_prob: list[float],
    persistence_prob: list[float],
    *,
    horizon_minutes: int,
    threshold: float = 0.5,
) -> dict[str, Any]:
    prf = precision_recall_f1(y_true, model_prob, threshold=threshold)
    bs_model = brier_score(y_true, model_prob)
    bs_base = brier_score(y_true, base_rate_prob)
    bs_persist = brier_score(y_true, persistence_prob)
    return {
        "horizon_minutes": horizon_minutes,
        "sample_count": len(y_true),
        "positive_count": int(sum(y_true)),
        "brier_score": bs_model,
        "brier_skill_score": brier_skill_score(y_true, model_prob, base_rate_prob),
        "ece": expected_calibration_error(y_true, model_prob),
        "roc_auc": roc_auc_score_binary(y_true, model_prob),
        "pr_auc": pr_auc_score_binary(y_true, model_prob),
        "precision": prf["precision"],
        "recall": prf["recall"],
        "f1": prf["f1"],
        "fpr_at_80_recall": fpr_at_fixed_recall(y_true, model_prob, target_recall=0.8),
        "reliability_diagram": reliability_diagram(y_true, model_prob),
        "baseline_comparison": {
            "base_rate_brier": bs_base,
            "persistence_brier": bs_persist,
            "beats_base_rate": bs_model < bs_base,
            "beats_persistence": bs_model < bs_persist,
        },
    }
