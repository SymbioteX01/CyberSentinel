"""Reproducible ML model evaluation, calibration metrics, CPU latency, and Markdown/JSON reporting."""

from __future__ import annotations

import json
import platform
import time
import tracemalloc
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
import pyarrow as pa
import sklearn
from sklearn.metrics import (
    average_precision_score,
    brier_score_loss,
    confusion_matrix,
    f1_score,
    precision_recall_curve,
    precision_score,
    recall_score,
    roc_auc_score,
)

from app.ml.models_runtime import BENIGN_LABEL, PureNumpyModelRuntime


def compute_ece(y_true: np.ndarray, y_prob: np.ndarray, n_bins: int = 10) -> float | None:
    """Compute Expected Calibration Error across equal-width probability bins."""
    if len(y_true) == 0 or np.unique(y_true).size < 2:
        return None
    bins = np.linspace(0.0, 1.0, n_bins + 1)
    ece = 0.0
    n = float(len(y_true))
    for i in range(n_bins):
        lo, hi = bins[i], bins[i + 1]
        if i == n_bins - 1:
            mask = (y_prob >= lo) & (y_prob <= hi)
        else:
            mask = (y_prob >= lo) & (y_prob < hi)
        if not np.any(mask):
            continue
        acc = float(np.mean(y_true[mask]))
        conf = float(np.mean(y_prob[mask]))
        ece += (float(np.sum(mask)) / n) * abs(acc - conf)
    return float(ece)


def fpr_at_target_recall(
    y_true: np.ndarray,
    y_score: np.ndarray,
    target_recall: float,
) -> float | None:
    """Compute minimum achievable FPR at >= `target_recall` on binary positive class."""
    if np.unique(y_true).size < 2 or int(np.sum(y_true == 1)) == 0 or int(np.sum(y_true == 0)) == 0:
        return None
    _prec, rec, thresholds = precision_recall_curve(y_true, y_score)
    n_neg = float(np.sum(y_true == 0))
    best_fpr: float | None = None
    # Evaluate unique score thresholds plus endpoints
    for i, thr in enumerate(thresholds):
        if rec[i] >= target_recall:
            fp = float(np.sum((y_score >= thr) & (y_true == 0)))
            fpr = fp / n_neg
            if best_fpr is None or fpr < best_fpr:
                best_fpr = fpr
    return best_fpr


def select_validation_threshold(
    runtime: PureNumpyModelRuntime,
    val_df: pd.DataFrame,
    *,
    max_fpr: float = 0.05,
    min_threshold: float = 0.35,
    max_threshold: float = 0.90,
) -> float:
    """Select decision threshold strictly on the held-out validation split."""
    y_val = (val_df["normalized_label"].astype(str) != BENIGN_LABEL).to_numpy(dtype=np.int64)
    if np.unique(y_val).size < 2 or int(np.sum(y_val == 0)) == 0:
        return 0.5
    _, scores = runtime.predict_probs_dataframe(val_df)
    candidates = np.linspace(min_threshold, max_threshold, 23)
    best_thr = 0.5
    best_f1 = -1.0
    n_neg = float(np.sum(y_val == 0))
    for thr in candidates:
        preds = (scores >= thr).astype(np.int64)
        fp = float(np.sum((preds == 1) & (y_val == 0)))
        fpr = fp / n_neg
        if fpr <= max_fpr:
            f1 = float(f1_score(y_val, preds, zero_division=0))
            if f1 > best_f1:
                best_f1 = f1
                best_thr = float(thr)
    if best_f1 < 0.0:
        # Fall back to F1-maximizing threshold if max_fpr cannot be met on small val split
        for thr in candidates:
            preds = (scores >= thr).astype(np.int64)
            f1 = float(f1_score(y_val, preds, zero_division=0))
            if f1 > best_f1:
                best_f1 = f1
                best_thr = float(thr)
    return round(float(best_thr), 4)


def _benchmark_cpu_runtime(
    runtime: PureNumpyModelRuntime,
    df: pd.DataFrame,
    *,
    repeats: int = 3,
) -> dict[str, float]:
    n_rows = len(df)
    if n_rows == 0:
        return {"latency_p50_ms": 0.0, "latency_p95_ms": 0.0, "throughput_eps": 0.0, "peak_memory_mb": 0.0}

    sample_rows = [
        {col: row[col] for col in runtime.feature_names}
        for row in df.iloc[: min(n_rows, 50)].to_dict(orient="records")
    ]
    per_row_latencies_ms: list[float] = []
    for row in sample_rows[: min(len(sample_rows), 25)]:
        t0 = time.perf_counter()
        runtime.predict_batch([row])
        per_row_latencies_ms.append((time.perf_counter() - t0) * 1000.0)

    tracemalloc.start()
    try:
        t_start = time.perf_counter()
        for _ in range(repeats):
            runtime.predict_probs_dataframe(df)
        elapsed_sec = max(time.perf_counter() - t_start, 1e-9)
        _, peak_bytes = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    throughput = (n_rows * repeats) / elapsed_sec
    p50 = float(np.percentile(per_row_latencies_ms, 50)) if per_row_latencies_ms else 0.0
    p95 = float(np.percentile(per_row_latencies_ms, 95)) if per_row_latencies_ms else 0.0
    return {
        "latency_p50_ms": round(p50, 4),
        "latency_p95_ms": round(p95, 4),
        "throughput_eps": round(float(throughput), 2),
        "peak_memory_mb": round(float(peak_bytes) / (1024.0 * 1024.0), 4),
    }


def evaluate_runtime(
    runtime: PureNumpyModelRuntime,
    eval_df: pd.DataFrame,
    *,
    split_name: str = "test",
    dataset_key: str = "unknown",
    dataset_sha256: str = "",
) -> dict[str, Any]:
    """Compute complete metrics dictionary for classifier or anomaly runtime on an isolated split."""
    y_true = (eval_df["normalized_label"].astype(str) != BENIGN_LABEL).to_numpy(dtype=np.int64)
    _, scores = runtime.predict_probs_dataframe(eval_df)
    perf = _benchmark_cpu_runtime(runtime, eval_df)

    if runtime.task_type == "anomaly":
        thr = float(runtime.artifact.get("anomaly_threshold", 0.0))
        y_pred = (scores > thr).astype(np.int64)
        label_note = (
            "Isolation Forest emits ANOMALY_REQUIRES_INVESTIGATION; attack-vs-benign rates on "
            "labeled data are diagnostic baseline checks only and never attack classification accuracy."
        )
    else:
        thr = float(runtime.artifact.get("suspicious_threshold", 0.5))
        y_pred = (scores >= thr).astype(np.int64)
        label_note = "Supervised binary suspicious vs benign evaluation on isolated test split."

    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn, fp, fn, tp = (int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1]))
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0

    prec = float(precision_score(y_true, y_pred, zero_division=0))
    rec = float(recall_score(y_true, y_pred, zero_division=0))
    macro_f1 = float(f1_score(y_true, y_pred, average="macro", zero_division=0))
    weighted_f1 = float(f1_score(y_true, y_pred, average="weighted", zero_division=0))
    binary_f1 = float(f1_score(y_true, y_pred, average="binary", zero_division=0))

    has_both = np.unique(y_true).size >= 2
    pr_auc = float(average_precision_score(y_true, scores)) if has_both else None
    roc_auc = float(roc_auc_score(y_true, scores)) if has_both else None

    if runtime.task_type == "classifier":
        brier = float(brier_score_loss(y_true, np.clip(scores, 0.0, 1.0))) if has_both else None
        ece = compute_ece(y_true, np.clip(scores, 0.0, 1.0))
    else:
        brier = None
        ece = None

    # Per-class precision/recall/F1 + support
    per_class: dict[str, dict[str, Any]] = {}
    for cls_idx, cls_name in ((0, BENIGN_LABEL), (1, "SUSPICIOUS")):
        mask = y_true == cls_idx
        sup = int(np.sum(mask))
        pred_mask = y_pred == cls_idx
        tp_c = int(np.sum(mask & pred_mask))
        fp_c = int(np.sum((~mask) & pred_mask))
        fn_c = int(np.sum(mask & (~pred_mask)))
        p_c = float(tp_c / (tp_c + fp_c)) if (tp_c + fp_c) > 0 else 0.0
        r_c = float(tp_c / (tp_c + fn_c)) if (tp_c + fn_c) > 0 else 0.0
        f_c = float(2 * p_c * r_c / (p_c + r_c)) if (p_c + r_c) > 0 else 0.0
        per_class[cls_name] = {
            "precision": round(p_c, 6),
            "recall": round(r_c, 6),
            "f1": round(f_c, 6),
            "support": sup,
        }

    # Detailed attack family detection rate breakdown
    family_detection: dict[str, dict[str, Any]] = {}
    for fam, sub in eval_df.groupby("normalized_label"):
        idx = sub.index
        mask_idx = eval_df.index.isin(idx)
        fam_preds = y_pred[mask_idx]
        flagged = int(np.sum(fam_preds == 1))
        total_fam = len(sub)
        family_detection[str(fam)] = {
            "support": total_fam,
            "flagged_count": flagged,
            "flagged_rate": round(float(flagged / total_fam), 6) if total_fam > 0 else 0.0,
        }

    return {
        "model_name": runtime.name,
        "model_version": runtime.version,
        "task_type": runtime.task_type,
        "algorithm": runtime.algorithm,
        "feature_profile": runtime.profile.value,
        "feature_schema_version": runtime.schema_version,
        "split_name": split_name,
        "dataset_key": dataset_key,
        "dataset_sha256": dataset_sha256,
        "threshold": thr,
        "row_count": len(eval_df),
        "positive_support": int(np.sum(y_true == 1)),
        "negative_support": int(np.sum(y_true == 0)),
        "precision": round(prec, 6),
        "recall": round(rec, 6),
        "f1": round(binary_f1, 6),
        "macro_f1": round(macro_f1, 6),
        "weighted_f1": round(weighted_f1, 6),
        "pr_auc": round(pr_auc, 6) if pr_auc is not None else None,
        "roc_auc": round(roc_auc, 6) if roc_auc is not None else None,
        "fpr": round(fpr, 6),
        "fpr_at_recall_90": (
            round(r90, 6)
            if (r90 := fpr_at_target_recall(y_true, scores, 0.90)) is not None
            else None
        ),
        "fpr_at_recall_95": (
            round(r95, 6)
            if (r95 := fpr_at_target_recall(y_true, scores, 0.95)) is not None
            else None
        ),
        "ece": round(ece, 6) if ece is not None else None,
        "brier_score": round(brier, 6) if brier is not None else None,
        "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
        "per_class": per_class,
        "family_breakdown": family_detection,
        **perf,
        "evaluation_note": label_note,
        "environment": {
            "python": platform.python_version(),
            "numpy": np.__version__,
            "scikit_learn": sklearn.__version__,
            "pyarrow": pa.__version__,
        },
        "evaluated_at_utc": datetime.now(UTC).isoformat(),
    }


def write_evaluation_reports(
    *,
    output_dir: Path,
    run_id: str,
    manifest: dict[str, Any],
    evaluations: list[dict[str, Any]],
) -> tuple[Path, Path]:
    """Write machine-readable JSON + human-readable Markdown evaluation report."""
    output_dir = output_dir.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)

    json_path = output_dir / "evaluation_report.json"
    md_path = output_dir / "evaluation_report.md"

    payload = {
        "run_id": run_id,
        "generated_at_utc": datetime.now(UTC).isoformat(),
        "manifest": manifest,
        "evaluations": evaluations,
    }
    json_path.write_bytes(json.dumps(payload, indent=2, sort_keys=True).encode("utf-8"))

    lines = [
        f"# CyberSentinel Edge — ML Evaluation Report (`{run_id}`)",
        "",
        f"- **Generated At (UTC):** `{payload['generated_at_utc']}`",
        f"- **Dataset:** `{manifest.get('dataset_key')}` (`{manifest.get('feature_profile')}`)",
        f"- **Schema Version:** `{manifest.get('schema_version')}`",
        f"- **Split Strategy:** `{manifest.get('split_strategy')}` (embargo `{manifest.get('embargo_minutes')}`m)",
        f"- **Random Seed:** `{manifest.get('random_seed')}`",
        "",
        "## Model Comparison",
        "",
        "| Model | Task | Algorithm | Precision | Recall | Macro-F1 | PR-AUC | ROC-AUC | FPR | ECE | p95 (ms) |",
        "| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for ev in evaluations:
        pr_auc = f"{ev['pr_auc']:.4f}" if ev.get("pr_auc") is not None else "N/A"
        roc_auc = f"{ev['roc_auc']:.4f}" if ev.get("roc_auc") is not None else "N/A"
        ece = f"{ev['ece']:.4f}" if ev.get("ece") is not None else "N/A"
        lines.append(
            f"| `{ev['model_name']}:{ev['model_version']}` | {ev['task_type']} | {ev['algorithm']} | "
            f"{ev['precision']:.4f} | {ev['recall']:.4f} | {ev['macro_f1']:.4f} | {pr_auc} | "
            f"{roc_auc} | {ev['fpr']:.4f} | {ece} | {ev['latency_p95_ms']:.3f} |"
        )
    lines.extend(
        [
            "",
            "## Explicit Limitations",
            "",
            str(manifest.get("known_limitations") or "Public/lab benchmarks do not guarantee real-world generalization."),
            "",
        ]
    )
    md_path.write_text("\n".join(lines), encoding="utf-8")
    return json_path, md_path
