"""Leakage-resistant temporal, group-aware, and stratified data splitting + audits.

Invariants enforced:
- NEVER randomly shuffles correlated temporal flows or capture groups across splits.
- Supports 4-way splits (`train` / `val` / `calib` / `test`) with configurable embargo gaps.
- Audits zero exact-duplicate fingerprint overlap, zero group overlap, temporal ordering,
  and strict exclusion of leakage columns and target labels from feature matrices.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Literal

import numpy as np
import pandas as pd
from cybersentinel_core import (
    EXCLUDED_LEAKAGE_FIELDS,
    FORBIDDEN_LABEL_FIELDS,
)

SplitStrategy = Literal["temporal", "group", "temporal_group"]


class DataLeakageError(ValueError):
    """Raised when a split violates leakage, embargo, or minimum class-support invariants."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class SplitConfig:
    strategy: SplitStrategy = "temporal_group"
    train_frac: float = 0.55
    val_frac: float = 0.15
    calib_frac: float = 0.15
    test_frac: float = 0.15
    embargo_minutes: int = 15
    min_classes_per_split: int = 2

    def validate(self) -> None:
        total = self.train_frac + self.val_frac + self.calib_frac + self.test_frac
        if not abs(total - 1.0) <= 1e-6:
            raise DataLeakageError("invalid_split_fractions", f"Split fractions sum to {total}, expected 1.0")
        for name, val in (
            ("train", self.train_frac),
            ("val", self.val_frac),
            ("calib", self.calib_frac),
            ("test", self.test_frac),
        ):
            if val <= 0.0:
                raise DataLeakageError("zero_split_fraction", f"Split '{name}' must be > 0")
        if self.embargo_minutes < 0:
            raise DataLeakageError("negative_embargo", "embargo_minutes cannot be negative")


@dataclass(frozen=True)
class SplitResult:
    train: pd.DataFrame
    val: pd.DataFrame
    calib: pd.DataFrame
    test: pd.DataFrame
    strategy: SplitStrategy
    embargo_minutes: int
    embargo_dropped_count: int
    cross_split_duplicates_dropped: int
    split_hashes: dict[str, str]
    audit_checks: dict[str, bool] = field(default_factory=dict)


def _df_fingerprint_hash(df: pd.DataFrame) -> str:
    if "row_fingerprint" in df.columns and len(df) > 0:
        material = "|".join(sorted(df["row_fingerprint"].astype(str).tolist()))
    else:
        material = f"rows={len(df)}"
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _dedup_across_splits(
    train_df: pd.DataFrame,
    val_df: pd.DataFrame,
    calib_df: pd.DataFrame,
    test_df: pd.DataFrame,
) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame, pd.DataFrame, int]:
    """Ensure identical feature fingerprints in train never leak into val/calib/test."""
    if "row_fingerprint" not in train_df.columns:
        return train_df, val_df, calib_df, test_df, 0

    dropped = 0
    seen = set(train_df["row_fingerprint"].astype(str))

    cleaned: list[pd.DataFrame] = []
    for part in (val_df, calib_df, test_df):
        if len(part) == 0:
            cleaned.append(part)
            continue
        fps = part["row_fingerprint"].astype(str)
        mask = ~fps.isin(seen)
        dropped += int((~mask).sum())
        kept = part.loc[mask].copy()
        seen.update(kept["row_fingerprint"].astype(str))
        cleaned.append(kept)

    return train_df.copy(), cleaned[0], cleaned[1], cleaned[2], dropped


def _temporal_split_with_embargo(
    df: pd.DataFrame,
    cfg: SplitConfig,
) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame, pd.DataFrame, int]:
    if "ts_epoch" not in df.columns or df["ts_epoch"].isna().any():
        raise DataLeakageError(
            "missing_timestamps_for_temporal_split",
            "Temporal split requires non-null `ts_epoch` timestamps on every row",
        )

    ordered = df.sort_values("ts_epoch", kind="mergesort").reset_index(drop=True)
    n = len(ordered)
    if n < 8:
        raise DataLeakageError("insufficient_rows", f"Need at least 8 rows for 4-way split, got {n}")

    i1 = max(1, int(n * cfg.train_frac))
    i2 = max(i1 + 1, int(n * (cfg.train_frac + cfg.val_frac)))
    i3 = max(i2 + 1, int(n * (cfg.train_frac + cfg.val_frac + cfg.calib_frac)))
    if i3 >= n:
        raise DataLeakageError("insufficient_rows_for_test_split", "Cannot allocate non-empty test split")

    embargo_sec = float(cfg.embargo_minutes) * 60.0

    t_end = float(ordered.iloc[i1 - 1]["ts_epoch"])
    train_df = ordered.iloc[:i1].copy()

    # Keep rows strictly after t_end + embargo (when embargo > 0), or advance split boundary
    after_t = ordered.iloc[i1:].copy()
    if embargo_sec > 0:
        after_t = after_t[after_t["ts_epoch"] >= t_end + embargo_sec]

    if len(after_t) < 6:
        raise DataLeakageError(
            "embargo_exhausted_rows",
            "Embargo window eliminated too many validation/calibration/test rows",
        )

    rem_frac = cfg.val_frac + cfg.calib_frac + cfg.test_frac
    n_rem = len(after_t)
    v_n = max(1, int(n_rem * (cfg.val_frac / rem_frac)))
    val_df = after_t.iloc[:v_n].copy()
    v_end = float(val_df.iloc[-1]["ts_epoch"])

    after_v = after_t.iloc[v_n:].copy()
    if embargo_sec > 0:
        after_v = after_v[after_v["ts_epoch"] >= v_end + embargo_sec]
    if len(after_v) < 4:
        raise DataLeakageError("embargo_exhausted_calib_test", "Insufficient rows after validation embargo")

    c_frac = cfg.calib_frac / (cfg.calib_frac + cfg.test_frac)
    c_n = max(1, int(len(after_v) * c_frac))
    calib_df = after_v.iloc[:c_n].copy()
    c_end = float(calib_df.iloc[-1]["ts_epoch"])

    test_df = after_v.iloc[c_n:].copy()
    if embargo_sec > 0:
        test_df = test_df[test_df["ts_epoch"] >= c_end + embargo_sec].copy()

    embargo_dropped = n - (len(train_df) + len(val_df) + len(calib_df) + len(test_df))
    return train_df, val_df, calib_df, test_df, max(0, embargo_dropped)


def _group_split(df: pd.DataFrame, cfg: SplitConfig) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    if "group_id" not in df.columns or df["group_id"].isna().any():
        raise DataLeakageError(
            "missing_groups_for_group_split",
            "Group split requires non-null `group_id` values on every row",
        )

    # Order groups deterministically by earliest timestamp (if present) or lexicographical order
    if "ts_epoch" in df.columns and not df["ts_epoch"].isna().any():
        grp_order = (
            df.groupby("group_id", sort=False)["ts_epoch"]
            .min()
            .sort_values(kind="mergesort")
            .index.tolist()
        )
    else:
        grp_order = sorted(df["group_id"].astype(str).unique().tolist())

    g_count = len(grp_order)
    if g_count < 4:
        raise DataLeakageError(
            "insufficient_groups",
            f"Group-aware 4-way split requires at least 4 distinct groups, found {g_count}",
        )

    g1 = max(1, int(g_count * cfg.train_frac))
    g2 = max(g1 + 1, int(g_count * (cfg.train_frac + cfg.val_frac)))
    g3 = max(g2 + 1, int(g_count * (cfg.train_frac + cfg.val_frac + cfg.calib_frac)))
    if g3 >= g_count:
        g3 = g_count - 1
        g2 = min(g2, g3 - 1)
        g1 = min(g1, g2 - 1)

    train_groups = set(grp_order[:g1])
    val_groups = set(grp_order[g1:g2])
    calib_groups = set(grp_order[g2:g3])
    test_groups = set(grp_order[g3:])

    g_col = df["group_id"].astype(str)
    return (
        df[g_col.isin({str(x) for x in train_groups})].copy(),
        df[g_col.isin({str(x) for x in val_groups})].copy(),
        df[g_col.isin({str(x) for x in calib_groups})].copy(),
        df[g_col.isin({str(x) for x in test_groups})].copy(),
    )


def audit_split_leakage(
    train_df: pd.DataFrame,
    val_df: pd.DataFrame,
    calib_df: pd.DataFrame,
    test_df: pd.DataFrame,
    *,
    feature_columns: tuple[str, ...] | list[str],
    strategy: SplitStrategy,
    embargo_minutes: int,
    min_classes_per_split: int = 2,
    label_column: str = "normalized_label",
) -> dict[str, bool]:
    """Run automated post-split leakage and validity checks; raise DataLeakageError on failure."""
    # 1. Check no forbidden leakage identifiers or label columns are inside feature_columns
    feat_lower = {c.lower() for c in feature_columns}
    bad_leak = feat_lower & EXCLUDED_LEAKAGE_FIELDS
    if bad_leak:
        raise DataLeakageError(
            "leakage_columns_in_features",
            f"Leakage columns present in feature list: {sorted(bad_leak)}",
        )
    bad_lbl = feat_lower & FORBIDDEN_LABEL_FIELDS
    if bad_lbl or label_column.lower() in feat_lower:
        raise DataLeakageError("label_in_features", "Label column must never be included in features")

    parts = {"train": train_df, "val": val_df, "calib": calib_df, "test": test_df}
    for name, part in parts.items():
        if len(part) == 0:
            raise DataLeakageError("empty_split", f"Split '{name}' is empty")
        if label_column in part.columns:
            uniq_classes = part[label_column].nunique()
            if uniq_classes < min_classes_per_split:
                raise DataLeakageError(
                    "insufficient_classes_in_split",
                    f"Split '{name}' has {uniq_classes} class(es); expected >= {min_classes_per_split}",
                )

    # 2. Check zero duplicate row fingerprint overlap across splits
    if all("row_fingerprint" in p.columns for p in parts.values()):
        fp_sets = {name: set(p["row_fingerprint"].astype(str)) for name, p in parts.items()}
        split_names = list(parts.keys())
        for i in range(len(split_names)):
            for j in range(i + 1, len(split_names)):
                overlap = fp_sets[split_names[i]] & fp_sets[split_names[j]]
                if overlap:
                    raise DataLeakageError(
                        "duplicate_flows_across_splits",
                        f"Found {len(overlap)} identical flow fingerprint(s) shared between "
                        f"'{split_names[i]}' and '{split_names[j]}'",
                    )

    # 3. Group isolation
    if (
        strategy in {"group", "temporal_group"}
        and all("group_id" in p.columns for p in parts.values())
        and all(not p["group_id"].isna().any() for p in parts.values())
    ):
        grp_sets = {name: set(p["group_id"].astype(str)) for name, p in parts.items()}
        split_names = list(parts.keys())
        for i in range(len(split_names)):
            for j in range(i + 1, len(split_names)):
                overlap = grp_sets[split_names[i]] & grp_sets[split_names[j]]
                if overlap:
                    raise DataLeakageError(
                        "group_overlap_across_splits",
                        f"Group overlap between '{split_names[i]}' and '{split_names[j]}'",
                    )

    # 4. Temporal order & embargo verification
    if strategy == "temporal":
        embargo_sec = float(embargo_minutes) * 60.0
        pairs = ((train_df, val_df), (val_df, calib_df), (calib_df, test_df))
        for earlier, later in pairs:
            max_e = float(earlier["ts_epoch"].max())
            min_l = float(later["ts_epoch"].min())
            if min_l + 1e-9 < max_e + embargo_sec:
                raise DataLeakageError(
                    "temporal_embargo_violation",
                    f"Later split begins at {min_l} < earlier max {max_e} + {embargo_sec}s embargo",
                )

    return {
        "no_leakage_columns": True,
        "no_label_columns_in_features": True,
        "non_empty_splits": True,
        "class_support_valid": True,
        "zero_duplicate_flow_overlap": True,
        "group_or_temporal_isolation_verified": True,
    }


def split_dataset_leakage_safe(
    df: pd.DataFrame,
    config: SplitConfig,
    *,
    feature_columns: tuple[str, ...] | list[str],
    label_column: str = "normalized_label",
) -> SplitResult:
    """Split a prepared dataframe using temporal/group isolation and strict anti-leakage audits."""
    config.validate()
    if len(df) == 0:
        raise DataLeakageError("empty_dataset", "Cannot split an empty dataset")

    embargo_dropped = 0
    if config.strategy == "temporal":
        tr, va, ca, te, embargo_dropped = _temporal_split_with_embargo(df, config)
    elif config.strategy == "group":
        tr, va, ca, te = _group_split(df, config)
    else:
        # temporal_group: prefer group isolation when groups exist; fall back cleanly to temporal
        has_groups = "group_id" in df.columns and not df["group_id"].isna().any() and df["group_id"].nunique() >= 4
        if has_groups:
            tr, va, ca, te = _group_split(df, config)
        elif "ts_epoch" in df.columns and not df["ts_epoch"].isna().any():
            tr, va, ca, te, embargo_dropped = _temporal_split_with_embargo(df, config)
        else:
            raise DataLeakageError(
                "no_safe_split_dimension",
                "Dataset lacks sufficient groups (>=4) and timestamps for leakage-safe splitting; "
                "refusing random shuffle of correlated network flows",
            )

    tr, va, ca, te, dup_dropped = _dedup_across_splits(tr, va, ca, te)
    audit = audit_split_leakage(
        tr,
        va,
        ca,
        te,
        feature_columns=feature_columns,
        strategy=config.strategy if config.strategy != "temporal_group" else (
            "group" if ("group_id" in tr.columns and not tr["group_id"].isna().any()) else "temporal"
        ),
        embargo_minutes=config.embargo_minutes,
        min_classes_per_split=config.min_classes_per_split,
        label_column=label_column,
    )

    # Guard against NaN/Inf in numeric feature columns
    for name, part in (("train", tr), ("val", va), ("calib", ca), ("test", te)):
        for col in feature_columns:
            if pd.api.types.is_numeric_dtype(part[col]) and not pd.api.types.is_bool_dtype(part[col]):
                arr = part[col].to_numpy(dtype=np.float64)
                if not np.all(np.isfinite(arr)):
                    raise DataLeakageError(
                        "non_finite_feature_in_split",
                        f"Split '{name}' column '{col}' contains NaN or Inf values",
                    )

    return SplitResult(
        train=tr,
        val=va,
        calib=ca,
        test=te,
        strategy=config.strategy,
        embargo_minutes=config.embargo_minutes,
        embargo_dropped_count=embargo_dropped,
        cross_split_duplicates_dropped=dup_dropped,
        split_hashes={
            "train": _df_fingerprint_hash(tr),
            "val": _df_fingerprint_hash(va),
            "calib": _df_fingerprint_hash(ca),
            "test": _df_fingerprint_hash(te),
        },
        audit_checks=audit,
    )
