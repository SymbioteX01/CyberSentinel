"""CPU-first ML training wrappers and pure-NumPy runtime evaluators.

Security & scientific invariants:
- Preprocessing (`FeaturePreprocessor`) fits strictly on the `train` split.
- Calibration (Platt sigmoid scaling) fits strictly on the held-out `calib` split.
- Isolation Forest trains strictly on verified `BENIGN` flows and emits anomaly scores
  mapped only to `ANOMALY_REQUIRES_INVESTIGATION` (never confirmed attack labels).
- Production inference evaluates exported `cs_ml_json_v1` JSON weights/trees in pure
  NumPy with zero `pickle` / `joblib` / dynamic code execution.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any

import numpy as np
import pandas as pd
from cybersentinel_core import (
    BOOLEAN_FEATURES,
    CATEGORICAL_FEATURES,
    DEFAULT_CATEGORICAL_ENCODING,
    FEATURE_SCHEMA_VERSION,
    FeatureProfile,
    ModelFeatureContract,
    get_profile_feature_contract,
    validate_contract_compatibility,
)
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.linear_model import LogisticRegression

EULER_MASCHERONI = 0.5772156649015328606
MODEL_FORMAT_VERSION = "cs_ml_json_v1"
BINARY_SUSPICIOUS_LABEL = "SUSPICIOUS"
BENIGN_LABEL = "BENIGN"


def _coerce_bool_scalar(raw: Any) -> bool:
    if isinstance(raw, (bool, np.bool_)):
        return bool(raw)
    if isinstance(raw, (int, float, np.integer, np.floating)) and not isinstance(raw, (bool, np.bool_)):
        fval = float(raw)
        if not math.isfinite(fval):
            raise ValueError("Non-finite boolean input")
        return fval != 0.0
    if isinstance(raw, str):
        s = raw.strip().lower()
        if s in {"1", "true", "yes"}:
            return True
        if s in {"0", "false", "no"}:
            return False
    raise ValueError(f"Invalid boolean feature value: {raw!r}")


def _average_path_length_vec(n_samples: np.ndarray) -> np.ndarray:
    """Exact Liu et al. average path length c(n) matching scikit-learn IsolationForest."""
    arr = np.asarray(n_samples, dtype=np.float64)
    out = np.zeros_like(arr, dtype=np.float64)
    mask_2 = arr == 2.0
    mask_gt2 = arr > 2.0
    out[mask_2] = 1.0
    if np.any(mask_gt2):
        n = arr[mask_gt2]
        out[mask_gt2] = 2.0 * (np.log(n - 1.0) + EULER_MASCHERONI) - (2.0 * (n - 1.0) / n)
    return out


@dataclass(frozen=True)
class FittedPreprocessor:
    """Fitted JSON-serializable preprocessor and training-support OOD detector."""

    profile: FeatureProfile
    schema_version: str
    feature_names: tuple[str, ...]
    numeric_features: tuple[str, ...]
    categorical_features: tuple[str, ...]
    boolean_features: tuple[str, ...]
    categorical_vocab: dict[str, tuple[str, ...]]
    numeric_mean: list[float]
    numeric_scale: list[float]
    numeric_q_low: list[float]
    numeric_q_high: list[float]
    ood_l2_threshold: float

    @classmethod
    def fit(
        cls,
        train_df: pd.DataFrame,
        contract: ModelFeatureContract,
        *,
        ood_quantile: float = 0.995,
    ) -> FittedPreprocessor:
        validate_contract_compatibility(
            expected_schema_version=contract.schema_version,
            expected_profile=contract.profile,
            expected_feature_names=contract.feature_names,
        )
        numeric = tuple(
            f for f in contract.feature_names if f not in CATEGORICAL_FEATURES and f not in BOOLEAN_FEATURES
        )
        categorical = tuple(f for f in contract.feature_names if f in CATEGORICAL_FEATURES)
        boolean = tuple(f for f in contract.feature_names if f in BOOLEAN_FEATURES)

        vocab: dict[str, tuple[str, ...]] = {}
        for col in categorical:
            known = contract.categorical_encoding.get(
                col, DEFAULT_CATEGORICAL_ENCODING.get(col, ("other", "__unknown__"))
            )
            if "__unknown__" not in known:
                known = (*known, "__unknown__")
            vocab[col] = tuple(known)

        num_mat = train_df[list(numeric)].to_numpy(dtype=np.float64)
        if not np.all(np.isfinite(num_mat)):
            raise ValueError("Training numeric features contain NaN or Inf values")

        mean = np.mean(num_mat, axis=0)
        std = np.std(num_mat, axis=0)
        scale = np.where(std > 1e-8, std, 1.0)
        q_low = np.quantile(num_mat, 0.001, axis=0)
        q_high = np.quantile(num_mat, 0.999, axis=0)

        z = (num_mat - mean) / scale
        l2 = np.sqrt(np.mean(z * z, axis=1))
        ood_thr = float(np.quantile(l2, ood_quantile))
        if not math.isfinite(ood_thr) or ood_thr <= 0.0:
            ood_thr = 6.0

        return cls(
            profile=contract.profile,
            schema_version=contract.schema_version,
            feature_names=contract.feature_names,
            numeric_features=numeric,
            categorical_features=categorical,
            boolean_features=boolean,
            categorical_vocab=vocab,
            numeric_mean=[float(x) for x in mean],
            numeric_scale=[float(x) for x in scale],
            numeric_q_low=[float(x) for x in q_low],
            numeric_q_high=[float(x) for x in q_high],
            ood_l2_threshold=float(max(ood_thr, 3.5)),
        )

    @property
    def transformed_feature_names(self) -> tuple[str, ...]:
        names = list(self.numeric_features)
        for col in self.categorical_features:
            for cat in self.categorical_vocab[col]:
                names.append(f"{col}={cat}")
        names.extend(self.boolean_features)
        return tuple(names)

    @property
    def canonical_feature_column_groups(self) -> list[tuple[str, tuple[int, ...]]]:
        """Map each canonical CNES feature (in contract order) to its transformed column indices."""
        mapping: dict[str, tuple[int, ...]] = {}
        idx = 0
        for col in self.numeric_features:
            mapping[col] = (idx,)
            idx += 1
        for col in self.categorical_features:
            n_cats = len(self.categorical_vocab[col])
            mapping[col] = tuple(range(idx, idx + n_cats))
            idx += n_cats
        for col in self.boolean_features:
            mapping[col] = (idx,)
            idx += 1
        return [(f, mapping[f]) for f in self.feature_names]

    def transform_dataframe(self, df: pd.DataFrame) -> np.ndarray:
        """Transform DataFrame into standardized float32 matrix in canonical feature order."""
        num_arr = df[list(self.numeric_features)].to_numpy(dtype=np.float64)
        mean = np.asarray(self.numeric_mean, dtype=np.float64)
        scale = np.asarray(self.numeric_scale, dtype=np.float64)
        num_scaled = (num_arr - mean) / scale

        parts: list[np.ndarray] = [num_scaled]
        for col in self.categorical_features:
            cats = self.categorical_vocab[col]
            col_vals = df[col].astype(str).str.strip().str.lower().tolist()
            cat_idx = {c: i for i, c in enumerate(cats)}
            unk_idx = cat_idx.get("__unknown__", len(cats) - 1)
            one_hot = np.zeros((len(col_vals), len(cats)), dtype=np.float64)
            for r_i, v in enumerate(col_vals):
                one_hot[r_i, cat_idx.get(v, unk_idx)] = 1.0
            parts.append(one_hot)

        for col in self.boolean_features:
            b_arr = np.asarray(
                [1.0 if _coerce_bool_scalar(v) else 0.0 for v in df[col].tolist()],
                dtype=np.float64,
            ).reshape(-1, 1)
            parts.append(b_arr)

        return np.hstack(parts).astype(np.float32)

    def transform_rows(self, rows: list[dict[str, Any]]) -> np.ndarray:
        """Transform list of pre-validated feature dicts strictly without zero-filling."""
        n = len(rows)
        if n == 0:
            return np.empty((0, len(self.transformed_feature_names)), dtype=np.float32)

        num_mat = np.empty((n, len(self.numeric_features)), dtype=np.float64)
        for j, col in enumerate(self.numeric_features):
            col_vals: list[float] = []
            for r in rows:
                if col not in r or r[col] is None or isinstance(r[col], (bool, np.bool_)):
                    raise ValueError(f"Missing or invalid required numeric feature '{col}'")
                val = float(r[col])
                if not math.isfinite(val):
                    raise ValueError(f"Non-finite value for numeric feature '{col}': {val}")
                col_vals.append(val)
            num_mat[:, j] = col_vals

        mean = np.asarray(self.numeric_mean, dtype=np.float64)
        scale = np.asarray(self.numeric_scale, dtype=np.float64)
        parts: list[np.ndarray] = [(num_mat - mean) / scale]

        for col in self.categorical_features:
            cats = self.categorical_vocab[col]
            cat_idx = {c: i for i, c in enumerate(cats)}
            unk_idx = cat_idx.get("__unknown__", len(cats) - 1)
            one_hot = np.zeros((n, len(cats)), dtype=np.float64)
            for r_i, r in enumerate(rows):
                val = str(r.get(col) or "").strip().lower()
                one_hot[r_i, cat_idx.get(val, unk_idx)] = 1.0
            parts.append(one_hot)

        for col in self.boolean_features:
            b_col = np.asarray(
                [1.0 if _coerce_bool_scalar(r[col]) else 0.0 for r in rows],
                dtype=np.float64,
            ).reshape(-1, 1)
            parts.append(b_col)

        return np.hstack(parts).astype(np.float32)

    def compute_ood_scores(self, transformed_matrix: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
        """Compute standardized L2 distance from training support and boolean OOD flag."""
        n_num = len(self.numeric_features)
        if transformed_matrix.shape[0] == 0:
            return np.empty(0, dtype=np.float64), np.empty(0, dtype=bool)
        z = transformed_matrix[:, :n_num].astype(np.float64)
        l2 = np.sqrt(np.mean(z * z, axis=1))
        is_ood = l2 > self.ood_l2_threshold
        return l2, is_ood

    def to_dict(self) -> dict[str, Any]:
        return {
            "profile": self.profile.value,
            "schema_version": self.schema_version,
            "feature_names": list(self.feature_names),
            "numeric_features": list(self.numeric_features),
            "categorical_features": list(self.categorical_features),
            "boolean_features": list(self.boolean_features),
            "categorical_vocab": {k: list(v) for k, v in self.categorical_vocab.items()},
            "numeric_mean": self.numeric_mean,
            "numeric_scale": self.numeric_scale,
            "numeric_q_low": self.numeric_q_low,
            "numeric_q_high": self.numeric_q_high,
            "ood_l2_threshold": self.ood_l2_threshold,
            "transformed_feature_names": list(self.transformed_feature_names),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> FittedPreprocessor:
        schema_ver = data.get("schema_version")
        if not schema_ver or not isinstance(schema_ver, str):
            raise ValueError("Preprocessor metadata must explicitly declare non-empty schema_version")
        profile = FeatureProfile(data["profile"])
        contract = get_profile_feature_contract(profile)
        validate_contract_compatibility(
            expected_schema_version=FEATURE_SCHEMA_VERSION,
            expected_profile=profile,
            expected_feature_names=data["feature_names"],
            actual_schema_version=schema_ver,
            actual_feature_names=list(contract.feature_names),
        )
        return cls(
            profile=profile,
            schema_version=str(data["schema_version"]),
            feature_names=tuple(data["feature_names"]),
            numeric_features=tuple(data["numeric_features"]),
            categorical_features=tuple(data["categorical_features"]),
            boolean_features=tuple(data["boolean_features"]),
            categorical_vocab={k: tuple(v) for k, v in data["categorical_vocab"].items()},
            numeric_mean=[float(x) for x in data["numeric_mean"]],
            numeric_scale=[float(x) for x in data["numeric_scale"]],
            numeric_q_low=[float(x) for x in data["numeric_q_low"]],
            numeric_q_high=[float(x) for x in data["numeric_q_high"]],
            ood_l2_threshold=float(data["ood_l2_threshold"]),
        )


def _fit_platt_calibrator(raw_probs: np.ndarray, y_binary: np.ndarray) -> dict[str, float]:
    """Fit 1D Platt sigmoid calibration strictly on held-out calibration probabilities."""
    p = np.clip(raw_probs.astype(np.float64), 1e-6, 1.0 - 1e-6)
    logits = np.log(p / (1.0 - p)).reshape(-1, 1)
    if np.unique(y_binary).size < 2:
        return {"type": "identity", "coef": 1.0, "intercept": 0.0}
    lr = LogisticRegression(C=1.0, solver="lbfgs", max_iter=500, random_state=42)
    lr.fit(logits, y_binary)
    return {
        "type": "platt",
        "coef": float(lr.coef_[0, 0]),
        "intercept": float(lr.intercept_[0]),
    }


def _apply_calibrator(raw_probs: np.ndarray, calib: dict[str, Any] | None) -> np.ndarray:
    p = np.clip(raw_probs.astype(np.float64), 1e-6, 1.0 - 1e-6)
    if not calib or calib.get("type") == "identity":
        return p
    logits = np.log(p / (1.0 - p))
    z = float(calib["coef"]) * logits + float(calib["intercept"])
    z = np.clip(z, -40.0, 40.0)
    return 1.0 / (1.0 + np.exp(-z))


def _export_sklearn_tree(tree_obj: Any) -> dict[str, Any]:
    """Export DecisionTree/ExtraTree arrays as pure JSON lists (zero pickle)."""
    val = tree_obj.value
    # Shape: (n_nodes, 1, n_classes) or (n_nodes, 1, 1)
    val_2d = val[:, 0, :].tolist()
    return {
        "children_left": [int(x) for x in tree_obj.children_left],
        "children_right": [int(x) for x in tree_obj.children_right],
        "feature": [int(x) for x in tree_obj.feature],
        "threshold": [float(x) for x in tree_obj.threshold],
        "n_node_samples": [int(x) for x in tree_obj.n_node_samples],
        "weighted_n_node_samples": [float(x) for x in tree_obj.weighted_n_node_samples],
        "value": val_2d,
    }


def _traverse_tree_leaves(tree: dict[str, Any], X: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
    """Deterministic NumPy vectorized/row traversal returning (leaf_ids, depths)."""
    left = tree["children_left"]
    right = tree["children_right"]
    feat = tree["feature"]
    thresh = tree["threshold"]
    n = X.shape[0]
    leaf_ids = np.zeros(n, dtype=np.int64)
    depths = np.zeros(n, dtype=np.float64)

    for i in range(n):
        node = 0
        depth = 0
        row = X[i]
        while left[node] != -1:
            f_idx = feat[node]
            if float(row[f_idx]) <= thresh[node]:
                node = left[node]
            else:
                node = right[node]
            depth += 1
        leaf_ids[i] = node
        depths[i] = float(depth)
    return leaf_ids, depths


def _binary_target(df: pd.DataFrame, label_col: str = "normalized_label") -> np.ndarray:
    return (df[label_col].astype(str) != BENIGN_LABEL).to_numpy(dtype=np.int64)


def train_logistic_regression_artifact(
    train_df: pd.DataFrame,
    calib_df: pd.DataFrame,
    preprocessor: FittedPreprocessor,
    *,
    name: str = "cs_logreg_suspicious",
    version: str = "1.0.0",
    c_reg: float = 1.0,
    max_iter: int = 1000,
    random_state: int = 42,
    threshold: float = 0.5,
) -> dict[str, Any]:
    """Train L2 Logistic Regression classifier + held-out Platt calibrator."""
    X_train = preprocessor.transform_dataframe(train_df)
    y_train = _binary_target(train_df)
    clf = LogisticRegression(
        C=c_reg,
        class_weight="balanced",
        max_iter=max_iter,
        solver="lbfgs",
        random_state=random_state,
    )
    clf.fit(X_train, y_train)
    if list(clf.classes_) != [0, 1]:
        raise ValueError(f"Expected binary classes [0, 1], got {list(clf.classes_)}")

    X_calib = preprocessor.transform_dataframe(calib_df)
    y_calib = _binary_target(calib_df)
    raw_calib = clf.predict_proba(X_calib)[:, 1]
    calibrator = _fit_platt_calibrator(raw_calib, y_calib)

    return {
        "format_version": MODEL_FORMAT_VERSION,
        "name": name,
        "version": version,
        "task_type": "classifier",
        "algorithm": "logistic_regression",
        "feature_profile": preprocessor.profile.value,
        "feature_schema_version": preprocessor.schema_version,
        "feature_names": list(preprocessor.feature_names),
        "classes": [BENIGN_LABEL, BINARY_SUSPICIOUS_LABEL],
        "suspicious_threshold": float(threshold),
        "calibration_method": calibrator["type"],
        "calibrator": calibrator,
        "ood_threshold": preprocessor.ood_l2_threshold,
        "preprocessor": preprocessor.to_dict(),
        "hyperparameters": {"C": c_reg, "max_iter": max_iter, "class_weight": "balanced"},
        "weights": {
            "coef": [float(x) for x in clf.coef_[0]],
            "intercept": float(clf.intercept_[0]),
        },
        "training_background_mean": [float(x) for x in np.mean(X_train.astype(np.float64), axis=0)],
        "random_state": random_state,
    }


def train_random_forest_artifact(
    train_df: pd.DataFrame,
    calib_df: pd.DataFrame,
    preprocessor: FittedPreprocessor,
    *,
    name: str = "cs_rf_suspicious",
    version: str = "1.0.0",
    n_estimators: int = 40,
    max_depth: int = 12,
    n_jobs: int = 2,
    random_state: int = 42,
    threshold: float = 0.5,
) -> dict[str, Any]:
    """Train CPU-bounded Random Forest classifier + held-out Platt calibrator."""
    bounded_jobs = max(1, min(int(n_jobs), 2))
    X_train = preprocessor.transform_dataframe(train_df)
    y_train = _binary_target(train_df)
    clf = RandomForestClassifier(
        n_estimators=n_estimators,
        max_depth=max_depth,
        min_samples_leaf=2,
        class_weight="balanced_subsample",
        n_jobs=bounded_jobs,
        random_state=random_state,
    )
    clf.fit(X_train, y_train)
    if list(clf.classes_) != [0, 1]:
        raise ValueError(f"Expected binary classes [0, 1], got {list(clf.classes_)}")

    X_calib = preprocessor.transform_dataframe(calib_df)
    y_calib = _binary_target(calib_df)
    raw_calib = clf.predict_proba(X_calib)[:, 1]
    calibrator = _fit_platt_calibrator(raw_calib, y_calib)

    trees = [_export_sklearn_tree(est.tree_) for est in clf.estimators_]
    return {
        "format_version": MODEL_FORMAT_VERSION,
        "name": name,
        "version": version,
        "task_type": "classifier",
        "algorithm": "random_forest",
        "feature_profile": preprocessor.profile.value,
        "feature_schema_version": preprocessor.schema_version,
        "feature_names": list(preprocessor.feature_names),
        "classes": [BENIGN_LABEL, BINARY_SUSPICIOUS_LABEL],
        "suspicious_threshold": float(threshold),
        "calibration_method": calibrator["type"],
        "calibrator": calibrator,
        "ood_threshold": preprocessor.ood_l2_threshold,
        "preprocessor": preprocessor.to_dict(),
        "hyperparameters": {
            "n_estimators": n_estimators,
            "max_depth": max_depth,
            "class_weight": "balanced_subsample",
            "n_jobs": bounded_jobs,
        },
        "trees": trees,
        "random_state": random_state,
    }


def train_isolation_forest_artifact(
    train_df: pd.DataFrame,
    calib_df: pd.DataFrame,
    preprocessor: FittedPreprocessor,
    *,
    name: str = "cs_iforest_anomaly",
    version: str = "1.0.0",
    n_estimators: int = 80,
    contamination: float = 0.02,
    n_jobs: int = 2,
    random_state: int = 42,
) -> dict[str, Any]:
    """Train Isolation Forest strictly on verified BENIGN baseline flows."""
    benign_train = train_df[train_df["normalized_label"].astype(str) == BENIGN_LABEL]
    if len(benign_train) < 5:
        raise ValueError("Isolation Forest requires at least 5 verified BENIGN training flows")

    bounded_jobs = max(1, min(int(n_jobs), 2))
    X_train_benign = preprocessor.transform_dataframe(benign_train)
    iso = IsolationForest(
        n_estimators=n_estimators,
        contamination=contamination,
        max_samples=min(256, len(benign_train)),
        n_jobs=bounded_jobs,
        random_state=random_state,
    )
    iso.fit(X_train_benign)

    # Export exact trees + feature sub-indices
    exported_trees = []
    for est, feat_idx in zip(iso.estimators_, iso.estimators_features_, strict=True):
        exported_trees.append(
            {
                "features": [int(x) for x in feat_idx],
                "tree": _export_sklearn_tree(est.tree_),
            }
        )

    benign_calib = calib_df[calib_df["normalized_label"].astype(str) == BENIGN_LABEL]
    if len(benign_calib) >= 5:
        X_cal = preprocessor.transform_dataframe(benign_calib)
        calib_decision = iso.decision_function(X_cal)
        # Flag flows strictly worse (lower decision_function -> higher anomaly score = -decision_function)
        # than the (1 - contamination) tail of held-out benign calibration flows.
        anomaly_scores_cal = -calib_decision
        anomaly_threshold = float(np.quantile(anomaly_scores_cal, 1.0 - contamination))
    else:
        anomaly_threshold = 0.0

    return {
        "format_version": MODEL_FORMAT_VERSION,
        "name": name,
        "version": version,
        "task_type": "anomaly",
        "algorithm": "isolation_forest",
        "feature_profile": preprocessor.profile.value,
        "feature_schema_version": preprocessor.schema_version,
        "feature_names": list(preprocessor.feature_names),
        "anomaly_score_direction": "higher_is_more_anomalous (-decision_function)",
        "anomaly_threshold": float(anomaly_threshold),
        "offset": float(iso.offset_),
        "max_samples": int(iso._max_samples),
        "calibration_method": None,
        "ood_threshold": preprocessor.ood_l2_threshold,
        "preprocessor": preprocessor.to_dict(),
        "hyperparameters": {
            "n_estimators": n_estimators,
            "contamination": contamination,
            "max_samples": int(iso._max_samples),
            "n_jobs": bounded_jobs,
            "benign_train_rows": len(benign_train),
        },
        "trees": exported_trees,
        "random_state": random_state,
    }


@dataclass(frozen=True)
class InferencePrediction:
    predicted_label: str
    raw_score: float
    calibrated_confidence: float | None
    anomaly_score: float | None
    is_suspicious: bool
    is_anomalous: bool
    is_ood: bool
    ood_score: float


class PureNumpyModelRuntime:
    """Safe, CPU-only pure-NumPy runtime loaded from validated cs_ml_json_v1 dicts."""

    def __init__(self, artifact: dict[str, Any]) -> None:
        if artifact.get("format_version") != MODEL_FORMAT_VERSION:
            raise ValueError(f"Unsupported model format version: {artifact.get('format_version')}")
        self.artifact = artifact
        self.name = str(artifact["name"])
        self.version = str(artifact["version"])
        self.task_type = str(artifact["task_type"])
        self.algorithm = str(artifact["algorithm"])
        self.preprocessor = FittedPreprocessor.from_dict(artifact["preprocessor"])
        self.profile = self.preprocessor.profile
        self.schema_version = self.preprocessor.schema_version
        self.feature_names = self.preprocessor.feature_names

    @property
    def contract(self) -> ModelFeatureContract:
        return get_profile_feature_contract(self.profile)

    def predict_logreg_logits(self, X: np.ndarray) -> np.ndarray:
        coef = np.asarray(self.artifact["weights"]["coef"], dtype=np.float64)
        intercept = float(self.artifact["weights"]["intercept"])
        return X.astype(np.float64) @ coef + intercept

    def _predict_logreg_raw(self, X: np.ndarray) -> np.ndarray:
        logits = np.clip(self.predict_logreg_logits(X), -40.0, 40.0)
        return 1.0 / (1.0 + np.exp(-logits))

    def _predict_rf_raw(self, X: np.ndarray) -> np.ndarray:
        trees = self.artifact["trees"]
        n = X.shape[0]
        sum_p1 = np.zeros(n, dtype=np.float64)
        X32 = X.astype(np.float32)
        for tree in trees:
            leaves, _ = _traverse_tree_leaves(tree, X32)
            vals = np.asarray(tree["value"], dtype=np.float64)[leaves]
            totals = np.maximum(vals.sum(axis=1), 1e-12)
            # scikit-learn DecisionTreeClassifier normalizes class probabilities per leaf
            sum_p1 += vals[:, 1] / totals
        return sum_p1 / float(len(trees))

    def _predict_iforest_anomaly_scores(self, X: np.ndarray) -> np.ndarray:
        """Return higher-is-more-anomalous scores equal to -sklearn.decision_function(X)."""
        n = X.shape[0]
        trees = self.artifact["trees"]
        c_max = float(_average_path_length_vec(np.asarray([self.artifact["max_samples"]]))[0])
        offset = float(self.artifact["offset"])
        X32 = X.astype(np.float32)
        depths = np.zeros(n, dtype=np.float64)

        for entry in trees:
            feat_idx = entry["features"]
            tree = entry["tree"]
            X_sub = X32[:, feat_idx]
            leaves, node_depth = _traverse_tree_leaves(tree, X_sub)
            n_leaf = np.asarray(tree["n_node_samples"], dtype=np.float64)[leaves]
            depths += node_depth + _average_path_length_vec(n_leaf)

        mean_depth = depths / float(len(trees))
        score_samples = -(2.0 ** (-mean_depth / c_max))
        decision_fn = score_samples - offset
        return -decision_fn

    def predict_batch(self, rows: list[dict[str, Any]]) -> list[InferencePrediction]:
        if not rows:
            return []
        X = self.preprocessor.transform_rows(rows)
        ood_scores, is_ood_arr = self.preprocessor.compute_ood_scores(X)

        if self.algorithm == "isolation_forest":
            anom_scores = self._predict_iforest_anomaly_scores(X)
            thr = float(self.artifact.get("anomaly_threshold", 0.0))
            results: list[InferencePrediction] = []
            for i in range(len(rows)):
                score = float(anom_scores[i])
                is_anom = bool(score > thr)
                results.append(
                    InferencePrediction(
                        predicted_label="ANOMALY" if is_anom else BENIGN_LABEL,
                        raw_score=score,
                        calibrated_confidence=None,
                        anomaly_score=score,
                        is_suspicious=False,
                        is_anomalous=is_anom,
                        is_ood=bool(is_ood_arr[i]),
                        ood_score=float(ood_scores[i]),
                    )
                )
            return results

        if self.algorithm == "logistic_regression":
            raw_probs = self._predict_logreg_raw(X)
        elif self.algorithm == "random_forest":
            raw_probs = self._predict_rf_raw(X)
        else:
            raise ValueError(f"Unsupported runtime algorithm: {self.algorithm}")

        cal_probs = _apply_calibrator(raw_probs, self.artifact.get("calibrator"))
        thr = float(self.artifact.get("suspicious_threshold", 0.5))
        results = []
        for i in range(len(rows)):
            p_raw = float(raw_probs[i])
            p_cal = float(cal_probs[i])
            ood_flag = bool(is_ood_arr[i])
            susp = (not ood_flag) and (p_cal >= thr)
            label = (
                "OUT_OF_DISTRIBUTION"
                if ood_flag
                else (BINARY_SUSPICIOUS_LABEL if susp else BENIGN_LABEL)
            )
            results.append(
                InferencePrediction(
                    predicted_label=label,
                    raw_score=p_raw,
                    calibrated_confidence=p_cal,
                    anomaly_score=None,
                    is_suspicious=susp,
                    is_anomalous=False,
                    is_ood=ood_flag,
                    ood_score=float(ood_scores[i]),
                )
            )
        return results

    def predict_probs_dataframe(self, df: pd.DataFrame) -> tuple[np.ndarray, np.ndarray]:
        """Fast helper for evaluation reports: returns (raw_scores, calibrated_or_anomaly_scores)."""
        X = self.preprocessor.transform_dataframe(df)
        if self.algorithm == "isolation_forest":
            scores = self._predict_iforest_anomaly_scores(X)
            return scores, scores
        if self.algorithm == "logistic_regression":
            raw_p = self._predict_logreg_raw(X)
        elif self.algorithm == "random_forest":
            raw_p = self._predict_rf_raw(X)
        else:
            raise ValueError(f"Unsupported runtime algorithm: {self.algorithm}")
        cal_p = _apply_calibrator(raw_p, self.artifact.get("calibrator"))
        return raw_p, cal_p
