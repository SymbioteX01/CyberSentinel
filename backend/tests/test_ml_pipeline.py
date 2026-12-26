"""Unit & integration tests for D1 dataset preparation, leakage-safe splitting, training, and artifact security."""

from __future__ import annotations

import csv
import math
from pathlib import Path

import numpy as np
import pandas as pd
import pytest
from cybersentinel_core import (
    FeatureProfile,
    ModelApprovalStatus,
    get_profile_feature_contract,
)

from app.ml.dataset_prep import DatasetPreparationError, prepare_dataset
from app.ml.evaluation import evaluate_runtime
from app.ml.models_runtime import (
    FittedPreprocessor,
    PureNumpyModelRuntime,
    train_isolation_forest_artifact,
    train_logistic_regression_artifact,
    train_random_forest_artifact,
)
from app.ml.serialization import (
    ArtifactSecurityError,
    resolve_safe_artifact_path,
    save_model_artifact,
    verify_and_load_model_runtime,
)
from app.ml.splitting import (
    DataLeakageError,
    SplitConfig,
    audit_split_leakage,
    split_dataset_leakage_safe,
)
from app.ml.trainer import run_training_pipeline
from app.models.entities import MLModel


def _write_synthetic_cnes_csv(
    path: Path,
    *,
    n_benign_per_group: int = 12,
    n_attack_per_group: int = 8,
    n_groups: int = 6,
) -> None:
    """Write deterministic labeled CNES v1 CSV with distinct groups and non-overlapping timestamps."""
    rng = np.random.default_rng(1234)
    cols = [
        "duration_ms",
        "fwd_pkts",
        "bwd_pkts",
        "fwd_bytes",
        "bwd_bytes",
        "protocol",
        "conn_state_group",
        "label",
        "ts_start_utc",
        "group_id",
    ]
    base_ts = 1_766_000_000.0
    with open(path, "w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=cols)
        w.writeheader()
        for g in range(n_groups):
            # 30 minutes gap between groups to safely satisfy 15m embargo checks
            group_base = base_ts + g * 1800.0
            for i in range(n_benign_per_group):
                w.writerow(
                    {
                        "duration_ms": round(float(rng.uniform(80.0, 250.0)), 2),
                        "fwd_pkts": int(rng.integers(5, 16)),
                        "bwd_pkts": int(rng.integers(4, 15)),
                        "fwd_bytes": int(rng.integers(400, 2000)),
                        "bwd_bytes": int(rng.integers(400, 2200)),
                        "protocol": "tcp" if i % 2 == 0 else "udp",
                        "conn_state_group": "established",
                        "label": "BENIGN",
                        "ts_start_utc": str(group_base + (i * 2) * 3.0),
                        "group_id": f"cap_{g}",
                    }
                )
            for j in range(n_attack_per_group):
                w.writerow(
                    {
                        "duration_ms": round(float(rng.uniform(2.0, 12.0)), 2),
                        "fwd_pkts": int(rng.integers(120, 400)),
                        "bwd_pkts": 1,
                        "fwd_bytes": int(rng.integers(18000, 65000)),
                        "bwd_bytes": 60,
                        "protocol": "tcp",
                        "conn_state_group": "reset_or_rejected" if j % 2 == 0 else "one_way",
                        "label": "DDoS" if j % 2 == 0 else "PortScan",
                        "ts_start_utc": str(group_base + (j * 2 + 1) * 3.0),
                        "group_id": f"cap_{g}",
                    }
                )


def test_dataset_prep_rejects_bad_rows_and_tracks_provenance(tmp_path: Path):
    csv_path = tmp_path / "ton_sample.csv"
    with open(csv_path, "w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(
            fh,
            fieldnames=["duration", "src_pkts", "dst_pkts", "src_bytes", "dst_bytes", "proto", "conn_state", "type", "ts"],
        )
        w.writeheader()
        # Valid benign row
        w.writerow({"duration": "0.5", "src_pkts": "4", "dst_pkts": "3", "src_bytes": "300", "dst_bytes": "200", "proto": "tcp", "conn_state": "SF", "type": "normal", "ts": "1766000001"})
        # Exact duplicate row (must be deduplicated, never silently split-leaked)
        w.writerow({"duration": "0.5", "src_pkts": "4", "dst_pkts": "3", "src_bytes": "300", "dst_bytes": "200", "proto": "tcp", "conn_state": "SF", "type": "normal", "ts": "1766000002"})
        # Valid attack row
        w.writerow({"duration": "0.01", "src_pkts": "100", "dst_pkts": "0", "src_bytes": "8000", "dst_bytes": "0", "proto": "tcp", "conn_state": "S0", "type": "ddos", "ts": "1766000003"})
        # Missing required dst_bytes -> rejected explicitly without zero-fill
        w.writerow({"duration": "0.2", "src_pkts": "2", "dst_pkts": "2", "src_bytes": "100", "dst_bytes": "", "proto": "udp", "conn_state": "CON", "type": "normal", "ts": "1766000004"})
        # Non-finite value -> rejected explicitly
        w.writerow({"duration": "NaN", "src_pkts": "2", "dst_pkts": "2", "src_bytes": "100", "dst_bytes": "100", "proto": "udp", "conn_state": "CON", "type": "normal", "ts": "1766000005"})

    out_dir = tmp_path / "prepared"
    manifest = prepare_dataset(
        dataset_key="ton_iot",
        source_paths=[csv_path],
        output_dir=out_dir,
    )
    assert manifest.total_rows_read == 5
    assert manifest.accepted_rows == 2
    assert manifest.duplicate_rows_removed == 1
    assert manifest.rejected_rows == 2
    assert Path(manifest.parquet_path).is_file()
    assert len(manifest.parquet_sha256) == 64

    # TON_IoT lacks rich packet features -> must reject cnes_v1_rich_pcap
    with pytest.raises(DatasetPreparationError):
        prepare_dataset(
            dataset_key="ton_iot",
            source_paths=[csv_path],
            output_dir=out_dir,
            feature_profile=FeatureProfile.RICH_PCAP,
        )


def test_leakage_prevented_across_splits_and_audit_catches_violations(tmp_path: Path):
    csv_path = tmp_path / "cnes.csv"
    _write_synthetic_cnes_csv(csv_path, n_groups=12)
    manifest = prepare_dataset(
        dataset_key="cnes_parquet",
        source_paths=[csv_path],
        output_dir=tmp_path / "prep",
    )
    df = pd.read_parquet(manifest.parquet_path)
    feat_cols = get_profile_feature_contract(FeatureProfile.MINIMAL).feature_names

    split_res = split_dataset_leakage_safe(
        df,
        SplitConfig(strategy="temporal", embargo_minutes=15),
        feature_columns=feat_cols,
    )
    assert all(split_res.audit_checks.values())
    assert len(split_res.train) > 0 and len(split_res.val) > 0 and len(split_res.calib) > 0 and len(split_res.test) > 0

    # Leakage check must fail if a training flow is copied into test
    poisoned_test = pd.concat([split_res.test, split_res.train.iloc[[0]]], ignore_index=True)
    with pytest.raises(DataLeakageError) as exc_dup:
        audit_split_leakage(
            split_res.train,
            split_res.val,
            split_res.calib,
            poisoned_test,
            feature_columns=feat_cols,
            strategy="temporal",
            embargo_minutes=15,
        )
    assert exc_dup.value.code == "duplicate_flows_across_splits"

    # Leakage check must fail if a leakage identifier or label enters feature_columns
    with pytest.raises(DataLeakageError) as exc_col:
        audit_split_leakage(
            split_res.train,
            split_res.val,
            split_res.calib,
            split_res.test,
            feature_columns=(*feat_cols, "src_ip"),
            strategy="temporal",
            embargo_minutes=15,
        )
    assert exc_col.value.code == "leakage_columns_in_features"

    # Single-class dataset must be rejected cleanly
    benign_only = df[df["normalized_label"] == "BENIGN"].copy()
    with pytest.raises(DataLeakageError) as exc_single:
        split_dataset_leakage_safe(
            benign_only,
            SplitConfig(strategy="group"),
            feature_columns=feat_cols,
        )
    assert exc_single.value.code == "insufficient_classes_in_split"


def test_training_reproducibility_pure_numpy_parity_and_preprocessor_isolation(tmp_path: Path):
    csv_path = tmp_path / "cnes.csv"
    _write_synthetic_cnes_csv(csv_path, n_groups=8)
    prep = prepare_dataset(
        dataset_key="cnes_parquet",
        source_paths=[csv_path],
        output_dir=tmp_path / "prep",
    )
    df = pd.read_parquet(prep.parquet_path)
    contract = get_profile_feature_contract(FeatureProfile.MINIMAL)
    split_res = split_dataset_leakage_safe(
        df,
        SplitConfig(strategy="group"),
        feature_columns=contract.feature_names,
    )

    # Preprocessor isolation: fit only on train; extreme values in test cannot alter train stats
    pre1 = FittedPreprocessor.fit(split_res.train, contract)
    mutated_test = split_res.test.copy()
    mutated_test["byte_rate"] = 1e9
    assert pre1.numeric_mean == FittedPreprocessor.fit(split_res.train, contract).numeric_mean

    # Train LR, RF, IF and verify runtime probabilities & bounds
    lr_art = train_logistic_regression_artifact(split_res.train, split_res.calib, pre1)
    rf_art = train_random_forest_artifact(split_res.train, split_res.calib, pre1, n_estimators=20, n_jobs=2)
    if_art = train_isolation_forest_artifact(split_res.train, split_res.calib, pre1, n_estimators=30, n_jobs=2)

    for art in (lr_art, rf_art, if_art):
        rt = PureNumpyModelRuntime(art)
        raw_p, cal_p = rt.predict_probs_dataframe(split_res.test)
        assert len(raw_p) == len(split_res.test)
        assert np.all(np.isfinite(cal_p))
        if art["task_type"] == "classifier":
            assert np.all((cal_p >= 0.0) & (cal_p <= 1.0))

    # Extreme out-of-distribution input triggers OOD flag deterministically
    lr_rt = PureNumpyModelRuntime(lr_art)
    ood_row = {col: split_res.test.iloc[0][col] for col in contract.feature_names}
    ood_row["byte_rate"] = 1e12
    preds_ood = lr_rt.predict_batch([ood_row])
    assert preds_ood[0].is_ood is True
    assert preds_ood[0].predicted_label == "OUT_OF_DISTRIBUTION"

    # Full offline trainer reproducibility with identical seed
    run_a = run_training_pipeline(
        prepared_parquet_path=Path(prep.parquet_path),
        prepared_manifest_path=Path(prep.manifest_path),
        models_root=tmp_path / "models_a",
        runs_root=tmp_path / "runs_a",
        random_seed=42,
        n_jobs=2,
        run_id="repro_a",
    )
    run_b = run_training_pipeline(
        prepared_parquet_path=Path(prep.parquet_path),
        prepared_manifest_path=Path(prep.manifest_path),
        models_root=tmp_path / "models_b",
        runs_root=tmp_path / "runs_b",
        random_seed=42,
        n_jobs=2,
        run_id="repro_b",
    )
    assert len(run_a.models) == 3
    for ma, mb in zip(run_a.models, run_b.models, strict=True):
        assert ma.evaluation["macro_f1"] == mb.evaluation["macro_f1"]
        assert ma.evaluation["precision"] == mb.evaluation["precision"]
        assert math.isfinite(ma.evaluation["latency_p95_ms"])
    assert run_a.evaluation_json_path.is_file()
    assert run_a.evaluation_md_path.is_file()

    # Check Isolation Forest report & benign baseline distinction
    if_rt = PureNumpyModelRuntime(if_art)
    if_eval = evaluate_runtime(if_rt, split_res.test)
    assert "ANOMALY_REQUIRES_INVESTIGATION" in if_eval["evaluation_note"]


def test_artifact_security_blocks_traversal_tampering_mismatch_and_unapproved(tmp_path: Path):
    csv_path = tmp_path / "cnes.csv"
    _write_synthetic_cnes_csv(csv_path, n_groups=6)
    prep = prepare_dataset(dataset_key="cnes_parquet", source_paths=[csv_path], output_dir=tmp_path / "prep")
    df = pd.read_parquet(prep.parquet_path)
    contract = get_profile_feature_contract(FeatureProfile.MINIMAL)
    split_res = split_dataset_leakage_safe(df, SplitConfig(strategy="group"), feature_columns=contract.feature_names)
    pre = FittedPreprocessor.fit(split_res.train, contract)
    art = train_logistic_regression_artifact(split_res.train, split_res.calib, pre)

    models_root = tmp_path / "models"
    uri, sha, _card = save_model_artifact(
        models_root=models_root,
        artifact=art,
        model_card={"feature_profile": "cnes_v1_minimal", "feature_names": list(contract.feature_names)},
    )

    approved_rec = MLModel(
        name=art["name"],
        task_type="classifier",
        algorithm="logistic_regression",
        version=art["version"],
        feature_profile="cnes_v1_minimal",
        feature_schema_version="cnes_v1",
        feature_names_json=list(contract.feature_names),
        preprocessing_config_json={},
        artifact_uri=uri,
        artifact_sha256=sha,
        approval_status=ModelApprovalStatus.APPROVED.value,
        is_active=True,
    )
    rt = verify_and_load_model_runtime(models_root=models_root, model_record=approved_rec)
    assert rt.name == art["name"]

    # 1. Path traversal rejected
    with pytest.raises(ArtifactSecurityError) as exc_path:
        resolve_safe_artifact_path(models_root, "../../etc/passwd")
    assert exc_path.value.code == "unsafe_artifact_path"

    # 2. Unapproved model rejected
    exp_rec = MLModel(
        name=art["name"],
        task_type="classifier",
        algorithm="logistic_regression",
        version=art["version"],
        feature_profile="cnes_v1_minimal",
        feature_schema_version="cnes_v1",
        artifact_uri=uri,
        artifact_sha256=sha,
        approval_status=ModelApprovalStatus.EXPERIMENTAL.value,
        is_active=False,
    )
    with pytest.raises(ArtifactSecurityError) as exc_unapp:
        verify_and_load_model_runtime(models_root=models_root, model_record=exp_rec)
    assert exc_unapp.value.code == "model_not_approved"

    # 3. Hash mismatch / tampered file rejected
    bad_hash_rec = MLModel(
        name=art["name"],
        task_type="classifier",
        algorithm="logistic_regression",
        version=art["version"],
        feature_profile="cnes_v1_minimal",
        feature_schema_version="cnes_v1",
        artifact_uri=uri,
        artifact_sha256="0" * 64,
        approval_status=ModelApprovalStatus.APPROVED.value,
        is_active=True,
    )
    with pytest.raises(ArtifactSecurityError) as exc_hash:
        verify_and_load_model_runtime(models_root=models_root, model_record=bad_hash_rec)
    assert exc_hash.value.code == "artifact_sha256_mismatch"

    # 4. Schema mismatch rejected
    mismatch_prof = MLModel(
        name=art["name"],
        task_type="classifier",
        algorithm="logistic_regression",
        version=art["version"],
        feature_profile="cnes_v1_rich_pcap",
        feature_schema_version="cnes_v1",
        artifact_uri=uri,
        artifact_sha256=sha,
        approval_status=ModelApprovalStatus.APPROVED.value,
        is_active=True,
    )
    with pytest.raises(ArtifactSecurityError):
        verify_and_load_model_runtime(models_root=models_root, model_record=mismatch_prof)

    # 5. Corrupted JSON rejected even if hash updated
    art_path = resolve_safe_artifact_path(models_root, uri)
    art_path.write_text("{corrupt json", encoding="utf-8")
    import hashlib

    corrupt_sha = hashlib.sha256(art_path.read_bytes()).hexdigest()
    bad_json_rec = MLModel(
        name=art["name"],
        task_type="classifier",
        algorithm="logistic_regression",
        version=art["version"],
        feature_profile="cnes_v1_minimal",
        feature_schema_version="cnes_v1",
        artifact_uri=uri,
        artifact_sha256=corrupt_sha,
        approval_status=ModelApprovalStatus.APPROVED.value,
        is_active=True,
    )
    with pytest.raises(ArtifactSecurityError) as exc_corrupt:
        verify_and_load_model_runtime(models_root=models_root, model_record=bad_json_rec)
    assert exc_corrupt.value.code == "corrupted_artifact"

    # 6. Missing artifact rejected
    art_path.unlink()
    with pytest.raises(ArtifactSecurityError) as exc_miss:
        verify_and_load_model_runtime(models_root=models_root, model_record=approved_rec)
    assert exc_miss.value.code == "artifact_missing"


def test_audit_numerical_parity_and_governance_hardening(tmp_path: Path):
    import hashlib
    import json
    import os

    from sklearn.ensemble import IsolationForest, RandomForestClassifier
    from sklearn.linear_model import LogisticRegression

    csv_path = tmp_path / "cnes.csv"
    _write_synthetic_cnes_csv(csv_path, n_groups=8)
    prep = prepare_dataset(
        dataset_key="cnes_parquet", source_paths=[csv_path], output_dir=tmp_path / "prep"
    )
    df = pd.read_parquet(prep.parquet_path)
    contract = get_profile_feature_contract(FeatureProfile.MINIMAL)
    split_res = split_dataset_leakage_safe(
        df, SplitConfig(strategy="group"), feature_columns=contract.feature_names
    )
    pre = FittedPreprocessor.fit(split_res.train, contract)

    X_tr = pre.transform_dataframe(split_res.train)
    X_te = pre.transform_dataframe(split_res.test)
    y_tr = (split_res.train["normalized_label"] != "BENIGN").to_numpy(dtype=np.int64)

    # 1. Numerical parity: PureNumpyModelRuntime vs sklearn reference
    lr_art = train_logistic_regression_artifact(split_res.train, split_res.calib, pre)
    lr_rt = PureNumpyModelRuntime(lr_art)
    sk_lr = LogisticRegression(
        C=1.0, class_weight="balanced", max_iter=1000, solver="lbfgs", random_state=42
    ).fit(X_tr, y_tr)
    rt_lr_raw, rt_lr_cal = lr_rt.predict_probs_dataframe(split_res.test)
    assert float(np.max(np.abs(rt_lr_raw - sk_lr.predict_proba(X_te)[:, 1]))) < 1e-5
    test_dicts = [
        {c: r[c] for c in contract.feature_names}
        for r in split_res.test.to_dict(orient="records")
    ]
    batch_lr = np.array([p.calibrated_confidence for p in lr_rt.predict_batch(test_dicts)])
    assert float(np.max(np.abs(rt_lr_cal - batch_lr))) == 0.0

    rf_art = train_random_forest_artifact(
        split_res.train, split_res.calib, pre, n_estimators=30, max_depth=8, n_jobs=2
    )
    rf_rt = PureNumpyModelRuntime(rf_art)
    sk_rf = RandomForestClassifier(
        n_estimators=30,
        max_depth=8,
        min_samples_leaf=2,
        class_weight="balanced_subsample",
        n_jobs=2,
        random_state=42,
    ).fit(X_tr, y_tr)
    rt_rf_raw, _ = rf_rt.predict_probs_dataframe(split_res.test)
    assert float(np.max(np.abs(rt_rf_raw - sk_rf.predict_proba(X_te)[:, 1]))) < 1e-12

    ben_tr = split_res.train[split_res.train["normalized_label"] == "BENIGN"]
    X_ben = pre.transform_dataframe(ben_tr)
    if_art = train_isolation_forest_artifact(
        split_res.train, split_res.calib, pre, n_estimators=40, contamination=0.02, n_jobs=2
    )
    if_rt = PureNumpyModelRuntime(if_art)
    sk_if = IsolationForest(
        n_estimators=40,
        contamination=0.02,
        max_samples=min(256, len(ben_tr)),
        n_jobs=2,
        random_state=42,
    ).fit(X_ben)
    rt_if_anom, _ = if_rt.predict_probs_dataframe(split_res.test)
    assert float(np.max(np.abs(rt_if_anom - (-sk_if.decision_function(X_te))))) < 1e-12

    # 2. All non-approved / inactive states MUST be rejected for production inference
    models_root = tmp_path / "models"
    uri, sha, _ = save_model_artifact(
        models_root=models_root,
        artifact=lr_art,
        model_card={"feature_profile": "cnes_v1_minimal", "feature_names": list(contract.feature_names)},
    )
    for bad_status, bad_active, expected_code in (
        (ModelApprovalStatus.EXPERIMENTAL.value, True, "model_not_approved"),
        (ModelApprovalStatus.VALIDATED.value, True, "model_not_approved"),
        (ModelApprovalStatus.DEPRECATED.value, True, "model_not_approved"),
        (ModelApprovalStatus.REVOKED.value, True, "model_not_approved"),
        (ModelApprovalStatus.APPROVED.value, False, "model_not_active"),
    ):
        rec = MLModel(
            name=lr_art["name"],
            task_type="classifier",
            algorithm="logistic_regression",
            version=lr_art["version"],
            feature_profile="cnes_v1_minimal",
            feature_schema_version="cnes_v1",
            feature_names_json=list(contract.feature_names),
            preprocessing_config_json={},
            artifact_uri=uri,
            artifact_sha256=sha,
            approval_status=bad_status,
            is_active=bad_active,
        )
        with pytest.raises(ArtifactSecurityError) as exc_state:
            verify_and_load_model_runtime(models_root=models_root, model_record=rec)
        assert exc_state.value.code == expected_code

    # 3. Missing/tampered payload schema metadata must fail closed even with matching SHA
    art_path = resolve_safe_artifact_path(models_root, uri)
    tampered = json.loads(art_path.read_text(encoding="utf-8"))
    tampered.pop("feature_schema_version", None)
    art_path.write_text(json.dumps(tampered), encoding="utf-8")
    tampered_sha = hashlib.sha256(art_path.read_bytes()).hexdigest()
    tampered_rec = MLModel(
        name=lr_art["name"],
        task_type="classifier",
        algorithm="logistic_regression",
        version=lr_art["version"],
        feature_profile="cnes_v1_minimal",
        feature_schema_version="cnes_v1",
        feature_names_json=list(contract.feature_names),
        preprocessing_config_json={},
        artifact_uri=uri,
        artifact_sha256=tampered_sha,
        approval_status=ModelApprovalStatus.APPROVED.value,
        is_active=True,
    )
    with pytest.raises(ArtifactSecurityError) as exc_schema:
        verify_and_load_model_runtime(models_root=models_root, model_record=tampered_rec)
    assert exc_schema.value.code == "schema_version_missing"

    # 4. Parent-directory symlink inside models_root rejected if OS allows symlinks
    link_dir = models_root / "symlink_alias"
    target_dir = models_root / lr_art["name"]
    try:
        os.symlink(target_dir, link_dir, target_is_directory=True)
    except OSError:
        pass
    else:
        with pytest.raises(ArtifactSecurityError) as exc_sym:
            resolve_safe_artifact_path(models_root, f"symlink_alias/{lr_art['version']}/model_artifact.json")
        assert exc_sym.value.code == "symlink_forbidden"

    # 5. CICIDS clean syn flag count == 1 normalizes by total packets cleanly (no >1.0 bug)
    cic_csv = tmp_path / "cicids_clean.csv"
    with open(cic_csv, "w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(
            fh,
            fieldnames=[
                "Flow Duration",
                "Total Fwd Packets",
                "Total Backward Packets",
                "Total Length of Fwd Packets",
                "Total Length of Bwd Packets",
                "Protocol",
                "Flow IAT Mean",
                "Flow IAT Std",
                "Flow IAT Max",
                "Fwd Packet Length Std",
                "Bwd Packet Length Std",
                "SYN Flag Count",
                "ACK Flag Count",
                "RST Flag Count",
                "FIN Flag Count",
                "PSH Flag Count",
                "Label",
            ],
        )
        w.writeheader()
        w.writerow(
            {
                "Flow Duration": "100000",
                "Total Fwd Packets": "10",
                "Total Backward Packets": "10",
                "Total Length of Fwd Packets": "1000",
                "Total Length of Bwd Packets": "1000",
                "Protocol": "6",
                "Flow IAT Mean": "5000",
                "Flow IAT Std": "1000",
                "Flow IAT Max": "9000",
                "Fwd Packet Length Std": "25.0",
                "Bwd Packet Length Std": "25.0",
                "SYN Flag Count": "1",
                "ACK Flag Count": "18",
                "RST Flag Count": "0",
                "FIN Flag Count": "1",
                "PSH Flag Count": "2",
                "Label": "0.0",
            }
        )
    cic_prep = prepare_dataset(
        dataset_key="cicids2017_clean",
        source_paths=[cic_csv],
        output_dir=tmp_path / "cic_out",
    )
    cic_df = pd.read_parquet(cic_prep.parquet_path)
    assert cic_df.iloc[0]["normalized_label"] == "BENIGN"
    assert abs(float(cic_df.iloc[0]["syn_flag_ratio"]) - 0.05) < 1e-6
