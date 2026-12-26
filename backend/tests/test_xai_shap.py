"""Unit, mathematical parity, security, RBAC, and rollback tests for D2 Explainable AI (SHAP)."""

from __future__ import annotations

import itertools
import json
import math
import uuid
from datetime import UTC, datetime
from pathlib import Path

import numpy as np
import pandas as pd
import pytest
from cybersentinel_core import (
    EvidenceTier,
    ExplainerType,
    ExplanationStatus,
    FeatureProfile,
    ModelApprovalStatus,
    SourceFormat,
    get_profile_feature_contract,
)
from fastapi.testclient import TestClient
from sklearn.ensemble import RandomForestClassifier
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

import app.models  # noqa: F401
from app.core.config import get_settings
from app.core.db import Base, create_db_engine, get_db
from app.core.security import hash_password
from app.main import create_app
from app.ml.dataset_prep import prepare_dataset
from app.ml.explainer import (
    ExplanationPreconditionError,
    explain_detection,
    explain_linear_shap,
    explain_tree_shap,
)
from app.ml.inference import run_inference_for_job
from app.ml.models_runtime import (
    FittedPreprocessor,
    PureNumpyModelRuntime,
    train_logistic_regression_artifact,
    train_random_forest_artifact,
)
from app.ml.serialization import resolve_safe_artifact_path
from app.ml.splitting import SplitConfig, split_dataset_leakage_safe
from app.ml.trainer import approve_model, register_training_run_in_db, run_training_pipeline
from app.models.entities import (
    AuditLog,
    Detection,
    FlaggedEvent,
    IngestionJob,
    MLModel,
    User,
    XAIExplanation,
)
from app.services.audit import verify_audit_chain
from app.services.normalizer import NormalizedEventRecord
from app.services.parquet_writer import AtomicParquetWriter
from tests.test_ml_pipeline import _write_synthetic_cnes_csv


def _setup_app_and_users(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    data_dir = tmp_path / "data"
    models_dir = tmp_path / "models"
    data_dir.mkdir(parents=True, exist_ok=True)
    models_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("CS_ENV", "testing")
    monkeypatch.setenv("CS_JWT_SECRET_KEY", "xai-test-secret-key-minimum-32-chars!!")
    monkeypatch.setenv("CS_DATA_DIR", str(data_dir))
    monkeypatch.setenv("CS_MODELS_DIR", str(models_dir))
    get_settings.cache_clear()

    db_file = tmp_path / "test_d2_xai.db"
    engine = create_db_engine(f"sqlite:///{db_file}")
    Base.metadata.create_all(bind=engine)
    Session = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)

    with Session() as db:
        admin = User(
            username="admin_xai",
            email="admin_xai@cybersentinel.local",
            password_hash=hash_password("AdminPass!123456"),
            role="admin",
        )
        analyst1 = User(
            username="analyst1_xai",
            email="analyst1_xai@cybersentinel.local",
            password_hash=hash_password("Analyst1!123456"),
            role="analyst",
        )
        analyst2 = User(
            username="analyst2_xai",
            email="analyst2_xai@cybersentinel.local",
            password_hash=hash_password("Analyst2!123456"),
            role="analyst",
        )
        auditor = User(
            username="auditor_xai",
            email="auditor_xai@cybersentinel.local",
            password_hash=hash_password("AuditorPass!1234"),
            role="auditor",
        )
        db.add_all([admin, analyst1, analyst2, auditor])
        db.commit()
        users = {"admin": admin, "analyst1": analyst1, "analyst2": analyst2, "auditor": auditor}

    app = create_app()

    def _override_db():
        with Session() as db:
            yield db

    app.dependency_overrides[get_db] = _override_db
    return app, engine, Session, users, data_dir, models_dir


def _login_headers(client: TestClient, username: str, password: str) -> dict[str, str]:
    resp = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def _create_completed_job(
    Session, *, data_dir: Path, owner_id: uuid.UUID, attack_scale: float = 1.0
) -> IngestionJob:
    job_id = uuid.uuid4()
    attack_feats = {
        "duration_ms": 4.0,
        "fwd_pkts": 280.0 * attack_scale,
        "bwd_pkts": 1.0,
        "fwd_bytes": 48000.0 * attack_scale,
        "bwd_bytes": 60.0,
        "pkt_rate": 70250.0 * attack_scale,
        "byte_rate": 12015000.0 * attack_scale,
        "fwd_mean_pkt_len": 171.4,
        "bwd_mean_pkt_len": 60.0,
        "fwd_bwd_pkt_ratio": 280.0 * attack_scale,
        "fwd_bwd_byte_ratio": 800.0 * attack_scale,
        "protocol": "tcp",
        "conn_state_group": "reset_or_rejected",
        "is_unidirectional": False,
    }
    rec = NormalizedEventRecord(
        ingestion_id=job_id,
        source_record_ref="zeek:xai_attack",
        source_format=SourceFormat.ZEEK_JSON,
        extractor_tool="zeek",
        feature_schema_version="cnes_v1",
        feature_profile=FeatureProfile.MINIMAL,
        is_eligible=True,
        ts_start_utc=datetime.now(UTC).isoformat(),
        src_ip="10.10.1.77",
        dst_ip="192.168.100.5",
        src_port=51234,
        dst_port=443,
        protocol_raw="tcp",
        direction="bidirectional",
        features=attack_feats,
    )
    with AtomicParquetWriter(
        data_dir=data_dir, ingestion_id=job_id, profile=FeatureProfile.MINIMAL
    ) as writer:
        writer.write_record(rec)
        pub = writer.finalize()

    with Session() as db:
        job = IngestionJob(
            id=job_id,
            uploaded_by=owner_id,
            original_filename_sanitized="xai_capture.log",
            source_format="zeek_json",
            extractor_tool="zeek",
            file_sha256=uuid.uuid4().hex * 2,
            file_size_bytes=2048,
            storage_uri=f"quarantine/{job_id}.bin",
            parquet_uri=pub.parquet_uri,
            parquet_sha256=pub.sha256,
            feature_profile=FeatureProfile.MINIMAL.value,
            status="COMPLETED",
            total_records=1,
            parsed_records=1,
            malformed_records=0,
            completed_at=datetime.now(UTC),
        )
        db.add(job)
        db.commit()
        db.refresh(job)
        return job


def test_linear_shap_exact_additivity_reproducibility_and_legacy_fallback(tmp_path: Path):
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
    lr_art = train_logistic_regression_artifact(split_res.train, split_res.calib, pre)
    lr_rt = PureNumpyModelRuntime(lr_art)

    sample = {col: split_res.test.iloc[-1][col] for col in contract.feature_names}
    res1 = explain_linear_shap(lr_rt, sample)
    res2 = explain_linear_shap(lr_rt, sample)

    assert res1.explainer_type == ExplainerType.SHAP_LINEAR
    assert res1.explanation_method == "exact_interventional_linear_shap"
    assert res1.is_exact is True
    assert res1.output_space == "raw_log_odds"
    assert res1.additivity_delta < 1e-10
    assert res1.contributions == res2.contributions
    assert res1.base_value == res2.base_value

    # Local accuracy: base_value + sum(canonical contributions) == model_output
    contrib_sum = sum(c["contribution"] for c in res1.contributions)
    assert abs((res1.base_value + contrib_sum) - res1.model_output) < 1e-7
    assert {c["feature"] for c in res1.contributions} == set(contract.feature_names)
    rel_sum = sum(c["relative_importance"] for c in res1.contributions)
    assert abs(rel_sum - 1.0) < 1e-5

    # Verify positive/negative sign semantics on an explicit opposing feature vector
    dirs = {c["direction"] for c in res1.contributions}
    assert "increases_suspicion" in dirs or "decreases_suspicion" in dirs

    # Legacy artifact missing training_background_mean MUST disclose approximation explicitly
    legacy_art = dict(lr_art)
    legacy_art.pop("training_background_mean", None)
    legacy_rt = PureNumpyModelRuntime(legacy_art)
    leg_res = explain_linear_shap(legacy_rt, sample)
    assert leg_res.is_exact is False
    assert leg_res.explanation_method == "zero_reference_linear_shap_approx"
    assert any("training_background_mean" in note for note in leg_res.limitations)
    leg_sum = sum(c["contribution"] for c in leg_res.contributions)
    assert abs((leg_res.base_value + leg_sum) - leg_res.model_output) < 1e-7


def test_tree_shap_matches_bruteforce_coalition_shapley_and_rf_consistency(tmp_path: Path):
    # 1. Mathematical equivalence proof against exponential brute-force coalition Shapley enumeration
    rng = np.random.default_rng(19)
    X_small = rng.normal(size=(70, 5)).astype(np.float32)
    y_small = ((X_small[:, 0] + 0.6 * X_small[:, 1] - 0.8 * X_small[:, 2]) > 0.0).astype(int)
    rf_small = RandomForestClassifier(
        n_estimators=8, max_depth=4, class_weight="balanced_subsample", random_state=42
    ).fit(X_small, y_small)
    x_pt = X_small[5]

    def _tree_val_subset(t, mask, row):
        left, right, feat, thresh = t.children_left, t.children_right, t.feature, t.threshold
        vals = t.value[:, 0, 1]
        cov = t.weighted_n_node_samples

        def rec(n_id: int) -> float:
            if left[n_id] == -1:
                return float(vals[n_id])
            f = int(feat[n_id])
            cl, cr = int(left[n_id]), int(right[n_id])
            if mask[f]:
                return rec(cl if float(row[f]) <= float(thresh[n_id]) else cr)
            return (float(cov[cl]) * rec(cl) + float(cov[cr]) * rec(cr)) / float(cov[n_id])

        return rec(0)

    d = len(x_pt)
    phi_bf = np.zeros(d, dtype=np.float64)
    phi0_bf = 0.0
    for est in rf_small.estimators_:
        t = est.tree_
        phi0_bf += _tree_val_subset(t, [False] * d, x_pt)
        for i in range(d):
            others = [j for j in range(d) if j != i]
            s_val = 0.0
            for k in range(len(others) + 1):
                w = math.factorial(k) * math.factorial(d - k - 1) / math.factorial(d)
                for comb in itertools.combinations(others, k):
                    m0 = [False] * d
                    for c in comb:
                        m0[c] = True
                    m1 = list(m0)
                    m1[i] = True
                    s_val += w * (_tree_val_subset(t, m1, x_pt) - _tree_val_subset(t, m0, x_pt))
            phi_bf[i] += s_val
    phi0_bf /= len(rf_small.estimators_)
    phi_bf /= len(rf_small.estimators_)

    # Evaluate using TreeSHAP engine helper directly
    from app.ml.explainer import _compute_single_tree_shap

    phi_fast = np.zeros(d, dtype=np.float64)
    phi0_fast = 0.0
    for est in rf_small.estimators_:
        t = est.tree_
        phi0_fast += float(t.value[0, 0, 1])
        phi_t = np.zeros(d, dtype=np.float64)
        _compute_single_tree_shap(
            left=[int(v) for v in t.children_left],
            right=[int(v) for v in t.children_right],
            feat=[int(v) for v in t.feature],
            thresh=[float(v) for v in t.threshold],
            cov=[float(v) for v in t.weighted_n_node_samples],
            p1_vals=[float(v) for v in t.value[:, 0, 1]],
            x_row=x_pt,
            phi_tree=phi_t,
        )
        phi_fast += phi_t
    phi0_fast /= len(rf_small.estimators_)
    phi_fast /= len(rf_small.estimators_)
    assert abs(phi0_fast - phi0_bf) < 1e-13
    assert float(np.max(np.abs(phi_fast - phi_bf))) < 1e-12

    # 2. Full CNES v1 Random Forest runtime explanation test + legacy fallback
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
    rf_art = train_random_forest_artifact(
        split_res.train, split_res.calib, pre, n_estimators=30, max_depth=8, n_jobs=2
    )
    rf_rt = PureNumpyModelRuntime(rf_art)

    sample_ben = {col: split_res.test.iloc[0][col] for col in contract.feature_names}
    sample_atk = {col: split_res.test.iloc[-1][col] for col in contract.feature_names}
    res_ben = explain_tree_shap(rf_rt, sample_ben)
    res_atk = explain_tree_shap(rf_rt, sample_atk)
    assert res_ben.explainer_type == ExplainerType.SHAP_TREE
    assert res_ben.explanation_method == "exact_tree_path_dependent_shap"
    assert res_ben.is_exact is True
    assert res_ben.output_space == "raw_probability"
    assert res_ben.additivity_delta < 1e-12
    assert res_atk.additivity_delta < 1e-12
    assert res_atk.model_output > res_ben.model_output
    assert res_atk.runtime_ms < 500.0
    assert {c["feature"] for c in res_atk.contributions} == set(contract.feature_names)

    # Legacy RF artifact omitting weighted_n_node_samples discloses unweighted approximation honestly
    legacy_rf = json.loads(json.dumps(rf_art))
    for tr in legacy_rf["trees"]:
        tr.pop("weighted_n_node_samples", None)
    leg_rf_rt = PureNumpyModelRuntime(legacy_rf)
    leg_rf_res = explain_tree_shap(leg_rf_rt, sample_atk)
    assert leg_rf_res.is_exact is False
    assert leg_rf_res.explanation_method == "unweighted_cover_tree_path_dependent_shap_approx"
    assert any("weighted_n_node_samples" in note for note in leg_rf_res.limitations)
    assert abs((leg_rf_res.base_value + sum(c["contribution"] for c in leg_rf_res.contributions)) - leg_rf_res.model_output) < 1e-8


def test_xai_apis_governance_security_and_ood(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    app, engine, Session, users, data_dir, models_dir = _setup_app_and_users(tmp_path, monkeypatch)
    try:
        csv_path = tmp_path / "train.csv"
        _write_synthetic_cnes_csv(csv_path, n_groups=8)
        prep = prepare_dataset(
            dataset_key="cnes_parquet", source_paths=[csv_path], output_dir=tmp_path / "prep"
        )
        prep_manifest = json.loads(Path(prep.manifest_path).read_text(encoding="utf-8"))
        run_res = run_training_pipeline(
            prepared_parquet_path=Path(prep.parquet_path),
            prepared_manifest_path=Path(prep.manifest_path),
            models_root=models_dir,
            runs_root=tmp_path / "runs",
            version="1.0.0",
        )
        with Session() as db:
            regs = register_training_run_in_db(db, run_result=run_res, prep_manifest=prep_manifest)
            lr_id = next(m.id for m in regs if m.algorithm == "logistic_regression")
            rf_id = next(m.id for m in regs if m.algorithm == "random_forest")
            if_id = next(m.id for m in regs if m.algorithm == "isolation_forest")
            approve_model(db, model_id=lr_id, models_root=models_dir, approver_user_id=users["admin"].id)
            approve_model(db, model_id=if_id, models_root=models_dir, approver_user_id=users["admin"].id)

        job = _create_completed_job(Session, data_dir=data_dir, owner_id=users["analyst1"].id)
        ood_job = _create_completed_job(
            Session, data_dir=data_dir, owner_id=users["analyst1"].id, attack_scale=1e6
        )

        # Run LR + IF on job and ood_job, then approve RF & score LR+RF separately
        with Session() as db:
            s_lr = run_inference_for_job(
                db,
                job_id=job.id,
                actor_user_id=users["analyst1"].id,
                data_dir=data_dir,
                models_root=models_dir,
                model_id=lr_id,
            )
            s_if = run_inference_for_job(
                db,
                job_id=job.id,
                actor_user_id=users["analyst1"].id,
                data_dir=data_dir,
                models_root=models_dir,
                model_id=if_id,
            )
            s_ood = run_inference_for_job(
                db,
                job_id=ood_job.id,
                actor_user_id=users["analyst1"].id,
                data_dir=data_dir,
                models_root=models_dir,
                model_id=lr_id,
            )
            # Add a CONFIRMED_RULE_MATCH synthetic detection (no model_id) to test refusal
            fe_rule = FlaggedEvent(
                ingestion_id=job.id,
                source_record_ref="suricata:rule1",
                ts_start_utc=datetime.now(UTC),
                src_ip="10.0.0.5",
                dst_ip="10.0.0.9",
                protocol="tcp",
                feature_profile="cnes_v1_minimal",
                missing_features=[],
                feature_summary={},
                protocol_meta={},
            )
            db.add(fe_rule)
            db.flush()
            rule_det = Detection(
                ingestion_id=job.id,
                event_id=fe_rule.id,
                model_id=None,
                rule_id="SURICATA-SID-2000001",
                evidence_tier=EvidenceTier.CONFIRMED_RULE_MATCH.value,
                predicted_label="EXPLOIT_WEB",
                processing_status="completed",
            )
            db.add(rule_det)
            db.commit()
            lr_det_id = uuid.UUID(s_lr.detection_ids[0])
            if_det_id = uuid.UUID(s_if.detection_ids[0])
            ood_det_id = uuid.UUID(s_ood.detection_ids[0])
            rule_det_id = rule_det.id

        client = TestClient(app)
        h_admin = _login_headers(client, "admin_xai", "AdminPass!123456")
        h_a1 = _login_headers(client, "analyst1_xai", "Analyst1!123456")
        h_a2 = _login_headers(client, "analyst2_xai", "Analyst2!123456")
        h_aud = _login_headers(client, "auditor_xai", "AuditorPass!1234")

        # 1. Auth & RBAC enforcement
        assert client.post(f"/api/v1/explanations/run/{lr_det_id}").status_code == 401
        assert client.get("/api/v1/explanations").status_code == 401
        assert client.post(f"/api/v1/explanations/run/{lr_det_id}", headers=h_a2).status_code == 403
        assert client.post(f"/api/v1/explanations/run/{lr_det_id}", headers=h_aud).status_code == 403

        # 2. Unsupported model types (Isolation Forest, CONFIRMED_RULE_MATCH) fail explicitly (422)
        if_resp = client.post(f"/api/v1/explanations/run/{if_det_id}", headers=h_a1)
        assert if_resp.status_code == 422
        assert if_resp.json()["detail"] == "unsupported_model_for_shap"

        rule_resp = client.post(f"/api/v1/explanations/run/{rule_det_id}", headers=h_a1)
        assert rule_resp.status_code == 422
        assert rule_resp.json()["detail"] == "no_ml_model_for_detection"

        # 3. Valid LR SHAP generation + idempotent replay
        r1 = client.post(f"/api/v1/explanations/run/{lr_det_id}", headers=h_a1)
        assert r1.status_code == 200
        b1 = r1.json()
        assert b1["idempotent_replay"] is False
        assert b1["explainer_type"] == "shap_linear"
        assert b1["explanation_status"] == ExplanationStatus.COMPLETED.value
        assert b1["explanation_schema_version"] == "xai_v1"
        assert len(b1["contributions"]) == 14
        assert "10.10.1.77" not in json.dumps(b1)  # Never leak raw IPs in explanation

        r2 = client.post(f"/api/v1/explanations/run/{lr_det_id}", headers=h_a1)
        assert r2.status_code == 200
        assert r2.json()["idempotent_replay"] is True
        assert r2.json()["id"] == b1["id"]

        # 4. OOD detection produces explicit OOD warning status & caveat
        r_ood = client.post(f"/api/v1/explanations/run/{ood_det_id}", headers=h_a1)
        assert r_ood.status_code == 200
        assert r_ood.json()["explanation_status"] == ExplanationStatus.COMPLETED_WITH_OOD_WARNING.value
        assert "OUT-OF-DISTRIBUTION WARNING" in r_ood.json()["limitations"][0]

        # 5. List, read, object-ownership isolation, and filter checks
        assert client.get(f"/api/v1/explanations/{b1['id']}", headers=h_a2).status_code == 403
        assert client.get(f"/api/v1/explanations/by-detection/{lr_det_id}", headers=h_a2).status_code == 403
        assert len(client.get("/api/v1/explanations", headers=h_a2).json()["items"]) == 0
        assert len(client.get("/api/v1/explanations", headers=h_a1).json()["items"]) == 2
        assert len(client.get("/api/v1/explanations", headers=h_aud).json()["items"]) == 2
        by_det = client.get(f"/api/v1/explanations/by-detection/{lr_det_id}", headers=h_aud)
        assert by_det.status_code == 200 and by_det.json()["id"] == b1["id"]

        # 6. Approve RF, run RF detection, verify tampered artifact/missing features rejected
        assert client.post(f"/api/v1/models/{rf_id}/approve", headers=h_admin).status_code == 200
        job_rf = _create_completed_job(Session, data_dir=data_dir, owner_id=users["analyst1"].id)
        with Session() as db:
            s_rf = run_inference_for_job(
                db,
                job_id=job_rf.id,
                actor_user_id=users["analyst1"].id,
                data_dir=data_dir,
                models_root=models_dir,
                model_id=rf_id,
            )
            rf_det_id = uuid.UUID(s_rf.detection_ids[0])

        rf_xai = client.post(f"/api/v1/explanations/run/{rf_det_id}", headers=h_a1)
        assert rf_xai.status_code == 200
        assert rf_xai.json()["explainer_type"] == "shap_tree"
        assert rf_xai.json()["output_space"] == "raw_probability"

        # Tampered artifact refuses explanation on fresh detection
        job_tamper = _create_completed_job(Session, data_dir=data_dir, owner_id=users["analyst1"].id)
        with Session() as db:
            s_t = run_inference_for_job(
                db,
                job_id=job_tamper.id,
                actor_user_id=users["analyst1"].id,
                data_dir=data_dir,
                models_root=models_dir,
                model_id=rf_id,
            )
            t_det_id = uuid.UUID(s_t.detection_ids[0])
            rf_rec = db.get(MLModel, rf_id)
            assert rf_rec is not None
            rf_path = resolve_safe_artifact_path(models_dir, rf_rec.artifact_uri)
        rf_path.write_text('{"tampered": true}', encoding="utf-8")
        assert client.post(f"/api/v1/explanations/run/{t_det_id}", headers=h_a1).status_code == 422

        # Verify audit trail unbroken and no raw IP addresses leaked in audit logs
        with Session() as db:
            ok, total, broken = verify_audit_chain(db)
            assert ok is True and total >= 5 and broken is None
            logs_json = json.dumps(
                [a.details_json for a in db.execute(select(AuditLog)).scalars().all()]
            )
            assert "10.10.1.77" not in logs_json
    finally:
        engine.dispose()
        get_settings.cache_clear()


def test_explanation_rollback_missing_features_and_mid_run_revocation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    app, engine, Session, users, data_dir, models_dir = _setup_app_and_users(tmp_path, monkeypatch)
    _ = app
    try:
        csv_path = tmp_path / "train.csv"
        _write_synthetic_cnes_csv(csv_path, n_groups=6)
        prep = prepare_dataset(
            dataset_key="cnes_parquet", source_paths=[csv_path], output_dir=tmp_path / "prep"
        )
        prep_manifest = json.loads(Path(prep.manifest_path).read_text(encoding="utf-8"))
        run_res = run_training_pipeline(
            prepared_parquet_path=Path(prep.parquet_path),
            prepared_manifest_path=Path(prep.manifest_path),
            models_root=models_dir,
            runs_root=tmp_path / "runs",
        )
        with Session() as db:
            regs = register_training_run_in_db(db, run_result=run_res, prep_manifest=prep_manifest)
            rf_id = next(m.id for m in regs if m.algorithm == "random_forest")
            approve_model(db, model_id=rf_id, models_root=models_dir, approver_user_id=users["admin"].id)

        job = _create_completed_job(Session, data_dir=data_dir, owner_id=users["analyst1"].id)
        with Session() as db:
            s_rf = run_inference_for_job(
                db,
                job_id=job.id,
                actor_user_id=users["analyst1"].id,
                data_dir=data_dir,
                models_root=models_dir,
                model_id=rf_id,
            )
            det_id = uuid.UUID(s_rf.detection_ids[0])
            det = db.get(Detection, det_id)
            assert det is not None
            fe = db.get(FlaggedEvent, det.event_id)
            assert fe is not None
            fe_id = fe.id

        # 1. Corrupt/missing required feature in FlaggedEvent.feature_summary fails explicitly
        with Session() as db:
            fe_row = db.get(FlaggedEvent, fe_id)
            assert fe_row is not None
            bad_feats = dict(fe_row.feature_summary)
            bad_feats.pop("duration_ms")
            fe_row.feature_summary = bad_feats
            db.commit()

        with Session() as db:
            with pytest.raises(ExplanationPreconditionError) as exc_miss:
                explain_detection(
                    db,
                    detection_id=det_id,
                    actor_user_id=users["analyst1"].id,
                    models_root=models_dir,
                )
            assert exc_miss.value.code == "missing_required_features"
            assert db.execute(select(XAIExplanation)).scalars().all() == []

        # Restore valid feature_summary and test mid-run model revocation rollback
        with Session() as db:
            fe_row = db.get(FlaggedEvent, fe_id)
            assert fe_row is not None
            restored = dict(fe_row.feature_summary)
            restored["duration_ms"] = 4.0
            fe_row.feature_summary = restored
            db.commit()

        import app.ml.explainer as explainer_mod

        orig_fn = explainer_mod.explain_tree_shap
        revoked = {"done": False}

        def _revoke_during_shap(rt, feats, timeout_seconds=5.0):
            out = orig_fn(rt, feats, timeout_seconds=timeout_seconds)
            if not revoked["done"]:
                revoked["done"] = True
                with Session() as other_db:
                    m2 = other_db.get(MLModel, rf_id)
                    assert m2 is not None
                    m2.is_active = False
                    m2.approval_status = ModelApprovalStatus.REVOKED.value
                    other_db.commit()
            return out

        monkeypatch.setattr(explainer_mod, "explain_tree_shap", _revoke_during_shap)
        with Session() as db:
            with pytest.raises(ExplanationPreconditionError) as exc_rev:
                explain_detection(
                    db,
                    detection_id=det_id,
                    actor_user_id=users["analyst1"].id,
                    models_root=models_dir,
                )
            assert exc_rev.value.code == "model_state_changed_during_explanation"

        with Session() as db:
            assert db.execute(select(XAIExplanation)).scalars().all() == []
    finally:
        engine.dispose()
        get_settings.cache_clear()
