"""End-to-end backend tests for real Parquet inference, RBAC, object auth, rollback, and APIs."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from pathlib import Path

import pytest
from cybersentinel_core import (
    EvidenceTier,
    FeatureProfile,
    ModelApprovalStatus,
    SourceFormat,
)
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

import app.models  # noqa: F401
from app.core.config import get_settings
from app.core.db import Base, create_db_engine, get_db
from app.core.security import hash_password
from app.main import create_app
from app.ml.dataset_prep import prepare_dataset
from app.ml.inference import run_inference_for_job
from app.ml.trainer import approve_model, register_training_run_in_db, run_training_pipeline
from app.models.entities import (
    Detection,
    FlaggedEvent,
    Incident,
    IngestionJob,
    MLModel,
    User,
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

    monkeypatch.setenv("CS_DATA_DIR", str(data_dir))
    monkeypatch.setenv("CS_MODELS_DIR", str(models_dir))
    get_settings.cache_clear()

    db_file = tmp_path / "test_d1.db"
    engine = create_db_engine(f"sqlite:///{db_file}")
    Base.metadata.create_all(bind=engine)
    Session = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)

    with Session() as db:
        admin = User(
            username="admin_ml",
            email="admin_ml@cybersentinel.local",
            password_hash=hash_password("AdminPass!123456"),
            role="admin",
        )
        analyst1 = User(
            username="analyst1_ml",
            email="analyst1_ml@cybersentinel.local",
            password_hash=hash_password("Analyst1!123456"),
            role="analyst",
        )
        analyst2 = User(
            username="analyst2_ml",
            email="analyst2_ml@cybersentinel.local",
            password_hash=hash_password("Analyst2!123456"),
            role="analyst",
        )
        auditor = User(
            username="auditor_ml",
            email="auditor_ml@cybersentinel.local",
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
    token = resp.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def _create_completed_parquet_job(
    Session,
    *,
    data_dir: Path,
    owner_id: uuid.UUID,
) -> IngestionJob:
    job_id = uuid.uuid4()
    records = [
        NormalizedEventRecord(
            ingestion_id=job_id,
            source_record_ref="zeek:1",
            source_format=SourceFormat.ZEEK_JSON,
            extractor_tool="zeek",
            feature_schema_version="cnes_v1",
            feature_profile=FeatureProfile.MINIMAL,
            is_eligible=True,
            ts_start_utc=datetime.now(UTC).isoformat(),
            src_ip="10.0.1.5",
            dst_ip="10.0.2.10",
            src_port=45120,
            dst_port=443,
            protocol_raw="tcp",
            direction="bidirectional",
            features={
                "duration_ms": 150.0,
                "fwd_pkts": 8.0,
                "bwd_pkts": 7.0,
                "fwd_bytes": 900.0,
                "bwd_bytes": 1100.0,
                "pkt_rate": 100.0,
                "byte_rate": 13333.3,
                "fwd_mean_pkt_len": 112.5,
                "bwd_mean_pkt_len": 157.1,
                "fwd_bwd_pkt_ratio": 1.14,
                "fwd_bwd_byte_ratio": 0.81,
                "protocol": "tcp",
                "conn_state_group": "established",
                "is_unidirectional": False,
            },
        ),
        NormalizedEventRecord(
            ingestion_id=job_id,
            source_record_ref="zeek:2",
            source_format=SourceFormat.ZEEK_JSON,
            extractor_tool="zeek",
            feature_schema_version="cnes_v1",
            feature_profile=FeatureProfile.MINIMAL,
            is_eligible=True,
            ts_start_utc=datetime.now(UTC).isoformat(),
            src_ip="10.0.1.99",
            dst_ip="192.168.50.10",
            src_port=51200,
            dst_port=80,
            protocol_raw="tcp",
            direction="bidirectional",
            features={
                "duration_ms": 4.0,
                "fwd_pkts": 320.0,
                "bwd_pkts": 1.0,
                "fwd_bytes": 55000.0,
                "bwd_bytes": 60.0,
                "pkt_rate": 80250.0,
                "byte_rate": 13765000.0,
                "fwd_mean_pkt_len": 171.8,
                "bwd_mean_pkt_len": 60.0,
                "fwd_bwd_pkt_ratio": 320.0,
                "fwd_bwd_byte_ratio": 916.6,
                "protocol": "tcp",
                "conn_state_group": "reset_or_rejected",
                "is_unidirectional": False,
            },
        ),
        NormalizedEventRecord(
            ingestion_id=job_id,
            source_record_ref="zeek:3_bad",
            source_format=SourceFormat.ZEEK_JSON,
            extractor_tool="zeek",
            feature_schema_version="cnes_v1",
            feature_profile=None,
            is_eligible=False,
            ts_start_utc=datetime.now(UTC).isoformat(),
            src_ip="10.0.1.7",
            dst_ip="10.0.2.12",
            src_port=1111,
            dst_port=22,
            protocol_raw="tcp",
            direction="unknown",
            features={
                "duration_ms": None,
                "fwd_pkts": None,
                "bwd_pkts": None,
                "fwd_bytes": None,
                "bwd_bytes": None,
                "pkt_rate": None,
                "byte_rate": None,
                "fwd_mean_pkt_len": None,
                "bwd_mean_pkt_len": None,
                "fwd_bwd_pkt_ratio": None,
                "fwd_bwd_byte_ratio": None,
                "protocol": "tcp",
                "conn_state_group": None,
                "is_unidirectional": False,
            },
            missing_features=("duration_ms", "fwd_pkts"),
        ),
    ]

    with AtomicParquetWriter(
        data_dir=data_dir, ingestion_id=job_id, profile=FeatureProfile.MINIMAL
    ) as writer:
        for r in records:
            writer.write_record(r)
        published = writer.finalize()

    with Session() as db:
        job = IngestionJob(
            id=job_id,
            uploaded_by=owner_id,
            original_filename_sanitized="capture.log",
            source_format="zeek_json",
            extractor_tool="zeek",
            file_sha256=uuid.uuid4().hex * 2,
            file_size_bytes=4096,
            storage_uri=f"quarantine/{job_id}.bin",
            parquet_uri=published.parquet_uri,
            parquet_sha256=published.sha256,
            feature_profile=FeatureProfile.MINIMAL.value,
            status="COMPLETED",
            total_records=3,
            parsed_records=2,
            malformed_records=1,
            completed_at=datetime.now(UTC),
        )
        db.add(job)
        db.commit()
        db.refresh(job)
        return job


def test_real_inference_apis_governance_rbac_and_idempotency(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    app, engine, Session, users, data_dir, models_dir = _setup_app_and_users(tmp_path, monkeypatch)
    try:
        # 1. Train offline experimental models (LR, RF, IF)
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
            registered = register_training_run_in_db(db, run_result=run_res, prep_manifest=prep_manifest)
            # Add a second RF version to test rollback later
            rf_v2_res = run_training_pipeline(
                prepared_parquet_path=Path(prep.parquet_path),
                prepared_manifest_path=Path(prep.manifest_path),
                models_root=models_dir,
                runs_root=tmp_path / "runs_v2",
                version="1.1.0",
            )
            registered_v2 = register_training_run_in_db(
                db, run_result=rf_v2_res, prep_manifest=prep_manifest
            )

        job = _create_completed_parquet_job(
            Session, data_dir=data_dir, owner_id=users["analyst1"].id
        )

        client = TestClient(app)
        h_admin = _login_headers(client, "admin_ml", "AdminPass!123456")
        h_a1 = _login_headers(client, "analyst1_ml", "Analyst1!123456")
        h_a2 = _login_headers(client, "analyst2_ml", "Analyst2!123456")
        h_aud = _login_headers(client, "auditor_ml", "AuditorPass!1234")

        # Unauthenticated rejected
        assert client.get("/api/v1/detections").status_code == 401
        assert client.get("/api/v1/models").status_code == 401

        # Analyst cannot list unapproved models or run before any model is approved
        assert client.get("/api/v1/models?include_unapproved=true", headers=h_a1).status_code == 403
        no_app_run = client.post(f"/api/v1/detections/run/{job.id}", headers=h_a1)
        assert no_app_run.status_code == 409

        # Admin & auditor CAN list unapproved models; never leaks local path strings
        all_mods = client.get("/api/v1/models?include_unapproved=true", headers=h_admin)
        assert all_mods.status_code == 200
        assert len(all_mods.json()["items"]) == 6
        assert "artifact_uri" not in json.dumps(all_mods.json())

        # Only admin may approve models (analyst / auditor denied)
        rf_id = next(m.id for m in registered if m.algorithm == "random_forest")
        if_id = next(m.id for m in registered if m.algorithm == "isolation_forest")
        assert client.post(f"/api/v1/models/{rf_id}/approve", headers=h_a1).status_code == 403
        assert client.post(f"/api/v1/models/{rf_id}/approve", headers=h_aud).status_code == 403
        assert client.post(f"/api/v1/models/{rf_id}/approve", headers=h_admin).status_code == 200
        assert client.post(f"/api/v1/models/{if_id}/approve", headers=h_admin).status_code == 200

        # Check model status endpoint
        st = client.get(f"/api/v1/models/{rf_id}/status", headers=h_a1)
        assert st.status_code == 200
        assert st.json()["sha256_verified"] is True
        assert st.json()["loadable_for_inference"] is True

        # Analyst2 denied object-level access to Analyst1's ingestion job
        assert client.post(f"/api/v1/detections/run/{job.id}", headers=h_a2).status_code == 403
        # Auditor denied mutating detection run endpoint
        assert client.post(f"/api/v1/detections/run/{job.id}", headers=h_aud).status_code == 403

        # Analyst1 triggers REAL inference over published Parquet
        run_resp = client.post(f"/api/v1/detections/run/{job.id}", headers=h_a1)
        assert run_resp.status_code == 200
        summary = run_resp.json()
        assert summary["flows_evaluated"] == 3
        assert summary["compatible_flows"] == 2
        assert summary["incompatible_flows"] == 1
        assert summary["detections_created"] >= 1
        assert summary["idempotent_replay"] is False
        assert EvidenceTier.PROBABILISTIC_FORECAST.value not in summary["evidence_tier_counts"]

        # D1 must NEVER auto-create incidents
        with Session() as db:
            assert db.execute(select(Incident)).scalars().all() == []

        # Re-running is strictly idempotent (0 duplicate detections created)
        replay = client.post(f"/api/v1/detections/run/{job.id}", headers=h_a1)
        assert replay.status_code == 200
        assert replay.json()["idempotent_replay"] is True
        assert replay.json()["detections_created"] == 0

        # Pagination, object-level read isolation, and evidence endpoint
        list_a1 = client.get("/api/v1/detections?limit=10&offset=0", headers=h_a1)
        list_a2 = client.get("/api/v1/detections", headers=h_a2)
        list_aud = client.get("/api/v1/detections", headers=h_aud)
        assert list_a1.status_code == 200 and len(list_a1.json()["items"]) == summary["detections_created"]
        assert list_a2.status_code == 200 and len(list_a2.json()["items"]) == 0
        assert list_aud.status_code == 200 and len(list_aud.json()["items"]) == summary["detections_created"]

        det_id = list_a1.json()["items"][0]["id"]
        assert client.get(f"/api/v1/detections/{det_id}", headers=h_a2).status_code == 403
        assert client.get(f"/api/v1/detections/{det_id}/evidence", headers=h_a2).status_code == 403
        ev_resp = client.get(f"/api/v1/detections/{det_id}/evidence", headers=h_a1)
        assert ev_resp.status_code == 200
        assert ev_resp.json()["flagged_event"]["feature_summary"]["protocol"] == "tcp"
        assert ev_resp.json()["ingestion_provenance"]["parquet_sha256"] == job.parquet_sha256

        # Admin creates an incident and links the job as evidence (D1 integration without auto-incidents)
        inc = client.post(
            "/api/v1/incidents",
            headers=h_admin,
            json={"title": "Investigate anomalous flow burst", "severity": "high"},
        ).json()
        link = client.post(
            f"/api/v1/incidents/{inc['id']}/evidence",
            headers=h_admin,
            json={"ingestion_job_id": str(job.id), "description": f"Detection {det_id} evidence"},
        )
        assert link.status_code == 201
        ev_after = client.get(f"/api/v1/detections/{det_id}/evidence", headers=h_a1).json()
        assert len(ev_after["linked_incidents"]) == 1

        # Model approval & rollback lifecycle (RF v1.1.0 -> rollback to RF v1.0.0)
        rf_v2_id = next(m.id for m in registered_v2 if m.algorithm == "random_forest")
        assert client.post(f"/api/v1/models/{rf_v2_id}/approve", headers=h_admin).status_code == 200
        assert client.get(f"/api/v1/models/{rf_id}/status", headers=h_admin).json()["is_active"] is False
        rb = client.post(
            f"/api/v1/models/{rf_id}/rollback",
            headers=h_admin,
            json={"reason": "Revert to baseline 1.0.0"},
        )
        assert rb.status_code == 200 and rb.json()["is_active"] is True

        # Verify hash-chained audit trail remained unbroken
        with Session() as db:
            ok, total, broken = verify_audit_chain(db)
            assert ok is True and total >= 5 and broken is None
    finally:
        engine.dispose()
        get_settings.cache_clear()


def test_failed_inference_rolls_back_cleanly(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    app, engine, Session, users, data_dir, models_dir = _setup_app_and_users(tmp_path, monkeypatch)
    _ = app  # ensure settings/schema initialized cleanly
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
            approve_model(
                db, model_id=rf_id, models_root=models_dir, approver_user_id=users["admin"].id
            )

        job = _create_completed_parquet_job(
            Session, data_dir=data_dir, owner_id=users["analyst1"].id
        )

        # Inject mid-transaction DB failure during FlaggedEvent/Detection persistence
        with Session() as db:
            orig_flush = db.flush
            calls = {"n": 0}

            def _exploding_flush(*args, **kwargs):
                calls["n"] += 1
                if calls["n"] >= 2:
                    raise RuntimeError("simulated database failure mid-inference")
                return orig_flush(*args, **kwargs)

            monkeypatch.setattr(db, "flush", _exploding_flush)
            with pytest.raises(RuntimeError, match="simulated database failure"):
                run_inference_for_job(
                    db,
                    job_id=job.id,
                    actor_user_id=users["analyst1"].id,
                    data_dir=data_dir,
                    models_root=models_dir,
                )

        with Session() as db:
            assert db.execute(select(Detection)).scalars().all() == []
            assert db.execute(select(FlaggedEvent)).scalars().all() == []
    finally:
        engine.dispose()
        get_settings.cache_clear()


def test_governance_rejects_non_validated_approval_and_mid_inference_state_change(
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
        # Register with mark_validated=False -> remains 'experimental'
        with Session() as db:
            exp_regs = register_training_run_in_db(
                db, run_result=run_res, prep_manifest=prep_manifest, mark_validated=False
            )
            exp_rf_id = next(m.id for m in exp_regs if m.algorithm == "random_forest")

            # Experimental, deprecated, and revoked models MUST NOT be promotable to approved
            with pytest.raises(ValueError, match="Only 'validated'"):
                approve_model(
                    db,
                    model_id=exp_rf_id,
                    models_root=models_dir,
                    approver_user_id=users["admin"].id,
                )

            rf_row = db.get(MLModel, exp_rf_id)
            assert rf_row is not None
            for forbidden_state in (
                ModelApprovalStatus.DEPRECATED.value,
                ModelApprovalStatus.REVOKED.value,
            ):
                rf_row.approval_status = forbidden_state
                db.commit()
                with pytest.raises(ValueError, match="Only 'validated'"):
                    approve_model(
                        db,
                        model_id=exp_rf_id,
                        models_root=models_dir,
                        approver_user_id=users["admin"].id,
                    )

            # Promote only after validation
            rf_row.approval_status = ModelApprovalStatus.VALIDATED.value
            db.commit()
            approve_model(
                db,
                model_id=exp_rf_id,
                models_root=models_dir,
                approver_user_id=users["admin"].id,
            )

        job = _create_completed_parquet_job(
            Session, data_dir=data_dir, owner_id=users["analyst1"].id
        )

        # Simulate concurrent deactivation of the model during inference before commit
        from app.ml.inference import InferencePreconditionError
        from app.ml.models_runtime import PureNumpyModelRuntime

        orig_predict = PureNumpyModelRuntime.predict_batch
        deactivated = {"done": False}

        def _predict_and_revoke(self, rows):
            if not deactivated["done"]:
                deactivated["done"] = True
                with Session() as other_db:
                    other_m = other_db.get(MLModel, exp_rf_id)
                    assert other_m is not None
                    other_m.is_active = False
                    other_m.approval_status = ModelApprovalStatus.REVOKED.value
                    other_db.commit()
            return orig_predict(self, rows)

        monkeypatch.setattr(PureNumpyModelRuntime, "predict_batch", _predict_and_revoke)
        with Session() as db:
            with pytest.raises(InferencePreconditionError) as exc_mid:
                run_inference_for_job(
                    db,
                    job_id=job.id,
                    actor_user_id=users["analyst1"].id,
                    data_dir=data_dir,
                    models_root=models_dir,
                )
            assert exc_mid.value.code == "model_state_changed_during_inference"

        with Session() as db:
            assert db.execute(select(Detection)).scalars().all() == []
            assert db.execute(select(FlaggedEvent)).scalars().all() == []
    finally:
        engine.dispose()
        get_settings.cache_clear()
