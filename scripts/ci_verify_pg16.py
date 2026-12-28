"""CI native PostgreSQL 16 migration, schema, concurrency, and immutability verifier.

Never prints or writes connection URLs or passwords to stdout or artifacts.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import subprocess
import sys
import uuid
from pathlib import Path

from app.main import create_app
from app.models.entities import (
    Dataset,
    Detection,
    FlaggedEvent,
    IngestionJob,
    MLModel,
    User,
)
from app.services.audit import verify_audit_chain, write_audit_event
from app.services.job_queue import claim_next_job, enqueue_job
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.exc import IntegrityError, ProgrammingError
from sqlalchemy.orm import sessionmaker

REPO_ROOT = Path(__file__).resolve().parents[1]


def _run_alembic(args: list[str], env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "alembic", *args],
        cwd=str(REPO_ROOT / "backend"),
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


def _snapshot_schema(engine) -> dict:
    insp = inspect(engine)
    tables = sorted(t for t in insp.get_table_names(schema="public") if t != "alembic_version")
    snap: dict = {}
    for tbl in tables:
        cols = sorted(
            (c["name"], str(c["type"]), bool(c["nullable"]), c.get("default"))
            for c in insp.get_columns(tbl, schema="public")
        )
        pk = sorted(insp.get_pk_constraint(tbl, schema="public").get("constrained_columns") or [])
        fks = sorted(
            (
                tuple(fk["constrained_columns"]),
                fk["referred_table"],
                tuple(fk["referred_columns"]),
                fk.get("options", {}).get("ondelete"),
            )
            for fk in insp.get_foreign_keys(tbl, schema="public")
        )
        uqs = sorted(
            (uq["name"], tuple(sorted(uq["column_names"])))
            for uq in insp.get_unique_constraints(tbl, schema="public")
        )
        idxs = sorted(
            (ix["name"], tuple(ix["column_names"]), bool(ix["unique"]))
            for ix in insp.get_indexes(tbl, schema="public")
        )
        cks = sorted(
            (ck["name"], ck["sqltext"]) for ck in insp.get_check_constraints(tbl, schema="public")
        )
        snap[tbl] = {
            "columns": cols,
            "pk": pk,
            "fks": fks,
            "unique": uqs,
            "indexes": idxs,
            "checks": cks,
        }
    return snap


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out-dir", required=True)
    args = parser.parse_args()

    mig_url = os.environ["DATABASE_MIGRATOR_URL"]
    app_url = os.environ["DATABASE_URL"]
    out_dir = Path(args.out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    env = os.environ.copy()
    env["PYTHONPATH"] = f"{REPO_ROOT / 'backend'}:{REPO_ROOT / 'packages' / 'cybersentinel_core' / 'src'}"

    report: dict = {}

    # 1. History & current (empty)
    hist = _run_alembic(["history"], env)
    assert hist.returncode == 0, f"alembic history failed: {hist.stderr}"
    cur0 = _run_alembic(["current"], env)
    assert cur0.returncode == 0, f"alembic current failed: {cur0.stderr}"

    # 2. Fresh upgrade head (0001 -> ... -> 0013)
    up1 = _run_alembic(["upgrade", "head"], env)
    assert up1.returncode == 0, f"alembic upgrade head failed: {up1.stderr}"
    cur1 = _run_alembic(["current"], env)
    assert "0013_threat_intel_packages_f" in cur1.stdout

    mig_eng = create_engine(mig_url, future=True)
    with mig_eng.connect() as conn:
        pg_version = conn.execute(text("SELECT version()")).scalar_one()
        grants = {}
        for tbl in (
            "audit_logs",
            "incident_notes",
            "escalation_annotation_revisions",
            "temporal_event_receipts",
            "escalation_forecasts",
            "escalation_forecast_features",
            "escalation_forecast_explanations",
            "model_monitoring_runs",
            "model_governance_events",
        ):
            rows = conn.execute(
                text(
                    "SELECT privilege_type FROM information_schema.role_table_grants "
                    "WHERE grantee = 'cs_app' AND table_schema = 'public' AND table_name = :t "
                    "ORDER BY privilege_type"
                ),
                {"t": tbl},
            ).fetchall()
            grants[tbl] = [r[0] for r in rows]
    assert grants["escalation_annotation_revisions"] == ["INSERT", "SELECT"], grants
    assert grants["temporal_event_receipts"] == ["INSERT", "SELECT"], grants
    assert grants["escalation_forecasts"] == ["INSERT", "SELECT"], grants
    assert grants["escalation_forecast_features"] == ["INSERT", "SELECT"], grants
    assert grants["escalation_forecast_explanations"] == ["INSERT", "SELECT"], grants
    assert grants["model_monitoring_runs"] == ["INSERT", "SELECT"], grants
    assert grants["model_governance_events"] == ["INSERT", "SELECT"], grants

    snap1 = _snapshot_schema(mig_eng)
    assert len(snap1) == 32, f"Expected 32 tables, got {len(snap1)}"
    assert "escalation_annotations" in snap1
    assert "escalation_annotation_revisions" in snap1
    assert "temporal_event_receipts" in snap1
    assert "incident_evidence_links" in snap1
    ml_cols = {c[0] for c in snap1["ml_models"]["columns"]}
    assert {"approval_status", "feature_schema_version", "approved_by", "approved_at"} <= ml_cols
    assert any(c[0] == "ck_ml_models_approval_status" for c in snap1["ml_models"]["checks"])
    det_uqs = {u[0] for u in snap1["detections"]["unique"]}
    assert "uq_detections_event_model" in det_uqs
    assert any(c[0] == "ck_detections_processing_status" for c in snap1["detections"]["checks"])
    fe_uqs = {u[0] for u in snap1["flagged_events"]["unique"]}
    assert "uq_flagged_events_ingestion_ref" in fe_uqs
    ij = snap1["ingestion_jobs"]
    ij_cols = [c[0] for c in ij["columns"]]
    assert len(ij_cols) == 38, f"Expected 38 ingestion_jobs columns, got {len(ij_cols)}"
    assert any(u[0] == "uq_ingestion_jobs_file_sha256" for u in ij["unique"])
    assert any(c[0] == "ck_ingestion_jobs_status" for c in ij["checks"])
    assert grants["audit_logs"] == ["INSERT", "SELECT"], f"Unexpected grants: {grants}"
    assert grants["incident_notes"] == ["INSERT", "SELECT"], f"Unexpected grants: {grants}"

    # Confirm PostgreSQL-specific column types (UUID, INET, JSONB)
    pg_types = {
        "users.id": next(c[1] for c in snap1["users"]["columns"] if c[0] == "id"),
        "flagged_events.src_ip": next(
            c[1] for c in snap1["flagged_events"]["columns"] if c[0] == "src_ip"
        ),
        "audit_logs.details_json": next(
            c[1] for c in snap1["audit_logs"]["columns"] if c[0] == "details_json"
        ),
    }

    # 3. Downgrade base
    down = _run_alembic(["downgrade", "base"], env)
    assert down.returncode == 0, f"alembic downgrade base failed: {down.stderr}"
    snap_down = _snapshot_schema(mig_eng)
    assert len(snap_down) == 0, f"Tables remaining after downgrade: {list(snap_down.keys())}"

    # 4. Re-upgrade head & compare schema snapshot
    up2 = _run_alembic(["upgrade", "head"], env)
    assert up2.returncode == 0, f"alembic re-upgrade head failed: {up2.stderr}"
    snap2 = _snapshot_schema(mig_eng)
    assert snap1 == snap2, "Schema differs between fresh upgrade and re-upgrade!"

    # 5. Idempotent application startup (must not alter schema)
    os.environ["CS_ENV"] = "test"
    _app = create_app()
    snap3 = _snapshot_schema(mig_eng)
    assert snap1 == snap3, "Application startup altered schema outside Alembic!"

    # 6. Native PostgreSQL 16 concurrency & security tests as cs_app
    app_eng = create_engine(app_url, future=True)
    app_session = sessionmaker(bind=app_eng, expire_on_commit=False)
    with app_session() as db:
        user = User(username="pg16_u", email="pg16@local.test", password_hash="x", role="analyst")
        db.add(user)
        db.commit()
        uid = user.id

    # A. 6 concurrent duplicate SHA-256 inserts
    dup_sha = "a" * 64

    def _ins_dup(i: int) -> str:
        with app_session() as db:
            try:
                db.add(
                    IngestionJob(
                        uploaded_by=uid,
                        original_filename_sanitized=f"dup{i}.log",
                        source_format="zeek_json",
                        file_sha256=dup_sha,
                        file_size_bytes=12,
                        storage_uri=f"quarantine/{uuid.uuid4()}.bin",
                        status="QUARANTINED",
                    )
                )
                db.commit()
                return "WIN"
            except IntegrityError:
                db.rollback()
                return "DUP"

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        dup_results = sorted(pool.map(_ins_dup, range(6)))
    assert dup_results.count("WIN") == 1 and dup_results.count("DUP") == 5

    # B. 6 workers claiming 4 queued jobs via FOR UPDATE SKIP LOCKED
    queued_ids: list[uuid.UUID] = []
    with app_session() as db:
        for i in range(4):
            j = IngestionJob(
                uploaded_by=uid,
                original_filename_sanitized=f"q{i}.log",
                source_format="zeek_json",
                file_sha256=str(i) * 64,
                file_size_bytes=12,
                storage_uri=f"quarantine/{uuid.uuid4()}.bin",
                status="QUARANTINED",
            )
            db.add(j)
            db.commit()
            enqueue_job(db, j.id)
            queued_ids.append(j.id)

    def _claim(w: int):
        with app_session() as db:
            job = claim_next_job(db, worker_id=f"pg16-w-{w}")
            return job.id if job else None

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        claimed = [x for x in pool.map(_claim, range(6)) if x is not None]
    assert len(claimed) == 4 and set(claimed) == set(queued_ids)

    # C. 8 concurrent audit writers (12 rows) with pg_advisory_xact_lock
    def _audit(i: int) -> None:
        with app_session() as db:
            write_audit_event(
                db,
                actor_user_id=uid,
                action="pg16_conc",
                resource_type="test",
                resource_id=str(i),
                outcome="success",
            )

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(_audit, range(12)))
    with app_session() as db:
        chain_ok, chain_total, broken_id = verify_audit_chain(db)
    assert chain_ok and chain_total == 12 and broken_id is None

    # D. cs_app UPDATE/DELETE restrictions on audit_logs & incident_notes
    immutability: dict[str, bool] = {}
    checks = (
        ("audit_logs_DELETE_denied", text("DELETE FROM audit_logs")),
        ("audit_logs_UPDATE_denied", text("UPDATE audit_logs SET action = 'x'")),
        ("incident_notes_DELETE_denied", text("DELETE FROM incident_notes")),
        ("incident_notes_UPDATE_denied", text("UPDATE incident_notes SET note_markdown = 'x'")),
    )
    with app_session() as db:
        for label, stmt in checks:
            try:
                db.execute(stmt)
                db.commit()
                raise AssertionError(f"cs_app bypassed immutability check: {label}!")
            except ProgrammingError:
                db.rollback()
                immutability[label] = True

    # E. D1 PostgreSQL 16 detection constraints, concurrent duplicate prevention, and rollback
    from datetime import UTC, datetime

    with app_session() as db:
        ds = Dataset(
            name=f"pg16_ds_{uuid.uuid4().hex[:8]}",
            source_name="PG16 Test",
            license_type="MIT",
            extractor_tool="zeek_json",
            manifest_sha256="b" * 64,
            row_count=10,
            feature_profile="cnes_v1_minimal",
            split_policy="temporal_group",
            embargo_minutes=15,
        )
        db.add(ds)
        db.flush()

        ml_mod = MLModel(
            name="pg16_rf",
            task_type="classifier",
            algorithm="random_forest",
            version="1.0.0",
            feature_profile="cnes_v1_minimal",
            feature_schema_version="cnes_v1",
            feature_names_json=[],
            preprocessing_config_json={},
            artifact_uri="pg16_rf/1.0.0/model_artifact.json",
            artifact_sha256="c" * 64,
            approval_status="approved",
            is_active=True,
            training_dataset_id=ds.id,
        )
        db.add(ml_mod)
        fe_row = FlaggedEvent(
            ingestion_id=queued_ids[0],
            source_record_ref="pg16:0",
            ts_start_utc=datetime.now(UTC),
            src_ip="10.0.0.5",
            dst_ip="10.0.0.10",
            protocol="tcp",
            feature_profile="cnes_v1_minimal",
            missing_features=[],
            feature_summary={"duration_ms": 10.0},
            protocol_meta={},
        )
        db.add(fe_row)
        db.commit()
        fe_id = fe_row.id
        mod_id = ml_mod.id
        job0_id = queued_ids[0]

    def _ins_det(i: int) -> str:
        with app_session() as db:
            try:
                db.add(
                    Detection(
                        ingestion_id=job0_id,
                        event_id=fe_id,
                        model_id=mod_id,
                        model_version="1.0.0",
                        feature_profile="cnes_v1_minimal",
                        evidence_tier="ML_SUSPICIOUS_CLASSIFICATION",
                        predicted_label="SUSPICIOUS",
                        raw_score=0.91,
                        calibrated_confidence=0.88,
                        processing_status="completed",
                        provenance_json={"attempt": i},
                    )
                )
                db.commit()
                return "WIN"
            except IntegrityError:
                db.rollback()
                return "DUP"

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        det_conc = sorted(pool.map(_ins_det, range(4)))
    assert det_conc.count("WIN") == 1 and det_conc.count("DUP") == 3

    # Invalid approval status rejected by PostgreSQL CHECK constraint
    with app_session() as db:
        try:
            db.add(
                MLModel(
                    name="bad_status",
                    task_type="classifier",
                    algorithm="logistic_regression",
                    version="1.0.0",
                    feature_profile="cnes_v1_minimal",
                    artifact_uri="bad/1.0.0/model_artifact.json",
                    artifact_sha256="d" * 64,
                    approval_status="untrusted_state",
                    training_dataset_id=ds.id,
                )
            )
            db.commit()
            raise AssertionError("Expected IntegrityError for invalid approval_status")
        except IntegrityError:
            db.rollback()

    # F. D1 PostgreSQL 16 end-to-end real run_inference_for_job concurrency, rollback & mid-run state change
    import tempfile

    import pandas as pd
    from app.ml.inference import InferencePreconditionError, run_inference_for_job
    from app.ml.models_runtime import FittedPreprocessor, train_random_forest_artifact
    from app.ml.serialization import save_model_artifact
    from app.ml.trainer import approve_model
    from app.models.entities import ModelEvaluation
    from app.services.normalizer import NormalizedEventRecord
    from app.services.parquet_writer import AtomicParquetWriter
    from cybersentinel_core import (
        FeatureProfile,
        SourceFormat,
        get_profile_feature_contract,
    )

    with tempfile.TemporaryDirectory() as tmp_d:
        tmp_root = Path(tmp_d)
        data_root = tmp_root / "data"
        models_root = tmp_root / "models"
        contract = get_profile_feature_contract(FeatureProfile.MINIMAL)
        rows = []
        for idx in range(24):
            ben = idx < 14
            rows.append(
                {
                    "duration_ms": 150.0 if ben else 4.0,
                    "fwd_pkts": 8.0 if ben else 300.0,
                    "bwd_pkts": 7.0 if ben else 1.0,
                    "fwd_bytes": 900.0 if ben else 52000.0,
                    "bwd_bytes": 1100.0 if ben else 60.0,
                    "pkt_rate": 100.0 if ben else 75250.0,
                    "byte_rate": 13333.0 if ben else 13015000.0,
                    "fwd_mean_pkt_len": 112.5 if ben else 173.3,
                    "bwd_mean_pkt_len": 157.1 if ben else 60.0,
                    "fwd_bwd_pkt_ratio": 1.14 if ben else 300.0,
                    "fwd_bwd_byte_ratio": 0.81 if ben else 866.6,
                    "protocol": "tcp",
                    "conn_state_group": "established" if ben else "reset_or_rejected",
                    "is_unidirectional": False,
                    "normalized_label": "BENIGN" if ben else "DOS_DDOS",
                }
            )
        tr_df = pd.DataFrame(rows)
        pre = FittedPreprocessor.fit(tr_df, contract)
        rf_art = train_random_forest_artifact(tr_df, tr_df, pre, version="2.0.0", n_estimators=15)
        art_uri, art_sha, _ = save_model_artifact(
            models_root=models_root,
            artifact=rf_art,
            model_card={"feature_profile": "cnes_v1_minimal", "feature_names": list(contract.feature_names)},
        )

        # Register validated model in PG16 and promote via approve_model
        with app_session() as db:
            real_mod = MLModel(
                name=rf_art["name"],
                task_type="classifier",
                algorithm="random_forest",
                version=rf_art["version"],
                feature_profile="cnes_v1_minimal",
                feature_schema_version="cnes_v1",
                feature_names_json=list(contract.feature_names),
                preprocessing_config_json={},
                artifact_uri=art_uri,
                artifact_sha256=art_sha,
                approval_status="validated",
                is_active=False,
                training_dataset_id=ds.id,
            )
            db.add(real_mod)
            db.flush()
            db.add(
                ModelEvaluation(
                    model_id=real_mod.id,
                    eval_dataset_id=ds.id,
                    split_type="temporal_group",
                    embargo_minutes=15,
                    precision=1.0,
                    recall=1.0,
                    macro_f1=1.0,
                    fpr=0.0,
                    run_manifest_uri="runs/pg16_verify/evaluation_report.json",
                )
            )
            db.commit()
            real_mod_id = real_mod.id

        with app_session() as db:
            approve_model(db, model_id=real_mod_id, models_root=models_root, approver_user_id=uid)

        # Publish real Parquet job on disk & DB
        inf_job_id = uuid.uuid4()
        with AtomicParquetWriter(
            data_dir=data_root, ingestion_id=inf_job_id, profile=FeatureProfile.MINIMAL
        ) as writer:
            writer.write_record(
                NormalizedEventRecord(
                    ingestion_id=inf_job_id,
                    source_record_ref="pg16:attack1",
                    source_format=SourceFormat.ZEEK_JSON,
                    extractor_tool="zeek",
                    feature_schema_version="cnes_v1",
                    feature_profile=FeatureProfile.MINIMAL,
                    is_eligible=True,
                    ts_start_utc=datetime.now(UTC).isoformat(),
                    src_ip="10.0.0.50",
                    dst_ip="10.0.0.99",
                    src_port=51200,
                    dst_port=80,
                    protocol_raw="tcp",
                    direction="bidirectional",
                    features={k: rows[-1][k] for k in contract.feature_names},
                )
            )
            pub = writer.finalize()

        with app_session() as db:
            db.add(
                IngestionJob(
                    id=inf_job_id,
                    uploaded_by=uid,
                    original_filename_sanitized="pg16_live.log",
                    source_format="zeek_json",
                    extractor_tool="zeek",
                    file_sha256=uuid.uuid4().hex * 2,
                    file_size_bytes=512,
                    storage_uri=f"quarantine/{inf_job_id}.bin",
                    parquet_uri=pub.parquet_uri,
                    parquet_sha256=pub.sha256,
                    feature_profile=FeatureProfile.MINIMAL.value,
                    status="COMPLETED",
                    total_records=1,
                    parsed_records=1,
                    malformed_records=0,
                    completed_at=datetime.now(UTC),
                )
            )
            db.commit()

        # 4 concurrent workers running real inference on the same job_id -> exactly 1 creates detections!
        def _conc_infer(_idx: int) -> tuple[bool, int]:
            with app_session() as db:
                res = run_inference_for_job(
                    db,
                    job_id=inf_job_id,
                    actor_user_id=uid,
                    data_dir=data_root,
                    models_root=models_root,
                    model_id=real_mod_id,
                )
                return res.idempotent_replay, res.detections_created

        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            conc_runs = list(pool.map(_conc_infer, range(4)))
        assert sum(1 for rep, _ in conc_runs if not rep) == 1
        assert sum(created for _, created in conc_runs) == 1
        assert sum(1 for rep, _ in conc_runs if rep) == 3

        # Simulate mid-inference deactivation before commit on PG16 -> 0 partial detections written!
        rb_job_id = uuid.uuid4()
        with AtomicParquetWriter(
            data_dir=data_root, ingestion_id=rb_job_id, profile=FeatureProfile.MINIMAL
        ) as writer:
            writer.write_record(
                NormalizedEventRecord(
                    ingestion_id=rb_job_id,
                    source_record_ref="pg16:rb1",
                    source_format=SourceFormat.ZEEK_JSON,
                    extractor_tool="zeek",
                    feature_schema_version="cnes_v1",
                    feature_profile=FeatureProfile.MINIMAL,
                    is_eligible=True,
                    ts_start_utc=datetime.now(UTC).isoformat(),
                    src_ip="10.0.0.51",
                    dst_ip="10.0.0.99",
                    src_port=51201,
                    dst_port=80,
                    protocol_raw="tcp",
                    direction="bidirectional",
                    features={k: rows[-1][k] for k in contract.feature_names},
                )
            )
            pub_rb = writer.finalize()

        with app_session() as db:
            db.add(
                IngestionJob(
                    id=rb_job_id,
                    uploaded_by=uid,
                    original_filename_sanitized="pg16_rb.log",
                    source_format="zeek_json",
                    extractor_tool="zeek",
                    file_sha256=uuid.uuid4().hex * 2,
                    file_size_bytes=512,
                    storage_uri=f"quarantine/{rb_job_id}.bin",
                    parquet_uri=pub_rb.parquet_uri,
                    parquet_sha256=pub_rb.sha256,
                    feature_profile=FeatureProfile.MINIMAL.value,
                    status="COMPLETED",
                    total_records=1,
                    parsed_records=1,
                    malformed_records=0,
                    completed_at=datetime.now(UTC),
                )
            )
            db.commit()

        from app.ml.models_runtime import PureNumpyModelRuntime

        orig_predict = PureNumpyModelRuntime.predict_batch
        revoked_mid = {"done": False}

        def _pg16_revoke_during_predict(self, batch_rows):
            if not revoked_mid["done"]:
                revoked_mid["done"] = True
                with app_session() as db2:
                    m2 = db2.get(MLModel, real_mod_id)
                    m2.is_active = False
                    m2.approval_status = "revoked"
                    db2.commit()
            return orig_predict(self, batch_rows)

        PureNumpyModelRuntime.predict_batch = _pg16_revoke_during_predict
        try:
            with app_session() as db:
                try:
                    run_inference_for_job(
                        db,
                        job_id=rb_job_id,
                        actor_user_id=uid,
                        data_dir=data_root,
                        models_root=models_root,
                        model_id=real_mod_id,
                    )
                    raise AssertionError("Expected InferencePreconditionError on mid-run revocation")
                except InferencePreconditionError as exc:
                    assert exc.code == "model_state_changed_during_inference"
        finally:
            PureNumpyModelRuntime.predict_batch = orig_predict

        with app_session() as db:
            rem_det = db.execute(
                text("SELECT COUNT(*) FROM detections WHERE ingestion_id = :jid"),
                {"jid": rb_job_id},
            ).scalar_one()
            rem_fe = db.execute(
                text("SELECT COUNT(*) FROM flagged_events WHERE ingestion_id = :jid"),
                {"jid": rb_job_id},
            ).scalar_one()
            assert rem_det == 0 and rem_fe == 0

        # G. D2 PostgreSQL 16 SHAP explanation concurrency, constraint, and mid-run revocation checks
        # Re-approve real_mod_id and score inf_job_id's already-scored or fresh job cleanly
        with app_session() as db:
            m_re = db.get(MLModel, real_mod_id)
            m_re.approval_status = "approved"
            m_re.is_active = True
            db.commit()

        from app.ml.explainer import (
            ExplanationPreconditionError,
            explain_detection,
        )
        from app.models.entities import XAIExplanation

        with app_session() as db:
            det_id_pg16 = db.execute(
                text("SELECT id FROM detections WHERE ingestion_id = :jid LIMIT 1"),
                {"jid": inf_job_id},
            ).scalar_one()

        def _conc_explain(_idx: int) -> tuple[bool, str]:
            with app_session() as db:
                res = explain_detection(
                    db,
                    detection_id=det_id_pg16,
                    actor_user_id=uid,
                    models_root=models_root,
                )
                return res.idempotent_replay, str(res.explanation.id)

        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            conc_xai = list(pool.map(_conc_explain, range(4)))
        assert sum(1 for rep, _ in conc_xai if not rep) == 1
        assert len({eid for _, eid in conc_xai}) == 1

        # Invalid xai_explanations CHECK constraints rejected by PG16
        with app_session() as db:
            try:
                db.add(
                    XAIExplanation(
                        detection_id=det_id_pg16,
                        explainer_type="invalid_explainer",
                        explanation_status="completed",
                        output_space="raw_log_odds",
                    )
                )
                db.commit()
                raise AssertionError("Expected IntegrityError for invalid explainer_type")
            except IntegrityError:
                db.rollback()

        # Run a second RF detection on rb_job_id then simulate mid-explanation model revocation on PG16
        with app_session() as db:
            s_rb = run_inference_for_job(
                db,
                job_id=rb_job_id,
                actor_user_id=uid,
                data_dir=data_root,
                models_root=models_root,
                model_id=real_mod_id,
            )
            rb_det_id = uuid.UUID(s_rb.detection_ids[0])

        import app.ml.explainer as pg_explainer

        orig_tree_fn = pg_explainer.explain_tree_shap
        pg_revoked = {"done": False}

        def _pg16_revoke_during_xai(rt, feats, timeout_seconds=5.0):
            out = orig_tree_fn(rt, feats, timeout_seconds=timeout_seconds)
            if not pg_revoked["done"]:
                pg_revoked["done"] = True
                with app_session() as db2:
                    m2 = db2.get(MLModel, real_mod_id)
                    m2.is_active = False
                    m2.approval_status = "revoked"
                    db2.commit()
            return out

        pg_explainer.explain_tree_shap = _pg16_revoke_during_xai
        try:
            with app_session() as db:
                try:
                    explain_detection(
                        db,
                        detection_id=rb_det_id,
                        actor_user_id=uid,
                        models_root=models_root,
                    )
                    raise AssertionError("Expected ExplanationPreconditionError on mid-run revocation")
                except ExplanationPreconditionError as exc:
                    assert exc.code == "model_state_changed_during_explanation"
        finally:
            pg_explainer.explain_tree_shap = orig_tree_fn

        with app_session() as db:
            rem_xai = db.execute(
                text("SELECT COUNT(*) FROM xai_explanations WHERE detection_id = :did"),
                {"did": rb_det_id},
            ).scalar_one()
            assert rem_xai == 0

        # H. D3 PostgreSQL 16 episode correlation concurrency, constraints, reopen, and promotion idempotency
        from datetime import UTC, datetime, timedelta

        from app.ml.correlation import (
            CorrelationConfig,
            CorrelationError,
            correlate_detections,
            promote_episode_to_incident,
            transition_episode_status,
        )
        from app.models.entities import (
            Episode,
            EpisodeDetection,
            Incident,
            IncidentEvidenceLink,
        )
        from cybersentinel_core import EpisodeStatus, EvidenceTier, FeatureProfile
        from sqlalchemy import func, select

        # Verify ck_episodes_status rejects invalid status
        with app_session() as db:
            bad_ep = Episode(
                entity_ip="10.99.0.1",
                window_start_utc=datetime.now(UTC),
                window_end_utc=datetime.now(UTC),
                attack_family="DOS_DDOS",
                evidence_tier=EvidenceTier.ML_SUSPICIOUS_CLASSIFICATION.value,
                status="bogus_status",
            )
            db.add(bad_ep)
            try:
                db.commit()
                raise AssertionError("Expected IntegrityError for invalid episode status")
            except IntegrityError:
                db.rollback()

        d3_job_id = uuid.uuid4()
        t_d3 = datetime(2026, 6, 1, 10, 0, 0, tzinfo=UTC)
        with app_session() as db:
            d3_job = IngestionJob(
                id=d3_job_id,
                uploaded_by=uid,
                original_filename_sanitized="pg16_d3.log",
                source_format="zeek_json",
                extractor_tool="zeek",
                file_sha256=uuid.uuid4().hex * 2,
                file_size_bytes=512,
                storage_uri=f"quarantine/{d3_job_id}.bin",
                parquet_uri=f"parquet/{d3_job_id}.parquet",
                parquet_sha256=uuid.uuid4().hex * 2,
                feature_profile=FeatureProfile.MINIMAL.value,
                status="COMPLETED",
                total_records=2,
                parsed_records=2,
                malformed_records=0,
                completed_at=datetime.now(UTC),
            )
            db.add(d3_job)
            db.flush()
            fe_a = FlaggedEvent(
                id=uuid.uuid4(),
                ingestion_id=d3_job_id,
                source_record_ref="zeek:d3_1",
                ts_start_utc=t_d3,
                src_ip="10.88.1.10",
                dst_ip="192.168.88.20",
                src_port=41001,
                dst_port=443,
                protocol="tcp",
                direction="bidirectional",
                is_unidirectional=False,
                feature_profile=FeatureProfile.MINIMAL.value,
                missing_features=[],
                feature_summary={"duration_ms": 10.0},
                protocol_meta={"src_ip_present": True, "dst_ip_present": True},
            )
            fe_b = FlaggedEvent(
                id=uuid.uuid4(),
                ingestion_id=d3_job_id,
                source_record_ref="zeek:d3_2",
                ts_start_utc=t_d3 + timedelta(seconds=30),
                src_ip="10.88.1.10",
                dst_ip="192.168.88.20",
                src_port=41002,
                dst_port=443,
                protocol="tcp",
                direction="bidirectional",
                is_unidirectional=False,
                feature_profile=FeatureProfile.MINIMAL.value,
                missing_features=[],
                feature_summary={"duration_ms": 15.0},
                protocol_meta={"src_ip_present": True, "dst_ip_present": True},
            )
            db.add_all([fe_a, fe_b])
            db.flush()
            det_ids_d3 = []
            for idx_det, (fe_obj, conf) in enumerate([(fe_a, 0.81), (fe_a, 0.91), (fe_b, 0.87)]):
                d_row = Detection(
                    id=uuid.uuid4(),
                    ingestion_id=d3_job_id,
                    event_id=fe_obj.id,
                    model_id=None,
                    model_version="v1",
                    feature_profile=FeatureProfile.MINIMAL.value,
                    evidence_tier=EvidenceTier.ML_SUSPICIOUS_CLASSIFICATION.value,
                    predicted_label="DOS_DDOS",
                    raw_score=conf,
                    calibrated_confidence=conf,
                    processing_status="completed",
                    provenance_json={"pg16": idx_det},
                )
                db.add(d_row)
                det_ids_d3.append(d_row.id)
            db.commit()

        def _conc_correlate(_idx: int) -> tuple[int, int, int]:
            with app_session() as db:
                res = correlate_detections(
                    db,
                    actor_user_id=uid,
                    actor_role="analyst",
                    config=CorrelationConfig(window_seconds=900, max_gap_seconds=300),
                    job_id=d3_job_id,
                )
                return (
                    res.detections_correlated,
                    res.detections_skipped_already_correlated,
                    res.episodes_created,
                )

        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            d3_conc_runs = list(pool.map(_conc_correlate, range(4)))
        assert sum(r[0] for r in d3_conc_runs) == 3
        assert sum(r[2] for r in d3_conc_runs) == 1

        with app_session() as db:
            d3_ep = db.execute(
                select(Episode)
                .join(EpisodeDetection, EpisodeDetection.episode_id == Episode.id)
                .where(EpisodeDetection.detection_id.in_(det_ids_d3))
                .limit(1)
            ).scalar_one()
            d3_ep_id = d3_ep.id
            assert d3_ep.detection_count == 3
            assert d3_ep.flow_count == 2
            assert d3_ep.duplicate_event_count == 1
            assert d3_ep.status == EpisodeStatus.ACTIVE.value

            # Verify uq_episode_detections_detection_id rejects duplicate link
            dup_link = EpisodeDetection(
                episode_id=d3_ep_id,
                detection_id=det_ids_d3[0],
                correlation_reason="duplicate_test",
                matched_criteria_json={},
                is_duplicate_event=False,
            )
            db.add(dup_link)
            try:
                db.commit()
                raise AssertionError("Expected IntegrityError for uq_episode_detections_detection_id")
            except IntegrityError:
                db.rollback()

            # Quiescent -> new correlated detection auto-reopens on PG16
            owner_user = db.get(User, uid)
            transition_episode_status(
                db,
                episode_id=d3_ep_id,
                target_status=EpisodeStatus.QUIESCENT.value,
                actor_user=owner_user,
                reason="pg16 quiescent test",
            )
            fe_c = FlaggedEvent(
                id=uuid.uuid4(),
                ingestion_id=d3_job_id,
                source_record_ref="zeek:d3_3",
                ts_start_utc=t_d3 + timedelta(seconds=90),
                src_ip="10.88.1.10",
                dst_ip="192.168.88.20",
                src_port=41003,
                dst_port=443,
                protocol="tcp",
                direction="bidirectional",
                is_unidirectional=False,
                feature_profile=FeatureProfile.MINIMAL.value,
                missing_features=[],
                feature_summary={"duration_ms": 18.0},
                protocol_meta={"src_ip_present": True, "dst_ip_present": True},
            )
            db.add(fe_c)
            db.flush()
            d_reopen = Detection(
                id=uuid.uuid4(),
                ingestion_id=d3_job_id,
                event_id=fe_c.id,
                model_id=None,
                model_version="v1",
                feature_profile=FeatureProfile.MINIMAL.value,
                evidence_tier=EvidenceTier.ML_SUSPICIOUS_CLASSIFICATION.value,
                predicted_label="DOS_DDOS",
                raw_score=0.93,
                calibrated_confidence=0.93,
                processing_status="completed",
                provenance_json={"pg16": "reopen"},
            )
            db.add(d_reopen)
            db.commit()

            reopen_res = correlate_detections(
                db,
                actor_user_id=uid,
                actor_role="analyst",
                job_id=d3_job_id,
            )
            assert reopen_res.episodes_reopened == 1
            db.refresh(d3_ep)
            assert d3_ep.status == EpisodeStatus.ACTIVE.value
            assert d3_ep.reopen_count == 1

        # Concurrent incident promotion must create strictly ONE Incident & ONE EvidenceLink
        def _conc_promote(_idx: int) -> tuple[str, bool]:
            with app_session() as db:
                actor = db.get(User, uid)
                inc, replay = promote_episode_to_incident(db, episode_id=d3_ep_id, actor_user=actor)
                return str(inc.id), replay

        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            d3_promotes = list(pool.map(_conc_promote, range(4)))
        assert len({p[0] for p in d3_promotes}) == 1
        assert sum(1 for _, replay in d3_promotes if not replay) == 1
        assert sum(1 for _, replay in d3_promotes if replay) == 3
        with app_session() as db:
            inc_uuid = uuid.UUID(d3_promotes[0][0])
            assert db.execute(select(func.count(Incident.id)).where(Incident.id == inc_uuid)).scalar_one() == 1
            assert (
                db.execute(
                    select(func.count(IncidentEvidenceLink.id)).where(
                        IncidentEvidenceLink.incident_id == inc_uuid
                    )
                ).scalar_one()
                == 1
            )

        # AB-BA reversed-key-order multi-key batch correlation concurrency check (deadlock-free)
        abba_job1 = uuid.uuid4()
        abba_job2 = uuid.uuid4()
        t_abba = datetime(2026, 6, 1, 11, 0, 0, tzinfo=UTC)
        with app_session() as db:
            for jid, suffix, order_ips in [
                (abba_job1, "1", ["10.70.0.1", "10.70.0.2"]),
                (abba_job2, "2", ["10.70.0.2", "10.70.0.1"]),
            ]:
                db.add(
                    IngestionJob(
                        id=jid,
                        uploaded_by=uid,
                        original_filename_sanitized=f"abba_{suffix}.log",
                        source_format="zeek_json",
                        extractor_tool="zeek",
                        file_sha256=uuid.uuid4().hex * 2,
                        file_size_bytes=256,
                        storage_uri=f"quarantine/{jid}.bin",
                        feature_profile=FeatureProfile.MINIMAL.value,
                        status="COMPLETED",
                        total_records=2,
                        parsed_records=2,
                        malformed_records=0,
                        completed_at=datetime.now(UTC),
                    )
                )
                db.flush()
                for idx_e, sip in enumerate(order_ips):
                    fe_ab = FlaggedEvent(
                        id=uuid.uuid4(),
                        ingestion_id=jid,
                        source_record_ref=f"zeek:abba_{suffix}_{idx_e}",
                        ts_start_utc=t_abba + timedelta(seconds=idx_e * 5),
                        src_ip=sip,
                        dst_ip="192.168.70.10",
                        src_port=45000 + idx_e,
                        dst_port=443,
                        protocol="tcp",
                        direction="bidirectional",
                        is_unidirectional=False,
                        feature_profile=FeatureProfile.MINIMAL.value,
                        missing_features=[],
                        feature_summary={"duration_ms": 12.0},
                        protocol_meta={"src_ip_present": True, "dst_ip_present": True},
                    )
                    db.add(fe_ab)
                    db.flush()
                    db.add(
                        Detection(
                            id=uuid.uuid4(),
                            ingestion_id=jid,
                            event_id=fe_ab.id,
                            model_id=None,
                            model_version="v1",
                            feature_profile=FeatureProfile.MINIMAL.value,
                            evidence_tier=EvidenceTier.ML_SUSPICIOUS_CLASSIFICATION.value,
                            predicted_label="DOS_DDOS",
                            raw_score=0.90,
                            calibrated_confidence=0.90,
                            processing_status="completed",
                            provenance_json={"abba": suffix},
                        )
                    )
            db.commit()

        def _corr_abba(target_jid: uuid.UUID) -> int:
            with app_session() as db:
                res = correlate_detections(
                    db,
                    actor_user_id=uid,
                    actor_role="analyst",
                    job_id=target_jid,
                )
                return res.detections_correlated

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            abba_counts = list(pool.map(_corr_abba, [abba_job1, abba_job2]))
        assert sum(abba_counts) == 4

        # Concurrent status updates + post-D3 hash-chained audit verification
        def _conc_status(idx_s: int) -> str:
            with app_session() as db:
                actor = db.get(User, uid)
                target = EpisodeStatus.QUIESCENT.value if idx_s % 2 == 0 else EpisodeStatus.CLOSED.value
                try:
                    ep_out = transition_episode_status(
                        db,
                        episode_id=d3_ep_id,
                        target_status=target,
                        actor_user=actor,
                        reason=f"conc status {idx_s}",
                    )
                    return ep_out.status
                except CorrelationError as exc:
                    return exc.code

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            d3_status_conc = list(pool.map(_conc_status, range(2)))

        with app_session() as db:
            d3_chain_ok, d3_chain_total, d3_broken_id = verify_audit_chain(db)
            assert d3_chain_ok, f"Post-D3 audit chain broken at {d3_broken_id} ({d3_chain_total} rows)"

        # I. D3.5 native PostgreSQL 16 concurrent temporal_event_receipts deduplication
        from app.models.entities import EntityWindowState, TemporalEventReceipt
        from app.services.temporal_windows import (
            WindowEventInput,
            upsert_window_states_for_events,
        )

        d35_job_id = uuid.uuid4()
        t_d35 = datetime(2026, 6, 2, 10, 0, 15, tzinfo=UTC)
        with app_session() as db:
            db.add(
                IngestionJob(
                    id=d35_job_id,
                    uploaded_by=uid,
                    original_filename_sanitized="pg16_d35.csv",
                    source_format="csv",
                    extractor_tool="csv_flow",
                    file_sha256=uuid.uuid4().hex * 2,
                    file_size_bytes=128,
                    storage_uri=f"quarantine/{d35_job_id}.bin",
                    feature_profile=FeatureProfile.MINIMAL.value,
                    status="COMPLETED",
                    total_records=1,
                    parsed_records=1,
                    malformed_records=0,
                    completed_at=datetime.now(UTC),
                )
            )
            db.commit()

        d35_ev = WindowEventInput(
            event_id="pg16-race-ev-1",
            event_time_utc=t_d35,
            src_ip="10.90.0.1",
            dst_ip="10.90.0.2",
            dst_port=443,
            protocol="tcp",
            fwd_bytes=256,
            bwd_bytes=128,
        )

        def _conc_receipt(_idx: int) -> tuple[int, int]:
            with app_session() as db:
                res = upsert_window_states_for_events(
                    db,
                    ingestion_id=d35_job_id,
                    owner_id=uid,
                    events=[d35_ev],
                    windows_seconds=(60,),
                )
                return res.events_aggregated, res.events_skipped_duplicate

        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            d35_conc = list(pool.map(_conc_receipt, range(4)))
        assert sum(r[0] for r in d35_conc) == 1
        assert sum(r[1] for r in d35_conc) == 3

        with app_session() as db:
            d35_src = db.execute(
                select(EntityWindowState).where(
                    EntityWindowState.ingestion_id == d35_job_id,
                    EntityWindowState.entity_scope == "src_host",
                )
            ).scalar_one()
            assert d35_src.flow_count == 1
            assert d35_src.bytes_out == 256
            d35_receipts = db.execute(
                select(func.count(TemporalEventReceipt.id)).where(
                    TemporalEventReceipt.ingestion_id == d35_job_id
                )
            ).scalar_one()
            assert d35_receipts == 3

        # J. Milestone F native PostgreSQL 16 concurrent idempotent threat-intel package import
        from app.services.threat_intel import (
            PACKAGE_SCHEMA_VERSION,
            compute_canonical_objects_sha256,
            import_threat_intel_package,
        )

        ti_objects = [
            {
                "type": "attack-pattern",
                "id": "attack-pattern--pg16-1",
                "name": "Command and Scripting Interpreter",
                "external_references": [{"source_name": "mitre-attack", "external_id": "T1059"}],
            }
        ]
        ti_pkg = {
            "schema_version": PACKAGE_SCHEMA_VERSION,
            "package_id": "pg16-ti-race-v1",
            "source_name": "PG16 Race Verification Bundle",
            "source_url": "https://github.com/mitre-attack/attack-stix-data",
            "source_release": "pg16-test-v1",
            "acquired_at_utc": "2026-12-28T09:00:00+00:00",
            "content_sha256": compute_canonical_objects_sha256(ti_objects),
            "objects": ti_objects,
        }

        def _conc_ti_import(_idx: int) -> str:
            with app_session() as db:
                try:
                    _pkg, ins, _upd, replay = import_threat_intel_package(
                        db, payload=ti_pkg, actor_user_id=uid
                    )
                    return "INSERTED" if (ins > 0 and not replay) else "REPLAY"
                except IntegrityError:
                    db.rollback()
                    return "RACE_DUP"

        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            ti_conc = list(pool.map(_conc_ti_import, range(4)))
        assert ti_conc.count("INSERTED") == 1, ti_conc

    mig_eng.dispose()
    app_eng.dispose()

    report = {
        "postgres_version": pg_version,
        "alembic_head": cur1.stdout.strip(),
        "table_count": len(snap1),
        "ingestion_jobs_columns": len(ij_cols),
        "pg_native_types": pg_types,
        "downgrade_remaining_tables": len(snap_down),
        "reupgrade_schema_match": True,
        "idempotent_startup": True,
        "sha256_unique_contention": dup_results,
        "skip_locked_claimed": len(claimed),
        "skip_locked_unique": len(set(claimed)),
        "audit_chain_valid": chain_ok,
        "audit_chain_total": chain_total,
        "audit_chain_broken_id": broken_id,
        "cs_app_grants": grants,
        "cs_app_immutability": immutability,
        "ml_detection_duplicate_prevention": det_conc,
        "ml_pg16_concurrent_inference": conc_runs,
        "ml_pg16_mid_run_revocation_zero_partial": True,
        "xai_pg16_concurrent_explanations": conc_xai,
        "xai_pg16_mid_run_revocation_zero_partial": True,
        "d3_pg16_concurrent_correlation": d3_conc_runs,
        "d3_pg16_abba_multikey_correlation": abba_counts,
        "d3_pg16_quiescent_reopen": True,
        "d3_pg16_concurrent_promotion": d3_promotes,
        "d3_pg16_concurrent_status": d3_status_conc,
        "d3_pg16_post_audit_chain_valid": d3_chain_ok,
        "d3_pg16_post_audit_chain_total": d3_chain_total,
        "d35_pg16_concurrent_receipts": d35_conc,
        "milestone_f_pg16_concurrent_ti_import": ti_conc,
    }
    (out_dir / "pg16_verification_report.json").write_text(
        json.dumps(report, indent=2), encoding="utf-8"
    )
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
