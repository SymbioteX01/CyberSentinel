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

    # 2. Fresh upgrade head (0001 -> ... -> 0006)
    up1 = _run_alembic(["upgrade", "head"], env)
    assert up1.returncode == 0, f"alembic upgrade head failed: {up1.stderr}"
    cur1 = _run_alembic(["current"], env)
    assert "0006_ml_detection_foundation" in cur1.stdout

    mig_eng = create_engine(mig_url, future=True)
    with mig_eng.connect() as conn:
        pg_version = conn.execute(text("SELECT version()")).scalar_one()
        grants = {}
        for tbl in ("audit_logs", "incident_notes"):
            rows = conn.execute(
                text(
                    "SELECT privilege_type FROM information_schema.role_table_grants "
                    "WHERE grantee = 'cs_app' AND table_schema = 'public' AND table_name = :t "
                    "ORDER BY privilege_type"
                ),
                {"t": tbl},
            ).fetchall()
            grants[tbl] = [r[0] for r in rows]

    snap1 = _snapshot_schema(mig_eng)
    assert len(snap1) == 22, f"Expected 22 tables, got {len(snap1)}"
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
    }
    (out_dir / "pg16_verification_report.json").write_text(
        json.dumps(report, indent=2), encoding="utf-8"
    )
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
