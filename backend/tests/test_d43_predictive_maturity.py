"""Tests for D4.3 predictive monitoring, drift, calibration, coverage, comparison & reproducibility."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

from cybersentinel_core import ForecastStatus
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker

import app.models  # noqa: F401
from app.core.config import get_settings
from app.core.db import Base, get_db
from app.core.security import hash_password
from app.main import create_app
from app.ml.escalation_monitoring import (
    STATUS_DEGRADED,
    STATUS_HEALTHY,
    STATUS_INSUFFICIENT_EVIDENCE,
    compare_model_versions,
    compute_feature_drift_report,
    compute_js_divergence,
    compute_psi,
    evaluate_performance_degradation,
)
from app.models.entities import (
    Dataset,
    Episode,
    EscalationModelEvaluation,
    MLModel,
    User,
)


def _sqlite_session(tmp_path: Path, name: str = "d43.db"):
    engine = create_engine(
        f"sqlite:///{tmp_path / name}",
        connect_args={"check_same_thread": False},
        future=True,
    )

    @event.listens_for(engine, "connect")
    def _fk(conn, _rec):
        conn.isolation_level = None
        cur = conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    @event.listens_for(engine, "begin")
    def _do_begin(conn):
        conn.exec_driver_sql("BEGIN")

    Base.metadata.create_all(engine)
    return engine, sessionmaker(bind=engine, expire_on_commit=False)


def test_drift_psi_js_and_missingness_detection():
    stable_ref = [{"flow_count_300s": float(10 + (i % 5))} for i in range(30)]
    stable_cur = [{"flow_count_300s": float(10 + (i % 5))} for i in range(30)]
    shifted_cur = [{"flow_count_300s": float(100 + i)} for i in range(30)]

    assert compute_psi([1.0, 2.0, 3.0, 4.0], [1.0, 2.0, 3.0, 4.0]) == 0.0
    assert compute_js_divergence([1.0, 2.0, 3.0, 4.0], [1.0, 2.0, 3.0, 4.0]) == 0.0

    # Small sample -> INSUFFICIENT_EVIDENCE (never falsely healthy!)
    small = compute_feature_drift_report(stable_ref[:5], stable_cur[:5], feature_names=("flow_count_300s",))
    assert small["status"] == STATUS_INSUFFICIENT_EVIDENCE

    ok = compute_feature_drift_report(stable_ref, stable_cur, feature_names=("flow_count_300s",))
    assert ok["status"] == STATUS_HEALTHY

    drift = compute_feature_drift_report(stable_ref, shifted_cur, feature_names=("flow_count_300s",))
    assert drift["status"] == STATUS_DEGRADED
    assert drift["drift_category"] == "input_drift"


def test_performance_degradation_never_healthy_without_outcomes():
    assert evaluate_performance_degradation([], [])["status"] == STATUS_INSUFFICIENT_EVIDENCE
    y = [1, 0] * 15
    good_p = [0.95, 0.05] * 15
    bad_p = [0.10, 0.90] * 15
    assert evaluate_performance_degradation(y, good_p)["status"] == STATUS_HEALTHY
    assert evaluate_performance_degradation(y, bad_p)["status"] in {STATUS_DEGRADED, "CRITICAL"}


def test_model_comparison_checks_contract_and_dataset_comparability(tmp_path: Path):
    engine, Session = _sqlite_session(tmp_path, "cmp.db")
    with Session() as db:
        ds = Dataset(
            name="d43-cmp-ds",
            source_name="synth",
            license_type="MIT",
            extractor_tool="csv",
            manifest_sha256="a" * 64,
            row_count=50,
            feature_profile="cnes_v1_minimal",
            split_policy="temporal_group",
            embargo_minutes=90,
        )
        db.add(ds)
        db.flush()
        m1 = MLModel(
            name="esc_a",
            task_type="escalation",
            algorithm="logistic_hazard",
            version="1.0.0",
            feature_profile="cnes_v1_minimal",
            feature_schema_version="escalation_v1",
            artifact_uri="a.json",
            artifact_sha256="1" * 64,
            training_dataset_id=ds.id,
        )
        m2 = MLModel(
            name="esc_b",
            task_type="escalation",
            algorithm="logistic_hazard",
            version="2.0.0",
            feature_profile="cnes_v1_minimal",
            feature_schema_version="escalation_v1",
            artifact_uri="b.json",
            artifact_sha256="2" * 64,
            training_dataset_id=ds.id,
        )
        db.add_all([m1, m2])
        db.flush()
        db.add_all(
            [
                EscalationModelEvaluation(
                    model_id=m1.id,
                    dataset_version="ds_v1",
                    feature_schema_version="escalation_v1",
                    embargo_minutes=90,
                    horizon_minutes=30,
                    brier_score=0.20,
                    brier_skill_score=0.10,
                    ece=0.08,
                ),
                EscalationModelEvaluation(
                    model_id=m2.id,
                    dataset_version="ds_v1",
                    feature_schema_version="escalation_v1",
                    embargo_minutes=90,
                    horizon_minutes=30,
                    brier_score=0.15,
                    brier_skill_score=0.30,
                    ece=0.05,
                ),
            ]
        )
        db.commit()
        res = compare_model_versions(db, model_a_id=m1.id, model_b_id=m2.id, horizon_minutes=30)
        assert res["comparable"] is True
        assert res["status"] == "COMPARABLE"
        assert res["model_b"]["brier_score"] < res["model_a"]["brier_score"]
    engine.dispose()


def test_d43_monitoring_apis_rbac_tenant_isolation_and_reproducibility(tmp_path: Path):
    engine, Session = _sqlite_session(tmp_path, "api_d43.db")
    t0 = datetime(2026, 7, 1, 10, 0, 0, tzinfo=UTC)
    with Session() as db:
        a1 = User(username="a1", email="a1@d43.local", password_hash=hash_password("Analyst1!12345"), role="analyst")
        a2 = User(username="a2", email="a2@d43.local", password_hash=hash_password("Analyst2!12345"), role="analyst")
        aud = User(username="aud", email="aud@d43.local", password_hash=hash_password("Auditor1!12345"), role="auditor")
        db.add_all([a1, a2, aud])
        db.flush()
        ep = Episode(
            owner_id=a1.id,
            entity_ip="10.40.0.1",
            window_start_utc=t0,
            window_end_utc=t0 + timedelta(minutes=10),
            attack_family="RECON",
            evidence_tier="ANOMALY_REQUIRES_INVESTIGATION",
            status="active",
        )
        db.add(ep)
        db.commit()
        ep_id = ep.id

    get_settings.cache_clear()
    get_settings().cookie_secure = False
    app = create_app()

    def _override_db():
        with Session() as db:
            yield db

    app.dependency_overrides[get_db] = _override_db
    c = TestClient(app)

    def _hdr(u: str, p: str) -> dict[str, str]:
        return {"Authorization": f"Bearer {c.post('/api/v1/auth/login', json={'username': u, 'password': p}).json()['access_token']}"}

    try:
        h_a1 = _hdr("a1", "Analyst1!12345")
        h_a2 = _hdr("a2", "Analyst2!12345")
        h_aud = _hdr("aud", "Auditor1!12345")

        # Overview honestly reports INSUFFICIENT_EVIDENCE (never HEALTHY!)
        ov = c.get("/api/v1/forecasts/monitoring/overview", headers=h_a1)
        assert ov.status_code == 200
        assert ov.json()["overall_status"] == STATUS_INSUFFICIENT_EVIDENCE

        # Auditor cannot trigger a monitoring run
        assert c.post("/api/v1/forecasts/monitoring/run", headers=h_aud).status_code == 403

        # Generate a non-scored forecast (no approved model) and run monitoring
        fc = c.post(
            f"/api/v1/forecasts/episodes/{ep_id}",
            headers=h_a1,
            json={"observation_cutoff_utc": t0.isoformat()},
        )
        assert fc.status_code == 201
        fid = fc.json()["id"]
        assert fc.json()["status"] == ForecastStatus.INSUFFICIENT_TRAINING_DATA.value

        # Reproducibility verifies feature snapshot hash cleanly; cross-tenant denied
        assert c.get(f"/api/v1/forecasts/{fid}/reproducibility", headers=h_a2).status_code == 403
        rep = c.get(f"/api/v1/forecasts/{fid}/reproducibility", headers=h_a1)
        assert rep.status_code == 200
        assert rep.json()["reproducible"] is True
        assert rep.json()["feature_hash_match"] is True

        run_res = c.post("/api/v1/forecasts/monitoring/run", headers=h_a1)
        assert run_res.status_code == 201
        assert run_res.json()["coverage_status"] == STATUS_DEGRADED
        assert run_res.json()["calibration_status"] == STATUS_INSUFFICIENT_EVIDENCE
        assert run_res.json()["overall_status"] == STATUS_DEGRADED

        # History is tenant-isolated (a2 sees 0 runs from a1)
        assert c.get("/api/v1/forecasts/monitoring/history", headers=h_a2).json()["items"] == []
        assert len(c.get("/api/v1/forecasts/monitoring/history", headers=h_a1).json()["items"]) == 1

        # Coverage, calibration, drift, performance all respond cleanly
        for path in ("calibration", "drift", "coverage", "performance"):
            r = c.get(f"/api/v1/forecasts/monitoring/{path}", headers=h_a1)
            assert r.status_code == 200
    finally:
        engine.dispose()
        get_settings.cache_clear()
