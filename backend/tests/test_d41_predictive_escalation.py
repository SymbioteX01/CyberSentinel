"""Comprehensive deterministic software tests for D4.1 Predictive Escalation Intelligence.

NOTE: All fixtures below are strictly synthetic software-verification fixtures.
They validate contracts, causality, math, governance, and APIs — NEVER real-world accuracy.
"""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cybersentinel_core import (
    ESCALATION_EMBARGO_MINUTES,
    ESCALATION_SCHEMA_VERSION,
    ESCALATION_V1_FEATURE_NAMES,
    ForecastStatus,
)
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

import app.models  # noqa: F401
from app.core.config import get_settings
from app.core.db import Base, get_db
from app.core.security import hash_password
from app.main import create_app
from app.ml.escalation_evaluation import (
    brier_score,
    brier_skill_score,
    evaluate_escalation_predictions,
    expected_calibration_error,
    verify_horizon_monotonicity,
)
from app.ml.escalation_features import extract_escalation_features
from app.ml.escalation_models import (
    BaseRateBaseline,
    DiscreteTimeLogisticHazardModel,
    EscalationTrainingExample,
    PersistenceBaseline,
    SmoothedMarkovBaseline,
    build_escalation_splits,
)
from app.ml.escalation_readiness import assess_escalation_data_readiness
from app.models.entities import (
    Dataset,
    Detection,
    Episode,
    EpisodeDetection,
    EscalationForecast,
    FlaggedEvent,
    IngestionJob,
    MLModel,
    User,
)
from app.services.forecast_service import ForecastError, generate_episode_forecast
from app.services.temporal_windows import WindowEventInput, upsert_window_states_for_events


def _sqlite_session(tmp_path: Path, name: str = "d41.db"):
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


def _synthetic_training_examples() -> list[EscalationTrainingExample]:
    base = datetime(2026, 6, 1, 0, 0, 0, tzinfo=UTC)
    exs: list[EscalationTrainingExample] = []
    for i in range(40):
        esc = i % 3 == 0
        exs.append(
            EscalationTrainingExample(
                episode_id=f"ep-{i}",
                entity_key=f"ent-{i}",
                observation_cutoff_utc=base + timedelta(minutes=i * 10),
                feature_values={
                    "flow_count_300s": 50.0 if esc else 5.0,
                    "conn_failure_rate_300s": 0.7 if esc else 0.05,
                    "traffic_growth_60_300": 2.5 if esc else 1.0,
                    "reopen_count": 1.0 if esc else 0.0,
                },
                label="observed_escalation" if esc else "no_observed_escalation",
                time_to_escalation_minutes=12.0 if esc else None,
                observation_followup_minutes=60.0,
            )
        )
    # Include unknown & right-censored observations
    exs.append(
        EscalationTrainingExample(
            episode_id="ep-unk",
            entity_key="ent-unk",
            observation_cutoff_utc=base + timedelta(minutes=5),
            feature_values={"flow_count_300s": 20.0},
            label="unknown_insufficient_evidence",
            observation_followup_minutes=10.0,
        )
    )
    exs.append(
        EscalationTrainingExample(
            episode_id="ep-cens",
            entity_key="ent-cens",
            observation_cutoff_utc=base + timedelta(minutes=15),
            feature_values={"flow_count_300s": 12.0},
            label="no_observed_escalation",
            observation_followup_minutes=20.0,  # right-censored before 30m/60m!
        )
    )
    return exs


def test_escalation_v1_contract_and_splits_prevent_leakage():
    assert ESCALATION_SCHEMA_VERSION == "escalation_v1"
    assert len(ESCALATION_V1_FEATURE_NAMES) == 32
    assert ESCALATION_EMBARGO_MINUTES >= 90

    examples = _synthetic_training_examples()
    with pytest.raises(ValueError, match="embargo_minutes"):
        build_escalation_splits(examples, embargo_minutes=30)

    split = build_escalation_splits(examples, train_fraction=0.6, embargo_minutes=90)
    assert len(split.excluded_unknown_indices) == 1
    assert len(split.train_indices) > 0
    assert len(split.val_indices) > 0
    train_eps = {examples[i].episode_id for i in split.train_indices}
    val_eps = {examples[i].episode_id for i in split.val_indices}
    assert train_eps.isdisjoint(val_eps)


def test_discrete_time_hazard_monotonic_deterministic_and_sha_verified():
    feats = ("flow_count_300s", "conn_failure_rate_300s", "traffic_growth_60_300", "reopen_count")
    examples = _synthetic_training_examples()

    m1 = DiscreteTimeLogisticHazardModel.fit(examples, feature_names=feats, l2_penalty=1.0, max_iter=150)
    m2 = DiscreteTimeLogisticHazardModel.fit(examples, feature_names=feats, l2_penalty=1.0, max_iter=150)
    assert m1.artifact_sha256() == m2.artifact_sha256()

    high_risk = {"flow_count_300s": 55.0, "conn_failure_rate_300s": 0.75, "traffic_growth_60_300": 2.6, "reopen_count": 1.0}
    hazards, probs = m1.predict_hazards_and_probs(high_risk)
    assert all(0.0 <= h <= 1.0 for h in hazards)
    assert verify_horizon_monotonicity(probs["p_15m"], probs["p_30m"], probs["p_60m"])

    # Exact JSON round-trip + SHA tamper rejection
    art = m1.to_artifact_dict()
    reloaded = DiscreteTimeLogisticHazardModel.from_artifact_dict(art, expected_sha256=m1.artifact_sha256())
    assert reloaded.predict_hazards_and_probs(high_risk)[1] == probs
    tampered = dict(art)
    tampered["bias"] = art["bias"] + 1.0
    with pytest.raises(ValueError, match="SHA-256"):
        DiscreteTimeLogisticHazardModel.from_artifact_dict(tampered, expected_sha256=m1.artifact_sha256())

    # OOD detection catches extreme outlier
    is_ood, max_z, reasons = m1.check_ood({"flow_count_300s": 99999.0, "conn_failure_rate_300s": 0.5, "traffic_growth_60_300": 1.0, "reopen_count": 0.0})
    assert is_ood is True and max_z > 4.5 and len(reasons) >= 1

    # Additive log-odds explanations are populated
    contribs = m1.explain_additive_contributions(high_risk, top_k=4)
    assert len(contribs) == 4
    assert "log_odds_contribution" in contribs[0]

    # Baselines
    br = BaseRateBaseline.fit(examples).predict_probs()
    pb = PersistenceBaseline().predict_probs(high_risk)
    mk = SmoothedMarkovBaseline.fit(examples).predict_probs()
    for d in (br, pb, mk):
        assert verify_horizon_monotonicity(d["p_15m"], d["p_30m"], d["p_60m"])


def test_evaluation_metrics_compute_correctly():
    y = [1, 0, 1, 0, 1, 0]
    p_good = [0.85, 0.15, 0.78, 0.22, 0.90, 0.10]
    p_base = [0.5, 0.5, 0.5, 0.5, 0.5, 0.5]
    p_pers = [0.6, 0.4, 0.55, 0.45, 0.65, 0.35]

    assert brier_score(y, p_good) < brier_score(y, p_base)
    assert brier_skill_score(y, p_good, p_base) > 0.0
    assert expected_calibration_error(y, p_good, n_bins=3) >= 0.0

    report = evaluate_escalation_predictions(
        y, p_good, p_base, p_pers, horizon_minutes=30
    )
    assert report["baseline_comparison"]["beats_base_rate"] is True
    assert report["baseline_comparison"]["beats_persistence"] is True
    assert report["roc_auc"] == 1.0
    assert report["pr_auc"] == 1.0


def test_causal_feature_extraction_excludes_future_events(tmp_path: Path):
    engine, Session = _sqlite_session(tmp_path, "causal.db")
    t0 = datetime(2026, 6, 1, 10, 0, 0, tzinfo=UTC)
    t_future = t0 + timedelta(minutes=25)

    with Session() as db:
        u = User(username="u1", email="u1@d41.local", password_hash="x", role="analyst")
        db.add(u)
        db.flush()
        job = IngestionJob(
            uploaded_by=u.id,
            original_filename_sanitized="c.csv",
            source_format="csv",
            file_sha256="c" * 64,
            file_size_bytes=100,
            storage_uri=f"quarantine/{uuid.uuid4()}.bin",
            status="COMPLETED",
        )
        db.add(job)
        db.flush()
        ep = Episode(
            owner_id=u.id,
            entity_ip="10.10.0.5",
            window_start_utc=t0,
            window_end_utc=t_future,
            attack_family="DOS_DDOS",
            evidence_tier="ML_SUSPICIOUS_CLASSIFICATION",
            status="active",
        )
        db.add(ep)
        db.flush()

        for ref, ts in (("line:1", t0 + timedelta(seconds=30)), ("line:2", t_future)):
            fe = FlaggedEvent(
                ingestion_id=job.id,
                source_record_ref=ref,
                ts_start_utc=ts,
                src_ip="10.10.0.5",
                dst_ip="10.10.0.99",
                dst_port=443,
                protocol="tcp",
                feature_profile="cnes_v1_minimal",
            )
            db.add(fe)
            db.flush()
            det = Detection(
                event_id=fe.id,
                evidence_tier="ML_SUSPICIOUS_CLASSIFICATION",
                predicted_label="DOS_DDOS",
            )
            db.add(det)
            db.flush()
            db.add(EpisodeDetection(episode_id=ep.id, detection_id=det.id))
        db.commit()

        upsert_window_states_for_events(
            db,
            ingestion_id=job.id,
            owner_id=u.id,
            events=[
                WindowEventInput(
                    event_id="ev-past",
                    event_time_utc=t0 + timedelta(seconds=30),
                    src_ip="10.10.0.5",
                    dst_ip="10.10.0.99",
                    dst_port=443,
                    protocol="tcp",
                    fwd_bytes=200,
                    bwd_bytes=100,
                ),
                WindowEventInput(
                    event_id="ev-future",
                    event_time_utc=t_future,
                    src_ip="10.10.0.5",
                    dst_ip="10.10.0.200",
                    dst_port=22,
                    protocol="tcp",
                    fwd_bytes=99999,
                ),
            ],
            windows_seconds=(60, 300),
        )

        # Cutoff at t0 + 2m MUST NOT see ev-future or line:2!
        cutoff = t0 + timedelta(minutes=2)
        bundle = extract_escalation_features(db, episode=ep, observation_cutoff_utc=cutoff)
        assert bundle.features["distinct_event_count"] == 1.0
        assert bundle.features["detection_count"] == 1.0
        assert bundle.features["bytes_out_300s"] == 200.0
    engine.dispose()


def test_forecast_service_and_apis_enforce_readiness_rbac_tenant_isolation(tmp_path: Path):
    engine, Session = _sqlite_session(tmp_path, "api.db")
    t0 = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)

    with Session() as db:
        a1 = User(username="a1", email="a1@d41.local", password_hash=hash_password("Analyst1!12345"), role="analyst")
        a2 = User(username="a2", email="a2@d41.local", password_hash=hash_password("Analyst2!12345"), role="analyst")
        aud = User(username="aud", email="aud@d41.local", password_hash=hash_password("Auditor1!12345"), role="auditor")
        db.add_all([a1, a2, aud])
        db.flush()

        ep = Episode(
            owner_id=a1.id,
            entity_ip="10.20.0.1",
            window_start_utc=t0,
            window_end_utc=t0 + timedelta(minutes=10),
            attack_family="RECON",
            evidence_tier="ANOMALY_REQUIRES_INVESTIGATION",
            status="active",
        )
        db.add(ep)
        db.commit()
        ep_id = ep.id
        a1_id = a1.id

        # No approved model -> honest INSUFFICIENT_TRAINING_DATA, never fabricated probabilities
        readiness = assess_escalation_data_readiness(db, owner_id=a1.id, data_dir=tmp_path / "empty_data")
        assert readiness["status"] == ForecastStatus.INSUFFICIENT_TRAINING_DATA.value
        assert readiness["production_approval_allowed"] is False

        # Monotonicity DB CHECK rejects P15 > P30
        db.add(
            EscalationForecast(
                owner_id=a1.id,
                episode_id=ep.id,
                observation_cutoff_utc=t0,
                status=ForecastStatus.FORECAST_AVAILABLE.value,
                p_15m=0.8,
                p_30m=0.2,
                p_60m=0.9,
                idempotency_key="bad-mono",
            )
        )
        with pytest.raises(IntegrityError):
            db.commit()
        db.rollback()

    get_settings.cache_clear()
    get_settings().cookie_secure = False
    app = create_app()

    def _override_db():
        with Session() as db:
            yield db

    app.dependency_overrides[get_db] = _override_db
    client = TestClient(app)

    def _hdr(u: str, p: str) -> dict[str, str]:
        tok = client.post("/api/v1/auth/login", json={"username": u, "password": p}).json()["access_token"]
        return {"Authorization": f"Bearer {tok}"}

    try:
        h_a1 = _hdr("a1", "Analyst1!12345")
        h_a2 = _hdr("a2", "Analyst2!12345")
        h_aud = _hdr("aud", "Auditor1!12345")

        r_ready = client.get("/api/v1/forecasts/readiness", headers=h_a1)
        assert r_ready.status_code == 200
        assert r_ready.json()["status"] == "INSUFFICIENT_TRAINING_DATA"

        # Auditor cannot generate forecasts
        assert client.post(f"/api/v1/forecasts/episodes/{ep_id}", headers=h_aud).status_code == 403

        # Tenant isolation: a2 cannot generate forecast for a1's episode
        assert client.post(f"/api/v1/forecasts/episodes/{ep_id}", headers=h_a2).status_code == 403

        # a1 generates forecast -> returns honest INSUFFICIENT_TRAINING_DATA with null probs
        r_gen = client.post(
            f"/api/v1/forecasts/episodes/{ep_id}",
            headers=h_a1,
            json={"observation_cutoff_utc": t0.isoformat()},
        )
        assert r_gen.status_code == 201
        fid = r_gen.json()["id"]
        assert r_gen.json()["status"] == "INSUFFICIENT_TRAINING_DATA"
        assert r_gen.json()["p_15m"] is None

        # Replay is idempotent
        r_rep = client.post(
            f"/api/v1/forecasts/episodes/{ep_id}",
            headers=h_a1,
            json={"observation_cutoff_utc": t0.isoformat()},
        )
        assert r_rep.status_code == 201 and r_rep.json()["idempotent_replay"] is True

        # Cross-tenant read denied
        assert client.get(f"/api/v1/forecasts/{fid}", headers=h_a2).status_code == 403
        assert client.get(f"/api/v1/forecasts/{fid}/explanation", headers=h_a2).status_code == 403

        # Auditor can inspect provenance & explanation
        assert client.get(f"/api/v1/forecasts/{fid}", headers=h_aud).status_code == 200
        r_ex = client.get(f"/api/v1/forecasts/{fid}/explanation", headers=h_aud)
        assert r_ex.status_code == 200
        assert r_ex.json()["explanation_status"] == "unsupported"

        assert client.get("/api/v1/forecasts/models", headers=h_a1).status_code == 200
        assert client.get("/api/v1/forecasts/evaluations", headers=h_a1).status_code == 200

        # Tampered model artifact rejected cleanly
        with Session() as db:
            ds = Dataset(
                name="d41-test-ds",
                source_name="synth",
                license_type="MIT",
                extractor_tool="csv",
                manifest_sha256="a" * 64,
                row_count=10,
                feature_profile="cnes_v1_minimal",
                split_policy="temporal_group",
                embargo_minutes=90,
            )
            db.add(ds)
            db.flush()
            models_root = tmp_path / "models"
            models_root.mkdir(exist_ok=True)
            art = DiscreteTimeLogisticHazardModel.fit(
                _synthetic_training_examples(),
                feature_names=("flow_count_300s", "conn_failure_rate_300s", "traffic_growth_60_300", "reopen_count"),
            )
            art_path = models_root / "tampered.json"
            bad_dict = art.to_artifact_dict()
            bad_dict["bias"] = bad_dict["bias"] + 9.0
            art_path.write_text(json.dumps(bad_dict), encoding="utf-8")
            mod = MLModel(
                name="esc_tamper",
                task_type="escalation",
                algorithm="logistic_hazard",
                version="1.0.0",
                feature_profile="cnes_v1_minimal",
                feature_schema_version=ESCALATION_SCHEMA_VERSION,
                artifact_uri="tampered.json",
                artifact_sha256=art.artifact_sha256(),
                approval_status="approved",
                is_active=True,
                training_dataset_id=ds.id,
            )
            db.add(mod)
            db.commit()
            with pytest.raises(ForecastError) as exc_info:
                generate_episode_forecast(
                    db,
                    episode_id=ep_id,
                    actor_user=db.get(User, a1_id),
                    observation_cutoff_utc=t0 + timedelta(minutes=5),
                    model_id=mod.id,
                    models_root=models_root,
                    min_completeness=0.0,
                )
            assert exc_info.value.code == "model_artifact_tampered"
    finally:
        engine.dispose()
        get_settings.cache_clear()
