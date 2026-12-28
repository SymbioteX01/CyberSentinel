"""Tests for the 21-table SQLAlchemy ORM schema, FK integrity, and /api/v1/health."""

from __future__ import annotations

import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

import app.models  # noqa: F401
from app.core.db import Base, create_db_engine, get_db
from app.main import create_app
from app.models.entities import Dataset, EscalationScore, MLModel

EXPECTED_TABLES = {
    "users",
    "refresh_tokens",
    "audit_logs",
    "ingestion_jobs",
    "datasets",
    "flagged_events",
    "entity_window_states",
    "ml_models",
    "model_governance_events",
    "model_monitoring_runs",
    "temporal_event_receipts",
    "model_evaluations",
    "detections",
    "xai_explanations",
    "episodes",
    "episode_detections",
    "escalation_annotation_revisions",
    "escalation_annotations",
    "escalation_forecast_explanations",
    "escalation_forecast_features",
    "escalation_forecasts",
    "escalation_model_evaluations",
    "escalation_scores",
    "threat_intel_entries",
    "threat_intel_matches",
    "threat_intel_packages",
    "alerts",
    "incidents",
    "incident_alerts",
    "incident_evidence_links",
    "incident_notes",
    "response_recommendations",
}


def _make_memory_session():
    engine = create_db_engine("sqlite:///:memory:")
    Base.metadata.create_all(bind=engine)
    return engine, sessionmaker(bind=engine, autoflush=False, autocommit=False)


def test_exact_21_tables_present_and_no_partitioning():
    assert len(Base.metadata.tables) == 32
    assert "incident_evidence_links" in Base.metadata.tables
    assert set(Base.metadata.tables.keys()) == EXPECTED_TABLES
    assert "normalized_events" not in Base.metadata.tables


def test_foreign_key_enforcement_and_escalation_check():
    engine, Session = _make_memory_session()
    with Session() as db:
        ds = Dataset(
            name="ton_iot_test",
            source_name="UNSW",
            license_type="CC-BY-4.0",
            extractor_tool="zeek",
            manifest_sha256="a" * 64,
            row_count=10,
            feature_profile="cnes_v1_minimal",
            split_policy="temporal",
            embargo_minutes=15,
        )
        db.add(ds)
        db.flush()

        # Invalid FK must fail when PRAGMA foreign_keys=ON
        bad_model = MLModel(
            name="xgb_bad",
            task_type="classifier",
            algorithm="xgboost",
            version="0.1",
            feature_profile="cnes_v1_minimal",
            artifact_uri="ml/models/x.json",
            artifact_sha256="b" * 64,
            training_dataset_id=uuid.uuid4(),
        )
        db.add(bad_model)
        with pytest.raises(IntegrityError):
            db.flush()
        db.rollback()

        db.add(ds)
        db.flush()
        good_model = MLModel(
            name="markov_esc",
            task_type="escalation",
            algorithm="markov",
            version="0.1",
            feature_profile="cnes_v1_minimal",
            artifact_uri="ml/models/m.json",
            artifact_sha256="c" * 64,
            training_dataset_id=ds.id,
        )
        db.add(good_model)
        db.flush()

        # escalation_scores MUST have evidence_tier = 'PROBABILISTIC_FORECAST'
        bad_esc = EscalationScore(
            entity_ip="10.0.0.1",
            model_id=good_model.id,
            evidence_tier="CONFIRMED_RULE_MATCH",
            horizon_minutes=15,
            current_stage="RECON",
            next_stage_candidate="EXPLOIT",
            probability=0.5,
            uncertainty_lower=0.3,
            uncertainty_upper=0.7,
            known_limitations="lab baseline",
        )
        db.add(bad_esc)
        with pytest.raises(IntegrityError):
            db.flush()
        db.rollback()
    engine.dispose()


def test_health_endpoint_and_security_headers():
    engine, Session = _make_memory_session()
    app = create_app()

    def _override_db():
        with Session() as db:
            yield db

    app.dependency_overrides[get_db] = _override_db
    client = TestClient(app)

    resp = client.get("/api/v1/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["database_ready"] is True
    assert body["profile"] == "lean"
    assert body["offline_mode"] is True

    assert resp.headers["x-content-type-options"] == "nosniff"
    assert resp.headers["x-frame-options"] == "DENY"
    assert resp.headers["cache-control"] == "no-store"

    # Unknown route returns RFC 7807 problem+json without leaking stack trace
    nf = client.get("/api/v1/does-not-exist")
    assert nf.status_code == 404
    assert nf.headers["content-type"].startswith("application/problem+json")
    engine.dispose()
