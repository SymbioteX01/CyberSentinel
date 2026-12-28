"""Tests for D4.2 reproducible dataset acquisition manifests and offline validation."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import app.models  # noqa: F401
from app.core.config import get_settings
from app.core.db import Base, get_db
from app.core.security import hash_password
from app.main import create_app
from app.ml.dataset_acquisition import (
    ManifestValidationError,
    compute_file_sha256_streaming,
    get_dataset_suitability_catalog,
    run_escalation_validation_report,
    validate_manifest_dict,
    validate_safe_relative_path,
    verify_manifest_files_on_disk,
)
from app.ml.escalation_models import EscalationTrainingExample
from app.models.entities import User


def test_manifest_path_safety_and_streaming_sha256_verification(tmp_path: Path):
    for bad in ("../secret.pcap", "a/../../b.csv", "/etc/passwd", "C:\\Windows\\x", ""):
        with pytest.raises(ManifestValidationError):
            validate_safe_relative_path(bad)

    cap = tmp_path / "zeek" / "conn.log"
    cap.parent.mkdir(parents=True)
    cap.write_text('{"ts":1700000000.0,"id.orig_h":"10.0.0.1"}\n', encoding="utf-8")
    sha, size = compute_file_sha256_streaming(cap)

    manifest = validate_manifest_dict(
        {
            "dataset_name": "pilot_zeek_sample",
            "dataset_version": "2026.12",
            "source_location": "internal://authorised-lab/zeek",
            "licence": "Internal Pilot Authorisation",
            "collection_permission_ref": "AUTH-2026-001",
            "acquired_at_utc": "2026-12-28T09:00:00+00:00",
            "timestamp_timezone": "UTC",
            "has_independent_escalation_labels": False,
            "files": [
                {
                    "relative_path": "zeek/conn.log",
                    "sha256": sha,
                    "size_bytes": size,
                    "source_format": "zeek_json",
                }
            ],
        }
    )
    ok = verify_manifest_files_on_disk(manifest, tmp_path)
    assert ok["valid"] is True and ok["verified_count"] == 1

    # Tampering file breaks streaming SHA-256 verification
    cap.write_text('{"ts":1700000000.0,"id.orig_h":"10.0.0.2"}\n', encoding="utf-8")
    bad_res = verify_manifest_files_on_disk(manifest, tmp_path)
    assert bad_res["valid"] is False
    assert bad_res["mismatches"][0]["reason"] == "integrity_mismatch"


def test_dataset_suitability_catalog_is_honest():
    catalog = {row["dataset"]: row for row in get_dataset_suitability_catalog()}
    for public_ds in ("TON_IoT", "UNSW-NB15", "CICIDS2017 (Cleaned)"):
        assert catalog[public_ds]["escalation_ground_truth"] == "not_directly_suitable_for_escalation_labels"
    assert (
        catalog["Authorised Organisational Longitudinal Zeek/Suricata"]["escalation_ground_truth"]
        == "valid_when_human_adjudicated"
    )


def test_validation_runner_fails_closed_without_real_thresholds_and_runs_synthetic_only():
    feats = ("flow_count_300s", "conn_failure_rate_300s", "traffic_growth_60_300")
    base = datetime(2026, 7, 1, 0, 0, 0, tzinfo=UTC)
    small = [
        EscalationTrainingExample(
            episode_id=f"e-{i}",
            entity_key=f"h-{i}",
            observation_cutoff_utc=base + timedelta(minutes=i * 15),
            feature_values={
                "flow_count_300s": 40.0 if i % 2 == 0 else 4.0,
                "conn_failure_rate_300s": 0.6 if i % 2 == 0 else 0.05,
                "traffic_growth_60_300": 2.4 if i % 2 == 0 else 1.0,
            },
            label="observed_escalation" if i % 2 == 0 else "no_observed_escalation",
            time_to_escalation_minutes=12.0 if i % 2 == 0 else None,
            observation_followup_minutes=60.0,
        )
        for i in range(30)
    ]

    # Real-world mode MUST fail closed below thresholds
    blocked = run_escalation_validation_report(small, feature_names=feats, dataset_label="tiny_pilot")
    assert blocked["status"] == "INSUFFICIENT_TRAINING_DATA"
    assert blocked["production_approval_eligible"] is False

    # Synthetic software-test mode exercises full embargoed split + baseline comparisons
    synth = run_escalation_validation_report(
        small,
        feature_names=feats,
        dataset_label="synthetic_unit_test",
        is_synthetic_software_test=True,
    )
    assert synth["status"] == "SYNTHETIC_SOFTWARE_TEST_ONLY"
    assert synth["production_approval_eligible"] is False
    assert synth["embargo_minutes"] == 90
    assert "p_15m" in synth["horizons"]
    assert "p_60m" in synth["horizons"]


def test_d42_dataset_catalog_and_manifest_apis_rbac(tmp_path: Path):
    engine = create_engine(
        f"sqlite:///{tmp_path / 'd42_api.db'}",
        connect_args={"check_same_thread": False},
        future=True,
    )
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, expire_on_commit=False)
    with Session() as db:
        db.add_all(
            [
                User(username="an", email="an@d42.local", password_hash=hash_password("Analyst1!12345"), role="analyst"),
                User(username="au", email="au@d42.local", password_hash=hash_password("Auditor1!12345"), role="auditor"),
            ]
        )
        db.commit()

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
        h_an = _hdr("an", "Analyst1!12345")
        h_au = _hdr("au", "Auditor1!12345")

        cat = c.get("/api/v1/forecasts/datasets/catalog", headers=h_au)
        assert cat.status_code == 200
        assert len(cat.json()["items"]) == 5

        payload = {
            "dataset_name": "lab_capture",
            "dataset_version": "1.0",
            "source_location": "internal://lab",
            "licence": "Internal",
            "collection_permission_ref": "AUTH-1",
            "acquired_at_utc": "2026-12-28T09:00:00Z",
            "files": [
                {
                    "relative_path": "../escape.pcap",
                    "sha256": "a" * 64,
                    "size_bytes": 100,
                    "source_format": "pcap",
                }
            ],
        }
        # Auditor cannot submit manifest validation write endpoint
        assert c.post("/api/v1/forecasts/datasets/validate-manifest", headers=h_au, json=payload).status_code == 403
        # Path traversal rejected with 400
        bad = c.post("/api/v1/forecasts/datasets/validate-manifest", headers=h_an, json=payload)
        assert bad.status_code == 400
        assert "traversal" in str(bad.json()).lower()
    finally:
        engine.dispose()
        get_settings.cache_clear()
