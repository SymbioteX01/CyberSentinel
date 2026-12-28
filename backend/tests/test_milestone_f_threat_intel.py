"""Tests for Milestone F offline threat intelligence package format, STIX parser, IOC matching & APIs."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker

import app.models  # noqa: F401
from app.core.config import get_settings
from app.core.db import Base, get_db
from app.core.security import hash_password
from app.main import create_app
from app.models.entities import Detection, FlaggedEvent, IngestionJob, User
from app.services.threat_intel import (
    PACKAGE_SCHEMA_VERSION,
    ThreatIntelError,
    canonicalize_ioc,
    compute_canonical_objects_sha256,
    validate_threat_intel_package,
)


def _sqlite_session(tmp_path: Path, name: str = "ti.db"):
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


def _sample_package() -> dict:
    future_exp = (datetime.now(UTC) + timedelta(days=30)).isoformat()
    past_exp = (datetime.now(UTC) - timedelta(days=5)).isoformat()
    objects = [
        {
            "type": "attack-pattern",
            "id": "attack-pattern--1",
            "name": "Command and Scripting Interpreter",
            "description": "Adversaries may abuse command interpreters.",
            "external_references": [{"source_name": "mitre-attack", "external_id": "T1059"}],
            "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "execution"}],
            "modified": "2026-01-01T00:00:00Z",
        },
        {
            "type": "attack-pattern",
            "id": "attack-pattern--revoked",
            "name": "Deprecated Technique",
            "revoked": True,
            "external_references": [{"source_name": "mitre-attack", "external_id": "T1099"}],
        },
        {
            "type": "x-mitre-tactic",
            "id": "x-mitre-tactic--1",
            "name": "Execution",
            "x_mitre_shortname": "execution",
            "external_references": [{"source_name": "mitre-attack", "external_id": "TA0002"}],
        },
        {
            "type": "ioc",
            "ioc_type": "ipv4",
            "value": "203.0.113.50",
            "severity": "high",
            "confidence": 0.7,
            "expires_at_utc": future_exp,
            "attack_technique_ids": ["T1059"],
        },
        {
            "type": "ioc",
            "ioc_type": "domain",
            "value": "Malicious.EXAMPLE.test.",
            "severity": "medium",
            "expires_at_utc": past_exp,
        },
    ]
    return {
        "schema_version": PACKAGE_SCHEMA_VERSION,
        "package_id": "mitre-sample-v1",
        "source_name": "MITRE ATT&CK STIX + Local IOC Test Bundle",
        "source_url": "https://github.com/mitre-attack/attack-stix-data",
        "source_release": "test-synthetic-v1",
        "acquired_at_utc": "2026-12-28T09:00:00+00:00",
        "content_sha256": compute_canonical_objects_sha256(objects),
        "objects": objects,
    }


def test_ioc_canonicalization_and_rejection():
    assert canonicalize_ioc("ipv4", " 10.0.0.1 ") == "10.0.0.1"
    assert canonicalize_ioc("ipv6", "2001:0db8:0000:0000::1") == "2001:db8::1"
    assert canonicalize_ioc("domain", "Bad.Example.COM.") == "bad.example.com"
    assert canonicalize_ioc("sha256", "A" * 64) == "a" * 64

    for t, bad in (
        ("ipv4", "999.0.0.1"),
        ("domain", "not a domain"),
        ("sha256", "abcd1234"),
        ("url", "https://evil.example"),
    ):
        with pytest.raises(ThreatIntelError):
            canonicalize_ioc(t, bad)


def test_package_validation_integrity_and_path_traversal_rejection():
    pkg = _sample_package()
    validated = validate_threat_intel_package(pkg)
    assert validated.object_count == 5
    assert validated.revoked_count == 1

    tampered = dict(pkg)
    tampered["content_sha256"] = "0" * 64
    with pytest.raises(ThreatIntelError) as exc1:
        validate_threat_intel_package(tampered)
    assert exc1.value.code == "hash_mismatch"

    bad_id = dict(pkg)
    bad_id["package_id"] = "../escape"
    with pytest.raises(ThreatIntelError) as exc2:
        validate_threat_intel_package(bad_id)
    assert exc2.value.code == "invalid_package_id"


def test_threat_intel_apis_rbac_idempotent_import_and_tenant_enrichment(tmp_path: Path):
    engine, Session = _sqlite_session(tmp_path, "ti_api.db")
    with Session() as db:
        adm = User(username="adm", email="adm@ti.local", password_hash=hash_password("Admin1!123456"), role="admin")
        a1 = User(username="a1", email="a1@ti.local", password_hash=hash_password("Analyst1!12345"), role="analyst")
        a2 = User(username="a2", email="a2@ti.local", password_hash=hash_password("Analyst2!12345"), role="analyst")
        db.add_all([adm, a1, a2])
        db.flush()

        job = IngestionJob(
            uploaded_by=a1.id,
            original_filename_sanitized="ti.log",
            source_format="zeek_json",
            file_sha256="f" * 64,
            file_size_bytes=64,
            storage_uri=f"quarantine/{uuid.uuid4()}.bin",
            status="COMPLETED",
        )
        db.add(job)
        db.flush()
        fe = FlaggedEvent(
            ingestion_id=job.id,
            source_record_ref="line:1",
            ts_start_utc=datetime(2026, 7, 1, 10, 0, 0, tzinfo=UTC),
            src_ip="10.0.0.10",
            dst_ip="203.0.113.50",  # Matches non-expired IOC
            dst_port=443,
            protocol="tcp",
            feature_profile="cnes_v1_minimal",
            protocol_meta={"domain": "malicious.example.test"},  # Expired IOC
        )
        db.add(fe)
        db.flush()
        det = Detection(
            ingestion_id=job.id,
            event_id=fe.id,
            evidence_tier="ML_SUSPICIOUS_CLASSIFICATION",
            predicted_label="C2",
        )
        db.add(det)
        db.commit()
        det_id = det.id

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
        h_adm = _hdr("adm", "Admin1!123456")
        h_a1 = _hdr("a1", "Analyst1!12345")
        h_a2 = _hdr("a2", "Analyst2!12345")
        pkg = _sample_package()

        # Analyst cannot import threat intel packages
        assert c.post("/api/v1/threat-intel/packages/import", headers=h_a1, json=pkg).status_code == 403

        # Admin validates & imports idempotently
        v = c.post("/api/v1/threat-intel/packages/validate", headers=h_adm, json=pkg)
        assert v.status_code == 200 and v.json()["status"] == "VALIDATED"

        imp1 = c.post("/api/v1/threat-intel/packages/import", headers=h_adm, json=pkg)
        assert imp1.status_code == 201 and imp1.json()["inserted"] == 5 and imp1.json()["idempotent_replay"] is False
        imp2 = c.post("/api/v1/threat-intel/packages/import", headers=h_adm, json=pkg)
        assert imp2.status_code == 201 and imp2.json()["idempotent_replay"] is True

        # Revoked technique hidden by default, shown when include_revoked=true
        t_def = c.get("/api/v1/threat-intel/attack/techniques", headers=h_a1)
        assert t_def.status_code == 200 and t_def.json()["total"] == 1
        t_all = c.get("/api/v1/threat-intel/attack/techniques?include_revoked=true", headers=h_a1)
        assert t_all.json()["total"] == 2

        # Strict HTTP semantics: GET enrichment is read-only (0 matches persisted before POST)
        assert c.get(f"/api/v1/threat-intel/detections/{det_id}/enrichment", headers=h_a2).status_code == 403
        pre_get = c.get(f"/api/v1/threat-intel/detections/{det_id}/enrichment", headers=h_a1)
        assert pre_get.status_code == 200 and pre_get.json()["status"] == "NO_MATCH"
        assert c.get("/api/v1/threat-intel/matches", headers=h_a1).json()["items"] == []

        # POST /enrich performs idempotent, audited, context_only IOC matching
        assert c.post(f"/api/v1/threat-intel/detections/{det_id}/enrich", headers=h_a2).status_code == 403
        enr = c.post(f"/api/v1/threat-intel/detections/{det_id}/enrich", headers=h_a1)
        assert enr.status_code == 200
        assert enr.json()["status"] == "MATCHES_FOUND"
        assert enr.json()["match_count"] == 1
        assert enr.json()["new_matches_created"] == 1
        m0 = enr.json()["matches"][0]
        assert m0["corroboration_status"] == "context_only"
        assert m0["indicator_value"] == "203.0.113.50"
        assert "T1059" in m0["attack_technique_ids"]

        # Replay POST /enrich is strictly idempotent (0 new matches)
        enr_rep = c.post(f"/api/v1/threat-intel/detections/{det_id}/enrich", headers=h_a1)
        assert enr_rep.status_code == 200 and enr_rep.json()["new_matches_created"] == 0

        # Subsequent GET now reads persisted match
        post_get = c.get(f"/api/v1/threat-intel/detections/{det_id}/enrichment", headers=h_a1)
        assert post_get.status_code == 200 and post_get.json()["match_count"] == 1

        # Tenant-isolated matches list
        assert len(c.get("/api/v1/threat-intel/matches", headers=h_a1).json()["items"]) == 1
        assert c.get("/api/v1/threat-intel/matches", headers=h_a2).json()["items"] == []
    finally:
        engine.dispose()
        get_settings.cache_clear()
