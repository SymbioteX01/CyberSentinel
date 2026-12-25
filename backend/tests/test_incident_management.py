"""Tests for Issue C: Incident management, timeline, append-only notes, approval gate, and audit APIs."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker

import app.models  # noqa: F401
from app.core.config import get_settings
from app.core.db import Base, get_db
from app.core.security import hash_password
from app.main import create_app
from app.models.entities import IngestionJob, ResponseRecommendation, User


def _make_env(tmp_path: Path):
    db_file = tmp_path / "inc.db"
    engine = create_engine(
        f"sqlite:///{db_file}",
        connect_args={"check_same_thread": False, "timeout": 30},
        future=True,
    )

    @event.listens_for(engine, "connect")
    def _fk(conn, _rec):
        cur = conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(bind=engine)
    Session = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)

    with Session() as db:
        admin = User(
            username="admin_i",
            email="admin@inc.local",
            password_hash=hash_password("AdminPass!12345"),
            role="admin",
        )
        a1 = User(
            username="analyst1",
            email="a1@inc.local",
            password_hash=hash_password("Analyst1!12345"),
            role="analyst",
        )
        a2 = User(
            username="analyst2",
            email="a2@inc.local",
            password_hash=hash_password("Analyst2!12345"),
            role="analyst",
        )
        aud = User(
            username="auditor_i",
            email="aud@inc.local",
            password_hash=hash_password("AuditorPass!12345"),
            role="auditor",
        )
        db.add_all([admin, a1, a2, aud])
        db.flush()
        job = IngestionJob(
            uploaded_by=a1.id,
            original_filename_sanitized="evidence.pcap",
            source_format="pcap",
            file_sha256="f" * 64,
            file_size_bytes=128,
            storage_uri=f"quarantine/{uuid.uuid4()}.bin",
            status="COMPLETED",
        )
        db.add(job)
        db.commit()
        ids = {"admin": admin.id, "a1": a1.id, "a2": a2.id, "aud": aud.id, "job": job.id}

    get_settings.cache_clear()
    get_settings().cookie_secure = False
    app = create_app()

    def _override_db():
        with Session() as db:
            yield db

    app.dependency_overrides[get_db] = _override_db
    client = TestClient(app)

    def _hdr(u: str, p: str) -> dict[str, str]:
        res = client.post("/api/v1/auth/login", json={"username": u, "password": p})
        assert res.status_code == 200
        return {"Authorization": f"Bearer {res.json()['access_token']}"}

    return client, Session, engine, ids, _hdr


def test_incident_lifecycle_object_auth_and_reopen(tmp_path: Path):
    client, _S, engine, ids, _hdr = _make_env(tmp_path)
    try:
        h_admin = _hdr("admin_i", "AdminPass!12345")
        h_a1 = _hdr("analyst1", "Analyst1!12345")
        h_a2 = _hdr("analyst2", "Analyst2!12345")
        h_aud = _hdr("auditor_i", "AuditorPass!12345")

        # Auditor cannot create incident
        r_deny = client.post("/api/v1/incidents", headers=h_aud, json={"title": "Nope"})
        assert r_deny.status_code == 403

        # Analyst1 creates incident
        r_inc = client.post(
            "/api/v1/incidents",
            headers=h_a1,
            json={"title": "Suspicious outbound flow", "severity": "high"},
        )
        assert r_inc.status_code == 201
        inc_id = r_inc.json()["id"]
        assert r_inc.json()["status"] == "open"

        # Object-level auth: Analyst2 CANNOT access Analyst1's incident
        assert client.get(f"/api/v1/incidents/{inc_id}", headers=h_a2).status_code == 403
        assert client.get("/api/v1/incidents", headers=h_a2).json()["items"] == []
        # Auditor has read-only access
        assert client.get(f"/api/v1/incidents/{inc_id}", headers=h_aud).status_code == 200
        assert (
            client.patch(
                f"/api/v1/incidents/{inc_id}", headers=h_aud, json={"title": "Aud Edit"}
            ).status_code
            == 403
        )

        # Invalid transition rejected
        assert (
            client.post(
                f"/api/v1/incidents/{inc_id}/status",
                headers=h_a1,
                json={"status": "open"},
            ).status_code
            == 200
        )
        # Transition open -> investigating -> resolved -> closed (reason required)
        assert (
            client.post(
                f"/api/v1/incidents/{inc_id}/status",
                headers=h_a1,
                json={"status": "investigating"},
            ).status_code
            == 200
        )
        assert (
            client.post(
                f"/api/v1/incidents/{inc_id}/status",
                headers=h_a1,
                json={"status": "closed"},
            ).status_code
            == 400
        )
        assert (
            client.post(
                f"/api/v1/incidents/{inc_id}/status",
                headers=h_a1,
                json={"status": "closed", "reason": "Confirmed benign lab traffic"},
            ).status_code
            == 200
        )

        # Analyst cannot reopen closed incident; Admin CAN with reason
        assert (
            client.post(
                f"/api/v1/incidents/{inc_id}/status",
                headers=h_a1,
                json={"status": "open", "reason": "Reopen attempt"},
            ).status_code
            == 403
        )
        reopen = client.post(
            f"/api/v1/incidents/{inc_id}/status",
            headers=h_admin,
            json={"status": "open", "reason": "New corroborating evidence"},
        )
        assert reopen.status_code == 200 and reopen.json()["status"] == "open"

        # Assignment: analyst denied, admin allowed
        assert (
            client.post(
                f"/api/v1/incidents/{inc_id}/assign",
                headers=h_a1,
                json={"lead_analyst_id": str(ids["a2"])},
            ).status_code
            == 403
        )
        assert (
            client.post(
                f"/api/v1/incidents/{inc_id}/assign",
                headers=h_admin,
                json={"lead_analyst_id": str(ids["a2"]), "reason": "Shift handoff"},
            ).status_code
            == 200
        )
        assert client.get(f"/api/v1/incidents/{inc_id}", headers=h_a2).status_code == 200
    finally:
        engine.dispose()
        get_settings.cache_clear()


def test_evidence_notes_recommendations_approval_and_audit(tmp_path: Path):
    client, Session, engine, ids, _hdr = _make_env(tmp_path)
    try:
        h_admin = _hdr("admin_i", "AdminPass!12345")
        h_a1 = _hdr("analyst1", "Analyst1!12345")
        h_aud = _hdr("auditor_i", "AuditorPass!12345")

        inc_id = client.post(
            "/api/v1/incidents",
            headers=h_a1,
            json={"title": "Lab anomaly review", "severity": "medium"},
        ).json()["id"]

        # Link real ingestion job evidence; duplicate rejected 409; missing 404
        ev = client.post(
            f"/api/v1/incidents/{inc_id}/evidence",
            headers=h_a1,
            json={"ingestion_job_id": str(ids["job"]), "description": "Primary PCAP"},
        )
        assert ev.status_code == 201 and ev.json()["evidence_sha256"] == "f" * 64
        assert (
            client.post(
                f"/api/v1/incidents/{inc_id}/evidence",
                headers=h_a1,
                json={"ingestion_job_id": str(ids["job"])},
            ).status_code
            == 409
        )
        assert (
            client.post(
                f"/api/v1/incidents/{inc_id}/evidence",
                headers=h_a1,
                json={"ingestion_job_id": str(uuid.uuid4())},
            ).status_code
            == 404
        )

        # Append-only notes (no PUT/PATCH/DELETE endpoints exist)
        note = client.post(
            f"/api/v1/incidents/{inc_id}/notes",
            headers=h_a1,
            json={"note_markdown": "Reviewed conn.log; awaiting peer check."},
        )
        assert note.status_code == 201
        assert (
            client.delete(
                f"/api/v1/incidents/{inc_id}/notes/{note.json()['id']}", headers=h_admin
            ).status_code
            == 404
        )

        # Recommendation + human approval gate
        rec = client.post(
            f"/api/v1/incidents/{inc_id}/recommendations",
            headers=h_a1,
            json={
                "action_type": "host_isolation_advisory",
                "target_ref": "10.1.0.5",
                "rationale": "Multiple unexpected outbound handshakes observed",
            },
        )
        assert rec.status_code == 201
        rec_id = rec.json()["id"]

        # Analyst cannot approve
        assert (
            client.post(
                f"/api/v1/incidents/{inc_id}/recommendations/{rec_id}/decision",
                headers=h_a1,
                json={"decision": "approve", "comment": "Self-approve attempt"},
            ).status_code
            == 403
        )
        # Admin approves once; duplicate approval rejected 409
        app_res = client.post(
            f"/api/v1/incidents/{inc_id}/recommendations/{rec_id}/decision",
            headers=h_admin,
            json={"decision": "approve", "comment": "Advisory approved for netops review"},
        )
        assert app_res.status_code == 200 and app_res.json()["status"] == "approved"
        assert (
            client.post(
                f"/api/v1/incidents/{inc_id}/recommendations/{rec_id}/decision",
                headers=h_admin,
                json={"decision": "approve", "comment": "Duplicate"},
            ).status_code
            == 409
        )

        # Expired recommendation cannot be approved
        exp_rec = client.post(
            f"/api/v1/incidents/{inc_id}/recommendations",
            headers=h_a1,
            json={
                "action_type": "review_connections",
                "target_ref": "10.1.0.9",
                "rationale": "Verify destination host",
            },
        ).json()["id"]
        with Session() as db:
            row = db.get(ResponseRecommendation, uuid.UUID(exp_rec))
            assert row is not None
            row.expires_at = datetime.now(UTC) - timedelta(hours=1)
            db.commit()
        assert (
            client.post(
                f"/api/v1/incidents/{inc_id}/recommendations/{exp_rec}/decision",
                headers=h_admin,
                json={"decision": "approve", "comment": "Too late"},
            ).status_code
            == 409
        )

        # Timeline contains real persisted events
        tl = client.get(f"/api/v1/incidents/{inc_id}/timeline", headers=h_aud)
        assert tl.status_code == 200
        types = {e["type"] for e in tl.json()["events"]}
        assert {"incident_created", "evidence_linked", "note_added", "recommendation_created"} <= types

        # Read-only audit APIs: analyst denied, auditor/admin allowed, chain intact
        assert client.get(f"/api/v1/incidents/{inc_id}/audit", headers=h_a1).status_code == 403
        aud = client.get(f"/api/v1/incidents/{inc_id}/audit", headers=h_aud)
        assert aud.status_code == 200 and aud.json()["chain_valid"] is True
        assert len(aud.json()["items"]) >= 4
        ver = client.get("/api/v1/audit-logs/verify", headers=h_admin)
        assert ver.status_code == 200 and ver.json()["chain_valid"] is True
    finally:
        engine.dispose()
        get_settings.cache_clear()
