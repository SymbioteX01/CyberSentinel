"""Comprehensive tests for D3.5 Temporal Intelligence Foundation."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from pathlib import Path

import pytest
from cybersentinel_core import (
    EntityScope,
    TemporalIdentityError,
    build_entity_identity,
    floor_window_start,
    validate_entity_ip,
)
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker

import app.models  # noqa: F401
from app.core.config import get_settings
from app.core.db import Base, get_db
from app.core.security import hash_password
from app.main import create_app
from app.models.entities import Detection, FlaggedEvent, IngestionJob, User
from app.services.temporal_windows import (
    WindowEventInput,
    build_window_states_from_ingestion,
    upsert_window_states_for_events,
)
from app.services.timestamps import TimestampError, parse_event_timestamp


def test_timestamp_parsing_epoch_iso_and_cicids2017():
    # Epoch seconds with sub-second precision
    t_s = parse_event_timestamp(1700000000.123456)
    assert t_s.utc.microsecond == 123456
    assert t_s.had_timezone is True

    # Epoch milliseconds (auto-detected & explicit)
    t_ms = parse_event_timestamp(1700000000123)
    assert t_ms.utc.microsecond == 123000
    assert int(t_ms.utc.timestamp()) == 1700000000

    # ISO-8601 Z and offset
    t_z = parse_event_timestamp("2026-05-01T12:30:45.654321Z")
    assert t_z.iso_utc == "2026-05-01T12:30:45.654321+00:00"
    t_off = parse_event_timestamp("2026-05-01T08:30:45-04:00")
    assert t_off.utc.hour == 12

    # CICIDS2017 slash formats (explicit dayfirst=True + source_tz)
    t_cic1 = parse_event_timestamp(
        "03/07/2017 08:55", dayfirst=True, source_tz="America/Moncton"
    )
    assert t_cic1.utc.year == 2017 and t_cic1.utc.month == 7 and t_cic1.utc.day == 3
    assert t_cic1.utc.hour == 11 and t_cic1.utc.minute == 55  # ADT = UTC-3 in July

    t_cic2 = parse_event_timestamp(
        "3/7/2017 1:05:09 PM", dayfirst=True, source_tz="UTC"
    )
    assert t_cic2.utc == datetime(2017, 7, 3, 13, 5, 9, tzinfo=UTC)

    # Ambiguous slash date without dayfirst -> MUST fail explicitly
    with pytest.raises(TimestampError) as exc1:
        parse_event_timestamp("03/07/2017 08:55", source_tz="UTC")
    assert exc1.value.code == "ambiguous_date"

    # Naive slash date without source_tz -> MUST fail explicitly
    with pytest.raises(TimestampError) as exc2:
        parse_event_timestamp("20/07/2017 08:55")
    assert exc2.value.code == "missing_source_tz"

    # Missing, sentinel, and naive ISO -> never substitute wall-clock time
    for bad in (None, "", "-", "null", "not-a-timestamp", "2026-05-01T12:00:00"):
        with pytest.raises(TimestampError):
            parse_event_timestamp(bad)


def test_temporal_identity_tenant_isolation_and_sentinels():
    u1, u2 = uuid.uuid4(), uuid.uuid4()
    k1, ip1, _ = build_entity_identity(
        owner_id=u1, scope=EntityScope.SRC_HOST, src_ip="10.0.0.5"
    )
    k2, _ip2, _ = build_entity_identity(
        owner_id=u2, scope=EntityScope.SRC_HOST, src_ip="10.0.0.5"
    )
    assert ip1 == "10.0.0.5"
    assert k1 != k2  # Strict tenant isolation!

    for sentinel in (None, "", "-", "unknown", "0.0.0.0", "::", "invalid-ip"):
        with pytest.raises(TemporalIdentityError):
            validate_entity_ip(sentinel)

    ts = datetime(2026, 5, 1, 12, 7, 42, tzinfo=UTC)
    assert floor_window_start(ts, 60) == datetime(2026, 5, 1, 12, 7, 0, tzinfo=UTC)
    assert floor_window_start(ts, 300) == datetime(2026, 5, 1, 12, 5, 0, tzinfo=UTC)
    assert floor_window_start(ts, 900) == datetime(2026, 5, 1, 12, 0, 0, tzinfo=UTC)
    assert floor_window_start(ts, 3600) == datetime(2026, 5, 1, 12, 0, 0, tzinfo=UTC)


def test_entity_window_states_idempotent_out_of_order_and_missingness(tmp_path: Path):
    engine = create_engine(f"sqlite:///{tmp_path / 'win.db'}", future=True)

    @event.listens_for(engine, "connect")
    def _fk(conn, _rec):
        cur = conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, expire_on_commit=False)

    with Session() as db:
        u = User(username="u1", email="u1@d35.local", password_hash="x", role="analyst")
        db.add(u)
        db.flush()
        job = IngestionJob(
            uploaded_by=u.id,
            original_filename_sanitized="t.log",
            source_format="zeek_json",
            file_sha256="1" * 64,
            file_size_bytes=50,
            storage_uri=f"quarantine/{uuid.uuid4()}.bin",
            status="COMPLETED",
        )
        db.add(job)
        db.commit()

        t_late = datetime(2026, 5, 1, 12, 0, 50, tzinfo=UTC)
        t_early = datetime(2026, 5, 1, 12, 0, 10, tzinfo=UTC)
        events = [
            # Arrives out-of-order (late first, early second)
            WindowEventInput(
                event_id="ev-2",
                event_time_utc=t_late,
                src_ip="10.1.0.5",
                dst_ip="10.1.0.9",
                dst_port=443,
                protocol="tcp",
                fwd_bytes=200,
                bwd_bytes=None,  # Missing -> tracked explicitly, NOT zero-filled!
                detection_count=3,  # 3 ML detections on 1 network event
                is_anomaly=True,
            ),
            WindowEventInput(
                event_id="ev-1",
                event_time_utc=t_early,
                src_ip="10.1.0.5",
                dst_ip="10.1.0.10",
                dst_port=80,
                protocol="tcp",
                fwd_bytes=100,
                bwd_bytes=50,
                detection_count=0,
            ),
            # Sentinel IP skipped cleanly
            WindowEventInput(
                event_id="ev-bad",
                event_time_utc=t_early,
                src_ip="0.0.0.0",
                dst_ip="-",
                dst_port=None,
                protocol="tcp",
            ),
        ]

        r1 = upsert_window_states_for_events(
            db, ingestion_id=job.id, owner_id=u.id, events=events, windows_seconds=(60,)
        )
        assert r1.events_aggregated == 2
        assert r1.events_skipped_invalid_identity == 1

        # Replaying identical batch (retry) MUST be strictly idempotent!
        r2 = upsert_window_states_for_events(
            db, ingestion_id=job.id, owner_id=u.id, events=events, windows_seconds=(60,)
        )
        assert r2.events_aggregated == 0
        assert r2.events_skipped_duplicate == 2

        # Verify distinct flow count vs detection_count + out-of-order min/max timestamps
        from sqlalchemy import select

        from app.models.entities import EntityWindowState

        src_win = db.execute(
            select(EntityWindowState).where(
                EntityWindowState.ingestion_id == job.id,
                EntityWindowState.entity_scope == "src_host",
            )
        ).scalar_one()
        assert src_win.flow_count == 2
        assert src_win.distinct_event_count == 2
        assert src_win.detection_count == 3  # NOT inflated into flow_count!
        assert src_win.unique_dst_ips == 2
        assert src_win.unique_dst_ports == 2
        assert src_win.bytes_out == 300
        assert src_win.state_vector["missing_fields_count"]["bwd_bytes"] == 1
        assert src_win.first_event_at_utc.replace(tzinfo=UTC) == t_early
        assert src_win.last_event_at_utc.replace(tzinfo=UTC) == t_late

        # Verify FlaggedEvent -> window computation path separates detections from flows
        fe = FlaggedEvent(
            ingestion_id=job.id,
            source_record_ref="line:1",
            ts_start_utc=datetime(2026, 5, 1, 13, 0, 5, tzinfo=UTC),
            src_ip="10.2.0.1",
            dst_ip="10.2.0.2",
            dst_port=22,
            protocol="tcp",
            feature_profile="cnes_v1_minimal",
            feature_summary={"fwd_bytes": 120, "conn_state_group": "reset_or_rejected"},
        )
        db.add(fe)
        db.flush()
        db.add(
            Detection(
                event_id=fe.id,
                evidence_tier="ANOMALY_REQUIRES_INVESTIGATION",
                predicted_label="anomaly",
            )
        )
        db.add(
            Detection(
                event_id=fe.id,
                evidence_tier="ML_SUSPICIOUS_CLASSIFICATION",
                predicted_label="brute_force",
            )
        )
        db.commit()
        r3 = build_window_states_from_ingestion(db, ingestion_id=job.id, owner_id=u.id)
        assert r3.events_aggregated == 1
    engine.dispose()


def test_temporal_annotations_api_rbac_and_revision_history(tmp_path: Path):
    engine = create_engine(
        f"sqlite:///{tmp_path / 'ann.db'}",
        connect_args={"check_same_thread": False},
        future=True,
    )
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, expire_on_commit=False)

    with Session() as db:
        db.add_all(
            [
                User(
                    username="a1",
                    email="a1@ann.local",
                    password_hash=hash_password("Analyst1!12345"),
                    role="analyst",
                ),
                User(
                    username="a2",
                    email="a2@ann.local",
                    password_hash=hash_password("Analyst2!12345"),
                    role="analyst",
                ),
                User(
                    username="aud",
                    email="aud@ann.local",
                    password_hash=hash_password("AuditorPass!12345"),
                    role="auditor",
                ),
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
        h_a1 = _hdr("a1", "Analyst1!12345")
        h_a2 = _hdr("a2", "Analyst2!12345")
        h_aud = _hdr("aud", "AuditorPass!12345")

        # Auditor cannot create annotations
        r_aud = c.post(
            "/api/v1/temporal/annotations",
            headers=h_aud,
            json={
                "entity_ip": "10.0.0.8",
                "label": "unknown_insufficient_evidence",
                "event_time_utc": "2026-05-01T12:00:00Z",
                "observation_cutoff_utc": "2026-05-01T12:05:00Z",
                "outcome_horizon_minutes": 30,
                "rationale": "Auditor write should fail",
            },
        )
        assert r_aud.status_code == 403

        # Sentinel IP rejected
        r_bad = c.post(
            "/api/v1/temporal/annotations",
            headers=h_a1,
            json={
                "entity_ip": "0.0.0.0",
                "label": "observed_escalation",
                "event_time_utc": "2026-05-01T12:00:00Z",
                "observation_cutoff_utc": "2026-05-01T12:05:00Z",
                "outcome_horizon_minutes": 30,
                "rationale": "Sentinel IP must be rejected",
            },
        )
        assert r_bad.status_code == 400

        # Valid human-adjudicated annotation
        r_ok = c.post(
            "/api/v1/temporal/annotations",
            headers=h_a1,
            json={
                "entity_ip": "10.1.0.5",
                "label": "unknown_insufficient_evidence",
                "event_time_utc": "2026-05-01T12:00:00Z",
                "observation_cutoff_utc": "2026-05-01T12:05:00Z",
                "outcome_horizon_minutes": 30,
                "rationale": "Initial triage awaiting firewall logs",
            },
        )
        assert r_ok.status_code == 201
        ann_id = r_ok.json()["id"]
        assert r_ok.json()["revision_number"] == 1

        # Tenant isolation: a2 cannot see or revise a1's annotation
        assert c.get("/api/v1/temporal/annotations", headers=h_a2).json()["items"] == []
        assert (
            c.patch(
                f"/api/v1/temporal/annotations/{ann_id}",
                headers=h_a2,
                json={"label": "observed_escalation", "rationale": "Cross-tenant denied"},
            ).status_code
            == 403
        )

        # Revise annotation -> preserves immutable revision history
        rev = c.patch(
            f"/api/v1/temporal/annotations/{ann_id}",
            headers=h_a1,
            json={
                "label": "observed_escalation",
                "rationale": "Corroborated by subsequent lateral movement logs",
            },
        )
        assert rev.status_code == 200 and rev.json()["revision_number"] == 2
        hist = c.get(f"/api/v1/temporal/annotations/{ann_id}/revisions", headers=h_aud)
        assert hist.status_code == 200
        revs = hist.json()["revisions"]
        assert len(revs) == 2
        assert revs[0]["new_label"] == "unknown_insufficient_evidence"
        assert revs[1]["previous_label"] == "unknown_insufficient_evidence"
        assert revs[1]["new_label"] == "observed_escalation"
    finally:
        engine.dispose()
        get_settings.cache_clear()
