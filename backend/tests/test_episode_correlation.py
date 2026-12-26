"""Unit, security, RBAC, rollback, lifecycle, and API tests for D3 Episode Correlation."""

from __future__ import annotations

import tracemalloc
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from time import perf_counter

import pytest
from cybersentinel_core import EpisodeStatus, EvidenceTier, FeatureProfile
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import sessionmaker

import app.models  # noqa: F401
from app.core.config import get_settings
from app.core.db import Base, create_db_engine, get_db
from app.core.security import hash_password
from app.main import create_app
from app.ml.correlation import (
    CorrelationConfig,
    CorrelationError,
    correlate_detections,
    promote_episode_to_incident,
)
from app.models.entities import (
    Detection,
    Episode,
    EpisodeDetection,
    FlaggedEvent,
    Incident,
    IncidentEvidenceLink,
    IngestionJob,
    User,
)
from app.services.audit import verify_audit_chain


def _setup_app_and_users(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    data_dir = tmp_path / "data"
    models_dir = tmp_path / "models"
    data_dir.mkdir(parents=True, exist_ok=True)
    models_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("CS_ENV", "testing")
    monkeypatch.setenv("CS_JWT_SECRET_KEY", "d3-episode-corr-test-secret-minimum-32chars!")
    monkeypatch.setenv("CS_DATA_DIR", str(data_dir))
    monkeypatch.setenv("CS_MODELS_DIR", str(models_dir))
    get_settings.cache_clear()

    db_file = tmp_path / "test_d3_correlation.db"
    engine = create_db_engine(f"sqlite:///{db_file}")
    Base.metadata.create_all(bind=engine)
    Session = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)

    with Session() as db:
        admin = User(
            username="admin_corr",
            email="admin_corr@cybersentinel.local",
            password_hash=hash_password("AdminCorr!12345"),
            role="admin",
        )
        analyst1 = User(
            username="analyst1_corr",
            email="analyst1_corr@cybersentinel.local",
            password_hash=hash_password("Analyst1Corr!12"),
            role="analyst",
        )
        analyst2 = User(
            username="analyst2_corr",
            email="analyst2_corr@cybersentinel.local",
            password_hash=hash_password("Analyst2Corr!12"),
            role="analyst",
        )
        auditor = User(
            username="auditor_corr",
            email="auditor_corr@cybersentinel.local",
            password_hash=hash_password("AuditorCorr!123"),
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
    return app, engine, Session, users


def _login_headers(client: TestClient, username: str, password: str) -> dict[str, str]:
    resp = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def _seed_job(db, *, owner_id: uuid.UUID, name: str = "corr.pcap") -> IngestionJob:
    job = IngestionJob(
        id=uuid.uuid4(),
        uploaded_by=owner_id,
        original_filename_sanitized=name,
        source_format="zeek_json",
        extractor_tool="zeek",
        file_sha256=uuid.uuid4().hex * 2,
        file_size_bytes=1024,
        storage_uri=f"quarantine/{uuid.uuid4()}.bin",
        parquet_uri=f"parquet/{uuid.uuid4()}.parquet",
        parquet_sha256=uuid.uuid4().hex * 2,
        feature_profile=FeatureProfile.MINIMAL.value,
        status="COMPLETED",
        total_records=10,
        parsed_records=10,
        malformed_records=0,
        completed_at=datetime.now(UTC),
    )
    db.add(job)
    db.flush()
    return job


def _seed_event(
    db,
    *,
    job_id: uuid.UUID,
    ts: datetime,
    src_ip: str = "10.0.1.50",
    dst_ip: str = "192.168.10.20",
    dst_port: int | None = 443,
    protocol: str = "tcp",
    src_ip_present: bool = True,
    dst_ip_present: bool = True,
) -> FlaggedEvent:
    fe = FlaggedEvent(
        id=uuid.uuid4(),
        ingestion_id=job_id,
        source_record_ref=f"zeek:{uuid.uuid4().hex[:12]}",
        ts_start_utc=ts,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=50001,
        dst_port=dst_port,
        protocol=protocol,
        direction="bidirectional",
        is_unidirectional=False,
        feature_profile=FeatureProfile.MINIMAL.value,
        missing_features=[],
        feature_summary={"duration_ms": 12.0},
        protocol_meta={"src_ip_present": src_ip_present, "dst_ip_present": dst_ip_present},
    )
    db.add(fe)
    db.flush()
    return fe


def _seed_detection(
    db,
    *,
    job_id: uuid.UUID,
    event_id: uuid.UUID,
    evidence_tier: str = EvidenceTier.ML_SUSPICIOUS_CLASSIFICATION.value,
    predicted_label: str = "DOS_DDOS",
    confidence: float | None = 0.85,
    anomaly_score: float | None = None,
    rule_id: str | None = None,
    processing_status: str = "completed",
) -> Detection:
    det = Detection(
        id=uuid.uuid4(),
        ingestion_id=job_id,
        event_id=event_id,
        model_id=None,
        model_version="v1",
        feature_profile=FeatureProfile.MINIMAL.value,
        rule_id=rule_id,
        evidence_tier=evidence_tier,
        predicted_label=predicted_label,
        raw_score=confidence,
        calibrated_confidence=confidence,
        anomaly_score=anomaly_score,
        is_ood=evidence_tier == EvidenceTier.OUT_OF_DISTRIBUTION.value,
        processing_status=processing_status,
        provenance_json={"source": "unit_test"},
    )
    db.add(det)
    db.flush()
    return det


def test_same_event_duplicate_detection_deduplication(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """Two detections (e.g., classifier + anomaly/rule) on one FlaggedEvent deduplicate cleanly."""
    _app, _engine, Session, users = _setup_app_and_users(tmp_path, monkeypatch)
    analyst1 = users["analyst1"]
    t0 = datetime(2026, 5, 1, 10, 0, 0, tzinfo=UTC)

    with Session() as db:
        job = _seed_job(db, owner_id=analyst1.id)
        fe = _seed_event(db, job_id=job.id, ts=t0)
        d1 = _seed_detection(db, job_id=job.id, event_id=fe.id, confidence=0.81)
        d2 = _seed_detection(db, job_id=job.id, event_id=fe.id, confidence=0.92)
        db.commit()

        summary = correlate_detections(
            db, actor_user_id=analyst1.id, actor_role=analyst1.role
        )
        assert summary.detections_scanned == 2
        assert summary.detections_correlated == 2
        assert summary.episodes_created == 1
        assert summary.episodes_updated == 1
        assert summary.duplicate_events_deduplicated == 1

        ep = db.execute(select(Episode)).scalar_one()
        assert ep.detection_count == 2
        assert ep.flow_count == 1
        assert ep.duplicate_event_count == 1
        assert ep.max_confidence == pytest.approx(0.92)
        assert ep.status == EpisodeStatus.ACTIVE.value

        links = db.execute(
            select(EpisodeDetection).order_by(EpisodeDetection.linked_at.asc())
        ).scalars().all()
        assert len(links) == 2
        assert {l.detection_id for l in links} == {d1.id, d2.id}
        dup_flags = sorted(l.is_duplicate_event for l in links)
        assert dup_flags == [False, True]

        # Re-running correlation does NOT create duplicates or reprocess correlated detections
        summary2 = correlate_detections(
            db, actor_user_id=analyst1.id, actor_role=analyst1.role
        )
        assert summary2.detections_scanned == 0
        assert summary2.detections_correlated == 0


def test_false_merge_prevention_ip_only_protocol_port_and_missing_ip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """Verify sharing src_ip alone NEVER merges detections when dst_ip, dst_port, protocol, category, or missing-IP differs."""
    _app, _engine, Session, users = _setup_app_and_users(tmp_path, monkeypatch)
    analyst1 = users["analyst1"]
    t0 = datetime(2026, 5, 1, 11, 0, 0, tzinfo=UTC)

    with Session() as db:
        job = _seed_job(db, owner_id=analyst1.id)
        # 1) Baseline TCP 10.0.0.5 -> 172.16.0.10:443 ML DOS_DDOS
        fe_base = _seed_event(
            db, job_id=job.id, ts=t0, src_ip="10.0.0.5", dst_ip="172.16.0.10", dst_port=443, protocol="tcp"
        )
        _seed_detection(db, job_id=job.id, event_id=fe_base.id)

        # 2) Same src_ip, different dst_ip
        fe_dst = _seed_event(
            db, job_id=job.id, ts=t0 + timedelta(seconds=5), src_ip="10.0.0.5", dst_ip="172.16.0.11", dst_port=443, protocol="tcp"
        )
        _seed_detection(db, job_id=job.id, event_id=fe_dst.id)

        # 3) Same src_ip/dst_ip, protocol mismatch (udp vs tcp)
        fe_proto = _seed_event(
            db, job_id=job.id, ts=t0 + timedelta(seconds=10), src_ip="10.0.0.5", dst_ip="172.16.0.10", dst_port=443, protocol="udp"
        )
        _seed_detection(db, job_id=job.id, event_id=fe_proto.id)

        # 4) Same src_ip/dst_ip/tcp, different dst_port (80 vs 443) when match_dst_port=True
        fe_port = _seed_event(
            db, job_id=job.id, ts=t0 + timedelta(seconds=15), src_ip="10.0.0.5", dst_ip="172.16.0.10", dst_port=80, protocol="tcp"
        )
        _seed_detection(db, job_id=job.id, event_id=fe_port.id)

        # 5) Same 5-tuple, different evidence_tier / attack category
        fe_cat = _seed_event(
            db, job_id=job.id, ts=t0 + timedelta(seconds=20), src_ip="10.0.0.5", dst_ip="172.16.0.10", dst_port=443, protocol="tcp"
        )
        _seed_detection(
            db,
            job_id=job.id,
            event_id=fe_cat.id,
            evidence_tier=EvidenceTier.ANOMALY_REQUIRES_INVESTIGATION.value,
            predicted_label="ANOMALY_BEHAVIOR",
            confidence=None,
            anomaly_score=0.91,
        )

        # 6 & 7) Two rows with missing src_ip sentinel 0.0.0.0 must NEVER merge together
        fe_miss1 = _seed_event(
            db,
            job_id=job.id,
            ts=t0 + timedelta(seconds=25),
            src_ip="0.0.0.0",
            dst_ip="172.16.0.10",
            dst_port=443,
            protocol="tcp",
            src_ip_present=False,
        )
        fe_miss2 = _seed_event(
            db,
            job_id=job.id,
            ts=t0 + timedelta(seconds=26),
            src_ip="0.0.0.0",
            dst_ip="172.16.0.10",
            dst_port=443,
            protocol="tcp",
            src_ip_present=False,
        )
        _seed_detection(db, job_id=job.id, event_id=fe_miss1.id)
        _seed_detection(db, job_id=job.id, event_id=fe_miss2.id)
        db.commit()

        summary = correlate_detections(
            db,
            actor_user_id=analyst1.id,
            actor_role=analyst1.role,
            config=CorrelationConfig(match_dst_port=True),
        )
        assert summary.detections_correlated == 7
        assert summary.episodes_created == 7
        assert db.execute(select(func.count(Episode.id))).scalar_one() == 7


def test_time_window_gap_boundary_and_false_split_prevention(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """Detections within window_seconds and max_gap_seconds merge (no false split); exceeding either splits."""
    _app, _engine, Session, users = _setup_app_and_users(tmp_path, monkeypatch)
    analyst1 = users["analyst1"]
    t0 = datetime(2026, 5, 1, 12, 0, 0, tzinfo=UTC)

    with Session() as db:
        job = _seed_job(db, owner_id=analyst1.id)
        # Same tuple burst: t0, t0+60s (merge), t0+120s (merge), t0+500s (exceeds max_gap=300 -> new ep),
        # t0+550s (merges into ep2), t0+1200s (within gap of 550? No, gap=650 > 300; even if <=300, span would exceed window)
        timestamps = [
            t0,
            t0 + timedelta(seconds=60),
            t0 + timedelta(seconds=120),
            t0 + timedelta(seconds=500),  # gap=380s > max_gap=300 -> split
            t0 + timedelta(seconds=560),  # gap=60s <= 300, span=60s <= 600 -> merge ep2
            t0 + timedelta(seconds=1180), # exceeds window even with intermediate
        ]
        # Make an intermediate at t0+850s to strictly isolate window_seconds test (span=1180-500=680 > window=600)
        timestamps.insert(5, t0 + timedelta(seconds=850))  # gap from 560 is 290 <= 300, span=350 <= 600 -> merge ep2!
        # Next at t0+1140s: gap from 850 is 290 <= 300, BUT span from 500 is 640 > window=600 -> split ep3!
        timestamps[-1] = t0 + timedelta(seconds=1140)

        for ts in timestamps:
            fe = _seed_event(db, job_id=job.id, ts=ts)
            _seed_detection(db, job_id=job.id, event_id=fe.id, confidence=0.78)
        db.commit()

        summary = correlate_detections(
            db,
            actor_user_id=analyst1.id,
            actor_role=analyst1.role,
            config=CorrelationConfig(window_seconds=600, max_gap_seconds=300),
        )
        assert summary.detections_correlated == 7
        assert summary.episodes_created == 3
        eps = db.execute(select(Episode).order_by(Episode.window_start_utc.asc())).scalars().all()
        assert [ep.flow_count for ep in eps] == [3, 3, 1]
        assert eps[0].correlation_strength > eps[2].correlation_strength
        assert "previous_episode_window_or_gap_exceeded" in eps[1].correlation_summary_json["seed_reason"]
        assert "previous_episode_window_or_gap_exceeded" in eps[2].correlation_summary_json["seed_reason"]


def test_cross_tenant_isolation_and_rbac_api_access(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """Analyst1 and Analyst2 detections never merge even for identical network tuples; RBAC enforced on APIs."""
    app, _engine, Session, users = _setup_app_and_users(tmp_path, monkeypatch)
    analyst1, analyst2 = users["analyst1"], users["analyst2"]
    t0 = datetime(2026, 5, 1, 13, 0, 0, tzinfo=UTC)

    with Session() as db:
        job1 = _seed_job(db, owner_id=analyst1.id, name="a1.pcap")
        job2 = _seed_job(db, owner_id=analyst2.id, name="a2.pcap")
        fe1 = _seed_event(db, job_id=job1.id, ts=t0)
        fe2 = _seed_event(db, job_id=job2.id, ts=t0 + timedelta(seconds=1))
        _seed_detection(db, job_id=job1.id, event_id=fe1.id)
        _seed_detection(db, job_id=job2.id, event_id=fe2.id)
        db.commit()

    client = TestClient(app)
    h_a1 = _login_headers(client, "analyst1_corr", "Analyst1Corr!12")
    h_a2 = _login_headers(client, "analyst2_corr", "Analyst2Corr!12")
    h_aud = _login_headers(client, "auditor_corr", "AuditorCorr!123")
    h_adm = _login_headers(client, "admin_corr", "AdminCorr!12345")

    # Analyst1 cannot trigger correlation on Analyst2's job_id
    r_forbid = client.post("/api/v1/episodes/correlate", json={"job_id": str(job2.id)}, headers=h_a1)
    assert r_forbid.status_code == 403

    # Admin correlates across all detections -> MUST create 2 tenant-isolated episodes, never 1!
    r_run = client.post("/api/v1/episodes/correlate", json={}, headers=h_adm)
    assert r_run.status_code == 200
    assert r_run.json()["episodes_created"] == 2

    # Analyst1 only sees 1 episode; Auditor and Admin see both
    assert len(client.get("/api/v1/episodes", headers=h_a1).json()["items"]) == 1
    assert len(client.get("/api/v1/episodes", headers=h_a2).json()["items"]) == 1
    assert len(client.get("/api/v1/episodes", headers=h_aud).json()["items"]) == 2

    ep_a2_id = client.get("/api/v1/episodes", headers=h_a2).json()["items"][0]["id"]
    assert client.get(f"/api/v1/episodes/{ep_a2_id}", headers=h_a1).status_code == 403
    assert client.get(f"/api/v1/episodes/{ep_a2_id}/detections", headers=h_a1).status_code == 403
    assert client.get(f"/api/v1/episodes/{ep_a2_id}/timeline", headers=h_a1).status_code == 403
    assert client.post(
        f"/api/v1/episodes/{ep_a2_id}/status", json={"status": "closed"}, headers=h_a1
    ).status_code == 403
    assert client.post(
        f"/api/v1/episodes/{ep_a2_id}/promote-incident", json={}, headers=h_a1
    ).status_code == 403

    # Auditor read-only enforcement
    assert client.post("/api/v1/episodes/correlate", json={}, headers=h_aud).status_code == 403
    assert client.post(
        f"/api/v1/episodes/{ep_a2_id}/promote-incident", json={}, headers=h_aud
    ).status_code == 403


def test_episode_lifecycle_reopen_closure_and_incident_promotion_idempotency(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """Verify quiescent auto-reopen, closed non-auto-merge, admin-only reopen, and idempotent promotion."""
    app, _engine, Session, users = _setup_app_and_users(tmp_path, monkeypatch)
    analyst1 = users["analyst1"]
    t0 = datetime(2026, 5, 1, 14, 0, 0, tzinfo=UTC)

    with Session() as db:
        job = _seed_job(db, owner_id=analyst1.id)
        fe1 = _seed_event(db, job_id=job.id, ts=t0)
        _seed_detection(
            db,
            job_id=job.id,
            event_id=fe1.id,
            evidence_tier=EvidenceTier.CONFIRMED_RULE_MATCH.value,
            predicted_label="SURICATA_ET",
            confidence=0.95,
            rule_id="ET-9001",
        )
        db.commit()

    client = TestClient(app)
    h_a1 = _login_headers(client, "analyst1_corr", "Analyst1Corr!12")
    h_adm = _login_headers(client, "admin_corr", "AdminCorr!12345")

    r_cor1 = client.post("/api/v1/episodes/correlate", json={}, headers=h_a1)
    assert r_cor1.status_code == 200
    ep_id = r_cor1.json()["episode_ids"][0]

    # Mark open -> quiescent
    r_q = client.post(
        f"/api/v1/episodes/{ep_id}/status",
        json={"status": "quiescent", "reason": "No activity for 5m"},
        headers=h_a1,
    )
    assert r_q.status_code == 200
    assert r_q.json()["status"] == "quiescent"

    # New correlated detection arrives within window -> quiescent auto-reopens to active!
    with Session() as db:
        fe2 = _seed_event(db, job_id=job.id, ts=t0 + timedelta(seconds=60))
        _seed_detection(
            db,
            job_id=job.id,
            event_id=fe2.id,
            evidence_tier=EvidenceTier.CONFIRMED_RULE_MATCH.value,
            predicted_label="SURICATA_ET",
            confidence=0.97,
            rule_id="ET-9001",
        )
        db.commit()

    r_cor2 = client.post("/api/v1/episodes/correlate", json={}, headers=h_a1)
    assert r_cor2.status_code == 200
    assert r_cor2.json()["episodes_reopened"] == 1
    ep_reopened = client.get(f"/api/v1/episodes/{ep_id}", headers=h_a1).json()
    assert ep_reopened["status"] == "active"
    assert ep_reopened["reopen_count"] == 1
    assert ep_reopened["incident_confirmed"] is False

    # Close episode; new detection after closure must seed a NEW episode rather than mutating closed one
    r_close = client.post(
        f"/api/v1/episodes/{ep_id}/status",
        json={"status": "closed", "reason": "Handled"},
        headers=h_a1,
    )
    assert r_close.status_code == 200
    assert r_close.json()["closed_at"] is not None

    with Session() as db:
        fe3 = _seed_event(db, job_id=job.id, ts=t0 + timedelta(seconds=120))
        _seed_detection(
            db,
            job_id=job.id,
            event_id=fe3.id,
            evidence_tier=EvidenceTier.CONFIRMED_RULE_MATCH.value,
            predicted_label="SURICATA_ET",
            confidence=0.98,
            rule_id="ET-9001",
        )
        db.commit()

    r_cor3 = client.post("/api/v1/episodes/correlate", json={}, headers=h_a1)
    assert r_cor3.status_code == 200
    assert r_cor3.json()["episodes_created"] == 1
    assert len(client.get("/api/v1/episodes", headers=h_a1).json()["items"]) == 2

    # Analyst cannot manually reopen closed episode; Admin requires non-empty reason
    assert (
        client.post(
            f"/api/v1/episodes/{ep_id}/status",
            json={"status": "open", "reason": "please reopen"},
            headers=h_a1,
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"/api/v1/episodes/{ep_id}/status", json={"status": "open", "reason": ""}, headers=h_adm
        ).status_code
        == 400
    )
    r_adm_reopen = client.post(
        f"/api/v1/episodes/{ep_id}/status",
        json={"status": "open", "reason": "New SOC evidence requires review"},
        headers=h_adm,
    )
    assert r_adm_reopen.status_code == 200
    assert r_adm_reopen.json()["status"] == "open"
    assert r_adm_reopen.json()["reopen_count"] == 2

    # Promote episode -> Incident twice -> strictly idempotent
    r_p1 = client.post(f"/api/v1/episodes/{ep_id}/promote-incident", json={}, headers=h_a1)
    assert r_p1.status_code == 200
    p1 = r_p1.json()
    assert p1["idempotent_replay"] is False

    r_p2 = client.post(f"/api/v1/episodes/{ep_id}/promote-incident", json={}, headers=h_a1)
    assert r_p2.status_code == 200
    p2 = r_p2.json()
    assert p2["idempotent_replay"] is True
    assert p2["incident_id"] == p1["incident_id"]

    # Inspection endpoints + audit chain integrity
    dets_resp = client.get(f"/api/v1/episodes/{ep_id}/detections", headers=h_a1)
    assert dets_resp.status_code == 200
    assert len(dets_resp.json()["items"]) == 2
    tl_resp = client.get(f"/api/v1/episodes/{ep_id}/timeline", headers=h_a1)
    assert tl_resp.status_code == 200
    assert len(tl_resp.json()["timeline"]) >= 4

    with Session() as db:
        assert db.execute(select(func.count(Incident.id))).scalar_one() == 1
        assert db.execute(select(func.count(IncidentEvidenceLink.id))).scalar_one() == 1
        audit_ok, audit_count, audit_err = verify_audit_chain(db)
        assert audit_ok, f"Audit chain broken ({audit_count} rows): {audit_err}"


def test_correlation_rollback_leaves_zero_partial_records(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """If DB persistence fails mid-correlation, rollback removes all partial Episode/EpisodeDetection rows."""
    _app, _engine, Session, users = _setup_app_and_users(tmp_path, monkeypatch)
    analyst1 = users["analyst1"]
    t0 = datetime(2026, 5, 1, 15, 0, 0, tzinfo=UTC)

    with Session() as db:
        job = _seed_job(db, owner_id=analyst1.id)
        fe = _seed_event(db, job_id=job.id, ts=t0)
        _seed_detection(db, job_id=job.id, event_id=fe.id)
        db.commit()

        real_commit = db.commit

        def _boom():
            raise RuntimeError("simulated DB commit failure mid-correlation")

        monkeypatch.setattr(db, "commit", _boom)
        with pytest.raises(RuntimeError, match="simulated DB commit failure"):
            correlate_detections(db, actor_user_id=analyst1.id, actor_role=analyst1.role)
        monkeypatch.setattr(db, "commit", real_commit)

        assert db.execute(select(func.count(Episode.id))).scalar_one() == 0
        assert db.execute(select(func.count(EpisodeDetection.detection_id))).scalar_one() == 0


def test_invalid_promotion_and_bounded_batch_cpu_memory_profile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """Verify 404 promotion guard and measure CPU latency & tracemalloc peak RAM on 100 detections."""
    _app, _engine, Session, users = _setup_app_and_users(tmp_path, monkeypatch)
    analyst1 = users["analyst1"]
    t0 = datetime(2026, 5, 1, 16, 0, 0, tzinfo=UTC)

    with Session() as db:
        with pytest.raises(CorrelationError) as exc_info:
            promote_episode_to_incident(db, episode_id=uuid.uuid4(), actor_user=analyst1)
        assert exc_info.value.status_code == 404

        job = _seed_job(db, owner_id=analyst1.id, name="perf.pcap")
        for idx in range(100):
            ep_idx = idx // 10
            fe = _seed_event(
                db,
                job_id=job.id,
                ts=t0 + timedelta(seconds=idx),
                src_ip=f"10.20.0.{10 + ep_idx}",
                dst_ip="192.168.50.5",
                dst_port=443,
                protocol="tcp",
            )
            _seed_detection(db, job_id=job.id, event_id=fe.id, confidence=0.88)
        db.commit()

        tracemalloc.start()
        t_start = perf_counter()
        summary = correlate_detections(
            db,
            actor_user_id=analyst1.id,
            actor_role=analyst1.role,
            config=CorrelationConfig(batch_limit=200),
        )
        elapsed_ms = (perf_counter() - t_start) * 1000.0
        _curr_bytes, peak_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        assert summary.detections_correlated == 100
        assert summary.episodes_created == 10
        assert summary.episodes_updated == 90
        # Generous CI-safe bounds checking CPU/RAM footprint stays minimal
        assert elapsed_ms < 10_000.0
        assert peak_bytes < 32 * 1024 * 1024


def test_excludes_ood_abstained_rejected_and_safely_ignores_nan_and_prevents_downgrade(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """Verify ood_abstained/rejected_incompatible detections are ignored, NaN confidence stays JSON-safe, and severity never downgrades."""
    app, _engine, Session, users = _setup_app_and_users(tmp_path, monkeypatch)
    analyst1 = users["analyst1"]
    t0 = datetime(2026, 5, 2, 9, 0, 0, tzinfo=UTC)

    with Session() as db:
        job = _seed_job(db, owner_id=analyst1.id, name="ood_guard.pcap")
        fe_ood = _seed_event(db, job_id=job.id, ts=t0)
        _seed_detection(
            db,
            job_id=job.id,
            event_id=fe_ood.id,
            evidence_tier=EvidenceTier.OUT_OF_DISTRIBUTION.value,
            predicted_label="OUT_OF_DISTRIBUTION",
            confidence=None,
            processing_status="ood_abstained",
        )
        fe_rej = _seed_event(db, job_id=job.id, ts=t0 + timedelta(seconds=5))
        _seed_detection(
            db,
            job_id=job.id,
            event_id=fe_rej.id,
            evidence_tier=EvidenceTier.ML_SUSPICIOUS_CLASSIFICATION.value,
            predicted_label="DOS_DDOS",
            confidence=0.95,
            processing_status="rejected_incompatible",
        )

        # Valid completed high-confidence flows + subsequent NaN/low confidence flow must stay >= initial severity
        for idx, conf in enumerate([0.92, 0.91, 0.93, 0.25, float("nan")]):
            fe = _seed_event(
                db,
                job_id=job.id,
                ts=t0 + timedelta(seconds=10 + idx),
                src_ip="10.77.0.5",
                dst_ip="192.168.77.10",
            )
            _seed_detection(
                db,
                job_id=job.id,
                event_id=fe.id,
                evidence_tier=EvidenceTier.ML_SUSPICIOUS_CLASSIFICATION.value,
                predicted_label="DOS_DDOS",
                confidence=conf,
                processing_status="completed",
            )
        db.commit()

        res = correlate_detections(
            db, actor_user_id=analyst1.id, actor_role=analyst1.role
        )
        assert res.detections_scanned == 5
        assert res.detections_correlated == 5
        assert res.episodes_created == 1

        ep = db.execute(select(Episode)).scalar_one()
        assert ep.severity == "high"
        assert ep.max_confidence == pytest.approx(0.93)

        # Retry after partial commit failure cleanly correlates without counter corruption
        fe_extra = _seed_event(
            db,
            job_id=job.id,
            ts=t0 + timedelta(seconds=20),
            src_ip="10.77.0.5",
            dst_ip="192.168.77.10",
        )
        _seed_detection(
            db,
            job_id=job.id,
            event_id=fe_extra.id,
            evidence_tier=EvidenceTier.ML_SUSPICIOUS_CLASSIFICATION.value,
            predicted_label="DOS_DDOS",
            confidence=0.10,
            processing_status="completed",
        )
        db.commit()

        real_commit = db.commit
        monkeypatch.setattr(db, "commit", lambda: (_ for _ in ()).throw(RuntimeError("retry failure")))
        with pytest.raises(RuntimeError, match="retry failure"):
            correlate_detections(db, actor_user_id=analyst1.id, actor_role=analyst1.role)
        monkeypatch.setattr(db, "commit", real_commit)

        res_retry = correlate_detections(
            db, actor_user_id=analyst1.id, actor_role=analyst1.role
        )
        assert res_retry.detections_correlated == 1
        db.refresh(ep)
        assert ep.flow_count == 6
        assert ep.detection_count == 6
        assert ep.severity == "high"

    client = TestClient(app)
    h_a1 = _login_headers(client, "analyst1_corr", "Analyst1Corr!12")
    r_list = client.get("/api/v1/episodes", headers=h_a1)
    assert r_list.status_code == 200
    assert len(r_list.json()["items"]) == 1


def test_closest_window_selection_and_multistage_separation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """Verify closest eligible episode wins over later-end episode and multi-stage attacks stay distinct."""
    _app, _engine, Session, users = _setup_app_and_users(tmp_path, monkeypatch)
    analyst1 = users["analyst1"]
    t0 = datetime(2026, 5, 2, 10, 0, 0, tzinfo=UTC)

    with Session() as db:
        job = _seed_job(db, owner_id=analyst1.id, name="windows.pcap")
        # Stage 1 + Stage 2 on identical 5-tuple stay separated by attack category
        fe_s1 = _seed_event(db, job_id=job.id, ts=t0)
        fe_s2 = _seed_event(db, job_id=job.id, ts=t0 + timedelta(seconds=5))
        _seed_detection(db, job_id=job.id, event_id=fe_s1.id, predicted_label="RECONNAISSANCE")
        _seed_detection(db, job_id=job.id, event_id=fe_s2.id, predicted_label="EXPLOIT")

        # Seed two separate windows on another tuple: E1 at t0..t0+60s, E2 at t0+420s
        fe_w1 = _seed_event(db, job_id=job.id, ts=t0, src_ip="10.66.0.1")
        fe_w2 = _seed_event(db, job_id=job.id, ts=t0 + timedelta(seconds=420), src_ip="10.66.0.1")
        _seed_detection(db, job_id=job.id, event_id=fe_w1.id, predicted_label="BRUTE_FORCE")
        _seed_detection(db, job_id=job.id, event_id=fe_w2.id, predicted_label="BRUTE_FORCE")
        db.commit()

        correlate_detections(
            db,
            actor_user_id=analyst1.id,
            actor_role=analyst1.role,
            config=CorrelationConfig(window_seconds=900, max_gap_seconds=300),
        )

        # Out-of-order arrival at t0+130s: gap to E1 is 130s, gap to E2 is 290s -> must join E1!
        fe_mid = _seed_event(db, job_id=job.id, ts=t0 + timedelta(seconds=130), src_ip="10.66.0.1")
        _seed_detection(db, job_id=job.id, event_id=fe_mid.id, predicted_label="BRUTE_FORCE")
        db.commit()

        correlate_detections(
            db,
            actor_user_id=analyst1.id,
            actor_role=analyst1.role,
            config=CorrelationConfig(window_seconds=900, max_gap_seconds=300),
        )

        bf_eps = (
            db.execute(
                select(Episode)
                .where(Episode.attack_family == "BRUTE_FORCE")
                .order_by(Episode.window_start_utc.asc())
            )
            .scalars()
            .all()
        )
        assert [ep.flow_count for ep in bf_eps] == [2, 1]
        assert db.execute(
            select(func.count(Episode.id)).where(Episode.attack_family.in_(("RECONNAISSANCE", "EXPLOIT")))
        ).scalar_one() == 2


def test_null_owner_isolation_and_promotion_rollback_and_audit_chain(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """Verify NULL-owner episodes fail closed for analysts across all endpoints and promotion rollback leaves zero partial state."""
    from sqlalchemy import delete
    from sqlalchemy.exc import IntegrityError as SAIntegrityError

    app, _engine, Session, users = _setup_app_and_users(tmp_path, monkeypatch)
    analyst1 = users["analyst1"]
    t0 = datetime(2026, 5, 2, 11, 0, 0, tzinfo=UTC)

    with Session() as db:
        job = _seed_job(db, owner_id=analyst1.id, name="null_owner.pcap")
        fe = _seed_event(db, job_id=job.id, ts=t0)
        _seed_detection(db, job_id=job.id, event_id=fe.id)
        # Pre-0008 / unowned episode with owner_id=None must NEVER leak to or merge with analysts
        unowned_ep = Episode(
            owner_id=None,
            correlation_key="",
            entity_ip="10.0.1.50",
            window_start_utc=t0,
            window_end_utc=t0,
            attack_family="DOS_DDOS",
            evidence_tier=EvidenceTier.ML_SUSPICIOUS_CLASSIFICATION.value,
            status=EpisodeStatus.OPEN.value,
            severity="medium",
            flow_count=1,
            detection_count=1,
        )
        db.add(unowned_ep)
        db.commit()
        unowned_id = str(unowned_ep.id)

        correlate_detections(db, actor_user_id=analyst1.id, actor_role=analyst1.role)
        # Must create separate owned episode rather than merging into unowned_ep
        owned_ep = db.execute(select(Episode).where(Episode.owner_id == analyst1.id)).scalar_one()
        owned_id = owned_ep.id

        # Uploader deletion is blocked when foreign keys are active (`ondelete=RESTRICT`)
        db.execute(select(1))
        conn = db.connection()
        conn.exec_driver_sql("PRAGMA foreign_keys=ON")
        with pytest.raises(SAIntegrityError):
            db.execute(delete(User).where(User.id == analyst1.id))
        db.rollback()

        # Simulate promotion DB failure mid-commit -> zero partial Incident/EvidenceLink/AuditLog
        real_commit = db.commit
        monkeypatch.setattr(db, "commit", lambda: (_ for _ in ()).throw(RuntimeError("promote boom")))
        with pytest.raises(RuntimeError, match="promote boom"):
            promote_episode_to_incident(db, episode_id=owned_id, actor_user=analyst1)
        monkeypatch.setattr(db, "commit", real_commit)

        assert db.execute(select(func.count(Incident.id))).scalar_one() == 0
        assert db.execute(select(func.count(IncidentEvidenceLink.id))).scalar_one() == 0
        db.refresh(owned_ep)
        assert owned_ep.incident_id is None

    client = TestClient(app)
    h_a1 = _login_headers(client, "analyst1_corr", "Analyst1Corr!12")
    h_aud = _login_headers(client, "auditor_corr", "AuditorCorr!123")
    h_adm = _login_headers(client, "admin_corr", "AdminCorr!12345")

    # NULL owner_id episode fails closed across ALL nested analyst endpoints
    assert len(client.get("/api/v1/episodes", headers=h_a1).json()["items"]) == 1
    assert client.get(f"/api/v1/episodes/{unowned_id}", headers=h_a1).status_code == 403
    assert client.get(f"/api/v1/episodes/{unowned_id}/detections", headers=h_a1).status_code == 403
    assert client.get(f"/api/v1/episodes/{unowned_id}/timeline", headers=h_a1).status_code == 403
    assert client.post(f"/api/v1/episodes/{unowned_id}/status", json={"status": "closed"}, headers=h_a1).status_code == 403
    assert client.post(f"/api/v1/episodes/{unowned_id}/promote-incident", json={}, headers=h_a1).status_code == 403

    # Auditor can read NULL owner_id episode but cannot mutate; Admin can access both
    assert client.get(f"/api/v1/episodes/{unowned_id}", headers=h_aud).status_code == 200
    assert len(client.get("/api/v1/episodes", headers=h_adm).json()["items"]) == 2
    assert client.post(f"/api/v1/episodes/{unowned_id}/status", json={"status": "closed"}, headers=h_aud).status_code == 403

    with Session() as db:
        audit_ok, _cnt, err = verify_audit_chain(db)
        assert audit_ok, err
