"""End-to-end integration tests: UPLOAD -> QUARANTINE -> QUEUE -> WORKER -> PARQUET -> DUCKDB -> API."""

from __future__ import annotations

import json
import os
import struct
import uuid
from pathlib import Path

import pytest
from cybersentinel_core import FeatureProfile, SourceFormat
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker

import app.models  # noqa: F401
from app.core.config import get_settings
from app.core.db import Base, get_db
from app.core.security import hash_password
from app.main import create_app
from app.models.entities import IngestionJob, User
from app.services.job_queue import enqueue_job
from app.services.normalizer import NormalizedEventRecord
from app.services.parquet_writer import AtomicParquetWriter
from app.worker.processor import process_one_job


def _unlock_tree(root: Path) -> None:
    if not root.exists():
        return
    for p in root.rglob("*"):
        try:
            os.chmod(p, 0o600 if p.is_file() else 0o700)
        except OSError:
            pass


@pytest.fixture()
def e2e(tmp_path: Path):
    db_file = tmp_path / "e2e.db"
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
        db.add_all(
            [
                User(
                    username="analyst_e2e",
                    email="analyst@e2e.local",
                    password_hash=hash_password("AnalystPass!12345"),
                    role="analyst",
                ),
                User(
                    username="auditor_e2e",
                    email="auditor@e2e.local",
                    password_hash=hash_password("AuditorPass!12345"),
                    role="auditor",
                ),
            ]
        )
        db.commit()

    data_dir = tmp_path / "data"
    get_settings.cache_clear()
    settings = get_settings()
    settings.cs_data_dir = str(data_dir)
    settings.cookie_secure = False

    app = create_app()

    def _override_db():
        with Session() as db:
            yield db

    app.dependency_overrides[get_db] = _override_db
    client = TestClient(app)

    def login(username: str, password: str) -> dict[str, str]:
        r = client.post("/api/v1/auth/login", json={"username": username, "password": password})
        assert r.status_code == 200
        return {"Authorization": f"Bearer {r.json()['access_token']}"}

    yield {"client": client, "Session": Session, "data_dir": data_dir, "login": login}
    _unlock_tree(data_dir)
    engine.dispose()
    get_settings.cache_clear()


def test_full_pipeline_upload_to_duckdb_analytics_api(e2e):
    c = e2e["client"]
    analyst = e2e["login"]("analyst_e2e", "AnalystPass!12345")
    auditor = e2e["login"]("auditor_e2e", "AuditorPass!12345")

    lines = [
        json.dumps(
            {
                "ts": 1700000000.0,
                "uid": "Z1",
                "id.orig_h": "10.0.0.10",
                "id.resp_h": "10.0.0.20",
                "proto": "tcp",
                "duration": 0.5,
                "orig_pkts": 20,
                "resp_pkts": 10,
                "orig_bytes": 2000,
                "resp_bytes": 1000,
                "conn_state": "SF",
            }
        ),
        json.dumps(
            {
                "ts": 1700000300.0,
                "uid": "Z2",
                "id.orig_h": "10.0.0.11",
                "id.resp_h": "10.0.0.20",
                "proto": "udp",
                "duration": 1.0,
                "orig_pkts": 5,
                "resp_pkts": 5,
                "orig_bytes": 500,
                "resp_bytes": 500,
                "conn_state": "SF",
            }
        ),
    ]
    payload = ("\n".join(lines) + "\n").encode("utf-8")

    # 1. Upload -> QUARANTINED
    up = c.post(
        "/api/v1/ingestion/uploads",
        headers=analyst,
        files={"file": ("conn.log", payload, "application/json")},
    )
    assert up.status_code == 201
    job_id = up.json()["id"]
    assert up.json()["status"] == "QUARANTINED"
    assert up.json()["dataset_ready"] is False

    # Analytics unavailable before completion
    early = c.get(f"/api/v1/analytics/{job_id}/summary", headers=auditor)
    assert early.status_code == 409

    # Auditor cannot queue
    assert c.post(f"/api/v1/ingestion/uploads/{job_id}/queue", headers=auditor).status_code == 403

    # 2. Analyst queues job -> QUEUED
    q = c.post(f"/api/v1/ingestion/uploads/{job_id}/queue", headers=analyst)
    assert q.status_code == 202
    assert q.json()["status"] == "QUEUED"

    # 3. Worker claims & processes end-to-end
    outcome = process_one_job(
        e2e["Session"], worker_id="w-e2e-1", data_dir=e2e["data_dir"], batch_size=1
    )
    assert outcome is not None
    assert outcome.status == "COMPLETED"
    assert outcome.row_count == 2
    assert outcome.rejected_count == 0
    assert outcome.recovered_from_disk is False

    # Re-queueing a completed job returns 409 Conflict
    assert c.post(f"/api/v1/ingestion/uploads/{job_id}/queue", headers=analyst).status_code == 409

    # 4. Status reflects real completed metrics & SHA-256
    st = c.get(f"/api/v1/ingestion/uploads/{job_id}", headers=auditor)
    assert st.status_code == 200
    assert st.json()["status"] == "COMPLETED"
    assert st.json()["dataset_ready"] is True
    assert st.json()["parsed_records"] == 2
    assert st.json()["parquet_sha256"]

    # 5. DuckDB analytics endpoints serve real data with provenance
    summary = c.get(f"/api/v1/analytics/{job_id}/summary", headers=auditor)
    assert summary.status_code == 200
    assert summary.json()["data"]["total_flows"] == 2
    assert summary.json()["provenance"]["sha256"] == st.json()["parquet_sha256"]

    protos = c.get(f"/api/v1/analytics/{job_id}/protocols", headers=auditor)
    assert protos.status_code == 200
    assert {p["protocol"] for p in protos.json()["data"]} == {"tcp", "udp"}

    endpoints = c.get(f"/api/v1/analytics/{job_id}/endpoints?direction=dst&limit=5", headers=auditor)
    assert endpoints.status_code == 200
    assert endpoints.json()["data"][0]["endpoint_ip"] == "10.0.0.20"

    windows = c.get(f"/api/v1/analytics/{job_id}/time-windows?bucket_minutes=5", headers=auditor)
    assert windows.status_code == 200
    assert len(windows.json()["data"]) == 2

    # SQL injection attempt yields empty safe result
    inj = c.get(
        f"/api/v1/analytics/{job_id}/candidates",
        params={"protocol": "tcp' OR '1'='1"},
        headers=auditor,
    )
    assert inj.status_code == 200
    assert inj.json()["data"] == []

    # Invalid UUID returns 422
    assert c.get("/api/v1/analytics/not-a-uuid/summary", headers=auditor).status_code == 422


def test_crash_after_parquet_publish_recovers_without_overwrite(e2e):
    Session = e2e["Session"]
    data_dir = e2e["data_dir"]
    with Session() as db:
        u = db.query(User).first()
        job = IngestionJob(
            uploaded_by=u.id,
            original_filename_sanitized="crash.log",
            source_format="zeek_json",
            file_sha256="d" * 64,
            file_size_bytes=50,
            storage_uri=f"quarantine/{uuid.uuid4()}.bin",
            status="QUARANTINED",
        )
        db.add(job)
        db.commit()
        job_id = job.id
        enqueue_job(db, job_id)

    # Simulate previous worker publishing Parquet + manifest then crashing before DB commit
    rec = NormalizedEventRecord(
        ingestion_id=job_id,
        source_record_ref="line:1",
        source_format=SourceFormat.ZEEK_JSON,
        extractor_tool="zeek",
        feature_schema_version="cnes_v1",
        feature_profile=FeatureProfile.MINIMAL,
        is_eligible=True,
        ts_start_utc="2026-12-25T00:00:00+00:00",
        src_ip="10.0.0.1",
        dst_ip="10.0.0.2",
        src_port=1234,
        dst_port=80,
        protocol_raw="tcp",
        direction="unknown",
        features={
            "duration_ms": 100.0,
            "fwd_pkts": 2.0,
            "bwd_pkts": 2.0,
            "fwd_bytes": 200.0,
            "bwd_bytes": 200.0,
            "pkt_rate": 40.0,
            "byte_rate": 4000.0,
            "fwd_mean_pkt_len": 100.0,
            "bwd_mean_pkt_len": 100.0,
            "fwd_bwd_pkt_ratio": 1.0,
            "fwd_bwd_byte_ratio": 1.0,
            "protocol": "tcp",
            "conn_state_group": "established",
            "fwd_conn_state_group": None,
            "is_unidirectional": False,
        },
    )
    with AtomicParquetWriter(
        data_dir=data_dir, ingestion_id=job_id, profile=FeatureProfile.MINIMAL
    ) as w:
        w.write_record(rec)
        pub = w.finalize()

    outcome = process_one_job(Session, worker_id="w-recover", data_dir=data_dir)
    assert outcome is not None
    assert outcome.status == "COMPLETED"
    assert outcome.recovered_from_disk is True
    assert outcome.row_count == 1
    with Session() as db:
        refreshed = db.get(IngestionJob, job_id)
        assert refreshed.status == "COMPLETED"
        assert refreshed.parquet_sha256 == pub.sha256


def test_tampered_quarantine_and_pcap_safely_rejected(e2e):
    c = e2e["client"]
    analyst = e2e["login"]("analyst_e2e", "AnalystPass!12345")

    # Tampered quarantined evidence
    zeek_bytes = (
        json.dumps({"ts": 1700000000, "uid": "T1", "proto": "tcp", "duration": 1, "orig_pkts": 1})
        + "\n"
    ).encode("utf-8")
    r_z = c.post(
        "/api/v1/ingestion/uploads",
        headers=analyst,
        files={"file": ("tamper.log", zeek_bytes, "application/json")},
    )
    assert r_z.status_code == 201
    jid = r_z.json()["id"]
    qfile = e2e["data_dir"] / r_z.json()["storage_uri"]
    os.chmod(qfile, 0o600)
    qfile.write_bytes(zeek_bytes + b"tampered")
    c.post(f"/api/v1/ingestion/uploads/{jid}/queue", headers=analyst)

    out_t = process_one_job(e2e["Session"], worker_id="w-t", data_dir=e2e["data_dir"])
    assert out_t is not None and out_t.status == "REJECTED"
    assert "SHA-256" in (out_t.error or "")

    # PCAP fails closed when isolated packet-sandbox is unavailable (never runs on host)
    pcap = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1) + struct.pack(
        "<IIII", 1700000000, 0, 16, 16
    ) + (b"\x00" * 16)
    r_p = c.post(
        "/api/v1/ingestion/uploads",
        headers=analyst,
        files={"file": ("lab.pcap", pcap, "application/octet-stream")},
    )
    assert r_p.status_code == 201
    pid = r_p.json()["id"]
    q_p = c.post(
        f"/api/v1/ingestion/uploads/{pid}/queue",
        headers=analyst,
        json={"engine_mode": "ZEEK"},
    )
    assert q_p.status_code == 202
    assert q_p.json()["processing_engine"] == "ZEEK"
    out_p = process_one_job(e2e["Session"], worker_id="w-p", data_dir=e2e["data_dir"])
    assert out_p is not None
    assert out_p.status in {"QUEUED", "FAILED"}
    assert "packet-sandbox" in (out_p.error or "")
