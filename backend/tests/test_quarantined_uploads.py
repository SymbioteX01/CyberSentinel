"""Security & correctness tests for Issue #7 — Quarantined Uploads.

Uses synthetic test data exclusively.
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import gzip
import hashlib
import json
import os
import struct
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import app.models  # noqa: F401
from app.core.config import get_settings
from app.core.db import Base, get_db
from app.core.security import hash_password
from app.main import create_app
from app.models.entities import User
from app.services.quarantine import (
    UploadValidationError,
    ensure_quarantine_dirs,
    stream_to_incoming,
)


def _synthetic_pcap(num_packets: int = 1) -> bytes:
    # Standard libpcap LE microsecond global header (24 bytes)
    gh = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    pkts = b""
    for _ in range(num_packets):
        payload = b"\x00" * 16
        pkts += struct.pack("<IIII", 1700000000, 0, len(payload), len(payload)) + payload
    return gh + pkts


def _synthetic_zeek_jsonl() -> bytes:
    rec = {
        "ts": 1700000000.123,
        "uid": "CYB1234567890",
        "id.orig_h": "10.0.0.10",
        "id.resp_h": "10.0.0.20",
        "proto": "tcp",
        "duration": 0.5,
        "orig_pkts": 4,
        "resp_pkts": 3,
    }
    return (json.dumps(rec) + "\n").encode("utf-8")


def _synthetic_suricata_eve() -> bytes:
    rec = {
        "timestamp": "2026-12-24T00:00:00.000000+0000",
        "event_type": "alert",
        "src_ip": "10.0.0.5",
        "dest_ip": "10.0.0.8",
        "alert": {"signature_id": 2001219, "signature": "SYN Scan Test"},
    }
    return (json.dumps(rec) + "\n").encode("utf-8")


def _synthetic_csv(formula: bool = False) -> bytes:
    row = "=CMD|' /C calc'!A0,10.0.0.2,tcp,120,4,3\n" if formula else "10.0.0.1,10.0.0.2,tcp,120,4,3\n"
    return ("src_ip,dst_ip,proto,duration,fwd_pkts,bwd_pkts\n" + row).encode("utf-8")


@pytest.fixture()
def env(tmp_path: Path):
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
        future=True,
    )

    @event.listens_for(engine, "connect")
    def _fk(conn, _rec):
        cur = conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(bind=engine)
    Session = sessionmaker(bind=engine, autoflush=False, autocommit=False)

    with Session() as db:
        db.add_all(
            [
                User(
                    username="admin_u",
                    email="admin@local.test",
                    password_hash=hash_password("AdminPass!12345"),
                    role="admin",
                ),
                User(
                    username="analyst_u",
                    email="analyst@local.test",
                    password_hash=hash_password("AnalystPass!12345"),
                    role="analyst",
                ),
                User(
                    username="auditor_u",
                    email="auditor@local.test",
                    password_hash=hash_password("AuditorPass!12345"),
                    role="auditor",
                ),
            ]
        )
        db.commit()

    get_settings.cache_clear()
    settings = get_settings()
    settings.cs_data_dir = str(tmp_path / "data")
    settings.cookie_secure = False
    settings.cs_max_upload_bytes = 200_000
    settings.cs_max_uncompressed_bytes = 500_000
    settings.cs_max_line_bytes = 4096
    settings.cs_max_records_per_batch = 100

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

    yield {
        "client": client,
        "tmp_data": tmp_path / "data",
        "login": login,
        "settings": settings,
    }
    engine.dispose()
    get_settings.cache_clear()


def test_valid_uploads_all_supported_formats_and_hash_integrity(env):
    c = env["client"]
    hdr = env["login"]("analyst_u", "AnalystPass!12345")

    cases = [
        ("capture.pcap", _synthetic_pcap(), "pcap"),
        ("conn.log", _synthetic_zeek_jsonl(), "zeek_json"),
        ("eve.json", _synthetic_suricata_eve(), "suricata_eve"),
        ("flows.csv", _synthetic_csv(formula=True), "csv"),
    ]
    for name, payload, expected_fmt in cases:
        r = c.post(
            "/api/v1/ingestion/uploads",
            headers=hdr,
            files={"file": (name, payload, "application/octet-stream")},
        )
        assert r.status_code == 201, f"{name}: {r.text}"
        body = r.json()
        assert body["status"] == "QUARANTINED"
        assert body["source_format"] == expected_fmt
        assert body["file_sha256"] == hashlib.sha256(payload).hexdigest()
        assert body["file_size_bytes"] == len(payload)
        assert body["storage_uri"].startswith("quarantine/")
        assert body["duplicate"] is False

        # Verify file exists under separated quarantine dir and original filename is NOT used
        qfile = env["tmp_data"] / body["storage_uri"]
        assert qfile.exists()
        assert name not in qfile.name
        # Confirm formula-injection warning was surfaced for CSV
        if name == "flows.csv":
            assert body["error_summary"]["validation"]["formula_injection_cells"] == 1

        # Status & detail endpoints work
        st = c.get(f"/api/v1/ingestion/uploads/{body['id']}/status", headers=hdr)
        assert st.status_code == 200
        assert st.json()["status"] == "QUARANTINED"

        detail = c.get(f"/api/v1/ingestion/uploads/{body['id']}", headers=hdr)
        assert detail.status_code == 200
        assert detail.json()["file_sha256"] == body["file_sha256"]

    # Storage separation dirs exist
    for d in ("incoming", "quarantine", "validated", "processed"):
        assert (env["tmp_data"] / d).is_dir()
    # Incoming temp dir is completely clean after completion
    assert list((env["tmp_data"] / "incoming").iterdir()) == []


def test_duplicate_upload_is_idempotent(env):
    c = env["client"]
    hdr = env["login"]("analyst_u", "AnalystPass!12345")
    payload = _synthetic_zeek_jsonl()

    r1 = c.post("/api/v1/ingestion/uploads", headers=hdr, files={"file": ("a.log", payload, "text/plain")})
    r2 = c.post("/api/v1/ingestion/uploads", headers=hdr, files={"file": ("b.log", payload, "text/plain")})
    assert r1.status_code == 201
    assert r2.status_code == 200
    assert r2.json()["duplicate"] is True
    assert r2.json()["id"] == r1.json()["id"]
    # Only one file stored in quarantine
    assert len(list((env["tmp_data"] / "quarantine").iterdir())) == 1


def test_unsupported_extension_and_mime_content_mismatch_rejected(env):
    c = env["client"]
    hdr = env["login"]("analyst_u", "AnalystPass!12345")

    r_ext = c.post("/api/v1/ingestion/uploads", headers=hdr, files={"file": ("run.exe", b"abc", "text/plain")})
    assert r_ext.status_code == 415
    assert r_ext.headers["content-type"].startswith("application/problem+json")

    # PE executable disguised as .pcap
    r_pe = c.post(
        "/api/v1/ingestion/uploads",
        headers=hdr,
        files={"file": ("fake.pcap", b"MZ" + b"\x00" * 64, "application/vnd.tcpdump.pcap")},
    )
    assert r_pe.status_code == 415

    # Text pretending to be .pcap
    r_txt = c.post(
        "/api/v1/ingestion/uploads",
        headers=hdr,
        files={"file": ("notpcap.pcap", b"not a pcap header at all 123456", "application/octet-stream")},
    )
    assert r_txt.status_code == 415

    # PCAP binary pretending to be .csv
    r_bin = c.post(
        "/api/v1/ingestion/uploads",
        headers=hdr,
        files={"file": ("spoof.csv", _synthetic_pcap(), "text/csv")},
    )
    assert r_bin.status_code == 415


def test_oversized_file_and_oversized_jsonl_line_rejected(env):
    c = env["client"]
    hdr = env["login"]("analyst_u", "AnalystPass!12345")

    big = b"a" * (env["settings"].cs_max_upload_bytes + 10)
    r_big = c.post("/api/v1/ingestion/uploads", headers=hdr, files={"file": ("huge.csv", big, "text/csv")})
    assert r_big.status_code == 413

    long_line = json.dumps({"ts": 1, "uid": "x", "pad": "A" * 5000}) + "\n"
    r_line = c.post(
        "/api/v1/ingestion/uploads",
        headers=hdr,
        files={"file": ("long.log", long_line.encode("utf-8"), "application/json")},
    )
    assert r_line.status_code == 413
    # No leftover temp files in incoming/
    assert list((env["tmp_data"] / "incoming").iterdir()) == []


def test_path_traversal_and_malformed_json_and_decompression_bomb_rejected(env):
    c = env["client"]
    hdr = env["login"]("analyst_u", "AnalystPass!12345")

    r_trav = c.post(
        "/api/v1/ingestion/uploads",
        headers=hdr,
        files={"file": ("../../evil.csv", _synthetic_csv(), "text/csv")},
    )
    assert r_trav.status_code == 400

    r_bad_json = c.post(
        "/api/v1/ingestion/uploads",
        headers=hdr,
        files={"file": ("bad.json", b"{not valid json}\n", "application/json")},
    )
    assert r_bad_json.status_code == 422

    # High-ratio gzip bomb (> 500 KB uncompressed limit set in test fixture)
    bomb_raw = b"{\"ts\":1,\"uid\":\"u\",\"x\":\"" + (b"0" * 600_000) + b"\"}\n"
    bomb_gz = gzip.compress(bomb_raw, compresslevel=9)
    assert len(bomb_gz) < env["settings"].cs_max_upload_bytes
    r_bomb = c.post(
        "/api/v1/ingestion/uploads",
        headers=hdr,
        files={"file": ("bomb.log.gz", bomb_gz, "application/gzip")},
    )
    assert r_bomb.status_code == 413


def test_interrupted_partial_upload_cleans_temp_file(env):
    dirs = ensure_quarantine_dirs(env["tmp_data"])

    class FailingStream:
        def __init__(self):
            self.sent = False

        async def read(self, _n: int) -> bytes:
            if not self.sent:
                self.sent = True
                return b"partial-data-"
            raise RuntimeError("client disconnected mid-stream")

    with pytest.raises(RuntimeError, match="disconnected"):
        asyncio.run(
            stream_to_incoming(
                upload_stream=FailingStream(),
                dirs=dirs,
                raw_filename="partial.csv",
                max_upload_bytes=1024,
            )
        )
    assert list(dirs.incoming.iterdir()) == []


def test_unauthenticated_and_rbac_enforcement(env):
    c = env["client"]

    # Unauthenticated rejected
    r_noauth = c.post(
        "/api/v1/ingestion/uploads",
        files={"file": ("eve.json", _synthetic_suricata_eve(), "application/json")},
    )
    assert r_noauth.status_code == 401

    # Auditor cannot upload (read-only role), CAN list/inspect
    auditor_hdr = env["login"]("auditor_u", "AuditorPass!12345")
    r_aud = c.post(
        "/api/v1/ingestion/uploads",
        headers=auditor_hdr,
        files={"file": ("eve.json", _synthetic_suricata_eve(), "application/json")},
    )
    assert r_aud.status_code == 403

    r_list = c.get("/api/v1/ingestion/uploads", headers=auditor_hdr)
    assert r_list.status_code == 200
    assert r_list.json() == []


def test_quarantine_file_permissions_not_world_writable(env):
    c = env["client"]
    hdr = env["login"]("admin_u", "AdminPass!12345")
    r = c.post(
        "/api/v1/ingestion/uploads",
        headers=hdr,
        files={"file": ("capture.pcap", _synthetic_pcap(), "application/octet-stream")},
    )
    assert r.status_code == 201
    qfile = env["tmp_data"] / r.json()["storage_uri"]
    mode = os.stat(qfile).st_mode
    # On POSIX verify 0o400; on Windows os.chmod(0o400) clears write bit (S_IWRITE)
    assert (mode & 0o200) == 0, f"Quarantined file must not be writable, mode={oct(mode)}"
    # Cleanup write bit so pytest tmp_path cleanup succeeds cleanly on Windows
    os.chmod(qfile, 0o600)


def test_raw_evidence_bytes_never_modified_on_csv_formula_warning(env):
    c = env["client"]
    hdr = env["login"]("analyst_u", "AnalystPass!12345")
    payload = _synthetic_csv(formula=True)
    r = c.post(
        "/api/v1/ingestion/uploads",
        headers=hdr,
        files={"file": ("formula.csv", payload, "text/csv")},
    )
    assert r.status_code == 201
    body = r.json()
    assert body["error_summary"]["validation"]["formula_injection_cells"] == 1
    qfile = env["tmp_data"] / body["storage_uri"]
    assert qfile.read_bytes() == payload
    assert hashlib.sha256(qfile.read_bytes()).hexdigest() == body["file_sha256"]
    os.chmod(qfile, 0o600)


@pytest.mark.parametrize("concurrency", [2, 6])
def test_concurrent_duplicate_uploads_create_single_job_and_single_file(tmp_path: Path, concurrency: int):
    # Use a real file-backed SQLite DB so every thread gets an independent connection
    # and transaction (StaticPool shares one connection across threads).
    db_file = tmp_path / f"concurrent_{concurrency}.db"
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
        db.add(
            User(
                username="analyst_c",
                email="analyst_c@local.test",
                password_hash=hash_password("AnalystPass!12345"),
                role="analyst",
            )
        )
        db.commit()

    get_settings.cache_clear()
    settings = get_settings()
    settings.cs_data_dir = str(tmp_path / f"data_{concurrency}")
    settings.cookie_secure = False

    app = create_app()

    def _override_db():
        with Session() as db:
            yield db

    app.dependency_overrides[get_db] = _override_db
    c = TestClient(app)
    r_login = c.post(
        "/api/v1/auth/login",
        json={"username": "analyst_c", "password": "AnalystPass!12345"},
    )
    assert r_login.status_code == 200
    hdr = {"Authorization": f"Bearer {r_login.json()['access_token']}"}
    payload = _synthetic_zeek_jsonl() + (b'{"ts":1,"uid":"pad_' + str(concurrency).encode() + b'"}\n')

    def _upload(idx: int):
        return c.post(
            "/api/v1/ingestion/uploads",
            headers=hdr,
            files={"file": (f"dup_{idx}.log", payload, "application/json")},
        )

    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as pool:
            responses = list(pool.map(_upload, range(concurrency)))

        statuses = sorted(r.status_code for r in responses)
        assert statuses.count(201) == 1, f"Expected exactly one 201, got {statuses}"
        assert statuses.count(200) == concurrency - 1, f"Expected duplicates=200, got {statuses}"

        ids = {r.json()["id"] for r in responses}
        assert len(ids) == 1, f"All concurrent duplicate callers must see winning ID, got {ids}"

        dups = [r.json()["duplicate"] for r in responses if r.status_code == 200]
        assert all(dups)

        # Exactly ONE row in DB, ONE file in quarantine, ZERO leftover files in incoming
        with Session() as db:
            from sqlalchemy import select
            from app.models.entities import IngestionJob

            rows = db.execute(select(IngestionJob)).scalars().all()
            assert len(rows) == 1

        data_dir = Path(settings.cs_data_dir)
        qfiles = list((data_dir / "quarantine").iterdir())
        assert len(qfiles) == 1
        assert list((data_dir / "incoming").iterdir()) == []
        for f in qfiles:
            os.chmod(f, 0o600)
    finally:
        engine.dispose()
        get_settings.cache_clear()

