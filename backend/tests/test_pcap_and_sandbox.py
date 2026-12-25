"""Tests for PCAP/PCAPNG validation, sandbox protocol/security, and worker PCAP integration.

NOTE: Live Docker container execution of Zeek/Suricata is NOT executed here;
the worker integration test uses a clearly labeled deterministic stub SandboxClient.
"""

from __future__ import annotations

import importlib.util
import json
import os
import struct
import sys
import uuid
from datetime import UTC, datetime
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker

import app.models  # noqa: F401
from app.core.config import get_settings
from app.core.db import Base, get_db
from app.core.security import hash_password
from app.main import create_app
from app.models.entities import User
from app.services.pcap_validator import PcapValidationError, validate_pcap_file
from app.services.sandbox_protocol import (
    SandboxJobManifest,
    SandboxSecurityError,
    validate_sandbox_output,
)
from app.worker.processor import process_one_job

REPO_ROOT = Path(__file__).resolve().parents[2]


def _classic_pcap(*, linktype: int = 1, snaplen: int = 65535, packets: int = 2) -> bytes:
    gh = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, snaplen, linktype)
    body = b""
    for i in range(packets):
        payload = b"\x00" * 20
        body += struct.pack("<IIII", 1700000000 + i, 0, len(payload), len(payload)) + payload
    return gh + body


def _valid_pcapng(linktype: int = 1) -> bytes:
    # SHB (28 bytes)
    shb = struct.pack("<II I HH q I", 0x0A0D0D0A, 28, 0x1A2B3C4D, 1, 0, -1, 28)
    # IDB (20 bytes)
    idb = struct.pack("<II H H I I", 0x00000001, 20, linktype, 0, 65535, 20)
    # EPB (32 bytes with 0-byte packet payload)
    epb = struct.pack("<II I II II I", 0x00000006, 32, 0, 0, 0, 0, 0, 32)
    return shb + idb + epb


def test_classic_pcap_and_pcapng_validation(tmp_path: Path):
    p = tmp_path / "good.pcap"
    p.write_bytes(_classic_pcap(linktype=1, packets=3))
    res = validate_pcap_file(p)
    assert res.capture_format == "pcap"
    assert res.linktype == 1
    assert res.packet_count == 3

    ng = tmp_path / "good.pcapng"
    ng.write_bytes(_valid_pcapng(linktype=1))
    res_ng = validate_pcap_file(ng)
    assert res_ng.capture_format == "pcapng"
    assert res_ng.packet_count == 1


def test_invalid_pcap_cases_rejected(tmp_path: Path):
    # Invalid magic
    bad = tmp_path / "bad.pcap"
    bad.write_bytes(b"NOT_A_PCAP_FILE_DATA_12345")
    with pytest.raises(PcapValidationError, match="magic"):
        validate_pcap_file(bad)

    # Unsupported linktype
    lt = tmp_path / "lt.pcap"
    lt.write_bytes(_classic_pcap(linktype=9999))
    with pytest.raises(PcapValidationError, match="link-layer"):
        validate_pcap_file(lt)

    # Empty capture (0 packets)
    empty = tmp_path / "empty.pcap"
    empty.write_bytes(_classic_pcap(packets=0))
    with pytest.raises(PcapValidationError, match="zero packets"):
        validate_pcap_file(empty)

    # Packet incl_len > snaplen
    overflow = tmp_path / "overflow.pcap"
    gh = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 64, 1)
    overflow.write_bytes(gh + struct.pack("<IIII", 1, 0, 128, 128) + b"\x00" * 128)
    with pytest.raises(PcapValidationError, match="snaplen"):
        validate_pcap_file(overflow)

    # Truncated PCAPNG block length mismatch
    bad_ng = tmp_path / "bad.pcapng"
    bad_ng.write_bytes(struct.pack("<II I HH q I", 0x0A0D0D0A, 28, 0x1A2B3C4D, 1, 0, -1, 32))
    with pytest.raises(PcapValidationError, match="mismatch"):
        validate_pcap_file(bad_ng)


def test_sandbox_output_validation_and_security_rejections(tmp_path: Path):
    spool_out = tmp_path / "out"
    sb_id = uuid.uuid4()
    job_dir = spool_out / str(sb_id)
    (job_dir / "zeek").mkdir(parents=True)
    (job_dir / "suricata").mkdir(parents=True)

    sha = "a" * 64
    status_doc = {
        "sandbox_job_id": str(sb_id),
        "input_sha256": sha,
        "status": "completed",
        "exit_code": 0,
        "engine_version": "zeek 6.0.9 | suricata 6.0.10",
        "ruleset_version": "local-mvp-v1.0.0",
        "started_at_utc": datetime.now(UTC).isoformat(),
        "completed_at_utc": datetime.now(UTC).isoformat(),
    }
    (job_dir / "status.json").write_text(json.dumps(status_doc), encoding="utf-8")
    (job_dir / "zeek" / "conn.log").write_text(
        json.dumps({"ts": 1700000000.0, "uid": "Z1", "proto": "tcp", "duration": 0.5, "orig_pkts": 2}) + "\n",
        encoding="utf-8",
    )
    (job_dir / "suricata" / "eve.json").write_text(
        json.dumps({"timestamp": "2026-12-25T00:00:00+00:00", "event_type": "flow"}) + "\n",
        encoding="utf-8",
    )

    out = validate_sandbox_output(
        spool_out_dir=spool_out,
        sandbox_job_id=sb_id,
        expected_input_sha256=sha,
        max_output_bytes=100_000,
        max_line_bytes=4096,
        max_records=100,
    )
    assert out.status == "completed"
    assert out.zeek_output_sha256
    assert out.suricata_output_sha256
    assert set(out.observed_files) == {"zeek/conn.log", "suricata/eve.json"}

    # Mismatched input_sha256 rejected
    with pytest.raises(SandboxSecurityError, match="input_sha256"):
        validate_sandbox_output(
            spool_out_dir=spool_out,
            sandbox_job_id=sb_id,
            expected_input_sha256="b" * 64,
            max_output_bytes=100_000,
            max_line_bytes=4096,
            max_records=100,
        )

    # Unexpected file in zeek/ rejected
    (job_dir / "zeek" / "evil.sh").write_text("echo nope\n", encoding="utf-8")
    with pytest.raises(SandboxSecurityError, match="Unexpected Zeek"):
        validate_sandbox_output(
            spool_out_dir=spool_out,
            sandbox_job_id=sb_id,
            expected_input_sha256=sha,
            max_output_bytes=100_000,
            max_line_bytes=4096,
            max_records=100,
        )


def test_supervisor_has_no_shell_true_and_rejects_bad_inputs(tmp_path: Path):
    import ast

    sup_path = REPO_ROOT / "network" / "sandbox" / "supervisor.py"
    tree = ast.parse(sup_path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            for kw in node.keywords:
                assert not (
                    kw.arg == "shell"
                    and isinstance(kw.value, ast.Constant)
                    and kw.value.value is True
                ), "shell=True is forbidden in supervisor.py"

    spec = importlib.util.spec_from_file_location("cs_supervisor", sup_path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    # Invalid job ID rejected
    assert mod.execute_sandbox_job("../escape", spool_in=tmp_path, spool_out=tmp_path) == 2

    # Timeout terminates child cleanly with exit 124
    rc, err = mod.run_bounded_command(
        [sys.executable, "-c", "import time; time.sleep(5)"],
        cwd=tmp_path,
        timeout_seconds=1,
    )
    assert rc == 124
    assert "timeout" in err.lower()


def test_docker_compose_sandbox_static_security_invariants():
    compose_path = REPO_ROOT / "infrastructure" / "docker" / "docker-compose.yml"
    data = yaml.safe_load(compose_path.read_text(encoding="utf-8"))
    assert "docker.sock" not in str(data)
    sb = data["services"]["packet-sandbox"]
    assert sb["network_mode"] == "none"
    assert sb["read_only"] is True
    assert "ALL" in sb["cap_drop"]
    assert "no-new-privileges:true" in sb["security_opt"]
    assert sb["user"] == "10001:10001"
    vols = sb["volumes"]
    assert any("/spool/in:ro" in v for v in vols)
    assert any("/spool/out:rw" in v for v in vols)
    assert any("offline.zeek" in v and v.endswith(":ro") for v in vols)
    assert any("suricata-offline.yaml" in v and v.endswith(":ro") for v in vols)


def test_worker_pcap_pipeline_with_stub_sandbox_client(tmp_path: Path):
    """End-to-end PCAP workflow using a deterministic stub SandboxClient (NOT live Docker)."""
    db_file = tmp_path / "pcap_e2e.db"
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
                username="analyst_pc",
                email="analyst@pc.local",
                password_hash=hash_password("AnalystPass!12345"),
                role="analyst",
            )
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
    c = TestClient(app)
    token = c.post(
        "/api/v1/auth/login",
        json={"username": "analyst_pc", "password": "AnalystPass!12345"},
    ).json()["access_token"]
    hdr = {"Authorization": f"Bearer {token}"}

    class StubSandboxClient:
        def execute_job(self, *, manifest: SandboxJobManifest, capture_path: Path, data_dir: Path):
            _ = capture_path
            spool_out = data_dir / "spool" / "out"
            jdir = spool_out / manifest.sandbox_job_id
            (jdir / "zeek").mkdir(parents=True, exist_ok=True)
            (jdir / "zeek" / "conn.log").write_text(
                json.dumps(
                    {
                        "ts": 1700000000.0,
                        "uid": "CSB1",
                        "id.orig_h": "10.1.0.5",
                        "id.resp_h": "10.1.0.9",
                        "proto": "tcp",
                        "duration": 0.4,
                        "orig_pkts": 8,
                        "resp_pkts": 6,
                        "orig_bytes": 800,
                        "resp_bytes": 600,
                        "conn_state": "SF",
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            (jdir / "status.json").write_text(
                json.dumps(
                    {
                        "sandbox_job_id": manifest.sandbox_job_id,
                        "input_sha256": manifest.input_sha256,
                        "status": "completed",
                        "exit_code": 0,
                        "engine_version": "zeek 6.0.9 (stub)",
                        "ruleset_version": manifest.ruleset_version,
                        "started_at_utc": datetime.now(UTC).isoformat(),
                        "completed_at_utc": datetime.now(UTC).isoformat(),
                    }
                ),
                encoding="utf-8",
            )
            return validate_sandbox_output(
                spool_out_dir=spool_out,
                sandbox_job_id=uuid.UUID(manifest.sandbox_job_id),
                expected_input_sha256=manifest.input_sha256,
                max_output_bytes=manifest.max_output_bytes,
                max_line_bytes=manifest.max_line_bytes,
                max_records=manifest.max_records,
            )

    up = c.post(
        "/api/v1/ingestion/uploads",
        headers=hdr,
        files={"file": ("synthetic.pcap", _classic_pcap(packets=2), "application/octet-stream")},
    )
    assert up.status_code == 201
    jid = up.json()["id"]

    q = c.post(
        f"/api/v1/ingestion/uploads/{jid}/queue",
        headers=hdr,
        json={"engine_mode": "ZEEK"},
    )
    assert q.status_code == 202

    outcome = process_one_job(
        Session,
        worker_id="w-sb",
        data_dir=data_dir,
        sandbox_client=StubSandboxClient(),
    )
    assert outcome is not None and outcome.status == "COMPLETED"
    assert outcome.row_count == 1

    meta = c.get(f"/api/v1/ingestion/uploads/{jid}", headers=hdr).json()
    assert meta["capture_format"] == "pcap"
    assert meta["processing_engine"] == "ZEEK"
    assert meta["sandbox_exit_code"] == 0
    assert meta["zeek_output_sha256"]
    assert meta["output_manifest_sha256"]

    summary = c.get(f"/api/v1/analytics/{jid}/summary", headers=hdr).json()
    assert summary["data"]["total_flows"] == 1

    for p in data_dir.rglob("*"):
        try:
            os.chmod(p, 0o600 if p.is_file() else 0o700)
        except OSError:
            pass
    engine.dispose()
    get_settings.cache_clear()


def test_sandbox_dockerfile_reproducibility_and_security_invariants():
    dockerfile = (REPO_ROOT / "network" / "sandbox" / "Dockerfile").read_text(encoding="utf-8")
    # Pinned Suricata from bookworm-backports (1:6.0.10-1 does not exist in bookworm main)
    assert "bookworm-backports" in dockerfile
    assert 'SURICATA_PKG_VERSION="1:7.0.10-1~bpo12+1"' in dockerfile
    assert 'SURICATA_VERSION="7.0.10"' in dockerfile
    # Signed OBS HTTPS keyring for Zeek (no deprecated apt-key)
    assert "https://download.opensuse.org/repositories/security:zeek/Debian_12/Release.key" in dockerfile
    assert "signed-by=/etc/apt/keyrings/security_zeek.gpg" in dockerfile
    active = "\n".join(
        ln for ln in dockerfile.splitlines() if not ln.lstrip().startswith("#")
    )
    assert "apt-key" not in active
    assert 'ZEEK_PACKAGE="zeek-9.0"' in dockerfile
    assert 'ZEEK_PKG_VERSION="9.0.2-0"' in dockerfile
    assert 'ZEEK_VERSION="9.0.2"' in dockerfile
    assert 'ZEEK_OBS_KEY_FPR="F9FA0223B56B116C363737EF5DA57BDD6DD785CA"' in dockerfile
    assert 'test -n "${ZEEK_PKG_VERSION}"' in dockerfile
    assert 'grep -Fxq "${ZEEK_OBS_KEY_FPR}"' in dockerfile
    assert '"${ZEEK_PACKAGE}=${ZEEK_PKG_VERSION}"' in dockerfile
    assert "apt-get purge -y --auto-remove curl gnupg" in dockerfile
    # PATH & build-time verification hooks
    assert "/opt/zeek/bin" in dockerfile
    assert 'grep -Fq "version ${ZEEK_VERSION}"' in dockerfile
    assert 'grep -Fq "version ${SURICATA_VERSION}"' in dockerfile
    assert "py_compile /app/supervisor.py" in dockerfile
    # Non-root runtime user & fixed entrypoint
    assert "USER 10001:10001" in dockerfile
    assert 'ENTRYPOINT ["/app/entrypoint.sh"]' in dockerfile


def test_supervisor_fail_closed_on_missing_binaries_and_bad_hash(tmp_path: Path, monkeypatch):
    import hashlib

    spec = importlib.util.spec_from_file_location(
        "cs_supervisor_test", REPO_ROOT / "network" / "sandbox" / "supervisor.py"
    )
    assert spec and spec.loader
    sup = importlib.util.module_from_spec(spec)
    sys.modules["cs_supervisor_test"] = sup
    spec.loader.exec_module(sup)

    spool_in = tmp_path / "in"
    spool_out = tmp_path / "out"
    spool_in.mkdir()
    spool_out.mkdir()
    rules = tmp_path / "local-mvp.rules"
    rules.write_text("# stub\n", encoding="utf-8")

    # 1. Invalid UUID rejected fail-closed
    assert sup.execute_sandbox_job("not-a-uuid", spool_in=spool_in, spool_out=spool_out) == 2

    # 2. Valid capture + SHA-256 mismatch rejected fail-closed
    jid = str(uuid.uuid4())
    pcap_bytes = _classic_pcap(packets=1)
    pcap_path = spool_in / "cap.pcap"
    pcap_path.write_bytes(pcap_bytes)
    good_sha = hashlib.sha256(pcap_bytes).hexdigest()

    (spool_in / f"{jid}.manifest.json").write_text(
        json.dumps(
            {
                "sandbox_job_id": jid,
                "engine_mode": "ZEEK",
                "input_filename": "cap.pcap",
                "input_sha256": "0" * 64,
                "ruleset_version": "local-mvp-v1.0.0",
            }
        ),
        encoding="utf-8",
    )
    rc_bad = sup.execute_sandbox_job(jid, spool_in=spool_in, spool_out=spool_out)
    assert rc_bad == 3
    status_bad = json.loads((spool_out / jid / "status.json").read_text(encoding="utf-8"))
    assert status_bad["status"] == "failed"
    assert status_bad["failure_reason"] == "input_sha256_mismatch"

    # 3. Missing zeek & suricata binaries fail-closed with exit code 127
    monkeypatch.setattr(sup, "_detect_version", lambda _cmd: None)
    for mode, expected_reason in (
        ("ZEEK", "zeek_binary_unavailable"),
        ("SURICATA", "suricata_binary_unavailable"),
    ):
        jid_m = str(uuid.uuid4())
        (spool_in / f"{jid_m}.manifest.json").write_text(
            json.dumps(
                {
                    "sandbox_job_id": jid_m,
                    "engine_mode": mode,
                    "input_filename": "cap.pcap",
                    "input_sha256": good_sha,
                    "ruleset_version": "local-mvp-v1.0.0",
                }
            ),
            encoding="utf-8",
        )
        rc = sup.execute_sandbox_job(
            jid_m,
            spool_in=spool_in,
            spool_out=spool_out,
            suricata_rules=rules,
        )
        assert rc == 127
        status = json.loads((spool_out / jid_m / "status.json").read_text(encoding="utf-8"))
        assert status["status"] == "failed"
        assert status["failure_reason"] == expected_reason
