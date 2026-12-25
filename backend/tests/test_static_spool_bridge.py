"""Unit, security, and crash-recovery tests for the spool_v1 static-spool sandbox bridge."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import struct
import sys
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from app.services.sandbox_protocol import (
    HEARTBEAT_FILENAME,
    SPOOL_PROTOCOL_VERSION,
    EngineMode,
    SandboxJobManifest,
    SandboxSecurityError,
    SandboxUnavailableError,
    StaticSpoolSandboxClient,
    is_supervisor_alive,
    stage_spool_input,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


def _load_supervisor():
    spec = importlib.util.spec_from_file_location(
        "cs_sup_bridge_test", REPO_ROOT / "network" / "sandbox" / "supervisor.py"
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["cs_sup_bridge_test"] = mod
    spec.loader.exec_module(mod)
    return mod


def _classic_pcap(packets: int = 1) -> bytes:
    gh = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    body = b""
    for i in range(packets):
        payload = b"\x00" * 20
        body += struct.pack("<IIII", 1700000000 + i, 0, len(payload), len(payload)) + payload
    return gh + body


def _make_manifest(
    sha: str,
    *,
    sb_id: str | None = None,
    proto: str = SPOOL_PROTOCOL_VERSION,
    timeout: int = 2,
) -> SandboxJobManifest:
    jid = sb_id or str(uuid.uuid4())
    return SandboxJobManifest(
        protocol_version=proto,
        sandbox_job_id=jid,
        upload_job_id=str(uuid.uuid4()),
        input_sha256=sha,
        input_filename=f"{jid}.pcap",
        capture_format="pcap",
        engine_mode=EngineMode.ZEEK,
        timeout_seconds=timeout,
        max_output_bytes=10_000_000,
        max_line_bytes=65_536,
        max_records=1000,
    )


def test_atomic_stage_and_duplicate_refusal(tmp_path: Path):
    cap = tmp_path / "src.pcap"
    raw = _classic_pcap()
    cap.write_bytes(raw)
    sha = hashlib.sha256(raw).hexdigest()
    spool_in = tmp_path / "spool" / "in"
    manifest = _make_manifest(sha)

    cap_dest, man_dest = stage_spool_input(
        capture_path=cap, manifest=manifest, spool_in_dir=spool_in
    )
    assert cap_dest.is_file() and man_dest.is_file()
    assert not list(spool_in.glob("*.tmp"))
    loaded = json.loads(man_dest.read_text(encoding="utf-8"))
    assert loaded["protocol_version"] == SPOOL_PROTOCOL_VERSION
    assert loaded["input_sha256"] == sha

    # Duplicate staging refused (fail-closed, never overwrites existing job)
    with pytest.raises(SandboxSecurityError, match="already exists"):
        stage_spool_input(capture_path=cap, manifest=manifest, spool_in_dir=spool_in)


def test_heartbeat_liveness_and_fail_closed_unavailable(tmp_path: Path):
    cap = tmp_path / "src.pcap"
    raw = _classic_pcap()
    cap.write_bytes(raw)
    sha = hashlib.sha256(raw).hexdigest()
    data_dir = tmp_path / "data"
    spool_out = data_dir / "spool" / "out"
    spool_out.mkdir(parents=True)

    # Missing heartbeat -> fails closed immediately
    assert is_supervisor_alive(spool_out) is False
    client = StaticSpoolSandboxClient(
        poll_interval_seconds=0.05, heartbeat_max_age_seconds=5.0, require_heartbeat=True
    )
    with pytest.raises(SandboxUnavailableError, match="heartbeat"):
        client.execute_job(manifest=_make_manifest(sha), capture_path=cap, data_dir=data_dir)

    # Stale heartbeat -> fails closed
    hb = spool_out / HEARTBEAT_FILENAME
    stale = (datetime.now(UTC) - timedelta(seconds=60)).isoformat()
    hb.write_text(
        json.dumps({"protocol_version": SPOOL_PROTOCOL_VERSION, "pid": 1, "ts_utc": stale}),
        encoding="utf-8",
    )
    assert is_supervisor_alive(spool_out, max_age_seconds=5.0) is False

    # Wrong protocol_version -> fails closed
    fresh = datetime.now(UTC).isoformat()
    hb.write_text(
        json.dumps({"protocol_version": "spool_v999", "pid": 1, "ts_utc": fresh}),
        encoding="utf-8",
    )
    assert is_supervisor_alive(spool_out, max_age_seconds=5.0) is False

    # Fresh valid heartbeat -> alive
    hb.write_text(
        json.dumps({"protocol_version": SPOOL_PROTOCOL_VERSION, "pid": 1, "ts_utc": fresh}),
        encoding="utf-8",
    )
    assert is_supervisor_alive(spool_out, max_age_seconds=5.0) is True


def test_client_rejects_bad_protocol_and_times_out_fail_closed(tmp_path: Path):
    cap = tmp_path / "src.pcap"
    raw = _classic_pcap()
    cap.write_bytes(raw)
    sha = hashlib.sha256(raw).hexdigest()
    data_dir = tmp_path / "data"
    spool_out = data_dir / "spool" / "out"
    spool_out.mkdir(parents=True)
    (spool_out / HEARTBEAT_FILENAME).write_text(
        json.dumps(
            {
                "protocol_version": SPOOL_PROTOCOL_VERSION,
                "pid": 1,
                "ts_utc": datetime.now(UTC).isoformat(),
            }
        ),
        encoding="utf-8",
    )

    client = StaticSpoolSandboxClient(
        poll_interval_seconds=0.05,
        timeout_grace_seconds=0.1,
        require_heartbeat=True,
    )
    # Unsupported protocol rejected fail-closed before staging
    with pytest.raises(SandboxSecurityError, match="protocol_version"):
        client.execute_job(
            manifest=_make_manifest(sha, proto="spool_v0"),
            capture_path=cap,
            data_dir=data_dir,
        )

    # No completion written -> times out fail-closed
    with pytest.raises(SandboxUnavailableError, match="deadline"):
        client.execute_job(
            manifest=_make_manifest(sha, timeout=1),
            capture_path=cap,
            data_dir=data_dir,
        )


def test_supervisor_daemon_skips_tmp_invalid_and_already_completed(tmp_path: Path, monkeypatch):
    sup = _load_supervisor()
    spool_in = tmp_path / "in"
    spool_out = tmp_path / "out"
    spool_in.mkdir()
    spool_out.mkdir()

    # Ignored artifacts: hidden .tmp file & non-UUID manifest
    (spool_in / f".{uuid.uuid4()}.manifest.json.tmp").write_text("{}", encoding="utf-8")
    (spool_in / "bad-name.manifest.json").write_text("{}", encoding="utf-8")

    # Already completed job must NOT be reprocessed
    done_id = str(uuid.uuid4())
    (spool_in / f"{done_id}.manifest.json").write_text("{}", encoding="utf-8")
    (spool_out / done_id).mkdir()
    (spool_out / done_id / "status.json").write_text('{"status":"completed"}', encoding="utf-8")

    # One eligible job
    new_id = str(uuid.uuid4())
    (spool_in / f"{new_id}.manifest.json").write_text(
        json.dumps(
            {
                "protocol_version": SPOOL_PROTOCOL_VERSION,
                "sandbox_job_id": new_id,
                "engine_mode": "ZEEK",
                "input_filename": f"{new_id}.pcap",
                "input_sha256": "0" * 64,
            }
        ),
        encoding="utf-8",
    )

    called: list[str] = []

    def _fake_exec(jid: str, **_kw) -> int:
        called.append(jid)
        return 0

    monkeypatch.setattr(sup, "execute_sandbox_job", _fake_exec)
    rc = sup.run_daemon(
        spool_in=spool_in, spool_out=spool_out, poll_seconds=0.1, max_iterations=2
    )
    assert rc == 0
    assert called == [new_id]
    assert (spool_out / HEARTBEAT_FILENAME).is_file()


def test_supervisor_rejects_bad_protocol_version_fail_closed(tmp_path: Path):
    sup = _load_supervisor()
    spool_in = tmp_path / "in"
    spool_out = tmp_path / "out"
    spool_in.mkdir()
    spool_out.mkdir()
    jid = str(uuid.uuid4())
    (spool_in / f"{jid}.manifest.json").write_text(
        json.dumps(
            {
                "protocol_version": "spool_v99",
                "sandbox_job_id": jid,
                "engine_mode": "ZEEK",
                "input_filename": f"{jid}.pcap",
                "input_sha256": "0" * 64,
            }
        ),
        encoding="utf-8",
    )
    rc = sup.execute_sandbox_job(jid, spool_in=spool_in, spool_out=spool_out)
    assert rc == 2
    status = json.loads((spool_out / jid / "status.json").read_text(encoding="utf-8"))
    assert status["status"] == "failed"
    assert "protocol_version" in status["failure_reason"]
