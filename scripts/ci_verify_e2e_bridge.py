"""Full E2E CI verifier: PG16 -> FastAPI -> Worker -> StaticSpoolSandboxClient -> Daemon -> DuckDB."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import subprocess
import sys
import time
from pathlib import Path

from app.core.config import get_settings
from app.core.db import get_engine, get_session_factory
from app.core.security import hash_password
from app.main import create_app
from app.models.entities import User
from app.services.sandbox_protocol import HEARTBEAT_FILENAME, StaticSpoolSandboxClient
from app.worker.processor import process_one_job
from fastapi.testclient import TestClient

REPO_ROOT = Path(__file__).resolve().parents[1]


def _ip_checksum(hdr: bytes) -> int:
    if len(hdr) % 2:
        hdr += b"\x00"
    total = sum(struct.unpack(f"!{len(hdr) // 2}H", hdr))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _eth_ipv4(src_ip: str, dst_ip: str, proto: int, payload: bytes) -> bytes:
    eth = b"\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00"
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, 20 + len(payload), 1, 0, 64, proto, 0,
        bytes(map(int, src_ip.split("."))), bytes(map(int, dst_ip.split("."))),
    )
    ck = _ip_checksum(ip_hdr)
    ip_hdr = ip_hdr[:10] + struct.pack("!H", ck) + ip_hdr[12:]
    return eth + ip_hdr + payload


def _icmp_echo() -> bytes:
    hdr = struct.pack("!BBHHH", 8, 0, 0, 1, 1) + b"CSLAB"
    ck = _ip_checksum(hdr)
    return hdr[:2] + struct.pack("!H", ck) + hdr[4:]


def _tcp_seg(sport: int, dport: int, seq: int, ack: int, flags: int) -> bytes:
    return struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 0x50, flags, 64240, 0, 0)


def _build_pcap_bytes(seed_port: int) -> bytes:
    pkts = [
        (1700000000, _eth_ipv4("10.1.0.5", "10.1.0.9", 1, _icmp_echo())),
        (1700000001, _eth_ipv4("10.1.0.5", "10.1.0.9", 6, _tcp_seg(seed_port, 80, 100, 0, 0x02))),
        (1700000002, _eth_ipv4("10.1.0.9", "10.1.0.5", 6, _tcp_seg(80, seed_port, 200, 101, 0x12))),
        (1700000003, _eth_ipv4("10.1.0.5", "10.1.0.9", 6, _tcp_seg(seed_port, 80, 101, 201, 0x10))),
        (1700000004, _eth_ipv4("10.1.0.5", "10.1.0.9", 6, _tcp_seg(seed_port, 80, 101, 201, 0x11))),
        (1700000005, _eth_ipv4("10.1.0.9", "10.1.0.5", 6, _tcp_seg(80, seed_port, 201, 102, 0x11))),
        (1700000006, _eth_ipv4("10.1.0.5", "10.1.0.9", 6, _tcp_seg(seed_port, 80, 102, 202, 0x10))),
    ]
    gh = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    return b"".join([gh] + [struct.pack("<IIII", ts, 0, len(f), len(f)) + f for ts, f in pkts])


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--data-dir", required=True)
    parser.add_argument("--out-dir", required=True)
    parser.add_argument("--container", required=True)
    args = parser.parse_args()

    data_dir = Path(args.data_dir).resolve()
    out_dir = Path(args.out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    # 1. Run real Alembic upgrade head on PostgreSQL 16
    env = os.environ.copy()
    env["PYTHONPATH"] = f"{REPO_ROOT / 'backend'}:{REPO_ROOT / 'packages' / 'cybersentinel_core' / 'src'}"
    mig = subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=str(REPO_ROOT / "backend"),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert mig.returncode == 0, f"alembic upgrade failed: {mig.stderr}"

    # 2. Verify live daemon container security via docker inspect
    raw_insp = subprocess.run(
        ["docker", "inspect", args.container], check=True, capture_output=True, text=True
    ).stdout
    info = json.loads(raw_insp)[0]
    hc = info["HostConfig"]
    mounts = info["Mounts"]
    sec = {
        "Running": info["State"]["Running"] is True,
        "NetworkMode_none": hc["NetworkMode"] == "none",
        "ReadonlyRootfs": hc["ReadonlyRootfs"] is True,
        "CapDrop_ALL": "ALL" in (hc.get("CapDrop") or []),
        "NoNewPrivileges": "no-new-privileges:true" in (hc.get("SecurityOpt") or []),
        "User_10001": info["Config"]["User"] == "10001:10001",
        "Memory_768m": hc["Memory"] == 768 * 1024 * 1024,
        "NanoCpus_1": hc["NanoCpus"] == 1_000_000_000,
        "PidsLimit_128": hc["PidsLimit"] == 128,
        "No_DockerSock": all("docker.sock" not in str(m) for m in mounts),
        "SpoolIn_RO": any(m["Destination"] == "/spool/in" and m["RW"] is False for m in mounts),
        "SpoolOut_RW": any(m["Destination"] == "/spool/out" and m["RW"] is True for m in mounts),
    }
    assert all(sec.values()), f"Sandbox inspect failed: {sec}"

    # 3. Boot real FastAPI app & create analyst user in PG16
    os.environ["CS_ENV"] = "testing"
    os.environ["CS_DATA_DIR"] = str(data_dir)
    os.environ["COOKIE_SECURE"] = "false"
    get_settings.cache_clear()
    get_engine.cache_clear()
    get_session_factory.cache_clear()
    settings = get_settings()
    settings.cs_data_dir = str(data_dir)
    settings.cookie_secure = False

    session_factory = get_session_factory()
    with session_factory() as db:
        db.add(
            User(
                username="e2e_analyst",
                email="e2e@cybersentinel.local",
                password_hash=hash_password("E2eAnalyst!12345"),
                role="analyst",
            )
        )
        db.commit()

    app = create_app()
    client = TestClient(app)
    login = client.post(
        "/api/v1/auth/login",
        json={"username": "e2e_analyst", "password": "E2eAnalyst!12345"},
    )
    assert login.status_code == 200, login.text
    hdr = {"Authorization": f"Bearer {login.json()['access_token']}"}

    spool_client = StaticSpoolSandboxClient(
        poll_interval_seconds=0.25,
        heartbeat_max_age_seconds=30.0,
        require_heartbeat=True,
    )

    report: dict = {"docker_inspect": sec, "modes": {}}

    # 4. Run full UPLOAD -> QUARANTINE -> PG16 QUEUE -> WORKER -> SPOOL -> DAEMON -> DUCKDB -> API
    for idx, mode in enumerate(("ZEEK", "SURICATA", "BOTH")):
        pcap_bytes = _build_pcap_bytes(41000 + idx)
        pcap_sha = hashlib.sha256(pcap_bytes).hexdigest()

        up = client.post(
            "/api/v1/ingestion/uploads",
            headers=hdr,
            files={"file": (f"e2e_{mode.lower()}.pcap", pcap_bytes, "application/octet-stream")},
        )
        assert up.status_code == 201, up.text
        job_id = up.json()["id"]

        q = client.post(
            f"/api/v1/ingestion/uploads/{job_id}/queue",
            headers=hdr,
            json={"engine_mode": mode},
        )
        assert q.status_code == 202, q.text

        outcome = process_one_job(
            session_factory,
            worker_id="e2e-ci-worker",
            data_dir=data_dir,
            sandbox_client=spool_client,
        )
        assert outcome is not None and outcome.status == "COMPLETED", f"{mode}: {outcome}"

        meta = client.get(f"/api/v1/ingestion/uploads/{job_id}", headers=hdr).json()
        summary = client.get(f"/api/v1/analytics/{job_id}/summary", headers=hdr).json()
        assert meta["dataset_ready"] is True
        assert meta["sandbox_exit_code"] == 0
        assert meta["file_sha256"] == pcap_sha
        assert summary["data"]["total_flows"] >= 1

        report["modes"][mode] = {
            "job_id": job_id,
            "input_sha256": pcap_sha,
            "engine_version": meta["engine_version"],
            "feature_profile": meta["feature_profile"],
            "parquet_sha256": meta["parquet_sha256"],
            "output_manifest_sha256": meta["output_manifest_sha256"],
            "duckdb_total_flows": summary["data"]["total_flows"],
            "eligible_flows": summary["data"]["eligible_flows"],
        }

    # 5. Stop daemon & remove heartbeat -> prove fail-closed when sandbox is unavailable
    subprocess.run(["docker", "stop", args.container], check=True, capture_output=True)
    hb = data_dir / "spool" / "out" / HEARTBEAT_FILENAME
    if hb.exists():
        hb.unlink()
    time.sleep(0.2)

    down_bytes = _build_pcap_bytes(49999)
    up_d = client.post(
        "/api/v1/ingestion/uploads",
        headers=hdr,
        files={"file": ("e2e_unavailable.pcap", down_bytes, "application/octet-stream")},
    )
    assert up_d.status_code == 201
    down_id = up_d.json()["id"]
    client.post(f"/api/v1/ingestion/uploads/{down_id}/queue", headers=hdr, json={"engine_mode": "BOTH"})
    out_d = process_one_job(
        session_factory,
        worker_id="e2e-ci-worker",
        data_dir=data_dir,
        sandbox_client=spool_client,
    )
    meta_d = client.get(f"/api/v1/ingestion/uploads/{down_id}", headers=hdr).json()
    assert out_d is not None and out_d.status != "COMPLETED"
    assert meta_d["dataset_ready"] is False
    report["unavailable_fail_closed"] = {
        "job_id": down_id,
        "status": out_d.status,
        "dataset_ready": meta_d["dataset_ready"],
        "error": out_d.error,
    }

    (out_dir / "e2e_bridge_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
