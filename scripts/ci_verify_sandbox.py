"""CI live packet-sandbox verification script (runs on GitHub Actions ubuntu-latest)."""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import subprocess
import tempfile
import uuid
from pathlib import Path

from app.services.duckdb_analytics import get_flow_summary
from app.services.normalizer import normalize_record
from app.services.parquet_writer import AtomicParquetWriter
from app.services.pcap_validator import validate_pcap_file
from app.services.sandbox_protocol import validate_sandbox_output
from app.services.streaming_parser import iter_parsed_batches
from cybersentinel_core import SourceFormat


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
        0x45,
        0,
        20 + len(payload),
        1,
        0,
        64,
        proto,
        0,
        bytes(map(int, src_ip.split("."))),
        bytes(map(int, dst_ip.split("."))),
    )
    ck = _ip_checksum(ip_hdr)
    ip_hdr = ip_hdr[:10] + struct.pack("!H", ck) + ip_hdr[12:]
    return eth + ip_hdr + payload


def _icmp_echo_req() -> bytes:
    hdr = struct.pack("!BBHHH", 8, 0, 0, 1, 1) + b"CSLAB"
    ck = _ip_checksum(hdr)
    return hdr[:2] + struct.pack("!H", ck) + hdr[4:]


def _tcp_seg(sport: int, dport: int, seq: int, ack: int, flags: int) -> bytes:
    return struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 0x50, flags, 64240, 0, 0)


def build_synthetic_pcap(path: Path) -> str:
    """Write a benign deterministic PCAP (ICMP echo to RFC1918 + TCP handshake/close)."""
    pkts: list[tuple[int, bytes]] = [
        (1700000000, _eth_ipv4("10.1.0.5", "10.1.0.9", 1, _icmp_echo_req())),
        (1700000001, _eth_ipv4("10.1.0.5", "10.1.0.9", 6, _tcp_seg(40001, 80, 100, 0, 0x02))),
        (1700000002, _eth_ipv4("10.1.0.9", "10.1.0.5", 6, _tcp_seg(80, 40001, 200, 101, 0x12))),
        (1700000003, _eth_ipv4("10.1.0.5", "10.1.0.9", 6, _tcp_seg(40001, 80, 101, 201, 0x10))),
        (1700000004, _eth_ipv4("10.1.0.5", "10.1.0.9", 6, _tcp_seg(40001, 80, 101, 201, 0x11))),
        (1700000005, _eth_ipv4("10.1.0.9", "10.1.0.5", 6, _tcp_seg(80, 40001, 201, 102, 0x11))),
        (1700000006, _eth_ipv4("10.1.0.5", "10.1.0.9", 6, _tcp_seg(40001, 80, 102, 202, 0x10))),
    ]
    gh = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    chunks = [gh]
    for ts, frame in pkts:
        chunks.append(struct.pack("<IIII", ts, 0, len(frame), len(frame)) + frame)
    raw = b"".join(chunks)
    path.write_bytes(raw)
    validate_pcap_file(path)
    return hashlib.sha256(raw).hexdigest()


def inspect_effective_security(image: str, spool_in: Path, spool_out: Path) -> dict:
    """Create a sandbox container with all hardening flags and verify via docker inspect."""
    name = f"cs-inspect-{uuid.uuid4().hex[:8]}"
    try:
        subprocess.run(
            [
                "docker", "create", "--name", name,
                "--network", "none",
                "--read-only",
                "--cap-drop", "ALL",
                "--security-opt", "no-new-privileges:true",
                "--user", "10001:10001",
                "--memory", "768m",
                "--cpus", "1.0",
                "--pids-limit", "128",
                "--tmpfs", "/tmp:size=128m,noexec,nosuid,nodev",
                "-v", f"{spool_in}:/spool/in:ro",
                "-v", f"{spool_out}:/spool/out:rw",
                image,
                str(uuid.uuid4()),
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        raw = subprocess.run(
            ["docker", "inspect", name],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
        info = json.loads(raw)[0]
        hc = info["HostConfig"]
        mounts = info["Mounts"]
        checks = {
            "NetworkMode": hc["NetworkMode"] == "none",
            "ReadonlyRootfs": hc["ReadonlyRootfs"] is True,
            "CapDrop_ALL": "ALL" in (hc.get("CapDrop") or []),
            "NoNewPrivileges": "no-new-privileges:true" in (hc.get("SecurityOpt") or []),
            "Privileged_False": hc["Privileged"] is False,
            "User_10001": info["Config"]["User"] == "10001:10001",
            "Memory_768m": hc["Memory"] == 768 * 1024 * 1024,
            "NanoCpus_1": hc["NanoCpus"] == 1_000_000_000,
            "PidsLimit_128": hc["PidsLimit"] == 128,
            "No_DockerSock": all("docker.sock" not in str(m) for m in mounts),
            "SpoolIn_RO": any(m["Destination"] == "/spool/in" and m["RW"] is False for m in mounts),
            "SpoolOut_RW": any(m["Destination"] == "/spool/out" and m["RW"] is True for m in mounts),
            "Tmpfs_Bounded": "/tmp" in (hc.get("Tmpfs") or {}),
        }
        assert all(checks.values()), f"Security inspect failed: {checks}"
        return checks
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True, check=False)


def run_sandbox_mode(
    image: str,
    spool_in: Path,
    spool_out: Path,
    pcap_name: str,
    pcap_sha: str,
    mode: str,
) -> tuple[int, str, dict]:
    jid = str(uuid.uuid4())
    manifest = {
        "sandbox_job_id": jid,
        "engine_mode": mode,
        "input_filename": pcap_name,
        "input_sha256": pcap_sha,
        "ruleset_version": "local-mvp-v1.0.0",
        "timeout_seconds": 120,
        "max_output_bytes": 524_288_000,
    }
    (spool_in / f"{jid}.manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    res = subprocess.run(
        [
            "docker", "run", "--rm",
            "--network", "none",
            "--read-only",
            "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges:true",
            "--user", "10001:10001",
            "--memory", "768m",
            "--cpus", "1.0",
            "--pids-limit", "128",
            "--tmpfs", "/tmp:size=128m,noexec,nosuid,nodev",
            "-v", f"{spool_in}:/spool/in:ro",
            "-v", f"{spool_out}:/spool/out:rw",
            image,
            jid,
        ],
        capture_output=True,
        text=True,
        timeout=150,
        check=False,
    )
    status_file = spool_out / jid / "status.json"
    status = json.loads(status_file.read_text(encoding="utf-8")) if status_file.is_file() else {}
    return res.returncode, jid, status


def feed_pipeline(
    ingestion_id: uuid.UUID,
    log_path: Path,
    source_format: SourceFormat,
    data_dir: Path,
) -> dict:
    normalised = []
    for batch in iter_parsed_batches(
        log_path,
        source_format,
        batch_size=100,
        max_line_bytes=65_536,
        max_uncompressed_bytes=10_000_000,
    ):
        for rec in batch.records:
            normalised.append(normalize_record(ingestion_id, rec))
    eligible = [r for r in normalised if r.is_eligible and r.feature_profile is not None]
    out: dict = {
        "total_normalised": len(normalised),
        "eligible_cnes": len(eligible),
        "parquet_rows": 0,
        "duckdb_total_flows": 0,
    }
    if eligible:
        profile = eligible[0].feature_profile
        assert profile is not None
        same_profile = [r for r in eligible if r.feature_profile == profile]
        writer = AtomicParquetWriter(
            data_dir=data_dir,
            ingestion_id=ingestion_id,
            profile=profile,
        )
        for rec in same_profile:
            writer.write_record(rec)
        published = writer.finalize()
        out["parquet_rows"] = published.row_count
        out["parquet_sha256"] = published.parquet_sha256
        out["feature_profile"] = profile.value
        summary = get_flow_summary(data_dir, ingestion_id, profile)
        out["duckdb_total_flows"] = summary.data.get("total_flows", 0)
    return out


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--image", required=True)
    parser.add_argument("--out-dir", required=True)
    parser.add_argument("--spool-in", required=False)
    parser.add_argument("--spool-out", required=False)
    args = parser.parse_args()

    out_dir = Path(args.out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    report: dict = {"modes": {}, "pipeline": {}}

    with tempfile.TemporaryDirectory(prefix="cs_ci_sb_") as tmp_s:
        tmp = Path(tmp_s)
        spool_in = Path(args.spool_in).resolve() if args.spool_in else (tmp / "in")
        spool_out = Path(args.spool_out).resolve() if args.spool_out else (tmp / "out")
        data_dir = tmp / "data"
        spool_in.mkdir(parents=True, exist_ok=True)
        spool_out.mkdir(parents=True, exist_ok=True)
        data_dir.mkdir()

        pcap_name = "synthetic.pcap"
        pcap_sha = build_synthetic_pcap(spool_in / pcap_name)
        report["input_sha256"] = pcap_sha

        report["docker_inspect_security"] = inspect_effective_security(
            args.image, spool_in, spool_out
        )

        # Run ZEEK, SURICATA, BOTH
        for mode in ("ZEEK", "SURICATA", "BOTH"):
            rc, jid, status = run_sandbox_mode(
                args.image, spool_in, spool_out, pcap_name, pcap_sha, mode
            )
            assert rc == 0, f"Mode {mode} failed: rc={rc} status={status}"
            validated = validate_sandbox_output(
                spool_out_dir=spool_out,
                sandbox_job_id=uuid.UUID(jid),
                expected_input_sha256=pcap_sha,
                max_output_bytes=524_288_000,
                max_line_bytes=1_048_576,
                max_records=100_000,
            )
            report["modes"][mode] = {
                "exit_code": rc,
                "engine_version": validated.engine_version,
                "zeek_logs": sorted(validated.zeek_logs.keys()),
                "suricata_eve_present": validated.suricata_eve_path is not None,
                "observed_files": list(validated.observed_files),
                "output_manifest_sha256": validated.output_manifest_sha256,
                "zeek_output_sha256": validated.zeek_output_sha256,
                "suricata_output_sha256": validated.suricata_output_sha256,
            }
            if mode == "BOTH":
                if "conn.log" in validated.zeek_logs:
                    report["pipeline"]["zeek_conn"] = feed_pipeline(
                        uuid.uuid4(),
                        validated.zeek_logs["conn.log"],
                        SourceFormat.ZEEK_JSON,
                        data_dir,
                    )
                if validated.suricata_eve_path is not None:
                    report["pipeline"]["suricata_eve"] = feed_pipeline(
                        uuid.uuid4(),
                        validated.suricata_eve_path,
                        SourceFormat.SURICATA_EVE,
                        data_dir,
                    )

        # Malformed input fail-closed test (SHA-256 mismatch)
        rc_bad, _jid_bad, status_bad = run_sandbox_mode(
            args.image, spool_in, spool_out, pcap_name, "0" * 64, "ZEEK"
        )
        assert rc_bad == 3, f"Expected fail-closed exit 3, got {rc_bad}"
        report["malformed_fail_closed"] = {
            "exit_code": rc_bad,
            "failure_reason": status_bad.get("failure_reason"),
        }

    (out_dir / "verification_report.json").write_text(
        json.dumps(report, indent=2), encoding="utf-8"
    )
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
