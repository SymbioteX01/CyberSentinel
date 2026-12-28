"""Packet sandbox job manifest, output validation, and fail-closed spool client protocol.

Security invariants:
- Treats ALL sandbox outputs as untrusted input.
- Only allowlisted engine modes (ZEEK, SURICATA, BOTH) are accepted.
- Rejects symlinks, traversal, unexpected output files, oversized outputs,
  malformed JSON, and mismatched input_sha256 provenance.
- Never falls back to host execution if the sandbox service is unavailable.
"""

from __future__ import annotations

import hashlib
import json
import os
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Protocol

from pydantic import BaseModel, ConfigDict, Field


class EngineMode(StrEnum):
    ZEEK = "ZEEK"
    SURICATA = "SURICATA"
    BOTH = "BOTH"


ENGINE_CONFIG_VERSION = "v1.0.0"
RULESET_VERSION = "local-mvp-v1.0.0"
SPOOL_PROTOCOL_VERSION = "spool_v1"
HEARTBEAT_FILENAME = ".supervisor_heartbeat.json"

ALLOWED_ZEEK_LOGS: frozenset[str] = frozenset(
    {
        "conn.log",
        "dns.log",
        "http.log",
        "ssl.log",
        "files.log",
        "notice.log",
        "weird.log",
        "packet_filter.log",
    }
)
ALLOWED_SURICATA_FILES: frozenset[str] = frozenset({"eve.json"})


class SandboxSecurityError(ValueError):
    """Raised when sandbox manifest or output violates security/integrity invariants."""


class SandboxUnavailableError(RuntimeError):
    """Raised when the isolated sandbox service is unreachable or not configured."""


class SandboxJobManifest(BaseModel):
    model_config = ConfigDict(frozen=True)

    protocol_version: str = SPOOL_PROTOCOL_VERSION
    sandbox_job_id: str
    upload_job_id: str
    input_sha256: str = Field(min_length=64, max_length=64)
    input_filename: str
    capture_format: str
    engine_mode: EngineMode
    engine_config_version: str = ENGINE_CONFIG_VERSION
    ruleset_version: str = RULESET_VERSION
    timeout_seconds: int = Field(ge=1, le=600)
    max_output_bytes: int = Field(ge=1024)
    max_line_bytes: int = Field(ge=1024)
    max_records: int = Field(ge=1)
    created_at_utc: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())


@dataclass(frozen=True)
class ValidatedSandboxOutput:
    sandbox_job_id: uuid.UUID
    status: str
    exit_code: int
    engine_version: str | None
    ruleset_version: str | None
    started_at_utc: str | None
    completed_at_utc: str | None
    failure_reason: str | None
    zeek_logs: dict[str, Path] = field(default_factory=dict)
    suricata_eve_path: Path | None = None
    zeek_output_sha256: str | None = None
    suricata_output_sha256: str | None = None
    output_manifest_sha256: str = ""
    total_output_bytes: int = 0
    observed_files: tuple[str, ...] = ()


class SandboxClient(Protocol):
    """Interface for submitting validated captures to the static sibling packet-sandbox."""

    def execute_job(
        self,
        *,
        manifest: SandboxJobManifest,
        capture_path: Path,
        data_dir: Path,
    ) -> ValidatedSandboxOutput: ...


class UnavailableSandboxClient:
    """Default fail-closed client when packet-sandbox is not running or configured."""

    def execute_job(
        self,
        *,
        manifest: SandboxJobManifest,
        capture_path: Path,
        data_dir: Path,
    ) -> ValidatedSandboxOutput:
        _ = (manifest, capture_path, data_dir)
        raise SandboxUnavailableError(
            "Isolated packet-sandbox service is unavailable. "
            "Refusing unsafe host fallback for PCAP/PCAPNG execution."
        )


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while chunk := fh.read(65_536):
            h.update(chunk)
    return h.hexdigest()


def _assert_regular_within(base: Path, target: Path) -> None:
    if target.is_symlink():
        raise SandboxSecurityError(f"Symlink rejected in sandbox output: {target.name}")
    resolved_base = base.resolve()
    resolved_target = target.resolve()
    if not resolved_target.is_relative_to(resolved_base):
        raise SandboxSecurityError("Sandbox output path escapes job directory")
    if not resolved_target.is_file():
        raise SandboxSecurityError(f"Expected regular file in sandbox output: {target.name}")
    st = os.lstat(target)
    if st.st_nlink > 1:
        raise SandboxSecurityError(f"Hardlink rejected in sandbox output: {target.name}")


def _validate_jsonl_file(
    path: Path,
    *,
    max_line_bytes: int,
    max_records: int,
) -> int:
    count = 0
    with open(path, "rb") as fh:
        while True:
            raw = fh.readline(max_line_bytes + 1)
            if not raw:
                break
            if len(raw.rstrip(b"\r\n")) > max_line_bytes:
                raise SandboxSecurityError(
                    f"Sandbox output {path.name} exceeds MAX_LINE_BYTES ({max_line_bytes})"
                )
            try:
                text = raw.rstrip(b"\r\n").decode("utf-8-sig")
            except UnicodeDecodeError as exc:
                raise SandboxSecurityError(f"Invalid UTF-8 in sandbox output {path.name}") from exc
            if not text.strip():
                continue
            try:
                obj = json.loads(text)
            except json.JSONDecodeError as exc:
                raise SandboxSecurityError(f"Malformed JSON in sandbox output {path.name}") from exc
            if not isinstance(obj, dict):
                raise SandboxSecurityError(f"Non-object JSON record in {path.name}")
            count += 1
            if count > max_records:
                raise SandboxSecurityError(
                    f"Sandbox output {path.name} exceeds MAX_RECORDS ({max_records})"
                )
    return count


def validate_sandbox_output(
    *,
    spool_out_dir: Path,
    sandbox_job_id: uuid.UUID,
    expected_input_sha256: str,
    max_output_bytes: int,
    max_line_bytes: int,
    max_records: int,
) -> ValidatedSandboxOutput:
    """Validate untrusted sandbox output directory strictly before ingestion."""
    job_dir = spool_out_dir / str(sandbox_job_id)
    if job_dir.is_symlink() or not job_dir.is_dir():
        raise SandboxSecurityError("Sandbox output directory missing or is a symlink")
    if not job_dir.resolve().is_relative_to(spool_out_dir.resolve()):
        raise SandboxSecurityError("Sandbox output directory escapes spool_out")

    status_path = job_dir / "status.json"
    _assert_regular_within(job_dir, status_path)
    if status_path.stat().st_size > 65_536:
        raise SandboxSecurityError("status.json exceeds 64 KiB bound")

    try:
        status_doc = json.loads(status_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SandboxSecurityError("Invalid sandbox status.json") from exc

    if status_doc.get("sandbox_job_id") != str(sandbox_job_id):
        raise SandboxSecurityError("Sandbox status.json job ID mismatch")
    if status_doc.get("input_sha256") != expected_input_sha256:
        raise SandboxSecurityError("Sandbox status.json input_sha256 provenance mismatch")
    raw_status = str(status_doc.get("status", "failed"))
    if raw_status not in {"completed", "failed", "timeout", "rejected"}:
        raise SandboxSecurityError(f"Unexpected sandbox status value: {raw_status!r}")
    raw_exit = status_doc.get("exit_code", 1)
    if isinstance(raw_exit, bool) or not isinstance(raw_exit, int):
        raise SandboxSecurityError("Sandbox status.json exit_code must be an integer")
    declared_proto = status_doc.get("protocol_version")
    if declared_proto is not None and declared_proto != SPOOL_PROTOCOL_VERSION:
        raise SandboxSecurityError(f"Unsupported sandbox protocol_version: {declared_proto!r}")

    total_bytes = status_path.stat().st_size
    observed: list[str] = []
    zeek_logs: dict[str, Path] = {}
    suricata_eve: Path | None = None
    zeek_hash_inputs: list[str] = []
    suricata_sha: str | None = None

    # Validate top-level entries inside job_dir (allow only status.json, zeek/, suricata/)
    for entry in job_dir.iterdir():
        if entry.is_symlink():
            raise SandboxSecurityError(f"Symlink rejected in job output root: {entry.name}")
        if entry.name == "status.json":
            continue
        if entry.name == "zeek" and entry.is_dir():
            for zf in sorted(entry.iterdir()):
                if zf.is_symlink() or zf.name not in ALLOWED_ZEEK_LOGS:
                    raise SandboxSecurityError(f"Unexpected Zeek output entry: {zf.name}")
                _assert_regular_within(entry, zf)
                sz = zf.stat().st_size
                total_bytes += sz
                if total_bytes > max_output_bytes:
                    raise SandboxSecurityError("Sandbox total output exceeds MAX_OUTPUT_BYTES")
                _validate_jsonl_file(zf, max_line_bytes=max_line_bytes, max_records=max_records)
                zeek_logs[zf.name] = zf
                observed.append(f"zeek/{zf.name}")
                zeek_hash_inputs.append(f"{zf.name}:{_sha256_file(zf)}")
        elif entry.name == "suricata" and entry.is_dir():
            for sf in sorted(entry.iterdir()):
                if sf.is_symlink() or sf.name not in ALLOWED_SURICATA_FILES:
                    raise SandboxSecurityError(f"Unexpected Suricata output entry: {sf.name}")
                _assert_regular_within(entry, sf)
                sz = sf.stat().st_size
                total_bytes += sz
                if total_bytes > max_output_bytes:
                    raise SandboxSecurityError("Sandbox total output exceeds MAX_OUTPUT_BYTES")
                _validate_jsonl_file(sf, max_line_bytes=max_line_bytes, max_records=max_records)
                suricata_eve = sf
                observed.append("suricata/eve.json")
                suricata_sha = _sha256_file(sf)
        else:
            raise SandboxSecurityError(f"Unexpected entry in sandbox output dir: {entry.name}")

    zeek_sha = (
        hashlib.sha256("|".join(zeek_hash_inputs).encode("utf-8")).hexdigest()
        if zeek_hash_inputs
        else None
    )
    manifest_sha = _sha256_file(status_path)

    return ValidatedSandboxOutput(
        sandbox_job_id=sandbox_job_id,
        status=str(status_doc.get("status", "failed")),
        exit_code=int(status_doc.get("exit_code", 1)),
        engine_version=status_doc.get("engine_version"),
        ruleset_version=status_doc.get("ruleset_version"),
        started_at_utc=status_doc.get("started_at_utc"),
        completed_at_utc=status_doc.get("completed_at_utc"),
        failure_reason=status_doc.get("failure_reason"),
        zeek_logs=zeek_logs,
        suricata_eve_path=suricata_eve,
        zeek_output_sha256=zeek_sha,
        suricata_output_sha256=suricata_sha,
        output_manifest_sha256=manifest_sha,
        total_output_bytes=total_bytes,
        observed_files=tuple(sorted(observed)),
    )


def _atomic_write_bytes(target: Path, data: bytes) -> None:
    """Write bytes to a sibling .tmp file, flush+fsync, and atomically rename into place."""
    tmp = target.parent / f".{target.name}.{uuid.uuid4().hex}.tmp"
    try:
        with open(tmp, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, target)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def stage_spool_input(
    *,
    capture_path: Path,
    manifest: SandboxJobManifest,
    spool_in_dir: Path,
) -> tuple[Path, Path]:
    """Atomically stage a validated capture and manifest into the sandbox input spool.

    Ordering invariant: the capture file is fully flushed, fsynced, chmod 0444,
    and renamed BEFORE the manifest file is published, so the polling supervisor
    can never discover a manifest referencing a partially written capture.
    """
    spool_in_dir.mkdir(parents=True, exist_ok=True)
    cap_dest = spool_in_dir / manifest.input_filename
    man_dest = spool_in_dir / f"{manifest.sandbox_job_id}.manifest.json"
    if cap_dest.exists() or man_dest.exists():
        raise SandboxSecurityError("Spool input target already exists; refusing overwrite")

    cap_tmp = spool_in_dir / f".{manifest.input_filename}.{uuid.uuid4().hex}.tmp"
    try:
        with open(capture_path, "rb") as src, open(cap_tmp, "wb") as dst:
            while chunk := src.read(65_536):
                dst.write(chunk)
            dst.flush()
            os.fsync(dst.fileno())
        try:
            os.chmod(cap_tmp, 0o444)
        except OSError:
            pass
        os.replace(cap_tmp, cap_dest)
    except Exception:
        try:
            cap_tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise

    _atomic_write_bytes(man_dest, manifest.model_dump_json(indent=2).encode("utf-8"))
    try:
        os.chmod(man_dest, 0o444)
    except OSError:
        pass
    return cap_dest, man_dest


def is_supervisor_alive(spool_out_dir: Path, *, max_age_seconds: float = 30.0) -> bool:
    """Return True if the static sandbox supervisor heartbeat is present and fresh."""
    hb_path = spool_out_dir / HEARTBEAT_FILENAME
    try:
        if hb_path.is_symlink() or not hb_path.is_file():
            return False
        if hb_path.stat().st_size > 4096:
            return False
        doc = json.loads(hb_path.read_text(encoding="utf-8"))
        if doc.get("protocol_version") != SPOOL_PROTOCOL_VERSION:
            return False
        ts_raw = doc.get("ts_utc")
        if not isinstance(ts_raw, str):
            return False
        ts = datetime.fromisoformat(ts_raw)
        age = (datetime.now(UTC) - ts).total_seconds()
        return -5.0 <= age <= max_age_seconds
    except (OSError, ValueError, json.JSONDecodeError):
        return False


class StaticSpoolSandboxClient:
    """Production SandboxClient using the versioned static-spool filesystem protocol.

    Security invariants:
    - ZERO /var/run/docker.sock, Docker API, or container lifecycle control.
    - ZERO shell/subprocess execution.
    - Fails closed (SandboxUnavailableError) if supervisor heartbeat is missing/stale
      or completion times out.
    - Validates all returned outputs strictly via validate_sandbox_output().
    """

    def __init__(
        self,
        *,
        poll_interval_seconds: float = 0.25,
        heartbeat_max_age_seconds: float = 30.0,
        require_heartbeat: bool = True,
        timeout_grace_seconds: float = 30.0,
    ) -> None:
        self.poll_interval_seconds = max(0.05, poll_interval_seconds)
        self.heartbeat_max_age_seconds = max(1.0, heartbeat_max_age_seconds)
        self.require_heartbeat = require_heartbeat
        self.timeout_grace_seconds = max(1.0, timeout_grace_seconds)

    def execute_job(
        self,
        *,
        manifest: SandboxJobManifest,
        capture_path: Path,
        data_dir: Path,
    ) -> ValidatedSandboxOutput:
        import time

        if manifest.protocol_version != SPOOL_PROTOCOL_VERSION:
            raise SandboxSecurityError(
                f"Unsupported spool protocol_version: {manifest.protocol_version}"
            )

        spool_in = data_dir / "spool" / "in"
        spool_out = data_dir / "spool" / "out"

        if self.require_heartbeat and not is_supervisor_alive(
            spool_out, max_age_seconds=self.heartbeat_max_age_seconds
        ):
            raise SandboxUnavailableError(
                "Static packet-sandbox supervisor heartbeat missing or stale."
            )

        stage_spool_input(capture_path=capture_path, manifest=manifest, spool_in_dir=spool_in)

        sb_uuid = uuid.UUID(manifest.sandbox_job_id)
        status_path = spool_out / manifest.sandbox_job_id / "status.json"
        deadline = time.monotonic() + manifest.timeout_seconds + self.timeout_grace_seconds

        while time.monotonic() < deadline:
            if status_path.is_file() and not status_path.is_symlink():
                return validate_sandbox_output(
                    spool_out_dir=spool_out,
                    sandbox_job_id=sb_uuid,
                    expected_input_sha256=manifest.input_sha256,
                    max_output_bytes=manifest.max_output_bytes,
                    max_line_bytes=manifest.max_line_bytes,
                    max_records=manifest.max_records,
                )
            time.sleep(self.poll_interval_seconds)

        raise SandboxUnavailableError(
            f"Static packet-sandbox did not complete job {manifest.sandbox_job_id} within deadline."
        )
