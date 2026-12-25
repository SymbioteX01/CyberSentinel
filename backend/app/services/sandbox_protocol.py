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


def stage_spool_input(
    *,
    capture_path: Path,
    manifest: SandboxJobManifest,
    spool_in_dir: Path,
) -> tuple[Path, Path]:
    """Copy a validated capture and manifest into the restricted read-only sandbox input spool."""
    spool_in_dir.mkdir(parents=True, exist_ok=True)
    cap_dest = spool_in_dir / manifest.input_filename
    man_dest = spool_in_dir / f"{manifest.sandbox_job_id}.manifest.json"
    if cap_dest.exists() or man_dest.exists():
        raise SandboxSecurityError("Spool input target already exists; refusing overwrite")

    with open(capture_path, "rb") as src, open(cap_dest, "wb") as dst:
        while chunk := src.read(65_536):
            dst.write(chunk)
    man_dest.write_text(manifest.model_dump_json(indent=2), encoding="utf-8")
    try:
        os.chmod(cap_dest, 0o444)
        os.chmod(man_dest, 0o444)
    except OSError:
        pass
    return cap_dest, man_dest
