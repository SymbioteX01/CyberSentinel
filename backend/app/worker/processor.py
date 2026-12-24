"""End-to-end streaming worker orchestrating queue -> (sandbox for PCAP) -> parse -> normalise -> Parquet.

Crash-recovery & idempotency note:
    Filesystem rename (`os.replace`) and PostgreSQL commit are NOT one atomic
    transaction. If a previous worker crashed after publishing `events.parquet`
    + `manifest.json` but before committing `COMPLETED` in PostgreSQL, the retry
    worker detects the existing verified manifest, validates its SHA-256 against
    the published file, and reconciles PostgreSQL state without overwriting data.
"""

from __future__ import annotations

import hashlib
import json
import logging
import time
import uuid
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from cybersentinel_core import FeatureProfile, SourceFormat
from sqlalchemy.orm import Session, sessionmaker

from app.models.entities import IngestionJob
from app.services.job_queue import (
    claim_next_job,
    complete_job,
    fail_job,
    mark_processing,
    recover_expired_leases,
    reject_job,
    renew_lease,
)
from app.services.normalizer import normalize_record
from app.services.parquet_writer import (
    AtomicParquetWriter,
    DuplicatePublicationError,
    ParquetWriteError,
    parquet_dataset_paths,
)
from app.services.pcap_validator import PcapValidationError, validate_pcap_file
from app.services.sandbox_protocol import (
    ENGINE_CONFIG_VERSION,
    RULESET_VERSION,
    EngineMode,
    SandboxClient,
    SandboxJobManifest,
    SandboxSecurityError,
    SandboxUnavailableError,
    UnavailableSandboxClient,
)
from app.services.streaming_parser import StreamLimitError, iter_parsed_batches

logger = logging.getLogger(__name__)

_MAX_MALFORMED_SAMPLES = 50


@dataclass(frozen=True)
class ProcessOutcome:
    job_id: uuid.UUID
    status: str
    recovered_from_disk: bool = False
    row_count: int = 0
    rejected_count: int = 0
    duration_ms: float = 0.0
    error: str | None = None


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while chunk := fh.read(65_536):
            h.update(chunk)
    return h.hexdigest()


def _parse_iso_dt(raw: str | None) -> datetime | None:
    if not raw:
        return None
    try:
        return datetime.fromisoformat(raw)
    except ValueError:
        return None


def _resolve_quarantine_file(data_dir: Path, storage_uri: str) -> Path:
    qroot = (data_dir / "quarantine").resolve()
    target = (data_dir / storage_uri).resolve()
    if (data_dir / storage_uri).is_symlink():
        raise ValueError("Symlinks are forbidden inside quarantine storage")
    if not target.is_relative_to(qroot):
        raise ValueError("Quarantine storage_uri escapes quarantine directory")
    if not target.is_file():
        raise FileNotFoundError("Quarantined source file missing")
    return target


def _try_recover_published_dataset(
    data_dir: Path,
    job_id: uuid.UUID,
    preferred_profile: FeatureProfile | None = None,
) -> dict[str, Any] | None:
    """Detect and SHA-256-verify an already published dataset (crash-after-rename recovery)."""
    profiles = (
        (preferred_profile,)
        if preferred_profile is not None
        else (FeatureProfile.MINIMAL, FeatureProfile.UNIDIR, FeatureProfile.RICH_PCAP)
    )
    for prof in profiles:
        _staging, publish_dir, pq_path = parquet_dataset_paths(data_dir, job_id, prof)
        manifest_path = publish_dir / "manifest.json"
        if not pq_path.is_file() or not manifest_path.is_file():
            continue
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        expected_sha = manifest.get("sha256")
        if not expected_sha or _sha256_file(pq_path) != expected_sha:
            raise ParquetWriteError(
                f"Existing published Parquet failed SHA-256 verification for {job_id}/{prof.value}"
            )
        return {
            "feature_profile": prof.value,
            "parquet_uri": f"parquet/events/{job_id}/{prof.value}/events.parquet",
            "parquet_sha256": expected_sha,
            "row_count": int(manifest["row_count"]),
        }
    return None


def _reconcile_completed(
    db: Session,
    job: IngestionJob,
    worker_id: str,
    recovered: dict[str, Any],
    started: float,
) -> ProcessOutcome:
    summary = dict(job.error_summary or {})
    summary["processing"] = {
        "worker_id": worker_id,
        "recovered_from_disk": True,
        "duration_ms": round((time.perf_counter() - started) * 1000.0, 2),
        "output_row_count": recovered["row_count"],
        "output_sha256": recovered["parquet_sha256"],
    }
    complete_job(
        db,
        job.id,
        worker_id,
        parquet_uri=recovered["parquet_uri"],
        parquet_sha256=recovered["parquet_sha256"],
        feature_profile=recovered["feature_profile"],
        total_records=recovered["row_count"],
        parsed_records=recovered["row_count"],
        malformed_records=job.malformed_records,
        error_summary=summary,
    )
    return ProcessOutcome(
        job_id=job.id,
        status="COMPLETED",
        recovered_from_disk=True,
        row_count=recovered["row_count"],
        duration_ms=round((time.perf_counter() - started) * 1000.0, 2),
    )


def process_one_job(
    session_factory: sessionmaker[Session],
    *,
    worker_id: str,
    data_dir: str | Path,
    batch_size: int = 500,
    lease_seconds: int = 120,
    max_line_bytes: int = 1_048_576,
    max_uncompressed_bytes: int = 524_288_000,
    max_records_per_batch: int = 50_000,
    max_capture_bytes: int = 262_144_000,
    max_packets: int = 200_000,
    sandbox_timeout_seconds: int = 120,
    backoff_base_seconds: int = 5,
    target_profile: FeatureProfile | None = None,
    sandbox_client: SandboxClient | None = None,
) -> ProcessOutcome | None:
    """Recover expired leases, claim at most one queued job, and process it end-to-end."""
    root = Path(data_dir).resolve()
    sb_client: SandboxClient = sandbox_client or UnavailableSandboxClient()

    with session_factory() as db:
        recover_expired_leases(db)
        job = claim_next_job(db, worker_id=worker_id, lease_seconds=lease_seconds)
        if job is None:
            return None

        started = time.perf_counter()
        job_id = job.id
        try:
            # 1. Recover cleanly if a previous worker crashed after atomic Parquet rename
            recovered = _try_recover_published_dataset(root, job_id, target_profile)
            if recovered is not None:
                return _reconcile_completed(db, job, worker_id, recovered, started)

            # 2. Resolve source format
            try:
                src_format = SourceFormat(job.source_format)
            except ValueError as exc:
                reject_job(db, job_id, worker_id, reason=f"Unsupported source_format: {exc}")
                return ProcessOutcome(job_id=job_id, status="REJECTED", error=str(exc))

            # 3. Verify quarantined evidence integrity before parsing or sandbox execution
            qpath = _resolve_quarantine_file(root, job.storage_uri)
            actual_sha = _sha256_file(qpath)
            if actual_sha != job.file_sha256:
                msg = "Quarantined file SHA-256 mismatch; refusing to process tampered evidence"
                reject_job(db, job_id, worker_id, reason=msg)
                return ProcessOutcome(job_id=job_id, status="REJECTED", error=msg)

            mark_processing(db, job_id, worker_id)

            # 4. Route PCAP/PCAPNG strictly through isolated static sibling sandbox
            input_sources: list[tuple[Path, SourceFormat]] = []
            sandbox_observed: list[str] = []
            if src_format == SourceFormat.PCAP:
                pcap_info = validate_pcap_file(
                    qpath, max_bytes=max_capture_bytes, max_packets=max_packets
                )
                engine_mode = EngineMode(job.processing_engine or EngineMode.BOTH.value)
                sb_job_id = uuid.uuid4()
                manifest = SandboxJobManifest(
                    sandbox_job_id=str(sb_job_id),
                    upload_job_id=str(job_id),
                    input_sha256=actual_sha,
                    input_filename=f"{sb_job_id}.{pcap_info.capture_format}",
                    capture_format=pcap_info.capture_format,
                    engine_mode=engine_mode,
                    engine_config_version=ENGINE_CONFIG_VERSION,
                    ruleset_version=RULESET_VERSION,
                    timeout_seconds=sandbox_timeout_seconds,
                    max_output_bytes=max_uncompressed_bytes,
                    max_line_bytes=max_line_bytes,
                    max_records=max_records_per_batch,
                )
                job.capture_format = pcap_info.capture_format
                job.processing_engine = engine_mode.value
                job.engine_configuration_version = ENGINE_CONFIG_VERSION
                job.ruleset_version = RULESET_VERSION
                job.sandbox_job_id = sb_job_id
                db.commit()

                sb_out = sb_client.execute_job(
                    manifest=manifest,
                    capture_path=qpath,
                    data_dir=root,
                )
                job.engine_version = sb_out.engine_version
                job.sandbox_started_at = _parse_iso_dt(sb_out.started_at_utc)
                job.sandbox_completed_at = _parse_iso_dt(sb_out.completed_at_utc)
                job.sandbox_exit_code = sb_out.exit_code
                job.sandbox_failure_reason = sb_out.failure_reason
                job.output_manifest_sha256 = sb_out.output_manifest_sha256
                job.zeek_output_sha256 = sb_out.zeek_output_sha256
                job.suricata_output_sha256 = sb_out.suricata_output_sha256
                db.commit()

                if sb_out.exit_code != 0 or sb_out.status != "completed":
                    reason = sb_out.failure_reason or f"Sandbox exited with code {sb_out.exit_code}"
                    updated = fail_job(
                        db,
                        job_id,
                        worker_id,
                        error_message=reason,
                        backoff_base_seconds=backoff_base_seconds,
                    )
                    return ProcessOutcome(job_id=job_id, status=updated.status, error=reason)

                sandbox_observed = list(sb_out.observed_files)
                if "conn.log" in sb_out.zeek_logs:
                    input_sources.append((sb_out.zeek_logs["conn.log"], SourceFormat.ZEEK_JSON))
                if sb_out.suricata_eve_path is not None:
                    input_sources.append((sb_out.suricata_eve_path, SourceFormat.SURICATA_EVE))

                if not input_sources:
                    msg = "Sandbox completed but produced no flow logs (conn.log or eve.json)"
                    summary = dict(job.error_summary or {})
                    summary["sandbox"] = {"observed_files": sandbox_observed}
                    reject_job(db, job_id, worker_id, reason=msg, error_summary=summary)
                    return ProcessOutcome(job_id=job_id, status="REJECTED", error=msg)
            else:
                input_sources.append((qpath, src_format))

            # 5. Stream parse -> normalise -> atomic bounded-memory Parquet write
            total_seen = 0
            accepted = 0
            rejected = 0
            eligible = 0
            ineligible = 0
            batch_count = 0
            malformed_samples: list[dict[str, str]] = []
            writer: AtomicParquetWriter | None = None
            chosen_profile: FeatureProfile | None = target_profile

            try:
                for source_path, parse_fmt in input_sources:
                    for batch in iter_parsed_batches(
                        source_path,
                        parse_fmt,
                        batch_size=batch_size,
                        max_line_bytes=max_line_bytes,
                        max_uncompressed_bytes=max_uncompressed_bytes,
                        max_records=max_records_per_batch,
                    ):
                        batch_count += 1
                        total_seen += batch.total_seen
                        rejected += batch.rejected

                        for m in batch.malformed:
                            if len(malformed_samples) < _MAX_MALFORMED_SAMPLES:
                                malformed_samples.append(
                                    {
                                        "ref": m.record_ref,
                                        "code": m.reason_code,
                                        "detail": m.detail,
                                    }
                                )

                        for parsed in batch.records:
                            norm = normalize_record(job_id, parsed)
                            if writer is None:
                                if chosen_profile is None:
                                    chosen_profile = norm.feature_profile or FeatureProfile.MINIMAL
                                writer = AtomicParquetWriter(
                                    data_dir=root,
                                    ingestion_id=job_id,
                                    profile=chosen_profile,
                                    batch_size=batch_size,
                                )
                            writer.write_record(norm)
                            accepted += 1
                            if norm.is_eligible:
                                eligible += 1
                            else:
                                ineligible += 1

                        renew_lease(db, job_id, worker_id, lease_seconds=lease_seconds)

                if writer is None or accepted == 0:
                    if writer is not None:
                        writer.abort()
                    msg = "No valid telemetry records could be parsed from upload"
                    summary = dict(job.error_summary or {})
                    summary["processing"] = {
                        "worker_id": worker_id,
                        "total_seen": total_seen,
                        "accepted": accepted,
                        "rejected": rejected,
                        "malformed_samples": malformed_samples,
                    }
                    if sandbox_observed:
                        summary["sandbox"] = {"observed_files": sandbox_observed}
                    reject_job(db, job_id, worker_id, reason=msg, error_summary=summary)
                    return ProcessOutcome(
                        job_id=job_id, status="REJECTED", rejected_count=rejected, error=msg
                    )

                published = writer.finalize()
            except DuplicatePublicationError:
                if writer is not None:
                    writer.abort()
                recovered = _try_recover_published_dataset(root, job_id, chosen_profile)
                if recovered is not None:
                    return _reconcile_completed(db, job, worker_id, recovered, started)
                raise
            except Exception:
                if writer is not None:
                    writer.abort()
                raise

            duration_ms = round((time.perf_counter() - started) * 1000.0, 2)
            summary = dict(job.error_summary or {})
            summary["processing"] = {
                "worker_id": worker_id,
                "batches": batch_count,
                "total_seen": total_seen,
                "accepted": accepted,
                "rejected": rejected,
                "eligible_flows": eligible,
                "ineligible_flows": ineligible,
                "missing_counts": published.missing_counts,
                "malformed_samples": malformed_samples,
                "duration_ms": duration_ms,
                "output_row_count": published.row_count,
                "output_sha256": published.sha256,
                "recovered_from_disk": False,
            }
            if sandbox_observed:
                summary["sandbox"] = {"observed_files": sandbox_observed}

            complete_job(
                db,
                job_id,
                worker_id,
                parquet_uri=published.parquet_uri,
                parquet_sha256=published.sha256,
                feature_profile=published.feature_profile.value,
                total_records=total_seen,
                parsed_records=accepted,
                malformed_records=rejected,
                error_summary=summary,
            )
            return ProcessOutcome(
                job_id=job_id,
                status="COMPLETED",
                row_count=published.row_count,
                rejected_count=rejected,
                duration_ms=duration_ms,
            )

        except (PcapValidationError, SandboxSecurityError, StreamLimitError, ValueError) as exc:
            logger.warning("Job %s rejected: %s", job_id, exc)
            job.sandbox_failure_reason = str(exc) if src_format == SourceFormat.PCAP else None
            reject_job(db, job_id, worker_id, reason=str(exc))
            return ProcessOutcome(job_id=job_id, status="REJECTED", error=str(exc))
        except (SandboxUnavailableError, OSError, ParquetWriteError) as exc:
            logger.warning("Job %s transient/sandbox failure: %s", job_id, exc)
            job.sandbox_failure_reason = str(exc)
            updated = fail_job(
                db,
                job_id,
                worker_id,
                error_message=str(exc),
                backoff_base_seconds=backoff_base_seconds,
            )
            return ProcessOutcome(job_id=job_id, status=updated.status, error=str(exc))
