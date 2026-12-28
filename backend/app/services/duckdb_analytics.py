"""Read-only DuckDB analytical query layer over approved published Parquet datasets.

Security invariants:
- Accepts ONLY (ingestion_id UUID, FeatureProfile) — NEVER arbitrary filesystem paths.
- Verifies dataset directory boundary, non-symlink status, and manifest.json presence.
- Uses strictly parameterized SQL queries (no untrusted string interpolation).
- Never fabricates threat labels or treats outliers as confirmed attacks.
"""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import duckdb
from cybersentinel_core import FeatureProfile

from app.services.parquet_writer import parquet_dataset_paths

_ALLOWED_ENDPOINT_DIRS = {"src": "src_ip", "dst": "dst_ip"}


class DatasetNotFoundError(FileNotFoundError):
    """Raised when an approved published Parquet dataset does not exist."""


class InvalidAnalyticsParameterError(ValueError):
    """Raised on invalid analytical query parameters."""


@dataclass(frozen=True)
class AnalyticsResult:
    provenance: dict[str, Any]
    data: Any


def _resolve_approved_dataset(
    data_dir: str | Path,
    ingestion_id: uuid.UUID,
    profile: FeatureProfile,
) -> tuple[Path, dict[str, Any]]:
    if not isinstance(ingestion_id, uuid.UUID):
        raise InvalidAnalyticsParameterError("ingestion_id must be a valid UUID")
    if not isinstance(profile, FeatureProfile):
        raise InvalidAnalyticsParameterError("profile must be a valid FeatureProfile")

    _staging, publish_dir, parquet_path = parquet_dataset_paths(data_dir, ingestion_id, profile)
    manifest_path = publish_dir / "manifest.json"
    if manifest_path.is_symlink() or not manifest_path.is_file() or not parquet_path.is_file():
        raise DatasetNotFoundError(
            f"Published Parquet dataset not found for {ingestion_id}/{profile.value}"
        )
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    provenance = {
        "ingestion_id": str(ingestion_id),
        "feature_profile": profile.value,
        "schema_version": manifest.get("schema_version"),
        "sha256": manifest.get("sha256"),
        "row_count": manifest.get("row_count"),
        "published_at_utc": manifest.get("published_at_utc"),
    }
    return parquet_path, provenance


def _open_conn(
    memory_limit: str = "512MB",
    threads: int = 2,
    max_temp_directory_size: str = "512MB",
) -> duckdb.DuckDBPyConnection:
    conn = duckdb.connect(":memory:")
    conn.execute("SET memory_limit = ?", [memory_limit])
    conn.execute("SET threads = ?", [threads])
    conn.execute("SET max_temp_directory_size = ?", [max_temp_directory_size])
    return conn


def get_flow_summary(
    data_dir: str | Path,
    ingestion_id: uuid.UUID,
    profile: FeatureProfile,
    *,
    memory_limit: str = "512MB",
) -> AnalyticsResult:
    """Aggregate flow counts, eligibility counts, and traffic volume (nulls preserved)."""
    pq_path, prov = _resolve_approved_dataset(data_dir, ingestion_id, profile)
    conn = _open_conn(memory_limit=memory_limit)
    try:
        has_bwd = profile != FeatureProfile.UNIDIR
        bwd_expr = (
            "COALESCE(SUM(bwd_bytes), 0), COALESCE(SUM(bwd_pkts), 0), "
            "COUNT(*) FILTER (WHERE bwd_bytes IS NULL)"
            if has_bwd
            else "NULL, NULL, NULL"
        )
        row = conn.execute(
            f"""
            SELECT
                COUNT(*) AS total_flows,
                COUNT(*) FILTER (WHERE is_eligible) AS eligible_flows,
                COUNT(*) FILTER (WHERE NOT is_eligible) AS ineligible_flows,
                COALESCE(SUM(fwd_bytes), 0) AS total_fwd_bytes,
                COALESCE(SUM(fwd_pkts), 0) AS total_fwd_pkts,
                {bwd_expr}
            FROM read_parquet(?)
            """,
            [str(pq_path)],
        ).fetchone()
    finally:
        conn.close()

    return AnalyticsResult(
        provenance=prov,
        data={
            "total_flows": int(row[0]),
            "eligible_flows": int(row[1]),
            "ineligible_flows": int(row[2]),
            "total_fwd_bytes": float(row[3]),
            "total_fwd_pkts": float(row[4]),
            "total_bwd_bytes": float(row[5]) if row[5] is not None else None,
            "total_bwd_pkts": float(row[6]) if row[6] is not None else None,
            "missing_bwd_bytes_count": int(row[7]) if row[7] is not None else None,
        },
    )


def get_protocol_distribution(
    data_dir: str | Path,
    ingestion_id: uuid.UUID,
    profile: FeatureProfile,
    *,
    limit: int = 20,
    memory_limit: str = "512MB",
) -> AnalyticsResult:
    limit = max(1, min(limit, 100))
    pq_path, prov = _resolve_approved_dataset(data_dir, ingestion_id, profile)
    conn = _open_conn(memory_limit=memory_limit)
    try:
        rows = conn.execute(
            """
            SELECT
                COALESCE(protocol, 'unknown') AS protocol,
                COUNT(*) AS flow_count,
                COALESCE(SUM(fwd_bytes), 0) AS fwd_bytes
            FROM read_parquet(?)
            GROUP BY 1
            ORDER BY flow_count DESC
            LIMIT ?
            """,
            [str(pq_path), limit],
        ).fetchall()
    finally:
        conn.close()
    return AnalyticsResult(
        provenance=prov,
        data=[
            {"protocol": r[0], "flow_count": int(r[1]), "fwd_bytes": float(r[2])}
            for r in rows
        ],
    )


def get_top_endpoints(
    data_dir: str | Path,
    ingestion_id: uuid.UUID,
    profile: FeatureProfile,
    *,
    direction: str = "src",
    limit: int = 10,
    memory_limit: str = "512MB",
) -> AnalyticsResult:
    if direction not in _ALLOWED_ENDPOINT_DIRS:
        raise InvalidAnalyticsParameterError("direction must be 'src' or 'dst'")
    col = _ALLOWED_ENDPOINT_DIRS[direction]
    limit = max(1, min(limit, 100))
    pq_path, prov = _resolve_approved_dataset(data_dir, ingestion_id, profile)
    conn = _open_conn(memory_limit=memory_limit)
    try:
        rows = conn.execute(
            f"""
            SELECT
                {col} AS endpoint_ip,
                COUNT(*) AS flow_count,
                COALESCE(SUM(fwd_bytes), 0) AS fwd_bytes
            FROM read_parquet(?)
            WHERE {col} IS NOT NULL
            GROUP BY 1
            ORDER BY flow_count DESC
            LIMIT ?
            """,
            [str(pq_path), limit],
        ).fetchall()
    finally:
        conn.close()
    return AnalyticsResult(
        provenance=prov,
        data=[
            {"endpoint_ip": r[0], "flow_count": int(r[1]), "fwd_bytes": float(r[2])}
            for r in rows
        ],
    )


def get_time_window_counts(
    data_dir: str | Path,
    ingestion_id: uuid.UUID,
    profile: FeatureProfile,
    *,
    bucket_minutes: int = 5,
    limit: int = 100,
    memory_limit: str = "512MB",
) -> AnalyticsResult:
    if bucket_minutes not in {1, 5, 15, 60}:
        raise InvalidAnalyticsParameterError("bucket_minutes must be one of 1, 5, 15, 60")
    limit = max(1, min(limit, 500))
    pq_path, prov = _resolve_approved_dataset(data_dir, ingestion_id, profile)
    conn = _open_conn(memory_limit=memory_limit)
    try:
        rows = conn.execute(
            f"""
            SELECT
                CAST(
                    epoch(
                        time_bucket(
                            INTERVAL '{bucket_minutes} minutes',
                            TRY_CAST(ts_start_utc AS TIMESTAMPTZ)
                        )
                    ) AS BIGINT
                ) AS bucket_epoch,
                COUNT(*) AS flow_count,
                COALESCE(SUM(fwd_bytes), 0) AS fwd_bytes
            FROM read_parquet(?)
            WHERE TRY_CAST(ts_start_utc AS TIMESTAMPTZ) IS NOT NULL
            GROUP BY 1
            ORDER BY 1 ASC
            LIMIT ?
            """,
            [str(pq_path), limit],
        ).fetchall()
    finally:
        conn.close()
    return AnalyticsResult(
        provenance=prov,
        data=[
            {
                "bucket_utc": datetime.fromtimestamp(int(r[0]), tz=UTC).isoformat()
                if r[0] is not None
                else None,
                "flow_count": int(r[1]),
                "fwd_bytes": float(r[2]),
            }
            for r in rows
        ],
    )


def find_flow_candidates(
    data_dir: str | Path,
    ingestion_id: uuid.UUID,
    profile: FeatureProfile,
    *,
    min_pkt_rate: float | None = None,
    min_fwd_bytes: float | None = None,
    protocol: str | None = None,
    limit: int = 50,
    memory_limit: str = "512MB",
) -> AnalyticsResult:
    """Retrieve flow candidates matching explicit analyst criteria (NOT attack labels)."""
    limit = max(1, min(limit, 200))
    clauses: list[str] = []
    params: list[Any] = []

    if min_pkt_rate is not None:
        clauses.append("pkt_rate >= ?")
        params.append(float(min_pkt_rate))
    if min_fwd_bytes is not None:
        clauses.append("fwd_bytes >= ?")
        params.append(float(min_fwd_bytes))
    if protocol is not None:
        clauses.append("protocol = ?")
        params.append(protocol.strip().lower())

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    pq_path, prov = _resolve_approved_dataset(data_dir, ingestion_id, profile)
    conn = _open_conn(memory_limit=memory_limit)
    try:
        rows = conn.execute(
            f"""
            SELECT
                source_record_ref,
                ts_start_utc,
                src_ip,
                dst_ip,
                protocol,
                duration_ms,
                fwd_pkts,
                fwd_bytes,
                pkt_rate,
                is_eligible
            FROM read_parquet(?)
            {where_sql}
            ORDER BY COALESCE(pkt_rate, -1) DESC
            LIMIT ?
            """,
            [str(pq_path), *params, limit],
        ).fetchall()
    finally:
        conn.close()

    return AnalyticsResult(
        provenance=prov,
        data=[
            {
                "source_record_ref": r[0],
                "ts_start_utc": r[1],
                "src_ip": r[2],
                "dst_ip": r[3],
                "protocol": r[4],
                "duration_ms": float(r[5]) if r[5] is not None else None,
                "fwd_pkts": float(r[6]) if r[6] is not None else None,
                "fwd_bytes": float(r[7]) if r[7] is not None else None,
                "pkt_rate": float(r[8]) if r[8] is not None else None,
                "is_eligible": bool(r[9]),
            }
            for r in rows
        ],
    )
