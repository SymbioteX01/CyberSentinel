"""Atomic, bounded-memory Apache Parquet writer for normalized CNES v1 flow datasets.

Storage separation (under data_dir):
    parquet/staging/<ingestion_id>/<profile>/<uuid>.tmp   (temporary, never queried)
    parquet/events/<ingestion_id>/<profile>/events.parquet (immutable published file)
    parquet/events/<ingestion_id>/<profile>/manifest.json  (SHA-256 + provenance)

Design invariants:
- Writes incrementally in fixed record batches (never buffers entire dataset in RAM).
- Missing features are stored as explicit Parquet nulls (never silently zero-filled).
- Never overwrites an already published dataset.
- Cleans up temporary staging files on error or interruption.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Self

import pyarrow as pa
import pyarrow.parquet as pq
from cybersentinel_core import FeatureProfile

from app.services.normalizer import FEATURE_SCHEMA_VERSION, ORIGINAL_UNITS, NormalizedEventRecord

_STRING_FEATURES = frozenset({"protocol", "conn_state_group", "fwd_conn_state_group"})
_BOOL_FEATURES = frozenset({"is_unidirectional"})

_MINIMAL_FEATS = (
    "duration_ms",
    "fwd_pkts",
    "bwd_pkts",
    "fwd_bytes",
    "bwd_bytes",
    "pkt_rate",
    "byte_rate",
    "fwd_mean_pkt_len",
    "bwd_mean_pkt_len",
    "fwd_bwd_pkt_ratio",
    "fwd_bwd_byte_ratio",
    "protocol",
    "conn_state_group",
    "is_unidirectional",
)
_UNIDIR_FEATS = (
    "duration_ms",
    "fwd_pkts",
    "fwd_bytes",
    "pkt_rate",
    "byte_rate",
    "fwd_mean_pkt_len",
    "protocol",
    "fwd_conn_state_group",
    "is_unidirectional",
)
_RICH_EXTRA_FEATS = (
    "iat_mean_ms",
    "iat_std_ms",
    "iat_max_ms",
    "fwd_pkt_len_std",
    "bwd_pkt_len_std",
    "syn_flag_ratio",
    "ack_flag_ratio",
    "rst_flag_ratio",
    "fin_flag_ratio",
    "psh_flag_ratio",
)

_PROFILE_COLUMNS: dict[FeatureProfile, tuple[str, ...]] = {
    FeatureProfile.MINIMAL: _MINIMAL_FEATS,
    FeatureProfile.UNIDIR: _UNIDIR_FEATS,
    FeatureProfile.RICH_PCAP: _MINIMAL_FEATS + _RICH_EXTRA_FEATS,
}


class DuplicatePublicationError(FileExistsError):
    """Raised when attempting to overwrite an already published Parquet dataset."""


class ParquetWriteError(RuntimeError):
    """Raised on validation or atomic publication failures."""


@dataclass(frozen=True)
class PublishedDataset:
    ingestion_id: uuid.UUID
    feature_profile: FeatureProfile
    parquet_uri: str
    manifest_uri: str
    parquet_path: Path
    sha256: str
    row_count: int
    file_size_bytes: int
    schema_version: str
    missing_counts: dict[str, int]


def build_arrow_schema(profile: FeatureProfile, ingestion_id: uuid.UUID) -> pa.Schema:
    """Build deterministic nullable PyArrow schema embedding provenance metadata."""
    fields: list[pa.Field] = [
        pa.field("ingestion_id", pa.string(), nullable=False),
        pa.field("source_record_ref", pa.string(), nullable=False),
        pa.field("source_format", pa.string(), nullable=False),
        pa.field("extractor_tool", pa.string(), nullable=False),
        pa.field("feature_schema_version", pa.string(), nullable=False),
        pa.field("feature_profile", pa.string(), nullable=False),
        pa.field("is_eligible", pa.bool_(), nullable=False),
        # Non-ML context columns
        pa.field("ts_start_utc", pa.string(), nullable=True),
        pa.field("src_ip", pa.string(), nullable=True),
        pa.field("dst_ip", pa.string(), nullable=True),
        pa.field("src_port", pa.int32(), nullable=True),
        pa.field("dst_port", pa.int32(), nullable=True),
        pa.field("protocol_raw", pa.string(), nullable=True),
        pa.field("direction", pa.string(), nullable=False),
    ]

    for col in _PROFILE_COLUMNS[profile]:
        if col in _STRING_FEATURES:
            dtype = pa.string()
        elif col in _BOOL_FEATURES:
            dtype = pa.bool_()
        else:
            dtype = pa.float32()
        fields.append(pa.field(col, dtype, nullable=True))

    fields.append(pa.field("missing_features_json", pa.string(), nullable=False))
    fields.append(pa.field("type_errors_json", pa.string(), nullable=False))

    metadata = {
        b"cs_schema_version": FEATURE_SCHEMA_VERSION.encode("utf-8"),
        b"cs_feature_profile": profile.value.encode("utf-8"),
        b"cs_ingestion_id": str(ingestion_id).encode("utf-8"),
        b"cs_units_json": json.dumps(ORIGINAL_UNITS, sort_keys=True).encode("utf-8"),
    }
    return pa.schema(fields, metadata=metadata)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while chunk := fh.read(65_536):
            h.update(chunk)
    return h.hexdigest()


def _safe_unlink(path: Path) -> None:
    try:
        if path.exists():
            try:
                os.chmod(path, stat.S_IWUSR | stat.S_IRUSR)
            except OSError:
                pass
            path.unlink()
    except OSError:
        pass


def parquet_dataset_paths(
    data_dir: str | Path,
    ingestion_id: uuid.UUID,
    profile: FeatureProfile,
) -> tuple[Path, Path, Path]:
    """Return (staging_dir, publish_dir, final_parquet_path) strictly under data_dir."""
    root = Path(data_dir).resolve()
    staging_dir = root / "parquet" / "staging" / str(ingestion_id) / profile.value
    publish_dir = root / "parquet" / "events" / str(ingestion_id) / profile.value
    final_file = publish_dir / "events.parquet"
    for p in (staging_dir, publish_dir, final_file):
        if p.is_symlink():
            raise ParquetWriteError("Symlinks are forbidden inside Parquet storage")
        if not p.resolve().is_relative_to(root):
            raise ParquetWriteError("Resolved Parquet path escapes data_dir")
    return staging_dir, publish_dir, final_file


class AtomicParquetWriter:
    """Bounded-memory incremental Parquet writer with atomic staging -> publish semantics."""

    def __init__(
        self,
        *,
        data_dir: str | Path,
        ingestion_id: uuid.UUID,
        profile: FeatureProfile,
        batch_size: int = 10_000,
        compression: str = "snappy",
    ) -> None:
        if batch_size < 1:
            raise ValueError("batch_size must be >= 1")
        self.data_dir = Path(data_dir).resolve()
        self.ingestion_id = ingestion_id
        self.profile = profile
        self.batch_size = batch_size
        self.compression = compression

        self._staging_dir, self._publish_dir, self._final_path = parquet_dataset_paths(
            self.data_dir, ingestion_id, profile
        )
        if self._final_path.exists():
            raise DuplicatePublicationError(
                f"Parquet dataset already published for {ingestion_id}/{profile.value}"
            )

        self._staging_dir.mkdir(parents=True, exist_ok=True)
        self._tmp_path = self._staging_dir / f"{uuid.uuid4()}.parquet.tmp"
        self._schema = build_arrow_schema(profile, ingestion_id)
        self._writer: pq.ParquetWriter | None = None
        self._buffer: list[dict[str, Any]] = []
        self._row_count = 0
        self._missing_counts: dict[str, int] = dict.fromkeys(_PROFILE_COLUMNS[profile], 0)
        self._finalized = False
        self._aborted = False

    def __enter__(self) -> Self:
        return self

    def __exit__(self, exc_type, _exc, _tb) -> None:
        if exc_type is not None or not self._finalized:
            self.abort()

    def write_record(self, record: NormalizedEventRecord) -> None:
        if self._finalized or self._aborted:
            raise ParquetWriteError("Cannot write to finalized or aborted Parquet writer")

        row: dict[str, Any] = {
            "ingestion_id": str(self.ingestion_id),
            "source_record_ref": record.source_record_ref,
            "source_format": record.source_format.value,
            "extractor_tool": record.extractor_tool,
            "feature_schema_version": record.feature_schema_version,
            "feature_profile": self.profile.value,
            "is_eligible": bool(record.is_eligible),
            "ts_start_utc": record.ts_start_utc,
            "src_ip": record.src_ip,
            "dst_ip": record.dst_ip,
            "src_port": record.src_port,
            "dst_port": record.dst_port,
            "protocol_raw": record.protocol_raw,
            "direction": record.direction,
            "missing_features_json": json.dumps(list(record.missing_features)),
            "type_errors_json": json.dumps(list(record.type_errors)),
        }

        for col in _PROFILE_COLUMNS[self.profile]:
            val = record.features.get(col)
            if val is None:
                self._missing_counts[col] += 1
            row[col] = val

        self._buffer.append(row)
        self._row_count += 1
        if len(self._buffer) >= self.batch_size:
            self.flush()

    def flush(self) -> None:
        if not self._buffer:
            return
        columns = {
            field.name: [r[field.name] for r in self._buffer] for field in self._schema
        }
        table = pa.Table.from_pydict(columns, schema=self._schema)
        if self._writer is None:
            self._writer = pq.ParquetWriter(
                self._tmp_path,
                self._schema,
                compression=self.compression,
            )
        self._writer.write_table(table)
        self._buffer.clear()

    def abort(self) -> None:
        self._aborted = True
        self._buffer.clear()
        if self._writer is not None:
            try:
                self._writer.close()
            except OSError:
                pass
            self._writer = None
        _safe_unlink(self._tmp_path)

    def finalize(self) -> PublishedDataset:
        if self._finalized:
            raise ParquetWriteError("Writer already finalized")
        if self._aborted:
            raise ParquetWriteError("Cannot finalize an aborted writer")
        if self._row_count == 0:
            self.abort()
            raise ParquetWriteError("Cannot publish an empty Parquet dataset")

        self.flush()
        if self._writer is not None:
            self._writer.close()
            self._writer = None

        # Verify staging file integrity before atomic publication
        # Use an explicit file context so the handle closes deterministically on Windows.
        try:
            with open(self._tmp_path, "rb") as check_fh:
                pf = pq.ParquetFile(check_fh)
                if pf.metadata.num_rows != self._row_count:
                    raise ParquetWriteError(
                        f"Parquet row-count mismatch: wrote {self._row_count}, "
                        f"read {pf.metadata.num_rows}"
                    )
        except Exception as exc:
            self.abort()
            raise ParquetWriteError(f"Staging Parquet validation failed: {exc}") from exc

        sha256 = _sha256_file(self._tmp_path)
        size_bytes = self._tmp_path.stat().st_size

        self._publish_dir.mkdir(parents=True, exist_ok=True)
        if self._final_path.exists():
            self.abort()
            raise DuplicatePublicationError(
                f"Parquet dataset already published for {self.ingestion_id}/{self.profile.value}"
            )

        manifest_path = self._publish_dir / "manifest.json"
        manifest_tmp = self._staging_dir / f"{uuid.uuid4()}.manifest.tmp"
        manifest = {
            "ingestion_id": str(self.ingestion_id),
            "feature_profile": self.profile.value,
            "schema_version": FEATURE_SCHEMA_VERSION,
            "row_count": self._row_count,
            "file_size_bytes": size_bytes,
            "sha256": sha256,
            "missing_counts": self._missing_counts,
            "units": ORIGINAL_UNITS,
            "published_at_utc": datetime.now(UTC).isoformat(),
        }
        manifest_tmp.write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")

        try:
            os.replace(self._tmp_path, self._final_path)
            os.replace(manifest_tmp, manifest_path)
            try:
                os.chmod(self._final_path, 0o400)
                os.chmod(manifest_path, 0o400)
            except OSError:
                pass
        except Exception:
            _safe_unlink(manifest_tmp)
            self.abort()
            raise

        self._finalized = True
        rel_parquet = f"parquet/events/{self.ingestion_id}/{self.profile.value}/events.parquet"
        rel_manifest = f"parquet/events/{self.ingestion_id}/{self.profile.value}/manifest.json"
        return PublishedDataset(
            ingestion_id=self.ingestion_id,
            feature_profile=self.profile,
            parquet_uri=rel_parquet,
            manifest_uri=rel_manifest,
            parquet_path=self._final_path,
            sha256=sha256,
            row_count=self._row_count,
            file_size_bytes=size_bytes,
            schema_version=FEATURE_SCHEMA_VERSION,
            missing_counts=dict(self._missing_counts),
        )
