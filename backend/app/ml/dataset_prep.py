"""Chunked, provenance-tracked dataset preparation targeting CNES v1 contracts.

Design invariants:
- Never downloads datasets automatically; operates strictly on operator-provided local paths.
- Never silently zero-fills unavailable features; missing/non-finite rows are rejected or marked.
- Strips IP/port/timestamp/TTL shortcut fields before ML feature extraction.
- Computes source file SHA-256 hashes and emits immutable dataset manifests.
"""

from __future__ import annotations

import csv
import hashlib
import json
import math
import uuid
from collections import Counter
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pyarrow as pa
import pyarrow.parquet as pq
from cybersentinel_core import (
    FEATURE_SCHEMA_VERSION,
    PROFILE_FEATURES,
    AttackTaxonomy,
    FeatureProfile,
    compute_safe_rate,
    evaluate_feature_readiness,
    normalize_attack_label,
)

# ---------------------------------------------------------------------------
# Dataset specifications (aligned with docs/DATASET_RESEARCH.md)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DatasetAdapterSpec:
    dataset_key: str
    display_name: str
    source_name: str
    license_type: str
    extractor_tool: str
    feature_profile: FeatureProfile
    limitations_md: str
    known_unavailable_fields: tuple[str, ...] = ()
    excluded_shortcut_fields: tuple[str, ...] = ()


DATASET_SPECS: dict[str, DatasetAdapterSpec] = {
    "ton_iot": DatasetAdapterSpec(
        dataset_key="ton_iot",
        display_name="TON_IoT Network CSV",
        source_name="UNSW Canberra (2020)",
        license_type="CC BY 4.0",
        extractor_tool="zeek_argus",
        feature_profile=FeatureProfile.MINIMAL,
        known_unavailable_fields=(
            "iat_std_ms",
            "iat_max_ms",
            "fwd_pkt_len_std",
            "bwd_pkt_len_std",
            "syn_flag_ratio",
        ),
        excluded_shortcut_fields=("src_ip", "dst_ip", "src_port", "dst_port", "ts"),
        limitations_md=(
            "Lab IoT telemetry; rare classes tied to fixed ports; lacks rich packet-level "
            "IAT variance and per-flag counts."
        ),
    ),
    "unsw_nb15": DatasetAdapterSpec(
        dataset_key="unsw_nb15",
        display_name="UNSW-NB15",
        source_name="UNSW Canberra (2015)",
        license_type="Academic / Research",
        extractor_tool="argus_bro",
        feature_profile=FeatureProfile.MINIMAL,
        known_unavailable_fields=(
            "iat_std_ms",
            "iat_max_ms",
            "fwd_pkt_len_std",
            "bwd_pkt_len_std",
        ),
        excluded_shortcut_fields=(
            "srcip",
            "dstip",
            "sport",
            "dsport",
            "sttl",
            "dttl",
            "stime",
            "ltime",
        ),
        limitations_md=(
            "Contains synthetic attacks, duplicate records, and VM testbed TTL/shortcut "
            "artifacts (`sttl`/`dttl` stripped)."
        ),
    ),
    "cicids2017_clean": DatasetAdapterSpec(
        dataset_key="cicids2017_clean",
        display_name="Cleaned CICIDS2017 (DistriNet)",
        source_name="UNB CIC (2017) + DistriNet Fixes",
        license_type="Academic / Research",
        extractor_tool="cicflowmeter",
        feature_profile=FeatureProfile.RICH_PCAP,
        known_unavailable_fields=(),
        excluded_shortcut_fields=("flow_id", "src_ip", "dst_ip", "src_port", "dst_port", "timestamp"),
        limitations_md=(
            "Synthetic scheduled attacks; raw CICFlowMeter outputs contain teardown and "
            "duplicate artifacts; requires DistriNet-cleaned labels."
        ),
    ),
    "cnes_parquet": DatasetAdapterSpec(
        dataset_key="cnes_parquet",
        display_name="CNES v1 Normalized Telemetry",
        source_name="CyberSentinel Local/Lab Telemetry",
        license_type="Internal",
        extractor_tool="cnes_v1",
        feature_profile=FeatureProfile.MINIMAL,
        limitations_md="Normalized CNES v1 flows; generalization bounded by source capture.",
    ),
}


@dataclass(frozen=True)
class PreparedDatasetManifest:
    dataset_key: str
    feature_profile: FeatureProfile
    schema_version: str
    extractor_tool: str
    source_files: list[dict[str, Any]]
    total_rows_read: int
    accepted_rows: int
    rejected_rows: int
    duplicate_rows_removed: int
    rejection_reasons: dict[str, int]
    missing_field_counts: dict[str, int]
    raw_label_counts: dict[str, int]
    normalized_label_counts: dict[str, int]
    parquet_path: str
    parquet_sha256: str
    manifest_path: str
    manifest_sha256: str
    created_at_utc: str
    limitations_md: str
    warnings: list[str] = field(default_factory=list)


class DatasetPreparationError(ValueError):
    """Raised when dataset inputs are invalid, missing required columns, or empty."""


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while chunk := fh.read(65_536):
            h.update(chunk)
    return h.hexdigest()


def _parse_float(raw: Any) -> tuple[float | None, str | None]:
    if raw is None or raw == "" or raw == "-":
        return None, "missing"
    if isinstance(raw, bool):
        return None, "invalid_type"
    try:
        val = float(raw)
    except (TypeError, ValueError):
        return None, "invalid_float"
    if not math.isfinite(val):
        return None, "non_finite"
    return val, None


def _parse_bool(raw: Any) -> bool | None:
    if isinstance(raw, bool):
        return raw
    if raw is None or raw == "":
        return None
    s = str(raw).strip().lower()
    if s in {"1", "true", "yes"}:
        return True
    if s in {"0", "false", "no"}:
        return False
    return None


def _parse_timestamp_epoch(raw: Any) -> float | None:
    if raw is None or raw == "":
        return None
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        return float(raw) if math.isfinite(float(raw)) else None
    s = str(raw).strip()
    try:
        val = float(s)
        return val if math.isfinite(val) else None
    except ValueError:
        pass
    try:
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return dt.timestamp()
    except ValueError:
        return None


def _map_conn_state(raw: Any) -> str | None:
    if raw is None or raw == "" or raw == "-":
        return None
    s = str(raw).strip().upper()
    if s in {"SF", "FIN", "CON", "ESTABLISHED", "EST"}:
        return "established"
    if s in {"REJ", "RSTO", "RSTR", "RSTOS0", "RSTRH", "RST"}:
        return "reset_or_rejected"
    if s in {"S0", "SH", "SHR", "INT", "REQ", "ONE_WAY"}:
        return "one_way"
    return "other"


def _map_protocol(raw: Any) -> str | None:
    if raw is None or raw == "" or raw == "-":
        return None
    s = str(raw).strip().lower()
    if s in {"6", "tcp"}:
        return "tcp"
    if s in {"17", "udp"}:
        return "udp"
    if s in {"1", "icmp", "icmpv6"}:
        return "icmp"
    return "other"


def _first_present(row: Mapping[str, Any], candidates: tuple[str, ...]) -> Any:
    lower_map = {str(k).strip().lower(): v for k, v in row.items()}
    for name in candidates:
        if name.lower() in lower_map:
            return lower_map[name.lower()]
    return None


def _adapt_row_to_cnes(
    raw_row: Mapping[str, Any],
    dataset_key: str,
    target_profile: FeatureProfile,
) -> tuple[dict[str, Any] | None, str | None, str | None, float | None, str | None]:
    """Convert raw CSV/Parquet row into canonical CNES v1 record + (raw_label, norm_label, ts, group)."""
    if dataset_key == "cnes_parquet":
        dur_ms, e0 = _parse_float(_first_present(raw_row, ("duration_ms",)))
        fp, e1 = _parse_float(_first_present(raw_row, ("fwd_pkts",)))
        bp, e2 = _parse_float(_first_present(raw_row, ("bwd_pkts",)))
        fb, e3 = _parse_float(_first_present(raw_row, ("fwd_bytes",)))
        bb, e4 = _parse_float(_first_present(raw_row, ("bwd_bytes",)))
        proto = _map_protocol(_first_present(raw_row, ("protocol",)))
        cstate = _first_present(raw_row, ("conn_state_group", "fwd_conn_state_group"))
        cstate = str(cstate).strip().lower() if cstate not in (None, "") else None
        is_unidir = _parse_bool(_first_present(raw_row, ("is_unidirectional",)))
        if is_unidir is None:
            is_unidir = target_profile == FeatureProfile.UNIDIR
    elif dataset_key == "ton_iot":
        dur_s, e0 = _parse_float(_first_present(raw_row, ("duration",)))
        dur_ms = dur_s * 1000.0 if dur_s is not None else None
        fp, e1 = _parse_float(_first_present(raw_row, ("src_pkts", "orig_pkts", "fwd_pkts")))
        bp, e2 = _parse_float(_first_present(raw_row, ("dst_pkts", "resp_pkts", "bwd_pkts")))
        fb, e3 = _parse_float(_first_present(raw_row, ("src_bytes", "orig_bytes", "fwd_bytes")))
        bb, e4 = _parse_float(_first_present(raw_row, ("dst_bytes", "resp_bytes", "bwd_bytes")))
        proto = _map_protocol(_first_present(raw_row, ("proto", "protocol")))
        cstate = _map_conn_state(_first_present(raw_row, ("conn_state",)))
        is_unidir = target_profile == FeatureProfile.UNIDIR
    elif dataset_key == "unsw_nb15":
        dur_s, e0 = _parse_float(_first_present(raw_row, ("dur", "duration")))
        dur_ms = dur_s * 1000.0 if dur_s is not None else None
        fp, e1 = _parse_float(_first_present(raw_row, ("spkts", "fwd_pkts")))
        bp, e2 = _parse_float(_first_present(raw_row, ("dpkts", "bwd_pkts")))
        fb, e3 = _parse_float(_first_present(raw_row, ("sbytes", "fwd_bytes")))
        bb, e4 = _parse_float(_first_present(raw_row, ("dbytes", "bwd_bytes")))
        proto = _map_protocol(_first_present(raw_row, ("proto", "protocol")))
        cstate = _map_conn_state(_first_present(raw_row, ("state",)))
        is_unidir = target_profile == FeatureProfile.UNIDIR
    elif dataset_key == "cicids2017_clean":
        dur_us, e0 = _parse_float(_first_present(raw_row, ("flow duration", "duration_us")))
        dur_ms = (
            dur_us / 1000.0
            if dur_us is not None
            else _parse_float(_first_present(raw_row, ("duration_ms",)))[0]
        )
        fp, e1 = _parse_float(
            _first_present(raw_row, ("total fwd packets", "tot fwd pkts", "fwd_pkts"))
        )
        bp, e2 = _parse_float(
            _first_present(raw_row, ("total backward packets", "tot bwd pkts", "bwd_pkts"))
        )
        fb, e3 = _parse_float(
            _first_present(raw_row, ("total length of fwd packets", "totlen fwd pkts", "fwd_bytes"))
        )
        bb, e4 = _parse_float(
            _first_present(
                raw_row, ("total length of bwd packets", "totlen bwd pkts", "bwd_bytes")
            )
        )
        proto = _map_protocol(_first_present(raw_row, ("protocol",)))
        cstate = "other"
        raw_cstate = _first_present(raw_row, ("conn_state_group",))
        if raw_cstate not in (None, ""):
            cstate = str(raw_cstate).strip().lower()
        is_unidir = target_profile == FeatureProfile.UNIDIR
    else:
        raise DatasetPreparationError(f"Unsupported dataset_key: {dataset_key}")

    raw_label_val = _first_present(raw_row, ("label", "attack_cat", "type"))
    if dataset_key == "ton_iot" and _first_present(raw_row, ("type",)) not in (None, ""):
        raw_label_val = _first_present(raw_row, ("type",))
    elif dataset_key == "unsw_nb15" and _first_present(raw_row, ("attack_cat",)) not in (None, ""):
        raw_label_val = _first_present(raw_row, ("attack_cat",))

    raw_label_str = str(raw_label_val).strip() if raw_label_val is not None else ""
    norm_enum = normalize_attack_label(raw_label_val)
    if norm_enum is None:
        return None, raw_label_str or None, None, None, "missing_or_invalid_label"

    if any(err == "non_finite" or err == "invalid_float" for err in (e0, e1, e2, e3, e4)):
        return None, raw_label_str, norm_enum.value, None, "non_finite_or_invalid_numeric"

    if dur_ms is None or dur_ms < 0 or any(v is not None and v < 0 for v in (fp, bp, fb, bb)):
        return None, raw_label_str, norm_enum.value, None, "missing_or_negative_core_metric"

    if fp is None or fb is None:
        return None, raw_label_str, norm_enum.value, None, "missing_required_features"

    if not is_unidir and (bp is None or bb is None):
        return None, raw_label_str, norm_enum.value, None, "missing_backward_flow_features"

    tot_pkts = fp if is_unidir else (fp + (bp or 0.0))
    tot_bytes = fb if is_unidir else (fb + (bb or 0.0))
    pkt_rate = compute_safe_rate(tot_pkts, dur_ms)
    byte_rate = compute_safe_rate(tot_bytes, dur_ms)
    fwd_mean = (fb / fp) if fp > 0 else 0.0
    bwd_mean = ((bb or 0.0) / bp) if (not is_unidir and bp and bp > 0) else (0.0 if not is_unidir else None)

    record: dict[str, Any] = {
        "duration_ms": float(dur_ms),
        "fwd_pkts": float(fp),
        "fwd_bytes": float(fb),
        "pkt_rate": float(pkt_rate),
        "byte_rate": float(byte_rate),
        "fwd_mean_pkt_len": float(fwd_mean),
        "protocol": proto,
        "is_unidirectional": bool(is_unidir),
    }

    if is_unidir:
        record["fwd_conn_state_group"] = cstate
    else:
        record["bwd_pkts"] = float(bp or 0.0)
        record["bwd_bytes"] = float(bb or 0.0)
        record["bwd_mean_pkt_len"] = float(bwd_mean or 0.0)
        record["fwd_bwd_pkt_ratio"] = float(fp / max(bp or 0.0, 1.0))
        record["fwd_bwd_byte_ratio"] = float(fb / max(bb or 0.0, 1.0))
        record["conn_state_group"] = cstate

    if target_profile == FeatureProfile.RICH_PCAP:
        rich_candidates = {
            "iat_mean_ms": ("flow iat mean", "iat_mean_ms"),
            "iat_std_ms": ("flow iat std", "iat_std_ms"),
            "iat_max_ms": ("flow iat max", "iat_max_ms"),
            "fwd_pkt_len_std": ("fwd packet length std", "fwd_pkt_len_std"),
            "bwd_pkt_len_std": ("bwd packet length std", "bwd_pkt_len_std"),
            "syn_flag_ratio": ("syn_flag_ratio", "syn flag count"),
            "ack_flag_ratio": ("ack_flag_ratio", "ack flag count"),
            "rst_flag_ratio": ("rst_flag_ratio", "rst flag count"),
            "fin_flag_ratio": ("fin_flag_ratio", "fin flag count"),
            "psh_flag_ratio": ("psh_flag_ratio", "psh flag count"),
        }
        for target_col, cands in rich_candidates.items():
            val, err = _parse_float(_first_present(raw_row, cands))
            if err is not None or val is None:
                return None, raw_label_str, norm_enum.value, None, "missing_rich_pcap_features"
            if target_col.endswith("_ratio") and _first_present(raw_row, (target_col,)) is None:
                if tot_pkts > 0:
                    val = min(val / tot_pkts, 1.0)
                else:
                    return None, raw_label_str, norm_enum.value, None, "invalid_flag_count_denominator"
            if "iat_" in target_col and cands[0].startswith("flow iat") and _first_present(raw_row, (target_col,)) is None:
                val = val / 1000.0
            record[target_col] = float(val)

    readiness = evaluate_feature_readiness(record, target_profile)
    if not readiness.is_eligible:
        return None, raw_label_str, norm_enum.value, None, "incomplete_feature_readiness"

    ts_epoch = _parse_timestamp_epoch(
        _first_present(raw_row, ("ts_start_utc", "timestamp", "stime", "ts"))
    )
    group_val = _first_present(raw_row, ("group_id", "capture_id", "session_id", "src_ip", "srcip"))
    record["_ts_epoch"] = ts_epoch
    record["_group_id"] = str(group_val).strip() if group_val not in (None, "") else None
    record["_raw_label"] = raw_label_str
    record["_normalized_label"] = norm_enum.value
    return record, raw_label_str, norm_enum.value, ts_epoch, None


def _iter_source_rows(path: Path, batch_size: int = 10_000) -> Iterator[dict[str, Any]]:
    suffix = path.suffix.lower()
    if suffix == ".parquet":
        pf = pq.ParquetFile(path)
        for batch in pf.iter_batches(batch_size=batch_size):
            for row in batch.to_pylist():
                yield row
        return
    if suffix == ".csv":
        with open(path, encoding="utf-8", errors="replace", newline="") as fh:
            reader = csv.DictReader(fh)
            for row in reader:
                yield dict(row)
        return
    raise DatasetPreparationError(f"Unsupported file format '{path.suffix}'; expected .csv or .parquet")


def _feature_fingerprint(record: Mapping[str, Any], profile: FeatureProfile) -> str:
    cols = PROFILE_FEATURES[profile]
    vals = []
    for col in cols:
        v = record.get(col)
        if isinstance(v, float):
            vals.append(f"{v:.6g}")
        else:
            vals.append(str(v))
    return hashlib.sha256("|".join(vals).encode("utf-8")).hexdigest()


def prepare_dataset(
    *,
    dataset_key: str,
    source_paths: list[Path],
    output_dir: Path,
    feature_profile: FeatureProfile | None = None,
    deduplicate: bool = True,
    chunk_size: int = 20_000,
) -> PreparedDatasetManifest:
    """Stream raw dataset files into a validated, deduplicated CNES v1 Parquet + manifest."""
    if dataset_key not in DATASET_SPECS:
        raise DatasetPreparationError(f"Unknown dataset_key '{dataset_key}'")
    if not source_paths:
        raise DatasetPreparationError("At least one source file path is required")

    spec = DATASET_SPECS[dataset_key]
    target_profile = feature_profile or spec.feature_profile
    if (
        dataset_key in {"ton_iot", "unsw_nb15"}
        and target_profile == FeatureProfile.RICH_PCAP
    ):
        raise DatasetPreparationError(
            f"Dataset '{dataset_key}' lacks packet-level fields required by {FeatureProfile.RICH_PCAP.value}"
        )

    output_dir = output_dir.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    parquet_path = output_dir / f"{dataset_key}_{target_profile.value}.parquet"
    manifest_path = output_dir / f"{dataset_key}_{target_profile.value}.manifest.json"

    source_meta: list[dict[str, Any]] = []
    for src in source_paths:
        resolved = src.resolve()
        if not resolved.is_file():
            raise DatasetPreparationError(f"Source dataset file not found: {src}")
        source_meta.append(
            {
                "filename": resolved.name,
                "size_bytes": resolved.stat().st_size,
                "sha256": _sha256_file(resolved),
            }
        )

    feature_cols = PROFILE_FEATURES[target_profile]
    arrow_fields: list[pa.Field] = []
    for col in feature_cols:
        if col in {"protocol", "conn_state_group", "fwd_conn_state_group"}:
            arrow_fields.append(pa.field(col, pa.string(), nullable=False))
        elif col == "is_unidirectional":
            arrow_fields.append(pa.field(col, pa.bool_(), nullable=False))
        else:
            arrow_fields.append(pa.field(col, pa.float32(), nullable=False))
    arrow_fields.extend(
        [
            pa.field("raw_label", pa.string(), nullable=False),
            pa.field("normalized_label", pa.string(), nullable=False),
            pa.field("ts_epoch", pa.float64(), nullable=True),
            pa.field("group_id", pa.string(), nullable=True),
            pa.field("row_fingerprint", pa.string(), nullable=False),
        ]
    )
    schema = pa.schema(arrow_fields)

    total_read = 0
    accepted = 0
    rejected = 0
    duplicates_removed = 0
    rejection_counts: Counter[str] = Counter()
    missing_counts: Counter[str] = Counter()
    raw_label_counts: Counter[str] = Counter()
    norm_label_counts: Counter[str] = Counter()
    seen_fps: set[str] = set()
    buffer: list[dict[str, Any]] = []

    tmp_pq = output_dir / f".tmp_{uuid.uuid4().hex}.parquet"
    writer = pq.ParquetWriter(tmp_pq, schema, compression="snappy")
    try:
        for src in source_paths:
            for raw_row in _iter_source_rows(src.resolve(), batch_size=chunk_size):
                total_read += 1
                adapted, raw_lbl, norm_lbl, _ts, err = _adapt_row_to_cnes(
                    raw_row, dataset_key, target_profile
                )
                if raw_lbl:
                    raw_label_counts[raw_lbl] += 1
                if err is not None or adapted is None:
                    rejected += 1
                    rejection_counts[err or "unknown_rejection"] += 1
                    continue

                fp = _feature_fingerprint(adapted, target_profile)
                if deduplicate and fp in seen_fps:
                    duplicates_removed += 1
                    continue
                seen_fps.add(fp)

                row_out = {col: adapted[col] for col in feature_cols}
                row_out["raw_label"] = adapted["_raw_label"]
                row_out["normalized_label"] = adapted["_normalized_label"]
                row_out["ts_epoch"] = adapted["_ts_epoch"]
                row_out["group_id"] = adapted["_group_id"]
                row_out["row_fingerprint"] = fp
                buffer.append(row_out)
                accepted += 1
                norm_label_counts[norm_lbl or AttackTaxonomy.OTHER_ATTACK.value] += 1

                if len(buffer) >= chunk_size:
                    writer.write_table(pa.Table.from_pylist(buffer, schema=schema))
                    buffer.clear()

        if buffer:
            writer.write_table(pa.Table.from_pylist(buffer, schema=schema))
            buffer.clear()
        writer.close()
    except Exception:
        writer.close()
        if tmp_pq.exists():
            tmp_pq.unlink()
        raise

    if accepted == 0:
        if tmp_pq.exists():
            tmp_pq.unlink()
        raise DatasetPreparationError(
            f"Dataset preparation produced 0 valid rows (rejected={rejected}, reasons={dict(rejection_counts)})"
        )

    tmp_pq.replace(parquet_path)
    pq_sha = _sha256_file(parquet_path)
    now_iso = datetime.now(UTC).isoformat()

    warnings: list[str] = []
    if len(norm_label_counts) < 2:
        warnings.append("Only one normalized class present; supervised classification requires >= 2 classes.")
    if duplicates_removed > 0:
        warnings.append(f"Removed {duplicates_removed} exact duplicate feature vectors.")

    manifest_payload = {
        "dataset_key": dataset_key,
        "display_name": spec.display_name,
        "source_name": spec.source_name,
        "license_type": spec.license_type,
        "extractor_tool": spec.extractor_tool,
        "feature_profile": target_profile.value,
        "schema_version": FEATURE_SCHEMA_VERSION,
        "source_files": source_meta,
        "total_rows_read": total_read,
        "accepted_rows": accepted,
        "rejected_rows": rejected,
        "duplicate_rows_removed": duplicates_removed,
        "rejection_reasons": dict(rejection_counts),
        "missing_field_counts": dict(missing_counts),
        "raw_label_counts": dict(raw_label_counts),
        "normalized_label_counts": dict(norm_label_counts),
        "parquet_filename": parquet_path.name,
        "parquet_sha256": pq_sha,
        "created_at_utc": now_iso,
        "limitations_md": spec.limitations_md,
        "warnings": warnings,
    }
    manifest_bytes = json.dumps(manifest_payload, indent=2, sort_keys=True).encode("utf-8")
    manifest_path.write_bytes(manifest_bytes)
    manifest_sha = hashlib.sha256(manifest_bytes).hexdigest()

    return PreparedDatasetManifest(
        dataset_key=dataset_key,
        feature_profile=target_profile,
        schema_version=FEATURE_SCHEMA_VERSION,
        extractor_tool=spec.extractor_tool,
        source_files=source_meta,
        total_rows_read=total_read,
        accepted_rows=accepted,
        rejected_rows=rejected,
        duplicate_rows_removed=duplicates_removed,
        rejection_reasons=dict(rejection_counts),
        missing_field_counts=dict(missing_counts),
        raw_label_counts=dict(raw_label_counts),
        normalized_label_counts=dict(norm_label_counts),
        parquet_path=str(parquet_path),
        parquet_sha256=pq_sha,
        manifest_path=str(manifest_path),
        manifest_sha256=manifest_sha,
        created_at_utc=now_iso,
        limitations_md=spec.limitations_md,
        warnings=warnings,
    )
