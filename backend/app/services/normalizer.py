"""Canonical CNES v1 normalisation reusing shared cybersentinel_core contracts.

Design invariants:
- NEVER silently zero-fills unavailable features; unavailable values remain None.
- Preserves original timestamps, units, source provenance, and extractor_tool.
- Keeps non-ML identifiers (src_ip, dst_ip, ports, timestamps) outside `features`.
"""

from __future__ import annotations

import math
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from cybersentinel_core import (
    FeatureProfile,
    SourceFormat,
    compute_safe_rate,
    evaluate_feature_readiness,
    select_best_profile,
    truncate_untrusted_telemetry,
)

from app.services.streaming_parser import ParsedRecord
from app.services.timestamps import TimestampError, parse_event_timestamp

FEATURE_SCHEMA_VERSION = "cnes_v1"

ORIGINAL_UNITS: dict[str, str] = {
    "duration_ms": "milliseconds",
    "fwd_bytes": "bytes",
    "bwd_bytes": "bytes",
    "pkt_rate": "packets_per_second",
    "byte_rate": "bytes_per_second",
    "iat_mean_ms": "milliseconds",
    "iat_std_ms": "milliseconds",
    "iat_max_ms": "milliseconds",
}

# Documented availability matrix matching docs/DATASET_RESEARCH.md
FEATURE_AVAILABILITY_MATRIX: dict[str, dict[str, str]] = {
    "zeek_json": {
        "cnes_v1_minimal": "supported_when_bidirectional_counters_present",
        "cnes_v1_unidir": "supported_when_reverse_counters_absent",
        "cnes_v1_rich_pcap": "unavailable (no iat_std/max, pkt_len_std, or per-flag ratios)",
    },
    "suricata_eve": {
        "cnes_v1_minimal": "supported_for_flow_events",
        "cnes_v1_unidir": "supported_when_toclient_counters_absent",
        "cnes_v1_rich_pcap": "unavailable (alert/dns/tls lack packet-level flow stats)",
    },
    "csv": {
        "cnes_v1_minimal": "supported (TON_IoT, UNSW-NB15, cleaned CICIDS2017)",
        "cnes_v1_unidir": "supported_when_reverse_columns_absent",
        "cnes_v1_rich_pcap": "supported_only_for_cicflowmeter_rich_columns",
    },
}


@dataclass(frozen=True)
class NormalizedEventRecord:
    ingestion_id: uuid.UUID
    source_record_ref: str
    source_format: SourceFormat
    extractor_tool: str
    feature_schema_version: str
    feature_profile: FeatureProfile | None
    is_eligible: bool
    ts_start_utc: str | None
    src_ip: str | None
    dst_ip: str | None
    src_port: int | None
    dst_port: int | None
    protocol_raw: str | None
    direction: str
    features: dict[str, Any]
    missing_features: tuple[str, ...] = field(default_factory=tuple)
    invalid_features: tuple[str, ...] = field(default_factory=tuple)
    protocol_meta: dict[str, Any] = field(default_factory=dict)
    type_errors: tuple[str, ...] = field(default_factory=tuple)
    units: dict[str, str] = field(default_factory=lambda: dict(ORIGINAL_UNITS))


def _to_float(val: Any, field_name: str, errors: list[str]) -> float | None:
    if val is None or val == "" or val == "-":
        return None
    if isinstance(val, bool):
        errors.append(f"invalid_type:{field_name}")
        return None
    try:
        num = float(val)
    except (TypeError, ValueError):
        errors.append(f"invalid_float:{field_name}")
        return None
    if math.isnan(num) or math.isinf(num):
        errors.append(f"non_finite:{field_name}")
        return None
    return num


def _to_int(val: Any, field_name: str, errors: list[str]) -> int | None:
    f = _to_float(val, field_name, errors)
    if f is None:
        return None
    if f < 0:
        errors.append(f"negative_value:{field_name}")
        return None
    return round(f)


def _map_conn_state_group(raw: Any) -> str | None:
    if raw is None or raw == "" or raw == "-":
        return None
    s = str(raw).strip().upper()
    if s in {"SF", "FIN", "CON", "ESTABLISHED"}:
        return "established"
    if s in {"REJ", "RSTO", "RSTR", "RSTOS0", "RSTRH", "RST"}:
        return "reset_or_rejected"
    if s in {"S0", "SH", "SHR", "INT", "REQ", "ONE_WAY"}:
        return "one_way"
    return "other"


def _parse_source_timestamp(
    val: Any,
    *,
    meta: dict[str, Any],
    errors: list[str],
    unit: str | None = None,
    dayfirst: bool | None = None,
    source_tz: str | None = None,
) -> str | None:
    """Strictly parse event time to UTC ISO-8601. Never substitutes wall-clock/ingestion time."""
    if val is None or val == "" or val == "-":
        return None
    try:
        parsed = parse_event_timestamp(
            val, unit=unit, dayfirst=dayfirst, source_tz=source_tz
        )
    except TimestampError as exc:
        errors.append(f"timestamp:{exc.code}")
        meta["timestamp_raw"] = truncate_untrusted_telemetry(str(val), 64)
        meta["timestamp_error"] = exc.code
        return None
    meta["timestamp_raw"] = truncate_untrusted_telemetry(parsed.raw_value, 64)
    meta["timestamp_format"] = parsed.source_format
    meta["timestamp_had_timezone"] = parsed.had_timezone
    return parsed.iso_utc


def _build_derived_features(
    *,
    duration_ms: float | None,
    fwd_pkts: float | None,
    bwd_pkts: float | None,
    fwd_bytes: float | None,
    bwd_bytes: float | None,
    protocol: str | None,
    conn_state_group: str | None,
    is_unidirectional: bool,
    rich_extras: dict[str, float | None] | None = None,
    errors: list[str],
) -> dict[str, Any]:
    if duration_ms is not None and duration_ms < 0:
        errors.append("negative_duration_ms")
        duration_ms = None

    total_pkts: float | None = None
    if fwd_pkts is not None:
        total_pkts = fwd_pkts if is_unidirectional else (fwd_pkts + bwd_pkts if bwd_pkts is not None else None)
    total_bytes: float | None = None
    if fwd_bytes is not None:
        total_bytes = (
            fwd_bytes if is_unidirectional else (fwd_bytes + bwd_bytes if bwd_bytes is not None else None)
        )

    pkt_rate: float | None = None
    byte_rate: float | None = None
    if duration_ms is not None and total_pkts is not None:
        pkt_rate = compute_safe_rate(total_pkts, duration_ms)
    if duration_ms is not None and total_bytes is not None:
        byte_rate = compute_safe_rate(total_bytes, duration_ms)

    fwd_mean = (fwd_bytes / fwd_pkts) if (fwd_bytes is not None and fwd_pkts and fwd_pkts > 0) else None
    bwd_mean = (bwd_bytes / bwd_pkts) if (bwd_bytes is not None and bwd_pkts and bwd_pkts > 0) else None

    pkt_ratio = (fwd_pkts / max(bwd_pkts, 1.0)) if (fwd_pkts is not None and bwd_pkts is not None) else None
    byte_ratio = (
        (fwd_bytes / max(bwd_bytes, 1.0)) if (fwd_bytes is not None and bwd_bytes is not None) else None
    )

    feats: dict[str, Any] = {
        "duration_ms": duration_ms,
        "fwd_pkts": fwd_pkts,
        "bwd_pkts": bwd_pkts,
        "fwd_bytes": fwd_bytes,
        "bwd_bytes": bwd_bytes,
        "pkt_rate": pkt_rate,
        "byte_rate": byte_rate,
        "fwd_mean_pkt_len": fwd_mean,
        "bwd_mean_pkt_len": bwd_mean,
        "fwd_bwd_pkt_ratio": pkt_ratio,
        "fwd_bwd_byte_ratio": byte_ratio,
        "protocol": protocol.lower() if protocol else None,
        "conn_state_group": conn_state_group,
        "fwd_conn_state_group": conn_state_group if is_unidirectional else None,
        "is_unidirectional": is_unidirectional,
    }
    if rich_extras:
        feats.update(rich_extras)
    return feats


def _finalize_record(
    *,
    ingestion_id: uuid.UUID,
    record: ParsedRecord,
    ts_start_utc: str | None,
    src_ip: str | None,
    dst_ip: str | None,
    src_port: int | None,
    dst_port: int | None,
    protocol_raw: str | None,
    direction: str,
    features: dict[str, Any],
    protocol_meta: dict[str, Any],
    errors: list[str],
) -> NormalizedEventRecord:
    is_unidir = bool(features.get("is_unidirectional", False))
    selected = select_best_profile(features, is_unidirectional=is_unidir)
    eval_profile = selected or (FeatureProfile.UNIDIR if is_unidir else FeatureProfile.MINIMAL)
    report = evaluate_feature_readiness(features, eval_profile)
    return NormalizedEventRecord(
        ingestion_id=ingestion_id,
        source_record_ref=record.record_ref,
        source_format=record.source_format,
        extractor_tool=record.extractor_tool,
        feature_schema_version=FEATURE_SCHEMA_VERSION,
        feature_profile=selected,
        is_eligible=(selected is not None and len(errors) == 0),
        ts_start_utc=ts_start_utc,
        src_ip=truncate_untrusted_telemetry(src_ip, 64) if src_ip else None,
        dst_ip=truncate_untrusted_telemetry(dst_ip, 64) if dst_ip else None,
        src_port=src_port,
        dst_port=dst_port,
        protocol_raw=truncate_untrusted_telemetry(protocol_raw, 16) if protocol_raw else None,
        direction=direction,
        features=features,
        missing_features=report.missing_features,
        invalid_features=report.invalid_features,
        protocol_meta=protocol_meta,
        type_errors=tuple(errors),
    )


def _normalize_zeek(
    ingestion_id: uuid.UUID,
    record: ParsedRecord,
    *,
    timestamp_unit: str | None = None,
    timestamp_dayfirst: bool | None = None,
    timestamp_source_tz: str | None = None,
) -> NormalizedEventRecord:
    raw = record.raw_fields
    errors: list[str] = []

    dur_sec = _to_float(raw.get("duration"), "duration", errors)
    duration_ms = dur_sec * 1000.0 if dur_sec is not None else None
    fwd_pkts = _to_float(raw.get("orig_pkts"), "orig_pkts", errors)
    bwd_pkts = _to_float(raw.get("resp_pkts"), "resp_pkts", errors)
    fwd_bytes = _to_float(raw.get("orig_bytes"), "orig_bytes", errors)
    bwd_bytes = _to_float(raw.get("resp_bytes"), "resp_bytes", errors)
    proto = str(raw["proto"]) if raw.get("proto") not in (None, "", "-") else None
    conn_state_group = _map_conn_state_group(raw.get("conn_state"))
    is_unidir = bwd_pkts is None and bwd_bytes is None

    features = _build_derived_features(
        duration_ms=duration_ms,
        fwd_pkts=fwd_pkts,
        bwd_pkts=bwd_pkts,
        fwd_bytes=fwd_bytes,
        bwd_bytes=bwd_bytes,
        protocol=proto,
        conn_state_group=conn_state_group,
        is_unidirectional=is_unidir,
        errors=errors,
    )

    meta: dict[str, Any] = {}
    if raw.get("uid"):
        meta["zeek_uid"] = truncate_untrusted_telemetry(str(raw["uid"]), 64)
    if raw.get("service"):
        meta["service"] = truncate_untrusted_telemetry(str(raw["service"]), 32)
    if raw.get("query"):
        meta["dns_query"] = truncate_untrusted_telemetry(str(raw["query"]), 255)
    if raw.get("server_name"):
        meta["tls_sni"] = truncate_untrusted_telemetry(str(raw["server_name"]), 255)

    return _finalize_record(
        ingestion_id=ingestion_id,
        record=record,
        ts_start_utc=_parse_source_timestamp(
            raw.get("ts"),
            meta=meta,
            errors=errors,
            unit=timestamp_unit,
            dayfirst=timestamp_dayfirst,
            source_tz=timestamp_source_tz,
        ),
        src_ip=str(raw.get("id.orig_h")) if raw.get("id.orig_h") else None,
        dst_ip=str(raw.get("id.resp_h")) if raw.get("id.resp_h") else None,
        src_port=_to_int(raw.get("id.orig_p"), "id.orig_p", errors),
        dst_port=_to_int(raw.get("id.resp_p"), "id.resp_p", errors),
        protocol_raw=proto,
        direction="unidirectional" if is_unidir else "unknown",
        features=features,
        protocol_meta=meta,
        errors=errors,
    )


def _normalize_suricata(
    ingestion_id: uuid.UUID,
    record: ParsedRecord,
    *,
    timestamp_unit: str | None = None,
    timestamp_dayfirst: bool | None = None,
    timestamp_source_tz: str | None = None,
) -> NormalizedEventRecord:
    raw = record.raw_fields
    errors: list[str] = []
    flow = raw.get("flow") if isinstance(raw.get("flow"), dict) else {}

    fwd_pkts = _to_float(flow.get("pkts_toserver"), "flow.pkts_toserver", errors)
    bwd_pkts = _to_float(flow.get("pkts_toclient"), "flow.pkts_toclient", errors)
    fwd_bytes = _to_float(flow.get("bytes_toserver"), "flow.bytes_toserver", errors)
    bwd_bytes = _to_float(flow.get("bytes_toclient"), "flow.bytes_toclient", errors)

    duration_ms: float | None = None
    if flow.get("start") and flow.get("end"):
        try:
            t0 = datetime.fromisoformat(str(flow["start"]))
            t1 = datetime.fromisoformat(str(flow["end"]))
            duration_ms = (t1 - t0).total_seconds() * 1000.0
        except ValueError:
            errors.append("invalid_flow_timestamps")

    proto = str(raw["proto"]) if raw.get("proto") not in (None, "") else None
    conn_state_group = _map_conn_state_group(flow.get("state"))
    is_unidir = bool(flow) and bwd_pkts is None and bwd_bytes is None

    features = _build_derived_features(
        duration_ms=duration_ms,
        fwd_pkts=fwd_pkts,
        bwd_pkts=bwd_pkts,
        fwd_bytes=fwd_bytes,
        bwd_bytes=bwd_bytes,
        protocol=proto,
        conn_state_group=conn_state_group,
        is_unidirectional=is_unidir,
        errors=errors,
    )

    meta: dict[str, Any] = {"event_type": truncate_untrusted_telemetry(str(raw.get("event_type")), 32)}
    if isinstance(raw.get("alert"), dict):
        alert = raw["alert"]
        meta["suricata_sid"] = alert.get("signature_id")
        meta["suricata_signature"] = truncate_untrusted_telemetry(
            str(alert.get("signature", "")), 255
        )
        meta["suricata_severity"] = alert.get("severity")

    return _finalize_record(
        ingestion_id=ingestion_id,
        record=record,
        ts_start_utc=_parse_source_timestamp(
            raw.get("timestamp"),
            meta=meta,
            errors=errors,
            unit=timestamp_unit,
            dayfirst=timestamp_dayfirst,
            source_tz=timestamp_source_tz,
        ),
        src_ip=str(raw.get("src_ip")) if raw.get("src_ip") else None,
        dst_ip=str(raw.get("dest_ip")) if raw.get("dest_ip") else None,
        src_port=_to_int(raw.get("src_port"), "src_port", errors),
        dst_port=_to_int(raw.get("dest_port"), "dest_port", errors),
        protocol_raw=proto,
        direction="unidirectional" if is_unidir else "unknown",
        features=features,
        protocol_meta=meta,
        errors=errors,
    )


def _pick(raw: dict[str, Any], *keys: str) -> Any:
    lower_map = {k.strip().lower(): v for k, v in raw.items()}
    for key in keys:
        if key in lower_map:
            return lower_map[key]
    return None


def _normalize_csv(
    ingestion_id: uuid.UUID,
    record: ParsedRecord,
    *,
    timestamp_unit: str | None = None,
    timestamp_dayfirst: bool | None = None,
    timestamp_source_tz: str | None = None,
) -> NormalizedEventRecord:
    raw = record.raw_fields
    errors: list[str] = []

    # Handle CICFlowMeter microseconds vs Zeek/UNSW seconds/ms
    raw_cic_dur = _pick(raw, "flow duration")
    if raw_cic_dur is not None:
        dur_us = _to_float(raw_cic_dur, "flow duration", errors)
        duration_ms = (dur_us / 1000.0) if dur_us is not None else None
    else:
        raw_dur = _pick(raw, "duration_ms")
        if raw_dur is not None:
            duration_ms = _to_float(raw_dur, "duration_ms", errors)
        else:
            dur_s = _to_float(_pick(raw, "duration", "dur"), "duration", errors)
            duration_ms = (dur_s * 1000.0) if dur_s is not None else None

    fwd_pkts = _to_float(_pick(raw, "fwd_pkts", "src_pkts", "spkts", "total fwd packets"), "fwd_pkts", errors)
    bwd_pkts = _to_float(
        _pick(raw, "bwd_pkts", "dst_pkts", "dpkts", "total backward packets"), "bwd_pkts", errors
    )
    fwd_bytes = _to_float(
        _pick(raw, "fwd_bytes", "src_bytes", "sbytes", "total length of fwd packets"), "fwd_bytes", errors
    )
    bwd_bytes = _to_float(
        _pick(raw, "bwd_bytes", "dst_bytes", "dbytes", "total length of bwd packets"), "bwd_bytes", errors
    )
    proto_val = _pick(raw, "protocol", "proto")
    proto = str(proto_val).strip() if proto_val not in (None, "", "-") else None
    state_raw = _pick(raw, "conn_state_group", "conn_state", "state")
    conn_state_group = _map_conn_state_group(state_raw)
    is_unidir = bwd_pkts is None and bwd_bytes is None

    # Optional rich-PCAP / CICFlowMeter extensions (included ONLY when actually present)
    rich_extras: dict[str, float | None] = {}
    rich_mapping = {
        "iat_mean_ms": ("iat_mean_ms", "flow iat mean"),
        "iat_std_ms": ("iat_std_ms", "flow iat std"),
        "iat_max_ms": ("iat_max_ms", "flow iat max"),
        "fwd_pkt_len_std": ("fwd_pkt_len_std", "fwd packet length std"),
        "bwd_pkt_len_std": ("bwd_pkt_len_std", "bwd packet length std"),
        "syn_flag_ratio": ("syn_flag_ratio", "syn flag count"),
        "ack_flag_ratio": ("ack_flag_ratio", "ack flag count"),
        "rst_flag_ratio": ("rst_flag_ratio", "rst flag count"),
        "fin_flag_ratio": ("fin_flag_ratio", "fin flag count"),
        "psh_flag_ratio": ("psh_flag_ratio", "psh flag count"),
    }
    has_any_rich = False
    for target, aliases in rich_mapping.items():
        val = _pick(raw, *aliases)
        if val is not None:
            has_any_rich = True
            num = _to_float(val, target, errors)
            # Convert CICFlowMeter IAT microseconds -> milliseconds when column name is "flow iat *"
            if num is not None and target.startswith("iat_") and _pick(raw, "flow iat mean") is not None:
                num = num / 1000.0
            rich_extras[target] = num

    features = _build_derived_features(
        duration_ms=duration_ms,
        fwd_pkts=fwd_pkts,
        bwd_pkts=bwd_pkts,
        fwd_bytes=fwd_bytes,
        bwd_bytes=bwd_bytes,
        protocol=proto,
        conn_state_group=conn_state_group,
        is_unidirectional=is_unidir,
        rich_extras=rich_extras if has_any_rich else None,
        errors=errors,
    )

    src_ip_val = _pick(raw, "src_ip", "source ip", "srcip", "saddr")
    dst_ip_val = _pick(raw, "dst_ip", "destination ip", "dstip", "daddr")
    ts_val = _pick(raw, "ts_start_utc", "timestamp", "stime")
    meta: dict[str, Any] = {}

    return _finalize_record(
        ingestion_id=ingestion_id,
        record=record,
        ts_start_utc=_parse_source_timestamp(
            ts_val,
            meta=meta,
            errors=errors,
            unit=timestamp_unit,
            dayfirst=timestamp_dayfirst,
            source_tz=timestamp_source_tz,
        ),
        src_ip=str(src_ip_val) if src_ip_val else None,
        dst_ip=str(dst_ip_val) if dst_ip_val else None,
        src_port=_to_int(_pick(raw, "src_port", "source port", "sport"), "src_port", errors),
        dst_port=_to_int(_pick(raw, "dst_port", "destination port", "dsport", "dport"), "dst_port", errors),
        protocol_raw=proto,
        direction="unidirectional" if is_unidir else "unknown",
        features=features,
        protocol_meta=meta,
        errors=errors,
    )


def normalize_record(
    ingestion_id: uuid.UUID,
    record: ParsedRecord,
    *,
    timestamp_unit: str | None = None,
    timestamp_dayfirst: bool | None = None,
    timestamp_source_tz: str | None = None,
) -> NormalizedEventRecord:
    """Normalize a single ParsedRecord into canonical CNES v1 without zero-filling missingness."""
    if record.source_format == SourceFormat.ZEEK_JSON:
        return _normalize_zeek(
            ingestion_id,
            record,
            timestamp_unit=timestamp_unit,
            timestamp_dayfirst=timestamp_dayfirst,
            timestamp_source_tz=timestamp_source_tz,
        )
    if record.source_format == SourceFormat.SURICATA_EVE:
        return _normalize_suricata(
            ingestion_id,
            record,
            timestamp_unit=timestamp_unit,
            timestamp_dayfirst=timestamp_dayfirst,
            timestamp_source_tz=timestamp_source_tz,
        )
    if record.source_format == SourceFormat.CSV:
        return _normalize_csv(
            ingestion_id,
            record,
            timestamp_unit=timestamp_unit,
            timestamp_dayfirst=timestamp_dayfirst,
            timestamp_source_tz=timestamp_source_tz,
        )
    raise ValueError(f"Unsupported source format for normalization: {record.source_format}")
