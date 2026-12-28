"""Strictly causal escalation_v1 feature extractor built on D3.5 EntityWindowState & Episodes.

All queries enforce event_time <= observation_cutoff_utc so future observations can
never leak into historical predictions or training examples.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from cybersentinel_core import (
    ESCALATION_SCHEMA_VERSION,
    ESCALATION_V1_FEATURE_NAMES,
    EntityScope,
    TemporalIdentityError,
    build_entity_identity,
)
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.entities import (
    Detection,
    EntityWindowState,
    Episode,
    EpisodeDetection,
    FlaggedEvent,
)


def _as_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


@dataclass(frozen=True)
class EscalationFeatureBundle:
    episode_id: uuid.UUID
    owner_id: uuid.UUID | None
    observation_cutoff_utc: datetime
    feature_schema_version: str
    features: dict[str, float | None]
    missingness: dict[str, str]
    completeness_ratio: float
    observation_history_minutes: float
    feature_hash: str
    evidence_refs: list[dict[str, Any]] = field(default_factory=list)


def _aggregate_window_metrics(
    db: Session,
    *,
    owner_id: uuid.UUID | None,
    entity_key: str | None,
    window_seconds: int,
    cutoff_utc: datetime,
) -> dict[str, Any]:
    """Sum causal EntityWindowState buckets whose start and latest event are <= cutoff."""
    if owner_id is None or entity_key is None:
        return {"found": False}

    lookback_start = cutoff_utc - timedelta(seconds=window_seconds)
    stmt = select(EntityWindowState).where(
        EntityWindowState.owner_id == owner_id,
        EntityWindowState.entity_key == entity_key,
        EntityWindowState.window_seconds == window_seconds,
        EntityWindowState.window_start_utc >= lookback_start,
        EntityWindowState.window_start_utc <= cutoff_utc,
    )
    rows = db.execute(stmt).scalars().all()
    causal_rows = [
        r
        for r in rows
        if (r.last_event_at_utc is None or _as_utc(r.last_event_at_utc) <= cutoff_utc)  # type: ignore[operator]
    ]
    if not causal_rows:
        return {"found": False}

    flow_count = sum(r.flow_count or 0 for r in causal_rows)
    dst_ips: set[str] = set()
    dst_ports: set[int] = set()
    protocols: dict[str, int] = {}
    bytes_out = 0
    bytes_in = 0
    pkts_out = 0
    pkts_in = 0
    conn_failures = 0
    has_bytes_in = False
    has_pkts_out = False
    has_pkts_in = False
    has_failures = False
    completeness_vals: list[float] = []

    for r in causal_rows:
        bytes_out += int(r.bytes_out or 0)
        vec = r.state_vector or {}
        dst_ips.update(vec.get("dst_ip_set") or [])
        dst_ports.update(vec.get("dst_port_set") or [])
        for proto, cnt in (vec.get("protocol_distribution") or {}).items():
            protocols[str(proto)] = protocols.get(str(proto), 0) + int(cnt)
        if vec.get("bytes_in") is not None:
            has_bytes_in = True
            bytes_in += int(vec["bytes_in"])
        if vec.get("pkts_out") is not None:
            has_pkts_out = True
            pkts_out += int(vec["pkts_out"])
        if vec.get("pkts_in") is not None:
            has_pkts_in = True
            pkts_in += int(vec["pkts_in"])
        if vec.get("connection_failure_count") is not None:
            has_failures = True
            conn_failures += int(vec["connection_failure_count"])
        if vec.get("completeness_ratio") is not None:
            completeness_vals.append(float(vec["completeness_ratio"]))

    return {
        "found": True,
        "window_count": len(causal_rows),
        "flow_count": float(flow_count),
        "dst_ips": dst_ips,
        "unique_dst_ips": float(len(dst_ips)),
        "unique_dst_ports": float(len(dst_ports)),
        "protocol_count": float(len(protocols)),
        "bytes_out": float(bytes_out),
        "bytes_in": float(bytes_in) if has_bytes_in else None,
        "pkts_out": float(pkts_out) if has_pkts_out else None,
        "pkts_in": float(pkts_in) if has_pkts_in else None,
        "conn_failures": float(conn_failures) if has_failures else None,
        "completeness": (
            sum(completeness_vals) / len(completeness_vals) if completeness_vals else 0.0
        ),
        "window_ids": [str(r.id) for r in causal_rows[:25]],
    }


def _safe_ratio(num: float | None, den: float | None) -> float | None:
    if num is None or den is None or den <= 0:
        return None
    return round(num / den, 6)


def compute_feature_hash(features: dict[str, float | None], cutoff_utc: datetime) -> str:
    payload = {
        "schema": ESCALATION_SCHEMA_VERSION,
        "cutoff": cutoff_utc.astimezone(UTC).isoformat(),
        "features": {k: features.get(k) for k in ESCALATION_V1_FEATURE_NAMES},
    }
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def extract_escalation_features(
    db: Session,
    *,
    episode: Episode,
    observation_cutoff_utc: datetime,
) -> EscalationFeatureBundle:
    """Build strictly causal escalation_v1 features for an Episode up to cutoff."""
    cutoff_utc = _as_utc(observation_cutoff_utc)
    assert cutoff_utc is not None
    owner_id = episode.owner_id

    entity_key: str | None = None
    if owner_id is not None:
        try:
            entity_key, _canon_ip, _peer = build_entity_identity(
                owner_id=owner_id,
                scope=EntityScope.SRC_HOST,
                src_ip=str(episode.entity_ip),
            )
        except TemporalIdentityError:
            entity_key = None

    w60 = _aggregate_window_metrics(db, owner_id=owner_id, entity_key=entity_key, window_seconds=60, cutoff_utc=cutoff_utc)
    w300 = _aggregate_window_metrics(db, owner_id=owner_id, entity_key=entity_key, window_seconds=300, cutoff_utc=cutoff_utc)
    w900 = _aggregate_window_metrics(db, owner_id=owner_id, entity_key=entity_key, window_seconds=900, cutoff_utc=cutoff_utc)
    w3600 = _aggregate_window_metrics(db, owner_id=owner_id, entity_key=entity_key, window_seconds=3600, cutoff_utc=cutoff_utc)

    # Causal episode detections & flagged events strictly <= cutoff
    det_rows = db.execute(
        select(Detection, FlaggedEvent)
        .join(EpisodeDetection, EpisodeDetection.detection_id == Detection.id)
        .join(FlaggedEvent, FlaggedEvent.id == Detection.event_id)
        .where(
            EpisodeDetection.episode_id == episode.id,
            FlaggedEvent.ts_start_utc <= cutoff_utc,
        )
        .order_by(FlaggedEvent.ts_start_utc)
    ).all()

    distinct_event_ids = {fe.id for _d, fe in det_rows}
    evidence_tiers = {d.evidence_tier for d, _fe in det_rows if d.evidence_tier}
    affected_ips: set[str] = set()
    event_times: list[datetime] = []
    for _d, fe in det_rows:
        if fe.src_ip:
            affected_ips.add(str(fe.src_ip))
        if fe.dst_ip:
            affected_ips.add(str(fe.dst_ip))
        ts = _as_utc(fe.ts_start_utc)
        if ts is not None:
            event_times.append(ts)

    ep_start = _as_utc(episode.window_start_utc) or cutoff_utc
    ep_age_min = max(0.0, (cutoff_utc - ep_start).total_seconds() / 60.0)
    last_ev_ts = max(event_times) if event_times else None
    time_since_last_min = (
        max(0.0, (cutoff_utc - last_ev_ts).total_seconds() / 60.0)
        if last_ev_ts is not None
        else None
    )

    unique_sorted_ts = sorted(set(event_times))
    if len(unique_sorted_ts) >= 2:
        gaps = [
            (unique_sorted_ts[i] - unique_sorted_ts[i - 1]).total_seconds()
            for i in range(1, len(unique_sorted_ts))
        ]
        mean_inter_event_s: float | None = round(sum(gaps) / len(gaps), 6)
    else:
        mean_inter_event_s = None

    fc60 = w60["flow_count"] if w60["found"] else None
    fc300 = w300["flow_count"] if w300["found"] else None
    fc900 = w900["flow_count"] if w900["found"] else None
    fc3600 = w3600["flow_count"] if w3600["found"] else None

    rate60_per_min = (fc60 / 1.0) if fc60 is not None else None
    rate300_per_min = (fc300 / 5.0) if fc300 is not None else None
    rate3600_per_min = (fc3600 / 60.0) if fc3600 is not None else None

    new_dst_ratio: float | None = None
    if w60["found"] and w300["found"] and w300["dst_ips"]:
        new_dst_ratio = round(len(w60["dst_ips"] & w300["dst_ips"]) / len(w300["dst_ips"]), 6)

    raw_features: dict[str, float | None] = {
        "flow_count_60s": fc60,
        "flow_count_300s": fc300,
        "flow_count_900s": fc900,
        "flow_count_3600s": fc3600,
        "unique_dst_ips_300s": w300["unique_dst_ips"] if w300["found"] else None,
        "unique_dst_ports_300s": w300["unique_dst_ports"] if w300["found"] else None,
        "protocol_count_300s": w300["protocol_count"] if w300["found"] else None,
        "bytes_out_300s": w300["bytes_out"] if w300["found"] else None,
        "bytes_in_300s": w300.get("bytes_in") if w300["found"] else None,
        "pkts_out_300s": w300.get("pkts_out") if w300["found"] else None,
        "pkts_in_300s": w300.get("pkts_in") if w300["found"] else None,
        "conn_failure_rate_300s": (
            _safe_ratio(w300.get("conn_failures"), fc300) if w300["found"] else None
        ),
        "traffic_growth_60_300": _safe_ratio(rate60_per_min, rate300_per_min),
        "new_dst_ratio_60_300": new_dst_ratio,
        "port_diversity_300s": (
            _safe_ratio(w300["unique_dst_ports"], fc300) if w300["found"] else None
        ),
        "episode_age_minutes": round(ep_age_min, 6),
        "distinct_event_count": float(len(distinct_event_ids)),
        "detection_count": float(len(det_rows)),
        "distinct_affected_entities": float(len(affected_ips)) if affected_ips else None,
        "evidence_diversity": float(len(evidence_tiers)),
        "detection_frequency_per_min": (
            round(len(det_rows) / ep_age_min, 6) if ep_age_min > 0 else None
        ),
        "episode_activity_rate_per_min": (
            round(len(distinct_event_ids) / ep_age_min, 6) if ep_age_min > 0 else None
        ),
        "time_since_last_event_minutes": (
            round(time_since_last_min, 6) if time_since_last_min is not None else None
        ),
        "reopen_count": float(episode.reopen_count or 0),
        "short_vs_long_activity_ratio": _safe_ratio(rate300_per_min, rate3600_per_min),
        "rolling_event_freq_60s": round(fc60 / 60.0, 6) if fc60 is not None else None,
        "rolling_dst_diversity_300s": (
            _safe_ratio(w300["unique_dst_ips"], fc300) if w300["found"] else None
        ),
        "rolling_proto_change_count": (
            max(0.0, w300["protocol_count"] - 1.0) if w300["found"] else None
        ),
        "activity_acceleration": (
            round(rate60_per_min - rate300_per_min, 6)
            if (rate60_per_min is not None and rate300_per_min is not None)
            else None
        ),
        "inter_event_interval_mean_s": mean_inter_event_s,
        "temporal_completeness": round(float(w300.get("completeness", 0.0)), 6),
        "missing_feature_fraction": 0.0,  # populated immediately below
    }

    non_derived_names = [n for n in ESCALATION_V1_FEATURE_NAMES if n != "missing_feature_fraction"]
    null_count = sum(1 for n in non_derived_names if raw_features.get(n) is None)
    missing_fraction = round(null_count / len(non_derived_names), 6)
    raw_features["missing_feature_fraction"] = missing_fraction

    missingness: dict[str, str] = {
        n: "present" if raw_features.get(n) is not None else "missing_or_unavailable"
        for n in ESCALATION_V1_FEATURE_NAMES
    }
    completeness_ratio = round(1.0 - missing_fraction, 6)

    evidence_refs: list[dict[str, Any]] = [
        {"type": "episode", "id": str(episode.id)},
    ]
    for w_label, w_data in (("60s", w60), ("300s", w300), ("900s", w900), ("3600s", w3600)):
        if w_data["found"]:
            evidence_refs.append(
                {
                    "type": f"entity_window_state_{w_label}",
                    "count": w_data["window_count"],
                    "ids": w_data["window_ids"][:10],
                }
            )
    if det_rows:
        evidence_refs.append(
            {
                "type": "detections",
                "count": len(det_rows),
                "sample_ids": [str(d.id) for d, _fe in det_rows[:10]],
            }
        )

    return EscalationFeatureBundle(
        episode_id=episode.id,
        owner_id=owner_id,
        observation_cutoff_utc=cutoff_utc,
        feature_schema_version=ESCALATION_SCHEMA_VERSION,
        features=raw_features,
        missingness=missingness,
        completeness_ratio=completeness_ratio,
        observation_history_minutes=round(ep_age_min, 6),
        feature_hash=compute_feature_hash(raw_features, cutoff_utc),
        evidence_refs=evidence_refs,
    )
