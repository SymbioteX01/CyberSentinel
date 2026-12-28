"""Incremental, deterministic, idempotent EntityWindowState processor (D3.5).

Design invariants:
- Never substitutes ingestion/wall-clock time for missing event_time_utc.
- Never merges missing/sentinel IPs into a shared false entity identity.
- Separates distinct network flow/event count from detection_count (multiple ML
  models flagging one FlaggedEvent do NOT inflate flow_count).
- Durable, transactional deduplication via PostgreSQL `temporal_event_receipts`
  (`UNIQUE(owner_id, ingestion_id, entity_key, window_seconds, window_start_utc, event_hash)`)
  inside a savepoint (`db.begin_nested()`), with zero 2,000-hash JSON cap.
- Preserves explicit missingness and completeness_ratio; never silently zero-fills
  unavailable byte/packet/failure fields.
"""

from __future__ import annotations

import hashlib
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from cybersentinel_core import (
    TEMPORAL_SCHEMA_VERSION,
    TEMPORAL_WINDOWS_SECONDS,
    EntityScope,
    TemporalIdentityError,
    build_entity_identity,
    floor_window_start,
)
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.models.entities import (
    Detection,
    EntityWindowState,
    FlaggedEvent,
    IngestionJob,
    TemporalEventReceipt,
)

_MAX_TRACKED_DISTINCT_IPS = 256
_MAX_TRACKED_DISTINCT_PORTS = 256


@dataclass(frozen=True)
class WindowEventInput:
    """One normalized, timestamp-validated network event for window aggregation."""

    event_id: str
    event_time_utc: datetime
    src_ip: str | None
    dst_ip: str | None
    dst_port: int | None
    protocol: str | None
    fwd_bytes: int | None = None
    bwd_bytes: int | None = None
    fwd_pkts: int | None = None
    bwd_pkts: int | None = None
    conn_state_group: str | None = None
    detection_count: int = 0
    is_anomaly: bool = False


@dataclass
class WindowBuildResult:
    ingestion_id: uuid.UUID
    owner_id: uuid.UUID
    events_seen: int = 0
    events_aggregated: int = 0
    events_skipped_invalid_identity: int = 0
    events_skipped_duplicate: int = 0
    windows_created: int = 0
    windows_updated: int = 0
    window_ids: list[str] = field(default_factory=list)


def compute_event_hash(event_id: str) -> str:
    """Return full SHA-256 hex digest of a stable event identifier."""
    return hashlib.sha256(event_id.encode("utf-8")).hexdigest()


def _empty_state_vector() -> dict[str, Any]:
    return {
        "schema_version": TEMPORAL_SCHEMA_VERSION,
        "protocol_distribution": {},
        "bytes_in": None,
        "pkts_out": None,
        "pkts_in": None,
        "connection_failure_count": None,
        "dst_ip_set": [],
        "dst_port_set": [],
        "missing_fields_count": {
            "fwd_bytes": 0,
            "bwd_bytes": 0,
            "fwd_pkts": 0,
            "bwd_pkts": 0,
            "dst_port": 0,
            "conn_state_group": 0,
        },
        "completeness_ratio": 1.0,
    }


def _compute_completeness(flow_count: int, missing: dict[str, int]) -> float:
    if flow_count <= 0:
        return 0.0
    total_slots = flow_count * len(missing)
    total_missing = sum(missing.values())
    return round(max(0.0, min(1.0, 1.0 - (total_missing / total_slots))), 4)


def _as_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def _claim_receipt(
    db: Session,
    *,
    owner_id: uuid.UUID,
    ingestion_id: uuid.UUID,
    entity_key: str,
    window_seconds: int,
    window_start_utc: datetime,
    event_hash: str,
) -> bool:
    """Insert a durable receipt inside a savepoint. Returns False if duplicate."""
    receipt = TemporalEventReceipt(
        owner_id=owner_id,
        ingestion_id=ingestion_id,
        entity_key=entity_key,
        window_seconds=window_seconds,
        window_start_utc=window_start_utc,
        event_hash=event_hash,
        received_at_utc=datetime.now(UTC),
    )
    try:
        with db.begin_nested():
            db.add(receipt)
            db.flush()
        return True
    except IntegrityError:
        return False


def _apply_event_counters(state: EntityWindowState, ev: WindowEventInput) -> None:
    """Apply event metrics to a window state (caller MUST hold unique durable receipt)."""
    vec: dict[str, Any] = dict(state.state_vector or _empty_state_vector())

    # Separate flow/distinct-event count from detection_count!
    state.flow_count = (state.flow_count or 0) + 1
    state.distinct_event_count = (state.distinct_event_count or 0) + 1
    state.detection_count = (state.detection_count or 0) + max(0, int(ev.detection_count))
    if ev.is_anomaly:
        state.anomaly_count = (state.anomaly_count or 0) + 1

    # Causal first/last event time tracking (handles out-of-order arrivals safely)
    ev_ts = _as_utc(ev.event_time_utc)
    if ev_ts is not None:
        cur_first = _as_utc(state.first_event_at_utc)
        cur_last = _as_utc(state.last_event_at_utc)
        if cur_first is None or ev_ts < cur_first:
            state.first_event_at_utc = ev_ts
        if cur_last is None or ev_ts > cur_last:
            state.last_event_at_utc = ev_ts

    # Distinct destinations & ports
    dst_ips: set[str] = set(vec.get("dst_ip_set") or [])
    if ev.dst_ip:
        dst_ips.add(ev.dst_ip)
    vec["dst_ip_set"] = sorted(dst_ips)[:_MAX_TRACKED_DISTINCT_IPS]
    state.unique_dst_ips = len(dst_ips)

    missing: dict[str, int] = dict(
        vec.get("missing_fields_count") or _empty_state_vector()["missing_fields_count"]
    )
    dst_ports: set[int] = set(vec.get("dst_port_set") or [])
    if ev.dst_port is not None:
        dst_ports.add(int(ev.dst_port))
    else:
        missing["dst_port"] = missing.get("dst_port", 0) + 1
    vec["dst_port_set"] = sorted(dst_ports)[:_MAX_TRACKED_DISTINCT_PORTS]
    state.unique_dst_ports = len(dst_ports)

    # Protocol distribution
    proto_dist: dict[str, int] = dict(vec.get("protocol_distribution") or {})
    proto_key = (ev.protocol or "unknown").strip().lower()[:16] or "unknown"
    proto_dist[proto_key] = proto_dist.get(proto_key, 0) + 1
    vec["protocol_distribution"] = proto_dist

    # Bytes & packets — NEVER silently substitute 0 for missing!
    if ev.fwd_bytes is not None:
        state.bytes_out = (state.bytes_out or 0) + int(ev.fwd_bytes)
    else:
        missing["fwd_bytes"] = missing.get("fwd_bytes", 0) + 1

    if ev.bwd_bytes is not None:
        vec["bytes_in"] = (vec.get("bytes_in") or 0) + int(ev.bwd_bytes)
    else:
        missing["bwd_bytes"] = missing.get("bwd_bytes", 0) + 1

    if ev.fwd_pkts is not None:
        vec["pkts_out"] = (vec.get("pkts_out") or 0) + int(ev.fwd_pkts)
    else:
        missing["fwd_pkts"] = missing.get("fwd_pkts", 0) + 1

    if ev.bwd_pkts is not None:
        vec["pkts_in"] = (vec.get("pkts_in") or 0) + int(ev.bwd_pkts)
    else:
        missing["bwd_pkts"] = missing.get("bwd_pkts", 0) + 1

    if ev.conn_state_group is not None:
        if ev.conn_state_group == "reset_or_rejected":
            vec["connection_failure_count"] = (vec.get("connection_failure_count") or 0) + 1
        elif vec.get("connection_failure_count") is None:
            vec["connection_failure_count"] = 0
    else:
        missing["conn_state_group"] = missing.get("conn_state_group", 0) + 1

    vec["missing_fields_count"] = missing
    vec["completeness_ratio"] = _compute_completeness(state.flow_count, missing)
    vec["window_end_utc"] = (
        _as_utc(state.window_start_utc) + timedelta(seconds=state.window_seconds)  # type: ignore[operator]
    ).isoformat()
    state.state_vector = vec


def _get_or_create_window(
    db: Session,
    *,
    ingestion_id: uuid.UUID,
    owner_id: uuid.UUID,
    scope: EntityScope,
    entity_key: str,
    canon_ip: str,
    win_sec: int,
    bucket_start: datetime,
    cache: dict[tuple[str, int, datetime], EntityWindowState],
    result: WindowBuildResult,
) -> tuple[EntityWindowState, bool]:
    ck = (entity_key, win_sec, bucket_start)
    cached = cache.get(ck)
    if cached is not None:
        return cached, False

    stmt = select(EntityWindowState).where(
        EntityWindowState.ingestion_id == ingestion_id,
        EntityWindowState.entity_key == entity_key,
        EntityWindowState.window_seconds == win_sec,
        EntityWindowState.window_start_utc == bucket_start,
    )
    if db.bind is not None and db.bind.dialect.name == "postgresql":
        stmt = stmt.with_for_update()
    state = db.execute(stmt).scalar_one_or_none()
    if state is not None:
        cache[ck] = state
        return state, False

    new_state = EntityWindowState(
        ingestion_id=ingestion_id,
        owner_id=owner_id,
        entity_scope=scope.value,
        entity_key=entity_key,
        entity_ip=canon_ip,
        temporal_schema_version=TEMPORAL_SCHEMA_VERSION,
        window_start_utc=bucket_start,
        window_seconds=win_sec,
        flow_count=0,
        distinct_event_count=0,
        detection_count=0,
        unique_dst_ips=0,
        unique_dst_ports=0,
        bytes_out=0,
        anomaly_count=0,
        state_vector=_empty_state_vector(),
    )
    try:
        with db.begin_nested():
            db.add(new_state)
            db.flush()
        result.windows_created += 1
        cache[ck] = new_state
        return new_state, True
    except IntegrityError:
        # Concurrent worker created the bucket first; reload with row lock.
        state = db.execute(stmt).scalar_one()
        cache[ck] = state
        return state, False


def upsert_window_states_for_events(
    db: Session,
    *,
    ingestion_id: uuid.UUID,
    owner_id: uuid.UUID,
    events: list[WindowEventInput],
    windows_seconds: tuple[int, ...] = TEMPORAL_WINDOWS_SECONDS,
    scopes: tuple[EntityScope, ...] = (
        EntityScope.SRC_HOST,
        EntityScope.DST_HOST,
        EntityScope.HOST_PAIR,
    ),
) -> WindowBuildResult:
    """Persist causal EntityWindowState buckets atomically using durable event receipts."""
    result = WindowBuildResult(ingestion_id=ingestion_id, owner_id=owner_id, events_seen=len(events))
    if not events:
        return result

    cache: dict[tuple[str, int, datetime], EntityWindowState] = {}

    try:
        for ev in events:
            if ev.event_time_utc.tzinfo is None:
                result.events_skipped_invalid_identity += 1
                continue

            ev_hash = compute_event_hash(ev.event_id)
            any_applied = False
            any_dup = False
            for scope in scopes:
                try:
                    entity_key, canon_ip, _peer = build_entity_identity(
                        owner_id=owner_id,
                        scope=scope,
                        src_ip=ev.src_ip,
                        dst_ip=ev.dst_ip,
                    )
                except TemporalIdentityError:
                    continue

                for win_sec in windows_seconds:
                    bucket_start = floor_window_start(ev.event_time_utc, win_sec)
                    # Claim durable receipt FIRST inside a savepoint so duplicate events
                    # never create or mutate window counters under contention.
                    claimed = _claim_receipt(
                        db,
                        owner_id=owner_id,
                        ingestion_id=ingestion_id,
                        entity_key=entity_key,
                        window_seconds=win_sec,
                        window_start_utc=bucket_start,
                        event_hash=ev_hash,
                    )
                    if not claimed:
                        any_dup = True
                        continue

                    state, created = _get_or_create_window(
                        db,
                        ingestion_id=ingestion_id,
                        owner_id=owner_id,
                        scope=scope,
                        entity_key=entity_key,
                        canon_ip=canon_ip,
                        win_sec=win_sec,
                        bucket_start=bucket_start,
                        cache=cache,
                        result=result,
                    )
                    _apply_event_counters(state, ev)
                    any_applied = True
                    if not created:
                        result.windows_updated += 1

            if any_applied:
                result.events_aggregated += 1
            elif any_dup:
                result.events_skipped_duplicate += 1
            else:
                result.events_skipped_invalid_identity += 1

        db.commit()
    except Exception:
        db.rollback()
        raise
    result.window_ids = [str(s.id) for s in cache.values()]
    return result


def build_window_states_from_ingestion(
    db: Session,
    *,
    ingestion_id: uuid.UUID,
    owner_id: uuid.UUID,
    batch_size: int = 500,
) -> WindowBuildResult:
    """Compute causal EntityWindowState buckets incrementally from persisted FlaggedEvent rows."""
    job = db.get(IngestionJob, ingestion_id)
    if job is None:
        raise ValueError(f"Ingestion job {ingestion_id} not found")

    aggregate = WindowBuildResult(ingestion_id=ingestion_id, owner_id=owner_id)
    offset = 0
    while True:
        rows = (
            db.execute(
                select(FlaggedEvent)
                .where(FlaggedEvent.ingestion_id == ingestion_id)
                .order_by(FlaggedEvent.ts_start_utc, FlaggedEvent.id)
                .offset(offset)
                .limit(batch_size)
            )
            .scalars()
            .all()
        )
        if not rows:
            break
        offset += len(rows)

        event_ids = [r.id for r in rows]
        det_rows = (
            db.execute(select(Detection).where(Detection.event_id.in_(event_ids)))
            .scalars()
            .all()
        )
        det_counts: dict[uuid.UUID, int] = {}
        anomaly_flags: dict[uuid.UUID, bool] = {}
        for d in det_rows:
            det_counts[d.event_id] = det_counts.get(d.event_id, 0) + 1
            if d.evidence_tier == "ANOMALY_REQUIRES_INVESTIGATION":
                anomaly_flags[d.event_id] = True

        batch_inputs: list[WindowEventInput] = []
        for r in rows:
            fs = r.feature_summary or {}
            batch_inputs.append(
                WindowEventInput(
                    event_id=str(r.id),
                    event_time_utc=_as_utc(r.ts_start_utc),  # type: ignore[arg-type]
                    src_ip=r.src_ip,
                    dst_ip=r.dst_ip,
                    dst_port=r.dst_port,
                    protocol=r.protocol,
                    fwd_bytes=int(fs["fwd_bytes"]) if fs.get("fwd_bytes") is not None else None,
                    bwd_bytes=int(fs["bwd_bytes"]) if fs.get("bwd_bytes") is not None else None,
                    fwd_pkts=int(fs["fwd_pkts"]) if fs.get("fwd_pkts") is not None else None,
                    bwd_pkts=int(fs["bwd_pkts"]) if fs.get("bwd_pkts") is not None else None,
                    conn_state_group=fs.get("conn_state_group"),
                    detection_count=det_counts.get(r.id, 0),
                    is_anomaly=anomaly_flags.get(r.id, False),
                )
            )
        part = upsert_window_states_for_events(
            db, ingestion_id=ingestion_id, owner_id=owner_id, events=batch_inputs
        )
        aggregate.events_seen += part.events_seen
        aggregate.events_aggregated += part.events_aggregated
        aggregate.events_skipped_invalid_identity += part.events_skipped_invalid_identity
        aggregate.events_skipped_duplicate += part.events_skipped_duplicate
        aggregate.windows_created += part.windows_created
        aggregate.windows_updated += part.windows_updated
        aggregate.window_ids.extend(part.window_ids)

    return aggregate
