"""Focused hardening tests for D3.5 Gaps A and B.

Gap A: Strict event-time timestamp parsing integrated into normalize_record.
Gap B: Durable PostgreSQL/SQLite temporal_event_receipts replacing the 2,000-hash JSON cap.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

import pytest
from cybersentinel_core import SourceFormat
from sqlalchemy import create_engine, event, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

import app.models  # noqa: F401
from app.core.db import Base
from app.models.entities import (
    EntityWindowState,
    IngestionJob,
    TemporalEventReceipt,
    User,
)
from app.services.normalizer import normalize_record
from app.services.streaming_parser import ParsedRecord
from app.services.temporal_windows import (
    WindowEventInput,
    compute_event_hash,
    upsert_window_states_for_events,
)


def _make_record(
    source_format: SourceFormat,
    extractor_tool: str,
    raw: dict,
    ref: str = "line:1",
) -> ParsedRecord:
    return ParsedRecord(
        source_format=source_format,
        extractor_tool=extractor_tool,
        record_ref=ref,
        raw_fields=raw,
    )


def _csv_base(ts: object) -> dict:
    return {
        "Timestamp": ts,
        "Src IP": "10.0.0.5",
        "Dst IP": "10.0.0.9",
        "Src Port": "50000",
        "Dst Port": "443",
        "Protocol": "tcp",
        "State": "FIN",
        "Flow Duration": "100000",
        "Total Fwd Packets": "4",
        "Total Backward Packets": "3",
        "Total Length of Fwd Packets": "400",
        "Total Length of Bwd Packets": "300",
    }


def _sqlite_session(tmp_path: Path, name: str = "hardening.db"):
    engine = create_engine(f"sqlite:///{tmp_path / name}", future=True)

    @event.listens_for(engine, "connect")
    def _fk(conn, _rec):
        # Required for SQLAlchemy SAVEPOINT rollback semantics on pysqlite
        conn.isolation_level = None
        cur = conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    @event.listens_for(engine, "begin")
    def _do_begin(conn):
        conn.exec_driver_sql("BEGIN")

    Base.metadata.create_all(engine)
    return engine, sessionmaker(bind=engine, expire_on_commit=False)


def _seed_user_and_job(db, username: str = "u1", sha_char: str = "a") -> tuple[User, IngestionJob]:
    user = User(
        username=username,
        email=f"{username}@d35h.local",
        password_hash="x",
        role="analyst",
    )
    db.add(user)
    db.flush()
    job = IngestionJob(
        uploaded_by=user.id,
        original_filename_sanitized="t.csv",
        source_format="csv",
        file_sha256=sha_char * 64,
        file_size_bytes=128,
        storage_uri=f"quarantine/{uuid.uuid4()}.bin",
        status="COMPLETED",
    )
    db.add(job)
    db.commit()
    return user, job


# ---------------------------------------------------------------------------
# Gap A — Strict event-time parsing inside normalize_record
# ---------------------------------------------------------------------------


def test_gap_a_cicids2017_timestamp_reaches_normalized_record_in_utc():
    rec = _make_record(SourceFormat.CSV, "csv_flow", _csv_base("03/07/2017 08:55"))
    norm = normalize_record(
        uuid.uuid4(),
        rec,
        timestamp_dayfirst=True,
        timestamp_source_tz="America/Moncton",
    )
    assert norm.is_eligible is True
    assert norm.ts_start_utc == "2017-07-03T11:55:00+00:00"
    assert norm.protocol_meta["timestamp_raw"] == "03/07/2017 08:55"
    assert norm.protocol_meta["timestamp_had_timezone"] is False
    assert norm.type_errors == ()


def test_gap_a_iso8601_timezone_offset_and_microseconds_preserved():
    raw = {
        "timestamp": "2026-05-01T08:30:45.654321-04:00",
        "event_type": "flow",
        "src_ip": "10.0.0.1",
        "dest_ip": "10.0.0.2",
        "src_port": 44444,
        "dest_port": 443,
        "proto": "TCP",
        "flow": {
            "pkts_toserver": 5,
            "pkts_toclient": 4,
            "bytes_toserver": 500,
            "bytes_toclient": 400,
            "start": "2026-05-01T08:30:45.654321-04:00",
            "end": "2026-05-01T08:30:46.654321-04:00",
            "state": "established",
        },
    }
    norm = normalize_record(
        uuid.uuid4(),
        _make_record(SourceFormat.SURICATA_EVE, "suricata", raw),
    )
    assert norm.is_eligible is True
    assert norm.ts_start_utc == "2026-05-01T12:30:45.654321+00:00"
    assert norm.protocol_meta["timestamp_had_timezone"] is True


def test_gap_a_zeek_epoch_seconds_and_milliseconds():
    base = {
        "id.orig_h": "10.0.0.1",
        "id.resp_h": "10.0.0.2",
        "id.orig_p": 51000,
        "id.resp_p": 80,
        "proto": "tcp",
        "duration": 1.0,
        "orig_pkts": 4,
        "resp_pkts": 3,
        "orig_bytes": 400,
        "resp_bytes": 300,
        "conn_state": "SF",
    }
    n_sec = normalize_record(
        uuid.uuid4(),
        _make_record(SourceFormat.ZEEK_JSON, "zeek", {**base, "ts": 1700000000.123456}),
    )
    assert n_sec.is_eligible is True
    assert n_sec.ts_start_utc == "2023-11-14T22:13:20.123456+00:00"

    n_ms = normalize_record(
        uuid.uuid4(),
        _make_record(SourceFormat.ZEEK_JSON, "zeek", {**base, "ts": 1700000000123}),
    )
    assert n_ms.is_eligible is True
    assert n_ms.ts_start_utc == "2023-11-14T22:13:20.123000+00:00"


def test_gap_a_ambiguous_missing_and_invalid_timestamps_never_use_ingestion_time():
    # Ambiguous slash timestamp without dayfirst -> rejected explicitly
    n_amb = normalize_record(
        uuid.uuid4(),
        _make_record(SourceFormat.CSV, "csv_flow", _csv_base("03/07/2017 08:55")),
        timestamp_source_tz="UTC",
    )
    assert n_amb.is_eligible is False
    assert n_amb.ts_start_utc is None
    assert "timestamp:ambiguous_date" in n_amb.type_errors
    assert n_amb.protocol_meta["timestamp_error"] == "ambiguous_date"

    # Missing timestamp -> remains None, never substituted with wall-clock time
    n_miss = normalize_record(
        uuid.uuid4(),
        _make_record(SourceFormat.CSV, "csv_flow", _csv_base("")),
    )
    assert n_miss.ts_start_utc is None
    assert "timestamp_error" not in n_miss.protocol_meta

    # Invalid timestamp -> explicit error code, ineligible
    n_inv = normalize_record(
        uuid.uuid4(),
        _make_record(SourceFormat.CSV, "csv_flow", _csv_base("not-a-timestamp")),
    )
    assert n_inv.is_eligible is False
    assert n_inv.ts_start_utc is None
    assert any(e.startswith("timestamp:") for e in n_inv.type_errors)


# ---------------------------------------------------------------------------
# Gap B — Durable temporal_event_receipts (>2,000 events, rollback, isolation)
# ---------------------------------------------------------------------------


def test_gap_b_over_2000_distinct_events_all_counted_and_deduped_without_json_cap(
    tmp_path: Path,
):
    engine, Session = _sqlite_session(tmp_path, "over2k.db")
    base_ts = datetime(2026, 5, 1, 12, 0, 0, tzinfo=UTC)
    total = 2050

    with Session() as db:
        u, job = _seed_user_and_job(db)
        events = [
            WindowEventInput(
                event_id=f"ev-{i}",
                event_time_utc=base_ts + timedelta(microseconds=i),
                src_ip="10.1.0.5",
                dst_ip="10.1.0.9",
                dst_port=443,
                protocol="tcp",
                fwd_bytes=10,
                bwd_bytes=5,
                detection_count=0,
            )
            for i in range(total)
        ]
        res1 = upsert_window_states_for_events(
            db,
            ingestion_id=job.id,
            owner_id=u.id,
            events=events,
            windows_seconds=(60,),
        )
        assert res1.events_aggregated == total
        assert res1.events_skipped_duplicate == 0

        # Replay the very first event (which would have been evicted from a 2,000-hash cap!)
        res_replay = upsert_window_states_for_events(
            db,
            ingestion_id=job.id,
            owner_id=u.id,
            events=[events[0], events[10], events[total - 1]],
            windows_seconds=(60,),
        )
        assert res_replay.events_aggregated == 0
        assert res_replay.events_skipped_duplicate == 3

        src_win = db.execute(
            select(EntityWindowState).where(
                EntityWindowState.ingestion_id == job.id,
                EntityWindowState.entity_scope == "src_host",
            )
        ).scalar_one()
        assert src_win.flow_count == total
        assert src_win.distinct_event_count == total
        assert src_win.bytes_out == total * 10
        assert "seen_event_hashes" not in (src_win.state_vector or {})

        receipt_count = db.execute(
            select(func.count(TemporalEventReceipt.id)).where(
                TemporalEventReceipt.ingestion_id == job.id
            )
        ).scalar_one()
        # 3 entity scopes (src_host, dst_host, src_dst_pair) * 2050 events
        assert receipt_count == total * 3
    engine.dispose()


def test_gap_b_rollback_leaves_no_orphan_receipt_or_counter_delta(tmp_path: Path):
    engine, Session = _sqlite_session(tmp_path, "rollback.db")
    base_ts = datetime(2026, 5, 1, 14, 0, 0, tzinfo=UTC)

    with Session() as db:
        u, job = _seed_user_and_job(db)
        ev = WindowEventInput(
            event_id="ev-rb",
            event_time_utc=base_ts,
            src_ip="10.2.0.1",
            dst_ip="10.2.0.2",
            dst_port=22,
            protocol="tcp",
            fwd_bytes=500,
        )
        with (
            patch(
                "app.services.temporal_windows._apply_event_counters",
                side_effect=RuntimeError("simulated_crash"),
            ),
            pytest.raises(RuntimeError, match="simulated_crash"),
        ):
            upsert_window_states_for_events(
                db,
                ingestion_id=job.id,
                owner_id=u.id,
                events=[ev],
                windows_seconds=(60,),
            )

        assert db.execute(select(func.count(TemporalEventReceipt.id))).scalar_one() == 0
        assert db.execute(select(func.count(EntityWindowState.id))).scalar_one() == 0

        # Retry after crash succeeds cleanly with exact counters
        res = upsert_window_states_for_events(
            db,
            ingestion_id=job.id,
            owner_id=u.id,
            events=[ev],
            windows_seconds=(60,),
        )
        assert res.events_aggregated == 1
        assert db.execute(select(func.count(TemporalEventReceipt.id))).scalar_one() == 3
    engine.dispose()


def test_gap_b_tenant_isolation_and_direct_unique_constraint(tmp_path: Path):
    engine, Session = _sqlite_session(tmp_path, "tenant.db")
    base_ts = datetime(2026, 5, 1, 15, 0, 0, tzinfo=UTC)

    with Session() as db:
        u1, j1 = _seed_user_and_job(db, username="t1", sha_char="1")
        u2, j2 = _seed_user_and_job(db, username="t2", sha_char="2")
        ev = WindowEventInput(
            event_id="shared-id",
            event_time_utc=base_ts,
            src_ip="10.3.0.1",
            dst_ip="10.3.0.2",
            dst_port=80,
            protocol="tcp",
            fwd_bytes=128,
            detection_count=4,
        )
        # Same event in two different tenants -> both accepted independently
        r1 = upsert_window_states_for_events(
            db, ingestion_id=j1.id, owner_id=u1.id, events=[ev], windows_seconds=(60,)
        )
        r2 = upsert_window_states_for_events(
            db, ingestion_id=j2.id, owner_id=u2.id, events=[ev], windows_seconds=(60,)
        )
        assert r1.events_aggregated == 1
        assert r2.events_aggregated == 1

        # Multiple detections on one event never inflate flow_count
        w1 = db.execute(
            select(EntityWindowState).where(
                EntityWindowState.ingestion_id == j1.id,
                EntityWindowState.entity_scope == "src_host",
            )
        ).scalar_one()
        assert w1.flow_count == 1
        assert w1.detection_count == 4

        # Direct duplicate insert violates uq_temporal_event_receipt
        existing = db.execute(
            select(TemporalEventReceipt).where(TemporalEventReceipt.ingestion_id == j1.id).limit(1)
        ).scalar_one()
        dup = TemporalEventReceipt(
            owner_id=existing.owner_id,
            ingestion_id=existing.ingestion_id,
            entity_key=existing.entity_key,
            window_seconds=existing.window_seconds,
            window_start_utc=existing.window_start_utc,
            event_hash=existing.event_hash,
        )
        db.add(dup)
        with pytest.raises(IntegrityError):
            db.commit()
        db.rollback()

        assert len(compute_event_hash(ev.event_id)) == 64
    engine.dispose()
