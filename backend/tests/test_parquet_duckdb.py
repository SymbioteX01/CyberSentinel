"""Tests for atomic bounded-memory Parquet writer and read-only DuckDB analytics."""

from __future__ import annotations

import hashlib
import json
import os
import uuid
from pathlib import Path

import pyarrow.parquet as pq
import pytest
from cybersentinel_core import FeatureProfile, SourceFormat

from app.services.duckdb_analytics import (
    DatasetNotFoundError,
    InvalidAnalyticsParameterError,
    find_flow_candidates,
    get_flow_summary,
    get_protocol_distribution,
    get_time_window_counts,
    get_top_endpoints,
)
from app.services.normalizer import NormalizedEventRecord
from app.services.parquet_writer import (
    AtomicParquetWriter,
    DuplicatePublicationError,
    ParquetWriteError,
)


def _sample_record(
    ing_id: uuid.UUID,
    idx: int,
    *,
    profile: FeatureProfile = FeatureProfile.MINIMAL,
    src_ip: str = "10.0.0.1",
    dst_ip: str = "10.0.0.2",
    protocol: str = "tcp",
    ts: str = "2026-12-25T00:00:00+00:00",
    fwd_pkts: float = 10.0,
    fwd_bytes: float = 1000.0,
    bwd_bytes: float | None = 500.0,
    pkt_rate: float = 50.0,
    is_eligible: bool = True,
) -> NormalizedEventRecord:
    is_unidir = profile == FeatureProfile.UNIDIR
    feats: dict = {
        "duration_ms": 200.0,
        "fwd_pkts": fwd_pkts,
        "bwd_pkts": None if is_unidir else 5.0,
        "fwd_bytes": fwd_bytes,
        "bwd_bytes": None if is_unidir else bwd_bytes,
        "pkt_rate": pkt_rate,
        "byte_rate": 7500.0,
        "fwd_mean_pkt_len": 100.0,
        "bwd_mean_pkt_len": None if is_unidir else 100.0,
        "fwd_bwd_pkt_ratio": None if is_unidir else 2.0,
        "fwd_bwd_byte_ratio": None if is_unidir else 2.0,
        "protocol": protocol,
        "conn_state_group": "one_way" if is_unidir else "established",
        "fwd_conn_state_group": "one_way" if is_unidir else None,
        "is_unidirectional": is_unidir,
    }
    if profile == FeatureProfile.RICH_PCAP:
        feats.update(
            {
                "iat_mean_ms": 5.0,
                "iat_std_ms": 1.0,
                "iat_max_ms": 10.0,
                "fwd_pkt_len_std": 12.0,
                "bwd_pkt_len_std": 8.0,
                "syn_flag_ratio": 0.1,
                "ack_flag_ratio": 0.8,
                "rst_flag_ratio": 0.0,
                "fin_flag_ratio": 0.1,
                "psh_flag_ratio": 0.2,
            }
        )
    missing = ("bwd_bytes",) if (not is_unidir and bwd_bytes is None) else ()
    return NormalizedEventRecord(
        ingestion_id=ing_id,
        source_record_ref=f"line:{idx + 1}",
        source_format=SourceFormat.ZEEK_JSON,
        extractor_tool="zeek",
        feature_schema_version="cnes_v1",
        feature_profile=profile,
        is_eligible=is_eligible,
        ts_start_utc=ts,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=50000,
        dst_port=443,
        protocol_raw=protocol,
        direction="unidirectional" if is_unidir else "unknown",
        features=feats,
        missing_features=missing,
    )


def _unlock_tree(root: Path) -> None:
    for p in root.rglob("*"):
        try:
            os.chmod(p, 0o600 if p.is_file() else 0o700)
        except OSError:
            pass


@pytest.mark.parametrize(
    "profile",
    [FeatureProfile.MINIMAL, FeatureProfile.UNIDIR, FeatureProfile.RICH_PCAP],
)
def test_parquet_writer_all_profiles_metadata_and_sha256(tmp_path: Path, profile: FeatureProfile):
    ing_id = uuid.uuid4()
    with AtomicParquetWriter(
        data_dir=tmp_path, ingestion_id=ing_id, profile=profile, batch_size=2
    ) as writer:
        for i in range(5):
            writer.write_record(_sample_record(ing_id, i, profile=profile))
        pub = writer.finalize()

    assert pub.row_count == 5
    assert pub.parquet_path.exists()
    actual_sha = hashlib.sha256(pub.parquet_path.read_bytes()).hexdigest()
    assert pub.sha256 == actual_sha

    manifest = json.loads((pub.parquet_path.parent / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["sha256"] == actual_sha
    assert manifest["schema_version"] == "cnes_v1"
    assert manifest["feature_profile"] == profile.value

    pf = pq.ParquetFile(pub.parquet_path)
    assert pf.schema_arrow.metadata[b"cs_feature_profile"] == profile.value.encode("utf-8")
    assert pf.metadata.num_rows == 5

    # Staging temp files cleaned up
    staging_dir = tmp_path / "parquet" / "staging" / str(ing_id) / profile.value
    assert list(staging_dir.iterdir()) == []
    _unlock_tree(tmp_path)


def test_duplicate_publication_prevented_and_aborted_write_cleaned(tmp_path: Path):
    ing_id = uuid.uuid4()
    with AtomicParquetWriter(data_dir=tmp_path, ingestion_id=ing_id, profile=FeatureProfile.MINIMAL) as w:
        w.write_record(_sample_record(ing_id, 0))
        w.finalize()

    with pytest.raises(DuplicatePublicationError):
        AtomicParquetWriter(data_dir=tmp_path, ingestion_id=ing_id, profile=FeatureProfile.MINIMAL)

    # Interrupted / aborted write never exposes incomplete file
    ing_abort = uuid.uuid4()
    with pytest.raises(RuntimeError, match="boom"), AtomicParquetWriter(
        data_dir=tmp_path, ingestion_id=ing_abort, profile=FeatureProfile.MINIMAL, batch_size=1
    ) as w:
        w.write_record(_sample_record(ing_abort, 0))
        raise RuntimeError("boom")

    assert not (
        tmp_path / "parquet" / "events" / str(ing_abort) / "cnes_v1_minimal" / "events.parquet"
    ).exists()
    staging = tmp_path / "parquet" / "staging" / str(ing_abort) / "cnes_v1_minimal"
    assert list(staging.iterdir()) == []

    # Empty dataset rejected
    ing_empty = uuid.uuid4()
    with pytest.raises(ParquetWriteError, match="empty"), AtomicParquetWriter(
        data_dir=tmp_path, ingestion_id=ing_empty, profile=FeatureProfile.MINIMAL
    ) as w:
        w.finalize()
    _unlock_tree(tmp_path)


def test_duckdb_analytics_missingness_provenance_and_injection_safety(tmp_path: Path):
    ing_id = uuid.uuid4()
    with AtomicParquetWriter(
        data_dir=tmp_path, ingestion_id=ing_id, profile=FeatureProfile.MINIMAL, batch_size=2
    ) as w:
        w.write_record(
            _sample_record(
                ing_id, 0, src_ip="10.0.0.1", dst_ip="10.0.0.9", protocol="tcp",
                ts="2026-12-25T00:00:00+00:00", fwd_bytes=1000.0, bwd_bytes=500.0, pkt_rate=100.0,
            )
        )
        w.write_record(
            _sample_record(
                ing_id, 1, src_ip="10.0.0.1", dst_ip="10.0.0.9", protocol="udp",
                ts="2026-12-25T00:02:00+00:00", fwd_bytes=200.0, bwd_bytes=None, pkt_rate=10.0,
                is_eligible=False,
            )
        )
        w.write_record(
            _sample_record(
                ing_id, 2, src_ip="10.0.0.2", dst_ip="10.0.0.8", protocol="tcp",
                ts="2026-12-25T00:10:00+00:00", fwd_bytes=5000.0, bwd_bytes=1000.0, pkt_rate=500.0,
            )
        )
        pub = w.finalize()

    summary = get_flow_summary(tmp_path, ing_id, FeatureProfile.MINIMAL)
    assert summary.provenance["sha256"] == pub.sha256
    assert summary.data["total_flows"] == 3
    assert summary.data["eligible_flows"] == 2
    assert summary.data["ineligible_flows"] == 1
    assert summary.data["missing_bwd_bytes_count"] == 1

    protos = get_protocol_distribution(tmp_path, ing_id, FeatureProfile.MINIMAL)
    assert protos.data[0]["protocol"] == "tcp"
    assert protos.data[0]["flow_count"] == 2

    top_src = get_top_endpoints(tmp_path, ing_id, FeatureProfile.MINIMAL, direction="src")
    assert top_src.data[0]["endpoint_ip"] == "10.0.0.1"
    assert top_src.data[0]["flow_count"] == 2

    buckets = get_time_window_counts(tmp_path, ing_id, FeatureProfile.MINIMAL, bucket_minutes=5)
    assert len(buckets.data) == 2

    # Parameterized candidate filter resists SQL injection strings
    inj = find_flow_candidates(
        tmp_path, ing_id, FeatureProfile.MINIMAL, protocol="tcp' OR '1'='1"
    )
    assert inj.data == []

    cand = find_flow_candidates(
        tmp_path, ing_id, FeatureProfile.MINIMAL, min_pkt_rate=200.0, protocol="tcp"
    )
    assert len(cand.data) == 1
    assert cand.data[0]["src_ip"] == "10.0.0.2"

    # Invalid parameters and missing dataset rejected
    with pytest.raises(InvalidAnalyticsParameterError):
        get_top_endpoints(tmp_path, ing_id, FeatureProfile.MINIMAL, direction="drop_table")
    with pytest.raises(InvalidAnalyticsParameterError):
        get_time_window_counts(tmp_path, ing_id, FeatureProfile.MINIMAL, bucket_minutes=7)
    with pytest.raises(DatasetNotFoundError):
        get_flow_summary(tmp_path, uuid.uuid4(), FeatureProfile.MINIMAL)
    _unlock_tree(tmp_path)
