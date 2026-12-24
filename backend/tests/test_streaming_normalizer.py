"""Tests for bounded-memory streaming parsers and CNES v1 normalisation."""

from __future__ import annotations

import json
import uuid
from pathlib import Path

import pytest
from cybersentinel_core import FeatureProfile, SourceFormat

from app.services.normalizer import (
    FEATURE_AVAILABILITY_MATRIX,
    FEATURE_SCHEMA_VERSION,
    normalize_record,
)
from app.services.streaming_parser import StreamLimitError, iter_parsed_batches


def test_zeek_bidirectional_and_unidirectional_normalisation(tmp_path: Path):
    f = tmp_path / "conn.log"
    bidi = {
        "ts": 1700000000.0,
        "uid": "CZEEK1",
        "id.orig_h": "10.0.0.1",
        "id.resp_h": "10.0.0.2",
        "id.orig_p": 54321,
        "id.resp_p": 443,
        "proto": "tcp",
        "duration": 1.25,
        "orig_pkts": 10,
        "resp_pkts": 8,
        "orig_bytes": 1200,
        "resp_bytes": 2400,
        "conn_state": "SF",
        "service": "ssl",
    }
    unidir = {
        "ts": 1700000001.0,
        "uid": "CZEEK2",
        "id.orig_h": "10.0.0.3",
        "id.resp_h": "10.0.0.4",
        "proto": "udp",
        "duration": 0.5,
        "orig_pkts": 5,
        "orig_bytes": 500,
        "conn_state": "S0",
    }
    f.write_text(json.dumps(bidi) + "\n" + json.dumps(unidir) + "\n", encoding="utf-8")

    ing_id = uuid.uuid4()
    batches = list(iter_parsed_batches(f, SourceFormat.ZEEK_JSON, batch_size=10))
    assert len(batches) == 1
    assert batches[0].accepted == 2
    assert batches[0].rejected == 0

    n_bidi = normalize_record(ing_id, batches[0].records[0])
    assert n_bidi.feature_schema_version == FEATURE_SCHEMA_VERSION
    assert n_bidi.feature_profile == FeatureProfile.MINIMAL
    assert n_bidi.is_eligible is True
    assert n_bidi.features["duration_ms"] == pytest.approx(1250.0)
    assert n_bidi.extractor_tool == "zeek"
    assert n_bidi.source_record_ref == "line:1"
    assert n_bidi.protocol_meta["zeek_uid"] == "CZEEK1"
    # Rich PCAP fields must NOT be silently zero-filled
    assert "iat_std_ms" not in n_bidi.features

    n_uni = normalize_record(ing_id, batches[0].records[1])
    assert n_uni.feature_profile == FeatureProfile.UNIDIR
    assert n_uni.is_eligible is True
    assert n_uni.features["is_unidirectional"] is True
    assert n_uni.features["bwd_pkts"] is None
    assert n_uni.features["bwd_bytes"] is None


def test_suricata_flow_and_alert_normalisation(tmp_path: Path):
    f = tmp_path / "eve.json"
    flow_evt = {
        "timestamp": "2026-12-25T00:00:00+00:00",
        "event_type": "flow",
        "src_ip": "10.0.1.1",
        "dest_ip": "10.0.1.2",
        "proto": "TCP",
        "flow": {
            "pkts_toserver": 6,
            "pkts_toclient": 4,
            "bytes_toserver": 600,
            "bytes_toclient": 400,
            "start": "2026-12-25T00:00:00+00:00",
            "end": "2026-12-25T00:00:02+00:00",
            "state": "established",
        },
    }
    alert_evt = {
        "timestamp": "2026-12-25T00:00:05+00:00",
        "event_type": "alert",
        "src_ip": "10.0.1.1",
        "dest_ip": "10.0.1.2",
        "alert": {"signature_id": 2001219, "signature": "ET SCAN Test", "severity": 2},
    }
    f.write_text(json.dumps(flow_evt) + "\n" + json.dumps(alert_evt) + "\n", encoding="utf-8")

    ing_id = uuid.uuid4()
    batch = next(iter_parsed_batches(f, SourceFormat.SURICATA_EVE))
    n_flow = normalize_record(ing_id, batch.records[0])
    assert n_flow.feature_profile == FeatureProfile.MINIMAL
    assert n_flow.features["duration_ms"] == pytest.approx(2000.0)
    assert n_flow.extractor_tool == "suricata"

    # Alert event lacks flow stats -> ineligible for flow ML, never zero-filled!
    n_alert = normalize_record(ing_id, batch.records[1])
    assert n_alert.is_eligible is False
    assert n_alert.features["fwd_pkts"] is None
    assert "fwd_pkts" in n_alert.missing_features
    assert n_alert.protocol_meta["suricata_sid"] == 2001219


def test_csv_minimal_and_rich_pcap_profiles(tmp_path: Path):
    minimal_csv = tmp_path / "ton.csv"
    minimal_csv.write_text(
        "src_ip,dst_ip,proto,duration,src_pkts,dst_pkts,src_bytes,dst_bytes,conn_state\n"
        "10.0.0.1,10.0.0.2,tcp,2.0,5,5,500,500,SF\n",
        encoding="utf-8",
    )
    ing_id = uuid.uuid4()
    mb = next(iter_parsed_batches(minimal_csv, SourceFormat.CSV))
    n_min = normalize_record(ing_id, mb.records[0])
    assert n_min.feature_profile == FeatureProfile.MINIMAL
    assert n_min.is_eligible is True

    rich_csv = tmp_path / "cic_rich.csv"
    rich_csv.write_text(
        "Flow Duration,Total Fwd Packets,Total Backward Packets,Total Length of Fwd Packets,"
        "Total Length of Bwd Packets,Protocol,State,Flow IAT Mean,Flow IAT Std,Flow IAT Max,"
        "Fwd Packet Length Std,Bwd Packet Length Std,SYN Flag Count,ACK Flag Count,"
        "RST Flag Count,FIN Flag Count,PSH Flag Count\n"
        "100000,10,8,1000,800,tcp,FIN,5000,1000,12000,20,18,0.1,0.8,0.0,0.1,0.2\n",
        encoding="utf-8",
    )
    rb = next(iter_parsed_batches(rich_csv, SourceFormat.CSV))
    n_rich = normalize_record(ing_id, rb.records[0])
    assert n_rich.feature_profile == FeatureProfile.RICH_PCAP
    assert n_rich.is_eligible is True
    assert n_rich.features["duration_ms"] == pytest.approx(100.0)
    assert n_rich.features["iat_mean_ms"] == pytest.approx(5.0)


def test_malformed_json_invalid_types_and_oversized_line(tmp_path: Path):
    f = tmp_path / "mixed.log"
    f.write_text(
        "{not json}\n"
        + json.dumps({"ts": "bad_ts", "uid": "u1"})
        + "\n"
        + json.dumps({"ts": 1700000000, "uid": "u2", "orig_pkts": "oops", "duration": 1})
        + "\n",
        encoding="utf-8",
    )
    batch = next(iter_parsed_batches(f, SourceFormat.ZEEK_JSON))
    assert batch.rejected == 2
    assert batch.accepted == 1
    assert {m.reason_code for m in batch.malformed} == {"malformed_json", "invalid_ts"}

    n_bad_type = normalize_record(uuid.uuid4(), batch.records[0])
    assert n_bad_type.is_eligible is False
    assert "invalid_float:orig_pkts" in n_bad_type.type_errors

    big = tmp_path / "oversized.log"
    big.write_text('{"ts":1,"pad":"' + ("x" * 2048) + '"}\n', encoding="utf-8")
    with pytest.raises(StreamLimitError, match="MAX_LINE_BYTES"):
        list(iter_parsed_batches(big, SourceFormat.ZEEK_JSON, max_line_bytes=256))


def test_bounded_batch_streaming_and_interrupted_consumption(tmp_path: Path):
    f = tmp_path / "stream.log"
    lines = [
        json.dumps(
            {
                "ts": 1700000000 + i,
                "uid": f"u{i}",
                "proto": "tcp",
                "duration": 0.1,
                "orig_pkts": 2,
                "resp_pkts": 2,
                "orig_bytes": 100,
                "resp_bytes": 100,
                "conn_state": "SF",
            }
        )
        for i in range(125)
    ]
    raw_content = "\n".join(lines) + "\n"
    f.write_text(raw_content, encoding="utf-8")

    # Stop after first batch (simulates interrupted processing)
    gen = iter_parsed_batches(f, SourceFormat.ZEEK_JSON, batch_size=25)
    first = next(gen)
    assert len(first.records) == 25
    gen.close()

    # Quarantined evidence untouched; full replay sees exact 5 batches of 25
    assert f.read_text(encoding="utf-8") == raw_content
    all_batches = list(iter_parsed_batches(f, SourceFormat.ZEEK_JSON, batch_size=25))
    assert [len(b.records) for b in all_batches] == [25, 25, 25, 25, 25]


def test_pcap_refused_in_streaming_worker(tmp_path: Path):
    f = tmp_path / "cap.pcap"
    f.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 24)
    with pytest.raises(ValueError, match="packet-sandbox"):
        list(iter_parsed_batches(f, SourceFormat.PCAP))


def test_feature_availability_matrix_documented():
    assert set(FEATURE_AVAILABILITY_MATRIX.keys()) == {"zeek_json", "suricata_eve", "csv"}
