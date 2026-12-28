"""Reproducible synthetic G3 performance benchmark (CPU-only, bounded RAM).

NOTE: All workloads are deterministic synthetic fixtures — NOT real-world customer telemetry.
"""

from __future__ import annotations

import json
import statistics
import tempfile
import time
import tracemalloc
import uuid
from pathlib import Path

from app.services.duckdb_analytics import get_flow_summary, get_protocol_distribution
from app.services.normalizer import normalize_record
from app.services.parquet_writer import AtomicParquetWriter
from app.services.streaming_parser import iter_parsed_batches
from cybersentinel_core import FeatureProfile, SourceFormat


def _write_synthetic_zeek(path: Path, n_rows: int) -> None:
    with path.open("w", encoding="utf-8") as fh:
        for i in range(n_rows):
            rec = {
                "ts": 1700000000.0 + i * 0.25,
                "uid": f"CZEEK{i}",
                "id.orig_h": f"10.0.{(i // 250) % 10}.{1 + (i % 250)}",
                "id.resp_h": f"192.168.1.{1 + (i % 50)}",
                "id.orig_p": 40000 + (i % 1000),
                "id.resp_p": 443 if i % 2 == 0 else 80,
                "proto": "tcp" if i % 3 else "udp",
                "duration": 0.5 + (i % 5) * 0.1,
                "orig_pkts": 5 + (i % 10),
                "resp_pkts": 4 + (i % 8),
                "orig_bytes": 500 + (i % 100) * 10,
                "resp_bytes": 400 + (i % 80) * 10,
                "conn_state": "SF",
            }
            fh.write(json.dumps(rec) + "\n")


def run_benchmark(n_rows: int = 2000, repeats: int = 3) -> dict:
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        zeek_file = tmp / f"synth_{n_rows}.log"
        _write_synthetic_zeek(zeek_file, n_rows)
        data_dir = tmp / "data"

        parse_times: list[float] = []
        parquet_times: list[float] = []
        duck_summary_times: list[float] = []
        duck_proto_times: list[float] = []
        peak_kib = 0.0
        parquet_bytes = 0

        for _ in range(repeats):
            ing_id = uuid.uuid4()
            tracemalloc.start()
            t0 = time.perf_counter()
            norm_records = []
            for batch in iter_parsed_batches(zeek_file, SourceFormat.ZEEK_JSON, batch_size=500):
                for rec in batch.records:
                    norm_records.append(normalize_record(ing_id, rec))
            t1 = time.perf_counter()
            parse_times.append((t1 - t0) * 1000.0)

            t2 = time.perf_counter()
            with AtomicParquetWriter(
                data_dir=data_dir, ingestion_id=ing_id, profile=FeatureProfile.MINIMAL
            ) as writer:
                for nr in norm_records:
                    if nr.is_eligible:
                        writer.write_record(nr)
                pub = writer.finalize()
            t3 = time.perf_counter()
            parquet_times.append((t3 - t2) * 1000.0)
            parquet_bytes = Path(pub.parquet_path).stat().st_size if hasattr(pub, "parquet_path") else (data_dir / pub.parquet_uri).stat().st_size
            _cur, peak = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            peak_kib = max(peak_kib, peak / 1024.0)

            t4 = time.perf_counter()
            get_flow_summary(data_dir, ing_id, FeatureProfile.MINIMAL)
            duck_summary_times.append((time.perf_counter() - t4) * 1000.0)

            t5 = time.perf_counter()
            get_protocol_distribution(data_dir, ing_id, FeatureProfile.MINIMAL)
            duck_proto_times.append((time.perf_counter() - t5) * 1000.0)

        med_parse = statistics.median(parse_times)
        return {
            "rows": n_rows,
            "repeats": repeats,
            "parse_normalize_median_ms": round(med_parse, 2),
            "parse_normalize_rows_per_sec": round(n_rows / (med_parse / 1000.0), 1),
            "parquet_write_median_ms": round(statistics.median(parquet_times), 2),
            "parquet_size_bytes": parquet_bytes,
            "duckdb_summary_median_ms": round(statistics.median(duck_summary_times), 2),
            "duckdb_protocols_median_ms": round(statistics.median(duck_proto_times), 2),
            "peak_traced_mem_kib": round(peak_kib, 1),
        }


if __name__ == "__main__":
    print(json.dumps(run_benchmark(2000, repeats=3), indent=2))
