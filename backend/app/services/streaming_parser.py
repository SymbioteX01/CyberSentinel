"""Bounded-memory incremental streaming parsers for Zeek JSON, Suricata EVE, and CSV flows.

Design invariants:
- Never loads entire datasets into memory; yields fixed-size ParseBatch chunks.
- Never modifies or deletes original quarantined evidence.
- Never silently drops malformed records; every rejected record is counted with an explicit reason.
- Refuses PCAP inputs (PCAP dissection belongs exclusively to the isolated packet-sandbox).
"""

from __future__ import annotations

import csv
import gzip
import json
import zlib
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, BinaryIO

from cybersentinel_core import SourceFormat, truncate_untrusted_telemetry

_GZIP_MAGIC = b"\x1f\x8b"
_MAX_DECOMPRESSED_RATIO = 100
_MIN_RATIO_CHECK_BYTES = 1_048_576


class StreamLimitError(RuntimeError):
    """Raised when a streaming input breaches configured line, byte, or record limits."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class ParsedRecord:
    record_ref: str
    source_format: SourceFormat
    extractor_tool: str
    raw_fields: dict[str, Any]


@dataclass(frozen=True)
class MalformedRecord:
    record_ref: str
    reason_code: str
    detail: str


@dataclass
class ParseBatch:
    records: list[ParsedRecord] = field(default_factory=list)
    malformed: list[MalformedRecord] = field(default_factory=list)
    total_seen: int = 0
    accepted: int = 0
    rejected: int = 0


def _iter_bounded_utf8_lines(
    stream: BinaryIO,
    *,
    max_line_bytes: int,
    max_uncompressed_bytes: int,
    compressed_size_bytes: int | None = None,
) -> Iterator[tuple[int, str | None, str | None]]:
    """Yield (line_number, decoded_text_or_none, encoding_error_or_none) strictly bounded."""
    line_no = 0
    total_bytes = 0

    while True:
        # Read at most max_line_bytes + 1 bytes to detect oversized lines without unbounded buffering
        raw = stream.readline(max_line_bytes + 1)
        if not raw:
            break
        line_no += 1
        total_bytes += len(raw)

        if len(raw) > max_line_bytes and not raw.endswith(b"\n"):
            raise StreamLimitError(
                "line_too_large",
                f"Line {line_no} exceeds MAX_LINE_BYTES ({max_line_bytes})",
            )
        if len(raw.rstrip(b"\r\n")) > max_line_bytes:
            raise StreamLimitError(
                "line_too_large",
                f"Line {line_no} exceeds MAX_LINE_BYTES ({max_line_bytes})",
            )
        if total_bytes > max_uncompressed_bytes:
            raise StreamLimitError(
                "uncompressed_limit_exceeded",
                f"Stream exceeds MAX_UNCOMPRESSED_BYTES ({max_uncompressed_bytes})",
            )
        if (
            compressed_size_bytes is not None
            and compressed_size_bytes > 0
            and total_bytes >= _MIN_RATIO_CHECK_BYTES
            and (total_bytes / compressed_size_bytes) > _MAX_DECOMPRESSED_RATIO
        ):
            raise StreamLimitError(
                "decompression_bomb_detected",
                "Decompression ratio exceeds safe threshold",
            )

        try:
            text = raw.rstrip(b"\r\n").decode("utf-8-sig")
        except UnicodeDecodeError:
            yield line_no, None, "invalid_utf8_encoding"
            continue

        yield line_no, text, None


def _parse_json_line(
    line_no: int,
    text: str,
    source_format: SourceFormat,
) -> tuple[ParsedRecord | None, MalformedRecord | None]:
    ref = f"line:{line_no}"
    try:
        obj = json.loads(text)
    except json.JSONDecodeError as exc:
        return None, MalformedRecord(ref, "malformed_json", truncate_untrusted_telemetry(str(exc), 160))

    if not isinstance(obj, dict):
        return None, MalformedRecord(ref, "json_not_object", "Expected JSON object record")

    if source_format == SourceFormat.SURICATA_EVE:
        if "event_type" not in obj or not isinstance(obj.get("event_type"), str):
            return None, MalformedRecord(ref, "missing_event_type", "Suricata EVE requires string event_type")
        if "timestamp" not in obj:
            return None, MalformedRecord(ref, "missing_timestamp", "Suricata EVE requires timestamp")
        return ParsedRecord(ref, source_format, "suricata", obj), None

    if source_format == SourceFormat.ZEEK_JSON:
        if "ts" not in obj:
            return None, MalformedRecord(ref, "missing_ts", "Zeek JSON requires ts field")
        try:
            float(obj["ts"])
        except (TypeError, ValueError):
            return None, MalformedRecord(ref, "invalid_ts", "Zeek ts must be numeric epoch seconds")
        return ParsedRecord(ref, source_format, "zeek", obj), None

    return None, MalformedRecord(ref, "unsupported_format", f"Unsupported JSON format '{source_format}'")


def iter_parsed_batches(
    file_path: str | Path,
    source_format: SourceFormat,
    *,
    batch_size: int = 1000,
    max_line_bytes: int = 1_048_576,
    max_uncompressed_bytes: int = 524_288_000,
    max_records: int | None = None,
) -> Iterator[ParseBatch]:
    """Incrementally parse a quarantined Zeek JSON, Suricata EVE, or CSV file in bounded batches."""
    if source_format == SourceFormat.PCAP:
        raise ValueError("PCAP parsing must execute inside the isolated packet-sandbox, not worker")
    if batch_size < 1:
        raise ValueError("batch_size must be >= 1")

    path = Path(file_path)
    if path.is_symlink() or not path.is_file():
        raise ValueError("Input path must be a regular non-symlink file")

    file_size = path.stat().st_size

    with open(path, "rb") as raw_fh:
        magic = raw_fh.read(2)
        raw_fh.seek(0)
        is_gz = magic == _GZIP_MAGIC

        stream: BinaryIO = gzip.GzipFile(fileobj=raw_fh, mode="rb") if is_gz else raw_fh
        try:
            line_iter = _iter_bounded_utf8_lines(
                stream,
                max_line_bytes=max_line_bytes,
                max_uncompressed_bytes=max_uncompressed_bytes,
                compressed_size_bytes=file_size if is_gz else None,
            )

            batch = ParseBatch()
            seen_total = 0

            if source_format == SourceFormat.CSV:
                header: list[str] | None = None
                for line_no, text, enc_err in line_iter:
                    if enc_err is not None:
                        if header is None:
                            raise StreamLimitError("invalid_csv_header", "CSV header is not valid UTF-8")
                        batch.malformed.append(MalformedRecord(f"line:{line_no}", enc_err, "Invalid UTF-8"))
                        batch.rejected += 1
                        batch.total_seen += 1
                        seen_total += 1
                    elif not text or not text.strip():
                        continue
                    elif header is None:
                        try:
                            parsed_hdr = next(csv.reader([text]))
                        except csv.Error as exc:
                            raise StreamLimitError("malformed_csv_header", str(exc)) from exc
                        header = [h.strip() for h in parsed_hdr]
                        if len(header) < 2 or not any(header):
                            raise StreamLimitError(
                                "invalid_csv_header", "CSV header must contain at least 2 columns"
                            )
                        continue
                    else:
                        if max_records is not None and seen_total >= max_records:
                            raise StreamLimitError(
                                "too_many_records",
                                f"Input exceeds max_records ({max_records})",
                            )
                        seen_total += 1
                        batch.total_seen += 1
                        try:
                            row = next(csv.reader([text]))
                        except csv.Error as exc:
                            batch.malformed.append(
                                MalformedRecord(
                                    f"line:{line_no}",
                                    "malformed_csv_row",
                                    truncate_untrusted_telemetry(str(exc), 160),
                                )
                            )
                            batch.rejected += 1
                        else:
                            if len(row) != len(header):
                                batch.malformed.append(
                                    MalformedRecord(
                                        f"line:{line_no}",
                                        "inconsistent_columns",
                                        f"Expected {len(header)} columns, got {len(row)}",
                                    )
                                )
                                batch.rejected += 1
                            else:
                                batch.records.append(
                                    ParsedRecord(
                                        record_ref=f"line:{line_no}",
                                        source_format=SourceFormat.CSV,
                                        extractor_tool="csv_import",
                                        raw_fields=dict(zip(header, row, strict=True)),
                                    )
                                )
                                batch.accepted += 1

                    if batch.total_seen >= batch_size:
                        yield batch
                        batch = ParseBatch()

                if batch.total_seen > 0:
                    yield batch
                return

            # JSONL sources (Zeek JSON / Suricata EVE)
            for line_no, text, enc_err in line_iter:
                if enc_err is not None:
                    seen_total += 1
                    batch.total_seen += 1
                    batch.rejected += 1
                    batch.malformed.append(MalformedRecord(f"line:{line_no}", enc_err, "Invalid UTF-8"))
                elif not text or not text.strip():
                    continue
                else:
                    if max_records is not None and seen_total >= max_records:
                        raise StreamLimitError(
                            "too_many_records",
                            f"Input exceeds max_records ({max_records})",
                        )
                    seen_total += 1
                    batch.total_seen += 1
                    rec, bad = _parse_json_line(line_no, text, source_format)
                    if bad is not None:
                        batch.malformed.append(bad)
                        batch.rejected += 1
                    elif rec is not None:
                        batch.records.append(rec)
                        batch.accepted += 1

                if batch.total_seen >= batch_size:
                    yield batch
                    batch = ParseBatch()

            if batch.total_seen > 0:
                yield batch
        except (OSError, zlib.error, EOFError) as exc:
            raise StreamLimitError("corrupt_stream", f"Corrupt or truncated stream: {exc}") from exc
        finally:
            if is_gz:
                stream.close()
