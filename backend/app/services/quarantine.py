"""Quarantined upload storage, streaming limits, and content-based validation.

Security invariants:
- Never trust client filenames, Content-Type headers, or claimed extensions.
- Never load full uploads into RAM; stream strictly in fixed 64 KiB chunks.
- Never execute uploaded files; store quarantined artifacts with UUID names
  and restrictive read-only permissions (0400 on POSIX).
- Never silently truncate oversized records or decompression streams.
"""

from __future__ import annotations

import csv
import gzip
import hashlib
import io
import json
import os
import stat
import uuid
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO

from cybersentinel_core import SourceFormat, sanitize_display_filename

CHUNK_SIZE = 65_536  # 64 KiB bounded read buffer
_MAX_DECOMPRESSED_RATIO = 100
_MIN_RATIO_CHECK_BYTES = 1_048_576  # Check compression ratio after 1 MiB output

ALLOWED_EXTENSIONS: frozenset[str] = frozenset(
    {".pcap", ".pcapng", ".json", ".jsonl", ".log", ".csv", ".gz"}
)

# PCAP / PCAPNG magic headers
_PCAP_MAGICS: tuple[bytes, ...] = (
    b"\xd4\xc3\xb2\xa1",  # little-endian microseconds
    b"\xa1\xb2\xc3\xd4",  # big-endian microseconds
    b"\x4d\x3c\xb2\xa1",  # little-endian nanoseconds
    b"\xa1\xb2\x3c\x4d",  # big-endian nanoseconds
)
_PCAPNG_SHB_MAGIC = b"\x0a\x0d\x0d\x0a"
_PCAPNG_BOM_MAGICS: tuple[bytes, ...] = (b"\x4d\x3c\x2b\x1a", b"\x1a\x2b\x3c\x4d")
_GZIP_MAGIC = b"\x1f\x8b"

# Known dangerous executable / archive signatures rejected unconditionally
_FORBIDDEN_MAGICS: tuple[tuple[bytes, str], ...] = (
    (b"MZ", "executable_pe"),
    (b"\x7fELF", "executable_elf"),
    (b"\xfe\xed\xfa\xce", "executable_macho"),
    (b"\xfe\xed\xfa\xcf", "executable_macho"),
    (b"\xca\xfe\xba\xbe", "executable_macho_or_java"),
    (b"%PDF", "pdf_document"),
    (b"PK\x03\x04", "zip_archive"),
    (b"#!/", "shell_script"),
)

# Recognizable network-flow CSV column names (lowercased)
_FLOW_CSV_HEADER_TOKENS: frozenset[str] = frozenset(
    {
        "src_ip",
        "dst_ip",
        "source ip",
        "destination ip",
        "saddr",
        "daddr",
        "srcip",
        "dstip",
        "id.orig_h",
        "id.resp_h",
        "proto",
        "protocol",
        "dur",
        "duration",
        "flow duration",
        "spkts",
        "dpkts",
        "fwd_pkts",
        "total fwd packets",
        "src_pkts",
    }
)

_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


class UploadValidationError(Exception):
    """Structured rejection error mapped to RFC 7807 HTTP responses."""

    def __init__(self, status_code: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message


@dataclass(frozen=True)
class QuarantineDirs:
    root: Path
    incoming: Path
    quarantine: Path
    validated: Path
    processed: Path


@dataclass
class ValidationReport:
    source_format: SourceFormat
    extractor_tool: str | None = None
    total_records: int = 0
    valid_records: int = 0
    malformed_records: int = 0
    is_compressed: bool = False
    uncompressed_bytes: int | None = None
    formula_injection_cells: int = 0
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "source_format": self.source_format.value,
            "extractor_tool": self.extractor_tool,
            "total_records": self.total_records,
            "valid_records": self.valid_records,
            "malformed_records": self.malformed_records,
            "is_compressed": self.is_compressed,
            "uncompressed_bytes": self.uncompressed_bytes,
            "formula_injection_cells": self.formula_injection_cells,
            "warnings": self.warnings,
        }


@dataclass(frozen=True)
class StagedUpload:
    temp_path: Path
    sha256: str
    size_bytes: int
    sanitized_filename: str
    extension: str


def ensure_quarantine_dirs(data_dir: str | Path) -> QuarantineDirs:
    """Create separated incoming, quarantine, validated, and processed directories."""
    root = Path(data_dir).resolve()
    incoming = root / "incoming"
    quarantine = root / "quarantine"
    validated = root / "validated"
    processed = root / "processed"
    for d in (incoming, quarantine, validated, processed):
        d.mkdir(parents=True, exist_ok=True)
        try:
            # Owner-only directory mode (rwx------) is strictly more restrictive than 0o644
            # because directories require +x for owner traversal while denying group/other access.
            os.chmod(d, 0o700)  # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions
        except OSError:
            pass
    return QuarantineDirs(
        root=root,
        incoming=incoming,
        quarantine=quarantine,
        validated=validated,
        processed=processed,
    )


def _assert_within(base: Path, target: Path) -> None:
    if target.is_symlink():
        raise UploadValidationError(400, "symlink_rejected", "Symbolic links are not permitted")
    resolved_base = base.resolve()
    resolved_target = target.resolve()
    if not resolved_target.is_relative_to(resolved_base):
        raise UploadValidationError(400, "path_traversal", "Resolved path escapes storage boundary")


def check_filename_and_extension(raw_filename: str | None) -> tuple[str, str]:
    """Reject traversal attempts in raw filename and validate allowed extension."""
    if not raw_filename:
        raise UploadValidationError(400, "missing_filename", "Uploaded filename is required")
    if "\x00" in raw_filename:
        raise UploadValidationError(400, "invalid_filename", "Null byte in filename rejected")
    if ".." in raw_filename or "/" in raw_filename or "\\" in raw_filename:
        raise UploadValidationError(
            400, "path_traversal", "Path traversal characters in filename are rejected"
        )

    sanitized = sanitize_display_filename(raw_filename)
    ext = Path(sanitized).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise UploadValidationError(
            415,
            "unsupported_extension",
            f"Unsupported file extension '{ext or 'none'}'",
        )
    return sanitized, ext


async def stream_to_incoming(
    *,
    upload_stream,
    dirs: QuarantineDirs,
    raw_filename: str | None,
    max_upload_bytes: int,
) -> StagedUpload:
    """Stream upload in bounded chunks to incoming/<uuid>.part while hashing SHA-256."""
    sanitized, ext = check_filename_and_extension(raw_filename)
    temp_name = f"{uuid.uuid4()}.part"
    temp_path = dirs.incoming / temp_name
    _assert_within(dirs.incoming, temp_path)

    hasher = hashlib.sha256()
    total = 0
    fd = os.open(temp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as out_fh:
            while True:
                chunk = await upload_stream.read(CHUNK_SIZE)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_upload_bytes:
                    raise UploadValidationError(
                        413,
                        "upload_too_large",
                        f"Upload exceeds maximum allowed size of {max_upload_bytes} bytes",
                    )
                hasher.update(chunk)
                out_fh.write(chunk)
        if total == 0:
            raise UploadValidationError(400, "empty_upload", "Uploaded file is empty")
    except Exception:
        remove_safely(temp_path, dirs.incoming)
        raise

    return StagedUpload(
        temp_path=temp_path,
        sha256=hasher.hexdigest(),
        size_bytes=total,
        sanitized_filename=sanitized,
        extension=ext,
    )


def remove_safely(path: Path, expected_parent: Path) -> None:
    try:
        _assert_within(expected_parent, path)
        if path.exists():
            try:
                os.chmod(path, stat.S_IWUSR | stat.S_IRUSR)
            except OSError:
                pass
            path.unlink()
    except (OSError, UploadValidationError):
        pass


def promote_to_quarantine(staged: StagedUpload, dirs: QuarantineDirs, job_id: uuid.UUID) -> str:
    """Atomically move validated staging file to quarantine/<job_uuid>.bin (0400 read-only)."""
    target_name = f"{job_id}.bin"
    target_path = dirs.quarantine / target_name
    _assert_within(dirs.quarantine, target_path)
    if target_path.exists():
        raise UploadValidationError(409, "file_exists", "Quarantine target already exists")

    os.replace(staged.temp_path, target_path)
    try:
        os.chmod(target_path, 0o400)
    except OSError:
        pass
    return f"quarantine/{target_name}"


def _check_forbidden_magic(header: bytes) -> None:
    for magic, label in _FORBIDDEN_MAGICS:
        if header.startswith(magic):
            raise UploadValidationError(
                415,
                "forbidden_content_signature",
                f"Disallowed file content signature detected ({label})",
            )


def _read_bounded_lines(
    stream: BinaryIO,
    *,
    max_line_bytes: int,
    max_uncompressed_bytes: int | None = None,
    compressed_size_bytes: int | None = None,
) -> list[str]:
    """Read UTF-8 text lines enforcing strict line-length and decompression limits."""
    lines: list[str] = []
    total_bytes = 0
    buf = b""

    while True:
        chunk = stream.read(CHUNK_SIZE)
        if not chunk:
            break
        total_bytes += len(chunk)
        if max_uncompressed_bytes is not None and total_bytes > max_uncompressed_bytes:
            raise UploadValidationError(
                413,
                "decompression_limit_exceeded",
                f"Decompressed content exceeds limit of {max_uncompressed_bytes} bytes",
            )
        if (
            compressed_size_bytes is not None
            and compressed_size_bytes > 0
            and total_bytes >= _MIN_RATIO_CHECK_BYTES
            and (total_bytes / compressed_size_bytes) > _MAX_DECOMPRESSED_RATIO
        ):
            raise UploadValidationError(
                413,
                "decompression_bomb_detected",
                "Compression ratio exceeds safe threshold",
            )

        buf += chunk
        while True:
            nl = buf.find(b"\n")
            if nl == -1:
                if len(buf) > max_line_bytes:
                    raise UploadValidationError(
                        413,
                        "line_too_large",
                        f"Record line exceeds maximum length of {max_line_bytes} bytes",
                    )
                break
            raw_line = buf[:nl]
            buf = buf[nl + 1 :]
            if len(raw_line) > max_line_bytes:
                raise UploadValidationError(
                    413,
                    "line_too_large",
                    f"Record line exceeds maximum length of {max_line_bytes} bytes",
                )
            lines.append(_decode_utf8_strict(raw_line))

    if buf:
        if len(buf) > max_line_bytes:
            raise UploadValidationError(
                413,
                "line_too_large",
                f"Record line exceeds maximum length of {max_line_bytes} bytes",
            )
        lines.append(_decode_utf8_strict(buf))
    return lines


def _decode_utf8_strict(raw: bytes) -> str:
    try:
        return raw.rstrip(b"\r").decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise UploadValidationError(
            422, "invalid_encoding", "Text telemetry must be valid UTF-8"
        ) from exc


def _validate_pcap_header(header: bytes, file_size: int) -> ValidationReport:
    if header[:4] in _PCAP_MAGICS:
        if file_size < 24:
            raise UploadValidationError(422, "truncated_pcap", "PCAP file shorter than 24-byte header")
        return ValidationReport(source_format=SourceFormat.PCAP, extractor_tool="pending_sandbox")
    if header[:4] == _PCAPNG_SHB_MAGIC:
        if file_size < 28 or header[8:12] not in _PCAPNG_BOM_MAGICS:
            raise UploadValidationError(
                422, "malformed_pcapng", "PCAPNG Section Header Block magic is invalid"
            )
        return ValidationReport(source_format=SourceFormat.PCAP, extractor_tool="pending_sandbox")
    raise UploadValidationError(
        415, "invalid_pcap_signature", "File extension claims PCAP/PCAPNG but magic bytes do not match"
    )


def _validate_json_lines(lines: list[str], *, max_records: int) -> ValidationReport:
    non_empty = [ln for ln in lines if ln.strip()]
    if not non_empty:
        raise UploadValidationError(422, "empty_records", "JSON log contains no records")

    if len(non_empty) > max_records:
        raise UploadValidationError(
            413,
            "too_many_records",
            f"Record count ({len(non_empty)}) exceeds batch limit ({max_records})",
        )

    zeek_hits = 0
    suricata_hits = 0
    malformed = 0
    valid = 0

    for ln in non_empty:
        try:
            obj = json.loads(ln)
        except json.JSONDecodeError:
            malformed += 1
            continue
        if not isinstance(obj, dict):
            malformed += 1
            continue
        valid += 1
        if "event_type" in obj and ("timestamp" in obj or "src_ip" in obj or "alert" in obj):
            suricata_hits += 1
        elif "ts" in obj and ("uid" in obj or "id.orig_h" in obj or "id.resp_h" in obj):
            zeek_hits += 1

    if valid == 0:
        raise UploadValidationError(
            422, "malformed_json", "No valid JSON telemetry objects could be parsed"
        )
    if malformed > 0:
        raise UploadValidationError(
            422,
            "malformed_json_records",
            f"Rejected upload containing {malformed} malformed JSON record(s)",
        )

    if suricata_hits > 0 and suricata_hits >= zeek_hits:
        return ValidationReport(
            source_format=SourceFormat.SURICATA_EVE,
            extractor_tool="suricata",
            total_records=len(non_empty),
            valid_records=valid,
        )
    if zeek_hits > 0:
        return ValidationReport(
            source_format=SourceFormat.ZEEK_JSON,
            extractor_tool="zeek",
            total_records=len(non_empty),
            valid_records=valid,
        )
    raise UploadValidationError(
        422,
        "unrecognized_json_schema",
        "JSON records do not match Zeek JSON or Suricata EVE schema",
    )


def _validate_csv_lines(lines: list[str], *, max_records: int) -> ValidationReport:
    non_empty = [ln for ln in lines if ln.strip()]
    if len(non_empty) < 2:
        raise UploadValidationError(
            422, "insufficient_csv_rows", "CSV must contain a header and at least one data row"
        )

    reader = csv.reader(io.StringIO("\n".join(non_empty)))
    try:
        header = [h.strip() for h in next(reader)]
    except (StopIteration, csv.Error) as exc:
        raise UploadValidationError(422, "malformed_csv", "Unable to parse CSV header") from exc

    if len(header) < 2 or not any(header):
        raise UploadValidationError(422, "invalid_csv_header", "CSV header must have at least 2 columns")

    lowered = {h.lower() for h in header}
    if not lowered.intersection(_FLOW_CSV_HEADER_TOKENS):
        raise UploadValidationError(
            422,
            "unrecognized_csv_schema",
            "CSV header lacks recognized network-flow columns",
        )

    total_rows = 0
    malformed = 0
    formula_cells = 0
    expected_cols = len(header)

    try:
        for row in reader:
            total_rows += 1
            if total_rows > max_records:
                raise UploadValidationError(
                    413,
                    "too_many_records",
                    f"CSV row count exceeds batch limit ({max_records})",
                )
            if len(row) != expected_cols:
                malformed += 1
            for cell in row:
                stripped = cell.lstrip(" ")
                if cell.startswith(_CSV_FORMULA_PREFIXES) or stripped.startswith(
                    _CSV_FORMULA_PREFIXES
                ):
                    formula_cells += 1
    except csv.Error as exc:
        raise UploadValidationError(422, "malformed_csv", "Malformed CSV structure") from exc

    if malformed > 0:
        raise UploadValidationError(
            422,
            "malformed_csv_rows",
            f"Rejected CSV containing {malformed} row(s) with inconsistent column count",
        )

    warnings: list[str] = []
    if formula_cells > 0:
        warnings.append(
            f"Detected {formula_cells} cell(s) starting with formula-like characters; "
            "exports must escape via sanitize_csv_cell."
        )

    return ValidationReport(
        source_format=SourceFormat.CSV,
        extractor_tool="csv_import",
        total_records=total_rows,
        valid_records=total_rows,
        formula_injection_cells=formula_cells,
        warnings=warnings,
    )


def validate_staged_upload(
    staged: StagedUpload,
    *,
    max_uncompressed_bytes: int,
    max_line_bytes: int,
    max_records_per_batch: int,
) -> ValidationReport:
    """Validate actual file content, magic bytes, encoding, and parser bounds."""
    with open(staged.temp_path, "rb") as fh:
        header = fh.read(32)
        _check_forbidden_magic(header)

        ext = staged.extension
        is_gz = header[:2] == _GZIP_MAGIC

        # Reject MIME/extension mismatch for PCAP
        if ext in {".pcap", ".pcapng"}:
            if is_gz:
                raise UploadValidationError(
                    415, "compressed_pcap_unsupported", "Upload raw PCAP/PCAPNG directly"
                )
            return _validate_pcap_header(header, staged.size_bytes)

        # Reject PCAP binary masquerading with text extension
        if header[:4] in _PCAP_MAGICS or header[:4] == _PCAPNG_SHB_MAGIC:
            raise UploadValidationError(
                415,
                "extension_content_mismatch",
                "PCAP binary content does not match declared text extension",
            )

        fh.seek(0)
        if is_gz:
            try:
                with gzip.GzipFile(fileobj=fh, mode="rb") as gz:
                    lines = _read_bounded_lines(
                        gz,
                        max_line_bytes=max_line_bytes,
                        max_uncompressed_bytes=max_uncompressed_bytes,
                        compressed_size_bytes=staged.size_bytes,
                    )
            except (OSError, zlib.error, EOFError) as exc:
                raise UploadValidationError(
                    422, "malformed_gzip", "Corrupt or invalid gzip stream"
                ) from exc
            uncompressed_len = sum(len(ln.encode("utf-8")) + 1 for ln in lines)
        else:
            lines = _read_bounded_lines(
                fh,
                max_line_bytes=max_line_bytes,
                max_uncompressed_bytes=max_uncompressed_bytes,
            )
            uncompressed_len = staged.size_bytes

    # Choose validator strictly from extension + actual content verification
    inner_name = staged.sanitized_filename[:-3] if ext == ".gz" else staged.sanitized_filename
    inner_ext = Path(inner_name).suffix.lower()

    if inner_ext == ".csv":
        report = _validate_csv_lines(lines, max_records=max_records_per_batch)
    elif inner_ext in {".json", ".jsonl", ".log"}:
        report = _validate_json_lines(lines, max_records=max_records_per_batch)
    else:
        raise UploadValidationError(
            415, "unsupported_extension", "Unsupported inner file extension inside gzip archive"
        )

    report.is_compressed = is_gz
    report.uncompressed_bytes = uncompressed_len
    return report
