"""Bounded-memory PCAP and PCAPNG capture validator.

Security invariants:
- Never trusts filename extensions or MIME types.
- Never loads entire captures into RAM; validates headers and records incrementally.
- Rejects symlinks, malformed global/block headers, unsupported link-layer types,
  impossible record lengths, empty captures, and oversized inputs.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass
from pathlib import Path

# Classic libpcap magics -> (endian_prefix, timestamp_resolution)
_PCAP_MAGICS: dict[bytes, tuple[str, str]] = {
    b"\xd4\xc3\xb2\xa1": ("<", "microseconds"),
    b"\xa1\xb2\xc3\xd4": (">", "microseconds"),
    b"\x4d\x3c\xb2\xa1": ("<", "nanoseconds"),
    b"\xa1\xb2\x3c\x4d": (">", "nanoseconds"),
}

# PCAPNG Section Header Block magic & Byte-Order Magic
_PCAPNG_SHB_MAGIC = b"\x0a\x0d\x0d\x0a"
_PCAPNG_BOM: dict[bytes, str] = {
    b"\x4d\x3c\x2b\x1a": "<",
    b"\x1a\x2b\x3c\x4d": ">",
}

# Allowlisted standard link-layer types
SUPPORTED_LINKTYPES: dict[int, str] = {
    1: "LINKTYPE_ETHERNET",
    101: "LINKTYPE_RAW",
    113: "LINKTYPE_LINUX_SLL",
    228: "LINKTYPE_IPV4",
    229: "LINKTYPE_IPV6",
    276: "LINKTYPE_LINUX_SLL2",
}

_MAX_SNAPLEN = 262_144  # 256 KiB per captured packet ceiling
_PCAPNG_BLOCK_SHB = 0x0A0D0D0A
_PCAPNG_BLOCK_IDB = 0x00000001
_PCAPNG_BLOCK_EPB = 0x00000006
_PCAPNG_BLOCK_SPB = 0x00000003


class PcapValidationError(ValueError):
    """Raised when a capture fails bounded-memory structural validation."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class PcapValidationResult:
    capture_format: str  # "pcap" | "pcapng"
    linktype: int
    linktype_name: str
    packet_count: int
    size_bytes: int
    sha256: str


def _validate_linktype(linktype: int) -> str:
    if linktype not in SUPPORTED_LINKTYPES:
        raise PcapValidationError(
            "unsupported_linktype",
            f"Unsupported capture link-layer type: {linktype}",
        )
    return SUPPORTED_LINKTYPES[linktype]


def _validate_classic_pcap(
    fh,
    *,
    magic: bytes,
    size_bytes: int,
    max_packets: int,
    hasher,
) -> tuple[str, int, str, int]:
    endian, _res = _PCAP_MAGICS[magic]
    rest = fh.read(20)
    if len(rest) != 20:
        raise PcapValidationError("truncated_pcap_header", "Classic PCAP global header truncated")
    hasher.update(rest)

    ver_major, ver_minor, _thiszone, _sigfigs, snaplen, linktype = struct.unpack(
        f"{endian}HHIIII", rest
    )
    if ver_major != 2 or ver_minor != 4:
        raise PcapValidationError(
            "unsupported_pcap_version",
            f"Unsupported PCAP version {ver_major}.{ver_minor} (expected 2.4)",
        )
    if snaplen == 0 or snaplen > _MAX_SNAPLEN:
        raise PcapValidationError("invalid_snaplen", f"Invalid PCAP snaplen: {snaplen}")
    linktype_name = _validate_linktype(linktype)

    pkt_count = 0
    while True:
        rec_hdr = fh.read(16)
        if not rec_hdr:
            break
        if len(rec_hdr) != 16:
            raise PcapValidationError("truncated_packet_header", "Truncated PCAP packet header")
        hasher.update(rec_hdr)
        _ts_sec, _ts_sub, incl_len, orig_len = struct.unpack(f"{endian}IIII", rec_hdr)
        if incl_len > snaplen or incl_len > _MAX_SNAPLEN:
            raise PcapValidationError(
                "invalid_packet_length",
                f"Packet incl_len ({incl_len}) exceeds snaplen ({snaplen})",
            )
        if incl_len > orig_len:
            raise PcapValidationError(
                "invalid_packet_length",
                f"Packet incl_len ({incl_len}) exceeds orig_len ({orig_len})",
            )

        remaining = incl_len
        while remaining > 0:
            chunk = fh.read(min(remaining, 65_536))
            if not chunk:
                raise PcapValidationError("truncated_packet_data", "Truncated PCAP packet data")
            hasher.update(chunk)
            remaining -= len(chunk)

        pkt_count += 1
        if pkt_count > max_packets:
            raise PcapValidationError(
                "too_many_packets", f"Capture exceeds packet limit ({max_packets})"
            )

    if pkt_count == 0:
        raise PcapValidationError("empty_capture", "PCAP contains zero packets")
    _ = size_bytes
    return "pcap", linktype, linktype_name, pkt_count


def _validate_pcapng(
    fh,
    *,
    first4: bytes,
    max_packets: int,
    hasher,
) -> tuple[str, int, str, int]:
    shb_rest = fh.read(8)
    if len(shb_rest) != 8:
        raise PcapValidationError("truncated_pcapng_shb", "Truncated PCAPNG Section Header Block")
    hasher.update(shb_rest)

    bom = shb_rest[4:8]
    if bom not in _PCAPNG_BOM:
        raise PcapValidationError("invalid_pcapng_bom", "Invalid PCAPNG byte-order magic")
    endian = _PCAPNG_BOM[bom]

    (shb_len,) = struct.unpack(f"{endian}I", shb_rest[0:4])
    if shb_len < 28 or (shb_len % 4) != 0 or shb_len > _MAX_SNAPLEN:
        raise PcapValidationError("invalid_block_length", f"Invalid SHB length: {shb_len}")

    body_len = shb_len - 12
    shb_body = fh.read(body_len)
    if len(shb_body) != body_len:
        raise PcapValidationError("truncated_pcapng_shb", "Truncated PCAPNG SHB body")
    hasher.update(shb_body)
    (trailing_len,) = struct.unpack(f"{endian}I", shb_body[-4:])
    if trailing_len != shb_len:
        raise PcapValidationError("mismatched_block_length", "PCAPNG SHB trailing length mismatch")

    linktype: int | None = None
    linktype_name: str | None = None
    pkt_count = 0

    while True:
        blk_hdr = fh.read(8)
        if not blk_hdr:
            break
        if len(blk_hdr) != 8:
            raise PcapValidationError("truncated_block_header", "Truncated PCAPNG block header")
        hasher.update(blk_hdr)
        blk_type, blk_len = struct.unpack(f"{endian}II", blk_hdr)
        if blk_len < 12 or (blk_len % 4) != 0 or blk_len > (_MAX_SNAPLEN + 1024):
            raise PcapValidationError("invalid_block_length", f"Invalid PCAPNG block length: {blk_len}")

        rem = blk_len - 8
        if blk_type == _PCAPNG_BLOCK_IDB:
            data = fh.read(rem)
            if len(data) != rem:
                raise PcapValidationError("truncated_block_body", "Truncated PCAPNG IDB")
            hasher.update(data)
            (end_len,) = struct.unpack(f"{endian}I", data[-4:])
            if end_len != blk_len:
                raise PcapValidationError("mismatched_block_length", "PCAPNG IDB length mismatch")
            if len(data) < 8:
                raise PcapValidationError("malformed_idb", "IDB body too short")
            (lt,) = struct.unpack(f"{endian}H", data[0:2])
            lt_name = _validate_linktype(lt)
            if linktype is None:
                linktype, linktype_name = lt, lt_name
        else:
            last4 = b""
            left = rem
            while left > 0:
                chunk = fh.read(min(left, 65_536))
                if not chunk:
                    raise PcapValidationError("truncated_block_body", "Truncated PCAPNG block")
                hasher.update(chunk)
                last4 = (last4 + chunk)[-4:]
                left -= len(chunk)
            (end_len,) = struct.unpack(f"{endian}I", last4)
            if end_len != blk_len:
                raise PcapValidationError("mismatched_block_length", "PCAPNG block length mismatch")
            if blk_type in {_PCAPNG_BLOCK_EPB, _PCAPNG_BLOCK_SPB}:
                pkt_count += 1
                if pkt_count > max_packets:
                    raise PcapValidationError(
                        "too_many_packets", f"Capture exceeds packet limit ({max_packets})"
                    )
            elif blk_type == _PCAPNG_BLOCK_SHB:
                pass

    if linktype is None or linktype_name is None:
        raise PcapValidationError("missing_idb", "PCAPNG lacks Interface Description Block")
    if pkt_count == 0:
        raise PcapValidationError("empty_capture", "PCAPNG contains zero packets")
    _ = first4
    return "pcapng", linktype, linktype_name, pkt_count


def validate_pcap_file(
    file_path: str | Path,
    *,
    max_bytes: int = 262_144_000,
    max_packets: int = 200_000,
) -> PcapValidationResult:
    """Validate a PCAP/PCAPNG file strictly without loading it into memory."""
    path = Path(file_path)
    if path.is_symlink():
        raise PcapValidationError("symlink_rejected", "Symbolic links are not permitted")
    if not path.is_file():
        raise PcapValidationError("missing_file", "Capture file does not exist")

    size_bytes = path.stat().st_size
    if size_bytes == 0:
        raise PcapValidationError("empty_capture", "Capture file is empty")
    if size_bytes > max_bytes:
        raise PcapValidationError(
            "capture_too_large", f"Capture ({size_bytes} bytes) exceeds limit ({max_bytes})"
        )

    hasher = hashlib.sha256()
    with open(path, "rb") as fh:
        first4 = fh.read(4)
        hasher.update(first4)
        if first4 in _PCAP_MAGICS:
            fmt, lt, lt_name, pkt_count = _validate_classic_pcap(
                fh, magic=first4, size_bytes=size_bytes, max_packets=max_packets, hasher=hasher
            )
        elif first4 == _PCAPNG_SHB_MAGIC:
            fmt, lt, lt_name, pkt_count = _validate_pcapng(
                fh, first4=first4, max_packets=max_packets, hasher=hasher
            )
        else:
            raise PcapValidationError(
                "invalid_signature", "File magic bytes do not match PCAP or PCAPNG"
            )

    return PcapValidationResult(
        capture_format=fmt,
        linktype=lt,
        linktype_name=lt_name,
        packet_count=pkt_count,
        size_bytes=size_bytes,
        sha256=hasher.hexdigest(),
    )
