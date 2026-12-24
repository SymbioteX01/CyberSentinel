"""Security sanitizers for untrusted network telemetry, filenames, and exports."""

from __future__ import annotations

import html
import ntpath
import posixpath
import re

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_SAFE_FILENAME_RE = re.compile(r"[^a-zA-Z0-9._-]")
_DANGEROUS_CSV_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _strip_control_chars(value: str) -> str:
    return _CONTROL_CHARS_RE.sub("", value)


def truncate_untrusted_telemetry(value: str | None, max_len: int = 512) -> str:
    """Strip unsafe ASCII control characters and bound length of untrusted log strings."""
    if not value:
        return ""
    cleaned = _strip_control_chars(str(value))
    if max_len > 0 and len(cleaned) > max_len:
        return cleaned[:max_len]
    return cleaned


def sanitize_csv_cell(value: object) -> str:
    """Escape a value for CSV export to mitigate spreadsheet formula injection (CWE-1236)."""
    if value is None:
        return ""
    text = _strip_control_chars(str(value))
    stripped = text.lstrip(" ")
    if text.startswith(_DANGEROUS_CSV_PREFIXES) or stripped.startswith(_DANGEROUS_CSV_PREFIXES):
        return f"'{text}"
    return text


def sanitize_html_text(value: object, *, max_len: int = 4096) -> str:
    """Escape untrusted telemetry/notes for safe inclusion in HTML/printable dossiers."""
    if value is None:
        return ""
    bounded = truncate_untrusted_telemetry(str(value), max_len=max_len)
    return html.escape(bounded, quote=True)


def sanitize_display_filename(filename: str | None, *, max_len: int = 128) -> str:
    """Extract a safe single-segment display filename (NEVER used as a storage path)."""
    if not filename:
        return "unnamed_upload"
    cleaned = _strip_control_chars(str(filename))
    # Strip both POSIX and Windows directory prefixes
    base = posixpath.basename(ntpath.basename(cleaned))
    base = base.replace("..", "_")
    safe = _SAFE_FILENAME_RE.sub("_", base).strip("._")
    if not safe:
        return "unnamed_upload"
    return safe[:max_len]
