"""Strict UTC event-timestamp parsing and provenance preservation (D3.5).

Design invariants:
- Preserves sub-second precision (microseconds).
- Supports numeric epoch seconds, numeric epoch milliseconds, ISO-8601 (with TZ),
  and common network CSV formats including CICIDS2017 (when dayfirst/source_tz explicit).
- NEVER silently substitutes ingestion/wall-clock time for missing, invalid, or
  ambiguous event timestamps.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta, timezone
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

_EPOCH_MS_THRESHOLD = 1e11  # >= 1973 in ms / > year 5138 in seconds
_MIN_VALID_EPOCH_SEC = 0.0  # 1970-01-01T00:00:00Z
_MAX_VALID_EPOCH_SEC = 4_102_444_800.0  # 2100-01-01T00:00:00Z

_NUMERIC_RE = re.compile(r"^[+-]?\d+(?:\.\d+)?$")
_SLASH_DATE_RE = re.compile(
    r"^(\d{1,2})/(\d{1,2})/(\d{4})\s+(\d{1,2}):(\d{2})(?::(\d{2})(?:\.(\d{1,9}))?)?"
    r"(?:\s*([AaPp][Mm]))?$"
)


class TimestampError(ValueError):
    """Raised when an event timestamp is missing, malformed, or ambiguous."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class ParsedTimestamp:
    utc: datetime
    iso_utc: str
    source_format: str
    raw_value: str
    had_timezone: bool


def _resolve_tz(source_tz: str | None) -> timezone | ZoneInfo:
    if source_tz is None or source_tz.upper() == "UTC":
        return UTC
    try:
        return ZoneInfo(source_tz)
    except (ZoneInfoNotFoundError, KeyError) as exc:
        raise TimestampError("invalid_source_tz", f"Unknown source timezone: {source_tz!r}") from exc


def _to_parsed(
    dt: datetime, *, source_format: str, raw_value: str, had_timezone: bool
) -> ParsedTimestamp:
    utc_dt = dt.astimezone(UTC)
    epoch = utc_dt.timestamp()
    if epoch < _MIN_VALID_EPOCH_SEC or epoch > _MAX_VALID_EPOCH_SEC:
        raise TimestampError(
            "timestamp_out_of_range",
            f"Timestamp {raw_value!r} outside valid range [1970, 2100)",
        )
    return ParsedTimestamp(
        utc=utc_dt,
        iso_utc=utc_dt.isoformat(),
        source_format=source_format,
        raw_value=raw_value,
        had_timezone=had_timezone,
    )


def _parse_numeric_epoch(
    num: float, *, raw_value: str, unit: str | None
) -> ParsedTimestamp:
    if math.isnan(num) or math.isinf(num):
        raise TimestampError("non_finite_timestamp", f"Non-finite timestamp: {raw_value!r}")
    if unit == "ms":
        sec = num / 1000.0
        fmt = "epoch_ms"
    elif unit == "s":
        sec = num
        fmt = "epoch_s"
    elif abs(num) >= _EPOCH_MS_THRESHOLD:
        sec = num / 1000.0
        fmt = "epoch_ms_auto"
    else:
        sec = num
        fmt = "epoch_s_auto"

    if sec < _MIN_VALID_EPOCH_SEC or sec > _MAX_VALID_EPOCH_SEC:
        raise TimestampError(
            "timestamp_out_of_range",
            f"Epoch timestamp {raw_value!r} outside valid range [1970, 2100)",
        )
    whole = math.floor(sec)
    micros = round((sec - whole) * 1_000_000)
    if micros >= 1_000_000:
        whole += 1
        micros -= 1_000_000
    utc_dt = datetime.fromtimestamp(whole, tz=UTC) + timedelta(microseconds=micros)
    return ParsedTimestamp(
        utc=utc_dt,
        iso_utc=utc_dt.isoformat(),
        source_format=fmt,
        raw_value=raw_value,
        had_timezone=True,
    )


def parse_event_timestamp(
    raw: Any,
    *,
    unit: str | None = None,
    dayfirst: bool | None = None,
    source_tz: str | None = None,
    allow_naive_iso: bool = False,
) -> ParsedTimestamp:
    """Strictly parse an event timestamp into timezone-aware UTC.

    Args:
        raw: Input timestamp (int, float, datetime, or string).
        unit: Optional explicit epoch unit (``"s"`` or ``"ms"``).
        dayfirst: Required to disambiguate slash-formatted dates such as
            ``03/07/2017 08:55`` (e.g., ``True`` for CICIDS2017). If ``None``
            and both day and month are <= 12, raises ``TimestampError("ambiguous_date")``.
        source_tz: Explicit timezone for naive dataset timestamps (e.g., ``"UTC"``
            or ``"America/Moncton"`` for CICIDS2017). Never silently guessed for
            slash-formatted naive timestamps unless ``source_tz`` is provided.
        allow_naive_iso: When ``True``, treats naive ISO-8601 strings as ``source_tz``
            (default UTC). Defaults to ``False`` to reject ambiguous naive timestamps.
    """
    if raw is None or isinstance(raw, bool):
        raise TimestampError("missing_timestamp", "Event timestamp is missing")

    if isinstance(raw, datetime):
        if raw.tzinfo is None:
            if source_tz is None and not allow_naive_iso:
                raise TimestampError(
                    "naive_timestamp", "Naive datetime rejected without explicit source_tz"
                )
            tz = _resolve_tz(source_tz)
            return _to_parsed(
                raw.replace(tzinfo=tz),
                source_format="datetime_naive_localized",
                raw_value=raw.isoformat(),
                had_timezone=False,
            )
        return _to_parsed(
            raw,
            source_format="datetime_aware",
            raw_value=raw.isoformat(),
            had_timezone=True,
        )

    if isinstance(raw, (int, float)):
        return _parse_numeric_epoch(float(raw), raw_value=str(raw), unit=unit)

    text = str(raw).strip()
    if not text or text in {"-", "null", "None", "N/A", "nan", "NaN"}:
        raise TimestampError("missing_timestamp", f"Empty or sentinel timestamp: {raw!r}")

    # 1. Numeric epoch string (seconds or milliseconds)
    if _NUMERIC_RE.match(text):
        return _parse_numeric_epoch(float(text), raw_value=text, unit=unit)

    # 2. Slash-formatted CSV timestamps (e.g., CICIDS2017: "03/07/2017 08:55", "3/7/2017 1:05:09 PM")
    m = _SLASH_DATE_RE.match(text)
    if m:
        p1, p2, year = int(m.group(1)), int(m.group(2)), int(m.group(3))
        hour, minute = int(m.group(4)), int(m.group(5))
        second = int(m.group(6)) if m.group(6) else 0
        frac = m.group(7) or ""
        micros = int(frac[:6].ljust(6, "0")) if frac else 0
        ampm = m.group(8).upper() if m.group(8) else None

        if ampm is not None:
            if not (1 <= hour <= 12):
                raise TimestampError("invalid_hour", f"Invalid 12-hour value in {text!r}")
            if ampm == "PM" and hour != 12:
                hour += 12
            elif ampm == "AM" and hour == 12:
                hour = 0

        if p1 <= 12 and p2 <= 12 and p1 != p2 and dayfirst is None:
            raise TimestampError(
                "ambiguous_date",
                f"Ambiguous slash date {text!r}; specify dayfirst explicitly (e.g. CICIDS2017 dayfirst=True)",
            )
        if dayfirst is True:
            day, month = p1, p2
        elif dayfirst is False:
            month, day = p1, p2
        else:
            # Unambiguous because one component exceeds 12
            if p1 > 12:
                day, month = p1, p2
            else:
                month, day = p1, p2

        if source_tz is None:
            raise TimestampError(
                "missing_source_tz",
                f"Naive CSV timestamp {text!r} requires explicit source_tz to normalize safely to UTC",
            )
        tz = _resolve_tz(source_tz)
        try:
            dt = datetime(year, month, day, hour, minute, second, micros, tzinfo=tz)
        except ValueError as exc:
            raise TimestampError("invalid_date", f"Invalid calendar date in {text!r}: {exc}") from exc
        fmt_tag = "cicids_slash_12h" if ampm else "csv_slash_24h"
        return _to_parsed(dt, source_format=fmt_tag, raw_value=text, had_timezone=False)

    # 3. ISO-8601 (normalize trailing Z and truncate fractional seconds > 6 digits)
    iso_norm = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
    iso_norm = re.sub(r"(\.\d{6})\d+", r"\1", iso_norm)
    try:
        dt = datetime.fromisoformat(iso_norm)
    except ValueError as exc:
        raise TimestampError("unparseable_timestamp", f"Unsupported timestamp format: {text!r}") from exc

    if dt.tzinfo is None:
        if source_tz is None and not allow_naive_iso:
            raise TimestampError(
                "naive_iso_timestamp",
                f"Naive ISO-8601 timestamp {text!r} rejected without explicit source_tz",
            )
        tz = _resolve_tz(source_tz)
        return _to_parsed(
            dt.replace(tzinfo=tz),
            source_format="iso8601_naive_localized",
            raw_value=text,
            had_timezone=False,
        )

    return _to_parsed(dt, source_format="iso8601_aware", raw_value=text, had_timezone=True)
