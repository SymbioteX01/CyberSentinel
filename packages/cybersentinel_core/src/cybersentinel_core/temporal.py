"""Versioned temporal feature contracts and safe tenant-scoped entity identities (temporal_v1)."""

from __future__ import annotations

import hashlib
import ipaddress
import uuid
from datetime import UTC, datetime
from enum import StrEnum

TEMPORAL_SCHEMA_VERSION = "temporal_v1"
TEMPORAL_WINDOWS_SECONDS: tuple[int, ...] = (60, 300, 900, 3600)
TEMPORAL_HORIZONS_MINUTES: tuple[int, ...] = (15, 30, 60)

_SENTINEL_IPS = frozenset(
    {"", "-", "none", "null", "unknown", "n/a", "0.0.0.0", "::", "255.255.255.255"}
)


class EntityScope(StrEnum):
    SRC_HOST = "src_host"
    DST_HOST = "dst_host"
    HOST_PAIR = "host_pair"


class TemporalIdentityError(ValueError):
    """Raised when an IP address is missing, sentinel, or invalid for entity identity."""


def validate_entity_ip(raw: str | None) -> str:
    """Validate and canonicalize an IP address, rejecting missing or sentinel placeholders."""
    if raw is None:
        raise TemporalIdentityError("Missing IP address cannot form a temporal entity identity")
    cleaned = str(raw).strip().lower()
    if cleaned in _SENTINEL_IPS:
        raise TemporalIdentityError(
            f"Sentinel/placeholder IP {raw!r} cannot form a shared temporal entity identity"
        )
    try:
        ip_obj = ipaddress.ip_address(cleaned)
    except ValueError as exc:
        raise TemporalIdentityError(f"Invalid IP address: {raw!r}") from exc
    if ip_obj.is_unspecified:
        raise TemporalIdentityError(
            f"Unspecified IP {raw!r} cannot form a shared temporal entity identity"
        )
    return str(ip_obj)


def build_entity_identity(
    *,
    owner_id: uuid.UUID,
    scope: EntityScope,
    src_ip: str | None,
    dst_ip: str | None = None,
) -> tuple[str, str, str | None]:
    """Build a deterministic, tenant-scoped entity identity.

    Returns ``(entity_key, canonical_entity_ip, canonical_peer_ip)``.
    Raises ``TemporalIdentityError`` for missing, unspecified, or sentinel IPs.
    """
    if scope == EntityScope.SRC_HOST:
        canon_src = validate_entity_ip(src_ip)
        raw_key = f"{TEMPORAL_SCHEMA_VERSION}|{owner_id}|{scope.value}|{canon_src}"
        return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()[:48], canon_src, None

    if scope == EntityScope.DST_HOST:
        canon_dst = validate_entity_ip(dst_ip)
        raw_key = f"{TEMPORAL_SCHEMA_VERSION}|{owner_id}|{scope.value}|{canon_dst}"
        return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()[:48], canon_dst, None

    if scope == EntityScope.HOST_PAIR:
        canon_src = validate_entity_ip(src_ip)
        canon_dst = validate_entity_ip(dst_ip)
        raw_key = f"{TEMPORAL_SCHEMA_VERSION}|{owner_id}|{scope.value}|{canon_src}|{canon_dst}"
        return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()[:48], canon_src, canon_dst

    raise TemporalIdentityError(f"Unsupported entity scope: {scope}")


def floor_window_start(event_ts_utc: datetime, window_seconds: int) -> datetime:
    """Return the UTC start boundary of the causal bucket containing ``event_ts_utc``."""
    if window_seconds not in TEMPORAL_WINDOWS_SECONDS:
        raise ValueError(
            f"window_seconds must be one of {TEMPORAL_WINDOWS_SECONDS}, got {window_seconds}"
        )
    if event_ts_utc.tzinfo is None:
        raise ValueError("event_ts_utc must be timezone-aware UTC")
    utc_dt = event_ts_utc.astimezone(UTC)
    epoch_sec = int(utc_dt.timestamp())
    bucket_sec = (epoch_sec // window_seconds) * window_seconds
    return datetime.fromtimestamp(bucket_sec, tz=UTC)
