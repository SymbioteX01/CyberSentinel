"""Versioned CNES v1 feature contracts with strict non-silent missingness checks.

Design invariant:
    Unavailable features are NEVER silently zero-filled. Every model/pipeline
    must verify readiness for its declared FeatureProfile before scoring.
"""

from __future__ import annotations

import math
from collections.abc import Mapping
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from cybersentinel_core.enums import FeatureProfile

# Verified cross-source intersection (Zeek conn.log, Suricata flow, TON_IoT, UNSW-NB15, CICIDS2017)
CNES_V1_MINIMAL_FEATURES: tuple[str, ...] = (
    "duration_ms",
    "fwd_pkts",
    "bwd_pkts",
    "fwd_bytes",
    "bwd_bytes",
    "pkt_rate",
    "byte_rate",
    "fwd_mean_pkt_len",
    "bwd_mean_pkt_len",
    "fwd_bwd_pkt_ratio",
    "fwd_bwd_byte_ratio",
    "protocol",
    "conn_state_group",
    "is_unidirectional",
)

# Strictly unidirectional subset (no backward-flow counters required)
CNES_V1_UNIDIR_FEATURES: tuple[str, ...] = (
    "duration_ms",
    "fwd_pkts",
    "fwd_bytes",
    "pkt_rate",
    "byte_rate",
    "fwd_mean_pkt_len",
    "protocol",
    "fwd_conn_state_group",
    "is_unidirectional",
)

# Extended packet-level features (ONLY valid when genuinely present from PCAP/CICFlowMeter)
CNES_V1_RICH_PCAP_EXTRA: tuple[str, ...] = (
    "iat_mean_ms",
    "iat_std_ms",
    "iat_max_ms",
    "fwd_pkt_len_std",
    "bwd_pkt_len_std",
    "syn_flag_ratio",
    "ack_flag_ratio",
    "rst_flag_ratio",
    "fin_flag_ratio",
    "psh_flag_ratio",
)

CNES_V1_RICH_PCAP_FEATURES: tuple[str, ...] = CNES_V1_MINIMAL_FEATURES + CNES_V1_RICH_PCAP_EXTRA

PROFILE_FEATURES: dict[FeatureProfile, tuple[str, ...]] = {
    FeatureProfile.MINIMAL: CNES_V1_MINIMAL_FEATURES,
    FeatureProfile.UNIDIR: CNES_V1_UNIDIR_FEATURES,
    FeatureProfile.RICH_PCAP: CNES_V1_RICH_PCAP_FEATURES,
}

# Identifiers and testbed shortcuts strictly excluded from cross-dataset ML features
EXCLUDED_LEAKAGE_FIELDS: frozenset[str] = frozenset(
    {
        "src_ip",
        "dst_ip",
        "flow_id",
        "timestamp",
        "ts_start_utc",
        "ts_end_utc",
        "stime",
        "ltime",
        "src_port",
        "sttl",
        "dttl",
        "dst_port",
    }
)


class FeatureReadinessReport(BaseModel):
    """Explicit report of available vs missing features for a FeatureProfile."""

    model_config = ConfigDict(frozen=True)

    profile: FeatureProfile
    is_eligible: bool
    present_features: tuple[str, ...] = Field(default_factory=tuple)
    missing_features: tuple[str, ...] = Field(default_factory=tuple)
    invalid_features: tuple[str, ...] = Field(default_factory=tuple)
    leakage_fields_detected: tuple[str, ...] = Field(default_factory=tuple)


def _is_valid_value(value: Any) -> tuple[bool, bool]:
    """Return (is_present, is_finite_valid)."""
    if value is None:
        return False, False
    if isinstance(value, str):
        stripped = value.strip()
        return (stripped != ""), (stripped != "")
    if isinstance(value, bool):
        return True, True
    if isinstance(value, (int, float)):
        if math.isnan(value) or math.isinf(value):
            return True, False
        return True, True
    return True, True


def evaluate_feature_readiness(
    record: Mapping[str, Any],
    profile: FeatureProfile,
) -> FeatureReadinessReport:
    """Audit a single event record against a CNES v1 profile without zero-filling."""
    required = PROFILE_FEATURES[profile]
    present: list[str] = []
    missing: list[str] = []
    invalid: list[str] = []

    for field in required:
        if field not in record:
            missing.append(field)
            continue
        is_present, is_valid = _is_valid_value(record[field])
        if not is_present:
            missing.append(field)
        elif not is_valid:
            invalid.append(field)
        else:
            present.append(field)

    leakage = tuple(sorted(k for k in record if k.lower() in EXCLUDED_LEAKAGE_FIELDS))

    return FeatureReadinessReport(
        profile=profile,
        is_eligible=(len(missing) == 0 and len(invalid) == 0),
        present_features=tuple(present),
        missing_features=tuple(missing),
        invalid_features=tuple(invalid),
        leakage_fields_detected=leakage,
    )


def select_best_profile(
    record: Mapping[str, Any],
    *,
    is_unidirectional: bool = False,
) -> FeatureProfile | None:
    """Select the highest eligible CNES v1 profile for a record, or None if incomplete."""
    if is_unidirectional or bool(record.get("is_unidirectional", False)):
        if evaluate_feature_readiness(record, FeatureProfile.UNIDIR).is_eligible:
            return FeatureProfile.UNIDIR
        return None

    if evaluate_feature_readiness(record, FeatureProfile.RICH_PCAP).is_eligible:
        return FeatureProfile.RICH_PCAP

    if evaluate_feature_readiness(record, FeatureProfile.MINIMAL).is_eligible:
        return FeatureProfile.MINIMAL

    return None


def compute_safe_rate(count: float, duration_ms: float, *, min_duration_ms: float = 1e-3) -> float:
    """Compute per-second rate with explicit epsilon clamping (avoids Inf/NaN).

    Negative durations raise ValueError instead of being silently coerced.
    """
    if duration_ms < 0:
        raise ValueError("duration_ms cannot be negative")
    if count < 0:
        raise ValueError("count cannot be negative")
    effective_sec = max(duration_ms, min_duration_ms) / 1000.0
    return count / effective_sec
