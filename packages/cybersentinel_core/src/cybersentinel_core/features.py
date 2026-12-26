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

from cybersentinel_core.enums import AttackTaxonomy, FeatureProfile

FEATURE_SCHEMA_VERSION = "cnes_v1"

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


# ---------------------------------------------------------------------------
# D1.1: Versioned Model Feature Contracts, Type Validation & Taxonomy Mapping
# ---------------------------------------------------------------------------

CATEGORICAL_FEATURES: frozenset[str] = frozenset(
    {"protocol", "conn_state_group", "fwd_conn_state_group"}
)
BOOLEAN_FEATURES: frozenset[str] = frozenset({"is_unidirectional"})
FORBIDDEN_LABEL_FIELDS: frozenset[str] = frozenset(
    {"label", "raw_label", "attack_cat", "attack_label", "target", "y"}
)

DEFAULT_CATEGORICAL_ENCODING: dict[str, tuple[str, ...]] = {
    "protocol": ("tcp", "udp", "icmp", "other", "__unknown__"),
    "conn_state_group": ("established", "reset_or_rejected", "one_way", "other", "__unknown__"),
    "fwd_conn_state_group": ("established", "reset_or_rejected", "one_way", "other", "__unknown__"),
}


class FeatureCompatibilityError(ValueError):
    """Raised when input data or schema metadata violates a model's feature contract."""

    def __init__(self, reason: str, message: str) -> None:
        super().__init__(message)
        self.reason = reason


class ModelFeatureContract(BaseModel):
    """Immutable specification of a model's exact CNES feature contract."""

    model_config = ConfigDict(frozen=True)

    schema_version: str = FEATURE_SCHEMA_VERSION
    profile: FeatureProfile
    feature_names: tuple[str, ...]
    optional_features: tuple[str, ...] = Field(default_factory=tuple)
    categorical_encoding: dict[str, tuple[str, ...]] = Field(default_factory=dict)
    preprocessing_config: dict[str, Any] = Field(default_factory=dict)

    @property
    def required_features(self) -> tuple[str, ...]:
        opt = frozenset(self.optional_features)
        return tuple(f for f in self.feature_names if f not in opt)


def get_profile_feature_contract(
    profile: FeatureProfile,
    *,
    optional_features: tuple[str, ...] = (),
) -> ModelFeatureContract:
    """Return canonical immutable ModelFeatureContract for a verified FeatureProfile."""
    names = PROFILE_FEATURES[profile]
    opt_set = set(optional_features)
    unknown_opt = opt_set - set(names)
    if unknown_opt:
        raise FeatureCompatibilityError(
            "invalid_optional_features",
            f"Optional features {sorted(unknown_opt)} are not in profile {profile.value}",
        )
    cat_enc = {
        k: DEFAULT_CATEGORICAL_ENCODING[k]
        for k in names
        if k in CATEGORICAL_FEATURES and k in DEFAULT_CATEGORICAL_ENCODING
    }
    numeric = tuple(f for f in names if f not in CATEGORICAL_FEATURES and f not in BOOLEAN_FEATURES)
    categorical = tuple(f for f in names if f in CATEGORICAL_FEATURES)
    boolean = tuple(f for f in names if f in BOOLEAN_FEATURES)
    return ModelFeatureContract(
        schema_version=FEATURE_SCHEMA_VERSION,
        profile=profile,
        feature_names=names,
        optional_features=tuple(optional_features),
        categorical_encoding=cat_enc,
        preprocessing_config={
            "numeric_features": list(numeric),
            "categorical_features": list(categorical),
            "boolean_features": list(boolean),
            "scaler": "standard_zscore",
            "categorical_strategy": "one_hot_with_unknown_bucket",
            "missing_value_policy": "reject_missing_required_no_silent_zero_fill",
        },
    )


def validate_contract_compatibility(
    *,
    expected_schema_version: str,
    expected_profile: FeatureProfile,
    expected_feature_names: tuple[str, ...] | list[str],
    actual_schema_version: str | None = None,
    actual_profile: FeatureProfile | str | None = None,
    actual_feature_names: tuple[str, ...] | list[str] | None = None,
) -> None:
    """Enforce exact schema version, profile, and feature ordering compatibility."""
    if expected_schema_version != FEATURE_SCHEMA_VERSION:
        raise FeatureCompatibilityError(
            "schema_version_mismatch",
            f"Unsupported schema version '{expected_schema_version}'; "
            f"expected '{FEATURE_SCHEMA_VERSION}'",
        )
    if actual_schema_version is not None and actual_schema_version != expected_schema_version:
        raise FeatureCompatibilityError(
            "schema_version_mismatch",
            f"Dataset schema '{actual_schema_version}' mismatches model schema "
            f"'{expected_schema_version}'",
        )
    if actual_profile is not None:
        actual_prof_str = (
            actual_profile.value if isinstance(actual_profile, FeatureProfile) else str(actual_profile)
        )
        if actual_prof_str != expected_profile.value:
            raise FeatureCompatibilityError(
                "feature_profile_mismatch",
                f"Dataset profile '{actual_prof_str}' mismatches model profile "
                f"'{expected_profile.value}'",
            )
    canonical = PROFILE_FEATURES[expected_profile]
    if tuple(expected_feature_names) != canonical:
        raise FeatureCompatibilityError(
            "feature_order_mismatch",
            f"Model feature ordering mismatch for profile '{expected_profile.value}'",
        )
    if actual_feature_names is not None and tuple(actual_feature_names) != tuple(
        expected_feature_names
    ):
        raise FeatureCompatibilityError(
            "feature_order_mismatch",
            "Input feature names/ordering do not match the model feature contract",
        )


def extract_model_feature_row(
    record: Mapping[str, Any],
    contract: ModelFeatureContract,
    *,
    allow_context_columns: bool = False,
) -> tuple[dict[str, Any] | None, str | None, dict[str, Any]]:
    """Validate and extract a single record strictly against `contract`.

    Returns ``(extracted_features, rejection_reason, missingness_metadata)``.
    Unavailable required features or non-finite numeric values are NEVER silently
    zero-filled; instead the row is rejected with an explicit reason.
    """
    if not allow_context_columns:
        leakage = sorted(k for k in record if k.lower() in EXCLUDED_LEAKAGE_FIELDS)
        if leakage:
            return (
                None,
                "leakage_fields_in_model_input",
                {"leakage_fields": leakage, "missing_features": [], "invalid_features": []},
            )
        labels = sorted(k for k in record if k.lower() in FORBIDDEN_LABEL_FIELDS)
        if labels:
            return (
                None,
                "label_fields_in_model_input",
                {"label_fields": labels, "missing_features": [], "invalid_features": []},
            )

    optional_set = frozenset(contract.optional_features)
    extracted: dict[str, Any] = {}
    missing_req: list[str] = []
    missing_opt: list[str] = []
    invalid: list[str] = []

    for field in contract.feature_names:
        raw = record.get(field)
        is_opt = field in optional_set
        is_present, is_valid = _is_valid_value(raw)

        if not is_present:
            if is_opt:
                missing_opt.append(field)
                extracted[field] = None
                continue
            missing_req.append(field)
            continue

        if not is_valid:
            invalid.append(field)
            continue

        if field in CATEGORICAL_FEATURES:
            if not isinstance(raw, str):
                invalid.append(field)
                continue
            cleaned = raw.strip().lower()
            allowed_cats = contract.categorical_encoding.get(field)
            if allowed_cats and cleaned not in allowed_cats:
                extracted[field] = "__unknown__" if "__unknown__" in allowed_cats else cleaned
            else:
                extracted[field] = cleaned
        elif field in BOOLEAN_FEATURES:
            if not isinstance(raw, bool):
                invalid.append(field)
                continue
            extracted[field] = raw
        else:
            if isinstance(raw, bool):
                invalid.append(field)
                continue
            try:
                num = float(raw)
            except (TypeError, ValueError):
                invalid.append(field)
                continue
            if not math.isfinite(num):
                invalid.append(field)
                continue
            extracted[field] = num

    meta = {
        "missing_required": missing_req,
        "missing_optional": missing_opt,
        "invalid_features": invalid,
    }
    if missing_req:
        return None, "missing_required_features", meta
    if invalid:
        return None, "invalid_or_non_finite_features", meta
    return extracted, None, meta


_EXACT_LABEL_MAP: dict[str, AttackTaxonomy] = {
    "0": AttackTaxonomy.BENIGN,
    "0.0": AttackTaxonomy.BENIGN,
    "normal": AttackTaxonomy.BENIGN,
    "benign": AttackTaxonomy.BENIGN,
    "background": AttackTaxonomy.BENIGN,
    "scan": AttackTaxonomy.RECONNAISSANCE,
    "scanning": AttackTaxonomy.RECONNAISSANCE,
    "recon": AttackTaxonomy.RECONNAISSANCE,
    "reconnaissance": AttackTaxonomy.RECONNAISSANCE,
    "portscan": AttackTaxonomy.RECONNAISSANCE,
    "analysis": AttackTaxonomy.RECONNAISSANCE,
    "dos": AttackTaxonomy.DOS_DDOS,
    "ddos": AttackTaxonomy.DOS_DDOS,
    "dos_ddos": AttackTaxonomy.DOS_DDOS,
    "dos hulk": AttackTaxonomy.DOS_DDOS,
    "dos goldeneye": AttackTaxonomy.DOS_DDOS,
    "dos slowloris": AttackTaxonomy.DOS_DDOS,
    "dos slowhttptest": AttackTaxonomy.DOS_DDOS,
    "brute_force": AttackTaxonomy.BRUTE_FORCE,
    "bruteforce": AttackTaxonomy.BRUTE_FORCE,
    "ftp-patator": AttackTaxonomy.BRUTE_FORCE,
    "ssh-patator": AttackTaxonomy.BRUTE_FORCE,
    "password": AttackTaxonomy.BRUTE_FORCE,
    "xss": AttackTaxonomy.EXPLOIT_WEB,
    "injection": AttackTaxonomy.EXPLOIT_WEB,
    "sql injection": AttackTaxonomy.EXPLOIT_WEB,
    "exploits": AttackTaxonomy.EXPLOIT_WEB,
    "exploit_web": AttackTaxonomy.EXPLOIT_WEB,
    "web attack": AttackTaxonomy.EXPLOIT_WEB,
    "heartbleed": AttackTaxonomy.EXPLOIT_WEB,
    "bot": AttackTaxonomy.BOTNET_C2,
    "botnet": AttackTaxonomy.BOTNET_C2,
    "botnet_c2": AttackTaxonomy.BOTNET_C2,
    "infiltration": AttackTaxonomy.EXFILTRATION,
    "exfiltration": AttackTaxonomy.EXFILTRATION,
    "backdoor": AttackTaxonomy.BACKDOOR_MALWARE,
    "backdoors": AttackTaxonomy.BACKDOOR_MALWARE,
    "ransomware": AttackTaxonomy.BACKDOOR_MALWARE,
    "worms": AttackTaxonomy.BACKDOOR_MALWARE,
    "shellcode": AttackTaxonomy.BACKDOOR_MALWARE,
    "backdoor_malware": AttackTaxonomy.BACKDOOR_MALWARE,
    "mitm": AttackTaxonomy.OTHER_ATTACK,
    "fuzzers": AttackTaxonomy.OTHER_ATTACK,
    "generic": AttackTaxonomy.OTHER_ATTACK,
    "other_attack": AttackTaxonomy.OTHER_ATTACK,
    "attack": AttackTaxonomy.OTHER_ATTACK,
    "1": AttackTaxonomy.OTHER_ATTACK,
    "1.0": AttackTaxonomy.OTHER_ATTACK,
}


def normalize_attack_label(raw_label: Any) -> AttackTaxonomy | None:
    """Map raw dataset labels into the canonical AttackTaxonomy without silent guessing."""
    if raw_label is None:
        return None
    if isinstance(raw_label, bool):
        return AttackTaxonomy.OTHER_ATTACK if raw_label else AttackTaxonomy.BENIGN
    s = str(raw_label).strip().lower()
    if not s or s in {"nan", "none", "null", "na", "-", "unknown"}:
        return None
    s_norm = " ".join(s.replace("\ufffd", "-").split())
    if s_norm in _EXACT_LABEL_MAP:
        return _EXACT_LABEL_MAP[s_norm]
    if "benign" in s_norm or s_norm == "normal":
        return AttackTaxonomy.BENIGN
    if (
        "ddos" in s_norm
        or "dos " in s_norm
        or s_norm.startswith(("dos-", "dos_"))
        or "slowloris" in s_norm
        or "hulk" in s_norm
    ):
        return AttackTaxonomy.DOS_DDOS
    if "portscan" in s_norm or "recon" in s_norm or "scan" in s_norm:
        return AttackTaxonomy.RECONNAISSANCE
    if "patator" in s_norm or "brute" in s_norm or "password" in s_norm:
        return AttackTaxonomy.BRUTE_FORCE
    if "web attack" in s_norm or "sql" in s_norm or "xss" in s_norm or "exploit" in s_norm:
        return AttackTaxonomy.EXPLOIT_WEB
    if "bot" in s_norm or "c2" in s_norm:
        return AttackTaxonomy.BOTNET_C2
    if "exfil" in s_norm or "infiltrat" in s_norm:
        return AttackTaxonomy.EXFILTRATION
    if "backdoor" in s_norm or "ransom" in s_norm or "malware" in s_norm or "worm" in s_norm:
        return AttackTaxonomy.BACKDOOR_MALWARE
    return None
