"""Versioned predictive escalation feature contract and governance constants (escalation_v1)."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

ESCALATION_SCHEMA_VERSION = "escalation_v1"
ESCALATION_HORIZONS_MINUTES: tuple[int, ...] = (15, 30, 60)
ESCALATION_EMBARGO_MINUTES: int = 90
ESCALATION_DEFAULT_MIN_COMPLETENESS: float = 0.60


class ForecastStatus(StrEnum):
    FORECAST_AVAILABLE = "FORECAST_AVAILABLE"
    INSUFFICIENT_TRAINING_DATA = "INSUFFICIENT_TRAINING_DATA"
    INSUFFICIENT_OBSERVATION_HISTORY = "INSUFFICIENT_OBSERVATION_HISTORY"
    INSUFFICIENT_FEATURE_COMPLETENESS = "INSUFFICIENT_FEATURE_COMPLETENESS"
    OUT_OF_DISTRIBUTION = "OUT_OF_DISTRIBUTION"
    MODEL_NOT_APPROVED = "MODEL_NOT_APPROVED"
    MODEL_VERSION_UNAVAILABLE = "MODEL_VERSION_UNAVAILABLE"
    FORECAST_FAILED = "FORECAST_FAILED"


@dataclass(frozen=True)
class EscalationFeatureSpec:
    name: str
    version: str
    dtype: str
    group: str
    definition: str
    window_seconds: int | None
    source: str
    missingness: str
    cutoff_rule: str = "strictly <= observation_cutoff_utc"


@dataclass(frozen=True)
class MinimumDataThresholds:
    """Minimum independently adjudicated evidence required before model approval."""

    min_total_episodes: int = 100
    min_positive_episodes: int = 25
    min_negative_episodes: int = 25
    min_distinct_entities: int = 20
    min_observation_coverage_minutes: int = 60
    min_embargo_minutes: int = ESCALATION_EMBARGO_MINUTES


MINIMUM_DATA_THRESHOLDS = MinimumDataThresholds()


ESCALATION_V1_FEATURES: tuple[EscalationFeatureSpec, ...] = (
    # --- Traffic behaviour (from EntityWindowState) ---
    EscalationFeatureSpec("flow_count_60s", ESCALATION_SCHEMA_VERSION, "float", "traffic", "Flow count in causal 60s window", 60, "entity_window_states", "null_when_no_window"),
    EscalationFeatureSpec("flow_count_300s", ESCALATION_SCHEMA_VERSION, "float", "traffic", "Flow count in causal 300s window", 300, "entity_window_states", "null_when_no_window"),
    EscalationFeatureSpec("flow_count_900s", ESCALATION_SCHEMA_VERSION, "float", "traffic", "Flow count in causal 900s window", 900, "entity_window_states", "null_when_no_window"),
    EscalationFeatureSpec("flow_count_3600s", ESCALATION_SCHEMA_VERSION, "float", "traffic", "Flow count in causal 3600s window", 3600, "entity_window_states", "null_when_no_window"),
    EscalationFeatureSpec("unique_dst_ips_300s", ESCALATION_SCHEMA_VERSION, "float", "traffic", "Distinct destination IPs in 300s window", 300, "entity_window_states", "null_when_no_window"),
    EscalationFeatureSpec("unique_dst_ports_300s", ESCALATION_SCHEMA_VERSION, "float", "traffic", "Distinct destination ports in 300s window", 300, "entity_window_states", "null_when_no_window"),
    EscalationFeatureSpec("protocol_count_300s", ESCALATION_SCHEMA_VERSION, "float", "traffic", "Distinct observed protocols in 300s window", 300, "entity_window_states", "null_when_no_window"),
    EscalationFeatureSpec("bytes_out_300s", ESCALATION_SCHEMA_VERSION, "float", "traffic", "Outbound bytes in 300s window", 300, "entity_window_states", "null_when_missing"),
    EscalationFeatureSpec("bytes_in_300s", ESCALATION_SCHEMA_VERSION, "float", "traffic", "Inbound bytes in 300s window", 300, "entity_window_states", "null_when_missing"),
    EscalationFeatureSpec("pkts_out_300s", ESCALATION_SCHEMA_VERSION, "float", "traffic", "Outbound packets in 300s window", 300, "entity_window_states", "null_when_missing"),
    EscalationFeatureSpec("pkts_in_300s", ESCALATION_SCHEMA_VERSION, "float", "traffic", "Inbound packets in 300s window", 300, "entity_window_states", "null_when_missing"),
    EscalationFeatureSpec("conn_failure_rate_300s", ESCALATION_SCHEMA_VERSION, "float", "traffic", "Connection failure count divided by flow count in 300s window", 300, "entity_window_states", "null_when_missing"),
    EscalationFeatureSpec("traffic_growth_60_300", ESCALATION_SCHEMA_VERSION, "float", "traffic", "Ratio of 60s flow rate to 300s baseline flow rate", 300, "entity_window_states", "null_when_no_baseline"),
    EscalationFeatureSpec("new_dst_ratio_60_300", ESCALATION_SCHEMA_VERSION, "float", "traffic", "Fraction of 300s distinct destinations seen in latest 60s", 300, "entity_window_states", "null_when_no_baseline"),
    EscalationFeatureSpec("port_diversity_300s", ESCALATION_SCHEMA_VERSION, "float", "traffic", "Distinct dst ports divided by flow count in 300s window", 300, "entity_window_states", "null_when_no_window"),
    # --- Episode behaviour (from Episode & linked Detections up to cutoff) ---
    EscalationFeatureSpec("episode_age_minutes", ESCALATION_SCHEMA_VERSION, "float", "episode", "Minutes from episode window_start_utc to observation_cutoff_utc", None, "episodes", "never_negative"),
    EscalationFeatureSpec("distinct_event_count", ESCALATION_SCHEMA_VERSION, "float", "episode", "Distinct flagged events linked to episode up to cutoff", None, "episode_detections", "zero_if_none"),
    EscalationFeatureSpec("detection_count", ESCALATION_SCHEMA_VERSION, "float", "episode", "ML/rule detections linked to episode up to cutoff", None, "episode_detections", "zero_if_none"),
    EscalationFeatureSpec("distinct_affected_entities", ESCALATION_SCHEMA_VERSION, "float", "episode", "Distinct source/destination IPs referenced up to cutoff", None, "flagged_events", "null_when_missing"),
    EscalationFeatureSpec("evidence_diversity", ESCALATION_SCHEMA_VERSION, "float", "episode", "Count of distinct evidence tiers observed up to cutoff", None, "detections", "zero_if_none"),
    EscalationFeatureSpec("detection_frequency_per_min", ESCALATION_SCHEMA_VERSION, "float", "episode", "Detections per minute over episode age", None, "episode_detections", "null_when_age_zero"),
    EscalationFeatureSpec("episode_activity_rate_per_min", ESCALATION_SCHEMA_VERSION, "float", "episode", "Distinct events per minute over episode age", None, "episode_detections", "null_when_age_zero"),
    EscalationFeatureSpec("time_since_last_event_minutes", ESCALATION_SCHEMA_VERSION, "float", "episode", "Minutes from latest causal event timestamp to cutoff", None, "episodes", "null_when_no_events"),
    EscalationFeatureSpec("reopen_count", ESCALATION_SCHEMA_VERSION, "float", "episode", "Episode reopen count up to cutoff", None, "episodes", "zero_if_none"),
    # --- Temporal dynamics ---
    EscalationFeatureSpec("short_vs_long_activity_ratio", ESCALATION_SCHEMA_VERSION, "float", "temporal", "Ratio of 300s flow rate to 3600s flow rate", 3600, "entity_window_states", "null_when_no_baseline"),
    EscalationFeatureSpec("rolling_event_freq_60s", ESCALATION_SCHEMA_VERSION, "float", "temporal", "60s flow count normalized per second", 60, "entity_window_states", "null_when_no_window"),
    EscalationFeatureSpec("rolling_dst_diversity_300s", ESCALATION_SCHEMA_VERSION, "float", "temporal", "Distinct dst IPs divided by flow count in 300s window", 300, "entity_window_states", "null_when_no_window"),
    EscalationFeatureSpec("rolling_proto_change_count", ESCALATION_SCHEMA_VERSION, "float", "temporal", "Number of protocols observed beyond dominant protocol in 300s", 300, "entity_window_states", "null_when_no_window"),
    EscalationFeatureSpec("activity_acceleration", ESCALATION_SCHEMA_VERSION, "float", "temporal", "Difference between 60s/min and 300s/min flow rates", 300, "entity_window_states", "null_when_no_baseline"),
    EscalationFeatureSpec("inter_event_interval_mean_s", ESCALATION_SCHEMA_VERSION, "float", "temporal", "Mean inter-event interval across causal events up to cutoff", None, "flagged_events", "null_when_lt_2_events"),
    EscalationFeatureSpec("temporal_completeness", ESCALATION_SCHEMA_VERSION, "float", "temporal", "Weighted completeness ratio from EntityWindowState", 300, "entity_window_states", "zero_if_no_window"),
    EscalationFeatureSpec("missing_feature_fraction", ESCALATION_SCHEMA_VERSION, "float", "temporal", "Fraction of escalation_v1 features that are null", None, "derived", "always_present"),
)

ESCALATION_V1_FEATURE_NAMES: tuple[str, ...] = tuple(f.name for f in ESCALATION_V1_FEATURES)
ESCALATION_V1_SPEC_BY_NAME: dict[str, EscalationFeatureSpec] = {
    f.name: f for f in ESCALATION_V1_FEATURES
}
