"""Canonical enums enforcing epistemic honesty and RBAC across CyberSentinel Edge."""

from enum import StrEnum


class EvidenceTier(StrEnum):
    """Five mutually exclusive evidentiary classifications."""

    CONFIRMED_RULE_MATCH = "CONFIRMED_RULE_MATCH"
    ML_SUSPICIOUS_CLASSIFICATION = "ML_SUSPICIOUS_CLASSIFICATION"
    ANOMALY_REQUIRES_INVESTIGATION = "ANOMALY_REQUIRES_INVESTIGATION"
    PROBABILISTIC_FORECAST = "PROBABILISTIC_FORECAST"
    OUT_OF_DISTRIBUTION = "OUT_OF_DISTRIBUTION"


class FeatureProfile(StrEnum):
    """Versioned CNES feature contracts."""

    MINIMAL = "cnes_v1_minimal"
    UNIDIR = "cnes_v1_unidir"
    RICH_PCAP = "cnes_v1_rich_pcap"


class SourceFormat(StrEnum):
    PCAP = "pcap"
    ZEEK_JSON = "zeek_json"
    SURICATA_EVE = "suricata_eve"
    CSV = "csv"
    API_JSON = "api_json"


class UserRole(StrEnum):
    ADMIN = "admin"
    ANALYST = "analyst"
    AUDITOR = "auditor"


class AlertSeverity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class AlertStatus(StrEnum):
    NEW = "new"
    TRIAGING = "triaging"
    ESCALATED = "escalated"
    DISMISSED_FP = "dismissed_fp"
    RESOLVED = "resolved"


class CorroborationStatus(StrEnum):
    CORROBORATED = "corroborated"
    CONTEXT_ONLY = "context_only"


class AttackTaxonomy(StrEnum):
    """Normalized attack taxonomy shared across TON_IoT, UNSW-NB15, and CICIDS2017."""

    BENIGN = "BENIGN"
    RECONNAISSANCE = "RECONNAISSANCE"
    DOS_DDOS = "DOS_DDOS"
    BRUTE_FORCE = "BRUTE_FORCE"
    EXPLOIT_WEB = "EXPLOIT_WEB"
    BOTNET_C2 = "BOTNET_C2"
    EXFILTRATION = "EXFILTRATION"
    BACKDOOR_MALWARE = "BACKDOOR_MALWARE"
    OTHER_ATTACK = "OTHER_ATTACK"


class ModelApprovalStatus(StrEnum):
    """Controlled governance lifecycle states for ML models."""

    EXPERIMENTAL = "experimental"
    VALIDATED = "validated"
    APPROVED = "approved"
    DEPRECATED = "deprecated"
    REVOKED = "revoked"


class ExplainerType(StrEnum):
    """Deterministic D2 explanation methodologies grounded in model structure."""

    SHAP_LINEAR = "shap_linear"
    SHAP_TREE = "shap_tree"
    RULE_TRACE = "rule_trace"


class ExplanationStatus(StrEnum):
    """Processing and uncertainty status for persisted explanations."""

    COMPLETED = "completed"
    COMPLETED_WITH_OOD_WARNING = "completed_with_ood_warning"


class EpisodeStatus(StrEnum):
    """Explicit lifecycle states for correlated security episodes."""

    OPEN = "open"
    ACTIVE = "active"
    QUIESCENT = "quiescent"
    CLOSED = "closed"
