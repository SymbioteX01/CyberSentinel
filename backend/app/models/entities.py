"""SQLAlchemy 2.0 ORM models for all 21 CyberSentinel Edge v2.0 tables.

Design rules:
- NO PostgreSQL table partitioning (clean UUID PKs and FK integrity).
- Bulk raw flow telemetry resides in Apache Parquet (queried by DuckDB),
  NOT duplicated in PostgreSQL.
- `audit_logs` stores low-volume security/admin/approval events only.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.core.db import Base, IPAddress, JSONBCompat


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _uuid() -> uuid.UUID:
    return uuid.uuid4()


# ---------------------------------------------------------------------------
# 3.1 Identity, Auth & Security Audit (3 Tables)
# ---------------------------------------------------------------------------


class User(Base):
    __tablename__ = "users"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_uuid)
    username: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    email: Mapped[str] = mapped_column(String(255), unique=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(16), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    failed_login_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)

    __table_args__ = (
        CheckConstraint("role IN ('admin', 'analyst', 'auditor')", name="ck_users_role"),
    )


class RefreshToken(Base):
    __tablename__ = "refresh_tokens"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_uuid)
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    token_hash: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    client_ip: Mapped[str | None] = mapped_column(IPAddress(), nullable=True)
    user_agent: Mapped[str | None] = mapped_column(String(512), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)


class AuditLog(Base):
    __tablename__ = "audit_logs"

    # Integer PK compatible with SQLite autoincrement and PostgreSQL BIGSERIAL
    id: Mapped[int] = mapped_column(
        BigInteger().with_variant(Integer, "sqlite"), primary_key=True, autoincrement=True
    )
    actor_user_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    action: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    resource_type: Mapped[str] = mapped_column(String(64), nullable=False)
    resource_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    outcome: Mapped[str] = mapped_column(String(16), nullable=False)
    details_json: Mapped[dict] = mapped_column(JSONBCompat(), nullable=False, default=dict)
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    entry_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, index=True
    )

    __table_args__ = (
        CheckConstraint("outcome IN ('success', 'denied', 'error')", name="ck_audit_logs_outcome"),
    )


# ---------------------------------------------------------------------------
# 3.2 Ingestion, Datasets & Operational Events (4 Tables)
# ---------------------------------------------------------------------------


class IngestionJob(Base):
    __tablename__ = "ingestion_jobs"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_uuid)
    uploaded_by: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    original_filename_sanitized: Mapped[str] = mapped_column(String(128), nullable=False)
    source_format: Mapped[str] = mapped_column(String(32), nullable=False)
    extractor_tool: Mapped[str | None] = mapped_column(String(64), nullable=True)
    file_sha256: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    file_size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    storage_uri: Mapped[str] = mapped_column(String(512), nullable=False)
    parquet_uri: Mapped[str | None] = mapped_column(String(512), nullable=True)
    parquet_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    feature_profile: Mapped[str | None] = mapped_column(String(32), nullable=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="QUARANTINED", index=True)
    worker_id: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    lease_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, index=True
    )
    attempt_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    max_attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=3)
    next_attempt_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, index=True
    )
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Packet sandbox provenance (nullable for non-PCAP uploads)
    capture_format: Mapped[str | None] = mapped_column(String(16), nullable=True)
    processing_engine: Mapped[str | None] = mapped_column(String(16), nullable=True)
    engine_version: Mapped[str | None] = mapped_column(String(256), nullable=True)
    engine_configuration_version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    ruleset_version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    sandbox_job_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True, index=True)
    sandbox_started_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    sandbox_completed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    sandbox_exit_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    sandbox_failure_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    output_manifest_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    zeek_output_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    suricata_output_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    total_records: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    parsed_records: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    malformed_records: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    error_summary: Mapped[dict] = mapped_column(JSONBCompat(), nullable=False, default=dict)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)

    __table_args__ = (
        CheckConstraint(
            "status IN ('QUARANTINED', 'QUEUED', 'VALIDATING', 'PROCESSING', "
            "'COMPLETED', 'REJECTED', 'FAILED')",
            name="ck_ingestion_jobs_status",
        ),
    )


class Dataset(Base):
    __tablename__ = "datasets"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    source_name: Mapped[str] = mapped_column(String(128), nullable=False)
    license_type: Mapped[str] = mapped_column(String(128), nullable=False)
    extractor_tool: Mapped[str] = mapped_column(String(64), nullable=False)
    manifest_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    row_count: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    feature_profile: Mapped[str] = mapped_column(String(32), nullable=False)
    split_policy: Mapped[str] = mapped_column(String(128), nullable=False)
    embargo_minutes: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    limitations_md: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)


class FlaggedEvent(Base):
    __tablename__ = "flagged_events"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_uuid)
    ingestion_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("ingestion_jobs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    source_record_ref: Mapped[str] = mapped_column(String(256), nullable=False)
    ts_start_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    ts_end_utc: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    src_ip: Mapped[str] = mapped_column(IPAddress(), nullable=False, index=True)
    dst_ip: Mapped[str] = mapped_column(IPAddress(), nullable=False, index=True)
    src_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    dst_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    protocol: Mapped[str] = mapped_column(String(16), nullable=False)
    direction: Mapped[str] = mapped_column(String(24), nullable=False, default="unknown")
    is_unidirectional: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    feature_profile: Mapped[str] = mapped_column(String(32), nullable=False)
    missing_features: Mapped[list] = mapped_column(JSONBCompat(), nullable=False, default=list)
    feature_summary: Mapped[dict] = mapped_column(JSONBCompat(), nullable=False, default=dict)
    protocol_meta: Mapped[dict] = mapped_column(JSONBCompat(), nullable=False, default=dict)
    retention_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, index=True
    )

    __table_args__ = (
        UniqueConstraint("ingestion_id", "source_record_ref", name="uq_flagged_events_ingestion_ref"),
    )


class EntityWindowState(Base):
    __tablename__ = "entity_window_states"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_uuid)
    ingestion_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("ingestion_jobs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    owner_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="RESTRICT"), nullable=True, index=True
    )
    entity_scope: Mapped[str] = mapped_column(String(16), nullable=False, default="src_host")
    entity_key: Mapped[str] = mapped_column(String(64), nullable=False, default="", index=True)
    entity_ip: Mapped[str] = mapped_column(IPAddress(), nullable=False, index=True)
    temporal_schema_version: Mapped[str] = mapped_column(
        String(32), nullable=False, default="temporal_v1"
    )
    window_start_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    window_seconds: Mapped[int] = mapped_column(Integer, nullable=False)
    flow_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    distinct_event_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    detection_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    unique_dst_ips: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    unique_dst_ports: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    bytes_out: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    anomaly_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    first_event_at_utc: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    last_event_at_utc: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    state_vector: Mapped[dict] = mapped_column(JSONBCompat(), nullable=False, default=dict)

    __table_args__ = (
        UniqueConstraint(
            "ingestion_id",
            "entity_key",
            "window_seconds",
            "window_start_utc",
            name="uq_entity_window_bucket",
        ),
        CheckConstraint(
            "window_seconds IN (60, 300, 900, 3600)", name="ck_entity_window_seconds"
        ),
        CheckConstraint(
            "entity_scope IN ('src_host', 'dst_host', 'host_pair')",
            name="ck_entity_window_scope",
        ),
    )


class TemporalEventReceipt(Base):
    """Durable, tenant-scoped deduplication receipt for temporal window updates (D3.5)."""

    __tablename__ = "temporal_event_receipts"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_uuid)
    owner_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    ingestion_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("ingestion_jobs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    entity_key: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    window_seconds: Mapped[int] = mapped_column(Integer, nullable=False)
    window_start_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    event_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    received_at_utc: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )

    __table_args__ = (
        UniqueConstraint(
            "owner_id",
            "ingestion_id",
            "entity_key",
            "window_seconds",
            "window_start_utc",
            "event_hash",
            name="uq_temporal_event_receipt",
        ),
        CheckConstraint(
            "window_seconds IN (60, 300, 900, 3600)",
            name="ck_temporal_event_receipt_window_seconds",
        ),
    )


class EscalationAnnotation(Base):
    __tablename__ = "escalation_annotations"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_uuid)
    owner_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    episode_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("episodes.id", ondelete="CASCADE"), nullable=True, index=True
    )
    incident_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True
    )
    entity_ip: Mapped[str] = mapped_column(IPAddress(), nullable=False, index=True)
    label: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    event_time_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    observation_cutoff_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    outcome_horizon_minutes: Mapped[int] = mapped_column(Integer, nullable=False)
    supporting_evidence_json: Mapped[dict] = mapped_column(
        JSONBCompat(), nullable=False, default=dict
    )
    rationale: Mapped[str] = mapped_column(Text, nullable=False)
    adjudicated_by: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    revision_number: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow
    )

    __table_args__ = (
        CheckConstraint(
            "label IN ('observed_escalation', 'no_observed_escalation', 'unknown_insufficient_evidence')",
            name="ck_escalation_annotation_label",
        ),
        CheckConstraint(
            "outcome_horizon_minutes IN (15, 30, 60)",
            name="ck_escalation_annotation_horizon",
        ),
    )


class EscalationAnnotationRevision(Base):
    __tablename__ = "escalation_annotation_revisions"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_uuid)
    annotation_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("escalation_annotations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    revision_number: Mapped[int] = mapped_column(Integer, nullable=False)
    previous_label: Mapped[str | None] = mapped_column(String(40), nullable=True)
    new_label: Mapped[str] = mapped_column(String(40), nullable=False)
    rationale: Mapped[str] = mapped_column(Text, nullable=False)
    supporting_evidence_json: Mapped[dict] = mapped_column(
        JSONBCompat(), nullable=False, default=dict
    )
    adjudicated_by: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)

    __table_args__ = (
        UniqueConstraint(
            "annotation_id", "revision_number", name="uq_escalation_annotation_revision"
        ),
    )


# ---------------------------------------------------------------------------
# 3.3 AI Models, Evaluations, Detections, XAI, Episodes & Escalation (7 Tables)
# ---------------------------------------------------------------------------


class MLModel(Base):
    __tablename__ = "ml_models"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    task_type: Mapped[str] = mapped_column(String(32), nullable=False)
    algorithm: Mapped[str] = mapped_column(String(64), nullable=False)
    version: Mapped[str] = mapped_column(String(32), nullable=False)
    feature_profile: Mapped[str] = mapped_column(String(32), nullable=False)
    feature_schema_version: Mapped[str] = mapped_column(
        String(32), nullable=False, default="cnes_v1"
    )
    feature_names_json: Mapped[list] = mapped_column(JSONBCompat(), nullable=False, default=list)
    preprocessing_config_json: Mapped[dict] = mapped_column(
        JSONBCompat(), nullable=False, default=dict
    )
    artifact_uri: Mapped[str] = mapped_column(String(512), nullable=False)
    artifact_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    calibration_method: Mapped[str | None] = mapped_column(String(32), nullable=True)
    ood_threshold: Mapped[float | None] = mapped_column(Float, nullable=True)
    approval_status: Mapped[str] = mapped_column(
        String(24), nullable=False, default="experimental"
    )
    approved_by: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    training_dataset_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("datasets.id", ondelete="RESTRICT"), nullable=False
    )
    known_limitations: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)

    __table_args__ = (
        UniqueConstraint("name", "version", name="uq_ml_models_name_version"),
        CheckConstraint(
            "task_type IN ('classifier', 'anomaly', 'escalation')", name="ck_ml_models_task_type"
        ),
        CheckConstraint(
            "approval_status IN ('experimental', 'validated', 'approved', 'deprecated', 'revoked')",
            name="ck_ml_models_approval_status",
        ),
        Index("ix_ml_models_active_profile", "is_active", "feature_profile"),
    )


class ModelEvaluation(Base):
    __tablename__ = "model_evaluations"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_uuid)
    model_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("ml_models.id", ondelete="CASCADE"), nullable=False, index=True
    )
    eval_dataset_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("datasets.id", ondelete="RESTRICT"), nullable=False
    )
    split_type: Mapped[str] = mapped_column(String(32), nullable=False)
    embargo_minutes: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    precision: Mapped[float | None] = mapped_column(Float, nullable=True)
    recall: Mapped[float | None] = mapped_column(Float, nullable=True)
    macro_f1: Mapped[float | None] = mapped_column(Float, nullable=True)
    fpr: Mapped[float | None] = mapped_column(Float, nullable=True)
    roc_auc: Mapped[float | None] = mapped_column(Float, nullable=True)
    pr_auc: Mapped[float | None] = mapped_column(Float, nullable=True)
    ece: Mapped[float | None] = mapped_column(Float, nullable=True)
    brier_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    confusion_matrix: Mapped[dict] = mapped_column(JSONBCompat(), nullable=False, default=dict)
    latency_p95_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    throughput_eps: Mapped[float | None] = mapped_column(Float, nullable=True)
    run_manifest_uri: Mapped[str] = mapped_column(String(512), nullable=False)
    evaluated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)


class Detection(Base):
    __tablename__ = "detections"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_uuid)
    ingestion_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("ingestion_jobs.id", ondelete="CASCADE"), nullable=True, index=True
    )
    event_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("flagged_events.id", ondelete="CASCADE"), nullable=False, index=True
    )
    model_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("ml_models.id", ondelete="SET NULL"), nullable=True
    )
    model_version: Mapped[str | None] = mapped_column(String(32), nullable=True)
    feature_profile: Mapped[str | None] = mapped_column(String(32), nullable=True)
    rule_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    evidence_tier: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    predicted_label: Mapped[str] = mapped_column(String(64), nullable=False)
    raw_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    calibrated_confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    anomaly_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    is_ood: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    ood_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    processing_status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="completed"
    )
    provenance_json: Mapped[dict] = mapped_column(JSONBCompat(), nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, index=True
    )

    __table_args__ = (
        UniqueConstraint("event_id", "model_id", name="uq_detections_event_model"),
        CheckConstraint(
            "evidence_tier IN ('CONFIRMED_RULE_MATCH', 'ML_SUSPICIOUS_CLASSIFICATION', "
            "'ANOMALY_REQUIRES_INVESTIGATION', 'OUT_OF_DISTRIBUTION')",
            name="ck_detections_evidence_tier",
        ),
        CheckConstraint(
            "processing_status IN ('completed', 'rejected_incompatible', 'ood_abstained')",
            name="ck_detections_processing_status",
        ),
    )


class XAIExplanation(Base):
    __tablename__ = "xai_explanations"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_uuid)
    detection_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("detections.id", ondelete="CASCADE"), unique=True, nullable=False
    )
    ingestion_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("ingestion_jobs.id", ondelete="CASCADE"), nullable=True, index=True
    )
    model_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("ml_models.id", ondelete="SET NULL"), nullable=True
    )
    model_version: Mapped[str | None] = mapped_column(String(32), nullable=True)
    model_artifact_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    feature_schema_version: Mapped[str] = mapped_column(
        String(32), nullable=False, default="cnes_v1"
    )
    feature_profile: Mapped[str | None] = mapped_column(String(32), nullable=True)
    explanation_schema_version: Mapped[str] = mapped_column(
        String(32), nullable=False, default="xai_v1"
    )
    explainer_type: Mapped[str] = mapped_column(String(32), nullable=False)
    explanation_method: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    explanation_version: Mapped[str] = mapped_column(String(32), nullable=False, default="1.0.0")
    output_space: Mapped[str] = mapped_column(String(32), nullable=False, default="raw_log_odds")
    base_value: Mapped[float | None] = mapped_column(Float, nullable=True)
    model_output: Mapped[float | None] = mapped_column(Float, nullable=True)
    top_features: Mapped[list] = mapped_column(JSONBCompat(), nullable=False, default=list)
    feature_values_json: Mapped[dict] = mapped_column(JSONBCompat(), nullable=False, default=dict)
    missing_evidence: Mapped[list] = mapped_column(JSONBCompat(), nullable=False, default=list)
    calibration_notes: Mapped[str] = mapped_column(Text, nullable=False, default="")
    limitations_json: Mapped[list] = mapped_column(JSONBCompat(), nullable=False, default=list)
    provenance_json: Mapped[dict] = mapped_column(JSONBCompat(), nullable=False, default=dict)
    explanation_status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="completed"
    )
    computed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, index=True
    )

    __table_args__ = (
        CheckConstraint(
            "explainer_type IN ('shap_linear', 'shap_tree', 'rule_trace')",
            name="ck_xai_explainer_type",
        ),
        CheckConstraint(
            "explanation_status IN ('completed', 'completed_with_ood_warning')",
            name="ck_xai_explanation_status",
        ),
        CheckConstraint(
            "output_space IN ('raw_log_odds', 'raw_probability')",
            name="ck_xai_output_space",
        ),
    )


class Episode(Base):
    __tablename__ = "episodes"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_uuid)
    owner_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="RESTRICT"), nullable=True, index=True
    )
    correlation_key: Mapped[str] = mapped_column(
        String(128), nullable=False, default="", index=True
    )
    entity_ip: Mapped[str] = mapped_column(IPAddress(), nullable=False, index=True)
    dst_ip: Mapped[str | None] = mapped_column(IPAddress(), nullable=True)
    dst_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    protocol: Mapped[str] = mapped_column(String(16), nullable=False, default="unknown")
    window_start_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    window_end_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    attack_family: Mapped[str] = mapped_column(String(64), nullable=False)
    evidence_tier: Mapped[str] = mapped_column(String(40), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="open", index=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default="low")
    max_confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    correlation_strength: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    flow_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    detection_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    duplicate_event_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    reopen_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    incident_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True, index=True
    )
    correlation_summary_json: Mapped[dict] = mapped_column(JSONBCompat(), nullable=False, default=dict)
    timeline_json: Mapped[list] = mapped_column(JSONBCompat(), nullable=False, default=list)
    is_allowlisted: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    suppressed_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow
    )
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        CheckConstraint(
            "status IN ('open', 'active', 'quiescent', 'closed')",
            name="ck_episodes_status",
        ),
        CheckConstraint(
            "severity IN ('critical', 'high', 'medium', 'low', 'info')",
            name="ck_episodes_severity",
        ),
        Index("ix_episodes_key_status_window", "correlation_key", "status", "window_end_utc"),
    )


class EpisodeDetection(Base):
    __tablename__ = "episode_detections"

    episode_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("episodes.id", ondelete="CASCADE"), primary_key=True
    )
    detection_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("detections.id", ondelete="CASCADE"), primary_key=True
    )
    correlation_reason: Mapped[str] = mapped_column(String(256), nullable=False, default="")
    matched_criteria_json: Mapped[dict] = mapped_column(JSONBCompat(), nullable=False, default=dict)
    is_duplicate_event: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    linked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)

    __table_args__ = (
        UniqueConstraint("detection_id", name="uq_episode_detections_detection_id"),
    )


class EscalationScore(Base):
    __tablename__ = "escalation_scores"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_uuid)
    entity_ip: Mapped[str] = mapped_column(IPAddress(), nullable=False, index=True)
    model_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("ml_models.id", ondelete="RESTRICT"), nullable=False
    )
    evidence_tier: Mapped[str] = mapped_column(
        String(40), nullable=False, default="PROBABILISTIC_FORECAST"
    )
    generated_at_utc: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, index=True
    )
    horizon_minutes: Mapped[int] = mapped_column(Integer, nullable=False)
    current_stage: Mapped[str] = mapped_column(String(64), nullable=False)
    next_stage_candidate: Mapped[str] = mapped_column(String(64), nullable=False)
    probability: Mapped[float] = mapped_column(Float, nullable=False)
    uncertainty_lower: Mapped[float] = mapped_column(Float, nullable=False)
    uncertainty_upper: Mapped[float] = mapped_column(Float, nullable=False)
    supporting_episode_ids: Mapped[list] = mapped_column(JSONBCompat(), nullable=False, default=list)
    known_limitations: Mapped[str] = mapped_column(Text, nullable=False)

    __table_args__ = (
        CheckConstraint(
            "evidence_tier = 'PROBABILISTIC_FORECAST'", name="ck_escalation_evidence_tier"
        ),
        CheckConstraint("horizon_minutes IN (15, 30, 60)", name="ck_escalation_horizon"),
    )


# ---------------------------------------------------------------------------
# 3.4 Offline Threat Intelligence (2 Tables)
# ---------------------------------------------------------------------------


class ThreatIntelPackage(Base):
    __tablename__ = "threat_intel_packages"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_uuid)
    package_id: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    schema_version: Mapped[str] = mapped_column(String(64), nullable=False)
    source_name: Mapped[str] = mapped_column(String(128), nullable=False)
    source_url: Mapped[str] = mapped_column(String(512), nullable=False)
    source_release: Mapped[str] = mapped_column(String(64), nullable=False)
    acquired_at_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    content_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    importer_version: Mapped[str] = mapped_column(String(32), nullable=False)
    object_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="INSTALLED")
    integrity_status: Mapped[str] = mapped_column(String(32), nullable=False, default="VERIFIED_SHA256_ONLY")
    imported_by: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    metadata_json: Mapped[dict] = mapped_column(JSONBCompat(), nullable=False, default=dict)
    imported_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)


class ThreatIntelEntry(Base):
    __tablename__ = "threat_intel_entries"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_uuid)
    source_type: Mapped[str] = mapped_column(String(32), nullable=False)
    external_id: Mapped[str] = mapped_column(String(128), nullable=False)
    title: Mapped[str] = mapped_column(String(256), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    severity: Mapped[str | None] = mapped_column(String(16), nullable=True)
    metadata_json: Mapped[dict] = mapped_column("metadata", JSONBCompat(), nullable=False, default=dict)
    source_attribution: Mapped[str] = mapped_column(String(256), nullable=False)
    bundle_timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    imported_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)

    __table_args__ = (
        UniqueConstraint("source_type", "external_id", name="uq_ti_source_external_id"),
    )


class ThreatIntelMatch(Base):
    __tablename__ = "threat_intel_matches"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_uuid)
    detection_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("detections.id", ondelete="CASCADE"), nullable=False, index=True
    )
    intel_entry_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("threat_intel_entries.id", ondelete="RESTRICT"), nullable=False
    )
    match_basis: Mapped[str] = mapped_column(String(256), nullable=False)
    corroboration_status: Mapped[str] = mapped_column(String(24), nullable=False)
    matched_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)

    __table_args__ = (
        CheckConstraint(
            "corroboration_status IN ('corroborated', 'context_only')",
            name="ck_ti_match_corroboration",
        ),
    )


# ---------------------------------------------------------------------------
# 3.5 Alerts, Incidents & Human-Approval Gate (5 Tables)
# ---------------------------------------------------------------------------


class Alert(Base):
    __tablename__ = "alerts"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_uuid)
    episode_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("episodes.id", ondelete="CASCADE"), nullable=False, index=True
    )
    title: Mapped[str] = mapped_column(String(256), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    evidence_tier: Mapped[str] = mapped_column(String(40), nullable=False)
    confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="new")
    assigned_to: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    budget_bucket_hour: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow
    )

    __table_args__ = (
        Index("ix_alerts_status_severity_bucket", "status", "severity", "budget_bucket_hour"),
    )


class Incident(Base):
    __tablename__ = "incidents"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_uuid)
    case_number: Mapped[str] = mapped_column(String(32), unique=True, nullable=False)
    title: Mapped[str] = mapped_column(String(256), nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=False, default="")
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="open")
    lead_analyst_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        CheckConstraint(
            "status IN ('open', 'investigating', 'contained', 'resolved', 'closed')",
            name="ck_incidents_status",
        ),
        CheckConstraint(
            "severity IN ('critical', 'high', 'medium', 'low', 'info')",
            name="ck_incidents_severity",
        ),
    )


class IncidentEvidenceLink(Base):
    __tablename__ = "incident_evidence_links"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_uuid)
    incident_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    ingestion_job_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("ingestion_jobs.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    evidence_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    description: Mapped[str] = mapped_column(String(512), nullable=False, default="")
    linked_by: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    linked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)

    __table_args__ = (
        UniqueConstraint("incident_id", "ingestion_job_id", name="uq_incident_evidence_job"),
    )


class IncidentAlert(Base):
    __tablename__ = "incident_alerts"

    incident_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("incidents.id", ondelete="CASCADE"), primary_key=True
    )
    alert_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("alerts.id", ondelete="CASCADE"), primary_key=True
    )
    linked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)


class IncidentNote(Base):
    __tablename__ = "incident_notes"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_uuid)
    incident_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    author_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    note_markdown: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)


class ResponseRecommendation(Base):
    __tablename__ = "response_recommendations"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_uuid)
    incident_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    action_type: Mapped[str] = mapped_column(String(48), nullable=False)
    target_ref: Mapped[str] = mapped_column(String(256), nullable=False)
    rationale: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="proposed")
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    approved_by: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    approval_comment: Mapped[str | None] = mapped_column(Text, nullable=True)

    __table_args__ = (
        CheckConstraint(
            "status IN ('proposed', 'approved', 'rejected', 'cancelled', 'expired', 'exported')",
            name="ck_response_rec_status",
        ),
    )


# ---------------------------------------------------------------------------
# 3.6 Predictive Escalation Intelligence — D4.1 (4 Tables: #26-#29)
# ---------------------------------------------------------------------------


class EscalationForecast(Base):
    __tablename__ = "escalation_forecasts"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_uuid)
    owner_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    episode_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("episodes.id", ondelete="CASCADE"), nullable=False, index=True
    )
    model_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("ml_models.id", ondelete="SET NULL"), nullable=True
    )
    model_version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    feature_schema_version: Mapped[str] = mapped_column(
        String(32), nullable=False, default="escalation_v1"
    )
    observation_cutoff_utc: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, index=True
    )
    status: Mapped[str] = mapped_column(String(48), nullable=False, index=True)
    p_15m: Mapped[float | None] = mapped_column(Float, nullable=True)
    p_30m: Mapped[float | None] = mapped_column(Float, nullable=True)
    p_60m: Mapped[float | None] = mapped_column(Float, nullable=True)
    uncertainty_json: Mapped[dict] = mapped_column(JSONBCompat(), nullable=False, default=dict)
    ood_status: Mapped[str] = mapped_column(String(32), nullable=False, default="not_evaluated")
    ood_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    data_completeness: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    evidence_refs_json: Mapped[list] = mapped_column(JSONBCompat(), nullable=False, default=list)
    provenance_json: Mapped[dict] = mapped_column(JSONBCompat(), nullable=False, default=dict)
    idempotency_key: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, index=True
    )

    __table_args__ = (
        CheckConstraint(
            "status IN ("
            "'FORECAST_AVAILABLE', 'INSUFFICIENT_TRAINING_DATA', "
            "'INSUFFICIENT_OBSERVATION_HISTORY', 'INSUFFICIENT_FEATURE_COMPLETENESS', "
            "'OUT_OF_DISTRIBUTION', 'MODEL_NOT_APPROVED', "
            "'MODEL_VERSION_UNAVAILABLE', 'FORECAST_FAILED'"
            ")",
            name="ck_escalation_forecasts_status",
        ),
        CheckConstraint(
            "(p_15m IS NULL AND p_30m IS NULL AND p_60m IS NULL) OR "
            "(p_15m >= 0.0 AND p_15m <= p_30m AND p_30m <= p_60m AND p_60m <= 1.0)",
            name="ck_escalation_forecasts_monotonic",
        ),
        Index("ix_escalation_forecasts_owner_status", "owner_id", "status", "created_at"),
    )


class EscalationForecastFeature(Base):
    __tablename__ = "escalation_forecast_features"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_uuid)
    forecast_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("escalation_forecasts.id", ondelete="CASCADE"), nullable=False, unique=True
    )
    feature_schema_version: Mapped[str] = mapped_column(
        String(32), nullable=False, default="escalation_v1"
    )
    feature_values_json: Mapped[dict] = mapped_column(JSONBCompat(), nullable=False, default=dict)
    missingness_json: Mapped[dict] = mapped_column(JSONBCompat(), nullable=False, default=dict)
    observation_cutoff_utc: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    feature_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )


class EscalationForecastExplanation(Base):
    __tablename__ = "escalation_forecast_explanations"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_uuid)
    forecast_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("escalation_forecasts.id", ondelete="CASCADE"), nullable=False, unique=True
    )
    explanation_method: Mapped[str] = mapped_column(String(48), nullable=False)
    explanation_status: Mapped[str] = mapped_column(String(32), nullable=False)
    output_space: Mapped[str] = mapped_column(String(32), nullable=False, default="log_odds")
    contributions_json: Mapped[list] = mapped_column(JSONBCompat(), nullable=False, default=list)
    limitations_json: Mapped[list] = mapped_column(JSONBCompat(), nullable=False, default=list)
    provenance_json: Mapped[dict] = mapped_column(JSONBCompat(), nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )


class EscalationModelEvaluation(Base):
    __tablename__ = "escalation_model_evaluations"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_uuid)
    model_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("ml_models.id", ondelete="CASCADE"), nullable=False, index=True
    )
    dataset_version: Mapped[str] = mapped_column(String(128), nullable=False)
    feature_schema_version: Mapped[str] = mapped_column(
        String(32), nullable=False, default="escalation_v1"
    )
    split_manifest_json: Mapped[dict] = mapped_column(JSONBCompat(), nullable=False, default=dict)
    embargo_minutes: Mapped[int] = mapped_column(Integer, nullable=False)
    horizon_minutes: Mapped[int] = mapped_column(Integer, nullable=False)
    sample_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    positive_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    brier_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    brier_skill_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    ece: Mapped[float | None] = mapped_column(Float, nullable=True)
    roc_auc: Mapped[float | None] = mapped_column(Float, nullable=True)
    pr_auc: Mapped[float | None] = mapped_column(Float, nullable=True)
    precision: Mapped[float | None] = mapped_column(Float, nullable=True)
    recall: Mapped[float | None] = mapped_column(Float, nullable=True)
    f1: Mapped[float | None] = mapped_column(Float, nullable=True)
    fpr_at_80_recall: Mapped[float | None] = mapped_column(Float, nullable=True)
    baseline_comparison_json: Mapped[dict] = mapped_column(
        JSONBCompat(), nullable=False, default=dict
    )
    reliability_diagram_json: Mapped[list] = mapped_column(
        JSONBCompat(), nullable=False, default=list
    )
    evaluated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )

    __table_args__ = (
        CheckConstraint("horizon_minutes IN (15, 30, 60)", name="ck_esc_eval_horizon"),
        CheckConstraint("embargo_minutes >= 90", name="ck_esc_eval_embargo"),
    )


# ---------------------------------------------------------------------------
# 3.7 Predictive Monitoring & Governance — D4.3 (2 Tables: #30-#31)
# ---------------------------------------------------------------------------


class ModelMonitoringRun(Base):
    __tablename__ = "model_monitoring_runs"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_uuid)
    owner_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    model_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("ml_models.id", ondelete="SET NULL"), nullable=True
    )
    feature_schema_version: Mapped[str] = mapped_column(
        String(32), nullable=False, default="escalation_v1"
    )
    overall_status: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    calibration_status: Mapped[str] = mapped_column(String(32), nullable=False)
    drift_status: Mapped[str] = mapped_column(String(32), nullable=False)
    coverage_status: Mapped[str] = mapped_column(String(32), nullable=False)
    performance_status: Mapped[str] = mapped_column(String(32), nullable=False)
    calibration_json: Mapped[dict] = mapped_column(JSONBCompat(), nullable=False, default=dict)
    drift_json: Mapped[dict] = mapped_column(JSONBCompat(), nullable=False, default=dict)
    coverage_json: Mapped[dict] = mapped_column(JSONBCompat(), nullable=False, default=dict)
    performance_json: Mapped[dict] = mapped_column(JSONBCompat(), nullable=False, default=dict)
    provenance_json: Mapped[dict] = mapped_column(JSONBCompat(), nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, index=True
    )

    __table_args__ = (
        CheckConstraint(
            "overall_status IN ('HEALTHY', 'WARNING', 'DEGRADED', 'CRITICAL', "
            "'INSUFFICIENT_EVIDENCE', 'MONITORING_UNAVAILABLE')",
            name="ck_model_monitoring_overall_status",
        ),
    )


class ModelGovernanceEvent(Base):
    __tablename__ = "model_governance_events"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_uuid)
    model_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("ml_models.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    previous_active_model_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("ml_models.id", ondelete="SET NULL"), nullable=True
    )
    action: Mapped[str] = mapped_column(String(32), nullable=False)
    actor_user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    evaluation_ref_json: Mapped[dict] = mapped_column(JSONBCompat(), nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, index=True
    )

    __table_args__ = (
        CheckConstraint(
            "action IN ('approved', 'rolled_back', 'revoked', 'activated', 'comparison_recorded')",
            name="ck_model_governance_action",
        ),
    )
