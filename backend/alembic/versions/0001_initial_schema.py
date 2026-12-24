"""Initial CyberSentinel Edge v2.0 schema (frozen explicit DDL for 21 tables).

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-12-22

IMPORTANT: This migration uses explicit frozen DDL — NOT `Base.metadata.create_all()` —
so subsequent revisions (0002, 0003, 0004) apply their own changes cleanly on fresh databases.
"""

from __future__ import annotations

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision = "0001_initial_schema"
down_revision = None
branch_labels = None
depends_on = None


def _ip_type() -> sa.TypeEngine:
    return sa.String(length=45).with_variant(postgresql.INET(), "postgresql")


def _json_type() -> sa.TypeEngine:
    return sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def _bigint_pk() -> sa.TypeEngine:
    return sa.BigInteger().with_variant(sa.Integer(), "sqlite")


def upgrade() -> None:
    bind = op.get_bind()

    # 3.1 Identity, Auth & Security Audit (3 tables)
    op.create_table(
        "users",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("username", sa.String(length=64), nullable=False, unique=True),
        sa.Column("email", sa.String(length=255), nullable=False, unique=True),
        sa.Column("password_hash", sa.String(length=255), nullable=False),
        sa.Column("role", sa.String(length=16), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("failed_login_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("locked_until", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("role IN ('admin', 'analyst', 'auditor')", name="ck_users_role"),
    )
    op.create_index("ix_users_username", "users", ["username"], unique=True)

    op.create_table(
        "refresh_tokens",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "user_id",
            sa.Uuid(),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("token_hash", sa.String(length=128), nullable=False, unique=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("client_ip", _ip_type(), nullable=True),
        sa.Column("user_agent", sa.String(length=512), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_refresh_tokens_user_id", "refresh_tokens", ["user_id"])

    op.create_table(
        "audit_logs",
        sa.Column("id", _bigint_pk(), primary_key=True, autoincrement=True),
        sa.Column(
            "actor_user_id",
            sa.Uuid(),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("action", sa.String(length=128), nullable=False),
        sa.Column("resource_type", sa.String(length=64), nullable=False),
        sa.Column("resource_id", sa.String(length=128), nullable=True),
        sa.Column("outcome", sa.String(length=16), nullable=False),
        sa.Column("details_json", _json_type(), nullable=False),
        sa.Column("prev_hash", sa.String(length=64), nullable=False),
        sa.Column("entry_hash", sa.String(length=64), nullable=False, unique=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("outcome IN ('success', 'denied', 'error')", name="ck_audit_logs_outcome"),
    )
    op.create_index("ix_audit_logs_actor_user_id", "audit_logs", ["actor_user_id"])
    op.create_index("ix_audit_logs_action", "audit_logs", ["action"])
    op.create_index("ix_audit_logs_created_at", "audit_logs", ["created_at"])

    # 3.2 Ingestion, Datasets & Operational Events (4 tables)
    # NOTE: Unique SHA-256 added in 0002; queue columns/check added in 0003; sandbox metadata in 0004.
    op.create_table(
        "ingestion_jobs",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "uploaded_by",
            sa.Uuid(),
            sa.ForeignKey("users.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("original_filename_sanitized", sa.String(length=128), nullable=False),
        sa.Column("source_format", sa.String(length=32), nullable=False),
        sa.Column("extractor_tool", sa.String(length=64), nullable=True),
        sa.Column("file_sha256", sa.String(length=64), nullable=False),
        sa.Column("file_size_bytes", sa.BigInteger(), nullable=False),
        sa.Column("storage_uri", sa.String(length=512), nullable=False),
        sa.Column("parquet_uri", sa.String(length=512), nullable=True),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="QUEUED"),
        sa.Column("total_records", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("parsed_records", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("malformed_records", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("error_summary", _json_type(), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_ingestion_jobs_file_sha256", "ingestion_jobs", ["file_sha256"])
    op.create_index("ix_ingestion_jobs_status", "ingestion_jobs", ["status"])

    op.create_table(
        "datasets",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("name", sa.String(length=128), nullable=False, unique=True),
        sa.Column("source_name", sa.String(length=128), nullable=False),
        sa.Column("license_type", sa.String(length=128), nullable=False),
        sa.Column("extractor_tool", sa.String(length=64), nullable=False),
        sa.Column("manifest_sha256", sa.String(length=64), nullable=False),
        sa.Column("row_count", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("feature_profile", sa.String(length=32), nullable=False),
        sa.Column("split_policy", sa.String(length=128), nullable=False),
        sa.Column("embargo_minutes", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("limitations_md", sa.Text(), nullable=False, server_default=""),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )

    op.create_table(
        "flagged_events",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "ingestion_id",
            sa.Uuid(),
            sa.ForeignKey("ingestion_jobs.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("source_record_ref", sa.String(length=256), nullable=False),
        sa.Column("ts_start_utc", sa.DateTime(timezone=True), nullable=False),
        sa.Column("ts_end_utc", sa.DateTime(timezone=True), nullable=True),
        sa.Column("src_ip", _ip_type(), nullable=False),
        sa.Column("dst_ip", _ip_type(), nullable=False),
        sa.Column("src_port", sa.Integer(), nullable=True),
        sa.Column("dst_port", sa.Integer(), nullable=True),
        sa.Column("protocol", sa.String(length=16), nullable=False),
        sa.Column("direction", sa.String(length=24), nullable=False, server_default="unknown"),
        sa.Column("is_unidirectional", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("feature_profile", sa.String(length=32), nullable=False),
        sa.Column("missing_features", _json_type(), nullable=False),
        sa.Column("feature_summary", _json_type(), nullable=False),
        sa.Column("protocol_meta", _json_type(), nullable=False),
        sa.Column("retention_expires_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_flagged_events_ingestion_id", "flagged_events", ["ingestion_id"])
    op.create_index("ix_flagged_events_ts_start_utc", "flagged_events", ["ts_start_utc"])
    op.create_index("ix_flagged_events_src_ip", "flagged_events", ["src_ip"])
    op.create_index("ix_flagged_events_dst_ip", "flagged_events", ["dst_ip"])
    op.create_index(
        "ix_flagged_events_retention_expires_at", "flagged_events", ["retention_expires_at"]
    )

    op.create_table(
        "entity_window_states",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "ingestion_id",
            sa.Uuid(),
            sa.ForeignKey("ingestion_jobs.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("entity_ip", _ip_type(), nullable=False),
        sa.Column("window_start_utc", sa.DateTime(timezone=True), nullable=False),
        sa.Column("window_seconds", sa.Integer(), nullable=False),
        sa.Column("flow_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("unique_dst_ips", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("unique_dst_ports", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("bytes_out", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("anomaly_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("state_vector", _json_type(), nullable=False),
        sa.CheckConstraint(
            "window_seconds IN (60, 300, 900, 3600)", name="ck_entity_window_seconds"
        ),
    )
    op.create_index(
        "ix_entity_window_states_ingestion_id", "entity_window_states", ["ingestion_id"]
    )
    op.create_index("ix_entity_window_states_entity_ip", "entity_window_states", ["entity_ip"])
    op.create_index(
        "ix_entity_window_states_window_start_utc", "entity_window_states", ["window_start_utc"]
    )

    # 3.3 AI Models, Evaluations, Detections, XAI, Episodes & Escalation (7 tables)
    op.create_table(
        "ml_models",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("task_type", sa.String(length=32), nullable=False),
        sa.Column("algorithm", sa.String(length=64), nullable=False),
        sa.Column("version", sa.String(length=32), nullable=False),
        sa.Column("feature_profile", sa.String(length=32), nullable=False),
        sa.Column("artifact_uri", sa.String(length=512), nullable=False),
        sa.Column("artifact_sha256", sa.String(length=64), nullable=False),
        sa.Column("calibration_method", sa.String(length=32), nullable=True),
        sa.Column("ood_threshold", sa.Float(), nullable=True),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column(
            "training_dataset_id",
            sa.Uuid(),
            sa.ForeignKey("datasets.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("known_limitations", sa.Text(), nullable=False, server_default=""),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("name", "version", name="uq_ml_models_name_version"),
        sa.CheckConstraint(
            "task_type IN ('classifier', 'anomaly', 'escalation')", name="ck_ml_models_task_type"
        ),
    )

    op.create_table(
        "model_evaluations",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "model_id",
            sa.Uuid(),
            sa.ForeignKey("ml_models.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "eval_dataset_id",
            sa.Uuid(),
            sa.ForeignKey("datasets.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("split_type", sa.String(length=32), nullable=False),
        sa.Column("embargo_minutes", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("precision", sa.Float(), nullable=True),
        sa.Column("recall", sa.Float(), nullable=True),
        sa.Column("macro_f1", sa.Float(), nullable=True),
        sa.Column("fpr", sa.Float(), nullable=True),
        sa.Column("roc_auc", sa.Float(), nullable=True),
        sa.Column("pr_auc", sa.Float(), nullable=True),
        sa.Column("ece", sa.Float(), nullable=True),
        sa.Column("brier_score", sa.Float(), nullable=True),
        sa.Column("confusion_matrix", _json_type(), nullable=False),
        sa.Column("latency_p95_ms", sa.Float(), nullable=True),
        sa.Column("throughput_eps", sa.Float(), nullable=True),
        sa.Column("run_manifest_uri", sa.String(length=512), nullable=False),
        sa.Column("evaluated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_model_evaluations_model_id", "model_evaluations", ["model_id"])

    op.create_table(
        "detections",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "event_id",
            sa.Uuid(),
            sa.ForeignKey("flagged_events.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "model_id",
            sa.Uuid(),
            sa.ForeignKey("ml_models.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("rule_id", sa.String(length=128), nullable=True),
        sa.Column("evidence_tier", sa.String(length=40), nullable=False),
        sa.Column("predicted_label", sa.String(length=64), nullable=False),
        sa.Column("raw_score", sa.Float(), nullable=True),
        sa.Column("calibrated_confidence", sa.Float(), nullable=True),
        sa.Column("is_ood", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("ood_score", sa.Float(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "evidence_tier IN ('CONFIRMED_RULE_MATCH', 'ML_SUSPICIOUS_CLASSIFICATION', "
            "'ANOMALY_REQUIRES_INVESTIGATION', 'OUT_OF_DISTRIBUTION')",
            name="ck_detections_evidence_tier",
        ),
    )
    op.create_index("ix_detections_event_id", "detections", ["event_id"])
    op.create_index("ix_detections_evidence_tier", "detections", ["evidence_tier"])
    op.create_index("ix_detections_created_at", "detections", ["created_at"])

    op.create_table(
        "xai_explanations",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "detection_id",
            sa.Uuid(),
            sa.ForeignKey("detections.id", ondelete="CASCADE"),
            nullable=False,
            unique=True,
        ),
        sa.Column("explainer_type", sa.String(length=32), nullable=False),
        sa.Column("base_value", sa.Float(), nullable=True),
        sa.Column("top_features", _json_type(), nullable=False),
        sa.Column("missing_evidence", _json_type(), nullable=False),
        sa.Column("calibration_notes", sa.Text(), nullable=False, server_default=""),
        sa.Column("computed_at", sa.DateTime(timezone=True), nullable=False),
    )

    op.create_table(
        "episodes",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("entity_ip", _ip_type(), nullable=False),
        sa.Column("window_start_utc", sa.DateTime(timezone=True), nullable=False),
        sa.Column("window_end_utc", sa.DateTime(timezone=True), nullable=False),
        sa.Column("attack_family", sa.String(length=64), nullable=False),
        sa.Column("evidence_tier", sa.String(length=40), nullable=False),
        sa.Column("max_confidence", sa.Float(), nullable=True),
        sa.Column("flow_count", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("is_allowlisted", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("suppressed_reason", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_episodes_entity_ip", "episodes", ["entity_ip"])
    op.create_index("ix_episodes_window_start_utc", "episodes", ["window_start_utc"])

    op.create_table(
        "episode_detections",
        sa.Column(
            "episode_id",
            sa.Uuid(),
            sa.ForeignKey("episodes.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column(
            "detection_id",
            sa.Uuid(),
            sa.ForeignKey("detections.id", ondelete="CASCADE"),
            primary_key=True,
        ),
    )

    op.create_table(
        "escalation_scores",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("entity_ip", _ip_type(), nullable=False),
        sa.Column(
            "model_id",
            sa.Uuid(),
            sa.ForeignKey("ml_models.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column(
            "evidence_tier",
            sa.String(length=40),
            nullable=False,
            server_default="PROBABILISTIC_FORECAST",
        ),
        sa.Column("generated_at_utc", sa.DateTime(timezone=True), nullable=False),
        sa.Column("horizon_minutes", sa.Integer(), nullable=False),
        sa.Column("current_stage", sa.String(length=64), nullable=False),
        sa.Column("next_stage_candidate", sa.String(length=64), nullable=False),
        sa.Column("probability", sa.Float(), nullable=False),
        sa.Column("uncertainty_lower", sa.Float(), nullable=False),
        sa.Column("uncertainty_upper", sa.Float(), nullable=False),
        sa.Column("supporting_episode_ids", _json_type(), nullable=False),
        sa.Column("known_limitations", sa.Text(), nullable=False),
        sa.CheckConstraint(
            "evidence_tier = 'PROBABILISTIC_FORECAST'", name="ck_escalation_evidence_tier"
        ),
        sa.CheckConstraint("horizon_minutes IN (15, 30, 60)", name="ck_escalation_horizon"),
    )
    op.create_index("ix_escalation_scores_entity_ip", "escalation_scores", ["entity_ip"])
    op.create_index(
        "ix_escalation_scores_generated_at_utc", "escalation_scores", ["generated_at_utc"]
    )

    # 3.4 Offline Threat Intelligence (2 tables)
    op.create_table(
        "threat_intel_entries",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("source_type", sa.String(length=32), nullable=False),
        sa.Column("external_id", sa.String(length=128), nullable=False),
        sa.Column("title", sa.String(length=256), nullable=False),
        sa.Column("description", sa.Text(), nullable=False, server_default=""),
        sa.Column("severity", sa.String(length=16), nullable=True),
        sa.Column("metadata", _json_type(), nullable=False),
        sa.Column("source_attribution", sa.String(length=256), nullable=False),
        sa.Column("bundle_timestamp", sa.DateTime(timezone=True), nullable=False),
        sa.Column("imported_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("source_type", "external_id", name="uq_ti_source_external_id"),
    )

    op.create_table(
        "threat_intel_matches",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "detection_id",
            sa.Uuid(),
            sa.ForeignKey("detections.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "intel_entry_id",
            sa.Uuid(),
            sa.ForeignKey("threat_intel_entries.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("match_basis", sa.String(length=256), nullable=False),
        sa.Column("corroboration_status", sa.String(length=24), nullable=False),
        sa.Column("matched_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "corroboration_status IN ('corroborated', 'context_only')",
            name="ck_ti_match_corroboration",
        ),
    )
    op.create_index("ix_threat_intel_matches_detection_id", "threat_intel_matches", ["detection_id"])

    # 3.5 Alerts, Incidents & Human-Approval Gate (5 tables)
    op.create_table(
        "alerts",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "episode_id",
            sa.Uuid(),
            sa.ForeignKey("episodes.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("title", sa.String(length=256), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("evidence_tier", sa.String(length=40), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=True),
        sa.Column("status", sa.String(length=24), nullable=False, server_default="new"),
        sa.Column(
            "assigned_to",
            sa.Uuid(),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("budget_bucket_hour", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_alerts_episode_id", "alerts", ["episode_id"])
    op.create_index(
        "ix_alerts_status_severity_bucket",
        "alerts",
        ["status", "severity", "budget_bucket_hour"],
    )

    op.create_table(
        "incidents",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("case_number", sa.String(length=32), nullable=False, unique=True),
        sa.Column("title", sa.String(length=256), nullable=False),
        sa.Column("summary", sa.Text(), nullable=False, server_default=""),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=True),
        sa.Column("status", sa.String(length=24), nullable=False, server_default="open"),
        sa.Column(
            "lead_analyst_id",
            sa.Uuid(),
            sa.ForeignKey("users.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("closed_at", sa.DateTime(timezone=True), nullable=True),
    )

    op.create_table(
        "incident_alerts",
        sa.Column(
            "incident_id",
            sa.Uuid(),
            sa.ForeignKey("incidents.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column(
            "alert_id",
            sa.Uuid(),
            sa.ForeignKey("alerts.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column("linked_at", sa.DateTime(timezone=True), nullable=False),
    )

    op.create_table(
        "incident_notes",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "incident_id",
            sa.Uuid(),
            sa.ForeignKey("incidents.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "author_id",
            sa.Uuid(),
            sa.ForeignKey("users.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("note_markdown", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_incident_notes_incident_id", "incident_notes", ["incident_id"])

    op.create_table(
        "response_recommendations",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "incident_id",
            sa.Uuid(),
            sa.ForeignKey("incidents.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("action_type", sa.String(length=48), nullable=False),
        sa.Column("target_ref", sa.String(length=256), nullable=False),
        sa.Column("rationale", sa.Text(), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False, server_default="proposed"),
        sa.Column(
            "approved_by",
            sa.Uuid(),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("approval_comment", sa.Text(), nullable=True),
        sa.CheckConstraint(
            "status IN ('proposed', 'approved', 'rejected', 'exported')",
            name="ck_response_rec_status",
        ),
    )
    op.create_index(
        "ix_response_recommendations_incident_id", "response_recommendations", ["incident_id"]
    )

    # Enforce append-only immutability on PostgreSQL for cs_app role
    if bind.dialect.name == "postgresql":
        op.execute("REVOKE UPDATE, DELETE ON TABLE audit_logs FROM cs_app")
        op.execute("REVOKE UPDATE, DELETE ON TABLE incident_notes FROM cs_app")


def downgrade() -> None:
    for table in (
        "response_recommendations",
        "incident_notes",
        "incident_alerts",
        "incidents",
        "alerts",
        "threat_intel_matches",
        "threat_intel_entries",
        "escalation_scores",
        "episode_detections",
        "episodes",
        "xai_explanations",
        "detections",
        "model_evaluations",
        "ml_models",
        "entity_window_states",
        "flagged_events",
        "datasets",
        "ingestion_jobs",
        "audit_logs",
        "refresh_tokens",
        "users",
    ):
        op.drop_table(table)
