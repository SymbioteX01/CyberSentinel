"""Add ML model governance metadata, detection provenance, and idempotency constraints.

Revision ID: 0006_ml_detection_foundation
Revises: 0005_incident_management
Create Date: 2026-12-26
"""

from __future__ import annotations

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision = "0006_ml_detection_foundation"
down_revision = "0005_incident_management"
branch_labels = None
depends_on = None


def _json_type() -> sa.TypeEngine:
    return sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def upgrade() -> None:
    bind = op.get_bind()

    with op.batch_alter_table("ml_models") as batch_op:
        batch_op.add_column(
            sa.Column(
                "feature_schema_version",
                sa.String(length=32),
                nullable=False,
                server_default="cnes_v1",
            )
        )
        batch_op.add_column(
            sa.Column(
                "feature_names_json",
                _json_type(),
                nullable=False,
                server_default="[]",
            )
        )
        batch_op.add_column(
            sa.Column(
                "preprocessing_config_json",
                _json_type(),
                nullable=False,
                server_default="{}",
            )
        )
        batch_op.add_column(
            sa.Column(
                "approval_status",
                sa.String(length=24),
                nullable=False,
                server_default="experimental",
            )
        )
        batch_op.add_column(sa.Column("approved_by", sa.Uuid(), nullable=True))
        batch_op.add_column(
            sa.Column("approved_at", sa.DateTime(timezone=True), nullable=True)
        )
        batch_op.create_foreign_key(
            "fk_ml_models_approved_by_users",
            "users",
            ["approved_by"],
            ["id"],
            ondelete="SET NULL",
        )
        batch_op.create_index("ix_ml_models_active_profile", ["is_active", "feature_profile"])
        if bind.dialect.name == "postgresql":
            batch_op.create_check_constraint(
                "ck_ml_models_approval_status",
                "approval_status IN ('experimental', 'validated', 'approved', 'deprecated', 'revoked')",
            )

    with op.batch_alter_table("flagged_events") as batch_op:
        batch_op.create_unique_constraint(
            "uq_flagged_events_ingestion_ref",
            ["ingestion_id", "source_record_ref"],
        )

    with op.batch_alter_table("detections") as batch_op:
        batch_op.add_column(sa.Column("ingestion_id", sa.Uuid(), nullable=True))
        batch_op.add_column(sa.Column("model_version", sa.String(length=32), nullable=True))
        batch_op.add_column(sa.Column("feature_profile", sa.String(length=32), nullable=True))
        batch_op.add_column(sa.Column("anomaly_score", sa.Float(), nullable=True))
        batch_op.add_column(
            sa.Column(
                "processing_status",
                sa.String(length=32),
                nullable=False,
                server_default="completed",
            )
        )
        batch_op.add_column(
            sa.Column(
                "provenance_json",
                _json_type(),
                nullable=False,
                server_default="{}",
            )
        )
        batch_op.create_foreign_key(
            "fk_detections_ingestion_id_jobs",
            "ingestion_jobs",
            ["ingestion_id"],
            ["id"],
            ondelete="CASCADE",
        )
        batch_op.create_index("ix_detections_ingestion_id", ["ingestion_id"])
        batch_op.create_unique_constraint(
            "uq_detections_event_model",
            ["event_id", "model_id"],
        )
        if bind.dialect.name == "postgresql":
            batch_op.create_check_constraint(
                "ck_detections_processing_status",
                "processing_status IN ('completed', 'rejected_incompatible', 'ood_abstained')",
            )


def downgrade() -> None:
    bind = op.get_bind()

    with op.batch_alter_table("detections") as batch_op:
        if bind.dialect.name == "postgresql":
            batch_op.drop_constraint("ck_detections_processing_status", type_="check")
        batch_op.drop_constraint("uq_detections_event_model", type_="unique")
        batch_op.drop_index("ix_detections_ingestion_id")
        batch_op.drop_constraint("fk_detections_ingestion_id_jobs", type_="foreignkey")
        batch_op.drop_column("provenance_json")
        batch_op.drop_column("processing_status")
        batch_op.drop_column("anomaly_score")
        batch_op.drop_column("feature_profile")
        batch_op.drop_column("model_version")
        batch_op.drop_column("ingestion_id")

    with op.batch_alter_table("flagged_events") as batch_op:
        batch_op.drop_constraint("uq_flagged_events_ingestion_ref", type_="unique")

    with op.batch_alter_table("ml_models") as batch_op:
        if bind.dialect.name == "postgresql":
            batch_op.drop_constraint("ck_ml_models_approval_status", type_="check")
        batch_op.drop_index("ix_ml_models_active_profile")
        batch_op.drop_constraint("fk_ml_models_approved_by_users", type_="foreignkey")
        batch_op.drop_column("approved_at")
        batch_op.drop_column("approved_by")
        batch_op.drop_column("approval_status")
        batch_op.drop_column("preprocessing_config_json")
        batch_op.drop_column("feature_names_json")
        batch_op.drop_column("feature_schema_version")
