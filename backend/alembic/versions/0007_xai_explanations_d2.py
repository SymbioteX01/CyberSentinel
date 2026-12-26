"""Add D2 versioned SHAP explanation contract columns and constraints to xai_explanations.

Revision ID: 0007_xai_explanations_d2
Revises: 0006_ml_detection_foundation
Create Date: 2026-12-26
"""

from __future__ import annotations

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision = "0007_xai_explanations_d2"
down_revision = "0006_ml_detection_foundation"
branch_labels = None
depends_on = None


def _json_type() -> sa.TypeEngine:
    return sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def upgrade() -> None:
    bind = op.get_bind()

    with op.batch_alter_table("xai_explanations") as batch_op:
        batch_op.add_column(sa.Column("ingestion_id", sa.Uuid(), nullable=True))
        batch_op.add_column(sa.Column("model_id", sa.Uuid(), nullable=True))
        batch_op.add_column(sa.Column("model_version", sa.String(length=32), nullable=True))
        batch_op.add_column(
            sa.Column("model_artifact_sha256", sa.String(length=64), nullable=True)
        )
        batch_op.add_column(
            sa.Column(
                "feature_schema_version",
                sa.String(length=32),
                nullable=False,
                server_default="cnes_v1",
            )
        )
        batch_op.add_column(sa.Column("feature_profile", sa.String(length=32), nullable=True))
        batch_op.add_column(
            sa.Column(
                "explanation_schema_version",
                sa.String(length=32),
                nullable=False,
                server_default="xai_v1",
            )
        )
        batch_op.add_column(
            sa.Column(
                "explanation_method",
                sa.String(length=64),
                nullable=False,
                server_default="",
            )
        )
        batch_op.add_column(
            sa.Column(
                "explanation_version",
                sa.String(length=32),
                nullable=False,
                server_default="1.0.0",
            )
        )
        batch_op.add_column(
            sa.Column(
                "output_space",
                sa.String(length=32),
                nullable=False,
                server_default="raw_log_odds",
            )
        )
        batch_op.add_column(sa.Column("model_output", sa.Float(), nullable=True))
        batch_op.add_column(
            sa.Column(
                "feature_values_json",
                _json_type(),
                nullable=False,
                server_default="{}",
            )
        )
        batch_op.add_column(
            sa.Column(
                "limitations_json",
                _json_type(),
                nullable=False,
                server_default="[]",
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
        batch_op.add_column(
            sa.Column(
                "explanation_status",
                sa.String(length=32),
                nullable=False,
                server_default="completed",
            )
        )
        batch_op.create_foreign_key(
            "fk_xai_explanations_ingestion_id_jobs",
            "ingestion_jobs",
            ["ingestion_id"],
            ["id"],
            ondelete="CASCADE",
        )
        batch_op.create_foreign_key(
            "fk_xai_explanations_model_id_ml_models",
            "ml_models",
            ["model_id"],
            ["id"],
            ondelete="SET NULL",
        )
        batch_op.create_index("ix_xai_explanations_ingestion_id", ["ingestion_id"])
        batch_op.create_index("ix_xai_explanations_computed_at", ["computed_at"])
        if bind.dialect.name == "postgresql":
            batch_op.create_check_constraint(
                "ck_xai_explainer_type",
                "explainer_type IN ('shap_linear', 'shap_tree', 'rule_trace')",
            )
            batch_op.create_check_constraint(
                "ck_xai_explanation_status",
                "explanation_status IN ('completed', 'completed_with_ood_warning')",
            )
            batch_op.create_check_constraint(
                "ck_xai_output_space",
                "output_space IN ('raw_log_odds', 'raw_probability')",
            )


def downgrade() -> None:
    bind = op.get_bind()

    with op.batch_alter_table("xai_explanations") as batch_op:
        if bind.dialect.name == "postgresql":
            batch_op.drop_constraint("ck_xai_output_space", type_="check")
            batch_op.drop_constraint("ck_xai_explanation_status", type_="check")
            batch_op.drop_constraint("ck_xai_explainer_type", type_="check")
        batch_op.drop_index("ix_xai_explanations_computed_at")
        batch_op.drop_index("ix_xai_explanations_ingestion_id")
        batch_op.drop_constraint("fk_xai_explanations_model_id_ml_models", type_="foreignkey")
        batch_op.drop_constraint("fk_xai_explanations_ingestion_id_jobs", type_="foreignkey")
        batch_op.drop_column("explanation_status")
        batch_op.drop_column("provenance_json")
        batch_op.drop_column("limitations_json")
        batch_op.drop_column("feature_values_json")
        batch_op.drop_column("model_output")
        batch_op.drop_column("output_space")
        batch_op.drop_column("explanation_version")
        batch_op.drop_column("explanation_method")
        batch_op.drop_column("explanation_schema_version")
        batch_op.drop_column("feature_profile")
        batch_op.drop_column("feature_schema_version")
        batch_op.drop_column("model_artifact_sha256")
        batch_op.drop_column("model_version")
        batch_op.drop_column("model_id")
        batch_op.drop_column("ingestion_id")
