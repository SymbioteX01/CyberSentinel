"""Add D4.1 predictive escalation tables (tables #26-#29).

Revision ID: 0011_predictive_escalation_d41
Revises: 0010_temporal_event_receipts_d35
Create Date: 2026-12-28
"""

from __future__ import annotations

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision = "0011_predictive_escalation_d41"
down_revision = "0010_temporal_event_receipts_d35"
branch_labels = None
depends_on = None


def _json_type():
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        return postgresql.JSONB(astext_type=sa.Text())
    return sa.JSON()


def upgrade() -> None:
    json_col = _json_type()

    op.create_table(
        "escalation_forecasts",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column("owner_id", sa.Uuid(), sa.ForeignKey("users.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("episode_id", sa.Uuid(), sa.ForeignKey("episodes.id", ondelete="CASCADE"), nullable=False),
        sa.Column("model_id", sa.Uuid(), sa.ForeignKey("ml_models.id", ondelete="SET NULL"), nullable=True),
        sa.Column("model_version", sa.String(length=64), nullable=True),
        sa.Column("feature_schema_version", sa.String(length=32), nullable=False, server_default="escalation_v1"),
        sa.Column("observation_cutoff_utc", sa.DateTime(timezone=True), nullable=False),
        sa.Column("status", sa.String(length=48), nullable=False),
        sa.Column("p_15m", sa.Float(), nullable=True),
        sa.Column("p_30m", sa.Float(), nullable=True),
        sa.Column("p_60m", sa.Float(), nullable=True),
        sa.Column("uncertainty_json", json_col, nullable=False, server_default=sa.text("'{}'")),
        sa.Column("ood_status", sa.String(length=32), nullable=False, server_default="not_evaluated"),
        sa.Column("ood_score", sa.Float(), nullable=True),
        sa.Column("data_completeness", sa.Float(), nullable=False, server_default="0.0"),
        sa.Column("evidence_refs_json", json_col, nullable=False, server_default=sa.text("'[]'")),
        sa.Column("provenance_json", json_col, nullable=False, server_default=sa.text("'{}'")),
        sa.Column("idempotency_key", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint("idempotency_key", name="uq_escalation_forecasts_idempotency"),
        sa.CheckConstraint(
            "status IN ("
            "'FORECAST_AVAILABLE', 'INSUFFICIENT_TRAINING_DATA', "
            "'INSUFFICIENT_OBSERVATION_HISTORY', 'INSUFFICIENT_FEATURE_COMPLETENESS', "
            "'OUT_OF_DISTRIBUTION', 'MODEL_NOT_APPROVED', "
            "'MODEL_VERSION_UNAVAILABLE', 'FORECAST_FAILED'"
            ")",
            name="ck_escalation_forecasts_status",
        ),
        sa.CheckConstraint(
            "(p_15m IS NULL AND p_30m IS NULL AND p_60m IS NULL) OR "
            "(p_15m >= 0.0 AND p_15m <= p_30m AND p_30m <= p_60m AND p_60m <= 1.0)",
            name="ck_escalation_forecasts_monotonic",
        ),
    )
    op.create_index("ix_escalation_forecasts_owner_id", "escalation_forecasts", ["owner_id"])
    op.create_index("ix_escalation_forecasts_episode_id", "escalation_forecasts", ["episode_id"])
    op.create_index("ix_escalation_forecasts_cutoff", "escalation_forecasts", ["observation_cutoff_utc"])
    op.create_index("ix_escalation_forecasts_status", "escalation_forecasts", ["status"])
    op.create_index("ix_escalation_forecasts_created_at", "escalation_forecasts", ["created_at"])
    op.create_index(
        "ix_escalation_forecasts_owner_status",
        "escalation_forecasts",
        ["owner_id", "status", "created_at"],
    )

    op.create_table(
        "escalation_forecast_features",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column(
            "forecast_id",
            sa.Uuid(),
            sa.ForeignKey("escalation_forecasts.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("feature_schema_version", sa.String(length=32), nullable=False, server_default="escalation_v1"),
        sa.Column("feature_values_json", json_col, nullable=False, server_default=sa.text("'{}'")),
        sa.Column("missingness_json", json_col, nullable=False, server_default=sa.text("'{}'")),
        sa.Column("observation_cutoff_utc", sa.DateTime(timezone=True), nullable=False),
        sa.Column("feature_hash", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint("forecast_id", name="uq_escalation_forecast_features_forecast_id"),
    )

    op.create_table(
        "escalation_forecast_explanations",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column(
            "forecast_id",
            sa.Uuid(),
            sa.ForeignKey("escalation_forecasts.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("explanation_method", sa.String(length=48), nullable=False),
        sa.Column("explanation_status", sa.String(length=32), nullable=False),
        sa.Column("output_space", sa.String(length=32), nullable=False, server_default="log_odds"),
        sa.Column("contributions_json", json_col, nullable=False, server_default=sa.text("'[]'")),
        sa.Column("limitations_json", json_col, nullable=False, server_default=sa.text("'[]'")),
        sa.Column("provenance_json", json_col, nullable=False, server_default=sa.text("'{}'")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint("forecast_id", name="uq_escalation_forecast_explanations_forecast_id"),
    )

    op.create_table(
        "escalation_model_evaluations",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column("model_id", sa.Uuid(), sa.ForeignKey("ml_models.id", ondelete="CASCADE"), nullable=False),
        sa.Column("dataset_version", sa.String(length=128), nullable=False),
        sa.Column("feature_schema_version", sa.String(length=32), nullable=False, server_default="escalation_v1"),
        sa.Column("split_manifest_json", json_col, nullable=False, server_default=sa.text("'{}'")),
        sa.Column("embargo_minutes", sa.Integer(), nullable=False),
        sa.Column("horizon_minutes", sa.Integer(), nullable=False),
        sa.Column("sample_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("positive_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("brier_score", sa.Float(), nullable=True),
        sa.Column("brier_skill_score", sa.Float(), nullable=True),
        sa.Column("ece", sa.Float(), nullable=True),
        sa.Column("roc_auc", sa.Float(), nullable=True),
        sa.Column("pr_auc", sa.Float(), nullable=True),
        sa.Column("precision", sa.Float(), nullable=True),
        sa.Column("recall", sa.Float(), nullable=True),
        sa.Column("f1", sa.Float(), nullable=True),
        sa.Column("fpr_at_80_recall", sa.Float(), nullable=True),
        sa.Column("baseline_comparison_json", json_col, nullable=False, server_default=sa.text("'{}'")),
        sa.Column("reliability_diagram_json", json_col, nullable=False, server_default=sa.text("'[]'")),
        sa.Column("evaluated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.CheckConstraint("horizon_minutes IN (15, 30, 60)", name="ck_esc_eval_horizon"),
        sa.CheckConstraint("embargo_minutes >= 90", name="ck_esc_eval_embargo"),
    )
    op.create_index("ix_esc_eval_model_id", "escalation_model_evaluations", ["model_id"])

    if op.get_bind().dialect.name == "postgresql":
        op.execute(
            """
            DO $$
            BEGIN
                IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cs_app') THEN
                    REVOKE UPDATE, DELETE ON TABLE escalation_forecasts FROM cs_app;
                    REVOKE UPDATE, DELETE ON TABLE escalation_forecast_features FROM cs_app;
                    REVOKE UPDATE, DELETE ON TABLE escalation_forecast_explanations FROM cs_app;
                END IF;
            END $$;
            """
        )


def downgrade() -> None:
    op.drop_table("escalation_model_evaluations")
    op.drop_table("escalation_forecast_explanations")
    op.drop_table("escalation_forecast_features")
    op.drop_table("escalation_forecasts")
