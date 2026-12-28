"""Add D4.3 predictive monitoring & governance tables (#30-#31).

Revision ID: 0012_predictive_monitoring_d43
Revises: 0011_predictive_escalation_d41
Create Date: 2026-12-28
"""

from __future__ import annotations

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision = "0012_predictive_monitoring_d43"
down_revision = "0011_predictive_escalation_d41"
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
        "model_monitoring_runs",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column("owner_id", sa.Uuid(), sa.ForeignKey("users.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("model_id", sa.Uuid(), sa.ForeignKey("ml_models.id", ondelete="SET NULL"), nullable=True),
        sa.Column("feature_schema_version", sa.String(length=32), nullable=False, server_default="escalation_v1"),
        sa.Column("overall_status", sa.String(length=32), nullable=False),
        sa.Column("calibration_status", sa.String(length=32), nullable=False),
        sa.Column("drift_status", sa.String(length=32), nullable=False),
        sa.Column("coverage_status", sa.String(length=32), nullable=False),
        sa.Column("performance_status", sa.String(length=32), nullable=False),
        sa.Column("calibration_json", json_col, nullable=False, server_default=sa.text("'{}'")),
        sa.Column("drift_json", json_col, nullable=False, server_default=sa.text("'{}'")),
        sa.Column("coverage_json", json_col, nullable=False, server_default=sa.text("'{}'")),
        sa.Column("performance_json", json_col, nullable=False, server_default=sa.text("'{}'")),
        sa.Column("provenance_json", json_col, nullable=False, server_default=sa.text("'{}'")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.CheckConstraint(
            "overall_status IN ('HEALTHY', 'WARNING', 'DEGRADED', 'CRITICAL', "
            "'INSUFFICIENT_EVIDENCE', 'MONITORING_UNAVAILABLE')",
            name="ck_model_monitoring_overall_status",
        ),
    )
    op.create_index("ix_model_monitoring_runs_owner_id", "model_monitoring_runs", ["owner_id"])
    op.create_index("ix_model_monitoring_runs_overall_status", "model_monitoring_runs", ["overall_status"])
    op.create_index("ix_model_monitoring_runs_created_at", "model_monitoring_runs", ["created_at"])

    op.create_table(
        "model_governance_events",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column("model_id", sa.Uuid(), sa.ForeignKey("ml_models.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("previous_active_model_id", sa.Uuid(), sa.ForeignKey("ml_models.id", ondelete="SET NULL"), nullable=True),
        sa.Column("action", sa.String(length=32), nullable=False),
        sa.Column("actor_user_id", sa.Uuid(), sa.ForeignKey("users.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("evaluation_ref_json", json_col, nullable=False, server_default=sa.text("'{}'")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.CheckConstraint(
            "action IN ('approved', 'rolled_back', 'revoked', 'activated', 'comparison_recorded')",
            name="ck_model_governance_action",
        ),
    )
    op.create_index("ix_model_governance_events_model_id", "model_governance_events", ["model_id"])
    op.create_index("ix_model_governance_events_created_at", "model_governance_events", ["created_at"])

    if op.get_bind().dialect.name == "postgresql":
        op.execute(
            """
            DO $$
            BEGIN
                IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cs_app') THEN
                    REVOKE UPDATE, DELETE ON TABLE model_monitoring_runs FROM cs_app;
                    REVOKE UPDATE, DELETE ON TABLE model_governance_events FROM cs_app;
                END IF;
            END $$;
            """
        )


def downgrade() -> None:
    op.drop_table("model_governance_events")
    op.drop_table("model_monitoring_runs")
