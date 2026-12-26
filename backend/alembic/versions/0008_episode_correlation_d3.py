"""Add D3 episode correlation lifecycle, ownership, deduplication, and provenance columns.

Revision ID: 0008_episode_correlation_d3
Revises: 0007_xai_explanations_d2
Create Date: 2026-12-26
"""

from __future__ import annotations

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision = "0008_episode_correlation_d3"
down_revision = "0007_xai_explanations_d2"
branch_labels = None
depends_on = None


def _json_type() -> sa.TypeEngine:
    return sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def _ip_type() -> sa.TypeEngine:
    return sa.String(length=64).with_variant(postgresql.INET(), "postgresql")


def upgrade() -> None:
    bind = op.get_bind()

    with op.batch_alter_table("episodes") as batch_op:
        batch_op.add_column(sa.Column("owner_id", sa.Uuid(), nullable=True))
        batch_op.add_column(
            sa.Column(
                "correlation_key",
                sa.String(length=128),
                nullable=False,
                server_default="",
            )
        )
        batch_op.add_column(sa.Column("dst_ip", _ip_type(), nullable=True))
        batch_op.add_column(sa.Column("dst_port", sa.Integer(), nullable=True))
        batch_op.add_column(
            sa.Column(
                "protocol",
                sa.String(length=16),
                nullable=False,
                server_default="unknown",
            )
        )
        batch_op.add_column(
            sa.Column(
                "status",
                sa.String(length=24),
                nullable=False,
                server_default="open",
            )
        )
        batch_op.add_column(
            sa.Column(
                "severity",
                sa.String(length=16),
                nullable=False,
                server_default="low",
            )
        )
        batch_op.add_column(
            sa.Column(
                "correlation_strength",
                sa.Float(),
                nullable=False,
                server_default="0.0",
            )
        )
        batch_op.add_column(
            sa.Column(
                "detection_count",
                sa.Integer(),
                nullable=False,
                server_default="1",
            )
        )
        batch_op.add_column(
            sa.Column(
                "duplicate_event_count",
                sa.Integer(),
                nullable=False,
                server_default="0",
            )
        )
        batch_op.add_column(
            sa.Column(
                "reopen_count",
                sa.Integer(),
                nullable=False,
                server_default="0",
            )
        )
        batch_op.add_column(sa.Column("incident_id", sa.Uuid(), nullable=True))
        batch_op.add_column(
            sa.Column(
                "correlation_summary_json",
                _json_type(),
                nullable=False,
                server_default="{}",
            )
        )
        batch_op.add_column(
            sa.Column(
                "timeline_json",
                _json_type(),
                nullable=False,
                server_default="[]",
            )
        )
        batch_op.add_column(
            sa.Column(
                "updated_at",
                sa.DateTime(timezone=True),
                nullable=False,
                server_default=sa.func.now(),
            )
        )
        batch_op.add_column(sa.Column("closed_at", sa.DateTime(timezone=True), nullable=True))

        batch_op.create_foreign_key(
            "fk_episodes_owner_id_users",
            "users",
            ["owner_id"],
            ["id"],
            ondelete="RESTRICT",
        )
        batch_op.create_foreign_key(
            "fk_episodes_incident_id_incidents",
            "incidents",
            ["incident_id"],
            ["id"],
            ondelete="SET NULL",
        )
        batch_op.create_index("ix_episodes_owner_id", ["owner_id"])
        batch_op.create_index("ix_episodes_correlation_key", ["correlation_key"])
        batch_op.create_index("ix_episodes_status", ["status"])
        batch_op.create_index("ix_episodes_incident_id", ["incident_id"])
        batch_op.create_index(
            "ix_episodes_key_status_window",
            ["correlation_key", "status", "window_end_utc"],
        )
        if bind.dialect.name == "postgresql":
            batch_op.create_check_constraint(
                "ck_episodes_status",
                "status IN ('open', 'active', 'quiescent', 'closed')",
            )
            batch_op.create_check_constraint(
                "ck_episodes_severity",
                "severity IN ('critical', 'high', 'medium', 'low', 'info')",
            )

    with op.batch_alter_table("episode_detections") as batch_op:
        batch_op.add_column(
            sa.Column(
                "correlation_reason",
                sa.String(length=256),
                nullable=False,
                server_default="",
            )
        )
        batch_op.add_column(
            sa.Column(
                "matched_criteria_json",
                _json_type(),
                nullable=False,
                server_default="{}",
            )
        )
        batch_op.add_column(
            sa.Column(
                "is_duplicate_event",
                sa.Boolean(),
                nullable=False,
                server_default=sa.false(),
            )
        )
        batch_op.add_column(
            sa.Column(
                "linked_at",
                sa.DateTime(timezone=True),
                nullable=False,
                server_default=sa.func.now(),
            )
        )
        batch_op.create_unique_constraint(
            "uq_episode_detections_detection_id",
            ["detection_id"],
        )


def downgrade() -> None:
    bind = op.get_bind()

    with op.batch_alter_table("episode_detections") as batch_op:
        batch_op.drop_constraint("uq_episode_detections_detection_id", type_="unique")
        batch_op.drop_column("linked_at")
        batch_op.drop_column("is_duplicate_event")
        batch_op.drop_column("matched_criteria_json")
        batch_op.drop_column("correlation_reason")

    with op.batch_alter_table("episodes") as batch_op:
        if bind.dialect.name == "postgresql":
            batch_op.drop_constraint("ck_episodes_severity", type_="check")
            batch_op.drop_constraint("ck_episodes_status", type_="check")
        batch_op.drop_index("ix_episodes_key_status_window")
        batch_op.drop_index("ix_episodes_incident_id")
        batch_op.drop_index("ix_episodes_status")
        batch_op.drop_index("ix_episodes_correlation_key")
        batch_op.drop_index("ix_episodes_owner_id")
        batch_op.drop_constraint("fk_episodes_incident_id_incidents", type_="foreignkey")
        batch_op.drop_constraint("fk_episodes_owner_id_users", type_="foreignkey")
        batch_op.drop_column("closed_at")
        batch_op.drop_column("updated_at")
        batch_op.drop_column("timeline_json")
        batch_op.drop_column("correlation_summary_json")
        batch_op.drop_column("incident_id")
        batch_op.drop_column("reopen_count")
        batch_op.drop_column("duplicate_event_count")
        batch_op.drop_column("detection_count")
        batch_op.drop_column("correlation_strength")
        batch_op.drop_column("severity")
        batch_op.drop_column("status")
        batch_op.drop_column("protocol")
        batch_op.drop_column("dst_port")
        batch_op.drop_column("dst_ip")
        batch_op.drop_column("correlation_key")
        batch_op.drop_column("owner_id")
