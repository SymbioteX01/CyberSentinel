"""Add D3.5 temporal window identity, metrics, and ground-truth escalation annotations.

Revision ID: 0009_temporal_intelligence_d35
Revises: 0008_episode_correlation_d3
Create Date: 2026-12-27
"""

from __future__ import annotations

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision = "0009_temporal_intelligence_d35"
down_revision = "0008_episode_correlation_d3"
branch_labels = None
depends_on = None


def _ip_type() -> sa.TypeEngine:
    return sa.String(length=64).with_variant(postgresql.INET(), "postgresql")


def _json_type() -> sa.TypeEngine:
    return sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def upgrade() -> None:
    bind = op.get_bind()

    with op.batch_alter_table("entity_window_states") as batch_op:
        batch_op.add_column(sa.Column("owner_id", sa.Uuid(), nullable=True))
        batch_op.add_column(
            sa.Column(
                "entity_scope",
                sa.String(length=16),
                nullable=False,
                server_default="src_host",
            )
        )
        batch_op.add_column(
            sa.Column("entity_key", sa.String(length=64), nullable=False, server_default="")
        )
        batch_op.add_column(
            sa.Column(
                "temporal_schema_version",
                sa.String(length=32),
                nullable=False,
                server_default="temporal_v1",
            )
        )
        batch_op.add_column(
            sa.Column("distinct_event_count", sa.Integer(), nullable=False, server_default="0")
        )
        batch_op.add_column(
            sa.Column("detection_count", sa.Integer(), nullable=False, server_default="0")
        )
        batch_op.add_column(
            sa.Column("first_event_at_utc", sa.DateTime(timezone=True), nullable=True)
        )
        batch_op.add_column(
            sa.Column("last_event_at_utc", sa.DateTime(timezone=True), nullable=True)
        )
        batch_op.create_foreign_key(
            "fk_entity_window_states_owner_id_users",
            "users",
            ["owner_id"],
            ["id"],
            ondelete="RESTRICT",
        )
        batch_op.create_index("ix_entity_window_states_owner_id", ["owner_id"])
        batch_op.create_index("ix_entity_window_states_entity_key", ["entity_key"])
        batch_op.create_unique_constraint(
            "uq_entity_window_bucket",
            ["ingestion_id", "entity_key", "window_seconds", "window_start_utc"],
        )
        if bind.dialect.name == "postgresql":
            batch_op.create_check_constraint(
                "ck_entity_window_scope",
                "entity_scope IN ('src_host', 'dst_host', 'host_pair')",
            )

    op.create_table(
        "escalation_annotations",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "owner_id",
            sa.Uuid(),
            sa.ForeignKey("users.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column(
            "episode_id",
            sa.Uuid(),
            sa.ForeignKey("episodes.id", ondelete="CASCADE"),
            nullable=True,
        ),
        sa.Column(
            "incident_id",
            sa.Uuid(),
            sa.ForeignKey("incidents.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("entity_ip", _ip_type(), nullable=False),
        sa.Column("label", sa.String(length=40), nullable=False),
        sa.Column("event_time_utc", sa.DateTime(timezone=True), nullable=False),
        sa.Column("observation_cutoff_utc", sa.DateTime(timezone=True), nullable=False),
        sa.Column("outcome_horizon_minutes", sa.Integer(), nullable=False),
        sa.Column(
            "supporting_evidence_json", _json_type(), nullable=False, server_default="{}"
        ),
        sa.Column("rationale", sa.Text(), nullable=False),
        sa.Column(
            "adjudicated_by",
            sa.Uuid(),
            sa.ForeignKey("users.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("revision_number", sa.Integer(), nullable=False, server_default="1"),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.CheckConstraint(
            "label IN ('observed_escalation', 'no_observed_escalation', 'unknown_insufficient_evidence')",
            name="ck_escalation_annotation_label",
        ),
        sa.CheckConstraint(
            "outcome_horizon_minutes IN (15, 30, 60)",
            name="ck_escalation_annotation_horizon",
        ),
    )
    op.create_index("ix_escalation_annotations_owner_id", "escalation_annotations", ["owner_id"])
    op.create_index("ix_escalation_annotations_episode_id", "escalation_annotations", ["episode_id"])
    op.create_index("ix_escalation_annotations_entity_ip", "escalation_annotations", ["entity_ip"])
    op.create_index("ix_escalation_annotations_label", "escalation_annotations", ["label"])

    op.create_table(
        "escalation_annotation_revisions",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "annotation_id",
            sa.Uuid(),
            sa.ForeignKey("escalation_annotations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("revision_number", sa.Integer(), nullable=False),
        sa.Column("previous_label", sa.String(length=40), nullable=True),
        sa.Column("new_label", sa.String(length=40), nullable=False),
        sa.Column("rationale", sa.Text(), nullable=False),
        sa.Column(
            "supporting_evidence_json", _json_type(), nullable=False, server_default="{}"
        ),
        sa.Column(
            "adjudicated_by",
            sa.Uuid(),
            sa.ForeignKey("users.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.UniqueConstraint(
            "annotation_id", "revision_number", name="uq_escalation_annotation_revision"
        ),
    )
    op.create_index(
        "ix_escalation_annotation_revisions_annotation_id",
        "escalation_annotation_revisions",
        ["annotation_id"],
    )

    if bind.dialect.name == "postgresql":
        op.execute("REVOKE UPDATE, DELETE ON TABLE audit_logs FROM cs_app")
        op.execute("REVOKE UPDATE, DELETE ON TABLE incident_notes FROM cs_app")
        op.execute("REVOKE UPDATE, DELETE ON TABLE escalation_annotation_revisions FROM cs_app")


def downgrade() -> None:
    bind = op.get_bind()

    op.drop_index(
        "ix_escalation_annotation_revisions_annotation_id",
        table_name="escalation_annotation_revisions",
    )
    op.drop_table("escalation_annotation_revisions")

    op.drop_index("ix_escalation_annotations_label", table_name="escalation_annotations")
    op.drop_index("ix_escalation_annotations_entity_ip", table_name="escalation_annotations")
    op.drop_index("ix_escalation_annotations_episode_id", table_name="escalation_annotations")
    op.drop_index("ix_escalation_annotations_owner_id", table_name="escalation_annotations")
    op.drop_table("escalation_annotations")

    with op.batch_alter_table("entity_window_states") as batch_op:
        if bind.dialect.name == "postgresql":
            batch_op.drop_constraint("ck_entity_window_scope", type_="check")
        batch_op.drop_constraint("uq_entity_window_bucket", type_="unique")
        batch_op.drop_index("ix_entity_window_states_entity_key")
        batch_op.drop_index("ix_entity_window_states_owner_id")
        batch_op.drop_constraint("fk_entity_window_states_owner_id_users", type_="foreignkey")
        batch_op.drop_column("last_event_at_utc")
        batch_op.drop_column("first_event_at_utc")
        batch_op.drop_column("detection_count")
        batch_op.drop_column("distinct_event_count")
        batch_op.drop_column("temporal_schema_version")
        batch_op.drop_column("entity_key")
        batch_op.drop_column("entity_scope")
        batch_op.drop_column("owner_id")
