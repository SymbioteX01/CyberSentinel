"""Add durable temporal_event_receipts table replacing the 2,000-hash JSON cap (D3.5).

Revision ID: 0010_temporal_event_receipts_d35
Revises: 0009_temporal_intelligence_d35
Create Date: 2026-12-28
"""

from __future__ import annotations

import sqlalchemy as sa

from alembic import op

revision = "0010_temporal_event_receipts_d35"
down_revision = "0009_temporal_intelligence_d35"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()

    op.create_table(
        "temporal_event_receipts",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "owner_id",
            sa.Uuid(),
            sa.ForeignKey("users.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column(
            "ingestion_id",
            sa.Uuid(),
            sa.ForeignKey("ingestion_jobs.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("entity_key", sa.String(length=64), nullable=False),
        sa.Column("window_seconds", sa.Integer(), nullable=False),
        sa.Column("window_start_utc", sa.DateTime(timezone=True), nullable=False),
        sa.Column("event_hash", sa.String(length=64), nullable=False),
        sa.Column(
            "received_at_utc",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.UniqueConstraint(
            "owner_id",
            "ingestion_id",
            "entity_key",
            "window_seconds",
            "window_start_utc",
            "event_hash",
            name="uq_temporal_event_receipt",
        ),
        sa.CheckConstraint(
            "window_seconds IN (60, 300, 900, 3600)",
            name="ck_temporal_event_receipt_window_seconds",
        ),
    )
    op.create_index("ix_temporal_event_receipts_owner_id", "temporal_event_receipts", ["owner_id"])
    op.create_index(
        "ix_temporal_event_receipts_ingestion_id", "temporal_event_receipts", ["ingestion_id"]
    )
    op.create_index(
        "ix_temporal_event_receipts_entity_key", "temporal_event_receipts", ["entity_key"]
    )

    if bind.dialect.name == "postgresql":
        op.execute("REVOKE UPDATE, DELETE ON TABLE temporal_event_receipts FROM cs_app")


def downgrade() -> None:
    op.drop_index("ix_temporal_event_receipts_entity_key", table_name="temporal_event_receipts")
    op.drop_index("ix_temporal_event_receipts_ingestion_id", table_name="temporal_event_receipts")
    op.drop_index("ix_temporal_event_receipts_owner_id", table_name="temporal_event_receipts")
    op.drop_table("temporal_event_receipts")
