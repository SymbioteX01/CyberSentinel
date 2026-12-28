"""Add threat_intel_packages table (#32) for Milestone F offline threat intelligence.

Revision ID: 0013_threat_intel_packages_f
Revises: 0012_predictive_monitoring_d43
Create Date: 2026-12-28
"""

from __future__ import annotations

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision = "0013_threat_intel_packages_f"
down_revision = "0012_predictive_monitoring_d43"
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
        "threat_intel_packages",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column("package_id", sa.String(length=128), nullable=False),
        sa.Column("schema_version", sa.String(length=64), nullable=False),
        sa.Column("source_name", sa.String(length=128), nullable=False),
        sa.Column("source_url", sa.String(length=512), nullable=False),
        sa.Column("source_release", sa.String(length=64), nullable=False),
        sa.Column("acquired_at_utc", sa.DateTime(timezone=True), nullable=False),
        sa.Column("content_sha256", sa.String(length=64), nullable=False),
        sa.Column("importer_version", sa.String(length=32), nullable=False),
        sa.Column("object_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("status", sa.String(length=24), nullable=False, server_default="INSTALLED"),
        sa.Column(
            "integrity_status",
            sa.String(length=32),
            nullable=False,
            server_default="VERIFIED_SHA256_ONLY",
        ),
        sa.Column("imported_by", sa.Uuid(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("metadata_json", json_col, nullable=False, server_default=sa.text("'{}'")),
        sa.Column("imported_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint("package_id", name="uq_threat_intel_packages_package_id"),
    )
    op.create_index("ix_threat_intel_packages_imported_at", "threat_intel_packages", ["imported_at"])


def downgrade() -> None:
    op.drop_table("threat_intel_packages")
