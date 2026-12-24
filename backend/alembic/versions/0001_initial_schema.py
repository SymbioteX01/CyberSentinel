"""Initial CyberSentinel Edge v2.0 schema (21 normalized tables, no partitioning).

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-12-22
"""

from __future__ import annotations

from alembic import op

import app.models  # noqa: F401
from app.core.db import Base

revision = "0001_initial_schema"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    Base.metadata.create_all(bind=bind)

    # Enforce append-only immutability on PostgreSQL for cs_app role
    if bind.dialect.name == "postgresql":
        op.execute("REVOKE UPDATE, DELETE ON TABLE audit_logs FROM cs_app")
        op.execute("REVOKE UPDATE, DELETE ON TABLE incident_notes FROM cs_app")


def downgrade() -> None:
    bind = op.get_bind()
    Base.metadata.drop_all(bind=bind)
