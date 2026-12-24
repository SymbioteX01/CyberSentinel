"""Enforce database-level uniqueness on ingestion_jobs.file_sha256.

Revision ID: 0002_unique_ingestion_sha256
Revises: 0001_initial_schema
Create Date: 2026-12-25
"""

from __future__ import annotations

from alembic import op

revision = "0002_unique_ingestion_sha256"
down_revision = "0001_initial_schema"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.create_unique_constraint(
            "uq_ingestion_jobs_file_sha256", "ingestion_jobs", ["file_sha256"]
        )
    else:
        with op.batch_alter_table("ingestion_jobs") as batch_op:
            batch_op.create_unique_constraint(
                "uq_ingestion_jobs_file_sha256", ["file_sha256"]
            )


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.drop_constraint(
            "uq_ingestion_jobs_file_sha256", "ingestion_jobs", type_="unique"
        )
    else:
        with op.batch_alter_table("ingestion_jobs") as batch_op:
            batch_op.drop_constraint("uq_ingestion_jobs_file_sha256", type_="unique")
