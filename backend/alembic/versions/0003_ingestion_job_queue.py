"""Add PostgreSQL job-queue lease, retry, and Parquet provenance columns to ingestion_jobs.

Revision ID: 0003_ingestion_job_queue
Revises: 0002_unique_ingestion_sha256
Create Date: 2026-12-25
"""

from __future__ import annotations

import sqlalchemy as sa

from alembic import op

revision = "0003_ingestion_job_queue"
down_revision = "0002_unique_ingestion_sha256"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    with op.batch_alter_table("ingestion_jobs") as batch_op:
        batch_op.add_column(sa.Column("parquet_sha256", sa.String(length=64), nullable=True))
        batch_op.add_column(sa.Column("feature_profile", sa.String(length=32), nullable=True))
        batch_op.add_column(sa.Column("worker_id", sa.String(length=128), nullable=True))
        batch_op.add_column(
            sa.Column("lease_expires_at", sa.DateTime(timezone=True), nullable=True)
        )
        batch_op.add_column(
            sa.Column("attempt_count", sa.Integer(), nullable=False, server_default="0")
        )
        batch_op.add_column(
            sa.Column("max_attempts", sa.Integer(), nullable=False, server_default="3")
        )
        batch_op.add_column(
            sa.Column("next_attempt_at", sa.DateTime(timezone=True), nullable=True)
        )
        batch_op.add_column(sa.Column("last_error", sa.Text(), nullable=True))
        batch_op.create_index("ix_ingestion_jobs_worker_id", ["worker_id"])
        batch_op.create_index("ix_ingestion_jobs_lease_expires_at", ["lease_expires_at"])
        batch_op.create_index("ix_ingestion_jobs_next_attempt_at", ["next_attempt_at"])
        if bind.dialect.name == "postgresql":
            batch_op.create_check_constraint(
                "ck_ingestion_jobs_status",
                "status IN ('QUARANTINED', 'QUEUED', 'VALIDATING', 'PROCESSING', "
                "'COMPLETED', 'REJECTED', 'FAILED')",
            )


def downgrade() -> None:
    bind = op.get_bind()
    with op.batch_alter_table("ingestion_jobs") as batch_op:
        if bind.dialect.name == "postgresql":
            batch_op.drop_constraint("ck_ingestion_jobs_status", type_="check")
        batch_op.drop_index("ix_ingestion_jobs_next_attempt_at")
        batch_op.drop_index("ix_ingestion_jobs_lease_expires_at")
        batch_op.drop_index("ix_ingestion_jobs_worker_id")
        batch_op.drop_column("last_error")
        batch_op.drop_column("next_attempt_at")
        batch_op.drop_column("max_attempts")
        batch_op.drop_column("attempt_count")
        batch_op.drop_column("lease_expires_at")
        batch_op.drop_column("worker_id")
        batch_op.drop_column("feature_profile")
        batch_op.drop_column("parquet_sha256")
