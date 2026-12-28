"""Focused local unit & failure-path tests for G6.1 backup/restore verifier."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

_ROOT = Path(__file__).resolve().parents[2]
if str(_ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(_ROOT / "scripts"))

from ci_verify_backup_restore import (
    BackupRestoreVerificationError,
    detect_tampered_audit_row,
    seed_verification_data,
    verify_backup_file,
    verify_restored_state,
)

from app.core.db import Base
from app.services.job_queue import reconcile_job_artifact


def _sqlite_session(tmp_path: Path):
    engine = create_engine(
        f"sqlite:///{tmp_path / 'g6_br.db'}", connect_args={"check_same_thread": False}
    )
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine)()


def test_verify_backup_file_rejects_missing_and_empty(tmp_path: Path) -> None:
    with pytest.raises(BackupRestoreVerificationError, match="does not exist"):
        verify_backup_file(tmp_path / "missing.dump")

    empty = tmp_path / "empty.dump"
    empty.write_bytes(b"")
    with pytest.raises(BackupRestoreVerificationError, match="empty"):
        verify_backup_file(empty)

    valid = tmp_path / "valid.dump"
    valid.write_bytes(b"PGDMP-SYNTHETIC")
    meta = verify_backup_file(valid)
    assert meta["size_bytes"] == len(b"PGDMP-SYNTHETIC")
    assert len(str(meta["sha256"])) == 64


def test_seed_verify_and_negative_paths(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    session = _sqlite_session(tmp_path)
    try:
        seeded = seed_verification_data(session, data_dir)
        state = verify_restored_state(
            session,
            data_dir,
            expected_job_id=seeded["job_id"],  # type: ignore[arg-type]
            expected_audit_count=3,
        )
        assert state["audit_chain_valid"] is True
        assert state["artifact_reconciliation"] == "VERIFIED"

        # Missing external artifact check
        empty_dir = tmp_path / "no_files"
        empty_dir.mkdir()
        assert (
            reconcile_job_artifact(
                session, job_id=seeded["job_id"], data_dir=empty_dir  # type: ignore[arg-type]
            )["status"]
            == "MISSING_ARTIFACT"
        )

        # Corrupted artifact SHA-256 mismatch check
        corrupt_dir = tmp_path / "corrupt"
        (corrupt_dir / "parquet").mkdir(parents=True)
        (corrupt_dir / str(seeded["parquet_uri"])).write_bytes(b"BAD")
        assert (
            reconcile_job_artifact(
                session, job_id=seeded["job_id"], data_dir=corrupt_dir  # type: ignore[arg-type]
            )["status"]
            == "SHA256_MISMATCH"
        )

        # Wrong expected audit count must fail closed
        with pytest.raises(BackupRestoreVerificationError, match="Audit chain verification failed"):
            verify_restored_state(
                session,
                data_dir,
                expected_job_id=seeded["job_id"],  # type: ignore[arg-type]
                expected_audit_count=99,
            )

        # Deliberate audit tampering must be detected
        assert detect_tampered_audit_row(session) is True
    finally:
        session.close()
