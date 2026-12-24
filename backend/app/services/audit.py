"""Advisory-locked hash-chained security audit logger.

Low-volume security, authentication, RBAC-denial, and human-approval events ONLY.
High-volume network ingestion events must NOT write to `audit_logs`.
"""

from __future__ import annotations

import hashlib
import json
import threading
import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import desc, select, text
from sqlalchemy.orm import Session

from app.models.entities import AuditLog

GENESIS_HASH = "0" * 64
# Fixed 64-bit advisory lock key scoped to CyberSentinel audit_logs serialization
_PG_AUDIT_LOCK_KEY = 424242001
_SQLITE_AUDIT_LOCK = threading.Lock()


def _compute_entry_hash(
    *,
    prev_hash: str,
    actor_user_id: uuid.UUID | None,
    action: str,
    resource_type: str,
    resource_id: str | None,
    outcome: str,
    details_json: dict[str, Any],
    created_at_iso: str,
) -> str:
    canonical_details = json.dumps(details_json, sort_keys=True, separators=(",", ":"))
    material = "|".join(
        [
            prev_hash,
            str(actor_user_id) if actor_user_id else "",
            action,
            resource_type,
            resource_id or "",
            outcome,
            canonical_details,
            created_at_iso,
        ]
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _normalize_iso(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt.isoformat(timespec="microseconds")


def write_audit_event(
    db: Session,
    *,
    actor_user_id: uuid.UUID | None,
    action: str,
    resource_type: str,
    resource_id: str | None = None,
    outcome: str = "success",
    details_json: dict[str, Any] | None = None,
    commit: bool = True,
) -> AuditLog:
    """Append a tamper-evident hash-chained entry safely across concurrent writers."""
    details = details_json or {}
    dialect_name = db.get_bind().dialect.name

    def _insert() -> AuditLog:
        if dialect_name == "postgresql":
            db.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": _PG_AUDIT_LOCK_KEY})

        last_entry = db.execute(select(AuditLog).order_by(desc(AuditLog.id)).limit(1)).scalar_one_or_none()
        prev_hash = last_entry.entry_hash if last_entry is not None else GENESIS_HASH
        now = datetime.now(timezone.utc)
        entry_hash = _compute_entry_hash(
            prev_hash=prev_hash,
            actor_user_id=actor_user_id,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            outcome=outcome,
            details_json=details,
            created_at_iso=_normalize_iso(now),
        )
        row = AuditLog(
            actor_user_id=actor_user_id,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            outcome=outcome,
            details_json=details,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
            created_at=now,
        )
        db.add(row)
        if commit:
            db.commit()
            db.refresh(row)
        else:
            db.flush()
        return row

    if dialect_name == "sqlite":
        with _SQLITE_AUDIT_LOCK:
            return _insert()
    return _insert()


def verify_audit_chain(db: Session) -> tuple[bool, int, int | None]:
    """Verify full hash-chain integrity. Returns (is_valid, total_rows, first_broken_id)."""
    rows = db.execute(select(AuditLog).order_by(AuditLog.id.asc())).scalars().all()
    expected_prev = GENESIS_HASH
    for row in rows:
        if row.prev_hash != expected_prev:
            return False, len(rows), row.id
        recomputed = _compute_entry_hash(
            prev_hash=row.prev_hash,
            actor_user_id=row.actor_user_id,
            action=row.action,
            resource_type=row.resource_type,
            resource_id=row.resource_id,
            outcome=row.outcome,
            details_json=row.details_json,
            created_at_iso=_normalize_iso(row.created_at),
        )
        if row.entry_hash != recomputed:
            return False, len(rows), row.id
        expected_prev = row.entry_hash
    return True, len(rows), None
