"""Dependency-aware readiness checks for CyberSentinel Edge.

Security invariants:
- Never expose secrets, credentials, DSNs, stack traces, or absolute filesystem paths.
- Never make outbound network requests.
- Optional components (ML models, threat-intel catalog, disabled sandbox) must not
  mark the core API unready.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.db import check_db_ready
from app.models.entities import ThreatIntelPackage


def _check_storage(data_dir: str) -> dict[str, Any]:
    root = Path(data_dir)
    if not root.exists():
        return {"status": "unavailable", "required": True, "detail": "data_dir_missing"}
    if not root.is_dir():
        return {"status": "unavailable", "required": True, "detail": "data_dir_not_directory"}
    return {"status": "ok", "required": True}


def _check_sandbox(settings: Settings) -> dict[str, Any]:
    if settings.cs_sandbox_mode == "disabled":
        return {"status": "disabled", "required": False, "mode": "disabled"}
    spool_in = Path(settings.cs_data_dir) / "spool" / "in"
    spool_out = Path(settings.cs_data_dir) / "spool" / "out"
    ready = spool_in.is_dir() and spool_out.is_dir()
    return {
        "status": "ok" if ready else "unavailable",
        "required": False,
        "mode": "spool",
    }


def _check_models(models_dir: str) -> dict[str, Any]:
    root = Path(models_dir)
    if not root.is_dir():
        return {"status": "empty", "required": False, "artifact_count": 0}
    count = sum(1 for p in root.glob("*.json") if p.is_file())
    return {
        "status": "ok" if count > 0 else "empty",
        "required": False,
        "artifact_count": count,
    }


def _check_threat_intel(db: Session, db_ok: bool) -> dict[str, Any]:
    if not db_ok:
        return {"status": "unknown", "required": False, "package_count": 0}
    try:
        count = int(db.execute(select(func.count(ThreatIntelPackage.id))).scalar_one())
    except SQLAlchemyError:
        return {"status": "unavailable", "required": False, "package_count": 0}
    return {
        "status": "ok" if count > 0 else "empty",
        "required": False,
        "package_count": count,
    }


def evaluate_readiness(db: Session, settings: Settings) -> tuple[bool, dict[str, Any]]:
    """Return (is_ready, payload) for GET /api/v1/health/ready."""
    db_ok = check_db_ready(db)
    checks: dict[str, dict[str, Any]] = {
        "database": {"status": "ok" if db_ok else "unavailable", "required": True},
        "storage": _check_storage(settings.cs_data_dir),
        "sandbox": _check_sandbox(settings),
        "models": _check_models(settings.cs_models_dir),
        "threat_intel": _check_threat_intel(db, db_ok),
    }
    required_ok = all(c["status"] == "ok" for c in checks.values() if c.get("required"))
    payload: dict[str, Any] = {
        "status": "ready" if required_ok else "not_ready",
        "version": "2.0.0-alpha",
        "profile": settings.cs_profile,
        "offline_mode": settings.cs_offline_mode,
        "checks": checks,
    }
    return required_ok, payload
