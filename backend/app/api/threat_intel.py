"""Authenticated offline threat intelligence APIs (`/api/v1/threat-intel`)."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.api.deps import require_admin_or_analyst, require_any_role, require_roles
from app.core.db import get_db
from app.models.entities import (
    Detection,
    FlaggedEvent,
    IngestionJob,
    ThreatIntelEntry,
    ThreatIntelMatch,
    ThreatIntelPackage,
    User,
)
from app.services.threat_intel import (
    ThreatIntelError,
    enrich_detection_with_intel,
    get_detection_enrichment_readonly,
    import_threat_intel_package,
    validate_threat_intel_package,
)

router = APIRouter(prefix="/api/v1/threat-intel", tags=["threat-intel"])
require_admin = require_roles("admin")


def _serialize_package(p: ThreatIntelPackage) -> dict:
    return {
        "id": str(p.id),
        "package_id": p.package_id,
        "schema_version": p.schema_version,
        "source_name": p.source_name,
        "source_url": p.source_url,
        "source_release": p.source_release,
        "acquired_at_utc": p.acquired_at_utc.isoformat(),
        "content_sha256": p.content_sha256,
        "importer_version": p.importer_version,
        "object_count": p.object_count,
        "status": p.status,
        "integrity_status": p.integrity_status,
        "metadata": p.metadata_json,
        "imported_at": p.imported_at.isoformat(),
    }


def _serialize_entry(e: ThreatIntelEntry) -> dict:
    return {
        "id": str(e.id),
        "source_type": e.source_type,
        "external_id": e.external_id,
        "title": e.title,
        "description": e.description,
        "severity": e.severity,
        "metadata": e.metadata_json,
        "source_attribution": e.source_attribution,
        "bundle_timestamp": e.bundle_timestamp.isoformat(),
        "imported_at": e.imported_at.isoformat(),
    }


@router.get("/packages")
def list_packages(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    _user: User = Depends(require_any_role),
) -> dict:
    rows = (
        db.execute(
            select(ThreatIntelPackage)
            .order_by(desc(ThreatIntelPackage.imported_at))
            .offset(offset)
            .limit(limit)
        )
        .scalars()
        .all()
    )
    return {"items": [_serialize_package(p) for p in rows], "limit": limit, "offset": offset}


@router.get("/packages/{package_id}")
def get_package(
    package_id: str,
    db: Session = Depends(get_db),
    _user: User = Depends(require_any_role),
) -> dict:
    pkg = db.execute(
        select(ThreatIntelPackage).where(ThreatIntelPackage.package_id == package_id)
    ).scalar_one_or_none()
    if pkg is None:
        raise HTTPException(status_code=404, detail="Threat intelligence package not found")
    return _serialize_package(pkg)


@router.post("/packages/validate")
def validate_package(
    body: dict,
    _admin: User = Depends(require_admin),
) -> dict:
    try:
        v = validate_threat_intel_package(body)
    except ThreatIntelError as exc:
        raise HTTPException(status_code=exc.http_status, detail=f"{exc.code}: {exc.message}") from exc
    return {
        "status": "VALIDATED",
        "package_id": v.package_id,
        "source_name": v.source_name,
        "source_release": v.source_release,
        "content_sha256": v.content_sha256,
        "object_count": v.object_count,
        "revoked_count": v.revoked_count,
        "deprecated_count": v.deprecated_count,
        "integrity_note": "SHA-256 verifies integrity only; publisher signatures are not yet implemented.",
    }


@router.post("/packages/import", status_code=status.HTTP_201_CREATED)
def import_package(
    body: dict,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict:
    try:
        pkg, inserted, updated, replay = import_threat_intel_package(
            db, payload=body, actor_user_id=admin.id
        )
    except ThreatIntelError as exc:
        raise HTTPException(status_code=exc.http_status, detail=f"{exc.code}: {exc.message}") from exc
    out = _serialize_package(pkg)
    out.update({"inserted": inserted, "updated": updated, "idempotent_replay": replay})
    return out


@router.get("/indicators")
def list_indicators(
    ioc_type: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    _user: User = Depends(require_any_role),
) -> dict:
    stmt = select(ThreatIntelEntry).where(ThreatIntelEntry.source_type == "local_ioc")
    if ioc_type:
        prefix = f"{ioc_type.strip().lower()}:"
        stmt = stmt.where(ThreatIntelEntry.external_id.startswith(prefix))
    rows = (
        db.execute(stmt.order_by(desc(ThreatIntelEntry.imported_at)).offset(offset).limit(limit))
        .scalars()
        .all()
    )
    return {"items": [_serialize_entry(e) for e in rows], "limit": limit, "offset": offset}


@router.get("/indicators/{indicator_id}")
def get_indicator(
    indicator_id: uuid.UUID,
    db: Session = Depends(get_db),
    _user: User = Depends(require_any_role),
) -> dict:
    e = db.get(ThreatIntelEntry, indicator_id)
    if e is None or e.source_type != "local_ioc":
        raise HTTPException(status_code=404, detail="Indicator not found")
    return _serialize_entry(e)


@router.get("/matches")
def list_matches(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    user: User = Depends(require_any_role),
) -> dict:
    stmt = (
        select(ThreatIntelMatch, Detection, FlaggedEvent, IngestionJob)
        .join(Detection, Detection.id == ThreatIntelMatch.detection_id)
        .join(FlaggedEvent, FlaggedEvent.id == Detection.event_id)
        .join(IngestionJob, IngestionJob.id == FlaggedEvent.ingestion_id)
    )
    if user.role == "analyst":
        stmt = stmt.where(IngestionJob.uploaded_by == user.id)
    rows = db.execute(
        stmt.order_by(desc(ThreatIntelMatch.matched_at)).offset(offset).limit(limit)
    ).all()
    return {
        "items": [
            {
                "id": str(m.id),
                "detection_id": str(m.detection_id),
                "intel_entry_id": str(m.intel_entry_id),
                "match_basis": m.match_basis,
                "corroboration_status": m.corroboration_status,
                "matched_at": m.matched_at.isoformat(),
            }
            for m, _d, _fe, _j in rows
        ],
        "limit": limit,
        "offset": offset,
    }


@router.get("/detections/{detection_id}/enrichment")
def get_detection_enrichment(
    detection_id: uuid.UUID,
    db: Session = Depends(get_db),
    user: User = Depends(require_any_role),
) -> dict:
    """Strictly read-only retrieval of persisted threat intelligence enrichments."""
    det = db.get(Detection, detection_id)
    if det is None:
        raise HTTPException(status_code=404, detail="Detection not found")
    fe = db.get(FlaggedEvent, det.event_id)
    job = db.get(IngestionJob, det.ingestion_id or (fe.ingestion_id if fe else None)) if (det.ingestion_id or fe) else None
    if user.role == "analyst" and (job is None or job.uploaded_by != user.id):
        raise HTTPException(status_code=403, detail="Access denied to another tenant's detection")
    return get_detection_enrichment_readonly(db, detection=det)


@router.post("/detections/{detection_id}/enrich")
def run_detection_enrichment(
    detection_id: uuid.UUID,
    db: Session = Depends(get_db),
    user: User = Depends(require_admin_or_analyst),
) -> dict:
    """Idempotently match detection evidence against installed offline IOCs (audited mutation)."""
    det = db.get(Detection, detection_id)
    if det is None:
        raise HTTPException(status_code=404, detail="Detection not found")
    fe = db.get(FlaggedEvent, det.event_id)
    job = db.get(IngestionJob, det.ingestion_id or (fe.ingestion_id if fe else None)) if (det.ingestion_id or fe) else None
    if user.role == "analyst" and (job is None or job.uploaded_by != user.id):
        raise HTTPException(status_code=403, detail="Access denied to another tenant's detection")
    return enrich_detection_with_intel(db, detection=det, flagged_event=fe, actor_user_id=user.id)


@router.get("/attack/techniques")
def list_attack_techniques(
    q: str | None = Query(default=None, max_length=64),
    include_revoked: bool = Query(default=False),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    _user: User = Depends(require_any_role),
) -> dict:
    stmt = select(ThreatIntelEntry).where(ThreatIntelEntry.source_type == "mitre_attack")
    rows = db.execute(stmt.order_by(ThreatIntelEntry.external_id)).scalars().all()
    if not include_revoked:
        rows = [r for r in rows if not (r.metadata_json or {}).get("revoked", False)]
    if q and q.strip():
        needle = q.strip().lower()
        rows = [
            r
            for r in rows
            if needle in r.external_id.lower() or needle in r.title.lower()
        ]
    sliced = rows[offset : offset + limit]
    return {"items": [_serialize_entry(r) for r in sliced], "total": len(rows), "limit": limit, "offset": offset}


@router.get("/attack/techniques/{technique_id}")
def get_attack_technique(
    technique_id: str,
    db: Session = Depends(get_db),
    _user: User = Depends(require_any_role),
) -> dict:
    tid = technique_id.strip().upper()
    row = db.execute(
        select(ThreatIntelEntry).where(
            ThreatIntelEntry.source_type == "mitre_attack",
            ThreatIntelEntry.external_id == tid,
        )
    ).scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=404, detail=f"ATT&CK technique {tid} not found")
    return _serialize_entry(row)
