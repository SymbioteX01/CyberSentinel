"""Offline threat intelligence package validator, STIX ATT&CK parser, IOC matcher & enrichment.

Security & epistemic invariants:
- NO external DNS resolution, NO HTTP calls, NO file execution, NO pickle/joblib.
- SHA-256 verifies integrity only (publisher cryptographic signatures are documented as deferred).
- An IOC match is ALWAYS marked `context_only` — never proof of compromise or attribution.
- Enrichment NEVER modifies original detections, model predictions, SHAP, or severity.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.entities import (
    Detection,
    FlaggedEvent,
    ThreatIntelEntry,
    ThreatIntelMatch,
    ThreatIntelPackage,
)
from app.services.audit import write_audit_event

PACKAGE_SCHEMA_VERSION = "cybersentinel_threat_intel_v1"
IMPORTER_VERSION = "1.0.0"
MAX_PACKAGE_OBJECTS = 5000
MAX_STRING_LEN = 2000

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_TECHNIQUE_ID_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
_TACTIC_ID_RE = re.compile(r"^TA\d{4}$")
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$"
)

SUPPORTED_IOC_TYPES = frozenset({"ipv4", "ipv6", "domain", "sha256"})


class ThreatIntelError(ValueError):
    """Structured fail-closed error for threat intelligence validation & import."""

    def __init__(self, code: str, message: str, http_status: int = 400) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.http_status = http_status


def _parse_iso_utc(raw: Any, field_name: str) -> datetime:
    if not isinstance(raw, str) or not raw.strip():
        raise ThreatIntelError("invalid_timestamp", f"Missing or invalid timestamp: {field_name}")
    s = raw.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError as exc:
        raise ThreatIntelError("invalid_timestamp", f"Malformed ISO timestamp for {field_name}") from exc
    if dt.tzinfo is None:
        raise ThreatIntelError("naive_timestamp", f"Timestamp for {field_name} must include timezone")
    return dt.astimezone(UTC)


def compute_canonical_objects_sha256(objects: list[dict[str, Any]]) -> str:
    """Compute SHA-256 over canonicalized JSON serialization of package objects."""
    canonical = json.dumps(objects, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def canonicalize_ioc(ioc_type: str, raw_value: str) -> str:
    """Strictly validate and canonicalize an indicator value (zero substring/fuzzy matching)."""
    t = (ioc_type or "").strip().lower()
    val = (raw_value or "").strip()
    if not val:
        raise ThreatIntelError("invalid_ioc", "Indicator value must not be empty")
    if t not in SUPPORTED_IOC_TYPES:
        raise ThreatIntelError("unsupported_ioc_type", f"Unsupported indicator type: {ioc_type!r}")

    if t == "ipv4":
        try:
            addr = ipaddress.IPv4Address(val)
        except ValueError as exc:
            raise ThreatIntelError("invalid_ipv4", f"Invalid IPv4 address: {raw_value!r}") from exc
        return str(addr)

    if t == "ipv6":
        try:
            addr6 = ipaddress.IPv6Address(val)
        except ValueError as exc:
            raise ThreatIntelError("invalid_ipv6", f"Invalid IPv6 address: {raw_value!r}") from exc
        return addr6.compressed

    if t == "domain":
        d = val.lower().rstrip(".")
        if not _DOMAIN_RE.match(d):
            raise ThreatIntelError("invalid_domain", f"Invalid domain name: {raw_value!r}")
        return d

    # sha256
    h = val.lower()
    if not _SHA256_RE.match(h):
        raise ThreatIntelError("invalid_sha256", f"Invalid SHA-256 hash: {raw_value!r}")
    return h


@dataclass(frozen=True)
class NormalizedIntelRecord:
    source_type: str  # mitre_attack | mitre_tactic | local_ioc
    external_id: str
    title: str
    description: str
    severity: str | None
    metadata_json: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ValidatedThreatIntelPackage:
    package_id: str
    source_name: str
    source_url: str
    source_release: str
    acquired_at_utc: datetime
    content_sha256: str
    importer_version: str
    object_count: int
    records: tuple[NormalizedIntelRecord, ...]
    revoked_count: int
    deprecated_count: int


def _extract_mitre_external_id(obj: dict[str, Any]) -> str | None:
    for ref in obj.get("external_references") or []:
        if isinstance(ref, dict) and ref.get("source_name") == "mitre-attack":
            ext = ref.get("external_id")
            if isinstance(ext, str) and ext.strip():
                return ext.strip().upper()
    return None


def _parse_package_objects(objects: list[dict[str, Any]]) -> tuple[list[NormalizedIntelRecord], int, int]:
    """Deterministically normalize STIX ATT&CK objects and local IOC records."""
    records: list[NormalizedIntelRecord] = []
    seen_keys: set[tuple[str, str]] = set()
    revoked_count = 0
    deprecated_count = 0

    for idx, obj in enumerate(objects):
        if not isinstance(obj, dict):
            raise ThreatIntelError("invalid_object", f"Object at index {idx} must be a JSON object")
        obj_type = str(obj.get("type", "")).strip().lower()

        if obj_type == "attack-pattern":
            ext_id = _extract_mitre_external_id(obj)
            if not ext_id or not _TECHNIQUE_ID_RE.match(ext_id):
                raise ThreatIntelError(
                    "invalid_technique_id",
                    f"attack-pattern at index {idx} lacks valid MITRE technique ID (Txxxx[.xxx])",
                )
            title = str(obj.get("name", "")).strip()[:256]
            if not title:
                raise ThreatIntelError("missing_title", f"Technique {ext_id} missing name")
            revoked = bool(obj.get("revoked", False))
            deprecated = bool(obj.get("x_mitre_deprecated", False))
            if revoked:
                revoked_count += 1
            if deprecated:
                deprecated_count += 1
            tactics = [
                str(p.get("phase_name", "")).strip().lower()
                for p in (obj.get("kill_chain_phases") or [])
                if isinstance(p, dict) and p.get("kill_chain_name") == "mitre-attack"
            ]
            key = ("mitre_attack", ext_id)
            if key in seen_keys:
                raise ThreatIntelError("duplicate_object_id", f"Duplicate technique ID: {ext_id}")
            seen_keys.add(key)
            records.append(
                NormalizedIntelRecord(
                    source_type="mitre_attack",
                    external_id=ext_id,
                    title=title,
                    description=str(obj.get("description", ""))[:MAX_STRING_LEN],
                    severity=None,
                    metadata_json={
                        "stix_id": str(obj.get("id", ""))[:128],
                        "is_subtechnique": bool(obj.get("x_mitre_is_subtechnique", "." in ext_id)),
                        "tactics": tactics,
                        "revoked": revoked,
                        "deprecated": deprecated,
                        "modified": obj.get("modified"),
                    },
                )
            )

        elif obj_type == "x-mitre-tactic":
            ext_id = _extract_mitre_external_id(obj)
            if not ext_id or not _TACTIC_ID_RE.match(ext_id):
                raise ThreatIntelError(
                    "invalid_tactic_id",
                    f"x-mitre-tactic at index {idx} lacks valid MITRE tactic ID (TAxxxx)",
                )
            title = str(obj.get("name", "")).strip()[:256]
            if not title:
                raise ThreatIntelError("missing_title", f"Tactic {ext_id} missing name")
            key = ("mitre_tactic", ext_id)
            if key in seen_keys:
                raise ThreatIntelError("duplicate_object_id", f"Duplicate tactic ID: {ext_id}")
            seen_keys.add(key)
            records.append(
                NormalizedIntelRecord(
                    source_type="mitre_tactic",
                    external_id=ext_id,
                    title=title,
                    description=str(obj.get("description", ""))[:MAX_STRING_LEN],
                    severity=None,
                    metadata_json={
                        "stix_id": str(obj.get("id", ""))[:128],
                        "shortname": str(obj.get("x_mitre_shortname", ""))[:64],
                        "modified": obj.get("modified"),
                    },
                )
            )

        elif obj_type == "ioc":
            ioc_type = str(obj.get("ioc_type", "")).strip().lower()
            canon_val = canonicalize_ioc(ioc_type, str(obj.get("value", "")))
            ext_id = f"{ioc_type}:{canon_val}"
            key = ("local_ioc", ext_id)
            if key in seen_keys:
                raise ThreatIntelError("duplicate_object_id", f"Duplicate indicator: {ext_id}")
            seen_keys.add(key)
            expires_at = obj.get("expires_at_utc")
            if expires_at is not None:
                _parse_iso_utc(expires_at, f"objects[{idx}].expires_at_utc")
            conf = obj.get("confidence")
            if conf is not None and (not isinstance(conf, (int, float)) or not (0.0 <= float(conf) <= 1.0)):
                raise ThreatIntelError("invalid_confidence", f"Indicator {ext_id} confidence must be in [0, 1]")
            sev = str(obj.get("severity", "")).lower() or None
            if sev is not None and sev not in {"critical", "high", "medium", "low", "info"}:
                raise ThreatIntelError("invalid_severity", f"Invalid severity {sev!r} for {ext_id}")
            records.append(
                NormalizedIntelRecord(
                    source_type="local_ioc",
                    external_id=ext_id,
                    title=str(obj.get("title") or ext_id)[:256],
                    description=str(obj.get("description", ""))[:MAX_STRING_LEN],
                    severity=sev,
                    metadata_json={
                        "ioc_type": ioc_type,
                        "indicator_value": canon_val,
                        "expires_at_utc": expires_at,
                        "confidence": float(conf) if conf is not None else None,
                        "confidence_method": "source_provided" if conf is not None else "unspecified",
                        "attack_technique_ids": [
                            str(t).upper()
                            for t in (obj.get("attack_technique_ids") or [])
                            if _TECHNIQUE_ID_RE.match(str(t).upper())
                        ],
                    },
                )
            )

        elif obj_type == "relationship":
            rel_type = str(obj.get("relationship_type", "")).strip()
            if not obj.get("source_ref") or not obj.get("target_ref") or not rel_type:
                raise ThreatIntelError(
                    "invalid_relationship",
                    f"Malformed relationship object at index {idx}",
                )
        else:
            raise ThreatIntelError(
                "unsupported_object_type",
                f"Unsupported threat intel object type {obj_type!r} at index {idx}",
            )

    records.sort(key=lambda r: (r.source_type, r.external_id))
    return records, revoked_count, deprecated_count


def validate_threat_intel_package(data: dict[str, Any]) -> ValidatedThreatIntelPackage:
    """Validate an untrusted cybersentinel_threat_intel_v1 package dictionary (fail closed)."""
    if not isinstance(data, dict):
        raise ThreatIntelError("invalid_package", "Package payload must be a JSON object")
    if data.get("schema_version") != PACKAGE_SCHEMA_VERSION:
        raise ThreatIntelError(
            "unsupported_schema",
            f"Unsupported package schema_version; expected {PACKAGE_SCHEMA_VERSION}",
        )
    for req in ("package_id", "source_name", "source_url", "source_release", "acquired_at_utc", "content_sha256", "objects"):
        if not data.get(req):
            raise ThreatIntelError("missing_field", f"Missing required package field: {req}")

    raw_id = str(data["package_id"]).strip()
    if ".." in raw_id or "/" in raw_id or "\\" in raw_id or len(raw_id) > 128:
        raise ThreatIntelError("invalid_package_id", "Package ID contains unsafe path characters or exceeds limit")

    objects = data["objects"]
    if not isinstance(objects, list) or len(objects) == 0:
        raise ThreatIntelError("invalid_objects", "Package objects must be a non-empty list")
    if len(objects) > MAX_PACKAGE_OBJECTS:
        raise ThreatIntelError(
            "package_too_large",
            f"Package exceeds maximum object count ({MAX_PACKAGE_OBJECTS})",
        )

    expected_sha = str(data["content_sha256"]).strip().lower()
    if not _SHA256_RE.match(expected_sha):
        raise ThreatIntelError("invalid_sha256", "content_sha256 must be a 64-char lowercase hex digest")

    actual_sha = compute_canonical_objects_sha256(objects)
    if actual_sha != expected_sha:
        raise ThreatIntelError(
            "hash_mismatch",
            "Package content_sha256 does not match canonical payload hash",
            http_status=409,
        )

    acquired_at = _parse_iso_utc(data["acquired_at_utc"], "acquired_at_utc")
    records, revoked_cnt, deprecated_cnt = _parse_package_objects(objects)

    return ValidatedThreatIntelPackage(
        package_id=raw_id,
        source_name=str(data["source_name"]).strip()[:128],
        source_url=str(data["source_url"]).strip()[:512],
        source_release=str(data["source_release"]).strip()[:64],
        acquired_at_utc=acquired_at,
        content_sha256=actual_sha,
        importer_version=IMPORTER_VERSION,
        object_count=len(records),
        records=tuple(records),
        revoked_count=revoked_cnt,
        deprecated_count=deprecated_cnt,
    )


def import_threat_intel_package(
    db: Session,
    *,
    payload: dict[str, Any],
    actor_user_id: uuid.UUID,
) -> tuple[ThreatIntelPackage, int, int, bool]:
    """Atomically and idempotently import a validated threat intel package.

    Returns ``(package_row, inserted_count, updated_count, is_idempotent_replay)``.
    """
    validated = validate_threat_intel_package(payload)
    existing_pkg = db.execute(
        select(ThreatIntelPackage).where(ThreatIntelPackage.package_id == validated.package_id)
    ).scalar_one_or_none()
    if existing_pkg is not None:
        if existing_pkg.content_sha256 != validated.content_sha256:
            raise ThreatIntelError(
                "package_version_conflict",
                f"Package {validated.package_id} already exists with a different SHA-256 hash",
                http_status=409,
            )
        return existing_pkg, 0, 0, True

    inserted = 0
    updated = 0
    try:
        pkg = ThreatIntelPackage(
            package_id=validated.package_id,
            schema_version=PACKAGE_SCHEMA_VERSION,
            source_name=validated.source_name,
            source_url=validated.source_url,
            source_release=validated.source_release,
            acquired_at_utc=validated.acquired_at_utc,
            content_sha256=validated.content_sha256,
            importer_version=validated.importer_version,
            object_count=validated.object_count,
            status="INSTALLED",
            integrity_status="VERIFIED_SHA256_ONLY",
            imported_by=actor_user_id,
            metadata_json={
                "revoked_count": validated.revoked_count,
                "deprecated_count": validated.deprecated_count,
                "signature_note": "SHA-256 verifies integrity only; cryptographic publisher signatures are deferred.",
            },
        )
        db.add(pkg)
        db.flush()

        for rec in validated.records:
            existing_entry = db.execute(
                select(ThreatIntelEntry).where(
                    ThreatIntelEntry.source_type == rec.source_type,
                    ThreatIntelEntry.external_id == rec.external_id,
                )
            ).scalar_one_or_none()
            attribution = f"{validated.source_name} ({validated.source_release})"
            meta = dict(rec.metadata_json)
            meta["package_id"] = validated.package_id
            meta["source_release"] = validated.source_release

            if existing_entry is None:
                db.add(
                    ThreatIntelEntry(
                        source_type=rec.source_type,
                        external_id=rec.external_id,
                        title=rec.title,
                        description=rec.description,
                        severity=rec.severity,
                        metadata_json=meta,
                        source_attribution=attribution,
                        bundle_timestamp=validated.acquired_at_utc,
                    )
                )
                inserted += 1
            else:
                existing_entry.title = rec.title
                existing_entry.description = rec.description
                existing_entry.severity = rec.severity
                existing_entry.metadata_json = meta
                existing_entry.source_attribution = attribution
                existing_entry.bundle_timestamp = validated.acquired_at_utc
                updated += 1

        write_audit_event(
            db,
            actor_user_id=actor_user_id,
            action="threat_intel.package_imported",
            resource_type="threat_intel_package",
            resource_id=validated.package_id,
            outcome="success",
            details_json={
                "content_sha256": validated.content_sha256,
                "inserted": inserted,
                "updated": updated,
            },
        )
        db.commit()
        db.refresh(pkg)
        return pkg, inserted, updated, False
    except Exception:
        db.rollback()
        raise


def match_ioc_exact(
    db: Session,
    *,
    ioc_type: str,
    raw_value: str,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """Deterministic offline exact IOC match with explicit expiry handling."""
    now = now_utc or datetime.now(UTC)
    if ioc_type.strip().lower() not in SUPPORTED_IOC_TYPES:
        return {"status": "UNSUPPORTED_TYPE", "matched": False, "entry": None}
    try:
        canon = canonicalize_ioc(ioc_type, raw_value)
    except ThreatIntelError as exc:
        return {"status": "INVALID_INDICATOR", "matched": False, "reason": exc.code, "entry": None}

    ext_id = f"{ioc_type.strip().lower()}:{canon}"
    entry = db.execute(
        select(ThreatIntelEntry).where(
            ThreatIntelEntry.source_type == "local_ioc",
            ThreatIntelEntry.external_id == ext_id,
        )
    ).scalar_one_or_none()
    if entry is None:
        return {"status": "NO_MATCH", "matched": False, "canonical_value": canon, "entry": None}

    expires_raw = (entry.metadata_json or {}).get("expires_at_utc")
    if expires_raw:
        exp_dt = _parse_iso_utc(expires_raw, "expires_at_utc")
        if exp_dt <= now:
            return {
                "status": "EXPIRED_INDICATOR",
                "matched": True,
                "expired": True,
                "canonical_value": canon,
                "entry": entry,
            }

    return {
        "status": "EXACT_MATCH",
        "matched": True,
        "expired": False,
        "canonical_value": canon,
        "entry": entry,
    }


def get_detection_enrichment_readonly(
    db: Session,
    *,
    detection: Detection,
) -> dict[str, Any]:
    """Strictly read-only retrieval of persisted threat-intel enrichments for a detection."""
    rows = db.execute(
        select(ThreatIntelMatch, ThreatIntelEntry)
        .join(ThreatIntelEntry, ThreatIntelEntry.id == ThreatIntelMatch.intel_entry_id)
        .where(ThreatIntelMatch.detection_id == detection.id)
        .order_by(ThreatIntelMatch.matched_at.desc())
    ).all()
    matches = [
        {
            "indicator_id": str(entry.id),
            "external_id": entry.external_id,
            "ioc_type": (entry.metadata_json or {}).get("ioc_type", "unknown"),
            "indicator_value": (entry.metadata_json or {}).get("indicator_value", entry.external_id),
            "source_attribution": entry.source_attribution,
            "corroboration_status": m_row.corroboration_status,
            "match_basis": m_row.match_basis,
            "expired": False,
            "attack_technique_ids": (entry.metadata_json or {}).get("attack_technique_ids", []),
            "confidence": (entry.metadata_json or {}).get("confidence"),
            "confidence_method": (entry.metadata_json or {}).get("confidence_method"),
        }
        for m_row, entry in rows
    ]
    return {
        "detection_id": str(detection.id),
        "status": "MATCHES_FOUND" if matches else "NO_MATCH",
        "match_count": len(matches),
        "matches": matches,
        "note": "Read-only view of persisted context_only enrichments. Use POST /enrich to run deterministic IOC matching.",
    }


def enrich_detection_with_intel(
    db: Session,
    *,
    detection: Detection,
    flagged_event: FlaggedEvent | None,
    actor_user_id: uuid.UUID | None = None,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """Idempotently enrich a detection with exact offline IOC matches (context_only)."""
    if flagged_event is None:
        return {
            "detection_id": str(detection.id),
            "status": "INSUFFICIENT_EVIDENCE",
            "matches": [],
            "note": "No flagged event evidence attached to this detection.",
        }

    candidates: list[tuple[str, str, str]] = []
    for field_name, ip_val in (("src_ip", flagged_event.src_ip), ("dst_ip", flagged_event.dst_ip)):
        if ip_val:
            s = str(ip_val).strip()
            candidates.append(("ipv6" if ":" in s else "ipv4", s, field_name))

    meta = flagged_event.protocol_meta or {}
    if isinstance(meta.get("domain"), str):
        candidates.append(("domain", meta["domain"], "protocol_meta.domain"))
    if isinstance(meta.get("file_sha256"), str):
        candidates.append(("sha256", meta["file_sha256"], "protocol_meta.file_sha256"))

    existing_matches = {
        m.intel_entry_id: m
        for m in db.execute(
            select(ThreatIntelMatch).where(ThreatIntelMatch.detection_id == detection.id)
        )
        .scalars()
        .all()
    }

    match_results: list[dict[str, Any]] = []
    new_rows = 0
    for ioc_type, raw_val, field_name in candidates:
        res = match_ioc_exact(db, ioc_type=ioc_type, raw_value=raw_val, now_utc=now_utc)
        if res["status"] == "EXACT_MATCH" and res["entry"] is not None:
            entry: ThreatIntelEntry = res["entry"]
            m_row = existing_matches.get(entry.id)
            if m_row is None:
                m_row = ThreatIntelMatch(
                    detection_id=detection.id,
                    intel_entry_id=entry.id,
                    match_basis=f"exact_{ioc_type}_on_{field_name}",
                    corroboration_status="context_only",
                )
                db.add(m_row)
                existing_matches[entry.id] = m_row
                new_rows += 1
            match_results.append(
                {
                    "indicator_id": str(entry.id),
                    "external_id": entry.external_id,
                    "ioc_type": ioc_type,
                    "indicator_value": res["canonical_value"],
                    "source_attribution": entry.source_attribution,
                    "corroboration_status": m_row.corroboration_status,
                    "match_basis": m_row.match_basis,
                    "expired": False,
                    "attack_technique_ids": (entry.metadata_json or {}).get("attack_technique_ids", []),
                    "confidence": (entry.metadata_json or {}).get("confidence"),
                    "confidence_method": (entry.metadata_json or {}).get("confidence_method"),
                }
            )
    if new_rows > 0:
        if actor_user_id is not None:
            write_audit_event(
                db,
                actor_user_id=actor_user_id,
                action="threat_intel.detection_enriched",
                resource_type="detection",
                resource_id=str(detection.id),
                outcome="success",
                details_json={"new_matches": new_rows, "total_matches": len(match_results)},
            )
        db.commit()

    return {
        "detection_id": str(detection.id),
        "status": "MATCHES_FOUND" if match_results else "NO_MATCH",
        "match_count": len(match_results),
        "new_matches_created": new_rows,
        "matches": match_results,
        "note": "IOC matches are context_only intelligence enrichments and do NOT constitute proof of compromise or adversary attribution.",
    }
