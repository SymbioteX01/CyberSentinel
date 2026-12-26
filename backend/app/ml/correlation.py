"""Deterministic Episode Correlation & Alert Deduplication engine (Issue D3).

Architectural & epistemic invariants:
- Consumes persisted `Detection` + `FlaggedEvent` + `IngestionJob` records in bounded batches
  (never reruns ML models or loads bulk Parquet histories into RAM).
- Strict tenant/owner isolation: detections from different `IngestionJob.uploaded_by` owners
  NEVER merge into the same episode.
- Multi-factor deterministic correlation prevents IP-only false merges: requires matching
  owner, source IP, destination IP, protocol, optional destination port, and normalized category
  within explicit time-window and inter-arrival gap bounds.
- Preserves raw detections and source evidence indefinitely; deduplicates multi-model / repeated
  detections pointing to the same `FlaggedEvent` via `is_duplicate_event`.
- Keeps detection confidence, correlation strength, episode severity, and incident confirmation
  strictly separate. Uses PostgreSQL advisory locks + `FOR UPDATE` + `uq_episode_detections_detection_id`
  to prevent race-induced false merges or duplicate links.
"""

from __future__ import annotations

import hashlib
import math
import secrets
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from cybersentinel_core import EpisodeStatus, EvidenceTier
from sqlalchemy import exists, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.models.entities import (
    Detection,
    Episode,
    EpisodeDetection,
    FlaggedEvent,
    Incident,
    IncidentEvidenceLink,
    IngestionJob,
    User,
)
from app.services.audit import write_audit_event

CORRELATION_ENGINE_VERSION = "d3_corr_v1"
_SEVERITY_RANK: dict[str, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

ALLOWED_EPISODE_TRANSITIONS: dict[str, frozenset[str]] = {
    EpisodeStatus.OPEN.value: frozenset(
        {
            EpisodeStatus.ACTIVE.value,
            EpisodeStatus.QUIESCENT.value,
            EpisodeStatus.CLOSED.value,
        }
    ),
    EpisodeStatus.ACTIVE.value: frozenset(
        {
            EpisodeStatus.QUIESCENT.value,
            EpisodeStatus.CLOSED.value,
        }
    ),
    EpisodeStatus.QUIESCENT.value: frozenset(
        {
            EpisodeStatus.ACTIVE.value,
            EpisodeStatus.CLOSED.value,
        }
    ),
    EpisodeStatus.CLOSED.value: frozenset({EpisodeStatus.OPEN.value}),
}


class CorrelationError(ValueError):
    """Raised when episode correlation, transition, or promotion violates invariants."""

    def __init__(self, status_code: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code


@dataclass(frozen=True)
class CorrelationConfig:
    window_seconds: int = 900
    max_gap_seconds: int = 300
    match_dst_port: bool = True
    batch_limit: int = 200

    def validate(self) -> None:
        if not (60 <= self.window_seconds <= 86_400):
            raise CorrelationError(422, "invalid_window_seconds", "window_seconds must be 60..86400")
        if not (30 <= self.max_gap_seconds <= self.window_seconds):
            raise CorrelationError(
                422,
                "invalid_max_gap_seconds",
                "max_gap_seconds must be >= 30 and <= window_seconds",
            )
        if not (1 <= self.batch_limit <= 500):
            raise CorrelationError(422, "invalid_batch_limit", "batch_limit must be 1..500")


@dataclass(frozen=True)
class CorrelationRunSummary:
    detections_scanned: int
    detections_correlated: int
    detections_skipped_already_correlated: int
    duplicate_events_deduplicated: int
    episodes_created: int
    episodes_updated: int
    episodes_reopened: int
    episode_ids: list[str] = field(default_factory=list)
    config: dict[str, Any] = field(default_factory=dict)


def _as_utc(dt: datetime | None) -> datetime:
    if dt is None:
        return datetime.now(UTC)
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def _category_key(det: Detection) -> str:
    if det.evidence_tier == EvidenceTier.CONFIRMED_RULE_MATCH.value and det.rule_id:
        return f"RULE:{det.rule_id.strip().upper()}"
    return f"{det.evidence_tier}:{str(det.predicted_label or 'UNKNOWN').strip().upper()}"


def _compute_correlation_key(
    *,
    owner_id: uuid.UUID,
    fe: FlaggedEvent,
    det: Detection,
    match_dst_port: bool,
) -> tuple[str, dict[str, Any]]:
    pmeta = fe.protocol_meta if isinstance(fe.protocol_meta, dict) else {}
    src_present = bool(pmeta.get("src_ip_present", True)) and str(fe.src_ip) != "0.0.0.0"
    dst_present = bool(pmeta.get("dst_ip_present", True)) and str(fe.dst_ip) != "0.0.0.0"
    src_scope = str(fe.src_ip) if src_present else f"missing_src:{fe.id}"
    dst_scope = str(fe.dst_ip) if dst_present else f"missing_dst:{fe.id}"
    proto_scope = (fe.protocol or "unknown").strip().lower()
    port_scope = str(fe.dst_port) if match_dst_port else "*"
    cat_scope = _category_key(det)

    raw_key = "|".join(
        [
            CORRELATION_ENGINE_VERSION,
            str(owner_id),
            src_scope,
            dst_scope,
            proto_scope,
            port_scope,
            cat_scope,
        ]
    )
    digest = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()
    meta = {
        "owner_id": str(owner_id),
        "src_ip_present": src_present,
        "dst_ip_present": dst_present,
        "protocol": proto_scope,
        "dst_port_scoped": match_dst_port,
        "dst_port": fe.dst_port if match_dst_port else None,
        "category_key": cat_scope,
    }
    return digest, meta


def _finite_conf(value: float | None) -> float | None:
    if value is None or not math.isfinite(value):
        return None
    return float(value)


def _compute_episode_severity(
    *,
    evidence_tier: str,
    max_confidence: float | None,
    flow_count: int,
    existing_severity: str | None = None,
) -> str:
    """Deterministic triage severity (strictly separate from incident confirmation, non-downgrading)."""
    if evidence_tier == EvidenceTier.CONFIRMED_RULE_MATCH.value:
        computed = "critical" if flow_count >= 5 else "high"
    elif evidence_tier == EvidenceTier.ML_SUSPICIOUS_CLASSIFICATION.value:
        conf = _finite_conf(max_confidence) or 0.0
        if conf >= 0.90 and flow_count >= 3:
            computed = "high"
        elif conf >= 0.65 or flow_count >= 2:
            computed = "medium"
        else:
            computed = "low"
    elif evidence_tier == EvidenceTier.ANOMALY_REQUIRES_INVESTIGATION.value:
        computed = "medium" if flow_count >= 3 else "low"
    else:
        # OUT_OF_DISTRIBUTION
        computed = "low" if flow_count >= 3 else "info"

    if existing_severity in _SEVERITY_RANK and _SEVERITY_RANK[existing_severity] > _SEVERITY_RANK[computed]:
        return existing_severity
    return computed


def _compute_correlation_strength(
    *,
    detection_count: int,
    flow_count: int,
    duplicate_event_count: int,
    last_gap_seconds: float,
    cfg: CorrelationConfig,
    dst_port: int | None,
) -> tuple[float, dict[str, Any]]:
    """Deterministic heuristic strength in [0.0, 1.0] describing structural grouping tightness."""
    if detection_count <= 1:
        return 0.5, {
            "mode": "single_seed_detection",
            "base_identity_weight": 0.5,
            "port_specificity": 0.0,
            "temporal_tightness": 0.0,
            "repeated_evidence": 0.0,
        }

    base_w = 0.40
    port_w = 0.20 if (cfg.match_dst_port and dst_port is not None) else 0.05
    gap_ratio = min(max(last_gap_seconds, 0.0) / float(max(cfg.max_gap_seconds, 1)), 1.0)
    time_w = 0.20 * (1.0 - gap_ratio)
    repeat_ratio = min(
        (max(flow_count - 1, 0) / 3.0) + (0.25 if duplicate_event_count > 0 else 0.0),
        1.0,
    )
    rep_w = 0.20 * repeat_ratio
    total = round(min(max(base_w + port_w + time_w + rep_w, 0.0), 1.0), 4)
    return total, {
        "mode": "multi_factor_correlated",
        "base_identity_weight": round(base_w, 4),
        "port_specificity": round(port_w, 4),
        "temporal_tightness": round(time_w, 4),
        "repeated_evidence": round(rep_w, 4),
    }


def _append_timeline(
    ep: Episode,
    *,
    event_type: str,
    reason: str,
    actor_user_id: uuid.UUID | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    tl = list(ep.timeline_json or [])
    entry = {
        "timestamp_utc": datetime.now(UTC).isoformat(),
        "event": event_type,
        "reason": reason,
        "actor_user_id": str(actor_user_id) if actor_user_id else None,
        "status_after": ep.status,
        "flow_count": ep.flow_count,
        "detection_count": ep.detection_count,
        "details": details or {},
    }
    tl.append(entry)
    # Keep timeline bounded to avoid unbounded row growth
    ep.timeline_json = tl[-200:]


def _correlation_advisory_pair(corr_key: str) -> tuple[int, int]:
    """Derive a signed (int4, int4) 64-bit PostgreSQL advisory lock pair from SHA-256 hex."""
    raw = bytes.fromhex(corr_key[:16])
    return (
        int.from_bytes(raw[:4], "big", signed=True),
        int.from_bytes(raw[4:8], "big", signed=True),
    )


def correlate_detections(
    db: Session,
    *,
    actor_user_id: uuid.UUID,
    actor_role: str,
    config: CorrelationConfig | None = None,
    job_id: uuid.UUID | None = None,
) -> CorrelationRunSummary:
    """Deterministically correlate uncorrelated detections into Episode records in bounded batches."""
    cfg = config or CorrelationConfig()
    cfg.validate()

    if job_id is not None:
        job = db.get(IngestionJob, job_id)
        if job is None:
            raise CorrelationError(404, "job_not_found", "Ingestion job not found")
        if actor_role == "analyst" and job.uploaded_by != actor_user_id:
            write_audit_event(
                db,
                actor_user_id=actor_user_id,
                action="episode_correlation_denied",
                resource_type="ingestion_job",
                resource_id=str(job_id),
                outcome="denied",
                details_json={"reason": "object_ownership_required"},
            )
            raise CorrelationError(
                403,
                "object_ownership_required",
                "Analysts may only correlate detections for their own ingestion jobs",
            )

    # Fetch bounded uncorrelated COMPLETED detections (never ood_abstained / rejected_incompatible)
    stmt = (
        select(Detection, FlaggedEvent, IngestionJob)
        .join(FlaggedEvent, Detection.event_id == FlaggedEvent.id)
        .join(IngestionJob, FlaggedEvent.ingestion_id == IngestionJob.id)
        .where(
            Detection.processing_status == "completed",
            ~exists().where(EpisodeDetection.detection_id == Detection.id),
        )
    )
    if job_id is not None:
        stmt = stmt.where(IngestionJob.id == job_id)
    elif actor_role == "analyst":
        stmt = stmt.where(IngestionJob.uploaded_by == actor_user_id)

    stmt = stmt.order_by(FlaggedEvent.ts_start_utc.asc(), Detection.created_at.asc(), Detection.id.asc()).limit(
        cfg.batch_limit
    )

    candidates = db.execute(stmt).all()
    if not candidates:
        return CorrelationRunSummary(
            detections_scanned=0,
            detections_correlated=0,
            detections_skipped_already_correlated=0,
            duplicate_events_deduplicated=0,
            episodes_created=0,
            episodes_updated=0,
            episodes_reopened=0,
            episode_ids=[],
            config={
                "window_seconds": cfg.window_seconds,
                "max_gap_seconds": cfg.max_gap_seconds,
                "match_dst_port": cfg.match_dst_port,
                "batch_limit": cfg.batch_limit,
                "engine_version": CORRELATION_ENGINE_VERSION,
            },
        )

    is_pg = db.get_bind().dialect.name == "postgresql"

    # Sort work items in global canonical lock order (k1, k2, corr_key, ev_ts, det.created_at, det.id)
    # so multi-key concurrent batches acquire PostgreSQL advisory locks in identical order (deadlock-free)
    # while keeping per-key chronological order intact.
    prepared: list[
        tuple[int, int, str, dict[str, Any], datetime, datetime, str, Detection, FlaggedEvent, IngestionJob]
    ] = []
    for det, fe, job in candidates:
        corr_key, key_meta = _compute_correlation_key(
            owner_id=job.uploaded_by,
            fe=fe,
            det=det,
            match_dst_port=cfg.match_dst_port,
        )
        k1, k2 = _correlation_advisory_pair(corr_key)
        prepared.append(
            (
                k1,
                k2,
                corr_key,
                key_meta,
                _as_utc(fe.ts_start_utc),
                _as_utc(det.created_at),
                str(det.id),
                det,
                fe,
                job,
            )
        )
    prepared.sort(key=lambda item: (item[0], item[1], item[2], item[4], item[5], item[6]))

    detections_correlated = 0
    skipped_already = 0
    dup_events = 0
    episodes_created = 0
    episodes_updated = 0
    episodes_reopened = 0
    touched_episode_ids: list[str] = []
    seen_ep_set: set[str] = set()

    try:
        for k1, k2, corr_key, key_meta, ev_ts, _det_ts, _det_id_s, det, fe, job in prepared:
            if is_pg:
                db.execute(
                    text("SELECT pg_advisory_xact_lock(:k1, :k2)"),
                    {"k1": k1, "k2": k2},
                )

            # Re-verify detection wasn't linked concurrently before lock acquisition
            already = db.execute(
                select(EpisodeDetection.episode_id).where(
                    EpisodeDetection.detection_id == det.id
                )
            ).scalar_one_or_none()
            if already is not None:
                skipped_already += 1
                continue

            # Lock open/active/quiescent candidate episodes matching exact correlation_key
            ep_stmt = (
                select(Episode)
                .where(
                    Episode.correlation_key == corr_key,
                    Episode.status.in_(
                        (
                            EpisodeStatus.OPEN.value,
                            EpisodeStatus.ACTIVE.value,
                            EpisodeStatus.QUIESCENT.value,
                        )
                    ),
                )
                .order_by(Episode.window_end_utc.desc())
            )
            if is_pg:
                ep_stmt = ep_stmt.with_for_update()

            candidate_eps = db.execute(ep_stmt).scalars().all()
            matched_ep: Episode | None = None
            matched_gap = 0.0
            best_score: tuple[float, float] | None = None
            split_reason: str | None = None

            for ep in candidate_eps:
                w_start = _as_utc(ep.window_start_utc)
                w_end = _as_utc(ep.window_end_utc)
                new_start = min(w_start, ev_ts)
                new_end = max(w_end, ev_ts)
                span_sec = (new_end - new_start).total_seconds()
                if ev_ts > w_end:
                    gap_sec = (ev_ts - w_end).total_seconds()
                elif ev_ts < w_start:
                    gap_sec = (w_start - ev_ts).total_seconds()
                else:
                    gap_sec = 0.0

                if span_sec <= cfg.window_seconds and gap_sec <= cfg.max_gap_seconds:
                    cand_score = (gap_sec, span_sec)
                    if best_score is None or cand_score < best_score:
                        best_score = cand_score
                        matched_ep = ep
                        matched_gap = gap_sec
                elif split_reason is None:
                    split_reason = (
                        f"previous_episode_window_or_gap_exceeded (span={round(span_sec, 1)}s, gap={round(gap_sec, 1)}s)"
                    )

            if matched_ep is None:
                # Seed new episode
                seed_reason = split_reason or "initial_seed_detection"
                ep_conf = _finite_conf(det.calibrated_confidence)
                sev = _compute_episode_severity(
                    evidence_tier=det.evidence_tier,
                    max_confidence=ep_conf,
                    flow_count=1,
                )
                strength, factors = _compute_correlation_strength(
                    detection_count=1,
                    flow_count=1,
                    duplicate_event_count=0,
                    last_gap_seconds=0.0,
                    cfg=cfg,
                    dst_port=fe.dst_port,
                )
                new_ep = Episode(
                    owner_id=job.uploaded_by,
                    correlation_key=corr_key,
                    entity_ip=fe.src_ip,
                    dst_ip=fe.dst_ip,
                    dst_port=fe.dst_port,
                    protocol=key_meta["protocol"],
                    window_start_utc=ev_ts,
                    window_end_utc=ev_ts,
                    attack_family=str(det.predicted_label),
                    evidence_tier=det.evidence_tier,
                    status=EpisodeStatus.OPEN.value,
                    severity=sev,
                    max_confidence=ep_conf,
                    correlation_strength=strength,
                    flow_count=1,
                    detection_count=1,
                    duplicate_event_count=0,
                    reopen_count=0,
                    correlation_summary_json={
                        "engine_version": CORRELATION_ENGINE_VERSION,
                        "key_scope": key_meta,
                        "window_seconds": cfg.window_seconds,
                        "max_gap_seconds": cfg.max_gap_seconds,
                        "seed_reason": seed_reason,
                        "strength_factors": factors,
                        "limitations": (
                            "Correlation groups related telemetry heuristically; an episode is not "
                            "confirmed malicious intent or an incident."
                        ),
                    },
                    timeline_json=[],
                )
                _append_timeline(
                    new_ep,
                    event_type="episode_created",
                    reason=seed_reason,
                    actor_user_id=actor_user_id,
                    details={"detection_id": str(det.id), "event_id": str(fe.id)},
                )
                db.add(new_ep)
                db.flush()

                link = EpisodeDetection(
                    episode_id=new_ep.id,
                    detection_id=det.id,
                    correlation_reason=seed_reason,
                    matched_criteria_json={
                        **key_meta,
                        "gap_seconds": 0.0,
                        "window_seconds": cfg.window_seconds,
                        "is_duplicate_event": False,
                    },
                    is_duplicate_event=False,
                )
                db.add(link)
                db.flush()
                episodes_created += 1
                detections_correlated += 1
                eid_str = str(new_ep.id)
                if eid_str not in seen_ep_set:
                    seen_ep_set.add(eid_str)
                    touched_episode_ids.append(eid_str)
                continue

            # Merge into existing matched_ep (checking FlaggedEvent deduplication)
            dup_event_exists = (
                db.execute(
                    select(Detection.id)
                    .join(EpisodeDetection, EpisodeDetection.detection_id == Detection.id)
                    .where(
                        EpisodeDetection.episode_id == matched_ep.id,
                        Detection.event_id == det.event_id,
                    )
                    .limit(1)
                ).scalar_one_or_none()
                is not None
            )

            was_quiescent = matched_ep.status == EpisodeStatus.QUIESCENT.value
            matched_ep.window_start_utc = min(_as_utc(matched_ep.window_start_utc), ev_ts)
            matched_ep.window_end_utc = max(_as_utc(matched_ep.window_end_utc), ev_ts)
            matched_ep.detection_count += 1
            if dup_event_exists:
                matched_ep.duplicate_event_count += 1
                dup_events += 1
                corr_reason = "duplicate_event_deduplicated_within_episode"
            else:
                matched_ep.flow_count += 1
                corr_reason = "correlated_endpoint_protocol_category_within_window"

            finite_det_conf = _finite_conf(det.calibrated_confidence)
            if finite_det_conf is not None and (
                matched_ep.max_confidence is None
                or finite_det_conf > matched_ep.max_confidence
            ):
                matched_ep.max_confidence = finite_det_conf

            matched_ep.severity = _compute_episode_severity(
                evidence_tier=matched_ep.evidence_tier,
                max_confidence=matched_ep.max_confidence,
                flow_count=matched_ep.flow_count,
                existing_severity=matched_ep.severity,
            )
            strength, factors = _compute_correlation_strength(
                detection_count=matched_ep.detection_count,
                flow_count=matched_ep.flow_count,
                duplicate_event_count=matched_ep.duplicate_event_count,
                last_gap_seconds=matched_gap,
                cfg=cfg,
                dst_port=matched_ep.dst_port,
            )
            matched_ep.correlation_strength = strength

            summary = dict(matched_ep.correlation_summary_json or {})
            summary["strength_factors"] = factors
            matched_ep.correlation_summary_json = summary

            if was_quiescent:
                matched_ep.status = EpisodeStatus.ACTIVE.value
                matched_ep.reopen_count += 1
                episodes_reopened += 1
                corr_reason = "reopened_quiescent_episode_new_correlated_evidence"
                _append_timeline(
                    matched_ep,
                    event_type="episode_reopened",
                    reason=corr_reason,
                    actor_user_id=actor_user_id,
                    details={
                        "detection_id": str(det.id),
                        "event_id": str(fe.id),
                        "gap_seconds": round(matched_gap, 3),
                        "is_duplicate_event": dup_event_exists,
                    },
                )
            else:
                if matched_ep.status == EpisodeStatus.OPEN.value:
                    matched_ep.status = EpisodeStatus.ACTIVE.value
                _append_timeline(
                    matched_ep,
                    event_type="detection_deduplicated" if dup_event_exists else "detection_correlated",
                    reason=corr_reason,
                    actor_user_id=actor_user_id,
                    details={
                        "detection_id": str(det.id),
                        "event_id": str(fe.id),
                        "gap_seconds": round(matched_gap, 3),
                        "is_duplicate_event": dup_event_exists,
                    },
                )

            link = EpisodeDetection(
                episode_id=matched_ep.id,
                detection_id=det.id,
                correlation_reason=corr_reason,
                matched_criteria_json={
                    **key_meta,
                    "gap_seconds": round(matched_gap, 3),
                    "window_seconds": cfg.window_seconds,
                    "is_duplicate_event": dup_event_exists,
                },
                is_duplicate_event=dup_event_exists,
            )
            db.add(link)
            db.flush()

            episodes_updated += 1
            detections_correlated += 1
            eid_str = str(matched_ep.id)
            if eid_str not in seen_ep_set:
                seen_ep_set.add(eid_str)
                touched_episode_ids.append(eid_str)

        write_audit_event(
            db,
            actor_user_id=actor_user_id,
            action="d3_episode_correlation_run",
            resource_type="episode_batch",
            resource_id=str(job_id) if job_id else "all_accessible",
            outcome="success",
            details_json={
                "detections_scanned": len(candidates),
                "detections_correlated": detections_correlated,
                "duplicate_events_deduplicated": dup_events,
                "episodes_created": episodes_created,
                "episodes_updated": episodes_updated,
                "episodes_reopened": episodes_reopened,
                "window_seconds": cfg.window_seconds,
                "max_gap_seconds": cfg.max_gap_seconds,
            },
            commit=False,
        )
        db.commit()
    except IntegrityError:
        db.rollback()
        raise
    except Exception:
        db.rollback()
        raise

    return CorrelationRunSummary(
        detections_scanned=len(candidates),
        detections_correlated=detections_correlated,
        detections_skipped_already_correlated=skipped_already,
        duplicate_events_deduplicated=dup_events,
        episodes_created=episodes_created,
        episodes_updated=episodes_updated,
        episodes_reopened=episodes_reopened,
        episode_ids=touched_episode_ids,
        config={
            "window_seconds": cfg.window_seconds,
            "max_gap_seconds": cfg.max_gap_seconds,
            "match_dst_port": cfg.match_dst_port,
            "batch_limit": cfg.batch_limit,
            "engine_version": CORRELATION_ENGINE_VERSION,
        },
    )


def transition_episode_status(
    db: Session,
    *,
    episode_id: uuid.UUID,
    target_status: str,
    actor_user: User,
    reason: str = "",
) -> Episode:
    """Apply validated, audited Episode lifecycle transitions cleanly within one transaction."""
    stmt = select(Episode).where(Episode.id == episode_id)
    if db.get_bind().dialect.name == "postgresql":
        stmt = stmt.with_for_update()
    ep = db.execute(stmt).scalar_one_or_none()
    if ep is None:
        raise CorrelationError(404, "episode_not_found", "Episode not found")

    if actor_user.role == "auditor":
        db.rollback()
        write_audit_event(
            db,
            actor_user_id=actor_user.id,
            action="episode_status_change_denied",
            resource_type="episode",
            resource_id=str(episode_id),
            outcome="denied",
            details_json={"reason": "auditor_read_only", "target_status": target_status},
        )
        raise CorrelationError(403, "auditor_read_only", "Auditors have read-only access")
    if actor_user.role == "analyst" and ep.owner_id != actor_user.id:
        db.rollback()
        write_audit_event(
            db,
            actor_user_id=actor_user.id,
            action="episode_status_change_denied",
            resource_type="episode",
            resource_id=str(episode_id),
            outcome="denied",
            details_json={"reason": "object_ownership_required", "target_status": target_status},
        )
        raise CorrelationError(403, "object_ownership_required", "Not authorized for this episode")

    if target_status == ep.status:
        return ep

    allowed = ALLOWED_EPISODE_TRANSITIONS.get(ep.status, frozenset())
    if target_status not in allowed:
        db.rollback()
        raise CorrelationError(
            409,
            "invalid_episode_transition",
            f"Invalid transition from '{ep.status}' to '{target_status}'",
        )

    is_reopen_closed = (
        ep.status == EpisodeStatus.CLOSED.value and target_status == EpisodeStatus.OPEN.value
    )
    if is_reopen_closed:
        if actor_user.role != "admin":
            db.rollback()
            write_audit_event(
                db,
                actor_user_id=actor_user.id,
                action="episode_reopen_denied",
                resource_type="episode",
                resource_id=str(episode_id),
                outcome="denied",
                details_json={"reason": "admin_required_for_reopen"},
            )
            raise CorrelationError(
                403,
                "admin_required_for_reopen",
                "Only administrators can reopen a closed episode",
            )
        if not reason.strip():
            db.rollback()
            raise CorrelationError(
                400,
                "reopen_reason_required",
                "Reopening a closed episode requires a non-empty reason",
            )
        ep.reopen_count += 1
        ep.closed_at = None
    elif target_status == EpisodeStatus.CLOSED.value:
        ep.closed_at = datetime.now(UTC)

    prev = ep.status
    ep.status = target_status
    _append_timeline(
        ep,
        event_type="status_changed",
        reason=reason.strip() or f"transition_{prev}_to_{target_status}",
        actor_user_id=actor_user.id,
        details={"from_status": prev, "to_status": target_status},
    )
    try:
        write_audit_event(
            db,
            actor_user_id=actor_user.id,
            action="episode_status_changed",
            resource_type="episode",
            resource_id=str(ep.id),
            outcome="success",
            details_json={"from_status": prev, "to_status": target_status, "reason": reason[:500]},
            commit=False,
        )
        db.commit()
    except Exception:
        db.rollback()
        raise
    db.refresh(ep)
    return ep


def promote_episode_to_incident(
    db: Session,
    *,
    episode_id: uuid.UUID,
    actor_user: User,
    title: str | None = None,
    summary: str = "",
) -> tuple[Incident, bool]:
    """Idempotently promote an Episode into an Incident with atomic rollback & audit logging."""
    stmt = select(Episode).where(Episode.id == episode_id)
    if db.get_bind().dialect.name == "postgresql":
        stmt = stmt.with_for_update()
    ep = db.execute(stmt).scalar_one_or_none()
    if ep is None:
        raise CorrelationError(404, "episode_not_found", "Episode not found")

    if actor_user.role == "auditor":
        db.rollback()
        write_audit_event(
            db,
            actor_user_id=actor_user.id,
            action="episode_promotion_denied",
            resource_type="episode",
            resource_id=str(episode_id),
            outcome="denied",
            details_json={"reason": "auditor_read_only"},
        )
        raise CorrelationError(403, "auditor_read_only", "Auditors cannot promote episodes")
    if actor_user.role == "analyst" and ep.owner_id != actor_user.id:
        db.rollback()
        write_audit_event(
            db,
            actor_user_id=actor_user.id,
            action="episode_promotion_denied",
            resource_type="episode",
            resource_id=str(episode_id),
            outcome="denied",
            details_json={"reason": "object_ownership_required"},
        )
        raise CorrelationError(403, "object_ownership_required", "Not authorized for this episode")

    if ep.incident_id is not None:
        existing_inc = db.get(Incident, ep.incident_id)
        if existing_inc is not None:
            return existing_inc, True

    case_num = f"CS-{datetime.now(UTC).strftime('%Y%m%d')}-{secrets.token_hex(4).upper()}"
    inc_title = (title or f"Correlated {ep.attack_family} activity on {ep.protocol}/{ep.dst_port or 'any'}").strip()[:256]
    inc_summary = (
        summary.strip()
        or f"Promoted from episode {ep.id} (evidence_tier={ep.evidence_tier}, flows={ep.flow_count}, detections={ep.detection_count}, correlation_strength={ep.correlation_strength})."
    )[:10_000]

    try:
        inc = Incident(
            case_number=case_num,
            title=inc_title,
            summary=inc_summary,
            severity=ep.severity,
            confidence=_finite_conf(ep.max_confidence),
            status="open",
            lead_analyst_id=actor_user.id,
            created_at=datetime.now(UTC),
        )
        db.add(inc)
        db.flush()

        # Link distinct IngestionJobs associated with the episode's detections as incident evidence
        job_ids_subq = (
            select(Detection.ingestion_id)
            .join(EpisodeDetection, EpisodeDetection.detection_id == Detection.id)
            .where(EpisodeDetection.episode_id == ep.id, Detection.ingestion_id.is_not(None))
            .distinct()
        )
        job_rows = db.execute(select(IngestionJob).where(IngestionJob.id.in_(job_ids_subq))).scalars().all()
        for job in job_rows:
            db.add(
                IncidentEvidenceLink(
                    incident_id=inc.id,
                    ingestion_job_id=job.id,
                    evidence_sha256=job.parquet_sha256 or job.file_sha256,
                    description=f"Auto-linked from promoted episode {ep.id}",
                    linked_by=actor_user.id,
                    linked_at=datetime.now(UTC),
                )
            )

        ep.incident_id = inc.id
        _append_timeline(
            ep,
            event_type="promoted_to_incident",
            reason="operator_incident_promotion",
            actor_user_id=actor_user.id,
            details={"incident_id": str(inc.id), "case_number": inc.case_number},
        )
        write_audit_event(
            db,
            actor_user_id=actor_user.id,
            action="episode_promoted_to_incident",
            resource_type="episode",
            resource_id=str(ep.id),
            outcome="success",
            details_json={
                "incident_id": str(inc.id),
                "case_number": inc.case_number,
                "evidence_jobs_linked": len(job_rows),
            },
            commit=False,
        )
        db.commit()
    except Exception:
        db.rollback()
        raise
    db.refresh(inc)
    return inc, False
