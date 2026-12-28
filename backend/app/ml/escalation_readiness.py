"""Data-readiness gate for D4.1 predictive escalation intelligence.

Honestly reports INSUFFICIENT_TRAINING_DATA whenever authorised longitudinal captures
and independently adjudicated escalation annotations do not meet minimum thresholds.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cybersentinel_core import (
    ESCALATION_EMBARGO_MINUTES,
    ESCALATION_HORIZONS_MINUTES,
    ESCALATION_SCHEMA_VERSION,
    MINIMUM_DATA_THRESHOLDS,
    ForecastStatus,
)
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.entities import (
    EntityWindowState,
    Episode,
    EscalationAnnotation,
    MLModel,
)


def _scan_local_data_dir(data_dir: Path | None = None) -> dict[str, Any]:
    root = data_dir or Path("data")
    if not root.exists():
        return {"exists": False, "file_count": 0, "capture_files": [], "total_bytes": 0}
    files = [
        p
        for p in root.rglob("*")
        if p.is_file() and p.name != ".gitkeep"
    ]
    return {
        "exists": True,
        "file_count": len(files),
        "capture_files": [str(p.relative_to(root)) for p in files[:25]],
        "total_bytes": sum(p.stat().st_size for p in files),
    }


def assess_escalation_data_readiness(
    db: Session,
    *,
    owner_id: uuid.UUID | None = None,
    is_admin: bool = False,
    data_dir: Path | None = None,
) -> dict[str, Any]:
    """Compute machine-readable D4.1 data & model readiness assessment."""
    ann_q = select(EscalationAnnotation)
    ep_q = select(func.count(Episode.id))
    win_q = select(func.count(EntityWindowState.id))
    if not is_admin and owner_id is not None:
        ann_q = ann_q.where(EscalationAnnotation.owner_id == owner_id)
        ep_q = ep_q.where(Episode.owner_id == owner_id)
        win_q = win_q.where(EntityWindowState.owner_id == owner_id)

    annotations = db.execute(ann_q).scalars().all()
    episode_count = int(db.execute(ep_q).scalar_one() or 0)
    window_count = int(db.execute(win_q).scalar_one() or 0)

    positive_count = sum(1 for a in annotations if a.label == "observed_escalation")
    negative_count = sum(1 for a in annotations if a.label == "no_observed_escalation")
    unknown_count = sum(1 for a in annotations if a.label == "unknown_insufficient_evidence")
    distinct_entities = len({str(a.entity_ip) for a in annotations})
    distinct_labeled_episodes = len({a.episode_id for a in annotations if a.episode_id is not None})

    approved_models = (
        db.execute(
            select(MLModel).where(
                MLModel.task_type == "escalation",
                MLModel.approval_status == "approved",
                MLModel.is_active.is_(True),
            )
        )
        .scalars()
        .all()
    )

    blockers: list[str] = []
    if distinct_labeled_episodes < MINIMUM_DATA_THRESHOLDS.min_total_episodes:
        blockers.append(
            f"labeled_episodes={distinct_labeled_episodes} < required={MINIMUM_DATA_THRESHOLDS.min_total_episodes}"
        )
    if positive_count < MINIMUM_DATA_THRESHOLDS.min_positive_episodes:
        blockers.append(
            f"observed_escalation={positive_count} < required={MINIMUM_DATA_THRESHOLDS.min_positive_episodes}"
        )
    if negative_count < MINIMUM_DATA_THRESHOLDS.min_negative_episodes:
        blockers.append(
            f"no_observed_escalation={negative_count} < required={MINIMUM_DATA_THRESHOLDS.min_negative_episodes}"
        )
    if distinct_entities < MINIMUM_DATA_THRESHOLDS.min_distinct_entities:
        blockers.append(
            f"distinct_entities={distinct_entities} < required={MINIMUM_DATA_THRESHOLDS.min_distinct_entities}"
        )
    if not approved_models:
        blockers.append("no_approved_active_escalation_model")

    local_data = _scan_local_data_dir(data_dir)
    if local_data["file_count"] == 0:
        blockers.append("no_authorised_longitudinal_capture_files_in_data_dir")

    data_ready = len(blockers) == 0
    status = (
        ForecastStatus.FORECAST_AVAILABLE.value
        if data_ready
        else ForecastStatus.INSUFFICIENT_TRAINING_DATA.value
    )

    return {
        "schema_version": ESCALATION_SCHEMA_VERSION,
        "assessed_at_utc": datetime.now(UTC).isoformat(),
        "status": status,
        "production_approval_allowed": data_ready,
        "horizons_minutes": list(ESCALATION_HORIZONS_MINUTES),
        "required_embargo_minutes": ESCALATION_EMBARGO_MINUTES,
        "counts": {
            "episodes_total": episode_count,
            "entity_window_states_total": window_count,
            "annotations_total": len(annotations),
            "distinct_labeled_episodes": distinct_labeled_episodes,
            "observed_escalation": positive_count,
            "no_observed_escalation": negative_count,
            "unknown_insufficient_evidence": unknown_count,
            "distinct_annotated_entities": distinct_entities,
            "approved_escalation_models": len(approved_models),
        },
        "thresholds": {
            "min_total_episodes": MINIMUM_DATA_THRESHOLDS.min_total_episodes,
            "min_positive_episodes": MINIMUM_DATA_THRESHOLDS.min_positive_episodes,
            "min_negative_episodes": MINIMUM_DATA_THRESHOLDS.min_negative_episodes,
            "min_distinct_entities": MINIMUM_DATA_THRESHOLDS.min_distinct_entities,
            "min_observation_coverage_minutes": MINIMUM_DATA_THRESHOLDS.min_observation_coverage_minutes,
            "min_embargo_minutes": MINIMUM_DATA_THRESHOLDS.min_embargo_minutes,
        },
        "local_data_inventory": local_data,
        "blockers": blockers,
        "dataset_policy_notes": [
            "TON_IoT, UNSW-NB15, and CICIDS2017 do NOT automatically provide valid escalation ground truth.",
            "unknown_insufficient_evidence and right-censored episodes are never silently treated as negatives.",
            "Synthetic fixtures are restricted to deterministic software tests and never claim real-world accuracy.",
        ],
    }
