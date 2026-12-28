"""Reproducible, offline-first dataset acquisition manifest & validation framework (D4.2).

Design invariants:
- Streaming SHA-256 hashing; never loads large captures into memory.
- Strict path-traversal protection for all referenced files.
- NEVER downloads restricted datasets automatically or uploads sensitive telemetry.
- Honestly flags whether a dataset genuinely supports escalation forecasting ground truth.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Any

from cybersentinel_core import (
    ESCALATION_EMBARGO_MINUTES,
    ESCALATION_HORIZONS_MINUTES,
    MINIMUM_DATA_THRESHOLDS,
    ForecastStatus,
)

from app.ml.escalation_evaluation import evaluate_escalation_predictions
from app.ml.escalation_models import (
    BaseRateBaseline,
    DiscreteTimeLogisticHazardModel,
    EscalationTrainingExample,
    PersistenceBaseline,
    SmoothedMarkovBaseline,
    build_escalation_splits,
)

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_HASH_CHUNK_BYTES = 1024 * 1024  # 1 MiB bounded read


class ManifestValidationError(ValueError):
    """Raised when a dataset acquisition manifest violates integrity or safety rules."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def validate_safe_relative_path(raw_path: str) -> str:
    """Ensure a manifest file path is relative, normalized, and free of traversal."""
    if not raw_path or "\x00" in raw_path:
        raise ManifestValidationError("invalid_path", "Empty or NUL-containing path")
    if "\\" in raw_path:
        raw_path = raw_path.replace("\\", "/")
    if raw_path.startswith("/") or re.match(r"^[A-Za-z]:", raw_path):
        raise ManifestValidationError("absolute_path_rejected", f"Absolute path rejected: {raw_path!r}")
    p = PurePosixPath(raw_path)
    if any(part == ".." for part in p.parts):
        raise ManifestValidationError("path_traversal_rejected", f"Path traversal rejected: {raw_path!r}")
    norm = str(p)
    if norm in {"", "."}:
        raise ManifestValidationError("invalid_path", "Path must reference a file")
    return norm


def compute_file_sha256_streaming(file_path: Path) -> tuple[str, int]:
    """Compute SHA-256 and byte length using bounded 1 MiB streaming reads."""
    digest = hashlib.sha256()
    total = 0
    with file_path.open("rb") as fh:
        while True:
            chunk = fh.read(_HASH_CHUNK_BYTES)
            if not chunk:
                break
            digest.update(chunk)
            total += len(chunk)
    return digest.hexdigest(), total


@dataclass(frozen=True)
class DatasetSourceFile:
    relative_path: str
    sha256: str
    size_bytes: int
    source_format: str  # zeek_json | suricata_eve | pcap | csv


@dataclass(frozen=True)
class DatasetAcquisitionManifest:
    dataset_name: str
    dataset_version: str
    source_location: str
    licence: str
    collection_permission_ref: str
    acquired_at_utc: str
    files: tuple[DatasetSourceFile, ...]
    timestamp_timezone: str | None = None
    timestamp_dayfirst: bool | None = None
    has_independent_escalation_labels: bool = False
    label_adjudication_protocol: str | None = None
    processing_history: tuple[str, ...] = field(default_factory=tuple)
    known_limitations: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return {
            "manifest_schema": "cybersentinel_dataset_manifest_v1",
            "dataset_name": self.dataset_name,
            "dataset_version": self.dataset_version,
            "source_location": self.source_location,
            "licence": self.licence,
            "collection_permission_ref": self.collection_permission_ref,
            "acquired_at_utc": self.acquired_at_utc,
            "timestamp_timezone": self.timestamp_timezone,
            "timestamp_dayfirst": self.timestamp_dayfirst,
            "has_independent_escalation_labels": self.has_independent_escalation_labels,
            "label_adjudication_protocol": self.label_adjudication_protocol,
            "processing_history": list(self.processing_history),
            "known_limitations": list(self.known_limitations),
            "files": [
                {
                    "relative_path": f.relative_path,
                    "sha256": f.sha256,
                    "size_bytes": f.size_bytes,
                    "source_format": f.source_format,
                }
                for f in self.files
            ],
        }

    def manifest_sha256(self) -> str:
        canonical = json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def validate_manifest_dict(data: dict[str, Any]) -> DatasetAcquisitionManifest:
    """Validate an untrusted dataset acquisition manifest dictionary."""
    required = ("dataset_name", "dataset_version", "source_location", "licence", "collection_permission_ref", "acquired_at_utc", "files")
    for key in required:
        if not data.get(key):
            raise ManifestValidationError("missing_field", f"Missing required manifest field: {key}")

    raw_files = data["files"]
    if not isinstance(raw_files, list) or len(raw_files) == 0:
        raise ManifestValidationError("invalid_files", "Manifest must include at least one file entry")

    allowed_formats = {"zeek_json", "suricata_eve", "pcap", "csv"}
    files: list[DatasetSourceFile] = []
    seen_paths: set[str] = set()
    for entry in raw_files:
        if not isinstance(entry, dict):
            raise ManifestValidationError("invalid_file_entry", "Each file entry must be an object")
        rel = validate_safe_relative_path(str(entry.get("relative_path", "")))
        if rel in seen_paths:
            raise ManifestValidationError("duplicate_file_path", f"Duplicate manifest file path: {rel}")
        seen_paths.add(rel)

        sha = str(entry.get("sha256", "")).lower()
        if not _SHA256_RE.match(sha):
            raise ManifestValidationError("invalid_sha256", f"Invalid SHA-256 digest for {rel}")

        size = entry.get("size_bytes")
        if not isinstance(size, int) or size < 0:
            raise ManifestValidationError("invalid_size", f"Invalid size_bytes for {rel}")

        fmt = str(entry.get("source_format", "")).lower()
        if fmt not in allowed_formats:
            raise ManifestValidationError("unsupported_format", f"Unsupported source_format {fmt!r} for {rel}")

        files.append(DatasetSourceFile(relative_path=rel, sha256=sha, size_bytes=size, source_format=fmt))

    return DatasetAcquisitionManifest(
        dataset_name=str(data["dataset_name"]).strip()[:128],
        dataset_version=str(data["dataset_version"]).strip()[:64],
        source_location=str(data["source_location"]).strip()[:512],
        licence=str(data["licence"]).strip()[:128],
        collection_permission_ref=str(data["collection_permission_ref"]).strip()[:256],
        acquired_at_utc=str(data["acquired_at_utc"]).strip(),
        timestamp_timezone=str(data["timestamp_timezone"]).strip() if data.get("timestamp_timezone") else None,
        timestamp_dayfirst=bool(data["timestamp_dayfirst"]) if data.get("timestamp_dayfirst") is not None else None,
        has_independent_escalation_labels=bool(data.get("has_independent_escalation_labels", False)),
        label_adjudication_protocol=str(data["label_adjudication_protocol"]).strip() if data.get("label_adjudication_protocol") else None,
        processing_history=tuple(str(x) for x in (data.get("processing_history") or [])),
        known_limitations=tuple(str(x) for x in (data.get("known_limitations") or [])),
        files=tuple(files),
    )


def verify_manifest_files_on_disk(manifest: DatasetAcquisitionManifest, data_root: Path) -> dict[str, Any]:
    """Verify every file referenced by manifest exists within data_root and matches SHA-256 + size."""
    root = data_root.resolve()
    verified: list[str] = []
    mismatches: list[dict[str, Any]] = []

    for f in manifest.files:
        safe_rel = validate_safe_relative_path(f.relative_path)
        target = (root / safe_rel).resolve()
        if root not in target.parents:
            raise ManifestValidationError("path_escape", f"Resolved path escapes data_root: {safe_rel}")
        if not target.is_file():
            mismatches.append({"path": safe_rel, "reason": "missing_file"})
            continue
        actual_sha, actual_size = compute_file_sha256_streaming(target)
        if actual_sha != f.sha256 or actual_size != f.size_bytes:
            mismatches.append(
                {
                    "path": safe_rel,
                    "reason": "integrity_mismatch",
                    "expected_sha256": f.sha256,
                    "actual_sha256": actual_sha,
                    "expected_size": f.size_bytes,
                    "actual_size": actual_size,
                }
            )
        else:
            verified.append(safe_rel)

    return {
        "valid": len(mismatches) == 0,
        "verified_count": len(verified),
        "mismatches": mismatches,
        "manifest_sha256": manifest.manifest_sha256(),
    }


def get_dataset_suitability_catalog() -> list[dict[str, Any]]:
    """Audited suitability matrix for candidate cybersecurity datasets (D4.2)."""
    return [
        {
            "dataset": "TON_IoT",
            "source_type": "public_research",
            "licence": "CC-BY-4.0 (verify current UNSW terms before redistribution)",
            "temporal_continuity": "moderate",
            "timestamp_quality": "epoch/mixed; requires verification per capture",
            "entity_identity": "present (src_ip/dst_ip)",
            "escalation_ground_truth": "not_directly_suitable_for_escalation_labels",
            "recommended_use": "Flow detection (D1) and parser compatibility only; not valid escalation ground truth without independent adjudication.",
        },
        {
            "dataset": "UNSW-NB15",
            "source_type": "public_research",
            "licence": "Academic research use (verify UNSW terms)",
            "temporal_continuity": "limited (short synthetic attack sessions)",
            "timestamp_quality": "epoch seconds",
            "entity_identity": "present (src_ip/dst_ip)",
            "escalation_ground_truth": "not_directly_suitable_for_escalation_labels",
            "recommended_use": "Flow classification benchmarking (D1); lacks multi-stage longitudinal escalation adjudication.",
        },
        {
            "dataset": "CICIDS2017 (Cleaned)",
            "source_type": "public_research",
            "licence": "Academic research use (UNB CIC)",
            "temporal_continuity": "day-level lab captures",
            "timestamp_quality": "slash-formatted local time (requires explicit dayfirst=True + source_tz=America/Moncton)",
            "entity_identity": "present",
            "escalation_ground_truth": "not_directly_suitable_for_escalation_labels",
            "recommended_use": "Flow classification & timestamp-parsing verification; known CICFlowMeter defects and scripted attack schedule prevent forecasting claims.",
        },
        {
            "dataset": "CTU-13",
            "source_type": "public_research",
            "licence": "Creative Commons / Academic (verify capture licence)",
            "temporal_continuity": "hours-long botnet captures",
            "timestamp_quality": "good (Zeek/argus/PCAP)",
            "entity_identity": "present",
            "escalation_ground_truth": "requires_independent_adjudication",
            "recommended_use": "Candidate for controlled experimental temporal testing ONLY after explicit manual escalation adjudication and censoring review.",
        },
        {
            "dataset": "Authorised Organisational Longitudinal Zeek/Suricata",
            "source_type": "authorised_pilot",
            "licence": "Organisation-specific internal authorisation required",
            "temporal_continuity": "high (continuous multi-day/week)",
            "timestamp_quality": "high (UTC epoch/ISO-8601)",
            "entity_identity": "high (tenant-scoped internal IPs)",
            "escalation_ground_truth": "valid_when_human_adjudicated",
            "recommended_use": "Primary valid source for D4.2/D4.3 predictive escalation training and holdout validation via D3.5 escalation_annotations.",
        },
    ]


def run_escalation_validation_report(
    examples: list[EscalationTrainingExample],
    *,
    feature_names: tuple[str, ...],
    embargo_minutes: int = ESCALATION_EMBARGO_MINUTES,
    dataset_label: str = "unspecified",
    is_synthetic_software_test: bool = False,
) -> dict[str, Any]:
    """Run leak-free embargoed validation comparing D4.1 logistic hazard against baselines.

    Fails closed with INSUFFICIENT_TRAINING_DATA when real-world data thresholds are not met.
    """
    pos_cnt = sum(1 for e in examples if e.label == "observed_escalation")
    neg_cnt = sum(1 for e in examples if e.label == "no_observed_escalation")
    unk_cnt = sum(1 for e in examples if e.label == "unknown_insufficient_evidence")
    distinct_eps = len({e.episode_id for e in examples if e.label in {"observed_escalation", "no_observed_escalation"}})
    distinct_ents = len({e.entity_key for e in examples if e.label in {"observed_escalation", "no_observed_escalation"}})

    meets_thresholds = (
        distinct_eps >= MINIMUM_DATA_THRESHOLDS.min_total_episodes
        and pos_cnt >= MINIMUM_DATA_THRESHOLDS.min_positive_episodes
        and neg_cnt >= MINIMUM_DATA_THRESHOLDS.min_negative_episodes
        and distinct_ents >= MINIMUM_DATA_THRESHOLDS.min_distinct_entities
    )

    if not examples or (not is_synthetic_software_test and not meets_thresholds):
        return {
            "status": ForecastStatus.INSUFFICIENT_TRAINING_DATA.value,
            "dataset_label": dataset_label,
            "evaluated_at_utc": datetime.now(UTC).isoformat(),
            "production_approval_eligible": False,
            "counts": {
                "labeled_episodes": distinct_eps,
                "observed_escalation": pos_cnt,
                "no_observed_escalation": neg_cnt,
                "unknown_excluded": unk_cnt,
                "distinct_entities": distinct_ents,
            },
            "reason": "Minimum independently adjudicated data thresholds not met; validation withheld.",
        }

    split = build_escalation_splits(examples, embargo_minutes=embargo_minutes)
    train_exs = [examples[i] for i in split.train_indices]
    val_exs = [examples[i] for i in split.val_indices]
    if not train_exs or not val_exs:
        return {
            "status": ForecastStatus.INSUFFICIENT_TRAINING_DATA.value,
            "dataset_label": dataset_label,
            "evaluated_at_utc": datetime.now(UTC).isoformat(),
            "production_approval_eligible": False,
            "split_manifest_sha256": split.manifest_sha256,
            "reason": "Embargoed temporal/group split produced empty train or validation partition.",
        }

    t0 = time.perf_counter()
    model = DiscreteTimeLogisticHazardModel.fit(train_exs, feature_names=feature_names)
    base_rate = BaseRateBaseline.fit(train_exs)
    persistence = PersistenceBaseline()
    markov = SmoothedMarkovBaseline.fit(train_exs)
    train_ms = round((time.perf_counter() - t0) * 1000.0, 3)

    t1 = time.perf_counter()
    model_preds = [model.predict_hazards_and_probs(ex.feature_values)[1] for ex in val_exs]
    infer_ms = round((time.perf_counter() - t1) * 1000.0, 3)
    br_probs = base_rate.predict_probs()
    mk_probs = markov.predict_probs()
    pers_preds = [persistence.predict_probs(ex.feature_values) for ex in val_exs]

    horizon_reports: dict[str, Any] = {}
    for h in ESCALATION_HORIZONS_MINUTES:
        key = f"p_{h}m"
        y_h = [
            1
            if (
                ex.label == "observed_escalation"
                and ex.time_to_escalation_minutes is not None
                and ex.time_to_escalation_minutes <= h
            )
            else 0
            for ex in val_exs
        ]
        # Exclude right-censored negatives whose follow-up < h
        keep = [
            idx
            for idx, ex in enumerate(val_exs)
            if ex.label == "observed_escalation" or ex.observation_followup_minutes >= h
        ]
        if not keep:
            horizon_reports[key] = {"status": "no_uncensored_validation_rows"}
            continue
        horizon_reports[key] = evaluate_escalation_predictions(
            [y_h[i] for i in keep],
            [model_preds[i][key] for i in keep],
            [br_probs[key] for _ in keep],
            [pers_preds[i][key] for i in keep],
            horizon_minutes=h,
        )
        horizon_reports[key]["markov_baseline_prob"] = mk_probs[key]

    return {
        "status": "SYNTHETIC_SOFTWARE_TEST_ONLY" if is_synthetic_software_test else "VALIDATED",
        "dataset_label": dataset_label,
        "evaluated_at_utc": datetime.now(UTC).isoformat(),
        "production_approval_eligible": bool(meets_thresholds and not is_synthetic_software_test),
        "model_artifact_sha256": model.artifact_sha256(),
        "split_manifest_sha256": split.manifest_sha256,
        "embargo_minutes": split.embargo_minutes,
        "train_count": len(train_exs),
        "val_count": len(val_exs),
        "excluded_unknown_count": len(split.excluded_unknown_indices),
        "excluded_embargo_count": len(split.excluded_embargo_indices),
        "train_latency_ms": train_ms,
        "val_inference_latency_ms": infer_ms,
        "horizons": horizon_reports,
    }
