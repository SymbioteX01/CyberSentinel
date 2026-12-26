"""Safe versioned ML model artifact storage, SHA-256 integrity, and approval loading.

Security invariants:
- NEVER uses pickle, joblib, marshal, or dynamic code execution.
- Rejects path traversal (`..`, slashes, symlinks, untrusted roots).
- Production loading enforces BOTH database `approval_status == 'approved'` AND
  runtime SHA-256 verification against the database `artifact_sha256` record (never
  trusting an adjacent file hash alone).
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from cybersentinel_core import (
    FeatureCompatibilityError,
    ModelApprovalStatus,
    validate_contract_compatibility,
)

from app.ml.models_runtime import MODEL_FORMAT_VERSION, PureNumpyModelRuntime
from app.models.entities import MLModel

_SAFE_SLUG_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")
_SAFE_ARTIFACT_URI_RE = re.compile(
    r"^([a-zA-Z0-9][a-zA-Z0-9._-]{0,63})/([a-zA-Z0-9][a-zA-Z0-9._-]{0,63})/model_artifact\.json$"
)


class ArtifactSecurityError(ValueError):
    """Raised when an artifact fails path safety, SHA-256, schema, or approval checks."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def validate_slug(value: str, label: str) -> str:
    if not isinstance(value, str) or not _SAFE_SLUG_RE.match(value) or ".." in value:
        raise ArtifactSecurityError("invalid_identifier", f"Unsafe {label}: {value!r}")
    return value


def resolve_safe_artifact_path(models_root: str | Path, artifact_uri: str) -> Path:
    """Resolve `name/version/model_artifact.json` strictly inside `models_root`."""
    m = _SAFE_ARTIFACT_URI_RE.match(artifact_uri or "")
    if not m or ".." in artifact_uri:
        raise ArtifactSecurityError("unsafe_artifact_path", "Artifact URI violates strict layout rules")

    root_raw = Path(models_root)
    if root_raw.is_symlink():
        raise ArtifactSecurityError("symlink_forbidden", "Symlinks are forbidden for models root")
    root = root_raw.resolve()
    name, version = m.group(1), m.group(2)
    validate_slug(name, "model_name")
    validate_slug(version, "model_version")

    name_dir = root / name
    model_dir = name_dir / version
    artifact_path = model_dir / "model_artifact.json"
    if name_dir.is_symlink() or model_dir.is_symlink() or artifact_path.is_symlink():
        raise ArtifactSecurityError("symlink_forbidden", "Symlinks are forbidden in model store")

    resolved = artifact_path.resolve()
    if not resolved.is_relative_to(root):
        raise ArtifactSecurityError("path_traversal_detected", "Artifact escapes models root")
    return resolved


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while chunk := fh.read(65_536):
            h.update(chunk)
    return h.hexdigest()


def save_model_artifact(
    *,
    models_root: str | Path,
    artifact: dict[str, Any],
    model_card: dict[str, Any],
) -> tuple[str, str, Path]:
    """Save verified JSON artifact + model card cleanly. Returns (artifact_uri, sha256, card_path)."""
    root = Path(models_root).resolve()
    name = validate_slug(str(artifact.get("name", "")), "model_name")
    version = validate_slug(str(artifact.get("version", "")), "model_version")
    if artifact.get("format_version") != MODEL_FORMAT_VERSION:
        raise ArtifactSecurityError("invalid_format", "Unsupported artifact format version")

    target_dir = root / name / version
    target_dir.mkdir(parents=True, exist_ok=True)
    if (
        (root / name).is_symlink()
        or target_dir.is_symlink()
        or not target_dir.resolve().is_relative_to(root)
    ):
        raise ArtifactSecurityError("unsafe_artifact_path", "Model directory escapes models root")

    artifact_path = target_dir / "model_artifact.json"
    card_path = target_dir / "model_card.json"

    artifact_bytes = json.dumps(artifact, indent=2, sort_keys=True).encode("utf-8")
    artifact_sha = hashlib.sha256(artifact_bytes).hexdigest()
    artifact_path.write_bytes(artifact_bytes)

    card_payload = dict(model_card)
    card_payload["artifact_sha256"] = artifact_sha
    card_payload["format_version"] = MODEL_FORMAT_VERSION
    card_path.write_bytes(json.dumps(card_payload, indent=2, sort_keys=True).encode("utf-8"))

    artifact_uri = f"{name}/{version}/model_artifact.json"
    return artifact_uri, artifact_sha, card_path


def verify_and_load_model_runtime(
    *,
    models_root: str | Path,
    model_record: MLModel,
    require_approved: bool = True,
) -> PureNumpyModelRuntime:
    """Verify approval state, path boundary, SHA-256 digest, and schema before loading."""
    if require_approved:
        if model_record.approval_status != ModelApprovalStatus.APPROVED.value:
            raise ArtifactSecurityError(
                "model_not_approved",
                f"Model {model_record.name}:{model_record.version} has approval_status="
                f"'{model_record.approval_status}'; only 'approved' models can run in production",
            )
        if not model_record.is_active:
            raise ArtifactSecurityError(
                "model_not_active",
                f"Model {model_record.name}:{model_record.version} is not active",
            )

    artifact_path = resolve_safe_artifact_path(models_root, model_record.artifact_uri)
    if not artifact_path.is_file():
        raise ArtifactSecurityError(
            "artifact_missing",
            f"Verified artifact missing for model {model_record.name}:{model_record.version}",
        )

    actual_sha = sha256_file(artifact_path)
    if actual_sha != model_record.artifact_sha256:
        raise ArtifactSecurityError(
            "artifact_sha256_mismatch",
            f"Artifact SHA-256 mismatch for {model_record.name}:{model_record.version}",
        )

    try:
        payload = json.loads(artifact_path.read_text(encoding="utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ArtifactSecurityError("corrupted_artifact", f"Corrupted JSON artifact: {exc}") from exc

    if not isinstance(payload, dict) or payload.get("format_version") != MODEL_FORMAT_VERSION:
        raise ArtifactSecurityError("unsupported_model_format", "Unsupported artifact format version")

    if payload.get("name") != model_record.name or payload.get("version") != model_record.version:
        raise ArtifactSecurityError("metadata_mismatch", "Artifact name/version mismatches DB row")
    if (
        payload.get("algorithm") != model_record.algorithm
        or payload.get("task_type") != model_record.task_type
    ):
        raise ArtifactSecurityError("metadata_mismatch", "Artifact algorithm/task mismatches DB row")

    if not model_record.feature_schema_version or not payload.get("feature_schema_version"):
        raise ArtifactSecurityError(
            "schema_version_missing",
            "Model DB record and artifact payload must both declare feature_schema_version",
        )
    if not payload.get("feature_profile") or not payload.get("feature_names"):
        raise ArtifactSecurityError(
            "schema_contract_missing",
            "Artifact payload must explicitly declare feature_profile and feature_names",
        )

    try:
        runtime = PureNumpyModelRuntime(payload)
        validate_contract_compatibility(
            expected_schema_version=model_record.feature_schema_version,
            expected_profile=runtime.profile,
            expected_feature_names=runtime.feature_names,
            actual_schema_version=str(payload["feature_schema_version"]),
            actual_profile=str(payload["feature_profile"]),
            actual_feature_names=list(payload["feature_names"]),
        )
        validate_contract_compatibility(
            expected_schema_version=model_record.feature_schema_version,
            expected_profile=runtime.profile,
            expected_feature_names=runtime.feature_names,
            actual_schema_version=runtime.schema_version,
            actual_profile=model_record.feature_profile,
            actual_feature_names=model_record.feature_names_json or list(runtime.feature_names),
        )
    except (FeatureCompatibilityError, KeyError, TypeError, ValueError) as exc:
        code = getattr(exc, "reason", None) or getattr(exc, "code", "schema_compatibility_mismatch")
        raise ArtifactSecurityError(code, str(exc)) from exc
    return runtime


def check_model_artifact_status(models_root: str | Path, model_record: MLModel) -> dict[str, Any]:
    """Read-only compatibility and integrity status check (never exposes full local path)."""
    try:
        artifact_path = resolve_safe_artifact_path(models_root, model_record.artifact_uri)
        exists = artifact_path.is_file()
    except ArtifactSecurityError as exc:
        return {
            "artifact_exists": False,
            "sha256_verified": False,
            "schema_compatible": False,
            "loadable_for_inference": False,
            "reason": exc.code,
        }

    if not exists:
        return {
            "artifact_exists": False,
            "sha256_verified": False,
            "schema_compatible": False,
            "loadable_for_inference": False,
            "reason": "artifact_missing",
        }

    sha_ok = sha256_file(artifact_path) == model_record.artifact_sha256
    if not sha_ok:
        return {
            "artifact_exists": True,
            "sha256_verified": False,
            "schema_compatible": False,
            "loadable_for_inference": False,
            "reason": "artifact_sha256_mismatch",
        }

    try:
        verify_and_load_model_runtime(
            models_root=models_root,
            model_record=model_record,
            require_approved=False,
        )
        schema_ok = True
        reason = None
    except (ArtifactSecurityError, ValueError) as exc:
        schema_ok = False
        reason = getattr(exc, "code", "schema_incompatible")

    loadable = (
        sha_ok
        and schema_ok
        and model_record.approval_status == ModelApprovalStatus.APPROVED.value
        and bool(model_record.is_active)
    )
    return {
        "artifact_exists": True,
        "sha256_verified": sha_ok,
        "schema_compatible": schema_ok,
        "loadable_for_inference": loadable,
        "reason": reason
        or (
            None
            if loadable
            else f"approval_status={model_record.approval_status},is_active={model_record.is_active}"
        ),
    }
