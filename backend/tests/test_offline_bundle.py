"""Unit and adversarial tests for scripts/offline_bundle.py."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

_SCRIPTS_DIR = Path(__file__).resolve().parents[2] / "scripts"
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from offline_bundle import (
    MANIFEST_FILENAME,
    MANIFEST_FORMAT,
    BundleValidationError,
    build_manifest,
    verify_bundle,
)


def _create_sample_bundle(root: Path) -> Path:
    (root / "config").mkdir(parents=True, exist_ok=True)
    (root / "config" / ".env.example").write_text("CS_OFFLINE_MODE=true\n", encoding="utf-8")
    (root / "images.txt").write_text("postgres:16-alpine\n", encoding="utf-8")
    build_manifest(root, app_version="2.0.0-alpha", profile="offline")
    return root


def test_build_and_verify_valid_bundle(tmp_path: Path) -> None:
    bundle = _create_sample_bundle(tmp_path / "bundle")
    result = verify_bundle(bundle)
    assert result["status"] == "verified"
    assert result["format"] == MANIFEST_FORMAT
    assert result["authenticity_status"] == "unsigned_sha256_integrity_only"
    assert result["file_count"] == 2


def test_verify_rejects_modified_file(tmp_path: Path) -> None:
    bundle = _create_sample_bundle(tmp_path / "bundle")
    (bundle / "images.txt").write_text("tampered\n", encoding="utf-8")
    with pytest.raises(BundleValidationError, match="Size mismatch|SHA-256 mismatch"):
        verify_bundle(bundle)


def test_verify_rejects_missing_file(tmp_path: Path) -> None:
    bundle = _create_sample_bundle(tmp_path / "bundle")
    (bundle / "images.txt").unlink()
    with pytest.raises(BundleValidationError, match="Missing bundle file"):
        verify_bundle(bundle)


def test_verify_rejects_unexpected_extra_file(tmp_path: Path) -> None:
    bundle = _create_sample_bundle(tmp_path / "bundle")
    (bundle / "rogue.sh").write_text("echo bad\n", encoding="utf-8")
    with pytest.raises(BundleValidationError, match="Unexpected unmanifested files"):
        verify_bundle(bundle)


@pytest.mark.parametrize("bad_path", ["../escape.txt", "/etc/passwd", "a\\b.txt", "C:/win.txt"])
def test_verify_rejects_path_traversal(tmp_path: Path, bad_path: str) -> None:
    bundle = _create_sample_bundle(tmp_path / "bundle")
    manifest_path = bundle / MANIFEST_FILENAME
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["files"].append({"path": bad_path, "size_bytes": 1, "sha256": "0" * 64})
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(BundleValidationError, match="Unsafe manifest path"):
        verify_bundle(bundle)


def test_verify_rejects_unsupported_format(tmp_path: Path) -> None:
    bundle = _create_sample_bundle(tmp_path / "bundle")
    manifest_path = bundle / MANIFEST_FILENAME
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["format"] = "unknown_v99"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(BundleValidationError, match="Unsupported manifest format"):
        verify_bundle(bundle)
