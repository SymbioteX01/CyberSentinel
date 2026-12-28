"""Tests for scripts/release_manifest.py (SBOM & release manifest validation)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

_SCRIPTS_DIR = Path(__file__).resolve().parents[2] / "scripts"
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from release_manifest import (
    MANIFEST_FILENAME,
    MANIFEST_FORMAT,
    ReleaseValidationError,
    build_release_manifest,
    generate_frontend_sbom,
    generate_python_sbom,
    validate_sbom,
    verify_release_manifest,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
DUMMY_SHA = "a" * 40


def test_sbom_generation_and_validation_against_real_repo() -> None:
    py_sbom = generate_python_sbom(REPO_ROOT, app_version="v2.0.0-alpha", git_commit_sha=DUMMY_SHA)
    fe_sbom = generate_frontend_sbom(REPO_ROOT, app_version="v2.0.0-alpha", git_commit_sha=DUMMY_SHA)
    py_info = validate_sbom(py_sbom, expected_commit=DUMMY_SHA)
    fe_info = validate_sbom(fe_sbom, expected_commit=DUMMY_SHA)
    assert py_info["component_count"] >= 15
    assert fe_info["component_count"] >= 50


def test_build_and_verify_release_manifest(tmp_path: Path) -> None:
    art_dir = tmp_path / "artifacts"
    art_dir.mkdir()
    (art_dir / "cybersentinel-python.cdx.json").write_text('{"ok": true}\n', encoding="utf-8")
    m = build_release_manifest(
        REPO_ROOT,
        art_dir,
        release_version="v2.0.0-alpha",
        git_commit_sha=DUMMY_SHA,
        build_workflow="ci-test",
    )
    assert m["format"] == MANIFEST_FORMAT
    assert "backend/requirements.txt" in m["lockfile_hashes"]
    assert "frontend/package-lock.json" in m["lockfile_hashes"]
    res = verify_release_manifest(art_dir)
    assert res["status"] == "verified"
    assert res["artifact_count"] == 1
    assert res["authenticity_status"] == "unsigned_sha256_integrity_only"


def test_verify_rejects_tampered_artifact_and_invalid_version(tmp_path: Path) -> None:
    art_dir = tmp_path / "artifacts"
    art_dir.mkdir()
    target = art_dir / "bundle.tar"
    target.write_text("clean\n", encoding="utf-8")
    build_release_manifest(
        REPO_ROOT, art_dir, release_version="v2.0.0", git_commit_sha=DUMMY_SHA
    )
    target.write_text("tampered\n", encoding="utf-8")
    with pytest.raises(ReleaseValidationError, match="Size mismatch|SHA-256 mismatch"):
        verify_release_manifest(art_dir)

    with pytest.raises(ReleaseValidationError, match="Invalid SemVer"):
        build_release_manifest(
            REPO_ROOT, art_dir, release_version="not-a-version", git_commit_sha=DUMMY_SHA
        )


def test_verify_rejects_duplicate_entries(tmp_path: Path) -> None:
    art_dir = tmp_path / "artifacts"
    art_dir.mkdir()
    (art_dir / "a.txt").write_text("hello", encoding="utf-8")
    build_release_manifest(
        REPO_ROOT, art_dir, release_version="v2.0.0", git_commit_sha=DUMMY_SHA
    )
    mp = art_dir / MANIFEST_FILENAME
    m = json.loads(mp.read_text(encoding="utf-8"))
    m["artifacts"].append(m["artifacts"][0])
    mp.write_text(json.dumps(m), encoding="utf-8")
    with pytest.raises(ReleaseValidationError, match="Duplicate artifact entry"):
        verify_release_manifest(art_dir)
