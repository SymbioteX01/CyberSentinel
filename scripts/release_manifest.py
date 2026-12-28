"""CyberSentinel Edge — Release Manifest & CycloneDX SBOM Tool (G5).

Schemas:
    - Release manifest: cybersentinel_release_manifest_v1
    - SBOM format: CycloneDX 1.5 JSON (generated deterministically from lockfiles)

Security note:
    SHA-256 checksums verify artifact *integrity* only. They do NOT prove
    cryptographic *publisher authenticity*. Release signing / build provenance
    is handled separately by GitHub Artifact Attestations in .github/workflows/release.yml.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Any

MANIFEST_FORMAT = "cybersentinel_release_manifest_v1"
MANIFEST_FILENAME = "release-manifest.json"
SEMVER_RE = re.compile(r"^v?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?$")
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
PY_REQ_RE = re.compile(r"^([A-Za-z0-9_.\-]+(?:\[[A-Za-z0-9_,.\-]+\])?)\s*(.*)$")


class ReleaseValidationError(ValueError):
    """Raised when a release manifest or SBOM fails validation."""


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def _validate_rel_path(raw: str) -> str:
    if not isinstance(raw, str) or not raw or raw.strip() != raw:
        raise ReleaseValidationError(f"Invalid relative path: {raw!r}")
    if "\\" in raw or ":" in raw or raw.startswith("/"):
        raise ReleaseValidationError(f"Non-relative path prohibited: {raw!r}")
    p = PurePosixPath(raw)
    if p.is_absolute() or any(part in ("", ".", "..") for part in p.parts):
        raise ReleaseValidationError(f"Path traversal prohibited: {raw!r}")
    return p.as_posix()


def generate_python_sbom(
    repo_root: Path,
    *,
    app_version: str,
    git_commit_sha: str,
) -> dict[str, Any]:
    """Generate a CycloneDX 1.5 JSON SBOM from backend/requirements.txt."""
    if not SEMVER_RE.match(app_version):
        raise ReleaseValidationError(f"Invalid SemVer version: {app_version!r}")
    if not HEX40_RE.match(git_commit_sha):
        raise ReleaseValidationError(f"Invalid 40-hex commit SHA: {git_commit_sha!r}")

    req_path = repo_root / "backend" / "requirements.txt"
    if not req_path.is_file():
        raise ReleaseValidationError(f"Missing {req_path}")

    components: list[dict[str, Any]] = []
    for raw in req_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = PY_REQ_RE.match(line)
        if not m:
            continue
        pkg_raw, spec = m.group(1), m.group(2).strip()
        pkg_name = pkg_raw.split("[", 1)[0]
        components.append(
            {
                "type": "library",
                "name": pkg_name,
                "version": spec or "unspecified",
                "purl": f"pkg:pypi/{pkg_name.lower()}",
                "scope": "required",
                "properties": [
                    {"name": "cybersentinel:source_file", "value": "backend/requirements.txt"},
                    {"name": "cybersentinel:constraint", "value": line},
                ],
            }
        )

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(UTC).isoformat(),
            "component": {
                "type": "application",
                "name": "cybersentinel-edge-backend",
                "version": app_version,
                "properties": [
                    {"name": "cybersentinel:git_commit_sha", "value": git_commit_sha},
                    {"name": "cybersentinel:inventory_scope", "value": "direct_requirements"},
                ],
            },
        },
        "components": components,
    }


def generate_frontend_sbom(
    repo_root: Path,
    *,
    app_version: str,
    git_commit_sha: str,
) -> dict[str, Any]:
    """Generate a CycloneDX 1.5 JSON SBOM from frontend/package-lock.json."""
    if not SEMVER_RE.match(app_version):
        raise ReleaseValidationError(f"Invalid SemVer version: {app_version!r}")
    if not HEX40_RE.match(git_commit_sha):
        raise ReleaseValidationError(f"Invalid 40-hex commit SHA: {git_commit_sha!r}")

    lock_path = repo_root / "frontend" / "package-lock.json"
    if not lock_path.is_file():
        raise ReleaseValidationError(f"Missing {lock_path}")

    lock_data = json.loads(lock_path.read_text(encoding="utf-8"))
    packages = lock_data.get("packages", {})
    components: list[dict[str, Any]] = []
    for pkg_key in sorted(packages):
        if not pkg_key.startswith("node_modules/"):
            continue
        meta = packages[pkg_key]
        name = pkg_key.split("node_modules/")[-1]
        version = meta.get("version") or "unspecified"
        components.append(
            {
                "type": "library",
                "name": name,
                "version": version,
                "purl": f"pkg:npm/{name}@{version}",
                "scope": "optional" if meta.get("dev") else "required",
                **(
                    {"licenses": [{"license": {"id": meta["license"]}}]}
                    if isinstance(meta.get("license"), str) and meta["license"]
                    else {}
                ),
            }
        )

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(UTC).isoformat(),
            "component": {
                "type": "application",
                "name": "cybersentinel-edge-frontend",
                "version": app_version,
                "properties": [
                    {"name": "cybersentinel:git_commit_sha", "value": git_commit_sha},
                    {"name": "cybersentinel:inventory_scope", "value": "lockfile_full"},
                ],
            },
        },
        "components": components,
    }


def validate_sbom(sbom: dict[str, Any], *, expected_commit: str | None = None) -> dict[str, Any]:
    """Validate basic CycloneDX 1.5 structure and non-empty inventory."""
    if sbom.get("bomFormat") != "CycloneDX" or sbom.get("specVersion") != "1.5":
        raise ReleaseValidationError("SBOM must be CycloneDX 1.5")
    components = sbom.get("components")
    if not isinstance(components, list) or len(components) == 0:
        raise ReleaseValidationError("SBOM components inventory must be non-empty")
    props = sbom.get("metadata", {}).get("component", {}).get("properties", [])
    prop_map = {p["name"]: p["value"] for p in props if isinstance(p, dict) and "name" in p}
    commit = prop_map.get("cybersentinel:git_commit_sha", "")
    if not HEX40_RE.match(commit):
        raise ReleaseValidationError(f"SBOM missing valid git_commit_sha: {commit!r}")
    if expected_commit and commit != expected_commit:
        raise ReleaseValidationError(f"SBOM commit mismatch: {commit} != {expected_commit}")
    return {"component_count": len(components), "git_commit_sha": commit}


def build_release_manifest(
    repo_root: Path,
    artifacts_dir: Path,
    *,
    release_version: str,
    git_commit_sha: str,
    build_workflow: str = "manual",
) -> dict[str, Any]:
    """Build a deterministic cybersentinel_release_manifest_v1 for artifacts_dir."""
    if not SEMVER_RE.match(release_version):
        raise ReleaseValidationError(f"Invalid SemVer release version: {release_version!r}")
    if not HEX40_RE.match(git_commit_sha):
        raise ReleaseValidationError(f"Invalid 40-hex commit SHA: {git_commit_sha!r}")

    lock_targets = [
        "backend/requirements.txt",
        "packages/cybersentinel_core/pyproject.toml",
        "frontend/package-lock.json",
    ]
    lockfile_hashes: dict[str, str] = {}
    for rel in lock_targets:
        p = repo_root / rel
        if p.is_file():
            lockfile_hashes[rel] = sha256_file(p)

    art_root = artifacts_dir.resolve()
    if not art_root.is_dir():
        raise ReleaseValidationError(f"Artifacts directory does not exist: {art_root}")

    artifacts: list[dict[str, Any]] = []
    for entry in sorted(art_root.rglob("*"), key=lambda x: x.as_posix()):
        if entry.is_symlink():
            raise ReleaseValidationError(f"Symlinks prohibited in release artifacts: {entry}")
        if not entry.is_file():
            continue
        rel = entry.relative_to(art_root).as_posix()
        if rel == MANIFEST_FILENAME:
            continue
        _validate_rel_path(rel)
        artifacts.append(
            {
                "path": rel,
                "size_bytes": entry.stat().st_size,
                "sha256": sha256_file(entry),
            }
        )

    manifest: dict[str, Any] = {
        "format": MANIFEST_FORMAT,
        "release_version": release_version,
        "git_commit_sha": git_commit_sha,
        "build_workflow": build_workflow,
        "generated_at_utc": datetime.now(UTC).isoformat(),
        "authenticity_status": "unsigned_sha256_integrity_only",
        "lockfile_hashes": lockfile_hashes,
        "artifacts": artifacts,
    }
    out_path = art_root / MANIFEST_FILENAME
    out_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return manifest


def verify_release_manifest(artifacts_dir: Path) -> dict[str, Any]:
    """Strictly verify release-manifest.json and all listed artifacts."""
    root = artifacts_dir.resolve()
    mpath = root / MANIFEST_FILENAME
    if not mpath.is_file() or mpath.is_symlink():
        raise ReleaseValidationError("Missing release-manifest.json")

    manifest = json.loads(mpath.read_text(encoding="utf-8"))
    if manifest.get("format") != MANIFEST_FORMAT:
        raise ReleaseValidationError(f"Unsupported format: {manifest.get('format')!r}")
    if not SEMVER_RE.match(manifest.get("release_version", "")):
        raise ReleaseValidationError("Invalid release_version")
    if not HEX40_RE.match(manifest.get("git_commit_sha", "")):
        raise ReleaseValidationError("Invalid git_commit_sha")

    seen: set[str] = set()
    entries = manifest.get("artifacts")
    if not isinstance(entries, list):
        raise ReleaseValidationError("artifacts must be a list")

    for item in entries:
        rel = _validate_rel_path(item.get("path", ""))
        if rel in seen:
            raise ReleaseValidationError(f"Duplicate artifact entry: {rel}")
        seen.add(rel)
        expected_sha = item.get("sha256", "")
        if not HEX64_RE.match(expected_sha):
            raise ReleaseValidationError(f"Invalid SHA-256 for {rel}")
        target = root / rel
        if target.is_symlink() or not target.is_file():
            raise ReleaseValidationError(f"Missing artifact: {rel}")
        if target.stat().st_size != item.get("size_bytes"):
            raise ReleaseValidationError(f"Size mismatch for {rel}")
        if sha256_file(target) != expected_sha:
            raise ReleaseValidationError(f"SHA-256 mismatch for {rel}")

    return {
        "status": "verified",
        "format": MANIFEST_FORMAT,
        "release_version": manifest["release_version"],
        "git_commit_sha": manifest["git_commit_sha"],
        "artifact_count": len(seen),
        "authenticity_status": manifest.get("authenticity_status"),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="CyberSentinel release manifest & SBOM tool")
    sub = parser.add_subparsers(dest="command", required=True)

    sbom_p = sub.add_parser("sbom", help="Generate CycloneDX 1.5 SBOMs from lockfiles")
    sbom_p.add_argument("--repo-root", type=Path, default=Path("."))
    sbom_p.add_argument("--out-dir", type=Path, required=True)
    sbom_p.add_argument("--app-version", required=True)
    sbom_p.add_argument("--git-commit", required=True)

    build_p = sub.add_parser("build", help="Generate release-manifest.json")
    build_p.add_argument("--repo-root", type=Path, default=Path("."))
    build_p.add_argument("--artifacts-dir", type=Path, required=True)
    build_p.add_argument("--release-version", required=True)
    build_p.add_argument("--git-commit", required=True)
    build_p.add_argument("--build-workflow", default="manual")

    verify_p = sub.add_parser("verify", help="Verify release-manifest.json")
    verify_p.add_argument("--artifacts-dir", type=Path, required=True)

    args = parser.parse_args(argv)
    try:
        if args.command == "sbom":
            args.out_dir.mkdir(parents=True, exist_ok=True)
            py_sbom = generate_python_sbom(
                args.repo_root, app_version=args.app_version, git_commit_sha=args.git_commit
            )
            fe_sbom = generate_frontend_sbom(
                args.repo_root, app_version=args.app_version, git_commit_sha=args.git_commit
            )
            py_info = validate_sbom(py_sbom, expected_commit=args.git_commit)
            fe_info = validate_sbom(fe_sbom, expected_commit=args.git_commit)
            (args.out_dir / "cybersentinel-python.cdx.json").write_text(
                json.dumps(py_sbom, indent=2, sort_keys=True) + "\n", encoding="utf-8"
            )
            (args.out_dir / "cybersentinel-frontend.cdx.json").write_text(
                json.dumps(fe_sbom, indent=2, sort_keys=True) + "\n", encoding="utf-8"
            )
            print(json.dumps({"status": "sbom_generated", "python": py_info, "frontend": fe_info}))
        elif args.command == "build":
            m = build_release_manifest(
                args.repo_root,
                args.artifacts_dir,
                release_version=args.release_version,
                git_commit_sha=args.git_commit,
                build_workflow=args.build_workflow,
            )
            print(json.dumps({"status": "built", "artifact_count": len(m["artifacts"])}))
        else:
            print(json.dumps(verify_release_manifest(args.artifacts_dir)))
        return 0
    except ReleaseValidationError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
