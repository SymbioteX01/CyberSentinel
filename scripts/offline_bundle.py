"""CyberSentinel Edge — Offline Installation Bundle Manifest & Verifier.

Format: cybersentinel_offline_bundle_v1

Security note:
    SHA-256 checksums verify bundle *integrity* against accidental corruption
    or unauthorized modification relative to a trusted manifest. This tool does
    NOT implement cryptographic publisher authenticity signing (e.g., Sigstore
    or GPG detached signatures).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Any

MANIFEST_FORMAT = "cybersentinel_offline_bundle_v1"
MANIFEST_FILENAME = "manifest.json"
HASH_CHUNK_BYTES = 1024 * 1024


class BundleValidationError(ValueError):
    """Raised when an offline bundle or its manifest fails integrity validation."""


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(HASH_CHUNK_BYTES):
            h.update(chunk)
    return h.hexdigest()


def _validate_relative_path(raw_path: str) -> PurePosixPath:
    if not isinstance(raw_path, str) or not raw_path or raw_path.strip() != raw_path:
        raise BundleValidationError(f"Invalid manifest path entry: {raw_path!r}")
    if "\\" in raw_path or ":" in raw_path or raw_path.startswith("/"):
        raise BundleValidationError(f"Unsafe manifest path (non-relative): {raw_path!r}")
    posix = PurePosixPath(raw_path)
    if posix.is_absolute() or any(part in ("", ".", "..") for part in posix.parts):
        raise BundleValidationError(f"Unsafe manifest path traversal: {raw_path!r}")
    if posix.as_posix() == MANIFEST_FILENAME:
        raise BundleValidationError("Manifest must not list itself in files[]")
    return posix


def build_manifest(
    bundle_dir: Path,
    *,
    app_version: str = "2.0.0-alpha",
    profile: str = "offline",
) -> dict[str, Any]:
    """Generate a deterministic cybersentinel_offline_bundle_v1 manifest for bundle_dir."""
    root = bundle_dir.resolve()
    if not root.is_dir():
        raise BundleValidationError(f"Bundle directory does not exist: {root}")

    files: list[dict[str, Any]] = []
    for entry in sorted(root.rglob("*"), key=lambda p: p.as_posix()):
        if entry.is_symlink():
            raise BundleValidationError(f"Symlinks are prohibited in offline bundles: {entry}")
        if not entry.is_file():
            continue
        rel = entry.relative_to(root).as_posix()
        if rel == MANIFEST_FILENAME:
            continue
        _validate_relative_path(rel)
        files.append(
            {
                "path": rel,
                "size_bytes": entry.stat().st_size,
                "sha256": _sha256_file(entry),
            }
        )

    manifest: dict[str, Any] = {
        "format": MANIFEST_FORMAT,
        "app_version": app_version,
        "profile": profile,
        "generated_at_utc": datetime.now(UTC).isoformat(),
        "authenticity_status": "unsigned_sha256_integrity_only",
        "files": files,
    }
    out_path = root / MANIFEST_FILENAME
    out_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return manifest


def verify_bundle(bundle_dir: Path) -> dict[str, Any]:
    """Strictly verify an offline bundle directory against its manifest.json."""
    root = bundle_dir.resolve()
    if not root.is_dir():
        raise BundleValidationError(f"Bundle directory does not exist: {root}")

    manifest_path = root / MANIFEST_FILENAME
    if not manifest_path.is_file() or manifest_path.is_symlink():
        raise BundleValidationError("Missing or invalid manifest.json")

    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise BundleValidationError(f"Malformed manifest.json: {exc}") from exc

    if not isinstance(manifest, dict) or manifest.get("format") != MANIFEST_FORMAT:
        raise BundleValidationError(
            f"Unsupported manifest format: {manifest.get('format')!r} (expected {MANIFEST_FORMAT!r})"
        )

    entries = manifest.get("files")
    if not isinstance(entries, list):
        raise BundleValidationError("Manifest 'files' must be a list")

    declared_paths: set[str] = set()
    for item in entries:
        if not isinstance(item, dict):
            raise BundleValidationError("Each manifest file entry must be an object")
        rel = _validate_relative_path(item.get("path", "")).as_posix()
        if rel in declared_paths:
            raise BundleValidationError(f"Duplicate manifest entry: {rel}")
        declared_paths.add(rel)

        expected_sha = item.get("sha256")
        expected_size = item.get("size_bytes")
        if not isinstance(expected_sha, str) or len(expected_sha) != 64:
            raise BundleValidationError(f"Invalid SHA-256 for {rel}")
        if not isinstance(expected_size, int) or expected_size < 0:
            raise BundleValidationError(f"Invalid size_bytes for {rel}")

        target = (root / rel).resolve()
        try:
            target.relative_to(root)
        except ValueError as exc:
            raise BundleValidationError(f"Path escapes bundle root: {rel}") from exc

        raw_target = root / rel
        if raw_target.is_symlink():
            raise BundleValidationError(f"Symlink prohibited: {rel}")
        if not target.is_file():
            raise BundleValidationError(f"Missing bundle file: {rel}")

        actual_size = target.stat().st_size
        if actual_size != expected_size:
            raise BundleValidationError(
                f"Size mismatch for {rel}: expected {expected_size}, got {actual_size}"
            )
        actual_sha = _sha256_file(target)
        if actual_sha.lower() != expected_sha.lower():
            raise BundleValidationError(f"SHA-256 mismatch for {rel}")

    # Reject unexpected extra files on disk
    actual_paths: set[str] = set()
    for entry in root.rglob("*"):
        if entry.is_symlink():
            raise BundleValidationError(f"Unexpected symlink in bundle: {entry.relative_to(root)}")
        if not entry.is_file():
            continue
        rel = entry.relative_to(root).as_posix()
        if rel == MANIFEST_FILENAME:
            continue
        actual_paths.add(rel)

    unexpected = sorted(actual_paths - declared_paths)
    if unexpected:
        raise BundleValidationError(f"Unexpected unmanifested files: {unexpected}")

    return {
        "status": "verified",
        "format": MANIFEST_FORMAT,
        "app_version": manifest.get("app_version"),
        "profile": manifest.get("profile"),
        "authenticity_status": manifest.get("authenticity_status", "unsigned_sha256_integrity_only"),
        "file_count": len(declared_paths),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="CyberSentinel offline bundle manifest tool")
    sub = parser.add_subparsers(dest="command", required=True)

    build_p = sub.add_parser("build", help="Generate manifest.json for a bundle directory")
    build_p.add_argument("bundle_dir", type=Path)
    build_p.add_argument("--app-version", default="2.0.0-alpha")
    build_p.add_argument("--profile", default="offline")

    verify_p = sub.add_parser("verify", help="Verify a bundle directory against manifest.json")
    verify_p.add_argument("bundle_dir", type=Path)

    args = parser.parse_args(argv)
    try:
        if args.command == "build":
            manifest = build_manifest(
                args.bundle_dir, app_version=args.app_version, profile=args.profile
            )
            print(json.dumps({"status": "built", "file_count": len(manifest["files"])}))
        else:
            result = verify_bundle(args.bundle_dir)
            print(json.dumps(result))
        return 0
    except BundleValidationError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
