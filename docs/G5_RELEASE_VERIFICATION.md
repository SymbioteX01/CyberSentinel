# CyberSentinel Edge — G5 Release Verification Guide

## 1. Verify Release Manifest & Checksums (Works Offline)
```bash
python scripts/release_manifest.py verify --artifacts-dir dist-release
```
Checks `cybersentinel_release_manifest_v1` schema, SemVer version, 40-hex commit SHA, duplicate entries, path traversal, symlinks, file sizes, and SHA-256 checksums.

## 2. Verify Offline Installation Bundle (G4 Compatibility)
```bash
python scripts/offline_bundle.py verify /path/to/offline-bundle
```
Unchanged `cybersentinel_offline_bundle_v1` format remains fully supported.

## 3. Verify Build Provenance Attestation (GitHub Artifact Attestations)
For releases published by `.github/workflows/release.yml` (once a SemVer tag is pushed):
```bash
gh attestation verify dist-release/cybersentinel-frontend-<tag>.tar.gz \
  --owner SymbioteX01 \
  --repo SymbioteX01/CyberSentinel
```

> **Note:** SHA-256 manifests verify *integrity* only. Provenance and publisher authenticity are verified via `gh attestation verify` against the trusted tag workflow identity. No release tag has been published yet during G5 implementation.
