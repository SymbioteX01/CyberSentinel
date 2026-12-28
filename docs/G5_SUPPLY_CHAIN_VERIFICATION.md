# CyberSentinel Edge — G5 Supply Chain Verification Summary

## Implemented
- `scripts/release_manifest.py` — CycloneDX 1.5 JSON SBOM generator (`cybersentinel-python.cdx.json`, `cybersentinel-frontend.cdx.json`) and deterministic `cybersentinel_release_manifest_v1` builder/verifier.
- `backend/tests/test_release_manifest.py` — tests covering real-repo SBOM generation, manifest build/verify, tampered artifact rejection, invalid SemVer rejection, and duplicate entry rejection.
- `.github/dependabot.yml` — weekly update checks for `pip`, `npm`, and `github-actions`.
- `.github/workflows/supply-chain.yml` — `npm ci --ignore-scripts`, `npm audit --omit=dev --audit-level=critical`, advisory `pip-audit`, CycloneDX SBOM generation & manifest verification, artifact upload (`permissions: contents: read`).
- `.github/workflows/release.yml` — protected SemVer tag-only (`vMAJOR.MINOR.PATCH`) workflow with tests, SBOMs, manifest verification, `actions/attest-build-provenance@v2`, and GitHub Release publishing.
- Full G5 policy & inventory docs (`G5_DEPENDENCY_INVENTORY.md`, `G5_VULNERABILITY_POLICY.md`, `G5_CONTAINER_SUPPLY_CHAIN.md`, `G5_GITHUB_ACTIONS_SECURITY.md`, `G5_RELEASE_SECURITY_POLICY.md`, `G5_RELEASE_VERIFICATION.md`).

## Remaining Limitations
- Python dependencies are range-pinned in `backend/requirements.txt`, not hash-pinned in a compiled lockfile yet (`pip-audit` runs in advisory mode).
- Base container images use tags rather than immutable `sha256:` digests; container-image SBOM scanning (Syft/Trivy) is not yet enabled.
- Third-party GitHub Actions use major version tags (`@v4`/`@v5`/`@v2`) rather than commit SHAs.
- No release tag has been pushed and `release.yml` attestation execution has **not** yet been run live.
- No Docker / WSL builds were executed locally on the `7.91 GB` Windows 10 host.
