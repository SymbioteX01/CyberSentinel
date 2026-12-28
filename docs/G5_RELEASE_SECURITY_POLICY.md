# CyberSentinel Edge — G5 Release Security Policy

A release tag (`vMAJOR.MINOR.PATCH`) must **not** be published if any of the following fail:
1. Required Python (`pytest`, `ruff`) or frontend (`typecheck`, `vitest`, `build`) tests fail.
2. Critical runtime dependency vulnerabilities remain unresolved (`npm audit --omit=dev --audit-level=critical`).
3. CycloneDX SBOM generation or schema validation fails.
4. `release-manifest.json` (`cybersentinel_release_manifest_v1`) fails SHA-256, size, path, or version validation.
5. Source commit SHA cannot be verified.
6. Build provenance attestation fails on the trusted tag-triggered release workflow.

## Security Exception Governance
Exceptions require a named approver role, written justification, affected component/advisory, risk assessment, compensating controls, and explicit review/expiry date. No unrecorded or indefinite waivers are permitted.
