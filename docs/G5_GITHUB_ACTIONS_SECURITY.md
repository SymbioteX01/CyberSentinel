# CyberSentinel Edge — G5 GitHub Actions Security

## Workflow Inventory & Permissions
| Workflow | Trigger | Top-Level Permissions | Elevated Job Permissions |
| :--- | :--- | :--- | :--- |
| `ci.yml` | PR / push `main` | `contents: read` | None |
| `backend-pg16-e2e.yml` | PR / dispatch | `contents: read` | None |
| `sandbox-runtime-verification.yml` | PR / dispatch | `contents: read` | None |
| `e2e-spool-bridge.yml` | PR / dispatch | `contents: read` | None |
| `deployment-validation.yml` | PR / dispatch | `contents: read` | None |
| `supply-chain.yml` | PR / push `main` / dispatch | `contents: read` | None |
| `release.yml` | SemVer tags `v*.*.*` only | `contents: read` | `release` job only: `contents: write`, `id-token: write`, `attestations: write` |

## Controls & Limitations
- Release publication cannot be triggered from pull requests or ordinary branches.
- No secrets or signing keys are embedded in workflow files.
- Third-party actions currently use major version tags (`@v4`, `@v5`, `@v2`); full commit-SHA pinning is tracked as a future hardening follow-up via Dependabot `github-actions` updates.
