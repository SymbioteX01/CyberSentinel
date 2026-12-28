# CyberSentinel Edge — G5 Container Supply Chain

## Base Images & Pinned Engines
| Image / Component | Reference in Repository | Digest Pinned? | Notes |
| :--- | :--- | :--- | :--- |
| `postgres` | `postgres:16-alpine` (`docker-compose.yml`) | No (mutable tag) | Digest pinning deferred until verified in release build |
| `backend-api` / `worker` | `python:3.12-slim` (`backend/Dockerfile`) | No (mutable tag) | Non-root `10001:10001`, `HEALTHCHECK`, `read_only: true` |
| `packet-sandbox` | `debian:bookworm-slim` (`network/sandbox/Dockerfile`) | No (mutable tag) | `network_mode: none`, non-root `10001:10001`, `cap_drop: [ALL]` |
| Suricata | `1:7.0.10-1~bpo12+1` (Debian Bookworm backports) | Exact APT version | Verified at build time |
| Zeek | `zeek-9.0=9.0.2-0` (OBS `security:zeek/Debian_12`) | Exact APT version + PGP fpr | Verified against `ZEEK_OBS_KEY_FPR=F9FA0223B56B116C363737EF5DA57BDD6DD785CA` |

## Known Supply-Chain Limitations
- Base image tags are **not** yet pinned to immutable `sha256:` digests; do not record unverified digests.
- APT repository metadata is mutable over time even when exact package revisions are pinned.
- Container image SBOMs (e.g., via Syft/Trivy) are **not** yet generated automatically.
- No Docker images were built locally on the `7.91 GB` Windows 10 host.
