# CyberSentinel Edge — G6.3 Pilot Risk Register

| ID | Risk Description | Severity | Status | Compensating Control / Pilot Mitigation | Owner Role |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **R-01** | Shared writable `/spool/out` across sandbox jobs (UID `10001`) | Medium | Open | `network_mode: none`, `cap_drop: ALL`, `read_only` root FS, hardlink/symlink rejection, SHA-256 output validation; restrict pilot to authorised telemetry | Named Admin |
| **R-02** | `CS_OFFLINE_MODE` is declarative only (no Python socket block) | Medium | Open | Compose `cs_internal` (`internal: true`), `pull_policy: never`, sandbox `network_mode: none`, host firewall egress block | Named Admin |
| **R-03** | Physical air-gapped installation not yet executed | Medium | Open | Run full staging offline install on target pilot host before go-live | Backup/Ops Owner |
| **R-04** | Coordinated DB + external-volume DR not yet automated in CI | Medium | Open | Manual paired backup checklist in `G6_PILOT_OPERATIONS_RUNBOOK.md` verified before pilot start | Backup/Ops Owner |
| **R-05** | Base images use mutable tags; Python requirements range-pinned | Medium | Open | Dependabot weekly monitoring + `npm audit` + advisory `pip-audit` + CycloneDX SBOMs | Named Admin |
| **R-06** | Offline bundles verify SHA-256 integrity, not publisher authenticity | Medium | Open | Transfer bundles over controlled physical/authenticated media; verify out-of-band SHA-256 | Pilot Sponsor |
| **R-07** | Synthetic-only performance benchmarks; no live cgroup RSS soak | Low/Medium | Open | Start pilot in Lean/Standard profile with monitored disk/RAM headroom and low initial upload concurrency | Named Admin |
| **R-08** | No validated real-world escalation forecasting model | Low | Accepted | UI displays honest unavailable state; treat forecasting as experimental/unavailable during pilot | Named Analyst |
| **R-09** | No third-party penetration test / DAST executed | Medium | Open | Keep API bound to trusted LAN/`127.0.0.1` reverse proxy with TLS; prohibit direct internet exposure | Pilot Sponsor |
