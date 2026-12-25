# CyberSentinel Edge — Hardened Packet Sandbox (`network/sandbox/`)

Static, non-root, offline sibling container for processing untrusted **PCAP** and **PCAPNG** captures with **Zeek** and **Suricata**.

## Security Controls

- `network_mode: none` — zero inbound or outbound network access.
- `read_only: true` — immutable root filesystem.
- `cap_drop: [ALL]` + `security_opt: [no-new-privileges:true]`.
- Non-root UID/GID `10001:10001`, `pids_limit: 128`, bounded CPU/memory (`lean`: `768m` / `1.0` CPU).
- **Zero `/var/run/docker.sock`** mounts; **zero** app/DB/JWT secret env vars.
- Separated spool volumes: `/spool/in:ro` (read-only) and `/spool/out:rw` (per-job isolated output).
- Bounded `/tmp` tmpfs (`size=128m,noexec,nosuid,nodev`).
- **Zero `shell=True`** subprocess execution; explicit argument lists with `start_new_session=True` and `os.killpg` process-group termination on timeout.
- Sequential execution in `BOTH` mode (`ZEEK` → `SURICATA`) to protect constrained 8 GB RAM edge hosts.

## Pinned Versions & Configs

- Base image: `debian:bookworm-slim` (pin exact `sha256` digest in CI/release builds).
- **Suricata:** `1:7.0.10-1~bpo12+1` (engine `7.0.10`, binary `/usr/bin/suricata`, `amd64` SHA-256 `33f8516e05f1096734f36d7539a8ab6ad5eb631e20a6e4f325cd0e5b978a985a`) from official Debian `bookworm-backports` (`network/suricata/suricata-offline.yaml` + `rules/local-mvp.rules`). *Note: `1:6.0.10-1` is not packaged in Debian Bookworm main.*
- **Zeek:** `zeek-9.0=9.0.2-0` (engine `9.0.2`, binary `/opt/zeek/bin/zeek`, `amd64` SHA-256 `0631958d93abf3bf649c83ee65e694201cde716271c331fb71f7bd2ddc19c13e`) from official HTTPS openSUSE Build Service (`security:zeek/Debian_12`) with signed keyring `/etc/apt/keyrings/security_zeek.gpg` pinned to PGP fingerprint `F9FA0223B56B116C363737EF5DA57BDD6DD785CA`. *Note: `zeek-6.0` is no longer published in `security:zeek/Debian_12`.* `ZEEK_PKG_VERSION` is **mandatory**; `curl`/`gnupg` are purged after install.
- **Build-time verification hooks:** Dockerfile fails the build if `/opt/zeek/bin/zeek --version` does not match `ZEEK_VERSION`, `/usr/bin/suricata -V` does not match `SURICATA_VERSION`, `supervisor.py` fails `py_compile`, configs/rules are unreadable, or `sandbox` UID/GID != `10001:10001`.
- **Rule disclaimer:** Absence of a Suricata alert does **not** prove captured traffic is benign.

## Static-Spool Bridge Protocol (`spool_v1`)

- **Worker mode:** Set `CS_SANDBOX_MODE=spool` to enable `StaticSpoolSandboxClient` (default `disabled` uses fail-closed `UnavailableSandboxClient`). Zero `docker.sock` or Docker API access.
- **Sandbox daemon:** `supervisor.py --daemon --poll-seconds 1.0` polls `/spool/in:ro` sequentially and atomically publishes results to `/spool/out:rw`.
- **Atomic staging:** Worker writes `<sb_job_id>.<ext>.tmp` → `fsync` → `os.replace`, then `<sb_job_id>.manifest.json.tmp` → `fsync` → `os.replace`. Supervisor writes `<sb_job_id>/status.json.tmp` → `fsync` → `os.replace` last.
- **Liveness heartbeat:** Supervisor atomically refreshes `/spool/out/.supervisor_heartbeat.json`; `StaticSpoolSandboxClient` fails closed immediately with `SandboxUnavailableError` if missing, stale, or mismatched `protocol_version`.
- **Trust boundary:** A compromised parser running inside the sandbox container could modify files inside `/spool/out:rw` or exhaust output spool space; SHA-256 provenance and `validate_sandbox_output` protect integrity and reject malformed/unexpected outputs, **not** cryptographic authenticity against a compromised sandbox.

## Runtime Verification Status

- **GitHub Actions (`ubuntu-latest`, PR #6):** Standalone image build, `docker inspect` (13/13), Zeek `9.0.2`, Suricata `7.0.10`, `ZEEK`/`SURICATA`/`BOTH`, and CNES/Parquet/DuckDB verified live.
- **GitHub Actions (PR #7):** Native **PostgreSQL 16.16** migrations (`0001→0004`), concurrency (`UNIQUE`, `SKIP LOCKED`, `pg_advisory_xact_lock`), and `cs_app` immutability verified live.
- **Local Windows 10 host (`7.91 GB` RAM):** Live Docker Desktop / WSL execution remains blocked by RAM safety gate.
