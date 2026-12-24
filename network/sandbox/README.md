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
- Suricata build arg: `1:6.0.10-1` (`network/suricata/suricata-offline.yaml` + `rules/local-mvp.rules`).
- Zeek target build arg: `6.0.9` (`network/zeek/offline.zeek` — JSON epoch output).
- **Rule disclaimer:** Absence of a Suricata alert does **not** prove captured traffic is benign.

## Pending Runtime Verification

Live container build & runtime isolation inspection (`docker inspect`) have **not yet been executed** on the current 7.91 GB RAM Windows 10 host (`1.65 GB` free RAM). See `docs/SECURITY_THREAT_MODEL.md` for container-escape trust assumptions.
