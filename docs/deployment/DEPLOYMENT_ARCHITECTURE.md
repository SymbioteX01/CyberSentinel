# CyberSentinel Edge — Deployment Architecture (G4)

## Services & Isolation Boundaries

| Service | Purpose | User | Root FS | Network |
| :--- | :--- | :--- | :--- | :--- |
| `postgres` | PostgreSQL 16 transactional store (32 tables) | default postgres | writable data volume | `cs_internal` (internal) |
| `backend-api` | FastAPI HTTP API + DuckDB read-only analytics | `10001:10001` | `read_only: true` + bounded `/tmp` | `cs_internal` + `127.0.0.1:8000` |
| `worker` | `SKIP LOCKED` streaming ingestion + Parquet writer | `10001:10001` | `read_only: true` + bounded `/tmp` | `cs_internal` |
| `packet-sandbox` | Static sibling Zeek 9.0.2 + Suricata 7.0.10 engine | `10001:10001` | `read_only: true` + bounded `/tmp` | `network_mode: none` |

All services enforce `no-new-privileges:true`, drop Linux capabilities (`cap_drop: [ALL]` on app/worker/sandbox), set explicit CPU/RAM/PID limits, and **never** mount `/var/run/docker.sock`.

## Resource Profiles (Engineering Targets — Not Measured Guarantees)

| Component | Lean Lab (8 GB host, default) | Standard Pilot (16 GB host) |
| :--- | ---: | ---: |
| PostgreSQL (`postgres`) | `256 MB` / `1.0` CPU | `512 MB` / `1.5` CPU |
| Backend API (`backend-api`) | `384 MB` / `1.0` CPU | `768 MB` / `2.0` CPU |
| Worker (`worker`) | `768 MB` / `1.5` CPU | `2048 MB` / `2.5` CPU |
| Packet Sandbox (`packet-sandbox`) | `768 MB` / `1.0` CPU | `1536 MB` / `2.0` CPU |
| DuckDB (`DUCKDB_MEMORY_LIMIT`) | `512MB` (512MB temp spill cap) | `1GB` (512MB temp spill cap) |

Compose files:
- Base (Lean): `infrastructure/docker/docker-compose.yml`
- Standard override: `infrastructure/docker/docker-compose.standard.yml`
- Offline override (`pull_policy: never`): `infrastructure/docker/docker-compose.offline.yml`
