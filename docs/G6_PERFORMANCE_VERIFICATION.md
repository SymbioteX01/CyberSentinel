# CyberSentinel Edge — G6.2 Performance Verification Report

**Baseline:** `origin/main` @ `6c2ea3a7856149da6535ec3610ffe7c4069032a1` (PR #43 G6.1 merged)  
**Branch:** `feat/g62-technical-verification`  
**Local Host:** Intel Core i3-5005U (2C/4T), `7.91 GB` RAM, Intel HD Graphics 5500, no GPU/CUDA, Windows 10 Pro.

## Measurement Inventory & Classifications

| Metric / Control | Value | Measurement Type | Evidence | Classification | Limitation |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Frontend entry chunk (`index-*.js`) | `334.65 kB` → **`204.93 kB`** (`66.59 kB` gzip, **`-38.8%`**) | Measured (`vite build`) | `docs/G3_PERFORMANCE_RESULTS.md`, PR #24 | `VERIFIED_LOCALLY` | Build output size, not live LAN latency |
| Lazy route chunks (5 SOC screens) | `8.10–15.88 kB` each (`api` chunk `74.07 kB`) | Measured (`vite build`) | `docs/G3_PERFORMANCE_RESULTS.md`, G4 build | `VERIFIED_LOCALLY` | Depends on browser caching / LAN speed |
| Zeek parse + normalize (`2,000` synthetic rows) | `1537.84 ms` median (`1300.5 rows/s`) | Synthetic benchmark | `scripts/benchmark_g3.py` (3 repeats) | `VERIFIED_LOCALLY` | **Synthetic only** — not customer telemetry |
| Atomic Parquet write (`2,000` synthetic rows) | `431.59 ms` median (`56,222` bytes) | Synthetic benchmark | `scripts/benchmark_g3.py` | `VERIFIED_LOCALLY` | **Synthetic only** |
| DuckDB `get_flow_summary` / `get_protocol_distribution` | `65.23 ms` / `45.44 ms` median | Synthetic benchmark | `scripts/benchmark_g3.py` | `VERIFIED_LOCALLY` | Cold `:memory:` conn over small fixture |
| DuckDB memory & temp spill caps | `memory_limit = 488.2 MiB` (SI `512MB`), `max_temp_directory_size = 488.2 MiB` | Configured + verified | `backend/app/services/duckdb_analytics.py` (DuckDB `1.5.6`) | `VERIFIED_LOCALLY` | Not stress-tested with multi-GB datasets |
| Benchmark peak traced memory (`2,000` buffered rows) | `31,610.4 KiB` | Synthetic benchmark | `tracemalloc` in `scripts/benchmark_g3.py` | `VERIFIED_LOCALLY` | Buffered benchmark script — **not** production worker RSS |
| Lean / Standard Compose memory limits | Lean: PG `256m`, API `384m`, Worker `768m`, Sandbox `768m`; Standard: PG `512m`, API `768m`, Worker `2048m`, Sandbox `1536m` | Configured | `infrastructure/docker/docker-compose*.yml` | `VERIFIED_BY_CODE_INSPECTION` | Engineering budgets, **not** measured cgroup RSS |
| Live container cgroup RSS / OOM behavior | N/A | Not measured | None (no Docker/WSL locally) | `NOT_VERIFIED` | Requires pilot host or dedicated CI soak |
| Large-PCAP stress & production throughput | N/A | Not measured | None | `NOT_VERIFIED` | No real customer telemetry benchmark |
| PostgreSQL 16 `EXPLAIN ANALYZE` plans | N/A | Not measured | None | `NOT_VERIFIED` | Requires representative data volume |

## Key Limitations
- All runtime throughput numbers come from **synthetic `2,000`-row fixtures** on a dual-core i3-5005U and must **not** be quoted as production throughput guarantees.
- Live cgroup RSS under sustained traffic, large-PCAP stress behavior, and PostgreSQL 16 `EXPLAIN ANALYZE` query plans remain **`NOT_VERIFIED`**.
