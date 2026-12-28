# CyberSentinel Edge — G3 Performance Baseline

**Environment (Local Developer Host):** Intel Core i3-5005U @ 2.00 GHz (2C/4T), `7.91 GB` RAM, CPU-only, Windows 10 Pro, Python 3.12.10, Node.js 24.  
**Workload:** Deterministic synthetic Zeek JSON (`2,000` records, 3 repeats via [benchmark_g3.py](file:///c:/Users/Admin/Desktop/CyberSentinel/scripts/benchmark_g3.py)). *Synthetic fixtures — NOT real-world customer telemetry.*

| Component | Baseline | Bottleneck | Evidence | Priority |
| :--- | :--- | :--- | :--- | :--- |
| Frontend initial JS entry bundle | `334.65 kB` (`94.86 kB` gzip) | All 5 SOC screens eagerly bundled into one chunk | Measured via `vite build` | High |
| DuckDB temp spill safety | Unbounded temp disk spill | `_open_conn()` set `memory_limit` & `threads` only | Static inspection of `duckdb_analytics.py` | Medium |
| ATT&CK technique search | Full-table load + Python filter | `q` filter applied after fetching all rows from DB | Static inspection of `threat_intel.py` | Medium |
| Zeek parse + normalize (`2,000` rows) | `1537.84 ms` (`1300.5 rows/s`) | Baseline CPU-bound JSON + strict timestamp parsing | Measured via `benchmark_g3.py` | Low |
| Atomic Parquet write (`2,000` rows) | `431.59 ms` (`56,222` bytes) | PyArrow write + SHA-256 + atomic rename | Measured via `benchmark_g3.py` | Low |
| DuckDB `get_flow_summary` | `65.23 ms` | Cold `:memory:` conn + Parquet scan | Measured via `benchmark_g3.py` | Low |
| DuckDB `get_protocol_distribution` | `45.44 ms` | Cold `:memory:` conn + Parquet scan | Measured via `benchmark_g3.py` | Low |
| Peak traced memory (`2,000` rows buffered) | `31,610.4 KiB` | Benchmark buffered all rows before Parquet write | Measured via `tracemalloc` | Low |
