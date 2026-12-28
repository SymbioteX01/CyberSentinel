# CyberSentinel Edge — G3 Performance Results

**Environment:** Intel Core i3-5005U (2C/4T), `7.91 GB` RAM, CPU-only, Windows 10 Pro.

## Before / After Measured Comparison

| Metric | Before (Baseline) | After (G3) | Change | Method |
| :--- | ---: | ---: | ---: | :--- |
| Frontend entry chunk (`index-*.js`) | `334.65 kB` (`94.86 kB` gzip) | `204.93 kB` (`66.59 kB` gzip) | **−38.8% (−129.72 kB)** | Measured `vite build` |
| Lazy route chunks (on demand) | Bundled eagerly | `8.10–15.88 kB` per screen | Loaded only when visited | Measured `vite build` |
| DuckDB temp directory bound | Unbounded | `512MB` explicit cap | Bounded disk spill | Code + tests |
| ATT&CK `q` search pushdown | Python loop over all rows | SQL `ILIKE` filter before fetch | Reduced transferred rows | Code + tests |

## Unchanged Guardrails
- Read-only DuckDB analytics, strict Zod validation, G1 ASGI body-size/rate limits, G2 lease fencing, and SHA-256 provenance are all preserved.
- Zero new runtime dependencies, zero Redis/Kafka/caching bloat.

## Remaining Limitations
- PostgreSQL 16 `EXPLAIN ANALYZE` query plans and container memory-limit cgroup enforcement were **not** measured locally (no Docker Desktop / WSL started).
