# CyberSentinel Edge — Milestone F: Offline Threat Intelligence

**Package Schema:** `cybersentinel_threat_intel_v1`  
**Importer Version:** `1.0.0`  
**Latest Migration:** `0013_threat_intel_packages_f` (table #32)

## 1. Architecture & Provenance
- Reuses existing `threat_intel_entries` and `threat_intel_matches` tables (from `0001`).
- Adds `threat_intel_packages` (#32) to track package identity, source URL, release version, acquisition time, SHA-256 content hash, and object counts.
- Supports offline STIX-compatible MITRE ATT&CK objects (`attack-pattern`, `x-mitre-tactic`, `relationship`) and local indicators (`ipv4`, `ipv6`, `domain`, `sha256`).
- Explicitly preserves `revoked` and `deprecated` flags.

## 2. Integrity vs Authenticity
- **Integrity:** Canonical JSON `content_sha256` verified on validate and import (fail closed on mismatch).
- **Authenticity (deferred):** Cryptographic publisher signatures are **not** yet implemented; packages are explicitly marked `VERIFIED_SHA256_ONLY`.
- **Source Provenance:** Every imported record stores `source_attribution`, `source_release`, and `package_id`.

## 3. IOC Matching & Epistemic Boundaries
- Offline-only exact canonical matching — **no** external DNS resolution, **no** HTTP requests, **no** substring matching.
- Expired indicators return `EXPIRED_INDICATOR` and are excluded from active detection enrichment.
- Every detection match is marked `context_only` — **never** proof of compromise or adversary attribution, and never modifies original detections, model scores, or severity.

## 4. API Surface (`/api/v1/threat-intel`)
- `GET /packages`, `GET /packages/{package_id}`
- `POST /packages/validate`, `POST /packages/import` (`admin` only, atomic + hash-chain audited)
- `GET /indicators`, `GET /indicators/{indicator_id}`
- `GET /matches` (tenant-scoped for analysts)
- `GET /detections/{detection_id}/enrichment` (tenant-scoped, idempotent)
- `GET /attack/techniques`, `GET /attack/techniques/{technique_id}`
