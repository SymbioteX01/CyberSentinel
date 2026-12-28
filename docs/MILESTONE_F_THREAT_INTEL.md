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
- `GET /detections/{detection_id}/enrichment` (strictly read-only, tenant-scoped)
- `POST /detections/{detection_id}/enrich` (`admin`/`analyst`, tenant-scoped, idempotent, audited mutation)
- `GET /attack/techniques`, `GET /attack/techniques/{technique_id}`

## 5. Real MITRE ATT&CK Compatibility Verification
Validated in memory (bundle **not** committed) on `2026-12-28`:
- **Source:** `https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-20.2.json`
- **Release:** Enterprise ATT&CK **`20.2`** (`modified: 2026-12-23T17:20:18.575Z`)
- **Bytes:** `55,674,127`
- **SHA-256:** `3c1241303e9bac247574e1754c37cb0c21358b322fa95e6475c454c279b0a577`
- **Total STIX objects:** `26,875`
- **Parsed subset (`attack-pattern` `867` + `x-mitre-tactic` `15`):** **`882` normalized records** (**`149` revoked**, **`12` deprecated**) — 0 parser errors.
- **Not yet persisted / unsupported:** `relationship` (`21,993` validated only), `x-mitre-analytic` (`1,773`), `malware` (`750`), `x-mitre-detection-strategy` (`708`), `course-of-action` (`268`), `intrusion-set` (`195`), `x-mitre-data-component` (`109`), `tool` (`96`), `campaign` (`59`), `x-mitre-data-source` (`38`), metadata objects (`4`).
- Note: Full `53 MiB` bundles exceed `MAX_PACKAGE_OBJECTS = 5000`; offline packages should contain the scoped Enterprise subset (`attack-pattern` + `x-mitre-tactic`).
