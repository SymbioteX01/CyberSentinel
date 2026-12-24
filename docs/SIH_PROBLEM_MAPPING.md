# CyberSentinel Edge — Historical SIH Problem Statement Mapping (v2.0)

**Document Version:** v2.0 (Lean, Secure, Edge-First Architecture)  
**Last Updated:** 2026-12-22

> **Disclaimer:** Problem codes below (`SIH26145`, `SIH26153`, `SIH25234`, `SIH25235`, `SIH1676`, `SIH1677`) are historical NTRO/cybersecurity problem families analyzed solely to guide modular architecture. They are **not** guaranteed SIH 2027 problem statements.

---

## 1. Historical Problem Family Alignment (v2.0)

| Reference ID | Historical Focus | Mapped v2.0 Modules | Architectural Fit & Honest Scope |
| :--- | :--- | :--- | :--- |
| **SIH26145** | AI-based cyber-threat detection in unidirectional IP traffic (passive, no probing/decryption). | Module A (passive Zeek/Suricata/CSV), Module B (`cnes_v1_unidir`), Module C (calibrated ML/IF), Module E (async SHAP + missingness), Screen 2. | **Direct Fit:** Dedicated unidirectional feature profile omits backward counters and explicitly discloses missing reverse-flow/TLS evidence. |
| **SIH26153** | AI-based network attack forecasting from network traffic data. | Module B (causal `entity_window_states`), Module D (Markov/logistic short-horizon escalation baseline), Module F (MITRE tactic mapping), Screen 3. | **Honest MVP Fit:** Framed as short-horizon behavioral escalation scoring (`15m`/`30m`/`60m`) with uncertainty intervals & `known_limitations`. Deep sequence models (LSTM/Transformer) remain post-MVP hooks once authentic multi-stage campaign data exists. |
| **SIH25234** | Centralized vulnerability detection & intelligent query interface (RAG). | Module F (`threat_intel_entries` offline bundle + query interface), Screen 5. | **Extension Hook:** MVP ships compact offline MITRE ATT&CK + Suricata rule metadata (`< 50 MB`). Full NVD sync & local offline RAG plug cleanly into `ThreatIntelService` later without altering ingestion/detection. |
| **SIH25235** | Portable log analysis tool for isolated / air-gapped networks. | Entire v2.0 stack (`lean` 8 GB profile, zero cloud deps, static `packet-sandbox`, DuckDB/Parquet, sanitized JSON/HTML dossiers). | **Direct Fit:** Core differentiator vs 16–64 GB JVM SIEM stacks (Security Onion/Elastic). Additional log adapters (Syslog, Windows EVTX) plug into the parser registry later. |
| **SIH1676** | Critical/High IT & OT OEM vulnerability tracking & reporting. | Module F (offline bundle importer interface), Module G (dossier exports). | **Extension Hook:** Optional offline-syncable OEM advisory/CPE importer can populate `threat_intel_entries`. |
| **SIH1677** | Real-time cyber incident feeds for national/regional cyberspace. | Module A (`api_json` feed endpoint), Module F (indicator enrichment with `corroboration_status`), Screen 1/2. | **Extension Hook:** Redis Streams transport can be slotted behind `JobQueue` post-MVP if multi-sensor sustained streaming (>500 EPS) is required. |

---

## 2. Genuine Differentiation vs. Wazuh, Zeek, Suricata & Security Onion

1. **Lean Single-Box Footprint:** Runs offline in **~2–3 GB RAM** (FastAPI + PostgreSQL 16 + DuckDB/Parquet) vs 16–64+ GB for full Elastic/OpenSearch-based stacks.
2. **Unidirectional & Payload-Blind Flow Intelligence:** Calibrated ML/IF models on `cnes_v1_unidir` with explicit missing-evidence disclosure when payloads are encrypted or return paths are absent.
3. **Epistemic Integrity & OOD Abstention:** Separates `CONFIRMED_RULE_MATCH`, `ML_SUSPICIOUS_CLASSIFICATION`, `ANOMALY_REQUIRES_INVESTIGATION`, `PROBABILISTIC_FORECAST`, and `OUT_OF_DISTRIBUTION`.
4. **Episode-Level Alert Correlation + Local Async SHAP:** Reduces per-flow alert storms into `(entity_ip, window, behavior)` episodes explained via deterministic SHAP drivers tied directly to Zeek/Suricata provenance.
5. **Hardened Static Packet Sandbox:** Zero `docker.sock` access; isolated `network_mode: none` sibling container handles untrusted PCAPs.
