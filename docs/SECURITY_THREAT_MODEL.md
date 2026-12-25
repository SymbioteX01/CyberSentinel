# CyberSentinel Edge — Security Threat Model (v2.0)

**Document Version:** v2.0 (Lean, Secure, Edge-First Architecture)  
**Methodology:** STRIDE + OWASP Top 10 + MITRE ATLAS  
**Last Updated:** 2026-12-22

---

## 1. Trust Boundaries

- **TB-1 (Untrusted Client & Uploads → FastAPI):** Analyst browser requests, uploaded PCAP/Zeek/Suricata/CSV files, JSON event batches.
- **TB-2 (Worker → Static `packet-sandbox` Spool):** Binary PCAP dissection via **Zeek + Suricata** across separated `:ro` input and `:rw` output spool mounts — **zero Docker socket access**.
- **TB-3 (Model/Data Store → Worker Inference):** Loading SHA-256-verified XGBoost JSON / scikit-learn model artifacts and Parquet partitions.
- **TB-4 (Platform Output → Operator Browser / Exports):** Rendering untrusted captured strings (DNS queries, HTTP URIs, User-Agents) in React UI, JSON, and HTML/Markdown/CSV exports.

---

## 2. STRIDE Threat Analysis & v2.0 Controls

| ID | Threat | Attack Vector | Impact | Mandatory v2.0 Control |
| :--- | :--- | :--- | :--- | :--- |
| **T-01** | **Privilege Escalation (Docker Socket)** | Compromised worker abuses `/var/run/docker.sock` to spawn privileged host containers | Full host compromise | **NO `docker.sock` mounted anywhere.** Static sibling `packet-sandbox` container with `network_mode: none`, `read_only: true`, `cap_drop: ALL`, `no-new-privileges:true`, non-root `10001:10001`. |
| **T-02** | **Tampering / RCE (Parser Exploits)** | Crafted `.pcap`/`.pcapng` exploiting Zeek or Suricata dissector vulnerabilities | Code execution inside parser | Contained inside `packet-sandbox` with separate `/spool/in:ro` and `/spool/out:rw` (`noexec,nosuid,nodev`), `pids_limit`, `mem_limit`, and `timeout --kill-after=10s 120s` per file. PyShark/Scapy removed from ingestion. |
| **T-03** | **DoS (Archive Bombs & Huge JSONL)** | Gzipped log bomb or 100 MB single JSON line OOM-crashing worker | Platform outage during triage | Enforce compressed + **decompressed byte caps** (`MAX_UNCOMPRESSED_BYTES`), streaming **line-length limit** (`MAX_LINE_BYTES = 1MB`), upload size cap, and DuckDB `memory_limit`. |
| **T-04** | **Path Traversal** | Malicious upload filename (`../../config.py`) or symlink inside archive | File overwrite / secret disclosure | Ignore client filename for storage; persist strictly as `data/quarantine/<uuid4>.bin` (`chmod 0400`); validate magic bytes + extension; sanitize display filename. |
| **T-05** | **XSS & CSV Formula Injection** | Attacker-controlled DNS query (`=CMD\|'...'`), HTTP URI (`<script>...`), or User-Agent rendered in UI/exports | Analyst workstation compromise or stored XSS | Treat all log/telemetry strings as untrusted: React auto-escaping (ban `dangerouslySetInnerHTML`), strict CSP header, HTML-escape printable dossiers, prefix `=`, `+`, `-`, `@`, `\t`, `\r` with `'` on CSV export. |
| **T-06** | **Deserialization RCE** | Tampered `.pkl`/`joblib` model artifact | Code execution on worker load | Prefer **XGBoost JSON (`save_model('.json')`)** and deterministic non-pickle formats where supported; require **SHA-256 verification** against `ml_models.artifact_sha256` before every load; read-only model dir permissions. |
| **T-07** | **Broken Auth / Cookie Mismatch** | Brute force, JWT theft, refresh cookie dropped on plain HTTP LAN | Unauthorized alert suppression / data leak | bcrypt/Argon2id hashing, account lockout, rate limiting, 15m access JWT + rotated `HttpOnly` `SameSite=Strict` refresh cookie. Document explicit local TLS reverse proxy (Caddy/Nginx) for LAN deployments; `Secure=True` default with explicit env-gated localhost-only dev override. |
| **T-08** | **Repudiation / Audit Chain Fork** | Concurrent API writes racing `prev_hash` or rogue analyst deleting logs | Broken non-repudiation | Hash-chain **low-volume security/admin/approval events only**; serialize inserts via **`pg_advisory_xact_lock`** inside DB transaction; revoke `UPDATE`/`DELETE` on `audit_logs` for `cs_app`. |
| **T-09** | **SHAP / API Resource Exhaustion** | Flood of synchronous `/explain` requests on large batches | CPU starvation on 2C/4T or 4C edge host | **Async-only SHAP** computed inside `worker` for flagged episodes/top-$K$ flows with per-job timeouts; rate-limit API routes. |
| **T-10** | **Autonomous Misconfiguration DoS** | Adversarial flow tricks ML into isolating a critical server | Self-inflicted availability outage | **Zero autonomous blocking/isolation.** All `response_recommendations` require explicit human approval recorded in `audit_logs`. |

---

## 3. AI/ML Security Controls (MITRE ATLAS)

1. **Leakage & Testbed Shortcut Prevention:** Strip IPs, timestamps, Flow IDs, and lab TTL/static-port shortcuts from cross-dataset models; enforce causal windowing and temporal embargo gaps.
2. **Adversarial Evasion Defense-in-Depth:** Pair ML classifiers with deterministic Suricata rules and host-window episode aggregation (`unique_dst_ports`, `flow_count`).
3. **OOD Abstention & Automation Bias Control:** Mandatory calibration (ECE tracking), explicit `OUT_OF_DISTRIBUTION` rejection/uncertainty badge, SHAP-only numeric attribution, and `"Missing Evidence"` disclosures.

---

## 4. Secure SDLC & Verification Gates

- **SAST / Lint:** `Ruff` + `Semgrep` (`p/python`, `p/fastapi`, `p/typescript`, `p/react`).
- **Secrets:** `Gitleaks` in CI/pre-commit (zero secrets in Git; `.env` gitignored).
- **Dependencies / Containers:** `Trivy` image/filesystem scan; `pip-audit` / `npm audit` when online during build.
- **Database Roles:** `cs_migrator` (DDL only) separated from `cs_app` (DML only, immutable `audit_logs`).
- **Authorized Lab Boundary:** Zero active network scanning; PCAP replay occurs exclusively in isolated offline lab setups.
- **Static-Spool Bridge (`spool_v1`) Residual Risks:**
  - `StaticSpoolSandboxClient` gives the worker **zero** Docker socket/API access and fails closed when the supervisor heartbeat is absent, stale, or reports an incompatible `protocol_version`.
  - **Shared output spool:** A compromised parser inside `packet-sandbox` has write access to `/spool/out:rw` (UID `10001:10001`) and could forge completion metadata, alter another job's output inside the same volume, or fill the volume. SHA-256 provenance detects tampering relative to input hashes and `validate_sandbox_output` enforces allowlists, symlink/traversal rejection, UTF-8/JSON validity, and byte/line/record limits — it is **not** cryptographic authentication against a compromised sandbox.
  - **Mitigations:** Sequential single-supervisor processing, per-job UUID directories, read-only `/spool/in:ro`, non-root `10001:10001`, `network_mode: none`, `read_only: true`, `cap_drop: ALL`, `no-new-privileges:true`, bounded CPU/memory/PIDs/tmpfs, and explicit `CS_SANDBOX_MODE=disabled` fail-closed default.
