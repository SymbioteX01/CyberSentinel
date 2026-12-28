# CyberSentinel Edge — G1 Critical Security Hardening

## Controls Implemented
1. **Production Fail-Closed Configuration ([config.py](file:///c:/Users/Admin/Desktop/CyberSentinel/backend/app/core/config.py)):**
   - Rejects default dev `JWT_SECRET_KEY`, `CS_DEBUG=True`, `COOKIE_SECURE=False`, wildcard `CORS_ALLOWED_ORIGINS='*'`, and SQLite `DATABASE_URL` when `CS_ENV=production`.
2. **API Abuse Resistance ([middleware.py](file:///c:/Users/Admin/Desktop/CyberSentinel/backend/app/core/middleware.py), [main.py](file:///c:/Users/Admin/Desktop/CyberSentinel/backend/app/main.py)):**
   - `RequestSizeLimitMiddleware` enforces a `10 MiB` `Content-Length` ceiling on non-upload API endpoints (`413 Payload Too Large`, `400` on malformed header), exempting streaming `/api/v1/ingestion/uploads`.
   - `RateLimitMiddleware` enforces thread-safe in-process sliding-window rate limiting per client IP (`429 Too Many Requests` + `Retry-After: 60`) in production.
3. **Sandbox Output Hardening ([sandbox_protocol.py](file:///c:/Users/Admin/Desktop/CyberSentinel/backend/app/services/sandbox_protocol.py)):**
   - `_assert_regular_within` now rejects **hardlinks** (`st_nlink > 1`) in addition to symlinks and path escapes to block cross-job hardlink attacks.
   - `validate_sandbox_output` strictly allowlists `status` (`completed`, `failed`, `timeout`, `rejected`), rejects boolean/non-int `exit_code`, and validates `protocol_version == "spool_v1"`.

## Residual Risks & Honest Limitations
- **Shared static `spool/out` mount:** Within a single static sibling container, a compromised Zeek/Suricata process running as UID `10001` shares the writable `spool/out` mount across sequential jobs unless each job runs in a fresh ephemeral container or per-job UID. Host-side validation (`_assert_regular_within`, hardlink/symlink checks, provenance hashes) mitigates host escape and cross-job tampering on read, not intra-container read-after-write while the same UID executes.
- **In-process rate limiter:** `RateLimitMiddleware` state is local to each worker process and does not provide distributed protection across multiple replicas without a reverse-proxy limiter (no Redis in v2.0 lean architecture).
- **Publisher signatures for offline threat intel:** SHA-256 verifies integrity only (`VERIFIED_SHA256_ONLY`).
