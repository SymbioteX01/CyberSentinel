"""Adversarial security regression tests for G1 Critical Security Hardening."""

from __future__ import annotations

import json
import os
import uuid
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.middleware import RateLimitMiddleware, RequestSizeLimitMiddleware
from app.services.sandbox_protocol import SandboxSecurityError, validate_sandbox_output


def test_production_config_fails_closed_on_insecure_defaults():
    # Default dev JWT secret rejected in production
    with pytest.raises(ValueError, match="JWT_SECRET_KEY"):
        Settings(
            cs_env="production",
            database_url="postgresql+psycopg://cs_app:x@db:5432/cs",
        )

    strong = "s" * 48
    # Debug mode rejected in production
    with pytest.raises(ValueError, match="CS_DEBUG"):
        Settings(
            cs_env="production",
            jwt_secret_key=strong,
            cs_debug=True,
            database_url="postgresql+psycopg://cs_app:x@db:5432/cs",
        )
    # Insecure cookie rejected in production
    with pytest.raises(ValueError, match="COOKIE_SECURE"):
        Settings(
            cs_env="production",
            jwt_secret_key=strong,
            cookie_secure=False,
            database_url="postgresql+psycopg://cs_app:x@db:5432/cs",
        )
    # Wildcard CORS rejected in production
    with pytest.raises(ValueError, match="CORS_ALLOWED_ORIGINS"):
        Settings(
            cs_env="production",
            jwt_secret_key=strong,
            cors_allowed_origins="*",
            database_url="postgresql+psycopg://cs_app:x@db:5432/cs",
        )
    # SQLite rejected in production
    with pytest.raises(ValueError, match="SQLite"):
        Settings(
            cs_env="production",
            jwt_secret_key=strong,
            database_url="sqlite:///./prod.db",
        )
    # Valid hardened production config succeeds
    ok = Settings(
        cs_env="production",
        jwt_secret_key=strong,
        cs_debug=False,
        cookie_secure=True,
        cors_allowed_origins="https://soc.internal.example",
        database_url="postgresql+psycopg://cs_app:x@db:5432/cs",
    )
    assert ok.cs_env == "production"


def test_request_size_limit_and_rate_limit_middleware():
    app = FastAPI()
    app.add_middleware(RequestSizeLimitMiddleware, max_bytes=128)
    app.add_middleware(RateLimitMiddleware, requests_per_minute=2)

    @app.post("/api/v1/echo")
    def echo():
        return {"ok": True}

    @app.get("/api/v1/health")
    def health():
        return {"status": "ok"}

    c = TestClient(app)
    # Health is exempt from rate limit
    for _ in range(5):
        assert c.get("/api/v1/health").status_code == 200

    # Oversized JSON request rejected with 413
    big = c.post(
        "/api/v1/echo",
        content=b"x" * 256,
        headers={"Content-Type": "application/json"},
    )
    assert big.status_code == 413

    # Rate limit enforces 429 + Retry-After after 2 total API requests in 60s (1st was 413)
    assert c.post("/api/v1/echo", content=b"{}", headers={"Content-Type": "application/json"}).status_code == 200
    r429 = c.post("/api/v1/echo", content=b"{}", headers={"Content-Type": "application/json"})
    assert r429.status_code == 429
    assert r429.headers.get("retry-after") == "60"


def _write_status(job_dir: Path, doc: dict) -> None:
    job_dir.mkdir(parents=True, exist_ok=True)
    (job_dir / "status.json").write_text(json.dumps(doc), encoding="utf-8")


def test_sandbox_output_rejects_hardlink_and_malicious_status_metadata(tmp_path: Path):
    jid = uuid.uuid4()
    sha = "a" * 64
    spool_out = tmp_path / "spool_out"
    job_dir = spool_out / str(jid)
    base_doc = {
        "protocol_version": "spool_v1",
        "sandbox_job_id": str(jid),
        "input_sha256": sha,
        "status": "completed",
        "exit_code": 0,
    }

    # Bogus status value
    _write_status(job_dir, {**base_doc, "status": "pwned"})
    with pytest.raises(SandboxSecurityError, match="Unexpected sandbox status"):
        validate_sandbox_output(
            spool_out_dir=spool_out,
            sandbox_job_id=jid,
            expected_input_sha256=sha,
            max_output_bytes=1024 * 1024,
            max_line_bytes=4096,
            max_records=100,
        )

    # Boolean exit_code rejected
    _write_status(job_dir, {**base_doc, "exit_code": True})
    with pytest.raises(SandboxSecurityError, match="exit_code"):
        validate_sandbox_output(
            spool_out_dir=spool_out,
            sandbox_job_id=jid,
            expected_input_sha256=sha,
            max_output_bytes=1024 * 1024,
            max_line_bytes=4096,
            max_records=100,
        )

    # Unsupported protocol_version rejected
    _write_status(job_dir, {**base_doc, "protocol_version": "spool_v99"})
    with pytest.raises(SandboxSecurityError, match="protocol_version"):
        validate_sandbox_output(
            spool_out_dir=spool_out,
            sandbox_job_id=jid,
            expected_input_sha256=sha,
            max_output_bytes=1024 * 1024,
            max_line_bytes=4096,
            max_records=100,
        )

    # Cross-job hardlink attack rejected
    _write_status(job_dir, base_doc)
    other_file = tmp_path / "other_job_secret.json"
    other_file.write_text('{"ts":1}\n', encoding="utf-8")
    zeek_dir = job_dir / "zeek"
    zeek_dir.mkdir(exist_ok=True)
    hardlink_target = zeek_dir / "conn.log"
    os.link(other_file, hardlink_target)
    with pytest.raises(SandboxSecurityError, match="Hardlink rejected"):
        validate_sandbox_output(
            spool_out_dir=spool_out,
            sandbox_job_id=jid,
            expected_input_sha256=sha,
            max_output_bytes=1024 * 1024,
            max_line_bytes=4096,
            max_records=100,
        )


@pytest.mark.anyio
async def test_request_size_limit_chunked_missing_content_length_and_boundary():
    """Verify pure-ASGI RequestSizeLimitMiddleware bounds chunked bodies with no Content-Length."""
    import json

    from starlette.applications import Starlette
    from starlette.responses import JSONResponse
    from starlette.routing import Route

    async def echo(request):
        body = await request.body()
        return JSONResponse({"len": len(body)})

    async def upload(request):
        body = await request.body()
        return JSONResponse({"len": len(body)})

    app = Starlette(
        routes=[
            Route("/api/v1/echo", echo, methods=["POST"]),
            Route("/api/v1/ingestion/uploads", upload, methods=["POST"]),
        ]
    )
    app.add_middleware(RequestSizeLimitMiddleware, max_bytes=100)

    async def _invoke(path: str, chunks: list[bytes], headers: list[tuple[bytes, bytes]] | None = None):
        sent: list[dict] = []
        idx = 0

        async def receive():
            nonlocal idx
            if idx < len(chunks):
                chunk = chunks[idx]
                idx += 1
                return {"type": "http.request", "body": chunk, "more_body": idx < len(chunks)}
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(msg):
            sent.append(msg)

        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "POST",
            "scheme": "http",
            "path": path,
            "raw_path": path.encode("ascii"),
            "query_string": b"",
            "headers": headers or [],
            "client": ("127.0.0.1", 12345),
            "server": ("testserver", 80),
        }
        await app(scope, receive, send)
        start = next(m for m in sent if m["type"] == "http.response.start")
        body = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
        return start["status"], body

    # 1. Boundary size (exact 100 bytes, no Content-Length, multiple chunks) -> 200
    st_ok, body_ok = await _invoke("/api/v1/echo", [b"a" * 40, b"b" * 60])
    assert st_ok == 200 and json.loads(body_ok)["len"] == 100

    # 2. Chunked oversized without Content-Length (101 bytes across 3 chunks) -> 413 RFC 7807
    st_big, body_big = await _invoke("/api/v1/echo", [b"a" * 40, b"b" * 40, b"c" * 21])
    assert st_big == 413
    err = json.loads(body_big)
    assert err["status"] == 413 and err["title"] == "Payload Too Large"

    # 3. Malformed Content-Length -> 400
    st_bad, _ = await _invoke("/api/v1/echo", [b"{}"], [(b"content-length", b"notanumber")])
    assert st_bad == 400

    # 4. Streaming upload endpoint is exempt (>100 bytes passes through)
    st_up, body_up = await _invoke("/api/v1/ingestion/uploads", [b"z" * 150, b"y" * 50])
    assert st_up == 200 and json.loads(body_up)["len"] == 200
