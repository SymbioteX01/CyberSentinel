"""HTTP security headers, request body-size limits, and in-process rate limiting."""

from __future__ import annotations

import threading
import time
from collections import deque

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

_DEFAULT_JSON_MAX_BYTES = 10 * 1024 * 1024  # 10 MiB for non-upload API requests
_STREAMING_UPLOAD_PREFIX = "/api/v1/ingestion/uploads"


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next) -> Response:
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"
        )
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response


class _BodyTooLargeError(Exception):
    """Raised internally when streamed/chunked ASGI request body exceeds max_bytes."""


class RequestSizeLimitMiddleware:
    """Pure ASGI middleware bounding BOTH Content-Length and chunked/streamed request bodies.

    - Rejects oversized Content-Length before reading any body bytes.
    - Wraps ASGI `receive()` to count streamed bytes incrementally without unbounded buffering.
    - Exempts streaming upload route `/api/v1/ingestion/uploads` (which enforces its own ceiling).
    """

    def __init__(self, app, max_bytes: int = _DEFAULT_JSON_MAX_BYTES) -> None:
        self.app = app
        self.max_bytes = max_bytes

    @staticmethod
    async def _send_json_error(send, status_code: int, title: str, detail: str) -> None:
        import json

        payload = json.dumps(
            {
                "type": "about:blank",
                "title": title,
                "status": status_code,
                "detail": detail,
            }
        ).encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": status_code,
                "headers": [
                    (b"content-type", b"application/problem+json"),
                    (b"content-length", str(len(payload)).encode("ascii")),
                ],
            }
        )
        await send({"type": "http.response.body", "body": payload})

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path: str = scope.get("path", "")
        if not path.startswith("/api/") or path.startswith(_STREAMING_UPLOAD_PREFIX):
            await self.app(scope, receive, send)
            return

        headers = {k.lower(): v for k, v in scope.get("headers", ())}
        raw_cl = headers.get(b"content-length")
        if raw_cl is not None:
            try:
                declared_size = int(raw_cl.decode("ascii"))
                if declared_size < 0:
                    raise ValueError("negative")
            except (UnicodeDecodeError, ValueError):
                await self._send_json_error(
                    send, 400, "Invalid Content-Length", "Malformed Content-Length header"
                )
                return
            if declared_size > self.max_bytes:
                await self._send_json_error(
                    send,
                    413,
                    "Payload Too Large",
                    f"Request body exceeds maximum allowed size ({self.max_bytes} bytes)",
                )
                return

        received_bytes = 0
        response_started = False

        async def _guarded_send(message) -> None:
            nonlocal response_started
            if message["type"] == "http.response.start":
                response_started = True
            await send(message)

        async def _bounded_receive():
            nonlocal received_bytes
            message = await receive()
            if message["type"] == "http.request":
                chunk = message.get("body", b"")
                received_bytes += len(chunk)
                if received_bytes > self.max_bytes:
                    raise _BodyTooLargeError()
            return message

        try:
            await self.app(scope, _bounded_receive, _guarded_send)
        except _BodyTooLargeError:
            if not response_started:
                await self._send_json_error(
                    send,
                    413,
                    "Payload Too Large",
                    f"Request body exceeds maximum allowed size ({self.max_bytes} bytes)",
                )


class RateLimitMiddleware(BaseHTTPMiddleware):
    """Lightweight thread-safe in-process sliding-window rate limiter (per client IP).

    LIMITATION: State is stored in process memory only and is NOT shared across multiple
    worker processes or replicas. For distributed deployments, enforce edge rate limiting
    at the reverse proxy (no Redis dependency in v2.0 lean architecture).
    """

    def __init__(self, app, requests_per_minute: int = 120) -> None:
        super().__init__(app)
        self.requests_per_minute = max(1, int(requests_per_minute))
        self._window_s = 60.0
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = {}

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()

    async def dispatch(self, request: Request, call_next) -> Response:
        if not request.url.path.startswith("/api/") or request.url.path == "/api/v1/health":
            return await call_next(request)
        client_ip = request.client.host if request.client else "unknown"
        now = time.monotonic()
        cutoff = now - self._window_s
        with self._lock:
            dq = self._buckets.setdefault(client_ip, deque())
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) >= self.requests_per_minute:
                return JSONResponse(
                    status_code=429,
                    headers={"Retry-After": "60"},
                    content={
                        "type": "about:blank",
                        "title": "Too Many Requests",
                        "status": 429,
                        "detail": "Rate limit exceeded; retry after 60 seconds",
                    },
                )
            dq.append(now)
        return await call_next(request)
