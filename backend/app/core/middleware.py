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


class RequestSizeLimitMiddleware(BaseHTTPMiddleware):
    """Reject oversized non-upload API requests via Content-Length before buffering into RAM."""

    def __init__(self, app, max_bytes: int = _DEFAULT_JSON_MAX_BYTES) -> None:
        super().__init__(app)
        self.max_bytes = max_bytes

    async def dispatch(self, request: Request, call_next) -> Response:
        if (
            request.url.path.startswith("/api/")
            and not request.url.path.startswith(_STREAMING_UPLOAD_PREFIX)
        ):
            cl = request.headers.get("content-length")
            if cl is not None:
                try:
                    size = int(cl)
                except ValueError:
                    return JSONResponse(
                        status_code=400,
                        content={
                            "type": "about:blank",
                            "title": "Invalid Content-Length",
                            "status": 400,
                            "detail": "Malformed Content-Length header",
                        },
                    )
                if size > self.max_bytes:
                    return JSONResponse(
                        status_code=413,
                        content={
                            "type": "about:blank",
                            "title": "Payload Too Large",
                            "status": 413,
                            "detail": f"Request body exceeds maximum allowed size ({self.max_bytes} bytes)",
                        },
                    )
        return await call_next(request)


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
