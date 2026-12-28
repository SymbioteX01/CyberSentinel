"""FastAPI application factory for CyberSentinel Edge v2.0."""

from __future__ import annotations

from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from app.api.analytics import router as analytics_router
from app.api.auth import router as auth_router
from app.api.detections import router as detections_router
from app.api.episodes import router as episodes_router
from app.api.explanations import router as explanations_router
from app.api.forecasts import router as forecasts_router
from app.api.incidents import router as incidents_router
from app.api.ingestion import router as ingestion_router
from app.api.models import router as models_router
from app.api.temporal import router as temporal_router
from app.api.threat_intel import router as threat_intel_router
from app.core.config import get_settings
from app.core.db import check_db_ready, get_db
from app.core.errors import register_error_handlers
from app.core.middleware import (
    RateLimitMiddleware,
    RequestSizeLimitMiddleware,
    SecurityHeadersMiddleware,
)
from app.services.readiness import evaluate_readiness


def create_app() -> FastAPI:
    settings = get_settings()

    app = FastAPI(
        title="CyberSentinel Edge API",
        version="2.0.0-alpha",
        docs_url="/api/docs" if settings.cs_env != "production" else None,
        redoc_url=None,
        openapi_url="/api/openapi.json" if settings.cs_env != "production" else None,
    )

    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(RequestSizeLimitMiddleware)
    if settings.cs_env == "production":
        app.add_middleware(
            RateLimitMiddleware,
            requests_per_minute=settings.rate_limit_requests_per_minute,
        )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
    )

    register_error_handlers(app)
    app.include_router(auth_router)
    app.include_router(ingestion_router)
    app.include_router(analytics_router)
    app.include_router(incidents_router)
    app.include_router(detections_router)
    app.include_router(explanations_router)
    app.include_router(episodes_router)
    app.include_router(models_router)
    app.include_router(temporal_router)
    app.include_router(forecasts_router)
    app.include_router(threat_intel_router)

    @app.get("/api/v1/health", tags=["system"])
    def health(db: Session = Depends(get_db)) -> dict:
        db_ok = check_db_ready(db)
        return {
            "status": "ok" if db_ok else "degraded",
            "version": "2.0.0-alpha",
            "profile": settings.cs_profile,
            "database_ready": db_ok,
            "offline_mode": settings.cs_offline_mode,
        }

    @app.get("/api/v1/health/live", tags=["system"])
    def health_live() -> dict:
        return {"status": "alive", "version": "2.0.0-alpha"}

    @app.get("/api/v1/health/ready", tags=["system"])
    def health_ready(db: Session = Depends(get_db)) -> JSONResponse:
        ready, payload = evaluate_readiness(db, settings)
        return JSONResponse(status_code=200 if ready else 503, content=payload)

    return app


app = create_app()
