"""Application configuration via Pydantic Settings v2 (lean CPU-only defaults)."""

from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    cs_profile: Literal["lean", "standard"] = "lean"
    cs_env: Literal["development", "testing", "production"] = "development"
    cs_debug: bool = False
    cs_log_level: str = "INFO"
    cs_offline_mode: bool = True

    database_url: str = "sqlite:///./data/cybersentinel_dev.db"
    database_migrator_url: str | None = None

    jwt_secret_key: str = Field(default="dev-only-insecure-change-me-in-env-at-least-32-chars")
    jwt_algorithm: str = "HS256"
    jwt_access_token_expire_minutes: int = 15
    jwt_refresh_token_expire_days: int = 7

    cookie_secure: bool = True
    cookie_samesite: Literal["strict", "lax", "none"] = "strict"

    argon2_time_cost: int = 2
    argon2_memory_cost_kib: int = 65536
    argon2_parallelism: int = 2

    cs_data_dir: str = "./data"
    cs_models_dir: str = "./ml/models"
    cs_max_upload_bytes: int = 262_144_000
    cs_max_uncompressed_bytes: int = 524_288_000
    cs_max_line_bytes: int = 1_048_576
    cs_max_records_per_batch: int = 50_000
    cs_sandbox_timeout_seconds: int = 120
    cs_sandbox_mode: Literal["disabled", "spool"] = "disabled"
    cs_sandbox_poll_seconds: float = 0.25
    cs_sandbox_heartbeat_max_age_seconds: float = 30.0

    duckdb_memory_limit: str = "512MB"
    ml_n_jobs: int = 2
    alert_budget_per_hour: int = 50
    retention_days_flagged_events: int = 30

    cors_allowed_origins: str = "http://localhost:5173"
    rate_limit_requests_per_minute: int = 120

    @property
    def cors_origins_list(self) -> list[str]:
        return [o.strip() for o in self.cors_allowed_origins.split(",") if o.strip()]

    @field_validator("jwt_secret_key")
    @classmethod
    def _validate_jwt_secret(cls, v: str) -> str:
        if len(v) < 32:
            raise ValueError("JWT_SECRET_KEY must be at least 32 characters")
        return v

    @model_validator(mode="after")
    def _enforce_production_fail_closed(self) -> Settings:
        if self.cs_env != "production":
            return self
        if self.jwt_secret_key.startswith("dev-only-insecure"):
            raise ValueError("JWT_SECRET_KEY must be overridden with a strong secret in production")
        if self.cs_debug:
            raise ValueError("CS_DEBUG must be False in production")
        if not self.cookie_secure:
            raise ValueError("COOKIE_SECURE must be True in production")
        if any(origin == "*" for origin in self.cors_origins_list):
            raise ValueError("CORS_ALLOWED_ORIGINS must not contain '*' in production")
        if self.database_url.startswith("sqlite"):
            raise ValueError("SQLite database_url is prohibited in production; use PostgreSQL 16")
        return self


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
