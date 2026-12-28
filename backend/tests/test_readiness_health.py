"""Tests for liveness and dependency-aware readiness endpoints."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from app.core.config import get_settings
from app.core.db import Base, get_db
from app.main import create_app


def _make_client(tmp_path: Path, monkeypatch) -> TestClient:
    data_dir = tmp_path / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    db_path = data_dir / "test_ready.db"
    monkeypatch.setenv("CS_ENV", "testing")
    monkeypatch.setenv("CS_DATA_DIR", str(data_dir))
    monkeypatch.setenv("CS_MODELS_DIR", str(tmp_path / "empty_models"))
    monkeypatch.setenv("CS_SANDBOX_MODE", "disabled")
    monkeypatch.setenv("CS_OFFLINE_MODE", "true")
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_path}")
    get_settings.cache_clear()

    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    engine = create_engine(f"sqlite:///{db_path}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    TestingSession = sessionmaker(bind=engine)

    app = create_app()

    def _override_db():
        s = TestingSession()
        try:
            yield s
        finally:
            s.close()

    app.dependency_overrides[get_db] = _override_db
    return TestClient(app)


def test_health_live_returns_alive(tmp_path: Path, monkeypatch) -> None:
    client = _make_client(tmp_path, monkeypatch)
    resp = client.get("/api/v1/health/live")
    assert resp.status_code == 200
    assert resp.json()["status"] == "alive"
    get_settings.cache_clear()


def test_health_ready_ok_without_optional_models_or_intel(tmp_path: Path, monkeypatch) -> None:
    client = _make_client(tmp_path, monkeypatch)
    resp = client.get("/api/v1/health/ready")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ready"
    assert body["offline_mode"] is True
    assert body["checks"]["database"]["status"] == "ok"
    assert body["checks"]["storage"]["status"] == "ok"
    assert body["checks"]["sandbox"]["status"] == "disabled"
    assert body["checks"]["models"]["status"] == "empty"
    assert body["checks"]["threat_intel"]["status"] == "empty"
    # Ensure no absolute filesystem paths or secrets leak
    raw = resp.text
    assert str(tmp_path) not in raw
    assert "jwt" not in raw.lower()
    get_settings.cache_clear()


def test_health_ready_503_when_storage_missing(tmp_path: Path, monkeypatch) -> None:
    _make_client(tmp_path, monkeypatch)
    missing = tmp_path / "does_not_exist"
    monkeypatch.setenv("CS_DATA_DIR", str(missing))
    get_settings.cache_clear()
    app = create_app()
    # Reuse the existing DB override from a fresh client factory with missing dir
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    db_path = tmp_path / "data" / "test_ready.db"
    engine = create_engine(f"sqlite:///{db_path}", connect_args={"check_same_thread": False})
    TestingSession = sessionmaker(bind=engine)

    def _override_db():
        s = TestingSession()
        try:
            yield s
        finally:
            s.close()

    app.dependency_overrides[get_db] = _override_db
    resp = TestClient(app).get("/api/v1/health/ready")
    assert resp.status_code == 503
    body = resp.json()
    assert body["status"] == "not_ready"
    assert body["checks"]["storage"]["status"] == "unavailable"
    assert str(missing) not in resp.text
    get_settings.cache_clear()
