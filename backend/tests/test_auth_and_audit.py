"""Tests for Argon2id auth, refresh-token rotation/reuse, RBAC, and audit hash chain."""

from __future__ import annotations

import concurrent.futures

from fastapi.testclient import TestClient
from sqlalchemy import update
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import app.models  # noqa: F401
from app.core.config import get_settings
from app.core.db import Base, create_db_engine, get_db
from app.core.security import hash_password, verify_password
from app.main import create_app
from app.models.entities import AuditLog, User
from app.services.audit import verify_audit_chain, write_audit_event


def _setup_test_client():
    # StaticPool shares one SQLite in-memory DB across threads for concurrency tests
    engine = create_db_engine("sqlite:///:memory:")
    from sqlalchemy import create_engine, event

    engine.dispose()
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
        future=True,
    )

    @event.listens_for(engine, "connect")
    def _fk(conn, _rec):
        cur = conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(bind=engine)
    Session = sessionmaker(bind=engine, autoflush=False, autocommit=False)

    with Session() as db:
        db.add_all(
            [
                User(
                    username="admin_u",
                    email="admin@example.local",
                    password_hash=hash_password("StrongAdminPass!123"),
                    role="admin",
                ),
                User(
                    username="analyst_u",
                    email="analyst@example.local",
                    password_hash=hash_password("StrongAnalystPass!123"),
                    role="analyst",
                ),
                User(
                    username="auditor_u",
                    email="auditor@example.local",
                    password_hash=hash_password("StrongAuditorPass!123"),
                    role="auditor",
                ),
            ]
        )
        db.commit()

    # Allow http://testserver cookie transmission during unit tests
    get_settings.cache_clear()
    settings = get_settings()
    settings.cookie_secure = False

    app = create_app()

    def _override_db():
        with Session() as db:
            yield db

    app.dependency_overrides[get_db] = _override_db
    return TestClient(app), Session, engine


def test_argon2id_hashing_and_verification():
    hashed = hash_password("CorrectHorseBatteryStaple!9")
    assert hashed.startswith("$argon2id$")
    assert verify_password(hashed, "CorrectHorseBatteryStaple!9") is True
    assert verify_password(hashed, "wrong-password") is False


def test_login_refresh_rotation_and_reuse_detection():
    client, _Session, engine = _setup_test_client()

    # Login
    r = client.post(
        "/api/v1/auth/login",
        json={"username": "admin_u", "password": "StrongAdminPass!123"},
    )
    assert r.status_code == 200
    token_1 = r.json()["access_token"]
    cookie_1 = r.cookies.get("cs_refresh_token")
    assert cookie_1

    # /me succeeds with valid bearer token
    me = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token_1}"})
    assert me.status_code == 200
    assert me.json()["role"] == "admin"

    # Rotate refresh token
    ref = client.post("/api/v1/auth/refresh", cookies={"cs_refresh_token": cookie_1})
    assert ref.status_code == 200
    cookie_2 = ref.cookies.get("cs_refresh_token")
    assert cookie_2 and cookie_2 != cookie_1

    # Replaying revoked cookie_1 triggers reuse detection and revokes cookie_2 too
    replay = client.post("/api/v1/auth/refresh", cookies={"cs_refresh_token": cookie_1})
    assert replay.status_code == 401
    after = client.post("/api/v1/auth/refresh", cookies={"cs_refresh_token": cookie_2})
    assert after.status_code == 401
    engine.dispose()


def test_account_lockout_after_repeated_failures():
    client, _Session, engine = _setup_test_client()
    for _ in range(5):
        r = client.post("/api/v1/auth/login", json={"username": "analyst_u", "password": "bad"})
        assert r.status_code == 401

    locked = client.post(
        "/api/v1/auth/login",
        json={"username": "analyst_u", "password": "StrongAnalystPass!123"},
    )
    assert locked.status_code == 423
    engine.dispose()


def test_rbac_enforcement_on_audit_logs():
    client, _Session, engine = _setup_test_client()

    analyst_token = client.post(
        "/api/v1/auth/login",
        json={"username": "analyst_u", "password": "StrongAnalystPass!123"},
    ).json()["access_token"]
    auditor_token = client.post(
        "/api/v1/auth/login",
        json={"username": "auditor_u", "password": "StrongAuditorPass!123"},
    ).json()["access_token"]

    # Analyst forbidden
    denied = client.get(
        "/api/v1/audit-logs", headers={"Authorization": f"Bearer {analyst_token}"}
    )
    assert denied.status_code == 403

    # Auditor allowed and sees valid chain
    ok = client.get(
        "/api/v1/audit-logs", headers={"Authorization": f"Bearer {auditor_token}"}
    )
    assert ok.status_code == 200
    assert ok.json()["chain_valid"] is True
    engine.dispose()


def test_concurrent_audit_chain_and_tamper_detection():
    _client, Session, engine = _setup_test_client()

    def _worker(i: int):
        with Session() as db:
            write_audit_event(
                db,
                actor_user_id=None,
                action="concurrent_test",
                resource_type="system",
                resource_id=str(i),
                outcome="success",
                details_json={"seq": i},
            )

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        list(pool.map(_worker, range(12)))

    with Session() as db:
        valid, total, broken = verify_audit_chain(db)
        assert valid is True
        assert total == 12
        assert broken is None

        # Simulate tampering with entry #5
        db.execute(update(AuditLog).where(AuditLog.id == 5).values(action="tampered"))
        db.commit()
        valid2, _total2, broken2 = verify_audit_chain(db)
        assert valid2 is False
        assert broken2 == 5

    engine.dispose()
