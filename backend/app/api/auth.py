"""Authentication, refresh-token rotation, and audit-log inspection routes."""

from __future__ import annotations

import ipaddress
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Cookie, Depends, HTTPException, Query, Request, Response, status
from pydantic import BaseModel, Field
from sqlalchemy import desc, select, update
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, require_admin_or_auditor
from app.core.config import get_settings
from app.core.db import get_db
from app.core.security import (
    create_access_token,
    generate_refresh_token,
    hash_token,
    verify_password,
)
from app.models.entities import AuditLog, RefreshToken, User
from app.services.audit import verify_audit_chain, write_audit_event

router = APIRouter(prefix="/api/v1", tags=["auth", "audit"])

REFRESH_COOKIE_NAME = "cs_refresh_token"
MAX_FAILED_LOGINS = 5
LOCKOUT_MINUTES = 15


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class UserSummary(BaseModel):
    id: str
    username: str
    email: str
    role: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    user: UserSummary


def _set_refresh_cookie(response: Response, raw_token: str) -> None:
    s = get_settings()
    response.set_cookie(
        key=REFRESH_COOKIE_NAME,
        value=raw_token,
        httponly=True,
        secure=s.cookie_secure,
        samesite=s.cookie_samesite,
        max_age=s.jwt_refresh_token_expire_days * 86400,
        path="/api/v1/auth",
    )


def _clear_refresh_cookie(response: Response) -> None:
    response.delete_cookie(key=REFRESH_COOKIE_NAME, path="/api/v1/auth")


def _as_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def _safe_client_ip(request: Request) -> str | None:
    """Return canonical IP string for PostgreSQL INET column, or None if invalid."""
    raw = request.client.host if request.client else None
    if not raw:
        return None
    try:
        return str(ipaddress.ip_address(raw))
    except ValueError:
        return None


@router.post("/auth/login", response_model=TokenResponse)
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> TokenResponse:
    now = datetime.now(UTC)
    user = db.execute(select(User).where(User.username == payload.username)).scalar_one_or_none()

    if user is None or not user.is_active:
        write_audit_event(
            db,
            actor_user_id=None,
            action="auth_login_failed",
            resource_type="user",
            resource_id=payload.username,
            outcome="denied",
            details_json={"reason": "unknown_or_inactive"},
        )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")

    if user.locked_until is not None and _as_utc(user.locked_until) > now:
        write_audit_event(
            db,
            actor_user_id=user.id,
            action="auth_login_locked",
            resource_type="user",
            resource_id=str(user.id),
            outcome="denied",
        )
        raise HTTPException(
            status_code=status.HTTP_423_LOCKED,
            detail="Account temporarily locked due to repeated failed attempts",
        )

    if not verify_password(user.password_hash, payload.password):
        user.failed_login_count += 1
        if user.failed_login_count >= MAX_FAILED_LOGINS:
            user.locked_until = now + timedelta(minutes=LOCKOUT_MINUTES)
        db.commit()
        write_audit_event(
            db,
            actor_user_id=user.id,
            action="auth_login_failed",
            resource_type="user",
            resource_id=str(user.id),
            outcome="denied",
            details_json={"failed_login_count": user.failed_login_count},
        )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")

    # Successful login: reset lockout counters
    user.failed_login_count = 0
    user.locked_until = None

    settings = get_settings()
    raw_refresh, refresh_hash = generate_refresh_token()
    db.add(
        RefreshToken(
            user_id=user.id,
            token_hash=refresh_hash,
            expires_at=now + timedelta(days=settings.jwt_refresh_token_expire_days),
            client_ip=_safe_client_ip(request),
            user_agent=(request.headers.get("user-agent") or "")[:512] or None,
        )
    )
    db.commit()

    write_audit_event(
        db,
        actor_user_id=user.id,
        action="auth_login_success",
        resource_type="user",
        resource_id=str(user.id),
        outcome="success",
    )

    access_token, expires_in = create_access_token(
        user_id=user.id, username=user.username, role=user.role
    )
    _set_refresh_cookie(response, raw_refresh)
    return TokenResponse(
        access_token=access_token,
        expires_in=expires_in,
        user=UserSummary(id=str(user.id), username=user.username, email=user.email, role=user.role),
    )


@router.post("/auth/refresh", response_model=TokenResponse)
def refresh_session(
    request: Request,
    response: Response,
    refresh_cookie: str | None = Cookie(default=None, alias=REFRESH_COOKIE_NAME),
    db: Session = Depends(get_db),
) -> TokenResponse:
    if not refresh_cookie:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token missing")

    now = datetime.now(UTC)
    token_hash = hash_token(refresh_cookie)
    record = db.execute(
        select(RefreshToken).where(RefreshToken.token_hash == token_hash)
    ).scalar_one_or_none()

    if record is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid refresh token")

    # Reuse detection: replaying an already-revoked token revokes ALL user sessions
    if record.revoked_at is not None:
        db.execute(
            update(RefreshToken)
            .where(RefreshToken.user_id == record.user_id, RefreshToken.revoked_at.is_(None))
            .values(revoked_at=now)
        )
        db.commit()
        write_audit_event(
            db,
            actor_user_id=record.user_id,
            action="auth_refresh_reuse_detected",
            resource_type="refresh_token",
            resource_id=str(record.id),
            outcome="denied",
        )
        _clear_refresh_cookie(response)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token revoked; all sessions terminated",
        )

    if _as_utc(record.expires_at) <= now:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token expired")

    user = db.get(User, record.user_id)
    if user is None or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User unavailable")

    # Rotate: revoke old, issue new
    record.revoked_at = now
    settings = get_settings()
    raw_new, new_hash = generate_refresh_token()
    db.add(
        RefreshToken(
            user_id=user.id,
            token_hash=new_hash,
            expires_at=now + timedelta(days=settings.jwt_refresh_token_expire_days),
            client_ip=_safe_client_ip(request),
            user_agent=(request.headers.get("user-agent") or "")[:512] or None,
        )
    )
    db.commit()

    access_token, expires_in = create_access_token(
        user_id=user.id, username=user.username, role=user.role
    )
    _set_refresh_cookie(response, raw_new)
    return TokenResponse(
        access_token=access_token,
        expires_in=expires_in,
        user=UserSummary(id=str(user.id), username=user.username, email=user.email, role=user.role),
    )


@router.post("/auth/logout")
def logout(
    response: Response,
    refresh_cookie: str | None = Cookie(default=None, alias=REFRESH_COOKIE_NAME),
    db: Session = Depends(get_db),
) -> dict:
    if refresh_cookie:
        record = db.execute(
            select(RefreshToken).where(RefreshToken.token_hash == hash_token(refresh_cookie))
        ).scalar_one_or_none()
        if record is not None and record.revoked_at is None:
            record.revoked_at = datetime.now(UTC)
            db.commit()
            write_audit_event(
                db,
                actor_user_id=record.user_id,
                action="auth_logout",
                resource_type="user",
                resource_id=str(record.user_id),
                outcome="success",
            )
    _clear_refresh_cookie(response)
    return {"status": "logged_out"}


@router.get("/auth/me", response_model=UserSummary)
def me(user: User = Depends(get_current_user)) -> UserSummary:
    return UserSummary(id=str(user.id), username=user.username, email=user.email, role=user.role)


@router.get("/audit-logs/verify")
def verify_audit_logs_integrity(
    _user: User = Depends(require_admin_or_auditor),
    db: Session = Depends(get_db),
) -> dict:
    chain_valid, total_entries, broken_at_id = verify_audit_chain(db)
    return {
        "chain_valid": chain_valid,
        "total_entries": total_entries,
        "first_broken_id": broken_at_id,
    }


@router.get("/audit-logs")
def list_audit_logs(
    resource_type: str | None = Query(default=None, max_length=64),
    resource_id: str | None = Query(default=None, max_length=128),
    since: datetime | None = Query(default=None),
    until: datetime | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    _user: User = Depends(require_admin_or_auditor),
    db: Session = Depends(get_db),
) -> dict:
    chain_valid, total_entries, broken_at_id = verify_audit_chain(db)
    stmt = select(AuditLog)
    if resource_type is not None:
        stmt = stmt.where(AuditLog.resource_type == resource_type)
    if resource_id is not None:
        stmt = stmt.where(AuditLog.resource_id == resource_id)
    if since is not None:
        stmt = stmt.where(AuditLog.created_at >= _as_utc(since))
    if until is not None:
        stmt = stmt.where(AuditLog.created_at <= _as_utc(until))
    rows = db.execute(stmt.order_by(desc(AuditLog.id)).offset(offset).limit(limit)).scalars().all()
    return {
        "chain_valid": chain_valid,
        "total_entries": total_entries,
        "first_broken_id": broken_at_id,
        "items": [
            {
                "id": r.id,
                "actor_user_id": str(r.actor_user_id) if r.actor_user_id else None,
                "action": r.action,
                "resource_type": r.resource_type,
                "resource_id": r.resource_id,
                "outcome": r.outcome,
                "details": r.details_json,
                "entry_hash": r.entry_hash,
                "prev_hash": r.prev_hash,
                "created_at": r.created_at.isoformat(),
            }
            for r in rows
        ],
    }
