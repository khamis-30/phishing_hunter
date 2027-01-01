import hashlib
import secrets
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from fastapi import Depends, HTTPException, Request
from sqlalchemy.orm import Session

from .cache import hit
from .config import get_settings
from .db import get_db
from .models import AuditLog, Role, User, UserSession

COOKIE = "radar_session"
_hasher = PasswordHasher()
# Checked when an account does not exist, so response time does not reveal which emails are registered.
_DUMMY = _hasher.hash("not a real password")
RANK = {Role.VIEWER: 0, Role.ANALYST: 1, Role.ADMIN: 2}
MIN_PASSWORD = 12


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password: str, hashed: str | None) -> bool:
    try:
        return _hasher.verify(hashed or _DUMMY, password) and hashed is not None
    except (VerificationError, InvalidHashError):
        return False


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def create_session(db: Session, user: User) -> str:
    token = secrets.token_urlsafe(32)
    expires = datetime.now(UTC) + timedelta(hours=get_settings().session_hours)
    db.add(UserSession(token_hash=_token_hash(token), user_id=user.id, expires_at=expires))
    return token


def session_user(db: Session, token: str | None) -> User | None:
    if not token:
        return None
    row = db.get(UserSession, _token_hash(token))
    if not row or row.expires_at <= datetime.now(UTC) or not row.user.is_active:
        return None
    return row.user


def session_key(token: str | None) -> str:
    return _token_hash(token or "")


def client_ip(request: Request) -> str:
    if get_settings().trusted_proxy and (forwarded := request.headers.get("x-real-ip")):
        return forwarded[:64]
    return request.client.host if request.client else ""


def allowed_origins() -> set[str]:
    s = get_settings()
    return {s.public_origin} | ({"http://localhost:5173"} if s.environment == "development" else set())


def rate_limit(key: str, limit: int, seconds: int) -> None:
    count, ttl = hit(key, seconds)
    if count > limit:
        raise HTTPException(429, "Too many requests. Wait a moment and try again", {"Retry-After": str(ttl)})


Db = Annotated[Session, Depends(get_db)]


def current_user(request: Request, db: Db) -> User:
    user = session_user(db, request.cookies.get(COOKIE))
    if not user:
        raise HTTPException(401, "Sign in to continue")
    rate_limit(f"api:{user.id}", 600, 60)
    return user


CurrentUser = Annotated[User, Depends(current_user)]


def require(role: Role):
    def check(user: CurrentUser) -> User:
        if RANK[user.role] < RANK[role]:
            raise HTTPException(403, f"This needs the {role} role")
        return user

    return Depends(check)


Analyst = Annotated[User, require(Role.ANALYST)]
Admin = Annotated[User, require(Role.ADMIN)]


def audit(
    db: Session, request: Request, user: User | None, action: str, target: str = "", **detail: Any
) -> None:
    db.add(
        AuditLog(
            organization_id=user.organization_id if user else None,
            user_id=user.id if user else None,
            actor=user.email if user else str(detail.pop("email", ""))[:320],
            action=action,
            target=target[:300],
            detail=detail,
            ip=client_ip(request),
        )
    )
