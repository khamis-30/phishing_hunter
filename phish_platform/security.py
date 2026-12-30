"""Passwords, sessions, roles, CSRF, rate limits and the audit log."""
from __future__ import annotations

import hashlib
import hmac
import secrets
import uuid
from dataclasses import dataclass
from datetime import timedelta
from typing import Annotated

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from fastapi import Depends, HTTPException, Request, Response
from sqlalchemy import delete, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from .config import settings
from .db import get_db
from .models import ROLES, AuditEvent, LoginSession, Membership, Organization, RateCount, User, utcnow

_hasher = PasswordHasher()  # Argon2id with the library's current defaults (RFC 9106).
_DUMMY = _hasher.hash(secrets.token_hex(16))
_SAFE = {"GET", "HEAD", "OPTIONS"}
_COMMON = {"password", "passw0rd", "qwerty", "letmein", "welcome", "iloveyou", "admin", "123456", "changeme",
           "phishhunter", "phish-hunter"}

Db = Annotated[Session, Depends(get_db)]


def digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def check_password_rules(password: str, email: str) -> None:
    lowered = password.lower()
    stem = lowered.strip("0123456789!@#$%^&*.?_- ")
    if len(password) < 12:
        problem = "Use at least 12 characters. A short sentence works well."
    elif len(password) > 256:
        problem = "Use at most 256 characters."
    elif len(set(lowered)) < 5 or stem in _COMMON or not stem:
        problem = "That password is too easy to guess."
    elif email.split("@")[0].lower() in lowered and len(email.split("@")[0]) > 3:
        problem = "Do not use your email address in the password."
    else:
        return
    raise HTTPException(422, {"message": problem, "fields": {"password": problem}})


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(user: User | None, password: str) -> bool:
    """Takes the same time whether or not the account exists."""
    try:
        ok = _hasher.verify(user.password_hash if user else _DUMMY, password)
    except (VerificationError, InvalidHashError):
        return False
    if user and _hasher.check_needs_rehash(user.password_hash):
        user.password_hash = _hasher.hash(password)
    return ok and user is not None


# --- sessions ------------------------------------------------------------------

def cookie_name() -> str:
    # The __Host- prefix makes browsers refuse the cookie unless it is Secure and bound to this host.
    return "__Host-ph_session" if settings().cookies_secure else "ph_session"


def start_session(db: Session, response: Response, user: User, org_id: uuid.UUID) -> LoginSession:
    token = secrets.token_urlsafe(32)
    row = LoginSession(token_hash=digest(token), user_id=user.id, org_id=org_id, csrf_token=secrets.token_urlsafe(24),
                       expires_at=utcnow() + timedelta(hours=settings().session_hours))
    db.add(row)
    response.set_cookie(cookie_name(), token, max_age=settings().session_hours * 3600, httponly=True,
                        secure=settings().cookies_secure, samesite="strict", path="/")
    return row


def end_sessions(db: Session, user_id: uuid.UUID, keep: str = "") -> None:
    db.execute(delete(LoginSession).where(LoginSession.user_id == user_id, LoginSession.token_hash != keep))


@dataclass
class Context:
    """Who is asking, and for which organisation. Routes take the organisation only from here."""

    db: Session
    request: Request
    user: User
    org: Organization
    role: str
    session: LoginSession

    @property
    def org_id(self) -> uuid.UUID:
        return self.org.id

    def audit(self, action: str, target: str = "", **detail) -> None:
        audit(self.db, self.request, action, target, org_id=self.org.id, user_id=self.user.id, **detail)


def client_ip(request: Request) -> str:
    return request.client.host if request.client else ""


def audit(db: Session, request: Request, action: str, target: str = "", *, org_id=None, user_id=None, **detail) -> None:
    db.add(AuditEvent(org_id=org_id, user_id=user_id, action=action, target=target[:300], detail=detail,
                      ip=client_ip(request)))


def current(request: Request, db: Db) -> Context:
    token = request.cookies.get(cookie_name(), "")
    session = db.get(LoginSession, digest(token)) if token else None
    if session is None or session.expires_at <= utcnow():
        raise HTTPException(401, "Please sign in.")
    if request.method not in _SAFE and not hmac.compare_digest(
            request.headers.get("x-csrf-token", "").encode(), session.csrf_token.encode()):
        raise HTTPException(403, "This page is out of date. Reload it and try again.")
    # The role is read on every request, so removing someone takes effect at once.
    member = db.scalar(select(Membership).where(Membership.user_id == session.user_id,
                                                Membership.org_id == session.org_id))
    if member is None:
        raise HTTPException(401, "You no longer have access to this organization. Please sign in again.")
    return Context(db, request, member.user, member.org, member.role, session)


def _needs(role: str):
    def check(ctx: Annotated[Context, Depends(current)]) -> Context:
        if ROLES.index(ctx.role) < ROLES.index(role):
            raise HTTPException(403, f"This needs the {role} role. Ask an administrator of {ctx.org.name}.")
        return ctx
    return check


Viewer = Annotated[Context, Depends(_needs("viewer"))]
Analyst = Annotated[Context, Depends(_needs("analyst"))]
Admin = Annotated[Context, Depends(_needs("admin"))]


# --- rate limits ---------------------------------------------------------------

def limit(db: Session, key: str, most: int, seconds: int) -> None:
    """Count an attempt, in the database so every API process shares the count."""
    now = utcnow()
    window = int(now.timestamp()) // seconds
    row = insert(RateCount).values(key=key[:200], window=window, count=1,
                                   expires_at=now + timedelta(seconds=2 * seconds))
    count = db.scalar(row.on_conflict_do_update(index_elements=["key", "window"],
                                                set_={"count": RateCount.count + 1}).returning(RateCount.count))
    db.commit()
    if (count or 0) > most:
        wait = seconds - int(now.timestamp()) % seconds
        raise HTTPException(429, "Too many attempts. Please wait a few minutes and try again.",
                            headers={"Retry-After": str(wait)})
