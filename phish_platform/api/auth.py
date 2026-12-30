from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel, Field, StringConstraints
from sqlalchemy import select

from .. import accounts
from ..config import settings
from ..models import Invitation, Membership, User, utcnow
from ..security import (
    Context,
    Db,
    Viewer,
    audit,
    check_password_rules,
    client_ip,
    cookie_name,
    digest,
    end_sessions,
    hash_password,
    limit,
    start_session,
    verify_password,
)

router = APIRouter(tags=["account"])
Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=120)]
Email = Annotated[str, StringConstraints(strip_whitespace=True, min_length=3, max_length=254)]
Password = Annotated[str, Field(max_length=256)]


class Register(BaseModel):
    email: Email
    name: Name
    password: Password
    organization: Name


class Login(BaseModel):
    email: Email
    password: Password


class ChangePassword(BaseModel):
    current_password: Password
    new_password: Password


class Switch(BaseModel):
    org_id: uuid.UUID


class Token(BaseModel):
    token: str = Field(max_length=100)


class Accept(Token):
    name: Name | None = None
    password: Password


def _me(db, user: User, org_id, csrf: str) -> dict:
    members = db.scalars(select(Membership).where(Membership.user_id == user.id).order_by(Membership.created_at)).all()
    orgs = [{"id": m.org.id, "name": m.org.name, "is_demo": m.org.is_demo, "role": m.role} for m in members]
    return {"user": {"id": user.id, "email": user.email, "name": user.name},
            "organization": next(o for o in orgs if o["id"] == org_id), "organizations": orgs, "csrf_token": csrf}


@router.get("/auth/config")
def config() -> dict:
    return {"allow_registration": settings().allow_registration}


@router.post("/auth/register", status_code=201)
def register(body: Register, request: Request, response: Response, db: Db) -> dict:
    if not settings().allow_registration:
        raise HTTPException(403, "New accounts are by invitation only. Ask an administrator for an invitation.")
    limit(db, f"register:{client_ip(request)}", 10, 3600)
    user, org = accounts.create_account(db, body.email, body.name, body.password, body.organization)
    session = start_session(db, response, user, org.id)
    user.last_login_at = utcnow()
    audit(db, request, "account.registered", user.email, org_id=org.id, user_id=user.id)
    db.commit()
    return _me(db, user, org.id, session.csrf_token)


@router.post("/auth/login")
def login(body: Login, request: Request, response: Response, db: Db) -> dict:
    email = body.email.lower()
    limit(db, f"login-ip:{client_ip(request)}", 60, 900)
    limit(db, f"login:{client_ip(request)}:{digest(email)[:16]}", 10, 900)
    user = db.scalar(select(User).where(User.email == email))
    member = db.scalar(select(Membership).join(Membership.org).where(Membership.user_id == user.id)
                       .order_by(Membership.created_at)) if user else None
    if not verify_password(user, body.password) or member is None:
        audit(db, request, "account.login_failed", "", org_id=member.org_id if member else None,
              user_id=user.id if user else None)
        db.commit()
        raise HTTPException(401, "The email or password is not correct.")
    session = start_session(db, response, user, member.org_id)
    user.last_login_at = utcnow()
    audit(db, request, "account.login", user.email, org_id=member.org_id, user_id=user.id)
    db.commit()
    return _me(db, user, member.org_id, session.csrf_token)


@router.post("/auth/logout", status_code=204)
def logout(ctx: Viewer, response: Response, everywhere: bool = False) -> None:
    ctx.audit("account.logout", ctx.user.email, everywhere=everywhere)
    if everywhere:
        end_sessions(ctx.db, ctx.user.id)
    else:
        ctx.db.delete(ctx.session)
    ctx.db.commit()
    response.delete_cookie(cookie_name(), path="/", secure=settings().cookies_secure, httponly=True, samesite="strict")


@router.get("/auth/me")
def me(ctx: Viewer) -> dict:
    return _me(ctx.db, ctx.user, ctx.org_id, ctx.session.csrf_token)


@router.post("/auth/password", status_code=204)
def change_password(body: ChangePassword, ctx: Viewer) -> None:
    """Also signs out every other device."""
    limit(ctx.db, f"password:{ctx.user.id}", 10, 900)
    if not verify_password(ctx.user, body.current_password):
        raise HTTPException(422, {"message": "Your current password is not correct.",
                                  "fields": {"current_password": "Not correct."}})
    check_password_rules(body.new_password, ctx.user.email)
    ctx.user.password_hash = hash_password(body.new_password)
    end_sessions(ctx.db, ctx.user.id, keep=ctx.session.token_hash)
    ctx.audit("account.password_changed", ctx.user.email)
    ctx.db.commit()


@router.post("/auth/switch")
def switch(body: Switch, ctx: Viewer) -> dict:
    if not ctx.db.scalar(select(Membership.id).where(Membership.user_id == ctx.user.id,
                                                     Membership.org_id == body.org_id)):
        raise HTTPException(404, "You do not belong to that organization.")
    ctx.session.org_id = body.org_id
    ctx.db.commit()
    return _me(ctx.db, ctx.user, body.org_id, ctx.session.csrf_token)


def _invitation(db, token: str) -> Invitation:
    row = db.scalar(select(Invitation).where(Invitation.token_hash == digest(token)))
    if row is None or row.accepted_at or row.expires_at <= utcnow():
        raise HTTPException(404, "This invitation has expired or was already used. Ask for a new one.")
    return row


@router.post("/invitations/lookup")
def look_up_invitation(body: Token, request: Request, db: Db) -> dict:
    limit(db, f"invite:{client_ip(request)}", 30, 900)
    row = _invitation(db, body.token)
    org = db.get(accounts.Organization, row.org_id)
    return {"email": row.email, "role": row.role, "organization": org.name,
            "has_account": bool(db.scalar(select(User.id).where(User.email == row.email)))}


@router.post("/invitations/accept")
def accept_invitation(body: Accept, request: Request, response: Response, db: Db) -> dict:
    """Join with a new account, or with the password of the account that has this email."""
    limit(db, f"invite:{client_ip(request)}", 30, 900)
    row = _invitation(db, body.token)
    user = db.scalar(select(User).where(User.email == row.email))
    if user is None:
        if not body.name:
            raise HTTPException(422, {"message": "Enter your name.", "fields": {"name": "Enter your name."}})
        user = accounts.create_user(db, row.email, body.name, body.password)
    elif not verify_password(user, body.password):
        raise HTTPException(401, "That is not the password of your existing account.")
    if not db.scalar(select(Membership.id).where(Membership.org_id == row.org_id, Membership.user_id == user.id)):
        db.add(Membership(org_id=row.org_id, user_id=user.id, role=row.role))
    row.accepted_at = user.last_login_at = utcnow()
    session = start_session(db, response, user, row.org_id)
    audit(db, request, "member.joined", user.email, org_id=row.org_id, user_id=user.id, role=row.role)
    db.commit()
    return _me(db, user, row.org_id, session.csrf_token)


__all__ = ["Context", "router"]
